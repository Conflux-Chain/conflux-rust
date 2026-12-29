use super::ConsensusExecutionHandler;
use std::{collections::BTreeSet, convert::From, sync::Arc};

use alloy_rpc_types_trace::geth::GethDebugTracingOptions;
use cfx_parameters::genesis::GENESIS_ACCOUNT_ADDRESS;
use geth_tracer::{GethTraceWithHash, GethTracer, TxExecContext};
use pow_types::StakingEvent;

use cfx_statedb::{Error as DbErrorKind, Result as DbResult};
use cfx_types::{AddressSpaceUtil, Space, SpaceMap, H256, U256};
use primitives::{
    receipt::BlockReceipts, AccessListItem, Action, Block, BlockHeader,
    BlockNumber, Receipt, SignedTransaction, TransactionIndex,
};

use crate::{
    block_data_manager::{db_manager::EpochDbBatch, BlockDataManager},
    consensus::consensus_inner::consensus_executor::GOOD_TPS_METER,
};
use cfx_execute_helper::{
    exec_tracer::TransactionExecTraces,
    observer::Observer,
    tx_outcome::{make_process_tx_outcome, ProcessTxOutcome},
};
use cfx_executor::{
    executive::{ExecutiveContext, TransactOptions, TransactSettings},
    internal_contract::{
        block_hash_slot, epoch_hash_slot, initialize_internal_contract_accounts,
    },
    state::{
        initialize_cip107, initialize_cip137,
        initialize_or_update_dao_voted_params, State,
    },
};
use cfx_vm_types::Env;

pub enum VirtualCall<'a> {
    GethTrace(GethTask<'a>),
}

pub struct GethTask<'a> {
    pub(super) tx_hash: Option<H256>,
    pub(super) opts: GethDebugTracingOptions,
    pub(super) answer: &'a mut Vec<GethTraceWithHash>,
}

impl ConsensusExecutionHandler {
    pub(super) fn process_epoch_transactions<'a>(
        &self, state: &mut State, epoch_blocks: &Vec<Arc<Block>>,
        start_block_number: u64, on_local_pivot: bool,
        virtual_call: Option<VirtualCall<'a>>,
        mut db_batch: Option<&mut EpochDbBatch>,
    ) -> DbResult<Vec<Arc<BlockReceipts>>> {
        self.prefetch_storage_for_execution(state, epoch_blocks);

        let pivot_block = epoch_blocks.last().expect("Epoch not empty");

        let dry_run = virtual_call.is_some();

        self.before_epoch_execution(state, &*pivot_block)?;

        let base_gas_price =
            pivot_block.block_header.base_price().unwrap_or_default();

        let burnt_gas_price =
            base_gas_price.map_all(|x| state.burnt_gas_price(x));
        let context = EpochProcessContext {
            on_local_pivot,
            executive_trace: self.config.executive_trace,
            dry_run,
            virtual_call,
            pivot_block,
            base_gas_price,
            burnt_gas_price,
        };

        let mut epoch_recorder = EpochProcessRecorder::new();

        let mut block_context = BlockProcessContext::first_block(
            &context,
            epoch_blocks.first().unwrap(),
            start_block_number,
        );

        for (idx, block) in epoch_blocks.iter().enumerate() {
            if idx > 0 {
                block_context.next_block(block);
            }

            self.process_block_transactions(
                &block_context,
                state,
                &mut epoch_recorder,
                db_batch.as_deref_mut(),
            )?;
        }

        if let Some(VirtualCall::GethTrace(task)) = context.virtual_call {
            std::mem::swap(&mut epoch_recorder.geth_traces, task.answer);
        }

        // Only local-pivot execution updates the height-keyed cache. Readers
        // still check the pivot hash of each row in case of a reorg.
        if !dry_run
            && on_local_pivot
            && self.pos_verifier.pos_option().is_some()
        {
            debug!(
                "put_staking_events: {:?} height={} len={}",
                pivot_block.hash(),
                pivot_block.block_header.height(),
                epoch_recorder.staking_events.len()
            );
            self.pos_verifier
                .consensus_db()
                .put_staking_events(
                    pivot_block.block_header.height(),
                    pivot_block.hash(),
                    epoch_recorder.staking_events,
                )
                .map_err(|e| {
                    cfx_statedb::Error::from(DbErrorKind::PosDatabaseError(
                        format!("{:?}", e),
                    ))
                })?;
        }

        if !dry_run && on_local_pivot {
            self.tx_pool.recycle_transactions(epoch_recorder.repack_tx);
        }

        debug!("Finish processing tx for epoch");
        Ok(epoch_recorder.receipts)
    }

    pub(super) fn safety_guard(&self, pivot_block_header: &BlockHeader) {
        fn safety_guard_is_active(
            block_height: u64, hn_fix_height: u64,
        ) -> bool {
            // Roughly two months of block heights. The upgrade cycle is about
            // one month, so this window covers the rollout period
            // without applying the temporary guard too far into
            // history. The guard thresholds were also checked against
            // the latest year of historical data and did not trigger.
            const SAFETY_GUARD_HEIGHT_WINDOW: u64 = 4_000_000;

            let start_height =
                hn_fix_height.saturating_sub(SAFETY_GUARD_HEIGHT_WINDOW);
            block_height >= start_height && block_height < hn_fix_height
        }
        if !safety_guard_is_active(
            pivot_block_header.height(),
            self.machine.params().transition_heights.cip_hn_fix,
        ) {
            return;
        }

        if let Some(max_difficulty) = self.machine.params().max_difficulty_guard
        {
            assert!(
                pivot_block_header.difficulty() < &max_difficulty,
                "too large difficulty"
            )
        }

        let pos_id = pivot_block_header.pos_reference().as_ref();
        let pivot_decision_epoch = pos_id
            .and_then(|id| self.pos_verifier.get_pivot_decision(id))
            .and_then(|hash| self.data_man.block_header_by_hash(&hash))
            .map(|header| header.height());

        if let (Some(finalized_epoch), Some(confirm_offset)) = (
            pivot_decision_epoch,
            self.machine.params().max_finalize_confirmation_guard,
        ) {
            if pivot_block_header
                .height()
                .checked_sub(finalized_epoch)
                .is_some_and(|x| x > confirm_offset)
            {
                panic!("Block finalization is larger than expected time range");
            }
        }
    }

    fn prefetch_storage_for_execution(
        &self, state: &mut State, epoch_blocks: &Vec<Arc<Block>>,
    ) {
        let _profile = cfx_internal_common::sync_profiler::scope(
            cfx_internal_common::sync_profiler::Stage::ExecPrefetch,
        );
        // Prefetch accounts for transactions.
        // The return value _prefetch_join_handles is used to join all threads
        // before the exit of this function.
        let pool = if let Some(prefetcher) =
            self.execution_state_prefetcher.as_ref()
        {
            prefetcher
        } else {
            return;
        };

        let mut accounts = BTreeSet::new();
        let mut storage_keys_set = BTreeSet::new();
        for block in epoch_blocks.iter() {
            for transaction in block.transactions.iter() {
                let space = transaction.space();
                accounts.insert(transaction.sender.with_space(space));
                if let Action::Call(ref address) = transaction.action() {
                    accounts.insert(address.with_space(space));
                }
                if let Some(access_list) = transaction.access_list() {
                    for AccessListItem {
                        address,
                        storage_keys,
                    } in access_list.iter()
                    {
                        let addr_with_space = address.with_space(space);
                        accounts.insert(addr_with_space);
                        for key in storage_keys {
                            storage_keys_set.insert((addr_with_space, *key));
                        }
                    }
                }
            }
        }
        // Due to an existing bug and special handling of the genesis account,
        // it can not be prefetched.
        accounts.remove(&GENESIS_ACCOUNT_ADDRESS.with_native_space());
        let res = state.prefetch_accounts_and_storage(
            accounts,
            storage_keys_set,
            pool,
        );
        if let Err(e) = res {
            warn!("Fail to prefetch account {:?}", e);
        }
    }

    fn make_block_env(&self, block_context: &BlockProcessContext) -> Env {
        let BlockProcessContext {
            epoch_context:
                &EpochProcessContext {
                    pivot_block,
                    base_gas_price,
                    burnt_gas_price,
                    ..
                },
            block,
            block_number,
            last_hash,
        } = *block_context;

        let last_block_header = &self.data_man.block_header_by_hash(&last_hash);

        let pos_id = last_block_header
            .as_ref()
            .and_then(|header| header.pos_reference().as_ref());
        let pos_view_number =
            pos_id.and_then(|id| self.pos_verifier.get_pos_view(id));
        let pivot_decision_epoch = pos_id
            .and_then(|id| self.pos_verifier.get_pivot_decision(id))
            .and_then(|hash| self.data_man.block_header_by_hash(&hash))
            .map(|header| header.height());

        let epoch_height = pivot_block.block_header.height();
        let chain_id = self.machine.params().chain_id_map(epoch_height);
        Env {
            chain_id,
            number: block_number,
            author: block.block_header.author().clone(),
            timestamp: pivot_block.block_header.timestamp(),
            difficulty: block.block_header.difficulty().clone(),
            accumulated_gas_used: U256::zero(),
            last_hash,
            gas_limit: U256::from(block.block_header.gas_limit()),
            epoch_height,
            pos_view: pos_view_number,
            finalized_epoch: pivot_decision_epoch,
            transaction_epoch_bound: self
                .verification_config
                .transaction_epoch_bound,
            base_gas_price,
            burnt_gas_price,
            // Temporarily set `transaction_hash` to zero; it will be updated
            // with the actual transaction hash for each transaction.
            transaction_hash: H256::zero(),
            ..Default::default()
        }
    }

    fn process_block_transactions(
        &self, block_context: &BlockProcessContext, state: &mut State,
        epoch_recorder: &mut EpochProcessRecorder,
        mut db_batch: Option<&mut EpochDbBatch>,
    ) -> DbResult<()> {
        let BlockProcessContext {
            epoch_context: &EpochProcessContext { on_local_pivot, .. },
            block,
            block_number,
            ..
        } = *block_context;

        debug!(
            "process txs in block: hash={:?}, tx count={:?}",
            block.hash(),
            block.transactions.len()
        );

        // TODO: ideally, this function should not have return value.
        // However, the previous implementation read `secondary_reward` in an
        // intermediate step. Since we are not sure which steps will influnce
        // `secondary_reward`, we must `secondary_reward` at the same point to
        // keep the backward compatible.
        let secondary_reward =
            self.before_block_execution(state, block_number, block)?;

        let mut env = self.make_block_env(block_context);

        let mut block_recorder =
            BlockProcessRecorder::new(epoch_recorder.evm_tx_idx);

        for (idx, transaction) in block.transactions.iter().enumerate() {
            self.process_transaction(
                idx,
                transaction,
                block_context,
                state,
                &mut env,
                on_local_pivot,
                &mut block_recorder,
                db_batch.as_deref_mut(),
            )?;
        }

        block_recorder.finish_block(
            &self.data_man,
            epoch_recorder,
            block_context,
            secondary_reward,
            db_batch,
        );

        Ok(())
    }

    fn process_transaction(
        &self, idx: usize, transaction: &Arc<SignedTransaction>,
        block_context: &BlockProcessContext, state: &mut State, env: &mut Env,
        on_local_pivot: bool, recorder: &mut BlockProcessRecorder,
        mut db_batch: Option<&mut EpochDbBatch>,
    ) -> DbResult<()> {
        let rpc_index = recorder.tx_idx[transaction.space()];

        let block = &block_context.block;
        let dry_run = block_context.epoch_context.dry_run;

        let machine = self.machine.as_ref();

        let spec = machine.spec(env.number, env.epoch_height);

        let options = TransactOptions {
            observer: self.make_observer(transaction, block_context),
            settings: TransactSettings::all_checks(),
        };

        env.transaction_hash = transaction.hash();
        let execution_outcome = {
            let _profile = cfx_internal_common::sync_profiler::scope(
                cfx_internal_common::sync_profiler::Stage::ExecTxRevm,
            );
            let outcome = ExecutiveContext::new(state, env, machine, &spec)
                .transact(transaction, options)?;
            state.update_state_post_tx_execution(!spec.cip645.fix_eip1153);
            outcome
        };
        execution_outcome.log(transaction, &block_context.block.hash());

        if let Some(burnt_fee) = execution_outcome
            .try_as_executed()
            .and_then(|e| e.burnt_fee)
        {
            state.burn_by_cip1559(burnt_fee);
        };

        let r = make_process_tx_outcome(
            execution_outcome,
            &mut env.accumulated_gas_used,
            transaction.hash,
            &spec,
        );

        if r.receipt.tx_success() {
            GOOD_TPS_METER.mark(1);
        }

        let tx_skipped = r.receipt.tx_skipped();
        let phantom_txs = r.phantom_txs.clone();

        recorder.receive_tx_outcome(r, transaction, block_context);

        if !on_local_pivot || tx_skipped || dry_run {
            // Skip transaction index persist
            return Ok(());
        }

        let _tx_idx_profile = cfx_internal_common::sync_profiler::scope(
            cfx_internal_common::sync_profiler::Stage::ExecTxIndexDb,
        );
        let hash = transaction.hash();

        let tx_index = TransactionIndex {
            block_hash: block.hash(),
            real_index: idx,
            is_phantom: false,
            rpc_index: Some(rpc_index),
        };
        if let Some(batch) = db_batch.as_deref_mut() {
            self.data_man
                .insert_transaction_index_batched(&hash, &tx_index, batch);
        } else {
            self.data_man.insert_transaction_index(&hash, &tx_index);
        }

        // persist tx index for phantom transactions.
        // note: in some cases, pivot chain reorgs will result in
        // different phantom txs (with different hashes) for the
        // same Conflux space tx. we do not remove invalidated
        // hashes here, but leave it up to the RPC layer to handle
        // this instead.
        let evm_chain_id = env.chain_id[&Space::Ethereum];
        let evm_tx_index = &mut recorder.tx_idx[Space::Ethereum];

        for ptx in phantom_txs {
            let ptx_hash = ptx.into_eip155(evm_chain_id).hash();
            let ptx_index = TransactionIndex {
                block_hash: block.hash(),
                real_index: idx,
                is_phantom: true,
                rpc_index: Some(*evm_tx_index),
            };
            if let Some(batch) = db_batch.as_deref_mut() {
                self.data_man
                    .insert_transaction_index_batched(&ptx_hash, &ptx_index, batch);
            } else {
                self.data_man
                    .insert_transaction_index(&ptx_hash, &ptx_index);
            }

            *evm_tx_index += 1;
        }

        Ok(())
    }

    fn make_observer(
        &self, transaction: &Arc<SignedTransaction>,
        block_context: &BlockProcessContext,
    ) -> Observer {
        use alloy_rpc_types_trace::geth::{
            GethDebugBuiltInTracerType::*, GethDebugTracerType::BuiltInTracer,
        };

        let mut observer = if self.config.executive_trace {
            Observer::with_tracing()
        } else {
            Observer::with_no_tracing()
        };

        if let Some(VirtualCall::GethTrace(ref task)) =
            block_context.epoch_context.virtual_call
        {
            let need_trace =
                task.tx_hash.map_or(true, |hash| transaction.hash() == hash);
            let support_tracer = matches!(
                task.opts.tracer,
                Some(BuiltInTracer(
                    FourByteTracer | CallTracer | PreStateTracer | NoopTracer
                )) | None
            );
            let tx_gas_limit = transaction.gas_limit().as_u64();

            if need_trace && support_tracer {
                observer.geth_tracer = Some(GethTracer::new(
                    TxExecContext {
                        tx_gas_limit,
                        block_height: block_context
                            .epoch_context
                            .pivot_block
                            .block_header
                            .height(),
                        block_number: block_context.block_number,
                    },
                    Arc::clone(&self.machine),
                    task.opts.clone(),
                ))
            }
        }
        observer
    }

    fn before_epoch_execution(
        &self, state: &mut State, pivot_block: &Block,
    ) -> DbResult<()> {
        let params = self.machine.params();

        let epoch_number = pivot_block.block_header.height();
        let hash = pivot_block.hash();
        let parent_hash = pivot_block.block_header.parent_hash();

        if epoch_number >= params.transition_heights.cip133e {
            state.set_system_storage(
                epoch_hash_slot(epoch_number).into(),
                U256::from_big_endian(&hash.0),
            )?;
        }

        if epoch_number >= params.transition_heights.eip2935 {
            state.set_eip2935_storage(epoch_number - 1, *parent_hash)?;
        }
        Ok(())
    }

    pub fn before_block_execution(
        &self, state: &mut State, block_number: BlockNumber, block: &Block,
    ) -> DbResult<U256> {
        let params = self.machine.params();
        let transition_numbers = &params.transition_numbers;

        let cip94_start = transition_numbers.cip94n;
        let period = params.params_dao_vote_period;
        // Update/initialize parameters before processing rewards.
        if block_number >= cip94_start
            && (block_number - cip94_start) % period == 0
        {
            let set_pos_staking = block_number > transition_numbers.cip105;
            initialize_or_update_dao_voted_params(state, set_pos_staking)?;
        }

        // Initialize old_storage_point_prop_ratio in the state.
        // The time may not be in the vote period boundary, so this is not
        // integrated with `initialize_or_update_dao_voted_params`, but
        // that function will update the value after cip107 is enabled
        // here.
        if block_number == transition_numbers.cip107 {
            initialize_cip107(state)?;
        }

        if block_number >= transition_numbers.cip133b {
            state.set_system_storage(
                block_hash_slot(block_number).into(),
                U256::from_big_endian(&block.hash().0),
            )?;
        }

        if block_number == transition_numbers.cip137 {
            initialize_cip137(state);
        }

        if block_number < transition_numbers.cip43a {
            state.bump_block_number_accumulate_interest();
        }

        let secondary_reward = state.secondary_reward();

        state.inc_distributable_pos_interest(block_number)?;

        initialize_internal_contract_accounts(
            state,
            self.machine
                .internal_contracts()
                .initialized_at(block_number),
        )?;

        state.commit_cache(false);

        Ok(secondary_reward)
    }
}

struct EpochProcessContext<'a> {
    on_local_pivot: bool,
    executive_trace: bool,
    virtual_call: Option<VirtualCall<'a>>,
    dry_run: bool,

    pivot_block: &'a Block,

    base_gas_price: SpaceMap<U256>,
    burnt_gas_price: SpaceMap<U256>,
}

struct BlockProcessContext<'a, 'b> {
    epoch_context: &'b EpochProcessContext<'a>,
    block: &'b Block,
    block_number: u64,
    last_hash: H256,
}

impl<'a, 'b> BlockProcessContext<'a, 'b> {
    fn first_block(
        epoch_context: &'b EpochProcessContext<'a>, block: &'b Block,
        start_block_number: u64,
    ) -> Self {
        let EpochProcessContext { pivot_block, .. } = *epoch_context;
        let last_hash = *pivot_block.block_header.parent_hash();
        Self {
            epoch_context,
            block,
            block_number: start_block_number,
            last_hash,
        }
    }

    fn next_block(&mut self, block: &'b Block) {
        self.last_hash = self.block.hash();
        self.block_number += 1;
        self.block = block;
    }
}

#[derive(Default)]
struct EpochProcessRecorder {
    receipts: Vec<Arc<BlockReceipts>>,
    staking_events: Vec<StakingEvent>,
    repack_tx: Vec<Arc<SignedTransaction>>,
    geth_traces: Vec<GethTraceWithHash>,

    evm_tx_idx: usize,
}

impl EpochProcessRecorder {
    fn new() -> Self { Default::default() }
}

struct BlockProcessRecorder {
    receipt: Vec<Receipt>,
    tx_error_msg: Vec<String>,
    traces: Vec<TransactionExecTraces>,
    geth_traces: Vec<GethTraceWithHash>,
    repack_tx: Vec<Arc<SignedTransaction>>,
    staking_events: Vec<StakingEvent>,

    tx_idx: SpaceMap<usize>,
}

impl BlockProcessRecorder {
    fn new(evm_tx_idx: usize) -> BlockProcessRecorder {
        let mut tx_idx = SpaceMap::default();
        tx_idx[Space::Ethereum] = evm_tx_idx;
        Self {
            receipt: vec![],
            tx_error_msg: vec![],
            traces: vec![],
            geth_traces: vec![],
            repack_tx: vec![],
            staking_events: vec![],
            tx_idx,
        }
    }

    fn receive_tx_outcome(
        &mut self, r: ProcessTxOutcome, tx: &Arc<SignedTransaction>,
        block_context: &BlockProcessContext,
    ) {
        let EpochProcessContext {
            on_local_pivot,
            executive_trace,
            ..
        } = *block_context.epoch_context;

        if on_local_pivot && r.consider_repacked {
            self.repack_tx.push(tx.clone())
        }

        let not_skipped = !r.receipt.tx_skipped();

        if executive_trace {
            self.traces.push(r.tx_traces.into());
        }

        self.receipt.push(r.receipt);
        self.tx_error_msg.push(r.tx_exec_error_msg);
        self.staking_events.extend(r.tx_staking_events);

        if let Some(trace) = r.geth_trace {
            self.geth_traces.push(GethTraceWithHash {
                trace,
                tx_hash: tx.hash(),
                space: tx.space(),
            });
        }

        match tx.space() {
            Space::Native => {
                self.tx_idx[Space::Native] += 1;
            }
            Space::Ethereum if not_skipped => {
                self.tx_idx[Space::Ethereum] += 1;
            }
            _ => {}
        };
    }

    fn finish_block(
        self, data_man: &BlockDataManager,
        epoch_recorder: &mut EpochProcessRecorder,
        block_context: &BlockProcessContext, secondary_reward: U256,
        mut db_batch: Option<&mut EpochDbBatch>,
    ) {
        let BlockProcessContext {
            epoch_context:
                &EpochProcessContext {
                    on_local_pivot,
                    executive_trace,
                    pivot_block,
                    dry_run,
                    ..
                },
            block,
            block_number,
            ..
        } = *block_context;

        let block_receipts = Arc::new(BlockReceipts {
            receipts: self.receipt,
            // An existing bug makes the block_number is one larger than the
            // actual.
            block_number: block_number + 1,
            secondary_reward,
            tx_execution_error_messages: self.tx_error_msg,
        });

        epoch_recorder.receipts.push(block_receipts.clone());
        epoch_recorder.staking_events.extend(self.staking_events);
        epoch_recorder.repack_tx.extend(self.repack_tx);
        epoch_recorder.geth_traces.extend(self.geth_traces);

        epoch_recorder.evm_tx_idx = self.tx_idx[Space::Ethereum];

        if dry_run {
            return;
        }

        let _profile = cfx_internal_common::sync_profiler::scope(
            cfx_internal_common::sync_profiler::Stage::ExecBlockResultDb,
        );
        if executive_trace {
            if let Some(batch) = db_batch.as_deref_mut() {
                data_man.insert_block_traces_batched(
                    block.hash(),
                    self.traces.into(),
                    pivot_block.hash(),
                    on_local_pivot,
                    batch,
                );
            } else {
                data_man.insert_block_traces(
                    block.hash(),
                    self.traces.into(),
                    pivot_block.hash(),
                    on_local_pivot,
                );
            }
        }

        if let Some(batch) = db_batch {
            data_man.insert_block_execution_result_batched(
                block.hash(),
                pivot_block.hash(),
                block_receipts.clone(),
                on_local_pivot,
                batch,
            );
        } else {
            data_man.insert_block_execution_result(
                block.hash(),
                pivot_block.hash(),
                block_receipts.clone(),
                on_local_pivot,
            );
        }
    }
}
