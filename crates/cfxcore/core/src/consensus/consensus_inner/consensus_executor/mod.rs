// Copyright 2019 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

mod epoch_execution;

use core::convert::TryFrom;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque},
    convert::From,
    fmt::{Debug, Formatter},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed},
        mpsc::{channel, RecvError, Sender, TryRecvError},
        Arc,
    },
    thread::{self, JoinHandle},
};

use crate::hash::KECCAK_EMPTY_LIST_RLP;
use parking_lot::{Mutex, RwLock};
use rayon::{ThreadPool, ThreadPoolBuilder};
use rustc_hex::ToHex;

use cfx_internal_common::{
    debug::*, EpochExecutionCommitment, StateRootWithAuxInfo,
};
use cfx_parameters::consensus::*;
use cfx_statedb::{Result as DbResult, StateDb};
use cfx_storage::{
    defaults::DEFAULT_EXECUTION_PREFETCH_THREADS, StateIndex,
    StorageManagerTrait,
};
use cfx_types::{
    AddressSpaceUtil, AllChainID, BigEndianHash, Space, H160, H256,
    KECCAK_EMPTY_BLOOM, U256, U512,
};
use metrics::{register_meter_with_group, Meter, MeterTimer};
use primitives::{
    compute_block_number, receipt::BlockReceipts, Block, BlockHeader,
    BlockHeaderBuilder, SignedTransaction, MERKLE_NULL_NODE,
};

use crate::{
    block_data_manager::{
        db_manager::EpochDbBatch, BlockDataManager, BlockRewardResult,
        PosRewardInfo,
    },
    consensus::{
        consensus_inner::{
            consensus_new_block_handler::ConsensusNewBlockHandler,
            StateBlameInfo,
        },
        pos_handler::PosVerifier,
        ConsensusGraphInner,
    },
    errors::{invalid_params_check, Result as CoreResult},
    verification::{
        compute_receipts_root, VerificationConfig, VerifyTxLocalMode,
        VerifyTxMode,
    },
    SharedTransactionPool,
};
use cfx_execute_helper::estimation::{
    EstimateExt, EstimateRequest, EstimationContext,
};
use cfx_executor::{
    executive::{ExecutionOutcome, ExecutiveContext},
    machine::Machine,
    state::{
        distribute_pos_interest, update_pos_status, State, StateCommitResult,
    },
};
use cfx_vm_types::{Env, Spec};
use geth_tracer::GethTraceWithHash;

use alloy_rpc_types_trace::geth::GethDebugTracingOptions;
use cfx_rpc_eth_types::EvmOverrides;

use self::epoch_execution::{GethTask, VirtualCall};

lazy_static! {
    static ref CONSENSIS_EXECUTION_TIMER: Arc<dyn Meter> =
        register_meter_with_group("timer", "consensus::handle_epoch_execution");
    static ref CONSENSIS_COMPUTE_STATE_FOR_BLOCK_TIMER: Arc<dyn Meter> =
        register_meter_with_group(
            "timer",
            "consensus::compute_state_for_block"
        );
    static ref GOOD_TPS_METER: Arc<dyn Meter> =
        register_meter_with_group("system_metrics", "good_tps");
}

/// The RewardExecutionInfo struct includes most information to compute rewards
/// for old epochs
pub struct RewardExecutionInfo {
    pub past_block_count: u64,
    pub epoch_blocks: Vec<Arc<Block>>,
    pub epoch_block_no_reward: Vec<bool>,
    pub epoch_block_anticone_difficulties: Vec<U512>,
}

impl Debug for RewardExecutionInfo {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        write!(
            f,
            "RewardExecutionInfo{{ past_block_count: {} \
             epoch_blocks: {:?} \
             epoch_block_no_reward: {:?} \
             epoch_block_anticone_difficulties: {:?}}}",
            self.past_block_count,
            self.epoch_blocks
                .iter()
                .map(|b| b.hash())
                .collect::<Vec<H256>>(),
            self.epoch_block_no_reward,
            self.epoch_block_anticone_difficulties
        )
    }
}

#[derive(Debug)]
pub struct PendingStateValidEntry {
    pub block_hash: H256,
    pub parent_hash: H256,
    pub deferred_state_hash: H256,
}

#[derive(Debug)]
pub enum DeferredBlockRewardVote {
    Decided {
        no_reward: bool,
    },
    Pivot {
        pivot_hash: H256,
    },
    NonPivot {
        valid_ancestor_hash: Option<H256>,
        invalid_ancestor_hashes: Vec<H256>,
    },
}

#[derive(Debug)]
pub struct DeferredRewardExecutionInfo {
    pub past_block_count: u64,
    pub epoch_blocks: Vec<Arc<Block>>,
    pub epoch_block_anticone_difficulties: Vec<U512>,
    pub anchor_hash: H256,
    /// `Some((valid, blame_info))` when anchored in `ConsensusGraphInner`;
    /// `None` when anchored in `ConsensusExecutionHandler`'s cache from an
    /// earlier enqueued task.
    pub anchor_state_valid: Option<(bool, Option<StateBlameInfo>)>,
    pub pending_state_valid_chain: Vec<PendingStateValidEntry>,
    pub block_votes: Vec<DeferredBlockRewardVote>,
}

#[derive(Debug)]
pub enum EpochRewardInfo {
    Ready(RewardExecutionInfo),
    Deferred(DeferredRewardExecutionInfo),
}

#[derive(Debug)]
enum ExecutionTask {
    ExecuteEpoch(EpochExecutionTask),
    GetResult(GetExecutionResultTask),

    /// Stop task is used to stop the execution thread
    Stop,
}

/// The EpochExecutionTask struct includes all the information needed to execute
/// an epoch
#[derive(Debug)]
pub struct EpochExecutionTask {
    epoch_hash: H256,
    epoch_block_hashes: Vec<H256>,
    start_block_number: u64,
    reward_info: Option<EpochRewardInfo>,
    // TODO:
    //  on_local_pivot should be computed at the beginning of the
    //  epoch execution, not to be set from task.
    on_local_pivot: bool,
    force_recompute: bool,
    counted_in_queue: bool,
}

impl EpochExecutionTask {
    pub fn new(
        epoch_arena_index: usize, inner: &ConsensusGraphInner,
        reward_execution_info: Option<RewardExecutionInfo>,
        on_local_pivot: bool, force_recompute: bool,
    ) -> Self {
        Self::new_with_reward_info(
            epoch_arena_index,
            inner,
            reward_execution_info.map(EpochRewardInfo::Ready),
            on_local_pivot,
            force_recompute,
        )
    }

    pub fn new_with_reward_info(
        epoch_arena_index: usize, inner: &ConsensusGraphInner,
        reward_info: Option<EpochRewardInfo>, on_local_pivot: bool,
        force_recompute: bool,
    ) -> Self {
        Self {
            epoch_hash: inner.arena[epoch_arena_index].hash,
            epoch_block_hashes: inner.get_epoch_block_hashes(epoch_arena_index),
            start_block_number: inner
                .get_epoch_start_block_number(epoch_arena_index),
            reward_info,
            on_local_pivot,
            force_recompute,
            counted_in_queue: false,
        }
    }
}

/// `sender` is used to return the computed `(state_root, receipts_root,
/// logs_bloom_hash)` to the thread who sends this task.
#[derive(Debug)]
struct GetExecutionResultTask {
    pub epoch_hash: H256,
    pub sender: Sender<Option<EpochExecutionCommitment>>,
}

/// ConsensusExecutor processes transaction execution tasks.
pub struct ConsensusExecutor {
    /// The thread responsible for execution transactions
    thread: Mutex<Option<JoinHandle<()>>>,

    /// The sender to send tasks to be executed by `self.thread`
    sender: Mutex<Sender<ExecutionTask>>,

    /// The state indicating whether the thread should be stopped
    stopped: Arc<AtomicBool>,

    /// Number of in-flight cross-epoch lookahead prefetch jobs on the
    /// prefetcher pool. Drained on `stop()` so no readonly state handles
    /// outlive executor shutdown.
    in_flight_lookahead: Arc<AtomicUsize>,

    /// The handler to provide functions to handle `ExecutionTask` and execute
    /// transactions It is used both asynchronously by `self.thread` and
    /// synchronously by the executor itself
    pub handler: Arc<ConsensusExecutionHandler>,

    /// Tracks pivot block hashes already enqueued for deferred `state_valid`
    /// resolution on the execution worker thread so each task only carries the
    /// delta chain.
    enqueued_state_valid: Mutex<HashSet<H256>>,

    /// Number of epoch execution tasks currently queued or executing.
    pending_execution_epochs: Arc<AtomicUsize>,

    consensus_graph_bench_mode: bool,
}

impl ConsensusExecutor {
    pub fn start(
        tx_pool: SharedTransactionPool, data_man: Arc<BlockDataManager>,
        consensus_inner: Arc<RwLock<ConsensusGraphInner>>,
        config: ConsensusExecutionConfiguration,
        verification_config: VerificationConfig, bench_mode: bool,
        pos_verifier: Arc<PosVerifier>,
    ) -> Arc<Self> {
        let machine = tx_pool.machine();
        let pending_execution_epochs = Arc::new(AtomicUsize::new(0));
        let handler = Arc::new(ConsensusExecutionHandler::new(
            tx_pool,
            data_man.clone(),
            config,
            verification_config,
            machine,
            pos_verifier,
            pending_execution_epochs.clone(),
        ));
        let (sender, receiver) = channel();

        let stopped = Arc::new(AtomicBool::new(false));
        let in_flight_lookahead = Arc::new(AtomicUsize::new(0));
        let executor_raw = ConsensusExecutor {
            thread: Mutex::new(None),
            sender: Mutex::new(sender),
            stopped: stopped.clone(),
            in_flight_lookahead: in_flight_lookahead.clone(),
            handler: handler.clone(),
            enqueued_state_valid: Mutex::new(HashSet::new()),
            pending_execution_epochs,
            consensus_graph_bench_mode: bench_mode,
        };
        let executor = Arc::new(executor_raw);
        let executor_thread = executor.clone();
        // It receives blocks hashes from on_new_block and execute them
        let handle = thread::Builder::new()
            .name("Consensus Execution Worker".into())
            .spawn(move || {
                let mut pending_tasks: VecDeque<ExecutionTask> =
                    VecDeque::new();
                let mut lookahead_submitted: HashSet<H256> = HashSet::new();

                loop {
                    if executor_thread.stopped.load(Relaxed) {
                        // The thread should be stopped. The rest tasks in the
                        // queue will be discarded.
                        break;
                    }

                    // Drain up to 64 queued tasks so lookahead prefetch can
                    // inspect upcoming epochs.
                    while pending_tasks.len() < 64 {
                        match receiver.try_recv() {
                            Ok(t) => pending_tasks.push_back(t),
                            Err(TryRecvError::Empty) => break,
                            Err(TryRecvError::Disconnected) => {
                                if pending_tasks.is_empty() {
                                    info!("Channel disconnected, stop thread");
                                    return;
                                }
                                break;
                            }
                        }
                    }

                    let get_optimistic_task = || {
                        let mut inner = consensus_inner.try_write()?;

                        let task = executor_thread
                            .get_optimistic_execution_task(&mut *inner)?;

                        debug!("Get optimistic_execution_task {:?}", task);
                        Some(ExecutionTask::ExecuteEpoch(task))
                    };

                    let task = match pending_tasks.pop_front() {
                        Some(t) => t,
                        None => match get_optimistic_task() {
                            Some(t) => t,
                            None => {
                                // Even optimistic tasks are all finished, so we
                                // block and wait for new execution tasks.
                                match receiver.recv() {
                                    Ok(t) => t,
                                    Err(RecvError) => {
                                        info!("Channel receive error, stop thread");
                                        break;
                                    }
                                }
                            }
                        },
                    };

                    if let ExecutionTask::ExecuteEpoch(ref cur_task) = task {
                        if let Some(pool) =
                            handler.execution_state_prefetcher.as_ref()
                        {
                            if in_flight_lookahead.load(Relaxed) < 2
                                && !pending_tasks.is_empty()
                            {
                                if lookahead_submitted.len() > 2048 {
                                    lookahead_submitted.clear();
                                }
                                let mut upcoming_blocks: Vec<H256> = Vec::new();
                                let mut lookahead_epochs = 0usize;
                                for upcoming in pending_tasks.iter() {
                                    if lookahead_epochs >= 4 {
                                        break;
                                    }
                                    if let ExecutionTask::ExecuteEpoch(t) =
                                        upcoming
                                    {
                                        if lookahead_submitted
                                            .insert(t.epoch_hash)
                                        {
                                            upcoming_blocks.extend(
                                                t.epoch_block_hashes
                                                    .iter()
                                                    .copied(),
                                            );
                                            lookahead_epochs += 1;
                                        }
                                    }
                                }
                                if !upcoming_blocks.is_empty() {
                                    if let Some(base_parent_hash) = handler
                                        .data_man
                                        .block_header_by_hash(
                                            &cur_task.epoch_hash,
                                        )
                                        .map(|h| *h.parent_hash())
                                    {
                                        let data_man = handler.data_man.clone();
                                        let stopped = stopped.clone();
                                        let counter =
                                            in_flight_lookahead.clone();
                                        counter.fetch_add(1, Relaxed);
                                        pool.spawn(move || {
                                            struct LookaheadGuard(
                                                Arc<AtomicUsize>,
                                            );
                                            impl Drop for LookaheadGuard {
                                                fn drop(&mut self) {
                                                    self.0.fetch_sub(
                                                        1,
                                                        std::sync::atomic::Ordering::Release,
                                                    );
                                                }
                                            }
                                            let _guard =
                                                LookaheadGuard(counter);
                                            if stopped.load(Relaxed) {
                                                return;
                                            }
                                            let Some(blocks) = data_man
                                                .blocks_by_hash_list(
                                                    &upcoming_blocks,
                                                    true,
                                                )
                                            else {
                                                return;
                                            };
                                            if stopped.load(Relaxed) {
                                                return;
                                            }
                                            let mut seen_accounts =
                                                HashSet::new();
                                            let mut seen_slots = HashSet::new();
                                            for block in blocks.iter() {
                                                for tx in
                                                    block.transactions.iter()
                                                {
                                                    let space = tx.space();
                                                    seen_accounts.insert(
                                                        tx.sender
                                                            .with_space(space),
                                                    );
                                                    if let primitives::Action::Call(
                                                        ref addr,
                                                    ) = tx.action()
                                                    {
                                                        seen_accounts.insert(
                                                            addr.with_space(
                                                                space,
                                                            ),
                                                        );
                                                    }
                                                    if let Some(access_list) =
                                                        tx.access_list()
                                                    {
                                                        for item in
                                                            access_list.iter()
                                                        {
                                                            let addr = item
                                                                .address
                                                                .with_space(
                                                                    space,
                                                                );
                                                            seen_accounts
                                                                .insert(addr);
                                                            for slot in item
                                                                .storage_keys
                                                                .iter()
                                                            {
                                                                seen_slots
                                                                    .insert((
                                                                        addr,
                                                                        *slot,
                                                                    ));
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                            if (seen_accounts.is_empty()
                                                && seen_slots.is_empty())
                                                || stopped.load(Relaxed)
                                            {
                                                return;
                                            }
                                            let Some(state_root_with_aux_info) =
                                                data_man
                                                    .get_epoch_execution_commitment(
                                                        &base_parent_hash,
                                                    )
                                                    .as_ref()
                                                    .map(|c| {
                                                        c.state_root_with_aux_info
                                                            .clone()
                                                    })
                                            else {
                                                return;
                                            };
                                            let state_index =
                                                StateIndex::new_for_readonly(
                                                    &base_parent_hash,
                                                    &state_root_with_aux_info,
                                                );
                                            let Ok(Some(storage)) = data_man
                                                .storage_manager
                                                .get_state_no_commit(
                                                    state_index,
                                                    false,
                                                    None,
                                                )
                                            else {
                                                return;
                                            };
                                            for addr in seen_accounts {
                                                if stopped.load(Relaxed) {
                                                    return;
                                                }
                                                let key =
                                                    primitives::StorageKey::new_account_key(
                                                        &addr.address,
                                                    )
                                                    .with_space(addr.space);
                                                let _ = storage.get(key);
                                            }
                                            for (addr, slot) in seen_slots {
                                                if stopped.load(Relaxed) {
                                                    return;
                                                }
                                                let key =
                                                    primitives::StorageKey::new_storage_key(
                                                        &addr.address,
                                                        slot.as_bytes(),
                                                    )
                                                    .with_space(addr.space);
                                                let _ = storage.get(key);
                                            }
                                        });
                                    }
                                }
                            }
                        }
                    }

                    if !handler.handle_execution_work(task) {
                        // `task` is `Stop`, so just stop.
                        break;
                    }
                }
            })
            .expect("Cannot fail");
        *executor.thread.lock() = Some(handle);
        executor
    }

    // TODO: The comments and method name are not precise,
    // TODO: given the single-threaded design.
    /// Wait until all tasks currently in the queue to be executed and return
    /// `(state_root, receipts_root, logs_bloom_hash)` of the given
    /// `epoch_hash`.
    ///
    /// It is the caller's responsibility to ensure that `epoch_hash` is indeed
    /// computed when all the tasks before are finished.
    // TODO Release Consensus inner lock if possible when the function is called
    pub fn wait_for_result(
        &self, epoch_hash: H256,
    ) -> Result<EpochExecutionCommitment, String> {
        // In consensus_graph_bench_mode execution is skipped.
        if self.consensus_graph_bench_mode {
            Ok(EpochExecutionCommitment {
                state_root_with_aux_info: StateRootWithAuxInfo::genesis(
                    &MERKLE_NULL_NODE,
                ),
                receipts_root: KECCAK_EMPTY_LIST_RLP,
                logs_bloom_hash: KECCAK_EMPTY_BLOOM,
            })
        } else {
            if self.handler.data_man.epoch_executed(&epoch_hash) {
                // The epoch already executed, so we do not need wait for the
                // queue to be empty
                return self
                    .handler
                    .get_execution_result(&epoch_hash).ok_or("Cannot get expected execution results from the data base. Probably the database is corrupted!".to_string());
            }
            let (sender, receiver) = channel();
            debug!("Wait for execution result of epoch {:?}", epoch_hash);
            self.sender
                .lock()
                .send(ExecutionTask::GetResult(GetExecutionResultTask {
                    epoch_hash,
                    sender,
                }))
                .expect("Cannot fail");
            let wait_res = {
                let _profile = cfx_internal_common::sync_profiler::scope(
                    cfx_internal_common::sync_profiler::Stage::ConsensusWaitResult,
                );
                receiver.recv()
            };
            wait_res.map_err(|e| e.to_string())?.ok_or(
                "Waiting for an execution result that is not enqueued!"
                    .to_string(),
            )
        }
    }

    fn get_optimistic_execution_task(
        &self, inner: &mut ConsensusGraphInner,
    ) -> Option<EpochExecutionTask> {
        if !inner.inner_conf.enable_optimistic_execution
            || !self.handler.tx_pool.ready_for_mining()
        {
            return None;
        }

        let epoch_arena_index = {
            let mut state_availability_boundary =
                inner.data_man.state_availability_boundary.write();
            let opt_height =
                state_availability_boundary.optimistic_executed_height?;
            if opt_height != state_availability_boundary.upper_bound + 1 {
                // The `opt_height` parent's state has not been executed.
                // This may happen when the pivot chain switches between
                // the checks of the execution queue and the opt task.
                return None;
            }
            let next_opt_height = opt_height + 1;
            if next_opt_height
                >= inner.pivot_index_to_height(inner.pivot_chain.len())
            {
                state_availability_boundary.optimistic_executed_height = None;
            } else {
                state_availability_boundary.optimistic_executed_height =
                    Some(next_opt_height);
            }
            inner.get_pivot_block_arena_index(opt_height)
        };

        // `on_local_pivot` is set to `true` because when we later skip its
        // execution on pivot chain, we will not notify tx pool, so we
        // will also notify in advance.
        let reward_execution_info =
            self.get_reward_execution_info(inner, epoch_arena_index);
        let execution_task = EpochExecutionTask::new(
            epoch_arena_index,
            inner,
            reward_execution_info,
            true,  /* on_local_pivot */
            false, /* force_compute */
        );
        Some(execution_task)
    }

    pub fn get_reward_execution_info_from_index(
        &self, inner: &mut ConsensusGraphInner,
        reward_index: Option<(usize, usize)>,
    ) -> Option<RewardExecutionInfo> {
        reward_index.map(
            |(pivot_arena_index, anticone_penalty_cutoff_epoch_arena_index)| {
                // We have to wait here because blame information will determine the reward of each block.
                // In order to compute the correct blame information locally, we have to wait for the execution to return.
                let height = inner.arena[pivot_arena_index].height;
                if !self.consensus_graph_bench_mode
                {
                    debug!(
                        "wait_and_compute_state_valid_locked, idx = {}, \
                         height = {}, era_genesis_height = {} era_stable_height = {}",
                        pivot_arena_index, height, inner.cur_era_genesis_height, inner.cur_era_stable_height
                    );
                    self.wait_and_compute_state_valid_and_blame_info_locked(
                        pivot_arena_index,
                        inner,
                    )
                        .unwrap();
                }

                let epoch_blocks =
                    inner.get_executable_epoch_blocks(pivot_arena_index);

                let mut epoch_block_no_reward =
                    Vec::with_capacity(epoch_blocks.len());
                let mut epoch_block_anticone_difficulties =
                    Vec::with_capacity(epoch_blocks.len());

                let epoch_difficulty =
                    inner.arena[pivot_arena_index].difficulty;
                let anticone_cutoff_epoch_anticone_set_ref_opt = inner
                    .anticone_cache
                    .get(anticone_penalty_cutoff_epoch_arena_index);
                let anticone_cutoff_epoch_anticone_set;
                if let Some(r) = anticone_cutoff_epoch_anticone_set_ref_opt {
                    anticone_cutoff_epoch_anticone_set = r.clone();
                } else {
                    anticone_cutoff_epoch_anticone_set = ConsensusNewBlockHandler::compute_anticone_hashset_bruteforce(inner, anticone_penalty_cutoff_epoch_arena_index);
                }
                let ordered_epoch_blocks = inner.get_ordered_executable_epoch_blocks(pivot_arena_index).clone();
                for index in ordered_epoch_blocks.iter() {
                    let block_consensus_node = &inner.arena[*index];

                    let mut no_reward =
                        block_consensus_node.data.partial_invalid;
                    if !self.consensus_graph_bench_mode && !no_reward {
                        if *index == pivot_arena_index {
                            no_reward = !inner.arena[pivot_arena_index]
                                .data
                                .state_valid.expect("computed in wait_and_compute_state_valid_locked");
                        } else {
                            no_reward = !inner
                                .compute_vote_valid_for_pivot_block(
                                    *index,
                                    pivot_arena_index,
                                );
                        }
                    }
                    // If a block is partial_invalid, it won't have reward and
                    // anticone_difficulty will not be used, so it's okay to set
                    // it to 0.
                    let mut anticone_difficulty: U512 = 0.into();
                    if !no_reward {
                        let block_consensus_node_anticone_opt =
                            inner.anticone_cache.get(*index);
                        let block_consensus_node_anticone = if let Some(r) = block_consensus_node_anticone_opt {
                            r.clone()
                        } else {
                            ConsensusNewBlockHandler::compute_anticone_hashset_bruteforce(inner, *index)
                        };

                        for idx in block_consensus_node_anticone {
                            if inner.is_same_era(idx, pivot_arena_index) && !anticone_cutoff_epoch_anticone_set.contains(&idx) {
                                anticone_difficulty +=
                                    U512::from(U256::from(inner.block_weight(
                                        idx
                                    )));
                            }
                        }

                        // TODO: check the clear definition of anticone penalty,
                        // normally and around the time of difficulty
                        // adjustment.
                        // LINT.IfChange(ANTICONE_PENALTY_1)
                        if anticone_difficulty / U512::from(epoch_difficulty)
                            >= U512::from(self.handler.machine.params().anticone_penalty_ratio)
                        {
                            no_reward = true;
                        }
                        // LINT.ThenChange(consensus/consensus_executor.
                        // rs#ANTICONE_PENALTY_2)
                    }
                    epoch_block_no_reward.push(no_reward);
                    epoch_block_anticone_difficulties.push(anticone_difficulty);
                }
                RewardExecutionInfo {
                    past_block_count: inner.arena[pivot_arena_index].past_num_blocks,
                    epoch_blocks,
                    epoch_block_no_reward,
                    epoch_block_anticone_difficulties,
                }
            },
        )
    }

    pub fn get_reward_execution_info(
        &self, inner: &mut ConsensusGraphInner, epoch_arena_index: usize,
    ) -> Option<RewardExecutionInfo> {
        self.get_reward_execution_info_from_index(
            inner,
            inner.get_pivot_reward_index(epoch_arena_index),
        )
    }

    /// Build reward metadata without blocking on `wait_for_result()` while
    /// holding `consensus.inner.write()`. Falls back to synchronous resolution
    /// when debug/expose modes require immediate `ConsensusGraphInner` updates
    /// or when a valid anchor is not reachable.
    pub fn get_reward_execution_info_deferred(
        &self, inner: &mut ConsensusGraphInner, epoch_arena_index: usize,
    ) -> Option<EpochRewardInfo> {
        let reward_index = inner.get_pivot_reward_index(epoch_arena_index)?;
        let (pivot_arena_index, anticone_penalty_cutoff_epoch_arena_index) =
            reward_index;

        if self.consensus_graph_bench_mode
            || inner.inner_conf.enable_state_expose
            || inner.inner_conf.debug_dump_dir_invalid_state_root.is_some()
            || inner.inner_conf.debug_invalid_state_root_epoch.is_some()
            || inner.arena[pivot_arena_index].data.state_valid.is_some()
        {
            return self
                .get_reward_execution_info_from_index(
                    inner,
                    Some(reward_index),
                )
                .map(EpochRewardInfo::Ready);
        }

        let (anchor_hash, anchor_state_valid, pending_state_valid_chain) = {
            let enqueued = self.enqueued_state_valid.lock();
            let mut chain = Vec::new();
            let mut cur = pivot_arena_index;
            let anchor = loop {
                let cur_hash = inner.arena[cur].hash;
                if enqueued.contains(&cur_hash) {
                    break Some((cur_hash, None));
                }
                if let Some(valid) = inner.arena[cur].data.state_valid {
                    let blame_info = inner.arena[cur].data.blame_info;
                    if valid || blame_info.is_some() {
                        break Some((cur_hash, Some((valid, blame_info))));
                    }
                }
                if inner.arena[cur].height == inner.cur_era_genesis_height {
                    break None;
                }
                let deferred_idx = match inner.get_deferred_state_arena_index(cur) {
                    Ok(idx) => idx,
                    Err(_) => break None,
                };
                let parent = inner.arena[cur].parent;
                if parent == super::NULL {
                    break None;
                }
                chain.push(PendingStateValidEntry {
                    block_hash: cur_hash,
                    parent_hash: inner.arena[parent].hash,
                    deferred_state_hash: inner.arena[deferred_idx].hash,
                });
                cur = parent;
            };
            drop(enqueued);
            match anchor {
                Some((anchor_hash, anchor_state_valid)) => {
                    chain.reverse();
                    (anchor_hash, anchor_state_valid, chain)
                }
                None => {
                    return self
                        .get_reward_execution_info_from_index(
                            inner,
                            Some(reward_index),
                        )
                        .map(EpochRewardInfo::Ready);
                }
            }
        };

        let epoch_blocks = inner.get_executable_epoch_blocks(pivot_arena_index);
        let ordered_epoch_blocks = inner
            .get_ordered_executable_epoch_blocks(pivot_arena_index)
            .clone();
        let epoch_difficulty = inner.arena[pivot_arena_index].difficulty;
        let anticone_cutoff_epoch_anticone_set =
            if let Some(r) = inner
                .anticone_cache
                .get(anticone_penalty_cutoff_epoch_arena_index)
            {
                r.clone()
            } else {
                ConsensusNewBlockHandler::compute_anticone_hashset_bruteforce(
                    inner,
                    anticone_penalty_cutoff_epoch_arena_index,
                )
            };

        let mut pending_hashes: HashSet<H256> = pending_state_valid_chain
            .iter()
            .map(|e| e.block_hash)
            .collect();
        pending_hashes.insert(anchor_hash);

        let enqueued_snapshot = self.enqueued_state_valid.lock();
        let is_covered = |h: &H256| {
            pending_hashes.contains(h) || enqueued_snapshot.contains(h)
        };

        let mut epoch_block_anticone_difficulties =
            Vec::with_capacity(epoch_blocks.len());
        let mut block_votes = Vec::with_capacity(epoch_blocks.len());
        let anticone_penalty_ratio =
            U512::from(self.handler.machine.params().anticone_penalty_ratio);

        for index in ordered_epoch_blocks.iter() {
            let partial_invalid = inner.arena[*index].data.partial_invalid;
            let mut anticone_difficulty: U512 = 0.into();
            let mut penalized = partial_invalid;
            if !partial_invalid {
                let block_consensus_node_anticone =
                    if let Some(r) = inner.anticone_cache.get(*index) {
                        r.clone()
                    } else {
                        ConsensusNewBlockHandler::compute_anticone_hashset_bruteforce(
                            inner, *index,
                        )
                    };
                for idx in block_consensus_node_anticone {
                    if inner.is_same_era(idx, pivot_arena_index)
                        && !anticone_cutoff_epoch_anticone_set.contains(&idx)
                    {
                        anticone_difficulty +=
                            U512::from(U256::from(inner.block_weight(idx)));
                    }
                }
                if anticone_difficulty / U512::from(epoch_difficulty)
                    >= anticone_penalty_ratio
                {
                    penalized = true;
                }
            }

            let vote = if penalized {
                anticone_difficulty = 0.into();
                DeferredBlockRewardVote::Decided { no_reward: true }
            } else if *index == pivot_arena_index {
                DeferredBlockRewardVote::Pivot {
                    pivot_hash: inner.arena[pivot_arena_index].hash,
                }
            } else {
                let lca = inner.lca(*index, pivot_arena_index);
                let lca_height = inner.arena[lca].height;
                let mut cur = *index;
                let blame = loop {
                    let header = self
                        .handler
                        .data_man
                        .block_header_by_hash(&inner.arena[cur].hash)
                        .unwrap();
                    let blame = header.blame();
                    if inner.arena[cur].height > lca_height + 1 + blame as u64 {
                        cur = inner.ancestor_at(
                            cur,
                            inner.arena[cur].height - blame as u64 - 1,
                        );
                    } else {
                        break blame;
                    }
                };
                match ConsensusGraphInner::blame_covered_start_height(
                    inner.arena[cur].height,
                    blame,
                ) {
                    None => DeferredBlockRewardVote::Decided { no_reward: true },
                    Some(start_height) => {
                        let mut cur_height = lca_height;
                        let mut p = lca;
                        let mut invalid_by_known = false;
                        let mut invalid_ancestor_hashes = Vec::new();
                        let mut uncovered = false;
                        while cur_height > start_height {
                            match inner.arena[p].data.state_valid {
                                Some(true) => {
                                    invalid_by_known = true;
                                    break;
                                }
                                Some(false) => {}
                                None => {
                                    let h = inner.arena[p].hash;
                                    if !is_covered(&h) {
                                        uncovered = true;
                                        break;
                                    }
                                    invalid_ancestor_hashes.push(h);
                                }
                            }
                            cur_height -= 1;
                            p = inner.arena[p].parent;
                        }
                        if uncovered {
                            drop(enqueued_snapshot);
                            return self
                                .get_reward_execution_info_from_index(
                                    inner,
                                    Some(reward_index),
                                )
                                .map(EpochRewardInfo::Ready);
                        }
                        if invalid_by_known {
                            DeferredBlockRewardVote::Decided { no_reward: true }
                        } else {
                            let valid_ancestor_hash =
                                match inner.arena[p].data.state_valid {
                                    Some(true) => None,
                                    Some(false) => {
                                        invalid_by_known = true;
                                        None
                                    }
                                    None => {
                                        let h = inner.arena[p].hash;
                                        if !is_covered(&h) {
                                            drop(enqueued_snapshot);
                                            return self
                                                .get_reward_execution_info_from_index(
                                                    inner,
                                                    Some(reward_index),
                                                )
                                                .map(EpochRewardInfo::Ready);
                                        }
                                        Some(h)
                                    }
                                };
                            if invalid_by_known {
                                DeferredBlockRewardVote::Decided {
                                    no_reward: true,
                                }
                            } else if valid_ancestor_hash.is_none()
                                && invalid_ancestor_hashes.is_empty()
                            {
                                DeferredBlockRewardVote::Decided {
                                    no_reward: false,
                                }
                            } else {
                                DeferredBlockRewardVote::NonPivot {
                                    valid_ancestor_hash,
                                    invalid_ancestor_hashes,
                                }
                            }
                        }
                    }
                }
            };
            epoch_block_anticone_difficulties.push(anticone_difficulty);
            block_votes.push(vote);
        }
        drop(enqueued_snapshot);

        // Record the newly enqueued chain entries only after all fallbacks
        // have passed so future tasks can anchor directly on them.
        if !pending_state_valid_chain.is_empty() {
            let mut enqueued = self.enqueued_state_valid.lock();
            for entry in &pending_state_valid_chain {
                enqueued.insert(entry.block_hash);
            }
        }

        Some(EpochRewardInfo::Deferred(DeferredRewardExecutionInfo {
            past_block_count: inner.arena[pivot_arena_index].past_num_blocks,
            epoch_blocks,
            epoch_block_anticone_difficulties,
            anchor_hash,
            anchor_state_valid,
            pending_state_valid_chain,
            block_votes,
        }))
    }

    pub fn pending_epoch_count(&self) -> usize {
        self.pending_execution_epochs.load(Relaxed)
    }

    /// Wait for the deferred state to be executed and compute `state_valid` and
    /// `blame_info` for `me`.
    fn wait_and_compute_state_valid_and_blame_info(
        &self, me: usize, inner_lock: &RwLock<ConsensusGraphInner>,
    ) -> Result<(), String> {
        // TODO:
        //  can we only wait for the deferred block?
        //  waiting for its parent seems redundant.
        // We go up from deferred state block of `me`
        // and find all states whose commitments are missing
        let waiting_blocks = inner_lock
            .read()
            .collect_defer_blocks_missing_execution_commitments(me)?;
        // Now we wait without holding the inner lock
        // Note that we must use hash instead of index because once we release
        // the lock, there might be a checkpoint coming in to break
        // index
        for state_block_hash in waiting_blocks {
            let commitment = self.wait_for_result(state_block_hash)?;
            self.handler.data_man.insert_epoch_execution_commitment(
                state_block_hash,
                commitment.state_root_with_aux_info,
                commitment.receipts_root,
                commitment.logs_bloom_hash,
            );
        }
        // Now we need to wait for the execution information of all missing
        // blocks to come back
        // TODO: can we merge the state valid computation into the consensus
        // executor?
        inner_lock
            .write()
            .compute_state_valid_and_blame_info(me, self)?;
        Ok(())
    }

    fn wait_and_compute_state_valid_and_blame_info_locked(
        &self, me: usize, inner: &mut ConsensusGraphInner,
    ) -> Result<(), String> {
        // TODO:
        //  can we only wait for the deferred block?
        //  waiting for its parent seems redundant.
        // We go up from deferred state block of `me`
        // and find all states whose commitments are missing
        let waiting_blocks =
            inner.collect_defer_blocks_missing_execution_commitments(me)?;
        trace!(
            "wait_and_compute_state_valid_locked: waiting_blocks={:?}",
            waiting_blocks
        );
        // for this rare case, we should make wait_for_result to pop up errors!
        for state_block_hash in waiting_blocks {
            self.wait_for_result(state_block_hash)?;
        }
        // Now we need to wait for the execution information of all missing
        // blocks to come back
        // TODO: can we merge the state valid computation into the consensus
        // executor?
        inner.compute_state_valid_and_blame_info(me, self)?;
        Ok(())
    }

    pub fn get_blame_and_deferred_state_for_generation(
        &self, parent_block_hash: &H256,
        inner_lock: &RwLock<ConsensusGraphInner>,
    ) -> Result<StateBlameInfo, String> {
        let (parent_arena_index, last_state_block) = {
            let inner = inner_lock.read();
            let parent_opt = inner.hash_to_arena_indices.get(parent_block_hash);
            if parent_opt.is_none() {
                return Err(format!(
                    "Too old parent for generation, parent_hash={:?}",
                    parent_block_hash
                ));
            }
            (
                *parent_opt.unwrap(),
                inner
                    .get_state_block_with_delay(
                        parent_block_hash,
                        DEFERRED_STATE_EPOCH_COUNT as usize - 1,
                    )?
                    .clone(),
            )
        };
        let last_result = self.wait_for_result(last_state_block)?;
        self.wait_and_compute_state_valid_and_blame_info(
            parent_arena_index,
            inner_lock,
        )?;
        {
            let inner = &mut *inner_lock.write();
            if inner.arena[parent_arena_index].hash == *parent_block_hash {
                Ok(inner.compute_blame_and_state_with_execution_result(
                    parent_arena_index,
                    last_result
                        .state_root_with_aux_info
                        .aux_info
                        .state_root_hash,
                    last_result.receipts_root,
                    last_result.logs_bloom_hash,
                )?)
            } else {
                Err("Too old parent/subtree to prepare for generation"
                    .to_owned())
            }
        }
    }

    /// Enqueue the epoch to be executed by the background execution thread
    /// The parameters are needed for the thread to execute this epoch without
    /// holding inner lock.
    pub fn enqueue_epoch(&self, mut task: EpochExecutionTask) -> bool {
        if !self.consensus_graph_bench_mode {
            task.counted_in_queue = true;
            self.pending_execution_epochs.fetch_add(1, Relaxed);
            if self
                .sender
                .lock()
                .send(ExecutionTask::ExecuteEpoch(task))
                .is_ok()
            {
                true
            } else {
                self.pending_execution_epochs.fetch_sub(1, Relaxed);
                false
            }
        } else {
            true
        }
    }

    /// Execute the epoch synchronously
    pub fn compute_epoch(
        &self, task: EpochExecutionTask,
        debug_record: Option<&mut ComputeEpochDebugRecord>,
        recover_mpt_during_construct_pivot_state: bool,
    ) {
        if self.consensus_graph_bench_mode {
            return;
        }
        self.handler.handle_epoch_execution(
            task,
            debug_record,
            recover_mpt_during_construct_pivot_state,
        )
    }

    pub fn epoch_executed_and_recovered(
        &self, epoch_hash: &H256, epoch_block_hashes: &Vec<H256>,
        on_local_pivot: bool,
        reward_execution_info: &Option<RewardExecutionInfo>, epoch_height: u64,
    ) -> bool {
        self.handler.epoch_executed_and_recovered(
            epoch_hash,
            epoch_block_hashes,
            on_local_pivot,
            reward_execution_info,
            epoch_height,
        )
    }

    pub fn call_virtual(
        &self, tx: &SignedTransaction, epoch_id: &H256, epoch_size: usize,
        request: EstimateRequest, evm_overrides: EvmOverrides,
    ) -> CoreResult<(ExecutionOutcome, EstimateExt)> {
        self.handler.call_virtual(
            tx,
            epoch_id,
            epoch_size,
            request,
            evm_overrides,
        )
    }

    pub fn collect_blocks_geth_trace(
        &self, epoch_id: H256, epoch_num: u64, blocks: &Vec<Arc<Block>>,
        opts: GethDebugTracingOptions, tx_hash: Option<H256>,
    ) -> CoreResult<Vec<GethTraceWithHash>> {
        self.handler.collect_blocks_geth_trace(
            epoch_id, epoch_num, blocks, opts, tx_hash,
        )
    }

    pub fn stop(&self) {
        // `stopped` is used to allow the execution thread to stopped even the
        // queue is not empty and `ExecutionTask::Stop` has not been
        // processed.
        self.stopped.store(true, Relaxed);

        // We still need this task because otherwise if the execution queue is
        // empty the execution thread will block on `recv` forever and
        // unable to check `stopped`
        self.sender
            .lock()
            .send(ExecutionTask::Stop)
            .expect("execution receiver exists");
        if let Some(thread) = self.thread.lock().take() {
            thread.join().ok();
        }
        while self
            .in_flight_lookahead
            .load(std::sync::atomic::Ordering::Acquire)
            > 0
        {
            std::thread::yield_now();
        }
    }

    /// Binary search to find the starting point so we can execute to the end of
    /// the chain.
    /// Return the first index that is not executed,
    /// or return `chain.len()` if they are all executed (impossible for now).
    ///
    /// NOTE: If a state for an block exists, all the blocks on its pivot chain
    /// must have been executed and state committed. The receipts for these
    /// past blocks may not exist because the receipts on forks will be
    /// garbage-collected, but when we need them, we will recompute these
    /// missing receipts in `process_rewards_and_fees`. This 'recompute' is safe
    /// because the parent state exists. Thus, it's okay that here we do not
    /// check existence of the receipts that will be needed for reward
    /// computation during epoch execution.
    fn find_start_chain_index(
        inner: &ConsensusGraphInner, chain: &Vec<usize>,
    ) -> usize {
        let mut base = 0;
        let mut size = chain.len();
        while size > 1 {
            let half = size / 2;
            let mid = base + half;
            let epoch_hash = inner.arena[chain[mid]].hash;
            base = if inner.data_man.epoch_executed(&epoch_hash) {
                mid
            } else {
                base
            };
            size -= half;
        }
        let epoch_hash = inner.arena[chain[base]].hash;
        if inner.data_man.epoch_executed(&epoch_hash) {
            base + 1
        } else {
            base
        }
    }

    // TODO:
    //  this method contains bugs but it's not a big problem since
    //  it's test-rpc only.
    /// This is a blocking call to force the execution engine to compute the
    /// state of a block immediately
    pub fn compute_state_for_block(
        &self, block_hash: &H256, inner: &mut ConsensusGraphInner,
    ) -> Result<(), String> {
        let _timer = MeterTimer::time_func(
            CONSENSIS_COMPUTE_STATE_FOR_BLOCK_TIMER.as_ref(),
        );
        // If we already computed the state of the block before, we should not
        // do it again
        debug!("compute_state_for_block {:?}", block_hash);
        {
            let maybe_state_index =
                self.handler.data_man.get_state_readonly_index(&block_hash);
            // The state is computed and is retrievable from storage.
            if let Some(maybe_cached_state_result) =
                maybe_state_index.map(|state_readonly_index| {
                    self.handler.data_man.storage_manager.get_state_no_commit(
                        state_readonly_index,
                        /* try_open = */ false,
                        None,
                    )
                })
            {
                if let Ok(Some(_)) = maybe_cached_state_result {
                    return Ok(());
                } else {
                    return Err("Internal storage error".to_owned());
                }
            }
        }
        let me_opt = inner.hash_to_arena_indices.get(block_hash);
        if me_opt == None {
            return Err("Block hash not found!".to_owned());
        }
        // FIXME: isolate this part as a method.
        let me: usize = *me_opt.unwrap();
        let block_height = inner.arena[me].height;
        let mut fork_height = block_height;
        let mut chain: Vec<usize> = Vec::new();
        let mut idx = me;
        // FIXME: this is wrong, however.
        while fork_height > 0
            && (fork_height >= inner.get_pivot_height()
                || inner.get_pivot_block_arena_index(fork_height) != idx)
        {
            chain.push(idx);
            fork_height -= 1;
            idx = inner.arena[idx].parent;
        }
        // FIXME: this is wrong, however.
        // Because we have genesis at height 0, this should always be true
        debug_assert!(inner.get_pivot_block_arena_index(fork_height) == idx);
        debug!("Forked at index {} height {}", idx, fork_height);
        chain.push(idx);
        chain.reverse();
        let start_chain_index =
            ConsensusExecutor::find_start_chain_index(inner, &chain);
        debug!("Start execution from index {}", start_chain_index);

        // We need the state of the fork point to start executing the fork
        if start_chain_index == 0 {
            let mut last_state_height =
                if inner.get_pivot_height() > DEFERRED_STATE_EPOCH_COUNT {
                    inner.get_pivot_height() - DEFERRED_STATE_EPOCH_COUNT
                } else {
                    0
                };

            last_state_height += 1;
            while last_state_height < fork_height {
                let epoch_arena_index =
                    inner.get_pivot_block_arena_index(last_state_height);
                let reward_execution_info =
                    self.get_reward_execution_info(inner, epoch_arena_index);
                self.enqueue_epoch(EpochExecutionTask::new(
                    epoch_arena_index,
                    inner,
                    reward_execution_info,
                    false, /* on_local_pivot */
                    false, /* force_recompute */
                ));
                last_state_height += 1;
            }
        }

        for fork_chain_index in start_chain_index..chain.len() {
            let epoch_arena_index = chain[fork_chain_index];
            let reward_index = inner.get_pivot_reward_index(epoch_arena_index);

            let reward_execution_info =
                self.get_reward_execution_info_from_index(inner, reward_index);
            self.enqueue_epoch(EpochExecutionTask::new(
                epoch_arena_index,
                inner,
                reward_execution_info,
                false, /* on_local_pivot */
                false, /* force_recompute */
            ));
        }

        let epoch_execution_result = self.wait_for_result(*block_hash)?;
        debug!(
            "Epoch {:?} has state_root={:?} receipts_root={:?} logs_bloom_hash={:?}",
            inner.arena[me].hash, epoch_execution_result.state_root_with_aux_info,
            epoch_execution_result.receipts_root, epoch_execution_result.logs_bloom_hash
        );

        Ok(())
    }
}

pub struct ConsensusExecutionHandler {
    tx_pool: SharedTransactionPool,
    data_man: Arc<BlockDataManager>,
    config: ConsensusExecutionConfiguration,
    verification_config: VerificationConfig,
    machine: Arc<Machine>,
    pos_verifier: Arc<PosVerifier>,
    execution_state_prefetcher: Option<ThreadPool>,
    txpool_notify_sender: Mutex<Option<Sender<Vec<primitives::Account>>>>,
    txpool_notify_thread: Mutex<Option<JoinHandle<()>>>,
    state_valid_cache: Mutex<HashMap<H256, (bool, Option<StateBlameInfo>)>>,
    pending_execution_epochs: Arc<AtomicUsize>,
}

impl Drop for ConsensusExecutionHandler {
    fn drop(&mut self) {
        self.txpool_notify_sender.lock().take();
        if let Some(handle) = self.txpool_notify_thread.lock().take() {
            let _ = handle.join();
        }
    }
}

impl ConsensusExecutionHandler {
    pub fn new(
        tx_pool: SharedTransactionPool, data_man: Arc<BlockDataManager>,
        config: ConsensusExecutionConfiguration,
        verification_config: VerificationConfig, machine: Arc<Machine>,
        pos_verifier: Arc<PosVerifier>,
        pending_execution_epochs: Arc<AtomicUsize>,
    ) -> Self {
        let (txpool_tx, txpool_rx) = channel::<Vec<primitives::Account>>();
        let txpool_clone = tx_pool.clone();
        let txpool_notify_thread = thread::Builder::new()
            .name("txpool_notify_worker".into())
            .spawn(move || {
                while let Ok(accounts) = txpool_rx.recv() {
                    txpool_clone.notify_modified_accounts(accounts);
                }
            })
            .expect("cannot spawn txpool notify worker thread");
        ConsensusExecutionHandler {
            tx_pool,
            data_man,
            config,
            verification_config,
            machine,
            pos_verifier,
            execution_state_prefetcher: if DEFAULT_EXECUTION_PREFETCH_THREADS
                > 0
            {
                Some(
                    ThreadPoolBuilder::new()
                        .num_threads(DEFAULT_EXECUTION_PREFETCH_THREADS)
                        .build()
                        .unwrap(),
                )
            } else {
                None
            },
            txpool_notify_sender: Mutex::new(Some(txpool_tx)),
            txpool_notify_thread: Mutex::new(Some(txpool_notify_thread)),
            state_valid_cache: Mutex::new(HashMap::new()),
            pending_execution_epochs,
        }
    }

    fn compute_blame_info_from_parent(
        parent_valid: bool, parent_blame_info: Option<StateBlameInfo>,
        state_root_hash: H256, receipts_root: H256, logs_bloom_hash: H256,
    ) -> StateBlameInfo {
        if parent_valid {
            StateBlameInfo {
                blame: 0,
                state_vec_root: state_root_hash,
                receipts_vec_root: receipts_root,
                logs_bloom_vec_root: logs_bloom_hash,
            }
        } else {
            let pb = parent_blame_info
                .expect("invalid parent must carry blame_info");
            StateBlameInfo {
                blame: pb.blame + 1,
                state_vec_root:
                    BlockHeaderBuilder::compute_blame_state_root_incremental(
                        state_root_hash,
                        pb.state_vec_root,
                    ),
                receipts_vec_root:
                    BlockHeaderBuilder::compute_blame_state_root_incremental(
                        receipts_root,
                        pb.receipts_vec_root,
                    ),
                logs_bloom_vec_root:
                    BlockHeaderBuilder::compute_blame_state_root_incremental(
                        logs_bloom_hash,
                        pb.logs_bloom_vec_root,
                    ),
            }
        }
    }

    fn resolve_deferred_reward_info(
        &self, deferred: DeferredRewardExecutionInfo,
    ) -> RewardExecutionInfo {
        let mut cache = self.state_valid_cache.lock();
        if let Some(anchor_val) = deferred.anchor_state_valid {
            cache.entry(deferred.anchor_hash).or_insert(anchor_val);
        }

        for entry in deferred.pending_state_valid_chain {
            if cache.contains_key(&entry.block_hash) {
                continue;
            }
            let exec_commitment = self
                .data_man
                .get_epoch_execution_commitment(&entry.deferred_state_hash)
                .expect("Commitment exist for deferred state block");
            let s0 = exec_commitment
                .state_root_with_aux_info
                .aux_info
                .state_root_hash;
            let r0 = exec_commitment.receipts_root;
            let b0 = exec_commitment.logs_bloom_hash;

            let &(parent_valid, parent_blame_info) = cache
                .get(&entry.parent_hash)
                .expect("parent state_valid cached");
            let state_blame_info = Self::compute_blame_info_from_parent(
                parent_valid,
                parent_blame_info,
                s0,
                r0,
                b0,
            );
            let block_header = self
                .data_man
                .block_header_by_hash(&entry.block_hash)
                .unwrap();
            let state_valid = block_header.blame() == state_blame_info.blame
                && *block_header.deferred_state_root()
                    == state_blame_info.state_vec_root
                && *block_header.deferred_receipts_root()
                    == state_blame_info.receipts_vec_root
                && *block_header.deferred_logs_bloom_hash()
                    == state_blame_info.logs_bloom_vec_root;
            cache.insert(
                entry.block_hash,
                (
                    state_valid,
                    if state_valid {
                        None
                    } else {
                        Some(state_blame_info)
                    },
                ),
            );
        }

        let mut epoch_block_anticone_difficulties =
            deferred.epoch_block_anticone_difficulties;
        let mut epoch_block_no_reward =
            Vec::with_capacity(deferred.block_votes.len());
        for (i, vote) in deferred.block_votes.into_iter().enumerate() {
            let no_reward = match vote {
                DeferredBlockRewardVote::Decided { no_reward } => no_reward,
                DeferredBlockRewardVote::Pivot { pivot_hash } => {
                    !cache.get(&pivot_hash).expect("pivot cached").0
                }
                DeferredBlockRewardVote::NonPivot {
                    valid_ancestor_hash,
                    invalid_ancestor_hashes,
                } => {
                    !(valid_ancestor_hash
                        .map_or(true, |h| cache.get(&h).expect("ancestor cached").0)
                        && invalid_ancestor_hashes
                            .iter()
                            .all(|h| !cache.get(h).expect("ancestor cached").0))
                }
            };
            if no_reward {
                epoch_block_anticone_difficulties[i] = U512::zero();
            }
            epoch_block_no_reward.push(no_reward);
        }

        RewardExecutionInfo {
            past_block_count: deferred.past_block_count,
            epoch_blocks: deferred.epoch_blocks,
            epoch_block_no_reward,
            epoch_block_anticone_difficulties,
        }
    }

    /// Always return `true` for now
    fn handle_execution_work(&self, task: ExecutionTask) -> bool {
        debug!("Receive execution task: {:?}", task);
        match task {
            ExecutionTask::ExecuteEpoch(task) => {
                self.handle_epoch_execution(task, None, false)
            }
            ExecutionTask::GetResult(task) => self.handle_get_result_task(task),
            ExecutionTask::Stop => return false,
        }
        true
    }

    fn handle_epoch_execution(
        &self, task: EpochExecutionTask,
        debug_record: Option<&mut ComputeEpochDebugRecord>,
        recover_mpt_during_construct_pivot_state: bool,
    ) {
        let _timer = MeterTimer::time_func(CONSENSIS_EXECUTION_TIMER.as_ref());
        let counted_in_queue = task.counted_in_queue;
        let resolved_reward_info = task.reward_info.map(|info| match info {
            EpochRewardInfo::Ready(r) => r,
            EpochRewardInfo::Deferred(d) => {
                self.resolve_deferred_reward_info(d)
            }
        });
        self.compute_epoch(
            &task.epoch_hash,
            &task.epoch_block_hashes,
            task.start_block_number,
            &resolved_reward_info,
            task.on_local_pivot,
            debug_record,
            task.force_recompute,
            recover_mpt_during_construct_pivot_state,
        );
        if counted_in_queue {
            self.pending_execution_epochs.fetch_sub(1, Relaxed);
        }
    }

    fn handle_get_result_task(&self, task: GetExecutionResultTask) {
        task.sender
            .send(self.get_execution_result(&task.epoch_hash))
            .expect("Consensus Worker fails");
    }

    /// Get `EpochExecutionCommitment` for an executed epoch.
    ///
    /// Return `None` if the commitment does not exist in memory or db.
    /// For archive node, this should only happen when `epoch_hash` is not
    /// executed.
    fn get_execution_result(
        &self, epoch_hash: &H256,
    ) -> Option<EpochExecutionCommitment> {
        self.data_man
            .get_epoch_execution_commitment_with_db(epoch_hash)
    }

    fn new_state(
        &self, pivot_block: &Block,
        recover_mpt_during_construct_pivot_state: bool,
    ) -> DbResult<State> {
        let state_root_with_aux_info = &self
            .data_man
            .get_epoch_execution_commitment(
                pivot_block.block_header.parent_hash(),
            )
            // Unwrapping is safe because the state exists.
            .unwrap()
            .state_root_with_aux_info;

        let state_index = StateIndex::new_for_next_epoch(
            pivot_block.block_header.parent_hash(),
            &state_root_with_aux_info,
            pivot_block.block_header.height() - 1,
            self.data_man.get_snapshot_epoch_count(),
        );

        let storage = self
            .data_man
            .storage_manager
            .get_state_for_next_epoch(
                state_index,
                recover_mpt_during_construct_pivot_state,
            )
            .expect("No db error")
            // Unwrapping is safe because the state exists.
            .expect("State exists");

        let state_db = StateDb::new(storage);
        State::new(state_db)
    }

    pub fn epoch_executed_and_recovered(
        &self, epoch_hash: &H256, epoch_block_hashes: &Vec<H256>,
        on_local_pivot: bool,
        reward_execution_info: &Option<RewardExecutionInfo>, epoch_height: u64,
    ) -> bool {
        // note: the lock on chain_id is never held so this should be OK.
        let evm_chain_id = self
            .machine
            .params()
            .chain_id
            .read()
            .get_chain_id(epoch_height)
            .in_evm_space();

        self.data_man.epoch_executed_and_recovered(
            &epoch_hash,
            &epoch_block_hashes,
            on_local_pivot,
            self.config.executive_trace,
            reward_execution_info,
            self.pos_verifier.as_ref(),
            evm_chain_id,
        )
    }

    /// Compute the epoch `epoch_hash`, and skip it if already computed.
    /// After the function is called, it's assured that the state, the receipt
    /// root, and the receipts of blocks executed by this epoch exist.
    ///
    /// TODO Not sure if this difference is important.
    /// One different between skipped execution in pivot chain is that the
    /// transactions packed in the skipped epoch will be checked if they can
    /// be recycled.
    pub fn compute_epoch(
        &self,
        epoch_hash: &H256,
        epoch_block_hashes: &Vec<H256>,
        start_block_number: u64,
        reward_execution_info: &Option<RewardExecutionInfo>,
        // TODO: this arg should be removed.
        on_local_pivot: bool,
        mut debug_record: Option<&mut ComputeEpochDebugRecord>,
        force_recompute: bool,
        recover_mpt_during_construct_pivot_state: bool,
    ) {
        // FIXME: Question: where to calculate if we should make a snapshot?
        // FIXME: Currently we make the snapshotting decision when committing
        // FIXME: a new state.

        // persist block number index
        // note: we need to persist before execution because in some cases,
        // execution is skipped. when `compute_epoch` is called, it is
        // guaranteed that `epoch_hash` is on the current pivot chain.
        let mut db_batch = EpochDbBatch::new();
        {
            let _profile = cfx_internal_common::sync_profiler::scope(
                cfx_internal_common::sync_profiler::Stage::ExecHashByBlockNumDb,
            );
            for (index, hash) in epoch_block_hashes.iter().enumerate() {
                let block_number =
                    compute_block_number(start_block_number, index as u64);
                self.data_man.insert_hash_by_block_number_batched(
                    block_number,
                    hash,
                    &mut db_batch,
                );
            }
        }
        let end_block_number =
            start_block_number + epoch_block_hashes.len() as u64 - 1;

        let pivot_block_header = self
            .data_man
            .block_header_by_hash(epoch_hash)
            .expect("must exists");

        if on_local_pivot {
            // A temporary safety guard before high nonce
            self.safety_guard(pivot_block_header.as_ref());
        }

        // Check if epoch is computed
        if !force_recompute
            && debug_record.is_none()
            && self.epoch_executed_and_recovered(
                &epoch_hash,
                &epoch_block_hashes,
                on_local_pivot,
                reward_execution_info,
                pivot_block_header.height(),
            )
        {
            self.data_man.flush_epoch_db_batch(db_batch);
            self.update_on_skipped_execution(
                epoch_hash,
                &pivot_block_header,
                on_local_pivot,
            );
            return;
        }

        // Get blocks in this epoch after skip checking
        let epoch_blocks = {
            let _profile = cfx_internal_common::sync_profiler::scope(
                cfx_internal_common::sync_profiler::Stage::ExecLoadBlocks,
            );
            self.data_man
                .blocks_by_hash_list(
                    epoch_block_hashes,
                    true, /* update_cache */
                )
                .expect("blocks exist")
        };
        let pivot_block = epoch_blocks.last().expect("Not empty");

        debug!(
            "Process tx epoch_id={}, block_count={}",
            epoch_hash,
            epoch_blocks.len(),
        );

        let mut state = {
            let _profile = cfx_internal_common::sync_profiler::scope(
                cfx_internal_common::sync_profiler::Stage::ExecNewState,
            );
            self.new_state(pivot_block, recover_mpt_during_construct_pivot_state)
                .expect("Cannot init state")
        };

        let epoch_receipts = self
            .process_epoch_transactions(
                &mut state,
                &epoch_blocks,
                start_block_number,
                on_local_pivot,
                /* virtual_call */ None,
                Some(&mut db_batch),
            )
            // TODO: maybe propagate the error all the way up so that the
            // program may restart by itself.
            .expect("Can not handle db error in consensus, crashing.");

        {
            let _profile = cfx_internal_common::sync_profiler::scope(
                cfx_internal_common::sync_profiler::Stage::ExecRewardsAndPos,
            );
            if let Some(reward_execution_info) = reward_execution_info {
                let spec = self
                    .machine
                    .spec(end_block_number, pivot_block.block_header.height());
                // Calculate the block reward for blocks inside the epoch
                // All transaction fees are shared among blocks inside one epoch
                self.process_rewards_and_fees(
                    &mut state,
                    &reward_execution_info,
                    epoch_hash,
                    on_local_pivot,
                    debug_record.as_deref_mut(),
                    spec,
                    &mut db_batch,
                );
            }

            self.process_pos_interest(
                &mut state,
                &pivot_block.block_header,
                end_block_number,
                &mut db_batch,
            )
            .expect("db error");
        }

        let commit_result = {
            let _profile = cfx_internal_common::sync_profiler::scope(
                cfx_internal_common::sync_profiler::Stage::ExecStateCommitTotal,
            );
            state
                .commit(*epoch_hash, debug_record.as_deref_mut())
                .expect(&concat!(file!(), ":", line!(), ":", column!()))
        };

        if on_local_pivot {
            let _profile = cfx_internal_common::sync_profiler::scope(
                cfx_internal_common::sync_profiler::Stage::ExecNotifyTxpool,
            );
            self.notify_txpool(&commit_result, epoch_hash);
        };

        {
            let _profile = cfx_internal_common::sync_profiler::scope(
                cfx_internal_common::sync_profiler::Stage::ExecCommitmentDb,
            );
            self.data_man.insert_epoch_execution_commitment_batched(
                pivot_block.hash(),
                commit_result.state_root.clone(),
                compute_receipts_root(&epoch_receipts),
                BlockHeaderBuilder::compute_block_logs_bloom_hash(
                    &epoch_receipts,
                ),
                &mut db_batch,
            );
            self.data_man.flush_epoch_db_batch(db_batch);
        }

        let epoch_execution_commitment = self
            .data_man
            .get_epoch_execution_commitment(&epoch_hash)
            .unwrap();
        debug!(
            "compute_epoch: on_local_pivot={}, epoch={:?} state_root={:?} receipt_root={:?}, logs_bloom_hash={:?}",
            on_local_pivot, epoch_hash, commit_result.state_root, epoch_execution_commitment.receipts_root, epoch_execution_commitment.logs_bloom_hash,
        );
        self.data_man
            .state_availability_boundary
            .write()
            .adjust_upper_bound(&pivot_block.block_header);

        if cfx_internal_common::sync_profiler::is_enabled() {
            static START: std::sync::OnceLock<std::time::Instant> =
                std::sync::OnceLock::new();
            static EPOCHS: std::sync::atomic::AtomicU64 =
                std::sync::atomic::AtomicU64::new(0);
            static BLOCKS: std::sync::atomic::AtomicU64 =
                std::sync::atomic::AtomicU64::new(0);
            static TXS: std::sync::atomic::AtomicU64 =
                std::sync::atomic::AtomicU64::new(0);

            let start = START.get_or_init(std::time::Instant::now);
            let e = EPOCHS.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
            let b = BLOCKS.fetch_add(
                epoch_blocks.len() as u64,
                std::sync::atomic::Ordering::Relaxed,
            ) + epoch_blocks.len() as u64;
            let tx_cnt: u64 =
                epoch_blocks.iter().map(|blk| blk.transactions.len() as u64).sum();
            let t = TXS.fetch_add(tx_cnt, std::sync::atomic::Ordering::Relaxed) + tx_cnt;
            let height = pivot_block.block_header.height();
            if height > 0 && height % 1000 == 0 {
                info!(
                    "sync_profile @ height {}:\n{}",
                    height,
                    cfx_internal_common::sync_profiler::format_report(
                        start.elapsed().as_nanos() as u64,
                        e,
                        b,
                        t,
                    )
                );
            }
        }
    }

    fn update_on_skipped_execution(
        &self, epoch_hash: &H256, pivot_block_header: &BlockHeader,
        on_local_pivot: bool,
    ) {
        if on_local_pivot && self.tx_pool.ready_for_mining() {
            // Unwrap is safe here because it's guaranteed by outer if.
            let state_root = &self
                .data_man
                .get_epoch_execution_commitment(epoch_hash)
                .unwrap()
                .state_root_with_aux_info;
            // When the state have expired, don't inform TransactionPool.
            // TransactionPool doesn't require a precise best_executed_state
            // when pivot chain oscillates.
            if self
                .data_man
                .state_availability_boundary
                .read()
                .check_availability(pivot_block_header.height(), epoch_hash)
            {
                self.tx_pool
                    .set_best_executed_state_by_epoch(
                        StateIndex::new_for_readonly(epoch_hash, &state_root),
                    )
                    // FIXME: propogate error.
                    .expect(&concat!(file!(), ":", line!(), ":", column!()));
            }
        }
        self.data_man
            .state_availability_boundary
            .write()
            .adjust_upper_bound(pivot_block_header);
        debug!("Skip execution in prefix {:?}", epoch_hash);
    }

    fn process_pos_interest(
        &self, state: &mut State, pivot_header: &BlockHeader,
        current_block_number: u64, db_batch: &mut EpochDbBatch,
    ) -> DbResult<()> {
        // TODO(peilun): Specify if we unlock before or after executing the
        // transactions.
        let maybe_parent_pos_ref = self
            .data_man
            .block_header_by_hash(&pivot_header.parent_hash()) // `None` only for genesis.
            .and_then(|parent| parent.pos_reference().clone());
        if self
            .pos_verifier
            .is_enabled_at_height(pivot_header.height())
            && maybe_parent_pos_ref.is_some()
            && *pivot_header.pos_reference() != maybe_parent_pos_ref
        {
            let current_pos_ref = pivot_header
                .pos_reference()
                .as_ref()
                .expect("checked before sync graph insertion");
            let parent_pos_ref = &maybe_parent_pos_ref.expect("checked");
            // The pos_reference is continuous, so after seeing a new
            // pos_reference, we only need to process the new
            // unlock_txs in it.
            for (unlock_node_id, votes) in self
                .pos_verifier
                .get_unlock_nodes(current_pos_ref, parent_pos_ref)
            {
                debug!("unlock node: {:?} {}", unlock_node_id, votes);
                update_pos_status(state, unlock_node_id, votes)?;
            }
            if let Some((pos_epoch, reward_event)) = self
                .pos_verifier
                .get_reward_distribution_event(current_pos_ref, parent_pos_ref)
                .as_ref()
                .and_then(|x| x.first())
            {
                debug!("distribute_pos_interest: {:?}", reward_event);
                let account_rewards: Vec<(H160, H256, U256)> =
                    distribute_pos_interest(
                        state,
                        reward_event.rewards(),
                        current_block_number,
                    )?;
                self.data_man.insert_pos_reward_batched(
                    *pos_epoch,
                    &PosRewardInfo::new(account_rewards, pivot_header.hash()),
                    db_batch,
                )
            }
        }
        Ok(())
    }

    fn notify_txpool(
        &self, commit_result: &StateCommitResult, epoch_hash: &H256,
    ) {
        // Skip per-epoch txpool state rebuilds and notifications during
        // catch-up; `ConsensusGraph::enter_normal_phase()` syncs txpool once
        // the node reaches the tip.
        if !self.tx_pool.ready_for_mining() {
            return;
        }

        debug!("Notify epoch[{}]", epoch_hash);
        if let Some(ref sender) = *self.txpool_notify_sender.lock() {
            let _ = sender.send(commit_result.accounts_for_txpool.clone());
        }

        self.tx_pool
            .set_best_executed_state_by_epoch(StateIndex::new_for_readonly(
                epoch_hash,
                &commit_result.state_root,
            ))
            .expect(&concat!(file!(), ":", line!(), ":", column!()));
    }

    fn compute_block_base_reward(
        &self, past_block_count: u64, pivot_height: u64,
    ) -> U512 {
        self.machine
            .params()
            .base_reward_in_ucfx(past_block_count, pivot_height)
    }

    /// `epoch_block_states` includes if a block is partial invalid and its
    /// anticone difficulty
    fn process_rewards_and_fees(
        &self, state: &mut State, reward_info: &RewardExecutionInfo,
        epoch_later: &H256, on_local_pivot: bool,
        mut debug_record: Option<&mut ComputeEpochDebugRecord>, spec: Spec,
        db_batch: &mut EpochDbBatch,
    ) {
        /// (Fee, SetOfPackingBlockHash)
        struct TxExecutionInfo(U256, BTreeSet<H256>);

        let epoch_blocks = &reward_info.epoch_blocks;
        let pivot_block = epoch_blocks.last().expect("Not empty");
        let reward_epoch_hash = pivot_block.hash();
        debug!("Process rewards and fees for {:?}", reward_epoch_hash);
        let epoch_difficulty = pivot_block.block_header.difficulty();

        let epoch_size = epoch_blocks.len();
        let mut epoch_block_total_rewards = Vec::with_capacity(epoch_size);
        // This is the total primary tokens issued in this epoch.
        let mut total_base_reward: U256 = 0.into();

        let base_reward_per_block = if spec.cip94 {
            U512::from(state.pow_base_reward())
        } else {
            self.compute_block_base_reward(
                reward_info.past_block_count,
                pivot_block.block_header.height(),
            )
        };
        debug!("base_reward: {}", base_reward_per_block);

        // Base reward and anticone penalties.
        for (enum_idx, block) in epoch_blocks.iter().enumerate() {
            let no_reward = reward_info.epoch_block_no_reward[enum_idx];

            if no_reward {
                epoch_block_total_rewards.push(U256::from(0));
                if debug_record.is_some() {
                    let debug_out = debug_record.as_mut().unwrap();
                    debug_out.no_reward_blocks.push(block.hash());
                }
            } else {
                let pow_quality =
                    VerificationConfig::get_or_compute_header_pow_quality(
                        &self.data_man.pow,
                        &block.block_header,
                    );
                let mut reward = if pow_quality >= *epoch_difficulty {
                    base_reward_per_block
                } else {
                    debug!(
                        "Block {} pow_quality {} is less than epoch_difficulty {}!",
                        block.hash(), pow_quality, epoch_difficulty
                    );
                    0.into()
                };

                if let Some(debug_out) = &mut debug_record {
                    debug_out.block_rewards.push(BlockHashAuthorValue(
                        block.hash(),
                        block.block_header.author().clone(),
                        U256::try_from(reward).unwrap(),
                    ));
                }

                if reward > 0.into() {
                    let anticone_difficulty =
                        reward_info.epoch_block_anticone_difficulties[enum_idx];
                    // LINT.IfChange(ANTICONE_PENALTY_2)
                    let anticone_penalty = reward * anticone_difficulty
                        / U512::from(epoch_difficulty)
                        * anticone_difficulty
                        / U512::from(epoch_difficulty)
                        / U512::from(
                            self.machine.params().anticone_penalty_ratio,
                        )
                        / U512::from(
                            self.machine.params().anticone_penalty_ratio,
                        );
                    // Lint.ThenChange(consensus/mod.rs#ANTICONE_PENALTY_1)

                    debug_assert!(reward > anticone_penalty);
                    reward -= anticone_penalty;

                    if debug_record.is_some() {
                        let debug_out = debug_record.as_mut().unwrap();
                        debug_out.anticone_penalties.push(
                            BlockHashAuthorValue(
                                block.hash(),
                                block.block_header.author().clone(),
                                U256::try_from(anticone_penalty).unwrap(),
                            ),
                        );
                        //
                        // debug_out.anticone_set_size.push(BlockHashValue(
                        //                            block.hash(),
                        //
                        // reward_info.epoch_block_anticone_set_sizes
                        //                                [enum_idx],
                        //                        ));
                    }
                }

                debug_assert!(reward <= U512::from(U256::max_value()));
                let reward = U256::try_from(reward).unwrap();
                epoch_block_total_rewards.push(reward);
                if !reward.is_zero() {
                    total_base_reward += reward;
                }
            }
        }

        // Tx fee for each block in this epoch
        let mut tx_fee = HashMap::new();

        // Compute tx_fee of each block based on gas_used and gas_price of every
        // tx
        let mut epoch_receipts = None;
        let mut secondary_reward = U256::zero();
        for (enum_idx, block) in epoch_blocks.iter().enumerate() {
            let block_hash = block.hash();
            // TODO: better redesign to avoid recomputation.
            // FIXME: check state availability boundary here. Actually, it seems
            // FIXME: we should never recompute states here.
            let block_receipts = match self
                .data_man
                .block_execution_result_by_hash_with_epoch(
                    &block_hash,
                    &reward_epoch_hash,
                    false, /* update_pivot_assumption */
                    true,  /* update_cache */
                ) {
                Some(block_exec_result) => block_exec_result.block_receipts,
                None => {
                    let ctx = self
                        .data_man
                        .get_epoch_execution_context(&reward_epoch_hash)
                        .expect("epoch_execution_context should exists here");

                    // We need to return receipts instead of getting it through
                    // function get_receipts, because it's
                    // possible that the computed receipts is deleted by garbage
                    // collection before we try get it
                    if epoch_receipts.is_none() {
                        epoch_receipts = Some(self.recompute_states(
                            &reward_epoch_hash,
                            &epoch_blocks,
                            ctx.start_block_number,
                        )
                            // TODO: maybe propagate the error all the way up so that the
                            // program may restart by itself.
                            .expect("Can not handle db error in consensus, crashing."));
                    }
                    epoch_receipts.as_ref().unwrap()[enum_idx].clone()
                }
            };

            secondary_reward += block_receipts.secondary_reward;
            debug_assert!(
                block_receipts.receipts.len() == block.transactions.len()
            );
            // TODO: fill base_price.
            for (tx, receipt) in block
                .transactions
                .iter()
                .zip(block_receipts.receipts.iter())
            {
                let fee =
                    receipt.gas_fee - receipt.burnt_gas_fee.unwrap_or_default();

                let info = tx_fee
                    .entry(tx.hash())
                    .or_insert(TxExecutionInfo(fee, BTreeSet::default()));
                // The same transaction is executed only once.
                debug_assert!(
                    fee.is_zero() || info.0.is_zero() || info.1.len() == 0
                );
                // `false` means the block is fully valid
                // Partial invalid blocks will not share the tx fee
                if reward_info.epoch_block_no_reward[enum_idx] == false {
                    info.1.insert(block_hash);
                }
                if !fee.is_zero() && info.0.is_zero() {
                    info.0 = fee;
                }
            }
        }

        let mut block_tx_fees = HashMap::new();
        // Note that some transaction fees may get lost due to solely packed by
        // a partially invalid block.
        let mut burnt_fee = U256::from(0);
        for TxExecutionInfo(fee, block_set) in tx_fee.values() {
            if block_set.is_empty() {
                burnt_fee += *fee;
                // tx_fee for the transactions executed in a partial invalid
                // blocks and not packed in other blocks will be lost
                continue;
            }
            let block_count = U256::from(block_set.len());
            let quotient: U256 = *fee / block_count;
            let mut remainder: U256 = *fee - (block_count * quotient);
            for block_hash in block_set {
                let reward =
                    block_tx_fees.entry(*block_hash).or_insert(U256::zero());
                *reward += quotient;
                if !remainder.is_zero() {
                    *reward += 1.into();
                    remainder -= 1.into();
                }
            }
            debug_assert!(remainder.is_zero());
        }

        let mut merged_rewards = BTreeMap::new();
        // Here is the exact secondary reward allocated in total
        let mut allocated_secondary_reward = U256::from(0);

        for (enum_idx, block) in epoch_blocks.iter().enumerate() {
            let base_reward = epoch_block_total_rewards[enum_idx];

            let block_hash = block.hash();
            // Add tx fee to reward.
            let tx_fee = if let Some(fee) = block_tx_fees.get(&block_hash) {
                if let Some(debug_out) = &mut debug_record {
                    debug_out.tx_fees.push(BlockHashAuthorValue(
                        block_hash,
                        block.block_header.author().clone(),
                        *fee,
                    ));
                }
                *fee
            } else {
                U256::from(0)
            };

            // Distribute the secondary reward according to primary reward.
            let total_reward = if base_reward > U256::from(0) {
                let block_secondary_reward =
                    base_reward * secondary_reward / total_base_reward;
                if let Some(debug_out) = &mut debug_record {
                    debug_out.secondary_rewards.push(BlockHashAuthorValue(
                        block_hash,
                        block.block_header.author().clone(),
                        block_secondary_reward,
                    ));
                }
                allocated_secondary_reward += block_secondary_reward;
                base_reward + tx_fee + block_secondary_reward
            } else {
                base_reward + tx_fee
            };

            *merged_rewards
                .entry(*block.block_header.author())
                .or_insert(U256::from(0)) += total_reward;

            if let Some(debug_out) = &mut debug_record {
                debug_out.block_final_rewards.push(BlockHashAuthorValue(
                    block_hash,
                    block.block_header.author().clone(),
                    total_reward,
                ));
            }
            if on_local_pivot {
                self.data_man.insert_block_reward_result_batched(
                    block_hash,
                    epoch_later,
                    BlockRewardResult {
                        total_reward,
                        tx_fee,
                        base_reward,
                    },
                    true,
                    db_batch,
                );
                self.data_man
                    .receipts_retain_epoch(&block_hash, &reward_epoch_hash);
            }
        }

        debug!("Give rewards merged_reward={:?}", merged_rewards);

        for (address, reward) in merged_rewards {
            if spec.is_valid_address(&address) {
                state
                    .add_balance(&address.with_native_space(), &reward)
                    .unwrap();
            }

            if let Some(debug_out) = &mut debug_record {
                debug_out
                    .merged_rewards_by_author
                    .push(AuthorValue(address, reward));
                debug_out.state_ops.push(StateOp::IncentiveLevelOp {
                    op_name: "add_balance".to_string(),
                    key: address.0.to_hex::<String>().as_bytes().to_vec(),
                    maybe_value: Some({
                        let h: H256 = BigEndianHash::from_uint(&reward);
                        h.0.to_hex::<String>().as_bytes().into()
                    }),
                });
            }
        }
        let new_mint = total_base_reward + allocated_secondary_reward;
        if new_mint >= burnt_fee {
            // The very likely case
            state.add_total_issued(new_mint - burnt_fee);
        } else {
            // The very unlikely case
            state.sub_total_issued(burnt_fee - new_mint);
        }
    }

    fn recompute_states(
        &self, pivot_hash: &H256, epoch_blocks: &Vec<Arc<Block>>,
        start_block_number: u64,
    ) -> DbResult<Vec<Arc<BlockReceipts>>> {
        debug!(
            "Recompute receipts epoch_id={}, block_count={}",
            pivot_hash,
            epoch_blocks.len(),
        );
        let pivot_block = epoch_blocks.last().expect("Not empty");
        let mut state = self.new_state(&pivot_block, false)?;
        self.process_epoch_transactions(
            &mut state,
            &epoch_blocks,
            start_block_number,
            false,
            /* virtual_call */ None,
            None,
        )
    }

    pub fn call_virtual(
        &self, tx: &SignedTransaction, epoch_id: &H256, epoch_size: usize,
        request: EstimateRequest, evm_overrides: EvmOverrides,
    ) -> CoreResult<(ExecutionOutcome, EstimateExt)> {
        let best_block_header = self.data_man.block_header_by_hash(epoch_id);
        if best_block_header.is_none() {
            bail!("invalid epoch id");
        }
        let best_block_header = best_block_header.unwrap();
        let block_height = best_block_header.height() + 1;

        let pos_id = best_block_header.pos_reference().as_ref();
        let pos_view_number =
            pos_id.and_then(|id| self.pos_verifier.get_pos_view(id));
        let pivot_decision_epoch = pos_id
            .and_then(|id| self.pos_verifier.get_pivot_decision(id))
            .and_then(|hash| self.data_man.block_header_by_hash(&hash))
            .map(|header| header.height());

        let start_block_number = match self.data_man.get_epoch_execution_context(epoch_id) {
            Some(v) => v.start_block_number + epoch_size as u64,
            None => bail!("cannot obtain the execution context. Database is potentially corrupted!"),
        };
        let spec = self.machine.spec(start_block_number, block_height);
        let transitions = &self.machine.params().transition_heights;

        invalid_params_check(
            "tx",
            self.verification_config.verify_transaction_common(
                tx,
                AllChainID::fake_for_virtual(tx.chain_id().unwrap_or(1)),
                block_height,
                transitions,
                VerifyTxMode::Local(VerifyTxLocalMode::Full, &spec),
            ),
        )?;

        let state_space = match tx.space() {
            Space::Native => None,
            Space::Ethereum => Some(Space::Ethereum),
        };
        let statedb = self.get_statedb_by_epoch_id_and_space(
            epoch_id,
            best_block_header.height(),
            state_space,
        )?;
        let mut state = if evm_overrides.has_state() {
            State::new_with_override(
                statedb,
                &evm_overrides.state.as_ref().unwrap(),
                tx.space(),
            )?
        } else {
            State::new(statedb)?
        };

        let time_stamp = best_block_header.timestamp();
        let miner = best_block_header.author().clone();

        let base_gas_price = best_block_header.base_price().unwrap_or_default();
        let burnt_gas_price =
            base_gas_price.map_all(|x| state.burnt_gas_price(x));

        let mut env = Env {
            chain_id: self.machine.params().chain_id_map(block_height),
            number: start_block_number,
            author: miner,
            timestamp: time_stamp,
            difficulty: Default::default(),
            accumulated_gas_used: U256::zero(),
            last_hash: epoch_id.clone(),
            gas_limit: tx.gas().clone(),
            epoch_height: block_height,
            pos_view: pos_view_number,
            finalized_epoch: pivot_decision_epoch,
            transaction_epoch_bound: self
                .verification_config
                .transaction_epoch_bound,
            base_gas_price,
            burnt_gas_price,
            transaction_hash: tx.hash(),
            ..Default::default()
        };
        if evm_overrides.has_block() {
            ExecutiveContext::apply_env_overrides(
                &mut env,
                evm_overrides.block.unwrap(),
                state.get_base_price_prop(),
            );
        }
        let spec = self.machine.spec(env.number, env.epoch_height);
        let mut ex = EstimationContext::new(
            &mut state,
            &env,
            self.machine.as_ref(),
            &spec,
        );

        let r = ex.transact_virtual(tx.clone(), request);
        trace!("Execution result {:?}", r);
        Ok(r?)
    }

    /// Execute transactions in the blocks to collect traces.
    pub fn collect_blocks_geth_trace(
        &self, epoch_id: H256, epoch_num: u64, blocks: &Vec<Arc<Block>>,
        opts: GethDebugTracingOptions, tx_hash: Option<H256>,
    ) -> CoreResult<Vec<GethTraceWithHash>> {
        let state_space = None;
        let mut state = self.get_state_by_epoch_id_and_space(
            &epoch_id,
            epoch_num,
            state_space,
        )?;

        let start_block_number = self
            .data_man
            .get_epoch_execution_context(&epoch_id)
            .map(|v| v.start_block_number)
            .expect("should exist");

        let mut answer = vec![];
        let virtual_call = VirtualCall::GethTrace(GethTask {
            tx_hash,
            opts,
            answer: &mut answer,
        });
        self.process_epoch_transactions(
            &mut state,
            blocks,
            start_block_number,
            false,
            Some(virtual_call),
            None,
        )?;

        Ok(answer)
    }

    fn get_state_by_epoch_id_and_space(
        &self, epoch_id: &H256, epoch_height: u64, state_space: Option<Space>,
    ) -> DbResult<State> {
        let state_db = self.get_statedb_by_epoch_id_and_space(
            epoch_id,
            epoch_height,
            state_space,
        )?;
        let state = State::new(state_db)?;

        Ok(state)
    }

    fn get_statedb_by_epoch_id_and_space(
        &self, epoch_id: &H256, epoch_height: u64, state_space: Option<Space>,
    ) -> DbResult<StateDb> {
        // Keep the lock until we get the desired State, otherwise the State may
        // expire.
        let state_availability_boundary =
            self.data_man.state_availability_boundary.read();

        if !state_availability_boundary.check_read_availability(
            epoch_height,
            epoch_id,
            state_space,
        ) {
            bail!("state is not ready");
        }

        let state_index = self
            .data_man
            .get_state_readonly_index(epoch_id)
            .expect("state index should exist");

        let state_db = StateDb::new(
            self.data_man
                .storage_manager
                .get_state_no_commit(
                    state_index,
                    /* try_open = */ true,
                    state_space,
                )?
                .ok_or("state deleted")?,
        );

        drop(state_availability_boundary);

        Ok(state_db)
    }
}

pub struct ConsensusExecutionConfiguration {
    pub executive_trace: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deferred_blame_info_matches_incremental_chain() {
        let s1 = H256::from_low_u64_be(11);
        let r1 = H256::from_low_u64_be(12);
        let b1 = H256::from_low_u64_be(13);

        // Parent is valid -> blame 0 with raw roots.
        let info0 = ConsensusExecutionHandler::compute_blame_info_from_parent(
            true, None, s1, r1, b1,
        );
        assert_eq!(info0.blame, 0);
        assert_eq!(info0.state_vec_root, s1);
        assert_eq!(info0.receipts_vec_root, r1);
        assert_eq!(info0.logs_bloom_vec_root, b1);

        // Suppose block 1 was invalid -> block 2 has blame 1.
        let s2 = H256::from_low_u64_be(21);
        let r2 = H256::from_low_u64_be(22);
        let b2 = H256::from_low_u64_be(23);
        let info1 = ConsensusExecutionHandler::compute_blame_info_from_parent(
            false,
            Some(info0),
            s2,
            r2,
            b2,
        );
        assert_eq!(info1.blame, 1);
        assert_eq!(
            info1.state_vec_root,
            BlockHeaderBuilder::compute_blame_state_root_incremental(s2, s1)
        );
        assert_eq!(
            info1.receipts_vec_root,
            BlockHeaderBuilder::compute_blame_state_root_incremental(r2, r1)
        );
        assert_eq!(
            info1.logs_bloom_vec_root,
            BlockHeaderBuilder::compute_blame_state_root_incremental(b2, b1)
        );

        // Suppose block 2 was also invalid -> block 3 has blame 2.
        let s3 = H256::from_low_u64_be(31);
        let r3 = H256::from_low_u64_be(32);
        let b3 = H256::from_low_u64_be(33);
        let info2 = ConsensusExecutionHandler::compute_blame_info_from_parent(
            false,
            Some(info1),
            s3,
            r3,
            b3,
        );
        assert_eq!(info2.blame, 2);
        assert_eq!(
            info2.state_vec_root,
            BlockHeaderBuilder::compute_blame_state_root_incremental(
                s3,
                info1.state_vec_root
            )
        );
        assert_eq!(
            info2.receipts_vec_root,
            BlockHeaderBuilder::compute_blame_state_root_incremental(
                r3,
                info1.receipts_vec_root
            )
        );
        assert_eq!(
            info2.logs_bloom_vec_root,
            BlockHeaderBuilder::compute_blame_state_root_incremental(
                b3,
                info1.logs_bloom_vec_root
            )
        );
    }
}
