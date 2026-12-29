// Copyright 2021 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use crate::{pos::consensus::ConsensusDB, ConsensusGraph};
use anyhow::{ensure, Context, Result};
use async_trait::async_trait;
use cfx_executor::internal_contract::make_staking_events;
use cfx_types::H256;
use futures::channel::oneshot;
use parking_lot::RwLock;
use pow_types::{PowInterface, StakingEvent};
use std::{
    sync::{atomic::Ordering, Arc, Weak},
    time::{Duration, Instant},
};
use tokio::runtime::Handle;

// TODO(lpl): Decide the value.
pub const POS_TERM_EPOCHS: u64 = 60;

/// Interval of progress logs while PoS waits for PoW to catch up.
const WAIT_POW_PROGRESS_LOG_INTERVAL: Duration = Duration::from_secs(30);

pub struct PowHandler {
    executor: Handle,
    pow_consensus: RwLock<Option<Weak<ConsensusGraph>>>,
    pos_consensus_db: Arc<ConsensusDB>,
}

impl PowHandler {
    pub fn new(executor: Handle, pos_consensus_db: Arc<ConsensusDB>) -> Self {
        Self {
            executor,
            pow_consensus: RwLock::new(None),
            pos_consensus_db,
        }
    }

    pub fn initialize(&self, pow_consensus: Arc<ConsensusGraph>) {
        *self.pow_consensus.write() = Some(Arc::downgrade(&pow_consensus));
    }

    pub fn stop(&self) {
        let pow_consensus = &mut *self.pow_consensus.write();
        if pow_consensus.is_some() {
            debug!(
                "Consensus ref count:{}",
                Weak::strong_count(pow_consensus.as_ref().unwrap())
            );
            *pow_consensus = None;
        }
    }

    fn next_pivot_decision_impl(
        pow_consensus: Arc<ConsensusGraph>, parent_decision: &H256,
    ) -> Option<(u64, H256)> {
        let inner = pow_consensus.inner.read();
        let confirmed_height =
            pow_consensus.confirmation_meter.get_confirmed_epoch_num();
        inner.get_next_pivot_decision(parent_decision, confirmed_height)
    }

    fn validate_proposal_pivot_decision_impl(
        pow_consensus: Arc<ConsensusGraph>, parent_decision: &H256,
        me_decision: &H256,
    ) -> bool {
        pow_consensus
            .inner
            .read()
            .validate_pivot_decision(parent_decision, me_decision)
    }

    /// Walk the decision's own chain, including when it is off the local
    /// pivot chain. Release the graph lock before any database reads.
    fn decision_epochs(
        pow: &ConsensusGraph, (parent_height, parent): (u64, H256),
        (mut height, mut pivot): (u64, H256),
    ) -> Result<Vec<(u64, H256)>> {
        ensure!(height >= parent_height, "only forward querying allowed");
        let mut epochs = Vec::new();
        {
            let inner = pow.inner.read();
            if let Some(mut node) = inner.block_node(&pivot) {
                while height > parent_height {
                    let Some(prev) = inner.arena.get(node.parent) else {
                        break;
                    };
                    ensure!(
                        node.height == height,
                        "unexpected height for pivot {:?}",
                        node.hash
                    );
                    epochs.push((height, node.hash));
                    node = prev;
                    height -= 1;
                }
                pivot = node.hash;
            }
        }
        // A decision interval can cross the checkpoint.
        while height > parent_height {
            let header = pow
                .data_man
                .block_header_by_hash(&pivot)
                .with_context(|| format!("missing pivot header {pivot:?}"))?;
            ensure!(
                header.height() == height,
                "unexpected pivot height for {pivot:?}"
            );
            epochs.push((height, pivot));
            pivot = *header.parent_hash();
            height -= 1;
        }
        ensure!(
            pivot == parent,
            "pivot chain does not extend parent decision"
        );
        epochs.reverse();
        Ok(epochs)
    }

    fn staking_events_from_receipts(
        pow: &ConsensusGraph, height: u64, pivot: H256,
    ) -> Result<Vec<StakingEvent>> {
        // The persisted set is keyed by height. Its last block must be the
        // requested pivot before we can use it for a historical epoch.
        let data = &pow.data_man;
        let blocks = pow.inner.read().epoch_block_hashes_by_pivot(&pivot);
        let blocks = blocks
            .or_else(|| data.executed_epoch_set_hashes_from_db(height))
            .with_context(|| format!("missing epoch {height}"))?;
        ensure!(
            blocks.last() == Some(&pivot),
            "epoch set does not match pivot {pivot:?}"
        );

        let mut events = Vec::new();
        for block in blocks {
            let result = data
                .block_execution_result_by_hash_with_epoch(
                    &block, &pivot, false, /* update_pivot_assumption */
                    false, /* update_cache */
                )
                .with_context(|| {
                    format!("no receipts for {block:?} under {pivot:?}")
                })?;
            for receipt in &result.block_receipts.receipts {
                events.extend(make_staking_events(receipt.logs()));
            }
        }
        Ok(events)
    }
}

// TODO(lpl): We should let the caller to decide if `pow_consensus` should be
// `None`?
#[async_trait]
impl PowInterface for PowHandler {
    async fn next_pivot_decision(
        &self, parent_decision: H256,
    ) -> Option<(u64, H256)> {
        let pow_consensus =
            self.pow_consensus.read().clone().and_then(|c| c.upgrade());
        if pow_consensus.is_none() {
            return None;
        }
        let (callback, cb_receiver) = oneshot::channel();
        let pow_consensus = pow_consensus.unwrap();
        self.executor.spawn(async move {
            let r =
                Self::next_pivot_decision_impl(pow_consensus, &parent_decision);
            if let Err(e) = callback.send(r) {
                debug!("send next_pivot_decision err={:?}", e);
            }
        });
        cb_receiver.await.ok().flatten()
    }

    fn validate_proposal_pivot_decision(
        &self, parent_decision: H256, me_decision: H256,
    ) -> bool {
        let pow_consensus =
            self.pow_consensus.read().clone().and_then(|c| c.upgrade());
        if pow_consensus.is_none() {
            return true;
        }
        let pow_consensus = pow_consensus.unwrap();
        debug!("before spawn pivot_decision");
        let r = Self::validate_proposal_pivot_decision_impl(
            pow_consensus,
            &parent_decision,
            &me_decision,
        );
        debug!("after spawn pivot_decision");
        r
    }

    /// Proposers and voters need the complete staking history of the
    /// decision, independent of the local PoW fork choice.
    fn get_staking_events(
        &self, parent_height: u64, me_height: u64, parent_decision: H256,
        me_decision: H256,
    ) -> Result<Vec<StakingEvent>> {
        let pow = self
            .pow_consensus
            .read()
            .as_ref()
            .and_then(Weak::upgrade)
            .context("PoW consensus not initialized")?;
        // Skip events through the first decision as required at genesis.
        if parent_decision == pow.data_man.true_genesis.hash() {
            return Ok(vec![]);
        }
        // PoS genesis records height zero even when its configured pivot
        // is a later PoW block.
        let parent_height = if parent_height == 0 {
            pow.data_man
                .block_height_by_hash(&parent_decision)
                .context("missing PoS genesis pivot header")?
        } else {
            parent_height
        };
        let epochs = Self::decision_epochs(
            &pow,
            (parent_height, parent_decision),
            (me_height, me_decision),
        )?;
        self.pos_consensus_db.staking_events_for_chain(
            &epochs,
            |height, pivot| {
                Self::staking_events_from_receipts(&pow, height, pivot)
            },
        )
    }

    async fn wait_for_initialization(&self, last_decision: H256) {
        debug!("wait_for_initialization: {:?}", last_decision);
        while self.pow_consensus.read().is_none() {
            tokio::time::sleep(Duration::from_millis(200)).await
        }
        // TODO(lpl): Wait for last_decision is stable?
        let wait_start = Instant::now();
        let mut last_progress_log = wait_start;
        loop {
            // Check epoch hash set to see if last_decision is processed and is
            // on the pivot chain. Note that for full nodes, there
            // is no other persisted data to check for old blocks.
            {
                let pow_consensus = self
                    .pow_consensus
                    .read()
                    .as_ref()
                    .unwrap()
                    .upgrade()
                    .unwrap();
                if pow_consensus
                    .inner
                    .read()
                    .pivot_block_processed(&last_decision)
                {
                    let waited = wait_start.elapsed();
                    if waited >= WAIT_POW_PROGRESS_LOG_INTERVAL {
                        info!(
                            "PoS catch-up: PoW has processed pivot decision {:?}, \
                             PoS waited {:?}",
                            last_decision, waited
                        );
                    }
                    return;
                }
                // PoS catch-up is blocked here until PoW syncs to this
                // pivot decision, so log it to explain why both look idle.
                if last_progress_log.elapsed() >= WAIT_POW_PROGRESS_LOG_INTERVAL
                {
                    last_progress_log = Instant::now();
                    info!(
                        "PoS catch-up: waiting for PoW to process pivot decision \
                         {:?} (height {}), PoW best epoch {}, waited {:?}",
                        last_decision,
                        pow_consensus
                            .data_man
                            .block_height_by_hash(&last_decision)
                            .map_or("unknown".to_string(), |h| h.to_string()),
                        pow_consensus.best_epoch_number(),
                        wait_start.elapsed(),
                    );
                }
            }
            tokio::time::sleep(Duration::from_millis(200)).await
        }
    }

    fn is_normal_phase(&self) -> bool {
        self.pow_consensus
            .read()
            .as_ref()
            .and_then(|p| {
                p.upgrade().map(|consensus| {
                    consensus.ready_for_mining.load(Ordering::SeqCst)
                })
            })
            .unwrap_or(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        block_data_manager::DbType,
        sync::utils::{
            create_simple_block_impl as make_block,
            initialize_synchronization_graph as init_graph,
        },
    };
    use cfx_parameters::internal_contract_addresses::POS_REGISTER_CONTRACT_ADDRESS;
    use keccak_hash::keccak;
    use primitives::{BlockReceipts, LogEntry, Receipt};
    use solidity_abi::ABIEncodable;
    use tempfile::TempDir;

    fn receipts(votes: u64) -> Arc<BlockReceipts> {
        let log = LogEntry {
            address: POS_REGISTER_CONTRACT_ADDRESS,
            topics: vec![
                keccak(b"IncreaseStake(bytes32,uint64)"),
                H256::zero(),
            ],
            data: votes.abi_encode(),
            ..Default::default()
        };
        Arc::new(BlockReceipts {
            receipts: vec![Receipt {
                logs: vec![log],
                ..Default::default()
            }],
            block_number: 0,
            secondary_reward: Default::default(),
            tx_execution_error_messages: vec![],
        })
    }

    fn stake(votes: u64) -> StakingEvent {
        StakingEvent::IncreaseStake(H256::zero(), votes)
    }

    fn graph(dir: &TempDir) -> Arc<ConsensusGraph> {
        let path = dir.path().to_str().unwrap();
        let (_, pow, _, _) =
            init_graph(path, 1, 1, 1, 1, 50000, DbType::Rocksdb);
        pow
    }

    #[tokio::test]
    async fn staking_events_follow_the_decision() -> Result<()> {
        let dir = TempDir::new()?;
        let pow = graph(&dir);
        let data = &pow.data_man;
        let db = Arc::new(ConsensusDB::new(dir.path()));
        let handler = PowHandler::new(Handle::current(), db.clone());
        handler.initialize(pow.clone());
        let add = |parent, height, nonce: u64| {
            let (hash, block) = make_block(
                parent,
                vec![],
                height,
                nonce.into(),
                10.into(),
                1,
                false,
            );
            data.insert_block(Arc::new(block), false);
            pow.on_new_block(&hash);
            hash
        };
        let genesis = data.true_genesis.hash();
        let parent = add(genesis, 1, 1);
        let a = add(parent, 2, 2);
        let b = add(parent, 2, 3);
        let local = pow.inner.read().epoch_hash(2).unwrap();
        let other = if local == a { b } else { a };
        let read =
            |height, hash| handler.get_staking_events(1, height, parent, hash);

        db.put_staking_events(1, parent, vec![stake(1)])?;
        db.put_staking_events(2, local, vec![stake(2)])?;
        assert_eq!(read(2, local)?, vec![stake(2)]);
        assert_eq!(
            handler.get_staking_events(0, 2, parent, local)?,
            read(2, local)?
        );
        assert!(read(2, other).is_err());
        data.insert_block_execution_result(other, other, receipts(3), false);
        assert_eq!(read(2, other)?, vec![stake(3)]);

        // A mismatched middle row and a gap must not hide the later cache hit.
        let gap = add(other, 3, 4);
        let tip = add(gap, 4, 5);
        db.put_staking_events(4, tip, vec![stake(5)])?;
        assert!(read(4, tip).is_err());
        data.insert_block_execution_result(gap, gap, receipts(4), false);
        assert_eq!(read(4, tip)?, vec![stake(3), stake(4), stake(5)]);
        db.put_staking_events(3, gap, vec![])?;
        assert_eq!(read(4, tip)?, vec![stake(3), stake(5)]);
        assert!(handler.get_staking_events(2, 4, local, tip).is_err());
        assert!(read(5, tip).is_err());
        assert!(read(0, genesis).is_err());
        assert!(read(1, parent)?.is_empty());
        assert!(handler.get_staking_events(0, 4, genesis, tip)?.is_empty());
        Ok(())
    }

    #[test]
    fn historical_receipts_must_match_the_pivot() -> Result<()> {
        let dir = TempDir::new()?;
        let pow = graph(&dir);
        let data = &pow.data_man;
        let shared = H256::repeat_byte(1);
        let pivot = H256::repeat_byte(2);
        let read = || PowHandler::staking_events_from_receipts(&pow, 2, pivot);

        data.insert_executed_epoch_set_hashes_to_db(2, &vec![shared, pivot]);
        data.insert_block_execution_result(shared, shared, receipts(1), true);
        data.insert_block_execution_result(pivot, pivot, receipts(3), false);
        assert!(read().is_err());
        data.insert_block_execution_result(shared, pivot, receipts(2), false);
        data.insert_block_execution_result(shared, shared, receipts(1), true);
        assert_eq!(read()?, vec![stake(2), stake(3)]);
        let stored = data
            .block_execution_result_by_hash_from_db(&shared)
            .unwrap();
        assert_eq!(stored.0, shared);
        data.insert_executed_epoch_set_hashes_to_db(2, &vec![shared]);
        assert!(read().is_err());
        Ok(())
    }
}
