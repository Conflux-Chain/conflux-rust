// Copyright 2020 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use crate::{
    block_data_manager::BlockDataManager,
    channel::{BlameVerification, Channel},
    consensus::consensus_inner::ConsensusGraphInner,
    Notifications,
};
use cfx_parameters::{consensus::*, light::BLAME_CHECK_OFFSET};
use primitives::BlockHeader;
use std::{collections::VecDeque, sync::Arc};

pub struct BlameVerifier {
    /// Channel used to send verified headers to the light sync layer.
    blame_sender: Arc<Channel<BlameVerification>>,

    /// Block data manager.
    data_man: Arc<BlockDataManager>,

    /// Last epoch received from ConsensusNewBlockHandler.
    last_epoch_received: u64,

    /// Next epoch we plan to process.
    next_epoch_to_process: u64,

    /// Multi-epoch ranges that a fork could still cut through, in order.
    witness_ranges: VecDeque<(u64, u64)>,
}

impl BlameVerifier {
    pub fn new(
        data_man: Arc<BlockDataManager>, notifications: Arc<Notifications>,
    ) -> Self {
        let blame_sender = notifications.blame_verification_results.clone();

        let stable_hash = data_man.get_cur_consensus_era_stable_hash();

        let stable_height = data_man
            .block_header_by_hash(&stable_hash)
            .expect("Current era stable header should exist")
            .height();

        let start_height = stable_height.saturating_sub(BLAME_CHECK_OFFSET);

        debug!("Starting Blame Verifier from height {}", start_height);

        let last_epoch_received = start_height;
        let next_epoch_to_process = stable_height
            .saturating_add(1)
            .saturating_sub(BLAME_CHECK_OFFSET);

        Self {
            blame_sender,
            data_man,
            last_epoch_received,
            next_epoch_to_process,
            witness_ranges: VecDeque::new(),
        }
    }

    fn first_trusted_header_starting_from(
        &self, inner: &ConsensusGraphInner, height: u64,
    ) -> Option<Arc<BlockHeader>> {
        if height < inner.get_cur_era_genesis_height() {
            return None;
        }
        let index = inner.find_first_trusted_starting_from(
            inner.height_to_pivot_index(height),
            Some(1000), /* blame_bound */
            10,         /* min_vote_count */
        )?;
        let hash = inner.arena[inner.pivot_chain[index]].hash;
        self.data_man.block_header_by_hash(&hash)
    }

    pub fn process(&mut self, inner: &ConsensusGraphInner, epoch: u64) {
        // Leave enough descendants to compute the blame ratio.
        let Some(epoch) = epoch.checked_sub(BLAME_CHECK_OFFSET) else {
            return;
        };

        if epoch <= self.last_epoch_received
            && epoch < self.next_epoch_to_process
        {
            // Re-select the whole range. A replacement witness might no
            // longer vouch for the prefix before the fork.
            let mut first = epoch;
            while let Some(&(start, end)) = self.witness_ranges.back() {
                if end < epoch {
                    break;
                }
                first = first.min(start);
                self.witness_ranges.pop_back();
            }
            self.next_epoch_to_process = first;
            self.blame_sender.send(BlameVerification::RevertFrom(
                first + DEFERRED_STATE_EPOCH_COUNT,
            ));
        }
        self.last_epoch_received = epoch;

        // Notifications restart at or above stable + 1, before the offset.
        let stable = inner
            .cur_era_stable_height
            .saturating_sub(BLAME_CHECK_OFFSET);
        while self
            .witness_ranges
            .front()
            .is_some_and(|&(_, end)| end <= stable)
        {
            self.witness_ranges.pop_front();
        }

        // The input is contiguous. A missing vote leaves the cursor in
        // place for the next invocation, and a witness skips its full range.
        while self.next_epoch_to_process <= epoch {
            let first = self.next_epoch_to_process + DEFERRED_STATE_EPOCH_COUNT;
            let Some(header) =
                self.first_trusted_header_starting_from(inner, first)
            else {
                break;
            };
            let w = header.height();
            let decision = if w == first && header.blame() == 0 {
                BlameVerification::Unblamed(first)
            } else {
                // Even a trusted header needs a proof for its own roots if
                // it commits to a vector. A replay may start at that header.
                BlameVerification::Witness { first, header }
            };
            self.blame_sender.send(decision);

            let end = w - DEFERRED_STATE_EPOCH_COUNT;
            if end > self.next_epoch_to_process {
                self.witness_ranges
                    .push_back((self.next_epoch_to_process, end));
            }
            self.next_epoch_to_process = end + 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        block_data_manager::DbType, pow::pow_quality_to_hash,
        sync::utils::initialize_synchronization_graph,
    };
    use primitives::BlockHeaderBuilder;

    const START: u64 = DEFERRED_STATE_EPOCH_COUNT;

    fn setup(
        db: &tempfile::TempDir,
    ) -> (
        crate::SharedConsensusGraph,
        BlameVerifier,
        crate::channel::Receiver<BlameVerification>,
    ) {
        let (_sync, consensus, data, _) = initialize_synchronization_graph(
            db.path().to_str().unwrap(),
            1,
            1,
            1,
            1,
            50_000,
            DbType::Rocksdb,
        );
        let notifications = Notifications::init();
        let decisions = notifications.blame_verification_results.subscribe();
        (
            consensus,
            BlameVerifier::new(data, notifications),
            decisions,
        )
    }

    fn extend(
        consensus: &crate::SharedConsensusGraph, first: u64, tip: u64,
        witness: u64,
    ) {
        let data = consensus.data_manager();
        let mut parent = consensus.inner.read().epoch_hash(first - 1).unwrap();
        let difficulty =
            *data.block_header_by_hash(&parent).unwrap().difficulty();
        for height in first..=tip {
            let blame = if height == START {
                1
            } else if height <= witness {
                height.saturating_sub(START) as u32
            } else {
                0
            };
            let mut header = BlockHeaderBuilder::new()
                .with_parent_hash(parent)
                .with_height(height)
                .with_nonce((height + witness).into())
                .with_difficulty(difficulty)
                .with_gas_limit(GENESIS_GAS_LIMIT.into())
                .with_blame(blame)
                .build();
            header.pow_hash =
                Some(pow_quality_to_hash(&difficulty, &header.nonce()));
            parent = header.compute_hash();
            data.insert_block_header(parent, Arc::new(header), false);
            consensus.on_new_block(&parent);
        }
    }

    #[test]
    fn own_blaming_witness_still_requires_a_proof() {
        let db = tempfile::tempdir().unwrap();
        let (consensus, mut verifier, mut decisions) = setup(&db);
        extend(&consensus, 1, BLAME_CHECK_OFFSET, START);
        verifier.process(&consensus.inner.read(), BLAME_CHECK_OFFSET);
        let BlameVerification::Witness { first, header } =
            decisions.try_recv().unwrap()
        else {
            panic!("expected witness request")
        };
        assert_eq!((first, header.height()), (START, START));
    }

    #[test]
    fn reorg_rechecks_the_prefix_of_a_replaced_witness() {
        let db = tempfile::tempdir().unwrap();
        let (consensus, mut verifier, mut decisions) = setup(&db);
        let fork = BLAME_CHECK_OFFSET + 2;
        // The cursor must stay on the first epoch until there are enough votes.
        extend(&consensus, 1, fork, fork);
        for epoch in BLAME_CHECK_OFFSET..=fork {
            verifier.process(&consensus.inner.read(), epoch);
        }
        assert!(decisions.try_recv().is_err());
        extend(&consensus, fork + 1, fork + 14, fork);
        {
            let inner = consensus.inner.read();
            for epoch in fork + 1..=fork + 14 {
                verifier.process(&inner, epoch);
            }
        }
        let BlameVerification::Witness { first, header: old } =
            decisions.try_recv().unwrap()
        else {
            panic!("expected witness request")
        };
        assert_eq!((first, old.height()), (START, fork));
        assert!(decisions.try_recv().is_err());

        extend(&consensus, fork, fork + 17, fork + 1);
        let inner = consensus.inner.read();
        assert_ne!(inner.epoch_hash(fork), Some(old.hash()));
        verifier.process(&inner, fork);
        assert!(
            matches!(decisions.try_recv(), Ok(BlameVerification::RevertFrom(h)) if h == START)
        );
        let BlameVerification::Witness { first, header } =
            decisions.try_recv().unwrap()
        else {
            panic!("expected witness request")
        };
        assert_eq!((first, header.height()), (START, fork + 1));
        assert_eq!(Some(header.hash()), inner.epoch_hash(fork + 1));
    }
}
