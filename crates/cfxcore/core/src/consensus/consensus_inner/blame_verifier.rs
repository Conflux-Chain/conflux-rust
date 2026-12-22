// Copyright 2020 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use crate::{
    block_data_manager::BlockDataManager,
    channel::{BlameVerification, BlameVerificationChannel},
    consensus::consensus_inner::ConsensusGraphInner,
    Notifications,
};
use cfx_parameters::{consensus::*, light::BLAME_CHECK_OFFSET};
use primitives::BlockHeader;
use std::{collections::VecDeque, sync::Arc};

pub struct BlameVerifier {
    /// Channel used to send verified headers to the light sync layer.
    blame_sender: Arc<BlameVerificationChannel>,

    /// Block data manager.
    data_man: Arc<BlockDataManager>,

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

        let next_epoch_to_process = stable_height
            .saturating_add(1)
            .saturating_sub(BLAME_CHECK_OFFSET);

        Self {
            blame_sender,
            data_man,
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

    /// Revoke decisions before the new pivot is visible, even when it is
    /// too short to select any replacements.
    pub fn revert_from(&mut self, fork_at: u64) {
        let epoch = fork_at.saturating_sub(BLAME_CHECK_OFFSET);
        if epoch >= self.next_epoch_to_process {
            return;
        }

        // A different witness might not cover the prefix of a split range.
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

    /// Process all epochs eligible for verification on this pivot.
    pub fn advance(&mut self, inner: &ConsensusGraphInner) {
        let Some(last) =
            inner.best_epoch_number().checked_sub(BLAME_CHECK_OFFSET)
        else {
            return;
        };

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

        // The tip may have advanced within a previously selected range.
        // Only the eligible prefix of a witness can become visible.
        let mut covered = (self.next_epoch_to_process > last).then_some(last);
        while self.next_epoch_to_process <= last {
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
            // Each decision already publishes its first height. Preserve
            // any further progress if the next epoch has to wait for votes.
            let through = end.min(last);
            covered = (through > self.next_epoch_to_process).then_some(through);
            if end > self.next_epoch_to_process {
                self.witness_ranges
                    .push_back((self.next_epoch_to_process, end));
            }
            self.next_epoch_to_process = end + 1;
        }

        if let Some(epoch) = covered {
            self.blame_sender.send(BlameVerification::CoveredThrough(
                epoch + DEFERRED_STATE_EPOCH_COUNT,
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        pow::pow_quality_to_hash, sync::utils::initialize_light_graph,
    };
    use primitives::BlockHeaderBuilder;
    use std::sync::mpsc::Receiver;

    const START: u64 = DEFERRED_STATE_EPOCH_COUNT;

    fn setup(
        db: &tempfile::TempDir,
    ) -> (crate::SharedConsensusGraph, Receiver<BlameVerification>) {
        let notifications = Notifications::init();
        let decisions =
            notifications.blame_verification_results.take_receiver();
        let (_, consensus) =
            initialize_light_graph(db.path().to_str().unwrap(), notifications);
        (consensus, decisions)
    }

    fn extend(
        consensus: &crate::SharedConsensusGraph, first: u64, tip: u64,
        witness: u64,
    ) {
        extend_range(consensus, first, tip, START, witness);
    }

    fn extend_range(
        consensus: &crate::SharedConsensusGraph, first: u64, tip: u64,
        start: u64, witness: u64,
    ) {
        let data = consensus.data_manager();
        let mut parent = consensus.inner.read().epoch_hash(first - 1).unwrap();
        let mut difficulty =
            *data.block_header_by_hash(&parent).unwrap().difficulty();
        if tip < consensus.best_epoch_number() {
            // Give the shorter test branch more weight than the old suffix.
            difficulty *= 4;
        }
        for height in first..=tip {
            let blame = if height == START {
                1
            } else if height <= witness {
                height.saturating_sub(start) as u32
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
        let (consensus, decisions) = setup(&db);
        extend(&consensus, 1, BLAME_CHECK_OFFSET, START);
        let BlameVerification::Witness { first, header } =
            decisions.try_recv().unwrap()
        else {
            panic!("expected witness request")
        };
        assert_eq!((first, header.height()), (START, START));
    }

    #[test]
    fn rewind_below_offset_invalidates_once_and_restarts_at_zero() {
        let db = tempfile::tempdir().unwrap();
        let (consensus, decisions) = setup(&db);
        let witness = START + 1;
        let tip = BLAME_CHECK_OFFSET;
        extend(&consensus, 1, tip - 1, witness);
        assert!(decisions.try_recv().is_err());
        extend(&consensus, tip, tip, witness);
        let initial = decisions.try_recv().unwrap();
        assert!(matches!(
            initial,
            BlameVerification::Witness { first: START, .. }
        ));

        extend(&consensus, tip - 2, tip - 1, witness + 1);
        assert_eq!(consensus.best_epoch_number(), tip - 1);
        assert!(matches!(
            decisions.try_recv(),
            Ok(BlameVerification::RevertFrom(START))
        ));
        assert!(decisions.try_recv().is_err());
        extend(&consensus, tip, tip, witness + 1);
        assert!(matches!(
            decisions.try_recv(),
            Ok(BlameVerification::Witness { first: START, .. })
        ));
        assert!(decisions.try_recv().is_err());
    }

    #[test]
    fn catch_up_publishes_the_completed_range_before_waiting_for_votes() {
        let db = tempfile::tempdir().unwrap();
        let (consensus, sequential) = setup(&db);
        let witness = START + 1;
        let tip = BLAME_CHECK_OFFSET + 2;
        extend(&consensus, 1, witness, witness);
        extend_range(&consensus, witness + 1, tip, witness + 1, tip);

        // Catch up in one call. The first two epochs share a trusted
        // witness, but the next epoch has no trusted witness yet.
        let notifications = Notifications::init();
        let decisions =
            notifications.blame_verification_results.take_receiver();
        let mut verifier =
            BlameVerifier::new(consensus.data_manager().clone(), notifications);
        verifier.advance(&consensus.inner.read());
        assert_eq!(verifier.next_epoch_to_process, 2);
        for updates in [sequential, decisions] {
            let BlameVerification::Witness { first, header } =
                updates.try_recv().unwrap()
            else {
                panic!("expected witness request")
            };
            assert_eq!((first, header.height()), (START, witness));
            assert!(matches!(updates.try_recv(),
                Ok(BlameVerification::CoveredThrough(h)) if h == witness));
            assert!(updates.try_recv().is_err());
        }
    }

    #[test]
    fn reorg_rechecks_the_prefix_of_a_replaced_witness() {
        let db = tempfile::tempdir().unwrap();
        let (consensus, decisions) = setup(&db);
        let fork = BLAME_CHECK_OFFSET + 2;
        // The cursor must stay on the first epoch until there are enough votes.
        extend(&consensus, 1, fork, fork);
        assert!(decisions.try_recv().is_err());
        extend(&consensus, fork + 1, fork + 14, fork);
        let BlameVerification::Witness { first, header: old } =
            decisions.try_recv().unwrap()
        else {
            panic!("expected witness request")
        };
        assert_eq!((first, old.height()), (START, fork));
        let mut covered = 0;
        for decision in decisions.try_iter() {
            let BlameVerification::CoveredThrough(height) = decision else {
                panic!("expected progress within the selected range");
            };
            assert!(height > covered);
            covered = height;
        }
        assert_eq!(covered, fork + 14 - BLAME_CHECK_OFFSET + START);

        extend(&consensus, fork, fork + 17, fork + 1);
        let inner = consensus.inner.read();
        assert_ne!(inner.epoch_hash(fork), Some(old.hash()));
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
