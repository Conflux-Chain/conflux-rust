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

    /// Inclusive epoch ranges for replay, ordered by both endpoints.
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
    ) -> Option<(Arc<BlockHeader>, u64)> {
        if height < inner.get_cur_era_genesis_height() {
            return None;
        }
        let (index, search_end) = inner.find_first_trusted_with_search_end(
            inner.height_to_pivot_index(height),
            Some(1000), /* blame_bound */
            10,         /* min_vote_count */
        )?;
        let hash = inner.arena[inner.pivot_chain[index]].hash;
        let header = self.data_man.block_header_by_hash(&hash)?;
        Some((header, inner.pivot_index_to_height(search_end)))
    }

    /// Revoke decisions before the new pivot is visible, even when it is
    /// too short to select any replacements.
    pub fn revert_from(&mut self, fork_at: u64) {
        let epoch = fork_at.saturating_sub(BLAME_CHECK_OFFSET);
        // A delayed decision can depend on a pivot beyond the cursor.
        let mut first = epoch;
        while let Some(&(start, end)) = self.witness_ranges.back() {
            if end < epoch {
                break;
            }
            first = first.min(start);
            self.witness_ranges.pop_back();
        }
        if first >= self.next_epoch_to_process {
            return;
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
            let start = self.next_epoch_to_process;
            let first = start + DEFERRED_STATE_EPOCH_COUNT;
            let Some((header, search_height)) =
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
            covered = (through > start).then_some(through);
            self.next_epoch_to_process = end + 1;

            // Apply the same replay window to the pivot that established
            // trust even when the walk returned an earlier header.
            // search_height >= w >= first, so this also covers the proof.
            let boundary = search_height - DEFERRED_STATE_EPOCH_COUNT;
            // An earlier range reaching as far already forces this replay.
            if boundary > start
                && self
                    .witness_ranges
                    .back()
                    .is_none_or(|&(_, prev)| prev < boundary)
            {
                self.witness_ranges.push_back((start, boundary));
            }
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
    use crate::sync::utils::{extend_light_chain, initialize_light_graph};
    use BlameVerification::*;

    const START: u64 = DEFERRED_STATE_EPOCH_COUNT;
    const TIP: u64 = BLAME_CHECK_OFFSET;

    fn extend(
        graph: &crate::ConsensusGraph, first: u64, tip: u64, start: u64,
        witness: u64,
    ) {
        extend_light_chain(graph, first, tip, |height, header| {
            let blame = if height == START {
                1
            } else if height <= witness {
                height.saturating_sub(start) as u32
            } else {
                0
            };
            header
                .with_nonce((height + witness).into())
                .with_blame(blame);
        });
    }

    #[test]
    fn short_fork_revokes_the_first_witness_until_the_offset_is_met() {
        let db = tempfile::tempdir().unwrap();
        let notifications = Notifications::init();
        let rx = notifications.blame_verification_results.take_receiver();
        let (_, graph) =
            initialize_light_graph(db.path().to_str().unwrap(), notifications);
        extend(&graph, 1, TIP, START, START);
        assert!(
            matches!(rx.try_recv().unwrap(), Witness { first: START, header } if header.height() == START)
        );
        extend(&graph, TIP - 2, TIP - 1, START, START + 1);
        assert_eq!(graph.best_epoch_number(), TIP - 1);
        assert!(matches!(rx.try_recv(), Ok(RevertFrom(START))));
        assert!(rx.try_recv().is_err());
        extend(&graph, TIP, TIP, START, START + 1);
        assert!(matches!(rx.try_recv(), Ok(Witness { first: START, .. })));
    }

    #[test]
    fn catch_up_publishes_the_known_prefix_while_waiting_for_votes() {
        let db = tempfile::tempdir().unwrap();
        let n = Notifications::init();
        let sequential = n.blame_verification_results.take_receiver();
        let (_, graph) = initialize_light_graph(db.path().to_str().unwrap(), n);
        let end = START + 1;
        extend(&graph, 1, end, START, end);
        extend(&graph, end + 1, TIP + 2, end + 1, TIP + 2);
        let n = Notifications::init();
        let catch_up = n.blame_verification_results.take_receiver();
        let mut verifier = BlameVerifier::new(graph.data_manager().clone(), n);
        verifier.advance(&graph.inner.read());
        verifier.revert_from(TIP + 2);
        for rx in [sequential, catch_up] {
            assert!(
                matches!(rx.try_recv().unwrap(), Witness { first: START, header } if header.height() == end)
            );
            assert!(
                matches!(rx.try_recv().unwrap(), CoveredThrough(h) if h == end)
            );
            assert!(rx.try_recv().is_err());
        }
    }

    #[test]
    fn replay_includes_the_votes_that_selected_an_earlier_header() {
        let first = START + 1;
        let pivot = TIP + 3;
        for fork in [pivot, pivot + 1] {
            let db = tempfile::tempdir().unwrap();
            let n = Notifications::init();
            let rx = n.blame_verification_results.take_receiver();
            let (_, graph) =
                initialize_light_graph(db.path().to_str().unwrap(), n);
            extend(&graph, 1, first, first, first);
            extend(&graph, first + 1, pivot - 1, first, pivot - 1);
            assert!(matches!(rx.try_recv(), Ok(Witness { first: START, .. })));
            assert!(rx.try_recv().is_err());
            extend(&graph, pivot, pivot + 9, first + 1, pivot);
            assert!(
                matches!(rx.try_recv().unwrap(), Unblamed(h) if h == first)
            );
            let old = graph.inner.read().epoch_hash(pivot);
            assert!(
                matches!(rx.try_recv().unwrap(), Witness { first: h, header } if h == first + 1 && Some(header.hash()) == old)
            );
            assert!(rx.try_iter().all(|d| matches!(d, CoveredThrough(_))));

            // Replace the pivot or only its voting descendants.
            extend(&graph, fork, fork + 12, first, fork);
            let chain = graph.inner.read();
            assert_eq!(chain.epoch_hash(pivot) == old, fork > pivot);
            assert!(
                matches!(rx.try_recv().unwrap(), RevertFrom(h) if h == first)
            );
            assert!(
                matches!(rx.try_recv().unwrap(), Witness { first: h, header } if h == first && Some(header.hash()) == chain.epoch_hash(fork))
            );
        }
    }
}
