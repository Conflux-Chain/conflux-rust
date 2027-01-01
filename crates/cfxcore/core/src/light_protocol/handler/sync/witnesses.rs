// Copyright 2019 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use super::common::{KeyReverseOrdered, LedgerProof, SyncManager};
use crate::{
    block_data_manager::{
        block_data_types::BlamedHeaderVerifiedRoots, BlockDataManager,
    },
    channel::{BlameVerification, BlameVerificationChannel},
    consensus::SharedConsensusGraph,
    light_protocol::{
        common::{FullPeerState, LedgerInfo, Peers},
        error::*,
        message::{msgid, GetWitnessInfo, WitnessInfoWithHeight},
    },
    message::{Message, RequestId},
    UniqueId,
};
use cfx_parameters::{
    consensus::DEFERRED_STATE_EPOCH_COUNT,
    light::{
        MAX_WITNESSES_IN_FLIGHT, WITNESS_REQUEST_BATCH_SIZE,
        WITNESS_REQUEST_TIMEOUT,
    },
};
use cfx_types::H256;
use network::{node_table::NodeId, NetworkContext};
use parking_lot::RwLock;
use std::{collections::BTreeMap, sync::Arc, time::Duration};

#[derive(Debug)]
#[allow(dead_code)]
struct Statistics {
    in_flight: usize,
    verified: u64,
    waiting: usize,
}

#[derive(Debug)]
pub struct VerifiedRoots {
    pub state_root_hash: H256,
    pub receipts_root_hash: H256,
    pub logs_bloom_hash: H256,
}

impl From<BlamedHeaderVerifiedRoots> for VerifiedRoots {
    fn from(roots: BlamedHeaderVerifiedRoots) -> Self {
        Self {
            state_root_hash: roots.deferred_state_root,
            receipts_root_hash: roots.deferred_receipts_root,
            logs_bloom_hash: roots.deferred_logs_bloom_hash,
        }
    }
}

// prioritize lower epochs
type MissingWitness = KeyReverseOrdered<u64>;

#[derive(Default)]
struct WitnessState {
    latest: u64,
    // Disjoint ranges keyed by the height of the selected witness.
    // A malformed local witness blocks the range but cannot be requested.
    pending: BTreeMap<u64, (u64, Option<H256>)>,
}

impl WitnessState {
    fn is_pending(&self, height: u64) -> bool {
        // Only the first range ending at or above height can cover it.
        self.pending
            .range(height..)
            .next()
            .is_some_and(|(_, (first, _))| *first <= height)
    }

    fn witness(&self, height: u64) -> Option<(u64, H256)> {
        let &(first, hash) = self.pending.get(&height)?;
        Some((first, hash?))
    }
}

pub struct Witnesses {
    // block data manager
    data_man: Arc<BlockDataManager>,

    state: RwLock<WitnessState>,
    pub(in crate::light_protocol) decisions: Arc<BlameVerificationChannel>,

    // helper API for retrieving ledger information
    ledger: LedgerInfo,

    // series of unique request ids
    request_id_allocator: Arc<UniqueId>,

    // sync and request manager
    sync_manager: SyncManager<u64, MissingWitness>,
}

impl Witnesses {
    pub fn new(
        consensus: SharedConsensusGraph, peers: Arc<Peers<FullPeerState>>,
        request_id_allocator: Arc<UniqueId>,
        decisions: Arc<BlameVerificationChannel>,
    ) -> Self {
        let data_man = consensus.data_manager().clone();
        let ledger = LedgerInfo::new(consensus.clone());
        let sync_manager =
            SyncManager::new(peers.clone(), msgid::GET_WITNESS_INFO);

        Witnesses {
            data_man,
            state: RwLock::default(),
            decisions,
            ledger,
            request_id_allocator,
            sync_manager,
        }
    }

    #[inline]
    pub fn latest_verified(&self) -> u64 {
        let state = self.state.read();
        state.latest.min(self.decisions.height_limit())
    }

    pub fn print_stats(&self) {
        trace!(
            "witness sync statistics: {:?}",
            Statistics {
                in_flight: self.sync_manager.num_in_flight(),
                verified: self.latest_verified(),
                waiting: self.sync_manager.num_waiting(),
            }
        );
    }

    /// Get root hashes for `epoch` from local cache.
    pub fn root_hashes_of(&self, epoch: u64) -> Result<VerifiedRoots> {
        let height = epoch + DEFERRED_STATE_EPOCH_COUNT;
        // Keep the same view through the cache read and header fallback.
        let state = self.state.read();
        if height > state.latest || state.is_pending(height) {
            bail!(Error::WitnessUnavailable { epoch });
        }

        let roots = if let Some(roots) =
            self.data_man.verified_blamed_roots_by_height(height)
        {
            roots.into()
        } else {
            let header = self
                .ledger
                .pivot_header_of(height)
                .map_err(|_| Error::WitnessUnavailable { epoch })?;
            // A blaming header commits to vectors of roots.
            if header.blame() != 0 {
                bail!(Error::WitnessUnavailable { epoch });
            }

            VerifiedRoots {
                state_root_hash: *header.deferred_state_root(),
                receipts_root_hash: *header.deferred_receipts_root(),
                logs_bloom_hash: *header.deferred_logs_bloom_hash(),
            }
        };
        // Consensus can publish a rewind while the worker is still waiting
        // for our read lock. Check after both the cache and header reads.
        if height > self.decisions.height_limit() {
            bail!(Error::WitnessUnavailable { epoch });
        }
        Ok(roots)
    }

    /// Lowest pivot height the header at `witness` vouches for (`witness -
    /// blame`), or `None` if malformed. `blame` is unbounded and unchecked at
    /// acceptance; a correct header never blames genesis, so `blame < witness`.
    /// `None` replaces an underflow panic on bad input.
    fn lowest_blamed_height(witness: u64, blame: u64) -> Option<u64> {
        match witness.checked_sub(blame) {
            Some(start) if start >= 1 => Some(start),
            _ => None,
        }
    }

    pub fn update_witness(&self, decision: BlameVerification) {
        match decision {
            BlameVerification::RevertFrom(first) => {
                let mut state = self.state.write();
                // The verifier always restarts at a range boundary, even
                // when it cannot select a replacement yet.
                state.latest = state.latest.min(first.saturating_sub(1));
                if !state.pending.split_off(&first).is_empty() {
                    // Retire queued and in-flight work before acknowledging.
                    self.sync_manager.retain_requests(|height| *height < first);
                }
                self.decisions.rewind_applied();
            }
            BlameVerification::Unblamed(height) => {
                // This worker publishes heights in order. Until publication
                // the new height is invisible, so old readers need not wait
                // for the database write.
                self.data_man.remove_blamed_header_verified_roots(height);
                self.state.write().latest = height;
            }
            BlameVerification::CoveredThrough(height) => {
                self.state.write().latest = height
            }
            BlameVerification::Witness { first, header } => {
                let height = header.height();
                let blame = u64::from(header.blame());
                self.data_man.remove_blamed_header_verified_roots(first);
                let hash = Self::lowest_blamed_height(height, blame)
                    .filter(|&start| start <= first)
                    .map(|_| header.hash());
                let mut state = self.state.write();
                state.pending.insert(height, (first, hash));
                state.latest = first;
                if hash.is_some() {
                    // A new assignment needs a fresh ID.
                    self.sync_manager.remove_in_flight(&height);
                    self.sync_manager.insert_waiting(std::iter::once(
                        MissingWitness::new(height),
                    ));
                }
            }
        }
    }

    pub fn receive(
        &self, peer: &NodeId, id: RequestId,
        witnesses: impl Iterator<Item = WitnessInfoWithHeight>,
    ) -> Result<()> {
        for item in witnesses {
            let height = item.height;
            if self.sync_manager.check_if_requested(peer, id, &height)?
                != Some(id)
            {
                continue;
            }
            let Some((first, hash)) = self.state.read().witness(height) else {
                continue;
            };

            let Some(header) = self.data_man.block_header_by_hash(&hash) else {
                continue;
            };

            // Check the complete vectors against the exact selected header
            // outside the lock, even if only a suffix was requested.
            let proofs = [
                LedgerProof::StateRoot(item.state_root_hashes),
                LedgerProof::ReceiptsRoot(item.receipt_hashes),
                LedgerProof::LogsBloomHash(item.bloom_hashes),
            ];
            let validation =
                proofs.iter().try_for_each(|p| p.validate(&header));

            let mut state = self.state.write();
            if self.sync_manager.request_id(&height) != Some(id) {
                continue;
            }
            // Discard obsolete errors as well as obsolete roots.
            if self.ledger.pivot_hash_of(height).ok() != Some(hash) {
                continue;
            }
            validation?;
            let [state_roots, receipts, blooms] = proofs;
            for h in first..=height {
                let index = (height - h) as usize;
                let roots = BlamedHeaderVerifiedRoots {
                    deferred_state_root: state_roots[index],
                    deferred_receipts_root: receipts[index],
                    deferred_logs_bloom_hash: blooms[index],
                };
                self.data_man.insert_blamed_header_verified_roots(h, roots);
            }
            state.pending.remove(&height);
            self.sync_manager.remove_in_flight(&height);
        }
        Ok(())
    }

    pub fn clean_up(&self) { self.retry_timed_out(*WITNESS_REQUEST_TIMEOUT); }

    fn retry_timed_out(&self, timeout: Duration) {
        let state = self.state.read();
        let mut expired = self.sync_manager.remove_timeout_requests(timeout);
        expired.retain(|item| {
            state.witness(item.key).is_some_and(|(_, hash)| {
                self.ledger.pivot_hash_of(item.key).ok() == Some(hash)
            })
        });
        self.sync_manager.insert_waiting(expired.into_iter());
    }

    #[inline]
    fn send_request(
        &self, io: &dyn NetworkContext, peer: &NodeId, witnesses: Vec<u64>,
    ) -> Result<Option<RequestId>> {
        if witnesses.is_empty() {
            return Ok(None);
        }

        let request_id = self.request_id_allocator.next();

        trace!(
            "send_request GetWitnessInfo peer={:?} id={:?} witnesses={:?}",
            peer,
            request_id,
            witnesses
        );

        let msg: Box<dyn Message> = Box::new(GetWitnessInfo {
            request_id,
            witnesses,
        });

        msg.send(io, peer)?;
        Ok(Some(request_id))
    }

    #[inline]
    pub fn sync(&self, io: &dyn NetworkContext) {
        self.sync_manager.sync(
            MAX_WITNESSES_IN_FLIGHT,
            WITNESS_REQUEST_BATCH_SIZE,
            |peer, witnesses| self.send_request(io, peer, witnesses),
        );
    }
}

#[test]
fn witness_roots_and_requests_follow_the_pivot() {
    use crate::{
        sync::utils::{extend_light_chain, initialize_light_graph},
        Notifications,
    };
    use cfx_parameters::light::BLAME_CHECK_OFFSET;
    use primitives::BlockHeaderBuilder;
    use BlameVerification::*;

    let dir = tempfile::tempdir().unwrap();
    let notifications = Notifications::init();
    let channel = notifications.blame_verification_results.clone();
    let rx = channel.take_receiver();
    let (_, graph) =
        initialize_light_graph(dir.path().to_str().unwrap(), notifications);
    let peers = Arc::new(Peers::new());
    let peer = NodeId::default();
    peers.insert(peer);
    let w = Witnesses::new(
        graph.clone(),
        peers,
        Arc::new(UniqueId::new()),
        channel.clone(),
    );
    let first = DEFERRED_STATE_EPOCH_COUNT;
    let height = first + 1;
    let tip = BLAME_CHECK_OFFSET;
    let extend = |from, to, tag| {
        let hashes = [tag, 7].map(H256::repeat_byte).to_vec();
        let root = BlockHeaderBuilder::compute_blame_state_root_vec_root(
            hashes.clone(),
        );
        extend_light_chain(&graph, from, to, |h, header| {
            header.with_nonce(h.into());
            if h == height {
                header
                    .with_blame(1)
                    .with_deferred_state_root(root)
                    .with_deferred_receipts_root(root)
                    .with_deferred_logs_bloom_hash(root);
            }
        });
        WitnessInfoWithHeight {
            height,
            state_root_hashes: hashes.clone(),
            receipt_hashes: hashes.clone(),
            bloom_hashes: hashes,
        }
    };
    let apply = || rx.try_iter().for_each(|d| w.update_witness(d));
    let root = |epoch| w.root_hashes_of(epoch).map(|r| r.state_root_hash);
    let dispatch = |id| {
        w.sync_manager.sync(1, 1, |_, keys| {
            assert_eq!(keys, [height]);
            Ok(Some(id))
        });
        assert_eq!(w.sync_manager.request_id(&height), Some(id));
    };
    let receive = |id, item| w.receive(&peer, id, std::iter::once(item));

    let old = extend(1, tip, 4);
    apply();
    dispatch(1);
    receive(1, old.clone()).unwrap();
    assert_eq!(root(0).unwrap(), H256::repeat_byte(7));
    assert!(root(1).is_err()); // Not old enough despite having a proof.
    extend(tip + 1, tip + 1, 4);
    apply();
    assert_eq!(root(1).unwrap(), H256::repeat_byte(4));

    // Replay a suffix. Its pending proof hides the old row, not the prefix.
    let header = Arc::new(w.ledger.pivot_header_of(height).unwrap());
    let suffix = Witness {
        first: height,
        header,
    };
    channel.send(RevertFrom(height));
    assert!(root(1).is_err());
    assert!(root(0).is_ok());
    apply();
    w.update_witness(suffix.clone());
    channel.send(RevertFrom(height));
    apply();
    assert_eq!(w.sync_manager.num_waiting(), 0);
    w.update_witness(suffix);
    dispatch(2);

    // Consensus publishes invalidation before the worker processes the fork.
    let replacement = extend(height, tip + 2, 10);
    assert!(root(0).is_err());
    receive(2, old.clone()).unwrap();
    apply();
    assert!(root(0).is_err() && root(1).is_err());
    dispatch(3);
    receive(2, old.clone()).unwrap();
    assert_eq!(w.sync_manager.request_id(&height), Some(3));
    w.retry_timed_out(Duration::ZERO);
    dispatch(4);
    assert!(matches!(
        receive(4, old),
        Err(Error::InvalidWitnessRoot { .. })
    ));
    receive(4, replacement).unwrap();
    assert_eq!(root(1).unwrap(), H256::repeat_byte(10));
    w.data_man.remove_blamed_header_verified_roots(height);
    assert!(matches!(root(1), Err(Error::WitnessUnavailable { .. })));
}

#[cfg(test)]
mod blame_underflow_tests {
    use super::Witnesses;

    // The raw `witness - blame` this fix replaced panics under
    // `overflow-checks` when `blame >= witness`. `black_box` forces a
    // runtime subtraction (not a compile-time `arithmetic_overflow` error),
    // matching the header-fed path.
    #[test]
    #[should_panic]
    fn raw_subtraction_underflows_on_malformed_blame() {
        let witness = std::hint::black_box(100u64);
        let blame = std::hint::black_box(200u64);
        let _ = witness - blame;
    }

    #[test]
    fn lowest_blamed_height_matches_raw_on_honest_inputs() {
        for &(witness, blame) in
            &[(100u64, 0u64), (100, 1), (100, 3), (100, 99)]
        {
            assert_eq!(
                Witnesses::lowest_blamed_height(witness, blame),
                Some(witness - blame),
                "witness={witness} blame={blame}",
            );
        }
    }

    #[test]
    fn lowest_blamed_height_none_on_malformed_blame() {
        // blame > witness: raw `witness - blame` would underflow
        assert_eq!(Witnesses::lowest_blamed_height(100, 200), None);
        assert_eq!(Witnesses::lowest_blamed_height(3, u32::MAX as u64), None);
        // blame == witness: would blame the genesis block (height 0)
        assert_eq!(Witnesses::lowest_blamed_height(100, 100), None);
        assert_eq!(Witnesses::lowest_blamed_height(0, 0), None);
        // blame == witness - 1: lowest blamed height is 1, just above genesis
        assert_eq!(Witnesses::lowest_blamed_height(100, 99), Some(1));
    }
}
