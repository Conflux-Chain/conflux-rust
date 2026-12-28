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

#[cfg(test)]
mod root_serving_tests {
    use super::{
        BlameVerification, Error, NodeId, Peers, UniqueId,
        WitnessInfoWithHeight, Witnesses, DEFERRED_STATE_EPOCH_COUNT, H256,
    };
    use crate::{
        light_protocol::{Handler, LightNodeConfiguration},
        pow::pow_quality_to_hash,
        sync::utils::initialize_light_graph,
        Notifications, SharedConsensusGraph,
    };
    use cfx_parameters::{
        consensus::GENESIS_GAS_LIMIT, light::BLAME_CHECK_OFFSET,
    };
    use primitives::BlockHeaderBuilder;
    use std::{
        sync::Arc,
        time::{Duration, Instant},
    };

    const START: u64 = DEFERRED_STATE_EPOCH_COUNT;
    const FIRST: u64 = START + 1;
    const SECOND: u64 = START + 2;

    fn response(height: u64) -> WitnessInfoWithHeight {
        WitnessInfoWithHeight {
            height,
            state_root_hashes: [4, 7].map(H256::repeat_byte).to_vec(),
            receipt_hashes: [5, 8].map(H256::repeat_byte).to_vec(),
            bloom_hashes: [6, 9].map(H256::repeat_byte).to_vec(),
        }
    }

    fn setup(db: &tempfile::TempDir) -> (Witnesses, SharedConsensusGraph) {
        let notifications = Notifications::init();
        let (_, consensus) = initialize_light_graph(
            db.path().to_str().unwrap(),
            notifications.clone(),
        );
        extend(&consensus, 1, SECOND, response(FIRST));
        let peers = Arc::new(Peers::new());
        peers.insert(NodeId::default());
        let witnesses = Witnesses::new(
            consensus.clone(),
            peers,
            Arc::new(UniqueId::new()),
            notifications.blame_verification_results.clone(),
        );
        (witnesses, consensus)
    }

    fn extend(
        consensus: &SharedConsensusGraph, first: u64, tip: u64,
        proof: WitnessInfoWithHeight,
    ) {
        let data_man = consensus.data_manager();
        let commitments = [
            proof.state_root_hashes,
            proof.receipt_hashes,
            proof.bloom_hashes,
        ]
        .map(BlockHeaderBuilder::compute_blame_state_root_vec_root);
        let mut parent = consensus.inner.read().epoch_hash(first - 1).unwrap();
        let difficulty =
            *data_man.block_header_by_hash(&parent).unwrap().difficulty();
        for height in first..=tip {
            let roots = if height == FIRST {
                commitments
            } else {
                [1, 2, 3].map(H256::repeat_byte)
            };
            let mut header = BlockHeaderBuilder::new()
                .with_parent_hash(parent)
                .with_height(height)
                .with_nonce(height.into())
                .with_difficulty(difficulty)
                .with_gas_limit(GENESIS_GAS_LIMIT.into())
                .with_deferred_state_root(roots[0])
                .with_deferred_receipts_root(roots[1])
                .with_deferred_logs_bloom_hash(roots[2])
                .with_blame(u32::from(height == FIRST))
                .build();
            header.pow_hash =
                Some(pow_quality_to_hash(&difficulty, &header.nonce()));
            parent = header.compute_hash();
            data_man.insert_block_header(parent, Arc::new(header), false);
            consensus.on_new_block(&parent);
        }
    }

    fn assert_roots(witnesses: &Witnesses, epoch: u64, expected: [u8; 3]) {
        let roots = witnesses.root_hashes_of(epoch).unwrap();
        assert_eq!(
            [
                roots.state_root_hash,
                roots.receipts_root_hash,
                roots.logs_bloom_hash
            ],
            expected.map(H256::repeat_byte),
        );
    }

    fn assert_unavailable(witnesses: &Witnesses, epoch: u64) {
        let result = witnesses.root_hashes_of(epoch);
        assert!(
            matches!(result, Err(Error::WitnessUnavailable { epoch: e }) if e == epoch)
        );
    }

    fn request(w: &Witnesses, first: u64, height: u64) {
        let header = Arc::new(w.ledger.pivot_header_of(height).unwrap());
        w.update_witness(BlameVerification::Witness { first, header });
    }

    fn dispatch(w: &Witnesses, height: u64, id: u64) {
        w.sync_manager.sync(1, 1, |_, heights| {
            assert_eq!(heights, vec![height]);
            Ok(Some(id))
        });
        assert_eq!(w.sync_manager.request_id(&height), Some(id));
    }

    #[test]
    fn verify_only_the_requested_part_of_a_vector() {
        let db = tempfile::tempdir().unwrap();
        let (w, _) = setup(&db);
        assert_unavailable(&w, 0);
        w.update_witness(BlameVerification::Unblamed(START));
        assert_roots(&w, 0, [1, 2, 3]);

        // Replay starts at the witness itself. Its proof covers START too,
        // but the verifier has already accepted START on its own.
        request(&w, FIRST, FIRST);
        dispatch(&w, FIRST, 1);
        assert_unavailable(&w, 1);
        w.receive(&NodeId::default(), 1, [response(FIRST)].into_iter())
            .unwrap();
        assert_roots(&w, 0, [1, 2, 3]);
        assert_roots(&w, 1, [4, 5, 6]);
        w.data_man.remove_blamed_header_verified_roots(FIRST);
        assert_unavailable(&w, 1);
    }

    #[test]
    fn light_worker_converges_on_the_same_roots_after_a_fork() {
        for reorg in [false, true] {
            let db = tempfile::tempdir().unwrap();
            let notifications = Notifications::init();
            let (graph, consensus) = initialize_light_graph(
                db.path().to_str().unwrap(),
                notifications.clone(),
            );
            let handler = Handler::new(
                consensus.clone(),
                graph,
                None,
                notifications,
                LightNodeConfiguration {
                    header_request_batch_size: None,
                    header_request_timeout: None,
                    max_headers_in_flight: None,
                    epoch_request_batch_size: None,
                    epoch_request_timeout: None,
                    max_parallel_epochs_to_request: None,
                    num_epochs_to_request: None,
                    num_waiting_headers_threshold: None,
                },
            );
            handler.peers.insert(NodeId::default());
            let w = &handler.witnesses;
            let wait_for_height = |latest| {
                let deadline = Instant::now() + Duration::from_secs(5);
                while w.latest_verified() != latest {
                    assert!(
                        Instant::now() < deadline,
                        "expected height {latest}, got {}",
                        w.latest_verified()
                    );
                    std::thread::sleep(Duration::from_millis(1));
                }
            };
            let sync = |first, tip, proof: WitnessInfoWithHeight, id| {
                extend(&consensus, first, tip, proof.clone());
                wait_for_height(tip - BLAME_CHECK_OFFSET + START);
                assert_unavailable(w, 1);
                // Only the network round trip is simulated.
                dispatch(w, FIRST, id);
                w.receive(&NodeId::default(), id, [proof].into_iter())
                    .unwrap();
            };
            let tip = BLAME_CHECK_OFFSET;
            if reorg {
                sync(1, tip, response(FIRST), 1);
                // The proof covers both epochs, but only epoch 0 is old enough.
                assert_roots(w, 0, [7, 8, 9]);
                assert_unavailable(w, 1);
                extend(&consensus, tip + 1, tip + 1, response(FIRST));
                wait_for_height(FIRST);
                assert_roots(w, 1, [4, 5, 6]);
            }
            let mut final_proof = response(FIRST);
            final_proof.state_root_hashes[0] = H256::repeat_byte(10);
            if reorg {
                sync(FIRST, tip + 2, final_proof, 2);
            } else {
                sync(1, tip + 1, final_proof.clone(), 2);
                assert_roots(w, 1, [10, 5, 6]);
                extend(&consensus, tip + 2, tip + 2, final_proof);
                wait_for_height(SECOND);
            }
            assert_roots(w, 0, [7, 8, 9]);
            assert_roots(w, 1, [10, 5, 6]);
            assert_roots(w, 2, [1, 2, 3]);
            assert_eq!(w.sync_manager.num_in_flight(), 0);
        }
    }

    #[test]
    fn completed_roots_are_hidden_before_the_worker_rewinds() {
        let db = tempfile::tempdir().unwrap();
        let (w, consensus) = setup(&db);
        let decisions = w.decisions.take_receiver();
        request(&w, START, FIRST);
        dispatch(&w, FIRST, 1);
        w.receive(&NodeId::default(), 1, [response(FIRST)].into_iter())
            .unwrap();
        w.update_witness(BlameVerification::Unblamed(SECOND));
        assert_roots(&w, 0, [7, 8, 9]);
        assert_roots(&w, 1, [4, 5, 6]);

        // Only the suffix is unavailable while a shallow rewind is queued.
        w.decisions.send(BlameVerification::RevertFrom(SECOND));
        w.decisions.send(BlameVerification::Unblamed(SECOND));
        assert_eq!(w.latest_verified(), FIRST);
        assert_roots(&w, 1, [4, 5, 6]);
        assert_unavailable(&w, 2);

        let mut replacement = response(FIRST);
        replacement.state_root_hashes[0] = H256::repeat_byte(10);
        extend(&consensus, FIRST, SECOND + 2, replacement.clone());
        w.decisions.send(BlameVerification::RevertFrom(START));
        assert_unavailable(&w, 0);
        assert_unavailable(&w, 1);
        assert!(w.latest_verified() < START);

        // Finishing the first rewind cannot release the second one.
        w.update_witness(decisions.try_recv().unwrap());
        w.update_witness(decisions.try_recv().unwrap());
        assert_unavailable(&w, 1);
        w.update_witness(decisions.try_recv().unwrap());
        assert_unavailable(&w, 0);

        request(&w, START, FIRST);
        dispatch(&w, FIRST, 2);
        w.receive(&NodeId::default(), 2, [replacement].into_iter())
            .unwrap();
        w.update_witness(BlameVerification::Unblamed(SECOND));
        assert_roots(&w, 1, [10, 5, 6]);
    }

    #[test]
    fn rewind_cancels_waiting_witness_before_dispatch() {
        let db = tempfile::tempdir().unwrap();
        let (w, _) = setup(&db);
        let decisions = w.decisions.take_receiver();
        request(&w, START, FIRST);
        assert_eq!(w.sync_manager.num_waiting(), 1);

        w.decisions.send(BlameVerification::RevertFrom(START));
        w.update_witness(decisions.try_recv().unwrap());
        w.sync_manager.sync(1, 1, |_, heights| {
            panic!("dispatched retired witnesses {heights:?}")
        });
        assert_eq!(w.sync_manager.num_waiting(), 0);

        request(&w, START, FIRST);
        dispatch(&w, FIRST, 1);
    }

    #[test]
    fn rewind_replaces_the_entire_range_and_its_request() {
        let db = tempfile::tempdir().unwrap();
        let (w, consensus) = setup(&db);
        let decisions = w.decisions.take_receiver();
        let rewind = || {
            w.decisions.send(BlameVerification::RevertFrom(START));
            w.update_witness(decisions.try_recv().unwrap());
        };
        let receive =
            |id, item| w.receive(&NodeId::default(), id, [item].into_iter());
        request(&w, START, FIRST);
        dispatch(&w, FIRST, 1);
        receive(1, response(FIRST)).unwrap();
        assert_roots(&w, 0, [7, 8, 9]);

        rewind();
        assert_unavailable(&w, 0);
        request(&w, START, FIRST);
        w.update_witness(BlameVerification::Unblamed(SECOND));
        dispatch(&w, FIRST, 2);
        assert_unavailable(&w, 0);
        assert_unavailable(&w, 1); // stale cached row inside a pending range

        let mut replacement = response(FIRST);
        replacement.state_root_hashes[0] = H256::repeat_byte(10);
        extend(&consensus, FIRST, SECOND + 2, replacement.clone());
        // The pivot moved but the worker has not processed the rewind yet.
        receive(2, response(FIRST)).unwrap();
        assert_unavailable(&w, 0);
        rewind();
        request(&w, START, FIRST);
        dispatch(&w, FIRST, 3);
        receive(2, response(FIRST)).unwrap();
        assert_eq!(w.sync_manager.request_id(&FIRST), Some(3));
        w.retry_timed_out(std::time::Duration::ZERO);
        dispatch(&w, FIRST, 4);
        assert!(matches!(
            receive(4, response(FIRST)),
            Err(Error::InvalidWitnessRoot { .. })
        ));
        receive(4, replacement).unwrap();
        assert_roots(&w, 0, [7, 8, 9]);
        w.update_witness(BlameVerification::Unblamed(SECOND));
        assert_roots(&w, 1, [10, 5, 6]);
    }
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
