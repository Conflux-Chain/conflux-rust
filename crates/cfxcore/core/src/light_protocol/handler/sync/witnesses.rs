// Copyright 2019 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use super::common::{KeyReverseOrdered, LedgerProof, SyncManager};
use crate::{
    block_data_manager::{
        block_data_types::BlamedHeaderVerifiedRoots, BlockDataManager,
    },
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
use std::{collections::HashMap, sync::Arc};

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

#[derive(Clone, Copy)]
struct WitnessAssignment {
    witness: u64,
    generation: u64,
}

#[derive(Default)]
struct PendingWitnesses {
    by_height: HashMap<u64, WitnessAssignment>,
    // A witness can still cover earlier heights after its own height has
    // been reassigned. Track this without scanning every pending request.
    remaining: HashMap<u64, usize>,
    generation: u64,
}

impl PendingWitnesses {
    fn accepts(&self, height: u64, witness: u64, generation: u64) -> bool {
        self.by_height.get(&height).is_some_and(|assignment| {
            assignment.witness == witness && assignment.generation <= generation
        })
    }

    fn remove(&mut self, height: u64) {
        if let Some(old) = self.by_height.remove(&height) {
            let count = self
                .remaining
                .get_mut(&old.witness)
                .expect("each pending height has a witness count");
            *count -= 1;
            if *count == 0 {
                self.remaining.remove(&old.witness);
            }
        }
    }

    fn assign(&mut self, first: u64, witness: u64) {
        self.generation += 1;
        let assignment = WitnessAssignment {
            witness,
            generation: self.generation,
        };
        for height in first..=witness {
            self.remove(height);
            self.by_height.insert(height, assignment);
            *self.remaining.entry(witness).or_default() += 1;
        }
    }
}

pub struct Witnesses {
    // block data manager
    data_man: Arc<BlockDataManager>,

    // height of the latest header for which we have trusted information
    pub height_of_latest_verified_header: RwLock<u64>,

    // Each covered height belongs to one assignment. A reorg can assign
    // the same witness height again while its old proof is being checked.
    in_flight: RwLock<PendingWitnesses>,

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
    ) -> Self {
        let data_man = consensus.data_manager().clone();
        let height_of_latest_verified_header = RwLock::new(0);
        let in_flight = RwLock::new(PendingWitnesses::default());
        let ledger = LedgerInfo::new(consensus.clone());
        let sync_manager =
            SyncManager::new(peers.clone(), msgid::GET_WITNESS_INFO);

        Witnesses {
            data_man,
            height_of_latest_verified_header,
            in_flight,
            ledger,
            request_id_allocator,
            sync_manager,
        }
    }

    #[inline]
    pub fn latest_verified(&self) -> u64 {
        *self.height_of_latest_verified_header.read()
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
    #[inline]
    pub fn root_hashes_of(&self, epoch: u64) -> Result<VerifiedRoots> {
        let height = epoch + DEFERRED_STATE_EPOCH_COUNT;

        if height > *self.height_of_latest_verified_header.read() {
            bail!(Error::WitnessUnavailable { epoch });
        }

        // Keep witness updates out of both the cache lookup and its fallback.
        let in_flight = self.in_flight.read();
        if in_flight.by_height.contains_key(&height) {
            bail!(Error::WitnessUnavailable { epoch });
        }
        if let Some(roots) =
            self.data_man.verified_blamed_roots_by_height(height)
        {
            return Ok(roots.into());
        }

        let header = self
            .ledger
            .pivot_header_of(height)
            .map_err(|_| Error::WitnessUnavailable { epoch })?;
        // A blaming header commits to vectors of roots. Without a verified
        // witness, its individual roots are unavailable.
        if header.blame() != 0 {
            bail!(Error::WitnessUnavailable { epoch });
        }

        Ok(VerifiedRoots {
            state_root_hash: *header.deferred_state_root(),
            receipts_root_hash: *header.deferred_receipts_root(),
            logs_bloom_hash: *header.deferred_logs_bloom_hash(),
        })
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

    #[inline]
    pub fn update_witness(&self, height: u64, witness: Option<u64>) {
        // Readers must see invalidation and the new witness status together.
        let witness = {
            let mut in_flight = self.in_flight.write();
            self.data_man.remove_blamed_header_verified_roots(height);
            let Some(witness) = witness else {
                in_flight.remove(height);
                return;
            };
            // Use the verified range, not the header's unchecked blame.
            in_flight.assign(height, witness);
            witness
        };

        let blame = self
            .ledger
            .pivot_header_of(witness)
            .expect("Pivot header should exist")
            .blame() as u64;

        // A malformed local header can't be satisfied by an honest peer, and
        // requesting it would demote peers whose valid response fails to match
        // it. Leave the range in-flight (unavailable) until a reorg
        // re-verifies.
        if Self::lowest_blamed_height(witness, blame).is_none() {
            debug!(
                "Not requesting witness at height {}: local pivot header blames \
                 genesis or earlier (blame = {})",
                witness, blame
            );
            return;
        }

        let missing = MissingWitness::new(witness);
        self.sync_manager.insert_waiting(std::iter::once(missing));
    }

    pub fn receive(
        &self, peer: &NodeId, id: RequestId,
        witnesses: impl Iterator<Item = WitnessInfoWithHeight>,
    ) -> Result<()> {
        for item in witnesses {
            trace!("Validating witness info {:?}", item);
            if self
                .sync_manager
                .check_if_requested(peer, id, &item.height)?
                .is_some()
            {
                self.validate_and_store(item)?;
            }
        }
        Ok(())
    }

    fn validate_witness_info(
        &self, item: WitnessInfoWithHeight,
    ) -> Result<Option<WitnessInfoWithHeight>> {
        let header = self.ledger.pivot_header_of(item.height)?;
        // Each proof must contain exactly blame + 1 roots.
        LedgerProof::StateRoot(item.state_root_hashes.clone())
            .validate(&header)?;
        LedgerProof::ReceiptsRoot(item.receipt_hashes.clone())
            .validate(&header)?;
        LedgerProof::LogsBloomHash(item.bloom_hashes.clone())
            .validate(&header)?;

        // A non-blaming or malformed local header cannot supply a range.
        let blame = u64::from(header.blame());
        if blame == 0
            || Self::lowest_blamed_height(item.height, blame).is_none()
        {
            debug!(
                "Skipping witness {} with local blame {}",
                item.height, blame
            );
            return Ok(None);
        }
        Ok(Some(item))
    }

    pub fn validate_and_store(
        &self, item: WitnessInfoWithHeight,
    ) -> Result<()> {
        // Reassignments during proof validation get a newer generation.
        let generation = self.in_flight.read().generation;
        let witness = item.height;
        let validated = self.validate_witness_info(item);
        self.finish_witness_info(witness, generation, validated)
    }

    fn finish_witness_info(
        &self, witness: u64, generation: u64,
        validated: Result<Option<WitnessInfoWithHeight>>,
    ) -> Result<()> {
        let mut pending = self.in_flight.write();
        // A superseded witness can still prove earlier heights, but its
        // validation errors and local skips must not affect a new request.
        let current = pending.accepts(witness, witness, generation);
        let proof = if current {
            validated?
        } else {
            validated.unwrap_or(None)
        };
        let skipped = current && proof.is_none();
        if let Some(item) = proof {
            for (index, state_root) in
                item.state_root_hashes.into_iter().enumerate()
            {
                let height = witness - index as u64;
                if !pending.accepts(height, witness, generation) {
                    continue;
                }
                let roots = BlamedHeaderVerifiedRoots {
                    deferred_state_root: state_root,
                    deferred_receipts_root: item.receipt_hashes[index],
                    deferred_logs_bloom_hash: item.bloom_hashes[index],
                };
                self.data_man
                    .insert_blamed_header_verified_roots(height, roots);
                pending.remove(height);
            }
        }
        if skipped || !pending.remaining.contains_key(&witness) {
            self.sync_manager.remove_in_flight(&witness);
        }
        Ok(())
    }

    #[inline]
    pub fn clean_up(&self) {
        let timeout = *WITNESS_REQUEST_TIMEOUT;
        let witnesses = self.sync_manager.remove_timeout_requests(timeout);
        trace!("Timeout witnesses ({}): {:?}", witnesses.len(), witnesses);
        self.sync_manager.insert_waiting(witnesses.into_iter());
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
        Error, NodeId, Peers, UniqueId, WitnessInfoWithHeight, Witnesses,
        DEFERRED_STATE_EPOCH_COUNT, H256,
    };
    use crate::{
        block_data_manager::DbType, pow::pow_quality_to_hash,
        sync::utils::initialize_synchronization_graph,
    };
    use cfx_parameters::consensus::GENESIS_GAS_LIMIT;
    use primitives::BlockHeaderBuilder;
    use std::sync::Arc;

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

    fn setup(db: &tempfile::TempDir) -> Witnesses {
        let (_sync, consensus, data_man, genesis) =
            initialize_synchronization_graph(
                db.path().to_str().unwrap(),
                1,
                1,
                1,
                1,
                50_000,
                DbType::Rocksdb,
            );
        let proof = response(FIRST);
        let commitments = [
            proof.state_root_hashes,
            proof.receipt_hashes,
            proof.bloom_hashes,
        ]
        .map(BlockHeaderBuilder::compute_blame_state_root_vec_root);
        let difficulty = *genesis.block_header.difficulty();
        let mut parent = genesis.hash();
        for height in 1..=SECOND {
            let roots = if height >= FIRST {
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
                .with_blame(u32::from(height >= FIRST))
                .build();
            header.pow_hash =
                Some(pow_quality_to_hash(&difficulty, &header.nonce()));
            parent = header.compute_hash();
            data_man.insert_block_header(parent, Arc::new(header), false);
            consensus.on_new_block(&parent);
        }

        let peers = Arc::new(Peers::new());
        peers.insert(NodeId::default());
        let witnesses =
            Witnesses::new(consensus, peers, Arc::new(UniqueId::new()));
        *witnesses.height_of_latest_verified_header.write() = FIRST;
        witnesses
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

    // Run a worker update between proof validation and the cache write.
    fn finish_after_update(witnesses: &Witnesses, update: impl FnOnce()) {
        let item = response(FIRST);
        let generation = witnesses.in_flight.read().generation;
        let validation = witnesses.validate_witness_info(item);
        update();
        witnesses
            .finish_witness_info(FIRST, generation, validation)
            .unwrap();
    }

    #[test]
    fn serves_only_available_roots() {
        let db = tempfile::tempdir().unwrap();
        let witnesses = setup(&db);
        assert_roots(&witnesses, 0, [1, 2, 3]);
        assert_unavailable(&witnesses, 1);
        assert_unavailable(&witnesses, 2);

        witnesses.update_witness(START, Some(FIRST));
        assert_unavailable(&witnesses, 0);
        finish_after_update(&witnesses, || {
            witnesses.update_witness(START, None)
        });
        assert_roots(&witnesses, 0, [1, 2, 3]);
        assert_roots(&witnesses, 1, [4, 5, 6]);

        witnesses.update_witness(START, Some(FIRST));
        assert_unavailable(&witnesses, 1);
        finish_after_update(&witnesses, || {
            witnesses.update_witness(START, None);
            witnesses.update_witness(FIRST, None);
        });
        assert_roots(&witnesses, 0, [1, 2, 3]);
        assert_unavailable(&witnesses, 1);
    }

    #[test]
    fn superseded_response_keeps_the_replacement_request() {
        let db = tempfile::tempdir().unwrap();
        let witnesses = setup(&db);
        witnesses.update_witness(START, Some(FIRST));
        witnesses.sync_manager.sync(1, 1, |_, _| Ok(Some(1)));
        let generation = witnesses.in_flight.read().generation;
        let reject = || {
            witnesses.finish_witness_info(
                FIRST,
                generation,
                Err(Error::InvalidHeader),
            )
        };
        assert!(matches!(reject(), Err(Error::InvalidHeader)));
        finish_after_update(&witnesses, || {
            witnesses.update_witness(START, Some(FIRST))
        });
        reject().unwrap(); // the old validation result is now obsolete
        for h in START..=FIRST {
            assert!(witnesses
                .data_man
                .verified_blamed_roots_by_height(h)
                .is_none());
        }
        assert_unavailable(&witnesses, 1);
        assert_eq!(witnesses.sync_manager.num_in_flight(), 1);
        witnesses
            .receive(&NodeId::default(), 1, [response(FIRST)].into_iter())
            .unwrap();
        assert_eq!(witnesses.sync_manager.num_in_flight(), 0);
        assert_roots(&witnesses, 0, [7, 8, 9]);
        assert_roots(&witnesses, 1, [4, 5, 6]);
    }

    #[test]
    fn overlapping_witnesses_complete_in_either_order() {
        let db = tempfile::tempdir().unwrap();
        let witnesses = setup(&db);
        let deliver = |id, height| {
            witnesses
                .receive(&NodeId::default(), id, [response(height)].into_iter())
                .unwrap();
        };
        for (first, second, pending) in [(FIRST, SECOND, 1), (SECOND, FIRST, 0)]
        {
            // Only START still belongs to the first witness.
            witnesses.update_witness(START, Some(FIRST));
            witnesses.sync_manager.sync(1, 1, |_, _| Ok(Some(FIRST)));
            witnesses.update_witness(FIRST, Some(SECOND));
            witnesses.sync_manager.sync(2, 1, |_, _| Ok(Some(SECOND)));
            deliver(first, first);
            assert_eq!(witnesses.sync_manager.num_in_flight(), 1);
            assert_unavailable(&witnesses, pending);

            let retry = witnesses
                .sync_manager
                .remove_timeout_requests(std::time::Duration::ZERO);
            witnesses.sync_manager.insert_waiting(retry.into_iter());
            witnesses.sync_manager.sync(1, 1, |_, heights| {
                assert_eq!(heights, vec![second]);
                Ok(Some(42))
            });
            deliver(42, second);
            assert_roots(&witnesses, 0, [7, 8, 9]);
            assert_roots(&witnesses, 1, [7, 8, 9]);
            assert_eq!(witnesses.sync_manager.num_in_flight(), 0);
        }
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
