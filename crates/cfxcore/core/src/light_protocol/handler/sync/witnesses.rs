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

#[derive(Clone, Copy, PartialEq, Eq)]
struct WitnessAssignment {
    witness: u64,
    generation: u64,
}

pub struct Witnesses {
    // block data manager
    data_man: Arc<BlockDataManager>,

    // height of the latest header for which we have trusted information
    pub height_of_latest_verified_header: RwLock<u64>,

    // Each covered height belongs to one assignment. A reorg can assign
    // the same witness height again while its old proof is being checked.
    in_flight: RwLock<HashMap<u64, WitnessAssignment>>,
    assignment_ids: UniqueId,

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
        let in_flight = RwLock::new(HashMap::new());
        let ledger = LedgerInfo::new(consensus.clone());
        let sync_manager =
            SyncManager::new(peers.clone(), msgid::GET_WITNESS_INFO);

        Witnesses {
            data_man,
            height_of_latest_verified_header,
            in_flight,
            assignment_ids: UniqueId::new(),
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
        if in_flight.contains_key(&height) {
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
                in_flight.remove(&height);
                return;
            };
            // Use the verified range, not the header's unchecked blame.
            let assignment = WitnessAssignment {
                witness,
                generation: self.assignment_ids.next(),
            };
            in_flight.extend((height..=witness).map(|h| (h, assignment)));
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

    fn validate_witness_info(
        &self, item: &WitnessInfoWithHeight,
    ) -> Result<bool> {
        let witness = item.height;
        let state_roots = &item.state_root_hashes;
        let receipts = &item.receipt_hashes;
        let blooms = &item.bloom_hashes;

        // validate hashes
        let header = self.ledger.pivot_header_of(witness)?;
        LedgerProof::StateRoot(state_roots.clone()).validate(&header)?;
        LedgerProof::ReceiptsRoot(receipts.clone()).validate(&header)?;
        LedgerProof::LogsBloomHash(blooms.clone()).validate(&header)?;

        // the previous validation should not pass if this is not true
        assert!(state_roots.len() == receipts.len());
        assert!(receipts.len() == blooms.len());

        // if we only get one root, that means that the witness is not blaming
        // any previous headers.
        if state_roots.len() == 1 {
            error!("Received witness info of length 1 for height {}", witness);
            return Ok(false);
        }

        // A malformed local header would underflow the height calculation
        // when storing the proof. Skip it without penalizing the peer.
        let blame = header.blame() as u64;
        if Self::lowest_blamed_height(witness, blame).is_none() {
            debug!(
                "Skipping witness info at height {}: local pivot header blames \
                 genesis or earlier (blame = {})",
                witness, blame
            );
            return Ok(false);
        }

        Ok(true)
    }

    pub fn receive(
        &self, peer: &NodeId, id: RequestId,
        witnesses: impl Iterator<Item = WitnessInfoWithHeight>,
    ) -> Result<()> {
        for item in witnesses {
            trace!("Validating witness info {:?}", item);

            match self.sync_manager.check_if_requested(
                peer,
                id,
                &item.height,
            )? {
                None => continue,
                Some(_) => self.validate_and_store(item)?,
            };
        }

        Ok(())
    }

    #[inline]
    pub fn validate_and_store(
        &self, item: WitnessInfoWithHeight,
    ) -> Result<()> {
        let witness = item.height;
        let assignment = self.in_flight.read().get(&witness).copied();
        // Validate without blocking queries or the witness worker.
        let validation = self.validate_witness_info(&item);
        self.finish_witness_info(assignment, item, validation)
    }

    fn finish_witness_info(
        &self, assignment: Option<WitnessAssignment>,
        item: WitnessInfoWithHeight, validation: Result<bool>,
    ) -> Result<()> {
        let witness = item.height;
        let mut in_flight = self.in_flight.write();
        let current = in_flight.get(&witness).filter(|a| a.witness == witness);
        if current.is_some() && current != assignment.as_ref() {
            // The new assignment may share this network request. Leave it
            // tracked for a response or a timeout retry.
            return Ok(());
        }
        if current.is_none() || !validation? {
            self.sync_manager.remove_in_flight(&witness);
            return Ok(());
        }

        for (index, state_root) in
            item.state_root_hashes.into_iter().enumerate()
        {
            let height = witness - index as u64;
            // A later notification may have reassigned just part of the range.
            if in_flight.get(&height).map(|a| a.witness) != Some(witness) {
                continue;
            }
            let roots = BlamedHeaderVerifiedRoots {
                deferred_state_root: state_root,
                deferred_receipts_root: item.receipt_hashes[index],
                deferred_logs_bloom_hash: item.bloom_hashes[index],
            };
            self.data_man
                .insert_blamed_header_verified_roots(height, roots);
            in_flight.remove(&height);
        }
        self.sync_manager.remove_in_flight(&witness);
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
        Error, Peers, UniqueId, WitnessInfoWithHeight, Witnesses,
        DEFERRED_STATE_EPOCH_COUNT, H256,
    };
    use crate::{
        block_data_manager::DbType, pow::pow_quality_to_hash,
        sync::utils::initialize_synchronization_graph,
    };
    use cfx_parameters::consensus::GENESIS_GAS_LIMIT;
    use primitives::BlockHeaderBuilder;
    use std::sync::Arc;

    #[test]
    fn serves_only_available_roots() {
        let db = tempfile::tempdir().unwrap();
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
        let ordinary_height = DEFERRED_STATE_EPOCH_COUNT;
        let witness_height = ordinary_height + 1;
        let own_roots = [1, 2, 3].map(H256::repeat_byte);
        let verified_roots = [4, 5, 6].map(H256::repeat_byte);
        let corrected_roots = [7, 8, 9].map(H256::repeat_byte);
        let proof = |i: usize| vec![verified_roots[i], corrected_roots[i]];
        let response = WitnessInfoWithHeight {
            height: witness_height,
            state_root_hashes: proof(0),
            receipt_hashes: proof(1),
            bloom_hashes: proof(2),
        };
        let commitments = [0, 1, 2].map(|i| {
            BlockHeaderBuilder::compute_blame_state_root_vec_root(proof(i))
        });
        let difficulty = *genesis.block_header.difficulty();
        let mut parent = genesis.hash();
        for height in 1..=witness_height {
            let roots = if height == witness_height {
                commitments
            } else {
                own_roots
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
                .with_blame(u32::from(height == witness_height))
                .build();
            header.pow_hash =
                Some(pow_quality_to_hash(&difficulty, &header.nonce()));
            parent = header.compute_hash();
            data_man.insert_block_header(parent, Arc::new(header), false);
            consensus.on_new_block(&parent);
        }

        let peers = Arc::new(Peers::new());
        let peer = super::NodeId::default();
        peers.insert(peer);
        let witnesses =
            Witnesses::new(consensus, peers, Arc::new(UniqueId::new()));
        *witnesses.height_of_latest_verified_header.write() = witness_height;

        let root_hashes = |epoch| {
            witnesses.root_hashes_of(epoch).map(|roots| {
                [
                    roots.state_root_hash,
                    roots.receipts_root_hash,
                    roots.logs_bloom_hash,
                ]
            })
        };

        assert_eq!(root_hashes(0).unwrap(), own_roots);
        witnesses.update_witness(ordinary_height, Some(witness_height));
        assert!(matches!(
            root_hashes(0),
            Err(Error::WitnessUnavailable { epoch: 0 })
        ));
        assert!(matches!(
            root_hashes(2),
            Err(Error::WitnessUnavailable { epoch: 2 })
        ));

        // The worker can invalidate just the lower height during validation.
        let assignment =
            witnesses.in_flight.read().get(&witness_height).copied();
        let validation = witnesses.validate_witness_info(&response);
        witnesses.update_witness(ordinary_height, None);
        witnesses
            .finish_witness_info(assignment, response.clone(), validation)
            .unwrap();
        assert_eq!(root_hashes(0).unwrap(), own_roots);
        assert_eq!(root_hashes(1).unwrap(), verified_roots);

        witnesses.update_witness(witness_height, None);
        assert!(matches!(
            root_hashes(1),
            Err(Error::WitnessUnavailable { epoch: 1 })
        ));

        // Even a new assignment at the same height supersedes the old proof.
        witnesses.update_witness(ordinary_height, Some(witness_height));
        witnesses.sync_manager.sync(1, 1, |_, heights| {
            assert_eq!(heights, vec![witness_height]);
            Ok(Some(1))
        });
        let assignment =
            witnesses.in_flight.read().get(&witness_height).copied();
        let validation = witnesses.validate_witness_info(&response);
        witnesses.update_witness(ordinary_height, Some(witness_height));
        witnesses
            .finish_witness_info(assignment, response.clone(), validation)
            .unwrap();
        assert!(data_man
            .verified_blamed_roots_by_height(ordinary_height)
            .is_none());
        assert!(data_man
            .verified_blamed_roots_by_height(witness_height)
            .is_none());
        assert!(matches!(
            root_hashes(1),
            Err(Error::WitnessUnavailable { epoch: 1 })
        ));
        assert_eq!(witnesses.sync_manager.num_in_flight(), 1);
        witnesses
            .receive(&peer, 1, std::iter::once(response.clone()))
            .unwrap();
        assert_eq!(witnesses.sync_manager.num_in_flight(), 0);
        assert_eq!(root_hashes(0).unwrap(), corrected_roots);
        assert_eq!(root_hashes(1).unwrap(), verified_roots);

        // A pending height takes precedence over a previously verified row.
        witnesses.update_witness(ordinary_height, Some(witness_height));
        assert!(matches!(
            root_hashes(1),
            Err(Error::WitnessUnavailable { epoch: 1 })
        ));

        // A completed validation cannot restore rows the worker invalidated.
        let assignment =
            witnesses.in_flight.read().get(&witness_height).copied();
        let validation = witnesses.validate_witness_info(&response);
        witnesses.update_witness(ordinary_height, None);
        witnesses.update_witness(witness_height, None);
        witnesses
            .finish_witness_info(assignment, response, validation)
            .unwrap();
        assert_eq!(root_hashes(0).unwrap(), own_roots);
        assert!(data_man
            .verified_blamed_roots_by_height(witness_height)
            .is_none());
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
