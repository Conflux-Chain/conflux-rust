// Copyright 2019 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use super::*;
use crate::{
    block_data_manager::block_data_types::BlamedHeaderVerifiedRoots,
    channel::BlameVerification,
    light_protocol::{
        error::handle,
        message::{
            StateEntryProof, StateKey, StorageRootKey, StorageRootProof,
        },
    },
    sync::utils::initialize_light_graph,
};
use network::{
    node_table::NodeId, Error as NetworkError, HandlerWorkType, ProtocolId,
    SessionId, UpdateNodeOperation,
};
use primitives::{BlockHeaderBuilder, MptValue, StateRoot};
use priority_send_queue::SendQueuePriority;
use std::cell::Cell;

fn service(db: &tempfile::TempDir) -> QueryService {
    let notifications = Notifications::init();
    let (graph, consensus) = initialize_light_graph(
        db.path().to_str().unwrap(),
        notifications.clone(),
    );
    let network = NetworkService::new(network::NetworkConfiguration::new(
        1,
        Default::default(),
    ));
    QueryService::new(
        consensus,
        graph,
        Arc::new(network),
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
    )
}

#[test]
fn combined_query_checks_the_epoch_resolved_before_a_rewind() {
    let db = tempfile::tempdir().unwrap();
    let query = service(&db);
    let witnesses = &query.handler.witnesses;
    let height = DEFERRED_STATE_EPOCH_COUNT + 2;
    witnesses.update_witness(BlameVerification::CoveredThrough(height));

    let revision = query.current_revision();
    let epoch = query
        .get_height_from_epoch_number(EpochNumber::LatestState)
        .unwrap();
    assert_eq!(epoch, 2);
    witnesses
        .decisions
        .send(BlameVerification::RevertFrom(height));

    // Resolving latest again would silently change the second lookup.
    assert_eq!(query.get_latest_verifiable_epoch_number().unwrap(), 1);
    assert!(query.check_revision(revision, epoch).is_err());
    query.check_revision(revision, epoch - 1).unwrap();
}

#[test]
fn missing_witness_does_not_penalize_state_or_storage_peers() {
    let db = tempfile::tempdir().unwrap();
    let query = service(&db);
    let handler = &query.handler;
    let current = u64::from(query.ledger.snapshot_epoch_count()) + 1;

    // The current root is verified but its previous snapshot (epoch 1) is
    // pending.
    let first = DEFERRED_STATE_EPOCH_COUNT + 1;
    handler
        .witnesses
        .update_witness(BlameVerification::Witness {
            first,
            header: Arc::new(
                BlockHeaderBuilder::new()
                    .with_height(first)
                    .with_blame(1)
                    .build(),
            ),
        });
    let height = current + DEFERRED_STATE_EPOCH_COUNT;
    query
        .consensus
        .data_manager()
        .insert_blamed_header_verified_roots(
            height,
            BlamedHeaderVerifiedRoots {
                deferred_state_root: StateRoot::default()
                    .compute_state_root_hash(),
                deferred_receipts_root: H256::zero(),
                deferred_logs_bloom_hash: H256::zero(),
            },
        );
    handler
        .witnesses
        .update_witness(BlameVerification::CoveredThrough(height));

    let io = RecordRemoval::default();
    for (epoch, invalid) in [(1, false), (current, false), (current, true)] {
        let mut state_root = StateRoot::default();
        if invalid {
            state_root.snapshot_root = H256::repeat_byte(1);
        }
        let prev_snapshot_state_root =
            (epoch == current).then(StateRoot::default);
        let entry = handler.state_entries.validate_and_store(
            StateKey {
                epoch,
                key: vec![1],
            },
            None,
            StateEntryProof {
                state_root: state_root.clone(),
                prev_snapshot_state_root: prev_snapshot_state_root.clone(),
                ..Default::default()
            },
        );
        let storage = handler.storage_roots.validate_and_store(
            StorageRootKey {
                epoch,
                address: H160::zero(),
            },
            StorageRoot {
                delta: MptValue::None,
                intermediate: MptValue::None,
                snapshot: None,
            },
            StorageRootProof {
                state_root,
                prev_snapshot_state_root,
                ..Default::default()
            },
        );

        for (id, result) in [
            (msgid::STATE_ENTRIES, entry),
            (msgid::STORAGE_ROOTS, storage),
        ] {
            handle(&io, &NodeId::default(), id, &result.unwrap_err());
            assert_eq!(io.0.take(), invalid);
        }
    }
}

#[derive(Default)]
struct RecordRemoval(Cell<bool>);

impl NetworkContext for RecordRemoval {
    fn disconnect_peer(
        &self, _: &NodeId, op: Option<UpdateNodeOperation>, _: &str,
    ) {
        assert!(matches!(op, Some(UpdateNodeOperation::Remove)));
        assert!(!self.0.replace(true));
    }

    fn disconnect_session(
        &self, peer: &NodeId, _: &SessionId, op: Option<UpdateNodeOperation>,
        reason: &str,
    ) {
        self.disconnect_peer(peer, op, reason);
    }

    fn get_protocol(&self) -> ProtocolId { LIGHT_PROTOCOL_ID }

    fn is_current_session(&self, _: &NodeId) -> bool { true }

    fn get_peer_connection_origin(&self, _: &NodeId) -> Option<bool> { None }

    fn send(
        &self, _: &NodeId, _: Option<&SessionId>, _: Vec<u8>,
        _: ProtocolVersion, _: ProtocolVersion, _: SendQueuePriority,
    ) -> Result<(), NetworkError> {
        unreachable!()
    }

    fn register_timer(
        &self, _: usize, _: Duration,
    ) -> Result<(), NetworkError> {
        unreachable!()
    }

    fn dispatch_work(&self, _: HandlerWorkType) { unreachable!() }

    fn insert_peer_node_tag(&self, _: NodeId, _: &str, _: &str) {
        unreachable!()
    }

    fn is_peer_self(&self, _: &NodeId) -> bool { false }

    fn self_node_id(&self) -> NodeId { NodeId::default() }
}
