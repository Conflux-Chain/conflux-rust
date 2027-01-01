// Copyright 2019-2020 Conflux Foundation. All rights reserved.
// TreeGraph is free software and distributed under Apache License 2.0.
// See https://www.apache.org/licenses/LICENSE-2.0

use std::{collections::HashMap, fmt::Debug, mem::discriminant, sync::Arc};

use keccak_hash::keccak;
use parking_lot::RwLock;
use serde::Deserialize;

use cfx_types::H256;
use consensus_types::{
    epoch_retrieval::EpochRetrievalRequest, proposal_msg::ProposalMsg,
    sync_info::SyncInfo, vote_msg::VoteMsg,
};
use diem_types::{
    account_address::{from_consensus_public_key, AccountAddress},
    epoch_change::EpochChangeProof,
    validator_config::{ConsensusPublicKey, ConsensusVRFPublicKey},
};
use network::{
    node_table::NodeId, service::ProtocolVersion, NetworkContext,
    NetworkProtocolHandler, NetworkService, SessionId, UpdateNodeOperation,
};

use crate::{
    message::{Message, MsgId},
    pos::{
        consensus::network::{
            ConsensusMsg, NetworkTask as ConsensusNetworkTask,
        },
        mempool::network::{MempoolSyncMsg, NetworkTask as MempoolNetworkTask},
        protocol::{
            message::{
                block_retrieval::BlockRetrievalRpcRequest,
                block_retrieval_response::BlockRetrievalRpcResponse, msgid,
            },
            network_event::NetworkEvent,
            request_manager::{
                request_handler::AsAny, RequestManager, RequestMessage,
            },
        },
    },
    sync::{Error, ProtocolConfiguration, CHECK_RPC_REQUEST_TIMER},
};

use super::{HSB_PROTOCOL_ID, HSB_PROTOCOL_VERSION};

type TimerToken = usize;

#[derive(Default)]
pub struct PeerState {
    id: NodeId,
    session_id: SessionId,
    // TODO(lpl): Only keep AccountAddress?
    pos_public_key: Option<(ConsensusPublicKey, ConsensusVRFPublicKey)>,
}

impl PeerState {
    pub fn new(
        id: NodeId, session_id: SessionId,
        pos_public_key: Option<(ConsensusPublicKey, ConsensusVRFPublicKey)>,
    ) -> Self {
        Self {
            id,
            session_id,
            pos_public_key,
        }
    }

    pub fn set_pos_public_key(
        &mut self,
        pos_public_key: Option<(ConsensusPublicKey, ConsensusVRFPublicKey)>,
    ) {
        self.pos_public_key = pos_public_key
    }

    pub fn get_id(&self) -> NodeId { self.id }

    fn account_address(&self) -> Result<AccountAddress, Error> {
        let (key, vrf_key) =
            self.pos_public_key.as_ref().ok_or(Error::UnknownPeer)?;
        Ok(from_consensus_public_key(key, vrf_key))
    }
}

#[derive(Default)]
pub struct Peers(RwLock<HashMap<H256, Arc<RwLock<PeerState>>>>);

impl Peers {
    pub fn new() -> Peers { Self::default() }

    pub fn get(&self, peer: &H256) -> Option<Arc<RwLock<PeerState>>> {
        self.0.read().get(peer).cloned()
    }

    pub fn len(&self) -> usize { self.0.read().len() }

    pub fn is_empty(&self) -> bool { self.0.read().is_empty() }

    pub fn contains(&self, peer: &H256) -> bool {
        self.0.read().contains_key(peer)
    }

    pub fn all_peers_satisfying<F>(&self, mut predicate: F) -> Vec<H256>
    where F: FnMut(&mut PeerState) -> bool {
        self.0
            .read()
            .iter()
            .filter_map(|(id, state)| {
                if predicate(&mut *state.write()) {
                    Some(*id)
                } else {
                    None
                }
            })
            .collect()
    }

    pub fn fold<B, F>(&self, init: B, f: F) -> B
    where F: FnMut(B, &Arc<RwLock<PeerState>>) -> B {
        self.0.write().values().fold(init, f)
    }
}

pub struct Context<'a> {
    pub io: &'a dyn NetworkContext,
    pub peer: NodeId,
    pub peer_hash: H256,
    pub manager: &'a HotStuffSynchronizationProtocol,
    encoded_len: usize,
}

impl<'a> Context<'a> {
    pub(super) fn enqueue_consensus(
        &self, msg: ConsensusMsg,
    ) -> Result<(), Error> {
        self.manager.enqueue_remote(
            &self.peer_hash,
            self.io.session_id().ok_or(Error::UnknownPeer)?,
            self.encoded_len,
            msg,
        )
    }

    pub fn match_request(
        &self, request_id: u64,
    ) -> Result<RequestMessage, Error> {
        self.manager
            .request_manager
            .match_request(self.io, &self.peer, request_id)
    }

    pub fn send_response(&self, response: &dyn Message) -> Result<(), Error> {
        response.send(self.io, &self.peer)?;
        Ok(())
    }
}

pub struct HotStuffSynchronizationProtocol {
    pub protocol_config: ProtocolConfiguration,
    pub own_node_hash: H256,
    pub peers: Arc<Peers>,
    pub request_manager: Arc<RequestManager>,
    pub consensus_network_task: ConsensusNetworkTask,
    pub mempool_network_task: MempoolNetworkTask,
    pub pos_peer_mapping: RwLock<HashMap<AccountAddress, H256>>,
}

enum PeerChange {
    Connect(Option<(ConsensusPublicKey, ConsensusVRFPublicKey)>),
    Disconnect,
}

impl HotStuffSynchronizationProtocol {
    fn update_peer(
        &self, io: &dyn NetworkContext, id: NodeId, change: PeerChange,
    ) {
        let Some(session) = io.session_id() else {
            return;
        };
        let hash = keccak(id);
        // Serialize lifecycle changes in the same order as send_to: routes
        // before peers. A late disconnect must leave the new session alone.
        let mut routes = self.pos_peer_mapping.write();
        // The disconnect callback may already have finished before we took
        // the lifecycle lock. A later disconnect will take the same lock.
        if matches!(change, PeerChange::Connect(_))
            && !io.is_current_session(&id)
        {
            return;
        }
        let mut peers = self.peers.0.write();
        let (old, current) = match change {
            PeerChange::Connect(keys) => {
                let state = Arc::new(RwLock::new(PeerState::new(
                    id,
                    session.clone(),
                    keys,
                )));
                (peers.insert(hash, state.clone()), Some(state))
            }
            PeerChange::Disconnect => {
                if !peers
                    .get(&hash)
                    .is_some_and(|p| &p.read().session_id == session)
                {
                    return;
                }
                (peers.remove(&hash), None)
            }
        };
        let retired = old.as_ref().and_then(|_| {
            self.consensus_network_task.consensus_inbox.take_peer(id)
        });
        drop(peers);

        // Replacement must retire the old route and requests even if the
        // previous connection's disconnect callback has not run yet.
        let previous =
            old.as_ref().and_then(|p| p.read().account_address().ok());
        if let Some(address) = previous {
            if routes.get(&address) == Some(&hash) {
                routes.remove(&address);
            }
        }
        let requests =
            old.and_then(|_| self.request_manager.take_peer_requests(&id));
        if current.is_some() {
            self.request_manager.on_peer_connected(&id, session);
        }
        let account = current.and_then(|p| p.read().account_address().ok());
        if let Some(address) = account {
            routes.insert(address, hash);
        }
        // Mempool tracks PoS connectivity by NodeId across replacements.
        if previous.is_some() != account.is_some() {
            let event = if account.is_some() {
                NetworkEvent::PeerConnected
            } else {
                NetworkEvent::PeerDisconnected
            };
            if let Err(e) = self
                .mempool_network_task
                .network_events_tx
                .push((id, discriminant(&event)), (id, event))
            {
                warn!("error sending peer event: e={:?}", e);
            }
        }
        drop(routes);
        drop(retired);
        if let Some(requests) = requests {
            for mut msg in requests {
                msg.request.notify_error(Error::RpcCancelledByDisconnection);
            }
        }
    }

    // Keep session validation and admission atomic with peer replacement.
    // The caller handles any discarded payloads after the read guard drops.
    pub(super) fn with_current_peer<T>(
        &self, hash: &H256, session: &SessionId,
        admit: impl FnOnce(NodeId, AccountAddress) -> T,
    ) -> Result<Option<T>, Error> {
        let peers = self.peers.0.read();
        let Some(peer) = peers.get(hash) else {
            return Ok(None);
        };
        let (id, account) = {
            let state = peer.read();
            if &state.session_id != session {
                return Ok(None);
            }
            (state.id, state.account_address()?)
        };
        Ok(Some(admit(id, account)))
    }

    fn enqueue_remote(
        &self, hash: &H256, session_id: &SessionId, encoded_len: usize,
        msg: ConsensusMsg,
    ) -> Result<(), Error> {
        self.with_current_peer(hash, session_id, |id, account| {
            self.consensus_network_task.consensus_inbox.enqueue_remote(
                id,
                encoded_len,
                account,
                msg,
            )
        })?
        .transpose()
        .map(drop)
        .map_err(|(err, _msg)| err)
    }

    pub fn new(
        own_node_hash: H256, consensus_network_task: ConsensusNetworkTask,
        mempool_network_task: MempoolNetworkTask,
        protocol_config: ProtocolConfiguration,
    ) -> Self {
        let request_manager = Arc::new(RequestManager::new(&protocol_config));
        HotStuffSynchronizationProtocol {
            protocol_config,
            own_node_hash,
            peers: Arc::new(Peers::new()),
            request_manager,
            consensus_network_task,
            mempool_network_task,
            pos_peer_mapping: RwLock::new(Default::default()),
        }
    }

    pub fn with_peers(
        protocol_config: ProtocolConfiguration, own_node_hash: H256,
        consensus_network_task: ConsensusNetworkTask,
        mempool_network_task: MempoolNetworkTask, peers: Arc<Peers>,
    ) -> Self {
        let request_manager = Arc::new(RequestManager::new(&protocol_config));
        HotStuffSynchronizationProtocol {
            protocol_config,
            own_node_hash,
            peers,
            request_manager,
            consensus_network_task,
            mempool_network_task,
            pos_peer_mapping: RwLock::new(Default::default()),
        }
    }

    pub fn register(
        self: Arc<Self>, network: Arc<NetworkService>,
    ) -> Result<(), String> {
        network
            .register_protocol(self, HSB_PROTOCOL_ID, HSB_PROTOCOL_VERSION)
            .map_err(|e| {
                format!(
                    "failed to register HotStuffSynchronizationProtocol: {:?}",
                    e
                )
            })
    }

    pub fn remove_expired_flying_request(&self, io: &dyn NetworkContext) {
        self.request_manager.process_timeout_requests(io);
        self.request_manager.resend_waiting_requests(io);
    }

    fn handle_error(
        &self, io: &dyn NetworkContext, peer: &NodeId, msg_id: MsgId, e: Error,
    ) {
        let mut disconnect = true;
        let mut warn = false;
        let reason = format!("{}", e);
        let error_reason = format!("{:?}", e);
        let mut op = None;

        // NOTE, DO NOT USE WILDCARD IN THE FOLLOWING MATCH STATEMENT!
        // COMPILER WILL HELP TO FIND UNHANDLED ERROR CASES.
        match e {
            Error::InvalidBlock => op = Some(UpdateNodeOperation::Demotion),
            Error::InvalidGetBlockTxn(_) => {
                op = Some(UpdateNodeOperation::Demotion)
            }
            Error::InvalidStatus(_) => op = Some(UpdateNodeOperation::Failure),
            Error::InvalidMessageFormat => {
                op = Some(UpdateNodeOperation::Remove)
            }
            Error::UnknownPeer => {
                warn = false;
                op = Some(UpdateNodeOperation::Failure)
            }
            // TODO handle the unexpected response case (timeout or real invalid
            // message type)
            Error::UnexpectedResponse => disconnect = true,
            Error::RequestNotFound => {
                warn = false;
                disconnect = false;
            }
            Error::InCatchUpMode(_) => {
                disconnect = false;
                warn = false;
            }
            Error::TooManyTrans => {}
            Error::InvalidTimestamp => op = Some(UpdateNodeOperation::Demotion),
            Error::InvalidSnapshotManifest(_) => {
                op = Some(UpdateNodeOperation::Demotion)
            }
            Error::InvalidSnapshotChunk(_) => {
                op = Some(UpdateNodeOperation::Demotion)
            }
            Error::AlreadyThrottled(_) => {
                op = Some(UpdateNodeOperation::Remove)
            }
            Error::EmptySnapshotChunk => disconnect = false,
            Error::Throttled(_, msg) => {
                disconnect = false;

                if let Err(e) = msg.send(io, peer) {
                    error!("failed to send throttled packet: {:?}", e);
                    disconnect = true;
                }
            }
            Error::Decoder(_) => op = Some(UpdateNodeOperation::Remove),
            Error::Io(_) => disconnect = false,
            Error::Network(kind) => match kind {
                network::Error::AddressParse => disconnect = false,
                network::Error::AddressResolve(_) => disconnect = false,
                network::Error::Auth => disconnect = false,
                network::Error::BadProtocol => {
                    op = Some(UpdateNodeOperation::Remove)
                }
                network::Error::BadAddr => disconnect = false,
                network::Error::Decoder(_) => {
                    op = Some(UpdateNodeOperation::Remove)
                }
                network::Error::Expired => disconnect = false,
                network::Error::Disconnect(_) => disconnect = false,
                network::Error::InvalidNodeId => disconnect = false,
                network::Error::OversizedPacket => disconnect = false,
                network::Error::Io(_) => disconnect = false,
                network::Error::Throttling(_) => disconnect = false,
                network::Error::SocketIo(_) => {
                    op = Some(UpdateNodeOperation::Failure)
                }
                network::Error::Msg(_) => {
                    op = Some(UpdateNodeOperation::Failure)
                }
                network::Error::MessageDeprecated { .. } => {
                    op = Some(UpdateNodeOperation::Failure)
                }
                network::Error::SendUnsupportedMessage { .. } => {
                    op = Some(UpdateNodeOperation::Failure)
                }
            },
            Error::Storage(_) => {}
            Error::Msg(_) => op = Some(UpdateNodeOperation::Failure),
            // Error::__Nonexhaustive {} => {
            //     op = Some(UpdateNodeOperation::Failure)
            // }
            Error::InternalError(_) => {}
            Error::RpcTimeout => {}
            Error::RpcCancelledByDisconnection => {}
            Error::UnexpectedMessage(_) => {
                op = Some(UpdateNodeOperation::Remove)
            }
            Error::NotSupported(_) => disconnect = false,
        }

        if warn {
            warn!(
                "Error while handling message, peer={}, msgid={:?}, error={}",
                peer, msg_id, error_reason
            );
        } else {
            debug!(
                "Minor error while handling message, peer={}, msgid={:?}, error={}",
                peer, msg_id, error_reason
            );
        }

        if let Some(session) = io.session_id().filter(|_| disconnect) {
            io.disconnect_session(peer, session, op, reason.as_str());
        }
    }

    fn dispatch_message(
        &self, io: &dyn NetworkContext, peer: &NodeId, msg_id: MsgId,
        raw: &[u8],
    ) -> Result<(), Error> {
        trace!("Dispatching message: peer={:?}, msg_id={:?}", peer, msg_id);
        let peer_hash = if !io.is_peer_self(peer) {
            if *peer == NodeId::default() {
                return Err(Error::UnknownPeer);
            }
            let hash = keccak(peer);
            // Work queued on the socket worker may outlive its connection.
            // Ignore stale frames without disconnecting the replacement.
            if !self.peers.get(&hash).is_some_and(|state| {
                Some(&state.read().session_id) == io.session_id()
            }) {
                return Ok(());
            }
            hash
        } else {
            self.own_node_hash
        };

        // Even a frame rejected before decoding must belong to the current
        // session.
        if raw.len() < 2 {
            return Err(Error::InvalidMessageFormat);
        }
        let msg = &raw[..raw.len() - 1];
        let ctx = Context {
            peer_hash,
            peer: *peer,
            io,
            manager: self,
            encoded_len: msg.len(),
        };

        if !handle_serialized_message(msg_id, &ctx, msg)? {
            warn!("Unknown message: peer={:?} msgid={:?}", peer, msg_id);
            let reason =
                format!("unknown sync protocol message id {:?}", msg_id);
            return Err(Error::UnexpectedMessage(reason));
        }

        Ok(())
    }
}

pub fn handle_serialized_message(
    id: MsgId, ctx: &Context, msg: &[u8],
) -> Result<bool, Error> {
    match id {
        msgid::PROPOSAL => handle_message::<ProposalMsg>(ctx, msg)?,
        msgid::VOTE => handle_message::<VoteMsg>(ctx, msg)?,
        msgid::SYNC_INFO => handle_message::<SyncInfo>(ctx, msg)?,
        msgid::BLOCK_RETRIEVAL => {
            handle_message::<BlockRetrievalRpcRequest>(ctx, msg)?
        }
        msgid::BLOCK_RETRIEVAL_RESPONSE => {
            handle_message::<BlockRetrievalRpcResponse>(ctx, msg)?
        }
        msgid::EPOCH_RETRIEVAL => {
            handle_message::<EpochRetrievalRequest>(ctx, msg)?
        }
        msgid::EPOCH_CHANGE => handle_message::<EpochChangeProof>(ctx, msg)?,
        msgid::CONSENSUS_MSG => handle_message::<ConsensusMsg>(ctx, msg)?,
        msgid::MEMPOOL_SYNC_MSG => handle_message::<MempoolSyncMsg>(ctx, msg)?,
        _ => return Ok(false),
    }
    Ok(true)
}

fn handle_message<'a, M>(ctx: &Context, msg: &'a [u8]) -> Result<(), Error>
where M: Deserialize<'a> + Handleable + Message {
    let msg: M = bcs::from_bytes(msg)?;
    let msg_id = msg.msg_id();
    let msg_name = msg.msg_name();
    let req_id = msg.get_request_id();

    trace!(
        "handle sync protocol message, peer = {:?}, id = {}, name = {}, request_id = {:?}",
        ctx.peer_hash, msg_id, msg_name, req_id,
    );

    // FIXME: add throttling.

    if let Err(e) = msg.handle(ctx) {
        info!(
            "failed to handle sync protocol message, peer = {}, id = {}, name = {}, request_id = {:?}, error_kind = {:?}",
            ctx.peer, msg_id, msg_name, req_id, e,
        );

        return Err(e);
    }

    Ok(())
}

impl NetworkProtocolHandler for HotStuffSynchronizationProtocol {
    fn minimum_supported_version(&self) -> ProtocolVersion {
        ProtocolVersion(0)
    }

    fn initialize(&self, io: &dyn NetworkContext) {
        io.register_timer(
            CHECK_RPC_REQUEST_TIMER,
            self.protocol_config.check_request_period,
        )
        .expect("Error registering check rpc request timer");
    }

    fn on_message(&self, io: &dyn NetworkContext, peer: &NodeId, raw: &[u8]) {
        let msg_id = raw
            .last()
            .copied()
            .map(MsgId::from)
            .unwrap_or(msgid::INVALID);
        self.dispatch_message(io, peer, msg_id, raw)
            .unwrap_or_else(|e| self.handle_error(io, peer, msg_id, e));
    }

    fn on_peer_connected(
        &self, io: &dyn NetworkContext, node_id: &NodeId,
        _peer_protocol_version: ProtocolVersion,
        pos_public_key: Option<(ConsensusPublicKey, ConsensusVRFPublicKey)>,
    ) {
        self.update_peer(io, *node_id, PeerChange::Connect(pos_public_key));
    }

    fn on_peer_disconnected(&self, io: &dyn NetworkContext, peer: &NodeId) {
        self.update_peer(io, *peer, PeerChange::Disconnect);
    }

    fn on_timeout(&self, io: &dyn NetworkContext, timer: TimerToken) {
        trace!("hsb protocol timeout: timer={:?}", timer);
        match timer {
            CHECK_RPC_REQUEST_TIMER => {
                self.remove_expired_flying_request(io);
            }
            _ => warn!("hsb protocol: unknown timer {} triggered.", timer),
        }
    }

    fn send_local_message(&self, _io: &dyn NetworkContext, _message: Vec<u8>) {
        todo!()
    }

    fn on_work_dispatch(&self, _io: &dyn NetworkContext, _work_type: u8) {
        todo!()
    }
}

pub trait Handleable {
    fn handle(self, ctx: &Context) -> Result<(), Error>;
}

pub trait RpcResponse: Send + Sync + Debug + AsAny {}

impl From<bcs::Error> for Error {
    fn from(_: bcs::Error) -> Self { Error::InvalidMessageFormat.into() }
}

impl From<anyhow::Error> for Error {
    fn from(error: anyhow::Error) -> Self {
        Error::InternalError(format!("{}", error)).into()
    }
}

#[cfg(test)]
pub(super) mod consensus_queue_tests {
    use super::*;
    use diem_types::validator_signer::ValidatorSigner;
    use futures::{FutureExt, StreamExt};

    #[derive(Default)]
    pub(in crate::pos::protocol) struct TestSession {
        id: Option<SessionId>,
        retired: std::cell::Cell<bool>,
        bound_sends: std::cell::Cell<usize>,
        disconnects: std::cell::Cell<usize>,
    }

    impl TestSession {
        fn connected() -> Self {
            Self {
                id: Some(SessionId::default()),
                ..Default::default()
            }
        }
    }

    impl NetworkContext for TestSession {
        fn session_id(&self) -> Option<&SessionId> { self.id.as_ref() }

        fn is_current_session(&self, _: &NodeId) -> bool {
            self.id.is_some() && !self.retired.get()
        }

        fn get_peer_connection_origin(&self, _: &NodeId) -> Option<bool> {
            Some(false)
        }

        fn is_peer_self(&self, _: &NodeId) -> bool { false }

        fn get_protocol(&self) -> network::ProtocolId { HSB_PROTOCOL_ID }

        fn self_node_id(&self) -> NodeId { NodeId::zero() }

        fn disconnect_peer(
            &self, _: &NodeId, _: Option<UpdateNodeOperation>, _: &str,
        ) {
            panic!("A frame must never trigger a node-wide disconnect");
        }

        fn disconnect_session(
            &self, _: &NodeId, session: &SessionId,
            _: Option<UpdateNodeOperation>, _: &str,
        ) {
            assert_eq!(Some(session), self.session_id());
            self.disconnects.set(self.disconnects.get() + 1);
        }

        fn send(
            &self, _: &NodeId, expected: Option<&SessionId>, _: Vec<u8>,
            _: ProtocolVersion, _: ProtocolVersion,
            _: priority_send_queue::SendQueuePriority,
        ) -> Result<(), network::Error> {
            if let Some(expected) = expected {
                if self.id.as_ref() != Some(expected) || self.retired.get() {
                    return Err(network::Error::Expired);
                }
                self.bound_sends.set(self.bound_sends.get() + 1);
            }
            Ok(())
        }

        fn register_timer(
            &self, _: TimerToken, _: std::time::Duration,
        ) -> Result<(), network::Error> {
            unreachable!()
        }

        fn dispatch_work(&self, _: network::HandlerWorkType) { unreachable!() }

        fn insert_peer_node_tag(&self, _: NodeId, _: &str, _: &str) {
            unreachable!()
        }
    }

    pub(in crate::pos::protocol) fn block_request(
        request_id: u64,
    ) -> BlockRetrievalRpcRequest {
        use consensus_types::block_retrieval::BlockRetrievalRequest;
        BlockRetrievalRpcRequest {
            request_id,
            request: BlockRetrievalRequest::new(
                diem_crypto::HashValue::zero(),
                1,
            ),
            is_empty: false,
            response_tx: None,
            timeout: std::time::Duration::from_secs(30),
        }
    }

    #[test]
    fn only_current_callbacks_handle_errors_and_complete_requests() {
        let (task, _rx) = ConsensusNetworkTask::new();
        let (mempool, _events) = MempoolNetworkTask::new();
        let protocol = HotStuffSynchronizationProtocol::new(
            H256::zero(),
            task,
            mempool,
            ProtocolConfiguration {
                max_inflight_request_count: 1,
                ..Default::default()
            },
        );
        let id = NodeId::from([1; 64]);
        let old = TestSession::connected();
        let current = TestSession::connected();
        for io in [&old, &current] {
            protocol.on_peer_connected(io, &id, HSB_PROTOCOL_VERSION, None);
            protocol.request_manager.request_with_delay(
                io,
                Box::new(block_request(0)),
                Some(id),
                None,
            );
        }

        // The second request waits for the first one's in-flight slot.
        protocol.request_manager.request_with_delay(
            &current,
            Box::new(block_request(1)),
            Some(id),
            None,
        );
        assert_eq!(current.bound_sends.get(), 1);
        // Model a response that entered the decoder before the reconnect.
        let complete = |io| protocol.request_manager.match_request(io, &id, 0);
        assert!(matches!(complete(&old), Err(Error::RequestNotFound)));
        assert!(complete(&current).is_ok());
        assert_eq!(current.bound_sends.get(), 2);
        protocol.on_message(&old, &id, &[]);
        assert_eq!(old.disconnects.get(), 0);
        protocol.on_message(&current, &id, &[]);
        assert_eq!(current.disconnects.get(), 1);
    }

    #[test]
    fn reconnect_ignores_old_frames_and_late_disconnects() {
        use consensus_types::block_retrieval::{
            BlockRetrievalResponse, BlockRetrievalStatus,
        };
        let (task, mut rx) = ConsensusNetworkTask::new();
        let (mempool, mut events) = MempoolNetworkTask::new();
        let protocol = HotStuffSynchronizationProtocol::new(
            H256::zero(),
            task,
            mempool,
            ProtocolConfiguration::default(),
        );
        let id = NodeId::from([1; 64]);
        let hash = keccak(id);
        let connect = |io: &TestSession, seed| {
            let signer = ValidatorSigner::random([seed; 32]);
            let keys = (signer.public_key(), signer.vrf_public_key().unwrap());
            let address = from_consensus_public_key(&keys.0, &keys.1);
            protocol.on_peer_connected(
                io,
                &id,
                HSB_PROTOCOL_VERSION,
                Some(keys),
            );
            address
        };
        let request = |end_epoch| {
            ConsensusMsg::EpochRetrievalRequest(Box::new(
                EpochRetrievalRequest {
                    start_epoch: 0,
                    end_epoch,
                },
            ))
        };
        let context = |io, encoded_len| Context {
            io,
            peer: id,
            peer_hash: hash,
            manager: &protocol,
            encoded_len,
        };
        let enqueue = |io, end_epoch| {
            let msg = request(end_epoch);
            context(io, bcs::to_bytes(&msg).unwrap().len())
                .enqueue_consensus(msg)
                .unwrap();
        };
        let retrieve = |io, request_id| {
            let req = block_request(request_id);
            let len = bcs::to_bytes(&req).unwrap().len();
            req.handle(&context(io, len)).unwrap();
        };
        let reply = || {
            BlockRetrievalResponse::new(
                BlockRetrievalStatus::IdNotFound,
                vec![],
            )
        };
        let old = TestSession::connected();
        let current = TestSession::connected();
        let first = connect(&old, 1);
        enqueue(&old, 1);
        retrieve(&old, 2);
        let second = connect(&current, 2);
        assert_ne!(first, second);
        // A connection callback can resume after its disconnect was handled.
        old.retired.set(true);
        protocol.on_peer_disconnected(&old, &id);
        connect(&old, 1);
        assert!(rx.consensus_messages.next().now_or_never().is_none());

        // A request already admitted before the reconnect keeps its original
        // destination even when the new connection reuses its request ID.
        let pending =
            rx.block_retrieval.next().now_or_never().flatten().unwrap();
        assert!(matches!(
            pending.respond(&current, reply()),
            Err(network::Error::Expired)
        ));
        enqueue(&current, 2);
        enqueue(&old, 3);
        // A retrieval already decoding on the old connection must not
        // displace the new connection's pending request.
        retrieve(&current, 2);
        retrieve(&old, 1);
        let retrieval =
            rx.block_retrieval.next().now_or_never().flatten().unwrap();
        assert_eq!(retrieval.request_id, 2);
        retrieval.respond(&current, reply()).unwrap();
        assert!(rx.block_retrieval.next().now_or_never().is_none());
        protocol.on_peer_disconnected(&old, &id);
        assert_eq!(
            *protocol.pos_peer_mapping.read(),
            HashMap::from([(second, hash)])
        );
        assert!(matches!(
            events.network_events.next().now_or_never(),
            Some(Some((_, NetworkEvent::PeerConnected)))
        ));
        assert!(events.network_events.next().now_or_never().is_none());
        let (_, msg) = rx
            .consensus_messages
            .next()
            .now_or_never()
            .flatten()
            .unwrap();
        let ConsensusMsg::EpochRetrievalRequest(req) = msg else {
            panic!("expected epoch request")
        };
        assert_eq!(req.end_epoch, 2);

        enqueue(&current, 4);
        protocol.on_peer_disconnected(&current, &id);
        enqueue(&current, 5);
        assert!(protocol.peers.is_empty());
        assert!(protocol.pos_peer_mapping.read().is_empty());
        assert!(rx.consensus_messages.next().now_or_never().is_none());
    }
}
