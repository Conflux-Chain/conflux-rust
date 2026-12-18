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
    NetworkProtocolHandler, NetworkService, UpdateNodeOperation,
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
    // TODO(lpl): Only keep AccountAddress?
    pos_public_key: Option<(ConsensusPublicKey, ConsensusVRFPublicKey)>,
}

impl PeerState {
    pub fn new(
        id: NodeId,
        pos_public_key: Option<(ConsensusPublicKey, ConsensusVRFPublicKey)>,
    ) -> Self {
        Self { id, pos_public_key }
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
    session: Option<Arc<RwLock<PeerState>>>,
    encoded_len: usize,
}

impl<'a> Context<'a> {
    pub(super) fn enqueue_consensus(
        &self, msg: ConsensusMsg,
    ) -> Result<(), Error> {
        self.manager.enqueue_remote(
            &self.peer_hash,
            self.session.as_ref().ok_or(Error::UnknownPeer)?,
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

    pub fn get_peer_account_address(&self) -> Result<AccountAddress, Error> {
        self.manager
            .peers
            .get(&self.peer_hash)
            .ok_or(Error::UnknownPeer)?
            .read()
            .account_address()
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

impl HotStuffSynchronizationProtocol {
    fn register_peer(
        &self, hash: H256, id: NodeId,
        keys: Option<(ConsensusPublicKey, ConsensusVRFPublicKey)>,
    ) {
        let state = Arc::new(RwLock::new(PeerState::new(id, keys)));
        let retired = {
            let mut peers = self.peers.0.write();
            peers.insert(hash, state).and_then(|_| {
                self.consensus_network_task.consensus_inbox.take_peer(id)
            })
        };
        drop(retired);
    }

    fn unregister_peer(
        &self, hash: &H256, id: NodeId,
    ) -> Option<Arc<RwLock<PeerState>>> {
        let (state, retired) = {
            let mut peers = self.peers.0.write();
            let state = peers.remove(hash)?;
            (
                state,
                self.consensus_network_task.consensus_inbox.take_peer(id),
            )
        };
        drop(retired);
        Some(state)
    }

    fn enqueue_remote(
        &self, hash: &H256, original: &Arc<RwLock<PeerState>>,
        encoded_len: usize, msg: ConsensusMsg,
    ) -> Result<(), Error> {
        // Keep the session check and admission atomic with unregister/replace.
        // Ownership of unused payloads leaves this scope before they drop.
        let result = {
            let peers = self.peers.0.read();
            if !peers
                .get(hash)
                .is_some_and(|peer| Arc::ptr_eq(peer, original))
            {
                return Ok(());
            }
            let (id, account) = {
                let state = original.read();
                (state.id, state.account_address()?)
            };
            self.consensus_network_task.consensus_inbox.enqueue_remote(
                id,
                encoded_len,
                account,
                msg,
            )
        };
        result.map(drop).map_err(|(err, _msg)| err)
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

        if disconnect {
            io.disconnect_peer(peer, op, reason.as_str());
        }
    }

    fn dispatch_message(
        &self, io: &dyn NetworkContext, peer: &NodeId, msg_id: MsgId,
        msg: &[u8],
    ) -> Result<(), Error> {
        trace!("Dispatching message: peer={:?}, msg_id={:?}", peer, msg_id);
        let (peer_hash, session) = if !io.is_peer_self(peer) {
            if *peer == NodeId::default() {
                return Err(Error::UnknownPeer);
            }
            let hash = keccak(peer);
            (hash, Some(self.peers.get(&hash).ok_or(Error::UnknownPeer)?))
        } else {
            (self.own_node_hash, self.peers.get(&self.own_node_hash))
        };

        let ctx = Context {
            peer_hash,
            peer: *peer,
            io,
            manager: self,
            session,
            encoded_len: msg.len(),
        };

        if !handle_serialized_message(msg_id, &ctx, msg)? {
            warn!("Unknown message: peer={:?} msgid={:?}", peer, msg_id);
            let reason =
                format!("unknown sync protocol message id {:?}", msg_id);
            io.disconnect_peer(
                peer,
                Some(UpdateNodeOperation::Remove),
                reason.as_str(),
            );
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
        let len = raw.len();
        if len < 2 {
            // Empty message.
            return self.handle_error(
                io,
                peer,
                msgid::INVALID,
                Error::InvalidMessageFormat.into(),
            );
        }

        let msg_id = raw[len - 1];
        debug!("on_message: peer={:?}, msgid={:?}", peer, msg_id);

        let msg = &raw[0..raw.len() - 1];
        self.dispatch_message(io, peer, msg_id.into(), msg)
            .unwrap_or_else(|e| self.handle_error(io, peer, msg_id.into(), e));
    }

    fn on_peer_connected(
        &self, io: &dyn NetworkContext, node_id: &NodeId,
        _peer_protocol_version: ProtocolVersion,
        pos_public_key: Option<(ConsensusPublicKey, ConsensusVRFPublicKey)>,
    ) {
        if io.get_peer_connection_origin(node_id).is_none() {
            debug!("Peer does not exist when just connected");
            return;
        }
        let peer_hash = keccak(node_id);

        // Unconditionally replace any existing entry. The network layer
        // already serializes session conflicts via update_ingress_node_id
        // and calls on_peer_disconnected before on_peer_connected; any
        // entry observed here is a stale leftover from a thread race
        // between simultaneous connections to the same peer.
        self.register_peer(peer_hash, *node_id, pos_public_key.clone());
        self.request_manager.on_peer_connected(node_id);

        if let Some(public_key) = pos_public_key {
            self.pos_peer_mapping.write().insert(
                from_consensus_public_key(&public_key.0, &public_key.1),
                peer_hash,
            );
            let event = NetworkEvent::PeerConnected;
            if let Err(e) = self
                .mempool_network_task
                .network_events_tx
                .push((*node_id, discriminant(&event)), (*node_id, event))
            {
                warn!("error sending PeerConnected: e={:?}", e);
            }
        } else {
            info!(
                "pos public key is not provided for peer peer_hash={:?}",
                peer_hash
            );
        }

        debug!(
            "hsb on_peer_connected: peer {:?}, peer_hash {:?}, peer count {}",
            node_id,
            peer_hash,
            self.peers.len()
        );
    }

    fn on_peer_disconnected(&self, io: &dyn NetworkContext, peer: &NodeId) {
        let peer_hash = keccak(*peer);
        if let Some(peer_state) = self.unregister_peer(&peer_hash, *peer) {
            if let Some(pos_public_key) = &peer_state.read().pos_public_key {
                self.pos_peer_mapping.write().remove(
                    &from_consensus_public_key(
                        &pos_public_key.0,
                        &pos_public_key.1,
                    ),
                );
            }
        }
        // notify pos mempool
        let event = NetworkEvent::PeerDisconnected;
        if let Err(e) = self
            .mempool_network_task
            .network_events_tx
            .push((*peer, discriminant(&event)), (*peer, event))
        {
            warn!("error sending PeerDisconnected: e={:?}", e);
        }

        self.request_manager.on_peer_disconnected(io, peer);
        debug!(
            "hsb on_peer_disconnected: peer={}, peer count {}",
            peer,
            self.peers.len()
        );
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
mod consensus_queue_tests {
    use super::*;
    use diem_types::validator_signer::ValidatorSigner;
    use futures::{FutureExt, StreamExt};

    #[test]
    fn disconnect_and_replacement_release_pending_messages_and_reject_stale_decodes(
    ) {
        let (task, mut rx) = ConsensusNetworkTask::new();
        let protocol = HotStuffSynchronizationProtocol::new(
            H256::zero(),
            task,
            MempoolNetworkTask::new().0,
            ProtocolConfiguration::default(),
        );
        let id = NodeId::from([1; 64]);
        let hash = keccak(id);
        let signer = ValidatorSigner::from_int(1);
        let keys =
            Some((signer.public_key(), signer.vrf_public_key().unwrap()));
        let request = |end_epoch| {
            ConsensusMsg::EpochRetrievalRequest(Box::new(
                EpochRetrievalRequest {
                    start_epoch: 0,
                    end_epoch,
                },
            ))
        };
        let enqueue = |session, end_epoch| {
            let msg = request(end_epoch);
            protocol
                .enqueue_remote(
                    &hash,
                    session,
                    bcs::to_bytes(&msg).unwrap().len(),
                    msg,
                )
                .unwrap();
        };

        protocol.register_peer(hash, id, keys.clone());
        let first = protocol.peers.get(&hash).unwrap();
        enqueue(&first, 1);
        protocol.unregister_peer(&hash, id);
        enqueue(&first, 2);
        assert!(rx.consensus_messages.next().now_or_never().is_none());

        protocol.register_peer(hash, id, keys.clone());
        let second = protocol.peers.get(&hash).unwrap();
        enqueue(&second, 3);
        protocol.register_peer(hash, id, keys);
        assert!(rx.consensus_messages.next().now_or_never().is_none());
        let current = protocol.peers.get(&hash).unwrap();
        enqueue(&current, 4);
        enqueue(&first, 5);
        enqueue(&second, 6);
        let (_, msg) = rx
            .consensus_messages
            .next()
            .now_or_never()
            .flatten()
            .unwrap();
        let ConsensusMsg::EpochRetrievalRequest(req) = msg else {
            panic!("expected epoch request")
        };
        assert_eq!(req.end_epoch, 4);
        assert!(rx.consensus_messages.next().now_or_never().is_none());
    }
}
