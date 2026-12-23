// Copyright 2019-2020 Conflux Foundation. All rights reserved.
// TreeGraph is free software and distributed under Apache License 2.0.
// See https://www.apache.org/licenses/LICENSE-2.0

use std::sync::Arc;

use anyhow::format_err;
use futures::channel::oneshot;

use cfx_types::H256;
use diem_types::account_address::AccountAddress;
use network::{node_table::NodeId, NetworkService};

use crate::{
    message::Message,
    pos::{
        consensus::network::{ConsensusMsg, IncomingBlockRetrievalRequest},
        protocol::{
            request_manager::Request,
            sync_protocol::{HotStuffSynchronizationProtocol, RpcResponse},
            HSB_PROTOCOL_ID,
        },
    },
};

/// The interface from Consensus to Networking layer.
///
/// This is a thin wrapper around a `NetworkSender<ConsensusMsg>`, so it is easy
/// to clone and send off to a separate task. For example, the rpc requests
/// return Futures that encapsulate the whole flow, from sending the request to
/// remote, to finally receiving the response and deserializing. It therefore
/// makes the most sense to make the rpc call on a separate async task, which
/// requires the `NetworkSender` to be `Clone` and `Send`.
#[derive(Clone)]
pub struct NetworkSender {
    /// network service
    pub network: Arc<NetworkService>,
    /// hotstuff protocol handler
    pub protocol_handler: Arc<HotStuffSynchronizationProtocol>,
}

/// Try every peer and report the first error once the batch is complete.
/// A successful send only means the local send call returned successfully.
fn send_batch(
    peers: impl IntoIterator<Item = NodeId>,
    mut send: impl FnMut(&NodeId) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    let mut attempted = 0usize;
    let mut failed = 0usize;
    let mut first_error = None;
    for peer in peers {
        attempted += 1;
        if let Err(err) = send(&peer) {
            failed += 1;
            first_error.get_or_insert((peer, err));
        }
    }
    if let Some((peer, err)) = first_error {
        return Err(err.context(format!(
            "failed to send to {failed} of {attempted} PoS peers, first failure: {peer:?}"
        )));
    }
    Ok(())
}

impl NetworkSender {
    fn peer_id(&self, peer_hash: &H256) -> Option<NodeId> {
        let Some(peer) = self.protocol_handler.peers.get(peer_hash) else {
            warn!("peer_hash {:?} does not exist", peer_hash);
            return None;
        };
        let id = peer.read().get_id();
        Some(id)
    }

    fn recipient_id(&self, recipient: AccountAddress) -> Option<NodeId> {
        let routes = self.protocol_handler.pos_peer_mapping.read();
        let Some(hash) = routes.get(&recipient) else {
            warn!("recipient {:?} has been removed", recipient);
            return None;
        };
        self.peer_id(hash)
    }

    /// Send a single message to the destination peer using the
    /// `CONSENSUS_DIRECT_SEND_PROTOCOL` ProtocolId.
    pub fn send_to(
        &mut self, recipient: AccountAddress, msg: &dyn Message,
    ) -> Result<(), anyhow::Error> {
        if let Some(peer_id) = self.recipient_id(recipient) {
            self.send_message_with_peer_id(&peer_id, msg)?;
        }
        Ok(())
    }

    /// Attempt every resolved recipient, returning any error after the batch.
    pub fn send_to_many(
        &mut self, recipients: impl Iterator<Item = AccountAddress>,
        msg: &dyn Message,
    ) -> Result<(), anyhow::Error> {
        let peers = recipients.filter_map(|addr| self.recipient_id(addr));
        send_batch(peers, |id| self.send_message_with_peer_id(id, msg))
    }

    /// Broadcast to connected PoS peers, including non-validators.
    /// Return any error only after trying all eligible peers.
    pub fn send_to_others(
        &mut self, msg: &dyn Message, exclude: &[AccountAddress],
    ) -> Result<(), anyhow::Error> {
        // Self delivery is separate. Release all routing locks before I/O.
        let peers: Vec<_> = self
            .protocol_handler
            .pos_peer_mapping
            .read()
            .iter()
            .filter(|(addr, _)| !exclude.contains(addr))
            .filter_map(|(_, hash)| self.peer_id(hash))
            .collect();
        send_batch(peers, |id| self.send_message_with_peer_id(id, msg))
    }

    /// Send a RPC to the destination peer using the `CONSENSUS_RPC_PROTOCOL`
    /// ProtocolId.
    pub async fn send_rpc(
        &self, recipient: Option<NodeId>, mut request: Box<dyn Request>,
    ) -> Result<Box<dyn RpcResponse>, anyhow::Error> {
        let (res_tx, res_rx) = oneshot::channel();
        self.network
            .with_context(
                self.protocol_handler.clone(),
                HSB_PROTOCOL_ID,
                |io| {
                    request.set_response_notification(res_tx);
                    self.protocol_handler
                        .request_manager
                        .request_with_delay(io, request, recipient, None)
                },
            )
            .map_err(|e| format_err!("send rpc failed: err={:?}", e))?;
        Ok(res_rx
            .await?
            .map_err(|e| format_err!("rpc call failed: err={:?}", e))?)
    }

    /// Send msg to self
    pub async fn send_self_msg(
        &self, self_author: AccountAddress, msg: ConsensusMsg,
    ) -> anyhow::Result<(), anyhow::Error> {
        self.protocol_handler
            .consensus_network_task
            .consensus_inbox
            .enqueue_local(self_author, msg)?;
        Ok(())
    }

    pub(crate) fn reply_to_retrieval(
        &self, request: &IncomingBlockRetrievalRequest,
        response: consensus_types::block_retrieval::BlockRetrievalResponse,
    ) -> anyhow::Result<()> {
        self.network
            .with_context(
                self.protocol_handler.clone(),
                HSB_PROTOCOL_ID,
                |io| request.respond(io, response),
            )
            .map_err(anyhow::Error::msg)??;
        Ok(())
    }

    /// Send msg to peer
    pub fn send_message_with_peer_id(
        &self, peer_id: &NodeId, msg: &dyn Message,
    ) -> anyhow::Result<(), anyhow::Error> {
        self.network
            .with_context(
                self.protocol_handler.clone(),
                HSB_PROTOCOL_ID,
                |io| msg.send(io, peer_id),
            )
            .map_err(|e| format_err!("context failed: {:#}", e))?
            .map_err(|e| format_err!("send message failed: {:#}", e))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batch_continues_after_send_errors() {
        let peers = [1, 2, 3].map(|n| NodeId::from([n; 64]));
        for failures in [vec![0], vec![1], vec![0, 2], vec![0, 1, 2]] {
            let mut attempted = Vec::new();
            let err = send_batch(peers, |id| {
                let index = attempted.len();
                attempted.push(*id);
                if failures.contains(&index) {
                    return Err(format_err!("mock failure {index}"));
                }
                Ok(())
            })
            .unwrap_err();

            assert_eq!(attempted, peers);
            assert!(err
                .to_string()
                .contains(&format!("{} of 3", failures.len())));
            assert_eq!(
                err.root_cause().to_string(),
                format!("mock failure {}", failures[0])
            );
        }
    }

    #[test]
    fn successful_and_empty_batches_return_ok() {
        let peers = [NodeId::from([1; 64]), NodeId::from([2; 64])];
        let mut attempted = Vec::new();
        send_batch(peers, |id| {
            attempted.push(*id);
            Ok(())
        })
        .unwrap();
        assert_eq!(attempted, peers);
        send_batch([], |_| panic!("empty batch")).unwrap();
    }
}
