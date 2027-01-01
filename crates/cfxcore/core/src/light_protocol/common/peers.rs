// Copyright 2019 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use cfx_types::H256;
use parking_lot::RwLock;

use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
    time::Instant,
};

use crate::{
    light_protocol::{message::msgid, LIGHT_PROTO_V2},
    message::MsgId,
};
use malloc_size_of::{MallocSizeOf, MallocSizeOfOps};
use malloc_size_of_derive::MallocSizeOf as DeriveMallocSizeOf;
use network::{
    node_table::NodeId, service::ProtocolVersion, NetworkContext, SessionId,
};
use rand::prelude::IndexedRandom;
use smart_default::SmartDefault;
use throttling::token_bucket::{ThrottledManager, TokenBucketManager};

#[derive(Default)]
pub struct FullPeerState {
    pub best_epoch: u64,
    pub handshake_completed: bool,
    pub protocol_version: ProtocolVersion,
    pub terminals: HashSet<H256>,
    pub throttled_msgs: ThrottledManager<MsgId>,
    pub unexpected_msgs: TokenBucketManager,
}

#[derive(SmartDefault, DeriveMallocSizeOf)]
pub struct LightPeerState {
    pub handshake_completed: bool,
    pub protocol_version: ProtocolVersion,
    pub throttling: TokenBucketManager,
    #[default(Instant::now())]
    pub last_heartbeat: Instant,
}

#[derive(DeriveMallocSizeOf)]
struct Peer<T> {
    #[ignore_malloc_size_of = "shared with the transport session"]
    session: SessionId,
    state: Arc<RwLock<T>>,
}

#[derive(Default)]
pub struct Peers<T: Default>(RwLock<HashMap<NodeId, Peer<T>>>);

impl<T: Default + MallocSizeOf> MallocSizeOf for Peers<T> {
    fn size_of(&self, ops: &mut MallocSizeOfOps) -> usize {
        self.0.size_of(ops)
    }
}

impl<T> Peers<T>
where T: Default
{
    pub fn new() -> Peers<T> { Self::default() }

    pub fn get(&self, peer: &NodeId) -> Option<Arc<RwLock<T>>> {
        self.0.read().get(peer).map(|p| p.state.clone())
    }

    pub fn connect(&self, io: &dyn NetworkContext, id: &NodeId, state: T) {
        let Some(session) = io.session_id() else {
            return;
        };
        self.insert_if_current(*id, session, state, || {
            io.is_current_session(id)
        });
    }

    fn insert_if_current(
        &self, id: NodeId, session: &SessionId, state: T,
        is_current: impl FnOnce() -> bool,
    ) {
        let mut peers = self.0.write();
        // A disconnect may have finished while the callback was preparing
        // the peer. Later disconnects take this same lock.
        if is_current() {
            peers.insert(
                id,
                Peer {
                    session: session.clone(),
                    state: Arc::new(RwLock::new(state)),
                },
            );
        }
    }

    pub fn disconnect(&self, id: &NodeId, session: Option<&SessionId>) {
        let mut peers = self.0.write();
        if peers.get(id).is_some_and(|p| Some(&p.session) == session) {
            peers.remove(id);
        }
    }

    #[cfg(test)]
    pub fn insert(&self, peer: NodeId) { self.insert_with(peer, |_| {}); }

    #[cfg(test)]
    pub fn insert_with<F>(&self, peer: NodeId, f: F)
    where F: FnOnce(&mut T) {
        let mut state = T::default();
        f(&mut state);
        self.insert_if_current(peer, &SessionId::default(), state, || true);
    }

    pub fn is_empty(&self) -> bool { self.0.read().is_empty() }

    pub fn contains(&self, peer: &NodeId) -> bool {
        self.0.read().contains_key(&peer)
    }

    pub fn all_peers_satisfying<F>(&self, mut predicate: F) -> Vec<NodeId>
    where F: FnMut(&mut T) -> bool {
        self.0
            .read()
            .iter()
            .filter_map(|(id, peer)| {
                if predicate(&mut *peer.state.write()) {
                    Some(*id)
                } else {
                    None
                }
            })
            .collect()
    }

    pub fn fold<B, F>(&self, init: B, f: F) -> B
    where F: FnMut(B, &Arc<RwLock<T>>) -> B {
        self.0.write().values().map(|p| &p.state).fold(init, f)
    }
}

pub struct FullPeerFilter {
    msg_id: MsgId,
    min_best_epoch: Option<u64>,
}

impl FullPeerFilter {
    pub fn new(msg_id: MsgId) -> Self {
        FullPeerFilter {
            msg_id,
            min_best_epoch: None,
        }
    }

    pub fn with_min_best_epoch(mut self, min_best_epoch: u64) -> Self {
        self.min_best_epoch.replace(min_best_epoch);
        self
    }

    pub fn select(self, peers: Arc<Peers<FullPeerState>>) -> Option<NodeId> {
        self.select_all(peers).choose(&mut rand::rng()).cloned()
    }

    pub fn select_all(self, peers: Arc<Peers<FullPeerState>>) -> Vec<NodeId> {
        peers.all_peers_satisfying(|peer| {
            if self.msg_id == msgid::GET_STORAGE_ROOTS
                && peer.protocol_version < LIGHT_PROTO_V2
            {
                return false;
            }

            if peer.throttled_msgs.check_throttled(&self.msg_id) {
                return false;
            }

            let min_best_epoch = self.min_best_epoch.unwrap_or_default();
            peer.best_epoch >= min_best_epoch
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_current_session_can_publish_or_remove_a_peer() {
        let peers = Peers::<u8>::new();
        let id = NodeId::default();
        let old = SessionId::default();
        let new = SessionId::default();

        // The disconnect ran while the first connect was still preparing.
        peers.disconnect(&id, Some(&old));
        peers.insert_if_current(id, &old, 1, || false);
        assert!(peers.is_empty());

        peers.insert_if_current(id, &new, 2, || {
            // The ownership check and publication must exclude disconnects.
            assert!(peers.0.try_read().is_none());
            true
        });
        peers.disconnect(&id, Some(&old));
        assert_eq!(*peers.get(&id).unwrap().read(), 2);
        peers.disconnect(&id, Some(&new));
        assert!(peers.is_empty());
    }
}
