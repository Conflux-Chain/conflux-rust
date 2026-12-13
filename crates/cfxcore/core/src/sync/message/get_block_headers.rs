// Copyright 2019 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use crate::{
    block_data_manager::BlockDataManager,
    message::{Message, RequestId},
    pow::PowComputer,
    sync::{
        message::{
            Context, GetBlockHeadersResponse, Handleable, Key, KeyContainer,
        },
        request_manager::{AsAny, Request},
        Error, ProtocolConfiguration,
    },
};
use cfx_parameters::sync::MAX_HEADERS_TO_SEND;
use cfx_types::H256;
use malloc_size_of_derive::MallocSizeOf as DeriveMallocSizeOf;
use primitives::BlockHeader;
use rlp_derive::{RlpDecodable, RlpEncodable};
use std::{any::Any, time::Duration};

#[derive(
    Debug, PartialEq, Clone, RlpDecodable, RlpEncodable, DeriveMallocSizeOf,
)]
pub struct GetBlockHeaders {
    pub request_id: RequestId,
    pub hashes: Vec<H256>,
}

impl GetBlockHeaders {
    /// Only call after reserving these keys. Dropped hashes will never get a
    /// response to release their reservations.
    pub(crate) fn remove_invalid(
        &mut self, data_man: &BlockDataManager, inflight_keys: &KeyContainer,
    ) {
        let msg_id = self.msg_id();
        self.hashes.retain(|hash| {
            if !data_man.is_invalid_block_cached(hash) {
                return true;
            }
            inflight_keys.write(msg_id).remove(&Key::Hash(*hash));
            false
        });
    }
}

impl AsAny for GetBlockHeaders {
    fn as_any(&self) -> &dyn Any { self }

    fn as_any_mut(&mut self) -> &mut dyn Any { self }
}

impl Request for GetBlockHeaders {
    fn timeout(&self, conf: &ProtocolConfiguration) -> Duration {
        conf.headers_request_timeout
    }

    fn on_removed(&self, inflight_keys: &KeyContainer) {
        let mut inflight_keys = inflight_keys.write(self.msg_id());
        for hash in self.hashes.iter() {
            inflight_keys.remove(&Key::Hash(*hash));
        }
    }

    fn with_inflight(&mut self, inflight_keys: &KeyContainer) {
        let mut inflight_keys = inflight_keys.write(self.msg_id());
        self.hashes.retain(|h| inflight_keys.insert(Key::Hash(*h)));
    }

    fn is_empty(&self) -> bool { self.hashes.is_empty() }

    fn resend(&self) -> Option<Box<dyn Request>> {
        Some(Box::new(self.clone()))
    }
}

impl GetBlockHeaders {
    fn headers_to_send(
        &self, data_man: &BlockDataManager, pow: &PowComputer,
    ) -> Vec<BlockHeader> {
        self.hashes
            .iter()
            .take(MAX_HEADERS_TO_SEND as usize)
            // Include headers on disk, even when absent from the sync graph.
            .filter_map(|hash| data_man.block_header_by_hash(hash))
            // Pre-upgrade headers may not have been rechecked yet.
            .filter(|h| pow.accepts_nonce_width(&h.nonce(), h.height()))
            .map(|h| h.as_ref().clone())
            .collect()
    }
}

impl Handleable for GetBlockHeaders {
    fn handle(self, ctx: &Context) -> Result<(), Error> {
        debug!("Received GetBlockHeaders {:?}", self);
        let graph = &ctx.manager.graph;
        let block_headers_resp = GetBlockHeadersResponse {
            request_id: self.request_id,
            headers: self.headers_to_send(&graph.data_man, &graph.pow),
        };

        debug!(
            "Returned {:?} block headers to peer {:?}",
            block_headers_resp.headers.len(),
            ctx.node_id,
        );

        ctx.send_response(&block_headers_resp)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        block_data_manager::{BlockStatus, DbType, LocalBlockInfo, NULLU64},
        sync::utils::{
            create_simple_block_impl, initialize_synchronization_graph,
        },
    };
    use cfx_types::U256;
    use std::sync::Arc;

    #[test]
    fn only_cached_invalid_headers_are_removed_from_requests_and_retries() {
        let dir = tempfile::tempdir().unwrap();
        let (_sync, _, data, genesis) = initialize_synchronization_graph(
            dir.path().to_str().unwrap(),
            1,
            1,
            1,
            1,
            50000,
            DbType::Rocksdb,
        );
        let keys = KeyContainer::default();
        let bad = H256::from_low_u64_be(1);
        let pending = H256::from_low_u64_be(2);
        let other = genesis.hash();
        let mut request = GetBlockHeaders {
            request_id: 0,
            hashes: vec![bad, pending, pending, other],
        };
        let id = request.msg_id();
        keys.write(id).insert(Key::Hash(other));
        // Simulate a persisted marker after restart with a cold cache.
        data.db_manager.insert_local_block_info_to_db(
            &bad,
            &LocalBlockInfo::new(BlockStatus::Invalid, NULLU64, NULLU64),
        );
        request.with_inflight(&keys);
        request.remove_invalid(&data, &keys);
        assert_eq!(request.hashes, vec![bad, pending]);
        assert!(keys.read(id).contains(&Key::Hash(bad)));

        // Full header validation loads the persisted marker into the cache.
        assert!(data.verified_invalid(&bad).0);
        request.remove_invalid(&data, &keys);
        assert_eq!(request.hashes, vec![pending]);
        assert!(!keys.read(id).contains(&Key::Hash(bad)));
        assert!(keys.read(id).contains(&Key::Hash(pending)));

        // Invalidation while the request is waiting for another peer.
        data.invalidate_block(pending);
        request.remove_invalid(&data, &keys);
        assert!(request.is_empty());
        assert_eq!(keys.read(id).len(), 1);
        assert!(keys.read(id).contains(&Key::Hash(other)));
    }

    #[test]
    fn serving_stored_headers_respects_transition_height() {
        let dir = tempfile::tempdir().unwrap();
        let (_sync, _, data, genesis) = initialize_synchronization_graph(
            dir.path().to_str().unwrap(),
            1,
            1,
            1,
            1,
            50000,
            DbType::Rocksdb,
        );
        let store = |height, nonce| {
            let (hash, block) = create_simple_block_impl(
                genesis.hash(),
                vec![],
                height,
                nonce,
                10.into(),
                1,
                false,
            );
            data.insert_block_header(hash, Arc::new(block.block_header), true);
            data.remove_block_header(&hash, false);
            hash
        };
        let wide = U256::one() << 64;
        let before = store(1, wide);
        let at = store(2, wide);
        let good = store(2, u64::MAX.into());
        let request = GetBlockHeaders {
            request_id: 1,
            hashes: vec![before, at, good],
        };
        let pow = PowComputer::new(false);
        assert_eq!(request.headers_to_send(&data, &pow).len(), 3);
        let pow = pow.with_nonce64_transition(Some(2));
        let headers = request.headers_to_send(&data, &pow);
        let hashes: Vec<_> = headers.iter().map(|h| h.hash()).collect();
        assert_eq!(hashes, vec![before, good]);
    }
}
