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
    /// Release only keys reserved by this request. Never hold the cache
    /// and in-flight locks together.
    pub(crate) fn remove_invalid(
        &mut self, data_man: &BlockDataManager, inflight_keys: &KeyContainer,
    ) {
        if self.hashes.is_empty() {
            return;
        }
        let removed = data_man.take_cached_invalid_hashes(&mut self.hashes);
        if !removed.is_empty() {
            let mut keys = inflight_keys.write(self.msg_id());
            for hash in removed {
                keys.remove(&Key::Hash(hash));
            }
        }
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

#[test]
fn only_cached_invalid_headers_are_removed_from_requests_and_retries() {
    use crate::{
        block_data_manager::{BlockStatus, DbType, LocalBlockInfo, NULLU64},
        sync::utils::initialize_data_manager,
    };
    use cfx_executor::machine::VmFactory;
    use std::sync::Arc;

    let dir = tempfile::tempdir().unwrap();
    let (data, _) = initialize_data_manager(
        dir.path().to_str().unwrap(),
        DbType::Rocksdb,
        Arc::new(PowComputer::new(true)),
        VmFactory::new(1024 * 32),
    );
    let keys = KeyContainer::default();
    let bad = H256::from_low_u64_be(1);
    let pending = H256::from_low_u64_be(2);
    let other = H256::from_low_u64_be(3);
    let mut request = GetBlockHeaders {
        request_id: 0,
        hashes: vec![bad, pending, pending, other],
    };
    let id = request.msg_id();
    // Another request owns this key, even though its hash is now invalid.
    keys.write(id).insert(Key::Hash(other));
    data.invalidate_block(other);
    // A persisted marker is invisible to the request path until cached.
    data.db_manager.insert_local_block_info_to_db(
        &bad,
        &LocalBlockInfo::new(BlockStatus::Invalid, NULLU64, NULLU64),
    );
    request.with_inflight(&keys);
    request.remove_invalid(&data, &keys);
    assert_eq!(request.hashes, [bad, pending]);

    assert!(data.verified_invalid(&bad).0);
    request.remove_invalid(&data, &keys);
    assert_eq!(request.hashes, [pending]);
    assert!(!keys.read(id).contains(&Key::Hash(bad)));
    assert!(keys.read(id).contains(&Key::Hash(pending)));

    // The last hash becomes invalid while the request is waiting.
    data.invalidate_block(pending);
    request.remove_invalid(&data, &keys);
    assert!(request.is_empty());
    assert_eq!(keys.read(id).len(), 1);
    assert!(keys.read(id).contains(&Key::Hash(other)));
}

#[test]
fn serving_stored_headers_respects_transition_height() {
    use crate::{
        block_data_manager::DbType,
        sync::utils::{create_simple_block_impl, initialize_data_manager},
    };
    use cfx_executor::machine::VmFactory;
    use cfx_types::U256;
    use std::sync::Arc;

    let dir = tempfile::tempdir().unwrap();
    let pow =
        Arc::new(PowComputer::new(false).with_nonce64_transition(Some(2)));
    let (data, genesis) = initialize_data_manager(
        dir.path().to_str().unwrap(),
        DbType::Rocksdb,
        pow.clone(),
        VmFactory::new(1024 * 32),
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
    let returned_hashes = |pow: &PowComputer| {
        request
            .headers_to_send(&data, pow)
            .iter()
            .map(|h| h.hash())
            .collect::<Vec<_>>()
    };
    assert_eq!(returned_hashes(&pow), [before, good]);
    assert_eq!(returned_hashes(&PowComputer::new(false)), request.hashes);
}
