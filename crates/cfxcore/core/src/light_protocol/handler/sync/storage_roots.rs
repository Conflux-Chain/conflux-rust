// Copyright 2019 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use super::{
    common::{SyncManager, TimeOrdered, WitnessCache},
    state_roots::StateRoots,
};
use crate::{
    light_protocol::{
        common::{FullPeerState, Peers},
        error::*,
        message::{
            msgid, GetStorageRoots, StorageRootKey, StorageRootProof,
            StorageRootWithKey,
        },
    },
    message::{Message, RequestId},
    UniqueId,
};
use cfx_parameters::light::{
    MAX_STORAGE_ROOTS_IN_FLIGHT, STORAGE_ROOT_REQUEST_BATCH_SIZE,
    STORAGE_ROOT_REQUEST_TIMEOUT,
};
use cfx_types::H160;
use network::{node_table::NodeId, NetworkContext};
use primitives::{StorageKey, StorageKeyWithSpace, StorageRoot};
use std::{future::Future, sync::Arc};

#[derive(Debug)]
#[allow(dead_code)]
struct Statistics {
    cached: usize,
    in_flight: usize,
    waiting: usize,
}

type MissingStorageRoot = TimeOrdered<StorageRootKey>;

pub struct StorageRoots {
    // series of unique request ids
    request_id_allocator: Arc<UniqueId>,

    // state_root sync manager
    state_roots: Arc<StateRoots>,

    // sync and request manager
    sync_manager: SyncManager<StorageRootKey, MissingStorageRoot>,

    // state entries received from full node
    verified: WitnessCache<StorageRootKey, StorageRoot>,
}

impl StorageRoots {
    pub fn new(
        peers: Arc<Peers<FullPeerState>>, state_roots: Arc<StateRoots>,
        request_id_allocator: Arc<UniqueId>,
    ) -> Self {
        let sync_manager =
            SyncManager::new(peers.clone(), msgid::GET_STORAGE_ROOTS);

        let verified =
            WitnessCache::new(state_roots.witnesses.decisions.clone());

        StorageRoots {
            request_id_allocator,
            sync_manager,
            verified,
            state_roots,
        }
    }

    #[inline]
    pub fn print_stats(&self) {
        debug!(
            "storage root sync statistics: {:?}",
            Statistics {
                cached: self.verified.len(),
                in_flight: self.sync_manager.num_in_flight(),
                waiting: self.sync_manager.num_waiting(),
            }
        );
    }

    #[inline]
    pub fn request_now(
        &self, io: &dyn NetworkContext, epoch: u64, address: H160,
    ) -> impl Future<Output = Result<StorageRoot>> {
        let key = StorageRootKey { epoch, address };
        self.verified.request(key.clone(), &|| {
            let missing = std::iter::once(MissingStorageRoot::new(key.clone()));

            self.sync_manager.request_now(missing, |peer, keys| {
                self.send_request(io, peer, keys)
            });
        })
    }

    #[inline]
    pub fn receive(
        &self, peer: &NodeId, id: RequestId,
        entries: impl Iterator<Item = StorageRootWithKey>,
    ) -> Result<()> {
        for StorageRootWithKey { key, root, proof } in entries {
            trace!("Validating storage root {:?} with key {:?}", root, key);

            match self.sync_manager.check_if_requested(peer, id, &key)? {
                None => continue,
                Some(_) => self.validate_and_store(key, root, proof)?,
            };
        }

        Ok(())
    }

    #[inline]
    pub fn validate_and_store(
        &self, key: StorageRootKey, root: StorageRoot, proof: StorageRootProof,
    ) -> Result<()> {
        self.verified.validate_and_store(
            key.clone(),
            key.epoch,
            || {
                self.validate_storage_root(
                    key.epoch,
                    key.address,
                    &root,
                    proof,
                )?;
                Ok(root)
            },
            || self.sync_manager.remove_in_flight(&key),
        )
    }

    #[inline]
    pub fn clean_up(&self) {
        // remove timeout in-flight requests
        let timeout = *STORAGE_ROOT_REQUEST_TIMEOUT;
        let roots = self.sync_manager.remove_timeout_requests(timeout);
        trace!("Timeout storage-roots ({}): {:?}", roots.len(), roots);
        self.sync_manager.insert_waiting(roots.into_iter());

        // trigger cache cleanup
        self.verified.clean_up();
    }

    #[inline]
    fn send_request(
        &self, io: &dyn NetworkContext, peer: &NodeId,
        keys: Vec<StorageRootKey>,
    ) -> Result<Option<RequestId>> {
        if keys.is_empty() {
            return Ok(None);
        }

        let request_id = self.request_id_allocator.next();

        trace!(
            "send_request GetStorageRoots peer={:?} id={:?} keys={:?}",
            peer,
            request_id,
            keys
        );

        let msg: Box<dyn Message> =
            Box::new(GetStorageRoots { request_id, keys });

        msg.send(io, peer)?;
        Ok(Some(request_id))
    }

    #[inline]
    pub fn sync(&self, io: &dyn NetworkContext) {
        self.sync_manager.sync(
            MAX_STORAGE_ROOTS_IN_FLIGHT,
            STORAGE_ROOT_REQUEST_BATCH_SIZE,
            |peer, keys| self.send_request(io, peer, keys),
        );
    }

    #[inline]
    fn validate_storage_root(
        &self, epoch: u64, address: H160, storage_root: &StorageRoot,
        proof: StorageRootProof,
    ) -> Result<()> {
        // validate state root
        let state_root = proof.state_root;

        let map_root_err = |reason| {
            move |e| match e {
                Error::WitnessUnavailable { .. } => e,
                e => Error::InvalidStorageRootProof {
                    epoch,
                    address,
                    reason,
                    source: Some(Box::new(e)),
                },
            }
        };

        self.state_roots
            .validate_state_root(epoch, &state_root)
            .map_err(map_root_err("Validation of current state root failed"))?;

        // validate previous state root
        let maybe_prev_root = proof.prev_snapshot_state_root;

        self.state_roots
            .validate_prev_snapshot_state_root(epoch, &maybe_prev_root)
            .map_err(map_root_err(
                "Validation of previous state root failed",
            ))?;

        // construct padding
        let maybe_intermediate_padding = maybe_prev_root.map(|root| {
            StorageKeyWithSpace::delta_mpt_padding(
                &root.snapshot_root,
                &root.intermediate_delta_root,
            )
        });

        // validate proof
        let key = StorageKey::new_storage_root_key(&address).to_key_bytes();

        if !proof.merkle_proof.is_valid(
            &key,
            storage_root,
            state_root,
            maybe_intermediate_padding,
        ) {
            bail!(Error::InvalidStorageRootProof {
                epoch,
                address,
                reason: "Validation of merkle proof failed",
                source: None
            });
        }

        Ok(())
    }
}
