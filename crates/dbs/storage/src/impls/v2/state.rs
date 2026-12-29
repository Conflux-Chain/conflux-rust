// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};

use cfx_internal_common::{StateRootAuxInfo, StateRootWithAuxInfo};
use primitives::{
    DeltaMptKeyPadding, EpochId, MerkleHash, MptValue, NodeMerkleTriplet,
    SkipInputCheck, StateRoot, StaticBool, StorageKey, StorageKeyWithSpace,
    MERKLE_NULL_NODE, NULL_EPOCH,
};

use super::{
    delta_mpt::{V2DeltaMpt, V2TrieNode},
    flat_state::FlatLookup,
    state_manager::{V2EpochMeta, V2StateManager},
};
use crate::{
    impls::{
        errors::*,
        merkle_patricia_trie::MptKeyValue,
        node_merkle_proof::NodeMerkleProof,
        state_proof::StateProof,
    },
    state::{StateTrait, StateTraitExt},
    utils::to_key_prefix_iter_upper_bound,
};

const PARALLEL_MERKLE_DIRTY_WRITES_THRESHOLD: usize = 256;

pub struct V2State {
    manager: Arc<V2StateManager>,
    base_epoch_id: EpochId,
    snapshot_epoch_id: EpochId,
    snapshot_merkle_root: MerkleHash,
    intermediate_epoch_id: EpochId,
    intermediate_trie_root_merkle: MerkleHash,
    maybe_intermediate_mpt_key_padding: Option<DeltaMptKeyPadding>,
    intermediate_trie_root: Option<Arc<V2TrieNode>>,
    delta_trie_key_padding: DeltaMptKeyPadding,
    delta_trie_root: Option<Arc<V2TrieNode>>,
    delta_trie_height: Option<u32>,
    height: Option<u64>,
    parent_epoch_id: EpochId,

    dirty: bool,
    dirty_writes: usize,
    is_genesis: bool,
    staged_sync_window: bool,
    deferred_root: bool,
    computed_merkle_root: Option<MerkleHash>,
    pending_flat_writes: HashMap<Vec<u8>, Option<Box<[u8]>>>,
}

impl V2State {
    #[allow(clippy::too_many_arguments)]
    pub fn new_writable(
        manager: Arc<V2StateManager>,
        base_epoch_id: EpochId,
        snapshot_epoch_id: EpochId,
        snapshot_merkle_root: MerkleHash,
        intermediate_epoch_id: EpochId,
        intermediate_trie_root_merkle: MerkleHash,
        maybe_intermediate_mpt_key_padding: Option<DeltaMptKeyPadding>,
        intermediate_trie_root: Option<Arc<V2TrieNode>>,
        delta_trie_key_padding: DeltaMptKeyPadding,
        delta_trie_root: Option<Arc<V2TrieNode>>,
        delta_trie_height: Option<u32>,
        height: Option<u64>,
        parent_epoch_id: EpochId,
        is_genesis: bool,
    ) -> Self {
        let staged_sync_window = manager.conf.v2_staged_sync_window;
        Self {
            manager,
            base_epoch_id,
            snapshot_epoch_id,
            snapshot_merkle_root,
            intermediate_epoch_id,
            intermediate_trie_root_merkle,
            maybe_intermediate_mpt_key_padding,
            intermediate_trie_root,
            delta_trie_key_padding,
            delta_trie_root,
            delta_trie_height,
            height,
            parent_epoch_id,
            dirty: false,
            dirty_writes: 0,
            is_genesis,
            staged_sync_window,
            deferred_root: false,
            computed_merkle_root: None,
            pending_flat_writes: HashMap::new(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_readonly(
        manager: Arc<V2StateManager>,
        base_epoch_id: EpochId,
        snapshot_epoch_id: EpochId,
        snapshot_merkle_root: MerkleHash,
        intermediate_epoch_id: EpochId,
        intermediate_trie_root_merkle: MerkleHash,
        maybe_intermediate_mpt_key_padding: Option<DeltaMptKeyPadding>,
        intermediate_trie_root: Option<Arc<V2TrieNode>>,
        delta_trie_key_padding: DeltaMptKeyPadding,
        delta_trie_root: Option<Arc<V2TrieNode>>,
        delta_trie_height: Option<u32>,
        height: Option<u64>,
        parent_epoch_id: EpochId,
        computed_merkle_root: Option<MerkleHash>,
    ) -> Self {
        Self {
            manager,
            base_epoch_id,
            snapshot_epoch_id,
            snapshot_merkle_root,
            intermediate_epoch_id,
            intermediate_trie_root_merkle,
            maybe_intermediate_mpt_key_padding,
            intermediate_trie_root,
            delta_trie_key_padding,
            delta_trie_root,
            delta_trie_height,
            height,
            parent_epoch_id,
            dirty: false,
            dirty_writes: 0,
            is_genesis: false,
            staged_sync_window: false,
            deferred_root: false,
            computed_merkle_root,
            pending_flat_writes: HashMap::new(),
        }
    }

    fn state_root(&self, merkle_root: MerkleHash) -> StateRootWithAuxInfo {
        let state_root = StateRoot {
            snapshot_root: self.snapshot_merkle_root,
            intermediate_delta_root: self.intermediate_trie_root_merkle,
            delta_root: merkle_root,
        };
        let state_root_hash = state_root.compute_state_root_hash();
        StateRootWithAuxInfo {
            state_root,
            aux_info: StateRootAuxInfo {
                snapshot_epoch_id: self.snapshot_epoch_id,
                intermediate_epoch_id: self.intermediate_epoch_id,
                maybe_intermediate_mpt_key_padding: self
                    .maybe_intermediate_mpt_key_padding
                    .clone(),
                delta_mpt_key_padding: self.delta_trie_key_padding.clone(),
                state_root_hash,
            },
        }
    }

    fn get_from_three_tiers(
        &self, access_key: StorageKeyWithSpace,
    ) -> Result<Option<Box<[u8]>>> {
        let delta_key = access_key.to_delta_mpt_key_bytes(&self.delta_trie_key_padding);
        match V2DeltaMpt::get(&self.delta_trie_root, &delta_key) {
            MptValue::Some(v) => return Ok(Some(v)),
            MptValue::TombStone => return Ok(None),
            MptValue::None => {}
        }

        if let Some(inter_pad) = &self.maybe_intermediate_mpt_key_padding {
            let inter_key = access_key.to_delta_mpt_key_bytes(inter_pad);
            match V2DeltaMpt::get(&self.intermediate_trie_root, &inter_key) {
                MptValue::Some(v) => return Ok(Some(v)),
                MptValue::TombStone => return Ok(None),
                MptValue::None => {}
            }
        }

        if self.snapshot_epoch_id == NULL_EPOCH {
            return Ok(None);
        }
        let raw_key = access_key.to_key_bytes();
        self.manager.db.get_snapshot_kv(&raw_key)
    }

    fn delete_all_impl(
        &mut self, access_key_prefix: StorageKeyWithSpace, read_only: bool,
    ) -> Result<Option<Vec<MptKeyValue>>> {
        if !read_only {
            self.dirty = true;
            self.computed_merkle_root = None;
            self.deferred_root = false;
        }

        let delta_prefix =
            access_key_prefix.to_delta_mpt_key_bytes(&self.delta_trie_key_padding);
        let delta_trie_kvs = if read_only {
            V2DeltaMpt::traverse_prefix(&self.delta_trie_root, &delta_prefix)
        } else {
            V2DeltaMpt::delete_prefix_physical(&mut self.delta_trie_root, &delta_prefix)
        };

        let intermediate_trie_kvs = match &self.maybe_intermediate_mpt_key_padding {
            Some(inter_pad) if self.intermediate_trie_root.is_some() => {
                let inter_prefix = access_key_prefix.to_delta_mpt_key_bytes(inter_pad);
                V2DeltaMpt::traverse_prefix(&self.intermediate_trie_root, &inter_prefix)
            }
            _ => None,
        };

        let snapshot_kvs = if self.snapshot_epoch_id == NULL_EPOCH {
            Vec::new()
        } else {
            let lower_bound_incl = access_key_prefix.to_key_bytes();
            let upper_bound_excl = to_key_prefix_iter_upper_bound(&lower_bound_incl);
            self.manager
                .db
                .scan_snapshot_kv_range(&lower_bound_incl, upper_bound_excl.as_deref())?
        };

        let is_address_search_prefix = match access_key_prefix.key {
            StorageKey::AddressPrefixKey(prefix) => Some(prefix),
            _ => None,
        };

        let mut result = Vec::new();
        let mut deleted_keys = HashSet::new();

        if let Some(kvs) = delta_trie_kvs {
            for (k, v) in kvs {
                let storage_key = StorageKeyWithSpace::from_delta_mpt_key(&k);
                let raw_k = storage_key.to_key_bytes();
                if let Some(prefix) = is_address_search_prefix {
                    if !raw_k.starts_with(prefix) {
                        continue;
                    }
                }
                deleted_keys.insert(raw_k.clone());
                if !read_only {
                    self.pending_flat_writes.insert(raw_k, None);
                    self.dirty_writes += 1;
                }
                if !v.is_empty() {
                    result.push((storage_key.to_key_bytes(), v));
                }
            }
        }

        if let Some(kvs) = intermediate_trie_kvs {
            for (k, v) in kvs {
                let storage_key = StorageKeyWithSpace::from_delta_mpt_key(&k);
                let raw_k = storage_key.to_key_bytes();
                if let Some(prefix) = is_address_search_prefix {
                    if !raw_k.starts_with(prefix) {
                        continue;
                    }
                }
                if !v.is_empty() && !read_only {
                    self.delete(storage_key)?;
                }
                if !deleted_keys.contains(&raw_k) {
                    deleted_keys.insert(raw_k.clone());
                    if !v.is_empty() {
                        result.push((raw_k, v));
                    }
                }
            }
        }

        for (k, v) in snapshot_kvs {
            let storage_key = StorageKeyWithSpace::from_key_bytes::<SkipInputCheck>(&k);
            if !read_only {
                self.delete(storage_key)?;
            }
            if !deleted_keys.contains(&k) {
                result.push((k, v));
            }
        }

        if result.is_empty() {
            Ok(None)
        } else {
            Ok(Some(result))
        }
    }
}

impl Drop for V2State {
    fn drop(&mut self) {
        if self.dirty {
            panic!("V2State is dirty however is not committed before free.");
        }
    }
}

impl StateTrait for V2State {
    fn get(&self, access_key: StorageKeyWithSpace) -> Result<Option<Box<[u8]>>> {
        let raw_key = access_key.to_key_bytes();
        if let Some(pending) = self.pending_flat_writes.get(&raw_key) {
            return Ok(pending.clone());
        }
        if self.base_epoch_id != NULL_EPOCH {
            if let FlatLookup::Hit(val) = self
                .manager
                .flat_state
                .read()
                .get_at_epoch(&self.base_epoch_id, &raw_key)?
            {
                return Ok(val);
            }
        }
        self.get_from_three_tiers(access_key)
    }

    fn set(
        &mut self, access_key: StorageKeyWithSpace, value: Box<[u8]>,
    ) -> Result<()> {
        self.dirty = true;
        self.dirty_writes += 1;
        self.computed_merkle_root = None;
        self.deferred_root = false;

        let raw_key = access_key.to_key_bytes();
        let flat_val = if value.is_empty() {
            None
        } else {
            Some(value.clone())
        };
        self.pending_flat_writes.insert(raw_key, flat_val);

        let delta_key = access_key.to_delta_mpt_key_bytes(&self.delta_trie_key_padding);
        V2DeltaMpt::set(&mut self.delta_trie_root, &delta_key, value)
    }

    fn delete(&mut self, access_key: StorageKeyWithSpace) -> Result<()> {
        self.set(access_key, MptValue::<Box<[u8]>>::TombStone.unwrap())
    }

    fn delete_test_only(
        &mut self, access_key: StorageKeyWithSpace,
    ) -> Result<Option<Box<[u8]>>> {
        self.dirty = true;
        self.dirty_writes += 1;
        self.computed_merkle_root = None;
        self.deferred_root = false;

        let raw_key = access_key.to_key_bytes();
        self.pending_flat_writes.remove(&raw_key);

        let delta_key = access_key.to_delta_mpt_key_bytes(&self.delta_trie_key_padding);
        Ok(V2DeltaMpt::delete_physical(&mut self.delta_trie_root, &delta_key))
    }

    fn delete_all(
        &mut self, access_key_prefix: StorageKeyWithSpace,
    ) -> Result<Option<Vec<MptKeyValue>>> {
        self.delete_all_impl(access_key_prefix, false)
    }

    fn read_all(
        &mut self, access_key_prefix: StorageKeyWithSpace,
    ) -> Result<Option<Vec<MptKeyValue>>> {
        self.delete_all_impl(access_key_prefix, true)
    }

    fn read_all_with_callback(
        &mut self, access_key_prefix: StorageKeyWithSpace,
        callback: &mut dyn FnMut(MptKeyValue), only_account_key: bool,
    ) -> Result<()> {
        let is_address_search_prefix = match access_key_prefix.key {
            StorageKey::AddressPrefixKey(prefix) => Some(prefix),
            _ => None,
        };
        let mut deleted_keys = HashSet::new();

        let delta_prefix =
            access_key_prefix.to_delta_mpt_key_bytes(&self.delta_trie_key_padding);
        if let Some(kvs) =
            V2DeltaMpt::traverse_prefix(&self.delta_trie_root, &delta_prefix)
        {
            for (k, v) in kvs {
                let storage_key = StorageKeyWithSpace::from_delta_mpt_key(&k);
                if only_account_key && !matches!(storage_key.key, StorageKey::AccountKey(_)) {
                    continue;
                }
                let raw_k = storage_key.to_key_bytes();
                if let Some(prefix) = is_address_search_prefix {
                    if !raw_k.starts_with(prefix) {
                        continue;
                    }
                }
                deleted_keys.insert(raw_k.clone());
                if !v.is_empty() {
                    callback((raw_k, v));
                }
            }
        }

        if let Some(inter_pad) = &self.maybe_intermediate_mpt_key_padding {
            if self.intermediate_trie_root.is_some() {
                let inter_prefix = access_key_prefix.to_delta_mpt_key_bytes(inter_pad);
                if let Some(kvs) =
                    V2DeltaMpt::traverse_prefix(&self.intermediate_trie_root, &inter_prefix)
                {
                    for (k, v) in kvs {
                        let storage_key = StorageKeyWithSpace::from_delta_mpt_key(&k);
                        if only_account_key
                            && !matches!(storage_key.key, StorageKey::AccountKey(_))
                        {
                            continue;
                        }
                        let raw_k = storage_key.to_key_bytes();
                        if let Some(prefix) = is_address_search_prefix {
                            if !raw_k.starts_with(prefix) {
                                continue;
                            }
                        }
                        if !deleted_keys.contains(&raw_k) {
                            deleted_keys.insert(raw_k.clone());
                            if !v.is_empty() {
                                callback((raw_k, v));
                            }
                        }
                    }
                }
            }
        }

        if self.snapshot_epoch_id != NULL_EPOCH {
            let lower_bound_incl = access_key_prefix.to_key_bytes();
            let upper_bound_excl = to_key_prefix_iter_upper_bound(&lower_bound_incl);
            let snapshot_kvs = self
                .manager
                .db
                .scan_snapshot_kv_range(&lower_bound_incl, upper_bound_excl.as_deref())?;
            for (k, v) in snapshot_kvs {
                if only_account_key {
                    let storage_key = StorageKeyWithSpace::from_key_bytes::<SkipInputCheck>(&k);
                    if !matches!(storage_key.key, StorageKey::AccountKey(_)) {
                        continue;
                    }
                }
                if !deleted_keys.contains(&k) {
                    callback((k, v));
                }
            }
        }

        Ok(())
    }

    fn compute_state_root(&mut self) -> Result<StateRootWithAuxInfo> {
        let _profile = cfx_internal_common::sync_profiler::scope(
            cfx_internal_common::sync_profiler::Stage::StateMerkleRoot,
        );

        let is_window_boundary =
            self.delta_trie_height == Some(self.manager.snapshot_epoch_count());
        if self.staged_sync_window && !self.is_genesis && !is_window_boundary {
            self.deferred_root = true;
            self.computed_merkle_root = None;
            return Ok(self.state_root(MERKLE_NULL_NODE));
        }

        let allow_parallel = self.dirty_writes >= PARALLEL_MERKLE_DIRTY_WRITES_THRESHOLD;
        let merkle = V2DeltaMpt::compute_merkle(&mut self.delta_trie_root, allow_parallel);
        self.computed_merkle_root = Some(merkle);
        self.deferred_root = false;
        Ok(self.state_root(merkle))
    }

    fn get_state_root(&self) -> Result<StateRootWithAuxInfo> {
        if let Some(merkle) = self.computed_merkle_root {
            return Ok(self.state_root(merkle));
        }
        if self.deferred_root {
            return Ok(self.state_root(MERKLE_NULL_NODE));
        }
        match &self.delta_trie_root {
            None => Ok(self.state_root(MERKLE_NULL_NODE)),
            Some(root) => match root.merkle {
                Some(h) if !h.is_zero() => Ok(self.state_root(h)),
                _ => Err(Error::StateCommitWithoutMerkleHash.into()),
            },
        }
    }

    fn commit(&mut self, epoch_id: EpochId) -> Result<StateRootWithAuxInfo> {
        let _profile = cfx_internal_common::sync_profiler::scope(
            cfx_internal_common::sync_profiler::Stage::StateDbCommit,
        );

        let merkle_root_opt = if self.deferred_root {
            None
        } else if let Some(h) = self.computed_merkle_root {
            Some(h)
        } else {
            match &self.delta_trie_root {
                None => Some(MERKLE_NULL_NODE),
                Some(root) => match root.merkle {
                    Some(h) if !h.is_zero() => Some(h),
                    _ => return Err(Error::StateCommitWithoutMerkleHash.into()),
                },
            }
        };

        let meta = V2EpochMeta {
            epoch_id,
            parent_epoch_id: self.parent_epoch_id,
            height: self.height.unwrap_or(0),
            delta_trie_height: self.delta_trie_height.unwrap_or(0),
            snapshot_epoch_id: self.snapshot_epoch_id,
            snapshot_merkle_root: self.snapshot_merkle_root,
            intermediate_epoch_id: self.intermediate_epoch_id,
            intermediate_trie_root_merkle: self.intermediate_trie_root_merkle,
            maybe_intermediate_mpt_key_padding: self
                .maybe_intermediate_mpt_key_padding
                .clone(),
            delta_mpt_key_padding: self.delta_trie_key_padding.clone(),
            delta_root: self.delta_trie_root.clone(),
            merkle_root: merkle_root_opt,
        };

        let flat_writes: Vec<(Vec<u8>, Option<Box<[u8]>>)> =
            self.pending_flat_writes.drain().collect();
        self.manager.commit_epoch(meta, flat_writes)?;

        self.dirty = false;
        self.dirty_writes = 0;

        Ok(self.state_root(merkle_root_opt.unwrap_or(MERKLE_NULL_NODE)))
    }
}

impl StateTraitExt for V2State {
    fn get_with_proof(
        &self, access_key: StorageKeyWithSpace,
    ) -> Result<(Option<Box<[u8]>>, StateProof)> {
        let mut proof = StateProof::default();
        let delta_key = access_key.to_delta_mpt_key_bytes(&self.delta_trie_key_padding);
        let delta_val = V2DeltaMpt::get(&self.delta_trie_root, &delta_key);
        let delta_proof = V2DeltaMpt::get_proof(&self.delta_trie_root, &delta_key);
        proof.with_delta(delta_proof);

        match delta_val {
            MptValue::Some(v) => return Ok((Some(v), proof)),
            MptValue::TombStone => return Ok((None, proof)),
            MptValue::None => {}
        }

        if let Some(inter_pad) = &self.maybe_intermediate_mpt_key_padding {
            if self.intermediate_trie_root.is_some() {
                let inter_key = access_key.to_delta_mpt_key_bytes(inter_pad);
                let inter_val = V2DeltaMpt::get(&self.intermediate_trie_root, &inter_key);
                let inter_proof =
                    V2DeltaMpt::get_proof(&self.intermediate_trie_root, &inter_key);
                proof.with_intermediate(inter_proof);
                match inter_val {
                    MptValue::Some(v) => return Ok((Some(v), proof)),
                    MptValue::TombStone => return Ok((None, proof)),
                    MptValue::None => {}
                }
            }
        }

        if self.snapshot_epoch_id == NULL_EPOCH {
            return Ok((None, proof));
        }
        let raw_key = access_key.to_key_bytes();
        let val = self.manager.db.get_snapshot_kv(&raw_key)?;
        Ok((val, proof))
    }

    fn get_node_merkle_all_versions<WithProof: StaticBool>(
        &self, _access_key: StorageKeyWithSpace,
    ) -> Result<(NodeMerkleTriplet, NodeMerkleProof)> {
        Err(Error::Msg(
            "get_node_merkle_all_versions not yet supported on v2 storage engine".into(),
        )
        .into())
    }
}
