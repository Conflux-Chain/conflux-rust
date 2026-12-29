// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    sync::Arc,
};

use cfx_internal_common::StateRootWithAuxInfo;
use primitives::{
    EpochId, NodeMerkleTriplet, SkipInputCheck, StaticBool, StorageKey,
    StorageKeyWithSpace,
};

use super::{
    flat_state::FlatCommitRecord,
    rocksdb_store::{
        V2RocksDb, CF_CHANGE_SETS, CF_HISTORY_INDEX, CF_META,
        META_ARCHIVE_EP_HEIGHT_PREFIX, META_ARCHIVE_MAX_HEIGHT,
    },
    state_manager::V2StateManager,
};
use crate::{
    impls::{
        errors::*, merkle_patricia_trie::MptKeyValue,
        node_merkle_proof::NodeMerkleProof, state_proof::StateProof,
    },
    state::{StateTrait, StateTraitExt},
};

/// Maximum number of epoch heights stored in one `CF_HISTORY_INDEX` shard.
pub const HISTORY_SHARD_SIZE: usize = 2048;

/// Flush staging buffers automatically once this many changeset entries queue up.
const AUTO_FLUSH_THRESHOLD: usize = 64_000;

/// Sentinel upper height used for the active tail shard of a key.
const TAIL_SHARD_UPPER: u64 = u64::MAX;

/// Encode a `u64` using LEB128 variable-length encoding.
#[inline]
fn encode_varint_u64(mut val: u64, out: &mut Vec<u8>) {
    loop {
        let mut byte = (val & 0x7f) as u8;
        val >>= 7;
        if val != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if val == 0 {
            break;
        }
    }
}

/// Decode a LEB128 `u64` starting at `*pos`.
#[inline]
fn decode_varint_u64(bytes: &[u8], pos: &mut usize) -> Result<u64> {
    let mut result = 0u64;
    let mut shift = 0u32;
    loop {
        if *pos >= bytes.len() || shift >= 70 {
            return Err(
                Error::Msg("corrupt v2 archive history varint".into()).into(),
            );
        }
        let byte = bytes[*pos];
        *pos += 1;
        result |= ((byte & 0x7f) as u64) << shift;
        if (byte & 0x80) == 0 {
            return Ok(result);
        }
        shift += 7;
    }
}

/// Encode a strictly increasing list of epoch heights:
/// `[count: u32 BE][first: u64 BE][varint deltas...]`.
pub fn encode_height_list(heights: &[u64]) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + heights.len() * 2);
    out.extend_from_slice(&(heights.len() as u32).to_be_bytes());
    if heights.is_empty() {
        return out;
    }
    out.extend_from_slice(&heights[0].to_be_bytes());
    let mut prev = heights[0];
    for &h in &heights[1..] {
        debug_assert!(h >= prev, "history heights must be sorted");
        encode_varint_u64(h - prev, &mut out);
        prev = h;
    }
    out
}

/// Decode a height list produced by `encode_height_list`.
pub fn decode_height_list(bytes: &[u8]) -> Result<Vec<u64>> {
    if bytes.len() < 4 {
        return Err(
            Error::Msg("corrupt v2 archive history list header".into()).into(),
        );
    }
    let count =
        u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
    if count == 0 {
        return Ok(Vec::new());
    }
    if bytes.len() < 12 {
        return Err(
            Error::Msg("corrupt v2 archive history list body".into()).into(),
        );
    }
    let mut heights = Vec::with_capacity(count);
    let first = u64::from_be_bytes(bytes[4..12].try_into().unwrap());
    heights.push(first);
    let mut prev = first;
    let mut pos = 12usize;
    for _ in 1..count {
        let delta = decode_varint_u64(bytes, &mut pos)?;
        prev = prev.saturating_add(delta);
        heights.push(prev);
    }
    Ok(heights)
}

#[inline]
fn changeset_key(height: u64, storage_key: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + storage_key.len());
    out.extend_from_slice(&height.to_be_bytes());
    out.extend_from_slice(storage_key);
    out
}

#[inline]
fn encode_changeset_val(old_val: &Option<Box<[u8]>>) -> Vec<u8> {
    match old_val {
        None => vec![0u8],
        Some(v) => {
            let mut out = Vec::with_capacity(1 + v.len());
            out.push(1u8);
            out.extend_from_slice(v);
            out
        }
    }
}

#[inline]
fn decode_changeset_val(bytes: &[u8]) -> Result<Option<Box<[u8]>>> {
    if bytes.is_empty() {
        return Err(
            Error::Msg("corrupt v2 archive changeset value".into()).into(),
        );
    }
    match bytes[0] {
        0 => Ok(None),
        1 => Ok(Some(bytes[1..].to_vec().into_boxed_slice())),
        tag => Err(
            Error::Msg(format!("invalid v2 archive changeset tag {}", tag))
                .into(),
        ),
    }
}

/// Collision-free history index prefix: `[u16 BE key_len][storage_key]`.
#[inline]
fn history_index_prefix(storage_key: &[u8]) -> Vec<u8> {
    let key_len = u16::try_from(storage_key.len())
        .expect("storage key length exceeds u16::MAX");
    let mut out = Vec::with_capacity(2 + storage_key.len());
    out.extend_from_slice(&key_len.to_be_bytes());
    out.extend_from_slice(storage_key);
    out
}

#[inline]
fn history_index_key(storage_key: &[u8], shard_upper_height: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + storage_key.len() + 8);
    let key_len = u16::try_from(storage_key.len())
        .expect("storage key length exceeds u16::MAX");
    out.extend_from_slice(&key_len.to_be_bytes());
    out.extend_from_slice(storage_key);
    out.extend_from_slice(&shard_upper_height.to_be_bytes());
    out
}

#[inline]
fn epoch_height_meta_key(epoch_id: &EpochId) -> Vec<u8> {
    let mut out = Vec::with_capacity(META_ARCHIVE_EP_HEIGHT_PREFIX.len() + 32);
    out.extend_from_slice(META_ARCHIVE_EP_HEIGHT_PREFIX);
    out.extend_from_slice(epoch_id.as_bytes());
    out
}

/// Reth-style archive historical state store built on `CF_CHANGE_SETS` and
/// sharded delta-varint `CF_HISTORY_INDEX` lists.
pub struct V2ArchiveStore {
    db: Arc<V2RocksDb>,
    pending_changesets: BTreeMap<(u64, Vec<u8>), Option<Box<[u8]>>>,
    pending_index: HashMap<Vec<u8>, Vec<u64>>,
    pending_epoch_heights: HashMap<EpochId, u64>,
    rewound_epoch_ids: HashSet<EpochId>,
    max_height: u64,
}

impl V2ArchiveStore {
    pub fn open(db: Arc<V2RocksDb>) -> Result<Self> {
        let max_height = db
            .get_meta(META_ARCHIVE_MAX_HEIGHT)?
            .filter(|b| b.len() == 8)
            .map(|b| u64::from_be_bytes(b[..8].try_into().unwrap()))
            .unwrap_or(0);
        Ok(Self {
            db,
            pending_changesets: BTreeMap::new(),
            pending_index: HashMap::new(),
            pending_epoch_heights: HashMap::new(),
            rewound_epoch_ids: HashSet::new(),
            max_height,
        })
    }

    /// Record pre-modification values from a `FlatStateManager::commit_epoch`
    /// result, automatically rolling back rewound fork epochs (in RAM and DB).
    pub fn apply_commit_record(&mut self, record: FlatCommitRecord) -> Result<()> {
        for (ep, h) in record.rewound_epochs {
            self.rewind_epoch(ep, h)?;
        }

        for (ep, h, pre_values) in record.applied {
            self.rewound_epoch_ids.remove(&ep);
            self.pending_epoch_heights.insert(ep, h);
            if h > self.max_height {
                self.max_height = h;
            }
            for (key, old_val) in pre_values {
                self.pending_changesets.insert((h, key.clone()), old_val);
                let list = self.pending_index.entry(key).or_default();
                if let Err(pos) = list.binary_search(&h) {
                    list.insert(pos, h);
                }
            }
        }

        if self.pending_changesets.len() >= AUTO_FLUSH_THRESHOLD {
            self.flush()?;
        }
        Ok(())
    }

    fn rewind_epoch(&mut self, epoch_id: EpochId, height: u64) -> Result<()> {
        self.pending_epoch_heights.remove(&epoch_id);
        self.rewound_epoch_ids.insert(epoch_id);

        // 1. Drop pending in-memory changesets and index entries at `height`.
        let lower = (height, Vec::new());
        let upper = (height.saturating_add(1), Vec::new());
        let pending_keys: Vec<(u64, Vec<u8>)> = if height == u64::MAX {
            self.pending_changesets
                .range(lower..)
                .filter(|((h, _), _)| *h == height)
                .map(|(k, _)| k.clone())
                .collect()
        } else {
            self.pending_changesets
                .range(lower..upper)
                .map(|(k, _)| k.clone())
                .collect()
        };
        for ck in pending_keys {
            let storage_key = ck.1.clone();
            self.pending_changesets.remove(&ck);
            if let Some(list) = self.pending_index.get_mut(&storage_key) {
                if let Ok(pos) = list.binary_search(&height) {
                    list.remove(pos);
                }
                if list.is_empty() {
                    self.pending_index.remove(&storage_key);
                }
            }
        }

        // 2. Roll back any already-flushed entries at `height` in RocksDB.
        let h_prefix = height.to_be_bytes();
        let persisted = self.db.scan_prefix_cf(CF_CHANGE_SETS, &h_prefix)?;
        let mut cs_ops = Vec::new();
        let mut idx_ops = Vec::new();
        let mut meta_ops = Vec::new();

        for (full_key, _) in persisted {
            if full_key.len() < 8 {
                continue;
            }
            let storage_key = &full_key[8..];
            cs_ops.push((full_key.clone(), None));

            let prefix = history_index_prefix(storage_key);
            let start = history_index_key(storage_key, height);
            let expected_len = Some(prefix.len() + 8);
            if let Some((shard_key, shard_bytes)) = self.db.seek_first_with_prefix_cf(
                CF_HISTORY_INDEX,
                &start,
                &prefix,
                expected_len,
            )? {
                let mut heights = decode_height_list(&shard_bytes)?;
                if let Ok(pos) = heights.binary_search(&height) {
                    heights.remove(pos);
                    let upper = u64::from_be_bytes(
                        shard_key[prefix.len()..prefix.len() + 8]
                            .try_into()
                            .unwrap(),
                    );
                    if heights.is_empty() {
                        idx_ops.push((shard_key, None));
                    } else if upper == TAIL_SHARD_UPPER {
                        idx_ops.push((shard_key, Some(encode_height_list(&heights))));
                    } else {
                        let new_upper = *heights.last().unwrap();
                        if new_upper != upper {
                            idx_ops.push((shard_key, None));
                            idx_ops.push((
                                history_index_key(storage_key, new_upper),
                                Some(encode_height_list(&heights)),
                            ));
                        } else {
                            idx_ops.push((shard_key, Some(encode_height_list(&heights))));
                        }
                    }
                }
            }
        }

        meta_ops.push((epoch_height_meta_key(&epoch_id), None));
        self.db.write_archive_batch(&cs_ops, &idx_ops, &meta_ops)?;
        Ok(())
    }

    /// Atomically flush staged changesets, sharded history index updates, and
    /// epoch-to-height mappings into RocksDB.
    pub fn flush(&mut self) -> Result<()> {
        if self.pending_changesets.is_empty()
            && self.pending_index.is_empty()
            && self.pending_epoch_heights.is_empty()
            && self.rewound_epoch_ids.is_empty()
        {
            return Ok(());
        }

        let mut cs_ops = Vec::with_capacity(self.pending_changesets.len());
        for ((h, key), old_val) in &self.pending_changesets {
            cs_ops.push((changeset_key(*h, key), Some(encode_changeset_val(old_val))));
        }

        let mut idx_ops = Vec::new();
        for (storage_key, new_heights) in &self.pending_index {
            if new_heights.is_empty() {
                continue;
            }
            self.prepare_index_flush_ops(storage_key, new_heights, &mut idx_ops)?;
        }

        let mut meta_ops = Vec::with_capacity(
            self.pending_epoch_heights.len() + self.rewound_epoch_ids.len() + 1,
        );
        for ep in &self.rewound_epoch_ids {
            meta_ops.push((epoch_height_meta_key(ep), None));
        }
        for (ep, h) in &self.pending_epoch_heights {
            meta_ops.push((epoch_height_meta_key(ep), Some(h.to_be_bytes().to_vec())));
        }
        meta_ops.push((
            META_ARCHIVE_MAX_HEIGHT.to_vec(),
            Some(self.max_height.to_be_bytes().to_vec()),
        ));

        self.db.write_archive_batch(&cs_ops, &idx_ops, &meta_ops)?;

        self.pending_changesets.clear();
        self.pending_index.clear();
        self.pending_epoch_heights.clear();
        self.rewound_epoch_ids.clear();
        Ok(())
    }

    fn prepare_index_flush_ops(
        &self, storage_key: &[u8], new_heights: &[u64],
        idx_ops: &mut Vec<(Vec<u8>, Option<Vec<u8>>)>,
    ) -> Result<()> {
        let min_new = new_heights[0];
        let tail_key = history_index_key(storage_key, TAIL_SHARD_UPPER);
        let tail_existing = self
            .db
            .get_cf(CF_HISTORY_INDEX, &tail_key)?
            .map(|b| decode_height_list(&b))
            .transpose()?;

        // Fast path: all new heights belong strictly to the active tail shard.
        let use_fast_path = match &tail_existing {
            None => {
                // Only safe if there are no sealed shards covering >= min_new.
                let prefix = history_index_prefix(storage_key);
                let start = history_index_key(storage_key, min_new);
                self.db
                    .seek_first_with_prefix_cf(
                        CF_HISTORY_INDEX,
                        &start,
                        &prefix,
                        Some(prefix.len() + 8),
                    )?
                    .is_none()
            }
            Some(tail) => tail.is_empty() || min_new >= *tail.first().unwrap(),
        };

        let mut merged: Vec<u64> = if use_fast_path {
            let mut m = tail_existing.unwrap_or_default();
            for &h in new_heights {
                if let Err(pos) = m.binary_search(&h) {
                    m.insert(pos, h);
                }
            }
            m
        } else {
            // General path (e.g., after reorg/replay into an earlier sealed shard):
            // collect and re-shard all shards starting from `min_new`.
            let prefix = history_index_prefix(storage_key);
            let start = history_index_key(storage_key, min_new);
            let expected_len = prefix.len() + 8;
            let mut all_existing = self.db.scan_prefix_cf(CF_HISTORY_INDEX, &prefix)?;
            all_existing.retain(|(k, _)| k.len() == expected_len && k.as_slice() >= start.as_slice());

            let mut m = Vec::new();
            for (shard_key, shard_bytes) in all_existing {
                m.extend(decode_height_list(&shard_bytes)?);
                idx_ops.push((shard_key, None));
            }
            m.extend_from_slice(new_heights);
            m.sort_unstable();
            m.dedup();
            m
        };

        if merged.is_empty() {
            return Ok(());
        }

        while merged.len() > HISTORY_SHARD_SIZE {
            let remainder = merged.split_off(HISTORY_SHARD_SIZE);
            let sealed_upper = *merged.last().unwrap();
            idx_ops.push((
                history_index_key(storage_key, sealed_upper),
                Some(encode_height_list(&merged)),
            ));
            merged = remainder;
        }
        idx_ops.push((tail_key, Some(encode_height_list(&merged))));
        Ok(())
    }

    pub fn get_height_by_epoch(&self, epoch_id: &EpochId) -> Result<Option<u64>> {
        if let Some(&h) = self.pending_epoch_heights.get(epoch_id) {
            return Ok(Some(h));
        }
        if self.rewound_epoch_ids.contains(epoch_id) {
            return Ok(None);
        }
        let val = self.db.get_cf(CF_META, &epoch_height_meta_key(epoch_id))?;
        Ok(val
            .filter(|b| b.len() == 8)
            .map(|b| u64::from_be_bytes(b[..8].try_into().unwrap())))
    }

    /// Return the earliest epoch height strictly greater than `query_height`
    /// where `storage_key` was mutated, or `None` if unmodified since `query_height`.
    pub fn find_first_change_after(
        &self, storage_key: &[u8], query_height: u64,
    ) -> Result<Option<u64>> {
        let cand_mem = self.pending_index.get(storage_key).and_then(|list| {
            let idx = list.partition_point(|&h| h <= query_height);
            list.get(idx).copied()
        });

        let cand_db = if query_height == u64::MAX {
            None
        } else {
            let prefix = history_index_prefix(storage_key);
            let start = history_index_key(storage_key, query_height + 1);
            match self.db.seek_first_with_prefix_cf(
                CF_HISTORY_INDEX,
                &start,
                &prefix,
                Some(prefix.len() + 8),
            )? {
                None => None,
                Some((_, shard_bytes)) => {
                    let heights = decode_height_list(&shard_bytes)?;
                    let idx = heights.partition_point(|&h| h <= query_height);
                    heights.get(idx).copied()
                }
            }
        };

        Ok(match (cand_mem, cand_db) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        })
    }

    /// Fetch the pre-modification value stored at `(height, storage_key)`.
    /// Outer `Option` is `Some` if a changeset entry exists.
    pub fn get_changeset(
        &self, height: u64, storage_key: &[u8],
    ) -> Result<Option<Option<Box<[u8]>>>> {
        if let Some(val) = self.pending_changesets.get(&(height, storage_key.to_vec())) {
            return Ok(Some(val.clone()));
        }
        match self.db.get_cf(CF_CHANGE_SETS, &changeset_key(height, storage_key))? {
            None => Ok(None),
            Some(bytes) => Ok(Some(decode_changeset_val(&bytes)?)),
        }
    }

    /// Point-in-time historical read at `query_height`.
    pub fn get_at_height<F>(
        &self, query_height: u64, storage_key: &[u8], flat_tip_getter: F,
    ) -> Result<Option<Box<[u8]>>>
    where F: FnOnce(&[u8]) -> Result<Option<Box<[u8]>>> {
        if let Some(next_h) = self.find_first_change_after(storage_key, query_height)? {
            return Ok(self.get_changeset(next_h, storage_key)?.unwrap_or(None));
        }
        flat_tip_getter(storage_key)
    }

    /// Collect all storage keys matching `raw_prefix` that were modified strictly
    /// after `query_height` (used by `V2ArchiveState::read_all*`).
    pub fn collect_modified_keys_after_with_prefix(
        &self, query_height: u64, raw_prefix: &[u8],
    ) -> Result<HashSet<Vec<u8>>> {
        let mut keys = HashSet::new();
        if query_height == u64::MAX {
            return Ok(keys);
        }

        let start_h = query_height + 1;
        for ((_, k), _) in self.pending_changesets.range((start_h, Vec::new())..) {
            if k.starts_with(raw_prefix) {
                keys.insert(k.clone());
            }
        }

        let lower = start_h.to_be_bytes();
        for (full_key, _) in self.db.scan_from_cf(CF_CHANGE_SETS, &lower)? {
            if full_key.len() >= 8 {
                let k = &full_key[8..];
                if k.starts_with(raw_prefix) {
                    keys.insert(k.to_vec());
                }
            }
        }

        Ok(keys)
    }
}

/// Read-only historical state view backed by `V2ArchiveStore` (§3.4).
pub struct V2ArchiveState {
    manager: Arc<V2StateManager>,
    #[allow(dead_code)]
    epoch_id: EpochId,
    height: u64,
}

impl V2ArchiveState {
    pub fn new(manager: Arc<V2StateManager>, epoch_id: EpochId, height: u64) -> Self {
        Self {
            manager,
            epoch_id,
            height,
        }
    }

    pub fn height(&self) -> u64 { self.height }

    fn collect_entries_with_prefix(
        &self, access_key_prefix: StorageKeyWithSpace, only_account_key: bool,
    ) -> Result<Vec<MptKeyValue>> {
        let raw_prefix = access_key_prefix.to_key_bytes();
        let is_address_search_prefix = match access_key_prefix.key {
            StorageKey::AddressPrefixKey(prefix) => Some(prefix),
            _ => None,
        };

        // Gather candidates without holding both locks simultaneously.
        let tip_map = self.manager.flat_state.read().scan_prefix_tip(&raw_prefix)?;
        let modified_keys = if let Some(archive) = &self.manager.archive {
            archive
                .read()
                .collect_modified_keys_after_with_prefix(self.height, &raw_prefix)?
        } else {
            HashSet::new()
        };

        let mut candidates: BTreeSet<Vec<u8>> = tip_map.into_keys().collect();
        candidates.extend(modified_keys);

        let mut out = Vec::new();
        for raw_k in candidates {
            if let Some(prefix) = is_address_search_prefix {
                if !raw_k.starts_with(prefix) {
                    continue;
                }
            }
            if only_account_key {
                let sk = StorageKeyWithSpace::from_key_bytes::<SkipInputCheck>(&raw_k);
                if !matches!(sk.key, StorageKey::AccountKey(_)) {
                    continue;
                }
            }
            if let Some(val) = self.manager.archive_get_at_height(self.height, &raw_k)? {
                out.push((raw_k, val));
            }
        }
        Ok(out)
    }
}

impl StateTrait for V2ArchiveState {
    fn get(&self, access_key: StorageKeyWithSpace) -> Result<Option<Box<[u8]>>> {
        let raw_key = access_key.to_key_bytes();
        self.manager.archive_get_at_height(self.height, &raw_key)
    }

    fn set(
        &mut self, _access_key: StorageKeyWithSpace, _value: Box<[u8]>,
    ) -> Result<()> {
        Err(Error::Msg("V2ArchiveState is read-only".into()).into())
    }

    fn delete(&mut self, _access_key: StorageKeyWithSpace) -> Result<()> {
        Err(Error::Msg("V2ArchiveState is read-only".into()).into())
    }

    fn delete_test_only(
        &mut self, _access_key: StorageKeyWithSpace,
    ) -> Result<Option<Box<[u8]>>> {
        Err(Error::Msg("V2ArchiveState is read-only".into()).into())
    }

    fn delete_all(
        &mut self, _access_key_prefix: StorageKeyWithSpace,
    ) -> Result<Option<Vec<MptKeyValue>>> {
        Err(Error::Msg("V2ArchiveState is read-only".into()).into())
    }

    fn read_all(
        &mut self, access_key_prefix: StorageKeyWithSpace,
    ) -> Result<Option<Vec<MptKeyValue>>> {
        let entries = self.collect_entries_with_prefix(access_key_prefix, false)?;
        if entries.is_empty() {
            Ok(None)
        } else {
            Ok(Some(entries))
        }
    }

    fn read_all_with_callback(
        &mut self, access_key_prefix: StorageKeyWithSpace,
        callback: &mut dyn FnMut(MptKeyValue), only_account_key: bool,
    ) -> Result<()> {
        for kv in self.collect_entries_with_prefix(access_key_prefix, only_account_key)? {
            callback(kv);
        }
        Ok(())
    }

    fn compute_state_root(&mut self) -> Result<StateRootWithAuxInfo> {
        Err(Error::Msg("V2ArchiveState is read-only".into()).into())
    }

    fn get_state_root(&self) -> Result<StateRootWithAuxInfo> {
        Err(Error::Msg(
            "get_state_root is not supported on historical V2ArchiveState".into(),
        )
        .into())
    }

    fn commit(&mut self, _epoch_id: EpochId) -> Result<StateRootWithAuxInfo> {
        Err(Error::Msg("V2ArchiveState is read-only".into()).into())
    }
}

impl StateTraitExt for V2ArchiveState {
    fn get_with_proof(
        &self, _access_key: StorageKeyWithSpace,
    ) -> Result<(Option<Box<[u8]>>, StateProof)> {
        Err(Error::Msg(
            "get_with_proof is not supported on historical V2ArchiveState".into(),
        )
        .into())
    }

    fn get_node_merkle_all_versions<WithProof: StaticBool>(
        &self, _access_key: StorageKeyWithSpace,
    ) -> Result<(NodeMerkleTriplet, NodeMerkleProof)> {
        Err(Error::Msg(
            "get_node_merkle_all_versions is not supported on V2ArchiveState".into(),
        )
        .into())
    }
}
