// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use std::{
    collections::{HashMap, HashSet, VecDeque},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
};

use fallible_iterator::FallibleIterator;
use parking_lot::{Mutex, RwLock};
use primitives::{
    DeltaMptKeyPadding, EpochId, MerkleHash, StorageKeyWithSpace,
    GENESIS_DELTA_MPT_KEY_PADDING, MERKLE_NULL_NODE, NULL_EPOCH,
};
use rayon::prelude::*;

use super::{
    archive::{V2ArchiveState, V2ArchiveStore},
    delta_mpt::{V2DeltaMpt, V2TrieNode},
    flat_state::FlatStateManager,
    rocksdb_store::{
        RocksDbSnapshotMpt, V2RocksDb, CF_FLAT_STATE, CF_REVERSE_DIFF,
        CF_SNAPSHOT_KV, CF_SNAPSHOT_MPT, META_CURRENT_SNAPSHOT_EPOCH,
        META_CURRENT_SNAPSHOT_ROOT, META_FLAT_OVERLAY, META_FLAT_TIP_EPOCH,
        META_REVERSE_DIFF_EPOCHS, META_SNAPSHOT_ROOT_PREFIX,
    },
    state::V2State,
};
use crate::{
    impls::{
        errors::*,
        merkle_patricia_trie::{MptKeyValue, MptMerger},
    },
    state::StateTrait,
    state_manager::StateIndex,
    StorageConfiguration,
};

#[derive(Clone)]
pub struct V2EpochMeta {
    pub epoch_id: EpochId,
    pub parent_epoch_id: EpochId,
    pub height: u64,
    pub delta_trie_height: u32,
    pub snapshot_epoch_id: EpochId,
    pub snapshot_merkle_root: MerkleHash,
    pub intermediate_epoch_id: EpochId,
    pub intermediate_trie_root_merkle: MerkleHash,
    pub maybe_intermediate_mpt_key_padding: Option<DeltaMptKeyPadding>,
    pub delta_mpt_key_padding: DeltaMptKeyPadding,
    pub delta_root: Option<Arc<V2TrieNode>>,
    /// `None` only when deferred under `v2_staged_sync_window`.
    pub merkle_root: Option<MerkleHash>,
}

struct VecDeleteIter {
    inner: std::vec::IntoIter<(Vec<u8>, ())>,
}

impl FallibleIterator for VecDeleteIter {
    type Error = Error;
    type Item = (Vec<u8>, ());

    fn next(&mut self) -> Result<Option<Self::Item>> { Ok(self.inner.next()) }
}

struct VecSetIter {
    inner: std::vec::IntoIter<MptKeyValue>,
}

impl FallibleIterator for VecSetIter {
    type Error = Error;
    type Item = MptKeyValue;

    fn next(&mut self) -> Result<Option<Self::Item>> { Ok(self.inner.next()) }
}

pub struct V2StateManager {
    pub conf: StorageConfiguration,
    pub db: Arc<V2RocksDb>,
    pub flat_state: RwLock<FlatStateManager>,
    pub archive: Option<RwLock<V2ArchiveStore>>,
    pub epochs: RwLock<HashMap<EpochId, V2EpochMeta>>,
    pub snapshot_roots_by_epoch: RwLock<HashMap<EpochId, MerkleHash>>,
    pub current_snapshot_epoch: RwLock<EpochId>,
    pub current_snapshot_root: RwLock<MerkleHash>,
    pub reverse_diff_epochs: RwLock<VecDeque<EpochId>>,
    reverse_diff_pruned_since_compact: AtomicUsize,
    snapshot_transition_lock: Mutex<()>,
}

impl V2StateManager {
    pub fn new(conf: &StorageConfiguration) -> Result<Self> {
        let db_path = conf.path_storage_dir.join("v2_rocksdb");
        let db = Arc::new(V2RocksDb::open(&db_path)?);

        let current_snapshot_epoch = db
            .get_meta(META_CURRENT_SNAPSHOT_EPOCH)?
            .map(|b| h256_from_bytes(&b))
            .unwrap_or(NULL_EPOCH);
        let current_snapshot_root = db
            .get_meta(META_CURRENT_SNAPSHOT_ROOT)?
            .map(|b| h256_from_bytes(&b))
            .unwrap_or(MERKLE_NULL_NODE);
        let flat_tip_epoch = db
            .get_meta(META_FLAT_TIP_EPOCH)?
            .map(|b| h256_from_bytes(&b))
            .unwrap_or(NULL_EPOCH);

        let mut snapshot_roots_by_epoch = HashMap::new();
        snapshot_roots_by_epoch.insert(NULL_EPOCH, MERKLE_NULL_NODE);
        for (k, v) in db.scan_prefix_cf(
            super::rocksdb_store::CF_META,
            META_SNAPSHOT_ROOT_PREFIX,
        )? {
            if k.len() == META_SNAPSHOT_ROOT_PREFIX.len() + 32 && v.len() == 32 {
                let ep = h256_from_bytes(&k[META_SNAPSHOT_ROOT_PREFIX.len()..]);
                let root = h256_from_bytes(&v);
                snapshot_roots_by_epoch.insert(ep, root);
            }
        }
        snapshot_roots_by_epoch.insert(current_snapshot_epoch, current_snapshot_root);

        let epochs = Self::restore_window_epochs(&db)?;
        let reverse_diff_epochs = db
            .get_meta(META_REVERSE_DIFF_EPOCHS)?
            .map(|b| decode_epoch_queue(&b))
            .unwrap_or_default();
        let mut flat_state = FlatStateManager::new(db.clone(), flat_tip_epoch);
        if let Some(overlay_bytes) = db.get_meta(META_FLAT_OVERLAY)? {
            let ops = decode_flat_overlay(&overlay_bytes)?;
            flat_state.restore_tip_overlay(ops);
        }
        let archive = if conf.v2_archive_history {
            Some(RwLock::new(V2ArchiveStore::open(db.clone())?))
        } else {
            None
        };

        Ok(Self {
            conf: conf.clone(),
            db,
            flat_state: RwLock::new(flat_state),
            archive,
            epochs: RwLock::new(epochs),
            snapshot_roots_by_epoch: RwLock::new(snapshot_roots_by_epoch),
            current_snapshot_epoch: RwLock::new(current_snapshot_epoch),
            current_snapshot_root: RwLock::new(current_snapshot_root),
            reverse_diff_epochs: RwLock::new(reverse_diff_epochs),
            reverse_diff_pruned_since_compact: AtomicUsize::new(0),
            snapshot_transition_lock: Mutex::new(()),
        })
    }

    pub fn snapshot_epoch_count(&self) -> u32 {
        self.conf.consensus_param.snapshot_epoch_count
    }

    pub fn get_state_for_genesis_write(self: &Arc<Self>) -> V2State {
        V2State::new_writable(
            self.clone(),
            NULL_EPOCH,
            NULL_EPOCH,
            MERKLE_NULL_NODE,
            NULL_EPOCH,
            MERKLE_NULL_NODE,
            None,
            None,
            GENESIS_DELTA_MPT_KEY_PADDING.clone(),
            None,
            Some(1),
            Some(1),
            NULL_EPOCH,
            true,
        )
    }

    pub fn get_state_no_commit(
        self: &Arc<Self>, state_index: &StateIndex,
    ) -> Result<Option<Box<dyn StateTrait>>> {
        if let Some(meta) = self.epochs.read().get(&state_index.epoch_id).cloned() {
            let cur_snap = *self.current_snapshot_epoch.read();
            if self.archive.is_some()
                && meta.snapshot_epoch_id != NULL_EPOCH
                && meta.snapshot_epoch_id != cur_snap
            {
                return Ok(Some(Box::new(V2ArchiveState::new(
                    self.clone(),
                    meta.epoch_id,
                    meta.height,
                ))));
            }
            let intermediate_root = if meta.maybe_intermediate_mpt_key_padding.is_some() {
                self.epochs
                    .read()
                    .get(&meta.intermediate_epoch_id)
                    .and_then(|m| m.delta_root.clone())
            } else {
                None
            };
            return Ok(Some(Box::new(V2State::new_readonly(
                self.clone(),
                meta.epoch_id,
                meta.snapshot_epoch_id,
                meta.snapshot_merkle_root,
                meta.intermediate_epoch_id,
                meta.intermediate_trie_root_merkle,
                meta.maybe_intermediate_mpt_key_padding,
                intermediate_root,
                meta.delta_mpt_key_padding,
                meta.delta_root,
                Some(meta.delta_trie_height),
                Some(meta.height),
                meta.parent_epoch_id,
                meta.merkle_root,
            ))));
        }

        if let Some(archive) = &self.archive {
            let height = match state_index.maybe_height {
                Some(h) => Some(h),
                None => archive.read().get_height_by_epoch(&state_index.epoch_id)?,
            };
            if let Some(h) = height {
                return Ok(Some(Box::new(V2ArchiveState::new(
                    self.clone(),
                    state_index.epoch_id,
                    h,
                ))));
            }
        }
        Ok(None)
    }

    /// Point-in-time read using consistent lock ordering (`archive` -> `flat_state`).
    pub fn archive_get_at_height(
        &self, height: u64, raw_key: &[u8],
    ) -> Result<Option<Box<[u8]>>> {
        let Some(archive) = &self.archive else {
            return Ok(None);
        };
        let archive_guard = archive.read();
        archive_guard.get_at_height(height, raw_key, |k| {
            self.flat_state.read().get_tip_value(k)
        })
    }

    pub fn get_state_for_next_epoch(
        self: &Arc<Self>, parent_state_index: &StateIndex,
    ) -> Result<Option<V2State>> {
        let maybe_height = parent_state_index.maybe_height.map(|h| h + 1);
        let snapshot_epoch_count = self.snapshot_epoch_count();

        if parent_state_index.maybe_delta_trie_height.unwrap_or_default()
            == snapshot_epoch_count
        {
            // Shift to a new snapshot window, matching v1 StateManager rules.
            let new_snapshot_epoch_id = parent_state_index.intermediate_epoch_id;
            let new_intermediate_epoch_id = parent_state_index.epoch_id;

            if new_snapshot_epoch_id != NULL_EPOCH
                && !self
                    .snapshot_roots_by_epoch
                    .read()
                    .contains_key(&new_snapshot_epoch_id)
            {
                self.advance_snapshot_to(&new_snapshot_epoch_id)?;
            }

            let new_snapshot_merkle_root = self
                .snapshot_roots_by_epoch
                .read()
                .get(&new_snapshot_epoch_id)
                .copied()
                .unwrap_or_else(|| {
                    if new_snapshot_epoch_id == NULL_EPOCH {
                        MERKLE_NULL_NODE
                    } else {
                        panic!(
                            "v2 snapshot root missing for {:?}",
                            new_snapshot_epoch_id
                        )
                    }
                });

            let (intermediate_root_node, intermediate_trie_root_merkle) = {
                let mut epochs = self.epochs.write();
                let Some(inter_meta) = epochs.get_mut(&new_intermediate_epoch_id) else {
                    warn!(
                        "v2 get_state_for_next_epoch: intermediate epoch {:?} missing",
                        new_intermediate_epoch_id
                    );
                    return Ok(None);
                };
                let merkle = match inter_meta.merkle_root {
                    Some(h) => h,
                    None => {
                        let h = V2DeltaMpt::compute_merkle(&mut inter_meta.delta_root, true);
                        inter_meta.merkle_root = Some(h);
                        h
                    }
                };
                (inter_meta.delta_root.clone(), merkle)
            };

            let maybe_intermediate_mpt_key_padding =
                Some(parent_state_index.delta_mpt_key_padding.clone());
            let new_delta_mpt_key_padding = StorageKeyWithSpace::delta_mpt_padding(
                &new_snapshot_merkle_root,
                &intermediate_trie_root_merkle,
            );

            Ok(Some(V2State::new_writable(
                self.clone(),
                parent_state_index.epoch_id,
                new_snapshot_epoch_id,
                new_snapshot_merkle_root,
                new_intermediate_epoch_id,
                intermediate_trie_root_merkle,
                maybe_intermediate_mpt_key_padding,
                intermediate_root_node,
                new_delta_mpt_key_padding,
                None,
                Some(1),
                maybe_height,
                parent_state_index.epoch_id,
                false,
            )))
        } else {
            // Stay in current snapshot window: O(1) Arc clone of parent delta root.
            let parent_delta_root = {
                let epochs = self.epochs.read();
                let Some(parent_meta) = epochs.get(&parent_state_index.epoch_id) else {
                    warn!(
                        "v2 get_state_for_next_epoch: parent epoch {:?} missing",
                        parent_state_index.epoch_id
                    );
                    return Ok(None);
                };
                parent_meta.delta_root.clone()
            };

            let intermediate_root_node =
                if parent_state_index.maybe_intermediate_mpt_key_padding.is_some() {
                    self.epochs
                        .read()
                        .get(&parent_state_index.intermediate_epoch_id)
                        .and_then(|m| m.delta_root.clone())
                } else {
                    None
                };

            let maybe_delta_trie_height =
                parent_state_index.maybe_delta_trie_height.map(|h| h + 1);

            Ok(Some(V2State::new_writable(
                self.clone(),
                parent_state_index.epoch_id,
                parent_state_index.snapshot_epoch_id,
                parent_state_index.snapshot_merkle_root,
                parent_state_index.intermediate_epoch_id,
                parent_state_index.intermediate_trie_root_merkle,
                parent_state_index.maybe_intermediate_mpt_key_padding.clone(),
                intermediate_root_node,
                parent_state_index.delta_mpt_key_padding.clone(),
                parent_delta_root,
                maybe_delta_trie_height,
                maybe_height,
                parent_state_index.epoch_id,
                false,
            )))
        }
    }

    /// Merge `target_snapshot_epoch`'s DeltaMPT in-place into RocksDB's
    /// `CF_SNAPSHOT_MPT` + `CF_SNAPSHOT_KV` with `CF_REVERSE_DIFF` rollback log
    /// and flush pending `flat_state` dirty writes in one atomic `WriteBatch`.
    pub fn advance_snapshot_to(&self, target_snapshot_epoch: &EpochId) -> Result<MerkleHash> {
        let _guard = self.snapshot_transition_lock.lock();
        if let Some(existing) = self
            .snapshot_roots_by_epoch
            .read()
            .get(target_snapshot_epoch)
            .copied()
        {
            return Ok(existing);
        }

        let _profile = cfx_internal_common::sync_profiler::scope(
            cfx_internal_common::sync_profiler::Stage::SnapshotDirectMerge,
        );

        let (delta_root, target_height) = {
            let epochs = self.epochs.read();
            let meta = epochs.get(target_snapshot_epoch).ok_or_else(|| {
                Error::Msg(format!(
                    "v2 advance_snapshot_to: missing epoch {:?}",
                    target_snapshot_epoch
                ))
            })?;
            (meta.delta_root.clone(), meta.height)
        };

        // Iterate the in-memory DeltaMPT and convert to canonical raw KV keys.
        let all_delta_kvs = V2DeltaMpt::iterate_all(&delta_root);
        let mut delete_keys: Vec<(Vec<u8>, ())> = Vec::new();
        let mut set_keys: Vec<MptKeyValue> = Vec::new();
        for (delta_key, val) in all_delta_kvs {
            let raw_key = StorageKeyWithSpace::from_delta_mpt_key(&delta_key).to_key_bytes();
            if val.is_empty() {
                delete_keys.push((raw_key, ()));
            } else {
                set_keys.push((raw_key, val));
            }
        }

        if delete_keys.len() >= 256 {
            delete_keys.par_sort_unstable_by(|a, b| a.0.cmp(&b.0));
        } else {
            delete_keys.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        }
        if set_keys.len() >= 256 {
            set_keys.par_sort_unstable_by(|a, b| a.0.cmp(&b.0));
        } else {
            set_keys.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        }

        // In-place merge using Conflux's exact `MptMerger` for bit-exact `snapshot_root`.
        let mut mpt = RocksDbSnapshotMpt::new(&self.db)?;
        let new_snapshot_root = MptMerger::new(None, &mut mpt)
            .merge_insertion_deletion_separated(
                VecDeleteIter {
                    inner: delete_keys.clone().into_iter(),
                },
                VecSetIter {
                    inner: set_keys.clone().into_iter(),
                },
                false,
            )?;
        let (mpt_overlay, mpt_reverse_diff) = mpt.into_changes();

        let max_reverse_diff_windows =
            2 + self.conf.additional_maintained_snapshot_count as usize;
        let (prune_reverse_diff_epochs, encoded_reverse_diff_epochs) = {
            let mut q = self.reverse_diff_epochs.write();
            q.push_back(*target_snapshot_epoch);
            let mut pruned = Vec::new();
            while q.len() > max_reverse_diff_windows {
                if let Some(old_ep) = q.pop_front() {
                    pruned.push(old_ep);
                }
            }
            (pruned, encode_epoch_queue(&q))
        };

        let old_snapshot_vals = self.db.commit_snapshot_transition(
            target_snapshot_epoch,
            &new_snapshot_root,
            mpt_overlay,
            mpt_reverse_diff,
            &delete_keys,
            &set_keys,
            &prune_reverse_diff_epochs,
            &encoded_reverse_diff_epochs,
        )?;
        self.flat_state.write().on_snapshot_advanced(
            &delete_keys,
            &set_keys,
            &old_snapshot_vals,
        );
        if !prune_reverse_diff_epochs.is_empty() {
            let prev = self
                .reverse_diff_pruned_since_compact
                .fetch_add(prune_reverse_diff_epochs.len(), Ordering::Relaxed);
            if prev + prune_reverse_diff_epochs.len() >= 4 {
                self.reverse_diff_pruned_since_compact
                    .store(0, Ordering::Relaxed);
                let _ = self.db.compact_cf(CF_REVERSE_DIFF);
            }
        }
        if let Some(archive) = &self.archive {
            archive.write().flush()?;
        }

        *self.current_snapshot_epoch.write() = *target_snapshot_epoch;
        *self.current_snapshot_root.write() = new_snapshot_root;
        self.snapshot_roots_by_epoch
            .write()
            .insert(*target_snapshot_epoch, new_snapshot_root);

        // Keep at least 2 full snapshot windows (plus additional_maintained_snapshot_count).
        let keep_windows = 2u64 + self.conf.additional_maintained_snapshot_count as u64;
        let retain_span = keep_windows * self.snapshot_epoch_count() as u64;
        let min_height = target_height.saturating_sub(retain_span);
        if min_height > 0 {
            let mut epochs = self.epochs.write();
            let snapshot_roots = self.snapshot_roots_by_epoch.read();
            epochs.retain(|ep, meta| {
                meta.height >= min_height || snapshot_roots.contains_key(ep)
            });
            drop(snapshot_roots);
            drop(epochs);
            self.flat_state.write().prune_diffs_below_height(min_height);
        }

        Ok(new_snapshot_root)
    }

    pub fn commit_epoch(
        &self,
        meta: V2EpochMeta,
        flat_writes: Vec<(Vec<u8>, Option<Box<[u8]>>)>,
    ) -> Result<()> {
        let epoch_id = meta.epoch_id;
        let parent_epoch_id = meta.parent_epoch_id;
        let height = meta.height;

        self.epochs.write().insert(epoch_id, meta);
        let maybe_record = self
            .flat_state
            .write()
            .commit_epoch(epoch_id, parent_epoch_id, height, flat_writes)?;
        if let (Some(archive), Some(record)) = (&self.archive, maybe_record) {
            archive.write().apply_commit_record(record)?;
        }
        Ok(())
    }

    /// Compute and cache the exact `delta_root` for any epoch currently in memory.
    /// Used by Staged Sync (§3.2) when intermediate per-epoch hashing was deferred.
    pub fn compute_merkle_for_epoch(
        &self, epoch_id: &EpochId,
    ) -> Result<Option<MerkleHash>> {
        let mut epochs = self.epochs.write();
        let Some(meta) = epochs.get_mut(epoch_id) else {
            return Ok(None);
        };
        if let Some(h) = meta.merkle_root {
            return Ok(Some(h));
        }
        let h = V2DeltaMpt::compute_merkle(&mut meta.delta_root, true);
        meta.merkle_root = Some(h);
        Ok(Some(h))
    }

    /// Staged Sync window verifier (§3.2): checks the boundary epoch first;
    /// if it matches, the whole window passes in 1 hash. Otherwise binary-searches
    /// to return the exact first diverging `EpochId` without re-executing EVM.
    pub fn verify_or_bisect_window(
        &self, window_epochs: &[(EpochId, MerkleHash)],
    ) -> Result<Option<EpochId>> {
        if window_epochs.is_empty() {
            return Ok(None);
        }
        let (last_ep, last_expected) = window_epochs.last().unwrap();
        let last_actual = self.compute_merkle_for_epoch(last_ep)?.ok_or_else(|| {
            Error::Msg(format!("v2 bisect: missing boundary epoch {:?}", last_ep))
        })?;
        if &last_actual == last_expected {
            return Ok(None);
        }

        let mut lo = 0usize;
        let mut hi = window_epochs.len() - 1;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let (mid_ep, mid_expected) = &window_epochs[mid];
            let mid_actual = self.compute_merkle_for_epoch(mid_ep)?.ok_or_else(|| {
                Error::Msg(format!("v2 bisect: missing epoch {:?}", mid_ep))
            })?;
            if &mid_actual == mid_expected {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        Ok(Some(window_epochs[lo].0))
    }

    /// Begin a streaming snapshot restore into v2 RocksDB (`CF_SNAPSHOT_KV`,
    /// `CF_FLAT_STATE`, and `CF_SNAPSHOT_MPT`).
    pub fn begin_streaming_snapshot_restore(
        self: &Arc<Self>, snapshot_epoch_id: EpochId,
        expected_merkle_root: MerkleHash,
    ) -> Result<V2SnapshotRestorer> {
        let _guard = self.snapshot_transition_lock.lock();
        self.db.clear_cf(CF_SNAPSHOT_MPT)?;
        self.db.clear_cf(CF_SNAPSHOT_KV)?;
        self.db.clear_cf(CF_FLAT_STATE)?;
        Ok(V2SnapshotRestorer {
            manager: self.clone(),
            snapshot_epoch_id,
            expected_merkle_root,
            staged_kvs: Vec::new(),
        })
    }

    pub fn graceful_shutdown(&self) {
        let (flat_overlay, flat_tip) = {
            let flat = self.flat_state.read();
            (flat.export_tip_overlay(), flat.tip_epoch())
        };
        let encoded_overlay = encode_flat_overlay(&flat_overlay);
        if let Err(e) = self.db.save_flat_overlay(&encoded_overlay, &flat_tip) {
            error!("v2 failed to persist flat_state overlay on shutdown: {:?}", e);
        }
        if let Some(archive) = &self.archive {
            if let Err(e) = archive.write().flush() {
                error!("v2 failed to flush archive history on shutdown: {:?}", e);
            }
        }
        if let Err(e) = self.persist_window_epochs() {
            error!("v2 failed to persist window delta on shutdown: {:?}", e);
        }
        if let Err(e) = self.db.flush_all(true) {
            error!("v2 failed to flush rocksdb on shutdown: {:?}", e);
        }
    }

    fn persist_window_epochs(&self) -> Result<()> {
        let epochs = self.epochs.read();
        let mut next_row: u64 = 1;
        let mut node_rows: Vec<(u64, Vec<u8>)> = Vec::new();
        let mut seen_nodes: HashMap<usize, u64> = HashMap::new();

        // Serialize only the latest snapshot window + intermediate/current tip epochs.
        let mut meta_buf = Vec::new();
        let count = epochs.len() as u32;
        meta_buf.extend_from_slice(&count.to_be_bytes());

        for meta in epochs.values() {
            let delta_row = match &meta.delta_root {
                None => 0u64,
                Some(arc) => V2DeltaMpt::serialize_node(
                    arc.as_ref(),
                    &mut next_row,
                    &mut seen_nodes,
                    &mut node_rows,
                ),
            };
            encode_epoch_meta(&mut meta_buf, meta, delta_row);
        }

        self.db.replace_window_delta(&node_rows, &meta_buf)
    }

    fn restore_window_epochs(db: &V2RocksDb) -> Result<HashMap<EpochId, V2EpochMeta>> {
        let (rows, maybe_checkpoint) = db.load_window_delta()?;
        let Some(meta_buf) = maybe_checkpoint else {
            return Ok(HashMap::new());
        };
        if meta_buf.len() < 4 {
            return Ok(HashMap::new());
        }

        let row_map: HashMap<u64, Vec<u8>> = rows.into_iter().collect();
        let mut node_cache: HashMap<u64, Arc<V2TrieNode>> = HashMap::new();

        let mut pos = 0;
        let count = u32::from_be_bytes([
            meta_buf[pos],
            meta_buf[pos + 1],
            meta_buf[pos + 2],
            meta_buf[pos + 3],
        ]) as usize;
        pos += 4;

        let mut epochs = HashMap::with_capacity(count);
        for _ in 0..count {
            let (meta, delta_row) = decode_epoch_meta(&meta_buf, &mut pos)?;
            let delta_root = if delta_row == 0 {
                None
            } else {
                Some(V2DeltaMpt::deserialize_node(
                    delta_row,
                    &row_map,
                    &mut node_cache,
                )?)
            };
            let mut full_meta = meta;
            full_meta.delta_root = delta_root;
            epochs.insert(full_meta.epoch_id, full_meta);
        }

        // Prevent unused warning on HashSet if pruned later.
        let _ = HashSet::<EpochId>::new;
        Ok(epochs)
    }
}

/// Streaming snapshot restorer for v2 storage (§4.3.2): writes each verified
/// chunk directly into `CF_SNAPSHOT_KV` + `CF_FLAT_STATE`, then parallel-sorts
/// staged keys and constructs `CF_SNAPSHOT_MPT` in-place during `finalize`.
pub struct V2SnapshotRestorer {
    manager: Arc<V2StateManager>,
    snapshot_epoch_id: EpochId,
    expected_merkle_root: MerkleHash,
    staged_kvs: Vec<MptKeyValue>,
}

impl V2SnapshotRestorer {
    pub fn append_chunk(
        &mut self, keys: &[Vec<u8>], values: &[Vec<u8>],
    ) -> Result<()> {
        self.manager.db.write_snapshot_restore_chunk(keys, values)?;
        self.staged_kvs.reserve(keys.len());
        for (k, v) in keys.iter().zip(values.iter()) {
            self.staged_kvs
                .push((k.clone(), v.clone().into_boxed_slice()));
        }
        Ok(())
    }

    pub fn finalize(mut self) -> Result<MerkleHash> {
        let _guard = self.manager.snapshot_transition_lock.lock();
        if self.staged_kvs.len() >= 256 {
            self.staged_kvs.par_sort_unstable_by(|a, b| a.0.cmp(&b.0));
        } else {
            self.staged_kvs.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        }
        self.staged_kvs.dedup_by(|a, b| a.0 == b.0);

        let mut mpt = RocksDbSnapshotMpt::new(&self.manager.db)?;
        let computed_root = MptMerger::new(None, &mut mpt)
            .merge_insertion_deletion_separated(
                VecDeleteIter {
                    inner: Vec::new().into_iter(),
                },
                VecSetIter {
                    inner: self.staged_kvs.into_iter(),
                },
                false,
            )?;
        if computed_root != self.expected_merkle_root {
            return Err(Error::Msg(format!(
                "v2 streaming snapshot restore merkle root mismatch: expected {:?}, computed {:?}",
                self.expected_merkle_root, computed_root
            )));
        }

        let (mpt_overlay, _) = mpt.into_changes();
        self.manager.db.commit_streaming_snapshot_mpt(
            &self.snapshot_epoch_id,
            &computed_root,
            mpt_overlay,
        )?;

        *self.manager.current_snapshot_epoch.write() = self.snapshot_epoch_id;
        *self.manager.current_snapshot_root.write() = computed_root;
        self.manager
            .snapshot_roots_by_epoch
            .write()
            .insert(self.snapshot_epoch_id, computed_root);
        *self.manager.flat_state.write() =
            FlatStateManager::new(self.manager.db.clone(), self.snapshot_epoch_id);

        Ok(computed_root)
    }
}

fn h256_from_bytes(bytes: &[u8]) -> MerkleHash {
    let mut h = MerkleHash::zero();
    h.as_bytes_mut().copy_from_slice(&bytes[..32]);
    h
}

fn encode_epoch_queue(q: &VecDeque<EpochId>) -> Vec<u8> {
    let mut buf = Vec::with_capacity(4 + q.len() * 32);
    buf.extend_from_slice(&(q.len() as u32).to_be_bytes());
    for ep in q {
        buf.extend_from_slice(ep.as_bytes());
    }
    buf
}

fn decode_epoch_queue(buf: &[u8]) -> VecDeque<EpochId> {
    if buf.len() < 4 {
        return VecDeque::new();
    }
    let count = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let mut q = VecDeque::with_capacity(count);
    let mut pos = 4;
    for _ in 0..count {
        if pos + 32 > buf.len() {
            break;
        }
        q.push_back(h256_from_bytes(&buf[pos..pos + 32]));
        pos += 32;
    }
    q
}

fn encode_flat_overlay(ops: &[(Vec<u8>, Option<Box<[u8]>>)]) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(&(ops.len() as u32).to_be_bytes());
    for (k, v) in ops {
        buf.extend_from_slice(&(k.len() as u32).to_be_bytes());
        buf.extend_from_slice(k);
        match v {
            None => buf.push(0),
            Some(bytes) => {
                buf.push(1);
                buf.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
                buf.extend_from_slice(bytes);
            }
        }
    }
    buf
}

fn decode_flat_overlay(buf: &[u8]) -> Result<Vec<(Vec<u8>, Option<Box<[u8]>>)>> {
    if buf.len() < 4 {
        return Ok(Vec::new());
    }
    let count = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let mut pos = 4;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        if pos + 4 > buf.len() {
            return Err(Error::Msg("truncated flat overlay key len".into()));
        }
        let klen = u32::from_be_bytes(buf[pos..pos + 4].try_into().unwrap()) as usize;
        pos += 4;
        if pos + klen + 1 > buf.len() {
            return Err(Error::Msg("truncated flat overlay key".into()));
        }
        let key = buf[pos..pos + klen].to_vec();
        pos += klen;
        let tag = buf[pos];
        pos += 1;
        let val = match tag {
            0 => None,
            1 => {
                if pos + 4 > buf.len() {
                    return Err(Error::Msg("truncated flat overlay val len".into()));
                }
                let vlen =
                    u32::from_be_bytes(buf[pos..pos + 4].try_into().unwrap()) as usize;
                pos += 4;
                if pos + vlen > buf.len() {
                    return Err(Error::Msg("truncated flat overlay val".into()));
                }
                let v = buf[pos..pos + vlen].to_vec().into_boxed_slice();
                pos += vlen;
                Some(v)
            }
            t => return Err(Error::Msg(format!("invalid flat overlay tag {}", t))),
        };
        out.push((key, val));
    }
    Ok(out)
}

fn encode_epoch_meta(buf: &mut Vec<u8>, meta: &V2EpochMeta, delta_row: u64) {
    buf.extend_from_slice(meta.epoch_id.as_bytes());
    buf.extend_from_slice(meta.parent_epoch_id.as_bytes());
    buf.extend_from_slice(&meta.height.to_be_bytes());
    buf.extend_from_slice(&meta.delta_trie_height.to_be_bytes());
    buf.extend_from_slice(meta.snapshot_epoch_id.as_bytes());
    buf.extend_from_slice(meta.snapshot_merkle_root.as_bytes());
    buf.extend_from_slice(meta.intermediate_epoch_id.as_bytes());
    buf.extend_from_slice(meta.intermediate_trie_root_merkle.as_bytes());
    match &meta.maybe_intermediate_mpt_key_padding {
        None => buf.push(0),
        Some(pad) => {
            buf.push(1);
            buf.extend_from_slice(pad.as_ref());
        }
    }
    buf.extend_from_slice(meta.delta_mpt_key_padding.as_ref());
    match meta.merkle_root {
        None => buf.push(0),
        Some(h) => {
            buf.push(1);
            buf.extend_from_slice(h.as_bytes());
        }
    }
    buf.extend_from_slice(&delta_row.to_be_bytes());
}

fn decode_epoch_meta(buf: &[u8], pos: &mut usize) -> Result<(V2EpochMeta, u64)> {
    let take_h256 = |p: &mut usize| -> MerkleHash {
        let h = h256_from_bytes(&buf[*p..*p + 32]);
        *p += 32;
        h
    };
    let take_padding = |p: &mut usize| -> DeltaMptKeyPadding {
        let mut pad = DeltaMptKeyPadding::default();
        let len = pad.len();
        pad.copy_from_slice(&buf[*p..*p + len]);
        *p += len;
        pad
    };

    let epoch_id = take_h256(pos);
    let parent_epoch_id = take_h256(pos);
    let height = u64::from_be_bytes(buf[*pos..*pos + 8].try_into().unwrap());
    *pos += 8;
    let delta_trie_height = u32::from_be_bytes(buf[*pos..*pos + 4].try_into().unwrap());
    *pos += 4;
    let snapshot_epoch_id = take_h256(pos);
    let snapshot_merkle_root = take_h256(pos);
    let intermediate_epoch_id = take_h256(pos);
    let intermediate_trie_root_merkle = take_h256(pos);
    let maybe_intermediate_mpt_key_padding = match buf[*pos] {
        0 => {
            *pos += 1;
            None
        }
        1 => {
            *pos += 1;
            Some(take_padding(pos))
        }
        t => return Err(Error::Msg(format!("invalid v2 padding tag {}", t)).into()),
    };
    let delta_mpt_key_padding = take_padding(pos);
    let merkle_root = match buf[*pos] {
        0 => {
            *pos += 1;
            None
        }
        1 => {
            *pos += 1;
            Some(take_h256(pos))
        }
        t => return Err(Error::Msg(format!("invalid v2 merkle tag {}", t)).into()),
    };
    let delta_row = u64::from_be_bytes(buf[*pos..*pos + 8].try_into().unwrap());
    *pos += 8;

    Ok((
        V2EpochMeta {
            epoch_id,
            parent_epoch_id,
            height,
            delta_trie_height,
            snapshot_epoch_id,
            snapshot_merkle_root,
            intermediate_epoch_id,
            intermediate_trie_root_merkle,
            maybe_intermediate_mpt_key_padding,
            delta_mpt_key_padding,
            delta_root: None,
            merkle_root,
        },
        delta_row,
    ))
}
