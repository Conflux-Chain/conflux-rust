// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use std::{
    collections::{BTreeMap, HashMap},
    fs,
    ops::Bound,
    path::Path,
};

use fallible_iterator::FallibleIterator;
use primitives::{EpochId, MerkleHash, MERKLE_NULL_NODE};
use rlp::{Decodable, Encodable, Rlp};
use rocksdb::{
    rocksdb_options::ColumnFamilyDescriptor, BlockBasedOptions, CFHandle,
    ColumnFamilyOptions, DBCompressionType, DBOptions, ReadOptions, SeekKey,
    Writable, WriteBatch, WriteOptions, DB,
};

use super::{FlatStateStore, PathMptStore};
use crate::{
    impls::{
        errors::*,
        merkle_patricia_trie::{CompressedPathRaw, CompressedPathTrait},
        storage_db::snapshot_mpt::{
            mpt_node_path_from_db_key, mpt_node_path_to_db_key,
        },
    },
    storage_db::snapshot_mpt::{
        SnapshotMptIteraterTrait, SnapshotMptNode, SnapshotMptTraitRead,
        SnapshotMptTraitReadAndIterate, SnapshotMptTraitRw,
    },
};

pub const CF_FLAT_STATE: &str = "flat_state";
pub const CF_SNAPSHOT_KV: &str = "snapshot_kv";
pub const CF_SNAPSHOT_MPT: &str = "snapshot_mpt";
pub const CF_REVERSE_DIFF: &str = "reverse_diff";
pub const CF_WINDOW_DELTA: &str = "window_delta";
pub const CF_META: &str = "meta";
pub const CF_CHANGE_SETS: &str = "change_sets";
pub const CF_HISTORY_INDEX: &str = "history_index";

const ALL_CFS: [&str; 8] = [
    CF_FLAT_STATE,
    CF_SNAPSHOT_KV,
    CF_SNAPSHOT_MPT,
    CF_REVERSE_DIFF,
    CF_WINDOW_DELTA,
    CF_META,
    CF_CHANGE_SETS,
    CF_HISTORY_INDEX,
];

pub const META_CURRENT_SNAPSHOT_EPOCH: &[u8] = b"current_snapshot_epoch";
pub const META_CURRENT_SNAPSHOT_ROOT: &[u8] = b"current_snapshot_root";
pub const META_FLAT_TIP_EPOCH: &[u8] = b"flat_tip_epoch";
pub const META_FLAT_OVERLAY: &[u8] = b"flat_overlay";
pub const META_REVERSE_DIFF_EPOCHS: &[u8] = b"reverse_diff_epochs";
pub const META_SNAPSHOT_ROOT_PREFIX: &[u8] = b"snapshot_root_";
pub const META_STAGE_PROGRESS: &[u8] = b"stage_progress";
pub const META_WINDOW_CHECKPOINT: &[u8] = b"window_checkpoint";
pub const META_ARCHIVE_MAX_HEIGHT: &[u8] = b"archive_max_h";
pub const META_ARCHIVE_EP_HEIGHT_PREFIX: &[u8] = b"archive_ep_h_";

const V2_MAX_TOTAL_WAL_SIZE: u64 = 256 * 1024 * 1024;

fn map_rdb_err(msg: String) -> Error {
    Error::Msg(format!("v2 rocksdb error: {}", msg))
}

fn default_cf_options(block_size: usize) -> ColumnFamilyOptions {
    let mut cf_opts = ColumnFamilyOptions::default();
    let mut block_opts = BlockBasedOptions::default();
    block_opts.set_block_size(block_size);
    block_opts.set_cache_index_and_filter_blocks(true);
    cf_opts.set_block_based_table_factory(&block_opts);
    cf_opts.set_level_compaction_dynamic_level_bytes(true);
    cf_opts.compression_per_level(&[
        DBCompressionType::No,
        DBCompressionType::No,
        DBCompressionType::Lz4,
        DBCompressionType::Lz4,
        DBCompressionType::Lz4,
        DBCompressionType::Zstd,
        DBCompressionType::Zstd,
    ]);
    cf_opts.bottommost_compression(DBCompressionType::Zstd);
    cf_opts.set_write_buffer_size(64 * 1024 * 1024);
    cf_opts
}

pub struct V2RocksDb {
    inner: DB,
}

#[inline]
fn default_read_opts() -> ReadOptions {
    let mut read_opts = ReadOptions::default();
    read_opts.fill_cache(true);
    read_opts
}

#[inline]
fn default_write_opts() -> WriteOptions {
    let mut write_opts = WriteOptions::default();
    write_opts.set_sync(false);
    write_opts.disable_wal(false);
    write_opts
}

impl V2RocksDb {
    pub fn open(path: &Path) -> Result<Self> {
        fs::create_dir_all(path)?;

        let mut db_opts = DBOptions::default();
        db_opts.create_if_missing(true);
        db_opts.create_missing_column_families(true);
        db_opts.set_max_open_files(2048);
        db_opts.set_max_total_wal_size(V2_MAX_TOTAL_WAL_SIZE);
        db_opts.set_keep_log_file_num(1);

        let cf_descriptors: Vec<ColumnFamilyDescriptor> = ALL_CFS
            .iter()
            .map(|name| {
                let block_size = match *name {
                    CF_FLAT_STATE | CF_SNAPSHOT_KV => 8 * 1024,
                    CF_SNAPSHOT_MPT => 16 * 1024,
                    _ => 16 * 1024,
                };
                ColumnFamilyDescriptor::new(
                    *name,
                    default_cf_options(block_size),
                )
            })
            .collect();

        let inner =
            DB::open_cf(db_opts, path.to_str().unwrap(), cf_descriptors)
                .map_err(map_rdb_err)?;

        Ok(Self { inner })
    }

    fn cf(&self, name: &str) -> &CFHandle {
        self.inner
            .cf_handle(name)
            .unwrap_or_else(|| panic!("missing v2 column family {}", name))
    }

    pub fn get_cf(&self, cf_name: &str, key: &[u8]) -> Result<Option<Box<[u8]>>> {
        let cf = self.cf(cf_name);
        self.inner
            .get_cf_opt(cf, key, &default_read_opts())
            .map(|opt| opt.map(|v| v.to_vec().into_boxed_slice()))
            .map_err(map_rdb_err)
    }

    #[allow(dead_code)]
    pub fn put_cf(&self, cf_name: &str, key: &[u8], value: &[u8]) -> Result<()> {
        let cf = self.cf(cf_name);
        let batch = WriteBatch::default();
        batch.put_cf(cf, key, value).map_err(map_rdb_err)?;
        self.inner
            .write_opt(&batch, &default_write_opts())
            .map_err(map_rdb_err)
    }

    #[allow(dead_code)]
    pub fn delete_cf(&self, cf_name: &str, key: &[u8]) -> Result<()> {
        let cf = self.cf(cf_name);
        let batch = WriteBatch::default();
        batch.delete_cf(cf, key).map_err(map_rdb_err)?;
        self.inner
            .write_opt(&batch, &default_write_opts())
            .map_err(map_rdb_err)
    }

    pub fn scan_prefix_cf(
        &self, cf_name: &str, prefix: &[u8],
    ) -> Result<Vec<(Vec<u8>, Box<[u8]>)>> {
        let cf = self.cf(cf_name);
        let mut iter = self.inner.iter_cf_opt(cf, ReadOptions::default());
        if prefix.is_empty() {
            iter.seek(SeekKey::Start).map_err(map_rdb_err)?;
        } else {
            iter.seek(SeekKey::Key(prefix)).map_err(map_rdb_err)?;
        }
        let mut out = Vec::new();
        while iter.valid().map_err(map_rdb_err)? {
            let k = iter.key();
            if !prefix.is_empty() && !k.starts_with(prefix) {
                break;
            }
            let v = iter.value();
            out.push((k.to_vec(), v.to_vec().into_boxed_slice()));
            iter.next().map_err(map_rdb_err)?;
        }
        Ok(out)
    }

    /// Scan keys strictly in `(start_excl, end_excl)`.
    pub fn scan_range_excl_cf(
        &self, cf_name: &str, start_excl: &[u8], end_excl: &[u8],
    ) -> Result<Vec<(Vec<u8>, Box<[u8]>)>> {
        let cf = self.cf(cf_name);
        let mut iter = self.inner.iter_cf_opt(cf, ReadOptions::default());
        iter.seek(SeekKey::Key(start_excl)).map_err(map_rdb_err)?;
        let mut out = Vec::new();
        while iter.valid().map_err(map_rdb_err)? {
            let k = iter.key();
            if k >= end_excl {
                break;
            }
            if k > start_excl {
                out.push((k.to_vec(), iter.value().to_vec().into_boxed_slice()));
            }
            iter.next().map_err(map_rdb_err)?;
        }
        Ok(out)
    }

    /// Scan keys in `[lower_incl, upper_excl)`.
    pub fn scan_range_cf(
        &self, cf_name: &str, lower_incl: &[u8], upper_excl: Option<&[u8]>,
    ) -> Result<Vec<(Vec<u8>, Box<[u8]>)>> {
        let cf = self.cf(cf_name);
        let mut iter = self.inner.iter_cf_opt(cf, ReadOptions::default());
        if lower_incl.is_empty() {
            iter.seek(SeekKey::Start).map_err(map_rdb_err)?;
        } else {
            iter.seek(SeekKey::Key(lower_incl)).map_err(map_rdb_err)?;
        }
        let mut out = Vec::new();
        while iter.valid().map_err(map_rdb_err)? {
            let k = iter.key();
            if let Some(upper) = upper_excl {
                if k >= upper {
                    break;
                }
            }
            out.push((k.to_vec(), iter.value().to_vec().into_boxed_slice()));
            iter.next().map_err(map_rdb_err)?;
        }
        Ok(out)
    }

    pub fn get_flat(&self, key: &[u8]) -> Result<Option<Box<[u8]>>> {
        self.get_cf(CF_FLAT_STATE, key)
    }

    /// Canonical snapshot KV is served directly from `CF_FLAT_STATE` (which on
    /// disk always equals `current_snapshot_epoch`), avoiding a 2x duplicate copy.
    pub fn get_snapshot_kv(&self, key: &[u8]) -> Result<Option<Box<[u8]>>> {
        self.get_cf(CF_FLAT_STATE, key)
    }

    pub fn scan_snapshot_kv_range(
        &self, lower_incl: &[u8], upper_excl: Option<&[u8]>,
    ) -> Result<Vec<(Vec<u8>, Box<[u8]>)>> {
        self.scan_range_cf(CF_FLAT_STATE, lower_incl, upper_excl)
    }

    pub fn get_meta(&self, key: &[u8]) -> Result<Option<Box<[u8]>>> {
        self.get_cf(CF_META, key)
    }

    pub fn put_batch_cf(
        &self, cf_name: &str, ops: &[(Vec<u8>, Option<Box<[u8]>>)],
    ) -> Result<()> {
        if ops.is_empty() {
            return Ok(());
        }
        let cf = self.cf(cf_name);
        let batch = WriteBatch::default();
        for (k, v) in ops {
            match v {
                Some(bytes) => batch.put_cf(cf, k, bytes).map_err(map_rdb_err)?,
                None => batch.delete_cf(cf, k).map_err(map_rdb_err)?,
            }
        }
        self.inner
            .write_opt(&batch, &default_write_opts())
            .map_err(map_rdb_err)
    }

    pub fn replace_window_delta(
        &self, entries: &[(u64, Vec<u8>)], checkpoint_meta: &[u8],
    ) -> Result<()> {
        let cf_delta = self.cf(CF_WINDOW_DELTA);
        let cf_meta = self.cf(CF_META);
        let batch = WriteBatch::default();

        // Remove previous window delta entries first.
        let mut iter = self.inner.iter_cf_opt(cf_delta, ReadOptions::default());
        iter.seek(SeekKey::Start).map_err(map_rdb_err)?;
        while iter.valid().map_err(map_rdb_err)? {
            batch.delete_cf(cf_delta, iter.key()).map_err(map_rdb_err)?;
            iter.next().map_err(map_rdb_err)?;
        }

        // Write new entries keyed by binary 8-byte big-endian RowNumber.
        for (row_num, value) in entries {
            batch
                .put_cf(cf_delta, &row_num.to_be_bytes(), value)
                .map_err(map_rdb_err)?;
        }
        batch
            .put_cf(cf_meta, META_WINDOW_CHECKPOINT, checkpoint_meta)
            .map_err(map_rdb_err)?;
        batch
            .put_cf(cf_meta, META_STAGE_PROGRESS, b"window_flushed")
            .map_err(map_rdb_err)?;

        self.inner
            .write_opt(&batch, &default_write_opts())
            .map_err(map_rdb_err)
    }

    pub fn load_window_delta(&self) -> Result<(Vec<(u64, Vec<u8>)>, Option<Box<[u8]>>)> {
        let checkpoint = self.get_meta(META_WINDOW_CHECKPOINT)?;
        let cf_delta = self.cf(CF_WINDOW_DELTA);
        let mut iter = self.inner.iter_cf_opt(cf_delta, ReadOptions::default());
        iter.seek(SeekKey::Start).map_err(map_rdb_err)?;
        let mut entries = Vec::new();
        while iter.valid().map_err(map_rdb_err)? {
            let k = iter.key();
            if k.len() == 8 {
                let mut arr = [0u8; 8];
                arr.copy_from_slice(k);
                let row_num = u64::from_be_bytes(arr);
                entries.push((row_num, iter.value().to_vec()));
            }
            iter.next().map_err(map_rdb_err)?;
        }
        Ok((entries, checkpoint))
    }

    pub fn snapshot_root_meta_key(epoch_id: &EpochId) -> Vec<u8> {
        let mut key = Vec::with_capacity(META_SNAPSHOT_ROOT_PREFIX.len() + 32);
        key.extend_from_slice(META_SNAPSHOT_ROOT_PREFIX);
        key.extend_from_slice(epoch_id.as_bytes());
        key
    }

    fn reverse_diff_key(epoch_id: &EpochId, kind: u8, key: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(32 + 1 + key.len());
        out.extend_from_slice(epoch_id.as_bytes());
        out.push(kind);
        out.extend_from_slice(key);
        out
    }

    fn encode_reverse_val(old_val: &Option<Box<[u8]>>) -> Vec<u8> {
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

    /// Atomically commit a snapshot transition: in-place `CF_SNAPSHOT_MPT` updates,
    /// canonical `CF_FLAT_STATE` snapshot updates (single copy; no `CF_SNAPSHOT_KV`
    /// duplication), bounded `CF_REVERSE_DIFF` rollback log (pruning expired
    /// snapshot prefixes), and `CF_META` pointers.
    ///
    /// Returns the previous snapshot values for every modified key so
    /// `FlatStateManager::on_snapshot_advanced` can keep its in-memory tip overlay
    /// consistent.
    #[allow(clippy::too_many_arguments)]
    pub fn commit_snapshot_transition(
        &self,
        new_snapshot_epoch: &EpochId,
        new_snapshot_root: &MerkleHash,
        mpt_overlay: BTreeMap<Vec<u8>, Option<Box<[u8]>>>,
        mpt_reverse_diff: BTreeMap<Vec<u8>, Option<Box<[u8]>>>,
        kv_deletes: &[(Vec<u8>, ())],
        kv_sets: &[(Vec<u8>, Box<[u8]>)],
        prune_reverse_diff_epochs: &[EpochId],
        encoded_reverse_diff_epochs: &[u8],
    ) -> Result<HashMap<Vec<u8>, Option<Box<[u8]>>>> {
        let cf_mpt = self.cf(CF_SNAPSHOT_MPT);
        let cf_flat = self.cf(CF_FLAT_STATE);
        let cf_rev = self.cf(CF_REVERSE_DIFF);
        let cf_meta = self.cf(CF_META);

        let batch = WriteBatch::default();

        // 1. Prune expired reverse_diff prefixes in the same atomic batch.
        for old_ep in prune_reverse_diff_epochs {
            let prefix = old_ep.as_bytes();
            let mut iter = self.inner.iter_cf_opt(cf_rev, default_read_opts());
            iter.seek(SeekKey::Key(prefix)).map_err(map_rdb_err)?;
            while iter.valid().map_err(map_rdb_err)? {
                let k = iter.key();
                if !k.starts_with(prefix) {
                    break;
                }
                batch.delete_cf(cf_rev, k).map_err(map_rdb_err)?;
                iter.next().map_err(map_rdb_err)?;
            }
        }

        // 2. Snapshot MPT node updates & reverse diff.
        for (k, v) in mpt_overlay {
            match v {
                Some(bytes) => batch.put_cf(cf_mpt, &k, &bytes).map_err(map_rdb_err)?,
                None => batch.delete_cf(cf_mpt, &k).map_err(map_rdb_err)?,
            }
        }
        for (k, old_v) in mpt_reverse_diff {
            let rk = Self::reverse_diff_key(new_snapshot_epoch, b'm', &k);
            let rv = Self::encode_reverse_val(&old_v);
            batch.put_cf(cf_rev, &rk, &rv).map_err(map_rdb_err)?;
        }

        // 3. Single canonical snapshot KV update directly in CF_FLAT_STATE.
        let mut old_snapshot_vals =
            HashMap::with_capacity(kv_deletes.len() + kv_sets.len());
        for (k, _) in kv_deletes {
            let old_v = self.get_cf(CF_FLAT_STATE, k)?;
            let rk = Self::reverse_diff_key(new_snapshot_epoch, b'k', k);
            let rv = Self::encode_reverse_val(&old_v);
            batch.put_cf(cf_rev, &rk, &rv).map_err(map_rdb_err)?;
            batch.delete_cf(cf_flat, k).map_err(map_rdb_err)?;
            old_snapshot_vals.insert(k.clone(), old_v);
        }
        for (k, new_v) in kv_sets {
            let old_v = self.get_cf(CF_FLAT_STATE, k)?;
            let rk = Self::reverse_diff_key(new_snapshot_epoch, b'k', k);
            let rv = Self::encode_reverse_val(&old_v);
            batch.put_cf(cf_rev, &rk, &rv).map_err(map_rdb_err)?;
            batch.put_cf(cf_flat, k, new_v).map_err(map_rdb_err)?;
            old_snapshot_vals.insert(k.clone(), old_v);
        }

        // 4. Update metadata atomically.
        batch
            .put_cf(cf_meta, META_CURRENT_SNAPSHOT_EPOCH, new_snapshot_epoch.as_bytes())
            .map_err(map_rdb_err)?;
        batch
            .put_cf(cf_meta, META_CURRENT_SNAPSHOT_ROOT, new_snapshot_root.as_bytes())
            .map_err(map_rdb_err)?;
        batch
            .put_cf(cf_meta, META_REVERSE_DIFF_EPOCHS, encoded_reverse_diff_epochs)
            .map_err(map_rdb_err)?;
        batch
            .put_cf(
                cf_meta,
                &Self::snapshot_root_meta_key(new_snapshot_epoch),
                new_snapshot_root.as_bytes(),
            )
            .map_err(map_rdb_err)?;
        batch
            .put_cf(cf_meta, META_STAGE_PROGRESS, b"snapshot_committed")
            .map_err(map_rdb_err)?;

        self.inner
            .write_opt(&batch, &default_write_opts())
            .map_err(map_rdb_err)?;

        Ok(old_snapshot_vals)
    }

    /// Roll back a previously committed snapshot transition using `CF_REVERSE_DIFF`.
    #[allow(dead_code)]
    pub fn rollback_snapshot_transition(&self, snapshot_epoch_id: &EpochId) -> Result<()> {
        let prefix = snapshot_epoch_id.as_bytes();
        let entries = self.scan_prefix_cf(CF_REVERSE_DIFF, prefix)?;
        if entries.is_empty() {
            return Ok(());
        }

        let cf_mpt = self.cf(CF_SNAPSHOT_MPT);
        let cf_flat = self.cf(CF_FLAT_STATE);
        let cf_rev = self.cf(CF_REVERSE_DIFF);
        let batch = WriteBatch::default();

        for (full_key, encoded_val) in entries {
            if full_key.len() < 33 || encoded_val.is_empty() {
                continue;
            }
            let kind = full_key[32];
            let orig_key = &full_key[33..];
            let target_cf = match kind {
                b'm' => cf_mpt,
                b'k' => cf_flat,
                _ => continue,
            };
            match encoded_val[0] {
                0 => batch.delete_cf(target_cf, orig_key).map_err(map_rdb_err)?,
                1 => batch
                    .put_cf(target_cf, orig_key, &encoded_val[1..])
                    .map_err(map_rdb_err)?,
                _ => {}
            }
            batch.delete_cf(cf_rev, &full_key).map_err(map_rdb_err)?;
        }

        self.inner
            .write_opt(&batch, &default_write_opts())
            .map_err(map_rdb_err)
    }

    pub fn flush_all(&self, sync: bool) -> Result<()> {
        for cf_name in ALL_CFS {
            self.inner
                .flush_cf(self.cf(cf_name), sync)
                .map_err(map_rdb_err)?;
        }
        Ok(())
    }

    pub fn compact_cf(&self, cf_name: &str) -> Result<()> {
        self.inner.compact_range_cf(self.cf(cf_name), None, None);
        Ok(())
    }

    /// Persist the in-memory `flat_state` tip overlay and tip epoch in `CF_META`
    /// without mutating the canonical snapshot stored in `CF_FLAT_STATE`.
    pub fn save_flat_overlay(
        &self, encoded_overlay: &[u8], flat_tip_epoch: &EpochId,
    ) -> Result<()> {
        let cf_meta = self.cf(CF_META);
        let batch = WriteBatch::default();
        batch
            .put_cf(cf_meta, META_FLAT_OVERLAY, encoded_overlay)
            .map_err(map_rdb_err)?;
        batch
            .put_cf(cf_meta, META_FLAT_TIP_EPOCH, flat_tip_epoch.as_bytes())
            .map_err(map_rdb_err)?;
        self.inner
            .write_opt(&batch, &default_write_opts())
            .map_err(map_rdb_err)
    }

    /// Seek to the first key `>= start_key` in `cf_name` that starts with `prefix`
    /// and has exact byte length `expected_len` (when `Some`).
    pub fn seek_first_with_prefix_cf(
        &self, cf_name: &str, start_key: &[u8], prefix: &[u8],
        expected_len: Option<usize>,
    ) -> Result<Option<(Vec<u8>, Box<[u8]>)>> {
        let cf = self.cf(cf_name);
        let mut iter = self.inner.iter_cf_opt(cf, default_read_opts());
        iter.seek(SeekKey::Key(start_key)).map_err(map_rdb_err)?;
        while iter.valid().map_err(map_rdb_err)? {
            let k = iter.key();
            if !k.starts_with(prefix) {
                return Ok(None);
            }
            if let Some(len) = expected_len {
                if k.len() != len {
                    iter.next().map_err(map_rdb_err)?;
                    continue;
                }
            }
            return Ok(Some((k.to_vec(), iter.value().to_vec().into_boxed_slice())));
        }
        Ok(None)
    }

    /// Scan all keys `>= lower_incl` in `cf_name`.
    pub fn scan_from_cf(
        &self, cf_name: &str, lower_incl: &[u8],
    ) -> Result<Vec<(Vec<u8>, Box<[u8]>)>> {
        self.scan_range_cf(cf_name, lower_incl, None)
    }

    /// Atomically apply a batch across `CF_CHANGE_SETS`, `CF_HISTORY_INDEX`,
    /// and `CF_META`.
    pub fn write_archive_batch(
        &self,
        changeset_ops: &[(Vec<u8>, Option<Vec<u8>>)],
        index_ops: &[(Vec<u8>, Option<Vec<u8>>)],
        meta_ops: &[(Vec<u8>, Option<Vec<u8>>)],
    ) -> Result<()> {
        if changeset_ops.is_empty() && index_ops.is_empty() && meta_ops.is_empty() {
            return Ok(());
        }
        let cf_cs = self.cf(CF_CHANGE_SETS);
        let cf_idx = self.cf(CF_HISTORY_INDEX);
        let cf_meta = self.cf(CF_META);
        let batch = WriteBatch::default();

        for (k, v) in changeset_ops {
            match v {
                Some(bytes) => batch.put_cf(cf_cs, k, bytes).map_err(map_rdb_err)?,
                None => batch.delete_cf(cf_cs, k).map_err(map_rdb_err)?,
            }
        }
        for (k, v) in index_ops {
            match v {
                Some(bytes) => batch.put_cf(cf_idx, k, bytes).map_err(map_rdb_err)?,
                None => batch.delete_cf(cf_idx, k).map_err(map_rdb_err)?,
            }
        }
        for (k, v) in meta_ops {
            match v {
                Some(bytes) => batch.put_cf(cf_meta, k, bytes).map_err(map_rdb_err)?,
                None => batch.delete_cf(cf_meta, k).map_err(map_rdb_err)?,
            }
        }

        self.inner
            .write_opt(&batch, &default_write_opts())
            .map_err(map_rdb_err)
    }

    pub fn clear_cf(&self, cf_name: &str) -> Result<()> {
        let cf = self.cf(cf_name);
        let batch = WriteBatch::default();
        let mut iter = self.inner.iter_cf_opt(cf, ReadOptions::default());
        iter.seek(SeekKey::Start).map_err(map_rdb_err)?;
        let mut has_any = false;
        while iter.valid().map_err(map_rdb_err)? {
            batch.delete_cf(cf, iter.key()).map_err(map_rdb_err)?;
            has_any = true;
            iter.next().map_err(map_rdb_err)?;
        }
        if !has_any {
            return Ok(());
        }
        self.inner
            .write_opt(&batch, &default_write_opts())
            .map_err(map_rdb_err)
    }

    /// Write a verified snapshot sync chunk directly into the single canonical
    /// `CF_FLAT_STATE` table in one atomic batch.
    pub fn write_snapshot_restore_chunk(
        &self, keys: &[Vec<u8>], values: &[Vec<u8>],
    ) -> Result<()> {
        if keys.len() != values.len() {
            return Err(Error::Msg(format!(
                "v2 snapshot restore chunk length mismatch: {} keys vs {} values",
                keys.len(),
                values.len()
            )));
        }
        if keys.is_empty() {
            return Ok(());
        }
        let cf_flat = self.cf(CF_FLAT_STATE);
        let batch = WriteBatch::default();
        for (k, v) in keys.iter().zip(values.iter()) {
            batch.put_cf(cf_flat, k, v).map_err(map_rdb_err)?;
        }
        self.inner
            .write_opt(&batch, &default_write_opts())
            .map_err(map_rdb_err)
    }

    /// Atomically commit a streaming-restored `CF_SNAPSHOT_MPT` and its metadata.
    pub fn commit_streaming_snapshot_mpt(
        &self,
        snapshot_epoch_id: &EpochId,
        snapshot_root: &MerkleHash,
        mpt_overlay: BTreeMap<Vec<u8>, Option<Box<[u8]>>>,
    ) -> Result<()> {
        let cf_mpt = self.cf(CF_SNAPSHOT_MPT);
        let cf_meta = self.cf(CF_META);
        let batch = WriteBatch::default();

        for (k, v) in mpt_overlay {
            match v {
                Some(bytes) => batch.put_cf(cf_mpt, &k, &bytes).map_err(map_rdb_err)?,
                None => batch.delete_cf(cf_mpt, &k).map_err(map_rdb_err)?,
            }
        }
        batch
            .put_cf(cf_meta, META_CURRENT_SNAPSHOT_EPOCH, snapshot_epoch_id.as_bytes())
            .map_err(map_rdb_err)?;
        batch
            .put_cf(cf_meta, META_CURRENT_SNAPSHOT_ROOT, snapshot_root.as_bytes())
            .map_err(map_rdb_err)?;
        batch
            .put_cf(cf_meta, META_FLAT_TIP_EPOCH, snapshot_epoch_id.as_bytes())
            .map_err(map_rdb_err)?;
        batch
            .put_cf(cf_meta, META_FLAT_OVERLAY, &0u32.to_be_bytes())
            .map_err(map_rdb_err)?;
        batch
            .put_cf(
                cf_meta,
                &Self::snapshot_root_meta_key(snapshot_epoch_id),
                snapshot_root.as_bytes(),
            )
            .map_err(map_rdb_err)?;
        batch
            .put_cf(cf_meta, META_STAGE_PROGRESS, b"snapshot_restored")
            .map_err(map_rdb_err)?;

        self.inner
            .write_opt(&batch, &default_write_opts())
            .map_err(map_rdb_err)
    }
}

impl FlatStateStore for V2RocksDb {
    fn get(&self, key: &[u8]) -> Result<Option<Box<[u8]>>> {
        self.get_flat(key)
    }

    fn scan_prefix(&self, prefix: &[u8]) -> Result<Vec<(Vec<u8>, Box<[u8]>)>> {
        self.scan_prefix_cf(CF_FLAT_STATE, prefix)
    }

    fn apply_batch(&self, ops: &[(Vec<u8>, Option<Box<[u8]>>)]) -> Result<()> {
        self.put_batch_cf(CF_FLAT_STATE, ops)
    }
}

impl PathMptStore for V2RocksDb {
    fn get_node(&self, path_key: &[u8]) -> Result<Option<Box<[u8]>>> {
        self.get_cf(CF_SNAPSHOT_MPT, path_key)
    }

    fn scan_range(
        &self, start_excl: &[u8], end_excl: &[u8],
    ) -> Result<Vec<(Vec<u8>, Box<[u8]>)>> {
        self.scan_range_excl_cf(CF_SNAPSHOT_MPT, start_excl, end_excl)
    }

    fn apply_batch(&self, ops: &[(Vec<u8>, Option<Box<[u8]>>)]) -> Result<()> {
        self.put_batch_cf(CF_SNAPSHOT_MPT, ops)
    }
}

/// In-place RocksDB-backed Snapshot MPT implementing Conflux's exact
/// `SnapshotMptTrait*` interfaces so `MptMerger` computes bit-exact
/// `snapshot_root` hashes with zero SQLite overhead.
pub struct RocksDbSnapshotMpt<'a> {
    db: &'a V2RocksDb,
    pub merkle_root: MerkleHash,
    overlay: BTreeMap<Vec<u8>, Option<Box<[u8]>>>,
    reverse_diff: BTreeMap<Vec<u8>, Option<Box<[u8]>>>,
}

impl<'a> RocksDbSnapshotMpt<'a> {
    pub fn new(db: &'a V2RocksDb) -> Result<Self> {
        let root_path = CompressedPathRaw::default();
        let root_key = mpt_node_path_to_db_key(&root_path);
        let merkle_root = match db.get_cf(CF_SNAPSHOT_MPT, &root_key)? {
            Some(rlp) => *SnapshotMptNode::load_rlp_and_check(&rlp, &root_path)?
                .get_merkle(),
            None => MERKLE_NULL_NODE,
        };
        Ok(Self {
            db,
            merkle_root,
            overlay: BTreeMap::new(),
            reverse_diff: BTreeMap::new(),
        })
    }

    fn get_raw_node(&self, key: &[u8]) -> Result<Option<Box<[u8]>>> {
        if let Some(entry) = self.overlay.get(key) {
            return Ok(entry.clone());
        }
        self.db.get_cf(CF_SNAPSHOT_MPT, key)
    }

    fn record_reverse_if_absent(&mut self, key: &[u8]) -> Result<()> {
        if !self.reverse_diff.contains_key(key) {
            let old = self.db.get_cf(CF_SNAPSHOT_MPT, key)?;
            self.reverse_diff.insert(key.to_vec(), old);
        }
        Ok(())
    }

    pub fn into_changes(
        self,
    ) -> (
        BTreeMap<Vec<u8>, Option<Box<[u8]>>>,
        BTreeMap<Vec<u8>, Option<Box<[u8]>>>,
    ) {
        (self.overlay, self.reverse_diff)
    }
}

struct VecSnapshotMptIter {
    items: std::vec::IntoIter<(Vec<u8>, Box<[u8]>)>,
}

impl FallibleIterator for VecSnapshotMptIter {
    type Error = Error;
    type Item = (CompressedPathRaw, SnapshotMptNode);

    fn next(&mut self) -> Result<Option<Self::Item>> {
        match self.items.next() {
            None => Ok(None),
            Some((key, value)) => Ok(Some((
                mpt_node_path_from_db_key(&key)?,
                SnapshotMptNode::decode(&Rlp::new(&value))?,
            ))),
        }
    }
}

impl<'a> SnapshotMptTraitRead for RocksDbSnapshotMpt<'a> {
    fn get_merkle_root(&self) -> MerkleHash { self.merkle_root }

    fn load_node(
        &mut self, path: &dyn CompressedPathTrait,
    ) -> Result<Option<SnapshotMptNode>> {
        let key = mpt_node_path_to_db_key(path);
        match self.get_raw_node(&key)? {
            None => Ok(None),
            Some(rlp) => Ok(Some(SnapshotMptNode::load_rlp_and_check(&rlp, path)?)),
        }
    }
}

impl<'a> SnapshotMptTraitReadAndIterate for RocksDbSnapshotMpt<'a> {
    fn iterate_subtree_trie_nodes_without_root(
        &mut self, path: &dyn CompressedPathTrait,
    ) -> Result<Box<dyn SnapshotMptIteraterTrait + '_>> {
        let begin_key_excl = mpt_node_path_to_db_key(path);
        let mut end_key_excl = begin_key_excl.clone();
        *end_key_excl.last_mut().unwrap() += 1;

        let db_entries =
            self.db
                .scan_range_excl_cf(CF_SNAPSHOT_MPT, &begin_key_excl, &end_key_excl)?;
        let overlay_entries: Vec<(&Vec<u8>, &Option<Box<[u8]>>)> = self
            .overlay
            .range::<[u8], _>((
                Bound::Excluded(begin_key_excl.as_slice()),
                Bound::Excluded(end_key_excl.as_slice()),
            ))
            .collect();

        // Fast path when overlay has no entries in this range.
        if overlay_entries.is_empty() {
            return Ok(Box::new(VecSnapshotMptIter {
                items: db_entries.into_iter(),
            }));
        }

        // Two-pointer sorted merge of db_entries and overlay_entries.
        let mut merged = Vec::with_capacity(db_entries.len() + overlay_entries.len());
        let mut di = 0;
        let mut oi = 0;
        while di < db_entries.len() && oi < overlay_entries.len() {
            let dk = &db_entries[di].0;
            let ok = overlay_entries[oi].0;
            match dk.cmp(ok) {
                std::cmp::Ordering::Less => {
                    merged.push(db_entries[di].clone());
                    di += 1;
                }
                std::cmp::Ordering::Greater => {
                    if let Some(val) = overlay_entries[oi].1 {
                        merged.push((ok.clone(), val.clone()));
                    }
                    oi += 1;
                }
                std::cmp::Ordering::Equal => {
                    if let Some(val) = overlay_entries[oi].1 {
                        merged.push((ok.clone(), val.clone()));
                    }
                    di += 1;
                    oi += 1;
                }
            }
        }
        while di < db_entries.len() {
            merged.push(db_entries[di].clone());
            di += 1;
        }
        while oi < overlay_entries.len() {
            if let Some(val) = overlay_entries[oi].1 {
                merged.push((overlay_entries[oi].0.clone(), val.clone()));
            }
            oi += 1;
        }

        Ok(Box::new(VecSnapshotMptIter {
            items: merged.into_iter(),
        }))
    }
}

impl<'a> SnapshotMptTraitRw for RocksDbSnapshotMpt<'a> {
    fn delete_node(&mut self, path: &dyn CompressedPathTrait) -> Result<()> {
        let key = mpt_node_path_to_db_key(path);
        self.record_reverse_if_absent(&key)?;
        self.overlay.insert(key, None);
        Ok(())
    }

    fn write_node(
        &mut self, path: &dyn CompressedPathTrait, trie_node: &SnapshotMptNode,
    ) -> Result<()> {
        let key = mpt_node_path_to_db_key(path);
        self.record_reverse_if_absent(&key)?;
        let encoded = trie_node.rlp_bytes().to_vec().into_boxed_slice();
        self.overlay.insert(key, Some(encoded));
        Ok(())
    }
}
