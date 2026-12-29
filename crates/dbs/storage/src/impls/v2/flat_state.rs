// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    sync::Arc,
};

use primitives::{EpochId, NULL_EPOCH};

use super::rocksdb_store::{V2RocksDb, CF_FLAT_STATE};
use crate::impls::errors::*;

const MAX_HOT_CACHE_ENTRIES: usize = 1_000_000;
const MAX_ANCESTOR_WALK: usize = 64;

pub enum FlatLookup {
    Hit(Option<Box<[u8]>>),
    Miss,
}

/// Pre-modification records produced when `FlatStateManager::commit_epoch`
/// advances the tip (including any fork rewind/replay transitions).
#[derive(Debug, Default)]
pub struct FlatCommitRecord {
    pub rewound_epochs: Vec<(EpochId, u64)>,
    pub applied: Vec<(EpochId, u64, Vec<(Vec<u8>, Option<Box<[u8]>>)>)>,
}

struct EpochFlatDiff {
    parent: EpochId,
    height: u64,
    forward: Vec<(Vec<u8>, Option<Box<[u8]>>)>,
    reverse: HashMap<Vec<u8>, Option<Box<[u8]>>>,
}

/// O(1) flat KV cache + epoch diff ring buffer supporting fork-safe reads and
/// reorg rewinding without touching RocksDB on the hot execution path.
pub struct FlatStateManager {
    db: Arc<V2RocksDb>,
    tip_epoch: EpochId,
    hot_cache: HashMap<Vec<u8>, Option<Box<[u8]>>>,
    dirty_keys: HashMap<Vec<u8>, Option<Box<[u8]>>>,
    epoch_diffs: HashMap<EpochId, EpochFlatDiff>,
}

impl FlatStateManager {
    pub fn new(db: Arc<V2RocksDb>, tip_epoch: EpochId) -> Self {
        Self {
            db,
            tip_epoch,
            hot_cache: HashMap::new(),
            dirty_keys: HashMap::new(),
            epoch_diffs: HashMap::new(),
        }
    }

    pub fn tip_epoch(&self) -> EpochId { self.tip_epoch }

    #[inline]
    pub fn get_tip_value(&self, key: &[u8]) -> Result<Option<Box<[u8]>>> {
        if let Some(v) = self.dirty_keys.get(key) {
            return Ok(v.clone());
        }
        if let Some(v) = self.hot_cache.get(key) {
            return Ok(v.clone());
        }
        self.db.get_flat(key)
    }

    /// Scan all live keys starting with `prefix` at the current flat tip.
    pub fn scan_prefix_tip(&self, prefix: &[u8]) -> Result<BTreeMap<Vec<u8>, Box<[u8]>>> {
        let mut out = BTreeMap::new();
        for (k, v) in self.db.scan_prefix_cf(CF_FLAT_STATE, prefix)? {
            out.insert(k, v);
        }
        for (k, v) in &self.hot_cache {
            if k.starts_with(prefix) {
                match v {
                    Some(val) => {
                        out.insert(k.clone(), val.clone());
                    }
                    None => {
                        out.remove(k);
                    }
                }
            }
        }
        for (k, v) in &self.dirty_keys {
            if k.starts_with(prefix) {
                match v {
                    Some(val) => {
                        out.insert(k.clone(), val.clone());
                    }
                    None => {
                        out.remove(k);
                    }
                }
            }
        }
        Ok(out)
    }

    /// Look up `key` at `epoch_id` using the tip fast-path or bounded ancestor walk.
    /// Returns `FlatLookup::Miss` if `epoch_id` is outside the recent diff ring buffer.
    pub fn get_at_epoch(&self, epoch_id: &EpochId, key: &[u8]) -> Result<FlatLookup> {
        if epoch_id == &self.tip_epoch {
            return Ok(FlatLookup::Hit(self.get_tip_value(key)?));
        }

        let mut cur = self.tip_epoch;
        let mut earliest_reverse: Option<&Option<Box<[u8]>>> = None;
        for _ in 0..MAX_ANCESTOR_WALK {
            let Some(diff) = self.epoch_diffs.get(&cur) else {
                return Ok(FlatLookup::Miss);
            };
            if let Some(old_val) = diff.reverse.get(key) {
                earliest_reverse = Some(old_val);
            }
            cur = diff.parent;
            if &cur == epoch_id {
                return match earliest_reverse {
                    Some(v) => Ok(FlatLookup::Hit(v.clone())),
                    None => Ok(FlatLookup::Hit(self.get_tip_value(key)?)),
                };
            }
        }
        Ok(FlatLookup::Miss)
    }

    /// Rewind/replay tip to `target_epoch` if both are connected in `epoch_diffs`.
    /// Returns `(aligned, rewound_epochs, replayed_epochs)`.
    #[allow(clippy::type_complexity)]
    fn align_tip_to(
        &mut self, target_epoch: &EpochId,
    ) -> Result<(
        bool,
        Vec<(EpochId, u64)>,
        Vec<(EpochId, u64, Vec<(Vec<u8>, Option<Box<[u8]>>)>)>,
    )> {
        if target_epoch == &self.tip_epoch {
            return Ok((true, Vec::new(), Vec::new()));
        }
        if self.tip_epoch == NULL_EPOCH && !self.epoch_diffs.contains_key(target_epoch) {
            self.tip_epoch = *target_epoch;
            return Ok((true, Vec::new(), Vec::new()));
        }

        // Collect ancestors of current tip.
        let mut tip_chain = Vec::new();
        let mut tip_set = HashSet::new();
        let mut cur = self.tip_epoch;
        tip_set.insert(cur);
        while let Some(diff) = self.epoch_diffs.get(&cur) {
            tip_chain.push(cur);
            cur = diff.parent;
            tip_set.insert(cur);
        }

        // Walk back from target_epoch until hitting tip_set (LCA).
        let mut replay_chain = Vec::new();
        let mut tcur = *target_epoch;
        while !tip_set.contains(&tcur) {
            let Some(diff) = self.epoch_diffs.get(&tcur) else {
                return Ok((false, Vec::new(), Vec::new()));
            };
            replay_chain.push(tcur);
            tcur = diff.parent;
        }
        let lca = tcur;

        let mut rewound = Vec::new();
        // Rewind tip_epoch -> lca.
        for ep in tip_chain {
            if ep == lca {
                break;
            }
            let (parent, height, reverses): (
                EpochId,
                u64,
                Vec<(Vec<u8>, Option<Box<[u8]>>)>,
            ) = {
                let d = self.epoch_diffs.get(&ep).unwrap();
                (
                    d.parent,
                    d.height,
                    d.reverse.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
                )
            };
            for (k, old_v) in reverses {
                self.dirty_keys.insert(k.clone(), old_v.clone());
                self.hot_cache.insert(k, old_v);
            }
            rewound.push((ep, height));
            self.tip_epoch = parent;
        }

        let mut replayed = Vec::new();
        // Replay lca -> target_epoch.
        replay_chain.reverse();
        for ep in replay_chain {
            let (height, forwards, pre_values): (
                u64,
                Vec<(Vec<u8>, Option<Box<[u8]>>)>,
                Vec<(Vec<u8>, Option<Box<[u8]>>)>,
            ) = {
                let d = self.epoch_diffs.get(&ep).unwrap();
                (
                    d.height,
                    d.forward.clone(),
                    d.reverse.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
                )
            };
            for (k, new_v) in forwards {
                self.dirty_keys.insert(k.clone(), new_v.clone());
                self.hot_cache.insert(k, new_v);
            }
            replayed.push((ep, height, pre_values));
            self.tip_epoch = ep;
        }

        Ok((self.tip_epoch == *target_epoch, rewound, replayed))
    }

    /// Commit an epoch's raw KV mutations into `flat_state` (pure RAM; flushed at
    /// snapshot boundaries or graceful shutdown).
    /// Returns a `FlatCommitRecord` containing pre-modification values for archive
    /// indexing when the commit was newly applied to the tip.
    pub fn commit_epoch(
        &mut self,
        epoch_id: EpochId,
        parent_epoch_id: EpochId,
        height: u64,
        writes: Vec<(Vec<u8>, Option<Box<[u8]>>)>,
    ) -> Result<Option<FlatCommitRecord>> {
        if epoch_id == self.tip_epoch || self.epoch_diffs.contains_key(&epoch_id) {
            return Ok(None);
        }

        let (aligned, rewound_epochs, mut applied) = self.align_tip_to(&parent_epoch_id)?;
        if !aligned {
            // Parent outside diff window (e.g. cold restart or pruned fork):
            // do not corrupt tip; caller's 3-tier MPT remains authoritative.
            return Ok(None);
        }

        let mut reverse = HashMap::with_capacity(writes.len());
        for (k, new_v) in &writes {
            if !reverse.contains_key(k) {
                let old_v = self.get_tip_value(k)?;
                reverse.insert(k.clone(), old_v);
            }
            self.dirty_keys.insert(k.clone(), new_v.clone());
            self.hot_cache.insert(k.clone(), new_v.clone());
        }

        let pre_values: Vec<(Vec<u8>, Option<Box<[u8]>>)> =
            reverse.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        applied.push((epoch_id, height, pre_values));

        self.epoch_diffs.insert(
            epoch_id,
            EpochFlatDiff {
                parent: parent_epoch_id,
                height,
                forward: writes,
                reverse,
            },
        );
        self.tip_epoch = epoch_id;

        if self.hot_cache.len() > MAX_HOT_CACHE_ENTRIES {
            let dirty = &self.dirty_keys;
            self.hot_cache.retain(|k, _| dirty.contains_key(k));
        }

        Ok(Some(FlatCommitRecord {
            rewound_epochs,
            applied,
        }))
    }

    /// Adjust the in-memory tip overlay after `CF_FLAT_STATE` on disk advances
    /// from the previous snapshot to a new snapshot so that
    /// `CF_FLAT_STATE + dirty_keys` continues to represent the exact `tip_epoch`.
    pub fn on_snapshot_advanced(
        &mut self,
        kv_deletes: &[(Vec<u8>, ())],
        kv_sets: &[(Vec<u8>, Box<[u8]>)],
        old_snapshot_vals: &HashMap<Vec<u8>, Option<Box<[u8]>>>,
    ) {
        for (k, new_val) in kv_sets {
            self.hot_cache.remove(k);
            match self.dirty_keys.get(k) {
                Some(Some(tip_val)) if tip_val.as_ref() == new_val.as_ref() => {
                    self.dirty_keys.remove(k);
                }
                Some(_) => {}
                None => {
                    let old_val =
                        old_snapshot_vals.get(k).cloned().flatten();
                    self.dirty_keys.insert(k.clone(), old_val);
                }
            }
        }
        for (k, ()) in kv_deletes {
            self.hot_cache.remove(k);
            match self.dirty_keys.get(k) {
                Some(None) => {
                    self.dirty_keys.remove(k);
                }
                Some(_) => {}
                None => {
                    if let Some(Some(old_val)) = old_snapshot_vals.get(k) {
                        self.dirty_keys
                            .insert(k.clone(), Some(old_val.clone()));
                    }
                }
            }
        }
    }

    pub fn export_tip_overlay(&self) -> Vec<(Vec<u8>, Option<Box<[u8]>>)> {
        self.dirty_keys
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }

    pub fn restore_tip_overlay(&mut self, ops: Vec<(Vec<u8>, Option<Box<[u8]>>)>) {
        self.dirty_keys.clear();
        self.hot_cache.clear();
        for (k, v) in ops {
            self.dirty_keys.insert(k.clone(), v.clone());
            self.hot_cache.insert(k, v);
        }
    }

    pub fn prune_diffs_below_height(&mut self, min_height: u64) {
        self.epoch_diffs.retain(|_, diff| diff.height >= min_height);
    }
}
