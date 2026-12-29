// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};

use primitives::{EpochId, NULL_EPOCH};

use super::rocksdb_store::V2RocksDb;
use crate::impls::errors::*;

const MAX_HOT_CACHE_ENTRIES: usize = 1_000_000;
const MAX_ANCESTOR_WALK: usize = 64;

pub enum FlatLookup {
    Hit(Option<Box<[u8]>>),
    Miss,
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
    fn get_tip_value(&self, key: &[u8]) -> Result<Option<Box<[u8]>>> {
        if let Some(v) = self.dirty_keys.get(key) {
            return Ok(v.clone());
        }
        if let Some(v) = self.hot_cache.get(key) {
            return Ok(v.clone());
        }
        self.db.get_flat(key)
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
    fn align_tip_to(&mut self, target_epoch: &EpochId) -> Result<bool> {
        if target_epoch == &self.tip_epoch {
            return Ok(true);
        }
        if self.tip_epoch == NULL_EPOCH && !self.epoch_diffs.contains_key(target_epoch) {
            self.tip_epoch = *target_epoch;
            return Ok(true);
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
                return Ok(false);
            };
            replay_chain.push(tcur);
            tcur = diff.parent;
        }
        let lca = tcur;

        // Rewind tip_epoch -> lca.
        for ep in tip_chain {
            if ep == lca {
                break;
            }
            let reverses: Vec<(Vec<u8>, Option<Box<[u8]>>)> = self
                .epoch_diffs
                .get(&ep)
                .unwrap()
                .reverse
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            for (k, old_v) in reverses {
                self.dirty_keys.insert(k.clone(), old_v.clone());
                self.hot_cache.insert(k, old_v);
            }
            self.tip_epoch = self.epoch_diffs.get(&ep).unwrap().parent;
        }

        // Replay lca -> target_epoch.
        replay_chain.reverse();
        for ep in replay_chain {
            let forwards: Vec<(Vec<u8>, Option<Box<[u8]>>)> =
                self.epoch_diffs.get(&ep).unwrap().forward.clone();
            for (k, new_v) in forwards {
                self.dirty_keys.insert(k.clone(), new_v.clone());
                self.hot_cache.insert(k, new_v);
            }
            self.tip_epoch = ep;
        }

        Ok(self.tip_epoch == *target_epoch)
    }

    /// Commit an epoch's raw KV mutations into `flat_state` (pure RAM; flushed at
    /// snapshot boundaries or graceful shutdown).
    pub fn commit_epoch(
        &mut self,
        epoch_id: EpochId,
        parent_epoch_id: EpochId,
        height: u64,
        writes: Vec<(Vec<u8>, Option<Box<[u8]>>)>,
    ) -> Result<()> {
        if epoch_id == self.tip_epoch || self.epoch_diffs.contains_key(&epoch_id) {
            return Ok(());
        }

        if !self.align_tip_to(&parent_epoch_id)? {
            // Parent outside diff window (e.g. cold restart or pruned fork):
            // do not corrupt tip; caller's 3-tier MPT remains authoritative.
            return Ok(());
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

        Ok(())
    }

    pub fn take_dirty_batch_for_flush(&mut self) -> Vec<(Vec<u8>, Option<Box<[u8]>>)> {
        self.dirty_keys.drain().collect()
    }

    pub fn prune_diffs_below_height(&mut self, min_height: u64) {
        self.epoch_diffs.retain(|_, diff| diff.height >= min_height);
    }
}
