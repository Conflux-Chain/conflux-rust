// Copyright 2019 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use hibitset::{BitSet, BitSetLike};
use malloc_size_of::{MallocSizeOf, MallocSizeOfOps};
use std::{
    cmp::max,
    collections::{HashMap, HashSet},
};

const CACHE_INDEX_STRIDE: usize = 4096;
const MAX_ANTICONE_SIZE: usize = 2048;

/// AnticoneCache keeps only the anticone set of the recent CACHE_INDEX_STRIDE
/// blocks. It also removes a block anticone set from it if the set is larger
/// than MAX_ANTICONE_SIZE
pub struct AnticoneCache {
    max_seen_index: usize,
    seq_number: u64,
    data: HashMap<usize, (HashSet<usize>, u64)>,
}

impl MallocSizeOf for AnticoneCache {
    fn size_of(&self, ops: &mut MallocSizeOfOps) -> usize {
        self.data.size_of(ops)
    }
}

impl AnticoneCache {
    pub fn new() -> Self {
        Self {
            max_seen_index: 0,
            seq_number: 0,
            data: HashMap::new(),
        }
    }

    pub fn update(&mut self, me: usize, anticone: &BitSet) {
        self.seq_number += 1;
        self.max_seen_index = max(self.max_seen_index, me);
        let anticone_len = anticone.len();
        if anticone_len < MAX_ANTICONE_SIZE {
            let mut tmp = HashSet::with_capacity(anticone_len);
            for index in anticone.iter() {
                tmp.insert(index as usize);
            }
            self.data.insert(me, (tmp, self.seq_number));
        }

        if anticone_len < self.data.len() {
            for index in anticone.iter() {
                let index_usize = index as usize;
                let should_remove =
                    if let Some((s, _)) = self.data.get_mut(&index_usize) {
                        s.insert(me);
                        s.len() > MAX_ANTICONE_SIZE
                    } else {
                        false
                    };
                if should_remove {
                    self.data.remove(&index_usize);
                }
            }
            if self.data.len() > 2 * CACHE_INDEX_STRIDE {
                let seq_number = self.seq_number;
                self.data.retain(|_, (_, k)| {
                    seq_number - *k <= CACHE_INDEX_STRIDE as u64
                });
            }
        } else {
            let seq_number = self.seq_number;
            self.data.retain(|k, v| {
                if anticone.contains(*k as u32) {
                    v.0.insert(me);
                }
                (v.0.len() <= MAX_ANTICONE_SIZE)
                    && (seq_number - v.1 <= CACHE_INDEX_STRIDE as u64)
            });
        }
    }

    pub fn get(&self, me: usize) -> Option<&HashSet<usize>> {
        if let Some(v) = self.data.get(&me) {
            Some(&v.0)
        } else {
            None
        }
    }

    pub fn intersect_update(&mut self, era_blockset: &HashSet<usize>) {
        let seq_number = self.seq_number;
        self.data.retain(|_, (s, seq)| {
            s.retain(|v| era_blockset.contains(v));
            seq_number - *seq <= CACHE_INDEX_STRIDE as u64
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bitset_from_range(start: u32, end: u32) -> BitSet {
        let mut bs = BitSet::new();
        for i in start..end {
            bs.add(i);
        }
        bs
    }

    #[test]
    fn caches_anticone_above_legacy_300_cap() {
        let mut cache = AnticoneCache::new();
        let anticone = bitset_from_range(0, 500);
        cache.update(1000, &anticone);
        let cached = cache.get(1000).expect("500 < MAX_ANTICONE_SIZE");
        assert_eq!(cached.len(), 500);
        assert!(cached.contains(&0));
        assert!(cached.contains(&499));
    }

    #[test]
    fn rejects_and_evicts_entries_exceeding_max_anticone_size() {
        let mut cache = AnticoneCache::new();
        let too_large = bitset_from_range(0, MAX_ANTICONE_SIZE as u32);
        cache.update(1, &too_large);
        assert!(cache.get(1).is_none());

        // Entry starts at exact MAX_ANTICONE_SIZE - 1, then grows past limit
        // when subsequent blocks include it in their anticone.
        let near_cap = bitset_from_range(100, 100 + MAX_ANTICONE_SIZE as u32 - 1);
        cache.update(2, &near_cap);
        assert!(cache.get(2).is_some());

        let mut bs_with_2 = BitSet::new();
        bs_with_2.add(2);
        cache.update(3, &bs_with_2);
        assert_eq!(cache.get(2).unwrap().len(), MAX_ANTICONE_SIZE);

        cache.update(4, &bs_with_2);
        assert!(cache.get(2).is_none());
    }

    #[test]
    fn evicts_entries_older_than_stride() {
        let mut cache = AnticoneCache::new();
        let empty = BitSet::new();
        cache.update(1, &empty);
        assert!(cache.get(1).is_some());

        // Advance well past 2 * CACHE_INDEX_STRIDE so the retain path triggers.
        for i in 2..=(2 * CACHE_INDEX_STRIDE + 5) {
            cache.update(i, &empty);
        }
        assert!(cache.get(1).is_none());
        assert!(cache.get(2 * CACHE_INDEX_STRIDE + 5).is_some());
    }

    #[test]
    fn intersect_update_filters_members_and_old_entries() {
        let mut cache = AnticoneCache::new();
        let bs = bitset_from_range(10, 14);
        cache.update(1, &bs);
        let mut keep = HashSet::new();
        keep.insert(11);
        keep.insert(13);
        cache.intersect_update(&keep);
        let entry = cache.get(1).expect("entry within stride");
        assert_eq!(entry, &keep);

        // Advance past stride and verify intersect_update drops stale entry.
        let empty = BitSet::new();
        for i in 2..=(CACHE_INDEX_STRIDE + 2) {
            cache.update(i, &empty);
        }
        cache.intersect_update(&keep);
        assert!(cache.get(1).is_none());
    }
}
