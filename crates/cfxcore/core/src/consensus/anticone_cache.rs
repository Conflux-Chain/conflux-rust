// Copyright 2019 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use hibitset::{BitSet, BitSetLike};
use malloc_size_of::{MallocSizeOf, MallocSizeOfOps};
use std::{
    cmp::max,
    collections::{HashMap, HashSet},
};

const CACHE_INDEX_STRIDE: usize = 2048;
const MAX_ANTICONE_SIZE: usize = 2048;
const MAX_TOTAL_CACHED_ELEMENTS: usize = 1_000_000;

/// AnticoneCache keeps only the anticone set of the recent CACHE_INDEX_STRIDE
/// blocks. It also removes a block anticone set from it if the set is larger
/// than MAX_ANTICONE_SIZE, and bounds the total retained elements across all
/// entries via oldest-first eviction.
pub struct AnticoneCache {
    max_seen_index: usize,
    seq_number: u64,
    total_elements: usize,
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
            total_elements: 0,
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
            let new_len = tmp.len();
            if let Some((old, _)) =
                self.data.insert(me, (tmp, self.seq_number))
            {
                self.total_elements -= old.len();
            }
            self.total_elements += new_len;
        } else if let Some((old, _)) = self.data.remove(&me) {
            self.total_elements -= old.len();
        }

        let seq_number = self.seq_number;
        if anticone_len < self.data.len() {
            for index in anticone.iter() {
                let index_usize = index as usize;
                let should_remove =
                    if let Some((s, _)) = self.data.get_mut(&index_usize) {
                        if s.insert(me) {
                            self.total_elements += 1;
                        }
                        s.len() > MAX_ANTICONE_SIZE
                    } else {
                        false
                    };
                if should_remove {
                    if let Some((old, _)) = self.data.remove(&index_usize) {
                        self.total_elements -= old.len();
                    }
                }
            }
            if self.data.len() > 2 * CACHE_INDEX_STRIDE {
                let total_elements = &mut self.total_elements;
                self.data.retain(|_, (s, k)| {
                    let keep = seq_number - *k <= CACHE_INDEX_STRIDE as u64;
                    if !keep {
                        *total_elements -= s.len();
                    }
                    keep
                });
            }
        } else {
            let total_elements = &mut self.total_elements;
            self.data.retain(|k, v| {
                if anticone.contains(*k as u32) && v.0.insert(me) {
                    *total_elements += 1;
                }
                let keep = (v.0.len() <= MAX_ANTICONE_SIZE)
                    && (seq_number - v.1 <= CACHE_INDEX_STRIDE as u64);
                if !keep {
                    *total_elements -= v.0.len();
                }
                keep
            });
        }

        if self.total_elements > MAX_TOTAL_CACHED_ELEMENTS {
            let mut entries: Vec<(u64, usize)> = self
                .data
                .iter()
                .map(|(&k, &(_, seq))| (seq, k))
                .collect();
            entries.sort_unstable_by_key(|&(seq, _)| seq);
            for (_, k) in entries {
                if self.total_elements <= MAX_TOTAL_CACHED_ELEMENTS / 2 {
                    break;
                }
                if let Some((old, _)) = self.data.remove(&k) {
                    self.total_elements -= old.len();
                }
            }
        }

        debug_assert_eq!(
            self.total_elements,
            self.data.values().map(|(s, _)| s.len()).sum::<usize>()
        );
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
        let mut new_total = 0;
        self.data.retain(|_, (s, seq)| {
            if seq_number - *seq <= CACHE_INDEX_STRIDE as u64 {
                s.retain(|v| era_blockset.contains(v));
                new_total += s.len();
                true
            } else {
                false
            }
        });
        self.total_elements = new_total;
        debug_assert_eq!(
            self.total_elements,
            self.data.values().map(|(s, _)| s.len()).sum::<usize>()
        );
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

    #[test]
    fn enforces_total_element_budget_evicting_oldest_first() {
        let mut cache = AnticoneCache::new();
        let entry_size = 2000u32;
        let anticone = bitset_from_range(10_000, 10_000 + entry_size);
        let count = MAX_TOTAL_CACHED_ELEMENTS / entry_size as usize + 1;
        for i in 1..=count {
            cache.update(i, &anticone);
        }
        assert!(cache.total_elements <= MAX_TOTAL_CACHED_ELEMENTS / 2);
        assert!(cache.get(1).is_none());
        assert!(cache.get(count - 1).is_some());
        assert!(cache.get(count).is_some());
        assert_eq!(
            cache.total_elements,
            cache.data.values().map(|(s, _)| s.len()).sum::<usize>()
        );
    }
}
