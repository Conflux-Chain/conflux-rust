// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use alloy_primitives::Bytes;
use cfx_types::H256;
use keccak_hash::KECCAK_EMPTY;
use lru_cache::LruCache;
use parking_lot::Mutex;
use revm_bytecode::Bytecode;

/// Approximate fixed bookkeeping cost per cached entry (map node, key,
/// `Bytecode` Arc header, jump table header), counted against the budget so
/// that many tiny contracts cannot exceed it either.
const ENTRY_OVERHEAD_BYTES: usize = 128;

struct Inner {
    entries: LruCache<H256, Bytecode>,
    used_bytes: usize,
}

/// Thread-safe, byte-bounded LRU cache for analyzed legacy [`Bytecode`].
///
/// The budget is expressed in bytes and accounts for everything an entry
/// retains: the padded bytecode buffer, the jump table bitmap and a fixed
/// per-entry overhead. Least recently used entries are evicted until the total
/// fits within the budget; entries larger than the whole budget are never
/// cached.
pub struct BytecodeCache {
    inner: Mutex<Inner>,
    max_bytes: usize,
}

impl BytecodeCache {
    /// Creates a cache that retains at most `max_bytes` bytes of analyzed
    /// bytecode. `0` disables caching.
    pub fn new(max_bytes: usize) -> Self {
        Self {
            inner: Mutex::new(Inner {
                // Entry count is bounded by the byte budget, not by the LRU.
                entries: LruCache::new(usize::MAX),
                used_bytes: 0,
            }),
            max_bytes,
        }
    }

    /// Configured byte budget.
    pub fn max_bytes(&self) -> usize { self.max_bytes }

    /// Bytes currently accounted to cached entries.
    pub fn used_bytes(&self) -> usize { self.inner.lock().used_bytes }

    /// Number of cached entries.
    pub fn len(&self) -> usize { self.inner.lock().entries.len() }

    /// Whether the cache holds no entries.
    pub fn is_empty(&self) -> bool { self.len() == 0 }

    /// Bytes retained by `bytecode` when stored in the cache.
    fn entry_size(bytecode: &Bytecode) -> usize {
        let jump_table = bytecode
            .legacy_jump_table()
            .map_or(0, |t| t.as_slice().len());
        bytecode
            .bytecode()
            .len()
            .saturating_add(jump_table)
            .saturating_add(ENTRY_OVERHEAD_BYTES)
    }

    /// Returns analyzed legacy bytecode suitable for execution in REVM's
    /// interpreter (`is_valid_legacy_jump` requires a legacy jump table).
    ///
    /// [`Bytecode`] is reference counted, so returned clones share the cached
    /// buffers.
    pub fn get_or_analyze(
        &self, code_hash: Option<H256>, code: &[u8],
    ) -> Bytecode {
        if code.is_empty() {
            return Bytecode::default();
        }

        let cache_key = if self.max_bytes > 0 {
            code_hash.filter(|h| !h.is_zero() && *h != KECCAK_EMPTY)
        } else {
            None
        };

        if let Some(hash) = cache_key {
            if let Some(cached) = self.inner.lock().entries.get_mut(&hash) {
                if cached.original_bytes().len() == code.len() {
                    return cached.clone();
                }
            }
        }

        let analyzed = Bytecode::new_legacy(Bytes::copy_from_slice(code));

        if let Some(hash) = cache_key {
            self.insert(hash, analyzed.clone());
        }

        analyzed
    }

    fn insert(&self, hash: H256, bytecode: Bytecode) {
        let size = Self::entry_size(&bytecode);
        if size > self.max_bytes {
            return;
        }

        let mut inner = self.inner.lock();
        if let Some(old) = inner.entries.insert(hash, bytecode) {
            inner.used_bytes -= Self::entry_size(&old);
        }
        inner.used_bytes += size;

        while inner.used_bytes > self.max_bytes {
            match inner.entries.remove_lru() {
                Some((_, evicted)) => {
                    inner.used_bytes -= Self::entry_size(&evicted);
                }
                None => {
                    debug_assert!(false, "byte accounting out of sync");
                    inner.used_bytes = 0;
                    break;
                }
            }
        }
    }
}

/// Converts raw account code (including EIP-7702 `0xef0100..` delegation
/// designators) into a REVM [`Bytecode`] for account info queries.
pub fn raw_code_to_bytecode(code: &[u8]) -> Bytecode {
    if code.is_empty() {
        return Bytecode::default();
    }
    let bytes = Bytes::copy_from_slice(code);
    Bytecode::new_raw_checked(bytes.clone())
        .unwrap_or_else(|_| Bytecode::new_legacy(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use keccak_hash::keccak;

    fn same_buffer(a: &Bytecode, b: &Bytecode) -> bool {
        a.bytecode().as_ptr() == b.bytecode().as_ptr()
    }

    #[test]
    fn empty_code_returns_default() {
        let cache = BytecodeCache::new(1 << 20);
        let bc = cache.get_or_analyze(None, &[]);
        assert!(bc.is_empty());
    }

    #[test]
    fn caches_by_hash() {
        let cache = BytecodeCache::new(1 << 20);
        let code = [0x60u8, 0x01, 0x5b, 0x00];
        let hash = keccak(&code);
        let a = cache.get_or_analyze(Some(hash), &code);
        let b = cache.get_or_analyze(Some(hash), &code);
        assert!(same_buffer(&a, &b));
        assert!(a.legacy_jump_table().is_some());
        assert_eq!(cache.len(), 1);
        assert_eq!(cache.used_bytes(), BytecodeCache::entry_size(&a));
    }

    #[test]
    fn zero_capacity_bypasses_cache() {
        let cache = BytecodeCache::new(0);
        let code = [0x00u8];
        let hash = keccak(&code);
        let a = cache.get_or_analyze(Some(hash), &code);
        let b = cache.get_or_analyze(Some(hash), &code);
        assert!(!same_buffer(&a, &b));
        assert!(cache.is_empty());
    }

    #[test]
    fn evicts_lru_entries_to_stay_within_byte_budget() {
        let code_a = vec![0x5bu8; 1000];
        let code_b = vec![0x5cu8; 1000];
        let code_c = vec![0x5du8; 1000];
        let entry = BytecodeCache::entry_size(&Bytecode::new_legacy(
            Bytes::copy_from_slice(&code_a),
        ));
        // Room for exactly two entries.
        let cache = BytecodeCache::new(entry * 2 + entry / 2);

        let a1 = cache.get_or_analyze(Some(keccak(&code_a)), &code_a);
        let _ = cache.get_or_analyze(Some(keccak(&code_b)), &code_b);
        // Touch `a` so `b` becomes least recently used.
        let a2 = cache.get_or_analyze(Some(keccak(&code_a)), &code_a);
        assert!(same_buffer(&a1, &a2));
        let _ = cache.get_or_analyze(Some(keccak(&code_c)), &code_c);

        assert_eq!(cache.len(), 2);
        assert!(cache.used_bytes() <= cache.max_bytes());
        assert_eq!(cache.used_bytes(), entry * 2);
        let a3 = cache.get_or_analyze(Some(keccak(&code_a)), &code_a);
        assert!(same_buffer(&a1, &a3));
        let mut inner = cache.inner.lock();
        assert!(!inner.entries.contains_key(&keccak(&code_b)));
        assert!(inner.entries.contains_key(&keccak(&code_c)));
    }

    #[test]
    fn oversized_entries_are_not_cached() {
        let code = vec![0x5bu8; 4096];
        let cache = BytecodeCache::new(1024);
        let hash = keccak(&code);
        let a = cache.get_or_analyze(Some(hash), &code);
        let b = cache.get_or_analyze(Some(hash), &code);
        assert!(!same_buffer(&a, &b));
        assert!(cache.is_empty());
        assert_eq!(cache.used_bytes(), 0);
    }

    #[test]
    fn raw_code_recognizes_eip7702_delegation() {
        let mut delegation = vec![0xefu8, 0x01, 0x00];
        delegation.extend_from_slice(&[0x11; 20]);
        let bc = raw_code_to_bytecode(&delegation);
        assert!(bc.is_eip7702());
    }

    #[test]
    fn skips_cache_for_keccak_empty_and_zero_hash() {
        let cache = BytecodeCache::new(1 << 20);
        let short = [0x5fu8];
        let long = [0x5fu8; 32];
        for hash in [KECCAK_EMPTY, H256::zero()] {
            let a = cache.get_or_analyze(Some(hash), &short);
            let b = cache.get_or_analyze(Some(hash), &long);
            assert_eq!(a.original_bytes().as_ref(), &short);
            assert_eq!(b.original_bytes().as_ref(), &long);
            assert!(!same_buffer(&a, &b));
        }
        assert!(cache.is_empty());
    }
}
