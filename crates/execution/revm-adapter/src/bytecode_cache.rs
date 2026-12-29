// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use alloy_primitives::Bytes;
use cfx_types::H256;
use keccak_hash::KECCAK_EMPTY;
use lru_cache::LruCache;
use parking_lot::Mutex;
use revm_bytecode::Bytecode;
use std::sync::Arc;

/// Thread-safe LRU cache for analyzed legacy [`Bytecode`].
pub struct BytecodeCache {
    inner: Mutex<LruCache<H256, Arc<Bytecode>>>,
    capacity: usize,
}

impl BytecodeCache {
    pub fn new(capacity: usize) -> Self {
        Self {
            inner: Mutex::new(LruCache::new(capacity)),
            capacity,
        }
    }

    /// Returns analyzed legacy bytecode suitable for execution in REVM's
    /// interpreter (`is_valid_legacy_jump` requires a legacy jump table).
    pub fn get_or_analyze(
        &self, code_hash: Option<H256>, code: &[u8],
    ) -> Arc<Bytecode> {
        if code.is_empty() {
            return Arc::new(Bytecode::default());
        }

        let cache_key = if self.capacity > 0 {
            code_hash.filter(|h| !h.is_zero() && *h != KECCAK_EMPTY)
        } else {
            None
        };

        if let Some(hash) = cache_key {
            if let Some(cached) = self.inner.lock().get_mut(&hash) {
                if cached.original_bytes().len() == code.len() {
                    return Arc::clone(cached);
                }
            }
        }

        let analyzed = Arc::new(Bytecode::new_legacy(Bytes::copy_from_slice(code)));

        if let Some(hash) = cache_key {
            self.inner.lock().insert(hash, Arc::clone(&analyzed));
        }

        analyzed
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

    #[test]
    fn empty_code_returns_default() {
        let cache = BytecodeCache::new(8);
        let bc = cache.get_or_analyze(None, &[]);
        assert!(bc.is_empty());
    }

    #[test]
    fn caches_by_hash() {
        let cache = BytecodeCache::new(8);
        let code = [0x60u8, 0x01, 0x5b, 0x00];
        let hash = keccak(&code);
        let a = cache.get_or_analyze(Some(hash), &code);
        let b = cache.get_or_analyze(Some(hash), &code);
        assert!(Arc::ptr_eq(&a, &b));
        assert!(a.legacy_jump_table().is_some());
    }

    #[test]
    fn zero_capacity_bypasses_cache() {
        let cache = BytecodeCache::new(0);
        let code = [0x00u8];
        let hash = keccak(&code);
        let a = cache.get_or_analyze(Some(hash), &code);
        let b = cache.get_or_analyze(Some(hash), &code);
        assert!(!Arc::ptr_eq(&a, &b));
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
        let cache = BytecodeCache::new(8);
        let short = [0x5fu8];
        let long = [0x5fu8; 32];
        for hash in [KECCAK_EMPTY, H256::zero()] {
            let a = cache.get_or_analyze(Some(hash), &short);
            let b = cache.get_or_analyze(Some(hash), &long);
            assert_eq!(a.original_bytes().as_ref(), &short);
            assert_eq!(b.original_bytes().as_ref(), &long);
            assert!(!Arc::ptr_eq(&a, &b));
        }
    }
}
