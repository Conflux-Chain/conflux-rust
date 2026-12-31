// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use crate::{bytecode_cache::BytecodeCache, exec::RevmExec};
use cfx_vm_types::{ActionParams, Exec, Spec};
use std::sync::Arc;

/// Default byte budget of the shared analyzed-bytecode cache (matches the
/// legacy interpreter's `SharedCache` default of 4 MiB).
pub const DEFAULT_BYTECODE_CACHE_BYTES: usize = 4 * 1024 * 1024;

/// Factory producing [`RevmExec`] frames sharing an analyzed bytecode cache.
#[derive(Clone)]
pub struct RevmFactory {
    cache: Arc<BytecodeCache>,
}

impl Default for RevmFactory {
    fn default() -> Self { Self::new(DEFAULT_BYTECODE_CACHE_BYTES) }
}

impl RevmFactory {
    /// Creates a factory whose analyzed-bytecode cache retains at most
    /// `cache_bytes` bytes (padded code + jump tables + per-entry overhead).
    pub fn new(cache_bytes: usize) -> Self {
        Self {
            cache: Arc::new(BytecodeCache::new(cache_bytes)),
        }
    }

    pub fn create(
        &self, params: ActionParams, spec: &Spec, depth: usize,
    ) -> Box<dyn Exec> {
        Box::new(RevmExec::new(params, spec, depth, &self.cache))
    }
}
