// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use crate::{bytecode_cache::BytecodeCache, exec::RevmExec};
use cfx_vm_types::{ActionParams, Exec, Spec};
use std::sync::Arc;

const DEFAULT_CACHE_SIZE: usize = 1024 * 32;

/// Factory producing [`RevmExec`] frames sharing an analyzed bytecode cache.
#[derive(Clone)]
pub struct RevmFactory {
    cache: Arc<BytecodeCache>,
}

impl Default for RevmFactory {
    fn default() -> Self { Self::new(DEFAULT_CACHE_SIZE) }
}

impl RevmFactory {
    pub fn new(cache_size: usize) -> Self {
        Self {
            cache: Arc::new(BytecodeCache::new(cache_size)),
        }
    }

    pub fn create(
        &self, params: ActionParams, spec: &Spec, depth: usize,
    ) -> Box<dyn Exec> {
        Box::new(RevmExec::new(params, spec, depth, &self.cache))
    }
}
