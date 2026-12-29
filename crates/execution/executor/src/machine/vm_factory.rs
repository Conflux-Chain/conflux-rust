// Copyright 2019 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use cfx_revm_adapter::RevmFactory;
use cfx_vm_types::{ActionParams, Exec, Spec};

/// Virtual machine factory backed by REVM.
#[derive(Default, Clone)]
pub struct VmFactory {
    revm_factory: RevmFactory,
}

impl VmFactory {
    pub fn create(
        &self, params: ActionParams, spec: &Spec, depth: usize,
    ) -> Box<dyn Exec> {
        self.revm_factory.create(params, spec, depth)
    }

    pub fn new(cache_size: usize) -> Self {
        VmFactory {
            revm_factory: RevmFactory::new(cache_size),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vm_factory_constructs_cleanly() {
        let _ = VmFactory::new(0);
        let _ = VmFactory::default();
    }
}
