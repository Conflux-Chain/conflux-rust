// Copyright 2019 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use cfx_revm_adapter::RevmFactory;
use cfx_vm_interpreter::{Factory as EvmFactory, VMType};
use cfx_vm_types::{ActionParams, Exec, Spec};
use std::str::FromStr;

/// Selects which EVM execution engine runs bytecode frames.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum VmEngine {
    Legacy,
    #[default]
    Revm,
    DualDiff,
}

impl FromStr for VmEngine {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "legacy" => Ok(VmEngine::Legacy),
            "revm" => Ok(VmEngine::Revm),
            "dual-diff" | "dual_diff" => Ok(VmEngine::DualDiff),
            other => Err(format!(
                "Invalid vm_engine '{}': expected legacy, revm, or dual-diff",
                other
            )),
        }
    }
}

/// Virtual machine factory
#[derive(Default, Clone)]
pub struct VmFactory {
    evm_factory: EvmFactory,
    revm_factory: RevmFactory,
    engine: VmEngine,
}

impl VmFactory {
    pub fn create(
        &self, params: ActionParams, spec: &Spec, depth: usize,
    ) -> Box<dyn Exec> {
        self.create_with_engine(self.engine, params, spec, depth)
    }

    pub fn create_with_engine(
        &self, engine: VmEngine, params: ActionParams, spec: &Spec, depth: usize,
    ) -> Box<dyn Exec> {
        match engine {
            VmEngine::Revm => self.revm_factory.create(params, spec, depth),
            VmEngine::Legacy | VmEngine::DualDiff => {
                self.evm_factory.create(params, spec, depth)
            }
        }
    }

    pub fn new(cache_size: usize) -> Self {
        Self::new_with_engine(cache_size, VmEngine::Revm)
    }

    pub fn new_with_engine(cache_size: usize, engine: VmEngine) -> Self {
        VmFactory {
            evm_factory: EvmFactory::new(VMType::Interpreter, cache_size),
            revm_factory: RevmFactory::new(cache_size),
            engine,
        }
    }

    pub fn engine(&self) -> VmEngine { self.engine }

    pub fn with_engine(mut self, engine: VmEngine) -> Self {
        self.engine = engine;
        self
    }
}

impl From<EvmFactory> for VmFactory {
    fn from(evm_factory: EvmFactory) -> Self {
        VmFactory {
            evm_factory,
            revm_factory: RevmFactory::default(),
            engine: VmEngine::Legacy,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_engine_is_revm_and_from_str_parses_all_variants() {
        assert_eq!(VmEngine::default(), VmEngine::Revm);
        assert_eq!(VmFactory::new(0).engine(), VmEngine::Revm);
        assert_eq!(VmFactory::default().engine(), VmEngine::Revm);
        assert_eq!(VmEngine::from_str("legacy").unwrap(), VmEngine::Legacy);
        assert_eq!(VmEngine::from_str("revm").unwrap(), VmEngine::Revm);
        assert_eq!(
            VmEngine::from_str("dual-diff").unwrap(),
            VmEngine::DualDiff
        );
        assert_eq!(
            VmEngine::from_str("dual_diff").unwrap(),
            VmEngine::DualDiff
        );
        assert!(VmEngine::from_str("unknown").is_err());
    }
}
