use crate::util::make_configuration;
use cfx_config::Configuration;
use cfx_executor::machine::VmEngine;
use clap::{Args, ValueEnum};
use std::{path::PathBuf, sync::Arc};

/// CLI selector for the EVM execution engine.
#[derive(ValueEnum, Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum VmEngineArg {
    #[default]
    Legacy,
    Revm,
    DualDiff,
}

impl From<VmEngineArg> for VmEngine {
    fn from(arg: VmEngineArg) -> Self {
        match arg {
            VmEngineArg::Legacy => VmEngine::Legacy,
            VmEngineArg::Revm => VmEngine::Revm,
            VmEngineArg::DualDiff => VmEngine::DualDiff,
        }
    }
}

/// ethereum statetest doc: https://eest.ethereum.org/main/consuming_tests/state_test/
#[derive(Args, Debug)]
pub struct StateTestCmd {
    /// Paths to state test files or directories
    #[arg(required = true)]
    pub(super) paths: Vec<PathBuf>,

    /// Conflux client configuration
    #[arg(short, long, value_parser = make_configuration, default_value = "", help = "Path to the configuration file")]
    pub(super) config: Arc<Configuration>,

    /// Only run tests matching this string
    #[arg(short, long, value_name = "Matches")]
    pub(super) matches: Option<String>,

    /// Output step traces in JSON format
    #[arg(long)]
    pub(super) json: bool,

    /// EVM execution engine to use (legacy, revm, or dual-diff)
    #[arg(long, value_enum, default_value_t = VmEngineArg::Legacy)]
    pub(super) vm_engine: VmEngineArg,
}
