// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

pub mod archive;
pub mod delta_mpt;
pub mod flat_state;
pub mod rocksdb_store;
pub mod state;
pub mod state_manager;

#[cfg(test)]
mod tests;

pub use self::{
    archive::V2ArchiveState,
    state::V2State,
    state_manager::{V2SnapshotRestorer, V2StateManager},
};

use crate::impls::errors::Result;

/// Backend-agnostic flat KV state store (§6.1).
#[allow(dead_code)]
pub trait FlatStateStore: Send + Sync {
    fn get(&self, key: &[u8]) -> Result<Option<Box<[u8]>>>;
    fn scan_prefix(&self, prefix: &[u8]) -> Result<Vec<(Vec<u8>, Box<[u8]>)>>;
    fn apply_batch(&self, ops: &[(Vec<u8>, Option<Box<[u8]>>)]) -> Result<()>;
}

/// Backend-agnostic path-based Snapshot MPT node store (§6.1).
#[allow(dead_code)]
pub trait PathMptStore: Send + Sync {
    fn get_node(&self, path_key: &[u8]) -> Result<Option<Box<[u8]>>>;
    fn scan_range(
        &self, start_excl: &[u8], end_excl: &[u8],
    ) -> Result<Vec<(Vec<u8>, Box<[u8]>)>>;
    fn apply_batch(&self, ops: &[(Vec<u8>, Option<Box<[u8]>>)]) -> Result<()>;
}
