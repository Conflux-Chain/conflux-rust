// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

//! Lightweight, zero-overhead-when-disabled stage profiler for sync-from-0
//! bottleneck measurement.
//!
//! Enable at runtime via `CFX_SYNC_PROFILE=1` or [`set_enabled(true)`].

use std::{
    fmt::Write as _,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        OnceLock,
    },
    time::Instant,
};

#[repr(usize)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Stage {
    PowVerify = 0,
    EcdsaRecover,
    SyncInsertHeader,
    SyncInsertBlock,
    ConsensusOnNewBlock,
    ConsensusWaitResult,
    ExecHashByBlockNumDb,
    ExecLoadBlocks,
    ExecNewState,
    ExecPrefetch,
    ExecTxRevm,
    ExecTxIndexDb,
    ExecBlockResultDb,
    ExecRewardsAndPos,
    ExecStateCommitTotal,
    StateApplyStorage,
    StateMerkleRoot,
    StateDbCommit,
    ExecNotifyTxpool,
    ExecCommitmentDb,
    SnapshotCopy,
    SnapshotDumpDelta,
    SnapshotDirectMerge,
    SnapshotWaitStall,
}

pub const STAGE_COUNT: usize = 24;

impl Stage {
    pub const ALL: [Stage; STAGE_COUNT] = [
        Stage::PowVerify,
        Stage::EcdsaRecover,
        Stage::SyncInsertHeader,
        Stage::SyncInsertBlock,
        Stage::ConsensusOnNewBlock,
        Stage::ConsensusWaitResult,
        Stage::ExecHashByBlockNumDb,
        Stage::ExecLoadBlocks,
        Stage::ExecNewState,
        Stage::ExecPrefetch,
        Stage::ExecTxRevm,
        Stage::ExecTxIndexDb,
        Stage::ExecBlockResultDb,
        Stage::ExecRewardsAndPos,
        Stage::ExecStateCommitTotal,
        Stage::StateApplyStorage,
        Stage::StateMerkleRoot,
        Stage::StateDbCommit,
        Stage::ExecNotifyTxpool,
        Stage::ExecCommitmentDb,
        Stage::SnapshotCopy,
        Stage::SnapshotDumpDelta,
        Stage::SnapshotDirectMerge,
        Stage::SnapshotWaitStall,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Stage::PowVerify => "pow_verify",
            Stage::EcdsaRecover => "ecdsa_recover",
            Stage::SyncInsertHeader => "sync_insert_header",
            Stage::SyncInsertBlock => "sync_insert_block",
            Stage::ConsensusOnNewBlock => "consensus_on_new_block",
            Stage::ConsensusWaitResult => "consensus_wait_result",
            Stage::ExecHashByBlockNumDb => "exec_hash_by_block_num_db",
            Stage::ExecLoadBlocks => "exec_load_blocks",
            Stage::ExecNewState => "exec_new_state",
            Stage::ExecPrefetch => "exec_prefetch",
            Stage::ExecTxRevm => "exec_tx_revm",
            Stage::ExecTxIndexDb => "exec_tx_index_db",
            Stage::ExecBlockResultDb => "exec_block_result_db",
            Stage::ExecRewardsAndPos => "exec_rewards_and_pos",
            Stage::ExecStateCommitTotal => "exec_state_commit_total",
            Stage::StateApplyStorage => "  state_apply_storage",
            Stage::StateMerkleRoot => "  state_merkle_root",
            Stage::StateDbCommit => "  state_db_commit",
            Stage::ExecNotifyTxpool => "exec_notify_txpool",
            Stage::ExecCommitmentDb => "exec_commitment_db",
            Stage::SnapshotCopy => "snapshot_copy",
            Stage::SnapshotDumpDelta => "snapshot_dump_delta",
            Stage::SnapshotDirectMerge => "snapshot_direct_merge",
            Stage::SnapshotWaitStall => "snapshot_wait_stall",
        }
    }
}

struct StageCounter {
    count: AtomicU64,
    total_ns: AtomicU64,
    max_ns: AtomicU64,
}

impl StageCounter {
    const fn new() -> Self {
        Self {
            count: AtomicU64::new(0),
            total_ns: AtomicU64::new(0),
            max_ns: AtomicU64::new(0),
        }
    }

    #[inline]
    fn record(&self, ns: u64) {
        self.count.fetch_add(1, Ordering::Relaxed);
        self.total_ns.fetch_add(ns, Ordering::Relaxed);
        self.max_ns.fetch_max(ns, Ordering::Relaxed);
    }

    fn reset(&self) {
        self.count.store(0, Ordering::Relaxed);
        self.total_ns.store(0, Ordering::Relaxed);
        self.max_ns.store(0, Ordering::Relaxed);
    }

    fn snapshot(&self, stage: Stage) -> StageSnapshot {
        StageSnapshot {
            stage,
            count: self.count.load(Ordering::Relaxed),
            total_ns: self.total_ns.load(Ordering::Relaxed),
            max_ns: self.max_ns.load(Ordering::Relaxed),
        }
    }
}

const INIT_COUNTER: StageCounter = StageCounter::new();
static COUNTERS: [StageCounter; STAGE_COUNT] = [INIT_COUNTER; STAGE_COUNT];
static ENABLED_OVERRIDE: AtomicBool = AtomicBool::new(false);
static ENV_ENABLED: OnceLock<bool> = OnceLock::new();

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct StageSnapshot {
    pub stage: Stage,
    pub count: u64,
    pub total_ns: u64,
    pub max_ns: u64,
}

#[inline]
pub fn is_enabled() -> bool {
    ENABLED_OVERRIDE.load(Ordering::Relaxed)
        || *ENV_ENABLED.get_or_init(|| {
            std::env::var("CFX_SYNC_PROFILE")
                .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                .unwrap_or(false)
        })
}

pub fn set_enabled(enabled: bool) {
    ENABLED_OVERRIDE.store(enabled, Ordering::Relaxed);
}

pub fn reset() {
    for counter in &COUNTERS {
        counter.reset();
    }
}

#[inline]
pub fn record_ns(stage: Stage, ns: u64) {
    COUNTERS[stage as usize].record(ns);
}

pub struct ProfileGuard {
    stage: Stage,
    start: Option<Instant>,
}

impl Drop for ProfileGuard {
    #[inline]
    fn drop(&mut self) {
        if let Some(start) = self.start {
            let elapsed_ns = start.elapsed().as_nanos() as u64;
            record_ns(self.stage, elapsed_ns);
        }
    }
}

#[inline]
pub fn scope(stage: Stage) -> ProfileGuard {
    let start = if is_enabled() {
        Some(Instant::now())
    } else {
        None
    };
    ProfileGuard { stage, start }
}

pub fn snapshot() -> Vec<StageSnapshot> {
    Stage::ALL
        .iter()
        .map(|&stage| COUNTERS[stage as usize].snapshot(stage))
        .collect()
}

pub fn format_report(
    wall_ns: u64, epochs: u64, blocks: u64, txs: u64,
) -> String {
    let wall_ms = wall_ns as f64 / 1_000_000.0;
    let wall_s = wall_ns as f64 / 1_000_000_000.0;
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Wall: {:.2} ms | Epochs: {} ({:.1}/s) | Blocks: {} ({:.1}/s) | Txs: {} ({:.1}/s)",
        wall_ms,
        epochs,
        if wall_s > 0.0 { epochs as f64 / wall_s } else { 0.0 },
        blocks,
        if wall_s > 0.0 { blocks as f64 / wall_s } else { 0.0 },
        txs,
        if wall_s > 0.0 { txs as f64 / wall_s } else { 0.0 },
    );
    let _ = writeln!(
        out,
        "{:<26} {:>9} {:>12} {:>12} {:>12} {:>8}",
        "Stage", "Calls", "Total (ms)", "Avg (us)", "Max (ms)", "% Wall"
    );
    let _ = writeln!(out, "{:-<84}", "");

    for item in snapshot() {
        if item.count == 0 {
            continue;
        }
        let total_ms = item.total_ns as f64 / 1_000_000.0;
        let avg_us = (item.total_ns as f64 / item.count as f64) / 1_000.0;
        let max_ms = item.max_ns as f64 / 1_000_000.0;
        let pct = if wall_ns > 0 {
            item.total_ns as f64 * 100.0 / wall_ns as f64
        } else {
            0.0
        };
        let _ = writeln!(
            out,
            "{:<26} {:>9} {:>12.2} {:>12.2} {:>12.2} {:>7.1}%",
            item.stage.name(),
            item.count,
            total_ms,
            avg_us,
            max_ms,
            pct
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sync_profiler_lifecycle() {
        set_enabled(true);
        reset();
        {
            let _g = scope(Stage::PowVerify);
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        let snap = snapshot();
        let pow = snap.iter().find(|s| s.stage == Stage::PowVerify).unwrap();
        assert_eq!(pow.count, 1);
        assert!(pow.total_ns > 0);
        assert!(pow.max_ns > 0);

        let report = format_report(pow.total_ns, 1, 1, 0);
        assert!(report.contains("pow_verify"));
        reset();
        let after = snapshot();
        assert_eq!(after[Stage::PowVerify as usize].count, 0);
        set_enabled(false);
    }
}
