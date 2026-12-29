# Lean-Conflux

**Lean-Conflux** (`openweb3/lean-conflux`) is a performance- and storage-optimized fork of [Conflux-Rust](https://github.com/Conflux-Chain/conflux-rust). It preserves full Conflux protocol consensus parity — including Tree-Graph/GHAST consensus, Core + eSpace dual-space execution, PoS finality, and all historical CIPs — while significantly accelerating node sync and reducing on-disk storage footprint.

## Key Improvements

### REVM 43.x Execution Engine
- Replaced the legacy `vm-interpreter` with `revm` 43.x via `crates/execution/revm-adapter`.
- Consolidated precompiles on `revm-precompile` and streamlined zero-copy tracer info collection.
- Preserves all Conflux-specific execution rules: sponsorship, storage collateral, 1/4 gas refund cap, internal contracts, and Core/eSpace cross-space mapping.

### High-Throughput Sync Pipeline
- **Lock-free parallel pre-verification**: PoW/header validation and body checks run without holding global `sync_graph` write locks.
- **Batched ECDSA recovery**: Transaction public-key recovery is batched across the worker pool instead of stalling socket IO threads.
- **Decoupled consensus & execution**: Consensus DAG lock is no longer held while waiting for execution/blame results; catch-up txpool churn is skipped.
- **Batched DB writes & backpressure**: Per-epoch RocksDB writes are grouped into `WriteBatch` commits with improved P2P batching and queue backpressure.
- **Cross-epoch async prefetch & parallel Merkle**: Prefetches upcoming epoch state (including EIP-2930 `storage_keys`) and parallelizes DeltaMPT Keccak hashing with Rayon.
- **Faster cold start**: Optional weak-subjectivity era checkpoint bootstrap and high-concurrency streaming snapshot restore.

### v2 Storage Engine & Footprint Reduction
- **Unified `V2RocksDb` backend**: Serves state reads in O(1) from `CF_FLAT_STATE` (eliminating 3-layer fallback walks and SQLite snapshot copies).
- **In-memory DAG-deduped `V2DeltaMpt` & staged sync window**: Defers intermediate delta root hashing during catch-up with `v2_staged_sync_window` while maintaining exact `(snapshot_root, intermediate_delta_root, delta_root)` parity.
- **In-place Path-MPT & bounded diff storage**: Updates `CF_SNAPSHOT_MPT` directly without 2,000-epoch SQLite directory copies, avoids duplicating snapshot KV state, and bounds `CF_REVERSE_DIFF` growth.
- **Compression & WAL safety**: Tiered `Lz4`/`Zstd` RocksDB compression, `CFXSF002` 64 KiB framed-deflate `StaticFiles` (backward-compatible with v1 static files), and capped `max_total_wal_size` across RocksDB stores so cold column families cannot pin obsolete `.log` WAL files.
- **v2 Archive history**: Stores historical state via `ChangeSets` and a history index instead of an unbounded multi-version `SingleMptState`.

## Storage Profiles

Setting `storage_profile` automatically selects the `v2` storage engine (when `storage_engine` is left at `"v1"`) and configures pruning and indexing defaults:

| Option / Behavior | `minimal` | `full` | `archive` |
| :--- | :--- | :--- | :--- |
| Storage engine | `v2` | `v2` | `v2` |
| Old-era metadata pruning (`prune_old_era_metadata`) | Enabled (>2 eras) | Enabled (>2 eras) | Disabled |
| Old-era header pruning (`prune_old_era_headers`) | Enabled (>2 eras) | Disabled | Disabled |
| Block number index (`persist_block_number_index`) | Disabled | Enabled (default) | Enabled (default) |
| Transaction index (`persist_tx_index`) | Disabled unless extended | Default (`false`) | Default |
| Extra maintained snapshots (`additional_maintained_snapshot_count`) | `0` (if default `1`) | Default (`1`) | Default (`1`) |
| Era genesis / pre-checkpoint snapshots | Disabled | Default (`true`) | Default (`true`) |
| `v2_staged_sync_window` | Forced `true` | Configurable | Configurable |
| `v2_archive_history` & `enable_static_files` | Disabled | Disabled | Enabled |
| **Recommended for** | Smallest-disk validating nodes, tx submission & latest-state RPC | Full nodes serving historical header sync & header lookups | Full historical block body, receipt, trace & state queries |

> Note: A `minimal` node is still a fully validating full node; it only prunes historical headers, metadata, indexes, and extra snapshots older than 2 eras.

### Example Configuration

```toml
# Minimal validating node (smallest disk footprint)
storage_profile = "minimal"

# Or full node (keeps full header history and block-number index)
# storage_profile = "full"

# Or archive node (keeps historical state ChangeSets and compressed static files)
# storage_profile = "archive"

# Optional: weak-subjectivity era checkpoint bootstrap
# weak_subjectivity_era_epoch = 0
# weak_subjectivity_era_hash = "<64-hex-chars>"
# weak_subjectivity_stable_hash = "<64-hex-chars>"
# weak_subjectivity_trusted_blame_block = "<64-hex-chars>"
```

For general node operation and network setup, see the [Conflux Documentation](https://doc.confluxnetwork.org/docs/category/run-a-node).

## Architecture & Documentation

- [Fast Sync Architecture & Phased Design](./docs/design/fast-sync-architecture.md)
- [Project Layout](./docs/repo/layout.md)
- [Build from Source](./docs/build-from-source.md)

## Building from Source

The Minimum Supported Rust Version (MSRV) of this project is `1.100`.

```bash
cargo build --release --bin conflux
```

If you modify Rust code, run `./cargo_fmt.sh` before committing to keep formatting consistent.

## Testing & Benchmarking

### Unit Tests

Run the full unit test suite:

```bash
cargo test --release --all
```

Or run targeted storage/execution checks during development:

```bash
cargo test -p kvdb-rocksdb
cargo test -p cfx-storage --lib impls::v2::tests
cargo test -p cfx-executor --lib
```

### End-to-End Sync Benchmark (`sync_bench`)

`bins/sync_bench` benchmarks sync-from-0 with real PoW, ECDSA recovery, REVM execution, rewards, Merkle hashing, and DB commits:

```bash
# Verify v1 vs v2 StateRoot/receipt parity (0 diffs expected)
cargo run --release --bin sync_bench -- --workload mixed --epochs 600 --verify-parity

# Benchmark v2 staged-sync window mode
cargo run --release --bin sync_bench -- --workload mixed --epochs 600 --storage-engine v2 --staged-sync
```

### Integration Tests

Integration tests are Python scripts with the `_test.py` suffix in `tests/` and `integration_tests/tests/`:

1. Set up and activate a Python `3.11` virtual environment: `source ./dev-support/activate_new_venv.sh` (or `.venv/bin/activate` for an existing one).
2. Install Python dependencies: `bash ./dev-support/dep_pip3.sh`.
3. Build Conflux in release mode: `cargo build --release`.
4. Build `consensus_bench`: `cd tools/consensus_bench && cargo build --release`.
5. Initialize submodules: `git submodule update --remote --recursive --init`.

Run the integration suites with:

- `python3 tests/test_all.py` for tests in `tests/`
- `pytest ./integration_tests/tests -vv -n 6 --dist loadscope` for tests in `integration_tests/tests/`

> For coverage reports, see [Coverage](./docs/coverage.md).

## Contribution

Contributions of all sizes are welcome. For upstream contribution guidelines, see [CONTRIBUTING.md](https://github.com/Conflux-Chain/conflux-rust/blob/master/CONTRIBUTING.md). Significant changes to the Conflux protocol should be proposed as a [CIP](https://github.com/Conflux-Chain/CIPs).

## Resources

- [Conflux Website](https://www.confluxnetwork.org/)
- [Conflux Documentation](https://doc.confluxnetwork.org/docs/category/run-a-node)
- [Conflux Scan](https://www.confluxscan.org/)
- [Conflux Paper](https://arxiv.org/abs/1805.03870)
- [Medium](https://medium.com/@ConfluxNetwork)

## License

[GNU General Public License v3.0](https://github.com/Conflux-Chain/conflux-rust/blob/master/LICENSE)
