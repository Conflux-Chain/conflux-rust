# Conflux-Rust (`lean-conflux`) 极速同步架构设计与分阶段实施计划

> **基线**：`feat/revm-migration` (`9d795ad694`，已完成 REVM 43.x 迁移与标准 precompile 收口)  
> **参考架构**：Reth（Staged Sync / Flat State / MDBX / StaticFiles / Parallel StateRoot）、Erigon（ChangeSets + Roaring Bitmap）、Geth（PathDB / Diff Layer / Freezer）

---

## 一、背景、现状瓶颈全景诊断与总体目标

### 1.1 双轨总体目标

本次设计同时面向两类从 0 启动的同步场景，并允许在后期演进新的本地存储格式（`lean-conflux` v2）：

1. **轨道 A —— 从 0 全量逐块执行同步（Archive / 全历史校验）**
   - 对标 Reth Staged Sync + Flat State + 异步流水线 + 并行 Merkle + StaticFiles，**目标将从 0 全量执行吞吐提升 10x～30x**。
2. **轨道 B —— Full Node 极速冷启动（Checkpoint / Snap Sync）**
   - 引入弱主观性 PoS / Era Checkpoint 引导跳过上亿历史 Header 下载与 PoW 校验，并重构高并发流式 Snapshot 还原，**目标将 Full Node 冷启动压至分钟/小时级**。
3. **渐进演进策略**
   - **Phase 0–2**：**100% 兼容现有磁盘 DB 格式**，通过去全局锁、批量写、异步流水线与并行 Merkle 快速拿到 **6x～20x+** 收益，且可随时用真实主网/测试网数据验证回归。
   - **Phase 3–4**：面向 `lean-conflux` 引入 **v2 存储格式**（Flat KV + MDBX/RocksDB 原地 Path-MPT + ChangeSets + StaticFiles）与极速 Checkpoint 冷启动，达到 Reth 级同步性能。

### 1.2 现状瓶颈全景诊断（代码级核实）

| 类别 | 瓶颈现象 | 精确代码位置 | 影响 |
| :--- | :--- | :--- | :--- |
| **网络/入图锁** | Header/PoW 校验（含 Octopus `CacheBuilder` 构建与 RocksDB 落盘）全程持有 `phase_manager_lock` + `sync_graph.inner.write()` | [synchronization_graph.rs](file:///Users/panaw/Projects/conflux/conflux-rust-pana/crates/cfxcore/core/src/sync/synchronization_graph.rs#L1570-L1652)、[get_block_headers_response.rs](file:///Users/panaw/Projects/conflux/conflux-rust-pana/crates/cfxcore/core/src/sync/message/get_block_headers_response.rs#L184-L208) | 4 个 Socket IO 线程被串行化为单线程，PoW 拖垮全网络收包 |
| **网络/入图锁** | Block body 校验（tx Merkle root、tx 基本校验、compact block、RocksDB body 写）全程持有 `sync_graph.inner.write()`；单块 `< 64` 笔未缓存 tx 绕过 8 线程 ECDSA 池 | [synchronization_graph.rs](file:///Users/panaw/Projects/conflux/conflux-rust-pana/crates/cfxcore/core/src/sync/synchronization_graph.rs#L1794-L1915)、[tx_data_manager.rs](file:///Users/panaw/Projects/conflux/conflux-rust-pana/crates/cfxcore/core/src/block_data_manager/tx_data_manager.rs#L152-L172) | 4 个 IO 线程串行入图，小块在 IO 线程内串行 `ecrecover` |
| **反向锁级联** | `ConsensusNewBlockHandler::activate_block` 在持有 `consensus.inner.write()` 时调用 `wait_for_result()` 等执行与 Blame 结果 | [consensus_new_block_handler.rs](file:///Users/panaw/Projects/conflux/conflux-rust-pana/crates/cfxcore/core/src/consensus/consensus_inner/consensus_new_block_handler.rs#L1702-L1704)、[consensus_executor/mod.rs](file:///Users/panaw/Projects/conflux/conflux-rust-pana/crates/cfxcore/core/src/consensus/consensus_inner/consensus_executor/mod.rs#L526-L548)、[synchronization_graph.rs](file:///Users/panaw/Projects/conflux/conflux-rust-pana/crates/cfxcore/core/src/sync/synchronization_graph.rs#L1595) | 队列深度硬锁死在 `12 + 5 = 17` epochs；执行一慢反堵 `sync_graph.inner.write()` 与全部网络线程 |
| **网络管线限速** | `submit_initial_batch` 一次只立刻发 100 headers，超额塞进 1s 延迟队列；`EPOCH_SYNC_BATCH_SIZE = 30`、`EPOCH_SYNC_MAX_INFLIGHT = 300`、`max_outgoing_peers = 8`；4 个 IO 线程混跑定时器与块处理；`recover_public_queue` 满 128 MB 静默丢包 | [request_batcher.rs](file:///Users/panaw/Projects/conflux/conflux-rust-pana/crates/cfxcore/core/src/sync/request_manager/request_batcher.rs#L17-L37)、[synchronization_protocol_handler.rs](file:///Users/panaw/Projects/conflux/conflux-rust-pana/crates/cfxcore/core/src/sync/synchronization_protocol_handler.rs#L84-L94)、[service_mio.rs](file:///Users/panaw/Projects/conflux/conflux-rust-pana/crates/util/io/src/service_mio.rs#L274-L291)、[get_blocks_response.rs](file:///Users/panaw/Projects/conflux/conflux-rust-pana/crates/cfxcore/core/src/sync/message/get_blocks_response.rs#L41-L44) | 频繁触发 1s 轮询与 20s 超时重试，带宽远未打满 |
| **DB 写入爆炸** | `DBManager::insert_*` 每次构造 1-op `DBTransaction` 同步写 RocksDB；`commit()` 整份 clone `pending.ops`；`Database::write()` 每条 op 抢一次 `overlay.write()`；每笔 tx/phantom tx/receipt/trace/terminal 单独落盘 | [db_manager.rs](file:///Users/panaw/Projects/conflux/conflux-rust-pana/crates/cfxcore/core/src/block_data_manager/db_manager.rs#L510-L530)、[kvdb_rocksdb.rs](file:///Users/panaw/Projects/conflux/conflux-rust-pana/crates/dbs/storage/src/impls/storage_db/kvdb_rocksdb.rs#L37-L48)、[kvdb-rocksdb/src/lib.rs](file:///Users/panaw/Projects/conflux/conflux-rust-pana/crates/dbs/kvdb-rocksdb/src/lib.rs#L514-L540)、[epoch_execution.rs](file:///Users/panaw/Projects/conflux/conflux-rust-pana/crates/cfxcore/core/src/consensus/consensus_inner/consensus_executor/epoch_execution.rs#L338-L367)、[consensus_new_block_handler.rs](file:///Users/panaw/Projects/conflux/conflux-rust-pana/crates/cfxcore/core/src/consensus/consensus_inner/consensus_new_block_handler.rs#L1718) | 单 epoch 产生数十至数百次独立 WAL + 锁开销 |
| **RocksDB 反模式** | DeltaMPT `RowNumber` key 使用 **ASCII 十进制字符串**编码；每个 DeltaMPT DB 默认仅 128 MB 内存预算、默认 `disable_wal = false` | [key_value_db.rs](file:///Users/panaw/Projects/conflux/conflux-rust-pana/crates/dbs/storage/src/storage_db/key_value_db.rs#L94-L103)、[delta_db_manager_rocksdb.rs](file:///Users/panaw/Projects/conflux/conflux-rust-pana/crates/dbs/storage/src/impls/storage_db/delta_db_manager_rocksdb.rs#L12-L22) | 破坏 SSTable 顺序局部性，放大 compaction 与 cache miss |
| **Catch-up 无用功** | 每个 `on_local_pivot` epoch 调用 `std::thread::Builder::new().spawn("txpool_update_state")` 并重建 `State`；默认 `enable_optimistic_execution = true`；阻塞式预取仅预取账户+代码（忽略 EIP-2930 `storage_keys`） | [consensus_executor/mod.rs](file:///Users/panaw/Projects/conflux/conflux-rust-pana/crates/cfxcore/core/src/consensus/consensus_inner/consensus_executor/mod.rs#L1203-L1226)、[configuration.rs](file:///Users/panaw/Projects/conflux/conflux-rust-pana/crates/config/src/configuration.rs#L375)、[epoch_execution.rs](file:///Users/panaw/Projects/conflux/conflux-rust-pana/crates/cfxcore/core/src/consensus/consensus_inner/consensus_executor/epoch_execution.rs#L176-L211) | 同步数百万 epoch 时疯狂创建/销毁 OS 线程并浪费投机执行 |
| **单线程 MPT & 提交** | 每 epoch 在唯一执行线程上做单线程递归 Keccak（每 dirty node 1～2 次 `Vec` 分配）；`uncached_children_count` 重复锁扫 2 次；`do_db_commit` 持全局 `cache` 锁完成全部 RLP 与 WriteBatch | [state.rs](file:///Users/panaw/Projects/conflux/conflux-rust-pana/crates/dbs/storage/src/impls/state.rs#L600-L774)、[cow_node_ref.rs](file:///Users/panaw/Projects/conflux/conflux-rust-pana/crates/dbs/storage/src/impls/delta_mpt/cow_node_ref.rs#L367-L415)、[merkle.rs](file:///Users/panaw/Projects/conflux/conflux-rust-pana/crates/dbs/storage/src/impls/merkle_patricia_trie/merkle.rs#L23-L105) | 无法利用多核 CPU，commit 阻塞所有并发读 |
| **状态读放大** | 无扁平 KV 缓存，冷 key 依次查 Active DeltaMPT → Intermediate DeltaMPT → 32-shard SQLite；每次 trie 查询 2 次 `OpenDeltaDbLru` 全局锁；每跳锁全局 `cache` + miss 时全局 `db_load_lock`；SQLite 双 mutex + B-Tree；`StateDb::accessed_entries` miss 抢写锁 | [state.rs](file:///Users/panaw/Projects/conflux/conflux-rust-pana/crates/dbs/storage/src/impls/state.rs#L146-L214)、[delta_mpt_open_db_manager.rs](file:///Users/panaw/Projects/conflux/conflux-rust-pana/crates/dbs/storage/src/impls/delta_mpt/delta_mpt_open_db_manager.rs#L58-L70)、[node_memory_manager.rs](file:///Users/panaw/Projects/conflux/conflux-rust-pana/crates/dbs/storage/src/impls/delta_mpt/node_memory_manager.rs#L451-L536)、[kvdb_sqlite.rs](file:///Users/panaw/Projects/conflux/conflux-rust-pana/crates/dbs/storage/src/impls/storage_db/kvdb_sqlite.rs#L696-L718)、[statedb/src/lib.rs](file:///Users/panaw/Projects/conflux/conflux-rust-pana/crates/dbs/statedb/src/lib.rs#L82-L104) | 4 线程 prefetcher 实际严重串行化，冷读延迟极高 |
| **2,000-epoch 快照卡死** | 每 2,000 epoch 在非 reflink FS 上物理拷贝数十 GB 的 32 分片 SQLite；单线程 `dump_delta_mpt` 竞争共享 `NodeMemoryManager`；单线程 `MptMerger` 与 `ShardedIterMerger`；超时则 `wait_for_snapshot` 硬 `.join()` | [snapshot_db_manager_sqlite.rs](file:///Users/panaw/Projects/conflux/conflux-rust-pana/crates/dbs/storage/src/impls/storage_db/snapshot_db_manager_sqlite.rs#L826-L851)、[snapshot_kv_db_sqlite.rs](file:///Users/panaw/Projects/conflux/conflux-rust-pana/crates/dbs/storage/src/impls/storage_db/snapshot_kv_db_sqlite.rs#L556-L644)、[mpt_merger.rs](file:///Users/panaw/Projects/conflux/conflux-rust-pana/crates/dbs/storage/src/impls/merkle_patricia_trie/mpt_merger.rs#L20-L125)、[storage_manager.rs](file:///Users/panaw/Projects/conflux/conflux-rust-pana/crates/dbs/storage/src/impls/storage_manager/storage_manager.rs#L344-L391) | 周期性整节点停摆数秒至数分钟，并冲刷热点缓存 |
| **Archive 历史状态** | `SingleMptState` 每 epoch `spawn` 新 OS 线程克隆全量 diff，同步 `join()`；无界多版本单 MPT + 默认 `u32` `RowNumber`（2³¹ 上限） | [replicated_state.rs](file:///Users/panaw/Projects/conflux/conflux-rust-pana/crates/dbs/storage/src/impls/replicated_state.rs#L50-L97)、[single_mpt_state.rs](file:///Users/panaw/Projects/conflux/conflux-rust-pana/crates/dbs/storage/src/impls/single_mpt_state.rs#L116-L243) | Archive 节点同步耗时翻倍且面临 `RowNumber` 耗尽风险 |
| **Full Node 冷启动** | 即使走 `CatchUpCheckpoint`，仍需从 0 逐个下载并单线程 PoW 校验全部历史 Header；快照并发仅 `8 × 256 KB`；`locked_for_catchup` 丢弃新 header | [synchronization_phases.rs](file:///Users/panaw/Projects/conflux/conflux-rust-pana/crates/cfxcore/core/src/sync/synchronization_phases.rs#L226-L384)、[snapshot_chunk_sync.rs](file:///Users/panaw/Projects/conflux/conflux-rust-pana/crates/cfxcore/core/src/sync/state/snapshot_chunk_sync.rs)、[configuration.rs](file:///Users/panaw/Projects/conflux/conflux-rust-pana/crates/config/src/configuration.rs#L280-L298) | 历史 Header 拖慢冷启动，跨 era 时快照易失效 |

### 1.3 对标 Reth / Erigon / Geth 与 Conflux 天然结构性优势

| 维度 | Conflux 现状 | Reth / Erigon | Geth (`pathdb` + Pebble) | `lean-conflux` 目标架构 |
| :--- | :--- | :--- | :--- | :--- |
| **状态 DB 引擎** | RocksDB (DeltaMPT) + 32 分片 SQLite (Snapshot) | MDBX（mmap 零拷贝、无锁 MVCC 读） | Pebble（Go LSM） | **Flat KV + 原地 Path-MPT**（MDBX 或高调优 RocksDB，见 §3.3） |
| **状态读布局** | 三层回退（两层 MPT walk + SQLite `SELECT`） | Flat `PlainState` O(1) mmap 查 | Flat snapshot + 内存 diff 层 | **内存 diff + Flat State KV O(1)**（零 MPT walk） |
| **执行与 Merkle 编排** | 逐 epoch 串行算根 + 落盘 | Staged Sync：批量执行后再算一次 Merkle | 内存 diff 层积累 ~128 块异步刷盘 | **跨 Epoch Staged Execution + 窗口级批量合并** |
| **Merkle 并行度** | 单线程递归 DFS | 前缀分片并行 StateRoot | 并行账户/存储哈希 + 异步预取 | **Rayon 顶层 16-nibble 并行 DeltaMPT / Path-MPT** |
| **历史不可变数据** | 与热数据混存 RocksDB，逐笔 `put()` | StaticFiles（NippyJar）顺序只读段 | Freezer / Ancient 只读文件 | **Epoch WriteBatch（Phase 1）→ Era StaticFiles（Phase 3）** |
| **Archive 历史状态** | `SingleMptState` 无界多版本 MPT | `ChangeSets` + Roaring Bitmap 索引 | Reverse state history logs | **`Account/StorageChangeSets` + Bitmap 索引** |
| **冷启动** | 全历史 Header PoW + `8×256 KB` 快照 | Checkpoint / Snap Sync | Checkpoint / Snap Sync | **Weak-Subjectivity Checkpoint + 高并发流式还原** |

> **Conflux 的两大天然结构性优势（一定要充分利用）**  
> 1. **三元组 `StateRoot` 天然支持窗口化合批**：`StateRoot = (snapshot_root, intermediate_delta_root, delta_root)`（[state.rs](file:///Users/panaw/Projects/conflux/conflux-rust-pana/crates/dbs/storage/src/impls/state.rs#L64-L83)）中，前两项每 **2,000 epochs** 才变一次，每 epoch 变化的 `delta_root` **仅覆盖最近 2,000 epoch 内的活跃键**，规模远小于以太坊整棵世界状态树。因此极其适合 **「2,000-epoch 窗口纯内存 DeltaMPT + 窗口边界批量合入 Flat State & Path-MPT」**。  
> 2. **`SnapshotMpt` 已是 Path-Based Key**：当前 `snapshot_mpt` 的 key 编码已经是 `'p' || nibbles`（[snapshot_mpt.rs](file:///Users/panaw/Projects/conflux/conflux-rust-pana/crates/dbs/storage/src/impls/storage_db/snapshot_mpt.rs#L17-L42)），与 Reth `AccountsTrie`/`StoragesTrie` 及 Geth `pathdb` 天然同构，迁移出 SQLite 到 MDBX/RocksDB 原地增量更新的改造阻力远小于从 hash-based MPT 重做。

---

## 二、目标架构总览

```mermaid
flowchart LR
    subgraph NET["1. 高并发网络层 (独立 IO & Timer)"]
        P2P["P2P Peers (放大并发与窗口)"]
        SNAP["High-Concurrency Snap Sync\n(64-128并发 + Manifest 流水线)"]
    end

    subgraph VERIFY["2. 无锁并行 Pre-Verify 池"]
        POW["Parallel PoW / Header Verify\n(无 sync_graph 写锁)"]
        SIG["Batched ECDSA Recover\n(跨块合批 + 全走线程池)"]
        BODY["Tx Root & Basic Check"]
    end

    subgraph DAG["3. 轻量 Consensus DAG"]
        CG["Consensus Worker\n(无 wait_for_result 阻塞)"]
        BLAME["Async Blame / Reward Queue"]
    end

    subgraph EXEC["4. 四级异步执行流水线"]
        PRE["Async Prefetcher\n(Epoch N+1..N+k + Storage Slots)"]
        REVM["REVM 43.x Staged Execution\n(保留 Conflux 协议层)"]
        MERKLE["Rayon Parallel DeltaMPT\n(顶层 16 子树并行 Keccak)"]
    end

    subgraph STORE["5. v2 存储引擎 (Phase 3)"]
        FLAT["Flat State KV (MDBX/RocksDB)\nO(1) 读 + 内存 Diff 层"]
        PMPT["In-Place Path-Based Snapshot MPT\n(无 SQLite 整目录拷贝)"]
        CS["ChangeSets + Roaring Bitmap\n(Archive 历史状态)"]
        SF["StaticFiles / Freezer\n(按 Era 顺序只读段)"]
    end

    P2P --> POW
    P2P --> SIG --> BODY
    SNAP --> FLAT
    SNAP --> PMPT
    POW --> CG
    BODY --> CG
    CG --> BLAME
    CG --> PRE --> REVM --> MERKLE
    MERKLE --> FLAT
    MERKLE --> PMPT
    REVM --> CS
    REVM --> SF
    FLAT --> PRE
```

### 共识安全红线与不可妥协不变量
无论处于哪个 Phase，必须 100% 保持以下共识不变量：
1. **Tree-Graph / GHAST 选链规则**：`pivot_chain` 选择、Link-Cut Tree 权重、`adaptive` / `partial_invalid` / `timer` 判定与原实现完全一致。
2. **`StateRoot` 三元组位级一致**：每个 epoch 提交后的 `(snapshot_root, intermediate_delta_root, delta_root)`、`receipts_root`、`logs_bloom_hash` 与参考实现逐位一致。
3. **5-epoch 延迟状态与 Blame / 12-epoch 延迟奖励**：异步化后仍按原 `DEFERRED_STATE_EPOCH_COUNT = 5` 与 `REWARD_EPOCH_COUNT = 12` 语义精确结算与回滚。
4. **双空间执行语义**：完整保留 REVM 43.x 执行层、`Conflux` 协议层（Sponsor、Storage Collateral、1/4 refund 上限、内部合约、双空间映射）与全部历史 CIP。

---

## 三、五阶段（Phase 0–4）详细技术设计

### Phase 0：端到端 Sync Benchmark 与阶段耗时剖析（先度量、再优化）

#### 现状盲区
[tools/consensus_bench/src/main.rs](file:///Users/panaw/Projects/conflux/conflux-rust-pana/tools/consensus_bench/src/main.rs) 将 `bench_mode = true` 且只注入空交易块（0 tx），**完全跳过了** RLP 解码、`recover_public`、PoW 校验、Prefetch、REVM 执行、奖励结算、Merkle 算根、DeltaMPT DB commit 与 2,000-epoch snapshot 合并。

#### 设计方案
新增 `tools/sync_bench`（复用 `cfx-core` + `cfx-executor` + `cfx-storage`）：
1. **可复现负载生成器**：支持生成混合区块流（空块、纯转账、ERC-20/Uniswap 高频存储写、跨空间调用、大 `access_list` 块），支持跨过 2,000-epoch / 4,000-epoch 边界以触发真实 Snapshot 合并。
2. **分段计时探针**（低开销 `Instant` +直方图输出）：
   - `header_verify` / `pow_verify` / `ecdsa_recover` / `body_verify`
   - `dag_insert` / `wait_for_lock`
   - `prefetch` / `revm_exec` / `rewards` / `txpool_notify`
   - `mpt_apply` / `merkle_hash` / `db_commit` / `db_manager_writes`
   - `snapshot_copy` / `dump_delta_mpt` / `mpt_merger` / `wait_for_snapshot`
3. **核心指标**：`epoch/s`、`block/s`、`tx/s`、`Mgas/s`、各阶段 P50/P99/Max 耗时、峰值 RSS、磁盘写放大（bytes written / block）。

---

### Phase 1：去全局锁 + 批量落盘 + 消除无效开销（100% DB 兼容，预期 3x～8x）

本阶段**不改动任何磁盘序列化格式**，风险最低、见效最快。

#### 1.1 并行 Pre-Verification（PoW/Header/Body 校验移出全局写锁）
- 新增无锁预校验结构：
  ```rust
  pub struct PreVerifiedHeader {
      pub header: Arc<BlockHeader>,
      pub pow_quality: H256, // 后续 process_rewards_and_fees 直接复用，避免重算
      pub pow_verified: bool,
  }

  pub struct PreVerifiedBlock {
      pub block: Arc<Block>, // 内部已完成 tx recover_public
      pub tx_root: H256,
      pub compact_block: CompactBlock,
  }
  ```
- **Header 管线**：在 dedicated Rayon `pre_verify_pool` 上并行完成 `validate_header_timestamp`、`verify_pow`（并将 `CacheBuilder` 改为按 seedhash 只读 `Arc<OctopusCache>` 快照共享，避免算 PoW 时全程锁住 LRU map），通过 `channel` 送入轻量 `insert_block_header`——持 `sync_graph.inner.write()` 期间**仅做纯内存图拓扑检查与指针插入**。
- **Block Body 管线**：
  - 去掉 `tx_data_manager.rs:156` 的 `uncached_trans.len() < 64` 门槛限制；改为跨整个 `GetBlocksResponse` 批次把未缓存 tx 聚合成 chunk，统一在 `"Tx Recover"` 线程池批量并行 `ecrecover`。
  - 将 `compute_transaction_root`、RLP 大小校验、`block.to_compact()` 全部移到 `sync_graph.inner.write()` 之外完成。

#### 1.2 消除 `consensus.inner.write()` 内 `wait_for_result()` 级联阻塞
- 问题根源：当前 `activate_block` 持 `consensus.inner.write()` 调 `get_reward_execution_info` → `wait_and_compute_state_valid_and_blame_info_locked` → `wait_for_result()`，把 `Consensus Worker` 队列深度锁死在 17 epochs 并反堵 `sync_graph.inner.write()`。
- 改造方案：
  1. 将 `state_valid` / `blame_info` / `anticone_difficulty` 的**等待与计算逻辑下沉到 `ConsensusExecutionHandler`**（`Consensus Worker` 仅在内存中记录待执行 epoch 元数据，立即入队有界通道，例如容量 256～1,024 epochs，**绝不阻塞等待执行结果**）。
  2. `ConsensusExecutionHandler` 自身天然按拓扑/高度顺序执行，在计算 epoch `E` 的奖励前，epoch `E - 12` 及 `E - 17` 的执行承诺早已在本地结果缓存/DB 中就绪，无需跨线程抢 `consensus.inner.write()`。
  3. 仅在 Catch-up 阶段关闭 `should_move_stable_height` 对 `wait_for_result` 的同步持有锁等待（改为先释放 `consensus.inner.write()` 再 wait，或延后到执行线程回调通知推进 `stable_height`）。
  4. 同步消除 `ConsensusGraph::on_new_block` 对 `self.inner.write()` 的**二次加锁**（合并 `update_best_info` 到同一次锁周期内，catch-up 期间跳过非必要的 `txpool.notify_new_best_info`）。

#### 1.3 `DBManager` 单 Epoch `EpochWriteBatch` + 修复 `kvdb-rocksdb` 热点
- 新增 `EpochWriteBatch` 收集器：
  ```rust
  pub struct EpochWriteBatch {
      ops: Vec<DBOp>, // 直接写入 RocksDB WriteBatch，零 clone
  }
  impl EpochWriteBatch {
      pub fn put(&mut self, col: u32, key: &[u8], value: &[u8]) { ... }
      pub fn flush(self, db: &SystemDB) -> Result<(), Error> { ... }
  }
  ```
- 将同一 epoch 内的 `hash_by_block_number`、全部 `TransactionIndex`（含 phantom tx）、`BlockExecutionResult`、`BlockTraces`、`BlockRewardResult`、`EpochExecutionCommitment`、`epoch_set_hashes`、`LocalBlockInfo` 合并为 **1 次 `WriteBatch` 提交**。
- `persist_terminals`（原每个 block 写一次）改为按固定间隔（如 catch-up 期间每 100 blocks 或每 epoch 结束）节流写入，崩溃重启从最近的已持久化 terminal 恢复。
- 修复 [kvdb_rocksdb.rs](file:///Users/panaw/Projects/conflux/conflux-rust-pana/crates/dbs/storage/src/impls/storage_db/kvdb_rocksdb.rs#L80-L83)：使用 `std::mem::take(&mut self.pending.ops)` 替代 `.clone()`。
- 修复 [kvdb-rocksdb/src/lib.rs](file:///Users/panaw/Projects/conflux/conflux-rust-pana/crates/dbs/kvdb-rocksdb/src/lib.rs#L514-L540)：增加快速路径（当 `overlay` 为空时直接跳过逐 op `self.overlay.write()` 锁）。
- **RocksDB 调优**：为 Catch-up 与 DeltaMPT 提供可配置内存预算（如默认从 `128 MB` 提升到 `1024 MB+`，按主机 RAM 自适应）、允许对可重放 DeltaMPT 配置 `disable_wal = true`（依赖 Stage/Era Checkpoint 保证崩溃可恢复）、调大 `max_open_files`。

#### 1.4 消除 Catch-up 期间的无效 CPU / 线程开销
- **跳过 `txpool` 线程风暴**：当 `!ready_for_mining`（`CatchUpSyncBlockPhase`）时，`notify_txpool` 直接 return，不再每个 epoch `spawn("txpool_update_state")` 并为 `txpool` 重建 `State`；仅在切入 `NormalSyncPhase` 时同步一次最新状态。即便在 `Normal` 阶段，也改为常驻单 worker channel 替代每 epoch `thread::spawn`。
- **Catch-up 期间自动关闭 `enable_optimistic_execution`**：避免在尚未稳定的高并发拉块阶段做注定可能被回滚的投机执行。
- **缓存 `pow_quality`**：直接从 `PreVerifiedHeader` / `BlockHeader` 缓存读取，消除 `process_rewards_and_fees` 中逐块重复算 Octopus PoW。

#### 1.5 网络下载管线解阻
- **拆离 Timer 与 Block Worker**：从共用 4 线程 `IO Worker` 中拆出独立的 `Timer` 线程，避免块处理饿死 `CHECK_REQUEST_TIMER`、`CHECK_CATCH_UP_MODE_TIMER` 与心跳。
- **修复 `submit_initial_batch` 1s 延迟**：[request_batcher.rs](file:///Users/panaw/Projects/conflux/conflux-rust-pana/crates/cfxcore/core/src/sync/request_manager/request_batcher.rs#L17-L37) 在 peer 仍有 `max_inflight_request_count` 配额时，直接按 `MAX_HEADERS_TO_SEND`（512）分片下发到多台 peer，不再把超出的 100+ hashes 丢入 1s 轮询延迟队列。
- **放大 Catch-up 窗口（可配置）**：
  - `EPOCH_SYNC_BATCH_SIZE`: `30` → `128`（贴合服务端上限 `MAX_EPOCHS_TO_SEND`）；
  - `EPOCH_SYNC_MAX_INFLIGHT`: `300` → `2,000+`；
  - `max_outgoing_peers`: 默认可放宽至 `16～32`；
  - `CHECK_REQUEST_TIMER`: `1000 ms` → `100～200 ms`（仅在有 pending 请求时高频轮询）。
- **背压替代丢包**：当 `recover_public_queue` 达到高水位时，暂停继续发送新的 `GetBlocksRequest` 并在本地暂存少量超额响应，而不是直接静默丢弃触发 20 秒超时。

---

### Phase 2：四级异步流水线 + 并行 Merkle + 细粒度并发存储（100% DB 兼容，再提 2x～5x）

#### 2.1 跨 Epoch 异步预取流水线
参考 Reth / Geth 的执行前预热思路，在执行 Epoch `N` 的同时，后台 `prefetch_pool` 提前扫描队列中的 Epoch `N+1 .. N+k`（例如 `k = 8～32`）：
- 预取范围从单纯的账户头 + 合约代码扩展到：
  - **EIP-2930 `access_list` 中的全部 `storage_keys`**（当前代码在 [epoch_execution.rs](file:///Users/panaw/Projects/conflux/conflux-rust-pana/crates/cfxcore/core/src/consensus/consensus_inner/consensus_executor/epoch_execution.rs#L200) 直接忽略了 `storage_keys`）；
  - 对无 `access_list` 的常见调用（如 ERC-20 `transfer`/`balanceOf`），支持按 `(code_hash, selector)` 缓存热点 slot 偏移或并行预热 `sender`/`to`/`contract`。
- **异步交叠**：将 `prefetch_storage_for_execution` 从阻塞 `pool.install(...)` 改为 `epoch_N` 复用 `epoch_N-1` 已启动的 prefetch future，实现 `Prefetch(N+1)` 与 `REVM(N)` 完全重叠。

#### 2.2 并行 DeltaMPT Merkle Hashing（Rayon）
- 当前 `CowNodeRef::get_or_compute_merkle` 为 100% 单线程递归 DFS。
- 改造方案：
  1. **顶层分片并行**：对 dirty 节点数超过阈值（如 `>= 64`）的 epoch，在 root 及其浅层（depth 0～1，最多 16～256 个子分支）使用 `rayon::par_iter()` 并行计算各子树 Merkle hash，消除单核瓶颈。
  2. **零堆分配哈希缓冲**：用 thread-local reusable `Vec<u8>`（或栈上 `[u8; 1024]` fast-path buffer）替代 `merkle.rs:23-105` 每次哈希新建 1～2 个堆 `Vec`。
  3. **消除重复锁扫**：缓存单节点的 `uncached_children_count` 结果（当前在 `cow_node_ref.rs:442` 和 `490` 重复调用两次并逐个 child 加锁）。

#### 2.3 细粒度存储并发（消除全局大锁）
- **`OpenDeltaDbLru` 零锁快速路径**：活跃 `delta_trie` 与 `intermediate_trie` 的 `Arc<DeltaDb>` 直接缓存在 `StateTrees` 生命周期内（每次 `State::get()` 不再进出全局 `OpenDeltaDbLru` 抢两次 `Mutex`）。
- **`NodeMemoryManager` 分片锁 / 读写分离**：
  - 将单一 `cache: Mutex<CacheManagerDeltaMpts>` 拆分为读友好的 `RwLock` + 延迟/近似 LRU（如 Clock/SIEVE 或 sharded LRU），避免每次 cache hit 都抢独占写锁；
  - 将单一 `db_load_lock: Mutex<()>` 改为按 `RowNumber % 64` 分片（或直接依赖 RocksDB 自身线程安全读 + single-flight `DashMap` 防惊群），允许并发从 RocksDB 加载不同 trie node；
  - `do_db_commit` 中先在无全局读锁的本地快照完成 RLP 序列化与 `WriteBatch` 构造，仅在原子切换 `db_key` / 节点状态时短暂加锁。
- **`StateDb::accessed_entries` 分片化**：将 `RwLock<BTreeMap<...>>` 替换为按 key 哈希分片的并发 map（或 prefetch 写入本地 `Vec` 后一次性批量 merge），彻底解放预取线程池。

#### 2.4 并行化 SQLite Snapshot 合并（消除 2,000-epoch 硬卡死）
在保留现有 SQLite 快照格式的前提下：
1. **32 分片并行 `dump_delta_mpt`**：按第一字节/nibble 将 Intermediate `DeltaMpt` 拆分为 32 个子范围，利用 Rayon 并行遍历并各自写入对应 `shard_XX`（同时降低对热执行缓存的污染：dump 使用独立小读缓存或 bypass LRU 淘汰）。
2. **并行 `MptMerger`**：按照 `snapshot_mpt` 顶层前缀分片（16 或 32 路），每路独立合并到对应分片，消除 [mpt_merger.rs](file:///Users/panaw/Projects/conflux/conflux-rust-pana/crates/dbs/storage/src/impls/merkle_patricia_trie/mpt_merger.rs#L20) 的单线程瓶颈；仅在最终汇总 root 节点时合并 16 个子哈希。
3. **默认开启 `use_isolated_db_for_mpt_table = true`**（或调大 `snapshot_epoch_count / 3` 触发提前量）：避免每 2,000 epoch 在非 reflink 文件系统上重复拷贝整个 MPT 表。

---

### Phase 3：Reth-Style Flat State + Staged Sync + 替代 SQLite 快照 + StaticFiles（存储 v2，再提 5x～10x）

本阶段为 `lean-conflux` 引入 **v2 存储引擎**（通过配置/CLI `--storage-engine v1|v2` 切换，保留 v1 方便双跑验证与回退）。

#### 3.1 Flat State KV 层（对标 Reth `PlainState` / Geth `pathdb`）
- **数据结构**：在统一的 KV 引擎（建议优先评估 **RocksDB + Big-Endian Key + 调优 BloomFilter** 或 **MDBX**，对比见 §3.3）中维护一张扁平最新状态表 `flat_state`:
  - `key = unpadded StorageKey bytes` → `value = Option<Box<[u8]>>`（含账户信息、合约代码与 storage slot）。
  - 在 `flat_state` 之上挂载轻量内存 diff 环缓冲（覆盖最近未定稿的窗口/epochs，例如最近 50～2,000 epochs）。
- **O(1) 读路径**：执行时 `State::get()` 直接查「内存 epoch diff → `flat_state`」，**彻底消除**双层 DeltaMPT nibble 寻址与 SQLite `SELECT` 开销。

#### 3.2 纯内存窗口 DeltaMPT + Staged Sync 批量执行
充分利用 Conflux `StateRoot = (snapshot_root, intermediate_delta_root, delta_root)` 窗口化特性：
- **Binary Big-Endian Key**：DeltaMPT 所有 DB key 改用固定 8 字节大端 `RowNumber`（`u64::to_be_bytes()`），彻底取代 ASCII 十进制字符串。
- **窗口内纯内存执行**：在 2,000-epoch 窗口内，DeltaMPT 完全驻留内存 arena/slab（仅存本窗口活跃节点，典型窗口内存可控在数百 MB～数 GB），**零每 epoch RocksDB 写入**，仅在达到内存水位或 checkpoint 边界时顺序 flush。
- **Staged Sync 批量校验模式**（面向可信 `pivot_hint` 或已由 PoS finalized 的历史区段）：
  - Stage 1 (`Headers`) → Stage 2 (`Bodies`) → Stage 3 (`SenderRecovery`) → Stage 4 (`Execution`) → Stage 5 (`Merkle`)。
  - 在受信任的历史区段内，**连续执行 N 个 epochs（如 2,000 epochs 一个完整 snapshot 窗口）**，期间直接更新 `flat_state` 与记录 `ChangeSets`，**只在窗口边界批量构建并验证 `StateRoot` 三元组**；若校验失败则自动退回逐 epoch 执行精准定位分叉点（兼顾极致吞吐与密码学可验证性）。

#### 3.3 MDBX vs. RocksDB 原地 Path-Based Snapshot MPT（替代 32 分片 SQLite）
- 直接复用 Conflux 现有的 path-based key 设计（`'p' || nibbles`），**彻底废除 32 分片 SQLite 与整目录复制**。
- **方案对比（待在 Phase 3 启动前基于 Phase 0 bench 拍板）**：
  - **选项 A：RocksDB（推荐默认起步）** — 仓内已深度集成 `kvdb-rocksdb`，支持高写入吞吐、Zstd 压缩、无 2TB/mmap 地址空间限制、原生并行 SSTable compaction 与 Prefix BloomFilter，且便于按 `window_id` 做增量 `WriteBatch` + `reverse_diff` 回滚。
  - **选项 B：MDBX（对标 Reth）** — 零拷贝 mmap 读、无后台 compaction 抖动、读性能极强（尤其是 `flat_state` 点查与顺序扫），但写入需仔细调优 `freelist`/事务大小，且 Windows/容器环境下需留意 mmap 虚拟内存管理。
- **零拷贝窗口切换**：每次到达 2,000-epoch 边界时，直接把已定稿的 `intermediate_delta` 按 key 排序后**并行原地合入** `snapshot_kv` 与 `snapshot_mpt`（通过 `WriteBatch` 原子提交），同时保存一份紧凑的 `reverse_diff` 日志（只记录被覆盖的旧值）以支持极小概率的深层回滚——**再也没有几十 GB 的目录复制和 `wait_for_snapshot` 硬停摆**。

#### 3.4 Reth-Style Archive 历史状态（替代 `SingleMptState`）
- 废除每 epoch 启新线程并同步 `join()` 的 `ReplicatedState` 与无界多版本 `SingleMptState`（同时消除 `RowNumber` 2³¹ 上限）。
- 改为 Reth/Erigon 经典设计：
  - **`AccountChangeSets` / `StorageChangeSets`**：键为 `(epoch_height_be, address/slot)`，值为修改**前**的旧值；
  - **`HistoryIndex`（Roaring Bitmap）**：键为 `(address/slot, shard_id)`，值为修改过该键的 `epoch_height` 集合。
- 历史状态 RPC（`cfx_getBalance(addr, epoch)` 等）通过 Bitmap O(log N) 二分定位最近变更高度并读取 `ChangeSets`，查询与写入均远快于多版本全量 MPT，且磁盘体积骤降。

#### 3.5 StaticFiles / Freezer（冷热数据分离）
- 对标 Reth `NippyJar` / Geth `Freezer`：将确认超过 1 个 Era（20,000 epochs）的不可变数据按段顺序写入只读压缩文件：
  - `headers.seg`、`bodies.seg`、`receipts.seg`、`traces.seg`、`tx_indices.seg`。
- 主 KV 数据库只保留热窗口数据与索引，彻底消除数亿条历史记录带来的 LSM compaction 写放大。

---

### Phase 4：Full Node 极速冷启动（Checkpoint Header Sync + 高并发 Snapshot）

#### 4.1 Weak-Subjectivity PoS / Era Checkpoint 引导
解决 Full Node 必须从 0 下载并 PoW 校验上亿历史 Header 的痛点：
- **模式 1 —— 零 P2P 改动（直接兼容现有主网节点）**：
  - 允许通过受信任配置或启动参数提供 `(era_epoch, era_pivot_hash, pos_finality_proof / trusted_blame_block)`（可内建周期性官方 checkpoint 清单，类似 Ethereum 客户端内建 weak-subjectivity checkpoint）。
  - 直接将 `ConsensusGraph` 初始化在该 Era Genesis 起点，跳过 `0 .. era_epoch` 全部历史 Header 下载与 PoW 校验，仅需从 `era_epoch` 开始同步最近 1～2 个 era 的 Header（数万个，秒级完成）。
- **模式 2 —— 可选 P2P 扩展（面向 `lean-conflux` 节点之间）**：
  - 在 `sync` 协议中增加可选 `GetCheckpointProof` 消息，支持从多个 peer 交叉拉取 PoS Quorum Cert（QC）终局证明，无需手工配置即可自动验证并锚定最新可信 Era Checkpoint。

#### 4.2 高并发 Snapshot 同步与流式还原
- **拉取提速**：
  - 并发分片数 `max_downloading_chunks` 从 `8` 提升至 **`64～128`**（支持按 peer 带宽动态 AIMD 调整）；
  - 单分片 `DEFAULT_CHUNK_SIZE` 从 `256 KB` 评估提升至 **`1～2 MB`**（兼容 `MAX_PACKET_SIZE = 15.5 MB` 的协议上限，新分片协议仅在双方能力协商通过时启用）；
  - `SnapshotManifestManager` 改为多页并发/流水线拉取，并支持 `OneStepSync` / 增量快照同步。
- **还原提速**：
  - 下载分片校验 Merkle proof 后，通过无锁队列流式并行写入 v2 `flat_state` 与 `snapshot_mpt`（不再经由单线程 SQLite `INSERT`）；
  - **解除 `locked_for_catchup` 对新 header 的丢弃**：快照同步期间继续后台同步最新 era headers，避免快照耗时稍长导致目标 checkpoint 被 peer 裁剪（解决现有代码中的 `FIXME`）。

---

## 四、关键技术坑点、共识安全红线与崩溃恢复策略

1. **异步 Blame / 延迟奖励与 Reorg 安全性**
   - 当深层 reorg（超过 `DEFERRED_STATE_EPOCH_COUNT = 5` epochs）发生在 `ConsensusExecutionHandler` 尚未追上时，新 pivot 的 `fork_at` 事件通过优先级队列通知执行线程立即裁剪/丢弃被回滚分支的待执行任务，避免无用执行；
   - 若已落盘了被回滚 epoch 的状态，v2 存储通过 `reverse_diff` journal 原子回滚 `flat_state` 与 `snapshot_mpt` 至 `fork_at - 1`。
2. **`StateRoot` 三元组严格一致性门禁**
   - 所有优化阶段必须通过：
     - EEST 状态测试 **3,902 / 3,902**；
     - `tools/sync_bench` 中 **v1 与 v2 / 单线程与并行 Merkle 逐 epoch 比对** `StateRoot`、`receipts_root`、`logs_bloom_hash` **0 差异**；
     - 真实 Testnet / Mainnet 历史区段全量同步与已知 checkpoint state root 校验。
3. **崩溃恢复（Crash Recovery）**
   - 参考 Reth Stage Checkpoint：持久化 `stage_progress`（记录上一个已完整校验并 fsync 的 `window_id` / `era_epoch` / `block_height`）；
   - Catch-up 期间若关闭 DeltaMPT WAL 或使用纯内存窗口，进程异常退出后直接截断并从上一个已提交的 `window_checkpoint` 幂等重放，保证零状态损坏且无需删库重同步。
4. **内存水位与反压**
   - 异步 Prefetch 队列、Pre-Verify 队列、执行队列、内存 DeltaMPT 均设置明确字节上限（如按主机可用 RAM 比例配置）与高低水位反压；高水位时优雅暂停网络 `GetBlocksRequest` 派发，绝不静默丢包或 OOM。
5. **与既有 PoS Finality / `PivotHint` 的协同**
   - 仅当区块高度处于 `pivot_hint` 覆盖范围内或已获 PoS finality 确认时，才启用 Staged Sync 的「跳过中间 `delta_root` 计算」加速模式；tip 附近与无锚定区段始终维持逐 epoch 完整 `StateRoot` 校验。

---

## 五、实施路线图、涉及模块与验收门禁（Definition of Done）

| 阶段 | 核心交付 | 主要涉及 Crate / 文件 | 风险 | 预期收益 | 验收门禁（DoD） |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Phase 0** | `tools/sync_bench` + 全链路分段耗时直方图 | `tools/sync_bench/`（新建），轻量计时 hook | 低 | 基线量化 | 可一键复现跨 2,000/4,000-epoch 带交易压测并输出各阶段 P50/P99 与 `epoch/s`、`Mgas/s` |
| **Phase 1** | 无锁并行 Pre-Verify、消除 `consensus.inner.write()` 阻塞、`EpochWriteBatch`、修 `kvdb-rocksdb`、去 `txpool` 线程风暴、放大网络窗口 & 拆 Timer | `cfxcore/core/src/sync/*`、`cfxcore/core/src/consensus/*`、`cfxcore/core/src/block_data_manager/*`、`dbs/kvdb-rocksdb`、`dbs/storage/src/impls/storage_db/kvdb_rocksdb.rs` | 低～中 | **3x～8x** | `sync_bench` 吞吐提升 ≥3x；全仓单测 + EEST + Python `sync_test`/`reorg_test`/`rpc_test` 全绿；100% DB 兼容 |
| **Phase 2** | 跨 Epoch 异步 Prefetch（含 `storage_keys`）、Rayon 并行 Merkle、细粒度存储锁、并行化 SQLite Snapshot 合并 | `consensus_executor/epoch_execution.rs`、`dbs/statedb`、`dbs/storage/src/impls/{delta_mpt,merkle_patricia_trie,storage_db}` | 中 | **再提 2x～5x** | 2,000-epoch 窗口切换无明显硬停顿；并发/并行 Merkle 与原实现逐 epoch root 0 差异；`sync_bench` 较 Phase 1 再提 ≥2x |
| **Phase 3** | v2 存储：`flat_state`、大端 key 纯内存 DeltaMPT + Staged Sync、RocksDB/MDBX 原地 Path-MPT、`ChangeSets`+Bitmap Archive、Era `StaticFiles` | `dbs/storage`（新增 `v2/`）、`cfxcore/core/src/consensus/consensus_inner/consensus_executor`、`crates/config` | 中～高 | **再提 5x～10x** | 完整 Genesis→tip（Testnet/Mainnet）`StateRoot` 0 分叉；无 SQLite 整目录拷贝；Archive 查询延迟与磁盘显著优于 `SingleMptState` |
| **Phase 4** | Weak-Subjectivity PoS/Era Checkpoint 引导、64–128 并发流式 Snapshot 还原、解除 `locked_for_catchup` 丢 header | `cfxcore/core/src/sync/synchronization_phases.rs`、`cfxcore/core/src/sync/state/*`、`consensus/pivot_hint` | 中 | **Full Node 冷启动 → 分钟/小时级** | 从 0 启动 Full Node 跳过历史 Header PoW，实网冷启动追平 tip 耗时达标且后续正常跟块 |
| **Phase 5** | 存储空间压降：v2 DeltaMPT DAG 去重序列化、RocksDB 分级 Lz4/Zstd 压缩、单份 `CF_FLAT_STATE` + 有界 `CF_REVERSE_DIFF`、StaticFiles `CFXSF002` 64 KiB 分帧 deflate 压缩（兼容 V1）、`storage_profile`（`minimal`/`full`/`archive`）与旧 Era 元数据/Header GC | `dbs/kvdb-rocksdb`、`dbs/storage/src/impls/v2/*`、`cfxcore/core/src/block_data_manager/*`、`crates/config` | 低～中 | **磁盘降 65%–81%（优于 v1）** | `sync_bench` `mixed 600` 与 `storage 1200` 实测大幅瘦身，`StateRoot` 0 差异，全仓单测全绿 |

---

## 五点五、Phase 5：存储空间压降实测记录

1. **核心根因与优化措施**
   - **5.1 DAG 去重序列化 + RocksDB 分级压缩 + Post-Prune Compact**：修复 `V2DeltaMpt::serialize_node` 未向递归子节点传递 `seen_nodes` 导致的 O(E × N) 平方级写放大（`mixed 600` 的单个 SST 文件曾达 117 MiB）；在 `kvdb-rocksdb` 启用分级压缩 `No,No,Lz4,Lz4,Lz4,Zstd,Zstd`、`bottommost_compression(Zstd)` 与 `level_compaction_dynamic_level_bytes(true)`；在 `sync_bench` 新增磁盘占用统计。
   - **5.2 消除 `CF_SNAPSHOT_KV` 双份拷贝 & 限制 `CF_REVERSE_DIFF` 增长**：收敛 `V2RocksDb` 磁盘不变量为单份 `CF_FLAT_STATE`（等于 `current_snapshot_epoch`），仅在内存中维护 tip overlay 并在优雅停机时持久化到 `CF_META`；`CF_REVERSE_DIFF` 仅保留 `2 + additional_maintained_snapshot_count` 个 epoch，超出即原子删除并定期触发 `compact_cf`；v2 快照恢复完成后自动清理旧 v1 SQLite snapshot 目录。
   - **5.3 StaticFiles `CFXSF002` / `CFXSI002` 分帧压缩**：引入 64 KiB 分帧 deflate 压缩（`flate2` `Compression::fast()`，单帧解压缓存）以大幅降低归档段体积，同时在 `SegmentReader::open` / `get` 中保持对旧版 `CFXSF001` / `CFXSI001` 的透明向后兼容。
   - **5.4 存储档位预设（`storage_profile`）与旧 Era 元数据/Header GC**：新增 `storage_profile`（`minimal` / `full` / `archive`）及 `prune_old_era_metadata` / `prune_old_era_headers` 配置；在 `gc_base_epoch` 清理早于 `2 * era_len` 的历史元数据（保护创世块与当前 Era genesis/stable 检查点），并在跨越 Era 边界时自动触发 `compact_pruned_tables()`。

2. **实测磁盘与吞吐对比（Release `sync_bench`）**

| 阶段 | `mixed 600` v1 磁盘 | `mixed 600` v2 磁盘 | `mixed 600` `v2_rocksdb` | `mixed 600` v2 耗时 / 吞吐 | `storage 1200` v2 `--staged-sync` 磁盘 | `storage 1200` `v2_rocksdb` | `storage 1200` 耗时 / 吞吐 |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Phase 5.0 基线 | 26.53 MiB | 132.09 MiB (4.98×) | 117.50 MiB | 510.19 ms / 1,112.83 Mgas/s | 182.02 MiB | 136.79 MiB | 1,479.60 ms / 853.63 Mgas/s |
| Phase 5.1 (DAG 去重 + Lz4/Zstd) | 26.53 MiB | **24.95 MiB (-81.1%, 0.94×)** | **10.36 MiB (-91.2%)** | 544.07 ms / 1,043.53 Mgas/s | **63.87 MiB (-64.9%)** | **18.55 MiB (-86.4%)** | 1,271.32 ms / 993.47 Mgas/s |
| Phase 5.2 (单份 `CF_FLAT_STATE` + 有界 diff) | 26.53 MiB | **25.02 MiB (0.94×)** | **10.43 MiB** | **501.25 ms / 1,132.68 Mgas/s** | **62.77 MiB (-65.5%)** | **17.57 MiB (-87.2%)** | **1,155.22 ms / 1,093.32 Mgas/s** |
| Phase 5.4 (`--staged-sync` 终测，含 5.3/5.4) | 26.53 MiB | **23.74 MiB (-82.0%, 0.89×)** | **9.15 MiB (-92.2%)** | **505.78 ms / 1,122.53 Mgas/s** | **62.71 MiB (-65.5%)** | **17.57 MiB (-87.2%)** | **1,184.16 ms / 1,066.60 Mgas/s** |

---

## 六、待确认决策项（进入编码前）

1. **v2 存储后端选型（Phase 3）**：优先基于仓内已成熟的 **RocksDB**（开发快、压缩高、无 mmap 限制），还是引入 **MDBX**（对标 Reth 极致读性能）？建议 Phase 3 先抽象 `FlatStateStore` / `PathMptStore` trait，默认先落地 **RocksDB** 并通过 `sync_bench` 压测决定是否需要再接入 MDBX 后端。
2. **启动顺序**：确认按 **Phase 0（建立 `sync_bench` 基线）→ Phase 1（去锁 + 合批 + 网络解阻）** 的顺序直接开始编码。
