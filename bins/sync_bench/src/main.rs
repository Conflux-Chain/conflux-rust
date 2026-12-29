// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

//! End-to-end sync-from-0 benchmark with real PoW, ECDSA recovery, REVM
//! execution, rewards, DeltaMPT merkle hashing, RocksDB commits, and SQLite
//! snapshot merges.

use std::{
    collections::HashMap,
    fs,
    path::Path,
    str::FromStr,
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use clap::Parser;
use parking_lot::Mutex;
use rand_08::{prelude::StdRng, SeedableRng};
use rayon::prelude::*;
use threadpool::ThreadPool;

use cfx_executor::{
    machine::{Machine, VmFactory},
    spec::CommonParams,
};
use cfx_internal_common::{sync_profiler, ChainIdParamsInner};
use cfx_parameters::{
    block::{MAX_BLOCK_SIZE_IN_BYTES, REFEREE_DEFAULT_BOUND},
    consensus::{
        DEFERRED_STATE_EPOCH_COUNT, GENESIS_GAS_LIMIT,
        TRANSACTION_DEFAULT_EPOCH_BOUND,
    },
    tx_pool::TXPOOL_DEFAULT_NONCE_BITS,
    WORKER_COMPUTATION_PARALLELISM,
};
use cfx_storage::{StorageConfiguration, StorageEngine, StorageManager};
use cfx_types::{
    address_util::AddressUtil, cal_contract_address, Address, AddressSpaceUtil,
    AllChainID, CreateContractAddressType, H256, U256,
};
use cfxcore::{
    block_data_manager::{BlockDataManager, DataManagerConfiguration, DbType},
    cache_config::CacheConfig,
    consensus::{
        consensus_inner::consensus_executor::ConsensusExecutionConfiguration,
        pos_handler::{PosConfiguration, PosVerifier},
        ConsensusConfig, ConsensusGraph, ConsensusInnerConfig,
    },
    db::NUM_COLUMNS,
    genesis_block::{genesis_block, GenesisPosState},
    pow::{self, PowComputer, ProofOfWorkConfig},
    statistics::Statistics,
    sync::{SyncGraphConfig, SynchronizationGraph},
    transaction_pool::TxPoolConfig,
    verification::{compute_transaction_root, VerificationConfig},
    NodeType, Notifications, TransactionPool,
};
use cfxkey::{public_to_address, KeyPair};
use diem_config::keys::ConfigKey;
use diem_crypto::Uniform;
use diem_types::validator_config::{
    ConsensusPrivateKey, ConsensusVRFPrivateKey,
};
use primitives::{
    transaction::native_transaction::{
        NativeTransaction, TypedNativeTransaction,
    },
    Action, Block, BlockHeaderBuilder, SignedTransaction, Transaction,
};

const NUM_SENDERS: usize = 64;
const NUM_STORAGE_SLOTS: u64 = 4096;
const INIT_DIFFICULTY: u64 = 4;

/// Minimal runtime bytecode (12 bytes):
/// `PUSH1 0 CALLDATALOAD DUP1 SLOAD PUSH1 32 CALLDATALOAD ADD SWAP1 SSTORE STOP`
/// Reads `(slot, delta)` from calldata and executes `storage[slot] += delta`.
const RUNTIME_CODE: [u8; 12] = [
    0x60, 0x00, 0x35, 0x80, 0x54, 0x60, 0x20, 0x35, 0x01, 0x90, 0x55, 0x00,
];

/// Init code deploying `RUNTIME_CODE` (12 bytes).
fn make_init_code() -> Vec<u8> {
    let mut code = vec![
        0x60,
        RUNTIME_CODE.len() as u8, // PUSH1 12
        0x60,
        0x0c, // PUSH1 12 (offset)
        0x60,
        0x00, // PUSH1 0 (dest)
        0x39, // CODECOPY
        0x60,
        RUNTIME_CODE.len() as u8, // PUSH1 12
        0x60,
        0x00, // PUSH1 0
        0xf3, // RETURN
    ];
    code.extend_from_slice(&RUNTIME_CODE);
    code
}

#[derive(Parser, Debug)]
#[command(name = "sync_bench")]
struct Args {
    /// Number of payload epochs to execute (excluding trailing empty epochs).
    #[arg(long, default_value_t = 500)]
    epochs: usize,

    /// Transactions per block.
    #[arg(long, default_value_t = 40)]
    txs_per_block: usize,

    /// Workload type: transfer | storage | mixed.
    #[arg(long, default_value = "mixed")]
    workload: String,

    /// Snapshot window size in epochs (`era_epoch_count = 10 * snapshot`).
    #[arg(long, default_value_t = 200)]
    snapshot_epoch_count: u32,

    /// Number of real Octopus PoW headers to benchmark (0 to skip).
    #[arg(long, default_value_t = 64)]
    pow_sample_blocks: usize,

    /// Enable executive tracing.
    #[arg(long, default_value_t = false)]
    executive_trace: bool,

    /// Optional explicit DB directory.
    #[arg(long)]
    db_dir: Option<String>,

    /// Keep DB directory after run.
    #[arg(long, default_value_t = false)]
    keep_db: bool,

    /// Storage engine: v1 | v2.
    #[arg(long, default_value = "v1")]
    storage_engine: String,

    /// Enable v2 Staged Sync window mode (defer intermediate delta_root hashing).
    #[arg(long, default_value_t = false)]
    staged_sync: bool,

    /// Run exact same blocks on both v1 and v2 and assert 0 StateRoot/receipt diffs.
    #[arg(long, default_value_t = false)]
    verify_parity: bool,
}

fn make_keypairs(count: usize) -> Vec<(KeyPair, Address)> {
    (0..count)
        .map(|i| {
            let mut secret = [0u8; 32];
            secret[24..32].copy_from_slice(&((i + 1) as u64).to_be_bytes());
            let kp = KeyPair::from_secret_slice(&secret)
                .expect("deterministic secret must be valid");
            let addr = public_to_address(kp.public(), true);
            (kp, addr)
        })
        .collect()
}

fn bench_octopus_pow(sample_blocks: usize) {
    if sample_blocks == 0 {
        return;
    }
    println!(
        "\n=== Part 1: Real Octopus PoW Verify ({} headers, stage 0) ===",
        sample_blocks
    );
    let pow = PowComputer::new(true);
    let mut dummy_hash = H256::zero();
    dummy_hash.0[0] = 0x42;

    let cache_start = Instant::now();
    let _ = pow.compute(&U256::from(1), &dummy_hash, 1);
    let cache_ms = cache_start.elapsed().as_secs_f64() * 1000.0;
    println!("Octopus stage-0 cache build: {:.2} ms", cache_ms);

    let inputs: Vec<(U256, H256)> = (0..sample_blocks)
        .map(|i| {
            let mut h = H256::zero();
            h.0[0..8].copy_from_slice(&(i as u64 + 1).to_le_bytes());
            (U256::from(i as u64 + 100), h)
        })
        .collect();

    let seq_start = Instant::now();
    for (nonce, h) in &inputs {
        let out = pow.compute(nonce, h, 1);
        std::hint::black_box(out);
    }
    let seq_elapsed = seq_start.elapsed();
    let seq_ms_per_block =
        seq_elapsed.as_secs_f64() * 1000.0 / sample_blocks as f64;
    let seq_bps = sample_blocks as f64 / seq_elapsed.as_secs_f64();
    println!(
        "Sequential (1 thread):  {:.2} ms total | {:.3} ms/block | {:.1} blocks/s",
        seq_elapsed.as_secs_f64() * 1000.0,
        seq_ms_per_block,
        seq_bps
    );

    let threads = rayon::current_num_threads();
    let par_start = Instant::now();
    inputs.par_iter().for_each(|(nonce, h)| {
        let out = pow.compute(nonce, h, 1);
        std::hint::black_box(out);
    });
    let par_elapsed = par_start.elapsed();
    let par_ms_per_block =
        par_elapsed.as_secs_f64() * 1000.0 / sample_blocks as f64;
    let par_bps = sample_blocks as f64 / par_elapsed.as_secs_f64();
    println!(
        "Parallel ({} threads): {:.2} ms total | {:.3} ms/block | {:.1} blocks/s ({:.2}x)",
        threads,
        par_elapsed.as_secs_f64() * 1000.0,
        par_ms_per_block,
        par_bps,
        par_bps / seq_bps
    );
}

fn encode_storage_call(slot: u64, delta: u64) -> Vec<u8> {
    let mut data = vec![0u8; 64];
    data[24..32].copy_from_slice(&slot.to_be_bytes());
    data[56..64].copy_from_slice(&delta.to_be_bytes());
    data
}

fn sign_raw_unrecovered(
    tx: Transaction, kp: &KeyPair,
) -> Arc<SignedTransaction> {
    let signed = tx.sign(kp.secret());
    // Strip cached sender/public so `recover_block` genuinely runs secp256k1.
    let unrecovered = SignedTransaction::new_unsigned(signed.transaction);
    Arc::new(unrecovered)
}

fn mine_fast_pow(
    pow: &PowComputer, parent_hash: H256, height: u64, difficulty: U256,
    author: Address, tx_root: H256, custom: Vec<Vec<u8>>,
) -> primitives::BlockHeader {
    let boundary = pow::difficulty_to_boundary(&difficulty);
    let mut nonce = U256::from(height * 1000 + 1);
    loop {
        let mut header = BlockHeaderBuilder::new()
            .with_parent_hash(parent_hash)
            .with_height(height)
            .with_timestamp(height)
            .with_gas_limit(GENESIS_GAS_LIMIT.into())
            .with_difficulty(difficulty)
            .with_author(author)
            .with_transactions_root(tx_root)
            .with_custom(custom.clone())
            .with_nonce(nonce)
            .build();
        let problem_hash = header.problem_hash();
        let pow_hash = pow.compute(&nonce, &problem_hash, height);
        if pow::ProofOfWorkProblem::validate_hash_against_boundary(
            &pow_hash, &nonce, &boundary,
        ) {
            header.compute_hash();
            return header;
        }
        nonce = nonce + U256::one();
    }
}

fn main() {
    let args = Args::parse();
    assert!(
        matches!(args.workload.as_str(), "transfer" | "storage" | "mixed"),
        "Invalid --workload: {} (expected transfer | storage | mixed)",
        args.workload
    );

    bench_octopus_pow(args.pow_sample_blocks);

    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let base_db_dir = args.db_dir.clone().unwrap_or_else(|| {
        format!("/tmp/cfx_sync_bench_{}_{}", std::process::id(), ts)
    });
    let era_epoch_count = args.snapshot_epoch_count as u64 * 10;

    let mut params = CommonParams::default();
    params.early_set_internal_contracts_states = true;
    params.transition_heights.cip1559 = u64::MAX;
    params.transition_numbers.cip94n = 1;
    params.transition_numbers.cip107 = 1;
    params.transition_numbers.cip137 = 1;
    primitives::block_header::CIP112_TRANSITION_HEIGHT
        .get_or_init(|| params.transition_heights.cip112);

    let senders = make_keypairs(NUM_SENDERS);
    let genesis_admin =
        Address::from_str("1000000000000000000000000000000000000008").unwrap();
    let chain_id = AllChainID::new(1, 1).in_native_space();
    let init_code = make_init_code();
    let (mut contract_addr, _) = cal_contract_address(
        CreateContractAddressType::FromSenderNonceAndCodeHash,
        &senders[0].1,
        &U256::zero(),
        &init_code,
    );
    contract_addr.set_contract_type_bits();
    let mut author = Address::zero();
    author.set_user_account_type_bits();
    let difficulty = U256::from(INIT_DIFFICULTY);

    // Build genesis block hash deterministically once (using a temp v1 manager)
    // so v1 and v2 share the exact same pre-generated blocks.
    let gen_pow = Arc::new(PowComputer::new(false));
    let genesis_hash = {
        let tmp_dir = format!("{}_genhdr", base_db_dir);
        if Path::new(&tmp_dir).exists() {
            fs::remove_dir_all(&tmp_dir).ok();
        }
        fs::create_dir_all(&tmp_dir).expect("failed to create genhdr dir");
        let tmp_vm = VmFactory::new(1024 * 32);
        let tmp_sm = Arc::new(
            StorageManager::new(StorageConfiguration::new_default(
                &tmp_dir,
                args.snapshot_epoch_count,
                era_epoch_count,
            ))
            .expect("failed to init tmp storage manager"),
        );
        let mut ga = HashMap::new();
        let fund = U256::from(10u128.pow(24));
        for (_, addr) in &senders {
            ga.insert(addr.with_native_space(), fund);
        }
        ga.insert(genesis_admin.with_native_space(), U256::from(0));
        let tmp_machine = Arc::new(Machine::new_with_builtin(params.clone(), tmp_vm));
        let gb = genesis_block(
            &tmp_sm,
            ga,
            genesis_admin,
            difficulty,
            tmp_machine,
            false,
            None,
            &Some(GenesisPosState {
                initial_nodes: vec![],
                initial_committee: vec![],
                initial_seed: Default::default(),
            }),
        );
        let h = gb.hash();
        tmp_sm.get_storage_manager().graceful_shutdown();
        drop(tmp_sm);
        fs::remove_dir_all(&tmp_dir).ok();
        h
    };

    let trailing_epochs = DEFERRED_STATE_EPOCH_COUNT as usize + 2;
    let total_epochs = args.epochs + trailing_epochs;
    let gen_start = Instant::now();
    let mut nonces = vec![0u64; NUM_SENDERS];
    let mut blocks = Vec::with_capacity(total_epochs);
    let mut parent_hash = genesis_hash;
    let mut total_txs: u64 = 0;
    let mut global_tx_idx: u64 = 0;

    for height in 1..=(total_epochs as u64) {
        let mut txs = Vec::new();
        if height <= args.epochs as u64 {
            for j in 0..args.txs_per_block {
                let sender_idx = ((height as usize - 1) * args.txs_per_block + j)
                    % NUM_SENDERS;
                let nonce = nonces[sender_idx];
                nonces[sender_idx] += 1;
                let (ref kp, _) = senders[sender_idx];

                let tx = if height == 1 && j == 0 && args.workload != "transfer"
                {
                    NativeTransaction {
                        nonce: U256::from(nonce),
                        gas_price: U256::one(),
                        gas: U256::from(500_000),
                        action: Action::Create,
                        value: U256::zero(),
                        storage_limit: 4096,
                        epoch_height: height,
                        chain_id,
                        data: init_code.clone(),
                    }
                } else {
                    let do_storage = match args.workload.as_str() {
                        "storage" => true,
                        "transfer" => false,
                        "mixed" => global_tx_idx % 2 == 1,
                        _ => unreachable!(),
                    };
                    if do_storage {
                        let slot = global_tx_idx % NUM_STORAGE_SLOTS;
                        NativeTransaction {
                            nonce: U256::from(nonce),
                            gas_price: U256::one(),
                            gas: U256::from(100_000),
                            action: Action::Call(contract_addr),
                            value: U256::zero(),
                            storage_limit: 1024,
                            epoch_height: height,
                            chain_id,
                            data: encode_storage_call(slot, 1),
                        }
                    } else {
                        let recipient = senders[(sender_idx + 1) % NUM_SENDERS].1;
                        NativeTransaction {
                            nonce: U256::from(nonce),
                            gas_price: U256::one(),
                            gas: U256::from(21_000),
                            action: Action::Call(recipient),
                            value: U256::one(),
                            storage_limit: 0,
                            epoch_height: height,
                            chain_id,
                            data: Vec::new(),
                        }
                    }
                };
                global_tx_idx += 1;
                total_txs += 1;
                txs.push(sign_raw_unrecovered(
                    Transaction::Native(TypedNativeTransaction::Cip155(tx)),
                    kp,
                ));
            }
        }

        let tx_root = compute_transaction_root(&txs);
        let custom = params.custom_prefix(height).unwrap_or_default();
        let header = mine_fast_pow(
            &gen_pow,
            parent_hash,
            height,
            difficulty,
            author,
            tx_root,
            custom,
        );
        parent_hash = header.hash();
        blocks.push(Block::new(header, txs));
    }
    println!(
        "Pre-generated {} blocks ({} txs) in {:.2} ms",
        blocks.len(),
        total_txs,
        gen_start.elapsed().as_secs_f64() * 1000.0
    );

    if args.verify_parity {
        let r_v1 = run_replay(
            &args,
            StorageEngine::V1,
            false,
            &format!("{}_v1", base_db_dir),
            era_epoch_count,
            &params,
            &senders,
            genesis_admin,
            &blocks,
            total_txs,
        );
        let r_v2 = run_replay(
            &args,
            StorageEngine::V2,
            false,
            &format!("{}_v2", base_db_dir),
            era_epoch_count,
            &params,
            &senders,
            genesis_admin,
            &blocks,
            total_txs,
        );
        assert_eq!(
            r_v1.commitments.len(),
            r_v2.commitments.len(),
            "commitment count mismatch"
        );
        let mut diffs = 0usize;
        for (idx, (c1, c2)) in r_v1.commitments.iter().zip(r_v2.commitments.iter()).enumerate() {
            if c1 != c2 {
                if diffs < 10 {
                    println!(
                        "DIFF at epoch height {} hash={:?}:\n  v1: {:?}\n  v2: {:?}",
                        idx + 1,
                        c1.0,
                        c1,
                        c2
                    );
                }
                diffs += 1;
            }
        }
        assert_eq!(diffs, 0, "found {} StateRoot/receipt diffs between v1 and v2", diffs);
        println!(
            "\n=== PARITY PASSED: 0 diffs across {} epochs ===\n\
             v1: {:.2} ms ({:.2} Mgas/s) | disk: {:.2} MiB\n\
             v2: {:.2} ms ({:.2} Mgas/s) | disk: {:.2} MiB | speedup: {:.2}x | disk ratio: {:.2}x",
            r_v1.commitments.len(),
            r_v1.wall.as_secs_f64() * 1000.0,
            r_v1.mgas_per_s,
            r_v1.total_db_bytes as f64 / (1024.0 * 1024.0),
            r_v2.wall.as_secs_f64() * 1000.0,
            r_v2.mgas_per_s,
            r_v2.total_db_bytes as f64 / (1024.0 * 1024.0),
            r_v1.wall.as_secs_f64() / r_v2.wall.as_secs_f64(),
            if r_v1.total_db_bytes > 0 {
                r_v2.total_db_bytes as f64 / r_v1.total_db_bytes as f64
            } else {
                0.0
            }
        );
    } else {
        let engine: StorageEngine = args
            .storage_engine
            .parse()
            .expect("invalid --storage-engine");
        let _ = run_replay(
            &args,
            engine,
            args.staged_sync,
            &base_db_dir,
            era_epoch_count,
            &params,
            &senders,
            genesis_admin,
            &blocks,
            total_txs,
        );
    }
}

fn dir_size_bytes(path: &Path) -> u64 {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return 0;
    };
    if meta.is_file() {
        return meta.len();
    }
    if !meta.is_dir() {
        return 0;
    }
    let mut total = 0u64;
    if let Ok(entries) = fs::read_dir(path) {
        for entry in entries.flatten() {
            total += dir_size_bytes(&entry.path());
        }
    }
    total
}

struct ReplayResult {
    wall: Duration,
    mgas_per_s: f64,
    total_db_bytes: u64,
    commitments: Vec<(H256, primitives::StateRoot, H256, H256)>,
}

#[allow(clippy::too_many_arguments)]
fn run_replay(
    args: &Args,
    engine: StorageEngine,
    staged_sync: bool,
    db_dir: &str,
    era_epoch_count: u64,
    params: &CommonParams,
    senders: &[(KeyPair, Address)],
    genesis_admin: Address,
    blocks: &[Block],
    total_txs: u64,
) -> ReplayResult {
    if Path::new(db_dir).exists() {
        fs::remove_dir_all(db_dir).expect("failed to clean existing db_dir");
    }
    fs::create_dir_all(db_dir).expect("failed to create db_dir");

    let total_epochs = blocks.len();
    println!(
        "\n=== Part 2: End-to-End Sync-from-0 Replay (engine={:?} staged={}) ===\n\
         epochs={} txs_per_block={} workload={} snapshot_epoch_count={} era_epoch_count={} trace={} db_dir={}",
        engine,
        staged_sync,
        args.epochs,
        args.txs_per_block,
        args.workload,
        args.snapshot_epoch_count,
        era_epoch_count,
        args.executive_trace,
        db_dir
    );

    let vm = VmFactory::new(1024 * 32);
    let pow = Arc::new(PowComputer::new(false));
    let ledger_db = db::open_database(
        db_dir,
        &db::db_config(
            Path::new(db_dir),
            Some(128),
            db::DatabaseCompactionProfile::default(),
            NUM_COLUMNS,
            false,
        ),
    )
    .expect("failed to open ledger db");

    let worker_thread_pool = Arc::new(Mutex::new(ThreadPool::with_name(
        "Tx Recover".into(),
        WORKER_COMPUTATION_PARALLELISM,
    )));
    let mut storage_conf = StorageConfiguration::new_default(
        db_dir,
        args.snapshot_epoch_count,
        era_epoch_count,
    );
    storage_conf.storage_engine = engine;
    storage_conf.v2_staged_sync_window = staged_sync;
    let storage_manager = Arc::new(
        StorageManager::new(storage_conf).expect("failed to init storage manager"),
    );

    let mut genesis_accounts = HashMap::new();
    let fund = U256::from(10u128.pow(24));
    for (_, addr) in senders {
        genesis_accounts.insert(addr.with_native_space(), fund);
    }
    genesis_accounts.insert(genesis_admin.with_native_space(), U256::from(0));

    let machine = Arc::new(Machine::new_with_builtin(params.clone(), vm));
    let genesis_block = Arc::new(genesis_block(
        &storage_manager,
        genesis_accounts,
        genesis_admin,
        U256::from(INIT_DIFFICULTY),
        machine.clone(),
        false,
        None,
        &Some(GenesisPosState {
            initial_nodes: vec![],
            initial_committee: vec![],
            initial_seed: Default::default(),
        }),
    ));

    let data_man = Arc::new(BlockDataManager::new(
        CacheConfig::default(),
        genesis_block,
        ledger_db,
        storage_manager.clone(),
        worker_thread_pool,
        DataManagerConfiguration::new(
            true, /* persist_tx_index */
            true, /* persist_block_number_index */
            Duration::from_millis(300_000),
            DbType::Rocksdb,
        ),
        pow.clone(),
    ));

    let mut rng = StdRng::from_seed([0u8; 32]);
    let pos_verifier = Arc::new(PosVerifier::new(
        None,
        PosConfiguration {
            bls_key: ConfigKey::new(ConsensusPrivateKey::generate(&mut rng)),
            vrf_key: ConfigKey::new(ConsensusVRFPrivateKey::generate(&mut rng)),
            diem_conf_path: Default::default(),
            protocol_conf: Default::default(),
            pos_initial_nodes_path: String::new(),
            vrf_proposal_threshold: Default::default(),
            pos_state_config: Default::default(),
        },
        u64::MAX,
    ));

    let pow_config = ProofOfWorkConfig::new(
        true,
        false,
        "disable",
        Some(INIT_DIFFICULTY),
        String::new(),
        0,
        None,
        1,
        0,
    );
    let verification_config = VerificationConfig::new(
        true,
        REFEREE_DEFAULT_BOUND,
        MAX_BLOCK_SIZE_IN_BYTES,
        TRANSACTION_DEFAULT_EPOCH_BOUND,
        TXPOOL_DEFAULT_NONCE_BITS,
        pos_verifier.enable_height(),
        pow_config.initial_difficulty,
        machine.clone(),
    );
    let txpool = Arc::new(TransactionPool::new(
        TxPoolConfig::default(),
        verification_config.clone(),
        data_man.clone(),
        machine.clone(),
    ));
    let statistics = Arc::new(Statistics::new());
    let notifications = Notifications::init();

    let consensus = Arc::new(ConsensusGraph::new(
        ConsensusConfig {
            chain_id: ChainIdParamsInner::new_simple(AllChainID::new(1, 1)),
            inner_conf: ConsensusInnerConfig {
                adaptive_weight_beta: 1,
                heavy_block_difficulty_ratio: 1000,
                timer_chain_block_difficulty_ratio: 20,
                timer_chain_beta: 180,
                era_epoch_count,
                enable_optimistic_execution: true,
                enable_state_expose: false,
                pos_pivot_decision_defer_epoch_count: 50,
                cip113_pivot_decision_defer_epoch_count: 50,
                cip113_transition_height: u64::MAX,
                debug_dump_dir_invalid_state_root: None,
                debug_invalid_state_root_epoch: None,
                force_recompute_height_during_construct_pivot: None,
                recovery_latest_mpt_snapshot: false,
                use_isolated_db_for_mpt_table: false,
            },
            bench_mode: false,
            transaction_epoch_bound: TRANSACTION_DEFAULT_EPOCH_BOUND,
            referee_bound: REFEREE_DEFAULT_BOUND,
            get_logs_epoch_batch_size: 32,
            get_logs_filter_max_epoch_range: None,
            get_logs_filter_max_block_number_range: None,
            get_logs_filter_max_limit: None,
            sync_state_starting_epoch: Some(0),
            sync_state_epoch_gap: None,
            pivot_hint_conf: None,
        },
        txpool,
        statistics.clone(),
        data_man.clone(),
        pow_config.clone(),
        pow.clone(),
        notifications.clone(),
        ConsensusExecutionConfiguration {
            executive_trace: args.executive_trace,
        },
        verification_config.clone(),
        NodeType::Archive,
        pos_verifier.clone(),
        None,
        params.clone(),
    ));

    let sync = Arc::new(SynchronizationGraph::new(
        consensus.clone(),
        data_man.clone(),
        statistics,
        verification_config.clone(),
        pow_config,
        pow.clone(),
        SyncGraphConfig {
            future_block_buffer_capacity: 1024,
            enable_state_expose: false,
            is_consortium: false,
        },
        notifications,
        machine,
        pos_verifier,
    ));

    let target_last_hash = blocks[args.epochs - 1].hash();
    let sample_check_hash = blocks[args.epochs.saturating_sub(2)].hash();
    let block1_hash = blocks[0].hash();

    // Exit header-only mode so consensus enqueues epochs for full execution.
    consensus.inner.write().finish_block_recovery();

    sync_profiler::set_enabled(true);
    sync_profiler::reset();
    let wall_start = Instant::now();

    for orig_block in blocks {
        let mut block = orig_block.clone();
        let height = block.block_header.height();
        let (hdr_res, _) = sync.insert_block_header(
            &mut block.block_header,
            true,  /* need_to_verify */
            false, /* bench_mode */
            false, /* insert_to_consensus */
            true,  /* persistent */
        );
        if !hdr_res.is_new_valid() {
            let mut probe = block.block_header.clone();
            let err = verification_config.verify_header_params(&pow, &mut probe);
            let _ = fs::remove_dir_all(db_dir);
            panic!("header {} failed: verify_header_params={:?}", height, err);
        }
        data_man
            .recover_block(&mut block)
            .expect("recover_block failed");
        let blk_res = sync.insert_block(
            block,
            true,  /* need_to_verify */
            true,  /* persistent */
            false, /* recover_from_db */
        );
        if !blk_res.is_valid() {
            let _ = fs::remove_dir_all(db_dir);
            panic!(
                "block {} insert failed (is_invalid={})",
                height,
                blk_res.is_invalid()
            );
        }
    }

    let exec_wait_start = Instant::now();
    let exec_timeout = Duration::from_secs(120);
    while !data_man.epoch_executed(&target_last_hash) {
        if exec_wait_start.elapsed() > exec_timeout {
            drop(sync);
            drop(consensus);
            drop(data_man);
            storage_manager.get_storage_manager().graceful_shutdown();
            drop(storage_manager);
            if !args.keep_db {
                let _ = fs::remove_dir_all(db_dir);
            }
            panic!(
                "timed out after {:?} waiting for target_last_hash {:?} to execute",
                exec_timeout, target_last_hash
            );
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    let wall_elapsed = wall_start.elapsed();

    // Collect commitments for parity verification.
    let mut commitments = Vec::with_capacity(args.epochs);
    for b in &blocks[..args.epochs] {
        let h = b.hash();
        let c = data_man
            .get_epoch_execution_commitment_with_db(&h)
            .unwrap_or_else(|| panic!("missing commitment for {:?}", h));
        commitments.push((
            h,
            c.state_root_with_aux_info.state_root,
            c.receipts_root,
            c.logs_bloom_hash,
        ));
    }

    // Sanity check receipts and sum executed gas.
    let mut total_gas: u64 = 0;
    let mut verified_success_txs: u64 = 0;
    if args.workload != "transfer" {
        let b1 = data_man
            .block_execution_result_by_hash_with_epoch(
                &block1_hash,
                &block1_hash,
                false,
                false,
            )
            .expect("block 1 execution result missing");
        assert!(
            b1.block_receipts.receipts[0].tx_success(),
            "contract deploy tx failed: {:?}",
            b1.block_receipts.receipts[0]
        );
    }
    let sample_res = data_man
        .block_execution_result_by_hash_with_epoch(
            &sample_check_hash,
            &sample_check_hash,
            false,
            false,
        )
        .expect("sample block execution result missing");
    assert_eq!(sample_res.block_receipts.receipts.len(), args.txs_per_block);
    let mut prev_accum = U256::zero();
    for (idx, r) in sample_res.block_receipts.receipts.iter().enumerate() {
        assert!(r.tx_success(), "sample tx {} failed: {:?}", idx, r);
        let gas = r.accumulated_gas_used - prev_accum;
        prev_accum = r.accumulated_gas_used;
        total_gas += gas.as_u64();
        verified_success_txs += 1;
    }
    let approx_total_gas =
        (total_gas as f64 / verified_success_txs as f64) * total_txs as f64;
    let mgas_per_s =
        (approx_total_gas / 1_000_000.0) / wall_elapsed.as_secs_f64();

    println!(
        "\nEstimated gas throughput: {:.2} Mgas/s (sample avg {:.0} gas/tx)",
        mgas_per_s,
        total_gas as f64 / verified_success_txs as f64
    );
    println!(
        "{}",
        sync_profiler::format_report(
            wall_elapsed.as_nanos() as u64,
            total_epochs as u64,
            total_epochs as u64,
            total_txs,
        )
    );

    drop(sync);
    drop(consensus);
    drop(data_man);
    storage_manager.get_storage_manager().graceful_shutdown();
    drop(storage_manager);

    let db_path = Path::new(db_dir);
    let block_db_bytes = dir_size_bytes(&db_path.join("block_db"));
    let storage_db_bytes = dir_size_bytes(&db_path.join("storage_db"));
    let v2_rocksdb_bytes =
        dir_size_bytes(&db_path.join("storage_db").join("v2_rocksdb"));
    let static_files_bytes =
        dir_size_bytes(&db_path.join("block_db").join("static_files"));
    let total_db_bytes = dir_size_bytes(db_path);
    let mib = |b: u64| b as f64 / (1024.0 * 1024.0);
    let mib_per_1k = mib(total_db_bytes) * 1000.0 / total_epochs.max(1) as f64;
    println!(
        "Disk footprint: total={:.2} MiB ({} B) | block_db={:.2} MiB | storage_db={:.2} MiB | v2_rocksdb={:.2} MiB | static_files={:.2} MiB | {:.2} MiB/1k-epochs",
        mib(total_db_bytes),
        total_db_bytes,
        mib(block_db_bytes),
        mib(storage_db_bytes),
        mib(v2_rocksdb_bytes),
        mib(static_files_bytes),
        mib_per_1k,
    );

    if !args.keep_db {
        let _ = fs::remove_dir_all(db_dir);
    }

    ReplayResult {
        wall: wall_elapsed,
        mgas_per_s,
        total_db_bytes,
        commitments,
    }
}
