// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use crate::observer::{access_list::AccessListKey, Observer};
use alloy_rpc_types_trace::geth::{
    CallConfig, GethDebugBuiltInTracerType, GethDebugTracerConfig,
    GethDebugTracerType, GethDebugTracingOptions, GethDefaultTracingOptions,
    GethTrace,
};
use cfx_executor::{
    executive::{
        ChargeCollateral, ExecutionOutcome, ExecutiveContext, TransactOptions,
        TransactSettings,
    },
    machine::{Machine, VmEngine, VmFactory},
    spec::CommonParams,
    state::State,
};
use cfx_statedb::StateDb;
use cfx_types::{Address, AddressSpaceUtil, Space, H256, U256};
use cfx_vm_types::{Env, Spec};
use geth_tracer::{GethTraceKey, TxExecContext};
use primitives::{
    transaction::{Action, Eip155Transaction},
    AccessList,
};
use std::{collections::HashSet, sync::Arc};
use typemap::ShareDebugMap;

const MOCK_TX_HASH: H256 = H256([0x11; 32]);

fn make_machine(engine: VmEngine) -> Arc<Machine> {
    let mut params: CommonParams = Default::default();
    params.transition_heights.align_evm = u64::MAX;
    Arc::new(Machine::new_with_builtin(
        params,
        VmFactory::new_with_engine(1024, engine),
    ))
}

fn make_env() -> Env {
    let mut env = Env::default();
    env.number = 10;
    env.epoch_height = 10;
    env.timestamp = 1_700_000_000;
    env.difficulty = U256::from(0x1234u64);
    env.gas_limit = U256::from(30_000_000u64);
    env.transaction_hash = MOCK_TX_HASH;
    env.chain_id.insert(Space::Native, 1029);
    env.chain_id.insert(Space::Ethereum, 1030);
    env
}

fn make_spec() -> Spec {
    let mut spec = Spec::new_spec_for_test();
    spec.cip645.eip1108 = true;
    spec.cip645.eip1884 = true;
    spec.cip645.eip2028 = true;
    spec.cip645.eip_sstore_and_refund_gas = true;
    spec.cip645.eip2565 = true;
    spec.cip645.eip_cold_warm_access = true;
    spec.cip645.fix_eip684 = true;
    spec.cip645.fix_extcodehash = true;
    spec.cip645.eip3860 = true;
    spec.cip645.fix_eip5656 = true;
    spec.cip645.blockhash_gas = true;
    spec.cip645.opcode_update = true;
    spec.cip119 = true;
    spec.cip1559 = true;
    spec.cancun_opcodes = true;
    spec.cip154 = true;
    spec.cip150 = true;
    spec.cip151 = true;
    spec.cip_c2_fix = true;
    spec.align_evm = true;
    spec.overwrite_gas_plan_by_cip();
    spec
}

fn setup_contract(state: &mut State, addr: Address, code: Vec<u8>) {
    let ws = addr.with_evm_space();
    state
        .new_contract_with_admin(
            &ws,
            &Address::zero(),
            U256::zero(),
            Some(primitives::storage::STORAGE_LAYOUT_REGULAR_V0),
            false,
        )
        .unwrap();
    state
        .init_code(&ws, code, Address::zero(), MOCK_TX_HASH)
        .unwrap();
}

fn setup_state() -> (State, Address, Address) {
    let mut state =
        State::new(StateDb::new_for_unit_test()).expect("init unit test state");
    let sender = Address::from_low_u64_be(0x1001);
    let root = Address::from_low_u64_be(0x2001);
    let callee_fallthrough = Address::from_low_u64_be(0x2002);
    let callee_revert = Address::from_low_u64_be(0x2003);
    let callee_empty = Address::from_low_u64_be(0x2004);
    let balance_target = Address::from_low_u64_be(0x2005);

    state
        .add_balance(&sender.with_evm_space(), &U256::from(10_000_000_000u64))
        .unwrap();
    state
        .add_balance(&balance_target.with_evm_space(), &U256::from(42u64))
        .unwrap();

    // Fallthrough bytecode (no explicit STOP): PUSH1 0x01
    setup_contract(&mut state, callee_fallthrough, vec![0x60, 0x01]);
    // Revert bytecode: PUSH1 0x00, PUSH1 0x00, REVERT
    setup_contract(&mut state, callee_revert, vec![0x60, 0x00, 0x60, 0x00, 0xfd]);
    // Empty bytecode contract
    setup_contract(&mut state, callee_empty, vec![]);

    // Root contract exercises SLOAD, SSTORE, MSTORE, BALANCE, EXTCODESIZE,
    // CALL(fallthrough), STATICCALL(revert), CALL(empty), CREATE(empty initcode).
    let root_code = vec![
        // SLOAD(0) -> POP
        0x60, 0x00, 0x54, 0x50,
        // SSTORE(0, 7)
        0x60, 0x07, 0x60, 0x00, 0x55,
        // MSTORE(0, 0xaa)
        0x60, 0xaa, 0x60, 0x00, 0x52,
        // BALANCE(0x2005) -> POP
        0x61, 0x20, 0x05, 0x31, 0x50,
        // EXTCODESIZE(0x2002) -> POP
        0x61, 0x20, 0x02, 0x3b, 0x50,
        // CALL(gas=50000, addr=0x2002, val=0, 0,0,0,0) -> POP
        0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00,
        0x61, 0x20, 0x02, 0x61, 0xc3, 0x50, 0xf1, 0x50,
        // STATICCALL(gas=50000, addr=0x2003, 0,0,0,0) -> POP
        0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00,
        0x61, 0x20, 0x03, 0x61, 0xc3, 0x50, 0xfa, 0x50,
        // CALL(gas=50000, addr=0x2004, val=0, 0,0,0,0) -> POP
        0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00,
        0x61, 0x20, 0x04, 0x61, 0xc3, 0x50, 0xf1, 0x50,
        // CREATE(val=0, off=0, size=0) -> POP
        0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0xf0, 0x50,
        // STOP
        0x00,
    ];
    setup_contract(&mut state, root, root_code);
    state.commit_cache(false);

    (state, sender, root)
}

fn run_with_observer(
    engine: VmEngine,
    make_observer: impl FnOnce(Arc<Machine>, TxExecContext) -> Observer,
) -> (u64, ShareDebugMap) {
    let (mut state, sender, root) = setup_state();
    let env = make_env();
    let spec = make_spec();
    let machine = make_machine(engine);
    let tx_gas = 500_000u64;
    let tx = Eip155Transaction {
        nonce: U256::zero(),
        gas_price: U256::from(1u64),
        gas: U256::from(tx_gas),
        action: Action::Call(root),
        value: U256::zero(),
        chain_id: Some(1030),
        data: vec![],
    }
    .fake_sign_rpc(sender.with_evm_space());

    let tx_ctx = TxExecContext {
        tx_gas_limit: tx_gas,
        block_number: env.number,
        block_height: env.epoch_height,
    };
    let observer = make_observer(machine.clone(), tx_ctx);
    let options = TransactOptions {
        observer,
        settings: TransactSettings {
            charge_collateral: ChargeCollateral::Normal,
            charge_gas: true,
            check_epoch_bound: false,
            check_base_price: false,
            forbid_eoa_with_code: true,
        },
    };
    let outcome = ExecutiveContext::new(&mut state, &env, &machine, &spec)
        .transact(&tx, options)
        .expect("no db error");
    match outcome {
        ExecutionOutcome::Finished(executed) => {
            (executed.gas_used.as_u64(), executed.ext_result)
        }
        other => panic!("expected finished outcome, got {:?}", other),
    }
}

#[test]
fn access_list_inspector_matches_legacy_and_revm() {
    let (gas_legacy, map_legacy) = run_with_observer(VmEngine::Legacy, |_, _| {
        Observer::access_list_inspector(AccessList::new(), HashSet::new())
    });
    let (gas_revm, map_revm) = run_with_observer(VmEngine::Revm, |_, _| {
        Observer::access_list_inspector(AccessList::new(), HashSet::new())
    });

    assert_eq!(gas_legacy, gas_revm);
    let al_legacy = map_legacy
        .get::<AccessListKey>()
        .expect("legacy access list");
    let al_revm = map_revm.get::<AccessListKey>().expect("revm access list");
    assert!(!al_legacy.is_empty());
    assert_eq!(al_legacy, al_revm);
}

#[test]
fn geth_call_tracer_matches_legacy_and_revm() {
    let opts = GethDebugTracingOptions {
        tracer: Some(GethDebugTracerType::BuiltInTracer(
            GethDebugBuiltInTracerType::CallTracer,
        )),
        tracer_config: GethDebugTracerConfig::from(CallConfig {
            only_top_call: Some(false),
            with_log: Some(true),
        }),
        ..Default::default()
    };

    let (gas_legacy, map_legacy) =
        run_with_observer(VmEngine::Legacy, |machine, tx_ctx| {
            Observer::geth_tracer(tx_ctx, machine, opts.clone())
        });
    let (gas_revm, map_revm) =
        run_with_observer(VmEngine::Revm, |machine, tx_ctx| {
            Observer::geth_tracer(tx_ctx, machine, opts.clone())
        });

    assert_eq!(gas_legacy, gas_revm);
    let trace_legacy = map_legacy.get::<GethTraceKey>().expect("legacy trace");
    let trace_revm = map_revm.get::<GethTraceKey>().expect("revm trace");
    assert_eq!(trace_legacy, trace_revm);
}

#[test]
fn geth_struct_logger_matches_legacy_and_revm() {
    let opts = GethDebugTracingOptions {
        config: GethDefaultTracingOptions {
            enable_memory: Some(true),
            disable_stack: Some(false),
            disable_storage: Some(false),
            ..Default::default()
        },
        ..Default::default()
    };

    let (gas_legacy, map_legacy) =
        run_with_observer(VmEngine::Legacy, |machine, tx_ctx| {
            Observer::geth_tracer(tx_ctx, machine, opts.clone())
        });
    let (gas_revm, map_revm) =
        run_with_observer(VmEngine::Revm, |machine, tx_ctx| {
            Observer::geth_tracer(tx_ctx, machine, opts.clone())
        });

    assert_eq!(gas_legacy, gas_revm);
    let GethTrace::Default(legacy) =
        map_legacy.get::<GethTraceKey>().expect("legacy trace")
    else {
        panic!("expected default struct logger trace");
    };
    let GethTrace::Default(revm) =
        map_revm.get::<GethTraceKey>().expect("revm trace")
    else {
        panic!("expected default struct logger trace");
    };
    assert_eq!(legacy.gas, revm.gas);
    assert_eq!(legacy.failed, revm.failed);
    assert_eq!(legacy.return_value, revm.return_value);
    assert_eq!(legacy.struct_logs.len(), revm.struct_logs.len());
    for (idx, (l, r)) in legacy
        .struct_logs
        .iter()
        .zip(revm.struct_logs.iter())
        .enumerate()
    {
        assert_eq!(l.pc, r.pc, "step {} pc mismatch", idx);
        assert_eq!(l.op, r.op, "step {} op mismatch", idx);
        assert_eq!(l.depth, r.depth, "step {} depth mismatch", idx);
        assert_eq!(l.gas, r.gas, "step {} gas mismatch", idx);
        assert_eq!(l.gas_cost, r.gas_cost, "step {} gas_cost mismatch", idx);
        assert_eq!(l.stack, r.stack, "step {} stack mismatch", idx);
        assert_eq!(l.memory, r.memory, "step {} memory mismatch", idx);
        assert_eq!(l.error, r.error, "step {} error mismatch", idx);
    }
}
