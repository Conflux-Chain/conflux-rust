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
    machine::{Machine, VmFactory},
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

fn make_machine() -> Arc<Machine> {
    let mut params: CommonParams = Default::default();
    params.transition_heights.align_evm = u64::MAX;
    Arc::new(Machine::new_with_builtin(params, VmFactory::new(1024)))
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
    setup_contract(
        &mut state,
        callee_revert,
        vec![0x60, 0x00, 0x60, 0x00, 0xfd],
    );
    // Empty bytecode contract
    setup_contract(&mut state, callee_empty, vec![]);

    // Root contract exercises SLOAD, SSTORE, MSTORE, BALANCE, EXTCODESIZE,
    // CALL(fallthrough), STATICCALL(revert), CALL(empty), CREATE(empty initcode).
    let root_code = vec![
        // SLOAD(0) -> POP
        0x60, 0x00, 0x54, 0x50, // SSTORE(0, 7)
        0x60, 0x07, 0x60, 0x00, 0x55, // MSTORE(0, 0xaa)
        0x60, 0xaa, 0x60, 0x00, 0x52, // BALANCE(0x2005) -> POP
        0x61, 0x20, 0x05, 0x31, 0x50, // EXTCODESIZE(0x2002) -> POP
        0x61, 0x20, 0x02, 0x3b, 0x50,
        // CALL(gas=50000, addr=0x2002, val=0, 0,0,0,0) -> POP
        0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x61, 0x20,
        0x02, 0x61, 0xc3, 0x50, 0xf1, 0x50,
        // STATICCALL(gas=50000, addr=0x2003, 0,0,0,0) -> POP
        0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x61, 0x20, 0x03, 0x61,
        0xc3, 0x50, 0xfa, 0x50,
        // CALL(gas=50000, addr=0x2004, val=0, 0,0,0,0) -> POP
        0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x61, 0x20,
        0x04, 0x61, 0xc3, 0x50, 0xf1, 0x50,
        // CREATE(val=0, off=0, size=0) -> POP
        0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0xf0, 0x50, // STOP
        0x00,
    ];
    setup_contract(&mut state, root, root_code);
    state.commit_cache(false);

    (state, sender, root)
}

fn run_with_observer(
    make_observer: impl FnOnce(Arc<Machine>, TxExecContext) -> Observer,
) -> (u64, ShareDebugMap) {
    let (mut state, sender, root) = setup_state();
    let env = make_env();
    let spec = make_spec();
    let machine = make_machine();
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
fn access_list_inspector_records_expected_addresses_and_slots() {
    let (gas_used, map) = run_with_observer(|_, _| {
        Observer::access_list_inspector(AccessList::new(), HashSet::new())
    });

    assert!(gas_used > 0);
    let al = map.get::<AccessListKey>().expect("access list");
    assert!(!al.is_empty());

    let addrs: HashSet<Address> = al.iter().map(|item| item.address).collect();
    for expected in [0x2002u64, 0x2003, 0x2004, 0x2005] {
        assert!(
            addrs.contains(&Address::from_low_u64_be(expected)),
            "expected address {:#x} in access list {:?}",
            expected,
            addrs
        );
    }
    let root_item = al
        .iter()
        .find(|item| item.address == Address::from_low_u64_be(0x2001))
        .expect("root contract in access list");
    assert!(
        root_item.storage_keys.contains(&H256::zero()),
        "expected slot 0 in root storage keys {:?}",
        root_item.storage_keys
    );
}

#[test]
fn geth_call_tracer_records_nested_calls_and_create() {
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

    let (gas_used, map) = run_with_observer(|machine, tx_ctx| {
        Observer::geth_tracer(tx_ctx, machine, opts)
    });

    assert!(gas_used > 0);
    let GethTrace::CallTracer(frame) =
        map.get::<GethTraceKey>().expect("call trace")
    else {
        panic!("expected CallTracer frame");
    };
    assert!(!frame.gas_used.is_zero());
    assert_eq!(frame.calls.len(), 4);
    assert_eq!(frame.calls[0].typ, "CALL");
    assert!(frame.calls[0].error.is_none());
    assert_eq!(frame.calls[1].typ, "STATICCALL");
    assert!(frame.calls[1].error.is_some());
    assert_eq!(frame.calls[2].typ, "CALL");
    assert!(frame.calls[2].error.is_none());
    assert_eq!(frame.calls[3].typ, "CREATE");
    assert!(frame.calls[3].error.is_none());
}

#[test]
fn geth_struct_logger_records_clean_steps_without_synthetic_stop() {
    let opts = GethDebugTracingOptions {
        config: GethDefaultTracingOptions {
            enable_memory: Some(true),
            disable_stack: Some(false),
            disable_storage: Some(false),
            ..Default::default()
        },
        ..Default::default()
    };

    let (gas_used, map) = run_with_observer(|machine, tx_ctx| {
        Observer::geth_tracer(tx_ctx, machine, opts)
    });

    assert!(gas_used > 0);
    let GethTrace::Default(trace) =
        map.get::<GethTraceKey>().expect("default trace")
    else {
        panic!("expected default struct logger trace");
    };
    assert!(!trace.failed);
    assert!(!trace.struct_logs.is_empty());
    assert_eq!(trace.struct_logs[0].op, "PUSH1");

    let ops: HashSet<&str> =
        trace.struct_logs.iter().map(|s| s.op.as_ref()).collect();
    for expected in [
        "SLOAD",
        "SSTORE",
        "MSTORE",
        "BALANCE",
        "EXTCODESIZE",
        "CALL",
        "STATICCALL",
        "CREATE",
        "STOP",
    ] {
        assert!(ops.contains(expected), "missing opcode {} in trace", expected);
    }

    // The first nested call (CALL to 0x2002, fallthrough code [0x60, 0x01])
    // runs at depth 2 and must contain only PUSH1 with no synthetic STOP at pc=2.
    let first_call_idx = trace
        .struct_logs
        .iter()
        .position(|s| s.op == "CALL")
        .expect("CALL step present");
    let after_call: Vec<_> = trace.struct_logs[first_call_idx + 1..]
        .iter()
        .take_while(|s| s.depth == 2)
        .collect();
    assert_eq!(after_call.len(), 1);
    assert_eq!(after_call[0].pc, 0);
    assert_eq!(after_call[0].op, "PUSH1");
}
