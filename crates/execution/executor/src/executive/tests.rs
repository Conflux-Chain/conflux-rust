// Copyright 2019 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use super::*;
use crate::{
    machine::{Machine, VmFactory},
    state::{get_state_by_epoch_id, get_state_for_genesis_write},
    substate::Substate,
    tests::MOCK_TX_HASH,
};
use cfx_internal_common::debug::ComputeEpochDebugRecord;
use cfx_parameters::{
    internal_contract_addresses::STORAGE_INTEREST_STAKING_CONTRACT_ADDRESS,
    staking::*,
};
use cfx_rpc_eth_types::BlockOverrides;
use cfx_types::{
    address_util::AddressUtil, cal_contract_address_with_space, Address,
    AddressSpaceUtil, BigEndianHash, CreateContractAddressType, Space, U256,
    U512,
};
use cfx_vm_interpreter::{FinalizationResult, GasPriceTier};
use cfx_vm_types::{
    self as vm, ActionParams, ActionValue, CallType, CreateType, Env,
};
use cfxkey::{Generator, Random};
use primitives::{
    storage::STORAGE_LAYOUT_REGULAR_V0,
    transaction::{native_transaction::NativeTransaction, Action},
    EpochId, Transaction,
};
use rustc_hex::FromHex;

#[test]
fn block_override_base_fee_updates_burnt_price() {
    let prop = U256::from(cfx_parameters::consensus::ONE_CFX_IN_DRIP);
    for base in [U256::zero(), U256::MAX] {
        let mut env = Env::default();
        ExecutiveContext::apply_env_overrides(
            &mut env,
            Box::new(BlockOverrides {
                base_fee: Some(base),
                ..Default::default()
            }),
            prop,
        );
        let expected = if base.is_zero() {
            U256::zero()
        } else {
            U256::try_from(
                U512::from(base)
                    - (U512::from(base) * U512::from(prop))
                        / (U512::from(
                            cfx_parameters::consensus::ONE_CFX_IN_DRIP,
                        ) + U512::from(prop)),
            )
            .unwrap()
        };
        assert_eq!(env.base_gas_price[Space::Native], base);
        assert_eq!(env.base_gas_price[Space::Ethereum], base);
        assert_eq!(env.burnt_gas_price[Space::Native], expected);
        assert_eq!(env.burnt_gas_price[Space::Ethereum], expected);
    }
}
use std::{
    cmp::{self, min},
    str::FromStr,
    sync::Arc,
};

#[cfg(test)]
fn make_byzantium_machine(max_depth: usize) -> Machine {
    use crate::spec::CommonParams;

    let mut params: CommonParams = Default::default();
    params.transition_heights.align_evm = u64::MAX;

    let mut machine = crate::machine::Machine::new_with_builtin(
        params,
        VmFactory::new(1024 * 32),
    );
    machine.set_max_depth(max_depth);
    machine
}

#[test]
fn test_contract_address() {
    let address =
        Address::from_str("0f572e5295c57f15886f9b263e2f6d2d6c7b5ec6").unwrap();
    let expected_address =
        Address::from_str("87ed868bd4e05f0be585961a5293a68cfb6ce60e").unwrap();
    assert_eq!(
        expected_address,
        cal_contract_address_with_space(
            CreateContractAddressType::FromSenderNonceAndCodeHash,
            &address.with_native_space(),
            &U256::from(88),
            &[],
        )
        .0
        .address
    );
}

#[test]
fn test_sender_balance() {
    let sender =
        Address::from_str("1f572e5295c57f15886f9b263e2f6d2d6c7b5ec6").unwrap();
    let sender_with_space = sender.with_native_space();
    let address = cal_contract_address_with_space(
        CreateContractAddressType::FromSenderNonceAndCodeHash,
        &sender_with_space,
        &U256::zero(),
        &[],
    )
    .0;
    let mut params = ActionParams::default();
    params.address = address.address;
    params.code_address = address.address;
    params.sender = sender;
    params.original_sender = sender;
    params.storage_owner = sender;
    params.gas = U256::from(100_000);
    params.code = Some(Arc::new("3331600055".from_hex().unwrap()));
    params.value = ActionValue::Transfer(U256::from(0x7));
    params.create_type = CreateType::CREATE;
    let storage_limit_in_drip = U256::MAX;
    let mut state = get_state_for_genesis_write();
    state
        .add_balance(&sender_with_space, &COLLATERAL_DRIPS_PER_STORAGE_KEY)
        .unwrap();
    state
        .add_balance(&sender_with_space, &U256::from(0x100u64))
        .unwrap();
    assert_eq!(
        state.balance(&sender_with_space).unwrap(),
        *COLLATERAL_DRIPS_PER_STORAGE_KEY + U256::from(0x100)
    );
    let env = Env::default();
    let machine = make_byzantium_machine(0);
    let spec = machine.spec_for_test(env.number);
    let mut substate = Substate::new();

    let FinalizationResult { gas_left, .. } = {
        state.checkpoint();
        let mut ex = ExecutiveContext::new(&mut state, &env, &machine, &spec);
        let mut tracer = ();
        let res = ex
            .call_for_test(params.clone(), &mut substate, &mut tracer)
            .expect("no db error")
            .expect("no vm error");
        state
            .settle_collateral_and_check(
                &params.storage_owner,
                &storage_limit_in_drip,
                &mut substate,
                &mut tracer,
                &spec,
                false,
            )
            .unwrap()
            .unwrap();
        state.discard_checkpoint();
        res
    };

    assert_eq!(gas_left, U256::from(94_895));
    assert_eq!(
        state.storage_at(&address, &vec![0; 32]).unwrap(),
        *COLLATERAL_DRIPS_PER_STORAGE_KEY + U256::from(0xf9)
    );
    assert_eq!(state.balance(&sender_with_space).unwrap(), U256::from(0xf9));
    assert_eq!(
        state.collateral_for_storage(&sender).unwrap(),
        *COLLATERAL_DRIPS_PER_STORAGE_KEY
    );
    assert_eq!(
        state.total_storage_tokens(),
        *COLLATERAL_DRIPS_PER_STORAGE_KEY
    );
    assert_eq!(state.balance(&address).unwrap(), U256::from(0x7));
    // We create a contract successfully, the substate contracts_created length
    // should be 1?
    assert_eq!(substate.contracts_created().len(), 1);
}

#[test]
fn test_create_contract_out_of_depth() {
    // code:
    //
    // 7c 601080600c6000396000f3006000355415600957005b60203560003555 - push
    // 29 bytes? 60 00 - push 0
    // 52
    // 60 1d - push 29
    // 60 03 - push 3
    // 60 17 - push 17
    // f0 - create
    // 60 00 - push 0
    // 55 sstore
    //
    // other code:
    //
    // 60 10 - push 16
    // 80 - duplicate first stack item
    // 60 0c - push 12
    // 60 00 - push 0
    // 39 - copy current code to memory
    // 60 00 - push 0
    // f3 - return

    let code = "7c601080600c6000396000f3006000355415600957005b60203560003555600052601d60036017f0600055".from_hex().unwrap();

    let sender =
        Address::from_str("1d1722f3947def4cf144679da39c4c32bdc35681").unwrap();
    let sender_with_space = sender.with_native_space();
    let address = cal_contract_address_with_space(
        CreateContractAddressType::FromSenderNonceAndCodeHash,
        &sender_with_space,
        &U256::zero(),
        &[],
    )
    .0;

    let mut params = ActionParams::default();
    params.address = address.address;
    params.sender = sender;
    params.original_sender = sender;
    params.storage_owner = sender;
    params.gas = U256::from(100_000);
    params.code = Some(Arc::new(code));
    params.value = ActionValue::Transfer(U256::from(100));
    params.create_type = CreateType::CREATE;

    let env = Env::default();
    let machine = make_byzantium_machine(0);
    let spec = machine.spec_for_test(env.number);

    let mut state = get_state_for_genesis_write();
    state
        .add_balance(&sender_with_space, &U256::from(100))
        .unwrap();
    let mut substate = Substate::new();

    let FinalizationResult { gas_left, .. } = {
        let mut ex = ExecutiveContext::new(&mut state, &env, &machine, &spec);
        let mut tracer = ();
        ex.call_for_test(params, &mut substate, &mut tracer)
            .expect("no db error")
            .expect("no vm error")
    };

    assert_eq!(gas_left, U256::from(65_768));
    // We create a contract successfully, the substate contracts_created length
    // should be 1?
    assert_eq!(substate.contracts_created().len(), 1);
}

#[test]
fn test_suicide_when_creation() {
    // code:
    //
    // 33 - get caller address
    // ff - self-deconstruct

    let code = "33ff".from_hex().unwrap();

    let sender_addr =
        Address::from_str("1d1722f3947def4cf144679da39c4c32bdc35681").unwrap();
    let sender_with_space = sender_addr.with_native_space();
    let contract_addr = cal_contract_address_with_space(
        CreateContractAddressType::FromSenderNonceAndCodeHash,
        &sender_with_space,
        &U256::zero(),
        &[],
    )
    .0;

    let mut params = ActionParams::default();
    params.address = contract_addr.address;
    params.sender = sender_addr;
    params.original_sender = sender_addr;
    params.storage_owner = sender_addr;
    params.gas = U256::from(100_000);
    params.code = Some(Arc::new(code));
    params.value = ActionValue::Transfer(U256::from(0));
    params.create_type = CreateType::CREATE;

    let env = Env::default();
    let machine = make_byzantium_machine(0);
    let spec = machine.spec_for_test(env.number);

    let mut state = get_state_for_genesis_write();
    state
        .add_balance(&sender_with_space, &U256::from(100_000))
        .unwrap();
    let mut substate = Substate::new();

    let mut ex = ExecutiveContext::new(&mut state, &env, &machine, &spec);
    let mut tracer = ();
    let FinalizationResult {
        gas_left,
        apply_state,
        return_data: _,
        ..
    } = ex
        .call_for_test(params, &mut substate, &mut tracer)
        .expect("no db error")
        .expect("no vm error");

    assert_eq!(gas_left, U256::from(94_998));
    assert_eq!(apply_state, true);

    assert!(substate.storage_collateralized.get(&sender_addr).is_none(),
            "Since the contract has not been created, the sender occupied no storage now. ");
    assert!(substate.storage_released.get(&sender_addr).is_none(),
            "Since the contract has not been created, no storage is released when contract suicides. ");
    assert!(substate.suicides.contains(&contract_addr));
}

#[test]
// Tracing is not suported in JIT
fn test_call_to_create() {
    // code:
    //
    // 7c 601080600c6000396000f3006000355415600957005b60203560003555 - push
    // 29 bytes? 60 00 - push 0
    // 52
    // 60 1d - push 29
    // 60 03 - push 3
    // 60 17 - push 23
    // f0 - create
    // 60 00 - push 0
    // 55 sstore
    //
    // other code:
    //
    // 60 10 - push 16
    // 80 - duplicate first stack item
    // 60 0c - push 12
    // 60 00 - push 0
    // 39 - copy current code to memory
    // 60 00 - push 0
    // f3 - return

    let code: Vec<u8> = "7c601080600c6000396000f3006000355415600957005b60203560003555600052601d60036017f0600055".from_hex().unwrap();
    let code_len = code.len();

    let sender =
        Address::from_str("1d1722f3947def4cf144679da39c4c32bdc35681").unwrap();
    let sender_with_space = sender.with_native_space();
    let address = cal_contract_address_with_space(
        CreateContractAddressType::FromSenderNonceAndCodeHash,
        &sender_with_space,
        &U256::zero(),
        &[],
    )
    .0;
    // TODO: add tests for 'callcreate'
    let mut params = ActionParams::default();
    params.address = address.address;
    params.code_address = address.address;
    params.sender = sender;
    params.original_sender = sender;
    params.storage_owner = sender;
    params.gas = U256::from(100_000);
    params.code = Some(Arc::new(code));
    params.value = ActionValue::Transfer(U256::from(100));
    params.call_type = CallType::Call;
    let storage_limit_in_drip = *DRIPS_PER_STORAGE_COLLATERAL_UNIT
        * code_collateral_units(code_len)
        + *COLLATERAL_DRIPS_PER_STORAGE_KEY;

    let mut env = Env::default();
    env.transaction_hash = crate::tests::MOCK_TX_HASH;
    let machine = make_byzantium_machine(5);
    let spec = machine.spec_for_test(env.number);

    let mut state = get_state_for_genesis_write();
    state
        .new_contract_with_code(&address, U256::zero())
        .expect(&concat!(file!(), ":", line!(), ":", column!()));
    state
        .add_balance(
            &sender_with_space,
            &(U256::from(100) + storage_limit_in_drip),
        )
        .unwrap();
    assert_eq!(
        state.collateral_for_storage(&sender).unwrap(),
        U256::from(0)
    );
    assert_eq!(state.total_storage_tokens(), U256::from(0));
    let mut substate = Substate::new();

    let FinalizationResult { gas_left, .. } = {
        state.checkpoint();
        let mut ex = ExecutiveContext::new(&mut state, &env, &machine, &spec);
        let mut tracer = ();
        let res = ex
            .call_for_test(params.clone(), &mut substate, &mut tracer)
            .expect("no db error")
            .expect("no vm error");
        state
            .settle_collateral_and_check(
                &params.storage_owner,
                &storage_limit_in_drip,
                &mut substate,
                &mut tracer,
                &spec,
                false,
            )
            .unwrap()
            .unwrap();
        state.discard_checkpoint();
        res
    };
    assert_eq!(state.balance(&sender_with_space).unwrap(), U256::from(0));
    assert_eq!(
        state.collateral_for_storage(&sender).unwrap(),
        storage_limit_in_drip
    );
    assert_eq!(state.total_storage_tokens(), storage_limit_in_drip);

    assert_eq!(gas_left, U256::from(59_744));
}

#[test]
fn test_revert() {
    let contract_address =
        Address::from_str("8d1722f3947def4cf144679da39c4c32bdc35681").unwrap();
    let contract_address_with_space = contract_address.with_native_space();
    let sender =
        Address::from_str("1f572e5295c57f15886f9b263e2f6d2d6c7b5ec6").unwrap();
    let sender_with_space = sender.with_native_space();

    let code: Vec<u8> = "6c726576657274656420646174616000557f726576657274206d657373616765000000000000000000000000000000000000600052600e6000fd".from_hex().unwrap();
    let returns: Vec<u8> = "726576657274206d657373616765".from_hex().unwrap();

    let env = Env::default();
    let machine = make_byzantium_machine(0);
    let spec = machine.spec_for_test(env.number);
    let mut substate = Substate::new();

    let mut state = get_state_for_genesis_write();
    state
        .add_balance(
            &sender_with_space,
            &U256::from_str("152d02c7e14af68000000").unwrap(),
        )
        .unwrap();
    state
        .new_contract_with_code(&contract_address_with_space, U256::zero())
        .expect(&concat!(file!(), ":", line!(), ":", column!()));
    state
        .commit_for_test(BigEndianHash::from_uint(&U256::from(1)))
        .unwrap();

    let mut params = ActionParams::default();
    params.address = contract_address;
    params.sender = sender;
    params.original_sender = sender;
    params.storage_owner = contract_address;
    params.gas = U256::from(20025);
    params.code = Some(Arc::new(code));
    params.value = ActionValue::Transfer(U256::zero());
    let mut output = [0u8; 14];
    let FinalizationResult {
        gas_left: result,
        return_data,
        ..
    } = {
        let mut ex = ExecutiveContext::new(&mut state, &env, &machine, &spec);
        let mut tracer = ();
        ex.call_for_test(params, &mut substate, &mut tracer)
            .expect("no db error")
            .expect("no vm error")
    };
    (&mut output)
        .copy_from_slice(&return_data[..(cmp::min(14, return_data.len()))]);

    assert_eq!(result, U256::from(15_001));
    assert_eq!(output[..], returns[..]);
    assert_eq!(
        state
            .storage_at(&contract_address_with_space, &vec![0; 32])
            .unwrap(),
        U256::zero()
    );
}

#[test]
fn test_keccak() {
    let code = "6064640fffffffff20600055".from_hex().unwrap();

    let sender =
        Address::from_str("1f572e5295c57f15886f9b263e2f6d2d6c7b5ec6").unwrap();
    let sender_with_space = sender.with_native_space();
    let address = cal_contract_address_with_space(
        CreateContractAddressType::FromSenderNonceAndCodeHash,
        &sender_with_space,
        &U256::zero(),
        &[],
    )
    .0;
    // TODO: add tests for 'callcreate'
    //let next_address = contract_address(&address, &U256::zero());
    let mut params = ActionParams::default();
    params.address = address.address;
    params.sender = sender;
    params.original_sender = sender;
    params.storage_owner = address.address;
    params.gas = U256::from(0x0186a0);
    params.code = Some(Arc::new(code));
    params.value =
        ActionValue::Transfer(U256::from_str("0de0b6b3a7640000").unwrap());

    let env = Env::default();
    let machine = make_byzantium_machine(0);
    let spec = machine.spec_for_test(env.number);

    let mut state = get_state_for_genesis_write();
    state
        .add_balance(
            &sender_with_space,
            &U256::from_str("152d02c7e14af6800000").unwrap(),
        )
        .unwrap();
    let mut substate = Substate::new();

    let mut tracer = ();
    let result = {
        let mut ex = ExecutiveContext::new(&mut state, &env, &machine, &spec);
        ex.call_for_test(params, &mut substate, &mut tracer)
            .expect("no db error")
    };

    match result {
        Err(_) => {}
        _ => panic!("Expected OutOfGas"),
    }
}

#[test]
fn test_not_enough_cash() {
    let keypair = Random.generate().unwrap();
    let t = Transaction::from(NativeTransaction {
        action: Action::Create,
        value: U256::from(18),
        data: "3331600055".from_hex().unwrap(),
        gas: U256::from(100_000),
        gas_price: U256::one(),
        storage_limit: 0,
        epoch_height: 0,
        chain_id: 1,
        nonce: U256::zero(),
    })
    .sign(keypair.secret());
    let sender = t.sender();

    let mut env = Env::default();
    env.gas_limit = U256::from(100_000);
    let machine = make_byzantium_machine(0);
    let spec = machine.spec_for_test(env.number);

    let mut state = get_state_for_genesis_write();

    state.add_balance(&sender, &U256::from(100_017)).unwrap();
    state.commit_cache(false);
    let correct_cost = min(t.gas_price() * t.gas(), 100_017.into());

    let res = {
        let ex = ExecutiveContext::new(&mut state, &env, &machine, &spec);
        let options = TransactOptions::default();
        ex.transact(&t, options).unwrap()
    };

    match res {
        ExecutionOutcome::ExecutionErrorBumpNonce(
            ExecutionError::NotEnoughCash {
                required,
                got,
                actual_gas_cost,
                max_storage_limit_cost,
            },
            _executed,
        ) if required == U512::from(100_018)
            && got == U512::from(100_017)
            && correct_cost == actual_gas_cost
            && max_storage_limit_cost.is_zero() =>
        {
            ()
        }
        _ => assert!(false, "Expected not enough cash error. {:?}", res),
    }
}

#[test]
fn test_virtual_call_gas_settlement() {
    use primitives::transaction::Eip155Transaction;

    let sender = Address::from_low_u64_be(0x10000).with_evm_space();
    let contract = Address::from_low_u64_be(0x20000).with_evm_space();
    let env = Env::default();
    let machine = make_byzantium_machine(0);
    let spec = machine.spec_for_test(env.number);

    for revert in [false, true] {
        for (charge_gas, gas_price, balance) in [
            (false, U256::from(7), U256::MAX),
            (false, U256::MAX, U256::from(1_000_000)),
            (true, U256::from(7), U256::MAX),
        ] {
            let mut state = get_state_for_genesis_write();
            state.add_balance(&sender, &balance).unwrap();
            state.add_total_evm_tokens(U256::from(1_000_000));
            let total_espace_tokens = state.total_espace_tokens();
            state.new_contract(&contract, U256::zero()).unwrap();
            // Return (or revert with) GASPRICE to ensure that disabling gas
            // charges does not change the value observed by the contract.
            let code = if revert {
                "3a60005260206000fd"
            } else {
                "3a60005260206000f3"
            };
            state
                .init_code(
                    &contract,
                    code.from_hex().unwrap(),
                    sender.address,
                    env.transaction_hash,
                )
                .unwrap();
            state.commit_cache(false);

            let tx = Eip155Transaction {
                nonce: U256::zero(),
                gas_price,
                gas: U256::from(100_000),
                action: Action::Call(contract.address),
                value: U256::zero(),
                chain_id: Some(1),
                data: vec![],
            }
            .fake_sign_rpc(sender);
            let mut options = TransactOptions::default();
            options.settings.charge_gas = charge_gas;
            let outcome =
                ExecutiveContext::new(&mut state, &env, &machine, &spec)
                    .transact(&tx, options)
                    .unwrap();
            let executed = match outcome {
                ExecutionOutcome::Finished(executed) if !revert => executed,
                ExecutionOutcome::ExecutionErrorBumpNonce(
                    ExecutionError::VmError(vm::Error::Reverted),
                    executed,
                ) if revert => executed,
                other => panic!("unexpected execution outcome: {other:?}"),
            };

            assert_eq!(executed.output, gas_price.to_big_endian().to_vec());
            assert!(executed.gas_used > U256::zero());
            assert_eq!(executed.gas_charged, U256::from(75_000));
            assert_eq!(
                executed.fee,
                U256::from(75_000).saturating_mul(gas_price)
            );
            let paid = if charge_gas {
                executed.fee
            } else {
                U256::zero()
            };
            assert_eq!(state.balance(&sender).unwrap(), balance - paid);
            assert_eq!(state.total_espace_tokens(), total_espace_tokens - paid);
        }
    }
}

#[test]
fn test_deposit_withdraw_lock() {
    let mut sender = Address::zero();
    sender.set_user_account_type_bits();
    let sender_with_space = sender.with_native_space();
    let mut state = get_state_for_genesis_write();
    let env = Env::default();
    let machine = make_byzantium_machine(0);
    let spec = machine.spec_for_test(env.number);
    let mut substate = Substate::new();
    state
        .add_balance(
            &sender_with_space,
            &U256::from(2_000_000_000_000_000_000u64),
        )
        .unwrap();
    state.add_total_issued(U256::from(2_000_000_000_000_000_000u64));
    assert_eq!(
        state.balance(&sender_with_space).unwrap(),
        U256::from(2_000_000_000_000_000_000u64)
    );
    assert_eq!(state.staking_balance(&sender).unwrap(), U256::zero());
    assert_eq!(state.total_staking_tokens(), U256::zero());
    assert_eq!(
        state.total_issued_tokens(),
        U256::from(2_000_000_000_000_000_000u64)
    );

    let mut params = ActionParams::default();
    params.code_address = STORAGE_INTEREST_STAKING_CONTRACT_ADDRESS.clone();
    params.address = params.code_address;
    params.sender = sender;
    params.original_sender = sender;
    params.storage_owner = params.code_address;
    params.gas = U256::from(1000000);
    params.data = Some("b6b55f250000000000000000000000000000000000000000000000000de0b6b3a7640000".from_hex().unwrap());
    params.call_type = CallType::CallCode;

    // wrong call type
    let mut tracer = ();
    let result = ExecutiveContext::new(&mut state, &env, &machine, &spec)
        .call_for_test(params.clone(), &mut substate, &mut tracer)
        .expect("no db error");
    assert!(result.is_err());
    assert_eq!(
        result.unwrap_err(),
        vm::Error::InternalContract("Incorrect call type.".into())
    );
    assert_eq!(
        state.balance(&sender_with_space).unwrap(),
        U256::from(2_000_000_000_000_000_000u64)
    );
    assert_eq!(state.staking_balance(&sender).unwrap(), U256::zero());
    assert_eq!(
        state.total_issued_tokens(),
        U256::from(2_000_000_000_000_000_000u64)
    );
    assert_eq!(state.total_staking_tokens(), U256::zero());

    // getVotePower with a near-u64::MAX block number used to panic when
    // adding the quarter/year offsets.
    params.call_type = CallType::Call;
    let mut get_vote_power_data = vec![0xc9, 0x0a, 0xba, 0xc8];
    get_vote_power_data.extend_from_slice(&[0u8; 12]);
    get_vote_power_data.extend_from_slice(sender.as_bytes());
    get_vote_power_data.extend_from_slice(&U256::MAX.to_big_endian());
    params.data = Some(get_vote_power_data);
    let mut tracer = ();
    let result = ExecutiveContext::new(&mut state, &env, &machine, &spec)
        .call_for_test(params.clone(), &mut substate, &mut tracer)
        .expect("no db error");
    assert!(result.is_err());
    assert_eq!(
        result.unwrap_err(),
        vm::Error::InternalContract("block number overflow".into())
    );

    // deposit 10^18 - 1, not enough
    params.call_type = CallType::Call;
    params.data = Some("b6b55f250000000000000000000000000000000000000000000000000de0b6b3a763ffff".from_hex().unwrap());

    let result = ExecutiveContext::new(&mut state, &env, &machine, &spec)
        .call_for_test(params.clone(), &mut substate, &mut tracer)
        .expect("no db error");
    assert!(result.is_err());
    assert_eq!(
        result.unwrap_err(),
        vm::Error::InternalContract("invalid deposit amount".into())
    );

    // deposit 10^18, it should work fine
    params.data = Some("b6b55f250000000000000000000000000000000000000000000000000de0b6b3a7640000".from_hex().unwrap());
    let mut tracer = ();
    let result = ExecutiveContext::new(&mut state, &env, &machine, &spec)
        .call_for_test(params.clone(), &mut substate, &mut tracer);
    assert!(result.is_ok());
    assert_eq!(
        state.balance(&sender_with_space).unwrap(),
        U256::from(1_000_000_000_000_000_000u64)
    );
    assert_eq!(
        state.staking_balance(&sender).unwrap(),
        U256::from(1_000_000_000_000_000_000u64)
    );
    assert_eq!(
        state.total_issued_tokens(),
        U256::from(2_000_000_000_000_000_000u64)
    );
    assert_eq!(
        state.total_staking_tokens(),
        U256::from(1_000_000_000_000_000_000u64)
    );

    // empty data
    params.data = None;
    let mut tracer = ();
    let result = ExecutiveContext::new(&mut state, &env, &machine, &spec)
        .call_for_test(params.clone(), &mut substate, &mut tracer)
        .expect("no db error");
    assert!(result.is_err());
    assert_eq!(
        result.unwrap_err(),
        vm::Error::InternalContract("ABI decode error: None call data".into())
    );
    assert_eq!(
        state.balance(&sender_with_space).unwrap(),
        U256::from(1_000_000_000_000_000_000u64)
    );
    assert_eq!(
        state.staking_balance(&sender).unwrap(),
        U256::from(1_000_000_000_000_000_000u64)
    );
    assert_eq!(
        state.total_issued_tokens(),
        U256::from(2_000_000_000_000_000_000u64)
    );
    assert_eq!(
        state.total_staking_tokens(),
        U256::from(1_000_000_000_000_000_000u64)
    );

    // less data
    params.data = Some("b6b55f25000000000000000000000000000000000000000000000000000000174876e8".from_hex().unwrap());
    let mut tracer = ();
    let result = ExecutiveContext::new(&mut state, &env, &machine, &spec)
        .call_for_test(params.clone(), &mut substate, &mut tracer)
        .expect("no db error");
    assert!(result.is_err());
    assert_eq!(
        result.unwrap_err(),
        vm::Error::InternalContract(
            "ABI decode error: Incomplete static input parameter".into()
        )
    );
    assert_eq!(
        state.balance(&sender_with_space).unwrap(),
        U256::from(1_000_000_000_000_000_000u64)
    );
    assert_eq!(
        state.staking_balance(&sender).unwrap(),
        U256::from(1_000_000_000_000_000_000u64)
    );
    assert_eq!(
        state.total_issued_tokens(),
        U256::from(2_000_000_000_000_000_000u64)
    );
    assert_eq!(
        state.total_staking_tokens(),
        U256::from(1_000_000_000_000_000_000u64)
    );

    // withdraw
    params.data = Some("2e1a7d4d0000000000000000000000000000000000000000000000000000000ba43b7400".from_hex().unwrap());
    let mut tracer = ();
    let result = ExecutiveContext::new(&mut state, &env, &machine, &spec)
        .call_for_test(params.clone(), &mut substate, &mut tracer);
    assert!(result.is_ok());
    assert_eq!(
        state.balance(&sender_with_space).unwrap(),
        U256::from(1_000_000_050_000_000_000u64)
    );
    assert_eq!(
        state.staking_balance(&sender).unwrap(),
        U256::from(999_999_950_000_000_000u64)
    );
    assert_eq!(
        state.total_issued_tokens(),
        U256::from(2_000_000_000_000_000_000u64)
    );
    assert_eq!(
        state.total_staking_tokens(),
        U256::from(999_999_950_000_000_000u64)
    );
    // withdraw more than staking balance
    params.data = Some("2e1a7d4d0000000000000000000000000000000000000000000000000de0b6a803288c01".from_hex().unwrap());

    let result = ExecutiveContext::new(&mut state, &env, &machine, &spec)
        .call_for_test(params.clone(), &mut substate, &mut tracer)
        .expect("no db error");
    assert!(result.is_err());
    assert_eq!(
        result.unwrap_err(),
        vm::Error::InternalContract(
            "not enough withdrawable staking balance to withdraw".into()
        )
    );
    assert_eq!(
        state.balance(&sender_with_space).unwrap(),
        U256::from(1_000_000_050_000_000_000u64)
    );
    assert_eq!(
        state.staking_balance(&sender).unwrap(),
        U256::from(999_999_950_000_000_000u64)
    );
    assert_eq!(
        state.total_issued_tokens(),
        U256::from(2_000_000_000_000_000_000u64)
    );
    assert_eq!(
        state.total_staking_tokens(),
        U256::from(999_999_950_000_000_000u64)
    );

    // lock until block_number = 0
    params.data = Some("44a51d6d00000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000000".from_hex().unwrap());
    let mut tracer = ();
    let result = ExecutiveContext::new(&mut state, &env, &machine, &spec)
        .call_for_test(params.clone(), &mut substate, &mut tracer)
        .expect("no db error");
    assert!(result.is_err());
    assert_eq!(
        result.unwrap_err(),
        vm::Error::InternalContract("invalid unlock_block_number".into())
    );
    assert_eq!(
        state.balance(&sender_with_space).unwrap(),
        U256::from(1_000_000_050_000_000_000u64)
    );
    assert_eq!(
        state.staking_balance(&sender).unwrap(),
        U256::from(999_999_950_000_000_000u64)
    );
    assert_eq!(
        state.total_staking_tokens(),
        U256::from(999_999_950_000_000_000u64)
    );
    assert_eq!(
        state.total_issued_tokens(),
        U256::from(2_000_000_000_000_000_000u64)
    );
    assert_eq!(
        state
            .withdrawable_staking_balance(&sender, env.number)
            .unwrap(),
        U256::from(999_999_950_000_000_000u64)
    );
    // lock 1 until 106751991167301 blocks, should succeed
    params.data = Some("44a51d6d00000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000611722833944".from_hex().unwrap());
    let mut tracer = ();
    let result = ExecutiveContext::new(&mut state, &env, &machine, &spec)
        .call_for_test(params.clone(), &mut substate, &mut tracer);
    assert!(result.is_ok());
    assert_eq!(
        state.balance(&sender_with_space).unwrap(),
        U256::from(1_000_000_050_000_000_000u64)
    );
    assert_eq!(
        state.staking_balance(&sender).unwrap(),
        U256::from(999_999_950_000_000_000u64)
    );
    assert_eq!(
        state.total_issued_tokens(),
        U256::from(2_000_000_000_000_000_000u64)
    );
    assert_eq!(
        state.total_staking_tokens(),
        U256::from(999_999_950_000_000_000u64)
    );
    assert_eq!(
        state
            .withdrawable_staking_balance(&sender, env.number)
            .unwrap(),
        U256::from(999_999_949_999_999_999u64)
    );
    // lock 2 until block_number=2
    params.data = Some("44a51d6d00000000000000000000000000000000000000000000000000000000000000020000000000000000000000000000000000000000000000000000000000000002".from_hex().unwrap());
    let mut tracer = ();
    let result = ExecutiveContext::new(&mut state, &env, &machine, &spec)
        .call_for_test(params.clone(), &mut substate, &mut tracer);
    assert!(result.is_ok());
    assert_eq!(
        state.balance(&sender_with_space).unwrap(),
        U256::from(1_000_000_050_000_000_000u64)
    );
    assert_eq!(
        state.staking_balance(&sender).unwrap(),
        U256::from(999_999_950_000_000_000u64)
    );
    assert_eq!(
        state.total_issued_tokens(),
        U256::from(2_000_000_000_000_000_000u64)
    );
    assert_eq!(
        state.total_staking_tokens(),
        U256::from(999_999_950_000_000_000u64)
    );
    assert_eq!(
        state
            .withdrawable_staking_balance(&sender, env.number)
            .unwrap(),
        U256::from(999_999_949_999_999_998u64)
    );
    // withdraw more than withdrawable staking balance
    params.data = Some("2e1a7d4d0000000000000000000000000000000000000000000000000de0b6a803288bff".from_hex().unwrap());
    let mut tracer = ();
    let result = ExecutiveContext::new(&mut state, &env, &machine, &spec)
        .call_for_test(params.clone(), &mut substate, &mut tracer)
        .expect("no db error");
    assert!(result.is_err());
    assert_eq!(
        result.unwrap_err(),
        vm::Error::InternalContract(
            "not enough withdrawable staking balance to withdraw".into()
        )
    );
    assert_eq!(
        state.balance(&sender_with_space).unwrap(),
        U256::from(1_000_000_050_000_000_000u64)
    );
    assert_eq!(
        state.staking_balance(&sender).unwrap(),
        U256::from(999_999_950_000_000_000u64)
    );
    assert_eq!(
        state.total_issued_tokens(),
        U256::from(2_000_000_000_000_000_000u64)
    );
    assert_eq!(
        state.total_staking_tokens(),
        U256::from(999_999_950_000_000_000u64)
    );
    assert_eq!(
        state
            .withdrawable_staking_balance(&sender, env.number)
            .unwrap(),
        U256::from(999_999_949_999_999_998u64)
    );

    // withdraw exact withdrawable staking balance
    params.data = Some("2e1a7d4d0000000000000000000000000000000000000000000000000de0b6a803288bfe".from_hex().unwrap());
    let mut tracer = ();
    let result = ExecutiveContext::new(&mut state, &env, &machine, &spec)
        .call_for_test(params.clone(), &mut substate, &mut tracer);
    assert!(result.is_ok());
    assert_eq!(
        state.balance(&sender_with_space).unwrap(),
        U256::from(1_999_999_999_999_999_998u64)
    );
    assert_eq!(state.staking_balance(&sender).unwrap(), U256::from(2));
    assert_eq!(
        state.total_issued_tokens(),
        U256::from(2_000_000_000_000_000_000u64)
    );
    assert_eq!(state.total_staking_tokens(), U256::from(2));
    assert_eq!(
        state
            .withdrawable_staking_balance(&sender, env.number)
            .unwrap(),
        U256::from(0)
    );
}

#[test]
fn test_commission_privilege_all_whitelisted_across_epochs() {
    let code: Vec<u8> = "7c601080600c6000396000f3006000355415600957005b60203560003555600052601d60036017f0600055".from_hex().unwrap();

    let mut state = get_state_for_genesis_write();
    let machine = make_byzantium_machine(0);
    let mut env = Env::default();
    env.gas_limit = U256::MAX;
    env.transaction_hash = crate::tests::MOCK_TX_HASH;
    let spec = machine.spec_for_test(env.number);

    let sender = Random.generate().unwrap().address();
    let sender_with_space = sender.with_native_space();
    let address = cal_contract_address_with_space(
        CreateContractAddressType::FromSenderNonceAndCodeHash,
        &sender_with_space,
        &U256::zero(),
        &[],
    )
    .0;

    state.checkpoint();
    let mut substate = Substate::new();
    state
        .new_contract_with_admin(
            &address,
            &sender,
            U256::zero(),
            Some(STORAGE_LAYOUT_REGULAR_V0),
            false,
        )
        .expect(&concat!(file!(), ":", line!(), ":", column!()));
    state
        .init_code(&address, code.clone(), sender, env.transaction_hash)
        .unwrap();
    state
        .add_balance(
            &sender_with_space,
            &U256::from(1_000_000_000_000_000_000u64),
        )
        .unwrap();

    state
        .add_to_contract_whitelist(
            address.address,
            sender,
            Default::default(),
            &mut substate,
        )
        .unwrap();
    let epoch_id = EpochId::from_uint(&U256::from(1));
    state
        .settle_collateral_and_check(
            &Address::default(),
            &0.into(),
            &mut substate,
            &mut (),
            &spec,
            false,
        )
        .unwrap()
        .unwrap();
    state.discard_checkpoint();
    let mut debug_record = ComputeEpochDebugRecord::default();
    state.commit(epoch_id, Some(&mut debug_record)).unwrap();
    debug!("{:?}", debug_record);

    let mut state = get_state_by_epoch_id(&epoch_id);

    state.checkpoint();
    let mut substate = Substate::new();
    assert_eq!(
        true,
        state
            .check_contract_whitelist(&address.address, &sender)
            .unwrap()
    );
    assert_eq!(
        true,
        state
            .check_contract_whitelist(&address.address, &Default::default())
            .unwrap()
    );
    let epoch_id = EpochId::from_uint(&U256::from(2));
    // Destroy the contract, then create again.
    state.remove_contract(&address).unwrap();
    state.discard_checkpoint();
    state
        .settle_collateral_and_check(
            &sender,
            &U256::MAX,
            &mut substate,
            &mut (),
            &spec,
            false,
        )
        .unwrap()
        .unwrap();
    state
        .clear_contract_whitelist(&address.address, &mut substate)
        .unwrap();

    state.checkpoint();
    let mut substate = Substate::new();
    state
        .new_contract_with_admin(
            &address,
            &sender,
            U256::zero(),
            Some(STORAGE_LAYOUT_REGULAR_V0),
            false,
        )
        .unwrap();
    state
        .init_code(&address, code, sender, env.transaction_hash)
        .unwrap();
    state
        .add_balance(
            &sender_with_space,
            &U256::from(1_000_000_000_000_000_000u64),
        )
        .unwrap();
    let whitelisted_caller = Address::random();
    state
        .add_to_contract_whitelist(
            address.address,
            sender,
            whitelisted_caller,
            &mut substate,
        )
        .unwrap();
    assert_eq!(
        true,
        state
            .check_contract_whitelist(&address.address, &whitelisted_caller)
            .unwrap()
    );
    assert_eq!(
        false,
        state
            .check_contract_whitelist(&address.address, &Default::default())
            .unwrap()
    );
    state
        .settle_collateral_and_check(
            &Address::default(),
            &0.into(),
            &mut substate,
            &mut (),
            &spec,
            false,
        )
        .unwrap()
        .unwrap();
    state.discard_checkpoint();
    state.commit_for_test(epoch_id).unwrap();

    assert_eq!(
        true,
        state
            .check_contract_whitelist(&address.address, &whitelisted_caller)
            .unwrap()
    );
    assert_eq!(
        false,
        state
            .check_contract_whitelist(&address.address, &Default::default())
            .unwrap()
    );
}

#[test]
fn test_commission_privilege() {
    // code:
    //
    // 7c 601080600c6000396000f3006000355415600957005b60203560003555 - push
    // 29 bytes? 60 00 - push 0
    // 52
    // 60 1d - push 29
    // 60 03 - push 3
    // 60 17 - push 23
    // f0 - create
    // 60 00 - push 0
    // 55 sstore

    let code = "7c601080600c6000396000f3006000355415600957005b60203560003555600052601d60036017f0600055".from_hex().unwrap();

    let mut state = get_state_for_genesis_write();
    let mut env = Env::default();
    env.gas_limit = U256::MAX;
    let machine = make_byzantium_machine(0);
    let spec = machine.spec_for_test(env.number);

    let sender_key = Random.generate().unwrap();
    let sender = sender_key.address();
    let sender_with_space = sender.with_native_space();
    let caller1 = Random.generate().unwrap();
    let caller2 = Random.generate().unwrap();
    let caller3 = Random.generate().unwrap();
    let address = cal_contract_address_with_space(
        CreateContractAddressType::FromSenderNonceAndCodeHash,
        &sender_with_space,
        &U256::zero(),
        &[],
    )
    .0;

    state
        .new_contract_with_admin(
            &address,
            &sender,
            U256::zero(),
            Some(STORAGE_LAYOUT_REGULAR_V0),
            false,
        )
        .expect(&concat!(file!(), ":", line!(), ":", column!()));
    state
        .init_code(&address, code, sender, env.transaction_hash)
        .unwrap();
    state
        .add_balance(
            &sender_with_space,
            &U256::from(1_000_000_000_000_000_000u64),
        )
        .unwrap();
    state.commit_cache(false);

    let tx = Transaction::from(NativeTransaction {
        nonce: 0.into(),
        gas_price: U256::from(1),
        gas: U256::from(100_000),
        value: U256::from(1000000),
        action: Action::Call(address.address),
        storage_limit: 0,
        epoch_height: 0,
        chain_id: 1,
        data: vec![],
    })
    .sign(sender_key.secret());
    assert_eq!(tx.sender().address, sender);
    let options = TransactOptions::default();
    let Executed { gas_used, .. } =
        ExecutiveContext::new(&mut state, &env, &machine, &spec)
            .transact(&tx, options)
            .unwrap()
            .into_success_executed()
            .unwrap();

    assert_eq!(gas_used, U256::from(55_232));
    assert_eq!(state.nonce(&sender_with_space).unwrap(), U256::from(1));
    assert_eq!(state.balance(&address).unwrap(), U256::from(1_000_000));
    assert_eq!(
        state.balance(&sender_with_space).unwrap(),
        U256::from(999_999_999_998_925_000u64)
    );

    state
        .add_balance(
            &caller1.address().with_native_space(),
            &U256::from(100_000),
        )
        .unwrap();
    state
        .add_balance(
            &caller2.address().with_native_space(),
            &U256::from(100_000),
        )
        .unwrap();
    state
        .add_balance(
            &caller3.address().with_native_space(),
            &U256::from(100_000),
        )
        .unwrap();
    // add commission privilege to caller1 and caller2
    state
        .add_to_contract_whitelist(
            address.address,
            sender,
            caller1.address(),
            &mut Substate::new(),
        )
        .unwrap();
    state
        .add_to_contract_whitelist(
            address.address,
            sender,
            caller2.address(),
            &mut Substate::new(),
        )
        .unwrap();
    assert!(state
        .check_contract_whitelist(&address.address, &caller1.address())
        .unwrap());
    assert!(state
        .check_contract_whitelist(&address.address, &caller2.address())
        .unwrap());
    assert!(!state
        .check_contract_whitelist(&address.address, &caller3.address())
        .unwrap());
    state
        .set_sponsor_for_gas(
            &address.address,
            &sender,
            &U256::from(110_000),
            &U256::from(110_000),
        )
        .unwrap();
    assert_eq!(
        state.sponsor_balance_for_gas(&address.address).unwrap(),
        U256::from(110_000)
    );
    assert_eq!(
        state.sponsor_gas_bound(&address.address).unwrap(),
        U256::from(110_000)
    );

    // call with no commission privilege
    let tx = Transaction::from(NativeTransaction {
        nonce: 0.into(),
        gas_price: U256::from(1),
        gas: U256::from(60_000),
        value: U256::zero(),
        action: Action::Call(address.address),
        storage_limit: 0,
        epoch_height: 0,
        chain_id: 1,
        data: vec![],
    })
    .sign(caller3.secret());
    assert_eq!(tx.sender().address, caller3.address());
    assert_eq!(
        state
            .balance(&caller3.address().with_native_space())
            .unwrap(),
        U256::from(100_000)
    );
    state.commit_cache(false);
    let options = TransactOptions::default();
    let Executed { gas_used, .. } =
        ExecutiveContext::new(&mut state, &env, &machine, &spec)
            .transact(&tx, options)
            .unwrap()
            .into_success_executed()
            .unwrap();

    assert_eq!(gas_used, U256::from(55_232));
    assert_eq!(
        state.nonce(&caller3.address().with_native_space()).unwrap(),
        U256::from(1)
    );
    assert_eq!(
        state
            .balance(&caller3.address().with_native_space())
            .unwrap(),
        U256::from(44_768)
    );
    assert_eq!(
        state.sponsor_balance_for_gas(&address.address).unwrap(),
        U256::from(110_000)
    );

    state.commit_cache(false);
    // call with commission privilege and enough commission balance
    let tx = Transaction::from(NativeTransaction {
        nonce: 0.into(),
        gas_price: U256::from(1),
        gas: U256::from(100_000),
        value: U256::zero(),
        action: Action::Call(address.address),
        storage_limit: 0,
        epoch_height: 0,
        chain_id: 1,
        data: vec![],
    })
    .sign(caller1.secret());
    assert_eq!(tx.sender().address, caller1.address());
    assert_eq!(
        state
            .balance(&caller1.address().with_native_space())
            .unwrap(),
        U256::from(100_000)
    );

    state.commit_cache(false);
    let options = TransactOptions::default();
    let Executed { gas_used, .. } =
        ExecutiveContext::new(&mut state, &env, &machine, &spec)
            .transact(&tx, options)
            .unwrap()
            .into_success_executed()
            .unwrap();

    assert_eq!(gas_used, U256::from(55_232));
    assert_eq!(
        state.nonce(&caller1.address().with_native_space()).unwrap(),
        U256::from(1)
    );
    assert_eq!(
        state
            .balance(&caller1.address().with_native_space())
            .unwrap(),
        U256::from(100_000)
    );
    assert_eq!(
        state.sponsor_balance_for_gas(&address.address).unwrap(),
        U256::from(35_000)
    );

    // call with commission privilege and not enough commission balance
    let tx = Transaction::from(NativeTransaction {
        nonce: 0.into(),
        gas_price: U256::from(1),
        gas: U256::from(100_000),
        value: U256::zero(),
        action: Action::Call(address.address),
        storage_limit: 0,
        epoch_height: 0,
        chain_id: 1,
        data: vec![],
    })
    .sign(caller2.secret());
    assert_eq!(tx.sender().address, caller2.address());
    assert_eq!(
        state
            .balance(&caller2.address().with_native_space())
            .unwrap(),
        U256::from(100_000)
    );
    state.commit_cache(false);
    let options = TransactOptions::default();
    let Executed { gas_used, .. } =
        ExecutiveContext::new(&mut state, &env, &machine, &spec)
            .transact(&tx, options)
            .unwrap()
            .into_success_executed()
            .unwrap();

    assert_eq!(gas_used, U256::from(55_232));
    assert_eq!(
        state.nonce(&caller2.address().with_native_space()).unwrap(),
        U256::from(1)
    );
    assert_eq!(
        state
            .balance(&caller2.address().with_native_space())
            .unwrap(),
        U256::from(25_000)
    );
    assert_eq!(
        state.sponsor_balance_for_gas(&address.address).unwrap(),
        U256::from(35_000)
    );

    // add more commission balance
    state
        .set_sponsor_for_gas(
            &address.address,
            &sender,
            &U256::from(200_000),
            &U256::from(200_000),
        )
        .unwrap();
    assert_eq!(
        state.sponsor_balance_for_gas(&address.address).unwrap(),
        U256::from(200_000)
    );

    // call with commission privilege and enough commission balance
    let tx = Transaction::from(NativeTransaction {
        nonce: 1.into(),
        gas_price: U256::from(1),
        gas: U256::from(100_000),
        value: U256::zero(),
        action: Action::Call(address.address),
        storage_limit: 0,
        epoch_height: 0,
        chain_id: 1,
        data: vec![],
    })
    .sign(caller2.secret());
    assert_eq!(tx.sender().address, caller2.address());
    assert_eq!(
        state
            .balance(&caller2.address().with_native_space())
            .unwrap(),
        U256::from(25_000)
    );
    state.commit_cache(false);
    let options = TransactOptions::default();
    let Executed { gas_used, .. } =
        ExecutiveContext::new(&mut state, &env, &machine, &spec)
            .transact(&tx, options)
            .unwrap()
            .into_success_executed()
            .unwrap();

    assert_eq!(gas_used, U256::from(55_232));
    assert_eq!(
        state.nonce(&caller2.address().with_native_space()).unwrap(),
        U256::from(2)
    );
    assert_eq!(
        state
            .balance(&caller2.address().with_native_space())
            .unwrap(),
        U256::from(25_000)
    );
    assert_eq!(
        state.sponsor_balance_for_gas(&address.address).unwrap(),
        U256::from(125_000)
    );

    // add commission privilege to caller3
    state
        .add_to_contract_whitelist(
            address.address,
            sender,
            caller3.address(),
            &mut Substate::new(),
        )
        .unwrap();
    assert!(state
        .check_contract_whitelist(&address.address, &caller3.address())
        .unwrap());
    // call with commission privilege and enough commission balance
    let tx = Transaction::from(NativeTransaction {
        nonce: 1.into(),
        gas_price: U256::from(1),
        gas: U256::from(100_000),
        value: U256::zero(),
        action: Action::Call(address.address),
        storage_limit: 0,
        epoch_height: 0,
        chain_id: 1,
        data: vec![],
    })
    .sign(caller3.secret());
    assert_eq!(tx.sender().address, caller3.address());
    assert_eq!(
        state
            .balance(&caller3.address().with_native_space())
            .unwrap(),
        U256::from(44_768)
    );
    state.commit_cache(false);
    let options = TransactOptions::default();
    let Executed { gas_used, .. } =
        ExecutiveContext::new(&mut state, &env, &machine, &spec)
            .transact(&tx, options)
            .unwrap()
            .into_success_executed()
            .unwrap();

    assert_eq!(gas_used, U256::from(55_232));
    assert_eq!(
        state.nonce(&caller3.address().with_native_space()).unwrap(),
        U256::from(2)
    );
    assert_eq!(
        state
            .balance(&caller3.address().with_native_space())
            .unwrap(),
        U256::from(44_768)
    );
    assert_eq!(
        state.sponsor_balance_for_gas(&address.address).unwrap(),
        U256::from(50_000)
    );
}

#[test]
fn test_storage_commission_privilege() {
    // code:
    //
    // 7c 601080600c6000396000f3006000355415600957005b60203560003555 - push
    // 29 bytes? 60 01 - push 0
    // 52
    // 33 - caller
    // 60 01 - push 1
    // 55 sstore

    // let privilege_control_address =
    // &SPONSOR_WHITELIST_CONTROL_CONTRACT_ADDRESS;
    let code = "7c601080600c6000396000f3006000355415600957005b6020356000355560005233600155".from_hex().unwrap();

    let mut state = get_state_for_genesis_write();
    let mut env = Env::default();
    env.gas_limit = U256::MAX;
    let machine = make_byzantium_machine(0);
    let spec = machine.spec_for_test(env.number);

    let sender = Random.generate().unwrap();
    let sender_with_space = sender.address().with_native_space();
    let caller1 = Random.generate().unwrap();
    let caller2 = Random.generate().unwrap();
    let caller3 = Random.generate().unwrap();
    let address = cal_contract_address_with_space(
        CreateContractAddressType::FromSenderNonceAndCodeHash,
        &sender_with_space,
        &U256::zero(),
        &[],
    )
    .0;

    state
        .new_contract_with_admin(
            &address,
            &sender.address(),
            U256::zero(),
            Some(STORAGE_LAYOUT_REGULAR_V0),
            false,
        )
        .expect(&concat!(file!(), ":", line!(), ":", column!()));
    state
        .init_code(&address, code, sender.address(), env.transaction_hash)
        .unwrap();

    state
        .add_balance(
            &sender_with_space,
            &U256::from(2_000_000_000_000_075_000u64),
        )
        .unwrap();
    state.commit_cache(false);

    // simple call to create a storage entry
    let tx = Transaction::from(NativeTransaction {
        nonce: 0.into(),
        gas_price: U256::from(1),
        gas: U256::from(100_000),
        value: *COLLATERAL_DRIPS_PER_STORAGE_KEY,
        action: Action::Call(address.address),
        storage_limit: COLLATERAL_UNITS_PER_STORAGE_KEY,
        epoch_height: 0,
        chain_id: 1,
        data: vec![],
    })
    .sign(sender.secret());
    assert_eq!(tx.sender().address, sender.address());
    let options = TransactOptions::default();
    let Executed {
        gas_used,
        storage_collateralized,
        storage_released,
        ..
    } = ExecutiveContext::new(&mut state, &env, &machine, &spec)
        .transact(&tx, options)
        .unwrap()
        .into_success_executed()
        .unwrap();
    assert_eq!(storage_collateralized.len(), 1);
    assert_eq!(storage_collateralized[0].address, sender.address());
    assert_eq!(
        storage_collateralized[0].collaterals,
        COLLATERAL_UNITS_PER_STORAGE_KEY.into()
    );
    assert_eq!(storage_released.len(), 0);

    state
        .set_sponsor_for_collateral(
            &address.address,
            &sender.address(),
            &COLLATERAL_DRIPS_PER_STORAGE_KEY,
            false,
        )
        .unwrap();
    assert_eq!(
        state
            .sponsor_balance_for_collateral(&address.address)
            .unwrap(),
        *COLLATERAL_DRIPS_PER_STORAGE_KEY,
    );
    assert_eq!(gas_used, U256::from(26_017));
    assert_eq!(
        state.balance(&address).unwrap(),
        *COLLATERAL_DRIPS_PER_STORAGE_KEY,
    );
    assert_eq!(
        state.balance(&sender_with_space).unwrap(),
        U256::from(1_875_000_000_000_000_000u64)
    );
    assert_eq!(
        state.collateral_for_storage(&sender.address()).unwrap(),
        *COLLATERAL_DRIPS_PER_STORAGE_KEY,
    );
    assert_eq!(
        state.total_storage_tokens(),
        *COLLATERAL_DRIPS_PER_STORAGE_KEY
    );

    state
        .add_balance(
            &caller1.address().with_native_space(),
            &(*COLLATERAL_DRIPS_PER_STORAGE_KEY + U256::from(1000_000)),
        )
        .unwrap();
    state
        .add_balance(
            &caller2.address().with_native_space(),
            &(*COLLATERAL_DRIPS_PER_STORAGE_KEY + U256::from(1000_000)),
        )
        .unwrap();
    state
        .add_balance(
            &caller3.address().with_native_space(),
            &(*COLLATERAL_DRIPS_PER_STORAGE_KEY + U256::from(1000_000)),
        )
        .unwrap();

    // add privilege to caller1 and caller2
    let mut substate = Substate::new();
    state.checkpoint();
    state
        .add_to_contract_whitelist(
            address.address,
            sender.address(),
            caller1.address(),
            &mut substate,
        )
        .unwrap();
    state
        .add_to_contract_whitelist(
            address.address,
            sender.address(),
            caller2.address(),
            &mut substate,
        )
        .unwrap();

    state
        .settle_collateral_and_check(
            &sender.address(),
            &U256::MAX,
            &mut substate,
            &mut (),
            &spec,
            false,
        )
        .unwrap()
        .unwrap();

    state.discard_checkpoint();
    assert_eq!(substate.storage_collateralized.len(), 1);
    assert_eq!(
        substate.storage_collateralized[&sender.address()],
        2 * COLLATERAL_UNITS_PER_STORAGE_KEY
    );
    assert_eq!(
        state.total_storage_tokens(),
        *COLLATERAL_DRIPS_PER_STORAGE_KEY * U256::from(3)
    );
    assert_eq!(
        state.balance(&sender_with_space).unwrap(),
        U256::from(1_750_000_000_000_000_000u64)
    );
    assert_eq!(
        state.collateral_for_storage(&sender.address()).unwrap(),
        *COLLATERAL_DRIPS_PER_STORAGE_KEY * U256::from(3),
    );
    assert!(state
        .check_contract_whitelist(&address.address, &caller1.address())
        .unwrap());
    assert!(state
        .check_contract_whitelist(&address.address, &caller2.address())
        .unwrap());
    assert!(!state
        .check_contract_whitelist(&address.address, &caller3.address())
        .unwrap());

    // caller3 call with no privilege
    assert_eq!(
        state
            .balance(&caller3.address().with_native_space())
            .unwrap(),
        *COLLATERAL_DRIPS_PER_STORAGE_KEY + U256::from(1000_000),
    );
    assert_eq!(
        state
            .sponsor_balance_for_collateral(&address.address)
            .unwrap(),
        *COLLATERAL_DRIPS_PER_STORAGE_KEY,
    );
    let tx = Transaction::from(NativeTransaction {
        nonce: 0.into(),
        gas_price: U256::from(1),
        gas: U256::from(100_000),
        value: U256::from(0),
        action: Action::Call(address.address),
        storage_limit: COLLATERAL_UNITS_PER_STORAGE_KEY,
        epoch_height: 0,
        chain_id: 1,
        data: vec![],
    })
    .sign(caller3.secret());
    assert_eq!(tx.sender().address, caller3.address());
    state.commit_cache(false);
    let options = TransactOptions::default();
    let Executed {
        gas_used,
        storage_collateralized,
        storage_released,
        ..
    } = ExecutiveContext::new(&mut state, &env, &machine, &spec)
        .transact(&tx, options)
        .unwrap()
        .into_success_executed()
        .unwrap();

    assert_eq!(storage_collateralized.len(), 1);
    assert_eq!(storage_collateralized[0].address, caller3.address());
    assert_eq!(
        storage_collateralized[0].collaterals,
        COLLATERAL_UNITS_PER_STORAGE_KEY.into()
    );
    assert_eq!(storage_released.len(), 1);
    assert_eq!(storage_released[0].address, sender.address());
    assert_eq!(
        storage_released[0].collaterals,
        COLLATERAL_UNITS_PER_STORAGE_KEY.into()
    );
    assert_eq!(gas_used, U256::from(26_017));
    assert_eq!(
        state
            .sponsor_balance_for_collateral(&address.address)
            .unwrap(),
        *COLLATERAL_DRIPS_PER_STORAGE_KEY,
    );
    assert_eq!(
        state
            .balance(&caller3.address().with_native_space())
            .unwrap(),
        U256::from(925_000)
    );
    assert_eq!(
        state.staking_balance(&caller3.address()).unwrap(),
        U256::zero()
    );
    assert_eq!(
        state.collateral_for_storage(&caller3.address()).unwrap(),
        *COLLATERAL_DRIPS_PER_STORAGE_KEY,
    );
    assert_eq!(
        state.total_storage_tokens(),
        *COLLATERAL_DRIPS_PER_STORAGE_KEY * U256::from(3)
    );
    assert_eq!(
        state.balance(&sender_with_space).unwrap(),
        U256::from(1_812_500_000_000_000_000u64)
    );
    assert_eq!(
        state.collateral_for_storage(&sender.address()).unwrap(),
        *COLLATERAL_DRIPS_PER_STORAGE_KEY * U256::from(2),
    );

    // caller1 call with privilege
    assert_eq!(
        state
            .balance(&caller1.address().with_native_space())
            .unwrap(),
        *COLLATERAL_DRIPS_PER_STORAGE_KEY + U256::from(1000_000),
    );
    assert_eq!(
        state
            .sponsor_balance_for_collateral(&address.address)
            .unwrap(),
        *COLLATERAL_DRIPS_PER_STORAGE_KEY,
    );
    let tx = Transaction::from(NativeTransaction {
        nonce: 0.into(),
        gas_price: U256::from(1),
        gas: U256::from(100_000),
        value: U256::from(0),
        action: Action::Call(address.address),
        storage_limit: COLLATERAL_UNITS_PER_STORAGE_KEY,
        epoch_height: 0,
        chain_id: 1,
        data: vec![],
    })
    .sign(caller1.secret());
    assert_eq!(tx.sender().address, caller1.address());

    state.commit_cache(false);
    let options = TransactOptions::default();
    let Executed {
        gas_used,
        storage_collateralized,
        storage_released,
        ..
    } = ExecutiveContext::new(&mut state, &env, &machine, &spec)
        .transact(&tx, options)
        .unwrap()
        .into_success_executed()
        .unwrap();

    assert_eq!(storage_collateralized.len(), 1);
    assert_eq!(storage_collateralized[0].address, address.address);
    assert_eq!(
        storage_collateralized[0].collaterals,
        COLLATERAL_UNITS_PER_STORAGE_KEY.into()
    );
    assert_eq!(storage_released.len(), 1);
    assert_eq!(storage_released[0].address, caller3.address());
    assert_eq!(
        storage_released[0].collaterals,
        COLLATERAL_UNITS_PER_STORAGE_KEY.into()
    );
    assert_eq!(gas_used, U256::from(26_017));
    assert_eq!(
        state
            .balance(&caller1.address().with_native_space())
            .unwrap(),
        *COLLATERAL_DRIPS_PER_STORAGE_KEY + U256::from(925_000),
    );
    assert_eq!(
        state.staking_balance(&caller1.address()).unwrap(),
        U256::zero()
    );
    assert_eq!(
        state.collateral_for_storage(&caller1.address()).unwrap(),
        U256::zero()
    );
    assert_eq!(
        state.balance(&address).unwrap(),
        *COLLATERAL_DRIPS_PER_STORAGE_KEY
    );
    assert_eq!(
        state
            .sponsor_balance_for_collateral(&address.address)
            .unwrap(),
        U256::zero()
    );
    assert_eq!(
        state.staking_balance(&address.address).unwrap(),
        U256::zero()
    );
    assert_eq!(
        state.collateral_for_storage(&address.address).unwrap(),
        *COLLATERAL_DRIPS_PER_STORAGE_KEY,
    );
    assert_eq!(
        state
            .balance(&caller3.address().with_native_space())
            .unwrap(),
        *COLLATERAL_DRIPS_PER_STORAGE_KEY + U256::from(925_000)
    );
    assert_eq!(
        state.staking_balance(&caller3.address()).unwrap(),
        U256::zero()
    );
    assert_eq!(
        state.collateral_for_storage(&caller3.address()).unwrap(),
        U256::zero()
    );
    assert_eq!(
        state.total_storage_tokens(),
        *COLLATERAL_DRIPS_PER_STORAGE_KEY * U256::from(3)
    );
    assert_eq!(
        state.balance(&sender_with_space).unwrap(),
        U256::from(1_812_500_000_000_000_000u64)
    );
    assert_eq!(
        state.collateral_for_storage(&sender.address()).unwrap(),
        *COLLATERAL_DRIPS_PER_STORAGE_KEY * U256::from(2),
    );

    // caller2 call with commission privilege and not enough sponsor
    // balance, the owner will transfer to caller2.
    assert_eq!(
        state
            .balance(&caller2.address().with_native_space())
            .unwrap(),
        *COLLATERAL_DRIPS_PER_STORAGE_KEY + U256::from(1000_000),
    );
    let tx = Transaction::from(NativeTransaction {
        nonce: 0.into(),
        gas_price: U256::from(1),
        gas: U256::from(100_000),
        value: U256::from(0),
        action: Action::Call(address.address),
        storage_limit: COLLATERAL_UNITS_PER_STORAGE_KEY,
        epoch_height: 0,
        chain_id: 1,
        data: vec![],
    })
    .sign(caller2.secret());
    assert_eq!(tx.sender().address, caller2.address());

    state.commit_cache(false);
    let options = TransactOptions::default();
    let Executed {
        gas_used,
        storage_collateralized,
        storage_released,
        ..
    } = ExecutiveContext::new(&mut state, &env, &machine, &spec)
        .transact(&tx, options)
        .unwrap()
        .into_success_executed()
        .unwrap();

    assert_eq!(storage_collateralized.len(), 1);
    assert_eq!(storage_collateralized[0].address, caller2.address());
    assert_eq!(
        storage_collateralized[0].collaterals,
        COLLATERAL_UNITS_PER_STORAGE_KEY.into()
    );
    assert_eq!(storage_released.len(), 1);
    assert_eq!(storage_released[0].address, address.address);
    assert_eq!(
        storage_released[0].collaterals,
        COLLATERAL_UNITS_PER_STORAGE_KEY.into()
    );
    assert_eq!(gas_used, U256::from(26_017));
    assert_eq!(
        state
            .balance(&caller2.address().with_native_space())
            .unwrap(),
        U256::from(925_000)
    );
    assert_eq!(
        state.staking_balance(&caller2.address()).unwrap(),
        U256::zero()
    );
    assert_eq!(
        state.collateral_for_storage(&caller2.address()).unwrap(),
        *COLLATERAL_DRIPS_PER_STORAGE_KEY,
    );
    assert_eq!(
        state.balance(&address).unwrap(),
        *COLLATERAL_DRIPS_PER_STORAGE_KEY
    );
    assert_eq!(
        state
            .sponsor_balance_for_collateral(&address.address)
            .unwrap(),
        *COLLATERAL_DRIPS_PER_STORAGE_KEY
    );
    assert_eq!(
        state.staking_balance(&address.address).unwrap(),
        U256::zero()
    );
    assert_eq!(
        state.collateral_for_storage(&address.address).unwrap(),
        U256::from(0),
    );
    assert_eq!(
        state.total_storage_tokens(),
        *COLLATERAL_DRIPS_PER_STORAGE_KEY * U256::from(3)
    );
    assert_eq!(
        state.balance(&sender_with_space).unwrap(),
        U256::from(1_812_500_000_000_000_000u64)
    );
    assert_eq!(
        state.collateral_for_storage(&sender.address()).unwrap(),
        *COLLATERAL_DRIPS_PER_STORAGE_KEY * U256::from(2),
    );

    // remove privilege from caller1
    state.checkpoint();
    let mut substate = Substate::new();
    state
        .remove_from_contract_whitelist(
            address.address,
            sender.address(),
            caller1.address(),
            &mut substate,
        )
        .unwrap();
    state
        .settle_collateral_and_check(
            &sender.address(),
            &U256::MAX,
            &mut substate,
            &mut (),
            &spec,
            false,
        )
        .unwrap()
        .unwrap();

    assert_eq!(
        state.balance(&sender_with_space).unwrap(),
        U256::from(1_875_000_000_000_000_000u64)
    );
    state.discard_checkpoint();
    assert_eq!(
        state.collateral_for_storage(&sender.address()).unwrap(),
        *COLLATERAL_DRIPS_PER_STORAGE_KEY * U256::from(1),
    );
    assert_eq!(substate.storage_released.len(), 1);
    assert_eq!(
        substate.storage_released[&sender.address()],
        COLLATERAL_UNITS_PER_STORAGE_KEY
    );
    assert_eq!(
        state.total_storage_tokens(),
        *COLLATERAL_DRIPS_PER_STORAGE_KEY * U256::from(2)
    );
    assert_eq!(
        state.balance(&sender_with_space).unwrap(),
        U256::from(1_875_000_000_000_000_000u64)
    );

    assert!(!state
        .check_contract_whitelist(&address.address, &caller1.address())
        .unwrap());

    assert_eq!(
        state
            .balance(&caller1.address().with_native_space())
            .unwrap(),
        *COLLATERAL_DRIPS_PER_STORAGE_KEY + U256::from(925_000),
    );
    let tx = Transaction::from(NativeTransaction {
        nonce: 1.into(),
        gas_price: U256::from(1),
        gas: U256::from(100_000),
        value: U256::from(0),
        action: Action::Call(address.address),
        storage_limit: COLLATERAL_UNITS_PER_STORAGE_KEY,
        epoch_height: 0,
        chain_id: 1,
        data: vec![],
    })
    .sign(caller1.secret());
    assert_eq!(tx.sender().address, caller1.address());

    state.commit_cache(false);
    let options = TransactOptions::default();
    let Executed {
        gas_used,
        storage_collateralized,
        storage_released,
        ..
    } = ExecutiveContext::new(&mut state, &env, &machine, &spec)
        .transact(&tx, options)
        .unwrap()
        .into_success_executed()
        .unwrap();

    assert_eq!(storage_collateralized.len(), 1);
    assert_eq!(storage_collateralized[0].address, caller1.address());
    assert_eq!(
        storage_collateralized[0].collaterals,
        COLLATERAL_UNITS_PER_STORAGE_KEY.into()
    );
    assert_eq!(storage_released.len(), 1);
    assert_eq!(storage_released[0].address, caller2.address());
    assert_eq!(
        storage_released[0].collaterals,
        COLLATERAL_UNITS_PER_STORAGE_KEY.into()
    );
    assert_eq!(gas_used, U256::from(26_017));
    assert_eq!(
        state
            .balance(&caller1.address().with_native_space())
            .unwrap(),
        U256::from(850_000)
    );
    assert_eq!(
        state.staking_balance(&caller1.address()).unwrap(),
        U256::zero()
    );
    assert_eq!(
        state.collateral_for_storage(&caller1.address()).unwrap(),
        *COLLATERAL_DRIPS_PER_STORAGE_KEY,
    );
    assert_eq!(
        state.collateral_for_storage(&caller2.address()).unwrap(),
        U256::from(0),
    );
    assert_eq!(
        state
            .balance(&caller2.address().with_native_space())
            .unwrap(),
        *COLLATERAL_DRIPS_PER_STORAGE_KEY + U256::from(925_000),
    );
    assert_eq!(
        state
            .sponsor_balance_for_collateral(&address.address)
            .unwrap(),
        *COLLATERAL_DRIPS_PER_STORAGE_KEY,
    );
    assert_eq!(
        state.staking_balance(&address.address).unwrap(),
        U256::zero()
    );
    assert_eq!(
        state.collateral_for_storage(&address.address).unwrap(),
        U256::zero()
    );
    assert_eq!(
        state.total_storage_tokens(),
        *COLLATERAL_DRIPS_PER_STORAGE_KEY * U256::from(2)
    );
}

#[test]
fn test_push0() {
    let sender_addr =
        Address::from_str("1d1722f3947def4cf144679da39c4c32bdc35681").unwrap();
    let sender_with_space = sender_addr.with_native_space();
    let contract_addr = cal_contract_address_with_space(
        CreateContractAddressType::FromSenderNonceAndCodeHash,
        &sender_with_space,
        &U256::zero(),
        &[],
    )
    .0;

    let mut params = ActionParams::default();
    params.address = contract_addr.address;
    params.sender = sender_addr;
    params.original_sender = sender_addr;
    params.storage_owner = sender_addr;
    params.gas = U256::from(10000);
    params.value = ActionValue::Transfer(U256::from(0));

    let env = Env::default();
    let machine = make_byzantium_machine(0);

    let mut state = get_state_for_genesis_write();

    // Test case 1 in EIP-3855
    {
        let mut spec = machine.spec_for_test(env.number);
        spec.cip119 = true;

        // code:
        //
        // 5f - push0
        let mut params = params.clone();
        params.code = Some(Arc::new([0x5f].to_vec()));

        let mut ex = ExecutiveContext::new(&mut state, &env, &machine, &spec);
        let FinalizationResult {
            gas_left,
            apply_state,
            return_data: _,
            ..
        } = ex
            .call_for_test(params, &mut Substate::new(), &mut ())
            .expect("no db error")
            .expect("no vm error");

        let base_gas = spec.tier_step_gas[GasPriceTier::Base.idx()];
        assert_eq!(gas_left, U256::from(10000 - base_gas));
        assert_eq!(apply_state, true);
    }

    // Test case 2 in EIP-3855
    {
        let mut spec = machine.spec_for_test(env.number);
        spec.cip119 = true;

        // code:
        //
        // 5f * 1024 - push0 * 1024
        let mut params = params.clone();
        params.code = Some(Arc::new([0x5f; 1024].to_vec()));

        let mut ex = ExecutiveContext::new(&mut state, &env, &machine, &spec);
        let FinalizationResult {
            gas_left,
            apply_state,
            return_data: _,
            ..
        } = ex
            .call_for_test(params, &mut Substate::new(), &mut ())
            .expect("no db error")
            .expect("no vm error");

        let base_gas = spec.tier_step_gas[GasPriceTier::Base.idx()];
        assert_eq!(gas_left, U256::from(10000 - base_gas * 1024));
        assert_eq!(apply_state, true);
    }

    // Test case 2 in EIP-3855
    {
        let mut spec = machine.spec_for_test(env.number);
        spec.cip119 = true;

        // code:
        //
        // 5f * 1025 - push0 * 1025
        let mut params = params.clone();
        params.code = Some(Arc::new([0x5f; 1025].to_vec()));

        let mut ex = ExecutiveContext::new(&mut state, &env, &machine, &spec);
        let error = ex
            .call_for_test(params, &mut Substate::new(), &mut ())
            .expect("no db error")
            .expect_err("should fail");

        assert!(matches!(error, vm::Error::OutOfStack { .. }));
    }

    // Before activation of EIP-3855 (CIP119)
    {
        let mut spec = machine.spec_for_test(env.number);
        spec.cip119 = false;

        // code:
        //
        // 5f - push0
        let mut params = params.clone();
        params.code = Some(Arc::new([0x5f; 1025].to_vec()));

        let mut ex = ExecutiveContext::new(&mut state, &env, &machine, &spec);
        let error = ex
            .call_for_test(params, &mut Substate::new(), &mut ())
            .expect("no db error")
            .expect_err("should fail");

        assert!(matches!(error, vm::Error::BadInstruction { .. }));
    }
}

#[test]
fn test_tload() {
    let contract_address =
        Address::from_str("8d1722f3947def4cf144679da39c4c32bdc35681").unwrap();
    let contract_address_with_space = contract_address.with_evm_space();
    let sender =
        Address::from_str("1f572e5295c57f15886f9b263e2f6d2d6c7b5ec6").unwrap();
    let sender_with_space = sender.with_evm_space();

    // ```
    // let value := tload(1)
    // if iszero(value) {
    //     tstore(1, 0x1234)
    //
    //     // Call this contract statically (recursive call)
    //     let success := staticcall(
    //         gas(),       // remaining gas
    //         address(),   // this contract's address
    //         0, 0,        // empty memory input offset
    //         0, 0,        // don't copy output
    //     )
    //
    //     // Store returned value to permanent storage slot 2
    //     returndatacopy(0, 0, 0x20)
    //     sstore(2, mload(0))
    // } else {
    //     mstore(0, value)
    //     return(0, 0x20)
    // }
    // ```
    let code: Vec<u8> = "60015c15601358015760015c60005260206000f360225801565b61123460015d6000600060006000305afa6020600060003e6000516002555b".from_hex().unwrap();

    let env = Env::default();
    let machine = make_byzantium_machine(64);
    let spec = machine.spec_for_test(env.number);
    let mut substate = Substate::new();

    let mut state = get_state_for_genesis_write();
    state
        .add_balance(
            &sender_with_space,
            &U256::from_str("152d02c7e14af68000000").unwrap(),
        )
        .unwrap();
    state
        .new_contract_with_code(&contract_address_with_space, U256::zero())
        .unwrap();
    state
        .init_code(
            &contract_address_with_space,
            code.clone(),
            Address::zero(),
            MOCK_TX_HASH,
        )
        .unwrap();

    let mut params = ActionParams::default();
    params.space = Space::Ethereum;
    params.address = contract_address;
    params.sender = sender;
    params.original_sender = sender;
    params.storage_owner = contract_address;
    params.gas = U256::from(2000000);
    params.code = Some(Arc::new(code));
    params.value = ActionValue::Transfer(U256::zero());
    params.call_type = CallType::Call;

    let FinalizationResult { apply_state, .. } = {
        let mut ex = ExecutiveContext::new(&mut state, &env, &machine, &spec);
        let mut tracer = ();
        ex.call_for_test(params, &mut substate, &mut tracer)
            .expect("no db error")
            .expect("no vm error")
    };

    assert!(apply_state);

    let key = U256::from(2).to_big_endian();
    assert_eq!(
        state
            .storage_at(&contract_address_with_space, &key)
            .unwrap(),
        U256::from(0x1234)
    );
}

mod revm_dual_diff_tests {
    use super::{
        pre_checked_executive::{compare_frame_results, exec_vm_with_engine},
        *,
    };
    use crate::{
        machine::VmEngine,
        stack::{FrameResult, FrameReturn},
        state::State,
    };
    use cfx_vm_types::{ReturnData, Spec};
    use keccak_hash::keccak;
    use std::sync::Arc;

    fn make_espace_cancun_spec() -> Spec {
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
        spec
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

    fn run_dual_diff(
        state: &mut State, env: &Env, spec: &Spec, params: ActionParams,
    ) -> (FrameResult, FrameResult) {
        let machine = make_byzantium_machine(1024);

        state.checkpoint();
        let revm_res = {
            let mut ex = ExecutiveContext::new(state, env, &machine, spec);
            let mut tracer = ();
            exec_vm_with_engine(
                &mut ex,
                params.clone(),
                &mut tracer,
                Some(VmEngine::Revm),
            )
            .expect("no db error")
        };
        state.revert_to_checkpoint();

        state.checkpoint();
        let legacy_res = {
            let mut ex = ExecutiveContext::new(state, env, &machine, spec);
            let mut tracer = ();
            exec_vm_with_engine(
                &mut ex,
                params.clone(),
                &mut tracer,
                Some(VmEngine::Legacy),
            )
            .expect("no db error")
        };
        state.revert_to_checkpoint();

        compare_frame_results(&legacy_res, &revm_res, &params);
        (legacy_res, revm_res)
    }

    fn setup_contract(state: &mut State, addr: Address, code: Vec<u8>) {
        let ws = addr.with_evm_space();
        state.new_contract_with_code(&ws, U256::zero()).unwrap();
        state
            .init_code(&ws, code, Address::zero(), MOCK_TX_HASH)
            .unwrap();
    }

    fn call_params(sender: Address, target: Address, code: Vec<u8>) -> ActionParams {
        ActionParams {
            space: Space::Ethereum,
            code_address: target,
            code_hash: keccak(&code),
            address: target,
            sender,
            original_sender: sender,
            storage_owner: sender,
            gas: U256::from(500_000u64),
            gas_price: U256::from(1u64),
            value: ActionValue::Transfer(U256::zero()),
            code: Some(Arc::new(code)),
            data: Some(Vec::new()),
            call_type: CallType::Call,
            create_type: CreateType::None,
            params_type: vm::ParamsType::Separate,
        }
    }

    #[test]
    fn dual_diff_arithmetic_sstore_revert_call_create() {
        let sender = Address::from_low_u64_be(0x1001);
        let contract = Address::from_low_u64_be(0x2001);
        let callee = Address::from_low_u64_be(0x3001);
        let spec = make_espace_cancun_spec();
        let env = make_env();

        let mut state = get_state_for_genesis_write();
        state
            .add_balance(&sender.with_evm_space(), &U256::from(1_000_000_000u64))
            .unwrap();

        // 1. Arithmetic + MSTORE + RETURN (2 + 3 = 5)
        let arith_code = vec![
            0x60, 0x02, 0x60, 0x03, 0x01, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60,
            0x00, 0xf3,
        ];
        setup_contract(&mut state, contract, arith_code.clone());
        let (l, r) = run_dual_diff(
            &mut state,
            &env,
            &spec,
            call_params(sender, contract, arith_code),
        );
        assert_eq!(U256::from_big_endian(&l.unwrap().return_data), U256::from(5u64));
        assert_eq!(U256::from_big_endian(&r.unwrap().return_data), U256::from(5u64));

        // 2. SSTORE write + clear refund check
        let sstore_addr = Address::from_low_u64_be(0x2002);
        // Set slot 0 = 7, then slot 0 = 0 (no refund on 0->7->0? wait: sets refund for restoring clean 0!)
        let sstore_code = vec![
            0x60, 0x07, 0x60, 0x00, 0x55, // SSTORE(0, 7)
            0x60, 0x00, 0x60, 0x00, 0x55, // SSTORE(0, 0)
            0x60, 0x00, 0x54, // SLOAD(0)
            0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3,
        ];
        setup_contract(&mut state, sstore_addr, sstore_code.clone());
        let (l, _) = run_dual_diff(
            &mut state,
            &env,
            &spec,
            call_params(sender, sstore_addr, sstore_code),
        );
        assert!(l.unwrap().substate.unwrap().refund_gas > 0);

        // 3. REVERT with payload
        let revert_addr = Address::from_low_u64_be(0x2003);
        let revert_code = vec![
            0x60, 0xaa, 0x60, 0x00, 0x53, 0x60, 0x01, 0x60, 0x00, 0xfd,
        ];
        setup_contract(&mut state, revert_addr, revert_code.clone());
        let (l, _) = run_dual_diff(
            &mut state,
            &env,
            &spec,
            call_params(sender, revert_addr, revert_code),
        );
        let l = l.unwrap();
        assert!(!l.apply_state);
        assert_eq!(&l.return_data[..], &[0xaa]);

        // 4. Nested CALL returning 0x2a
        let callee_code = vec![
            0x60, 0x2a, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3,
        ];
        setup_contract(&mut state, callee, callee_code);
        let caller_addr = Address::from_low_u64_be(0x2004);
        let caller_code = vec![
            0x60, 0x20, // retSize
            0x60, 0x00, // retOffset
            0x60, 0x00, // argsSize
            0x60, 0x00, // argsOffset
            0x60, 0x00, // value
            0x61, 0x30, 0x01, // callee = 0x3001
            0x62, 0x01, 0x00, 0x00, // gas = 65536
            0xf1, // CALL
            0x50, // POP success flag
            0x60, 0x20, 0x60, 0x00, 0xf3, // RETURN mem[0..32]
        ];
        setup_contract(&mut state, caller_addr, caller_code.clone());
        let (l, _) = run_dual_diff(
            &mut state,
            &env,
            &spec,
            call_params(sender, caller_addr, caller_code),
        );
        assert_eq!(U256::from_big_endian(&l.unwrap().return_data), U256::from(0x2au64));

        // 5. CREATE deploying 1-byte runtime code (0x00 = STOP)
        let creator_addr = Address::from_low_u64_be(0x2005);
        // Initcode: PUSH1 1, PUSH1 0, RETURN (returns 1 zero byte from mem[0])
        // Bytecode: 60 01 60 00 f3 (5 bytes)
        let creator_code = vec![
            0x64, 0x60, 0x01, 0x60, 0x00, 0xf3, // PUSH5 initcode
            0x60, 0x00, 0x52, // MSTORE at 0 (right-aligned at offset 27..32)
            0x60, 0x05, // size = 5
            0x60, 0x1b, // offset = 27
            0x60, 0x00, // value = 0
            0xf0, // CREATE
            0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3,
        ];
        setup_contract(&mut state, creator_addr, creator_code.clone());
        let (l, _) = run_dual_diff(
            &mut state,
            &env,
            &spec,
            call_params(sender, creator_addr, creator_code),
        );
        assert_ne!(U256::from_big_endian(&l.unwrap().return_data), U256::zero());
    }

    #[test]
    #[should_panic(expected = "DualDiff mismatch")]
    fn compare_frame_results_panics_on_gas_mismatch() {
        let params = call_params(
            Address::from_low_u64_be(1),
            Address::from_low_u64_be(2),
            Vec::new(),
        );
        let mk = |gas: u64| {
            Ok(FrameReturn {
                space: Space::Ethereum,
                gas_left: U256::from(gas),
                apply_state: true,
                return_data: ReturnData::empty(),
                create_address: None,
                substate: Some(Substate::new()),
            })
        };
        compare_frame_results(&mk(100), &mk(99), &params);
    }

    #[test]
    #[should_panic(expected = "DualDiff mismatch")]
    fn compare_frame_results_panics_on_refund_mismatch() {
        let params = call_params(
            Address::from_low_u64_be(1),
            Address::from_low_u64_be(2),
            Vec::new(),
        );
        let mk = |refund: i128| {
            let mut s = Substate::new();
            s.refund_gas = refund;
            Ok(FrameReturn {
                space: Space::Ethereum,
                gas_left: U256::from(100u64),
                apply_state: true,
                return_data: ReturnData::empty(),
                create_address: None,
                substate: Some(s),
            })
        };
        compare_frame_results(&mk(4800), &mk(9600), &params);
    }

    #[test]
    fn compare_frame_results_allows_exceptional_halt_precedence_diff() {
        let params = call_params(
            Address::from_low_u64_be(1),
            Address::from_low_u64_be(2),
            Vec::new(),
        );
        let legacy: FrameResult = Err(vm::Error::StackUnderflow {
            instruction: "ADD",
            wanted: 2,
            on_stack: 0,
        });
        let revm: FrameResult = Err(vm::Error::OutOfGas);
        compare_frame_results(&legacy, &revm, &params);
    }

    #[test]
    #[should_panic(expected = "DualDiff error variant mismatch")]
    fn compare_frame_results_panics_on_non_halt_error_mismatch() {
        let params = call_params(
            Address::from_low_u64_be(1),
            Address::from_low_u64_be(2),
            Vec::new(),
        );
        let legacy: FrameResult =
            Err(vm::Error::NonceOverflow(Address::from_low_u64_be(1)));
        let revm: FrameResult = Err(vm::Error::OutOfGas);
        compare_frame_results(&legacy, &revm, &params);
    }

    fn space_call_params(
        space: Space, sender: Address, target: Address, code: Vec<u8>,
    ) -> ActionParams {
        let mut p = call_params(sender, target, code);
        p.space = space;
        p
    }

    fn setup_space_contract(
        state: &mut State, space: Space, addr: Address, code: Vec<u8>,
    ) {
        let ws = addr.with_space(space);
        state.new_contract_with_code(&ws, U256::zero()).unwrap();
        state
            .init_code(&ws, code, Address::zero(), MOCK_TX_HASH)
            .unwrap();
    }

    #[test]
    fn dual_diff_historical_cips_and_dual_space() {
        let sender = Address::from_low_u64_be(0x1010);
        let mut env = make_env();
        env.number = 123;
        env.epoch_height = 456;

        let mut state = get_state_for_genesis_write();
        state
            .add_balance(&sender.with_native_space(), &U256::from(10_000_000u64))
            .unwrap();
        state
            .add_balance(&sender.with_evm_space(), &U256::from(10_000_000u64))
            .unwrap();

        // 1. Genesis Core Space: EIP-2315 + pre-CIP-645 SLOAD/BALANCE/NUMBER/CREATE
        let mut genesis_spec = Spec::genesis_spec();
        genesis_spec.overwrite_gas_plan_by_cip();
        let sub_addr = Address::from_low_u64_be(0x4001);
        let sub_code = vec![0x60, 0x04, 0x5e, 0x00, 0x5c, 0x5d];
        setup_space_contract(&mut state, Space::Native, sub_addr, sub_code.clone());
        let (l, _) = run_dual_diff(
            &mut state,
            &env,
            &genesis_spec,
            space_call_params(Space::Native, sender, sub_addr, sub_code),
        );
        assert!(l.is_ok());

        let core_ops_addr = Address::from_low_u64_be(0x4002);
        // NUMBER, BALANCE(self), SLOAD(0), CREATE(0,0,1), MSTORE, RETURN
        let core_ops_code = vec![
            0x43, 0x30, 0x31, 0x01, 0x60, 0x00, 0x54, 0x01, 0x60, 0x01, 0x60,
            0x00, 0x60, 0x00, 0xf0, 0x01, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60,
            0x00, 0xf3,
        ];
        setup_space_contract(
            &mut state,
            Space::Native,
            core_ops_addr,
            core_ops_code.clone(),
        );
        let (l, _) = run_dual_diff(
            &mut state,
            &env,
            &genesis_spec,
            space_call_params(
                Space::Native,
                sender,
                core_ops_addr,
                core_ops_code,
            ),
        );
        assert!(l.is_ok());

        // 2. CIP-119 (PUSH0 enabled vs disabled)
        let push0_addr = Address::from_low_u64_be(0x4003);
        let push0_code = vec![0x5f, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3];
        setup_space_contract(
            &mut state,
            Space::Native,
            push0_addr,
            push0_code.clone(),
        );
        let (l, _) = run_dual_diff(
            &mut state,
            &env,
            &genesis_spec,
            space_call_params(Space::Native, sender, push0_addr, push0_code.clone()),
        );
        assert!(l.is_err());
        let mut cip119_spec = genesis_spec.clone();
        cip119_spec.cip119 = true;
        let (l, _) = run_dual_diff(
            &mut state,
            &env,
            &cip119_spec,
            space_call_params(Space::Native, sender, push0_addr, push0_code),
        );
        assert!(l.is_ok());

        // 3. Cancun pre-CIP-154/pre-CIP-645 vs post-CIP-154/pre-CIP-645
        let mut cancun_pre = Spec::genesis_spec();
        cancun_pre.cip119 = true;
        cancun_pre.cip1559 = true;
        cancun_pre.cancun_opcodes = true;
        cancun_pre.cip154 = false;
        cancun_pre.overwrite_gas_plan_by_cip();

        let tload_addr = Address::from_low_u64_be(0x4004);
        // SSTORE(0, 9), TSTORE(0, 42), TLOAD(0), MCOPY(0, 64, 32), BASEFEE, RETURN
        let tload_code = vec![
            0x60, 0x09, 0x60, 0x00, 0x55, 0x60, 0x2a, 0x60, 0x00, 0x5d, 0x60,
            0x00, 0x5c, 0x60, 0x20, 0x60, 0x40, 0x60, 0x00, 0x5e, 0x48, 0x01,
            0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3,
        ];
        setup_space_contract(
            &mut state,
            Space::Ethereum,
            tload_addr,
            tload_code.clone(),
        );
        let (l, _) = run_dual_diff(
            &mut state,
            &env,
            &cancun_pre,
            space_call_params(Space::Ethereum, sender, tload_addr, tload_code.clone()),
        );
        assert!(l.is_ok());
        let mut cancun_post154 = cancun_pre.clone();
        cancun_post154.cip154 = true;
        let (l, _) = run_dual_diff(
            &mut state,
            &env,
            &cancun_post154,
            space_call_params(Space::Ethereum, sender, tload_addr, tload_code),
        );
        assert!(l.is_ok());

        // 4. Post-CIP-645 with align_evm = false (evm_gas_ratio = 2) on both spaces
        let mut cip645_spec = make_espace_cancun_spec();
        cip645_spec.align_evm = false;
        cip645_spec.evm_gas_ratio = 2;
        cip645_spec.overwrite_gas_plan_by_cip();
        let es_addr = Address::from_low_u64_be(0x4005);
        // NUMBER, SSTORE(0, 5), SLOAD(0), EXTCODESIZE(self), EXTCODEHASH(0x9999), RETURN
        let es_code = vec![
            0x43, 0x60, 0x05, 0x60, 0x00, 0x55, 0x60, 0x00, 0x54, 0x01, 0x30,
            0x3b, 0x01, 0x61, 0x99, 0x99, 0x3f, 0x01, 0x60, 0x00, 0x52, 0x60,
            0x20, 0x60, 0x00, 0xf3,
        ];
        setup_space_contract(&mut state, Space::Native, es_addr, es_code.clone());
        setup_space_contract(
            &mut state,
            Space::Ethereum,
            es_addr,
            es_code.clone(),
        );
        let (l, _) = run_dual_diff(
            &mut state,
            &env,
            &cip645_spec,
            space_call_params(Space::Native, sender, es_addr, es_code.clone()),
        );
        assert!(l.is_ok());
        let (l, _) = run_dual_diff(
            &mut state,
            &env,
            &cip645_spec,
            space_call_params(Space::Ethereum, sender, es_addr, es_code),
        );
        assert!(l.is_ok());

        // 5. CIP-7702 skipped call delegation warming (false and true)
        let delegator = Address::from_low_u64_be(0x4010);
        let delegate_target = Address::from_low_u64_be(0x4011);
        let mut del_code = vec![0xef, 0x01, 0x00];
        del_code.extend_from_slice(&delegate_target.0);
        setup_space_contract(&mut state, Space::Ethereum, delegator, del_code);
        setup_space_contract(
            &mut state,
            Space::Ethereum,
            delegate_target,
            vec![0x00],
        );
        let skip_caller = Address::from_low_u64_be(0x4012);
        // First CALL to delegator with value > balance (skipped!), then BALANCE(delegate_target)
        let skip_code = vec![
            0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x01, 0x61,
            0x40, 0x10, 0x61, 0x50, 0x00, 0xf1, 0x50, 0x61, 0x40, 0x11, 0x31,
            0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3,
        ];
        setup_space_contract(
            &mut state,
            Space::Ethereum,
            skip_caller,
            skip_code.clone(),
        );
        let mut spec_7702 = make_espace_cancun_spec();
        spec_7702.cip7702 = true;
        spec_7702.warm_skipped_call_delegation = false;
        let (l, _) = run_dual_diff(
            &mut state,
            &env,
            &spec_7702,
            space_call_params(
                Space::Ethereum,
                sender,
                skip_caller,
                skip_code.clone(),
            ),
        );
        assert!(l.is_ok());
        spec_7702.warm_skipped_call_delegation = true;
        let (l, _) = run_dual_diff(
            &mut state,
            &env,
            &spec_7702,
            space_call_params(Space::Ethereum, sender, skip_caller, skip_code),
        );
        assert!(l.is_ok());

        // 6. CIP-166 (CLZ)
        let mut osaka_spec = spec_7702;
        osaka_spec.cip166 = true;
        let clz_addr = Address::from_low_u64_be(0x4020);
        let clz_code = vec![
            0x60, 0x08, 0x1e, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3,
        ];
        setup_space_contract(
            &mut state,
            Space::Ethereum,
            clz_addr,
            clz_code.clone(),
        );
        let (l, _) = run_dual_diff(
            &mut state,
            &env,
            &osaka_spec,
            space_call_params(Space::Ethereum, sender, clz_addr, clz_code),
        );
        assert_eq!(U256::from_big_endian(&l.unwrap().return_data), U256::from(252u64));
    }
}
