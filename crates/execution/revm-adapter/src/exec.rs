// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use crate::{
    bytecode_cache::BytecodeCache,
    convert::{
        addr_from_revm, addr_to_revm, revm_u256_to_h256_be, u256_from_revm,
        u256_to_gas_u64, u256_to_revm,
    },
    error::map_instruction_result,
    host::RevmHost,
    spec_map::spec_to_revm_spec_id,
    tracer_bridge::{RevmInterpreterInfo, TraceScratch},
};
use alloy_primitives::{Bytes, U256 as RevmU256};
use cfx_types::{CreateContractAddressType, Space, U256};
use cfx_vm_types::{
    self as vm, ActionParams, CallType, Context, ContractCreateResult,
    ExecTrapResult, GasLeft, MessageCallResult, ResumeCall, ResumeCreate,
    ReturnData, Spec, TrapError, TrapKind, TrapResult,
};
use revm_interpreter::{
    interpreter::{EthInterpreter, ExtBytecode, InputsImpl, SharedMemory},
    interpreter_types::{Jumps, LoopControl, MemoryTr},
    CallInput, CallScheme, CreateScheme, FrameInput, InstructionResult,
    Interpreter, InterpreterAction,
};
use std::ops::Range;

/// Extended per-frame state attached to REVM's interpreter.
#[derive(Default, Debug, Clone)]
pub struct CfxInterpreterExt {
    pub last_opcode: Option<u8>,
}

/// Wire type pairing REVM's standard Ethereum interpreter components with
/// [`CfxInterpreterExt`].
pub type CfxWire = EthInterpreter<CfxInterpreterExt>;

/// Conflux [`vm::Exec`] implementation backed by REVM's interpreter.
pub struct RevmExec {
    interpreter: Interpreter<CfxWire>,
    params: ActionParams,
    depth: usize,
    pending_call_return_range: Option<Range<usize>>,
    pending_create_gas_limit: u64,
}

// SAFETY:
// 1. Each `RevmExec` allocates its own private `SharedMemory::new()` and never
//    clones or shares that `SharedMemory` handle outside this struct, so the
//    internal `Rc<RefCell<Vec<u8>>>` always has strong count 1 and cannot be
//    accessed concurrently from another thread.
// 2. `ExtBytecode`'s raw `instruction_pointer` always points into the owned
//    immutable `Bytes` buffer stored inside `ExtBytecode::base`.
// 3. All other fields are `Send`. (`RevmExec` is `Send`, intentionally not
//    `Sync`.)
unsafe impl Send for RevmExec {}

impl RevmExec {
    pub fn new(
        params: ActionParams, spec: &Spec, depth: usize, cache: &BytecodeCache,
    ) -> Self {
        let code_slice = params.code.as_deref().map_or(&[][..], |b| b);
        let code_hash = if code_slice.is_empty() {
            None
        } else {
            Some(params.code_hash)
        };
        let bytecode = (*cache.get_or_analyze(code_hash, code_slice)).clone();
        let ext_bytecode = ExtBytecode::new(bytecode);

        let input = InputsImpl {
            target_address: addr_to_revm(params.address),
            caller_address: addr_to_revm(params.sender),
            bytecode_address: Some(addr_to_revm(params.code_address)),
            input: CallInput::Bytes(Bytes::copy_from_slice(
                params.data.as_deref().map_or(&[][..], |b| b),
            )),
            call_value: u256_to_revm(params.value.value()),
        };

        let spec_id = spec_to_revm_spec_id(spec);
        let gas_limit = u256_to_gas_u64(params.gas);

        // `is_static` is refreshed from `context.is_static_or_reentrancy()` in
        // `exec()` because `VmFactory::create` does not receive it.
        let interpreter = Interpreter::new(
            SharedMemory::new(),
            ext_bytecode,
            input,
            false,
            spec_id,
            gas_limit,
        );

        Self {
            interpreter,
            params,
            depth,
            pending_call_return_range: None,
            pending_create_gas_limit: 0,
        }
    }

    fn write_call_return_memory(
        &mut self, range: &Range<usize>, data: &[u8],
    ) {
        let copy_len = std::cmp::min(range.len(), data.len());
        if copy_len > 0 {
            self.interpreter.memory.set(range.start, &data[..copy_len]);
        }
    }

    fn apply_call_result(
        &mut self, range: &Range<usize>, result: MessageCallResult,
    ) {
        match result {
            MessageCallResult::Success(gas_left, data) => {
                self.write_call_return_memory(range, &data);
                self.interpreter.return_data.0 = Bytes::copy_from_slice(&data);
                self.interpreter.gas.erase_cost(u256_to_gas_u64(gas_left));
                let _ = self.interpreter.stack.push(RevmU256::from(1));
            }
            MessageCallResult::Reverted(gas_left, data) => {
                self.write_call_return_memory(range, &data);
                self.interpreter.return_data.0 = Bytes::copy_from_slice(&data);
                self.interpreter.gas.erase_cost(u256_to_gas_u64(gas_left));
                let _ = self.interpreter.stack.push(RevmU256::ZERO);
            }
            MessageCallResult::Failed(_) => {
                self.interpreter.return_data.0.clear();
                let _ = self.interpreter.stack.push(RevmU256::ZERO);
            }
        }
    }

    fn apply_create_result(
        &mut self, gas_limit: u64, result: ContractCreateResult,
    ) {
        match result {
            ContractCreateResult::Created(addr, gas_left) => {
                self.interpreter.return_data.0.clear();
                self.interpreter.gas.erase_cost(u256_to_gas_u64(gas_left));
                let _ = self
                    .interpreter
                    .stack
                    .push(addr_to_revm(addr).into_word().into());
            }
            ContractCreateResult::Reverted(gas_left, data) => {
                self.interpreter.return_data.0 = Bytes::copy_from_slice(&data);
                self.interpreter.gas.erase_cost(u256_to_gas_u64(gas_left));
                let _ = self.interpreter.stack.push(RevmU256::ZERO);
            }
            ContractCreateResult::Failed(err) => {
                if matches!(err, vm::Error::NonceOverflow(_)) {
                    self.interpreter.gas.erase_cost(gas_limit);
                }
                self.interpreter.return_data.0.clear();
                let _ = self.interpreter.stack.push(RevmU256::ZERO);
            }
        }
    }

    fn run_interpreter_action(
        &mut self, context: &mut dyn Context,
    ) -> (InterpreterAction, Option<vm::Error>) {
        let table = crate::instructions::cfx_instruction_table::<RevmHost<'_>>();
        let mut host = RevmHost::new(context, &self.params);

        let action = if host.context.opcode_trace_enabled() {
            let mut scratch = TraceScratch::default();
            while self.interpreter.bytecode.is_not_end() {
                let pc = self.interpreter.bytecode.pc() as u64;
                let opcode = self.interpreter.bytecode.opcode();
                self.interpreter.extend.last_opcode = Some(opcode);

                scratch.snapshot(&self.interpreter);
                {
                    let info = RevmInterpreterInfo::with_pc_and_opcode(
                        &self.interpreter,
                        &scratch,
                        self.params.address,
                        pc,
                        opcode,
                    );
                    host.context.trace_step(&info);
                }

                self.interpreter.step(&table, &mut host);

                scratch.snapshot(&self.interpreter);
                {
                    let info = RevmInterpreterInfo::with_pc_and_opcode(
                        &self.interpreter,
                        &scratch,
                        self.params.address,
                        pc,
                        opcode,
                    );
                    host.context.trace_step_end(&info);
                }
            }
            self.interpreter.take_next_action()
        } else {
            self.interpreter.run_plain(&table, &mut host)
        };

        let pending_err = host.take_pending_error();
        (action, pending_err)
    }
}

impl vm::Exec for RevmExec {
    fn exec(
        mut self: Box<Self>, context: &mut dyn Context,
    ) -> ExecTrapResult<GasLeft> {
        self.interpreter.runtime_flag.is_static =
            context.is_static_or_reentrancy();

        loop {
            let (action, pending_err) = self.run_interpreter_action(context);

            match action {
                InterpreterAction::Return(res) => {
                    if res.result == InstructionResult::FatalExternalError {
                        let err = pending_err.unwrap_or(vm::Error::OutOfGas);
                        return TrapResult::Return(Err(err));
                    }

                    return match res.result {
                        InstructionResult::Stop
                        | InstructionResult::SelfDestruct => {
                            TrapResult::Return(Ok(GasLeft::Known(U256::from(
                                res.gas.remaining(),
                            ))))
                        }
                        InstructionResult::Return => {
                            let data = res.output.to_vec();
                            let len = data.len();
                            TrapResult::Return(Ok(GasLeft::NeedsReturn {
                                gas_left: U256::from(res.gas.remaining()),
                                data: ReturnData::new(data, 0, len),
                                apply_state: true,
                            }))
                        }
                        InstructionResult::Revert => {
                            let data = res.output.to_vec();
                            let len = data.len();
                            TrapResult::Return(Ok(GasLeft::NeedsReturn {
                                gas_left: U256::from(res.gas.remaining()),
                                data: ReturnData::new(data, 0, len),
                                apply_state: false,
                            }))
                        }
                        other => TrapResult::Return(Err(
                            map_instruction_result(
                                other,
                                self.interpreter.extend.last_opcode,
                            ),
                        )),
                    };
                }

                InterpreterAction::NewFrame(FrameInput::Call(call_inputs)) => {
                    // Clear return data buffer before starting/skipping call.
                    self.interpreter.return_data.0.clear();

                    let input_bytes: Vec<u8> = match &call_inputs.input {
                        CallInput::Bytes(b) => b.to_vec(),
                        CallInput::SharedBuffer(range) => {
                            if range.is_empty() {
                                Vec::new()
                            } else {
                                self.interpreter
                                    .memory
                                    .global_slice(range.clone())
                                    .to_vec()
                            }
                        }
                    };

                    let code_address =
                        addr_from_revm(call_inputs.bytecode_address);
                    let (sender, receiver, value_opt, call_type) =
                        match call_inputs.scheme {
                            CallScheme::Call => (
                                self.params.address,
                                code_address,
                                Some(u256_from_revm(
                                    call_inputs
                                        .transfer_value()
                                        .unwrap_or_default(),
                                )),
                                CallType::Call,
                            ),
                            CallScheme::CallCode => (
                                self.params.address,
                                self.params.address,
                                Some(u256_from_revm(
                                    call_inputs
                                        .transfer_value()
                                        .unwrap_or_default(),
                                )),
                                CallType::CallCode,
                            ),
                            CallScheme::DelegateCall => (
                                self.params.sender,
                                self.params.address,
                                None,
                                CallType::DelegateCall,
                            ),
                            CallScheme::StaticCall => (
                                self.params.address,
                                code_address,
                                Some(U256::zero()),
                                CallType::StaticCall,
                            ),
                        };

                    let has_balance = match value_opt {
                        Some(v) if !v.is_zero() => {
                            match context.origin_balance() {
                                Ok(bal) => bal >= v,
                                Err(e) => return TrapResult::Return(Err(e)),
                            }
                        }
                        _ => true,
                    };

                    let valid_address = context.space() != Space::Native
                        || context.spec().is_valid_address(&code_address);

                    if !has_balance
                        || self.depth >= context.spec().max_depth
                        || !valid_address
                    {
                        if let Err(e) =
                            context.warm_skipped_call_delegation(&code_address)
                        {
                            return TrapResult::Return(Err(e));
                        }
                        self.interpreter.gas.erase_cost(call_inputs.gas_limit);
                        self.interpreter.return_data.0.clear();
                        let _ = self.interpreter.stack.push(RevmU256::ZERO);
                        continue;
                    }

                    let call_res = match context.call(
                        &U256::from(call_inputs.gas_limit),
                        &sender,
                        &receiver,
                        value_opt,
                        &input_bytes,
                        &code_address,
                        call_type,
                    ) {
                        Ok(r) => r,
                        Err(db_err) => {
                            return TrapResult::Return(Err(db_err.into()));
                        }
                    };

                    match call_res {
                        Err(TrapKind::Call(sub_params)) => {
                            self.pending_call_return_range =
                                Some(call_inputs.return_memory_offset.clone());
                            return TrapResult::SubCallCreate(TrapError::Call(
                                sub_params, self,
                            ));
                        }
                        Err(TrapKind::Create(_)) => {
                            unreachable!("context.call returned TrapKind::Create")
                        }
                        Ok(msg_res) => {
                            self.apply_call_result(
                                &call_inputs.return_memory_offset,
                                msg_res,
                            );
                            continue;
                        }
                    }
                }

                InterpreterAction::NewFrame(FrameInput::Create(
                    create_inputs,
                )) => {
                    // Clear return data buffer before starting/skipping create.
                    self.interpreter.return_data.0.clear();

                    let value_u256 = u256_from_revm(create_inputs.value);
                    let has_balance = if value_u256.is_zero() {
                        true
                    } else {
                        match context.origin_balance() {
                            Ok(bal) => bal >= value_u256,
                            Err(e) => return TrapResult::Return(Err(e)),
                        }
                    };

                    if !has_balance || self.depth >= context.spec().max_depth {
                        self.interpreter.gas.erase_cost(create_inputs.gas_limit);
                        self.interpreter.return_data.0.clear();
                        let _ = self.interpreter.stack.push(RevmU256::ZERO);
                        continue;
                    }

                    let address_scheme = match create_inputs.scheme {
                        CreateScheme::Create => match context.space() {
                            Space::Native => CreateContractAddressType::FromSenderNonceAndCodeHash,
                            Space::Ethereum => CreateContractAddressType::FromSenderNonce,
                        },
                        CreateScheme::Create2 { salt } => {
                            CreateContractAddressType::FromSenderSaltAndCodeHash(
                                revm_u256_to_h256_be(salt),
                            )
                        }
                        CreateScheme::Custom { .. } => {
                            unreachable!("CreateScheme::Custom is unused")
                        }
                    };

                    let create_res = match context.create(
                        &U256::from(create_inputs.gas_limit),
                        &value_u256,
                        create_inputs.init_code.as_ref(),
                        address_scheme,
                    ) {
                        Ok(r) => r,
                        Err(db_err) => {
                            return TrapResult::Return(Err(db_err.into()));
                        }
                    };

                    match create_res {
                        Err(TrapKind::Create(sub_params)) => {
                            self.pending_create_gas_limit =
                                create_inputs.gas_limit;
                            return TrapResult::SubCallCreate(
                                TrapError::Create(sub_params, self),
                            );
                        }
                        Err(TrapKind::Call(_)) => {
                            unreachable!(
                                "context.create returned TrapKind::Call"
                            )
                        }
                        Ok(res) => {
                            self.apply_create_result(
                                create_inputs.gas_limit,
                                res,
                            );
                            continue;
                        }
                    }
                }
                InterpreterAction::NewFrame(FrameInput::Empty) => {
                    unreachable!("unexpected FrameInput::Empty")
                }
            }
        }
    }
}

impl ResumeCall for RevmExec {
    fn resume_call(
        mut self: Box<Self>, result: MessageCallResult,
    ) -> Box<dyn vm::Exec> {
        let range = self.pending_call_return_range.take().unwrap_or(0..0);
        self.apply_call_result(&range, result);
        self
    }
}

impl ResumeCreate for RevmExec {
    fn resume_create(
        mut self: Box<Self>, result: ContractCreateResult,
    ) -> Box<dyn vm::Exec> {
        let gas_limit = self.pending_create_gas_limit;
        self.pending_create_gas_limit = 0;
        self.apply_create_result(gas_limit, result);
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::RevmFactory;
    use cfx_bytes::Bytes as CfxBytes;
    use cfx_db_errors::statedb::Result as DbResult;
    use cfx_types::{Address, H256};
    use cfx_vm_types::{ActionValue, CreateType, Env, ParamsType};
    use keccak_hash::keccak;
    use std::{collections::HashMap, sync::Arc};

    struct TestContext {
        space: Space,
        spec: Spec,
        env: Env,
        store: HashMap<Vec<u8>, U256>,
        origin_store: HashMap<Vec<u8>, U256>,
        warm_slots: std::collections::HashSet<H256>,
        balances: HashMap<Address, U256>,
        refunds: i128,
        origin_address: Address,
        is_static: bool,
        depth: usize,
        warm_delegation_calls: Vec<Address>,
        call_count: usize,
        last_call_gas: Option<U256>,
    }

    impl TestContext {
        fn new(space: Space) -> Self {
            let mut spec = Spec::new_spec_for_test();
            spec.cip645.eip_cold_warm_access = true;
            spec.cip645.eip_sstore_and_refund_gas = true;
            spec.cancun_opcodes = true;
            spec.cip119 = true;
            spec.cip1559 = true;
            let origin_address = Address::from_low_u64_be(0x1000);
            let mut env = Env::default();
            env.number = 100;
            env.epoch_height = 100;
            env.chain_id.insert(Space::Native, 1029);
            env.chain_id.insert(Space::Ethereum, 1030);
            Self {
                space,
                spec,
                env,
                store: HashMap::new(),
                origin_store: HashMap::new(),
                warm_slots: std::collections::HashSet::new(),
                balances: HashMap::new(),
                refunds: 0,
                origin_address,
                is_static: false,
                depth: 0,
                warm_delegation_calls: Vec::new(),
                call_count: 0,
                last_call_gas: None,
            }
        }
    }

    impl Context for TestContext {
        fn storage_at(&self, key: &[u8]) -> vm::Result<U256> {
            Ok(self.store.get(key).copied().unwrap_or_default())
        }

        fn origin_storage_at(&self, key: &[u8]) -> vm::Result<Option<U256>> {
            Ok(Some(self.origin_store.get(key).copied().unwrap_or_default()))
        }

        fn set_storage(&mut self, key: Vec<u8>, value: U256) -> vm::Result<()> {
            if self.is_static {
                return Err(vm::Error::MutableCallInStaticContext);
            }
            self.warm_slots.insert(H256::from_slice(&key));
            self.store.insert(key, value);
            Ok(())
        }

        fn transient_storage_at(&self, _key: &[u8]) -> vm::Result<U256> {
            Ok(U256::zero())
        }

        fn transient_set_storage(
            &mut self, _key: Vec<u8>, _value: U256,
        ) -> vm::Result<()> {
            Ok(())
        }

        fn exists(&self, addr: &Address) -> vm::Result<bool> {
            Ok(self.balances.contains_key(addr))
        }

        fn exists_and_not_null(&self, addr: &Address) -> vm::Result<bool> {
            Ok(self.balances.get(addr).map_or(false, |b| !b.is_zero()))
        }

        fn origin_balance(&self) -> vm::Result<U256> {
            Ok(self
                .balances
                .get(&self.origin_address)
                .copied()
                .unwrap_or_default())
        }

        fn balance(&self, addr: &Address) -> vm::Result<U256> {
            Ok(self.balances.get(addr).copied().unwrap_or_default())
        }

        fn blockhash(&mut self, _number: &U256) -> vm::Result<H256> {
            Ok(H256::from_low_u64_be(0xdead))
        }

        fn create(
            &mut self, _gas: &U256, _value: &U256, _code: &[u8],
            _address: CreateContractAddressType,
        ) -> DbResult<std::result::Result<ContractCreateResult, TrapKind>>
        {
            Ok(Ok(ContractCreateResult::Failed(vm::Error::OutOfGas)))
        }

        fn call(
            &mut self, gas: &U256, _sender: &Address, _receiver: &Address,
            _value: Option<U256>, _data: &[u8], _code_address: &Address,
            _call_type: CallType,
        ) -> DbResult<std::result::Result<MessageCallResult, TrapKind>>
        {
            self.call_count += 1;
            self.last_call_gas = Some(*gas);
            Ok(Ok(MessageCallResult::Success(*gas, ReturnData::empty())))
        }

        fn extcode(&self, _addr: &Address) -> vm::Result<Option<Arc<CfxBytes>>>
        {
            Ok(None)
        }

        fn extcodehash(&self, _addr: &Address) -> vm::Result<H256> {
            Ok(H256::zero())
        }

        fn extcodesize(&self, _addr: &Address) -> vm::Result<usize> { Ok(0) }

        fn log(&mut self, _topics: Vec<H256>, _data: &[u8]) -> vm::Result<()> {
            if self.is_static {
                return Err(vm::Error::MutableCallInStaticContext);
            }
            Ok(())
        }

        fn refund(&mut self, refund_gas: i64) {
            self.refunds += refund_gas as i128;
        }

        fn ret(
            self, gas: &U256, _data: &ReturnData, _apply_state: bool,
        ) -> vm::Result<U256> {
            Ok(*gas)
        }

        fn suicide(&mut self, _refund_address: &Address) -> vm::Result<()> {
            if self.is_static {
                return Err(vm::Error::MutableCallInStaticContext);
            }
            Ok(())
        }

        fn spec(&self) -> &Spec { &self.spec }
        fn env(&self) -> &Env { &self.env }
        fn chain_id(&self) -> u64 { self.env.chain_id[&self.space] as u64 }
        fn space(&self) -> Space { self.space }
        fn depth(&self) -> usize { self.depth }
        fn is_warm_account(&self, _account: Address) -> bool { false }

        fn warm_skipped_call_delegation(
            &self, _authority: &Address,
        ) -> vm::Result<()> {
            let _ = &self.warm_delegation_calls;
            Ok(())
        }

        fn is_warm_storage_entry(&self, key: &H256) -> vm::Result<bool> {
            Ok(self.warm_slots.contains(key))
        }

        fn is_static(&self) -> bool { self.is_static }
        fn is_static_or_reentrancy(&self) -> bool { self.is_static }

        fn blockhash_source(&self) -> vm::BlockHashSource {
            vm::BlockHashSource::Env
        }
    }

    fn make_params(code: Vec<u8>, gas: u64, space: Space) -> ActionParams {
        let addr = Address::from_low_u64_be(0x1000);
        let sender = Address::from_low_u64_be(0x2000);
        ActionParams {
            space,
            code_address: addr,
            code_hash: keccak(&code),
            address: addr,
            sender,
            original_sender: sender,
            storage_owner: sender,
            gas: U256::from(gas),
            gas_price: U256::from(1u64),
            value: ActionValue::Transfer(U256::zero()),
            code: Some(Arc::new(code)),
            data: Some(Vec::new()),
            call_type: CallType::Call,
            create_type: CreateType::None,
            params_type: ParamsType::Separate,
        }
    }

    #[test]
    fn executes_arithmetic_and_return() {
        // PUSH1 2, PUSH1 3, ADD, PUSH1 0, MSTORE, PUSH1 32, PUSH1 0, RETURN
        let code = vec![
            0x60, 0x02, 0x60, 0x03, 0x01, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60,
            0x00, 0xf3,
        ];
        let mut ctx = TestContext::new(Space::Ethereum);
        let factory = RevmFactory::new(64);
        let exec = factory.create(make_params(code, 100_000, Space::Ethereum), &ctx.spec, 0);
        match exec.exec(&mut ctx) {
            TrapResult::Return(Ok(GasLeft::NeedsReturn {
                gas_left,
                data,
                apply_state,
            })) => {
                assert!(apply_state);
                assert!(gas_left < U256::from(100_000u64));
                assert_eq!(data.len(), 32);
                assert_eq!(U256::from_big_endian(&data), U256::from(5u64));
            }
            other => panic!("unexpected result: {:?}", matches!(other, TrapResult::Return(_))),
        }
    }

    #[test]
    fn sstore_refund_routed_once_to_context() {
        // Clear non-zero slot 0 from 7 -> 0:
        // PUSH1 0, PUSH1 0, SSTORE, STOP
        let code = vec![0x60, 0x00, 0x60, 0x00, 0x55, 0x00];
        let mut ctx = TestContext::new(Space::Ethereum);
        let key = vec![0u8; 32];
        ctx.store.insert(key.clone(), U256::from(7u64));
        ctx.origin_store.insert(key.clone(), U256::from(7u64));

        let factory = RevmFactory::new(64);
        let exec = factory.create(make_params(code, 100_000, Space::Ethereum), &ctx.spec, 0);
        match exec.exec(&mut ctx) {
            TrapResult::Return(Ok(GasLeft::Known(_))) => {
                assert_eq!(ctx.store.get(&key), Some(&U256::zero()));
                let expected_refund = (ctx.spec.sstore_reset_gas
                    + ctx.spec.access_list_storage_key_gas)
                    as i128;
                assert_eq!(ctx.refunds, expected_refund);
            }
            _ => panic!("expected successful STOP"),
        }
    }

    #[test]
    fn revert_preserves_data_and_sets_apply_state_false() {
        // PUSH1 0x42, PUSH1 0, MSTORE8, PUSH1 1, PUSH1 0, REVERT
        let code = vec![
            0x60, 0x42, 0x60, 0x00, 0x53, 0x60, 0x01, 0x60, 0x00, 0xfd,
        ];
        let mut ctx = TestContext::new(Space::Ethereum);
        let factory = RevmFactory::new(64);
        let exec = factory.create(make_params(code, 100_000, Space::Ethereum), &ctx.spec, 0);
        match exec.exec(&mut ctx) {
            TrapResult::Return(Ok(GasLeft::NeedsReturn {
                data,
                apply_state,
                ..
            })) => {
                assert!(!apply_state);
                assert_eq!(&data[..], &[0x42]);
            }
            _ => panic!("expected REVERT"),
        }
    }

    #[test]
    fn static_context_rejects_sstore() {
        // PUSH1 1, PUSH1 0, SSTORE
        let code = vec![0x60, 0x01, 0x60, 0x00, 0x55];
        let mut ctx = TestContext::new(Space::Ethereum);
        ctx.is_static = true;
        let factory = RevmFactory::new(64);
        let exec = factory.create(make_params(code, 100_000, Space::Ethereum), &ctx.spec, 0);
        match exec.exec(&mut ctx) {
            TrapResult::Return(Err(err)) => {
                assert_eq!(err, vm::Error::MutableCallInStaticContext);
            }
            _ => panic!("expected MutableCallInStaticContext"),
        }
    }

    #[test]
    fn oog_maps_to_out_of_gas() {
        // PUSH1 1, PUSH1 2, ADD, STOP (needs 3+3+3 = 9 gas)
        let code = vec![0x60, 0x01, 0x60, 0x02, 0x01, 0x00];
        let mut ctx = TestContext::new(Space::Ethereum);
        let factory = RevmFactory::new(64);
        let exec = factory.create(make_params(code, 5, Space::Ethereum), &ctx.spec, 0);
        match exec.exec(&mut ctx) {
            TrapResult::Return(Err(err)) => {
                assert_eq!(err, vm::Error::OutOfGas);
            }
            _ => panic!("expected OutOfGas"),
        }
    }

    #[test]
    fn skipped_call_due_to_insufficient_balance_refunds_gas_and_pushes_zero() {
        // CALL(gas=50000, addr=0x3000, value=100, 0, 0, 0, 0)
        // Return stack top (success flag) in memory[0..32]
        let code = vec![
            0x60, 0x00, // retSize
            0x60, 0x00, // retOffset
            0x60, 0x00, // argsSize
            0x60, 0x00, // argsOffset
            0x60, 0x64, // value = 100
            0x61, 0x30, 0x00, // addr = 0x3000
            0x61, 0xc3, 0x50, // gas = 50000
            0xf1, // CALL
            0x60, 0x00, // offset = 0
            0x52, // MSTORE
            0x60, 0x20, // size = 32
            0x60, 0x00, // offset = 0
            0xf3, // RETURN
        ];
        let mut ctx = TestContext::new(Space::Ethereum);
        ctx.balances.insert(ctx.origin_address, U256::from(10u64));
        let factory = RevmFactory::new(64);
        let exec = factory.create(make_params(code, 200_000, Space::Ethereum), &ctx.spec, 0);
        match exec.exec(&mut ctx) {
            TrapResult::Return(Ok(GasLeft::NeedsReturn {
                gas_left,
                data,
                apply_state,
            })) => {
                assert!(apply_state);
                assert_eq!(ctx.call_count, 0);
                assert_eq!(U256::from_big_endian(&data), U256::zero());
                // Refunded call gas must leave far more than 200k - 50k.
                assert!(gas_left > U256::from(150_000u64));
            }
            _ => panic!("expected clean return with 0 flag"),
        }
    }
}
