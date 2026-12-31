// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use crate::{
    bytecode_cache::BytecodeCache,
    convert::{
        addr_from_revm, addr_to_revm, revm_u256_to_h256_be, split_gas_limit,
        u256_from_revm, u256_to_gas_u64, u256_to_revm,
    },
    error::{map_instruction_result, HaltContext},
    host::RevmHost,
    spec_map::spec_to_revm_spec_id,
    tracer_bridge::RevmInterpreterInfo,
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
use std::{ops::Range, sync::Arc};

/// Extended per-frame state attached to REVM's interpreter.
#[derive(Default, Debug)]
pub struct CfxInterpreterExt {
    pub last_opcode: Option<u8>,
    pub return_stack: Vec<usize>,
    pub sub_entrypoints:
        Option<Arc<crate::instructions::subroutine::SubJumpTable>>,
    pub custom_error: Option<vm::Error>,
}

/// Wire type pairing REVM's standard Ethereum interpreter components with
/// [`CfxInterpreterExt`].
pub type CfxWire = EthInterpreter<CfxInterpreterExt>;

/// Conflux [`vm::Exec`] implementation backed by REVM's interpreter.
pub struct RevmExec {
    interpreter: Interpreter<CfxWire>,
    params: ActionParams,
    depth: usize,
    /// Frame gas above `u64::MAX`. REVM meters gas as `u64`, so the excess is
    /// carried here and added back to every successful `gas_left` instead of
    /// being discarded.
    gas_reservoir: U256,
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
        mut params: ActionParams, spec: &Spec, depth: usize,
        cache: &BytecodeCache,
    ) -> Self {
        let code_slice = params.code.as_deref().map_or(&[][..], |b| b);
        let code_hash = if code_slice.is_empty() {
            None
        } else {
            Some(params.code_hash)
        };
        let bytecode = cache.get_or_analyze(code_hash, code_slice);
        let ext_bytecode = ExtBytecode::new(bytecode);

        // Move the calldata buffer into REVM instead of copying it: nothing
        // reads `params.data` after construction, so keeping both alive would
        // retain two copies per (possibly suspended) frame.
        let calldata = params.data.take().unwrap_or_default();
        let input = InputsImpl {
            target_address: addr_to_revm(params.address),
            caller_address: addr_to_revm(params.sender),
            bytecode_address: Some(addr_to_revm(params.code_address)),
            input: CallInput::Bytes(Bytes::from(calldata)),
            call_value: u256_to_revm(params.value.value()),
            depth,
        };

        let spec_id = spec_to_revm_spec_id(spec);
        let (gas_limit, gas_reservoir) = split_gas_limit(params.gas);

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
            gas_reservoir,
            pending_call_return_range: None,
            pending_create_gas_limit: 0,
        }
    }

    /// Remaining gas of this frame, including the unmetered reservoir.
    #[inline]
    fn total_gas_left(&self, metered_remaining: u64) -> U256 {
        U256::from(metered_remaining) + self.gas_reservoir
    }

    /// Interpreter state used to build detailed halt errors.
    fn halt_context(&self, context: &dyn Context) -> HaltContext {
        let opcode = self.interpreter.extend.last_opcode.or_else(|| {
            self.interpreter
                .bytecode
                .original_bytes()
                .get(self.interpreter.bytecode.pc().saturating_sub(1))
                .copied()
        });
        HaltContext {
            opcode,
            stack_len: self.interpreter.stack.len(),
            stack_limit: context.spec().stack_limit,
            cancun_opcodes: context.spec().cancun_opcodes,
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
        let gas_table = crate::instructions::cfx_gas_table();
        let mut host = RevmHost::new(context, &self.params);

        let action = if host.context.opcode_trace_enabled() {
            let original_len = self.interpreter.bytecode.original_bytes().len();
            while self.interpreter.bytecode.is_not_end() {
                let pc_usize = self.interpreter.bytecode.pc();
                if pc_usize >= original_len {
                    self.interpreter.halt(InstructionResult::Stop);
                    break;
                }
                let pc = pc_usize as u64;
                let opcode = self.interpreter.bytecode.opcode();
                self.interpreter.extend.last_opcode = Some(opcode);

                {
                    let info = RevmInterpreterInfo::with_pc_and_opcode(
                        &self.interpreter,
                        self.params.address,
                        pc,
                        opcode,
                    )
                    .with_gas_reservoir(self.gas_reservoir);
                    host.context.trace_step(&info);
                }

                if let Err(e) =
                    self.interpreter.step(&table, &gas_table, &mut host)
                {
                    if self.interpreter.bytecode.action().is_none() {
                        self.interpreter.halt(e);
                    }
                }

                {
                    let info = RevmInterpreterInfo::with_pc_and_opcode(
                        &self.interpreter,
                        self.params.address,
                        pc,
                        opcode,
                    )
                    .with_gas_reservoir(self.gas_reservoir);
                    host.context.trace_step_end(&info);
                }
            }
            self.interpreter.take_next_action()
        } else {
            self.interpreter.run_plain(&table, &gas_table, &mut host)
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

            // Instruction-level custom errors (EIP-2315, JUMP/JUMPI, ...)
            // take precedence; they are only set right before halting.
            if let InterpreterAction::Return(_) = &action {
                if let Some(err) = self.interpreter.extend.custom_error.take() {
                    return TrapResult::Return(Err(err));
                }
            }

            // Any host/state error recorded while running aborts the frame,
            // even if the instruction that hit it did not halt the interpreter
            // (e.g. REVM `Host` callbacks without a `Result` return).
            if let Some(err) = pending_err {
                return TrapResult::Return(Err(err));
            }

            match action {
                InterpreterAction::Return(res) => {
                    if res.result == InstructionResult::FatalExternalError {
                        return TrapResult::Return(Err(vm::Error::OutOfGas));
                    }

                    return match res.result {
                        InstructionResult::Stop
                        | InstructionResult::SelfDestruct => {
                            TrapResult::Return(Ok(GasLeft::Known(
                                self.total_gas_left(res.gas.remaining()),
                            )))
                        }
                        InstructionResult::Return => {
                            let data = res.output.to_vec();
                            let len = data.len();
                            TrapResult::Return(Ok(GasLeft::NeedsReturn {
                                gas_left: self
                                    .total_gas_left(res.gas.remaining()),
                                data: ReturnData::new(data, 0, len),
                                apply_state: true,
                            }))
                        }
                        InstructionResult::Revert => {
                            let data = res.output.to_vec();
                            let len = data.len();
                            TrapResult::Return(Ok(GasLeft::NeedsReturn {
                                gas_left: self
                                    .total_gas_left(res.gas.remaining()),
                                data: ReturnData::new(data, 0, len),
                                apply_state: false,
                            }))
                        }
                        other => {
                            let halt = self.halt_context(context);
                            TrapResult::Return(Err(map_instruction_result(
                                other, &halt,
                            )))
                        }
                    };
                }

                InterpreterAction::NewFrame(FrameInput::Call(call_inputs)) => {
                    // Clear return data buffer before starting/skipping call.
                    self.interpreter.return_data.0.clear();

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
                            match context.balance(&self.params.address) {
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

                    // Materialize the call input only after the skip checks,
                    // and borrow it straight from memory: `Context::call`
                    // copies it exactly once into `ActionParams.data`.
                    let call_res = {
                        let shared_input;
                        let input: &[u8] = match &call_inputs.input {
                            CallInput::Bytes(b) => b.as_ref(),
                            CallInput::SharedBuffer(range) if range.is_empty() => {
                                &[]
                            }
                            CallInput::SharedBuffer(range) => {
                                shared_input = self
                                    .interpreter
                                    .memory
                                    .global_slice(range.clone());
                                &shared_input
                            }
                        };
                        context.call(
                            &U256::from(call_inputs.gas_limit),
                            &sender,
                            &receiver,
                            value_opt,
                            input,
                            &code_address,
                            call_type,
                        )
                    };
                    let call_res = match call_res {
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

                    let value_u256 = u256_from_revm(create_inputs.value());
                    let has_balance = if value_u256.is_zero() {
                        true
                    } else {
                        match context.balance(&self.params.address) {
                            Ok(bal) => bal >= value_u256,
                            Err(e) => return TrapResult::Return(Err(e)),
                        }
                    };

                    if !has_balance || self.depth >= context.spec().max_depth {
                        self.interpreter.gas.erase_cost(create_inputs.gas_limit());
                        self.interpreter.return_data.0.clear();
                        let _ = self.interpreter.stack.push(RevmU256::ZERO);
                        continue;
                    }

                    let address_scheme = match create_inputs.scheme() {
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
                        &U256::from(create_inputs.gas_limit()),
                        &value_u256,
                        create_inputs.init_code().as_ref(),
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
                                create_inputs.gas_limit();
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
                                create_inputs.gas_limit(),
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
        transient_store: HashMap<Vec<u8>, U256>,
        warm_slots: std::collections::HashSet<H256>,
        balances: HashMap<Address, U256>,
        refunds: i128,
        origin_address: Address,
        is_static: bool,
        depth: usize,
        warm_delegation_calls: Vec<Address>,
        call_count: usize,
        last_call_gas: Option<U256>,
        create_count: usize,
        last_create_gas: Option<U256>,
        trace_enabled: bool,
        traced_steps: Vec<(u64, u8)>,
        traced_step_ends: Vec<(u64, u8)>,
        last_call_data: Option<Vec<u8>>,
        fail_log: bool,
        log_count: usize,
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
                transient_store: HashMap::new(),
                warm_slots: std::collections::HashSet::new(),
                balances: HashMap::new(),
                refunds: 0,
                origin_address,
                is_static: false,
                depth: 0,
                warm_delegation_calls: Vec::new(),
                call_count: 0,
                last_call_gas: None,
                create_count: 0,
                last_create_gas: None,
                trace_enabled: false,
                traced_steps: Vec::new(),
                traced_step_ends: Vec::new(),
                last_call_data: None,
                fail_log: false,
                log_count: 0,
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

        fn transient_storage_at(&self, key: &[u8]) -> vm::Result<U256> {
            Ok(self.transient_store.get(key).copied().unwrap_or_default())
        }

        fn transient_set_storage(
            &mut self, key: Vec<u8>, value: U256,
        ) -> vm::Result<()> {
            if self.is_static {
                return Err(vm::Error::MutableCallInStaticContext);
            }
            self.transient_store.insert(key, value);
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
            &mut self, gas: &U256, _value: &U256, _code: &[u8],
            _address: CreateContractAddressType,
        ) -> DbResult<std::result::Result<ContractCreateResult, TrapKind>>
        {
            self.create_count += 1;
            self.last_create_gas = Some(*gas);
            Ok(Ok(ContractCreateResult::Failed(vm::Error::OutOfGas)))
        }

        fn call(
            &mut self, gas: &U256, _sender: &Address, _receiver: &Address,
            _value: Option<U256>, data: &[u8], _code_address: &Address,
            _call_type: CallType,
        ) -> DbResult<std::result::Result<MessageCallResult, TrapKind>>
        {
            self.call_count += 1;
            self.last_call_gas = Some(*gas);
            self.last_call_data = Some(data.to_vec());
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
            self.log_count += 1;
            if self.fail_log {
                return Err(vm::Error::InternalContract("log failed".into()));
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

        fn opcode_trace_enabled(&self) -> bool { self.trace_enabled }

        fn trace_step(&mut self, interpreter: &dyn vm::InterpreterInfo) {
            self.traced_steps.push((
                interpreter.program_counter(),
                interpreter.current_opcode(),
            ));
        }

        fn trace_step_end(&mut self, interpreter: &dyn vm::InterpreterInfo) {
            self.traced_step_ends.push((
                interpreter.program_counter(),
                interpreter.current_opcode(),
            ));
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
                // eSpace `evm_gas_ratio = 2` charges 25000 * 2 = 50000 for new account,
                // plus 9000 value transfer + 2600 cold account access (cip645);
                // 50000 call gas + 2300 stipend are refunded on skip.
                // Remaining: 200000 - (59300 + 36) = 140664.
                assert_eq!(gas_left, U256::from(140_664u64));
            }
            _ => panic!("expected clean return with 0 flag"),
        }
    }

    fn pre_cancun_spec() -> Spec {
        let mut spec = Spec::new_spec_for_test();
        spec.cancun_opcodes = false;
        spec.cip119 = false;
        spec.cip154 = false;
        spec.cip1559 = false;
        spec.cip166 = false;
        spec.cip645 = vm::CIP645Spec::new(false);
        spec
    }

    fn run_code(ctx: &mut TestContext, code: Vec<u8>, gas: u64) -> vm::Result<GasLeft> {
        let factory = RevmFactory::new(64);
        let exec = factory.create(make_params(code, gas, ctx.space), &ctx.spec, 0);
        match exec.exec(ctx) {
            TrapResult::Return(r) => r,
            TrapResult::SubCallCreate(_) => panic!("unexpected trap"),
        }
    }

    #[test]
    fn eip2315_subroutines_match_legacy() {
        use crate::instructions::subroutine::MAX_SUB_STACK_SIZE;

        // 1. Simple
        let mut ctx = TestContext::new(Space::Native);
        ctx.spec = pre_cancun_spec();
        let res = run_code(&mut ctx, vec![0x60, 0x04, 0x5e, 0x00, 0x5c, 0x5d], 18).unwrap();
        assert!(matches!(res, GasLeft::Known(g) if g == U256::zero()));

        // 2. Two levels
        let mut ctx = TestContext::new(Space::Native);
        ctx.spec = pre_cancun_spec();
        let code = vec![
            0x68, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x5e,
            0x00, 0x5c, 0x60, 0x11, 0x5e, 0x5d, 0x5c, 0x5d,
        ];
        let res = run_code(&mut ctx, code, 36).unwrap();
        assert!(matches!(res, GasLeft::Known(g) if g == U256::zero()));

        // 3. Invalid jump destination
        let mut ctx = TestContext::new(Space::Native);
        ctx.spec = pre_cancun_spec();
        let code = vec![
            0x68, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x5e,
            0x00, 0x5c, 0x60, 0x11, 0x5e, 0x5d, 0x5c, 0x5d,
        ];
        assert_eq!(
            run_code(&mut ctx, code, 24).unwrap_err(),
            vm::Error::BadJumpDestination { destination: 0x0c }
        );

        // 4. Shallow return stack
        let mut ctx = TestContext::new(Space::Native);
        ctx.spec = pre_cancun_spec();
        assert_eq!(
            run_code(&mut ctx, vec![0x5d, 0x58, 0x58], 24).unwrap_err(),
            vm::Error::SubStackUnderflow {
                wanted: 1,
                on_stack: 0,
            }
        );

        // 5. Substack limit exact gas
        let mut ctx = TestContext::new(Space::Native);
        ctx.spec = pre_cancun_spec();
        let mut code = vec![
            0x61, 0x04, 0x00, 0x60, 0x07, 0x56, 0x5c, 0x5b, 0x80, 0x60, 0x0d,
            0x57, 0x00, 0x5b, 0x60, 0x01, 0x90, 0x03, 0x60, 0x06, 0x5e,
        ];
        code[1..3].copy_from_slice(&(MAX_SUB_STACK_SIZE as u16).to_be_bytes());
        let res = run_code(&mut ctx, code, 1_000_000).unwrap();
        assert!(matches!(res, GasLeft::Known(g) if g == U256::from(959_049u64)));

        // 6. Substack overflow
        let mut ctx = TestContext::new(Space::Native);
        ctx.spec = pre_cancun_spec();
        let mut code = vec![
            0x61, 0x04, 0x00, 0x60, 0x07, 0x56, 0x5c, 0x5b, 0x80, 0x60, 0x0d,
            0x57, 0x00, 0x5b, 0x60, 0x01, 0x90, 0x03, 0x60, 0x06, 0x5e,
        ];
        code[1..3]
            .copy_from_slice(&((MAX_SUB_STACK_SIZE + 1) as u16).to_be_bytes());
        assert_eq!(
            run_code(&mut ctx, code, 1_000_000).unwrap_err(),
            vm::Error::OutOfSubStack {
                wanted: 1,
                limit: MAX_SUB_STACK_SIZE,
            }
        );

        // 7. Sub at end
        let mut ctx = TestContext::new(Space::Native);
        ctx.spec = pre_cancun_spec();
        let res = run_code(
            &mut ctx,
            vec![0x60, 0x05, 0x56, 0x5c, 0x5d, 0x5b, 0x60, 0x03, 0x5e],
            30,
        )
        .unwrap();
        assert!(matches!(res, GasLeft::Known(g) if g == U256::zero()));

        // 8. Walk into subroutine
        let mut ctx = TestContext::new(Space::Native);
        ctx.spec = pre_cancun_spec();
        assert_eq!(
            run_code(&mut ctx, vec![0x5c, 0x5d, 0x00], 100).unwrap_err(),
            vm::Error::InvalidSubEntry
        );
    }

    #[test]
    fn tload_respects_cip154_flag() {
        // PUSH1 0, TLOAD, PUSH1 0, MSTORE, PUSH1 32, PUSH1 0, RETURN
        let code = vec![
            0x60, 0x00, 0x5c, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3,
        ];
        let key = vec![0u8; 32];

        let mut ctx = TestContext::new(Space::Ethereum);
        ctx.spec.cancun_opcodes = true;
        ctx.spec.cip154 = false;
        ctx.store.insert(key.clone(), U256::from(0x11u64));
        ctx.transient_store.insert(key.clone(), U256::from(0x22u64));
        match run_code(&mut ctx, code.clone(), 100_000).unwrap() {
            GasLeft::NeedsReturn { data, .. } => {
                assert_eq!(U256::from_big_endian(&data), U256::from(0x11u64));
            }
            _ => panic!("expected NeedsReturn"),
        }

        ctx.spec.cip154 = true;
        match run_code(&mut ctx, code, 100_000).unwrap() {
            GasLeft::NeedsReturn { data, .. } => {
                assert_eq!(U256::from_big_endian(&data), U256::from(0x22u64));
            }
            _ => panic!("expected NeedsReturn"),
        }
    }

    #[test]
    fn mcopy_and_basefee_respect_cip645() {
        // MCOPY(dst=0, src=64, len=32) when mem size is 0:
        // Pre-CIP-645: base gas 0, copy gas 3, expands only dst (32 bytes = 3 gas) => 15 total (3*3 PUSH + 3 + 3)
        // Post-CIP-645: base gas 3, copy gas 3, expands max(dst, src) = 96 bytes (9 gas) => 24 total
        let mcopy_code = vec![
            0x60, 0x20, 0x60, 0x40, 0x60, 0x00, 0x5e, 0x00,
        ];
        let mut ctx = TestContext::new(Space::Ethereum);
        ctx.spec.cancun_opcodes = true;
        ctx.spec.cip645 = vm::CIP645Spec::new(false);
        ctx.spec.overwrite_gas_plan_by_cip();
        let GasLeft::Known(pre_left) =
            run_code(&mut ctx, mcopy_code.clone(), 1000).unwrap()
        else {
            panic!("expected Known");
        };
        assert_eq!(pre_left, U256::from(1000 - 15));

        ctx.spec.cip645 = vm::CIP645Spec::new(true);
        ctx.spec.overwrite_gas_plan_by_cip();
        let GasLeft::Known(post_left) =
            run_code(&mut ctx, mcopy_code, 1000).unwrap()
        else {
            panic!("expected Known");
        };
        assert_eq!(post_left, U256::from(1000 - 24));

        // BASEFEE: rejected pre-CIP-1559, 3 gas pre-CIP-645, 2 gas post-CIP-645
        let basefee_code = vec![0x48, 0x00];
        ctx.spec.cip1559 = false;
        assert_eq!(
            run_code(&mut ctx, basefee_code.clone(), 1000).unwrap_err(),
            vm::Error::BadInstruction { instruction: 0x48 }
        );
        ctx.spec.cip1559 = true;
        ctx.spec.cip645.opcode_update = false;
        let GasLeft::Known(g_pre) =
            run_code(&mut ctx, basefee_code.clone(), 100).unwrap()
        else {
            panic!("expected Known");
        };
        assert_eq!(g_pre, U256::from(97));
        ctx.spec.cip645.opcode_update = true;
        let GasLeft::Known(g_post) =
            run_code(&mut ctx, basefee_code, 100).unwrap()
        else {
            panic!("expected Known");
        };
        assert_eq!(g_post, U256::from(98));
    }

    #[test]
    fn gated_opcodes_push0_clz_blob() {
        let mut ctx = TestContext::new(Space::Ethereum);
        ctx.spec = pre_cancun_spec();

        assert_eq!(
            run_code(&mut ctx, vec![0x5f, 0x00], 100).unwrap_err(),
            vm::Error::BadInstruction { instruction: 0x5f }
        );
        ctx.spec.cip119 = true;
        let GasLeft::Known(g) =
            run_code(&mut ctx, vec![0x5f, 0x00], 100).unwrap()
        else {
            panic!("expected Known");
        };
        assert_eq!(g, U256::from(98));

        assert_eq!(
            run_code(&mut ctx, vec![0x60, 0x01, 0x1e, 0x00], 100).unwrap_err(),
            vm::Error::BadInstruction { instruction: 0x1e }
        );
        ctx.spec.cip166 = true;
        let code = vec![
            0x60, 0x01, 0x1e, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3,
        ];
        match run_code(&mut ctx, code, 1000).unwrap() {
            GasLeft::NeedsReturn { data, .. } => {
                assert_eq!(U256::from_big_endian(&data), U256::from(255u64));
            }
            _ => panic!("expected NeedsReturn"),
        }

        assert_eq!(
            run_code(&mut ctx, vec![0x60, 0x00, 0x49, 0x00], 100).unwrap_err(),
            vm::Error::BadInstruction { instruction: 0x49 }
        );
        assert_eq!(
            run_code(&mut ctx, vec![0x4a, 0x00], 100).unwrap_err(),
            vm::Error::BadInstruction { instruction: 0x4a }
        );
    }

    #[test]
    fn number_and_create_gas_and_static_call_value() {
        // NUMBER returns env.number in Core, env.epoch_height in eSpace.
        let num_code = vec![0x43, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3];
        let mut core_ctx = TestContext::new(Space::Native);
        core_ctx.env.number = 42;
        core_ctx.env.epoch_height = 77;
        match run_code(&mut core_ctx, num_code.clone(), 1000).unwrap() {
            GasLeft::NeedsReturn { data, .. } => {
                assert_eq!(U256::from_big_endian(&data), U256::from(42u64));
            }
            _ => panic!("expected NeedsReturn"),
        }
        let mut eth_ctx = TestContext::new(Space::Ethereum);
        eth_ctx.env.number = 42;
        eth_ctx.env.epoch_height = 77;
        match run_code(&mut eth_ctx, num_code, 1000).unwrap() {
            GasLeft::NeedsReturn { data, .. } => {
                assert_eq!(U256::from_big_endian(&data), U256::from(77u64));
            }
            _ => panic!("expected NeedsReturn"),
        }

        // Core CREATE charges sha3_word_gas (6 gas for 1 word) while eSpace charges 0.
        let create_code = vec![0x60, 0x01, 0x60, 0x00, 0x60, 0x00, 0xf0, 0x00];
        let mut c_ctx = TestContext::new(Space::Native);
        c_ctx.spec = pre_cancun_spec();
        let _ = run_code(&mut c_ctx, create_code.clone(), 100_000).unwrap();
        let mut e_ctx = TestContext::new(Space::Ethereum);
        e_ctx.spec = pre_cancun_spec();
        let _ = run_code(&mut e_ctx, create_code, 100_000).unwrap();
        // Difference in remaining gas before 63/64 is 6, so after 63/64:
        assert!(c_ctx.last_create_gas.unwrap() < e_ctx.last_create_gas.unwrap());

        // Static CALL with value -> MutableCallInStaticContext
        let call_val_code = vec![
            0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x01, 0x61,
            0x30, 0x00, 0x61, 0x50, 0x00, 0xf1, 0x00,
        ];
        let mut s_ctx = TestContext::new(Space::Ethereum);
        s_ctx.is_static = true;
        assert_eq!(
            run_code(&mut s_ctx, call_val_code, 100_000).unwrap_err(),
            vm::Error::MutableCallInStaticContext
        );
    }

    #[test]
    fn sload_and_call_new_account_respect_spec() {
        // SLOAD flat gas: 200 pre-Cancun, 800 Cancun pre-CIP-645
        let sload_code = vec![0x60, 0x00, 0x54, 0x00];
        let mut ctx = TestContext::new(Space::Native);
        ctx.spec = pre_cancun_spec();
        ctx.spec.overwrite_gas_plan_by_cip();
        let GasLeft::Known(g1) =
            run_code(&mut ctx, sload_code.clone(), 2000).unwrap()
        else {
            panic!("expected Known");
        };
        assert_eq!(g1, U256::from(2000 - 3 - 200));

        ctx.spec.cancun_opcodes = true;
        ctx.spec.overwrite_gas_plan_by_cip();
        let GasLeft::Known(g2) =
            run_code(&mut ctx, sload_code, 2000).unwrap()
        else {
            panic!("expected Known");
        };
        assert_eq!(g2, U256::from(2000 - 3 - 800));

        // CALL new account in eSpace charges call_new_account_gas * evm_gas_ratio
        let call_code = vec![
            0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x01, 0x61,
            0x99, 0x99, 0x62, 0x01, 0x00, 0x00, 0xf1, 0x00,
        ];
        let mut ctx2 = TestContext::new(Space::Ethereum);
        ctx2.spec.align_evm = false;
        ctx2.spec.overwrite_gas_plan_by_cip();
        assert_eq!(ctx2.spec.evm_gas_ratio, 2);
        ctx2.balances.insert(ctx2.origin_address, U256::from(1000u64));
        let _ = run_code(&mut ctx2, call_code.clone(), 200_000).unwrap();
        let g_ratio2 = ctx2.last_call_gas.unwrap();

        let mut ctx1 = TestContext::new(Space::Ethereum);
        ctx1.spec.align_evm = true;
        ctx1.spec.overwrite_gas_plan_by_cip();
        assert_eq!(ctx1.spec.evm_gas_ratio, 1);
        ctx1.balances.insert(ctx1.origin_address, U256::from(1000u64));
        let _ = run_code(&mut ctx1, call_code, 200_000).unwrap();
        let g_ratio1 = ctx1.last_call_gas.unwrap();
        // Both requested 65536 gas which is well below remaining even after 50000 vs 25000.
        assert_eq!(g_ratio2, g_ratio1);

        // Request huge gas so 63/64 cap exposes exact 25000 difference!
        let call_huge = vec![
            0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x01, 0x61,
            0x99, 0x99, 0x62, 0x0f, 0xff, 0xff, 0xf1, 0x00,
        ];
        let _ = run_code(&mut ctx2, call_huge.clone(), 100_000).unwrap();
        let _ = run_code(&mut ctx1, call_huge, 100_000).unwrap();
        assert!(ctx2.last_call_gas.unwrap() < ctx1.last_call_gas.unwrap());
    }

    #[test]
    fn bad_instruction_reports_exact_opcode_without_tracing() {
        let mut ctx = TestContext::new(Space::Ethereum);
        assert_eq!(
            run_code(&mut ctx, vec![0x0c], 10_000).unwrap_err(),
            vm::Error::BadInstruction { instruction: 0x0c }
        );
    }

    #[test]
    fn tracing_skips_synthetic_trailing_stop_for_empty_and_fallthrough_code() {
        let factory = RevmFactory::new(64);

        let mut empty_ctx = TestContext::new(Space::Ethereum);
        empty_ctx.trace_enabled = true;
        let exec = factory.create(
            make_params(vec![], 10_000, Space::Ethereum),
            &empty_ctx.spec,
            0,
        );
        match exec.exec(&mut empty_ctx) {
            TrapResult::Return(Ok(GasLeft::Known(gas_left))) => {
                assert_eq!(gas_left, U256::from(10_000u64));
            }
            _ => panic!("expected clean Known return for empty code"),
        }
        assert!(empty_ctx.traced_steps.is_empty());
        assert!(empty_ctx.traced_step_ends.is_empty());

        let mut fallthrough_ctx = TestContext::new(Space::Ethereum);
        fallthrough_ctx.trace_enabled = true;
        let exec = factory.create(
            make_params(vec![0x60, 0x01], 10_000, Space::Ethereum),
            &fallthrough_ctx.spec,
            0,
        );
        match exec.exec(&mut fallthrough_ctx) {
            TrapResult::Return(Ok(GasLeft::Known(gas_left))) => {
                assert_eq!(gas_left, U256::from(9_997u64));
            }
            _ => panic!("expected clean Known return for fallthrough code"),
        }
        assert_eq!(fallthrough_ctx.traced_steps, vec![(0, 0x60)]);
        assert_eq!(fallthrough_ctx.traced_step_ends, vec![(0, 0x60)]);
    }

    #[test]
    fn log_failure_halts_frame_immediately() {
        // PUSH1 0, PUSH1 0, LOG0, PUSH1 1, PUSH1 0, SSTORE, STOP
        let code = vec![
            0x60, 0x00, 0x60, 0x00, 0xa0, 0x60, 0x01, 0x60, 0x00, 0x55, 0x00,
        ];
        let mut ctx = TestContext::new(Space::Ethereum);
        ctx.fail_log = true;
        ctx.trace_enabled = false;
        assert_eq!(
            run_code(&mut ctx, code.clone(), 100_000).unwrap_err(),
            vm::Error::InternalContract("log failed".into())
        );
        assert_eq!(ctx.log_count, 1);
        // SSTORE after the failed LOG must not run.
        assert!(ctx.store.is_empty());

        // Same with opcode tracing enabled.
        let mut ctx = TestContext::new(Space::Ethereum);
        ctx.fail_log = true;
        ctx.trace_enabled = true;
        assert_eq!(
            run_code(&mut ctx, code.clone(), 100_000).unwrap_err(),
            vm::Error::InternalContract("log failed".into())
        );
        assert!(ctx.store.is_empty());
        assert_eq!(ctx.traced_steps.last(), Some(&(4, 0xa0)));

        // Successful LOG keeps executing.
        let mut ctx = TestContext::new(Space::Ethereum);
        assert!(run_code(&mut ctx, code, 100_000).is_ok());
        assert_eq!(ctx.log_count, 1);
        assert_eq!(ctx.store.get(&vec![0u8; 32]), Some(&U256::one()));
    }

    #[test]
    fn log_gas_and_static_check_unchanged() {
        // PUSH1 1 (topic), PUSH1 32 (len), PUSH1 0 (offset), LOG1, STOP
        // 3 * 3 (PUSH) + 375 + 375 (topic) + 8 * 32 (data) + 3 (memory)
        let code = vec![0x60, 0x01, 0x60, 0x20, 0x60, 0x00, 0xa1, 0x00];
        let mut ctx = TestContext::new(Space::Ethereum);
        let GasLeft::Known(left) =
            run_code(&mut ctx, code.clone(), 10_000).unwrap()
        else {
            panic!("expected Known");
        };
        assert_eq!(left, U256::from(10_000 - (9 + 375 + 375 + 256 + 3)));

        let mut ctx = TestContext::new(Space::Ethereum);
        ctx.is_static = true;
        assert_eq!(
            run_code(&mut ctx, code, 10_000).unwrap_err(),
            vm::Error::MutableCallInStaticContext
        );
        assert_eq!(ctx.log_count, 0);
    }

    #[test]
    fn gas_limit_above_u64_max_is_not_discarded() {
        // PUSH1 1, STOP
        let mut ctx = TestContext::new(Space::Ethereum);
        let mut params = make_params(vec![0x60, 0x01, 0x00], 0, Space::Ethereum);
        let gas = U256::from(u64::MAX) + U256::from(1_000u64);
        params.gas = gas;
        let exec = RevmFactory::new(64).create(params, &ctx.spec, 0);
        match exec.exec(&mut ctx) {
            TrapResult::Return(Ok(GasLeft::Known(left))) => {
                assert_eq!(left, gas - U256::from(3u64));
            }
            _ => panic!("expected clean Known return"),
        }

        // RETURN path.
        let mut params = make_params(
            vec![0x60, 0x00, 0x60, 0x00, 0xf3],
            0,
            Space::Ethereum,
        );
        params.gas = U256::MAX;
        let exec = RevmFactory::new(64).create(params, &ctx.spec, 0);
        match exec.exec(&mut ctx) {
            TrapResult::Return(Ok(GasLeft::NeedsReturn { gas_left, .. })) => {
                assert_eq!(gas_left, U256::MAX - U256::from(6u64));
            }
            _ => panic!("expected NeedsReturn"),
        }
    }

    #[test]
    fn invalid_jump_reports_destination() {
        let mut ctx = TestContext::new(Space::Ethereum);
        // PUSH1 5, JUMP
        assert_eq!(
            run_code(&mut ctx, vec![0x60, 0x05, 0x56, 0x00, 0x00, 0x00], 1000)
                .unwrap_err(),
            vm::Error::BadJumpDestination { destination: 5 }
        );
        // PUSH1 1, PUSH1 6, JUMPI
        assert_eq!(
            run_code(
                &mut ctx,
                vec![0x60, 0x01, 0x60, 0x06, 0x57, 0x00, 0x00],
                1000
            )
            .unwrap_err(),
            vm::Error::BadJumpDestination { destination: 6 }
        );
        // JUMPI with zero condition falls through.
        assert!(run_code(
            &mut ctx,
            vec![0x60, 0x00, 0x60, 0x06, 0x57, 0x00, 0x00],
            1000
        )
        .is_ok());
        // Destination above usize: legacy reports `low_u64() as usize`.
        // PUSH9 0x01_0000000000000005, JUMP
        assert_eq!(
            run_code(
                &mut ctx,
                vec![0x68, 0x01, 0, 0, 0, 0, 0, 0, 0, 0x05, 0x56],
                1000
            )
            .unwrap_err(),
            vm::Error::BadJumpDestination { destination: 5 }
        );
        // Valid jump still works: PUSH1 4, JUMP, INVALID, JUMPDEST, STOP
        assert!(run_code(
            &mut ctx,
            vec![0x60, 0x04, 0x56, 0xfe, 0x5b, 0x00],
            1000
        )
        .is_ok());
        // Same with tracing.
        ctx.trace_enabled = true;
        assert_eq!(
            run_code(&mut ctx, vec![0x60, 0x05, 0x56, 0x00, 0x00, 0x00], 1000)
                .unwrap_err(),
            vm::Error::BadJumpDestination { destination: 5 }
        );
    }

    #[test]
    fn stack_errors_report_instruction_details() {
        for trace in [false, true] {
            let mut ctx = TestContext::new(Space::Ethereum);
            ctx.trace_enabled = trace;
            // PUSH1 1, ADD
            assert_eq!(
                run_code(&mut ctx, vec![0x60, 0x01, 0x01], 1000).unwrap_err(),
                vm::Error::StackUnderflow {
                    instruction: "ADD",
                    wanted: 2,
                    on_stack: 1,
                }
            );
            // PUSH1 1, PUSH1 1, DUP3
            assert_eq!(
                run_code(&mut ctx, vec![0x60, 0x01, 0x60, 0x01, 0x82], 1000)
                    .unwrap_err(),
                vm::Error::StackUnderflow {
                    instruction: "DUP3",
                    wanted: 3,
                    on_stack: 2,
                }
            );
            // PUSH1 0, PUSH1 0, LOG1
            assert_eq!(
                run_code(&mut ctx, vec![0x60, 0x00, 0x60, 0x00, 0xa1], 1000)
                    .unwrap_err(),
                vm::Error::StackUnderflow {
                    instruction: "LOG1",
                    wanted: 3,
                    on_stack: 2,
                }
            );
            // 1025 x PUSH1 0
            let code = [0x60u8, 0x00].repeat(1025);
            assert_eq!(
                run_code(&mut ctx, code, 100_000).unwrap_err(),
                vm::Error::OutOfStack {
                    instruction: "PUSH1",
                    wanted: 1,
                    limit: 1024,
                }
            );
        }
    }

    fn pre_cip645_cancun(ctx: &mut TestContext) {
        ctx.spec.cancun_opcodes = true;
        ctx.spec.cip645 = vm::CIP645Spec::new(false);
        ctx.spec.overwrite_gas_plan_by_cip();
    }

    #[test]
    fn pre_cip645_mcopy_zero_fills_out_of_bounds_tail_in_place() {
        // MSTORE(0, 0xff..ff); MCOPY(dst=0, src=16, len=32); RETURN(0, 32)
        // Memory is only expanded for dst + len (32 bytes), so the source
        // range [16, 48) is half out of bounds: 16 bytes of 0xff are copied
        // and the remaining 16 bytes are zero-filled.
        let mut code = vec![0x7f];
        code.extend_from_slice(&[0xff; 32]);
        code.extend_from_slice(&[
            0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x10, 0x60, 0x00, 0x5e, 0x60,
            0x20, 0x60, 0x00, 0xf3,
        ]);
        let mut ctx = TestContext::new(Space::Ethereum);
        pre_cip645_cancun(&mut ctx);
        match run_code(&mut ctx, code, 10_000).unwrap() {
            GasLeft::NeedsReturn { data, .. } => {
                let mut expected = vec![0xffu8; 16];
                expected.extend_from_slice(&[0u8; 16]);
                assert_eq!(&data[..], &expected[..]);
            }
            _ => panic!("expected NeedsReturn"),
        }

        // Overlapping in-bounds copy behaves like memmove.
        // MSTORE(0, 0x0001..1f); MCOPY(dst=1, src=0, len=31); RETURN(0, 32)
        let pattern: Vec<u8> = (0u8..32).collect();
        let mut code = vec![0x7f];
        code.extend_from_slice(&pattern);
        code.extend_from_slice(&[
            0x60, 0x00, 0x52, 0x60, 0x1f, 0x60, 0x00, 0x60, 0x01, 0x5e, 0x60,
            0x20, 0x60, 0x00, 0xf3,
        ]);
        match run_code(&mut ctx, code, 10_000).unwrap() {
            GasLeft::NeedsReturn { data, .. } => {
                let mut expected = vec![0u8];
                expected.extend_from_slice(&pattern[..31]);
                assert_eq!(&data[..], &expected[..]);
            }
            _ => panic!("expected NeedsReturn"),
        }
    }

    #[test]
    fn pre_cip645_mcopy_source_beyond_usize_matches_legacy() {
        // The legacy gasometer evaluated `mem_needed(src, len)?` for every
        // Cancun MCOPY (even before `fix_eip5656`), which fails with
        // OutOfGas when `src + len` does not fit the (usize) gas type.
        // PUSH1 1 (len), PUSH9 2^64 (src), PUSH1 0 (dst), MCOPY, STOP
        let code = vec![
            0x60, 0x01, 0x68, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0x60, 0x00, 0x5e,
            0x00,
        ];
        let mut ctx = TestContext::new(Space::Ethereum);
        pre_cip645_cancun(&mut ctx);
        assert_eq!(
            run_code(&mut ctx, code, 10_000).unwrap_err(),
            vm::Error::OutOfGas
        );

        // A zero-length copy never evaluates the source range.
        let code = vec![
            0x60, 0x00, 0x68, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0x60, 0x00, 0x5e,
            0x00,
        ];
        assert!(run_code(&mut ctx, code, 10_000).is_ok());

        // An in-usize but out-of-memory source is a no-op.
        // PUSH1 1 (len), PUSH2 0x1000 (src), PUSH1 0 (dst), MCOPY, STOP
        let code = vec![
            0x60, 0x01, 0x61, 0x10, 0x00, 0x60, 0x00, 0x5e, 0x00,
        ];
        assert!(run_code(&mut ctx, code, 10_000).is_ok());
    }

    #[test]
    fn call_input_is_forwarded_from_memory() {
        // MSTORE(0, 0x0001..1f);
        // CALL(gas=0xffff, addr=0x9999, value=0, in=0..4, out=0..0); STOP
        let pattern: Vec<u8> = (0u8..32).collect();
        let mut code = vec![0x7f];
        code.extend_from_slice(&pattern);
        code.extend_from_slice(&[
            0x60, 0x00, 0x52, // MSTORE
            0x60, 0x00, // retLen
            0x60, 0x00, // retOffset
            0x60, 0x04, // argsLen
            0x60, 0x02, // argsOffset
            0x60, 0x00, // value
            0x61, 0x99, 0x99, // addr
            0x61, 0xff, 0xff, // gas
            0xf1, 0x00,
        ]);
        let mut ctx = TestContext::new(Space::Ethereum);
        assert!(run_code(&mut ctx, code, 1_000_000).is_ok());
        assert_eq!(ctx.call_count, 1);
        assert_eq!(ctx.last_call_data.as_deref(), Some(&pattern[2..6]));
    }

    #[test]
    fn calldata_is_available_to_the_frame() {
        // PUSH1 0, CALLDATALOAD, PUSH1 0, MSTORE, PUSH1 32, PUSH1 0, RETURN
        let code = vec![
            0x60, 0x00, 0x35, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3,
        ];
        let mut ctx = TestContext::new(Space::Ethereum);
        let mut params = make_params(code, 10_000, Space::Ethereum);
        params.data = Some(vec![0x11; 32]);
        let exec = RevmFactory::new(64).create(params, &ctx.spec, 0);
        match exec.exec(&mut ctx) {
            TrapResult::Return(Ok(GasLeft::NeedsReturn { data, .. })) => {
                assert_eq!(&data[..], &[0x11u8; 32][..]);
            }
            _ => panic!("expected NeedsReturn"),
        }
    }
}
