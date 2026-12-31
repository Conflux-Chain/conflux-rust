// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use crate::{convert::u256_from_revm, exec::CfxWire};
use cfx_types::{Address, U256};
use cfx_vm_types::InterpreterInfo;
use revm_interpreter::{interpreter_types::Jumps, Interpreter};
use std::cell::Ref;

/// Zero-copy adapter implementing Conflux's [`InterpreterInfo`] directly over
/// a REVM [`Interpreter`] for opcode-level tracers.
pub struct RevmInterpreterInfo<'a> {
    interpreter: &'a Interpreter<CfxWire>,
    mem: Ref<'a, [u8]>,
    contract_address: Address,
    pc: u64,
    opcode: u8,
    gas_reservoir: U256,
}

impl<'a> RevmInterpreterInfo<'a> {
    pub fn new(
        interpreter: &'a Interpreter<CfxWire>, contract_address: Address,
    ) -> Self {
        Self {
            mem: interpreter.memory.context_memory(),
            interpreter,
            contract_address,
            pc: interpreter.bytecode.pc() as u64,
            opcode: interpreter.bytecode.opcode(),
            gas_reservoir: U256::zero(),
        }
    }

    pub fn with_pc_and_opcode(
        interpreter: &'a Interpreter<CfxWire>, contract_address: Address,
        pc: u64, opcode: u8,
    ) -> Self {
        Self {
            mem: interpreter.memory.context_memory(),
            interpreter,
            contract_address,
            pc,
            opcode,
            gas_reservoir: U256::zero(),
        }
    }

    /// Adds frame gas above `u64::MAX` (not metered by REVM) to the reported
    /// remaining gas.
    pub fn with_gas_reservoir(mut self, gas_reservoir: U256) -> Self {
        self.gas_reservoir = gas_reservoir;
        self
    }
}

impl<'a> InterpreterInfo for RevmInterpreterInfo<'a> {
    fn gas_remainning(&self) -> U256 {
        U256::from(self.interpreter.gas.remaining()) + self.gas_reservoir
    }

    fn program_counter(&self) -> u64 { self.pc }

    fn current_opcode(&self) -> u8 { self.opcode }

    fn opcode(&self, pc: u64) -> Option<u8> {
        let bytes = self.interpreter.bytecode.original_bytes();
        bytes.get(pc as usize).copied()
    }

    fn mem(&self) -> &[u8] { &self.mem }

    fn stack_len(&self) -> usize { self.interpreter.stack.data().len() }

    fn stack_at(&self, index: usize) -> U256 {
        u256_from_revm(self.interpreter.stack.data()[index])
    }

    fn contract_address(&self) -> Address { self.contract_address }
}
