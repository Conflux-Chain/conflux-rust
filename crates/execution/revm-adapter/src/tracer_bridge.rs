// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use crate::{convert::u256_from_revm, exec::CfxWire};
use cfx_types::{Address, U256};
use cfx_vm_types::InterpreterInfo;
use revm_interpreter::{interpreter_types::Jumps, Interpreter};

/// Reusable buffers populated only when opcode tracing is enabled.
#[derive(Default)]
pub struct TraceScratch {
    pub mem: Vec<u8>,
    pub stack: Vec<U256>,
    pub return_stack: Vec<usize>,
}

impl TraceScratch {
    pub fn snapshot(&mut self, interpreter: &Interpreter<CfxWire>) {
        self.mem.clear();
        self.mem
            .extend_from_slice(interpreter.memory.context_memory().as_ref());

        self.stack.clear();
        self.stack.extend(
            interpreter.stack.data().iter().copied().map(u256_from_revm),
        );

        self.return_stack.clear();
        self.return_stack
            .extend_from_slice(&interpreter.extend.return_stack);
    }
}

/// Adapter implementing Conflux's [`InterpreterInfo`] over a REVM
/// [`Interpreter`] for opcode-level tracers.
pub struct RevmInterpreterInfo<'a> {
    interpreter: &'a Interpreter<CfxWire>,
    scratch: &'a TraceScratch,
    contract_address: Address,
    pc: u64,
    opcode: u8,
}

impl<'a> RevmInterpreterInfo<'a> {
    pub fn new(
        interpreter: &'a Interpreter<CfxWire>, scratch: &'a TraceScratch,
        contract_address: Address,
    ) -> Self {
        Self {
            interpreter,
            scratch,
            contract_address,
            pc: interpreter.bytecode.pc() as u64,
            opcode: interpreter.bytecode.opcode(),
        }
    }

    pub fn with_pc_and_opcode(
        interpreter: &'a Interpreter<CfxWire>, scratch: &'a TraceScratch,
        contract_address: Address, pc: u64, opcode: u8,
    ) -> Self {
        Self {
            interpreter,
            scratch,
            contract_address,
            pc,
            opcode,
        }
    }
}

impl<'a> InterpreterInfo for RevmInterpreterInfo<'a> {
    fn gas_remainning(&self) -> U256 {
        U256::from(self.interpreter.gas.remaining())
    }

    fn program_counter(&self) -> u64 { self.pc }

    fn current_opcode(&self) -> u8 { self.opcode }

    fn opcode(&self, pc: u64) -> Option<u8> {
        let bytes = self.interpreter.bytecode.original_bytes();
        bytes.get(pc as usize).copied()
    }

    fn mem(&self) -> &Vec<u8> { &self.scratch.mem }

    fn stack(&self) -> &Vec<U256> { &self.scratch.stack }

    fn return_stack(&self) -> &Vec<usize> { &self.scratch.return_stack }

    fn contract_address(&self) -> Address { self.contract_address }
}
