// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

pub mod block_info;
pub mod contract;
pub mod control;
pub mod gated;
pub mod host;
pub mod subroutine;

use crate::{exec::CfxWire, host::CfxHostExt};
use revm_bytecode::opcode;
use revm_interpreter::{
    instructions::{gas_table, instruction_table, GasTable, Instruction, InstructionTable},
    Host,
};

/// Returns the instruction table for Conflux execution backed by REVM.
///
/// Built via `const fn` so it carries the exact lifetime of `H` (`RevmHost<'a>`)
/// with zero heap allocation and zero `unsafe`. Conflux overrides with
/// Spec-dependent gas have their static gas zeroed in [`cfx_gas_table`] so
/// activation checks, stack checks, and gas schedules execute in the proper
/// order; overrides that only change error reporting (`JUMP`, `JUMPI`,
/// `LOG0`..`LOG4`) keep REVM's static gas.
#[inline]
pub const fn cfx_instruction_table<H: CfxHostExt + Host>(
) -> InstructionTable<CfxWire, H> {
    const { cfx_instruction_table_impl::<H>() }
}

/// Returns the static gas table paired with [`cfx_instruction_table`].
///
/// Zeroes static gas for every opcode overridden by Conflux so each override
/// performs activation, stack, and Spec-dependent gas accounting itself.
#[inline]
pub const fn cfx_gas_table() -> GasTable {
    const { cfx_gas_table_impl() }
}

const fn cfx_gas_table_impl() -> GasTable {
    let mut table = gas_table();

    table[opcode::CLZ as usize] = 0;
    table[opcode::BASEFEE as usize] = 0;
    table[opcode::BLOBHASH as usize] = 0;
    table[opcode::BLOBBASEFEE as usize] = 0;
    table[opcode::PUSH0 as usize] = 0;

    table[opcode::BALANCE as usize] = 0;
    table[opcode::EXTCODESIZE as usize] = 0;
    table[opcode::EXTCODECOPY as usize] = 0;
    table[opcode::EXTCODEHASH as usize] = 0;
    table[opcode::BLOCKHASH as usize] = 0;
    table[opcode::SLOAD as usize] = 0;
    table[opcode::SSTORE as usize] = 0;
    table[opcode::SELFDESTRUCT as usize] = 0;

    table[opcode::TLOAD as usize] = 0;
    table[opcode::TSTORE as usize] = 0;
    table[opcode::MCOPY as usize] = 0;

    table[opcode::CREATE as usize] = 0;
    table[opcode::CREATE2 as usize] = 0;
    table[opcode::CALL as usize] = 0;
    table[opcode::CALLCODE as usize] = 0;
    table[opcode::DELEGATECALL as usize] = 0;
    table[opcode::STATICCALL as usize] = 0;

    table
}

const fn cfx_instruction_table_impl<H: CfxHostExt + Host>(
) -> InstructionTable<CfxWire, H> {
    let mut table = instruction_table::<CfxWire, H>();

    // Control flow: precise `BadJumpDestination` diagnostics. REVM's static
    // gas for JUMP/JUMPI is kept.
    table[opcode::JUMP as usize] = Instruction::new(control::cfx_jump::<H>);
    table[opcode::JUMPI as usize] = Instruction::new(control::cfx_jumpi::<H>);

    // LOG0..LOG4: propagate `Context::log` failures. REVM's static gas is kept.
    table[opcode::LOG0 as usize] =
        Instruction::new(host::cfx_log::<0, CfxWire, H>);
    table[opcode::LOG1 as usize] =
        Instruction::new(host::cfx_log::<1, CfxWire, H>);
    table[opcode::LOG2 as usize] =
        Instruction::new(host::cfx_log::<2, CfxWire, H>);
    table[opcode::LOG3 as usize] =
        Instruction::new(host::cfx_log::<3, CfxWire, H>);
    table[opcode::LOG4 as usize] =
        Instruction::new(host::cfx_log::<4, CfxWire, H>);

    // CIP-gated opcodes
    table[opcode::CLZ as usize] = Instruction::new(gated::cfx_clz::<H>);
    table[opcode::BASEFEE as usize] = Instruction::new(gated::cfx_basefee::<H>);
    table[opcode::BLOBHASH as usize] =
        Instruction::new(gated::cfx_blobhash::<H>);
    table[opcode::BLOBBASEFEE as usize] =
        Instruction::new(gated::cfx_blobbasefee::<H>);
    table[opcode::PUSH0 as usize] = Instruction::new(gated::cfx_push0::<H>);

    // Host / state / blockinfo overrides
    table[opcode::BALANCE as usize] =
        Instruction::new(host::cfx_balance::<CfxWire, H>);
    table[opcode::EXTCODESIZE as usize] =
        Instruction::new(host::cfx_extcodesize::<CfxWire, H>);
    table[opcode::EXTCODECOPY as usize] =
        Instruction::new(host::cfx_extcodecopy::<CfxWire, H>);
    table[opcode::EXTCODEHASH as usize] =
        Instruction::new(host::cfx_extcodehash::<CfxWire, H>);
    table[opcode::BLOCKHASH as usize] =
        Instruction::new(block_info::cfx_blockhash::<CfxWire, H>);
    table[opcode::SLOAD as usize] =
        Instruction::new(host::cfx_sload::<CfxWire, H>);
    table[opcode::SSTORE as usize] =
        Instruction::new(host::cfx_sstore::<CfxWire, H>);
    table[opcode::SELFDESTRUCT as usize] =
        Instruction::new(host::cfx_selfdestruct::<CfxWire, H>);

    // EIP-2315 subroutines (pre-Cancun) / transient storage & MCOPY (Cancun+)
    table[opcode::TLOAD as usize] =
        Instruction::new(subroutine::cfx_beginsub_tload::<H>);
    table[opcode::TSTORE as usize] =
        Instruction::new(subroutine::cfx_returnsub_tstore::<H>);
    table[opcode::MCOPY as usize] =
        Instruction::new(subroutine::cfx_jumpsub_mcopy::<H>);

    // Call / Create overrides
    table[opcode::CREATE as usize] =
        Instruction::new(contract::cfx_create::<false, H>);
    table[opcode::CREATE2 as usize] =
        Instruction::new(contract::cfx_create::<true, H>);
    table[opcode::CALL as usize] = Instruction::new(contract::cfx_call::<H>);
    table[opcode::CALLCODE as usize] =
        Instruction::new(contract::cfx_callcode::<H>);
    table[opcode::DELEGATECALL as usize] =
        Instruction::new(contract::cfx_delegatecall::<H>);
    table[opcode::STATICCALL as usize] =
        Instruction::new(contract::cfx_staticcall::<H>);

    table
}
