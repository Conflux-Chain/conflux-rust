// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

pub mod block_info;
pub mod contract;
pub mod gated;
pub mod host;
pub mod subroutine;

use crate::{exec::CfxWire, host::CfxHostExt};
use revm_bytecode::opcode;
use revm_interpreter::{
    instructions::{instruction_table, Instruction, InstructionTable},
    Host,
};

/// Returns the instruction table for Conflux execution backed by REVM.
///
/// Built via `const fn` so it carries the exact lifetime of `H` (`RevmHost<'a>`)
/// with zero heap allocation and zero `unsafe`. Every Conflux override uses
/// `static_gas = 0` so activation checks, stack checks, and Spec-dependent gas
/// schedules execute in the proper order.
#[inline]
pub const fn cfx_instruction_table<H: CfxHostExt + Host>(
) -> InstructionTable<CfxWire, H> {
    const { cfx_instruction_table_impl::<H>() }
}

const fn cfx_instruction_table_impl<H: CfxHostExt + Host>(
) -> InstructionTable<CfxWire, H> {
    let mut table = instruction_table::<CfxWire, H>();

    // CIP-gated opcodes
    table[opcode::CLZ as usize] = Instruction::new(gated::cfx_clz::<H>, 0);
    table[opcode::BASEFEE as usize] =
        Instruction::new(gated::cfx_basefee::<H>, 0);
    table[opcode::BLOBHASH as usize] =
        Instruction::new(gated::cfx_blobhash::<H>, 0);
    table[opcode::BLOBBASEFEE as usize] =
        Instruction::new(gated::cfx_blobbasefee::<H>, 0);
    table[opcode::PUSH0 as usize] = Instruction::new(gated::cfx_push0::<H>, 0);

    // Host / state / blockinfo overrides
    table[opcode::BALANCE as usize] =
        Instruction::new(host::cfx_balance::<CfxWire, H>, 0);
    table[opcode::EXTCODESIZE as usize] =
        Instruction::new(host::cfx_extcodesize::<CfxWire, H>, 0);
    table[opcode::EXTCODECOPY as usize] =
        Instruction::new(host::cfx_extcodecopy::<CfxWire, H>, 0);
    table[opcode::EXTCODEHASH as usize] =
        Instruction::new(host::cfx_extcodehash::<CfxWire, H>, 0);
    table[opcode::BLOCKHASH as usize] =
        Instruction::new(block_info::cfx_blockhash::<CfxWire, H>, 0);
    table[opcode::SLOAD as usize] =
        Instruction::new(host::cfx_sload::<CfxWire, H>, 0);
    table[opcode::SSTORE as usize] =
        Instruction::new(host::cfx_sstore::<CfxWire, H>, 0);
    table[opcode::SELFDESTRUCT as usize] =
        Instruction::new(host::cfx_selfdestruct::<CfxWire, H>, 0);

    // EIP-2315 subroutines (pre-Cancun) / transient storage & MCOPY (Cancun+)
    table[opcode::TLOAD as usize] =
        Instruction::new(subroutine::cfx_beginsub_tload::<H>, 0);
    table[opcode::TSTORE as usize] =
        Instruction::new(subroutine::cfx_returnsub_tstore::<H>, 0);
    table[opcode::MCOPY as usize] =
        Instruction::new(subroutine::cfx_jumpsub_mcopy::<H>, 0);

    // Call / Create overrides
    table[opcode::CREATE as usize] =
        Instruction::new(contract::cfx_create::<false, H>, 0);
    table[opcode::CREATE2 as usize] =
        Instruction::new(contract::cfx_create::<true, H>, 0);
    table[opcode::CALL as usize] = Instruction::new(contract::cfx_call::<H>, 0);
    table[opcode::CALLCODE as usize] =
        Instruction::new(contract::cfx_callcode::<H>, 0);
    table[opcode::DELEGATECALL as usize] =
        Instruction::new(contract::cfx_delegatecall::<H>, 0);
    table[opcode::STATICCALL as usize] =
        Instruction::new(contract::cfx_staticcall::<H>, 0);

    table
}
