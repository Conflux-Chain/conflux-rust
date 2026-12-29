// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

pub mod block_info;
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
/// with zero heap allocation and zero `unsafe`.
#[inline]
pub const fn cfx_instruction_table<H: CfxHostExt + Host>(
) -> InstructionTable<CfxWire, H> {
    const { cfx_instruction_table_impl::<H>() }
}

const fn cfx_instruction_table_impl<H: CfxHostExt + Host>(
) -> InstructionTable<CfxWire, H> {
    let mut table = instruction_table::<CfxWire, H>();
    table[opcode::SSTORE as usize] =
        Instruction::new(host::cfx_sstore::<CfxWire, H>, 0);
    table[opcode::SELFDESTRUCT as usize] =
        Instruction::new(host::cfx_selfdestruct::<CfxWire, H>, 0);
    table[opcode::BLOCKHASH as usize] =
        Instruction::new(block_info::cfx_blockhash::<CfxWire, H>, 0);
    table
}
