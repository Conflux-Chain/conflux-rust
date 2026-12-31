// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use crate::{
    convert::{revm_u256_to_h256_be, u256_from_revm, u256_to_revm},
    exec::CfxWire,
    host::CfxHostExt,
};
use cfx_vm_types as vm;
use revm_interpreter::{
    interpreter::resize_memory,
    interpreter_types::{Jumps, MemoryTr, RuntimeFlag, StackTr},
    Host, InstructionContext, InstructionExecResult, InstructionResult,
};
use std::sync::Arc;

/// Maximal subroutine stack size as specified in EIP-2315.
pub const MAX_SUB_STACK_SIZE: usize = 1023;

/// Compact bitmap of valid EIP-2315 `BEGINSUB` (`0x5c`) entrypoints.
#[derive(Debug, Clone)]
pub struct SubJumpTable {
    bits: Vec<u64>,
    len: usize,
}

impl SubJumpTable {
    /// Scans bytecode for `0x5c` (`BEGINSUB`) opcodes while skipping `PUSH1`..`PUSH32`
    /// immediate bytes, matching legacy `SharedCache::find_jump_and_sub_destinations`.
    pub fn analyze(code: &[u8]) -> Self {
        let len = code.len();
        let word_count = len.div_ceil(64);
        let mut bits = vec![0u64; word_count];
        let mut pos = 0;

        while pos < len {
            let op = code[pos];
            if op == 0x5c {
                bits[pos / 64] |= 1u64 << (pos % 64);
            } else if (0x60..=0x7f).contains(&op) {
                pos += (op - 0x60 + 1) as usize;
            }
            pos += 1;
        }

        Self { bits, len }
    }

    #[inline]
    pub fn is_valid(&self, pos: usize) -> bool {
        pos < self.len && (self.bits[pos / 64] & (1u64 << (pos % 64))) != 0
    }
}

/// Opcode `0x5c`: `BEGINSUB` (pre-Cancun) / `TLOAD` (Cancun+).
///
/// Preserves the pre-CIP-154 historical bug where `TLOAD` reads from persistent
/// storage instead of transient storage.
pub fn cfx_beginsub_tload<H: CfxHostExt + Host + ?Sized>(
    context: InstructionContext<'_, H, CfxWire>,
) -> InstructionExecResult {
    let spec = context.host.cfx_spec();
    if !spec.cancun_opcodes {
        let gas = spec.tier_step_gas[1] as u64;
        if !context.interpreter.gas.record_regular_cost(gas) {
            return Err(InstructionResult::OutOfGas);
        }
        context.interpreter.extend.custom_error =
            Some(vm::Error::InvalidSubEntry);
        return Err(InstructionResult::FatalExternalError);
    }

    let Some(top) = context.interpreter.stack.top() else {
        return Err(InstructionResult::StackUnderflow);
    };

    let gas = spec.warm_access_gas as u64;
    let use_transient = spec.cip154;
    if !context.interpreter.gas.record_regular_cost(gas) {
        return Err(InstructionResult::OutOfGas);
    }

    let key = revm_u256_to_h256_be(*top);
    let val = if use_transient {
        context.host.cfx_transient_storage_at(&key)
    } else {
        context.host.cfx_storage_at(&key)
    }
    .map_err(|_| InstructionResult::FatalExternalError)?;
    *top = u256_to_revm(val);
    Ok(())
}

/// Opcode `0x5d`: `RETURNSUB` (pre-Cancun) / `TSTORE` (Cancun+).
pub fn cfx_returnsub_tstore<H: CfxHostExt + Host + ?Sized>(
    context: InstructionContext<'_, H, CfxWire>,
) -> InstructionExecResult {
    let spec = context.host.cfx_spec();
    if !spec.cancun_opcodes {
        let gas = spec.tier_step_gas[3] as u64;
        if !context.interpreter.gas.record_regular_cost(gas) {
            return Err(InstructionResult::OutOfGas);
        }
        let Some(pos) = context.interpreter.extend.return_stack.pop() else {
            context.interpreter.extend.custom_error =
                Some(vm::Error::SubStackUnderflow {
                    wanted: 1,
                    on_stack: 0,
                });
            return Err(InstructionResult::FatalExternalError);
        };
        let orig_len = context.interpreter.bytecode.original_bytes().len();
        if pos >= orig_len {
            return Err(InstructionResult::Stop);
        }
        context.interpreter.bytecode.absolute_jump(pos);
        return Ok(());
    }

    let Some([key, val]) = StackTr::popn::<2>(&mut context.interpreter.stack)
    else {
        return Err(InstructionResult::StackUnderflow);
    };

    let gas = spec.warm_access_gas as u64;
    if !context.interpreter.gas.record_regular_cost(gas) {
        return Err(InstructionResult::OutOfGas);
    }

    if context.interpreter.runtime_flag.is_static() {
        return Err(InstructionResult::StateChangeDuringStaticCall);
    }

    context
        .host
        .cfx_transient_set_storage(
            revm_u256_to_h256_be(key),
            u256_from_revm(val),
        )
        .map_err(|_| InstructionResult::FatalExternalError)?;
    Ok(())
}

/// Opcode `0x5e`: `JUMPSUB` (pre-Cancun) / `MCOPY` (Cancun+).
///
/// Preserves pre-CIP-645 `MCOPY` semantics (0 base gas, expands memory only for
/// `dst + len`, zero-fills bytes read past current memory size) while still
/// checking that both `dst + len` and `src + len` fit in `usize`.
///
/// The `src` range check also applies to the historical (pre-`fix_eip5656`)
/// path: the legacy gasometer evaluated `mem_needed(src, len)` with `?` for
/// every Cancun MCOPY (only the *expansion* used `dst` alone), so a source
/// range that does not fit in `usize` already failed with `OutOfGas` there.
pub fn cfx_jumpsub_mcopy<H: CfxHostExt + Host + ?Sized>(
    context: InstructionContext<'_, H, CfxWire>,
) -> InstructionExecResult {
    let spec = context.host.cfx_spec();
    if !spec.cancun_opcodes {
        let Some([dest]) = StackTr::popn::<1>(&mut context.interpreter.stack)
        else {
            return Err(InstructionResult::StackUnderflow);
        };

        let gas = spec.tier_step_gas[5] as u64;
        if !context.interpreter.gas.record_regular_cost(gas) {
            return Err(InstructionResult::OutOfGas);
        }

        if context.interpreter.extend.return_stack.len() >= MAX_SUB_STACK_SIZE {
            context.interpreter.extend.custom_error =
                Some(vm::Error::OutOfSubStack {
                    wanted: 1,
                    limit: MAX_SUB_STACK_SIZE,
                });
            return Err(InstructionResult::FatalExternalError);
        }

        if context.interpreter.extend.sub_entrypoints.is_none() {
            let orig = context.interpreter.bytecode.original_bytes();
            context.interpreter.extend.sub_entrypoints =
                Some(Arc::new(SubJumpTable::analyze(orig.as_ref())));
        }
        let sub_table = context
            .interpreter
            .extend
            .sub_entrypoints
            .as_ref()
            .expect("initialized above");

        let valid_pos = usize::try_from(dest)
            .ok()
            .filter(|&p| sub_table.is_valid(p));

        let Some(pos) = valid_pos else {
            context.interpreter.extend.custom_error =
                Some(vm::Error::BadJumpDestination {
                    destination: dest.as_limbs()[0] as usize,
                });
            return Err(InstructionResult::FatalExternalError);
        };

        let ret_pc = context.interpreter.bytecode.pc();
        context.interpreter.extend.return_stack.push(ret_pc);
        let orig_len = context.interpreter.bytecode.original_bytes().len();
        let target = pos + 1;
        if target >= orig_len {
            return Err(InstructionResult::Stop);
        }
        context.interpreter.bytecode.absolute_jump(target);
        return Ok(());
    }

    let Some([dst_u256, src_u256, len_u256]) =
        StackTr::popn::<3>(&mut context.interpreter.stack)
    else {
        return Err(InstructionResult::StackUnderflow);
    };

    let Ok(len) = usize::try_from(len_u256) else {
        return Err(InstructionResult::OutOfGas);
    };

    let base_gas = if spec.cip645.opcode_update {
        spec.tier_step_gas[2] as u64
    } else {
        0
    };
    let copy_word_gas = spec.copy_gas as u64;
    let fix_eip5656 = spec.cip645.fix_eip5656;

    let Some(total_gas) = (len as u64)
        .checked_add(31)
        .map(|v| v >> 5)
        .and_then(|w| w.checked_mul(copy_word_gas))
        .and_then(|g| g.checked_add(base_gas))
    else {
        return Err(InstructionResult::OutOfGas);
    };

    if len == 0 {
        if !context.interpreter.gas.record_regular_cost(base_gas) {
            return Err(InstructionResult::OutOfGas);
        }
        return Ok(());
    }

    let (Ok(dst), Ok(src)) =
        (usize::try_from(dst_u256), usize::try_from(src_u256))
    else {
        return Err(InstructionResult::OutOfGas);
    };
    if dst.checked_add(len).is_none() || src.checked_add(len).is_none() {
        return Err(InstructionResult::OutOfGas);
    }

    if !context.interpreter.gas.record_regular_cost(total_gas) {
        return Err(InstructionResult::OutOfGas);
    }

    if fix_eip5656 {
        let max_off = std::cmp::max(dst, src);
        resize_memory(
            &mut context.interpreter.gas,
            &mut context.interpreter.memory,
            context.host.gas_params(),
            max_off,
            len,
        )?;
        context.interpreter.memory.copy(dst, src, len);
    } else {
        resize_memory(
            &mut context.interpreter.gas,
            &mut context.interpreter.memory,
            context.host.gas_params(),
            dst,
            len,
        )?;
        let mem_len = context.interpreter.memory.size();
        if src >= mem_len {
            return Ok(());
        }
        // Copy the in-bounds prefix in place (overlap-safe `copy_within`) and
        // zero-fill the tail that reads past the current memory size, without
        // temporary buffers.
        let copy_len = std::cmp::min(mem_len - src, len);
        context.interpreter.memory.copy(dst, src, copy_len);
        if copy_len < len {
            context.interpreter.memory.set_data(
                dst + copy_len,
                0,
                len - copy_len,
                &[],
            );
        }
    }
    Ok(())
}
