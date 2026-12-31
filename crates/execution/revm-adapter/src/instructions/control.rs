// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use crate::exec::CfxWire;
use alloy_primitives::U256 as RevmU256;
use cfx_vm_types as vm;
use revm_interpreter::{
    interpreter_types::{Jumps, StackTr},
    InstructionContext, InstructionExecResult, InstructionResult, Interpreter,
};

/// Opcode `0x56`: `JUMP`.
///
/// Same semantics and gas as REVM's `jump`, but records the precise
/// `BadJumpDestination { destination }` on failure (REVM only reports
/// `InvalidJump` after the target has been popped).
pub fn cfx_jump<H: ?Sized>(
    context: InstructionContext<'_, H, CfxWire>,
) -> InstructionExecResult {
    let Some([target]) = StackTr::popn::<1>(&mut context.interpreter.stack)
    else {
        return Err(InstructionResult::StackUnderflow);
    };
    jump_inner(context.interpreter, target)
}

/// Opcode `0x57`: `JUMPI`. See [`cfx_jump`].
pub fn cfx_jumpi<H: ?Sized>(
    context: InstructionContext<'_, H, CfxWire>,
) -> InstructionExecResult {
    let Some([target, cond]) =
        StackTr::popn::<2>(&mut context.interpreter.stack)
    else {
        return Err(InstructionResult::StackUnderflow);
    };
    if !cond.is_zero() {
        jump_inner(context.interpreter, target)?;
    }
    Ok(())
}

#[inline(always)]
fn jump_inner(
    interpreter: &mut Interpreter<CfxWire>, target: RevmU256,
) -> InstructionExecResult {
    let dest = usize::try_from(target)
        .ok()
        .filter(|&d| interpreter.bytecode.is_valid_legacy_jump(d));
    let Some(dest) = dest else {
        // Matches the legacy interpreter: `jump_u.low_u64() as usize`.
        interpreter.extend.custom_error = Some(vm::Error::BadJumpDestination {
            destination: target.as_limbs()[0] as usize,
        });
        return Err(InstructionResult::InvalidJump);
    };
    interpreter.bytecode.absolute_jump(dest);
    Ok(())
}
