// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use cfx_vm_types as vm;
use revm_bytecode::OpCode;
use revm_interpreter::InstructionResult;

/// Interpreter state captured at the point where REVM halted, used to build
/// detailed Conflux [`vm::Error`]s (matching the legacy interpreter's
/// diagnostics).
#[derive(Debug, Clone, Copy)]
pub struct HaltContext {
    /// Opcode that caused the halt, if known.
    pub opcode: Option<u8>,
    /// Stack depth when the failing instruction started executing.
    pub stack_len: usize,
    /// Conflux `Spec::stack_limit`.
    pub stack_limit: usize,
    /// Conflux `Spec::cancun_opcodes` (selects `0x5c..=0x5e` semantics).
    pub cancun_opcodes: bool,
}

impl HaltContext {
    /// Context without any interpreter state (used in tests / fallbacks).
    pub const fn unknown(opcode: Option<u8>) -> Self {
        Self {
            opcode,
            stack_len: 0,
            stack_limit: 1024,
            cancun_opcodes: true,
        }
    }
}

/// Returns `(name, stack inputs, stack outputs)` for `opcode` using the legacy
/// Conflux instruction naming (`SHA3`, `SUICIDE`, pre-Cancun EIP-2315
/// subroutine opcodes).
pub fn instruction_info(
    opcode: u8, cancun_opcodes: bool,
) -> Option<(&'static str, usize, usize)> {
    match opcode {
        0x20 => return Some(("SHA3", 2, 1)),
        0xff => return Some(("SUICIDE", 1, 0)),
        0x5c if !cancun_opcodes => return Some(("BEGINSUB", 0, 0)),
        0x5d if !cancun_opcodes => return Some(("RETURNSUB", 0, 0)),
        0x5e if !cancun_opcodes => return Some(("JUMPSUB", 1, 0)),
        _ => {}
    }
    let info = OpCode::new(opcode)?.info();
    Some((info.name(), info.inputs() as usize, info.outputs() as usize))
}

/// Maps a REVM halting [`InstructionResult`] to Conflux's [`vm::Error`].
///
/// Note: `InvalidJump` destinations cannot be recovered here because the
/// target has already been popped; the Conflux `JUMP`/`JUMPI` overrides record
/// a precise `BadJumpDestination` as a custom error instead, so this mapping
/// is only a fallback.
pub fn map_instruction_result(
    result: InstructionResult, halt: &HaltContext,
) -> vm::Error {
    let info = halt
        .opcode
        .and_then(|op| instruction_info(op, halt.cancun_opcodes));
    let stack_underflow = || {
        let (instruction, wanted) =
            info.map_or(("", 0), |(name, inputs, _)| (name, inputs));
        vm::Error::StackUnderflow {
            instruction,
            wanted,
            on_stack: halt.stack_len,
        }
    };

    match result {
        InstructionResult::OutOfGas
        | InstructionResult::MemoryOOG
        | InstructionResult::MemoryLimitOOG
        | InstructionResult::PrecompileOOG
        | InstructionResult::InvalidOperandOOG
        | InstructionResult::ReentrancySentryOOG => vm::Error::OutOfGas,
        InstructionResult::StackUnderflow => stack_underflow(),
        InstructionResult::StackOverflow => match info {
            // REVM's `DUPn` reports `StackOverflow` for both underflow and
            // overflow; the legacy interpreter reported underflow first.
            Some((_, inputs, _)) if halt.stack_len < inputs => {
                stack_underflow()
            }
            Some((name, inputs, outputs)) => vm::Error::OutOfStack {
                instruction: name,
                wanted: outputs.saturating_sub(inputs),
                limit: halt.stack_limit,
            },
            None => vm::Error::OutOfStack {
                instruction: "",
                wanted: 0,
                limit: halt.stack_limit,
            },
        },
        InstructionResult::InvalidJump => {
            vm::Error::BadJumpDestination { destination: 0 }
        }
        InstructionResult::OpcodeNotFound
        | InstructionResult::InvalidFEOpcode
        | InstructionResult::NotActivated
        | InstructionResult::InvalidExtDelegateCallTarget => {
            vm::Error::BadInstruction {
                instruction: halt.opcode.unwrap_or(0xfe),
            }
        }
        InstructionResult::StateChangeDuringStaticCall
        | InstructionResult::CallNotAllowedInsideStatic => {
            vm::Error::MutableCallInStaticContext
        }
        InstructionResult::OutOfOffset => vm::Error::OutOfBounds,
        InstructionResult::CreateInitCodeSizeLimit => {
            vm::Error::CreateInitCodeSizeLimit
        }
        InstructionResult::CreateInitCodeStartingEF00 => {
            vm::Error::CreateContractStartingWithEF
        }
        InstructionResult::Revert => vm::Error::Reverted,
        other => {
            log::warn!(
                "Unexpected REVM InstructionResult mapped to OutOfGas: {:?}",
                other
            );
            vm::Error::OutOfGas
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(result: InstructionResult) -> vm::Error {
        map_instruction_result(result, &HaltContext::unknown(None))
    }

    #[test]
    fn maps_common_errors() {
        assert_eq!(map(InstructionResult::OutOfGas), vm::Error::OutOfGas);
        assert_eq!(
            map(InstructionResult::ReentrancySentryOOG),
            vm::Error::OutOfGas
        );
        assert_eq!(
            map(InstructionResult::StateChangeDuringStaticCall),
            vm::Error::MutableCallInStaticContext
        );
        assert_eq!(
            map(InstructionResult::CallNotAllowedInsideStatic),
            vm::Error::MutableCallInStaticContext
        );
        assert_eq!(
            map(InstructionResult::CreateInitCodeSizeLimit),
            vm::Error::CreateInitCodeSizeLimit
        );
        assert_eq!(
            map(InstructionResult::CreateInitCodeStartingEF00),
            vm::Error::CreateContractStartingWithEF
        );
        assert_eq!(
            map_instruction_result(
                InstructionResult::OpcodeNotFound,
                &HaltContext::unknown(Some(0xef))
            ),
            vm::Error::BadInstruction { instruction: 0xef }
        );
        assert_eq!(
            map(InstructionResult::InvalidJump),
            vm::Error::BadJumpDestination { destination: 0 }
        );
    }

    #[test]
    fn stack_errors_carry_instruction_details() {
        let halt = |opcode, stack_len| HaltContext {
            opcode: Some(opcode),
            stack_len,
            stack_limit: 1024,
            cancun_opcodes: true,
        };
        // ADD with one stack item.
        assert_eq!(
            map_instruction_result(
                InstructionResult::StackUnderflow,
                &halt(0x01, 1)
            ),
            vm::Error::StackUnderflow {
                instruction: "ADD",
                wanted: 2,
                on_stack: 1,
            }
        );
        // PUSH1 on a full stack.
        assert_eq!(
            map_instruction_result(
                InstructionResult::StackOverflow,
                &halt(0x60, 1024)
            ),
            vm::Error::OutOfStack {
                instruction: "PUSH1",
                wanted: 1,
                limit: 1024,
            }
        );
        // DUP3 with two items: REVM reports StackOverflow, legacy reported
        // underflow.
        assert_eq!(
            map_instruction_result(
                InstructionResult::StackOverflow,
                &halt(0x82, 2)
            ),
            vm::Error::StackUnderflow {
                instruction: "DUP3",
                wanted: 3,
                on_stack: 2,
            }
        );
        // Legacy names are preserved.
        assert_eq!(
            map_instruction_result(
                InstructionResult::StackUnderflow,
                &halt(0x20, 0)
            ),
            vm::Error::StackUnderflow {
                instruction: "SHA3",
                wanted: 2,
                on_stack: 0,
            }
        );
        let mut pre_cancun = halt(0x5e, 0);
        pre_cancun.cancun_opcodes = false;
        assert_eq!(
            map_instruction_result(
                InstructionResult::StackUnderflow,
                &pre_cancun
            ),
            vm::Error::StackUnderflow {
                instruction: "JUMPSUB",
                wanted: 1,
                on_stack: 0,
            }
        );
    }
}
