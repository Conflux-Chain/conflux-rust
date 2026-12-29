// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use cfx_vm_types as vm;
use revm_interpreter::InstructionResult;

/// Maps a REVM halting [`InstructionResult`] to Conflux's [`vm::Error`].
pub fn map_instruction_result(
    result: InstructionResult, last_opcode: Option<u8>,
) -> vm::Error {
    match result {
        InstructionResult::OutOfGas
        | InstructionResult::MemoryOOG
        | InstructionResult::MemoryLimitOOG
        | InstructionResult::PrecompileOOG
        | InstructionResult::InvalidOperandOOG
        | InstructionResult::ReentrancySentryOOG => vm::Error::OutOfGas,
        InstructionResult::StackUnderflow => vm::Error::StackUnderflow {
            instruction: "",
            wanted: 0,
            on_stack: 0,
        },
        InstructionResult::StackOverflow => vm::Error::OutOfStack {
            instruction: "",
            wanted: 0,
            limit: 1024,
        },
        InstructionResult::InvalidJump => {
            vm::Error::BadJumpDestination { destination: 0 }
        }
        InstructionResult::OpcodeNotFound
        | InstructionResult::InvalidFEOpcode
        | InstructionResult::NotActivated
        | InstructionResult::InvalidExtDelegateCallTarget => {
            vm::Error::BadInstruction {
                instruction: last_opcode.unwrap_or(0xfe),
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

    #[test]
    fn maps_common_errors() {
        assert_eq!(
            map_instruction_result(InstructionResult::OutOfGas, None),
            vm::Error::OutOfGas
        );
        assert_eq!(
            map_instruction_result(
                InstructionResult::ReentrancySentryOOG,
                None
            ),
            vm::Error::OutOfGas
        );
        assert_eq!(
            map_instruction_result(
                InstructionResult::StateChangeDuringStaticCall,
                None
            ),
            vm::Error::MutableCallInStaticContext
        );
        assert_eq!(
            map_instruction_result(
                InstructionResult::CallNotAllowedInsideStatic,
                None
            ),
            vm::Error::MutableCallInStaticContext
        );
        assert_eq!(
            map_instruction_result(
                InstructionResult::CreateInitCodeSizeLimit,
                None
            ),
            vm::Error::CreateInitCodeSizeLimit
        );
        assert_eq!(
            map_instruction_result(
                InstructionResult::CreateInitCodeStartingEF00,
                None
            ),
            vm::Error::CreateContractStartingWithEF
        );
        assert_eq!(
            map_instruction_result(
                InstructionResult::OpcodeNotFound,
                Some(0xef)
            ),
            vm::Error::BadInstruction { instruction: 0xef }
        );
        assert_eq!(
            map_instruction_result(InstructionResult::InvalidJump, None),
            vm::Error::BadJumpDestination { destination: 0 }
        );
        assert_eq!(
            map_instruction_result(InstructionResult::StackUnderflow, None),
            vm::Error::StackUnderflow {
                instruction: "",
                wanted: 0,
                on_stack: 0,
            }
        );
        assert_eq!(
            map_instruction_result(InstructionResult::StackOverflow, None),
            vm::Error::OutOfStack {
                instruction: "",
                wanted: 0,
                limit: 1024,
            }
        );
    }
}
