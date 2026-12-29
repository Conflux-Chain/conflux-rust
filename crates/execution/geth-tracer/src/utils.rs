//! Util functions for revm related ops
use crate::config::TraceStyle;
use alloy_primitives::{hex, Address as RAddress, B256, U256 as RU256};
use alloy_primitives_wrapper::{WAddress, WB256, WU256};
use alloy_sol_types::{ContractError, GenericRevertReason};
use cfx_types::{Address, H160, H256, U256};
use revm::interpreter::InstructionResult;
use revm_bytecode::{opcode, OpCode};

/// Converts a non successful [`InstructionResult`] to an error message.
///
/// Returns `None` if [`InstructionResult::is_ok`].
///
/// See also <https://github.com/ethereum/go-ethereum/blob/34d507215951fb3f4a5983b65e127577989a6db8/eth/tracers/native/call_flat.go#L39-L55>
pub(crate) fn fmt_error_msg(
    res: InstructionResult, kind: TraceStyle,
) -> Option<String> {
    if res.is_ok() {
        return None;
    }
    let msg = match res {
        InstructionResult::Revert => if kind.is_parity() {
            "Reverted"
        } else {
            "execution reverted"
        }
        .to_string(),
        InstructionResult::OutOfGas | InstructionResult::PrecompileOOG => {
            if kind.is_parity() {
                "Out of gas"
            } else {
                "out of gas"
            }
            .to_string()
        }
        InstructionResult::OutOfFunds => if kind.is_parity() {
            "Insufficient balance for transfer"
        } else {
            "insufficient balance for transfer"
        }
        .to_string(),
        InstructionResult::MemoryOOG => if kind.is_parity() {
            "Out of gas"
        } else {
            "out of gas: out of memory"
        }
        .to_string(),
        InstructionResult::MemoryLimitOOG => if kind.is_parity() {
            "Out of gas"
        } else {
            "out of gas: reach memory limit"
        }
        .to_string(),
        InstructionResult::InvalidOperandOOG => if kind.is_parity() {
            "Out of gas"
        } else {
            "out of gas: invalid operand"
        }
        .to_string(),
        InstructionResult::OpcodeNotFound => if kind.is_parity() {
            "Bad instruction"
        } else {
            "invalid opcode"
        }
        .to_string(),
        InstructionResult::StackOverflow => "Out of stack".to_string(),
        InstructionResult::InvalidJump => if kind.is_parity() {
            "Bad jump destination"
        } else {
            "invalid jump destination"
        }
        .to_string(),
        InstructionResult::PrecompileError => if kind.is_parity() {
            "Built-in failed"
        } else {
            "precompiled failed"
        }
        .to_string(),
        InstructionResult::InvalidFEOpcode => if kind.is_parity() {
            "Bad instruction"
        } else {
            "invalid opcode: INVALID"
        }
        .to_string(),
        InstructionResult::ReentrancySentryOOG => if kind.is_parity() {
            "Out of gas"
        } else {
            "out of gas: not enough gas for reentrancy sentry"
        }
        .to_string(),
        status => format!("{status:?}"),
    };

    Some(msg)
}

/// creates the memory data in 32byte chunks
/// see <https://github.com/ethereum/go-ethereum/blob/366d2169fbc0e0f803b68c042b77b6b480836dbc/eth/tracers/logger/logger.go#L450-L452>
#[inline]
pub(crate) fn convert_memory(data: &[u8]) -> Vec<String> {
    let mut memory = Vec::with_capacity((data.len() + 31) / 32);
    for idx in (0..data.len()).step_by(32) {
        let len = std::cmp::min(idx + 32, data.len());
        memory.push(hex::encode(&data[idx..len]));
    }
    memory
}

/// Get the gas used, accounting for refunds
#[inline]
pub(crate) fn gas_used(spent: u64, refunded: u64) -> u64 {
    let refund_quotient = 5;
    spent - (refunded).min(spent / refund_quotient)
}

/// Returns a non empty revert reason if the output is a revert/error.
#[inline]
pub(crate) fn maybe_revert_reason(output: &[u8]) -> Option<String> {
    let reason = match GenericRevertReason::decode(output)? {
        GenericRevertReason::ContractError(err) => {
            match err {
                // return the raw revert reason and don't use the revert's
                // display message
                ContractError::Revert(revert) => revert.reason,
                err => err.to_string(),
            }
        }
        GenericRevertReason::RawString(err) => err,
    };
    if reason.is_empty() {
        None
    } else {
        Some(reason)
    }
}

/// Returns the number of items pushed on the stack by a given opcode.
/// This used to determine how many stack etries to put in the `push` element
/// in a parity vmTrace.
/// The value is obvious for most opcodes, but SWAP* and DUP* are a bit weird,
/// and we handle those as they are handled in parity vmtraces.
/// For reference: <https://github.com/ledgerwatch/erigon/blob/9b74cf0384385817459f88250d1d9c459a18eab1/turbo/jsonrpc/trace_adhoc.go#L451>
pub(crate) fn stack_push_count(
    step_op: u8, cancun_enabled: bool, cip645: bool, cip166: bool,
) -> usize {
    match step_op {
        opcode::TLOAD => usize::from(cancun_enabled),
        opcode::BLOBHASH | opcode::BLOBBASEFEE => {
            usize::from(cancun_enabled && cip645)
        }
        opcode::CLZ => usize::from(cancun_enabled && cip645 && cip166),
        _ => OpCode::new(step_op)
            .map(|op| op.outputs() as usize)
            .unwrap_or(0),
    }
}

// convert from cfx U256 to alloy U256
pub fn to_alloy_u256(u: U256) -> RU256 { WU256::from(u).into() }

pub fn to_alloy_address(h: H160) -> RAddress { WAddress::from(h).into() }

pub fn to_alloy_h256(h: H256) -> B256 {
    // B256::from(h.0)
    WB256::from(h).into()
}

pub fn from_alloy_address(address: RAddress) -> Address {
    WAddress::from(address).into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_sol_types::{GenericContractError, SolInterface};

    #[test]
    fn decode_revert_reason() {
        let err = GenericContractError::Revert("my revert".into());
        let encoded = err.abi_encode();
        let reason = maybe_revert_reason(&encoded).unwrap();
        assert_eq!(reason, "my revert");
    }

    // <https://etherscan.io/tx/0x105707c8e3b3675a8424a7b0820b271cbe394eaf4d5065b03c273298e3a81314>
    #[test]
    fn decode_revert_reason_with_error() {
        let err = hex!("08c379a000000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000024556e697377617056323a20494e53554646494349454e545f494e5055545f414d4f554e5400000000000000000000000000000000000000000000000000000080");
        let reason = maybe_revert_reason(&err[..]).unwrap();
        assert_eq!(reason, "UniswapV2: INSUFFICIENT_INPUT_AMOUNT");
    }

    #[test]
    fn stack_push_count_matches_cip_gates() {
        assert_eq!(stack_push_count(opcode::DUP1, false, false, false), 2);
        assert_eq!(stack_push_count(opcode::DUP16, false, false, false), 17);
        assert_eq!(stack_push_count(opcode::SWAP1, false, false, false), 2);
        assert_eq!(stack_push_count(opcode::SWAP16, false, false, false), 17);
        assert_eq!(stack_push_count(0x5c, false, false, false), 0); // BEGINSUB
        assert_eq!(stack_push_count(0x5c, true, false, false), 1); // TLOAD
        assert_eq!(stack_push_count(0x5d, true, true, false), 0); // TSTORE
        assert_eq!(stack_push_count(0x5e, true, true, false), 0); // MCOPY
        assert_eq!(stack_push_count(0x49, true, false, false), 0); // BLOBHASH pre-645
        assert_eq!(stack_push_count(0x49, true, true, false), 1); // BLOBHASH post-645
        assert_eq!(stack_push_count(0x4a, true, false, false), 0); // BLOBBASEFEE pre-645
        assert_eq!(stack_push_count(0x4a, true, true, false), 1); // BLOBBASEFEE post-645
        assert_eq!(stack_push_count(0x1e, true, true, false), 0); // CLZ pre-166
        assert_eq!(stack_push_count(0x1e, true, true, true), 1); // CLZ post-166
        assert_eq!(stack_push_count(opcode::CALL, true, true, true), 1);
        assert_eq!(stack_push_count(opcode::PUSH0, true, true, true), 1);
        assert_eq!(stack_push_count(0x0c, true, true, true), 0); // unknown
    }
}
