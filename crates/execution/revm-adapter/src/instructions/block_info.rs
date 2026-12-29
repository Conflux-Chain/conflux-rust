// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use crate::{convert::u256_from_revm, host::CfxHostExt};
use alloy_primitives::U256 as RevmU256;
use cfx_types::{Space, U256};
use cfx_vm_types::BlockHashSource;
use revm_interpreter::{
    interpreter_types::{InterpreterTypes, StackTr},
    Host, InstructionContext, InstructionExecResult, InstructionResult,
};

/// Conflux `BLOCKHASH` override.
///
/// Matches Conflux's `gasometer` pricing for both `align_evm` (20 gas, 256
/// window) and CIP-133 state-backed block hashes (65536 window with cold/warm
/// cost).
pub fn cfx_blockhash<WIRE: InterpreterTypes, H: CfxHostExt + Host + ?Sized>(
    context: InstructionContext<'_, H, WIRE>,
) -> InstructionExecResult {
    let Some(top) = context.interpreter.stack.top() else {
        return Err(InstructionResult::StackUnderflow);
    };

    let requested = u256_from_revm(*top);
    let spec = context.host.cfx_spec();
    let space = context.host.cfx_space();

    let gas = if space == Space::Ethereum && spec.align_evm {
        spec.blockhash_gas
    } else if !spec.cip645.blockhash_gas {
        match context.host.cfx_blockhash_source() {
            BlockHashSource::Env => spec.blockhash_gas,
            BlockHashSource::State => spec.sload_gas(),
        }
    } else if requested > U256::from(u64::MAX) {
        spec.warm_access_gas
    } else {
        let block_number = requested.as_u64();
        let env = context.host.cfx_env();
        let diff = match space {
            Space::Native => env.number.checked_sub(block_number),
            Space::Ethereum => env.epoch_height.checked_sub(block_number),
        };
        if diff.map_or(false, |x| x > 256 && x < 65536) {
            spec.cold_sload_gas
        } else {
            spec.warm_access_gas
        }
    };

    if !context.interpreter.gas.record_regular_cost(gas as u64) {
        return Err(InstructionResult::OutOfGas);
    }

    let hash = context
        .host
        .cfx_blockhash(requested)
        .map_err(|_| InstructionResult::FatalExternalError)?;

    if let Some(top) = context.interpreter.stack.top() {
        *top = RevmU256::from_be_bytes(hash.0);
    }
    Ok(())
}
