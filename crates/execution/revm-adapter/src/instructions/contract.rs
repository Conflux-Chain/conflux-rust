// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use crate::{
    convert::{addr_from_revm, u256_from_revm},
    exec::CfxWire,
    host::CfxHostExt,
};
use alloy_primitives::{Bytes, B256, U256 as RevmU256};
use cfx_types::{Space, U256};
use cfx_vm_types::Spec;
use revm_bytecode::Bytecode;
use revm_context_interface::cfg::GasParams;
use revm_interpreter::{
    instructions::utility::IntoAddress,
    interpreter::resize_memory,
    interpreter_types::{
        InputsTr, LoopControl, MemoryTr, RuntimeFlag, StackTr,
    },
    CallInput, CallInputs, CallScheme, CallValue, CreateInputs, CreateScheme,
    FrameInput, Host, InstructionContext, InstructionExecResult,
    InstructionResult, Interpreter, InterpreterAction,
};
use std::{cmp, ops::Range};

#[inline]
fn calc_sub_gas_provided(
    spec: &Spec, remaining: u64, requested: Option<u64>,
) -> u64 {
    match spec.sub_gas_cap_divisor {
        Some(cap_divisor) => {
            let max_provided = match cap_divisor {
                64 => remaining - (remaining >> 6),
                d => remaining - remaining / (d as u64),
            };
            match requested {
                Some(r) => cmp::min(r, max_provided),
                None => max_provided,
            }
        }
        None => match requested {
            Some(r) => cmp::min(r, remaining),
            None => remaining,
        },
    }
}

#[inline]
fn resize_memory_checked(
    interpreter: &mut Interpreter<CfxWire>, gas_params: &GasParams,
    offset: RevmU256, len: usize,
) -> Result<Range<usize>, InstructionResult> {
    if len == 0 {
        return Ok(0..0);
    }
    let Ok(offset) = usize::try_from(offset) else {
        return Err(InstructionResult::MemoryOOG);
    };
    if offset.checked_add(len).is_none() {
        return Err(InstructionResult::MemoryOOG);
    }
    resize_memory(
        &mut interpreter.gas,
        &mut interpreter.memory,
        gas_params,
        offset,
        len,
    )?;
    Ok(offset..offset + len)
}

/// Conflux `CREATE` / `CREATE2` override.
///
/// Matches Conflux's `gasometer` pricing (Core Space `CREATE` charges
/// `sha3_word_gas` = 6/word, optional EIP-3860 `init_code_word_gas` and size
/// limit, and `spec.sub_gas_cap_divisor`).
pub fn cfx_create<const IS_CREATE2: bool, H: CfxHostExt + Host + ?Sized>(
    context: InstructionContext<'_, H, CfxWire>,
) -> InstructionExecResult {
    let (value, code_offset, len_u256, scheme) = if IS_CREATE2 {
        let Some([value, code_offset, len_u256, salt]) =
            StackTr::popn::<4>(&mut context.interpreter.stack)
        else {
            return Err(InstructionResult::StackUnderflow);
        };
        (value, code_offset, len_u256, CreateScheme::Create2 { salt })
    } else {
        let Some([value, code_offset, len_u256]) =
            StackTr::popn::<3>(&mut context.interpreter.stack)
        else {
            return Err(InstructionResult::StackUnderflow);
        };
        (value, code_offset, len_u256, CreateScheme::Create)
    };

    let Ok(len) = usize::try_from(len_u256) else {
        return Err(InstructionResult::OutOfGas);
    };

    let spec = context.host.cfx_spec().clone();
    let space = context.host.cfx_space();

    let sha3_word_price = if !IS_CREATE2 && space == Space::Ethereum {
        0
    } else {
        spec.sha3_word_gas as u64
    };
    let init_code_word_price = if spec.cip645.eip3860 {
        spec.init_code_word_gas as u64
    } else {
        0
    };
    let word_price = sha3_word_price + init_code_word_price;

    let Some(base_gas) = (len as u64)
        .checked_add(31)
        .map(|v| v >> 5)
        .and_then(|w| w.checked_mul(word_price))
        .and_then(|g| g.checked_add(spec.create_gas as u64))
    else {
        return Err(InstructionResult::OutOfGas);
    };

    if !context.interpreter.gas.record_regular_cost(base_gas) {
        return Err(InstructionResult::OutOfGas);
    }

    let code_range = resize_memory_checked(
        context.interpreter,
        context.host.gas_params(),
        code_offset,
        len,
    )?;

    if spec.cip645.eip3860
        && u256_from_revm(len_u256) > U256::from(spec.init_code_data_limit)
    {
        return Err(InstructionResult::CreateInitCodeSizeLimit);
    }

    if context.interpreter.runtime_flag.is_static() {
        return Err(InstructionResult::StateChangeDuringStaticCall);
    }

    let remaining = context.interpreter.gas.remaining();
    let gas_limit = calc_sub_gas_provided(&spec, remaining, None);
    if !context.interpreter.gas.record_regular_cost(gas_limit) {
        return Err(InstructionResult::OutOfGas);
    }

    let init_code = if len == 0 {
        Bytes::new()
    } else {
        Bytes::copy_from_slice(
            context
                .interpreter
                .memory
                .slice_len(code_range.start, len)
                .as_ref(),
        )
    };

    context
        .interpreter
        .bytecode
        .set_action(InterpreterAction::NewFrame(FrameInput::Create(Box::new(
            CreateInputs::new(
                context.interpreter.input.target_address(),
                scheme,
                value,
                init_code,
                gas_limit,
                0,
            ),
        ))));
    Err(InstructionResult::Suspend)
}

/// Conflux `CALL` override.
pub fn cfx_call<H: CfxHostExt + Host + ?Sized>(
    context: InstructionContext<'_, H, CfxWire>,
) -> InstructionExecResult {
    let Some([gas_u256, to, value, in_off, in_len, out_off, out_len]) =
        StackTr::popn::<7>(&mut context.interpreter.stack)
    else {
        return Err(InstructionResult::StackUnderflow);
    };
    cfx_call_common(
        context,
        CallScheme::Call,
        gas_u256,
        to,
        value,
        in_off,
        in_len,
        out_off,
        out_len,
    )
}

/// Conflux `CALLCODE` override.
pub fn cfx_callcode<H: CfxHostExt + Host + ?Sized>(
    context: InstructionContext<'_, H, CfxWire>,
) -> InstructionExecResult {
    let Some([gas_u256, to, value, in_off, in_len, out_off, out_len]) =
        StackTr::popn::<7>(&mut context.interpreter.stack)
    else {
        return Err(InstructionResult::StackUnderflow);
    };
    cfx_call_common(
        context,
        CallScheme::CallCode,
        gas_u256,
        to,
        value,
        in_off,
        in_len,
        out_off,
        out_len,
    )
}

/// Conflux `DELEGATECALL` override.
pub fn cfx_delegatecall<H: CfxHostExt + Host + ?Sized>(
    context: InstructionContext<'_, H, CfxWire>,
) -> InstructionExecResult {
    let Some([gas_u256, to, in_off, in_len, out_off, out_len]) =
        StackTr::popn::<6>(&mut context.interpreter.stack)
    else {
        return Err(InstructionResult::StackUnderflow);
    };
    cfx_call_common(
        context,
        CallScheme::DelegateCall,
        gas_u256,
        to,
        RevmU256::ZERO,
        in_off,
        in_len,
        out_off,
        out_len,
    )
}

/// Conflux `STATICCALL` override.
pub fn cfx_staticcall<H: CfxHostExt + Host + ?Sized>(
    context: InstructionContext<'_, H, CfxWire>,
) -> InstructionExecResult {
    let Some([gas_u256, to, in_off, in_len, out_off, out_len]) =
        StackTr::popn::<6>(&mut context.interpreter.stack)
    else {
        return Err(InstructionResult::StackUnderflow);
    };
    cfx_call_common(
        context,
        CallScheme::StaticCall,
        gas_u256,
        to,
        RevmU256::ZERO,
        in_off,
        in_len,
        out_off,
        out_len,
    )
}

#[allow(clippy::too_many_arguments)]
fn cfx_call_common<H: CfxHostExt + Host + ?Sized>(
    context: InstructionContext<'_, H, CfxWire>, scheme: CallScheme,
    local_gas_u256: RevmU256, to: RevmU256, value: RevmU256,
    in_off: RevmU256, in_len_u256: RevmU256, out_off: RevmU256,
    out_len_u256: RevmU256,
) -> InstructionExecResult {
    let to_revm = to.into_address();
    let addr = addr_from_revm(to_revm);
    let spec = context.host.cfx_spec().clone();
    let space = context.host.cfx_space();

    let call_base_gas: u64 = if !spec.cip645.eip_cold_warm_access {
        spec.call_gas as u64
    } else {
        let first_gas = if context.host.cfx_is_warm_account(&addr) {
            spec.warm_access_gas
        } else {
            spec.cold_account_access_cost
        } as u64;

        if context.interpreter.gas.remaining() < first_gas {
            return Err(InstructionResult::OutOfGas);
        }

        let maybe_code = context
            .host
            .cfx_extcode(&addr)
            .map_err(|_| InstructionResult::FatalExternalError)?;

        // Read-only warmth check on EIP-7702 delegate: MUST NOT warm `delegated`
        // so `warm_skipped_call_delegation = false` matches legacy behavior.
        if let Some(delegated) = maybe_code
            .as_deref()
            .and_then(|c| primitives::extract_7702_payload(c.as_slice()))
        {
            let delegate_gas = if context.host.cfx_is_warm_account(&delegated) {
                spec.warm_access_gas
            } else {
                spec.cold_account_access_cost
            } as u64;
            first_gas.saturating_add(delegate_gas)
        } else {
            first_gas
        }
    };

    let has_transfer = matches!(scheme, CallScheme::Call | CallScheme::CallCode)
        && !value.is_zero();

    let mut total_gas = call_base_gas;
    if scheme == CallScheme::Call && has_transfer {
        let exists = context
            .host
            .cfx_exists_and_not_null(&addr)
            .map_err(|_| InstructionResult::FatalExternalError)?;
        if !exists {
            let ratio = if space == Space::Ethereum {
                spec.evm_gas_ratio
            } else {
                1
            };
            total_gas = total_gas
                .saturating_add((spec.call_new_account_gas * ratio) as u64);
        }
    }

    if has_transfer {
        total_gas = total_gas.saturating_add(spec.call_value_transfer_gas as u64);
    }

    if !context.interpreter.gas.record_regular_cost(total_gas) {
        return Err(InstructionResult::OutOfGas);
    }

    let (Ok(in_len), Ok(out_len)) =
        (usize::try_from(in_len_u256), usize::try_from(out_len_u256))
    else {
        return Err(InstructionResult::OutOfGas);
    };

    let gas_params = context.host.gas_params();
    let in_range_local =
        resize_memory_checked(context.interpreter, gas_params, in_off, in_len)?;
    let out_range =
        resize_memory_checked(context.interpreter, gas_params, out_off, out_len)?;

    let in_range = if in_range_local.is_empty() {
        in_range_local
    } else {
        let offset = context.interpreter.memory.local_memory_offset();
        in_range_local.start.saturating_add(offset)
            ..in_range_local.end.saturating_add(offset)
    };

    let requested = u64::try_from(local_gas_u256).unwrap_or(u64::MAX);
    let remaining = context.interpreter.gas.remaining();
    let provided = calc_sub_gas_provided(&spec, remaining, Some(requested));
    if !context.interpreter.gas.record_regular_cost(provided) {
        return Err(InstructionResult::OutOfGas);
    }

    let gas_limit = if has_transfer {
        provided.saturating_add(spec.call_stipend as u64)
    } else {
        provided
    };

    if scheme == CallScheme::Call
        && has_transfer
        && context.interpreter.runtime_flag.is_static()
    {
        return Err(InstructionResult::CallNotAllowedInsideStatic);
    }

    let (target_address, caller, call_value, is_static) = match scheme {
        CallScheme::Call => (
            to_revm,
            context.interpreter.input.target_address(),
            CallValue::Transfer(value),
            context.interpreter.runtime_flag.is_static(),
        ),
        CallScheme::CallCode => (
            context.interpreter.input.target_address(),
            context.interpreter.input.target_address(),
            CallValue::Transfer(value),
            context.interpreter.runtime_flag.is_static(),
        ),
        CallScheme::DelegateCall => (
            context.interpreter.input.target_address(),
            context.interpreter.input.caller_address(),
            CallValue::Apparent(context.interpreter.input.call_value()),
            context.interpreter.runtime_flag.is_static(),
        ),
        CallScheme::StaticCall => (
            to_revm,
            context.interpreter.input.target_address(),
            CallValue::Transfer(RevmU256::ZERO),
            true,
        ),
    };

    context
        .interpreter
        .bytecode
        .set_action(InterpreterAction::NewFrame(FrameInput::Call(Box::new(
            CallInputs {
                input: CallInput::SharedBuffer(in_range),
                gas_limit,
                reservoir: 0,
                target_address,
                caller,
                bytecode_address: to_revm,
                known_bytecode: (B256::ZERO, Bytecode::default()),
                value: call_value,
                scheme,
                is_static,
                return_memory_offset: out_range,
                charged_new_account_state_gas: false,
            },
        ))));
    Err(InstructionResult::Suspend)
}
