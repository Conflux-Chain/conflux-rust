// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use crate::{
    convert::{addr_from_revm, revm_u256_to_h256_be, u256_from_revm, u256_to_revm},
    host::CfxHostExt,
};
use cfx_types::{Space, H256};
use revm_interpreter::{
    instructions::utility::IntoAddress,
    interpreter::resize_memory,
    interpreter_types::{InterpreterTypes, MemoryTr, RuntimeFlag, StackTr},
    Host, InstructionContext, InstructionExecResult, InstructionResult,
};

/// Conflux `LOG0`..`LOG4` override.
///
/// Same semantics and gas as REVM's `log::<N>`, but forwards the record
/// through [`CfxHostExt::cfx_log`] so a `vm::Context::log` failure halts the
/// interpreter immediately with `FatalExternalError` (REVM's `Host::log` has no
/// way to report failure). The data is passed straight from memory without an
/// intermediate copy.
pub fn cfx_log<
    const N: usize,
    WIRE: InterpreterTypes,
    H: CfxHostExt + Host + ?Sized,
>(
    context: InstructionContext<'_, H, WIRE>,
) -> InstructionExecResult {
    if context.interpreter.runtime_flag.is_static() {
        return Err(InstructionResult::StateChangeDuringStaticCall);
    }

    // Check the full stack requirement up front (as the legacy interpreter
    // did) so underflow diagnostics report the untouched stack depth.
    if context.interpreter.stack.len() < N + 2 {
        return Err(InstructionResult::StackUnderflow);
    }
    let Some([offset, len]) = context.interpreter.stack.popn::<2>() else {
        return Err(InstructionResult::StackUnderflow);
    };
    let Ok(len) = usize::try_from(len) else {
        return Err(InstructionResult::InvalidOperandOOG);
    };
    if !context
        .interpreter
        .gas
        .record_regular_cost(context.host.gas_params().log_cost(N as u8, len as u64))
    {
        return Err(InstructionResult::OutOfGas);
    }

    let offset = if len == 0 {
        0
    } else {
        let Ok(offset) = usize::try_from(offset) else {
            return Err(InstructionResult::InvalidOperandOOG);
        };
        resize_memory(
            &mut context.interpreter.gas,
            &mut context.interpreter.memory,
            context.host.gas_params(),
            offset,
            len,
        )?;
        offset
    };

    let Some(topics) = context.interpreter.stack.popn::<N>() else {
        return Err(InstructionResult::StackUnderflow);
    };
    let topics: Vec<H256> =
        topics.into_iter().map(revm_u256_to_h256_be).collect();

    let res = if len == 0 {
        context.host.cfx_log(topics, &[])
    } else {
        let data = context.interpreter.memory.slice_len(offset, len);
        context.host.cfx_log(topics, &data)
    };
    res.map_err(|_| InstructionResult::FatalExternalError)
}

/// Conflux `SSTORE` override.
///
/// Matches Conflux's `gasometer::calc_sstore_gas` for Core Space and eSpace,
/// and routes refunds exclusively to `context.refund(i64)` (single source of
/// truth in `substate.refund_gas`) so REVM's internal refund counter is never
/// double-counted.
pub fn cfx_sstore<WIRE: InterpreterTypes, H: CfxHostExt + Host + ?Sized>(
    context: InstructionContext<'_, H, WIRE>,
) -> InstructionExecResult {
    if context.interpreter.runtime_flag.is_static() {
        return Err(InstructionResult::StateChangeDuringStaticCall);
    }

    let Some([index, value]) = context.interpreter.stack.popn::<2>() else {
        return Err(InstructionResult::StackUnderflow);
    };

    let spec = context.host.cfx_spec().clone();
    let space = context.host.cfx_space();
    let current_gas = context.interpreter.gas.remaining();

    let (charge_gas, refund_gas): (usize, i64) = if space == Space::Native
        && !spec.cip645.eip_sstore_and_refund_gas
    {
        (spec.sstore_reset_gas, 0)
    } else if current_gas <= spec.call_stipend as u64 {
        return Err(InstructionResult::ReentrancySentryOOG);
    } else {
        let key = revm_u256_to_h256_be(index);
        let new_val = u256_from_revm(value);

        let warm_val = context
            .host
            .cfx_is_warm_storage_entry(&key)
            .map_err(|_| InstructionResult::FatalExternalError)?;
        let cur_val = context
            .host
            .cfx_storage_at(&key)
            .map_err(|_| InstructionResult::FatalExternalError)?;

        if !spec.cip645.eip_sstore_and_refund_gas {
            if cur_val.is_zero() && !new_val.is_zero() {
                (spec.sstore_set_gas * spec.evm_gas_ratio, 0)
            } else {
                (spec.sstore_reset_gas, 0)
            }
        } else {
            let ori_val = match context.host.cfx_origin_storage_at(&key) {
                Ok(Some(v)) => v,
                Ok(None) => cur_val,
                Err(_) => return Err(InstructionResult::FatalExternalError),
            };

            let is_noop = new_val == cur_val;
            let is_clean = ori_val == cur_val;

            let base_gas = if is_noop {
                spec.warm_access_gas
            } else if is_clean && ori_val.is_zero() && space == Space::Ethereum
            {
                spec.sstore_set_gas * spec.evm_gas_ratio
            } else if is_clean {
                spec.sstore_reset_gas
            } else {
                spec.warm_access_gas
            };

            let cold_warm_gas = if warm_val { 0 } else { spec.cold_sload_gas };

            let sstore_clear_refund_gas =
                if space == Space::Ethereum && !is_noop {
                    let sstore_clears_schedule = (spec.sstore_reset_gas
                        + spec.access_list_storage_key_gas)
                        as i64;
                    match (ori_val.is_zero(), cur_val.is_zero(), new_val.is_zero())
                    {
                        (false, false, true) => sstore_clears_schedule,
                        (false, true, false) => -sstore_clears_schedule,
                        _ => 0,
                    }
                } else {
                    0
                };

            let not_write_db_refund_gas = if ori_val == new_val && !is_clean {
                if ori_val.is_zero() && space == Space::Ethereum {
                    spec.sstore_set_gas * spec.evm_gas_ratio
                        - spec.warm_access_gas
                } else {
                    spec.sstore_reset_gas - spec.warm_access_gas
                }
            } else {
                0
            };

            (
                base_gas + cold_warm_gas,
                sstore_clear_refund_gas + not_write_db_refund_gas as i64,
            )
        }
    };

    if !context
        .interpreter
        .gas
        .record_regular_cost(charge_gas as u64)
    {
        return Err(InstructionResult::OutOfGas);
    }

    let key = revm_u256_to_h256_be(index);
    let new_val = u256_from_revm(value);
    context
        .host
        .cfx_set_storage(key, new_val)
        .map_err(|_| InstructionResult::FatalExternalError)?;

    if refund_gas != 0 {
        context.host.cfx_record_refund(refund_gas);
    }
    Ok(())
}

/// Conflux `SELFDESTRUCT` override.
///
/// Matches Conflux's `gasometer` pricing (no selfdestruct gas refund, respects
/// `evm_gas_ratio` and `cip645.eip_cold_warm_access`) and delegates the state
/// mutation to `context.suicide`.
pub fn cfx_selfdestruct<WIRE: InterpreterTypes, H: CfxHostExt + Host + ?Sized>(
    context: InstructionContext<'_, H, WIRE>,
) -> InstructionExecResult {
    if context.interpreter.runtime_flag.is_static() {
        return Err(InstructionResult::StateChangeDuringStaticCall);
    }

    let Some([target]) = context.interpreter.stack.popn::<1>() else {
        return Err(InstructionResult::StackUnderflow);
    };

    let target_addr = addr_from_revm(target.into_address());
    let spec = context.host.cfx_spec().clone();
    let space = context.host.cfx_space();

    let mut gas = spec.suicide_gas as u64;
    let is_value_transfer = !context
        .host
        .cfx_origin_balance()
        .map_err(|_| InstructionResult::FatalExternalError)?
        .is_zero();

    if spec.cip645.eip_cold_warm_access
        && !context.host.cfx_is_warm_account(&target_addr)
    {
        gas = gas.saturating_add(spec.cold_account_access_cost as u64);
    }

    if is_value_transfer {
        let exists = context
            .host
            .cfx_exists_and_not_null(&target_addr)
            .map_err(|_| InstructionResult::FatalExternalError)?;
        if !exists {
            let ratio = if space == Space::Ethereum {
                spec.evm_gas_ratio
            } else {
                1
            };
            gas = gas.saturating_add(
                (spec.suicide_to_new_account_cost * ratio) as u64,
            );
        }
    }

    if !context.interpreter.gas.record_regular_cost(gas) {
        return Err(InstructionResult::OutOfGas);
    }

    context
        .host
        .cfx_suicide(&target_addr)
        .map_err(|_| InstructionResult::FatalExternalError)?;

    Err(InstructionResult::SelfDestruct)
}

/// Conflux `SLOAD` override.
///
/// Handles pre-CIP-645 flat `cold_sload_gas` (200 pre-Cancun, 800 Cancun) and
/// post-CIP-645 EIP-2929 warm/cold pricing.
pub fn cfx_sload<WIRE: InterpreterTypes, H: CfxHostExt + Host + ?Sized>(
    context: InstructionContext<'_, H, WIRE>,
) -> InstructionExecResult {
    let Some(top) = context.interpreter.stack.top() else {
        return Err(InstructionResult::StackUnderflow);
    };

    let key = revm_u256_to_h256_be(*top);
    let (eip_cw, warm_gas, cold_gas) = {
        let spec = context.host.cfx_spec();
        (
            spec.cip645.eip_cold_warm_access,
            spec.warm_access_gas,
            spec.cold_sload_gas,
        )
    };
    let gas = if eip_cw {
        let is_warm = context
            .host
            .cfx_is_warm_storage_entry(&key)
            .map_err(|_| InstructionResult::FatalExternalError)?;
        if is_warm { warm_gas } else { cold_gas }
    } else {
        cold_gas
    } as u64;

    if !context.interpreter.gas.record_regular_cost(gas) {
        return Err(InstructionResult::OutOfGas);
    }

    let val = context
        .host
        .cfx_storage_at(&key)
        .map_err(|_| InstructionResult::FatalExternalError)?;
    *top = u256_to_revm(val);
    Ok(())
}

/// Conflux `BALANCE` override.
pub fn cfx_balance<WIRE: InterpreterTypes, H: CfxHostExt + Host + ?Sized>(
    context: InstructionContext<'_, H, WIRE>,
) -> InstructionExecResult {
    let Some(top) = context.interpreter.stack.top() else {
        return Err(InstructionResult::StackUnderflow);
    };

    let addr = addr_from_revm(top.into_address());
    let spec = context.host.cfx_spec();
    let gas = if spec.cip645.eip_cold_warm_access {
        if context.host.cfx_is_warm_account(&addr) {
            spec.warm_access_gas
        } else {
            spec.cold_account_access_cost
        }
    } else {
        spec.balance_gas
    } as u64;

    if !context.interpreter.gas.record_regular_cost(gas) {
        return Err(InstructionResult::OutOfGas);
    }

    let bal = context
        .host
        .cfx_balance(&addr)
        .map_err(|_| InstructionResult::FatalExternalError)?;
    *top = u256_to_revm(bal);
    Ok(())
}

/// Conflux `EXTCODESIZE` override.
pub fn cfx_extcodesize<WIRE: InterpreterTypes, H: CfxHostExt + Host + ?Sized>(
    context: InstructionContext<'_, H, WIRE>,
) -> InstructionExecResult {
    let Some(top) = context.interpreter.stack.top() else {
        return Err(InstructionResult::StackUnderflow);
    };

    let addr = addr_from_revm(top.into_address());
    let spec = context.host.cfx_spec();
    let gas = if spec.cip645.eip_cold_warm_access {
        if context.host.cfx_is_warm_account(&addr) {
            spec.warm_access_gas
        } else {
            spec.cold_account_access_cost
        }
    } else {
        spec.extcodesize_gas
    } as u64;

    if !context.interpreter.gas.record_regular_cost(gas) {
        return Err(InstructionResult::OutOfGas);
    }

    let size = context
        .host
        .cfx_extcodesize(&addr)
        .map_err(|_| InstructionResult::FatalExternalError)?;
    *top = alloy_primitives::U256::from(size);
    Ok(())
}

/// Conflux `EXTCODEHASH` override.
///
/// Delegates empty-account handling directly to `vm::Context::extcodehash` so
/// pre- and post-`cip645.fix_extcodehash` semantics match legacy exactly.
pub fn cfx_extcodehash<WIRE: InterpreterTypes, H: CfxHostExt + Host + ?Sized>(
    context: InstructionContext<'_, H, WIRE>,
) -> InstructionExecResult {
    let Some(top) = context.interpreter.stack.top() else {
        return Err(InstructionResult::StackUnderflow);
    };

    let addr = addr_from_revm(top.into_address());
    let spec = context.host.cfx_spec();
    let gas = if spec.cip645.eip_cold_warm_access {
        if context.host.cfx_is_warm_account(&addr) {
            spec.warm_access_gas
        } else {
            spec.cold_account_access_cost
        }
    } else {
        spec.extcodehash_gas
    } as u64;

    if !context.interpreter.gas.record_regular_cost(gas) {
        return Err(InstructionResult::OutOfGas);
    }

    let hash = context
        .host
        .cfx_extcodehash(&addr)
        .map_err(|_| InstructionResult::FatalExternalError)?;
    *top = alloy_primitives::U256::from_be_bytes(hash.0);
    Ok(())
}

/// Conflux `EXTCODECOPY` override.
///
/// Always queries `cfx_extcode(&addr)` (even when `len == 0`) so account
/// warming matches legacy execution.
pub fn cfx_extcodecopy<WIRE: InterpreterTypes, H: CfxHostExt + Host + ?Sized>(
    context: InstructionContext<'_, H, WIRE>,
) -> InstructionExecResult {
    let Some([addr_u256, mem_off_u256, code_off_u256, len_u256]) =
        context.interpreter.stack.popn::<4>()
    else {
        return Err(InstructionResult::StackUnderflow);
    };

    let addr = addr_from_revm(addr_u256.into_address());
    let spec = context.host.cfx_spec();
    let base_gas = if spec.cip645.eip_cold_warm_access {
        if context.host.cfx_is_warm_account(&addr) {
            spec.warm_access_gas
        } else {
            spec.cold_account_access_cost
        }
    } else {
        spec.extcodecopy_base_gas
    } as u64;

    let Ok(len) = usize::try_from(len_u256) else {
        return Err(InstructionResult::OutOfGas);
    };

    let Some(total_gas) = (len as u64)
        .checked_add(31)
        .map(|v| v >> 5)
        .and_then(|w| w.checked_mul(spec.copy_gas as u64))
        .and_then(|g| g.checked_add(base_gas))
    else {
        return Err(InstructionResult::OutOfGas);
    };

    if !context.interpreter.gas.record_regular_cost(total_gas) {
        return Err(InstructionResult::OutOfGas);
    }

    let mem_off = if len != 0 {
        let Ok(off) = usize::try_from(mem_off_u256) else {
            return Err(InstructionResult::MemoryOOG);
        };
        if off.checked_add(len).is_none() {
            return Err(InstructionResult::MemoryOOG);
        }
        resize_memory(
            &mut context.interpreter.gas,
            &mut context.interpreter.memory,
            context.host.gas_params(),
            off,
            len,
        )?;
        off
    } else {
        0
    };

    let code = context
        .host
        .cfx_extcode(&addr)
        .map_err(|_| InstructionResult::FatalExternalError)?;

    if len != 0 {
        let slice = code.as_deref().map_or(&[][..], |b| b.as_slice());
        let code_off = usize::try_from(code_off_u256).unwrap_or(slice.len());
        let code_off = std::cmp::min(code_off, slice.len());
        context
            .interpreter
            .memory
            .set_data(mem_off, code_off, len, slice);
    }
    Ok(())
}
