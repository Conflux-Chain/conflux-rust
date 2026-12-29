// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use crate::{
    convert::{addr_from_revm, revm_u256_to_h256_be, u256_from_revm, u256_to_revm},
    host::CfxHostExt,
};
use cfx_types::Space;
use revm_interpreter::{
    instructions::utility::IntoAddress,
    interpreter::resize_memory,
    interpreter_types::{InterpreterTypes, MemoryTr, RuntimeFlag, StackTr},
    Host, InstructionContext, InstructionResult,
};

/// Conflux `SSTORE` override.
///
/// Matches Conflux's `gasometer::calc_sstore_gas` for Core Space and eSpace,
/// and routes refunds exclusively to `context.refund(i64)` (single source of
/// truth in `substate.refund_gas`) so REVM's internal refund counter is never
/// double-counted.
pub fn cfx_sstore<WIRE: InterpreterTypes, H: CfxHostExt + Host + ?Sized>(
    context: InstructionContext<'_, H, WIRE>,
) {
    if context.interpreter.runtime_flag.is_static() {
        context
            .interpreter
            .halt(InstructionResult::StateChangeDuringStaticCall);
        return;
    }

    let Some([index, value]) = context.interpreter.stack.popn::<2>() else {
        context.interpreter.halt_underflow();
        return;
    };

    let spec = context.host.cfx_spec().clone();
    let space = context.host.cfx_space();
    let current_gas = context.interpreter.gas.remaining();

    let (charge_gas, refund_gas): (usize, i64) = if space == Space::Native
        && !spec.cip645.eip_sstore_and_refund_gas
    {
        (spec.sstore_reset_gas, 0)
    } else if current_gas <= spec.call_stipend as u64 {
        context
            .interpreter
            .halt(InstructionResult::ReentrancySentryOOG);
        return;
    } else {
        let key = revm_u256_to_h256_be(index);
        let new_val = u256_from_revm(value);

        let warm_val = match context.host.cfx_is_warm_storage_entry(&key) {
            Ok(v) => v,
            Err(_) => return context.interpreter.halt_fatal(),
        };
        let cur_val = match context.host.cfx_storage_at(&key) {
            Ok(v) => v,
            Err(_) => return context.interpreter.halt_fatal(),
        };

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
                Err(_) => return context.interpreter.halt_fatal(),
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

    if !context.interpreter.gas.record_cost(charge_gas as u64) {
        context.interpreter.halt_oog();
        return;
    }

    let key = revm_u256_to_h256_be(index);
    let new_val = u256_from_revm(value);
    if context.host.cfx_set_storage(key, new_val).is_err() {
        return context.interpreter.halt_fatal();
    }

    if refund_gas != 0 {
        context.host.cfx_record_refund(refund_gas);
    }
}

/// Conflux `SELFDESTRUCT` override.
///
/// Matches Conflux's `gasometer` pricing (no selfdestruct gas refund, respects
/// `evm_gas_ratio` and `cip645.eip_cold_warm_access`) and delegates the state
/// mutation to `context.suicide`.
pub fn cfx_selfdestruct<WIRE: InterpreterTypes, H: CfxHostExt + Host + ?Sized>(
    context: InstructionContext<'_, H, WIRE>,
) {
    if context.interpreter.runtime_flag.is_static() {
        context
            .interpreter
            .halt(InstructionResult::StateChangeDuringStaticCall);
        return;
    }

    let Some([target]) = context.interpreter.stack.popn::<1>() else {
        context.interpreter.halt_underflow();
        return;
    };

    let target_addr = addr_from_revm(target.into_address());
    let spec = context.host.cfx_spec().clone();
    let space = context.host.cfx_space();

    let mut gas = spec.suicide_gas as u64;
    let is_value_transfer = match context.host.cfx_origin_balance() {
        Ok(bal) => !bal.is_zero(),
        Err(_) => return context.interpreter.halt_fatal(),
    };

    if spec.cip645.eip_cold_warm_access
        && !context.host.cfx_is_warm_account(&target_addr)
    {
        gas = gas.saturating_add(spec.cold_account_access_cost as u64);
    }

    if is_value_transfer {
        let exists = match context.host.cfx_exists_and_not_null(&target_addr) {
            Ok(v) => v,
            Err(_) => return context.interpreter.halt_fatal(),
        };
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

    if !context.interpreter.gas.record_cost(gas) {
        context.interpreter.halt_oog();
        return;
    }

    if context.host.cfx_suicide(&target_addr).is_err() {
        return context.interpreter.halt_fatal();
    }

    context.interpreter.halt(InstructionResult::SelfDestruct);
}

/// Conflux `SLOAD` override.
///
/// Handles pre-CIP-645 flat `cold_sload_gas` (200 pre-Cancun, 800 Cancun) and
/// post-CIP-645 EIP-2929 warm/cold pricing.
pub fn cfx_sload<WIRE: InterpreterTypes, H: CfxHostExt + Host + ?Sized>(
    context: InstructionContext<'_, H, WIRE>,
) {
    let Some(top) = context.interpreter.stack.top() else {
        context.interpreter.halt_underflow();
        return;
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
        let is_warm = match context.host.cfx_is_warm_storage_entry(&key) {
            Ok(v) => v,
            Err(_) => return context.interpreter.halt_fatal(),
        };
        if is_warm { warm_gas } else { cold_gas }
    } else {
        cold_gas
    } as u64;

    if !context.interpreter.gas.record_cost(gas) {
        context.interpreter.halt_oog();
        return;
    }

    let val = match context.host.cfx_storage_at(&key) {
        Ok(v) => v,
        Err(_) => return context.interpreter.halt_fatal(),
    };
    *top = u256_to_revm(val);
}

/// Conflux `BALANCE` override.
pub fn cfx_balance<WIRE: InterpreterTypes, H: CfxHostExt + Host + ?Sized>(
    context: InstructionContext<'_, H, WIRE>,
) {
    let Some(top) = context.interpreter.stack.top() else {
        context.interpreter.halt_underflow();
        return;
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

    if !context.interpreter.gas.record_cost(gas) {
        context.interpreter.halt_oog();
        return;
    }

    let bal = match context.host.cfx_balance(&addr) {
        Ok(v) => v,
        Err(_) => return context.interpreter.halt_fatal(),
    };
    *top = u256_to_revm(bal);
}

/// Conflux `EXTCODESIZE` override.
pub fn cfx_extcodesize<WIRE: InterpreterTypes, H: CfxHostExt + Host + ?Sized>(
    context: InstructionContext<'_, H, WIRE>,
) {
    let Some(top) = context.interpreter.stack.top() else {
        context.interpreter.halt_underflow();
        return;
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

    if !context.interpreter.gas.record_cost(gas) {
        context.interpreter.halt_oog();
        return;
    }

    let size = match context.host.cfx_extcodesize(&addr) {
        Ok(v) => v,
        Err(_) => return context.interpreter.halt_fatal(),
    };
    *top = alloy_primitives::U256::from(size);
}

/// Conflux `EXTCODEHASH` override.
///
/// Delegates empty-account handling directly to `vm::Context::extcodehash` so
/// pre- and post-`cip645.fix_extcodehash` semantics match legacy exactly.
pub fn cfx_extcodehash<WIRE: InterpreterTypes, H: CfxHostExt + Host + ?Sized>(
    context: InstructionContext<'_, H, WIRE>,
) {
    let Some(top) = context.interpreter.stack.top() else {
        context.interpreter.halt_underflow();
        return;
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

    if !context.interpreter.gas.record_cost(gas) {
        context.interpreter.halt_oog();
        return;
    }

    let hash = match context.host.cfx_extcodehash(&addr) {
        Ok(v) => v,
        Err(_) => return context.interpreter.halt_fatal(),
    };
    *top = alloy_primitives::U256::from_be_bytes(hash.0);
}

/// Conflux `EXTCODECOPY` override.
///
/// Always queries `cfx_extcode(&addr)` (even when `len == 0`) so account
/// warming matches legacy execution.
pub fn cfx_extcodecopy<WIRE: InterpreterTypes, H: CfxHostExt + Host + ?Sized>(
    context: InstructionContext<'_, H, WIRE>,
) {
    let Some([addr_u256, mem_off_u256, code_off_u256, len_u256]) =
        context.interpreter.stack.popn::<4>()
    else {
        context.interpreter.halt_underflow();
        return;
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
        context.interpreter.halt_oog();
        return;
    };

    let Some(total_gas) = (len as u64)
        .checked_add(31)
        .map(|v| v >> 5)
        .and_then(|w| w.checked_mul(spec.copy_gas as u64))
        .and_then(|g| g.checked_add(base_gas))
    else {
        context.interpreter.halt_oog();
        return;
    };

    if !context.interpreter.gas.record_cost(total_gas) {
        context.interpreter.halt_oog();
        return;
    }

    let mem_off = if len != 0 {
        let Ok(off) = usize::try_from(mem_off_u256) else {
            context.interpreter.halt_memory_oog();
            return;
        };
        if off.checked_add(len).is_none() {
            context.interpreter.halt_memory_oog();
            return;
        }
        if !resize_memory(
            &mut context.interpreter.gas,
            &mut context.interpreter.memory,
            off,
            len,
        ) {
            context.interpreter.halt_memory_oog();
            return;
        }
        off
    } else {
        0
    };

    let code = match context.host.cfx_extcode(&addr) {
        Ok(c) => c,
        Err(_) => return context.interpreter.halt_fatal(),
    };

    if len != 0 {
        let slice = code.as_deref().map_or(&[][..], |b| b.as_slice());
        let code_off = usize::try_from(code_off_u256).unwrap_or(slice.len());
        let code_off = std::cmp::min(code_off, slice.len());
        context
            .interpreter
            .memory
            .set_data(mem_off, code_off, len, slice);
    }
}
