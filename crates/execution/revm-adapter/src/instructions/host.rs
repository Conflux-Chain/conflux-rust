// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use crate::{
    convert::{addr_from_revm, revm_u256_to_h256_be, u256_from_revm},
    host::CfxHostExt,
};
use cfx_types::Space;
use revm_interpreter::{
    instructions::utility::IntoAddress,
    interpreter_types::{InterpreterTypes, RuntimeFlag, StackTr},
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
