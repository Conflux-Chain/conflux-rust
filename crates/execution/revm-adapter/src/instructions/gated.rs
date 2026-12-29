// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use crate::{exec::CfxWire, host::CfxHostExt};
use alloy_primitives::U256 as RevmU256;
use revm_interpreter::{
    interpreter_types::StackTr, Host, InstructionContext,
};

/// Opcode `0x5f`: `PUSH0` (gated by CIP-119).
pub fn cfx_push0<H: CfxHostExt + Host + ?Sized>(
    context: InstructionContext<'_, H, CfxWire>,
) {
    let spec = context.host.cfx_spec();
    if !spec.cip119 {
        context.interpreter.extend.last_opcode = Some(0x5f);
        context.interpreter.halt_not_activated();
        return;
    }

    let gas = spec.tier_step_gas[1] as u64;
    if !context.interpreter.gas.record_cost(gas) {
        context.interpreter.halt_oog();
        return;
    }

    if !context.interpreter.stack.push(RevmU256::ZERO) {
        context.interpreter.halt_overflow();
    }
}

/// Opcode `0x48`: `BASEFEE` (gated by CIP-1559; costs 3 pre-CIP-645, 2 post).
pub fn cfx_basefee<H: CfxHostExt + Host + ?Sized>(
    context: InstructionContext<'_, H, CfxWire>,
) {
    let spec = context.host.cfx_spec();
    if !spec.cip1559 {
        context.interpreter.extend.last_opcode = Some(0x48);
        context.interpreter.halt_not_activated();
        return;
    }

    let gas = if spec.cip645.opcode_update {
        spec.tier_step_gas[1]
    } else {
        spec.tier_step_gas[2]
    } as u64;

    if !context.interpreter.gas.record_cost(gas) {
        context.interpreter.halt_oog();
        return;
    }

    let val = context.host.basefee();
    if !context.interpreter.stack.push(val) {
        context.interpreter.halt_overflow();
    }
}

/// Opcode `0x49`: `BLOBHASH` (gated by `cip645.opcode_update`).
pub fn cfx_blobhash<H: CfxHostExt + Host + ?Sized>(
    context: InstructionContext<'_, H, CfxWire>,
) {
    let spec = context.host.cfx_spec();
    if !spec.cip645.opcode_update {
        context.interpreter.extend.last_opcode = Some(0x49);
        context.interpreter.halt_not_activated();
        return;
    }

    let Some(top) = context.interpreter.stack.top() else {
        context.interpreter.halt_underflow();
        return;
    };

    let gas = spec.tier_step_gas[2] as u64;
    if !context.interpreter.gas.record_cost(gas) {
        context.interpreter.halt_oog();
        return;
    }

    let idx = usize::try_from(*top).unwrap_or(usize::MAX);
    *top = context.host.blob_hash(idx).unwrap_or_default();
}

/// Opcode `0x4a`: `BLOBBASEFEE` (gated by `cip645.opcode_update`).
pub fn cfx_blobbasefee<H: CfxHostExt + Host + ?Sized>(
    context: InstructionContext<'_, H, CfxWire>,
) {
    let spec = context.host.cfx_spec();
    if !spec.cip645.opcode_update {
        context.interpreter.extend.last_opcode = Some(0x4a);
        context.interpreter.halt_not_activated();
        return;
    }

    let gas = spec.tier_step_gas[1] as u64;
    if !context.interpreter.gas.record_cost(gas) {
        context.interpreter.halt_oog();
        return;
    }

    let val = context.host.blob_gasprice();
    if !context.interpreter.stack.push(val) {
        context.interpreter.halt_overflow();
    }
}

/// Opcode `0x1e`: `CLZ` (gated by CIP-166).
pub fn cfx_clz<H: CfxHostExt + Host + ?Sized>(
    context: InstructionContext<'_, H, CfxWire>,
) {
    let spec = context.host.cfx_spec();
    if !spec.cip166 {
        context.interpreter.extend.last_opcode = Some(0x1e);
        context.interpreter.halt_not_activated();
        return;
    }

    let Some(top) = context.interpreter.stack.top() else {
        context.interpreter.halt_underflow();
        return;
    };

    let gas = spec.tier_step_gas[3] as u64;
    if !context.interpreter.gas.record_cost(gas) {
        context.interpreter.halt_oog();
        return;
    }

    *top = RevmU256::from(top.leading_zeros());
}
