use super::{
    executed::make_ext_result,
    fresh_executive::CostInfo,
    transact_options::{ChargeCollateral, TransactSettings},
    Executed, ExecutionError, ExecutiveContext,
};

use crate::{
    executive::ExecutionOutcome,
    executive_observer::{AddressPocket, ExecutiveObserver, TracerTrait},
    machine::VmEngine,
    stack::{
        accrue_substate, exec_main_frame, CallStackInfo, FrameResult,
        FrameReturn, FreshFrame, RuntimeRes,
    },
    state::settle_collateral_for_all,
    substate::Substate,
};
use cfx_parameters::staking::code_collateral_units;
use cfx_vm_types::{
    self as vm, ActionParams, ActionValue, CallType, CreateType,
};

use cfx_parity_trace_types::{SetAuth, SetAuthOutcome};
use cfx_statedb::Result as DbResult;
use cfx_types::{
    cal_contract_address_with_space, Address, AddressSpaceUtil,
    CreateContractAddressType, Space, U256, U512,
};
use primitives::{
    transaction::Action, AuthorizationListItem, SignedTransaction,
    CODE_PREFIX_7702,
};
use std::{convert::TryInto, sync::Arc};

pub(super) struct PreCheckedExecutive<'a, O: ExecutiveObserver> {
    pub context: ExecutiveContext<'a>,
    pub tx: &'a SignedTransaction,
    pub observer: O,
    pub settings: TransactSettings,
    pub cost: CostInfo,
    pub substate: Substate,
}

impl<'a, O: ExecutiveObserver> PreCheckedExecutive<'a, O> {
    pub(super) fn execute_transaction(mut self) -> DbResult<ExecutionOutcome> {
        let nonce_overflow = self.inc_sender_nonce()?;
        if nonce_overflow {
            let sender = self.tx.sender;
            return self.finalize_on_nonce_overflow(sender);
        }

        let (actual_gas_cost, insufficient_sender_balance) =
            self.charge_gas()?;

        if insufficient_sender_balance {
            if self.tx.space() == Space::Ethereum {
                self.context.state.sub_total_evm_tokens(actual_gas_cost);
            }
            return self.finalize_on_insufficient_balance(actual_gas_cost);
        }

        if let Some(access_list) = self.tx.access_list() {
            self.context.state.set_tx_access_list(
                self.tx.space(),
                &access_list,
                self.context.spec.cip176,
            );
        }

        let eip7702_refund = self.process_cip7702_authorization()?;

        let params = self.make_action_params()?;
        self.context.state.touch_tx_addresses(&params)?;

        if self.context.spec.align_evm {
            let coinbase = self.context.env.author.with_evm_space();
            self.context.state.touch(&coinbase)?;
        }

        if self.check_conflict_create_address(&params)? {
            return self.finalize_on_conflict_address(params.address);
        }

        let result = self.exec_vm(params.clone())?;

        let refund_info = self.compute_refunded_gas(&result, eip7702_refund);
        // Virtual calls that skip gas payment must also skip its settlement.
        if self.settings.charge_gas {
            self.refund_gas(&params, refund_info.refund_value)?;

            if self.tx.space() == Space::Ethereum {
                self.context
                    .state
                    .sub_total_evm_tokens(refund_info.fees_value);
            }
        }

        // perform suicides
        self.kill_process()?;

        self.finalize_on_executed(result, refund_info)
    }
}

impl<'a, O: ExecutiveObserver> PreCheckedExecutive<'a, O> {
    fn inc_sender_nonce(&mut self) -> DbResult<bool> {
        self.context.state.inc_nonce(&self.tx.sender())
    }

    fn charge_gas(&mut self) -> DbResult<(U256, bool)> {
        let sender = self.tx.sender();
        let mut tracer = self.observer.as_tracer();

        let CostInfo {
            sender_balance,
            gas_cost,
            sender_intended_cost,
            gas_sponsored,
            ..
        } = self.cost;

        // Here, we only discuss the case `sender_balance <
        // sender_intended_cost` The case `sender_intended_cost <=
        // sender_balance < sender_cost` has been handled before nonce bumping.
        let insufficient_sender_balance = sender_balance < sender_intended_cost;

        let actual_gas_cost: U256 = if insufficient_sender_balance {
            // Sender is responsible for the insufficient balance.
            // Sub tx fee if not enough cash, and substitute all remaining
            // balance if balance is not enough to pay the tx fee
            U512::min(gas_cost, sender_balance)
        } else {
            gas_cost
        }
        .try_into()
        .unwrap();

        if !gas_sponsored || insufficient_sender_balance {
            tracer.trace_internal_transfer(
                AddressPocket::Balance(self.tx.sender()),
                AddressPocket::GasPayment,
                actual_gas_cost,
            );
            self.context.state.sub_balance(&sender, &actual_gas_cost)?;
        } else {
            let code_address = match self.tx.action() {
                Action::Create => Address::zero(),
                Action::Call(ref address) => *address,
            };
            tracer.trace_internal_transfer(
                AddressPocket::SponsorBalanceForGas(code_address),
                AddressPocket::GasPayment,
                actual_gas_cost,
            );

            self.context
                .state
                .sub_sponsor_balance_for_gas(&code_address, &actual_gas_cost)?;
        }

        // Don't subtract total_evm_balance here. It is maintained properly in
        // `finalize`.

        Ok((actual_gas_cost, insufficient_sender_balance))
    }

    fn make_action_params(&self) -> DbResult<ActionParams> {
        let tx = self.tx;
        let cost = &self.cost;
        let state = &*self.context.state;
        let sender = tx.sender();
        let nonce = tx.nonce();

        let init_gas = tx.gas() - cost.base_gas;

        match tx.action() {
            Action::Create => {
                let address_scheme = match tx.space() {
                    Space::Native => {
                        CreateContractAddressType::FromSenderNonceAndCodeHash
                    }
                    Space::Ethereum => {
                        CreateContractAddressType::FromSenderNonce
                    }
                };
                let (new_address, code_hash) = cal_contract_address_with_space(
                    address_scheme,
                    &sender,
                    &nonce,
                    &tx.data(),
                );

                Ok(ActionParams {
                    space: sender.space,
                    code_address: new_address.address,
                    code_hash,
                    address: new_address.address,
                    sender: sender.address,
                    original_sender: sender.address,
                    storage_owner: sender.address,
                    gas: init_gas,
                    gas_price: cost.gas_price,
                    value: ActionValue::Transfer(*tx.value()),
                    code: Some(Arc::new(tx.data().clone())),
                    data: None,
                    call_type: CallType::None,
                    create_type: CreateType::CREATE,
                    params_type: vm::ParamsType::Embedded,
                })
            }
            Action::Call(ref receipient) => {
                let receipient = receipient.with_space(sender.space);
                let storage_owner = if cost.storage_sponsored {
                    receipient.address
                } else {
                    sender.address
                };
                let (code, code_hash) =
                    state.code_with_hash_on_call(&receipient)?;
                Ok(ActionParams {
                    space: sender.space,
                    code_address: receipient.address,
                    address: receipient.address,
                    sender: sender.address,
                    original_sender: sender.address,
                    storage_owner,
                    gas: init_gas,
                    gas_price: cost.gas_price,
                    value: ActionValue::Transfer(*tx.value()),
                    code,
                    code_hash,
                    data: Some(tx.data().clone()),
                    call_type: CallType::Call,
                    create_type: CreateType::None,
                    params_type: vm::ParamsType::Separate,
                })
            }
        }
    }

    /// For a contract address already with code, we do not allow overlap the
    /// address. This should generally not happen. Unless we enable account dust
    /// in future. We add this check just in case it helps in future.
    fn check_create_address(&self, params: &ActionParams) -> DbResult<bool> {
        if params.create_type != CreateType::CREATE {
            return Ok(true);
        }

        if params.space != Space::Native {
            return Ok(true);
        }

        let new_address = params.address.with_native_space();
        self.context
            .state
            .is_contract_with_code(&new_address)
            .map(|x| !x)
    }

    fn check_conflict_create_address(
        &self, params: &ActionParams,
    ) -> DbResult<bool> {
        Ok(if !self.context.spec.cip_c2_fix {
            self.tx.space() == Space::Native
                && !self.check_create_address(&params)?
        } else {
            if params.create_type == CreateType::None {
                return Ok(false);
            }
            let address = params.address.with_space(params.space);
            !self.context.state.is_eip684_empty(&address)?
        })
    }
}

#[cfg(test)]
pub(super) fn exec_vm<'a>(
    context: &mut ExecutiveContext<'a>, params: ActionParams,
    tracer: &mut dyn TracerTrait,
) -> DbResult<FrameResult> {
    exec_vm_with_engine(context, params, tracer, None)
}

fn is_vm_exceptional_halt(err: &vm::Error) -> bool {
    matches!(
        err,
        vm::Error::OutOfGas
            | vm::Error::BadJumpDestination { .. }
            | vm::Error::BadInstruction { .. }
            | vm::Error::StackUnderflow { .. }
            | vm::Error::OutOfStack { .. }
            | vm::Error::SubStackUnderflow { .. }
            | vm::Error::OutOfSubStack { .. }
            | vm::Error::InvalidSubEntry
            | vm::Error::MutableCallInStaticContext
            | vm::Error::CreateInitCodeSizeLimit
            | vm::Error::OutOfBounds
            | vm::Error::CreateContractStartingWithEF
    )
}

pub(super) fn exec_vm_with_engine<'a>(
    context: &mut ExecutiveContext<'a>, params: ActionParams,
    tracer: &mut dyn TracerTrait, vm_engine_override: Option<VmEngine>,
) -> DbResult<FrameResult> {
    let main_frame = FreshFrame::new(
        params,
        context.env,
        context.machine,
        context.spec,
        /* depth */ 0,
        /* static_flag */ false,
    );
    let mut callstack = CallStackInfo::new();
    let resources = RuntimeRes {
        state: &mut context.state,
        callstack: &mut callstack,
        tracer: &mut *tracer,
        vm_engine_override,
    };
    exec_main_frame(main_frame, resources)
}

pub(crate) fn compare_frame_results(
    legacy: &FrameResult, revm: &FrameResult, params: &ActionParams,
) {
    match (legacy, revm) {
        (Ok(l), Ok(r)) => {
            let substate_match = match (&l.substate, &r.substate) {
                (None, None) => true,
                (Some(ls), Some(rs)) => {
                    ls.refund_gas == rs.refund_gas
                        && ls.logs == rs.logs
                        && ls.suicides == rs.suicides
                        && ls.contracts_created() == rs.contracts_created()
                        && ls.storage_collateralized
                            == rs.storage_collateralized
                        && ls.storage_released == rs.storage_released
                }
                _ => false,
            };

            if l.apply_state != r.apply_state
                || l.gas_left != r.gas_left
                || &l.return_data[..] != &r.return_data[..]
                || l.create_address != r.create_address
                || !substate_match
            {
                error!(
                    "DualDiff mismatch for space={:?} sender={:?} addr={:?}: \
                     legacy=(apply={}, gas_left={}, ret_len={}, create={:?}, substate={:?}) \
                     revm=(apply={}, gas_left={}, ret_len={}, create={:?}, substate={:?})",
                    params.space,
                    params.sender,
                    params.address,
                    l.apply_state,
                    l.gas_left,
                    l.return_data.len(),
                    l.create_address,
                    l.substate,
                    r.apply_state,
                    r.gas_left,
                    r.return_data.len(),
                    r.create_address,
                    r.substate,
                );
                panic!(
                    "DualDiff mismatch: space={:?} sender={:?} addr={:?} \
                     legacy_gas={} revm_gas={} legacy_apply={} revm_apply={} \
                     legacy_ret_len={} revm_ret_len={} substate_match={}",
                    params.space,
                    params.sender,
                    params.address,
                    l.gas_left,
                    r.gas_left,
                    l.apply_state,
                    r.apply_state,
                    l.return_data.len(),
                    r.return_data.len(),
                    substate_match,
                );
            }
        }
        (Err(le), Err(re)) => {
            if std::mem::discriminant(le) != std::mem::discriminant(re) {
                if is_vm_exceptional_halt(le) && is_vm_exceptional_halt(re) {
                    debug!(
                        "DualDiff exceptional halt precedence diff for space={:?} sender={:?} addr={:?}: legacy={:?}, revm={:?}",
                        params.space, params.sender, params.address, le, re
                    );
                } else {
                    error!(
                        "DualDiff error variant mismatch for space={:?} sender={:?} addr={:?}: legacy={:?}, revm={:?}",
                        params.space, params.sender, params.address, le, re
                    );
                    panic!(
                        "DualDiff error variant mismatch: legacy={:?}, revm={:?}",
                        le, re
                    );
                }
            } else if le != re {
                debug!(
                    "DualDiff error payload detail diff (same variant): legacy={:?}, revm={:?}",
                    le, re
                );
            }
        }
        (l, r) => {
            error!(
                "DualDiff Ok/Err mismatch for space={:?} sender={:?} addr={:?}: legacy={:?}, revm={:?}",
                params.space, params.sender, params.address, l, r
            );
            panic!(
                "DualDiff Ok/Err mismatch: legacy={:?}, revm={:?}",
                l, r
            );
        }
    }
}

impl<'a, O: ExecutiveObserver> PreCheckedExecutive<'a, O> {
    fn exec_vm(&mut self, params: ActionParams) -> DbResult<ExecutiveResult> {
        // No matter who pays the collateral, we only focuses on the storage
        // limit of sender.
        let total_storage_limit =
            self.context.state.collateral_for_storage(&params.sender)?
                + self.cost.storage_cost;

        let engine = self.context.machine.vm_factory_ref().engine();
        let shadow_revm_res = if engine == VmEngine::DualDiff {
            self.context.state.checkpoint();
            let mut noop_tracer = ();
            let revm_res = exec_vm_with_engine(
                &mut self.context,
                params.clone(),
                &mut noop_tracer,
                Some(VmEngine::Revm),
            )?;
            self.context.state.revert_to_checkpoint();
            Some(revm_res)
        } else {
            None
        };

        // Initialize the checkpoint for transaction execution. This checkpoint
        // can be reverted by "not enough balance for storage".
        self.context.state.checkpoint();
        self.observer.as_tracer().trace_checkpoint();

        let res = exec_vm_with_engine(
            &mut self.context,
            params.clone(),
            &mut *self.observer.as_tracer(),
            if shadow_revm_res.is_some() {
                Some(VmEngine::Legacy)
            } else {
                None
            },
        )?;
        if let Some(revm_res) = &shadow_revm_res {
            compare_frame_results(&res, revm_res, &params);
        }
        let mut res = self.settle_collateral(res, total_storage_limit)?;

        // Charge collateral and process the checkpoint.
        match &res {
            Ok(_) => {
                self.observer.as_tracer().trace_checkpoint_discard();
                self.context.state.discard_checkpoint();
            }
            Err(_) => {
                self.observer.as_tracer().trace_checkpoint_revert();
                self.context.state.revert_to_checkpoint();
            }
        };

        accrue_substate(&mut self.substate, &mut res);
        let res = res.map(|r| ExecutiveReturn {
            gas_left: r.gas_left,
            apply_state: r.apply_state,
            return_data: r.return_data.to_vec(),
        });

        Ok(res)
    }

    fn settle_collateral(
        &mut self, mut res: FrameResult, total_storage_limit: U256,
    ) -> DbResult<FrameResult> {
        let context = &mut self.context;
        let state = &mut *context.state;
        if let Ok(FrameReturn {
            apply_state: true,
            substate: Some(ref substate),
            ..
        }) = res
        {
            let dry_run = !matches!(
                self.settings.charge_collateral,
                ChargeCollateral::Normal
            );

            // For a ethereum space tx, this function has no op.
            let mut collateral_check_result = settle_collateral_for_all(
                state,
                substate,
                &mut *self.observer.as_tracer(),
                &context.spec,
                dry_run,
            )?;

            if collateral_check_result.is_ok() {
                let sender = self.tx.sender();
                collateral_check_result = state.check_storage_limit(
                    &sender.address,
                    &total_storage_limit,
                    dry_run,
                )?;
            }

            if let Err(err) = collateral_check_result {
                res = Err(err.into_vm_error());
            }
        }
        return Ok(res);
    }

    // TODO: maybe we can find a better interface for doing the suicide
    // post-processing.
    fn kill_process(&mut self) -> DbResult<()> {
        let parent_substate = &mut self.substate;
        let state = &mut *self.context.state;
        let spec = self.context.spec;
        let mut tracer = self.observer.as_tracer();

        assert!(state.no_checkpoint());

        let mut substate = Substate::new();
        for address in parent_substate
            .suicides
            .iter()
            .filter(|x| x.space == Space::Native)
        {
            let code_size = state.code_size(address)?;
            if code_size > 0 {
                // Only refund the code collateral when code exists.
                // If a contract suicides during creation, the code will be
                // empty.
                let code_owner = state.code_owner(address)?;
                substate.record_storage_release(
                    &code_owner,
                    code_collateral_units(code_size),
                );
            }
            state.record_storage_and_whitelist_entries_release(
                &address.address,
                &mut substate,
                spec.cip131,
            )?;

            assert!(state.is_fresh_storage(address)?);
        }

        // Kill process does not occupy new storage entries.
        // The storage recycling process should never occupy new collateral.
        settle_collateral_for_all(
            state,
            &substate,
            &mut *tracer,
            &spec,
            false,
        )?
        .expect("Should success");

        for contract_address in parent_substate
            .suicides
            .iter()
            .filter(|x| x.space == Space::Native)
            .map(|x| &x.address)
        {
            let sponsor_for_gas = state.sponsor_for_gas(contract_address)?;
            let sponsor_for_collateral =
                state.sponsor_for_collateral(contract_address)?;
            let sponsor_balance_for_gas =
                state.sponsor_balance_for_gas(contract_address)?;
            let sponsor_balance_for_collateral =
                state.sponsor_balance_for_collateral(contract_address)?;

            if let Some(ref sponsor_address) = sponsor_for_gas {
                tracer.trace_internal_transfer(
                    AddressPocket::SponsorBalanceForGas(*contract_address),
                    AddressPocket::Balance(sponsor_address.with_native_space()),
                    sponsor_balance_for_gas.clone(),
                );
                state.add_balance(
                    &sponsor_address.with_native_space(),
                    &sponsor_balance_for_gas,
                )?;
                state.sub_sponsor_balance_for_gas(
                    contract_address,
                    &sponsor_balance_for_gas,
                )?;
            }
            if let Some(ref sponsor_address) = sponsor_for_collateral {
                tracer.trace_internal_transfer(
                    AddressPocket::SponsorBalanceForStorage(*contract_address),
                    AddressPocket::Balance(sponsor_address.with_native_space()),
                    sponsor_balance_for_collateral.clone(),
                );

                state.add_balance(
                    &sponsor_address.with_native_space(),
                    &sponsor_balance_for_collateral,
                )?;
                state.sub_sponsor_balance_for_collateral(
                    contract_address,
                    &sponsor_balance_for_collateral,
                )?;
            }
        }

        for contract_address in &parent_substate.suicides {
            if contract_address.space == Space::Native {
                let contract_address = contract_address.address;
                let staking_balance =
                    state.staking_balance(&contract_address)?;
                tracer.trace_internal_transfer(
                    AddressPocket::StakingBalance(contract_address),
                    AddressPocket::MintBurn,
                    staking_balance.clone(),
                );
                state.sub_total_issued(staking_balance);
            }

            let contract_balance = state.balance(contract_address)?;
            tracer.trace_internal_transfer(
                AddressPocket::Balance(*contract_address),
                AddressPocket::MintBurn,
                contract_balance.clone(),
            );

            state.remove_contract(contract_address)?;
            state.sub_total_issued(contract_balance);
            if contract_address.space == Space::Ethereum {
                state.sub_total_evm_tokens(contract_balance);
            }
        }

        parent_substate.accrue(substate);

        Ok(())
    }

    fn compute_refunded_gas(
        &self, result: &ExecutiveResult, eip7702_refund: u64,
    ) -> RefundInfo {
        let tx = self.tx;
        let cost = &self.cost;
        let spec = self.context.spec;
        let gas_left = match result {
            Ok(ExecutiveReturn { gas_left, .. }) => *gas_left,
            _ => 0.into(),
        };
        // gas_used is only used to estimate gas needed
        let mut gas_used = tx.gas() - gas_left;

        if spec.cip645.eip_sstore_and_refund_gas {
            let substate_refund = if self.substate.refund_gas > 0 {
                self.substate.refund_gas as u128
            } else {
                0
            };
            let eip7702_refund = if spec.align_evm {
                eip7702_refund as u128
            } else {
                0
            };
            gas_used -= std::cmp::min(
                gas_used / 5,
                U256::from(substate_refund + eip7702_refund),
            );
        }

        if gas_used < cost.floor_gas.into() {
            gas_used = cost.floor_gas.into();
        }

        // gas_left should be smaller than 1/4 of gas_limit, otherwise
        // 3/4 of gas_limit is charged.
        let charge_all =
            !spec.align_evm && (gas_left + gas_left + gas_left) >= gas_used;
        let (gas_charged, gas_refunded) = if charge_all {
            let gas_refunded = tx.gas() >> 2;
            let gas_charged = tx.gas() - gas_refunded;
            (gas_charged, gas_refunded)
        } else {
            (gas_used, tx.gas() - gas_used)
        };

        let fees_value = gas_charged.saturating_mul(cost.gas_price);
        let burnt_fees_value = spec
            .cip1559
            .then(|| gas_charged.saturating_mul(cost.burnt_gas_price));

        let refund_value = gas_refunded.saturating_mul(cost.gas_price);

        RefundInfo {
            gas_used,
            gas_charged,
            fees_value,
            burnt_fees_value,
            refund_value,
        }
    }

    fn refund_gas(
        &mut self, params: &ActionParams, refund_value: U256,
    ) -> DbResult<()> {
        let context = &mut self.context;
        let cost = &self.cost;
        let state = &mut context.state;
        let mut tracer = self.observer.as_tracer();

        if cost.gas_sponsored {
            tracer.trace_internal_transfer(
                AddressPocket::GasPayment,
                AddressPocket::SponsorBalanceForGas(params.code_address),
                refund_value.clone(),
            );
            state.add_sponsor_balance_for_gas(
                &params.code_address,
                &refund_value,
            )?;
        } else {
            tracer.trace_internal_transfer(
                AddressPocket::GasPayment,
                AddressPocket::Balance(self.tx.sender()),
                refund_value.clone(),
            );
            state.add_balance(&self.tx.sender(), &refund_value)?;
        };

        Ok(())
    }
}

impl<'a, O: ExecutiveObserver> PreCheckedExecutive<'a, O> {
    fn finalize_on_nonce_overflow(
        self, address: Address,
    ) -> DbResult<ExecutionOutcome> {
        return Ok(ExecutionOutcome::ExecutionErrorBumpNonce(
            ExecutionError::NonceOverflow(address),
            Executed::execution_error_fully_charged(
                self.tx,
                self.cost,
                make_ext_result(self.observer),
                &self.context.spec,
            ),
        ));
    }

    fn finalize_on_insufficient_balance(
        self, actual_gas_cost: U256,
    ) -> DbResult<ExecutionOutcome> {
        return Ok(ExecutionOutcome::ExecutionErrorBumpNonce(
            ExecutionError::NotEnoughCash {
                required: self.cost.total_cost,
                got: self.cost.sender_balance,
                actual_gas_cost,
                max_storage_limit_cost: self.cost.storage_cost,
            },
            Executed::not_enough_balance_fee_charged(
                self.tx,
                &actual_gas_cost,
                self.cost,
                make_ext_result(self.observer),
                &self.context.spec,
            ),
        ));
    }

    fn finalize_on_conflict_address(
        self, address: Address,
    ) -> DbResult<ExecutionOutcome> {
        return Ok(ExecutionOutcome::ExecutionErrorBumpNonce(
            ExecutionError::VmError(vm::Error::ConflictAddress(address)),
            Executed::execution_error_fully_charged(
                self.tx,
                self.cost,
                make_ext_result(self.observer),
                &self.context.spec,
            ),
        ));
    }

    fn finalize_on_executed(
        self, result: ExecutiveResult, refund_info: RefundInfo,
    ) -> DbResult<ExecutionOutcome> {
        let tx = self.tx;
        let cost = self.cost;
        let ext_result = make_ext_result(self.observer);
        let spec = self.context.spec;
        let tx_substate = self.substate;

        let outcome = match result {
            Err(vm::Error::StateDbError(e)) => bail!(e.0),
            Err(exception) => ExecutionOutcome::ExecutionErrorBumpNonce(
                ExecutionError::VmError(exception),
                Executed::execution_error_fully_charged(
                    tx, cost, ext_result, spec,
                ),
            ),
            Ok(r) => {
                let executed = Executed::from_executive_return(
                    &r,
                    refund_info,
                    cost,
                    tx_substate,
                    ext_result,
                    spec,
                );

                if r.apply_state {
                    ExecutionOutcome::Finished(executed)
                } else {
                    // Transaction reverted by vm instruction.
                    ExecutionOutcome::ExecutionErrorBumpNonce(
                        ExecutionError::VmError(vm::Error::Reverted),
                        executed,
                    )
                }
            }
        };

        Ok(outcome)
    }
}

impl<'a, O: ExecutiveObserver> PreCheckedExecutive<'a, O> {
    fn process_cip7702_authorization(&mut self) -> DbResult<u64> {
        let Some(authorization_list) = self.tx.authorization_list() else {
            return Ok(0);
        };

        let mut non_empty_cnt = 0usize;

        let current_chain_id =
            self.context.env.chain_id[&Space::Ethereum] as u64;
        let state = &mut self.context.state;

        for auth_item in authorization_list.iter() {
            let AuthorizationListItem {
                chain_id,
                address,
                nonce,
                ..
            } = auth_item;
            let mut set_auth_action = SetAuth {
                space: self.tx.space(),
                chain_id: *chain_id,
                address: *address,
                nonce: U256::from(*nonce),
                author: None,
                outcome: SetAuthOutcome::Success,
            };
            // 1. Verify the chain id is either 0 or the chain's current ID.
            if !auth_item.is_chain_id_valid(current_chain_id) {
                set_auth_action.outcome = SetAuthOutcome::InvalidChainId;
                self.observer.as_tracer().record_set_auth(set_auth_action);
                continue;
            }

            // 2. Verify the nonce is less than 2**64 - 1
            if !auth_item.is_nonce_valid() {
                set_auth_action.outcome = SetAuthOutcome::NonceOverflow;
                self.observer.as_tracer().record_set_auth(set_auth_action);
                continue;
            }

            let _validator_signature = match auth_item.signature() {
                Some(sig) => sig,
                None => {
                    set_auth_action.outcome = SetAuthOutcome::InvalidSignature;
                    self.observer.as_tracer().record_set_auth(set_auth_action);
                    continue;
                }
            };

            // 3. authority = ecrecover(keccak(AUTH_MAGIC || rlp([chain_id,
            //    address, nonce])), y_parity, r, s)
            let authority = match auth_item.authority() {
                Some(addr) => addr.with_evm_space(),
                None => {
                    set_auth_action.outcome = SetAuthOutcome::InvalidSignature;
                    self.observer.as_tracer().record_set_auth(set_auth_action);
                    continue;
                }
            };

            set_auth_action.author = Some(authority.address);

            // 4. Add authority to accessed_addresses
            // state.code will mark it as warm

            // 5. Verify the code of authority is either empty or already
            //    delegated.
            let can_set_code = state.code(&authority)?.map_or(true, |x| {
                x.len() == Address::len_bytes() + CODE_PREFIX_7702.len()
                    && x.starts_with(CODE_PREFIX_7702)
            });
            if !can_set_code {
                set_auth_action.outcome = SetAuthOutcome::AccountCanNotSetAuth;
                self.observer.as_tracer().record_set_auth(set_auth_action);
                continue;
            }

            // 6. Verify the nonce of authority is equal to nonce. In case
            //    authority does not exist in the trie, verify that nonce is
            //    equal to 0.
            if state.nonce(&authority)? != (*nonce).into() {
                set_auth_action.outcome = SetAuthOutcome::InvalidNonce;
                self.observer.as_tracer().record_set_auth(set_auth_action);
                continue;
            }

            // 7. Add PER_EMPTY_ACCOUNT_COST - PER_AUTH_BASE_COST gas to the
            //    global refund counter if authority exists in the trie.
            if state.exists(&authority)? {
                non_empty_cnt += 1;
            }

            // 8. Set the code of authority to be 0xef0100 || address.
            // 9. Increase the nonce of authority by one
            state.set_authorization(&authority, address)?;
            self.observer.as_tracer().record_set_auth(set_auth_action);
        }
        let spec = self.context.spec;
        let refund_gas = (spec.per_empty_account_cost * spec.evm_gas_ratio
            - spec.per_auth_base_cost) as u64;
        Ok(non_empty_cnt as u64 * refund_gas)
    }
}

pub(super) struct RefundInfo {
    pub gas_used: U256,
    pub gas_charged: U256,

    pub fees_value: U256,
    pub burnt_fees_value: Option<U256>,
    pub refund_value: U256,
}

pub(super) type ExecutiveResult = vm::Result<ExecutiveReturn>;

pub(super) struct ExecutiveReturn {
    pub gas_left: U256,
    /// Apply execution state changes or revert them.
    pub apply_state: bool,
    /// Return data buffer.
    pub return_data: Vec<u8>,
}
