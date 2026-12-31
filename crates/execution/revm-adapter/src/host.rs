// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use crate::{
    bytecode_cache::raw_code_to_bytecode,
    convert::{
        addr_from_revm, addr_to_revm, b256_to_h256, h256_to_b256,
        u256_from_revm, u256_to_revm,
    },
};
use alloy_primitives::{
    Address as RevmAddress, Log, B256, U256 as RevmU256,
};
use revm_primitives::{StorageKey, StorageValue};
use cfx_bytes::Bytes as CfxBytes;
use cfx_types::{Address, Space, H256, U256};
use cfx_vm_types::{self as vm, ActionParams};
use std::sync::Arc;
use revm_context_interface::{
    cfg::GasParams,
    context::{SStoreResult, SelfDestructResult, StateLoad},
    host::LoadError,
    journaled_state::AccountInfoLoad,
    Host,
};

/// Conflux-specific host extension used by custom instruction overrides
/// (`SSTORE`, `SLOAD`, `BALANCE`, `EXTCODE*`, `SELFDESTRUCT`, `BLOCKHASH`,
/// `CALL*`, `CREATE*`, `BEGINSUB`/`TLOAD`, `RETURNSUB`/`TSTORE`,
/// `JUMPSUB`/`MCOPY`, and CIP-gated opcodes).
pub trait CfxHostExt {
    fn cfx_spec(&self) -> &vm::Spec;
    fn cfx_space(&self) -> Space;
    fn cfx_env(&self) -> &vm::Env;
    fn cfx_is_static_or_reentrancy(&self) -> bool;
    fn cfx_balance(&mut self, addr: &Address) -> Result<U256, LoadError>;
    fn cfx_extcode(
        &mut self, addr: &Address,
    ) -> Result<Option<Arc<CfxBytes>>, LoadError>;
    fn cfx_extcodesize(&mut self, addr: &Address) -> Result<usize, LoadError>;
    fn cfx_extcodehash(&mut self, addr: &Address) -> Result<H256, LoadError>;
    fn cfx_storage_at(&mut self, key: &H256) -> Result<U256, LoadError>;
    fn cfx_origin_storage_at(
        &mut self, key: &H256,
    ) -> Result<Option<U256>, LoadError>;
    fn cfx_set_storage(
        &mut self, key: H256, value: U256,
    ) -> Result<(), LoadError>;
    fn cfx_transient_storage_at(
        &mut self, key: &H256,
    ) -> Result<U256, LoadError>;
    fn cfx_transient_set_storage(
        &mut self, key: H256, value: U256,
    ) -> Result<(), LoadError>;
    fn cfx_is_warm_storage_entry(
        &mut self, key: &H256,
    ) -> Result<bool, LoadError>;
    fn cfx_is_warm_account(&self, addr: &Address) -> bool;
    fn cfx_exists_and_not_null(
        &mut self, addr: &Address,
    ) -> Result<bool, LoadError>;
    fn cfx_origin_balance(&mut self) -> Result<U256, LoadError>;
    fn cfx_record_refund(&mut self, refund: i64);
    fn cfx_suicide(&mut self, target: &Address) -> Result<(), LoadError>;
    fn cfx_blockhash(&mut self, number: U256) -> Result<H256, LoadError>;
    fn cfx_blockhash_source(&self) -> vm::BlockHashSource;
    fn cfx_log(
        &mut self, topics: Vec<H256>, data: &[u8],
    ) -> Result<(), LoadError>;
}

/// Bridges REVM's [`Host`] trait onto Conflux's [`vm::Context`].
pub struct RevmHost<'a> {
    pub context: &'a mut dyn vm::Context,
    pub params: &'a ActionParams,
    gas_params: GasParams,
    pending_error: Option<vm::Error>,
}

impl<'a> RevmHost<'a> {
    pub fn new(
        context: &'a mut dyn vm::Context, params: &'a ActionParams,
    ) -> Self {
        let spec_id = crate::spec_map::spec_to_revm_spec_id(context.spec());
        Self {
            context,
            params,
            gas_params: GasParams::new_spec(spec_id),
            pending_error: None,
        }
    }

    #[inline]
    pub fn record_err(&mut self, err: vm::Error) -> LoadError {
        self.pending_error = Some(err);
        LoadError::DBError
    }

    #[inline]
    pub fn take_pending_error(&mut self) -> Option<vm::Error> {
        self.pending_error.take()
    }
}

impl<'a> CfxHostExt for RevmHost<'a> {
    fn cfx_spec(&self) -> &vm::Spec { self.context.spec() }

    fn cfx_space(&self) -> Space { self.context.space() }

    fn cfx_env(&self) -> &vm::Env { self.context.env() }

    fn cfx_is_static_or_reentrancy(&self) -> bool {
        self.context.is_static_or_reentrancy()
    }

    fn cfx_balance(&mut self, addr: &Address) -> Result<U256, LoadError> {
        self.context.balance(addr).map_err(|e| self.record_err(e))
    }

    fn cfx_extcode(
        &mut self, addr: &Address,
    ) -> Result<Option<Arc<CfxBytes>>, LoadError> {
        self.context.extcode(addr).map_err(|e| self.record_err(e))
    }

    fn cfx_extcodesize(&mut self, addr: &Address) -> Result<usize, LoadError> {
        self.context
            .extcodesize(addr)
            .map_err(|e| self.record_err(e))
    }

    fn cfx_extcodehash(&mut self, addr: &Address) -> Result<H256, LoadError> {
        self.context
            .extcodehash(addr)
            .map_err(|e| self.record_err(e))
    }

    fn cfx_storage_at(&mut self, key: &H256) -> Result<U256, LoadError> {
        self.context
            .storage_at(&key[..])
            .map_err(|e| self.record_err(e))
    }

    fn cfx_origin_storage_at(
        &mut self, key: &H256,
    ) -> Result<Option<U256>, LoadError> {
        self.context
            .origin_storage_at(&key[..])
            .map_err(|e| self.record_err(e))
    }

    fn cfx_set_storage(
        &mut self, key: H256, value: U256,
    ) -> Result<(), LoadError> {
        self.context
            .set_storage(key.0.to_vec(), value)
            .map_err(|e| self.record_err(e))
    }

    fn cfx_transient_storage_at(
        &mut self, key: &H256,
    ) -> Result<U256, LoadError> {
        self.context
            .transient_storage_at(&key[..])
            .map_err(|e| self.record_err(e))
    }

    fn cfx_transient_set_storage(
        &mut self, key: H256, value: U256,
    ) -> Result<(), LoadError> {
        self.context
            .transient_set_storage(key.0.to_vec(), value)
            .map_err(|e| self.record_err(e))
    }

    fn cfx_is_warm_storage_entry(
        &mut self, key: &H256,
    ) -> Result<bool, LoadError> {
        self.context
            .is_warm_storage_entry(key)
            .map_err(|e| self.record_err(e))
    }

    fn cfx_is_warm_account(&self, addr: &Address) -> bool {
        self.context.is_warm_account(*addr)
    }

    fn cfx_exists_and_not_null(
        &mut self, addr: &Address,
    ) -> Result<bool, LoadError> {
        self.context
            .exists_and_not_null(addr)
            .map_err(|e| self.record_err(e))
    }

    fn cfx_origin_balance(&mut self) -> Result<U256, LoadError> {
        self.context
            .origin_balance()
            .map_err(|e| self.record_err(e))
    }

    fn cfx_record_refund(&mut self, refund: i64) {
        self.context.refund(refund);
    }

    fn cfx_suicide(&mut self, target: &Address) -> Result<(), LoadError> {
        self.context.suicide(target).map_err(|e| self.record_err(e))
    }

    fn cfx_blockhash(&mut self, number: U256) -> Result<H256, LoadError> {
        self.context
            .blockhash(&number)
            .map_err(|e| self.record_err(e))
    }

    fn cfx_blockhash_source(&self) -> vm::BlockHashSource {
        self.context.blockhash_source()
    }

    fn cfx_log(
        &mut self, topics: Vec<H256>, data: &[u8],
    ) -> Result<(), LoadError> {
        self.context.log(topics, data).map_err(|e| self.record_err(e))
    }
}

impl<'a> Host for RevmHost<'a> {
    fn basefee(&self) -> RevmU256 {
        u256_to_revm(self.context.env().base_gas_price[self.context.space()])
    }

    fn blob_gasprice(&self) -> RevmU256 {
        #[cfg(feature = "align_evm")]
        {
            u256_to_revm(self.context.env().blob_gas_fee)
        }
        #[cfg(not(feature = "align_evm"))]
        {
            RevmU256::ZERO
        }
    }

    fn gas_limit(&self) -> RevmU256 {
        u256_to_revm(self.context.env().gas_limit)
    }

    fn difficulty(&self) -> RevmU256 {
        u256_to_revm(self.context.env().difficulty)
    }

    fn prevrandao(&self) -> Option<RevmU256> {
        // REVM's DIFFICULTY/PREVRANDAO opcode unwraps this for SpecId >= MERGE.
        Some(u256_to_revm(self.context.env().difficulty))
    }

    fn block_number(&self) -> RevmU256 {
        let num = match self.context.space() {
            Space::Native => self.context.env().number,
            Space::Ethereum => self.context.env().epoch_height,
        };
        RevmU256::from(num)
    }

    fn timestamp(&self) -> RevmU256 {
        RevmU256::from(self.context.env().timestamp)
    }

    fn beneficiary(&self) -> RevmAddress {
        addr_to_revm(self.context.env().author)
    }

    fn slot_num(&self) -> RevmU256 { RevmU256::ZERO }

    fn chain_id(&self) -> RevmU256 {
        RevmU256::from(self.context.chain_id())
    }

    fn effective_gas_price(&self) -> RevmU256 {
        u256_to_revm(self.params.gas_price)
    }

    fn caller(&self) -> RevmAddress {
        // In REVM, Host::caller() serves the ORIGIN opcode (tx.origin).
        // The CALLER opcode reads interpreter.input.caller_address().
        addr_to_revm(self.params.original_sender)
    }

    fn blob_hash(&self, _number: usize) -> Option<RevmU256> { None }

    fn max_initcode_size(&self) -> usize {
        self.context.spec().init_code_data_limit
    }

    fn gas_params(&self) -> &GasParams { &self.gas_params }

    fn is_amsterdam_eip8037_enabled(&self) -> bool { false }

    fn block_hash(&mut self, number: u64) -> Option<B256> {
        match self.context.blockhash(&U256::from(number)) {
            Ok(h) => Some(h256_to_b256(h)),
            Err(e) => {
                self.record_err(e);
                None
            }
        }
    }

    fn selfdestruct(
        &mut self, _address: RevmAddress, _target: RevmAddress,
        _skip_cold_load: bool,
    ) -> Result<StateLoad<SelfDestructResult>, LoadError> {
        // SELFDESTRUCT is overridden in cfx_instruction_table.
        log::error!("Unexpected call to RevmHost::selfdestruct");
        Err(LoadError::DBError)
    }

    fn log(&mut self, log: Log) {
        // LOG0..LOG4 are overridden in cfx_instruction_table (`cfx_log`) so
        // that `Context::log` failures halt the interpreter. Should this ever
        // be reached, the recorded error still aborts the frame in `exec()`.
        log::error!("Unexpected call to RevmHost::log");
        let topics: Vec<H256> =
            log.data.topics().iter().map(|t| b256_to_h256(*t)).collect();
        if let Err(e) = self.context.log(topics, log.data.data.as_ref()) {
            self.record_err(e);
        }
    }

    fn sstore_skip_cold_load(
        &mut self, _address: RevmAddress, _key: StorageKey,
        _value: StorageValue, _skip_cold_load: bool,
    ) -> Result<StateLoad<SStoreResult>, LoadError> {
        // SSTORE is overridden in cfx_instruction_table.
        log::error!("Unexpected call to RevmHost::sstore_skip_cold_load");
        Err(LoadError::DBError)
    }

    fn sload_skip_cold_load(
        &mut self, _address: RevmAddress, key: StorageKey, skip_cold_load: bool,
    ) -> Result<StateLoad<StorageValue>, LoadError> {
        let key_h256 = H256::from(key.to_be_bytes::<32>());
        let is_warm = self
            .context
            .is_warm_storage_entry(&key_h256)
            .map_err(|e| self.record_err(e))?;
        if !is_warm && skip_cold_load {
            return Err(LoadError::ColdLoadSkipped);
        }
        let val = self
            .context
            .storage_at(&key_h256[..])
            .map_err(|e| self.record_err(e))?;
        Ok(StateLoad::new(u256_to_revm(val), !is_warm))
    }

    fn tstore(
        &mut self, _address: RevmAddress, key: StorageKey, value: StorageValue,
    ) {
        let key_vec = key.to_be_bytes::<32>().to_vec();
        if let Err(e) = self
            .context
            .transient_set_storage(key_vec, u256_from_revm(value))
        {
            self.record_err(e);
        }
    }

    fn tload(&mut self, _address: RevmAddress, key: StorageKey) -> StorageValue {
        let key_bytes = key.to_be_bytes::<32>();
        match self.context.transient_storage_at(&key_bytes) {
            Ok(v) => u256_to_revm(v),
            Err(e) => {
                self.record_err(e);
                RevmU256::ZERO
            }
        }
    }

    fn load_account_info_skip_cold_load(
        &mut self, address: RevmAddress, load_code: bool, skip_cold_load: bool,
    ) -> Result<AccountInfoLoad<'_>, LoadError> {
        let addr = addr_from_revm(address);
        let is_warm = self.context.is_warm_account(addr);
        if !is_warm && skip_cold_load {
            return Err(LoadError::ColdLoadSkipped);
        }

        let balance = self
            .context
            .balance(&addr)
            .map_err(|e| self.record_err(e))?;
        let is_empty = !self
            .context
            .exists_and_not_null(&addr)
            .map_err(|e| self.record_err(e))?;

        let mut load = AccountInfoLoad::default();
        load.is_cold = !is_warm;
        load.is_empty = is_empty;
        {
            let info = load.account.to_mut();
            info.balance = u256_to_revm(balance);
            if !is_empty {
                // Keep AccountInfo::is_empty() consistent with load.is_empty
                // (EXTCODEHASH calls AccountInfo::is_empty(), and vm::Context
                // does not expose the account nonce directly).
                info.nonce = 1;
            }
            if load_code {
                let code = self
                    .context
                    .extcode(&addr)
                    .map_err(|e| self.record_err(e))?;
                let code_hash = self
                    .context
                    .extcodehash(&addr)
                    .map_err(|e| self.record_err(e))?;
                let bytes = code.as_deref().map_or(&[][..], |b| b.as_slice());
                info.code = Some(raw_code_to_bytecode(bytes));
                info.code_hash = h256_to_b256(code_hash);
            }
        }

        Ok(load)
    }
}
