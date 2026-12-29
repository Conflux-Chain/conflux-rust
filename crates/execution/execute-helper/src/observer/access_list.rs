use cfx_executor::observer::{
    CallTracer, CheckpointTracer, DrainTrace, InternalTransferTracer,
    OpcodeTracer, SetAuthTracer, StorageTracer,
};
use cfx_types::{u256_to_address_be, u256_to_h256_be, Address, H256};
use cfx_vm_types::InterpreterInfo;
use revm_bytecode::opcode;
use primitives::{AccessList, AccessListItem};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use typemap::ShareDebugMap;

/// An [Inspector] that collects touched accounts and storage slots.
///
/// This can be used to construct an [AccessList] for a transaction via
/// `eth_createAccessList`
#[derive(Debug, Default)]
pub struct AccessListInspector {
    /// All addresses that should be excluded from the final accesslist
    excluded: HashSet<Address>,
    /// All addresses and touched slots
    touched_slots: BTreeMap<Address, BTreeSet<H256>>,
}

impl From<(AccessList, HashSet<Address>)> for AccessListInspector {
    fn from(data: (AccessList, HashSet<Address>)) -> Self {
        Self::new(data.0, data.1)
    }
}

impl AccessListInspector {
    /// Creates a new [AccessListInspector] with the given excluded addresses.
    pub fn new(access_list: AccessList, excluded: HashSet<Address>) -> Self {
        let mut touched_slots = BTreeMap::<Address, BTreeSet<H256>>::new();
        for item in access_list {
            if excluded.contains(&item.address) {
                continue;
            }
            touched_slots
                .entry(item.address)
                .or_default()
                .extend(item.storage_keys);
        }
        Self {
            excluded,
            touched_slots,
        }
    }

    /// Returns the excluded addresses.
    pub fn excluded(&self) -> &HashSet<Address> { &self.excluded }

    /// Returns a reference to the map of addresses and their corresponding
    /// touched storage slots.
    pub fn touched_slots(&self) -> &BTreeMap<Address, BTreeSet<H256>> {
        &self.touched_slots
    }

    /// Consumes the inspector and returns the map of addresses and their
    /// corresponding touched storage slots.
    pub fn into_touched_slots(self) -> BTreeMap<Address, BTreeSet<H256>> {
        self.touched_slots
    }

    /// Returns list of addresses and storage keys used by the transaction. It
    /// gives you the list of addresses and storage keys that were touched
    /// during execution.
    pub fn into_access_list(self) -> AccessList {
        let items = self.touched_slots.into_iter().map(|(address, slots)| {
            AccessListItem {
                address,
                storage_keys: slots.into_iter().collect(),
            }
        });
        items.collect()
    }

    /// Returns list of addresses and storage keys used by the transaction. It
    /// gives you the list of addresses and storage keys that were touched
    /// during execution.
    pub fn access_list(&self) -> AccessList {
        let items =
            self.touched_slots
                .iter()
                .map(|(address, slots)| AccessListItem {
                    address: *address,
                    storage_keys: slots.iter().copied().collect(),
                });
        items.collect()
    }

    pub fn collect_excluded_addresses(&mut self, item: Address) {
        self.excluded.insert(item);
    }

    /// Marks an address as touched, unless it is one that never belongs in an
    /// access list: the sender, the callee, the precompiles and the 7702
    /// authorities are warm already.
    fn record_address(&mut self, address: Address) {
        if !self.excluded.contains(&address) {
            self.touched_slots.entry(address).or_default();
        }
    }
}

impl DrainTrace for AccessListInspector {
    fn drain_trace(self, map: &mut ShareDebugMap) {
        map.insert::<AccessListKey>(self.into_access_list());
    }
}

pub struct AccessListKey;

impl typemap::Key for AccessListKey {
    type Value = AccessList;
}

impl OpcodeTracer for AccessListInspector {
    fn do_trace_opcode(&self, enabled: &mut bool) { *enabled |= true; }

    fn step(&mut self, interp: &dyn InterpreterInfo) {
        let op = interp.current_opcode();
        match op {
            opcode::SLOAD | opcode::SSTORE => {
                let stack_len = interp.stack_len();
                if stack_len >= 1 {
                    let slot = interp.stack_at(stack_len - 1);
                    let cur_contract = interp.contract_address();
                    self.touched_slots
                        .entry(cur_contract)
                        .or_default()
                        .insert(u256_to_h256_be(slot));
                }
            }
            opcode::EXTCODECOPY
            | opcode::EXTCODEHASH
            | opcode::EXTCODESIZE
            | opcode::BALANCE
            | opcode::SELFDESTRUCT => {
                let operands = match op {
                    opcode::EXTCODECOPY => 4,
                    _ => 1,
                };
                let stack_len = interp.stack_len();
                if stack_len >= operands {
                    // The address is these instructions' first operand, so it
                    // sits on top of the stack.
                    let address = interp.stack_at(stack_len - 1);
                    self.record_address(u256_to_address_be(address));
                }
            }
            opcode::DELEGATECALL
            | opcode::CALL
            | opcode::STATICCALL
            | opcode::CALLCODE => {
                // Every call instruction takes `gas` first and the callee
                // second, so the address sits one below the top of the stack.
                // Requiring the full operand count keeps us off a stack that
                // the instruction itself is about to reject as underflowed.
                let operands = match op {
                    // gas, address, value, in_off, in_size, out_off, out_size
                    opcode::CALL | opcode::CALLCODE => 7,
                    // the same, without `value`
                    _ => 6,
                };
                let stack_len = interp.stack_len();
                if stack_len >= operands {
                    let address = interp.stack_at(stack_len - 2);
                    self.record_address(u256_to_address_be(address));
                }
            }
            _ => (),
        }
    }
}

impl CallTracer for AccessListInspector {}
impl CheckpointTracer for AccessListInspector {}
impl InternalTransferTracer for AccessListInspector {}
impl StorageTracer for AccessListInspector {}
impl SetAuthTracer for AccessListInspector {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn caller_access_list_merges_slots_for_duplicate_addresses() {
        let address = Address::from_low_u64_be(1);
        let lower_slot = H256::from_low_u64_be(7);
        let higher_slot = H256::from_low_u64_be(8);
        let inspector = AccessListInspector::new(
            vec![
                AccessListItem {
                    address,
                    storage_keys: vec![lower_slot],
                },
                AccessListItem {
                    address,
                    storage_keys: vec![higher_slot],
                },
            ],
            HashSet::new(),
        );

        assert_eq!(
            inspector.access_list(),
            vec![AccessListItem {
                address,
                storage_keys: vec![lower_slot, higher_slot],
            }]
        );
    }

    #[test]
    fn caller_access_list_omits_excluded_addresses() {
        let excluded_address = Address::from_low_u64_be(1);
        let included_address = Address::from_low_u64_be(2);
        let excluded_slot = H256::from_low_u64_be(7);
        let included_slot = H256::from_low_u64_be(8);
        let inspector = AccessListInspector::new(
            vec![
                AccessListItem {
                    address: excluded_address,
                    storage_keys: vec![excluded_slot],
                },
                AccessListItem {
                    address: included_address,
                    storage_keys: vec![included_slot],
                },
            ],
            HashSet::from([excluded_address]),
        );

        assert_eq!(
            inspector.access_list(),
            vec![AccessListItem {
                address: included_address,
                storage_keys: vec![included_slot],
            }]
        );
    }
}
