// Copyright 2019 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

mod vm_factory;

use crate::{
    builtin::{
        build_bls12_builtin_map, builtin_factory,
        pq_verify::{pq_verify_address, PqVerify, PqVerifyPricer},
        secp256r1::{P256VERIFY_ADDRESS, P256VERIFY_BASE_GAS_FEE_OSAKA},
        ActivateAt, AltBn128PairingPricer, Blake2FPricer, Builtin, ConstPricer,
        IfPricer, Linear, ModexpPricePlan, ModexpPricer, StaticPlan,
    },
    internal_contract::InternalContractMap,
    spec::{CommonParams, TransitionsBlockNumber, TransitionsEpochHeight},
};
use cfx_pq_signature::PqScheme;
use cfx_types::{Address, AddressWithSpace, Space, H256};
use cfx_vm_types::{PqVerifyGas, Spec};
use primitives::{block::BlockHeight, BlockNumber};
use std::{collections::BTreeMap, sync::Arc};

pub use vm_factory::VmFactory;
pub type SpecCreationRules = dyn Fn(&mut Spec, BlockNumber) + Sync + Send;

/// Extension trait for `TransitionsBlockNumber`: produces
/// `ActivateAt::ByBlockNumber` via a field-selector closure. The closure
/// type-checks against `&TransitionsBlockNumber`, so passing a field from
/// `TransitionsEpochHeight` is a compile error.
trait ActivateByNumbers {
    fn activate_at(&self, f: impl Fn(&Self) -> u64) -> ActivateAt;
}
impl ActivateByNumbers for TransitionsBlockNumber {
    fn activate_at(&self, f: impl Fn(&Self) -> u64) -> ActivateAt {
        ActivateAt::ByBlockNumber(f(self))
    }
}

/// Extension trait for `TransitionsEpochHeight`: produces
/// `ActivateAt::ByEpochHeight` via a field-selector closure. The closure
/// type-checks against `&TransitionsEpochHeight`, so passing a field from
/// `TransitionsBlockNumber` is a compile error.
trait ActivateByHeights {
    fn activate_at(&self, f: impl Fn(&Self) -> u64) -> ActivateAt;
}
impl ActivateByHeights for TransitionsEpochHeight {
    fn activate_at(&self, f: impl Fn(&Self) -> u64) -> ActivateAt {
        ActivateAt::ByEpochHeight(f(self))
    }
}

pub struct Machine {
    params: CommonParams,
    vm_factory: VmFactory,
    builtins: Arc<BTreeMap<Address, Builtin>>,
    builtins_evm: Arc<BTreeMap<Address, Builtin>>,
    bls_repaired: Arc<BTreeMap<Address, Builtin>>,
    internal_contracts: Arc<InternalContractMap>,
    #[cfg(test)]
    max_depth: Option<usize>,
}

impl Machine {
    pub fn new(params: CommonParams, vm_factory: VmFactory) -> Machine {
        Machine {
            params,
            vm_factory,
            builtins: Arc::new(BTreeMap::new()),
            builtins_evm: Arc::new(BTreeMap::new()),
            bls_repaired: Arc::new(BTreeMap::new()),
            internal_contracts: Arc::new(InternalContractMap::default()),
            #[cfg(test)]
            max_depth: None,
        }
    }

    pub fn new_with_builtin(
        params: CommonParams, vm_factory: VmFactory,
    ) -> Machine {
        let builtin = new_builtin_map(&params, Space::Native);
        let builtin_evm = new_builtin_map(&params, Space::Ethereum);
        let bls_repaired = new_bls_map(&params, true);

        let internal_contracts = InternalContractMap::new(&params);
        Machine {
            params,
            vm_factory,
            builtins: Arc::new(builtin),
            builtins_evm: Arc::new(builtin_evm),
            bls_repaired: Arc::new(bls_repaired),
            internal_contracts: Arc::new(internal_contracts),
            #[cfg(test)]
            max_depth: None,
        }
    }

    pub fn builtin(
        &self, address: &AddressWithSpace, block_number: BlockNumber,
        epoch_height: u64,
    ) -> Option<&Builtin> {
        let builtins = match address.space {
            Space::Native => &self.builtins,
            Space::Ethereum => &self.builtins_evm,
        };
        let repaired =
            epoch_height >= self.params.transition_heights.bls12_curve_check;
        if repaired {
            if let Some(b) = self.bls_repaired.get(&address.address) {
                return b.is_active(block_number, epoch_height).then_some(b);
            }
        }
        builtins.get(&address.address).and_then(|b| {
            if b.is_active(block_number, epoch_height) {
                Some(b)
            } else {
                None
            }
        })
    }

    /// Get the general parameters of the chain.
    pub fn params(&self) -> &CommonParams { &self.params }

    pub fn spec(&self, number: BlockNumber, height: BlockHeight) -> Spec {
        self.params.spec(number, height)
    }

    #[cfg(test)]
    pub fn set_max_depth(&mut self, max_depth: usize) {
        self.max_depth = Some(max_depth)
    }

    #[cfg(test)]
    pub fn spec_for_test(&self, number: u64) -> Spec {
        let mut spec = self.spec(number, number);
        if let Some(max_depth) = self.max_depth {
            spec.max_depth = max_depth;
        }
        spec
    }

    /// Builtin-contracts for the chain..
    pub fn builtins(&self) -> &BTreeMap<Address, Builtin> { &*self.builtins }

    pub fn builtins_evm(&self) -> &BTreeMap<Address, Builtin> {
        &*self.builtins_evm
    }

    /// Builtin-contracts for the chain..
    pub fn internal_contracts(&self) -> &InternalContractMap {
        &*self.internal_contracts
    }

    /// Get a VM factory that can execute on this state.
    pub fn vm_factory(&self) -> VmFactory { self.vm_factory.clone() }

    pub fn vm_factory_ref(&self) -> &VmFactory { &self.vm_factory }
}

fn new_bls_map(
    params: &CommonParams, curve_check: bool,
) -> BTreeMap<Address, Builtin> {
    build_bls12_builtin_map(curve_check)
        .into_iter()
        .map(|(address, price, implementation)| {
            (
                Address::from(H256::from_low_u64_be(address)),
                Builtin::new(
                    price,
                    implementation,
                    params.transition_heights.activate_at(|t| t.eip2537),
                ),
            )
        })
        .collect()
}

fn new_builtin_map(
    params: &CommonParams, space: Space,
) -> BTreeMap<Address, Builtin> {
    let mut btree = BTreeMap::new();

    btree.insert(
        Address::from(H256::from_low_u64_be(1)),
        Builtin::new(
            Box::new(StaticPlan(ConstPricer::new(3000))),
            match space {
                Space::Native => builtin_factory("ecrecover"),
                Space::Ethereum => builtin_factory("ecrecover_evm"),
            },
            ActivateAt::GENESIS,
        ),
    );
    btree.insert(
        Address::from(H256::from_low_u64_be(2)),
        Builtin::new(
            Box::new(StaticPlan(Linear::new(60, 12))),
            builtin_factory("sha256"),
            ActivateAt::GENESIS,
        ),
    );
    btree.insert(
        Address::from(H256::from_low_u64_be(3)),
        Builtin::new(
            Box::new(StaticPlan(Linear::new(600, 120))),
            builtin_factory("ripemd160"),
            ActivateAt::GENESIS,
        ),
    );
    btree.insert(
        Address::from(H256::from_low_u64_be(4)),
        Builtin::new(
            Box::new(StaticPlan(Linear::new(15, 3))),
            builtin_factory("identity"),
            ActivateAt::GENESIS,
        ),
    );

    // CIP-645e: EIP-2565; CIP-174: EIP-7823 + EIP-7883
    let mod_exp_pricer = ModexpPricePlan::new(
        ModexpPricer::new_osaka(500),
        ModexpPricer::new_berlin(200),
        ModexpPricer::new_byzantium(20),
    );
    btree.insert(
        Address::from(H256::from_low_u64_be(5)),
        Builtin::new(
            Box::new(mod_exp_pricer),
            builtin_factory("modexp"),
            params.transition_numbers.activate_at(|t| t.cip62),
        ),
    );

    // CIP-645a: EIP-1108
    let bn_add_pricer = IfPricer::new(
        |spec| spec.cip645.eip1108,
        Linear::new(150, 0),
        Linear::new(500, 0),
    );
    btree.insert(
        Address::from(H256::from_low_u64_be(6)),
        Builtin::new(
            Box::new(bn_add_pricer),
            builtin_factory("alt_bn128_add"),
            params.transition_numbers.activate_at(|t| t.cip62),
        ),
    );

    // CIP-645a: EIP-1108
    let bn_mul_pricer = IfPricer::new(
        |spec| spec.cip645.eip1108,
        Linear::new(6_000, 0),
        Linear::new(40_000, 0),
    );
    btree.insert(
        Address::from(H256::from_low_u64_be(7)),
        Builtin::new(
            Box::new(bn_mul_pricer),
            builtin_factory("alt_bn128_mul"),
            params.transition_numbers.activate_at(|t| t.cip62),
        ),
    );

    // CIP-645a: EIP-1108
    let bn_pair_pricer = IfPricer::new(
        |spec| spec.cip645.eip1108,
        AltBn128PairingPricer::new(45_000, 34_000),
        AltBn128PairingPricer::new(100_000, 80_000),
    );
    btree.insert(
        Address::from(H256::from_low_u64_be(8)),
        Builtin::new(
            Box::new(bn_pair_pricer),
            builtin_factory("alt_bn128_pairing"),
            params.transition_numbers.activate_at(|t| t.cip62),
        ),
    );
    btree.insert(
        Address::from(H256::from_low_u64_be(9)),
        Builtin::new(
            Box::new(StaticPlan(Blake2FPricer::new(1))),
            builtin_factory("blake2_f"),
            params.transition_numbers.activate_at(|t| t.cip92),
        ),
    );
    btree.insert(
        Address::from(H256::from_low_u64_be(10)),
        Builtin::new(
            Box::new(StaticPlan(Linear::new(50000, 0))),
            builtin_factory("kzg_point_eval"),
            params.transition_numbers.activate_at(|t| t.cip144),
        ),
    );
    for (address, price_plan, bls12_impl) in build_bls12_builtin_map(false) {
        btree.insert(
            Address::from(H256::from_low_u64_be(address)),
            Builtin::new(
                price_plan,
                bls12_impl,
                params.transition_heights.activate_at(|t| t.eip2537),
            ),
        );
    }

    btree.insert(
        Address::from(H256::from_low_u64_be(P256VERIFY_ADDRESS)),
        Builtin::new(
            Box::new(StaticPlan(ConstPricer::new(
                P256VERIFY_BASE_GAS_FEE_OSAKA,
            ))),
            builtin_factory("secp256r1"),
            params.transition_heights.activate_at(|t| t.cip167),
        ),
    );

    for scheme in PqScheme::ALL {
        btree.insert(
            Address::from(H256::from_low_u64_be(pq_verify_address(scheme))),
            Builtin::new(
                Box::new(StaticPlan(PqVerifyPricer::new(
                    scheme,
                    PqVerifyGas::genesis(),
                ))),
                Box::new(PqVerify(scheme)),
                params
                    .transition_heights
                    .activate_at(|t| t.post_quantum_signatures),
            ),
        );
    }

    btree
}

#[cfg(test)]
mod bls_gate_tests {
    use super::*;
    use cfx_bytes::BytesRef;

    fn params(gate: u64, eip2537: u64) -> CommonParams {
        let mut p = CommonParams::default();
        p.transition_heights.bls12_curve_check = gate;
        p.transition_heights.eip2537 = eip2537;
        p
    }

    fn address(space: Space, value: u64) -> AddressWithSpace {
        AddressWithSpace {
            address: Address::from(H256::from_low_u64_be(value)),
            space,
        }
    }

    #[test]
    fn routes_bls_by_epoch_height_for_both_spaces() {
        let h = 100;
        let machine =
            Machine::new_with_builtin(params(h, 0), VmFactory::new(0));
        for space in [Space::Native, Space::Ethereum] {
            let legacy_map = match space {
                Space::Native => &machine.builtins,
                Space::Ethereum => &machine.builtins_evm,
            };
            for address_value in [0x0c, 0x0e, 0x0f] {
                let addr = address(space, address_value);
                let legacy = machine.builtin(&addr, 1_000_000, h - 1).unwrap();
                let repaired = machine.builtin(&addr, 1, h).unwrap();
                assert!(std::ptr::eq(
                    legacy,
                    legacy_map.get(&addr.address).unwrap()
                ));
                assert!(std::ptr::eq(
                    repaired,
                    machine.bls_repaired.get(&addr.address).unwrap()
                ));
                assert!(std::ptr::eq(
                    machine.builtin(&addr, 1, h + 1).unwrap(),
                    repaired
                ));
            }
        }
    }

    #[test]
    fn original_eip2537_gate_precedes_repair_gate() {
        let machine =
            Machine::new_with_builtin(params(100, 200), VmFactory::new(0));
        for space in [Space::Native, Space::Ethereum] {
            for address_value in [0x0c, 0x0e, 0x0f] {
                assert!(machine
                    .builtin(&address(space, address_value), 1, 199)
                    .is_none());
            }
        }
    }

    #[test]
    fn default_gate_and_valid_infinity_behavior() {
        let machine = Machine::new_with_builtin(
            CommonParams::default(),
            VmFactory::new(0),
        );
        assert_eq!(
            machine.params.transition_heights.bls12_curve_check,
            u64::MAX
        );
        let cases = [(0x0c, 160usize), (0x0e, 288), (0x0f, 384)];
        for space in [Space::Native, Space::Ethereum] {
            for (address_value, input_len) in cases {
                let addr = address(space, address_value);
                let legacy = machine.builtin(&addr, 1, 0).unwrap();
                let repaired = machine.builtin(&addr, 1, u64::MAX).unwrap();
                let input = vec![0u8; input_len];
                let spec = machine.spec(1, 0);
                let mut old_out = Vec::new();
                let mut new_out = Vec::new();
                legacy
                    .execute(&input, &mut BytesRef::Flexible(&mut old_out))
                    .unwrap();
                repaired
                    .execute(&input, &mut BytesRef::Flexible(&mut new_out))
                    .unwrap();
                assert_eq!(old_out, new_out);
                assert_eq!(
                    legacy.cost(&input, &spec),
                    repaired.cost(&input, &spec)
                );
                if address_value == 0x0f {
                    assert_eq!(new_out, [vec![0u8; 31], vec![1]].concat());
                }
            }
        }
        for (address_value, input_len, output_len) in
            [(0x0b, 256usize, 128usize), (0x0d, 512, 256)]
        {
            let builtin = machine
                .builtin(&address(Space::Native, address_value), 1, 0)
                .unwrap();
            let mut out = Vec::new();
            builtin
                .execute(
                    &vec![0u8; input_len],
                    &mut BytesRef::Flexible(&mut out),
                )
                .unwrap();
            assert_eq!(out.len(), output_len);
        }
    }
}
