// This file is derived from revm (MIT licensed)
// Copyright (c) 2021-2025 draganrakita
// Modified by Conflux Foundation 2025

use super::{ConstPricer, Precompile, PricePlan, StaticPlan};
use revm_precompile::{
    bls12_381 as revm_bls12,
    bls12_381_const::{
        G1_ADD_BASE_GAS_FEE, G2_ADD_BASE_GAS_FEE, MAP_FP2_TO_G2_BASE_GAS_FEE,
        MAP_FP_TO_G1_BASE_GAS_FEE,
    },
    EthPrecompileResult,
};

mod consts;
mod g1;
pub mod g1_msm;
mod g2;
pub mod g2_msm;
mod msm_gas;
pub mod pairing;
mod utils;

struct RevmBls12(fn(&[u8], u64) -> EthPrecompileResult);

impl Precompile for RevmBls12 {
    fn execute(
        &self, input: &[u8], output: &mut cfx_bytes::BytesRef,
    ) -> Result<(), super::Error> {
        let res = (self.0)(input, u64::MAX)
            .map_err(|e| super::Error::from(e.to_string()))?;
        output.write(0, &res.bytes);
        Ok(())
    }
}

pub struct Bls12Wrapper<F>(F);

impl<F: Send + Sync + Fn(&[u8]) -> Result<Vec<u8>, String>> Precompile
    for Bls12Wrapper<F>
{
    fn execute(
        &self, input: &[u8], output: &mut cfx_bytes::BytesRef,
    ) -> Result<(), super::Error> {
        let res = (self.0)(input)?;
        output.write(0, &res[..]);
        Ok(())
    }
}

struct GatedBls12 {
    revm_fn: fn(&[u8], u64) -> EthPrecompileResult,
    legacy_fn: fn(&[u8], bool) -> Result<Vec<u8>, String>,
    curve_check: bool,
}

impl Precompile for GatedBls12 {
    fn execute(
        &self, input: &[u8], output: &mut cfx_bytes::BytesRef,
    ) -> Result<(), super::Error> {
        if self.curve_check {
            let res = (self.revm_fn)(input, u64::MAX)
                .map_err(|e| super::Error::from(e.to_string()))?;
            output.write(0, &res.bytes);
        } else {
            let res = (self.legacy_fn)(input, false)?;
            output.write(0, &res);
        }
        Ok(())
    }
}

pub fn bls12_builtin_factory(name: &str) -> Box<dyn Precompile> {
    match name {
        "bls12_g1add" => Box::new(RevmBls12(revm_bls12::g1_add::g1_add)),
        "bls12_g1msm" => Box::new(Bls12Wrapper(g1_msm::g1_msm)),
        "bls12_g2add" => Box::new(RevmBls12(revm_bls12::g2_add::g2_add)),
        "bls12_g2msm" => Box::new(Bls12Wrapper(g2_msm::g2_msm)),
        "bls12_pairing_check" => Box::new(Bls12Wrapper(pairing::pairing)),
        "bls12_map_fp_to_g1" => {
            Box::new(RevmBls12(revm_bls12::map_fp_to_g1::map_fp_to_g1))
        }
        "bls12_map_fp2_to_g2" => {
            Box::new(RevmBls12(revm_bls12::map_fp2_to_g2::map_fp2_to_g2))
        }
        _ => panic!("Unsupported BLS12 precompile function: {}", name),
    }
}

pub fn build_bls12_builtin_map(
    curve_check: bool,
) -> Vec<(u64, Box<dyn PricePlan>, Box<dyn Precompile>)> {
    use consts::*;
    vec![
        (
            G1_ADD_ADDRESS,
            Box::new(StaticPlan(ConstPricer::new(G1_ADD_BASE_GAS_FEE))),
            Box::new(RevmBls12(revm_bls12::g1_add::g1_add)),
        ),
        (
            G1_MSM_ADDRESS,
            Box::new(StaticPlan(g1_msm::g1_msm_gas())),
            Box::new(GatedBls12 {
                revm_fn: revm_bls12::g1_msm::g1_msm,
                legacy_fn: g1_msm::g1_msm_with_curve_check,
                curve_check,
            }),
        ),
        (
            G2_ADD_ADDRESS,
            Box::new(StaticPlan(ConstPricer::new(G2_ADD_BASE_GAS_FEE))),
            Box::new(RevmBls12(revm_bls12::g2_add::g2_add)),
        ),
        (
            G2_MSM_ADDRESS,
            Box::new(StaticPlan(g2_msm::g2_msm_gas())),
            Box::new(GatedBls12 {
                revm_fn: revm_bls12::g2_msm::g2_msm,
                legacy_fn: g2_msm::g2_msm_with_curve_check,
                curve_check,
            }),
        ),
        (
            PAIRING_ADDRESS,
            Box::new(StaticPlan(pairing::pairing_gas())),
            Box::new(GatedBls12 {
                revm_fn: revm_bls12::pairing::pairing,
                legacy_fn: pairing::pairing_with_curve_check,
                curve_check,
            }),
        ),
        (
            MAP_FP_TO_G1_ADDRESS,
            Box::new(StaticPlan(ConstPricer::new(MAP_FP_TO_G1_BASE_GAS_FEE))),
            Box::new(RevmBls12(revm_bls12::map_fp_to_g1::map_fp_to_g1)),
        ),
        (
            MAP_FP2_TO_G2_ADDRESS,
            Box::new(StaticPlan(ConstPricer::new(
                MAP_FP2_TO_G2_BASE_GAS_FEE,
            ))),
            Box::new(RevmBls12(revm_bls12::map_fp2_to_g2::map_fp2_to_g2)),
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use cfx_bytes::BytesRef;
    use hex_literal::hex;

    #[test]
    fn map_fp_to_g1_non_canonical_fails() {
        let input = hex!("000000000000000000000000000000006900000000000000636f6e7472616374595a603f343061cd305a03f40239f5ffff31818185c136bc2595f2aa18e08f17");
        let precompile = bls12_builtin_factory("bls12_map_fp_to_g1");
        let mut out = Vec::new();
        assert!(precompile
            .execute(&input, &mut BytesRef::Flexible(&mut out))
            .is_err());
    }
}
