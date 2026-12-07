// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

//! Post-quantum signature verification precompiles.
//!
//! One precompile per scheme at address `0x0c00 + scheme_id`. Input is
//! `digest (32) || public_key || signature` with the exact sizes of the
//! scheme; for LMS the signature size follows from the typecodes in the
//! public key. Like P256VERIFY (EIP-7951), the output is the 32-byte word
//! `1` for a valid signature and empty otherwise; gas is charged either way.

use super::{Error, Precompile, Pricer};
use cfx_bytes::BytesRef;
use cfx_pq_signature::{
    LmsParams, PqScheme, PqSignature, VerificationWork, LMS_PUBLIC_KEY_LEN,
};
use cfx_types::{H256, U256};
use cfx_vm_types::PqVerifyGas;

pub const PQ_VERIFY_ADDRESS_BASE: u64 = 0x0c00;

pub fn pq_verify_address(scheme: PqScheme) -> u64 {
    PQ_VERIFY_ADDRESS_BASE + scheme.id() as u64
}

const DIGEST_LEN: usize = 32;

/// Splits the input into a well-formed signature and its digest.
fn parse_input(scheme: PqScheme, input: &[u8]) -> Option<(H256, PqSignature)> {
    let pk_len = match scheme {
        PqScheme::MlDsa44 => cfx_pq_signature::ML_DSA_44_PUBLIC_KEY_LEN,
        PqScheme::FnDsa512 => cfx_pq_signature::FN_DSA_512_PUBLIC_KEY_LEN,
        PqScheme::SlhDsaSha2_128s => {
            cfx_pq_signature::SLH_DSA_SHA2_128S_PUBLIC_KEY_LEN
        }
        PqScheme::Lms => LMS_PUBLIC_KEY_LEN,
    };
    if input.len() < DIGEST_LEN + pk_len {
        return None;
    }
    let (digest, rest) = input.split_at(DIGEST_LEN);
    let (public_key, signature) = rest.split_at(pk_len);
    let sig = PqSignature::new(scheme, public_key.to_vec(), signature.to_vec())
        .ok()?;
    Some((H256::from_slice(digest), sig))
}

#[derive(Debug)]
pub struct PqVerify(pub PqScheme);

impl Precompile for PqVerify {
    fn execute(
        &self, input: &[u8], output: &mut BytesRef,
    ) -> Result<(), Error> {
        let valid = parse_input(self.0, input)
            .is_some_and(|(digest, sig)| sig.verify(&digest).is_ok());
        if valid {
            output.write(0, H256::from_low_u64_be(1).as_bytes());
        }
        Ok(())
    }
}

/// Charges the verification cost of the scheme. Malformed LMS input is
/// rejected without hashing and costs as much as the cheapest LMS key.
pub struct PqVerifyPricer {
    scheme: PqScheme,
    gas: PqVerifyGas,
}

impl PqVerifyPricer {
    pub fn new(scheme: PqScheme, gas: PqVerifyGas) -> Self {
        PqVerifyPricer { scheme, gas }
    }
}

impl Pricer for PqVerifyPricer {
    fn cost(&self, input: &[u8]) -> U256 {
        let work = match parse_input(self.scheme, input) {
            Some((_, sig)) => sig.verification_work(),
            None => match self.scheme {
                PqScheme::MlDsa44 => VerificationWork::MlDsa44,
                PqScheme::FnDsa512 => VerificationWork::FnDsa512,
                PqScheme::SlhDsaSha2_128s => VerificationWork::SlhDsaSha2_128s,
                PqScheme::Lms => VerificationWork::Lms {
                    sha256_compressions: LmsParams::new(5, 1)
                        .expect("supported parameters")
                        .worst_case_sha256_compressions(),
                },
            },
        };
        U256::from(self.gas.verify_gas(work))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        machine::{Machine, VmFactory},
        spec::CommonParams,
    };
    use cfx_pq_signature::PqSigningKey;
    use cfx_types::{Address, Space};

    fn input(digest: &H256, sig: &PqSignature) -> Vec<u8> {
        let mut input = digest.as_bytes().to_vec();
        input.extend_from_slice(sig.public_key());
        input.extend_from_slice(sig.signature());
        input
    }

    fn run(scheme: PqScheme, input: &[u8]) -> Vec<u8> {
        let mut output = Vec::new();
        PqVerify(scheme)
            .execute(input, &mut BytesRef::Flexible(&mut output))
            .unwrap();
        output
    }

    #[test]
    fn verifies_valid_and_rejects_invalid() {
        let digest = H256::repeat_byte(0x42);
        for scheme in PqScheme::ALL {
            let sig = PqSigningKey::from_seed(scheme, &[1; 32]).sign(&digest);
            let good = input(&digest, &sig);
            assert_eq!(
                run(scheme, &good),
                H256::from_low_u64_be(1).as_bytes(),
                "{scheme:?}"
            );

            let wrong_digest = input(&H256::repeat_byte(0x43), &sig);
            assert!(run(scheme, &wrong_digest).is_empty(), "{scheme:?}");

            // Truncated, extended and empty inputs are rejected.
            assert!(run(scheme, &good[..good.len() - 1]).is_empty());
            let mut long = good.clone();
            long.push(0);
            assert!(run(scheme, &long).is_empty());
            assert!(run(scheme, &[]).is_empty());

            // A signature checked by another scheme's precompile fails.
            for other in PqScheme::ALL {
                if other != scheme {
                    assert!(run(other, &good).is_empty());
                }
            }
        }
    }

    #[test]
    fn cost_matches_transaction_verification_gas() {
        let gas = PqVerifyGas::genesis();
        let digest = H256::repeat_byte(0x42);
        for scheme in PqScheme::ALL {
            let sig = PqSigningKey::from_seed(scheme, &[1; 32]).sign(&digest);
            let pricer = PqVerifyPricer::new(scheme, gas);
            let expected = gas.verify_gas(sig.verification_work());
            assert_eq!(pricer.cost(&input(&digest, &sig)), expected.into());
        }

        // LMS cost follows the parameters in the public key.
        let pricer = PqVerifyPricer::new(PqScheme::Lms, gas);
        let w8 = PqSigningKey::lms_from_seed(
            LmsParams::new(5, 8).unwrap(),
            &[2; 32],
        )
        .sign(&digest);
        let w1 = PqSigningKey::lms_from_seed(
            LmsParams::new(5, 1).unwrap(),
            &[2; 32],
        )
        .sign(&digest);
        let cost_w8 = pricer.cost(&input(&digest, &w8));
        let cost_w1 = pricer.cost(&input(&digest, &w1));
        assert!(cost_w8 > cost_w1 * 10);
        // Malformed input costs the cheapest LMS verification.
        assert_eq!(pricer.cost(&[0u8; 10]), cost_w1);
    }

    #[test]
    fn registered_in_both_spaces_at_activation() {
        let mut params = CommonParams::default();
        params.transition_heights.post_quantum_signatures = 100;
        let machine =
            Machine::new_with_builtin(params, VmFactory::new(1024 * 32));
        for space in [Space::Native, Space::Ethereum] {
            let builtins = match space {
                Space::Native => machine.builtins(),
                Space::Ethereum => machine.builtins_evm(),
            };
            for scheme in PqScheme::ALL {
                let address = Address::from(H256::from_low_u64_be(
                    pq_verify_address(scheme),
                ));
                let builtin = builtins.get(&address).expect("registered");
                assert!(!builtin.is_active(1000, 99));
                assert!(builtin.is_active(0, 100));
            }
        }
        assert_eq!(pq_verify_address(PqScheme::MlDsa44), 0x0c01);
        assert_eq!(pq_verify_address(PqScheme::Lms), 0x0c04);
    }
}
