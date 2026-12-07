// Copyright 2015-2018 Parity Technologies (UK) Ltd.
// This file is part of Parity.

// Parity is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.

// Parity is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.

// You should have received a copy of the GNU General Public License
// along with Parity.  If not, see <http://www.gnu.org/licenses/>.

// Copyright 2019 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

//! Standard built-in contracts.

mod blake2f;
mod bls12_381;
mod executable;
mod interface;
mod kzg_point_evaluations;
mod modexp;
pub mod pq_verify;
mod price_plan;
mod pricer;
pub mod secp256r1;

pub use bls12_381::build_bls12_builtin_map;
pub use executable::BuiltinExec;
pub use interface::*;
pub use price_plan::{IfPricer, StaticPlan};

use std::{
    cmp::min,
    io::{self, Cursor, Read},
    mem::size_of,
};

use byteorder::{BigEndian, LittleEndian, ReadBytesExt};
use cfx_bytes::BytesRef;
use cfx_types::{Address, Space, H256, U256};
use cfx_vm_types::Spec;
use cfxkey::{
    crypto::digest, public_to_address, recover as ec_recover, Signature,
};

use blake2f::compress;

use bls12_381::bls12_builtin_factory;
use modexp::ModexpImpl;
pub(crate) use modexp::{ModexpPricePlan, ModexpPricer};
pub(crate) use pricer::{
    AltBn128PairingPricer, Blake2FPricer, ConstPricer, Linear,
};
use secp256r1::Secp256R1;

/// Determines when a built-in contract becomes active.
pub enum ActivateAt {
    /// Activates when the DAG block number reaches the given value.
    ByBlockNumber(u64),
    /// Activates when the pivot-chain epoch height reaches the given value.
    ByEpochHeight(u64),
}

impl ActivateAt {
    /// Shorthand for precompiles active from genesis (block 0).
    pub const GENESIS: Self = Self::ByBlockNumber(0);
}

/// Pricing scheme, execution definition, and activation block for a built-in
/// contract.
///
/// Call `cost` to compute cost for the given input, `execute` to execute the
/// contract on the given input, and `is_active` to determine whether the
/// contract is active.
///
/// Unless `is_active` is true,
pub struct Builtin {
    price_plan: Box<dyn PricePlan>,
    native: Box<dyn Precompile>,
    activate_at: ActivateAt,
}

impl Builtin {
    /// Simple forwarder for cost.
    pub fn cost(&self, input: &[u8], spec: &Spec) -> U256 {
        self.price_plan.pricer(&spec).cost(input)
    }

    #[cfg(test)]
    pub fn cost_on_genesis(&self, input: &[u8]) -> U256 {
        let spec = Spec::genesis_spec();
        self.cost(input, &spec)
    }

    /// Simple forwarder for execute.
    pub fn execute(
        &self, input: &[u8], output: &mut BytesRef,
    ) -> Result<(), Error> {
        self.native.execute(input, output)
    }

    /// Whether the builtin is active at the given execution context.
    /// `block_number` is the DAG block number; `epoch_height` is the pivot
    /// chain height. Parameter order must match `Env`: (number, epoch_height).
    pub fn is_active(&self, block_number: u64, epoch_height: u64) -> bool {
        match self.activate_at {
            ActivateAt::ByBlockNumber(n) => block_number >= n,
            ActivateAt::ByEpochHeight(h) => epoch_height >= h,
        }
    }

    pub fn new(
        price_plan: Box<dyn PricePlan>, native: Box<dyn Precompile>,
        activate_at: ActivateAt,
    ) -> Builtin {
        Builtin {
            price_plan,
            native,
            activate_at,
        }
    }
}

/// Built-in instruction factory.
pub fn builtin_factory(name: &str) -> Box<dyn Precompile> {
    match name {
        "identity" => Box::new(Identity) as Box<dyn Precompile>,
        "ecrecover" => {
            Box::new(EcRecover(Space::Native)) as Box<dyn Precompile>
        }
        "ecrecover_evm" => {
            Box::new(EcRecover(Space::Ethereum)) as Box<dyn Precompile>
        }
        "sha256" => Box::new(Sha256) as Box<dyn Precompile>,
        "ripemd160" => Box::new(Ripemd160) as Box<dyn Precompile>,
        "modexp" => Box::new(ModexpImpl) as Box<dyn Precompile>,
        "alt_bn128_add" => Box::new(Bn128AddImpl) as Box<dyn Precompile>,
        "alt_bn128_mul" => Box::new(Bn128MulImpl) as Box<dyn Precompile>,
        "alt_bn128_pairing" => {
            Box::new(Bn128PairingImpl) as Box<dyn Precompile>
        }
        "blake2_f" => Box::new(Blake2FImpl) as Box<dyn Precompile>,
        "kzg_point_eval" => Box::new(KzgPointEval) as Box<dyn Precompile>,
        "bls12_g1add"
        | "bls12_g1msm"
        | "bls12_g2add"
        | "bls12_g2msm"
        | "bls12_pairing_check"
        | "bls12_map_fp_to_g1"
        | "bls12_map_fp2_to_g2" => bls12_builtin_factory(name),
        "secp256r1" => Box::new(Secp256R1) as Box<dyn Precompile>,
        _ => panic!("invalid builtin name: {}", name),
    }
}

// Builtins:
//
// - The identity function
// - ec recovery
// - sha256
// - ripemd160
// - modexp (EIP198)

#[derive(Debug)]
#[allow(dead_code)]
struct Identity;

#[derive(Debug)]
#[allow(dead_code)]
struct EcRecover(Space);

#[derive(Debug)]
#[allow(dead_code)]
struct Sha256;

#[derive(Debug)]
#[allow(dead_code)]
struct Ripemd160;

#[derive(Debug)]
#[allow(dead_code)]
struct Bn128AddImpl;

#[derive(Debug)]
#[allow(dead_code)]
struct Bn128MulImpl;

#[derive(Debug)]
#[allow(dead_code)]
struct Bn128PairingImpl;

#[derive(Debug)]
#[allow(dead_code)]
struct Blake2FImpl;

#[derive(Debug)]
#[allow(dead_code)]
struct KzgPointEval;

impl Precompile for Identity {
    fn execute(
        &self, input: &[u8], output: &mut BytesRef,
    ) -> Result<(), Error> {
        output.write(0, input);
        Ok(())
    }
}

impl Precompile for EcRecover {
    fn execute(&self, i: &[u8], output: &mut BytesRef) -> Result<(), Error> {
        let len = min(i.len(), 128);

        let mut input = [0; 128];
        input[..len].copy_from_slice(&i[..len]);

        let hash = H256::from_slice(&input[0..32]);
        let v = H256::from_slice(&input[32..64]);
        let r = H256::from_slice(&input[64..96]);
        let s = H256::from_slice(&input[96..128]);

        if &v.0[..31] != &[0; 31] {
            return Ok(());
        }

        let bit = match v[31] {
            0 | 1
                if self.0 == Space::Native || !cfg!(feature = "align_evm") =>
            {
                v[31]
            }
            27 | 28 => v[31] - 27,
            _ => {
                return Ok(());
            }
        };

        let s = Signature::from_rsv(&r, &s, bit);
        if s.is_valid() {
            if let Ok(p) = ec_recover(&s, &hash) {
                // We use public_to_address() here
                let addr = public_to_address(&p, self.0 == Space::Native);
                output.write(0, &[0; 12]);
                output.write(12, &addr[0..Address::len_bytes()]);
            }
        }

        Ok(())
    }
}

impl Precompile for Sha256 {
    fn execute(
        &self, input: &[u8], output: &mut BytesRef,
    ) -> Result<(), Error> {
        let d = digest::sha256(input);
        output.write(0, &*d);
        Ok(())
    }
}

impl Precompile for Ripemd160 {
    fn execute(
        &self, input: &[u8], output: &mut BytesRef,
    ) -> Result<(), Error> {
        let hash = digest::ripemd160(input);
        output.write(0, &[0; 12][..]);
        output.write(12, &hash);
        Ok(())
    }
}

fn read_fr(
    reader: &mut io::Chain<&[u8], io::Repeat>,
) -> Result<crate::bn::Fr, Error> {
    let mut buf = [0u8; 32];

    reader
        .read_exact(&mut buf[..])
        .expect("reading from zero-extended memory cannot fail; qed");
    crate::bn::Fr::from_slice(&buf[0..32])
        .map_err(|_| Error::from("Invalid field element"))
}

fn read_point(
    reader: &mut io::Chain<&[u8], io::Repeat>,
) -> Result<crate::bn::G1, Error> {
    use crate::bn::{AffineG1, Fq, Group, G1};

    let mut buf = [0u8; 32];

    reader
        .read_exact(&mut buf[..])
        .expect("reading from zero-extended memory cannot fail; qed");
    let px = Fq::from_slice(&buf[0..32])
        .map_err(|_| Error::from("Invalid point x coordinate"))?;

    reader
        .read_exact(&mut buf[..])
        .expect("reading from zero-extended memory cannot fail; qed");
    let py = Fq::from_slice(&buf[0..32])
        .map_err(|_| Error::from("Invalid point y coordinate"))?;
    Ok(if px == Fq::zero() && py == Fq::zero() {
        G1::zero()
    } else {
        AffineG1::new(px, py)
            .map_err(|_| Error::from("Invalid curve point"))?
            .into()
    })
}

impl Precompile for Bn128AddImpl {
    // Can fail if any of the 2 points does not belong the bn128 curve
    fn execute(
        &self, input: &[u8], output: &mut BytesRef,
    ) -> Result<(), Error> {
        use crate::bn::AffineG1;

        let mut padded_input = input.chain(io::repeat(0));
        let p1 = read_point(&mut padded_input)?;
        let p2 = read_point(&mut padded_input)?;

        let mut write_buf = [0u8; 64];
        if let Some(sum) = AffineG1::from_jacobian(p1 + p2) {
            // point not at infinity
            sum.x()
                .to_big_endian(&mut write_buf[0..32])
                .expect("Cannot fail since 0..32 is 32-byte length");
            sum.y()
                .to_big_endian(&mut write_buf[32..64])
                .expect("Cannot fail since 32..64 is 32-byte length");
        }
        output.write(0, &write_buf);

        Ok(())
    }
}

impl Precompile for Bn128MulImpl {
    // Can fail if first paramter (bn128 curve point) does not actually belong
    // to the curve
    fn execute(
        &self, input: &[u8], output: &mut BytesRef,
    ) -> Result<(), Error> {
        use crate::bn::AffineG1;

        let mut padded_input = input.chain(io::repeat(0));
        let p = read_point(&mut padded_input)?;
        let fr = read_fr(&mut padded_input)?;

        let mut write_buf = [0u8; 64];
        if let Some(sum) = AffineG1::from_jacobian(p * fr) {
            // point not at infinity
            sum.x()
                .to_big_endian(&mut write_buf[0..32])
                .expect("Cannot fail since 0..32 is 32-byte length");
            sum.y()
                .to_big_endian(&mut write_buf[32..64])
                .expect("Cannot fail since 32..64 is 32-byte length");
        }
        output.write(0, &write_buf);
        Ok(())
    }
}

impl Precompile for Bn128PairingImpl {
    /// Can fail if:
    ///     - input length is not a multiple of 192
    ///     - any of odd points does not belong to bn128 curve
    ///     - any of even points does not belong to the twisted bn128 curve
    /// over the field F_p^2 = F_p[i] / (i^2 + 1)
    fn execute(
        &self, input: &[u8], output: &mut BytesRef,
    ) -> Result<(), Error> {
        if input.len() % 192 != 0 {
            return Err(
                "Invalid input length, must be multiple of 192 (3 * (32*2))"
                    .into(),
            );
        }

        if let Err(err) = self.execute_with_error(input, output) {
            trace!("Pairining error: {:?}", err);
            return Err(err);
        }
        Ok(())
    }
}

impl Bn128PairingImpl {
    fn execute_with_error(
        &self, input: &[u8], output: &mut BytesRef,
    ) -> Result<(), Error> {
        use crate::bn::{
            pairing, AffineG1, AffineG2, Fq, Fq2, Group, Gt, G1, G2,
        };

        let elements = input.len() / 192; // (a, b_a, b_b - each 64-byte affine coordinates)
        let ret_val = if input.len() == 0 {
            U256::one()
        } else {
            let mut vals = Vec::new();
            for idx in 0..elements {
                let a_x = Fq::from_slice(&input[idx * 192..idx * 192 + 32])
                    .map_err(|_| {
                        Error::from("Invalid a argument x coordinate")
                    })?;

                let a_y =
                    Fq::from_slice(&input[idx * 192 + 32..idx * 192 + 64])
                        .map_err(|_| {
                            Error::from("Invalid a argument y coordinate")
                        })?;

                let b_a_y =
                    Fq::from_slice(&input[idx * 192 + 64..idx * 192 + 96])
                        .map_err(|_| {
                            Error::from(
                        "Invalid b argument imaginary coeff x coordinate",
                    )
                        })?;

                let b_a_x =
                    Fq::from_slice(&input[idx * 192 + 96..idx * 192 + 128])
                        .map_err(|_| {
                            Error::from(
                        "Invalid b argument imaginary coeff y coordinate",
                    )
                        })?;

                let b_b_y =
                    Fq::from_slice(&input[idx * 192 + 128..idx * 192 + 160])
                        .map_err(|_| {
                            Error::from(
                                "Invalid b argument real coeff x coordinate",
                            )
                        })?;

                let b_b_x =
                    Fq::from_slice(&input[idx * 192 + 160..idx * 192 + 192])
                        .map_err(|_| {
                            Error::from(
                                "Invalid b argument real coeff y coordinate",
                            )
                        })?;

                let b_a = Fq2::new(b_a_x, b_a_y);
                let b_b = Fq2::new(b_b_x, b_b_y);
                let b = if b_a.is_zero() && b_b.is_zero() {
                    G2::zero()
                } else {
                    G2::from(AffineG2::new(b_a, b_b).map_err(|_| {
                        Error::from("Invalid b argument - not on curve")
                    })?)
                };
                let a = if a_x.is_zero() && a_y.is_zero() {
                    G1::zero()
                } else {
                    G1::from(AffineG1::new(a_x, a_y).map_err(|_| {
                        Error::from("Invalid a argument - not on curve")
                    })?)
                };
                vals.push((a, b));
            }

            let mul = vals
                .into_iter()
                .fold(Gt::one(), |s, (a, b)| s * pairing(a, b));

            if mul == Gt::one() {
                U256::one()
            } else {
                U256::zero()
            }
        };

        let buf = ret_val.to_big_endian();
        output.write(0, &buf);

        Ok(())
    }
}

impl Precompile for Blake2FImpl {
    /// Format of `input`:
    /// [4 bytes for rounds][64 bytes for h][128 bytes for m][8 bytes for t_0][8
    /// bytes for t_1][1 byte for f]
    fn execute(
        &self, input: &[u8], output: &mut BytesRef,
    ) -> Result<(), Error> {
        const BLAKE2_F_ARG_LEN: usize = 213;
        const PROOF: &str = "Checked the length of the input above; qed";

        if input.len() != BLAKE2_F_ARG_LEN {
            trace!(target: "builtin", "input length for Blake2 F precompile should be exactly 213 bytes, was {}", input.len());
            return Err("input length for Blake2 F precompile should be exactly 213 bytes".into());
        }

        let mut cursor = Cursor::new(input);
        let rounds = cursor.read_u32::<BigEndian>().expect(PROOF);

        // state vector, h
        let mut h = [0u64; 8];
        for state_word in &mut h {
            *state_word = cursor.read_u64::<LittleEndian>().expect(PROOF);
        }

        // message block vector, m
        let mut m = [0u64; 16];
        for msg_word in &mut m {
            *msg_word = cursor.read_u64::<LittleEndian>().expect(PROOF);
        }

        // 2w-bit offset counter, t
        let t = [
            cursor.read_u64::<LittleEndian>().expect(PROOF),
            cursor.read_u64::<LittleEndian>().expect(PROOF),
        ];

        // final block indicator flag, "f"
        let f = match input.last() {
            Some(1) => true,
            Some(0) => false,
            _ => {
                trace!(target: "builtin", "incorrect final block indicator flag, was: {:?}", input.last());
                return Err("incorrect final block indicator flag".into());
            }
        };

        compress(&mut h, m, t, f, rounds as usize);

        let mut output_buf = [0u8; 8 * size_of::<u64>()];
        for (i, state_word) in h.iter().enumerate() {
            output_buf[i * 8..(i + 1) * 8]
                .copy_from_slice(&state_word.to_le_bytes());
        }
        output.write(0, &output_buf[..]);
        Ok(())
    }
}

impl Precompile for KzgPointEval {
    fn execute(
        &self, input: &[u8], output: &mut BytesRef,
    ) -> Result<(), Error> {
        kzg_point_evaluations::run(input)?;
        output.write(0, &kzg_point_evaluations::RETURN_VALUE[..]);
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::{
        builtin_factory, modexp::modexp as me, price_plan::StaticPlan,
        ActivateAt, Blake2FPricer, Builtin, Linear, ModexpPricePlan,
        ModexpPricer,
    };
    use cfx_bytes::BytesRef;
    use cfx_types::U256;
    use cfx_vm_types::{CIP645Spec, Spec};
    use num::{BigUint, One, Zero};
    use rustc_hex::FromHex;

    const ALWAYS: ActivateAt = ActivateAt::GENESIS;

    fn modexp_input(base: &[u8], exponent: &[u8], modulus: &[u8]) -> Vec<u8> {
        let mut input =
            modexp_input_header(base.len(), exponent.len(), modulus.len());
        input.extend_from_slice(base);
        input.extend_from_slice(exponent);
        input.extend_from_slice(modulus);
        input
    }

    fn modexp_input_header(
        base_len: usize, exponent_len: usize, modulus_len: usize,
    ) -> Vec<u8> {
        let mut input = vec![0u8; 96];
        input[24..32].copy_from_slice(&(base_len as u64).to_be_bytes());
        input[56..64].copy_from_slice(&(exponent_len as u64).to_be_bytes());
        input[88..96].copy_from_slice(&(modulus_len as u64).to_be_bytes());
        input
    }

    fn osaka_modexp_builtin() -> Builtin {
        Builtin {
            price_plan: Box::new(StaticPlan(ModexpPricer::new_osaka(500))),
            native: builtin_factory("modexp"),
            activate_at: ALWAYS,
        }
    }

    #[test]
    fn modexp_func() {
        // n^0 % m == 1
        let mut base = BigUint::parse_bytes(b"12345", 10).unwrap();
        let mut exp = BigUint::zero();
        let mut modulus = BigUint::parse_bytes(b"789", 10).unwrap();
        assert_eq!(me(base, exp.to_bytes_be(), modulus), BigUint::one());

        // 0^n % m == 0
        base = BigUint::zero();
        exp = BigUint::parse_bytes(b"12345", 10).unwrap();
        modulus = BigUint::parse_bytes(b"789", 10).unwrap();
        assert_eq!(me(base, exp.to_bytes_be(), modulus), BigUint::zero());

        // n^m % 1 == 0
        base = BigUint::parse_bytes(b"12345", 10).unwrap();
        exp = BigUint::parse_bytes(b"789", 10).unwrap();
        modulus = BigUint::one();
        assert_eq!(me(base, exp.to_bytes_be(), modulus), BigUint::zero());

        // if n % d == 0, then n^m % d == 0
        base = BigUint::parse_bytes(b"12345", 10).unwrap();
        exp = BigUint::parse_bytes(b"789", 10).unwrap();
        modulus = BigUint::parse_bytes(b"15", 10).unwrap();
        assert_eq!(me(base, exp.to_bytes_be(), modulus), BigUint::zero());

        // others
        base = BigUint::parse_bytes(b"12345", 10).unwrap();
        exp = BigUint::parse_bytes(b"789", 10).unwrap();
        modulus = BigUint::parse_bytes(b"97", 10).unwrap();
        assert_eq!(
            me(base, exp.to_bytes_be(), modulus),
            BigUint::parse_bytes(b"55", 10).unwrap()
        );
    }

    #[test]
    fn identity() {
        let f = builtin_factory("identity");

        let i = [0u8, 1, 2, 3];

        let mut o2 = [255u8; 2];
        f.execute(&i[..], &mut BytesRef::Fixed(&mut o2[..]))
            .expect("Builtin should not fail");
        assert_eq!(i[0..2], o2);

        let mut o4 = [255u8; 4];
        f.execute(&i[..], &mut BytesRef::Fixed(&mut o4[..]))
            .expect("Builtin should not fail");
        assert_eq!(i, o4);

        let mut o8 = [255u8; 8];
        f.execute(&i[..], &mut BytesRef::Fixed(&mut o8[..]))
            .expect("Builtin should not fail");
        assert_eq!(i, o8[..4]);
        assert_eq!([255u8; 4], o8[4..]);
    }

    #[test]
    fn sha256() {
        let f = builtin_factory("sha256");

        let i = [0u8; 0];

        let mut o = [255u8; 32];
        f.execute(&i[..], &mut BytesRef::Fixed(&mut o[..]))
            .expect("Builtin should not fail");
        assert_eq!(&o[..], &("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".from_hex::<Vec<u8>>().unwrap())[..]);

        let mut o8 = [255u8; 8];
        f.execute(&i[..], &mut BytesRef::Fixed(&mut o8[..]))
            .expect("Builtin should not fail");
        assert_eq!(
            &o8[..],
            &("e3b0c44298fc1c14".from_hex::<Vec<u8>>().unwrap())[..]
        );

        let mut o34 = [255u8; 34];
        f.execute(&i[..], &mut BytesRef::Fixed(&mut o34[..]))
            .expect("Builtin should not fail");
        assert_eq!(&o34[..], &("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855ffff".from_hex::<Vec<u8>>().unwrap())[..]);

        let mut ov = vec![];
        f.execute(&i[..], &mut BytesRef::Flexible(&mut ov))
            .expect("Builtin should not fail");
        assert_eq!(&ov[..], &("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".from_hex::<Vec<u8>>().unwrap())[..]);
    }

    #[test]
    fn ripemd160() {
        let f = builtin_factory("ripemd160");

        let i = [0u8; 0];

        let mut o = [255u8; 32];
        f.execute(&i[..], &mut BytesRef::Fixed(&mut o[..]))
            .expect("Builtin should not fail");
        assert_eq!(&o[..], &("0000000000000000000000009c1185a5c5e9fc54612808977ee8f548b2258d31".from_hex::<Vec<u8>>().unwrap())[..]);

        let mut o8 = [255u8; 8];
        f.execute(&i[..], &mut BytesRef::Fixed(&mut o8[..]))
            .expect("Builtin should not fail");
        assert_eq!(
            &o8[..],
            &("0000000000000000".from_hex::<Vec<u8>>().unwrap())[..]
        );

        let mut o34 = [255u8; 34];
        f.execute(&i[..], &mut BytesRef::Fixed(&mut o34[..]))
            .expect("Builtin should not fail");
        assert_eq!(&o34[..], &("0000000000000000000000009c1185a5c5e9fc54612808977ee8f548b2258d31ffff".from_hex::<Vec<u8>>().unwrap())[..]);
    }

    #[test]
    fn ecrecover() {
        let f = builtin_factory("ecrecover");

        let i: Vec<u8> = FromHex::from_hex("47173285a8d7341e5e972fc677286384f802f8ef42a5ec5f03bbfa254cb01fad000000000000000000000000000000000000000000000000000000000000001b650acf9d3f5f0a2c799776a1254355d5f4061762a237396a99a0e0e3fc2bcd6729514a0dacb2e623ac4abd157cb18163ff942280db4d5caad66ddf941ba12e03").unwrap();

        let mut o = [255u8; 32];
        f.execute(&i[..], &mut BytesRef::Fixed(&mut o[..]))
            .expect("Builtin should not fail");
        assert_eq!(&o[..], &("000000000000000000000000108b5542d177ac6686946920409741463a15dddb".from_hex::<Vec<u8>>().unwrap())[..]);

        let i2: Vec<u8> = FromHex::from_hex("47173285a8d7341e5e972fc677286384f802f8ef42a5ec5f03bbfa254cb01fad0000000000000000000000000000000000000000000000000000000000000000650acf9d3f5f0a2c799776a1254355d5f4061762a237396a99a0e0e3fc2bcd6729514a0dacb2e623ac4abd157cb18163ff942280db4d5caad66ddf941ba12e03").unwrap();

        let mut o2 = [255u8; 32];
        f.execute(&i2[..], &mut BytesRef::Fixed(&mut o2[..]))
            .expect("Builtin should not fail");
        assert_eq!(&o2[..], &("000000000000000000000000108b5542d177ac6686946920409741463a15dddb".from_hex::<Vec<u8>>().unwrap())[..]);

        let mut o8 = [255u8; 8];
        f.execute(&i[..], &mut BytesRef::Fixed(&mut o8[..]))
            .expect("Builtin should not fail");
        assert_eq!(
            &o8[..],
            &("0000000000000000".from_hex::<Vec<u8>>().unwrap())[..]
        );

        let mut o34 = [255u8; 34];
        f.execute(&i[..], &mut BytesRef::Fixed(&mut o34[..]))
            .expect("Builtin should not fail");
        assert_eq!(&o34[..], &("000000000000000000000000108b5542d177ac6686946920409741463a15dddbffff".from_hex::<Vec<u8>>().unwrap())[..]);

        let i_bad: Vec<u8> = FromHex::from_hex("47173285a8d7341e5e972fc677286384f802f8ef42a5ec5f03bbfa254cb01fad000000000000000000000000000000000000000000000000000000000000001a650acf9d3f5f0a2c799776a1254355d5f4061762a237396a99a0e0e3fc2bcd6729514a0dacb2e623ac4abd157cb18163ff942280db4d5caad66ddf941ba12e03").unwrap();
        let mut o = [255u8; 32];
        f.execute(&i_bad[..], &mut BytesRef::Fixed(&mut o[..]))
            .expect("Builtin should not fail");
        assert_eq!(&o[..], &("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff".from_hex::<Vec<u8>>().unwrap())[..]);

        let i_bad: Vec<u8> = FromHex::from_hex("47173285a8d7341e5e972fc677286384f802f8ef42a5ec5f03bbfa254cb01fad000000000000000000000000000000000000000000000000000000000000001b000000000000000000000000000000000000000000000000000000000000001b0000000000000000000000000000000000000000000000000000000000000000").unwrap();
        let mut o = [255u8; 32];
        f.execute(&i_bad[..], &mut BytesRef::Fixed(&mut o[..]))
            .expect("Builtin should not fail");
        assert_eq!(&o[..], &("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff".from_hex::<Vec<u8>>().unwrap())[..]);

        let i_bad: Vec<u8> = FromHex::from_hex("47173285a8d7341e5e972fc677286384f802f8ef42a5ec5f03bbfa254cb01fad000000000000000000000000000000000000000000000000000000000000001b0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001b").unwrap();
        let mut o = [255u8; 32];
        f.execute(&i_bad[..], &mut BytesRef::Fixed(&mut o[..]))
            .expect("Builtin should not fail");
        assert_eq!(&o[..], &("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff".from_hex::<Vec<u8>>().unwrap())[..]);

        let i_bad: Vec<u8> = FromHex::from_hex("47173285a8d7341e5e972fc677286384f802f8ef42a5ec5f03bbfa254cb01fad000000000000000000000000000000000000000000000000000000000000001bffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff000000000000000000000000000000000000000000000000000000000000001b").unwrap();
        let mut o = [255u8; 32];
        f.execute(&i_bad[..], &mut BytesRef::Fixed(&mut o[..]))
            .expect("Builtin should not fail");
        assert_eq!(&o[..], &("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff".from_hex::<Vec<u8>>().unwrap())[..]);

        let i_bad: Vec<u8> = FromHex::from_hex("47173285a8d7341e5e972fc677286384f802f8ef42a5ec5f03bbfa254cb01fad000000000000000000000000000000000000000000000000000000000000001b000000000000000000000000000000000000000000000000000000000000001bffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff").unwrap();
        let mut o = [255u8; 32];
        f.execute(&i_bad[..], &mut BytesRef::Fixed(&mut o[..]))
            .expect("Builtin should not fail");
        assert_eq!(&o[..], &("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff".from_hex::<Vec<u8>>().unwrap())[..]);

        // TODO: Should this (corrupted version of the above) fail rather than
        // returning some address?
        /*	let i_bad = FromHex::from_hex("48173285a8d7341e5e972fc677286384f802f8ef42a5ec5f03bbfa254cb01fad000000000000000000000000000000000000000000000000000000000000001b650acf9d3f5f0a2c799776a1254355d5f4061762a237396a99a0e0e3fc2bcd6729514a0dacb2e623ac4abd157cb18163ff942280db4d5caad66ddf941ba12e03").unwrap();
        let mut o = [255u8; 32];
        f.execute(&i_bad[..], &mut BytesRef::Fixed(&mut o[..]));
        assert_eq!(&o[..], &("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff".from_hex::<Vec<u8>>().unwrap())[..]);*/
    }

    #[test]
    fn modexp() {
        let f = Builtin {
            price_plan: Box::new(StaticPlan(ModexpPricer::new_byzantium(20))),
            native: builtin_factory("modexp"),
            activate_at: ALWAYS,
        };

        // test for potential gas cost multiplication overflow
        {
            let input: Vec<u8> = FromHex::from_hex("0000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000003b27bafd00000000000000000000000000000000000000000000000000000000503c8ac3").unwrap();
            let expected_cost = U256::max_value();
            assert_eq!(f.cost_on_genesis(&input[..]), expected_cost.into());
        }

        // test for potential exp len overflow
        {
            let input: Vec<u8> = FromHex::from_hex(
                "\
				00000000000000000000000000000000000000000000000000000000000000ff\
				2a1e530000000000000000000000000000000000000000000000000000000000\
				0000000000000000000000000000000000000000000000000000000000000000",
            )
            .unwrap();

            let mut output = vec![0u8; 32];
            let expected: Vec<u8> = FromHex::from_hex("0000000000000000000000000000000000000000000000000000000000000000").unwrap();
            let expected_cost = U256::max_value();

            f.execute(&input[..], &mut BytesRef::Fixed(&mut output[..]))
                .expect("Builtin should fail");
            assert_eq!(output, expected);
            assert_eq!(f.cost_on_genesis(&input[..]), expected_cost.into());
        }

        // fermat's little theorem example.
        {
            let input: Vec<u8> = FromHex::from_hex(
                "\
				0000000000000000000000000000000000000000000000000000000000000001\
				0000000000000000000000000000000000000000000000000000000000000020\
				0000000000000000000000000000000000000000000000000000000000000020\
				03\
				fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2e\
				fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f",
            )
            .unwrap();

            let mut output = vec![0u8; 32];
            let expected: Vec<u8> = FromHex::from_hex("0000000000000000000000000000000000000000000000000000000000000001").unwrap();
            let expected_cost = 13056;

            f.execute(&input[..], &mut BytesRef::Fixed(&mut output[..]))
                .expect("Builtin should not fail");
            assert_eq!(output, expected);
            assert_eq!(f.cost_on_genesis(&input[..]), expected_cost.into());
        }

        // zero base.
        {
            let input: Vec<u8> = FromHex::from_hex(
                "\
				0000000000000000000000000000000000000000000000000000000000000000\
				0000000000000000000000000000000000000000000000000000000000000020\
				0000000000000000000000000000000000000000000000000000000000000020\
				fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2e\
				fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f",
            )
            .unwrap();

            let mut output = vec![0u8; 32];
            let expected: Vec<u8> = FromHex::from_hex("0000000000000000000000000000000000000000000000000000000000000000").unwrap();
            let expected_cost = 13056;

            f.execute(&input[..], &mut BytesRef::Fixed(&mut output[..]))
                .expect("Builtin should not fail");
            assert_eq!(output, expected);
            assert_eq!(f.cost_on_genesis(&input[..]), expected_cost.into());
        }

        // zero-padding
        {
            let input: Vec<u8> = FromHex::from_hex(
                "\
				0000000000000000000000000000000000000000000000000000000000000001\
				0000000000000000000000000000000000000000000000000000000000000002\
				0000000000000000000000000000000000000000000000000000000000000020\
				03\
				ffff\
				80",
            )
            .unwrap();

            let mut output = vec![0u8; 32];
            let expected: Vec<u8> = FromHex::from_hex("3b01b01ac41f2d6e917c6d6a221ce793802469026d9ab7578fa2e79e4da6aaab").unwrap();
            let expected_cost = 768;

            f.execute(&input[..], &mut BytesRef::Fixed(&mut output[..]))
                .expect("Builtin should not fail");
            assert_eq!(output, expected);
            assert_eq!(f.cost_on_genesis(&input[..]), expected_cost.into());
        }

        // zero-length modulus.
        {
            let input: Vec<u8> = FromHex::from_hex(
                "\
				0000000000000000000000000000000000000000000000000000000000000001\
				0000000000000000000000000000000000000000000000000000000000000002\
				0000000000000000000000000000000000000000000000000000000000000000\
				03\
				ffff",
            )
            .unwrap();

            let mut output = vec![];
            let expected_cost = 0;

            f.execute(&input[..], &mut BytesRef::Flexible(&mut output))
                .expect("Builtin should not fail");
            assert_eq!(output.len(), 0); // shouldn't have written any output.
            assert_eq!(f.cost_on_genesis(&input[..]), expected_cost.into());
        }
    }

    // CIP-174: EIP-7823 + EIP-7883
    #[test]
    fn modexp_osaka() {
        let f = osaka_modexp_builtin();

        // fermat's little theorem example: 32-byte exponent with the top bit
        // set gives iteration_count = 255; multiplication_complexity = 16.
        {
            let input: Vec<u8> = FromHex::from_hex(
                "\
				0000000000000000000000000000000000000000000000000000000000000001\
				0000000000000000000000000000000000000000000000000000000000000020\
				0000000000000000000000000000000000000000000000000000000000000020\
				03\
				fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2e\
				fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f",
            )
            .unwrap();
            // max(500, 16 * 255) = 4080
            assert_eq!(f.cost_on_genesis(&input[..]), U256::from(4080));
        }

        // small work is charged the 500 minimum: two-byte exponent 0xffff
        // gives iteration_count = 15, 16 * 15 = 240 < 500.
        {
            let input: Vec<u8> = FromHex::from_hex(
                "\
				0000000000000000000000000000000000000000000000000000000000000001\
				0000000000000000000000000000000000000000000000000000000000000002\
				0000000000000000000000000000000000000000000000000000000000000020\
				03\
				ffff\
				80",
            )
            .unwrap();
            assert_eq!(f.cost_on_genesis(&input[..]), U256::from(500));
        }

        // empty base and modulus no longer short-circuit: a 64-byte exponent
        // still pays iteration costs (16 * (64 - 32) = 512 iterations,
        // multiplication_complexity = 16).
        {
            let input: Vec<u8> = FromHex::from_hex(
                "\
				0000000000000000000000000000000000000000000000000000000000000000\
				0000000000000000000000000000000000000000000000000000000000000040\
				0000000000000000000000000000000000000000000000000000000000000000",
            )
            .unwrap();
            assert_eq!(f.cost_on_genesis(&input[..]), U256::from(8192));
        }

        // EIP-7823: lengths up to 1024 bytes are priced normally; 1024-byte
        // base and modulus give words = 128, 2 * 128^2 = 32768.
        {
            let input: Vec<u8> = FromHex::from_hex(
                "\
				0000000000000000000000000000000000000000000000000000000000000400\
				0000000000000000000000000000000000000000000000000000000000000000\
				0000000000000000000000000000000000000000000000000000000000000400",
            )
            .unwrap();
            assert_eq!(f.cost_on_genesis(&input[..]), U256::from(32768));
        }

        // EIP-7823: any length above 1024 bytes fails, consuming all gas.
        for oversized in [
            "\
			0000000000000000000000000000000000000000000000000000000000000401\
			0000000000000000000000000000000000000000000000000000000000000001\
			0000000000000000000000000000000000000000000000000000000000000001",
            "\
			0000000000000000000000000000000000000000000000000000000000000001\
			0000000000000000000000000000000000000000000000000000000000000401\
			0000000000000000000000000000000000000000000000000000000000000001",
            "\
			0000000000000000000000000000000000000000000000000000000000000001\
			0000000000000000000000000000000000000000000000000000000000000001\
			0000000000000000000000000000000000000000000000000000000000000401",
        ] {
            let input: Vec<u8> = FromHex::from_hex(oversized).unwrap();
            assert_eq!(f.cost_on_genesis(&input[..]), U256::max_value());
        }
    }

    #[test]
    fn modexp_osaka_eip7883_gas_branches() {
        let f = osaka_modexp_builtin();

        let mut exponent_40_head_bit_set = vec![0u8; 40];
        exponent_40_head_bit_set[0] = 0x80;

        let mut exponent_40_tail_bit_set = vec![0u8; 40];
        exponent_40_tail_bit_set[39] = 1;

        let cases = [
            // Empty input: complexity and iteration count are both clamped.
            (modexp_input(&[], &[], &[]), 500u64),
            // exponent_length <= 32 and exponent == 0.
            (modexp_input(&[1; 32], &[0; 32], &[2; 32]), 500),
            // exponent_length <= 32 and exponent != 0: bit index 255.
            (modexp_input(&[1; 32], &[0xff; 32], &[2; 32]), 4080),
            // exponent_length > 32 and the first 32 bytes are zero.
            (modexp_input(&[1; 16], &[0; 40], &[2; 16]), 2048),
            // Bytes after the first 32 exponent bytes do not affect the bit
            // index portion of the iteration count.
            (
                modexp_input(&[1; 16], &exponent_40_tail_bit_set, &[2; 16]),
                2048,
            ),
            // exponent_length > 32 and the exponent head is non-zero:
            // (16 * 8 + 255) * 16 = 6128.
            (
                modexp_input(&[1; 16], &exponent_40_head_bit_set, &[2; 16]),
                6128,
            ),
            // max_length = 33: words = ceil(33 / 8) = 5 and complexity = 50.
            (modexp_input(&[1; 33], &[0xff; 32], &[2; 33]), 12750),
            // Exact word boundary: max_length = 40 also gives words = 5.
            (modexp_input(&[1; 40], &[0xff; 32], &[2; 40]), 12750),
            // One byte beyond the word boundary: words = 6, complexity = 72.
            (modexp_input(&[1; 41], &[0xff; 32], &[2; 41]), 18360),
            // Maximum accepted zero exponent length:
            // 16 * (1024 - 32) iterations at complexity 16.
            (modexp_input(&[1; 32], &[0; 1024], &[]), 253952),
        ];

        for (input, expected_cost) in cases {
            assert_eq!(
                f.cost_on_genesis(&input),
                U256::from(expected_cost),
                "unexpected Osaka cost for lengths ({}, {}, {})",
                U256::from_big_endian(&input[0..32]),
                U256::from_big_endian(&input[32..64]),
                U256::from_big_endian(&input[64..96]),
            );
        }
    }

    #[test]
    fn modexp_osaka_eip7823_length_boundaries() {
        let osaka = osaka_modexp_builtin();

        // Each length is accepted at exactly 1024 bytes.
        for input in [
            modexp_input_header(1024, 0, 0),
            modexp_input_header(0, 1024, 0),
            modexp_input_header(0, 0, 1024),
            modexp_input_header(1024, 1024, 1024),
        ] {
            assert_ne!(osaka.cost_on_genesis(&input), U256::max_value());
        }

        // Any individual length, or a combination of lengths, above 1024
        // bytes is rejected through the maximal-cost OOG path.
        for input in [
            modexp_input_header(1025, 0, 0),
            modexp_input_header(0, 1025, 0),
            modexp_input_header(0, 0, 1025),
            modexp_input_header(1025, 0, 1025),
            modexp_input_header(1025, 1025, 1025),
        ] {
            assert_eq!(osaka.cost_on_genesis(&input), U256::max_value());
        }

        // Length words are full U256 values, not truncated to their low 64
        // bits. Exercise a high byte in each of the three fields.
        for high_byte_offset in [0, 32, 64] {
            let mut input = vec![0u8; 96];
            input[high_byte_offset] = 1;
            assert_eq!(osaka.cost_on_genesis(&input), U256::max_value());
        }

        // A truncated first length word is right-padded with zeroes and becomes
        // a very large U256 length, so it must also take the OOG path.
        assert_eq!(
            osaka.cost_on_genesis(&[0x9e, 0x5f, 0xaa, 0xfc]),
            U256::max_value(),
        );

        // The EIP-7823 cap is fork-specific. The same 1025-byte declaration
        // remains normally priced under the pre-Osaka Berlin rules.
        let berlin = Builtin {
            price_plan: Box::new(StaticPlan(ModexpPricer::new_berlin(200))),
            native: builtin_factory("modexp"),
            activate_at: ALWAYS,
        };
        let oversized_base = modexp_input_header(1025, 0, 1);
        assert_ne!(berlin.cost_on_genesis(&oversized_base), U256::max_value());
    }

    #[test]
    fn modexp_price_plan_selection() {
        let f = Builtin {
            price_plan: Box::new(ModexpPricePlan::new(
                ModexpPricer::new_osaka(500),
                ModexpPricer::new_berlin(200),
                ModexpPricer::new_byzantium(20),
            )),
            native: builtin_factory("modexp"),
            activate_at: ALWAYS,
        };
        let input: Vec<u8> = FromHex::from_hex(
            "\
			0000000000000000000000000000000000000000000000000000000000000001\
			0000000000000000000000000000000000000000000000000000000000000020\
			0000000000000000000000000000000000000000000000000000000000000020\
			03\
			fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2e\
			fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f",
        )
        .unwrap();

        let mut spec = Spec::genesis_spec();
        assert_eq!(f.cost(&input[..], &spec), U256::from(13056)); // Byzantium

        spec.cip645 = CIP645Spec::new(true);
        assert_eq!(f.cost(&input[..], &spec), U256::from(1360)); // Berlin

        spec.cip174 = true;
        assert_eq!(f.cost(&input[..], &spec), U256::from(4080)); // Osaka
    }

    #[test]
    fn bn128_add() {
        let f = Builtin {
            price_plan: Box::new(StaticPlan(Linear { base: 0, word: 0 })),
            native: builtin_factory("alt_bn128_add"),
            activate_at: ALWAYS,
        };

        // zero-points additions
        {
            let input: Vec<u8> = FromHex::from_hex(
                "\
				0000000000000000000000000000000000000000000000000000000000000000\
				0000000000000000000000000000000000000000000000000000000000000000\
				0000000000000000000000000000000000000000000000000000000000000000\
				0000000000000000000000000000000000000000000000000000000000000000",
            )
            .unwrap();

            let mut output = vec![0u8; 64];
            let expected: Vec<u8> = FromHex::from_hex(
                "\
				0000000000000000000000000000000000000000000000000000000000000000\
				0000000000000000000000000000000000000000000000000000000000000000",
            )
            .unwrap();

            f.execute(&input[..], &mut BytesRef::Fixed(&mut output[..]))
                .expect("Builtin should not fail");
            assert_eq!(output, expected);
        }

        // no input, should not fail
        {
            let mut empty = [0u8; 0];
            let input = BytesRef::Fixed(&mut empty);

            let mut output = vec![0u8; 64];
            let expected: Vec<u8> = FromHex::from_hex(
                "\
				0000000000000000000000000000000000000000000000000000000000000000\
				0000000000000000000000000000000000000000000000000000000000000000",
            )
            .unwrap();

            f.execute(&input[..], &mut BytesRef::Fixed(&mut output[..]))
                .expect("Builtin should not fail");
            assert_eq!(output, expected);
        }

        // should fail - point not on curve
        {
            let input: Vec<u8> = FromHex::from_hex(
                "\
				1111111111111111111111111111111111111111111111111111111111111111\
				1111111111111111111111111111111111111111111111111111111111111111\
				1111111111111111111111111111111111111111111111111111111111111111\
				1111111111111111111111111111111111111111111111111111111111111111",
            )
            .unwrap();

            let mut output = vec![0u8; 64];

            let res =
                f.execute(&input[..], &mut BytesRef::Fixed(&mut output[..]));
            assert!(res.is_err(), "There should be built-in error here");
        }
    }

    #[test]
    fn bn128_mul() {
        let f = Builtin {
            price_plan: Box::new(StaticPlan(Linear { base: 0, word: 0 })),
            native: builtin_factory("alt_bn128_mul"),
            activate_at: ALWAYS,
        };

        // zero-point multiplication
        {
            let input: Vec<u8> = FromHex::from_hex(
                "\
				0000000000000000000000000000000000000000000000000000000000000000\
				0000000000000000000000000000000000000000000000000000000000000000\
				0200000000000000000000000000000000000000000000000000000000000000",
            )
            .unwrap();

            let mut output = vec![0u8; 64];
            let expected: Vec<u8> = FromHex::from_hex(
                "\
				0000000000000000000000000000000000000000000000000000000000000000\
				0000000000000000000000000000000000000000000000000000000000000000",
            )
            .unwrap();

            f.execute(&input[..], &mut BytesRef::Fixed(&mut output[..]))
                .expect("Builtin should not fail");
            assert_eq!(output, expected);
        }

        // should fail - point not on curve
        {
            let input: Vec<u8> = FromHex::from_hex(
                "\
				1111111111111111111111111111111111111111111111111111111111111111\
				1111111111111111111111111111111111111111111111111111111111111111\
				0f00000000000000000000000000000000000000000000000000000000000000",
            )
            .unwrap();

            let mut output = vec![0u8; 64];

            let res =
                f.execute(&input[..], &mut BytesRef::Fixed(&mut output[..]));
            assert!(res.is_err(), "There should be built-in error here");
        }
    }

    fn builtin_pairing() -> Builtin {
        Builtin {
            price_plan: Box::new(StaticPlan(Linear { base: 0, word: 0 })),
            native: builtin_factory("alt_bn128_pairing"),
            activate_at: ALWAYS,
        }
    }

    fn empty_test(f: Builtin, expected: Vec<u8>) {
        let mut empty = [0u8; 0];
        let input = BytesRef::Fixed(&mut empty);

        let mut output = vec![0u8; expected.len()];

        f.execute(&input[..], &mut BytesRef::Fixed(&mut output[..]))
            .expect("Builtin should not fail");
        assert_eq!(output, expected);
    }

    fn error_test(f: Builtin, input: &[u8], msg_contains: Option<&str>) {
        let mut output = vec![0u8; 64];
        let res = f.execute(input, &mut BytesRef::Fixed(&mut output[..]));
        if let Some(msg) = msg_contains {
            if let Err(e) = res {
                if !e.0.contains(msg) {
                    panic!("There should be error containing '{}' here, but got: '{}'", msg, e.0);
                }
            }
        } else {
            assert!(res.is_err(), "There should be built-in error here");
        }
    }

    fn bytes(s: &'static str) -> Vec<u8> {
        FromHex::from_hex(s).expect("static str should contain valid hex bytes")
    }

    #[test]
    fn bn128_pairing_empty() {
        // should not fail, because empty input is a valid input of 0 elements
        empty_test(
            builtin_pairing(),
            bytes("0000000000000000000000000000000000000000000000000000000000000001"),
        );
    }

    #[test]
    fn bn128_pairing_notcurve() {
        // should fail - point not on curve
        error_test(
            builtin_pairing(),
            &bytes(
                "\
				1111111111111111111111111111111111111111111111111111111111111111\
				1111111111111111111111111111111111111111111111111111111111111111\
				1111111111111111111111111111111111111111111111111111111111111111\
				1111111111111111111111111111111111111111111111111111111111111111\
				1111111111111111111111111111111111111111111111111111111111111111\
				1111111111111111111111111111111111111111111111111111111111111111",
            ),
            Some("not on curve"),
        );
    }

    #[test]
    fn bn128_pairing_fragmented() {
        // should fail - input length is invalid
        error_test(
            builtin_pairing(),
            &bytes(
                "\
				1111111111111111111111111111111111111111111111111111111111111111\
				1111111111111111111111111111111111111111111111111111111111111111\
				111111111111111111111111111111",
            ),
            Some("Invalid input length"),
        );
    }

    #[test]
    #[should_panic]
    fn from_unknown_linear() { let _ = builtin_factory("foo"); }

    #[test]
    fn is_active() {
        let price_plan = Box::new(StaticPlan(Linear { base: 10, word: 20 }));
        let b = Builtin {
            price_plan,
            native: builtin_factory("identity"),
            activate_at: ActivateAt::ByBlockNumber(100_000),
        };

        // epoch_height=0: irrelevant for ByBlockNumber variant
        assert!(!b.is_active(99_999, 0));
        assert!(b.is_active(100_000, 0));
        assert!(b.is_active(100_001, 0));

        let price_plan = Box::new(StaticPlan(Linear { base: 10, word: 20 }));
        let b_height = Builtin {
            price_plan,
            native: builtin_factory("identity"),
            activate_at: ActivateAt::ByEpochHeight(100_000),
        };

        // block_number is irrelevant for ByEpochHeight variant
        assert!(!b_height.is_active(u64::MAX, 99_999));
        assert!(b_height.is_active(0, 100_000));
        assert!(b_height.is_active(0, 100_001));
    }

    #[test]
    fn from_named_linear() {
        let price_plan = Box::new(StaticPlan(Linear { base: 10, word: 20 }));
        let b = Builtin {
            price_plan,
            native: builtin_factory("identity"),
            activate_at: ActivateAt::ByBlockNumber(1),
        };

        assert_eq!(b.cost_on_genesis(&[0; 0]), U256::from(10));
        assert_eq!(b.cost_on_genesis(&[0; 1]), U256::from(30));
        assert_eq!(b.cost_on_genesis(&[0; 32]), U256::from(30));
        assert_eq!(b.cost_on_genesis(&[0; 33]), U256::from(50));

        let i = [0u8, 1, 2, 3];
        let mut o = [255u8; 4];
        b.execute(&i[..], &mut BytesRef::Fixed(&mut o[..]))
            .expect("Builtin should not fail");
        assert_eq!(i, o);
    }

    fn blake2f_builtin() -> Builtin {
        Builtin {
            price_plan: Box::new(StaticPlan(Blake2FPricer::new(123))),
            native: builtin_factory("blake2_f"),
            activate_at: ALWAYS,
        }
    }

    #[test]
    fn blake2f_cost() {
        let f = blake2f_builtin();
        // 5 rounds
        let input : Vec<u8> = FromHex::from_hex("0000000548c9bdf267e6096a3ba7ca8485ae67bb2bf894fe72f36e3cf1361d5f3af54fa5d182e6ad7f520e511f6c3e2b8c68059b6bbd41fbabd9831f79217e1319cde05b61626300000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000300000000000000000000000000000001").unwrap();
        let mut output = [0u8; 64];
        f.execute(&input[..], &mut BytesRef::Fixed(&mut output[..]))
            .unwrap();

        assert_eq!(f.cost_on_genesis(&input[..]), U256::from(123 * 5));
    }

    #[test]
    fn blake2f_cost_on_invalid_length() {
        let f = blake2f_builtin();
        // invalid input (too short)
        let input: Vec<u8> = FromHex::from_hex("00").unwrap();

        assert_eq!(f.cost_on_genesis(&input[..]), U256::from(0));
    }

    #[test]
    fn blake2_f_is_err_on_invalid_length() {
        let blake2 = blake2f_builtin();
        // Test vector 1 and expected output from https://github.com/ethereum/EIPs/blob/master/EIPS/eip-152.md#test-vector-1
        let input : Vec<u8> = FromHex::from_hex("00000c48c9bdf267e6096a3ba7ca8485ae67bb2bf894fe72f36e3cf1361d5f3af54fa5d182e6ad7f520e511f6c3e2b8c68059b6bbd41fbabd9831f79217e1319cde05b61626300000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000300000000000000000000000000000001").unwrap();
        let mut out = [0u8; 64];

        let result =
            blake2.execute(&input[..], &mut BytesRef::Fixed(&mut out[..]));
        assert!(result.is_err());
        assert_eq!(
            result.unwrap_err().0,
            "input length for Blake2 F precompile should be exactly 213 bytes"
        );
    }

    #[test]
    fn blake2_f_is_err_on_invalid_length_2() {
        let blake2 = blake2f_builtin();
        // Test vector 2 and expected output from https://github.com/ethereum/EIPs/blob/master/EIPS/eip-152.md#test-vector-2
        let input : Vec<u8> = FromHex::from_hex("000000000c48c9bdf267e6096a3ba7ca8485ae67bb2bf894fe72f36e3cf1361d5f3af54fa5d182e6ad7f520e511f6c3e2b8c68059b6bbd41fbabd9831f79217e1319cde05b61626300000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000300000000000000000000000000000001").unwrap();
        let mut out = [0u8; 64];

        let result =
            blake2.execute(&input[..], &mut BytesRef::Fixed(&mut out[..]));
        assert!(result.is_err());
        assert_eq!(
            result.unwrap_err().0,
            "input length for Blake2 F precompile should be exactly 213 bytes"
        );
    }

    #[test]
    fn blake2_f_is_err_on_bad_finalization_flag() {
        let blake2 = blake2f_builtin();
        // Test vector 3 and expected output from https://github.com/ethereum/EIPs/blob/master/EIPS/eip-152.md#test-vector-3
        let input : Vec<u8> = FromHex::from_hex("0000000c48c9bdf267e6096a3ba7ca8485ae67bb2bf894fe72f36e3cf1361d5f3af54fa5d182e6ad7f520e511f6c3e2b8c68059b6bbd41fbabd9831f79217e1319cde05b61626300000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000300000000000000000000000000000002").unwrap();
        let mut out = [0u8; 64];

        let result =
            blake2.execute(&input[..], &mut BytesRef::Fixed(&mut out[..]));
        assert!(result.is_err());
        assert_eq!(
            result.unwrap_err().0,
            "incorrect final block indicator flag"
        );
    }

    #[test]
    fn blake2_f_zero_rounds_is_ok_test_vector_4() {
        let blake2 = blake2f_builtin();
        // Test vector 4 and expected output from https://github.com/ethereum/EIPs/blob/master/EIPS/eip-152.md#test-vector-4
        let input : Vec<u8> = FromHex::from_hex("0000000048c9bdf267e6096a3ba7ca8485ae67bb2bf894fe72f36e3cf1361d5f3af54fa5d182e6ad7f520e511f6c3e2b8c68059b6bbd41fbabd9831f79217e1319cde05b61626300000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000300000000000000000000000000000001").unwrap();
        let expected : Vec<u8> = FromHex::from_hex("08c9bcf367e6096a3ba7ca8485ae67bb2bf894fe72f36e3cf1361d5f3af54fa5d282e6ad7f520e511f6c3e2b8c68059b9442be0454267ce079217e1319cde05b").unwrap();
        let mut output = [0u8; 64];
        blake2
            .execute(&input[..], &mut BytesRef::Fixed(&mut output[..]))
            .unwrap();
        assert_eq!(&output[..], &expected[..]);
    }

    #[test]
    fn blake2_f_test_vector_5() {
        let blake2 = blake2f_builtin();
        // Test vector 5 and expected output from https://github.com/ethereum/EIPs/blob/master/EIPS/eip-152.md#test-vector-5
        let input : Vec<u8> = FromHex::from_hex("0000000c48c9bdf267e6096a3ba7ca8485ae67bb2bf894fe72f36e3cf1361d5f3af54fa5d182e6ad7f520e511f6c3e2b8c68059b6bbd41fbabd9831f79217e1319cde05b61626300000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000300000000000000000000000000000001").unwrap();
        let expected : Vec<u8> = FromHex::from_hex("ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923").unwrap();
        let mut out = [0u8; 64];
        blake2
            .execute(&input[..], &mut BytesRef::Fixed(&mut out[..]))
            .unwrap();
        assert_eq!(&out[..], &expected[..]);
    }

    #[test]
    fn blake2_f_test_vector_6() {
        let blake2 = blake2f_builtin();
        // Test vector 6 and expected output from https://github.com/ethereum/EIPs/blob/master/EIPS/eip-152.md#test-vector-6
        let input : Vec<u8> = FromHex::from_hex("0000000c48c9bdf267e6096a3ba7ca8485ae67bb2bf894fe72f36e3cf1361d5f3af54fa5d182e6ad7f520e511f6c3e2b8c68059b6bbd41fbabd9831f79217e1319cde05b61626300000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000300000000000000000000000000000000").unwrap();
        let expected : Vec<u8> = FromHex::from_hex("75ab69d3190a562c51aef8d88f1c2775876944407270c42c9844252c26d2875298743e7f6d5ea2f2d3e8d226039cd31b4e426ac4f2d3d666a610c2116fde4735").unwrap();
        let mut out = [0u8; 64];
        blake2
            .execute(&input[..], &mut BytesRef::Fixed(&mut out[..]))
            .unwrap();
        assert_eq!(&out[..], &expected[..]);
    }

    #[test]
    fn blake2_f_test_vector_7() {
        let blake2 = blake2f_builtin();
        // Test vector 7 and expected output from https://github.com/ethereum/EIPs/blob/master/EIPS/eip-152.md#test-vector-7
        let input : Vec<u8> = FromHex::from_hex("0000000148c9bdf267e6096a3ba7ca8485ae67bb2bf894fe72f36e3cf1361d5f3af54fa5d182e6ad7f520e511f6c3e2b8c68059b6bbd41fbabd9831f79217e1319cde05b61626300000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000300000000000000000000000000000001").unwrap();
        let expected : Vec<u8> = FromHex::from_hex("b63a380cb2897d521994a85234ee2c181b5f844d2c624c002677e9703449d2fba551b3a8333bcdf5f2f7e08993d53923de3d64fcc68c034e717b9293fed7a421").unwrap();
        let mut out = [0u8; 64];
        blake2
            .execute(&input[..], &mut BytesRef::Fixed(&mut out[..]))
            .unwrap();
        assert_eq!(&out[..], &expected[..]);
    }

    #[ignore]
    #[test]
    fn blake2_f_test_vector_8() {
        let blake2 = blake2f_builtin();
        // Test vector 8 and expected output from https://github.com/ethereum/EIPs/blob/master/EIPS/eip-152.md#test-vector-8
        // Note this test is slow, 4294967295/0xffffffff rounds take a while.
        let input : Vec<u8> = FromHex::from_hex("ffffffff48c9bdf267e6096a3ba7ca8485ae67bb2bf894fe72f36e3cf1361d5f3af54fa5d182e6ad7f520e511f6c3e2b8c68059b6bbd41fbabd9831f79217e1319cde05b61626300000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000300000000000000000000000000000001").unwrap();
        let expected:Vec<u8> =  FromHex::from_hex("fc59093aafa9ab43daae0e914c57635c5402d8e3d2130eb9b3cc181de7f0ecf9b22bf99a7815ce16419e200e01846e6b5df8cc7703041bbceb571de6631d2615").unwrap();
        let mut out = [0u8; 64];
        blake2
            .execute(&input[..], &mut BytesRef::Fixed(&mut out[..]))
            .unwrap();
        assert_eq!(&out[..], &expected[..]);
    }
}
