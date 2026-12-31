// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use alloy_primitives::{Address as RevmAddress, B256, U256 as RevmU256};
use cfx_types::{Address, H256, U256};

#[inline]
pub fn addr_to_revm(addr: Address) -> RevmAddress { RevmAddress::from(addr.0) }

#[inline]
pub fn addr_from_revm(addr: RevmAddress) -> Address { Address::from(addr.0 .0) }

#[inline]
pub fn h256_to_b256(h: H256) -> B256 { B256::from(h.0) }

#[inline]
pub fn b256_to_h256(b: B256) -> H256 { H256::from(b.0) }

#[inline]
pub fn u256_to_revm(v: U256) -> RevmU256 { RevmU256::from_limbs(v.0) }

#[inline]
pub fn u256_from_revm(v: RevmU256) -> U256 { U256(*v.as_limbs()) }

#[inline]
pub fn revm_u256_to_h256_be(v: RevmU256) -> H256 {
    H256::from(v.to_be_bytes::<32>())
}

/// Saturating `U256 -> u64` gas conversion.
///
/// Only use this for values that are already bounded by a `u64` gas limit
/// (e.g. the `gas_left` reported by a sub-call/sub-create whose gas was
/// forwarded from a REVM `u64` gas counter). Use [`split_gas_limit`] for the
/// frame's initial gas, which may legitimately exceed `u64::MAX`.
#[inline]
pub fn u256_to_gas_u64(v: U256) -> u64 {
    if v > U256::from(u64::MAX) {
        u64::MAX
    } else {
        v.as_u64()
    }
}

/// Splits a `U256` frame gas limit into the `u64` part REVM's interpreter can
/// meter and the excess above `u64::MAX` that must be carried alongside the
/// frame (and returned with the frame's `gas_left`) so no gas is silently
/// discarded.
#[inline]
pub fn split_gas_limit(v: U256) -> (u64, U256) {
    let max = U256::from(u64::MAX);
    if v > max {
        (u64::MAX, v - max)
    } else {
        (v.as_u64(), U256::zero())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_roundtrip() {
        let raw = [0xab; 20];
        let cfx = Address::from(raw);
        let revm = addr_to_revm(cfx);
        assert_eq!(revm.as_slice(), &raw);
        assert_eq!(addr_from_revm(revm), cfx);
    }

    #[test]
    fn h256_roundtrip() {
        let mut raw = [0u8; 32];
        for (i, b) in raw.iter_mut().enumerate() {
            *b = i as u8;
        }
        let cfx = H256::from(raw);
        let revm = h256_to_b256(cfx);
        assert_eq!(revm.as_slice(), &raw);
        assert_eq!(b256_to_h256(revm), cfx);
    }

    #[test]
    fn u256_limb_order_matches_be_bytes() {
        let mut be = [0u8; 32];
        for (i, b) in be.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(7).wrapping_add(3);
        }
        let cfx = U256::from_big_endian(&be);
        let revm = u256_to_revm(cfx);
        assert_eq!(revm.to_be_bytes::<32>(), be);
        assert_eq!(u256_from_revm(revm), cfx);
        assert_eq!(revm_u256_to_h256_be(revm), H256::from(be));
    }

    #[test]
    fn split_gas_limit_preserves_excess() {
        assert_eq!(split_gas_limit(U256::from(42u64)), (42, U256::zero()));
        assert_eq!(
            split_gas_limit(U256::from(u64::MAX)),
            (u64::MAX, U256::zero())
        );
        assert_eq!(
            split_gas_limit(U256::from(u64::MAX) + 1),
            (u64::MAX, U256::one())
        );
        let (metered, excess) = split_gas_limit(U256::MAX);
        assert_eq!(metered, u64::MAX);
        assert_eq!(U256::from(metered) + excess, U256::MAX);
    }

    #[test]
    fn gas_u64_saturates() {
        assert_eq!(u256_to_gas_u64(U256::from(42u64)), 42);
        assert_eq!(u256_to_gas_u64(U256::from(u64::MAX)), u64::MAX);
        assert_eq!(u256_to_gas_u64(U256::from(u64::MAX) + 1), u64::MAX);
    }
}
