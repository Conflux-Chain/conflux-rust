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

#[inline]
pub fn u256_to_gas_u64(v: U256) -> u64 {
    if v > U256::from(u64::MAX) {
        u64::MAX
    } else {
        v.as_u64()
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
    fn gas_u64_saturates() {
        assert_eq!(u256_to_gas_u64(U256::from(42u64)), 42);
        assert_eq!(u256_to_gas_u64(U256::from(u64::MAX)), u64::MAX);
        assert_eq!(u256_to_gas_u64(U256::from(u64::MAX) + 1), u64::MAX);
    }
}
