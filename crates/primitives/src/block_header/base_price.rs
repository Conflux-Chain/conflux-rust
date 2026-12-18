use super::BASE_PRICE_CHANGE_DENOMINATOR as DENOM;
use cfx_types::{Space, SpaceMap, U256, U512};
use log::warn;

/// Returns None if the next base price cannot be encoded in a block header.
pub fn compute_next_price(
    gas_target: U256, gas_actual: U256, last_base_price: U256,
    min_base_price: U256,
) -> Option<U256> {
    // The target is half the gas limit, rounded down.
    let gas_limit = gas_target * 2;
    if gas_actual > gas_limit + 1 {
        warn!("gas target is larger than expected");
    }
    let gas_actual = gas_actual.min(gas_limit);

    let next_base_price = if gas_target == gas_actual {
        last_base_price
    } else {
        let gas_delta = gas_actual.abs_diff(gas_target);
        // gas_delta <= gas_target, so only the product needs extra width.
        let price_delta = U256::try_from(
            gas_delta.full_mul(last_base_price)
                / U512::from(gas_target)
                / DENOM,
        )
        .ok()?
        .max(U256::one());

        if gas_actual > gas_target {
            last_base_price.checked_add(price_delta)?
        } else {
            last_base_price.saturating_sub(price_delta)
        }
    };

    Some(next_base_price.max(min_base_price))
}

pub fn compute_next_prices(
    gas_target: SpaceMap<U256>, gas_actual: SpaceMap<U256>,
    last_base_price: SpaceMap<U256>, min_base_price: SpaceMap<U256>,
) -> Option<SpaceMap<U256>> {
    let price = |space| {
        compute_next_price(
            gas_target[space],
            gas_actual[space],
            last_base_price[space],
            min_base_price[space],
        )
    };
    Some(SpaceMap::new(
        price(Space::Native)?,
        price(Space::Ethereum)?,
    ))
}

pub fn estimate_max_possible_gas(
    gas_target: U256, current_base_price: U256, last_base_price: U256,
) -> U256 {
    let (_, upper_boundary) = estimate_gas_used_boundary(
        gas_target,
        current_base_price,
        last_base_price,
    );
    match upper_boundary {
        None => gas_target * 2,
        Some(U256([0, 0, 0, 0])) => U256::zero(),
        Some(x) => x - 1,
    }
}

// Returns the outside boundary gas usage values that define the range
//
// The first item represents the maximum value that the next_price <
// current_base_price.
//
// The second item represents the minimum value that the
// next_price > current_base_price.
pub fn estimate_gas_used_boundary(
    gas_target: U256, current_base_price: U256, last_base_price: U256,
) -> (Option<U256>, Option<U256>) {
    if gas_target.is_zero() {
        return (None, Some(1.into()));
    }

    if last_base_price.is_zero() {
        return if current_base_price == U256::zero() {
            (None, Some(gas_target + 1))
        } else if current_base_price == U256::one() {
            (Some(gas_target), Some(gas_target * 2 + 1))
        } else {
            (Some(gas_target * 2), None)
        };
    }

    let max_price_delta = U256::max(U256::one(), last_base_price / DENOM);
    let price_delta = current_base_price.abs_diff(last_base_price);
    let increasing = current_base_price > last_base_price;

    if price_delta > max_price_delta {
        if increasing {
            (Some(gas_target * 2), None)
        } else {
            (None, Some(U256::zero()))
        }
    } else if price_delta.is_zero() {
        (Some(gas_target - 1), Some(gas_target + 1))
    } else {
        // Largest gas delta below the given price change. Clamp before
        // narrowing, then add one for the exclusive upper bound.
        let boundary = |delta: U256| {
            let gas = (delta.full_mul(gas_target) * DENOM - 1)
                / U512::from(last_base_price);
            U256::try_from(gas.min(U512::from(gas_target)))
                .expect("gas delta is bounded by the gas target")
        };
        let lower_bound = if price_delta == U256::one() {
            U256::zero()
        } else {
            boundary(price_delta)
        };
        let upper_bound = boundary(price_delta + 1) + 1;

        if increasing {
            (
                Some(gas_target + lower_bound),
                Some(gas_target + upper_bound),
            )
        } else {
            (
                // Underflow could happen
                gas_target.checked_sub(upper_bound),
                Some(gas_target - lower_bound),
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use itertools::Itertools;

    #[test]
    fn wide_price_adjustments_round_down() {
        let price = (U256::one() << 254) + 15;
        let next = |gas: u64| {
            compute_next_price(12.into(), gas.into(), price, U256::zero())
        };
        assert_eq!(next(6), Some(price - price / 16));
        assert_eq!(next(18), Some(price + price / 16));
    }

    #[test]
    fn packing_limit_matches_max_price_in_both_spaces() {
        // At 150% of target, the price increases by exactly U256::MAX / 17.
        let price = U256::MAX - U256::MAX / 17;
        let parent = SpaceMap::new(price, price);
        let targets = SpaceMap::new(12.into(), 8.into());
        let gas =
            targets.map_all(|t| estimate_max_possible_gas(t, U256::MAX, price));
        let next = |gas| {
            compute_next_prices(targets, gas, parent, SpaceMap::default())
        };

        assert_eq!(gas, SpaceMap::new(18.into(), 12.into()));
        assert_eq!(next(gas), Some(SpaceMap::new(U256::MAX, U256::MAX)));
        for space in [Space::Native, Space::Ethereum] {
            let mut over = gas;
            over[space] += U256::one();
            assert_eq!(next(over), None);
        }
    }

    fn test_boundary(gas_target: usize, last_base_price: usize) {
        let max_price_delta = usize::max(1, last_base_price / DENOM);

        let start = last_base_price.saturating_sub(max_price_delta);
        let end = last_base_price.saturating_add(max_price_delta);

        let mut next_start = 0usize;

        for price in start..=end {
            let (lo, up) = estimate_gas_used_boundary(
                gas_target.into(),
                price.into(),
                last_base_price.into(),
            );
            let s = lo.map_or(0, |x| x.as_usize() + 1);
            let e = up.unwrap().as_usize();
            assert_eq!(s, next_start);
            next_start = e;
            for gas_used in s..e {
                let next_price = compute_next_price(
                    gas_target.into(),
                    gas_used.into(),
                    last_base_price.into(),
                    U256::zero(),
                )
                .unwrap()
                .as_usize();
                assert_eq!(next_price, price);
            }
        }
        assert_eq!(next_start, gas_target * 2 + 1);

        if start > 0 {
            let res = estimate_gas_used_boundary(
                gas_target.into(),
                (start - 1).into(),
                last_base_price.into(),
            );
            assert_eq!(res, (None, Some(U256::zero())))
        }

        let res = estimate_gas_used_boundary(
            gas_target.into(),
            (end + 1).into(),
            last_base_price.into(),
        );
        assert_eq!(res, (Some((gas_target * 2).into()), None));
    }

    #[test]
    fn test_gas_used_estimation() {
        let tasks = [1, 2, 3, 4, 5, 8, 10, 991, 1000, 1019, 9949, 10000, 10067]
            .into_iter()
            .cartesian_product([
                0, 1, 2, 3, 4, 5, 8, 10, 991, 1000, 1019, 9949, 10000, 10067,
            ]);

        for (gas_target, last_base_price) in tasks.into_iter() {
            test_boundary(gas_target, last_base_price);
        }
    }
}
