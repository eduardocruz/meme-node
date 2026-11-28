//! Rate, base and final TDH arithmetic, the extra-set bonus and the boost (S8). Rates use
//! IEEE-754 binary64 exactly as the reference does; HALFUP is applied to the exact binary64 value.
use super::registry::Registry;
use num_bigint::BigUint;
use ruint::aliases::U256;
use std::collections::BTreeMap;

const TWO53: u128 = 1 << 53;

/// floor(x + 1/2) for a finite non-negative binary64 x (exact: `x - floor(x)` is exact).
pub fn halfup(x: f64) -> u128 {
    let f = x.floor();
    let r = f as u128;
    if x - f >= 0.5 { r + 1 } else { r }
}

/// Correctly rounded (nearest even) binary64 value of n/d, like Python's int/int true division.
pub fn div_f64(n: u128, d: u128) -> f64 {
    if n < TWO53 && d < TWO53 {
        return n as f64 / d as f64;
    }
    if n == 0 {
        return 0.0;
    }
    let (bn, bd) = (BigUint::from(n), BigUint::from(d));
    let k = (64 + bd.bits() as i64 - bn.bits() as i64).max(0) as u64;
    let num = bn << k;
    let q = &num / &bd;
    let rem = num - &q * &bd;
    let mut qi: u128 = q.try_into().expect("quotient has at most 66 bits");
    if rem != BigUint::from(0u8) {
        qi |= 1; // sticky bit, far below the rounding position
    }
    (qi as f64) * 2f64.powi(-(k as i32))
}

/// RATE(n,d) = HALFUP(B64(B64(n/d)*100)), in cents (S8.1). With `min_cents` (Gradients) the quotient is
/// replaced by B64(min_cents/100) when it is below it.
pub fn rate(n: u128, d: u128, min_cents: Option<u32>) -> u128 {
    let mut q = div_f64(n, d);
    if let Some(mc) = min_cents {
        let m = mc as f64 / 100.0;
        if q < m {
            q = m;
        }
    }
    halfup(q * 100.0)
}

/// S8.2
pub fn base_tdh(r: u128, raw: u128) -> u128 {
    r.saturating_mul(raw).saturating_add(50) / 100
}

/// S8.4: B64(base * B64(beta/100)).
pub fn final_tdh(base: u128, beta_c: u128) -> u128 {
    halfup(base as f64 * (beta_c as f64 / 100.0))
}

/// Geometric extra-set bonus in micro-units (S8.3): 0 for sets <= 1, else
/// HALFUP(first * (1 - q^(sets-1)) / (1 - q)) with q = ratio/10^4, computed exactly.
pub fn add_sets(sets: u128, reg: &Registry) -> u128 {
    if sets <= 1 {
        return 0;
    }
    // q^n is below 2^-4096 long before n reaches 4096; the limit is never within that distance of a
    // HALFUP boundary (its denominator is at most 10^4), so capping n changes no result.
    let n = (sets - 1).min(4096) as u32;
    let (t, r) = (BigUint::from(10000u32), BigUint::from(reg.additional_set_ratio));
    let tn = t.pow(n);
    let num = BigUint::from(reg.additional_set_first) * (&tn - r.pow(n)) * 10000u32;
    let den = tn * BigUint::from(10000 - reg.additional_set_ratio);
    let v = (num * 2u32 + &den) / (den * 2u32);
    v.try_into().expect("bonus fits in u128")
}

/// S8.3. `bal`: meme id -> held balance (>0 only). `memes_elig`: sorted eligible meme ids.
/// `boostable`: (start, end) of the boostable seasons ascending.
pub fn beta_cents(
    bal: &BTreeMap<U256, u128>,
    grad_count: u64,
    memes_elig: &[U256],
    boostable: &[(U256, U256)],
    reg: &Registry,
) -> u128 {
    let held = |i: &U256| bal.get(i).copied().unwrap_or(0) > 0;
    let mut sets = 0u128;
    if !memes_elig.is_empty() && memes_elig.iter().all(held) {
        sets = memes_elig.iter().map(|i| bal[i]).min().unwrap();
    }
    let mut meme_u: u128;
    if sets >= 1 {
        meme_u = reg.season_bonus as u128 * boostable.len() as u128 + add_sets(sets, reg);
    } else {
        meme_u = 0;
        for (k, (s, e)) in boostable.iter().enumerate() {
            let k = k + 1;
            let mut complete = true;
            let mut i = *s;
            loop {
                if !(memes_elig.binary_search(&i).is_ok() && held(&i)) {
                    complete = false;
                    break;
                }
                if i == *e {
                    break;
                }
                i += U256::from(1u8);
            }
            if k == 1 && !complete {
                if reg.genesis_ids.iter().all(held) {
                    meme_u += reg.genesis_bonus as u128;
                }
                if reg.nakamoto_ids.iter().all(held) {
                    meme_u += reg.nakamoto_bonus as u128;
                }
            } else if complete {
                meme_u += reg.season_bonus as u128;
            }
        }
    }
    let grad_u = reg.gradient_bonus as u128 * (grad_count.min(reg.gradient_max_count as u64) as u128);
    (1_000_000 + meme_u + grad_u + 5000) / 10000
}
