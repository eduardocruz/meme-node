//! Block-end fee payout (`awards::block_end`, spec STATE-TRANSITION V18, FEE-MARKET 18): a pure-integer model of the per-slot `0a06` fee shares.
//!
//! The base fee of every tx goes to `fees::pool_add` (FEE_POOL balance, `0a07.unassigned`). At the end of every block the pool is assigned to the
//! block's own slot (`amount = P - T - O`) and the shares of earlier slots are paid to the voters whose votes the block credits,
//! `floor(amount * w / totalWeight)` per vote into the voter's kind-4 bucket. Records (big endian): `0a06 || u64 slot` ->
//! `0a060001 || u128 amount || u128 totalWeight || u128 paid || u64 nextSlot`; `0a07` -> `0a070001 || u64 oldest || u64 newest || u128 unassigned`.
//! The model mirrors `spec/tools/fee_payout.py` and is checked by the 15 vectors of `spec/conformance/vectors/fee_payout.json`.
use std::collections::{BTreeMap, BTreeSet};

pub const EPOCH: u64 = 8;

/// Failure codes of the binary (V18.3): 0xd not includable (not modelled here), 0xe repeated (slot, key), 2 weight/paid over the share, 0x12 newest share
/// not below the block slot, 0x13 pool below `T` or `P - T < O`.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct FeeError(pub u32);

/// `(amount, totalWeight, paid)` of one share.
pub type Share = (u128, u128, u128);

/// First slot still kept at block slot `s`: shares with `slot < (epoch(s) - 1) * 8` are dropped.
pub fn expiry_floor(s: u64) -> u64 {
    (s / EPOCH).saturating_sub(1) * EPOCH
}

/// `floor(a * b / d)` with a 256-bit intermediate; `None` if the quotient does not fit u128 or `d` is 0.
pub fn mul_div(a: u128, b: u128, d: u128) -> Option<u128> {
    if d == 0 {
        return None;
    }
    if let Some(p) = a.checked_mul(b) {
        return Some(p / d);
    }
    // 256-bit product (hi, lo) on 64-bit limbs, then shift-subtract division
    let (a0, a1, b0, b1) = (a as u64 as u128, a >> 64, b as u64 as u128, b >> 64);
    let (p00, p01, p10, p11) = (a0 * b0, a0 * b1, a1 * b0, a1 * b1);
    let mid = (p00 >> 64) + (p01 as u64 as u128) + (p10 as u64 as u128);
    let lo = (p00 as u64 as u128) | (mid << 64);
    let hi = p11 + (p01 >> 64) + (p10 >> 64) + (mid >> 64);
    let (mut q, mut r) = (0u128, 0u128);
    for bit in (0..256).rev() {
        let inb = if bit >= 128 { (hi >> (bit - 128)) & 1 } else { (lo >> bit) & 1 };
        let carry = r >> 127;
        r = (r << 1) | inb;
        let ge = carry == 1 || r >= d;
        if ge {
            r = r.wrapping_sub(d);
        }
        if bit < 128 {
            q |= (ge as u128) << bit;
        } else if ge {
            return None;
        }
    }
    Some(q)
}

/// Result of one block end: the new share set, the pool, the payouts in item order `(slot, key, payout)` (zero payouts included) and `unassigned` (always 0).
pub struct BlockEnd<K> {
    pub shares: BTreeMap<u64, Share>,
    pub pool: u128,
    pub payouts: Vec<(u64, K, u128)>,
    pub unassigned: u128,
}

/// `awards::block_end`: `shares` the live shares, `pool` the FEE_POOL balance including the block's own `pool_add`s, `items` the block's vote credits
/// `(slot, key, weight)` in order, `s` the block slot, `total_s` the sum of the roster weights of slot `s`'s committee.
pub fn block_end<K: Ord + Clone>(shares: &BTreeMap<u64, Share>, pool: u128, items: &[(u64, K, u128)], s: u64, total_s: u128) -> Result<BlockEnd<K>, FeeError> {
    let mut sh = shares.clone();
    let mut seen: BTreeSet<(u64, K)> = BTreeSet::new();
    let (mut t, mut pay) = (0u128, vec![]);
    for (slot, key, w) in items {
        if !seen.insert((*slot, key.clone())) {
            return Err(FeeError(0xe));
        }
        let Some(sv) = sh.get_mut(slot) else { continue };
        let (a, tot, paid) = *sv;
        if *w > tot {
            return Err(FeeError(2));
        }
        let p = mul_div(a, *w, tot).ok_or(FeeError(2))?;
        if paid + p > a {
            return Err(FeeError(2));
        }
        sv.2 = paid + p;
        t += p;
        pay.push((*slot, key.clone(), p));
    }
    let lo = expiry_floor(s);
    sh.retain(|k, _| *k >= lo);
    let o: u128 = sh.values().map(|(a, _, p)| a - p).sum();
    if pool < t || pool - t < o {
        return Err(FeeError(0x13));
    }
    if sh.keys().next_back().is_some_and(|m| *m >= s) {
        return Err(FeeError(0x12));
    }
    sh.insert(s, (pool - t - o, total_s, 0));
    Ok(BlockEnd { shares: sh, pool: pool - t, payouts: pay, unassigned: 0 })
}

/// Invariant of the binary at every block end: `balance(FEE_POOL) = unassigned + sum(amount - paid)`.
pub fn conserved(shares: &BTreeMap<u64, Share>, unassigned: u128) -> u128 {
    unassigned + shares.values().map(|(a, _, p)| a - p).sum::<u128>()
}

/// Fee::charge routing (V18.1): the base always goes to the pool, the tip too unless the proposer key's namer is non-zero (then a kind-4 bucket).
/// Returns `(pool_add, kind4)`.
pub fn pool_split(base: u128, tip: u128, routing_word_nonzero: bool) -> (u128, u128) {
    if routing_word_nonzero {
        (base, tip)
    } else {
        (base + tip, 0)
    }
}

/// Decode a `0a06` value (60 bytes): `((amount, totalWeight, paid), nextSlot)`.
pub fn parse_share(v: &[u8]) -> Option<(Share, u64)> {
    if v.len() != 60 || v[..4] != [0x0a, 0x06, 0, 1] {
        return None;
    }
    let u = |i: usize| u128::from_be_bytes(v[i..i + 16].try_into().unwrap());
    Some(((u(4), u(20), u(36)), u64::from_be_bytes(v[52..60].try_into().unwrap())))
}

pub fn share_value(s: &Share, next: u64) -> Vec<u8> {
    let mut v = vec![0x0a, 0x06, 0, 1];
    v.extend(s.0.to_be_bytes());
    v.extend(s.1.to_be_bytes());
    v.extend(s.2.to_be_bytes());
    v.extend(next.to_be_bytes());
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sh(l: &[(u64, Share)]) -> BTreeMap<u64, Share> {
        l.iter().cloned().collect()
    }

    #[test]
    fn mul_div_wide() {
        assert_eq!(mul_div(2, 40_688_291, 79_091_509), Some(1));
        assert_eq!(mul_div(u128::MAX, u128::MAX, u128::MAX), Some(u128::MAX));
        assert_eq!(mul_div(1u128 << 100, 1u128 << 100, 1u128 << 90), Some(1u128 << 110));
        assert_eq!(mul_div(1u128 << 100, 1u128 << 100, 1u128 << 60), None);
        assert_eq!(mul_div(1u128 << 100, 1u128 << 100, 1u128 << 120), Some(1u128 << 80));
        assert_eq!(mul_div(3, 5, 0), None);
    }

    #[test]
    fn self_test_of_the_python_model() {
        let r = block_end::<&str>(&BTreeMap::new(), 5, &[], 100, 1000).unwrap();
        assert_eq!((r.shares, r.pool), (sh(&[(100, (5, 1000, 0))]), 5));
        let r = block_end(&sh(&[(100, (5, 1000, 0))]), 8, &[(100, "k", 250)], 109, 900).unwrap();
        assert_eq!(r.payouts, vec![(100, "k", 1)]);
        assert_eq!((r.shares[&100], r.shares[&109], r.pool), ((5, 1000, 1), (3, 900, 0), 7));
        assert_eq!(conserved(&r.shares, 0), r.pool);
    }

    #[test]
    fn errors() {
        let s = sh(&[(100, (10, 3, 0))]);
        assert_eq!(block_end(&s, 10, &[(100, "a", 1), (100, "a", 1)], 101, 7).err(), Some(FeeError(0xe)));
        assert_eq!(block_end(&s, 10, &[(100, "a", 4)], 101, 7).err(), Some(FeeError(2)));
        assert_eq!(block_end::<&str>(&s, 9, &[], 101, 7).err(), Some(FeeError(0x13)));
        assert_eq!(block_end::<&str>(&sh(&[(100, (0, 3, 0))]), 0, &[], 100, 7).err(), Some(FeeError(0x12)));
    }

    #[test]
    fn share_record_round_trips() {
        let v = share_value(&(3_234_400_000_000_000, 90_000_000, 5), 43549);
        assert_eq!(v.len(), 60);
        assert_eq!(parse_share(&v), Some(((3_234_400_000_000_000, 90_000_000, 5), 43549)));
    }

    #[test]
    fn pool_split_routes_the_tip_only() {
        assert_eq!(pool_split(100, 7, true), (100, 7));
        assert_eq!(pool_split(100, 7, false), (107, 0));
    }
}
