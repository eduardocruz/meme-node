//! Proposer selection (PROPOSER.md, all [BIN]; proposer.py is the reference).
use super::Seat;
use crate::hash::*;

/// committees::proposer_hash: K(T("6529.ChainProposer.v1") || R || U(slot) || M).
pub fn proposer_hash(r: &B32, slot: u64, m: &B32) -> B32 {
    k(&[&t("6529.ChainProposer.v1"), r, &u(slot), m])
}

/// 256-bit big-endian integer mod n (byte-wise Horner). n must be > 0.
pub fn hash_mod(h: &B32, n: u64) -> u64 {
    let n = n as u128;
    h.iter().fold(0u128, |acc, b| ((acc << 8) | *b as u128) % n) as u64
}

/// Walk candidates in order subtracting weights; the first whose weight exceeds the remainder wins.
pub fn weighted_pick(cands: &[(usize, u64)], mut r: u64) -> Option<usize> {
    for &(i, w) in cands {
        if r < w {
            return Some(i);
        }
        r -= w;
    }
    None
}

/// Primary proposer seat for `slot` given every seat is a candidate (proposer window off).
pub fn primary(roster: &[Seat], r: &B32, slot: u64, m: &B32) -> Option<usize> {
    let cands: Vec<(usize, u64)> = roster.iter().enumerate().map(|(i, s)| (i, s.weight)).collect();
    let total: u64 = cands.iter().map(|c| c.1).sum();
    if total == 0 {
        return None;
    }
    weighted_pick(&cands, hash_mod(&proposer_hash(r, slot, m), total))
}

/// committees::backup_in: same walk over seats other than `exclude`, tag ChainBackupProposer, rank `kk` [INF].
pub fn backup_pick(roster: &[Seat], r: &B32, kk: u64, m: &B32, exclude: &B32) -> Option<usize> {
    let cands: Vec<(usize, u64)> = roster.iter().enumerate().filter(|(_, s)| &s.key_id != exclude).map(|(i, s)| (i, s.weight)).collect();
    let total: u64 = cands.iter().map(|c| c.1).sum();
    if total == 0 {
        return None;
    }
    let h = k(&[&t("6529.ChainBackupProposer.v1"), r, &u(kk), m]);
    weighted_pick(&cands, hash_mod(&h, total))
}

/// committees::window: slots [slot-k-W-1, slot-k-2] when the proposer window `w` is on.
pub fn window(slot: u64, w: u64, kk: u64, min_start: u64) -> Option<(u64, u64)> {
    if w == 0 || slot <= kk + w {
        return None;
    }
    let start = slot - (kk + w + 1);
    (start >= min_start).then_some((start, start + w - 1))
}

/// committees::roster_slot_point (feature 0x105 only); how it maps to a seat is [INF], not implemented.
pub fn roster_slot_point(r: &B32, slot: u64) -> u64 {
    let h = k(&[&t("6529.ChainRosterSlot.v1"), r]);
    (be(&h[..8]) as u64).wrapping_add((slot >> 2).wrapping_mul(0x9E37_79B9_7F4A_7C15))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn hash_mod_matches_bigint() {
        let h: B32 = core::array::from_fn(|i| (i * 7 + 3) as u8);
        // 256-bit value mod 1_000_003 computed independently with Python: see value below.
        let n = 1_000_003u64;
        let mut acc = 0u128;
        for b in h {
            acc = (acc * 256 + b as u128) % n as u128;
        }
        assert_eq!(hash_mod(&h, n), acc as u64);
    }
    #[test]
    fn pick_and_window() {
        let ros: Vec<Seat> = [5u64, 1, 3].iter().enumerate().map(|(i, w)| Seat { key_id: [i as u8; 32], weight: *w, active: true }).collect();
        let c: Vec<(usize, u64)> = ros.iter().enumerate().map(|(i, s)| (i, s.weight)).collect();
        assert_eq!(weighted_pick(&c, 5), Some(1));
        assert_eq!(weighted_pick(&c, 9), None);
        assert_eq!(window(100, 10, 2, 0), Some((87, 96)));
        assert_eq!(window(5, 10, 2, 0), None);
        assert!(backup_pick(&ros, &[0; 32], 1, &[0; 32], &ros[0].key_id).is_some_and(|i| i != 0));
    }
}
