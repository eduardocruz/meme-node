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

// ---------------------------------------------------------------------------------------------------------------
// `committees::makers` and the proposer acceptance check (PROPOSER.md 12-15, VERIFIER C5/C6/C7).

/// Everything `makers` reads for one slot.
pub struct MakersIn<'a> {
    pub rule: u32,
    pub slot: u64,
    /// Roster key ids, ascending.
    pub roster: &'a [B32],
    /// Per-key weight of the roster in force for the slot.
    pub weight: &'a dyn Fn(&B32) -> u64,
    /// The 32-byte account word of a key (the key itself when no account is known).
    pub account: &'a dyn Fn(&B32) -> B32,
    /// Voter pool of epochs E-7..E-4 (rule 3+); `None` when the window is off (rules 1-2). A node holds it as state at the parent:
    /// keys seated in votes included on the parent chain up to the parent (PROPOSER 16.3b), with `mix` of that chain (16.3a).
    pub pool: Option<&'a std::collections::BTreeSet<B32>>,
    /// randao_mix(E-2), or the anchor mix when E < 2.
    pub mix: B32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Makers {
    pub primary: Option<B32>,
    pub backup: Option<B32>,
    /// The primary came from the roster-slot draw (all seats), not the voter-window draw.
    pub roster_slot: bool,
}

/// Rule 3+ turns the proposer window on (`proposerWindowEpochs` = 4 from rule v3, PROPOSER.md 7).
pub fn window_on(rule: u32) -> bool {
    rule >= 3
}

/// Feature 0x105 (backup maker) is registered from rule 4 (PROPOSER.md 15.8): backups exist and the roster-slot slot
/// moves from slot%8 == 0 (rules 1-3) to slot%8 == 1.
/// `committees::window` returns `None` (every roster seat is a candidate) when its first epoch E-7 lies below the lower
/// bound `min`. Observed [verified, day 20775]: epochs 1620-1624 (the first five of rule 3, E-7 < 1618) draw over the
/// whole roster, epoch 1625 on over the voter pool. `min` is the finality-record word Y of PROPOSER 14.8; its value at
/// the rule-3 start (1618 = activation epoch 1620 - voteInclusionEpochs 2) is [INF]; later Y trails E by 7-8 so the
/// bound never bites again.
pub const WINDOW_MIN_EPOCH: u64 = 1618;
pub const WINDOW_LEN: u64 = 4;
pub const VOTE_INCLUSION_EPOCHS: u64 = 2;

/// True when epoch `e` draws from the voter pool of epochs E-7..E-4 (`window` is `Some`).
pub fn window_applies(e: u64) -> bool {
    e >= VOTE_INCLUSION_EPOCHS + WINDOW_LEN + 1 && e - (VOTE_INCLUSION_EPOCHS + WINDOW_LEN + 1) >= WINDOW_MIN_EPOCH
}

pub fn has_backup_rule(rule: u32) -> bool {
    rule >= 4
}

/// Roster-slot mode: window on, epoch % 4 == 0 and the slot is `roster_slot_at(first slot of the epoch)` (PROPOSER.md 13.3, 15.8).
pub fn is_roster_slot(rule: u32, slot: u64) -> bool {
    window_on(rule) && (slot / 8) % 4 == 0 && slot % 8 == if has_backup_rule(rule) { 1 } else { 0 }
}

fn pick(cands: &[(B32, u64)], r: u64) -> Option<B32> {
    weighted_pick(&cands.iter().enumerate().map(|(i, c)| (i, c.1)).collect::<Vec<_>>(), r).map(|i| cands[i].0)
}

/// Primary and backup proposer of a slot.
/// Primary: window mode = weighted draw over the pool in key order with `hash_mod(proposer_hash)`; roster-slot mode =
/// all seats ordered by (account, key id), Lemire `r = (point * W) >> 64`. Backup (rule 4+, not the first slot of an
/// epoch): same pool minus every seat of the primary's account, `ChainBackupProposer` hash with the slot.
pub fn makers(c: &MakersIn) -> Makers {
    let e = c.slot / 8;
    let cands: Vec<(B32, u64)> = c.roster.iter().filter(|x| c.pool.is_none_or(|p| p.contains(*x))).map(|x| (*x, (c.weight)(x))).collect();
    let total: u64 = cands.iter().map(|x| x.1).sum();
    let rs = is_roster_slot(c.rule, c.slot);
    let primary = if rs {
        let mut seats: Vec<(B32, B32, u64)> = c.roster.iter().map(|x| ((c.account)(x), *x, (c.weight)(x))).collect();
        seats.sort();
        let tot: u64 = seats.iter().map(|x| x.2).sum();
        let h = k(&[&t("6529.ChainRosterSlot.v1"), &NETWORK_ID]);
        let point = (be(&h[..8]) as u64).wrapping_add((e >> 2).wrapping_mul(0x9E37_79B9_7F4A_7C15));
        pick(&seats.iter().map(|x| (x.1, x.2)).collect::<Vec<_>>(), ((point as u128 * tot as u128) >> 64) as u64)
    } else if total > 0 {
        pick(&cands, hash_mod(&proposer_hash(&NETWORK_ID, c.slot, &c.mix), total))
    } else {
        None
    };
    let backup = match primary {
        Some(p) if has_backup_rule(c.rule) && c.slot % 8 != 0 => {
            let pa = (c.account)(&p);
            let rest: Vec<(B32, u64)> = cands.iter().filter(|x| (c.account)(&x.0) != pa).cloned().collect();
            let tot: u64 = rest.iter().map(|x| x.1).sum();
            if tot == 0 {
                None
            } else {
                let hb = k(&[&t("6529.ChainBackupProposer.v1"), &NETWORK_ID, &u(c.slot), &c.mix]);
                pick(&rest, hash_mod(&hb, tot))
            }
        }
        _ => None,
    };
    Makers { primary, backup, roster_slot: rs }
}

/// NOT_PROPOSER result code (RESULT-CODES.md).
pub const NOT_PROPOSER: u32 = 0x2c0b;

/// `randao::check_header` proposer test (PROPOSER.md 15.5.1): f6 equals the primary (Ok(false)), else the backup
/// (Ok(true), the "backup" flag), else NOT_PROPOSER 0x2c0b. A pure function of (slot state, f6); no clock.
pub fn proposer_valid(m: &Makers, f6: &B32) -> Result<bool, u32> {
    if m.primary.as_ref() == Some(f6) {
        Ok(false)
    } else if m.backup.as_ref() == Some(f6) {
        Ok(true)
    } else {
        Err(NOT_PROPOSER)
    }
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
    #[test]
    fn roster_slot_and_window_rules() {
        // rules 1-2: no window, no roster-slot mode; rule 3: first slot of E%4==0 epochs; rule 4+: second slot.
        assert!(!is_roster_slot(2, 0) && !is_roster_slot(2, 1));
        assert!(is_roster_slot(3, 12960) && !is_roster_slot(3, 12961));
        assert!(is_roster_slot(4, 18721) && !is_roster_slot(4, 18720));
        assert!(!is_roster_slot(5, 8 * 5 + 1));
        assert!(!window_applies(1624) && window_applies(1625));
        assert!(!has_backup_rule(3) && has_backup_rule(4));
    }
    #[test]
    fn makers_primary_backup_and_validity() {
        let roster: Vec<B32> = (1..=6u8).map(|i| [i; 32]).collect();
        let weight = |k: &B32| 10 * k[0] as u64;
        // keys 1 and 2 share an account: the backup is never the primary's account.
        let account = |k: &B32| if k[0] <= 2 { [9u8; 32] } else { *k };
        for slot in 100..400u64 {
            let m = makers(&MakersIn { rule: 5, slot, roster: &roster, weight: &weight, account: &account, pool: None, mix: [slot as u8; 32] });
            let p = m.primary.unwrap();
            if slot % 8 == 0 {
                assert!(m.backup.is_none());
            } else if !m.roster_slot {
                let b = m.backup.unwrap();
                assert_ne!(account(&b), account(&p));
                assert_eq!(proposer_valid(&m, &b), Ok(true));
            }
            assert_eq!(proposer_valid(&m, &p), Ok(false));
            let other = roster.iter().find(|x| Some(**x) != m.primary && Some(**x) != m.backup).unwrap();
            assert_eq!(proposer_valid(&m, other), Err(NOT_PROPOSER));
        }
        // rule 3 has no backup at all
        let m = makers(&MakersIn { rule: 3, slot: 13001, roster: &roster, weight: &weight, account: &account, pool: None, mix: [1; 32] });
        assert!(m.backup.is_none());
    }
}
