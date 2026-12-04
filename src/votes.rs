//! Aggregated vote items (body section 3) and the vote signing message (spec doc 9.5).
use crate::hash::*;
use anyhow::{ensure, Result};

pub struct Vote {
    pub slot: u64,
    pub head: B32,
    pub src_epoch: u64,
    pub src_root: B32,
    pub tgt_epoch: u64,
    pub tgt_root: B32,
    pub x: B32,
    pub part_version: u16,
    /// Multiplicity per committee seat.
    pub seats: Vec<u16>,
    pub sig: [u8; 96],
}

pub fn parse_vote(it: &[u8]) -> Result<Vote> {
    ensure!(it.len() >= 152 + 6 + 96, "vote item too short");
    let r = &it[152..it.len() - 96];
    let n = be(&r[2..6]) as usize;
    ensure!(r.len() == 6 + 2 * n, "participation length {} != 6 + 2*{n}", r.len());
    Ok(Vote {
        slot: be(&it[0..8]) as u64,
        head: it[8..40].try_into()?,
        src_epoch: be(&it[40..48]) as u64,
        src_root: it[48..80].try_into()?,
        tgt_epoch: be(&it[80..88]) as u64,
        tgt_root: it[88..120].try_into()?,
        x: it[120..152].try_into()?,
        part_version: be(&r[0..2]) as u16,
        seats: (0..n).map(|i| be(&r[6 + 2 * i..8 + 2 * i]) as u16).collect(),
        sig: it[it.len() - 96..].try_into()?,
    })
}

pub fn vote_msg(v: &Vote) -> B32 {
    k(&[
        &t("6529.ChainVote.v1"),
        &NETWORK_ID,
        &u(v.slot),
        &v.head,
        &u(v.src_epoch),
        &v.src_root,
        &u(v.tgt_epoch),
        &v.tgt_root,
        &v.x,
    ])
}

// ---------------------------------------------------------------------------------------------------------------
// Votes::apply validity (VOTES-APPLY.md, 0x1031eaed0). Every failing check is a block-level error `(code, vote index)`.

/// vote slot == 0
pub const VOTE_SLOT_ZERO: u32 = 0x414;
/// vote slot >= block slot, or epoch(vote slot) + voteInclusionEpochs <= epoch(block slot)
pub const VOTE_WINDOW: u32 = 0x2c05;
/// source/target epochs structurally wrong (target epoch must be epoch(vote slot), source epoch below it, or both 0)
pub const VOTE_CHECKPOINTS: u32 = 0x2c06;
/// participation list does not fit the committee layout of the vote's slot
pub const VOTE_COUNTS: u32 = 0x2c08;
/// the same vote twice in one block
pub const VOTE_REPEATED: u32 = 0x2c09;

pub const VOTE_INCLUSION_EPOCHS: u64 = 2;
pub const SLOTS_PER_EPOCH: u64 = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VoteError {
    pub code: u32,
    pub index: usize,
}

/// Seats a slot's committee must have for `n` roster keys (C = 1, `n*(s+1)/8 - n*s/8`, PROPOSER.md 10).
pub fn committee_size(n: usize, slot: u64) -> usize {
    let s = (slot % SLOTS_PER_EPOCH) as usize;
    n * (s + 1) / 8 - n * s / 8
}

/// The per-vote structural checks of `Votes::apply` that need only the vote and the block slot. Wrong head, source
/// root or target root are NOT errors (the vote is accepted and simply not credited, VOTES-APPLY.md); the roster
/// (0x2c07), the settled-day guard (0x413) and the signature (0x2c0a, see bls-sweep and fullchain) are checked elsewhere.
/// `roster_n(slot)` is the roster size of the vote's day when known (committee layout check 0x2c08).
pub fn check_vote(v: &Vote, block_slot: u64, roster_n: &dyn Fn(u64) -> Option<usize>) -> Result<(), u32> {
    if v.slot == 0 {
        return Err(VOTE_SLOT_ZERO);
    }
    if v.slot >= block_slot || v.slot / SLOTS_PER_EPOCH + VOTE_INCLUSION_EPOCHS <= block_slot / SLOTS_PER_EPOCH {
        return Err(VOTE_WINDOW);
    }
    let e = v.slot / SLOTS_PER_EPOCH;
    let ok_pair = v.tgt_epoch == e && v.src_epoch < e || v.tgt_epoch == 0 && v.src_epoch == 0 && e == 0;
    if !ok_pair {
        return Err(VOTE_CHECKPOINTS);
    }
    if let Some(n) = roster_n(v.slot) {
        if v.seats.len() != committee_size(n, v.slot) {
            return Err(VOTE_COUNTS);
        }
    }
    Ok(())
}

/// Identity of a vote inside a block for the repeat check [INF: `ChainVote::digest` is a hash of the vote's fields;
/// two identical items collide under any such digest].
pub fn vote_digest(item: &[u8]) -> B32 {
    k(&[&t("6529.ChainVote.item"), item])
}

/// `Votes::apply` structural pass over one block's section-3 items, in order. First failure wins, as in the binary.
pub fn apply_check(items: &[Vec<u8>], block_slot: u64, roster_n: &dyn Fn(u64) -> Option<usize>) -> Result<(), VoteError> {
    let mut seen = std::collections::HashSet::new();
    for (index, it) in items.iter().enumerate() {
        let err = |code| VoteError { code, index };
        let v = parse_vote(it).map_err(|_| err(VOTE_COUNTS))?;
        check_vote(&v, block_slot, roster_n).map_err(err)?;
        if !seen.insert(vote_digest(it)) {
            return Err(err(VOTE_REPEATED));
        }
    }
    Ok(())
}

#[cfg(test)]
mod apply_tests {
    use super::*;

    fn item(slot: u64, src: u64, tgt: u64, seats: usize) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend(slot.to_be_bytes());
        b.extend([1u8; 32]);
        b.extend(src.to_be_bytes());
        b.extend([2u8; 32]);
        b.extend(tgt.to_be_bytes());
        b.extend([3u8; 32]);
        b.extend([4u8; 32]);
        b.extend(1u16.to_be_bytes());
        b.extend((seats as u32).to_be_bytes());
        for _ in 0..seats {
            b.extend(1u16.to_be_bytes());
        }
        b.extend([0u8; 96]);
        b
    }
    const N: usize = 305;
    fn rn(_: u64) -> Option<usize> {
        Some(N)
    }

    #[test]
    fn accepts_a_normal_vote_and_rejects_each_rule() {
        // vote slot in epoch 4900 (committee index 3), block in epoch 4901 (lag 1)
        let vs = 4900 * 8 + 3;
        let seats = committee_size(N, vs);
        let good = item(vs, 4899, 4900, seats);
        assert_eq!(apply_check(&[good.clone()], 4901 * 8, &rn), Ok(()));
        // window: same slot, and lag 2 epochs
        assert_eq!(apply_check(&[good.clone()], vs, &rn), Err(VoteError { code: VOTE_WINDOW, index: 0 }));
        assert_eq!(apply_check(&[good.clone()], 4902 * 8, &rn), Err(VoteError { code: VOTE_WINDOW, index: 0 }));
        assert_eq!(apply_check(&[good.clone()], 4902 * 8 - 1, &rn), Ok(()));
        // slot zero
        assert_eq!(apply_check(&[item(0, 0, 0, 38)], 10, &rn), Err(VoteError { code: VOTE_SLOT_ZERO, index: 0 }));
        // checkpoints: target epoch not the vote's epoch, source not below target
        assert_eq!(apply_check(&[item(vs, 4899, 4899, seats)], 4901 * 8, &rn).unwrap_err().code, VOTE_CHECKPOINTS);
        assert_eq!(apply_check(&[item(vs, 4900, 4900, seats)], 4901 * 8, &rn).unwrap_err().code, VOTE_CHECKPOINTS);
        // counts
        assert_eq!(apply_check(&[item(vs, 4899, 4900, seats + 1)], 4901 * 8, &rn).unwrap_err().code, VOTE_COUNTS);
        // repeat: the same vote twice in one block; the failing index is the second
        assert_eq!(apply_check(&[good.clone(), good], 4901 * 8, &rn), Err(VoteError { code: VOTE_REPEATED, index: 1 }));
    }

    #[test]
    fn wrong_head_or_roots_are_not_errors() {
        let vs = 4900 * 8 + 3;
        let mut v = item(vs, 4899, 4900, committee_size(N, vs));
        v[8] ^= 0xff; // head
        v[48] ^= 0xff; // source root
        v[88] ^= 0xff; // target root
        assert_eq!(apply_check(&[v], 4901 * 8, &rn), Ok(()));
    }

    /// Rule-6 blocks 43511..43581 (slots 47521..47591) carry votes with 40..42 seats: the committee layout does not depend on the
    /// rule, only on the roster size of the vote's day (319 keys on day 20786, 330 on day 20787, `roster-current-2078x.json`).
    #[test]
    fn rule6_committees_of_40_to_42_seats() {
        let rn = |s: u64| Some(if s / 8 < crate::fork_table::SLOT_R6 / 8 { 319 } else { 330 });
        let mut seen = std::collections::BTreeSet::new();
        // vote slots 47519 (day 20786, last slot) and 47520..=47590 (day 20787), included in a rule-6 block one epoch later
        for vs in std::iter::once(47519u64).chain(47520..=47590) {
            let n = rn(vs).unwrap();
            let seats = committee_size(n, vs);
            assert!((40..=42).contains(&seats), "slot {vs}: {seats} seats");
            seen.insert(seats);
            let (e, block_slot) = (vs / 8, (vs / 8 + 1) * 8 + 1);
            let good = item(vs, e - 1, e, seats);
            assert_eq!(apply_check(&[good], block_slot, &rn), Ok(()), "slot {vs}");
            assert_eq!(apply_check(&[item(vs, e - 1, e, seats + 1)], block_slot, &rn).unwrap_err().code, VOTE_COUNTS);
            assert_eq!(apply_check(&[item(vs, e - 1, e, seats - 1)], block_slot, &rn).unwrap_err().code, VOTE_COUNTS);
        }
        assert_eq!(seen.into_iter().collect::<Vec<_>>(), vec![40, 41, 42]);
    }
}

/// `Inbound::votes_answer` (0x102a0cac0) paging: whole groups only; stop at the first group that would push the vote count over
/// 0x1000 or the byte total (0x40 + sum(4 + len)) over 0x400000. `groups` = (key, number of votes, length of each vote).
/// Returns the taken keys and the key of the first group left out (`next_after`), if any.
pub fn votes_page<K: Clone>(groups: &[(K, u64, u64)]) -> (Vec<K>, Option<K>) {
    let (mut n, mut size, mut out) = (0u64, 0x40u64, vec![]);
    for (key, cnt, ln) in groups {
        let add = cnt * (4 + ln);
        if n + cnt > 0x1000 || size + add > 0x400000 {
            return (out, Some(key.clone()));
        }
        n += cnt;
        size += add;
        out.push(key.clone());
    }
    (out, None)
}
