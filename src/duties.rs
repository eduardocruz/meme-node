//! Signing guards of a validator (DUTIES.md 3.3). Both guards are durable per key in the real node; here they are the
//! pure state machines, so a full-mode validator can persist them before it releases a signature.

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VoteRecord { pub src: u64, pub tgt: u64, pub digest: Option<[u8; 32]> }

#[derive(Debug, PartialEq, Eq)]
pub enum Refuse { /// 2: src must be below tgt
    Order, /// 3: source lowered
    SourceBack, /// 4: target lowered or a different vote for the same target
    Target }

/// `vote_guard`: decide whether `(src, tgt, digest)` may be signed; on Ok the caller stores the returned record
/// (and must persist it before returning the signature).
pub fn vote_guard(rec: Option<&VoteRecord>, src: u64, tgt: u64, digest: [u8; 32]) -> Result<VoteRecord, Refuse> {
    if !(src < tgt || (src == 0 && tgt == 0)) { return Err(Refuse::Order); }
    let new = VoteRecord { src, tgt, digest: Some(digest) };
    let Some(r) = rec else { return Ok(new) };
    if src < r.src { return Err(Refuse::SourceBack); }
    if tgt > r.tgt { return Ok(new); }
    if tgt < r.tgt { return Err(Refuse::Target); }
    match r.digest { Some(d) if d == digest => Ok(r.clone()), _ => Err(Refuse::Target) }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProposalRecord { pub slot: u64, pub digest: [u8; 32] }

/// `proposal_guard`: sign if no record or a higher slot; the same slot only with the same digest.
pub fn proposal_guard(rec: Option<&ProposalRecord>, slot: u64, digest: [u8; 32]) -> Result<ProposalRecord, ()> {
    let new = ProposalRecord { slot, digest };
    match rec {
        None => Ok(new),
        Some(r) if slot > r.slot => Ok(new),
        Some(r) if slot == r.slot && r.digest == digest => Ok(r.clone()),
        _ => Err(()),
    }
}


/// BLS (min-pk) signature of a vote digest with the ordinary-signature DST, after the guard allowed it.
/// The caller persists `rec` before using the returned signature (the guard is durable in the real node).
pub fn sign_vote(sk32: &[u8; 32], rec: Option<&VoteRecord>, src: u64, tgt: u64, digest: [u8; 32]) -> Result<(VoteRecord, [u8; 96]), Refuse> {
    let new = vote_guard(rec, src, tgt, digest)?;
    let sk = blst::min_pk::SecretKey::from_bytes(sk32).map_err(|_| Refuse::Order)?;
    let sig = sk.sign(&digest, b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_", &[]);
    Ok((new, sig.to_bytes()))
}

#[cfg(test)]
mod sign_tests {
    use super::*;
    #[test]
    fn sign_verifies_and_double_vote_refused() {
        let mut ikm = [7u8; 32];
        ikm[0] = 1;
        let sk = blst::min_pk::SecretKey::key_gen(&ikm, &[]).unwrap();
        let pk = sk.sk_to_pk().to_bytes();
        let (d1, d2) = ([1u8; 32], [2u8; 32]);
        let (rec, sig) = sign_vote(&sk.to_bytes(), None, 4, 5, d1).unwrap();
        assert!(crate::bls::verify(&pk, &d1, &sig));
        assert!(sign_vote(&sk.to_bytes(), Some(&rec), 4, 5, d2).is_err());
        let (_, sig2) = sign_vote(&sk.to_bytes(), Some(&rec), 4, 5, d1).unwrap();
        assert_eq!(sig, sig2);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn vote_guard_rules() {
        let (a, b) = ([1u8; 32], [2u8; 32]);
        assert_eq!(vote_guard(None, 3, 3, a), Err(Refuse::Order));
        let r = vote_guard(None, 4, 5, a).unwrap();
        assert_eq!(vote_guard(Some(&r), 3, 6, a), Err(Refuse::SourceBack));
        assert_eq!(vote_guard(Some(&r), 5, 6, a).unwrap().tgt, 6);
        assert_eq!(vote_guard(Some(&r), 4, 4, a), Err(Refuse::Order));
        assert_eq!(vote_guard(Some(&r), 4, 5, a).unwrap(), r);
        assert_eq!(vote_guard(Some(&r), 4, 5, b), Err(Refuse::Target));
        let r6 = vote_guard(Some(&r), 5, 6, a).unwrap();
        assert_eq!(vote_guard(Some(&r6), 5, 6, a).is_ok(), true);
        assert_eq!(vote_guard(Some(&r6), 5, 5, a), Err(Refuse::Order));
        assert_eq!(vote_guard(Some(&r6), 5, 7, b).unwrap().tgt, 7);
    }
    #[test]
    fn proposal_guard_rules() {
        let (a, b) = ([1u8; 32], [2u8; 32]);
        let r = proposal_guard(None, 10, a).unwrap();
        assert!(proposal_guard(Some(&r), 9, a).is_err());
        assert!(proposal_guard(Some(&r), 10, b).is_err());
        assert!(proposal_guard(Some(&r), 10, a).is_ok());
        assert_eq!(proposal_guard(Some(&r), 11, b).unwrap().slot, 11);
    }
}

/// Outcome of the per-slot voter step (DUTIES.md 3.5).
#[derive(Debug, PartialEq, Eq)]
pub enum VoterStep { Nothing, VoteNow, WaitUntil(u64) }

/// `voter::step` as a pure function. `deadline` = slot start + voteDeadlineMs (17000 at rule 5).
pub fn voter_step(has_seats: bool, now_ms: u64, deadline_ms: u64, block_known_on_chain: bool) -> VoterStep {
    if !has_seats { return VoterStep::Nothing; }
    if block_known_on_chain || now_ms >= deadline_ms { VoterStep::VoteNow } else { VoterStep::WaitUntil(deadline_ms) }
}

/// Slots a voter votes for when it runs at `cur`: every slot from max(first slot of the lower-bound epoch, cur - 63) to cur
/// that it has not voted yet (DUTIES.md 3.1; the lower bound is [INF]).
pub fn catchup_slots(cur: u64, lower_epoch_first_slot: u64, last_voted: Option<u64>) -> std::ops::RangeInclusive<u64> {
    let from = lower_epoch_first_slot.max(cur.saturating_sub(63)).max(last_voted.map(|l| l + 1).unwrap_or(0));
    from..=cur
}

/// Target of a vote: the block of the head's branch at or before the first slot of the vote slot's epoch.
/// `branch` is the head's ancestors as (slot, root), any order.
pub fn target_root(branch: &[(u64, [u8; 32])], slot: u64) -> Option<(u64, [u8; 32])> {
    let first = (slot / 8) * 8;
    branch.iter().filter(|(s, _)| *s <= first).max_by_key(|(s, _)| *s).map(|(_, r)| (slot / 8, *r))
}

#[cfg(test)]
mod voter_tests {
    use super::*;
    #[test]
    fn step_and_target() {
        assert_eq!(voter_step(false, 0, 17000, false), VoterStep::Nothing);
        assert_eq!(voter_step(true, 100, 17000, false), VoterStep::WaitUntil(17000));
        assert_eq!(voter_step(true, 100, 17000, true), VoterStep::VoteNow);
        assert_eq!(voter_step(true, 17000, 17000, false), VoterStep::VoteNow);
        assert_eq!(catchup_slots(100, 64, Some(99)), 100..=100);
        let b = [(8u64, [1u8; 32]), (14, [2; 32]), (17, [3; 32])];
        assert_eq!(target_root(&b, 18), Some((2, [2; 32])));
        assert_eq!(target_root(&b, 16), Some((2, [2; 32])));
    }
}
