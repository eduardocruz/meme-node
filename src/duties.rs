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
