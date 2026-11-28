//! BLS12-381 min-pubkey (pk in G1, sig in G2), proof-of-possession ciphersuite.
use blst::min_pk::{AggregatePublicKey, PublicKey, Signature};
use blst::BLST_ERROR;

const DST: &[u8] = b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";

pub fn verify(pk48: &[u8], msg: &[u8], sig96: &[u8]) -> bool {
    let (Ok(pk), Ok(sig)) = (PublicKey::from_bytes(pk48), Signature::from_bytes(sig96)) else { return false };
    sig.verify(true, msg, DST, &[], &pk, true) == BLST_ERROR::BLST_SUCCESS
}

const POP_DST: &[u8] = b"BLS_POP_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";

/// Proof of possession: a signature over the digest under the POP domain tag (section 4 grant keys).
pub fn verify_pop(pk48: &[u8], msg: &[u8], pop96: &[u8]) -> bool {
    let (Ok(pk), Ok(sig)) = (PublicKey::from_bytes(pk48), Signature::from_bytes(pop96)) else { return false };
    sig.verify(true, msg, POP_DST, &[], &pk, true) == BLST_ERROR::BLST_SUCCESS
}

/// Verify against the aggregate public key sum(multiplicity_i * pk_i).
pub fn verify_weighted(pks: &[(Vec<u8>, u16)], msg: &[u8], sig96: &[u8]) -> bool {
    let mut agg: Option<AggregatePublicKey> = None;
    for (pk, mult) in pks {
        let Ok(p) = PublicKey::from_bytes(pk) else { return false };
        for _ in 0..*mult {
            match agg.as_mut() {
                None => agg = Some(AggregatePublicKey::from_public_key(&p)),
                Some(a) => {
                    if a.add_public_key(&p, true).is_err() {
                        return false;
                    }
                }
            }
        }
    }
    let Some(a) = agg else { return false };
    let Ok(sig) = Signature::from_bytes(sig96) else { return false };
    sig.verify(true, msg, DST, &[], &a.to_public_key(), true) == BLST_ERROR::BLST_SUCCESS
}
