//! Envelope signatures beyond keyType 1 and 2: keyType 5 (a raw P-256 key, rule 9+), the key address a P-256 / passkey key names, and fee mode 2's sponsor approval
//! (EIP-712 `SponsorApproval(bytes32 txId,uint128 maxFee)`, rule 11+). Re-expressed from the public validator 0.31.18 (Apache-2.0): `chain-tx/src/sig.rs` (`verify_p256_tx`,
//! `check_p256_scalars`, `P256Key::decode`), `ids.rs` (`key_address`), `sponsor.rs` (`approval_digest`), `envelope.rs` (`domain_separator`, `verify_signature_at`'s sponsor entry).
//!
//! Compared with the official code by `tests/official_envelope.rs` (`sponsor_and_key_address_vectors_match_the_official_code`: digests and the key address of the official harness's own
//! calls) and checked on a REAL block: the NEW_SIGNER entry of block 54,114 is a keyType-5 signature, and `verify_p256_tx` accepts it over that transaction's txId and names the
//! key address the transaction's policy lists (`tests` below). keyType 6 (WebAuthn) is not implemented: its client data is rebuilt from the chain's rules (`sig::verify_webauthn_tx`).
use crate::hash::*;
use p256::ecdsa::signature::hazmat::PrehashVerifier;
use p256::ecdsa::{Signature as P256Signature, VerifyingKey};
use sha2::{Digest, Sha256};

/// Why a signature is refused (official `sig::SigError`); `code()` is step 8's result code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SigError {
    /// keyType 5 and 6: `s` above n/2 (0x0202).
    HighS,
    /// `r` or `s` out of range, or the equation fails (0x0201).
    Invalid,
    /// the key description does not decode (0x0215).
    KeyDesc,
    /// keyType 6: the client data the chain refuses to rebuild (0x0210).
    ClientData,
    /// keyType 6: the authenticator flags (0x0211).
    AuthFlags,
}
impl SigError {
    pub fn code(self) -> u16 {
        match self {
            SigError::HighS => crate::envelope::NONCANONICAL_SIGNATURE,
            SigError::Invalid => crate::envelope::BAD_SIGNATURE,
            SigError::KeyDesc => crate::envelope::KEY_DESC,
            SigError::ClientData => 0x0210,
            SigError::AuthFlags => 0x0211,
        }
    }
}

/// P-256's group order n, big-endian.
const P256_N: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];
/// n / 2 rounded down: the largest low `s`.
const P256_HALF_N: [u8; 32] = [
    0x7f, 0xff, 0xff, 0xff, 0x80, 0x00, 0x00, 0x00, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xde, 0x73, 0x7d, 0x56, 0xd3, 0x8b, 0xcf, 0x42, 0x79, 0xdc, 0xe5, 0x61, 0x7e, 0x31, 0x92, 0xa8,
];

/// The low 20 bytes of keccak256(`H("6529.KeyAddress.v1", uint8 keyType, bytes keyDesc)`): the address a P-256 / passkey key goes by (official `ids::key_address`; `abi.encode(TAG, keyType, keyDesc)`).
pub fn key_address(key_type: u8, key_desc: &[u8]) -> [u8; 20] {
    let mut buf = Vec::new();
    buf.extend_from_slice(&t("6529.KeyAddress.v1"));
    buf.extend_from_slice(&u(key_type));
    buf.extend_from_slice(&u(96u8)); // the offset of the bytes: 3 words
    buf.extend_from_slice(&u(key_desc.len() as u128));
    buf.extend_from_slice(key_desc);
    buf.resize(buf.len() + (32 - key_desc.len() % 32) % 32, 0);
    // official `ids::key_address` hashes `H(...)`'s 32-byte result once more: keccak256(keccak256(abi.encode(TAG, keyType, keyDesc)))
    k(&[&k(&[&buf])])[12..].try_into().unwrap()
}

/// keyType 5's checks 1 and 2: the proof is the 33-byte SEC1 compressed key, prefix 2 or 3, on the curve.
pub fn decode_p256_key(proof: &[u8]) -> Result<VerifyingKey, SigError> {
    let q: &[u8; 33] = proof.try_into().map_err(|_| SigError::KeyDesc)?;
    if q[0] != 2 && q[0] != 3 {
        return Err(SigError::KeyDesc);
    }
    VerifyingKey::from_sec1_bytes(q).map_err(|_| SigError::KeyDesc)
}

/// check 3: `1 <= r < n`, `1 <= s` (else 0x0201), then `s <= n/2` (else 0x0202), both read big-endian.
pub fn check_p256_scalars(sig: &[u8; 64]) -> Result<(), SigError> {
    let (r, s) = sig.split_at(32);
    let zero = |x: &[u8]| x.iter().all(|&b| b == 0);
    if zero(r) || r >= &P256_N[..] || zero(s) {
        return Err(SigError::Invalid);
    }
    if s > &P256_HALF_N[..] {
        return Err(SigError::HighS);
    }
    Ok(())
}

/// keyType 5 (`sig::verify_p256_tx`): the key address that signed `tx_id`. In the order of the official checks: the proof decodes (KEY_DESC), the scalars (0x0201 / 0x0202), ECDSA over P-256
/// with `e = SHA-256(txId)` read as the integer of its 256 bits (0x0201), then the key address `key_address(5, proof)`.
pub fn verify_p256_tx(tx_id: &B32, sig: &[u8; 64], proof: &[u8]) -> Result<[u8; 20], SigError> {
    let key = decode_p256_key(proof)?;
    check_p256_scalars(sig)?;
    let e: B32 = Sha256::digest(tx_id).into();
    let s = P256Signature::from_slice(sig).map_err(|_| SigError::Invalid)?;
    key.verify_prehash(&e, &s).map_err(|_| SigError::Invalid)?;
    Ok(key_address(crate::envelope::KEY_TYPE_P256, proof))
}


/// keyType 6, a passkey (official `sig::verify_webauthn_tx`, `WebAuthnProof::decode`, `webauthn_prehash`; chain-tx 0.31.18, Apache-2.0): the proof is CE-encoded `(bytes keyDesc6, uint8 flags,
/// uint32 signCount, uint8 form, uint16 port, list<bytes32> batch, bytes tail)`; the chain rebuilds clientDataJSON and authenticatorData from it and the txId, and the signature is ECDSA over P-256
/// of `SHA-256(authenticatorData || SHA-256(clientDataJSON))`. keyDesc6 = `Q (33) || req (1) || rpIdLen (1) || rpId`.
pub fn verify_webauthn_tx(tx_id: &B32, sig: &[u8; 64], proof: &[u8]) -> Result<[u8; 20], SigError> {
    let sha = |parts: &[&[u8]]| -> B32 { let mut h = Sha256::new(); for p in parts { h.update(p); } h.finalize().into() };
    // WebAuthnProof::decode
    let mut at = 0usize;
    let mut take = |n: usize, err: SigError| -> Result<&[u8], SigError> {
        let end = at.checked_add(n).filter(|&e| e <= proof.len()).ok_or(err)?;
        let out = &proof[at..end];
        at = end;
        Ok(out)
    };
    let n = u32::from_be_bytes(take(4, SigError::KeyDesc)?.try_into().unwrap()) as usize;
    if !(36..=99).contains(&n) { return Err(SigError::KeyDesc); }
    let key_desc = take(n, SigError::KeyDesc)?.to_vec();
    let cd = SigError::ClientData;
    let flags = take(1, cd)?[0];
    let sign_count = u32::from_be_bytes(take(4, cd)?.try_into().unwrap());
    let form = take(1, cd)?[0];
    let port = u16::from_be_bytes(take(2, cd)?.try_into().unwrap());
    let count = u32::from_be_bytes(take(4, cd)?.try_into().unwrap()) as usize;
    if count > 8 { return Err(cd); }
    let mut batch: Vec<B32> = vec![];
    for _ in 0..count { batch.push(take(32, cd)?.try_into().unwrap()); }
    let tn = u32::from_be_bytes(take(4, cd)?.try_into().unwrap()) as usize;
    if !(1..=160).contains(&tn) { return Err(cd); }
    let tail = take(tn, cd)?.to_vec();
    if at != proof.len() { return Err(cd); }
    // check 1: keyDesc6
    let (req, rp_id) = (key_desc[33], &key_desc[35..]);
    let is_rp_id = (1..=64).contains(&rp_id.len())
        && rp_id.split(|&b| b == b'.').all(|l| (1..=63).contains(&l.len()) && l.iter().all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') && l.first() != Some(&b'-') && l.last() != Some(&b'-'));
    if req > 1 || key_desc[34] as usize != rp_id.len() || !is_rp_id { return Err(SigError::KeyDesc); }
    let key = decode_p256_key(&key_desc[..33])?;
    // check 2: UP set, UV when required, AT and ED clear
    if flags & 0x01 == 0 || (req == 1 && flags & 0x04 == 0) || flags & 0xc0 != 0 { return Err(SigError::AuthFlags); }
    // check 3: the origin
    let origin: Vec<u8> = if rp_id == b"localhost" {
        if port == 80 { return Err(cd); }
        let mut o = b"http://localhost".to_vec();
        if port != 0 { o.push(b':'); o.extend_from_slice(port.to_string().as_bytes()); }
        o
    } else if port == 0 { [&b"https://"[..], rp_id].concat() } else { return Err(cd) };
    // check 4: the challenge, the txId or the batch's
    let challenge: B32 = if batch.is_empty() { *tx_id } else {
        let ascending = batch.windows(2).all(|w| w[0] < w[1]);
        if !(2..=8).contains(&batch.len()) || !ascending || !batch.contains(tx_id) { return Err(cd); }
        let mut buf = Vec::new();
        buf.extend_from_slice(&t("6529.TxBatch.v1"));
        buf.extend_from_slice(&u(64u128));
        buf.extend_from_slice(&u(batch.len() as u128));
        for w in &batch { buf.extend_from_slice(w); }
        k(&[&buf])
    };
    // check 5: form and tail
    if form > 1 { return Err(cd); }
    if tail != b"}" {
        let shaped = tail.first() == Some(&b',') && tail.last() == Some(&b'}');
        let printable = tail.iter().all(|&b| (0x20..=0x7e).contains(&b) && b != b'\\');
        let forbidden: [&[u8]; 5] = [b"\"type\"", b"\"challenge\"", b"\"origin\"", b"\"crossOrigin\"", b"\"topOrigin\""];
        let repeats = forbidden.iter().any(|f| tail.windows(f.len()).any(|w| w == *f));
        if !(shaped && printable && !repeats) { return Err(cd); }
    }
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut b64 = Vec::with_capacity(43);
    for chunk in challenge.chunks(3) {
        let byte = |i: usize| u32::from(chunk.get(i).copied().unwrap_or(0));
        let v = (byte(0) << 16) | (byte(1) << 8) | byte(2);
        for j in 0..=chunk.len() { b64.push(ALPHABET[((v >> (18 - 6 * j)) & 63) as usize]); }
    }
    let mut client = b"{\"type\":\"webauthn.get\",\"challenge\":\"".to_vec();
    client.extend_from_slice(&b64);
    client.extend_from_slice(b"\",\"origin\":\"");
    client.extend_from_slice(&origin);
    client.push(b'"');
    if form == 1 { client.extend_from_slice(b",\"crossOrigin\":false"); }
    client.extend_from_slice(&tail);
    // check 6: authenticatorData, then the signature
    let mut ad = [0u8; 37];
    ad[..32].copy_from_slice(&sha(&[rp_id]));
    ad[32] = flags;
    ad[33..].copy_from_slice(&sign_count.to_be_bytes());
    let e = sha(&[&ad, &sha(&[&client])]);
    check_p256_scalars(sig)?;
    let sg = P256Signature::from_slice(sig).map_err(|_| SigError::Invalid)?;
    key.verify_prehash(&e, &sg).map_err(|_| SigError::Invalid)?;
    Ok(key_address(crate::envelope::KEY_TYPE_WEBAUTHN, &key_desc))
}

/// `envelope::domain_separator`: `hashStruct(EIP712Domain{name "6529 Network", version "1", salt networkId})`.
pub fn domain_separator(network_id: &B32) -> B32 {
    k(&[&t("EIP712Domain(string name,string version,bytes32 salt)"), &t("6529 Network"), &t("1"), network_id])
}

/// `sponsor::approval_digest`: what a fee-mode-2 sponsor signs, the EIP-712 digest of `SponsorApproval(bytes32 txId,uint128 maxFee)` in the transaction's domain, with the header's `maxFee`.
pub fn approval_digest(network_id: &B32, tx_id: &B32, max_fee: u128) -> B32 {
    let msg = k(&[&t("SponsorApproval(bytes32 txId,uint128 maxFee)"), tx_id, &u(max_fee)]);
    k(&[b"\x19\x01", &domain_separator(network_id), &msg])
}

/// Step 8's sponsor entry (fee mode 2, entry 1): its keyType-1 signature over the approval digest must recover to `sponsorRef`'s address, else 0x0201 naming entry 2.
pub fn verify_sponsor_entry(network_id: &B32, tx_id: &B32, max_fee: u128, sponsor_ref: &B32, sig: &[u8]) -> Result<(), crate::envelope::Reject> {
    let bad = crate::envelope::Reject::signatures(crate::envelope::BAD_SIGNATURE, 2);
    let want = crate::envelope::word_address(sponsor_ref).ok_or(bad)?;
    let who = crate::tx::recover_signer(sig, &approval_digest(network_id, tx_id, max_fee)).map_err(|_| bad)?;
    if who != hex0x(&want) {
        return Err(bad);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tx::parse_tx;

    /// REAL BLOCK 54,114 (POLICY_SET v2): the NEW_SIGNER entry is keyType 5 (a raw P-256 key). The official check accepts it over the transaction's txId; so does this one, and the key address it
    /// proves is the one the policy lists as the new member. A tampered signature, a high `s`, a wrong digest and a bad key description are each refused with the official code.
    #[test]
    fn the_p256_new_signer_of_block_54114_verifies_and_names_the_listed_member() {
        let tx = unhex(std::fs::read_to_string("testdata/tx-54114.hex").unwrap().trim()).unwrap();
        let x = parse_tx(&tx).unwrap();
        let id = crate::tx::tx_id(&tx).unwrap();
        let e = &x.signatures[1];
        assert_eq!((e.role, e.key_type, e.sig.len(), e.proof.len()), (6, 5, 64, 33));
        let sig: [u8; 64] = e.sig[..].try_into().unwrap();
        let addr = verify_p256_tx(&id, &sig, &e.proof).expect("the real P-256 entry of block 54,114 verifies");
        // the body of POLICY_SET v2 lists the new member: its wallet word is the key address
        let word = {
            let mut w = [0u8; 32];
            w[12..].copy_from_slice(&addr);
            w
        };
        assert!(tx.windows(32).any(|win| win == word), "the policy lists the key address {}", hex::encode(addr));
        // refusals
        assert_eq!(verify_p256_tx(&[0x55; 32], &sig, &e.proof), Err(SigError::Invalid), "another txId");
        let mut bad = sig;
        bad[40] ^= 1;
        assert_eq!(verify_p256_tx(&id, &bad, &e.proof), Err(SigError::Invalid), "tampered s");
        let mut high = sig;
        high[32..].copy_from_slice(&{
            // n - s: the other encoding of the same signature
            let mut out = [0u8; 32];
            let mut borrow = 0i32;
            for i in (0..32).rev() {
                let v = P256_N[i] as i32 - sig[32 + i] as i32 - borrow;
                borrow = (v < 0) as i32;
                out[i] = (v + 256 * borrow) as u8;
            }
            out
        });
        assert_eq!(verify_p256_tx(&id, &high, &e.proof), Err(SigError::HighS), "high s (0x0202)");
        let mut zero_r = sig;
        zero_r[..32].fill(0);
        assert_eq!(verify_p256_tx(&id, &zero_r, &e.proof), Err(SigError::Invalid), "r = 0");
        assert_eq!(verify_p256_tx(&id, &sig, &e.proof[..32]), Err(SigError::KeyDesc), "32 bytes of key");
        let mut bad_prefix = e.proof.clone();
        bad_prefix[0] = 4;
        assert_eq!(verify_p256_tx(&id, &sig, &bad_prefix), Err(SigError::KeyDesc), "prefix 4");
        assert_eq!((SigError::HighS.code(), SigError::Invalid.code(), SigError::KeyDesc.code()), (0x0202, 0x0201, 0x0215));
    }

    #[test]
    fn scalar_ranges() {
        let one = {
            let mut x = [0u8; 32];
            x[31] = 1;
            x
        };
        let rs = |r: &[u8; 32], s: &[u8; 32]| {
            let mut o = [0u8; 64];
            o[..32].copy_from_slice(r);
            o[32..].copy_from_slice(s);
            o
        };
        assert_eq!(check_p256_scalars(&rs(&one, &one)), Ok(()));
        assert_eq!(check_p256_scalars(&rs(&one, &P256_HALF_N)), Ok(()));
        assert_eq!(check_p256_scalars(&rs(&one, &P256_N)), Err(SigError::HighS));
        assert_eq!(check_p256_scalars(&rs(&P256_N, &one)), Err(SigError::Invalid));
        assert_eq!(check_p256_scalars(&rs(&[0; 32], &one)), Err(SigError::Invalid));
        assert_eq!(check_p256_scalars(&rs(&one, &[0; 32])), Err(SigError::Invalid));
    }

    #[test]
    fn the_approval_is_one_transactions_and_one_fees() {
        let (n, tx) = ([0x25; 32], [0x11; 32]);
        let d = approval_digest(&n, &tx, 100);
        assert_ne!(d, approval_digest(&n, &[0x12; 32], 100));
        assert_ne!(d, approval_digest(&n, &tx, 101));
        assert_ne!(d, approval_digest(&[0x26; 32], &tx, 100));
    }
}
