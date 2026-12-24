//! 0x1004 PROVIDER_REGISTER, 0x1005 PROVIDER_UPDATE and 0x1009 SERVING_GRANT (the AI row, rule 10+): step-6 checks, handlers and the three records (Provider 0x1202, ServingKey 0x1203, ServingKeyOwner 0x1211).
//!
//! Source: the official 6529 Validator 0.31.18 (https://github.com/6529-Collections/6529-validator, commit bd0c606, Apache-2.0, Copyright 6529 Collections), re-expressed here, not copied:
//! `chain-tx/src/ai_ops.rs` (bodies, `check_register`, `check_update`, `check_grant`, `is_contact`, `pop_digest`), `chain-tx/src/work/ai.rs` (prices), `chain-exec/src/handlers/ai.rs` (`register`, `update`, `grant`),
//! `chain-exec/src/typed/ai.rs` (the records), `chain-tx/src/sig.rs` (`verify_ed25519` under ZIP-215, `is_canonical_secp256k1`).
//! Status: compared with the official handlers on made-up inputs (`tests/official_cases.rs`); the real blocks 60,141 (REGISTER), 60,169 (SERVING_GRANT, own form), 63,323 / 63,337 (UPDATE), 63,359, 63,379 carry them.
//! Not modelled (a named `Gap`, never a guess): the signed form of SERVING_GRANT past its time checks (it reads `RandaoMix[anchorEpoch]` of the registration tree and the epoch clock, which this executor does not hold),
//! and a Provider bond record at rule 19 (`ai_payments::accounting`).
use super::check::{Chk, BOUND, CID, ENUM, FIELD};
use super::member::numbers_assign;
use super::rec::*;
use super::{Body, Exec, Res, R};
use crate::hash::B32;

const N_PROVIDER: u8 = 11;
const ACTIVE: u8 = 1;
const PAUSED: u8 = 2;
const HOUR_MS: u64 = 3_600_000;
const MAX_GRANT_POST_MS: u64 = 7 * 24 * HOUR_MS;
const MAX_KEY_INDEXES: u32 = 65_535;
/// Case of SERVING_GRANT's body: the signed form (1), the own form (2).
pub const CASE_POST: u128 = 1;
pub const CASE_OWN: u128 = 2;
// prices (official `work::ai`)
const PRESENT_READ: u64 = 3_700;
const GRANT_PER_KEY: u64 = 6_000;
const ED25519_SIG_WORK: u64 = 20_000;

fn d(f: u32, i: u32) -> u32 { (f << 16) | i }
fn e<T>(code: u16, f: u32, i: u32) -> Result<T, (u16, u32)> { Err((code, d(f, i))) }

pub fn provider_key(pid: &B32) -> Vec<u8> { key(0x1202, &[pid]) }
pub fn serving_key_key(pid: &B32, idx: u16) -> Vec<u8> { key(0x1203, &[pid, &idx.to_be_bytes()]) }
pub fn owner_key(pk: &B32) -> Vec<u8> { key(0x1211, &[pk]) }

#[derive(Clone, Debug, PartialEq)]
pub struct Provider {
    pub version: u32,
    pub status: u8,
    pub offers: u8,
    pub classes: u8,
    pub doc_cid: Vec<u8>,
    pub doc_hash: B32,
    pub contact: Vec<Vec<u8>>,
    pub grant_version: u64,
    pub registered_at: u64,
    pub next_key_index: u16,
    pub keys: Vec<u16>,
}
impl Provider {
    pub fn enc(&self) -> Vec<u8> {
        let mut w = W::rec(0x1202).u32(self.version).u8(self.status).u8(self.offers).u8(self.classes).bytes(&self.doc_cid).raw(&self.doc_hash).u32(self.contact.len() as u32);
        for c in &self.contact { w = w.bytes(c); }
        w = w.u64(self.grant_version).u64(self.registered_at).u16(self.next_key_index).u32(self.keys.len() as u32);
        for k in &self.keys { w = w.u16(*k); }
        w.done()
    }
    pub fn dec(v: &[u8]) -> Option<Provider> {
        let mut r = Rd::val(v)?;
        let (version, status, offers, classes) = (r.u32()?, r.u8()?, r.u8()?, r.u8()?);
        let doc_cid = r.bytes()?;
        let doc_hash: B32 = r.take(32)?.try_into().ok()?;
        let n = r.u32()?;
        let mut contact = vec![];
        for _ in 0..n { contact.push(r.bytes()?); }
        let (grant_version, registered_at, next_key_index) = (r.u64()?, r.u64()?, r.u16()?);
        let m = r.u32()?;
        let mut keys = vec![];
        for _ in 0..m { keys.push(r.u16()?); }
        Some(Provider { version, status, offers, classes, doc_cid, doc_hash, contact, grant_version, registered_at, next_key_index, keys })
    }
}

// ---------------------------------------------------------------------------------------------- step 6

/// `is_contact`: one of the five multiaddr forms (onion3 39 bytes, ip4/tcp 8, ip6/tcp 20, ip4/udp/quic-v1 11, ip6/udp/quic-v1 23), each port above 0, nothing after.
pub fn is_contact(c: &[u8]) -> bool {
    let port = |hi: u8, lo: u8| (hi, lo) != (0, 0);
    if let Some(rest) = c.strip_prefix(&[0xbd, 0x03]) {
        return match rest { [.., 3, hi, lo] if rest.len() == 37 => port(*hi, *lo), _ => false };
    }
    let (address, rest) = match c.split_first() { Some((&0x04, rest)) => (4, rest), Some((&0x29, rest)) => (16, rest), _ => return false };
    match rest.get(address..) {
        Some([0x06, hi, lo]) => port(*hi, *lo),
        Some([u0, u1, hi, lo, q0, q1]) => [*u0, *u1] == [0x91, 0x02] && port(*hi, *lo) && [*q0, *q1] == [0xcd, 0x03],
        _ => false,
    }
}

/// `check_record_fields`: `offers`, `classes`, `docCid`, `docHash` from field number `first`.
fn check_record_fields(offers: u8, classes: u8, doc_cid: &[u8], doc_hash: &B32, first: u32) -> Chk {
    if offers == 0 || offers & !0x1f != 0 { return e(FIELD, first, 0); }
    if classes & !0x0f != 0 || (classes != 0) != (offers & 1 != 0) { return e(FIELD, first + 1, 0); }
    if !(doc_cid.is_empty() || super::check::is_cid(doc_cid)) { return e(CID, first + 2, 0); }
    if (*doc_hash == [0u8; 32]) != doc_cid.is_empty() { return e(FIELD, first + 3, 0); }
    Ok(())
}
fn check_contacts(contact: &[Vec<u8>], field: u32) -> Chk {
    if contact.is_empty() || contact.len() > 3 { return e(BOUND, field, 0); }
    for (i, c) in contact.iter().enumerate() {
        if !is_contact(c) || contact[..i].contains(c) { return e(FIELD, field, i as u32 + 1); }
    }
    Ok(())
}
fn contacts(b: &Body) -> Vec<Vec<u8>> { b.raw_arr("contact").iter().map(|v| Body(v).as_bytes()).collect() }

pub fn check_register(b: &Body) -> Chk {
    check_record_fields(b.u("offers") as u8, b.u("classes") as u8, &b.bytes("docCid"), &b.b32("docHash"), 1)?;
    check_contacts(&contacts(b), 5)
}
pub fn check_update(b: &Body) -> Chk {
    if b.u("expectedVersion") == 0 { return e(BOUND, 1, 0); }
    check_record_fields(b.u("offers") as u8, b.u("classes") as u8, &b.bytes("docCid"), &b.b32("docHash"), 2)?;
    if b.u("pause") > 2 { return e(ENUM, 6, 0); }
    check_contacts(&contacts(b), 7)
}
/// `ed25519_check::enrollable` (decompresses, re-encodes to itself, not of small order).
fn enrollable(k: &B32) -> bool { crate::ed25519_check::enrollable(k) }
fn is_canonical_secp256k1(sig: &[u8]) -> bool {
    const N: [u8; 32] = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41];
    const HALF: [u8; 32] = [0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x5d, 0x57, 0x6e, 0x73, 0x57, 0xa4, 0x50, 0x1d, 0xdf, 0xe9, 0x2f, 0x46, 0x68, 0x1b, 0x20, 0xa0];
    let in_range = |x: &[u8]| x.iter().any(|&b| b != 0) && x < &N[..];
    (sig[64] == 27 || sig[64] == 28) && sig[32..64] <= HALF[..] && in_range(&sig[..32]) && in_range(&sig[32..64])
}
/// SERVING_GRANT step 6 (`check_grant`), both cases. The body carries its `case` as the first field.
pub fn check_grant(b: &Body, h: &super::check::Hdr) -> Chk {
    let own = b.u("case") == CASE_OWN;
    let account = b.addr("account");
    if account == [0u8; 20] || (own && h.key_id != addr_word(&account)) { return e(FIELD, 1, 0); }
    if b.u("authVersion") == 0 { return e(BOUND, 2, 0); }
    let keys: Vec<B32> = b.raw_arr("keys").iter().map(|v| Body(v).as_b32()).collect();
    for (i, k) in keys.iter().enumerate() {
        if !enrollable(k) || keys[..i].contains(k) { return e(FIELD, 3, i as u32 + 1); }
    }
    let proofs: Vec<Vec<u8>> = b.raw_arr("keyProofs").iter().map(|v| Body(v).as_bytes()).collect();
    if proofs.len() > keys.len() { return e(FIELD, 4, 0); }
    if let Some(j) = proofs.iter().position(|p| p.len() != 64) { return e(BOUND, 4, j as u32 + 1); }
    if b.u("keyCount") as usize != keys.len() { return e(FIELD, 5, 0); }
    if own {
        if b.u("postBeforeSeconds") != b.u("postBefore") / 1_000 { return e(FIELD, 7, 0); }
    } else {
        let sig = b.bytes("signature");
        if sig.len() != 65 { return e(BOUND, 9, 0); }
        if !is_canonical_secp256k1(&sig) { return e(FIELD, 9, 0); }
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------- handlers

/// `H("6529.AI.ServingKeyPoP.v1", registryDomain, networkId, publicKey, account)` (`ai_ops::pop_digest`).
pub fn pop_digest(network_id: &B32, public_key: &B32, account: &Addr) -> B32 {
    use crate::hash::{k, t};
    let registry_domain = k(&[&t("6529.RegistryDomain.v1"), &k(&[b"6529-ai"])]);
    k(&[&t("6529.AI.ServingKeyPoP.v1"), &registry_domain, network_id, public_key, &addr_word(account)])
}

fn bond_present(ex: &Exec) -> bool {
    // `ai_payments::accounting` holds at rule 19 only; a Provider bond record (0x1215, asset, provider) would refuse with 0x3013 when its status is 4+: not modelled
    ex.ctx.rules.version >= 19 && ex.st.range(key(0x1215, &[&ex.ctx.rules.asset])..).next().is_some_and(|(k, _)| k.starts_with(&key(0x1215, &[&ex.ctx.rules.asset])))
}

/// 0x1004 (`handlers::ai::register`).
pub fn register(ex: &mut Exec, b: &Body) -> R {
    let w = ex.ctx.key_id;
    let k = provider_key(&w);
    if ex.has(&k) { return super::fail(0x1003, 0); }
    let p = Provider {
        version: 1, status: ACTIVE, offers: b.u("offers") as u8, classes: b.u("classes") as u8, doc_cid: b.bytes("docCid"), doc_hash: b.b32("docHash"), contact: contacts(b),
        grant_version: 0, registered_at: ex.ctx.now_ms, next_key_index: 0, keys: vec![],
    };
    ex.put(k, p.enc());
    numbers_assign(ex, N_PROVIDER, &Z32, &w);
    Ok(())
}

/// 0x1005 (`handlers::ai::update`).
pub fn update(ex: &mut Exec, b: &Body) -> R {
    let k = provider_key(&ex.ctx.key_id);
    let Some(mut p) = ex.get(&k).and_then(|v| Provider::dec(v)) else { return super::fail(0x1002, 0) };
    if bond_present(ex) { return Err(Res::Gap("PROVIDER_UPDATE at rule 19 with a Provider bond record on the book (ai_payments::bond status is not modelled)")); }
    if p.version != b.u("expectedVersion") as u32 { return super::fail(0x1001, d(1, 0)); }
    let pause = b.u("pause") as u8;
    let to = match (pause, p.status) { (0, now) => now, (1, ACTIVE) => PAUSED, (2, PAUSED) => ACTIVE, _ => return super::fail(0x305c, d(6, 0)) };
    let (offers, classes, cid, hash, contact) = (b.u("offers") as u8, b.u("classes") as u8, b.bytes("docCid"), b.b32("docHash"), contacts(b));
    let same = offers == p.offers && classes == p.classes && cid == p.doc_cid && hash == p.doc_hash && contact == p.contact;
    if pause == 0 && same { return super::fail(0x100c, 0); }
    if p.version == u32::MAX { return super::fail(0x1008, d(1, 0)); }
    p.version += 1;
    p.status = to;
    p.offers = offers;
    p.classes = classes;
    p.doc_cid = cid;
    p.doc_hash = hash;
    p.contact = contact;
    ex.put(k, p.enc());
    Ok(())
}

/// `sig::verify_ed25519`: ZIP-215 (the cofactored equation, any encoding that decodes, canonical S).
pub fn verify_zip215(pk: &B32, msg: &[u8], sig: &[u8; 64]) -> bool {
    use curve25519_dalek::{edwards::CompressedEdwardsY, scalar::Scalar, traits::IsIdentity, EdwardsPoint};
    use sha2::{Digest, Sha512};
    let Some(s) = Option::<Scalar>::from(Scalar::from_canonical_bytes(sig[32..].try_into().unwrap())) else { return false };
    let Some(a) = CompressedEdwardsY(*pk).decompress() else { return false };
    let Some(r) = CompressedEdwardsY(sig[..32].try_into().unwrap()).decompress() else { return false };
    let mut h = Sha512::new();
    h.update(&sig[..32]);
    h.update(pk);
    h.update(msg);
    let wide: [u8; 64] = h.finalize().as_slice().try_into().unwrap();
    let kk = Scalar::from_bytes_mod_order_wide(&wide);
    (EdwardsPoint::vartime_double_scalar_mul_basepoint(&(-kk), &a, &s) - r).mul_by_cofactor().is_identity()
}

/// 0x1009 (`handlers::ai::grant`), checks 1 to 8 in order, metered as it goes.
pub fn grant(ex: &mut Exec, b: &Body) -> R {
    let own = b.u("case") == CASE_OWN;
    let keys: Vec<B32> = b.raw_arr("keys").iter().map(|v| Body(v).as_b32()).collect();
    let proofs: Vec<Vec<u8>> = b.raw_arr("keyProofs").iter().map(|v| Body(v).as_bytes()).collect();
    ex.meter_add(GRANT_PER_KEY * keys.len() as u64)?;
    // check 1
    let t = ex.ctx.now_ms;
    let post_before = b.u("postBefore") as u64;
    if post_before <= t { return super::fail(0x100e, d(6, 0)); }
    if post_before - t > MAX_GRANT_POST_MS { return super::fail(0x1006, d(6, 0)); }
    if !own {
        return Err(Res::Gap("SERVING_GRANT signed form: the anchor check reads RandaoMix[anchorEpoch] of the registration tree and the epoch clock, which this executor does not hold"));
    }
    // check 2
    let account = b.addr("account");
    let pid = addr_word(&account);
    let pk = provider_key(&pid);
    let Some(mut p) = ex.get(&pk).and_then(|v| Provider::dec(v)) else { return super::fail(0x1002, d(1, 0)) };
    if bond_present(ex) { return Err(Res::Gap("SERVING_GRANT at rule 19 with a Provider bond record on the book (ai_payments::bond status is not modelled)")); }
    // check 3
    if b.u("authVersion").checked_sub(1) != Some(p.grant_version as u128) { return super::fail(0x1001, d(2, 0)); }
    // check 5: each key no other provider's
    let mut kept: Vec<Option<u16>> = vec![];
    let mut new: Vec<B32> = vec![];
    for (i, k) in keys.iter().enumerate() {
        ex.meter_add(PRESENT_READ)?;
        let owner = ex.get(&owner_key(k)).and_then(|v| { let mut r = Rd::val(v)?; Some((r.take(32)?.to_vec(), r.u16()?)) });
        match owner {
            Some((w, _)) if w[..] != pid[..] => return super::fail(0x3008, d(3, i as u32 + 1)),
            Some((_, idx)) if p.keys.contains(&idx) => kept.push(Some(idx)),
            _ => { kept.push(None); new.push(*k); }
        }
    }
    // check 6
    if proofs.len() != new.len() { return super::fail(0x3008, d(4, 0)); }
    // check 7: the j-th proof by the j-th new key under ZIP-215
    let net = crate::hash::NETWORK_ID;
    for (j, (k, proof)) in new.iter().zip(&proofs).enumerate() {
        ex.meter_add(ED25519_SIG_WORK)?;
        let digest = pop_digest(&net, k, &account);
        let sig: Option<&[u8; 64]> = proof.as_slice().try_into().ok();
        if !sig.is_some_and(|s| verify_zip215(k, &digest, s)) { return super::fail(0x3008, d(4, j as u32 + 1)); }
    }
    // check 8
    if u32::from(p.next_key_index) + new.len() as u32 > MAX_KEY_INDEXES { return super::fail(0x1006, d(3, 0)); }
    // effects
    let hour = t / HOUR_MS;
    let mut indexes: Vec<u16> = vec![];
    for (k, slot) in keys.iter().zip(&kept) {
        if let Some(i) = slot { indexes.push(*i); continue; }
        let i = p.next_key_index;
        p.next_key_index += 1;
        ex.put(serving_key_key(&pid, i), W::rec(0x1203).raw(k).u64((hour + 2) * HOUR_MS).u64(0).done());
        ex.put(owner_key(k), W::rec(0x1211).raw(&pid).u16(i).done());
        indexes.push(i);
    }
    for i in p.keys.clone().into_iter().filter(|i| !indexes.contains(i)) {
        ex.meter_add(PRESENT_READ)?;
        let sk = serving_key_key(&pid, i);
        let Some(v) = ex.get(&sk).cloned() else { return Err(Res::State("a listed key's ServingKey record")) };
        let mut r = Rd::val(&v).ok_or(Res::State("ServingKey"))?;
        let (pubk, from) = (r.take(32).ok_or(Res::State("ServingKey"))?.to_vec(), r.u64().ok_or(Res::State("ServingKey"))?);
        ex.put(sk, W::rec(0x1203).raw(&pubk).u64(from).u64((hour + 1) * HOUR_MS).done());
    }
    indexes.sort_unstable();
    p.keys = indexes;
    p.grant_version = b.u("authVersion") as u64;
    ex.put(pk, p.enc());
    Ok(())
}

/// The keys the three handlers read: the signer's (or the grant's `account`) Provider, the PROVIDER number counter and number row, each listed key's owner row, and every ServingKey slot a retirement may read.
pub fn wants(op: u16, get: super::r7::Get, b: &Body, signer_word: &B32) -> Vec<Vec<u8>> {
    let mut w = vec![];
    match op {
        0x1004 => w.extend([provider_key(signer_word), key(0x0003, &[&[N_PROVIDER], &Z32]), key(0x0005, &[&[N_PROVIDER], &Z32, signer_word])]),
        0x1005 => w.push(provider_key(signer_word)),
        0x1009 => {
            let pid = addr_word(&b.addr("account"));
            w.push(provider_key(&pid));
            for v in b.raw_arr("keys") { w.push(owner_key(&Body(v).as_b32())); }
            if let Some(p) = get(&provider_key(&pid)).and_then(|v| Provider::dec(&v)) {
                for i in &p.keys { w.push(serving_key_key(&pid, *i)); }
            }
        }
        _ => {}
    }
    w
}
