//! 0x1405 COLLECTION_CREATE, 0x1407 WORK_CREATE, 0x1411 CLASS_ADD and 0x1410 CREATOR_ACCEPT (the 6529 NFT of rule 12: records Collection 0x1702, Work 0x1703, Covenant 0x1712, Split 0x1715, Class 0x1710),
//! their step-6 checks and handlers, for rules 12 to 18.
//!
//! Source: the official 6529 Validator 0.31.18 (https://github.com/6529-Collections/6529-validator, commit bd0c606, Apache-2.0, Copyright 6529 Collections), re-expressed here, not copied:
//! `chain-tx/src/nft_ops.rs` (bodies, `Open`, `check_collection_create`, `check_work_create`, `check_class_add`, `check_creator_accept`), `chain-tx/src/work/nft.rs` (prices), `chain-exec/src/handlers/nft.rs`
//! (`collection_create`, `work_create`, `class_add`, `creator_accept`, `refuse`, `event_root`, `in_force`), `chain-exec/src/typed/nft.rs` (the records), `chain-exec/src/heirs.rs`.
//! Status: compared with the official handlers on made-up inputs (`tests/official_cases.rs`); NOT verified on a real block unless docs/OFFICIAL-CASES.md says so. Named gaps (never a guess): rules 19 and 20 (the rights, composition and seed rows of `works::check_class`,
//! `private_identity_class` cleanups), a non-zero `collectionCreateFee` / `workCreateFee` (FEE_POOL).
//!
//! The unit ops (second half of this file): NFT_MINT 0x1408 (`handlers::nft::mint`), NFT_TRANSFER 0x1409 (`transfer`), NFT_BURN 0x140a (`burn`), RECEIPT_ACCEPT 0x1413 (`receipt_accept`, `settle`), with the records
//! Holding 0x1704, Unit 0x1711, Receipt 0x1713, ReceiptCount 0x1714, Owned 0x1716 and OriginalSeal 0x1717 (`typed/nft.rs`) and the held sends of rule 12 (a unit to an address that never signed waits in a Receipt,
//! queue item RECEIPT_END 0x0F86 at its expiry). `chain-tx/src/nft_ops.rs` (`check_mint`, `check_transfer`, `check_burn`, `check_receipt_accept`) and `work/nft.rs` (prices). Rules 12..18 only: no lots (NEW_HIGH is
//! not open), no seed, no IDENTITY binding, no gift fee. The RECEIPT_END item itself (a receipt past `receiptExpiryMs`) is `receipt_end` here, run by the expiry queue (`block_end::expiry::receipt_end`).
use super::check::{Chk, Hdr, BOUND, CID, ENUM, FIELD};
use super::member::{number_of, numbers_assign};
use super::rec::*;
use super::{fail, Body, Exec, Res, Rules, R};
use crate::hash::{k, t, u, B32};

const READ: u64 = 3_700;
const ACCEPT_OPENS: u64 = 23_900;
const REFUSE_READS: u64 = 3;
const N_COLLECTION: u8 = 20;
const N_WORK: u8 = 21;
// the rule constants of the shipped schedule (`opcase <schedule> rules`, identical over rules 12..19)
const MAX_WORK_CREATORS: usize = 16;
const MAX_WORK_CLASSES: u8 = 16;
const MAX_SPLIT_RECIPIENTS: usize = 16;
const MAX_MINT_UNITS: u64 = 16;
const MAX_WINDOW_MS: u64 = 365 * 86_400_000;
const MAX_ROYALTY_BPS: u32 = 10_000;
const DRAFT_LIFE_MS: u64 = 30 * 86_400_000;
const MAX_QUANTITY: u64 = (1 << 63) - 1;
const MAX_PER_MINT: u32 = 65_535;
const MAX_DELAY_DAYS: u8 = 30;
const POWER_LAST: u8 = 13;
const P_MINT: u8 = 1;
const P_ADD_CLASS: u8 = 2;
const P_ADD_WORK: u8 = 3;
const P_EDIT: u8 = 4;
const DRAFT: u8 = 1;
const OPEN_: u8 = 2;
const EV_CREATED: u8 = 1;
const EV_ACCEPTED: u8 = 2;
const EV_CLASS: u8 = 3;

fn d(f: u32, i: u32) -> u32 { (f << 16) | i }
fn e<T>(code: u16, f: u32, i: u32) -> Result<T, (u16, u32)> { Err((code, d(f, i))) }
fn max_amount(r: &Rules) -> u128 { r.def().map(|x| x.max_amount.parse::<u128>().unwrap_or(u128::MAX)).unwrap_or(u128::MAX) }

/// Rules 12..=20. From 19 the schedule opens more class values and rows: only the plain shapes are run there (`plain_class`), the rest is a named gap.
pub fn supported(r: &Rules) -> bool { (12..=20).contains(&r.version) }
/// `Open::of`: rule 18's `content()` set (EDIT power, PROPOSE mutability) or rule 12's.
fn content(r: &Rules) -> bool { r.version >= 18 }

// ---------------------------------------------------------------------------------------------- records
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Ban { pub power: u8, pub ends_ms: u64, pub act_by: B32, pub act_wallet: B32 }
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Collection {
    pub controller: B32, pub pending_controller: B32, pub offer_ms: u64, pub offer_wallet: B32, pub creator: B32, pub birth_currency: B32, pub born_ms: u64, pub work_count: u64,
    pub conservation_tier: u8, pub delay_days: u8, pub work_delay_max: u8, pub bans: Vec<Ban>, pub provenance_root: B32, pub metadata_cid: Vec<u8>, pub script_ref: B32, pub defaults_hash: B32,
}
impl Collection {
    pub fn enc(&self) -> Vec<u8> {
        let mut w = W::rec(0x1702).raw(&self.controller).raw(&self.pending_controller).u64(self.offer_ms).raw(&self.offer_wallet).raw(&self.creator).raw(&self.birth_currency).u64(self.born_ms).u64(self.work_count)
            .u8(self.conservation_tier).u8(self.delay_days).u8(self.work_delay_max).u32(self.bans.len() as u32);
        for b in &self.bans { w = w.u8(b.power).u64(b.ends_ms).raw(&b.act_by).raw(&b.act_wallet); }
        w.raw(&self.provenance_root).bytes(&self.metadata_cid).raw(&self.script_ref).raw(&self.defaults_hash).done()
    }
    pub fn dec(v: &[u8]) -> Option<Collection> {
        let mut r = Rd::val(v)?;
        let (controller, pending_controller, offer_ms, offer_wallet, creator, birth_currency, born_ms, work_count) = (r.b32()?, r.b32()?, r.u64()?, r.b32()?, r.b32()?, r.b32()?, r.u64()?, r.u64()?);
        let (conservation_tier, delay_days, work_delay_max) = (r.u8()?, r.u8()?, r.u8()?);
        let n = r.u32()?;
        let mut bans = vec![];
        for _ in 0..n { bans.push(Ban { power: r.u8()?, ends_ms: r.u64()?, act_by: r.b32()?, act_wallet: r.b32()? }); }
        let (provenance_root, metadata_cid, script_ref, defaults_hash) = (r.b32()?, r.bytes()?, r.b32()?, r.b32()?);
        Some(Collection { controller, pending_controller, offer_ms, offer_wallet, creator, birth_currency, born_ms, work_count, conservation_tier, delay_days, work_delay_max, bans, provenance_root, metadata_cid, script_ref, defaults_hash })
    }
}
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Rights { pub basis: u8, pub licensor: B32, pub from_ms: u64, pub to_ms: u64, pub instrument: B32, pub grants: u32, pub widen_mask: u16 }
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Work {
    pub collection_id: B32, pub maker: B32, pub controller: B32, pub pending_controller: B32, pub offer_ms: u64, pub offer_wallet: B32, pub birth_currency: B32, pub born_ms: u64, pub status: u8, pub expires_ms: u64,
    pub life_state: u8, pub creators: Vec<B32>, pub accepted: u64, pub class_count: u8, pub has_original: u8, pub unbounded_classes: u8, pub content_root: B32, pub re_edition_of: B32, pub manifest_hash: B32,
    pub content_cid: Vec<u8>, pub content_version: u32, pub storage_grade: u8, pub mutability: u8, pub next_mutability: u8, pub next_mutability_ms: u64, pub mode_act_by: B32, pub mode_act_wallet: B32,
    pub conservation_tier: u8, pub floor: u16, pub rights: Rights, pub next_grants: u32, pub next_grants_ms: u64, pub rights_act_by: B32, pub rights_act_wallet: B32, pub no_export: u8, pub provenance_root: B32,
    pub court: B32, pub attestor_set: B32, pub script_ref: B32, pub state_root: B32,
}
impl Work {
    pub fn enc(&self) -> Vec<u8> {
        let mut w = W::rec(0x1703).raw(&self.collection_id).raw(&self.maker).raw(&self.controller).raw(&self.pending_controller).u64(self.offer_ms).raw(&self.offer_wallet).raw(&self.birth_currency).u64(self.born_ms)
            .u8(self.status).u64(self.expires_ms).u8(self.life_state).u32(self.creators.len() as u32);
        for c in &self.creators { w = w.raw(c); }
        let r = &self.rights;
        w.u64(self.accepted).u8(self.class_count).u8(self.has_original).u8(self.unbounded_classes).raw(&self.content_root).raw(&self.re_edition_of).raw(&self.manifest_hash).bytes(&self.content_cid).u32(self.content_version)
            .u8(self.storage_grade).u8(self.mutability).u8(self.next_mutability).u64(self.next_mutability_ms).raw(&self.mode_act_by).raw(&self.mode_act_wallet).u8(self.conservation_tier).u16(self.floor)
            .u8(r.basis).raw(&r.licensor).u64(r.from_ms).u64(r.to_ms).raw(&r.instrument).u32(r.grants).u16(r.widen_mask)
            .u32(self.next_grants).u64(self.next_grants_ms).raw(&self.rights_act_by).raw(&self.rights_act_wallet).u8(self.no_export).raw(&self.provenance_root).raw(&self.court).raw(&self.attestor_set).raw(&self.script_ref).raw(&self.state_root).done()
    }
    pub fn dec(v: &[u8]) -> Option<Work> {
        let mut r = Rd::val(v)?;
        let (collection_id, maker, controller, pending_controller, offer_ms, offer_wallet, birth_currency, born_ms, status, expires_ms, life_state) = (r.b32()?, r.b32()?, r.b32()?, r.b32()?, r.u64()?, r.b32()?, r.b32()?, r.u64()?, r.u8()?, r.u64()?, r.u8()?);
        let n = r.u32()?;
        let mut creators = vec![];
        for _ in 0..n { creators.push(r.b32()?); }
        let (accepted, class_count, has_original, unbounded_classes, content_root, re_edition_of, manifest_hash, content_cid, content_version) = (r.u64()?, r.u8()?, r.u8()?, r.u8()?, r.b32()?, r.b32()?, r.b32()?, r.bytes()?, r.u32()?);
        let (storage_grade, mutability, next_mutability, next_mutability_ms, mode_act_by, mode_act_wallet, conservation_tier, floor) = (r.u8()?, r.u8()?, r.u8()?, r.u64()?, r.b32()?, r.b32()?, r.u8()?, r.u16()?);
        let rights = Rights { basis: r.u8()?, licensor: r.b32()?, from_ms: r.u64()?, to_ms: r.u64()?, instrument: r.b32()?, grants: r.u32()?, widen_mask: r.u16()? };
        let (next_grants, next_grants_ms, rights_act_by, rights_act_wallet, no_export, provenance_root, court, attestor_set, script_ref, state_root) = (r.u32()?, r.u64()?, r.b32()?, r.b32()?, r.u8()?, r.b32()?, r.b32()?, r.b32()?, r.b32()?, r.b32()?);
        Some(Work { collection_id, maker, controller, pending_controller, offer_ms, offer_wallet, birth_currency, born_ms, status, expires_ms, life_state, creators, accepted, class_count, has_original, unbounded_classes, content_root, re_edition_of, manifest_hash, content_cid, content_version, storage_grade, mutability, next_mutability, next_mutability_ms, mode_act_by, mode_act_wallet, conservation_tier, floor, rights, next_grants, next_grants_ms, rights_act_by, rights_act_wallet, no_export, provenance_root, court, attestor_set, script_ref, state_root })
    }
}
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Power { pub power: u8, pub holder: u8, pub rule: u8, pub threshold: u8, pub reference: B32, pub ends_ms: u64, pub act_by: B32, pub act_wallet: B32, pub standing_ends_ms: u64 }
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Covenant { pub delay_days: u8, pub powers: Vec<Power> }
impl Covenant {
    pub fn enc(&self) -> Vec<u8> {
        let mut w = W::rec(0x1712).u8(self.delay_days).u32(self.powers.len() as u32);
        for p in &self.powers { w = w.u8(p.power).u8(p.holder).u8(p.rule).u8(p.threshold).raw(&p.reference).u64(p.ends_ms).raw(&p.act_by).raw(&p.act_wallet).u64(p.standing_ends_ms); }
        w.done()
    }
    pub fn dec(v: &[u8]) -> Option<Covenant> {
        let mut r = Rd::val(v)?;
        let delay_days = r.u8()?;
        let n = r.u32()?;
        let mut powers = vec![];
        for _ in 0..n { powers.push(Power { power: r.u8()?, holder: r.u8()?, rule: r.u8()?, threshold: r.u8()?, reference: r.b32()?, ends_ms: r.u64()?, act_by: r.b32()?, act_wallet: r.b32()?, standing_ends_ms: r.u64()? }); }
        Some(Covenant { delay_days, powers })
    }
}
fn enc_split(shares: &[(u8, B32, u16)]) -> Vec<u8> {
    let mut w = W::rec(0x1715).u32(shares.len() as u32);
    for (kind, rec, bps) in shares { w = w.u8(*kind).raw(rec).u16(*bps); }
    w.done()
}
fn dec_split_len(v: &[u8]) -> Option<u32> { Rd::val(v)?.u32() }

#[path = "market.rs"]
pub mod market;

pub fn collection_key(id: &B32) -> Vec<u8> { key(0x1702, &[id]) }
pub fn work_key(id: &B32) -> Vec<u8> { key(0x1703, &[id]) }
pub fn covenant_key(id: &B32) -> Vec<u8> { key(0x1712, &[id]) }
pub fn split_key(id: &B32, kind: u8) -> Vec<u8> { key(0x1715, &[id, &[kind]]) }
pub fn class_key(id: &B32, index: u8) -> Vec<u8> { key(0x1710, &[id, &[index]]) }

/// `event_root` (rule N-E): K(T("6529.NftEvent.v1"), root, kind, timeMs, cause, a, b, n, v).
#[allow(clippy::too_many_arguments)]
fn event_root(root: &B32, kind: u8, time_ms: u64, cause: &B32, a: &B32, b: &B32, n: u64, v: u128) -> B32 {
    let mut vw = [0u8; 32];
    vw[16..].copy_from_slice(&v.to_be_bytes());
    k(&[&t("6529.NftEvent.v1"), root, &u(kind as u64), &u(time_ms), cause, a, b, &u(n), &vw])
}

// ---------------------------------------------------------------------------------------------- step 6
fn nz(x: &[u8]) -> bool { x.iter().any(|b| *b != 0) }
/// `Open::RV12` / `RV18` lists. The tier set is `[3]` (waived) at both.
fn power_open(p: u8, r: &Rules) -> bool { matches!(p, 1 | 2 | 5 | 7 | 8) || (content(r) && p == P_EDIT) }
fn is_cid(c: &[u8]) -> bool { super::check::is_cid(c) }

pub fn check_collection_create(b: &Body, _r: &Rules) -> Chk {
    if b.u("conservationTier") != 3 { return e(ENUM, 1, 0); }
    if b.u("delayDays") > MAX_DELAY_DAYS as u128 { return e(BOUND, 2, 0); }
    for (i, p) in b.raw_arr("bans").iter().enumerate() {
        let p = Body(p).as_u();
        if p == 0 || p > POWER_LAST as u128 { return e(ENUM, 3, i as u32 + 1); }
        if p == P_MINT as u128 || p == P_ADD_WORK as u128 { return e(FIELD, 3, i as u32 + 1); }
    }
    let cid = b.bytes("metadataCid");
    if !(cid.is_empty() || is_cid(&cid)) { return e(CID, 4, 0); }
    Ok(())
}

fn shares_of(b: &Body, name: &str) -> Vec<(u8, B32, u16)> { b.arr(name).iter().map(|s| (s.u("recipientKind") as u8, s.b32("recipient"), s.u("bps") as u16)).collect() }
fn check_split(shares: &[(u8, B32, u16)], f: u32) -> Chk {
    if shares.len() > MAX_SPLIT_RECIPIENTS { return e(BOUND, f, 0); }
    if shares.is_empty() { return e(FIELD, f, 0); }
    for (i, s) in shares.iter().enumerate() {
        if s.0 != 2 { return e(ENUM, f, i as u32 + 1); }
        if !nz(&s.1) || word_addr(&s.1).is_none() || s.2 == 0 { return e(FIELD, f, i as u32 + 1); }
        if shares[..i].iter().any(|x| (x.0, x.1) == (s.0, s.1)) { return e(FIELD, f, i as u32 + 1); }
    }
    if shares.iter().map(|s| s.2 as u32).sum::<u32>() != 10_000 { return e(FIELD, f, 0); }
    Ok(())
}

pub fn check_work_create(b: &Body, r: &Rules) -> Chk {
    if b.u("hasController") > 1 { return e(ENUM, 2, 0); }
    let creators: Vec<B32> = b.raw_arr("creators").iter().map(|v| Body(v).as_b32()).collect();
    if creators.len() > MAX_WORK_CREATORS { return e(BOUND, 3, 0); }
    if creators.is_empty() { return e(FIELD, 3, 0); }
    for (i, c) in creators.iter().enumerate() {
        if !nz(c) || creators[..i].contains(c) { return e(FIELD, 3, i as u32 + 1); }
    }
    if !nz(&b.b32("contentRoot")) { return e(FIELD, 4, 0); }
    if !nz(&b.b32("manifestHash")) { return e(FIELD, 5, 0); }
    let cid = b.bytes("contentCid");
    if !(cid.is_empty() || is_cid(&cid)) { return e(CID, 6, 0); }
    if !matches!(b.u("storageGrade"), 1 | 2) { return e(ENUM, 7, 0); }
    let mutability = b.u("mutability") as u8;
    if !(mutability == 1 || (content(r) && mutability == 3)) { return e(ENUM, 8, 0); }
    let powers: Vec<(u8, u8, u8)> = b.arr("powers").iter().map(|p| (p.u("power") as u8, p.u("holder") as u8, p.u("rule") as u8)).collect();
    if mutability == 3 && !powers.iter().any(|p| p.0 == P_EDIT) { return e(FIELD, 8, 0); }
    let t = b.u("conservationTier") as u8;
    if t > 3 { return e(ENUM, 9, 0); }
    if nz(&b.b32("collectionId")) {
        if t != 0 { return if t == 3 { e(FIELD, 9, 0) } else { e(ENUM, 9, 0) }; }
    } else if (if t == 0 { 2 } else { t }) != 3 { return e(ENUM, 9, 0); }
    let floor = b.u("floor") as u16;
    const STORAGE_WAIVED: u16 = 1 << 15;
    const BODY_BITS: u16 = 0b11 | (0b11 << 2) | (0b11 << 6) | STORAGE_WAIVED;
    if floor & STORAGE_WAIVED != 0 { return e(ENUM, 10, 0); }
    if floor & !BODY_BITS != 0 || [0u16, 1, 3].iter().any(|i| (floor >> (2 * i)) & 0b11 == 0b11) { return e(FIELD, 10, 0); }
    let rt = Body(b.f("rights"));
    let (basis, from, to, widen) = (rt.u("basis"), rt.u("fromMs"), rt.u("toMs"), rt.u("widenMask"));
    if !(1..=6).contains(&basis) { return e(ENUM, 11, 0); }
    if to != 0 && to <= from { return e(FIELD, 11, 0); }
    if widen != 0 && !powers.iter().any(|p| p.0 == 8) { return e(FIELD, 11, 0); }
    for (i, p) in powers.iter().enumerate() {
        let at = i as u32 + 1;
        if p.0 == 0 || p.0 > POWER_LAST { return e(ENUM, 12, at); }
        if p.0 == P_ADD_WORK { return e(FIELD, 12, at); }
        if !power_open(p.0, r) || !matches!(p.1, 1 | 2) || !matches!(p.2, 0 | 1) { return e(ENUM, 12, at); }
        let pair_ok = match p.1 { 1 => p.2 != 0, 2 => p.2 == 0 && b.u("hasController") == 1, _ => p.2 == 0 };
        let mode_ok = p.0 != P_EDIT || mutability == 3;
        if !pair_ok || !mode_ok || powers[..i].iter().any(|x| x.0 == p.0) { return e(FIELD, 12, at); }
    }
    if !powers.iter().any(|p| p.0 == P_MINT) { return e(FIELD, 12, 0); }
    if b.u("delayDays") > MAX_DELAY_DAYS as u128 { return e(BOUND, 13, 0); }
    check_split(&shares_of(b, "primarySplit"), 14)?;
    check_split(&shares_of(b, "resaleSplit"), 15)?;
    if b.u("noExport") > 1 { return e(ENUM, 16, 0); }
    Ok(())
}

pub fn check_class_add(b: &Body, r: &Rules) -> Chk {
    let (role, variation, supply, numbering, binding, sale) = (b.u("role") as u8, b.u("variation") as u8, b.u("supplyRule") as u8, b.u("numbering") as u8, b.u("binding") as u8, b.u("saleHandler") as u8);
    let at_mint = numbering == 2;
    let (cap, start, end, upa, price, gift, gift_fee, floor, pmm) = (b.u("cap"), b.u("startMs") as u64, b.u("endMs") as u64, b.u("unitsPerAward"), b.u("price"), b.u("giftRule") as u8, b.u("giftFee"), b.u("saleFloor"), b.u("perMintMax"));
    let amax = max_amount(r);
    if !nz(&b.b32("workId")) { return e(FIELD, 1, 0); }
    if !(1..=8).contains(&role) { return e(ENUM, 2, 0); }
    if variation != 1 { return e(ENUM, 3, 0); }
    if supply != 1 { return e(ENUM, 4, 0); }
    if cap > MAX_QUANTITY as u128 { return e(BOUND, 5, 0); }
    let window_ok = (start == 0 && end == 0) || (start < end && end - start <= MAX_WINDOW_MS);
    if !window_ok { return e(BOUND, 7, 0); }
    if upa > MAX_QUANTITY as u128 || (at_mint && upa > MAX_MINT_UNITS as u128) { return e(BOUND, 9, 0); }
    if !matches!(numbering, 1 | 2) { return e(ENUM, 10, 0); }
    if binding != 1 { return e(ENUM, 11, 0); }
    if sale != 0 { return e(ENUM, 12, 0); }
    if price > amax { return e(BOUND, 13, 0); }
    if gift != 1 { return e(ENUM, 14, 0); }
    if gift_fee > amax { return e(BOUND, 15, 0); }
    if floor > amax { return e(BOUND, 16, 0); }
    let rs = Body(b.f("resale"));
    let (base, rate, prate, minps, maxps, term) = (rs.u("base") as u8, rs.u("rateBps") as u32, rs.u("priceRateBps") as u32, rs.u("minPerSale"), rs.u("maxPerSale"), rs.u("termEndMs"));
    if !matches!(base, 0..=2) { return e(ENUM, 17, 0); }
    if rate + prate > MAX_ROYALTY_BPS || minps > amax || maxps > amax { return e(BOUND, 17, 0); }
    if pmm > MAX_PER_MINT as u128 || (at_mint && pmm > MAX_MINT_UNITS as u128) || price.checked_mul(pmm).is_none_or(|p| p > amax) { return e(BOUND, 18, 0); }
    // the FIXED row of the matrix, in column order
    if cap < 1 { return e(FIELD, 5, 0); }
    if start != 0 || end != 0 { return if start == 0 { e(FIELD, 7, 0) } else { e(FIELD, 6, 0) }; }
    if nz(&b.b32("decisionId")) { return e(FIELD, 8, 0); }
    if upa != 0 { return e(FIELD, 9, 0); }
    if price != 0 { return e(FIELD, 13, 0); }
    if pmm != 0 { return e(FIELD, 18, 0); }
    // the pairs
    if role == 1 {
        if cap != 1 { return e(FIELD, 5, 0); }
        if numbering != 2 { return e(FIELD, 10, 0); }
    }
    if role == 8 { return e(FIELD, 4, 0); }
    if gift_fee != 0 { return e(FIELD, 15, 0); }
    if floor != 0 { return e(FIELD, 16, 0); }
    match base {
        0 => if rate != 0 || prate != 0 || minps != 0 || maxps != 0 || term != 0 { return e(FIELD, 17, 0); },
        1 => if rate < 1 || prate != 0 { return e(FIELD, 17, 0); },
        _ => if rate < 1 { return e(FIELD, 17, 0); },
    }
    if maxps != 0 && minps > maxps { return e(FIELD, 17, 0); }
    Ok(())
}

pub fn check_creator_accept(b: &Body) -> Chk {
    if !nz(&b.b32("workId")) { return e(FIELD, 1, 0); }
    if !nz(&b.b32("manifestHash")) { return e(FIELD, 2, 0); }
    if b.u("classCount") == 0 { return e(BOUND, 3, 0); }
    if b.u("accept") > 1 { return e(ENUM, 5, 0); }
    Ok(())
}

pub fn check(_h: &Hdr, op: u16, b: &Body, r: &Rules) -> Chk {
    if !supported(r) { return Err((0xffff, 0)); }
    match op {
        0x1405 => check_collection_create(b, r),
        0x1407 => check_work_create(b, r),
        0x1411 => check_class_add(b, r),
        0x1410 => check_creator_accept(b),
        0x1408 => check_mint(b, r),
        0x1409 => check_transfer(b, r),
        0x140a => check_burn(b),
        0x1413 => check_receipt_accept(b, r),
        _ => Err((0xffff, 0)),
    }
}

// ---------------------------------------------------------------------------------------------- handlers
fn signer(ex: &Exec) -> Result<(), Res> {
    if ex.ctx.actor_tag == 1 { Ok(()) } else { Err(Res::Internal("a signer step 5 refuses for a 6529 NFT operation")) }
}
fn gap_fee(ex: &Exec) -> R {
    // `collectionCreateFee` and `workCreateFee` are 0 at every rule 12..19 (`opcase <schedule> rules`)
    let _ = ex;
    Ok(())
}
fn retired(ex: &Exec, birth: &B32) -> bool { *birth != ex.ctx.rules.asset }
fn heirs(ex: &Exec) -> bool { ex.ctx.rules.def().is_some_and(|x| x.heirs) }
fn merged_from(ex: &Exec, p: &B32) -> Vec<B32> { ex.principal(p).map(|x| x.merged_from).unwrap_or_default() }
fn acts_for(ex: &Exec, p: &B32, x: &B32) -> bool {
    if !nz(x) || !nz(p) { return false; }
    if x == p { return true; }
    heirs(ex) && merged_from(ex, p).contains(x)
}
/// `heirs::heir`: follows `mergedInto` at most 3 steps; returns the heir and the number of Principal reads.
fn heir(ex: &Exec, x: &B32) -> Result<(B32, u64), Res> {
    let mut q = *x;
    for step in 0..3u64 {
        let into = ex.principal(&q).and_then(|p| p.merged_into).unwrap_or(Z32);
        if into == Z32 { return Ok((q, step + 1)); }
        q = into;
    }
    Err(Res::Internal("an heir past two steps of mergedInto"))
}
fn creator_ok(ex: &Exec, c: &B32) -> bool { ex.principal(c).is_some_and(|p| matches!(p.status, 1 | 2) && matches!(p.kind, 1 | 2)) }
fn load_work(ex: &Exec, id: &B32, field: u32) -> Result<Work, Res> {
    match ex.get(&work_key(id)) {
        None => fail(0x1002, d(field, 0)),
        Some(v) => Work::dec(v).ok_or(Res::State("a Work that does not decode")),
    }
}
fn load_collection(ex: &Exec, id: &B32) -> Result<Collection, Res> { ex.get(&collection_key(id)).and_then(|v| Collection::dec(v)).ok_or(Res::State("a work's collection")) }
fn load_covenant(ex: &Exec, id: &B32) -> Result<Covenant, Res> { ex.get(&covenant_key(id)).and_then(|v| Covenant::dec(v)).ok_or(Res::State("a work's covenant")) }
/// `in_force`: the covenant lists the power, neither ending is reached, and the collection has no ban of it that holds by `tau`.
fn in_force<'a>(cov: &'a Covenant, coll: Option<&Collection>, power: u8, tau: u64) -> Option<&'a Power> {
    let p = cov.powers.iter().find(|x| x.power == power)?;
    let reached = |ends: u64| ends != 0 && tau >= ends;
    if reached(p.ends_ms) || reached(p.standing_ends_ms) { return None; }
    if coll.is_some_and(|c| c.bans.iter().any(|b| b.power == power && b.ends_ms <= tau)) { return None; }
    Some(p)
}
fn holder_principal(p: &Power, w: &Work) -> B32 {
    match (p.holder, p.rule) { (1, 1) => w.creators.first().copied().unwrap_or(Z32), (2, _) => w.controller, _ => Z32 }
}

/// 0x1405 (`handlers::nft::collection_create`).
pub fn collection_create(ex: &mut Exec, b: &Body) -> R {
    signer(ex)?;
    gap_fee(ex)?;
    let (p, tau) = (ex.ctx.principal, ex.ctx.now_ms);
    let id = super::ids::object_id(&ex.ctx.tx_id, 0, 0x1702);
    let wallet = addr_word(&ex.ctx.actor);
    let bans = b.raw_arr("bans").iter().map(|v| Ban { power: Body(v).as_u() as u8, ends_ms: tau, act_by: p, act_wallet: wallet }).collect();
    let c = Collection {
        controller: p, creator: p, birth_currency: ex.ctx.rules.asset, born_ms: tau, conservation_tier: b.u("conservationTier") as u8, delay_days: b.u("delayDays") as u8, bans,
        provenance_root: event_root(&Z32, EV_CREATED, tau, &ex.ctx.tx_id, &p, &Z32, 0, 0), metadata_cid: b.bytes("metadataCid"), ..Collection::default()
    };
    ex.put(collection_key(&id), c.enc());
    numbers_assign(ex, N_COLLECTION, &Z32, &id);
    Ok(())
}

/// 0x1407 (`handlers::nft::work_create`).
pub fn work_create(ex: &mut Exec, b: &Body) -> R {
    signer(ex)?;
    let creators: Vec<B32> = b.raw_arr("creators").iter().map(|v| Body(v).as_b32()).collect();
    let (primary, resale) = (shares_of(b, "primarySplit"), shares_of(b, "resaleSplit"));
    let (cid, rid) = (b.b32("collectionId"), b.b32("reEditionOf"));
    // the body's reads, before the first of them (`work_create_extra`)
    ex.meter_add(READ * (creators.len() as u64 + (primary.len() + resale.len()) as u64 + u64::from(nz(&cid)) + u64::from(nz(&rid))))?;
    let (p, tau) = (ex.ctx.principal, ex.ctx.now_ms);
    let powers: Vec<(u8, u8, u8)> = b.arr("powers").iter().map(|x| (x.u("power") as u8, x.u("holder") as u8, x.u("rule") as u8)).collect();
    let coll = if !nz(&cid) { None } else {
        let c = match ex.get(&collection_key(&cid)) { None => return fail(0x1002, d(1, 0)), Some(v) => Collection::dec(v).ok_or(Res::State("a Collection that does not decode"))? };
        if retired(ex, &c.birth_currency) { return fail(0x3411, d(1, 0)); }
        if !acts_for(ex, &p, &c.controller) { return fail(0x1004, d(1, 0)); }
        if c.bans.iter().any(|x| x.power == P_ADD_WORK) { return fail(0x3404, d(1, 0)); }
        if let Some(i) = powers.iter().position(|t| c.bans.iter().any(|x| x.power == t.0)) { return fail(0x3413, d(12, i as u32 + 1)); }
        Some(c)
    };
    if b.u("hasController") != 1 && creators.first() != Some(&p) { return fail(0x1004, d(3, 0)); }
    for (i, c) in creators.iter().enumerate() {
        if !creator_ok(ex, c) { return fail(0x100f, d(3, i as u32 + 1)); }
    }
    let tier = match (&coll, b.u("conservationTier") as u8) { (Some(c), _) => c.conservation_tier, (None, 0) => 2, (None, t) => t };
    let floor = b.u("floor") as u16;
    let floor_ok = if tier == 3 { floor == 0 } else { [0u16, 1, 3].iter().all(|i| (floor >> (2 * i)) & 0b11 != 0) };
    if !floor_ok { return fail(0x3422, d(10, 0)); }
    for (f, shares) in [(14, &primary), (15, &resale)] {
        for (i, s) in shares.iter().enumerate() {
            let signed = word_addr(&s.1).is_some_and(|a| ex.has(&key(0x0904, &[&a])));
            if !signed { return fail(0x3425, d(f, i as u32 + 1)); }
        }
    }
    if nz(&rid) {
        let first = load_work(ex, &rid, 17)?;
        if first.status != OPEN_ { return fail(0x3410, d(17, 0)); }
        if retired(ex, &first.birth_currency) { return fail(0x3411, d(17, 0)); }
        if first.content_root != b.b32("contentRoot") { return fail(0x341c, d(17, 0)); }
    }
    gap_fee(ex)?;
    let id = super::ids::object_id(&ex.ctx.tx_id, 0, 0x1703);
    let rt = Body(b.f("rights"));
    let manifest = b.b32("manifestHash");
    let work = Work {
        collection_id: cid, maker: p, controller: if b.u("hasController") == 1 { p } else { Z32 }, birth_currency: ex.ctx.rules.asset, born_ms: tau, status: DRAFT, expires_ms: tau.checked_add(DRAFT_LIFE_MS).ok_or(Res::Internal("a draft's end past 2^64 ms"))?,
        creators, content_root: b.b32("contentRoot"), re_edition_of: rid, manifest_hash: manifest, content_cid: b.bytes("contentCid"), content_version: 1, storage_grade: b.u("storageGrade") as u8, mutability: b.u("mutability") as u8,
        conservation_tier: tier, floor: floor | ((1 << 4) | (1 << 8)),
        rights: Rights { basis: rt.u("basis") as u8, licensor: rt.b32("licensor"), from_ms: rt.u("fromMs") as u64, to_ms: rt.u("toMs") as u64, instrument: rt.b32("instrument"), grants: rt.u("grants") as u32, widen_mask: rt.u("widenMask") as u16 },
        no_export: b.u("noExport") as u8, provenance_root: event_root(&Z32, EV_CREATED, tau, &ex.ctx.tx_id, &p, &manifest, 0, 0), ..Work::default()
    };
    ex.put(work_key(&id), work.enc());
    let cov = Covenant { delay_days: b.u("delayDays") as u8, powers: powers.iter().map(|t| Power { power: t.0, holder: t.1, rule: t.2, ..Power::default() }).collect() };
    ex.put(covenant_key(&id), cov.enc());
    ex.put(split_key(&id, 1), enc_split(&primary));
    ex.put(split_key(&id, 2), enc_split(&resale));
    Ok(())
}

/// 0x1411 (`handlers::nft::class_add`).
pub fn class_add(ex: &mut Exec, b: &Body) -> R {
    signer(ex)?;
    let (p, tau) = (ex.ctx.principal, ex.ctx.now_ms);
    let wid = b.b32("workId");
    let mut work = load_work(ex, &wid, 1)?;
    if retired(ex, &work.birth_currency) { return fail(0x3411, d(1, 0)); }
    let coll = if nz(&work.collection_id) { Some(load_collection(ex, &work.collection_id)?) } else { None };
    let cov = load_covenant(ex, &wid)?;
    let draft = work.status == DRAFT;
    if ex.ctx.rules.version >= 19 && b.u("variation") as u8 == VARIATION_SEEDED { return Err(Res::Gap("CLASS_ADD of a seeded class under rule 19 or later")); }
    if draft {
        if !acts_for(ex, &p, &work.maker) { return fail(0x1004, d(1, 0)); }
    } else {
        let holder = in_force(&cov, coll.as_ref(), P_ADD_CLASS, tau).map(|x| holder_principal(x, &work));
        if !acts_for(ex, &p, &holder.unwrap_or(Z32)) { return fail(0x3412, d(1, 0)); }
    }
    if work.class_count >= MAX_WORK_CLASSES { return fail(0x1006, d(1, 0)); }
    let role = b.u("role") as u8;
    if role == 1 && work.has_original != 0 { return fail(0x341d, d(2, 0)); }
    // supply FIXED only (step 6 refused every other value); 7 and 8 read values rule 12 does not open
    if draft && tau >= work.expires_ms { return fail(0x3424, d(1, 0)); }
    if in_force(&cov, coll.as_ref(), P_MINT, tau).is_none() { return fail(0x3412, d(1, 0)); }
    let class_index = work.class_count + 1;
    let rs = Body(b.f("resale"));
    let class = W::rec(0x1710).u8(role).u8(b.u("variation") as u8).u8(b.u("supplyRule") as u8).u64(b.u("cap") as u64).u64(0).u64(0).u64(0).u64(0).u64(b.u("startMs") as u64).u64(b.u("endMs") as u64).u32(b.u("perMintMax") as u32)
        .u64(0).raw(&Z32).raw(&Z32).raw(&b.b32("decisionId")).u64(b.u("unitsPerAward") as u64).u8(b.u("numbering") as u8).u8(b.u("binding") as u8).u64(0).raw(&Z32).u8(0).u8(b.u("saleHandler") as u8)
        .u128(b.u("price")).raw(&Z32).u64(0).u8(b.u("giftRule") as u8).u128(b.u("giftFee")).u128(b.u("saleFloor"))
        .u8(rs.u("base") as u8).u16(rs.u("rateBps") as u16).u16(rs.u("priceRateBps") as u16).u128(rs.u("minPerSale")).u128(rs.u("maxPerSale")).u64(rs.u("termEndMs") as u64).u8(0)
        .u8(0).u16(0).u16(0).u128(0).u128(0).u64(0).u8(0).u64(0).raw(&Z32).raw(&Z32).u128(0).u128(0).u128(0).u128(0).u64(0).u16(0).u128(0).raw(&Z32).u128(0).u8(0).raw(&Z32).done();
    ex.put(class_key(&wid, class_index), class);
    work.class_count = class_index;
    if role == 1 { work.has_original = 1; }
    if draft { work.accepted = 0; }
    work.provenance_root = event_root(&work.provenance_root, EV_CLASS, tau, &ex.ctx.tx_id, &Z32, &Z32, class_index as u64, 0);
    ex.put(work_key(&wid), work.enc());
    Ok(())
}

fn creator_bits(work: &Work, p: &B32, aliases: &[B32]) -> u64 {
    work.creators.iter().enumerate().filter(|(_, c)| *c == p || aliases.contains(c)).fold(0u64, |m, (i, _)| m | 1 << i)
}

/// 0x1410 (`handlers::nft::creator_accept`, `refuse`).
pub fn creator_accept(ex: &mut Exec, b: &Body) -> R {
    signer(ex)?;
    let (p, tau) = (ex.ctx.principal, ex.ctx.now_ms);
    let wid = b.b32("workId");
    let mut work = load_work(ex, &wid, 1)?;
    if work.status != DRAFT { return fail(0x3410, d(1, 0)); }
    let aliases: Vec<B32> = if heirs(ex) && nz(&p) { merged_from(ex, &p) } else { vec![] };
    if b.u("accept") == 0 {
        let named = creator_bits(&work, &p, &aliases) != 0 || work.maker == p || aliases.contains(&work.maker);
        if !named && tau < work.expires_ms { return fail(0x1004, d(1, 0)); }
        ex.meter_add(READ * (REFUSE_READS + work.class_count as u64))?;
        // rule 19 on (`handlers::nft::refuse`, `chain-tx/src/work/identity.rs::decline_extra`): the class declarations and drafts are looked up and dropped too. Only none or one class is checked against the official code.
        let v = ex.ctx.rules.version;
        if v >= 19 {
            if work.class_count > 1 { return Err(Res::Gap("CREATOR_ACCEPT refusing a draft with more than one class under rule 19 or later")); }
            ex.meter_add(READ * (5 + work.class_count as u64 * if v >= 20 { 5 } else { 3 }))?;
        }
        for i in 1..=work.class_count { ex.del(&class_key(&wid, i)); }
        ex.del(&split_key(&wid, 1));
        ex.del(&split_key(&wid, 2));
        ex.del(&covenant_key(&wid));
        ex.del(&work_key(&wid));
        return Ok(());
    }
    if retired(ex, &work.birth_currency) { return fail(0x3411, d(1, 0)); }
    if tau >= work.expires_ms { return fail(0x3424, d(1, 0)); }
    let mine = creator_bits(&work, &p, &aliases);
    if mine == 0 { return fail(0x1004, d(1, 0)); }
    if work.accepted & mine == mine { return fail(0x100c, d(1, 0)); }
    for (same, f) in [(b.b32("manifestHash") == work.manifest_hash, 2), (b.u("classCount") as u8 == work.class_count, 3), (b.u("floor") as u16 == work.floor, 4)] {
        if !same { return fail(0x1001, d(f, 0)); }
    }
    let n = work.creators.len();
    let all = if n == 64 { u64::MAX } else { (1u64 << n) - 1 };
    let accepted = work.accepted | mine;
    let mut opening = None;
    if accepted == all {
        ex.meter_add(ACCEPT_OPENS)?;
        let coll = if nz(&work.collection_id) { Some(load_collection(ex, &work.collection_id)?) } else { None };
        let cov = load_covenant(ex, &wid)?;
        let split_len = |ex: &Exec, kind: u8| ex.get(&split_key(&wid, kind)).and_then(|v| dec_split_len(v)).ok_or(Res::State("a split"));
        let (np, nr) = (split_len(ex, 1)?, split_len(ex, 2)?);
        if let Some(c) = &coll {
            if retired(ex, &c.birth_currency) { return fail(0x3411, d(1, 0)); }
            if c.bans.iter().any(|x| x.power == P_ADD_WORK) { return fail(0x3404, d(1, 0)); }
            if work.maker != c.controller && !(heirs(ex) && { let (ha, ra) = heir(ex, &work.maker)?; let (hb, rb) = heir(ex, &c.controller)?; ex.meter_add(READ * (ra + rb))?; ha == hb }) { return fail(0x1004, d(1, 0)); }
            if cov.powers.iter().any(|x| c.bans.iter().any(|y| y.power == x.power)) { return fail(0x3413, 0); }
            if c.work_count >= u32::MAX as u64 { return fail(0x1006, d(1, 0)); }
        }
        if n > MAX_WORK_CREATORS || np as usize > MAX_SPLIT_RECIPIENTS || nr as usize > MAX_SPLIT_RECIPIENTS || work.class_count > MAX_WORK_CLASSES { return fail(0x1006, d(1, 0)); }
        opening = Some((coll, cov.delay_days));
    }
    let creators = work.creators.clone();
    for (i, c) in creators.iter().enumerate() {
        if mine >> i & 1 == 1 && work.accepted >> i & 1 == 0 {
            work.provenance_root = event_root(&work.provenance_root, EV_ACCEPTED, tau, &ex.ctx.tx_id, c, &work.manifest_hash, work.class_count as u64, work.floor as u128);
        }
    }
    work.accepted = accepted;
    if let Some((coll, delay)) = opening {
        work.status = OPEN_;
        work.expires_ms = 0;
        numbers_assign(ex, N_WORK, &Z32, &wid);
        if let Some(mut c) = coll {
            c.work_count += 1;
            c.work_delay_max = c.work_delay_max.max(delay);
            ex.put(collection_key(&work.collection_id), c.enc());
        }
    }
    ex.put(work_key(&wid), work.enc());
    Ok(())
}

/// The keys the four handlers read (the prefetch list of `later::wants`).
pub fn wants(op: u16, get: super::r7::Get, b: &Body, who: &B32, tx_id: &B32, signer: &Addr) -> Vec<Vec<u8>> {
    let _ = signer;
    let mut w: Vec<Vec<u8>> = vec![];
    let principal_and_aliases = |w: &mut Vec<Vec<u8>>, p: &B32| {
        w.push(key(0x0101, &[p]));
        if let Some(pr) = get(&key(0x0101, &[p])).and_then(|v| Principal::dec(&v)) { for a in &pr.merged_from { w.push(key(0x0101, &[a])); } }
    };
    let heir_chain = |w: &mut Vec<Vec<u8>>, x: &B32| {
        let mut q = *x;
        for _ in 0..3 {
            w.push(key(0x0101, &[&q]));
            match get(&key(0x0101, &[&q])).and_then(|v| Principal::dec(&v)).and_then(|p| p.merged_into) { Some(n) if n != Z32 => q = n, _ => break }
        }
    };
    match op {
        0x1405 => {
            let id = super::ids::object_id(tx_id, 0, 0x1702);
            w.extend([collection_key(&id), key(0x0003, &[&[N_COLLECTION], &Z32]), key(0x0005, &[&[N_COLLECTION], &Z32, &id])]);
        }
        0x1407 => {
            let id = super::ids::object_id(tx_id, 0, 0x1703);
            w.extend([work_key(&id), covenant_key(&id), split_key(&id, 1), split_key(&id, 2)]);
            let cid = b.b32("collectionId");
            if nz(&cid) { w.push(collection_key(&cid)); }
            principal_and_aliases(&mut w, who);
            for c in b.raw_arr("creators") { w.push(key(0x0101, &[&Body(c).as_b32()])); }
            for n in ["primarySplit", "resaleSplit"] { for s in b.arr(n) { if let Some(a) = word_addr(&s.b32("recipient")) { w.push(key(0x0904, &[&a])); } } }
            let rid = b.b32("reEditionOf");
            if nz(&rid) { w.push(work_key(&rid)); }
        }
        0x1411 | 0x1410 => {
            let wid = b.b32("workId");
            w.extend([work_key(&wid), covenant_key(&wid), split_key(&wid, 1), split_key(&wid, 2)]);
            principal_and_aliases(&mut w, who);
            if let Some(wk) = get(&work_key(&wid)).and_then(|v| Work::dec(&v)) {
                if nz(&wk.collection_id) { w.push(collection_key(&wk.collection_id)); }
                if op == 0x1410 {
                    w.extend([key(0x0003, &[&[N_WORK], &Z32]), key(0x0005, &[&[N_WORK], &Z32, &wid])]);
                    for i in 1..=wk.class_count { w.push(class_key(&wid, i)); }
                    heir_chain(&mut w, &wk.maker);
                    if let Some(c) = get(&collection_key(&wk.collection_id)).and_then(|v| Collection::dec(&v)) { heir_chain(&mut w, &c.controller); }
                } else {
                    w.push(class_key(&wid, wk.class_count + 1));
                }
            }
        }
        _ => w.extend(wants_units(op, get, b, who, tx_id, signer)),
    }
    w
}

#[allow(dead_code)]
fn unused(ex: &Exec) { let _ = number_of(ex, 0, &Z32, &Z32); }


// ======================================================================================================== the unit ops (NFT_MINT, NFT_TRANSFER, NFT_BURN, RECEIPT_ACCEPT)
const ABSENT: u64 = 2_400;
const MINT_ENTRY: u64 = 17_800;
/// `receipt_open + receipt_end` (`work::nft::receipt`) and `minter_records` (three reads), at the rule set that runs the NFT (reads 3,700 and absent 2,400).
const RECEIPT_PRICE: u64 = 63_500;
const MINTER_RECORDS: u64 = 3 * READ;
const MAX_RECEIPTS: u64 = 64;
const RECEIPT_EXPIRY_MS: u64 = 2_592_000_000;
const RECEIPT_END: u16 = 0x0F86;
const EV_MINTED: u8 = 9;
const EV_SENT: u8 = 10;
const EV_RECEIPT_OPENED: u8 = 11;
const EV_RECEIPT_TAKEN: u8 = 12;
const EV_RECEIPT_ENDED: u8 = 13;
const EV_BURNED: u8 = 14;
const SUPPLY_FIXED: u8 = 1;
const SUPPLY_DECISION: u8 = 4;
const NUM_SEEDED: u8 = 3;
const VARIATION_SEEDED: u8 = 2;
const NUM_NONE: u8 = 1;
const NUM_AT_MINT: u8 = 2;
const ROLE_ORIGINAL: u8 = 1;
const BIND_FREE: u8 = 1;
const GIFT_FREE: u8 = 1;

pub fn holding_key(wid: &B32, ci: u8, holder: &B32) -> Vec<u8> { key(0x1704, &[wid, &[ci], holder]) }
pub fn owned_key(scope: u8, id: &B32, holder: &B32) -> Vec<u8> { key(0x1716, &[&[scope], id, holder]) }
pub fn unit_key(wid: &B32, ci: u8, serial: u64) -> Vec<u8> { key(0x1711, &[wid, &[ci], &serial.to_be_bytes()]) }
pub fn receipt_key(id: &B32) -> Vec<u8> { key(0x1713, &[id]) }
pub fn receipt_count_key(side: u8, party: &B32) -> Vec<u8> { key(0x1714, &[&[side], party]) }
pub fn seal_key(creator: &B32, content_root: &B32) -> Vec<u8> { key(0x1717, &[creator, content_root]) }
fn receipt_id(tx_id: &B32, k: u32) -> B32 { super::ids::object_id(tx_id, k, 0x1713) }
fn u256(w: W, x: u128) -> W { w.raw(&[0u8; 16]).u128(x) }
fn rd_u256(r: &mut Rd) -> Option<u128> { if r.take(16)?.iter().any(|b| *b != 0) { return None; } r.u128() }

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Lot { pub quantity: u64, pub high: u128 }
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Resale { pub base: u8, pub rate_bps: u16, pub price_rate_bps: u16, pub min_per_sale: u128, pub max_per_sale: u128, pub term_end_ms: u64, pub flags: u8 }
impl Resale {
    fn put(&self, w: W) -> W { w.u8(self.base).u16(self.rate_bps).u16(self.price_rate_bps).u128(self.min_per_sale).u128(self.max_per_sale).u64(self.term_end_ms).u8(self.flags) }
    fn get(r: &mut Rd) -> Option<Resale> { Some(Resale { base: r.u8()?, rate_bps: r.u16()?, price_rate_bps: r.u16()?, min_per_sale: r.u128()?, max_per_sale: r.u128()?, term_end_ms: r.u64()?, flags: r.u8()? }) }
}
/// `Class[(workId, classIndex)]` 0x1710, whole (`typed/nft.rs` `NftClass`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Class {
    pub role: u8, pub variation: u8, pub supply_rule: u8, pub cap: u64, pub minted: u64, pub burned: u64, pub pending_qty: u64, pub excluded_qty: u64, pub start_ms: u64, pub end_ms: u64, pub per_mint_max: u32,
    pub closes_ms: u64, pub close_by: B32, pub close_wallet: B32, pub decision_id: B32, pub units_per_award: u64, pub numbering: u8, pub binding: u8, pub binding_arg: u64, pub binding_ref: B32, pub schedule_steps: u8,
    pub sale_handler: u8, pub price: u128, pub pay_asset: B32, pub per_identity_cap: u64, pub gift_rule: u8, pub gift_fee: u128, pub sale_floor: u128, pub resale: Resale, pub next_resale: Resale, pub next_resale_ms: u64,
    pub resale_act_by: B32, pub resale_act_wallet: B32, pub last_price: u128, pub high_price: u128, pub low_price: u128, pub volume: u128, pub sale_count: u64, pub patron_bps: u16, pub patron_index: u128,
    pub mint_pass: B32, pub endow_fee: u128, pub storage: u8, pub compressed_root: B32,
}
impl Class {
    pub fn enc(&self) -> Vec<u8> {
        let w = W::rec(0x1710).u8(self.role).u8(self.variation).u8(self.supply_rule).u64(self.cap).u64(self.minted).u64(self.burned).u64(self.pending_qty).u64(self.excluded_qty).u64(self.start_ms).u64(self.end_ms)
            .u32(self.per_mint_max).u64(self.closes_ms).raw(&self.close_by).raw(&self.close_wallet).raw(&self.decision_id).u64(self.units_per_award).u8(self.numbering).u8(self.binding).u64(self.binding_arg)
            .raw(&self.binding_ref).u8(self.schedule_steps).u8(self.sale_handler).u128(self.price).raw(&self.pay_asset).u64(self.per_identity_cap).u8(self.gift_rule).u128(self.gift_fee).u128(self.sale_floor);
        let w = self.next_resale.put(self.resale.put(w));
        w.u64(self.next_resale_ms).raw(&self.resale_act_by).raw(&self.resale_act_wallet).u128(self.last_price).u128(self.high_price).u128(self.low_price).u128(self.volume).u64(self.sale_count).u16(self.patron_bps)
            .u128(self.patron_index).raw(&self.mint_pass).u128(self.endow_fee).u8(self.storage).raw(&self.compressed_root).done()
    }
    pub fn dec(v: &[u8]) -> Option<Class> {
        let mut r = Rd::val(v)?;
        let (role, variation, supply_rule, cap, minted, burned, pending_qty, excluded_qty, start_ms, end_ms, per_mint_max) = (r.u8()?, r.u8()?, r.u8()?, r.u64()?, r.u64()?, r.u64()?, r.u64()?, r.u64()?, r.u64()?, r.u64()?, r.u32()?);
        let (closes_ms, close_by, close_wallet, decision_id, units_per_award, numbering, binding, binding_arg, binding_ref, schedule_steps, sale_handler) = (r.u64()?, r.b32()?, r.b32()?, r.b32()?, r.u64()?, r.u8()?, r.u8()?, r.u64()?, r.b32()?, r.u8()?, r.u8()?);
        let (price, pay_asset, per_identity_cap, gift_rule, gift_fee, sale_floor) = (r.u128()?, r.b32()?, r.u64()?, r.u8()?, r.u128()?, r.u128()?);
        let (resale, next_resale) = (Resale::get(&mut r)?, Resale::get(&mut r)?);
        let (next_resale_ms, resale_act_by, resale_act_wallet, last_price, high_price, low_price, volume, sale_count, patron_bps, patron_index) = (r.u64()?, r.b32()?, r.b32()?, r.u128()?, r.u128()?, r.u128()?, r.u128()?, r.u64()?, r.u16()?, r.u128()?);
        let (mint_pass, endow_fee, storage, compressed_root) = (r.b32()?, r.u128()?, r.u8()?, r.b32()?);
        Some(Class { role, variation, supply_rule, cap, minted, burned, pending_qty, excluded_qty, start_ms, end_ms, per_mint_max, closes_ms, close_by, close_wallet, decision_id, units_per_award, numbering, binding, binding_arg, binding_ref, schedule_steps, sale_handler, price, pay_asset, per_identity_cap, gift_rule, gift_fee, sale_floor, resale, next_resale, next_resale_ms, resale_act_by, resale_act_wallet, last_price, high_price, low_price, volume, sale_count, patron_bps, patron_index, mint_pass, endow_fee, storage, compressed_root })
    }
}
fn put_lots(w: W, lots: &[Lot]) -> W { let mut w = w.u32(lots.len() as u32); for l in lots { w = w.u64(l.quantity).u128(l.high); } w }
fn get_lots(r: &mut Rd) -> Option<Vec<Lot>> { let n = r.u32()?; let mut v = vec![]; for _ in 0..n { v.push(Lot { quantity: r.u64()?, high: r.u128()? }); } Some(v) }

/// `Holding[(workId, classIndex, holder)]` 0x1704.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Holding {
    pub quantity: u64, pub locked: u64, pub granted: u64, pub primary_qty: u64, pub unplaced_qty: u64, pub open_receipts: u32, pub avg_acquired_ms: u64, pub last_update_ms: u64, pub qty_ms: u128, pub avg_basis: u128,
    pub patron_checkpoint: u128, pub lots_out: u64, pub lots: Vec<Lot>,
}
impl Holding {
    pub fn enc(&self) -> Vec<u8> {
        put_lots(W::rec(0x1704).u64(self.quantity).u64(self.locked).u64(self.granted).u64(self.primary_qty).u64(self.unplaced_qty).u32(self.open_receipts).u64(self.avg_acquired_ms).u64(self.last_update_ms)
            .u128(self.qty_ms).u128(self.avg_basis).u128(self.patron_checkpoint).u64(self.lots_out), &self.lots).done()
    }
    pub fn dec(v: &[u8]) -> Option<Holding> {
        let mut r = Rd::val(v)?;
        Some(Holding { quantity: r.u64()?, locked: r.u64()?, granted: r.u64()?, primary_qty: r.u64()?, unplaced_qty: r.u64()?, open_receipts: r.u32()?, avg_acquired_ms: r.u64()?, last_update_ms: r.u64()?, qty_ms: r.u128()?, avg_basis: r.u128()?,
            patron_checkpoint: r.u128()?, lots_out: r.u64()?, lots: get_lots(&mut r)? })
    }
}
/// `Owned[(scope, scopeId, holder)]` 0x1716; `qtyMs` is a uint256 on the wire.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Owned { pub quantity: u128, pub open_receipts: u32, pub avg_acquired_ms: u64, pub last_update_ms: u64, pub qty_ms: u128 }
impl Owned {
    pub fn enc(&self) -> Vec<u8> { u256(W::rec(0x1716).u128(self.quantity).u32(self.open_receipts).u64(self.avg_acquired_ms).u64(self.last_update_ms), self.qty_ms).done() }
    pub fn dec(v: &[u8]) -> Option<Owned> { let mut r = Rd::val(v)?; Some(Owned { quantity: r.u128()?, open_receipts: r.u32()?, avg_acquired_ms: r.u64()?, last_update_ms: r.u64()?, qty_ms: rd_u256(&mut r)? }) }
}
/// `Unit[(workId, classIndex, serial)]` 0x1711.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Unit {
    pub holder: B32, pub status: u8, pub flags: u16, pub lock_ref: B32, pub acquired_ms: u64, pub holder_count: u32, pub transfer_count: u32, pub longest_tenure_ms: u64, pub total_held_ms: u64, pub basis: u128,
    pub last_price: u128, pub high_price: u128, pub sale_count: u32, pub last_sale_ms: u64, pub nonce: u64, pub history_root: B32, pub mint_ref: B32, pub seed: B32, pub seed_state: u8, pub unit_manifest: B32,
    pub state_index: u8, pub content_version: u32, pub vault_hash: B32,
}
impl Unit {
    const HELD: u8 = 1;
    const PENDING: u8 = 2;
    const BURNED: u8 = 3;
    const PRIMARY_PENDING: u16 = 1;
    const LOCKS: u16 = !(1 | 2);
    pub fn enc(&self) -> Vec<u8> {
        W::rec(0x1711).raw(&self.holder).u8(self.status).u16(self.flags).raw(&self.lock_ref).u64(self.acquired_ms).u32(self.holder_count).u32(self.transfer_count).u64(self.longest_tenure_ms).u64(self.total_held_ms)
            .u128(self.basis).u128(self.last_price).u128(self.high_price).u32(self.sale_count).u64(self.last_sale_ms).u64(self.nonce).raw(&self.history_root).raw(&self.mint_ref).raw(&self.seed).u8(self.seed_state)
            .raw(&self.unit_manifest).u8(self.state_index).u32(self.content_version).raw(&self.vault_hash).done()
    }
    pub fn dec(v: &[u8]) -> Option<Unit> {
        let mut r = Rd::val(v)?;
        Some(Unit { holder: r.b32()?, status: r.u8()?, flags: r.u16()?, lock_ref: r.b32()?, acquired_ms: r.u64()?, holder_count: r.u32()?, transfer_count: r.u32()?, longest_tenure_ms: r.u64()?, total_held_ms: r.u64()?, basis: r.u128()?,
            last_price: r.u128()?, high_price: r.u128()?, sale_count: r.u32()?, last_sale_ms: r.u64()?, nonce: r.u64()?, history_root: r.b32()?, mint_ref: r.b32()?, seed: r.b32()?, seed_state: r.u8()?, unit_manifest: r.b32()?,
            state_index: r.u8()?, content_version: r.u32()?, vault_hash: r.b32()? })
    }
}
/// `Receipt[receiptId]` 0x1713.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Receipt {
    pub sender: B32, pub recipient: B32, pub work_id: B32, pub class_index: u8, pub serial: u64, pub quantity: u64, pub origin: u8, pub expires_ms: u64, pub avg_basis: u128, pub primary_qty: u64, pub lots: Vec<Lot>,
}
impl Receipt {
    const MINT: u8 = 1;
    const TRANSFER: u8 = 2;
    pub fn enc(&self) -> Vec<u8> {
        put_lots(W::rec(0x1713).raw(&self.sender).raw(&self.recipient).raw(&self.work_id).u8(self.class_index).u64(self.serial).u64(self.quantity).u8(self.origin).u64(self.expires_ms).u128(self.avg_basis).u64(self.primary_qty), &self.lots).done()
    }
    pub fn dec(v: &[u8]) -> Option<Receipt> {
        let mut r = Rd::val(v)?;
        Some(Receipt { sender: r.b32()?, recipient: r.b32()?, work_id: r.b32()?, class_index: r.u8()?, serial: r.u64()?, quantity: r.u64()?, origin: r.u8()?, expires_ms: r.u64()?, avg_basis: r.u128()?, primary_qty: r.u64()?, lots: get_lots(&mut r)? })
    }
}

fn get_rec<T>(ex: &Exec, k: &[u8], dec: fn(&[u8]) -> Option<T>, what: &'static str) -> Result<Option<T>, Res> {
    match ex.get(k) { None => Ok(None), Some(v) => dec(v).map(Some).ok_or(Res::State(what)) }
}
fn arith<T>() -> Result<T, Res> { fail(0x1008, 0) }
fn load_class(ex: &Exec, wid: &B32, ci: u8) -> Result<Class, Res> {
    match get_rec(ex, &class_key(wid, ci), Class::dec, "a Class that does not decode")? { None => fail(0x1002, d(2, 0)), Some(c) => { plain_class(ex, &c)?; Ok(c) } }
}
/// From rule 19 the official handlers take further branches for a seeded, bound or non-fixed-supply class (`handlers::nft::{mint, transfer, settle, burn}`, `nft/works.rs`): not re-expressed.
fn plain_class(ex: &Exec, c: &Class) -> R {
    if ex.ctx.rules.version >= 19 && (c.binding != BIND_FREE || c.numbering == NUM_SEEDED || c.variation == VARIATION_SEEDED || c.supply_rule != SUPPLY_FIXED) {
        return Err(Res::Gap("an NFT class with a seed, an identity binding or a supply rule other than FIXED under rule 19 or later"));
    }
    Ok(())
}
fn hold_of(ex: &Exec, wid: &B32, ci: u8, h: &B32) -> Result<Holding, Res> { Ok(get_rec(ex, &holding_key(wid, ci, h), Holding::dec, "a Holding that does not decode")?.unwrap_or_default()) }
fn owned_of(ex: &Exec, scope: u8, id: &B32, h: &B32) -> Result<Owned, Res> { Ok(get_rec(ex, &owned_key(scope, id, h), Owned::dec, "an Owned that does not decode")?.unwrap_or_default()) }
fn count_of(ex: &Exec, side: u8, party: &B32) -> Result<u32, Res> {
    match ex.get(&receipt_count_key(side, party)) { None => Ok(0), Some(v) => Rd::val(v).and_then(|mut r| r.u32()).ok_or(Res::State("a ReceiptCount that does not decode")) }
}
fn proven(ex: &Exec, word: &B32) -> bool { word_addr(word).is_some_and(|a| ex.has(&key(0x0904, &[&a]))) }
/// `nft_held`: the rule set runs RECEIPT_ACCEPT (every rule 12..18 of the schedule; checked by the opcase differential).
fn held(ex: &Exec) -> bool { ex.ctx.rules.version >= 12 }
fn put_work(ex: &mut Exec, id: &B32, w: &Work) { ex.put(work_key(id), w.enc()); }

/// `handlers::nft::creator_side`: the identity the address is bound to is a creator of the work or its controller, or (heir rule) the heir of one. The second value is the Principal reads to meter (0 or 1).
fn creator_side(ex: &Exec, holder: &B32, work: &Work) -> (bool, u64) {
    let Some(a) = word_addr(holder) else { return (false, 0) };
    let Some(p) = ex.binding(&a).map(|b| b.principal).filter(|p| *p != Z32) else { return (false, 0) };
    let named = |x: &B32| work.creators.contains(x) || (work.controller != Z32 && *x == work.controller);
    if named(&p) || !heirs(ex) { return (named(&p), 0); }
    (merged_from(ex, &p).iter().any(named), 1)
}

// ---- the owned / holding clocks (`Clock`, `Holder`)
struct Clock { quantity: u128, avg_acquired_ms: u64, last_update_ms: u64, qty_ms: u128 }
impl Clock {
    fn update(&mut self, t: u64) -> R {
        let held = match self.quantity.checked_mul(u128::from(t.saturating_sub(self.last_update_ms))) { Some(x) => x, None => return arith() };
        self.qty_ms = match self.qty_ms.checked_add(held) { Some(x) => x, None => return arith() };
        self.last_update_ms = t;
        Ok(())
    }
    fn acquire(&mut self, q: u128, t: u64) -> R {
        self.update(t)?;
        let total = match self.quantity.checked_add(q) { Some(x) => x, None => return arith() };
        let step = match crate::fee_payout::mul_div(u128::from(t.saturating_sub(self.avg_acquired_ms)), q, total) { Some(x) => x, None => return arith() };
        self.avg_acquired_ms += match u64::try_from(step) { Ok(x) => x, Err(_) => return arith() };
        self.quantity = total;
        Ok(())
    }
    fn dispose(&mut self, q: u128, t: u64) -> R {
        self.update(t)?;
        let share = match crate::fee_payout::mul_div(self.qty_ms, q, self.quantity) { Some(x) => x, None => return arith() };
        self.qty_ms -= share;
        self.quantity = match self.quantity.checked_sub(q) { Some(x) => x, None => return arith() };
        Ok(())
    }
}
fn owned_clock(o: &Owned) -> Clock { Clock { quantity: o.quantity, avg_acquired_ms: o.avg_acquired_ms, last_update_ms: o.last_update_ms, qty_ms: o.qty_ms } }
fn set_owned(o: &mut Owned, c: Clock) { (o.quantity, o.avg_acquired_ms, o.last_update_ms, o.qty_ms) = (c.quantity, c.avg_acquired_ms, c.last_update_ms, c.qty_ms); }

struct Holder { holder: B32, holding: Holding, work: Owned, collection: Option<Owned> }
impl Holder {
    fn read(ex: &Exec, wid: &B32, ci: u8, w: &Work, holder: &B32) -> Result<Holder, Res> {
        Ok(Holder { holder: *holder, holding: hold_of(ex, wid, ci, holder)?, work: owned_of(ex, 1, wid, holder)?,
            collection: if nz(&w.collection_id) { Some(owned_of(ex, 2, &w.collection_id, holder)?) } else { None } })
    }
    fn holding_clock(&self) -> Clock { let h = &self.holding; Clock { quantity: u128::from(h.quantity), avg_acquired_ms: h.avg_acquired_ms, last_update_ms: h.last_update_ms, qty_ms: h.qty_ms } }
    fn set_holding(&mut self, c: Clock) -> R {
        let h = &mut self.holding;
        h.quantity = match u64::try_from(c.quantity) { Ok(x) => x, Err(_) => return arith() };
        (h.avg_acquired_ms, h.last_update_ms, h.qty_ms) = (c.avg_acquired_ms, c.last_update_ms, c.qty_ms);
        Ok(())
    }
    /// `acquire`: the Holding and both Owned counters; the unit basis `b` is 0 at every rule 12..18 (units come at basis 0 and no sale exists), so `blend` leaves the average alone.
    fn acquire(&mut self, q: u64, t: u64, b: u128) -> R {
        if b < self.holding.avg_basis { return Err(Res::Gap("an acquisition below the holding's average basis (blend); no rule 12..18 sale gives a basis")); }
        let free = self.holding.quantity - self.holding.lots_out;
        let total = u128::from(free) + u128::from(q);
        if total != 0 && b > self.holding.avg_basis {
            let up = match crate::fee_payout::mul_div(b - self.holding.avg_basis, u128::from(q), total) { Some(x) => x, None => return arith() };
            self.holding.avg_basis += up;
        }
        let mut c = self.holding_clock();
        c.acquire(u128::from(q), t)?;
        self.set_holding(c)?;
        for o in std::iter::once(&mut self.work).chain(self.collection.as_mut()) { let mut c = owned_clock(o); c.acquire(u128::from(q), t)?; set_owned(o, c); }
        Ok(())
    }
    fn dispose(&mut self, q: u64, t: u64) -> R {
        let mut c = self.holding_clock();
        c.dispose(u128::from(q), t)?;
        self.set_holding(c)?;
        for o in std::iter::once(&mut self.work).chain(self.collection.as_mut()) { let mut c = owned_clock(o); c.dispose(u128::from(q), t)?; set_owned(o, c); }
        Ok(())
    }
    /// `write`: the three records; at quantity 0 with no receipt open they are deleted.
    fn write(&self, ex: &mut Exec, wid: &B32, ci: u8, w: &Work) {
        let k = holding_key(wid, ci, &self.holder);
        if self.holding.quantity == 0 && self.holding.open_receipts == 0 { ex.del(&k); } else { ex.put(k, self.holding.enc()); }
        let mut one = |o: &Owned, k: Vec<u8>| { if o.quantity == 0 && o.open_receipts == 0 { ex.del(&k); } else { ex.put(k, o.enc()); } };
        one(&self.work, owned_key(1, wid, &self.holder));
        if let Some(c) = &self.collection { one(c, owned_key(2, &w.collection_id, &self.holder)); }
    }
    fn covers(&self, q: u64) -> bool { self.holding.quantity.saturating_sub(self.holding.locked).saturating_sub(self.holding.granted) >= q }
    /// `take_marks`: which pooled units leave (unplaced, then ordinary, then primary); returns the primary ones.
    fn take_marks(&mut self, q: u64) -> u64 {
        let h = &mut self.holding;
        let unplaced = q.min(h.unplaced_qty);
        let ordinary = (q - unplaced).min(h.quantity - h.primary_qty - h.unplaced_qty);
        let primary = q - unplaced - ordinary;
        h.unplaced_qty -= unplaced;
        h.primary_qty -= primary;
        primary
    }
}
fn keep_for_return(h: &mut Holder, n: i64) {
    let add = |x: &mut u32| *x = x.saturating_add_signed(n as i32);
    add(&mut h.holding.open_receipts);
    add(&mut h.work.open_receipts);
    if let Some(c) = h.collection.as_mut() { add(&mut c.open_receipts); }
}
fn held_unit(ex: &Exec, wid: &B32, ci: u8, serial: u64, holder: &B32) -> Result<Unit, Res> {
    let u = owned_unit(ex, wid, ci, serial, holder)?;
    if u.flags & Unit::LOCKS != 0 { return fail(0x341a, d(3, 0)); }
    Ok(u)
}
fn owned_unit(ex: &Exec, wid: &B32, ci: u8, serial: u64, holder: &B32) -> Result<Unit, Res> {
    let u = match get_rec(ex, &unit_key(wid, ci, serial), Unit::dec, "a Unit that does not decode")? { None => return fail(0x1002, d(3, 0)), Some(u) => u };
    if u.status != Unit::HELD || u.holder != *holder { return fail(0x341a, d(3, 0)); }
    Ok(u)
}
fn leave(u: &mut Unit, t: u64) {
    let tenure = t.saturating_sub(u.acquired_ms);
    u.total_held_ms = u.total_held_ms.saturating_add(tenure);
    u.longest_tenure_ms = u.longest_tenure_ms.max(tenure);
}
fn class_quantity(ci: u8, q: u64) -> u64 { (u64::from(ci) << 56) | q.min((1 << 56) - 1) }
fn class_for_serial(ex: &Exec, wid: &B32, ci: u8, serial: u64) -> Result<Class, Res> {
    let c = load_class(ex, wid, ci)?;
    if (serial == 0) != (c.numbering == NUM_NONE) { return fail(0x341a, d(3, 0)); }
    Ok(c)
}
/// Check 7's bound (`receipt_room`): `k` more receipts keep the sender's and the recipient's open receipts within 64 each, counting what this transaction opened already.
fn receipt_room(ex: &Exec, from: &B32, to: &B32, k: u64, (s_more, r_more): (u64, u64)) -> Result<bool, Res> {
    let sent = u64::from(count_of(ex, 1, from)?) + s_more + k;
    let got = u64::from(count_of(ex, 2, to)?) + r_more + k;
    Ok(sent <= MAX_RECEIPTS && got <= MAX_RECEIPTS)
}
/// `open_receipt`: the transaction's `k`-th receipt, both counts raised, RECEIPT_END queued at the expiry. Returns the receiptId.
fn open_receipt(ex: &mut Exec, k: u32, mut r: Receipt) -> Result<B32, Res> {
    let id = receipt_id(&ex.ctx.tx_id, k);
    for (side, party) in [(1u8, r.sender), (2u8, r.recipient)] {
        let n = count_of(ex, side, &party)?.checked_add(1).ok_or(Res::Fail(0x1008, 0))?;
        ex.put(receipt_count_key(side, &party), W::rec(0x1714).u32(n).done());
    }
    r.expires_ms = ex.ctx.now_ms.checked_add(RECEIPT_EXPIRY_MS).ok_or(Res::Internal("a receipt's end past 2^64 ms"))?;
    ex.put(receipt_key(&id), r.enc());
    let now = ex.ctx.now_ms;
    let _ = now;
    super::member::queue_add(ex, 1, r.expires_ms, RECEIPT_END, &id, &[]);
    Ok(id)
}

fn wallet_signer(ex: &Exec) -> R {
    if ex.ctx.actor_tag == 1 { Ok(()) } else { Err(Res::Internal("a signer step 5 refuses for a 6529 NFT operation")) }
}
fn pre_identity_signer(ex: &Exec) -> R {
    if ex.ctx.actor_tag == 0 && ex.ctx.principal == Z32 { Ok(()) } else { Err(Res::Internal("a signer step 5 refuses for a 6529 NFT operation")) }
}
fn shut(field: u32) -> Res { Res::Fail(0x10a, d(field, 0)) }

// ---- step 6
fn mints_of(b: &Body) -> Vec<(u8, B32, u64)> { b.arr("mints").iter().map(|m| (m.u("recipientKind") as u8, m.b32("recipient"), m.u("quantity") as u64)).collect() }
fn recipient_ok(kind: u8, r: &B32) -> bool { nz(r) && (kind != 2 || word_addr(r).is_some()) }
pub fn check_mint(b: &Body, r: &Rules) -> Chk {
    if !nz(&b.b32("workId")) { return e(FIELD, 1, 0); }
    if b.u("classIndex") == 0 { return e(BOUND, 2, 0); }
    let ms = b.raw_arr("mints");
    if ms.is_empty() || ms.len() > MAX_MINT_UNITS as usize { return e(BOUND, 3, 0); }
    for (i, m) in b.arr("mints").iter().enumerate() {
        let (kind, rec, q) = (m.u("recipientKind") as u8, m.b32("recipient"), m.u("quantity"));
        if kind != 2 { return e(ENUM, 3, i as u32 + 1); }
        if !recipient_ok(kind, &rec) { return e(FIELD, 3, i as u32 + 1); }
        if q == 0 || q > MAX_QUANTITY as u128 { return e(BOUND, 3, i as u32 + 1); }
    }
    if b.u("pay") > max_amount(r) { return e(BOUND, 4, 0); }
    Ok(())
}
fn check_quantity(serial: u128, q: u128) -> Chk {
    if q == 0 || q > MAX_QUANTITY as u128 { return e(BOUND, 4, 0); }
    if serial != 0 && q != 1 { return e(FIELD, 4, 0); }
    Ok(())
}
pub fn check_transfer(b: &Body, r: &Rules) -> Chk {
    if !nz(&b.b32("workId")) { return e(FIELD, 1, 0); }
    if b.u("classIndex") == 0 { return e(BOUND, 2, 0); }
    check_quantity(b.u("serial"), b.u("quantity"))?;
    let kind = b.u("recipientKind") as u8;
    if kind != 2 { return e(ENUM, 5, 0); }
    if !recipient_ok(kind, &b.b32("recipient")) { return e(FIELD, 6, 0); }
    if b.u("asReceipt") != 0 { return e(ENUM, 7, 0); }
    if b.u("fee") > max_amount(r) { return e(BOUND, 8, 0); }
    Ok(())
}
pub fn check_burn(b: &Body) -> Chk {
    if !nz(&b.b32("workId")) { return e(FIELD, 1, 0); }
    if b.u("classIndex") == 0 { return e(BOUND, 2, 0); }
    check_quantity(b.u("serial"), b.u("quantity"))
}
pub fn check_receipt_accept(b: &Body, r: &Rules) -> Chk {
    if !nz(&b.b32("receiptId")) { return e(FIELD, 1, 0); }
    if b.u("fee") > max_amount(r) { return e(BOUND, 2, 0); }
    Ok(())
}

// ---- handlers
/// 0x1408 (`handlers::nft::mint`).
pub fn mint(ex: &mut Exec, b: &Body) -> R {
    wallet_signer(ex)?;
    let mints = mints_of(b);
    ex.meter_add(MINT_ENTRY * mints.len() as u64)?;
    let (p, tau) = (ex.ctx.principal, ex.ctx.now_ms);
    let minter = addr_word(&ex.ctx.actor);
    let (wid, ci) = (b.b32("workId"), b.u("classIndex") as u8);
    let mut work = load_work(ex, &wid, 1)?;
    if retired(ex, &work.birth_currency) { return fail(0x3411, d(1, 0)); }
    if work.status != OPEN_ { return fail(0x3410, d(1, 0)); }
    let mut class = load_class(ex, &wid, ci)?;
    let coll = if nz(&work.collection_id) { Some(load_collection(ex, &work.collection_id)?) } else { None };
    let cov = load_covenant(ex, &wid)?;
    let Some(mint_power) = in_force(&cov, coll.as_ref(), P_MINT, tau) else { return fail(0x3412, d(1, 0)) };
    if class.closes_ms != 0 && tau >= class.closes_ms { return fail(0x3414, d(2, 0)); }
    if class.supply_rule != SUPPLY_DECISION && (b.u("resultTime") != 0 || b.u("awardIndex") != 0) { return fail(0x341e, d(5, 0)); }
    if class.supply_rule != SUPPLY_FIXED { return Err(shut(2)); }
    if !acts_for(ex, &p, &holder_principal(mint_power, &work)) { return fail(0x3412, d(1, 0)); }
    if b.u("pay") != 0 { return fail(0x3417, d(4, 0)); }
    let sum: u128 = mints.iter().map(|m| u128::from(m.2)).sum();
    let after = u128::from(class.minted) + sum;
    if (class.cap != 0 && after > u128::from(class.cap)) || after > MAX_QUANTITY as u128 { return fail(0x3402, d(3, 0)); }
    let numbered = class.numbering == NUM_AT_MINT;
    if numbered && sum > u128::from(MAX_MINT_UNITS) { return fail(0x1006, d(3, 0)); }
    if numbered { ex.meter_add(ABSENT * sum as u64)?; }
    if class.binding != BIND_FREE { return Err(shut(2)); }
    // 7: the landing test, entry by entry
    let hold = held(ex);
    let mut lands = Vec::with_capacity(mints.len());
    let (mut s_more, mut r_more): (u64, Vec<(B32, u64)>) = (0, vec![]);
    for (i, m) in mints.iter().enumerate() {
        if !hold { lands.push(true); continue; }
        ex.meter_add(READ)?;
        let ok = proven(ex, &m.1);
        if !ok {
            let k = if numbered { m.2 } else { 1 };
            if s_more == 0 { ex.meter_add(MINTER_RECORDS)?; }
            ex.meter_add(RECEIPT_PRICE * k)?;
            let before = r_more.iter().find(|(a, _)| *a == m.1).map_or(0, |x| x.1);
            if !receipt_room(ex, &minter, &m.1, k, (s_more, before))? { return fail(0x341b, d(3, i as u32 + 1)); }
            s_more += k;
            match r_more.iter_mut().find(|(a, _)| *a == m.1) { Some(x) => x.1 += k, None => r_more.push((m.1, k)) }
        }
        lands.push(ok);
    }
    // 8: an ORIGINAL's first mint, each creator's seal
    let first_original = class.role == ROLE_ORIGINAL && class.minted == 0;
    let mut seals = vec![];
    if first_original {
        ex.meter_add(READ * work.creators.len() as u64)?;
        for c in work.creators.clone() {
            let k = seal_key(&c, &work.content_root);
            let seal = ex.get(&k).and_then(|v| { let mut r = Rd::val(v)?; Some((r.b32()?, r.b32()?)) });
            let live = seal.is_some_and(|s| s.1 == ex.ctx.rules.asset);
            if live && (work.re_edition_of == Z32 || seal.is_some_and(|s| s.0 != work.re_edition_of)) { return fail(0x341c, d(2, 0)); }
            if !live { seals.push(k); }
        }
    }
    // effects
    let minted_before = class.minted;
    class.minted = after as u64;
    let mut serial = minted_before;
    let mut nth = 0u32;
    let mut minter_side: Option<bool> = None;
    for (m, ok) in mints.iter().zip(lands) {
        if !ok {
            let primary = match minter_side {
                Some(x) => x,
                None => { let (x, reads) = creator_side(ex, &minter, &work); ex.meter_add(READ * reads)?; minter_side = Some(x); x }
            };
            let mut mh = Holder::read(ex, &wid, ci, &work, &minter)?;
            keep_for_return(&mut mh, if numbered { m.2 as i64 } else { 1 });
            mh.write(ex, &wid, ci, &work);
            class.pending_qty = match class.pending_qty.checked_add(m.2) { Some(x) => x, None => return arith() };
            let base = Receipt { sender: minter, recipient: m.1, work_id: wid, class_index: ci, origin: Receipt::MINT, ..Receipt::default() };
            if numbered {
                for _ in 0..m.2 {
                    serial += 1;
                    nth += 1;
                    let id = open_receipt(ex, nth, Receipt { serial, quantity: 1, ..base.clone() })?;
                    let minted = event_root(&Z32, EV_MINTED, tau, &ex.ctx.tx_id, &m.1, &Z32, class_quantity(ci, 1), 0);
                    let unit = Unit { status: Unit::PENDING, lock_ref: id, flags: if primary { Unit::PRIMARY_PENDING } else { 0 },
                        history_root: event_root(&minted, EV_RECEIPT_OPENED, tau, &ex.ctx.tx_id, &minter, &m.1, class_quantity(ci, 1), 0), ..Unit::default() };
                    ex.put(unit_key(&wid, ci, serial), unit.enc());
                }
            } else {
                let primary_qty = if primary { m.2 } else { 0 };
                nth += 1;
                open_receipt(ex, nth, Receipt { quantity: m.2, primary_qty, ..base })?;
                let n = class_quantity(ci, m.2);
                work.provenance_root = event_root(&work.provenance_root, EV_MINTED, tau, &ex.ctx.tx_id, &m.1, &Z32, n, 0);
                work.provenance_root = event_root(&work.provenance_root, EV_RECEIPT_OPENED, tau, &ex.ctx.tx_id, &minter, &m.1, n, 0);
            }
            continue;
        }
        // the issue rule, direct to each address, at basis 0
        let mut r = Holder::read(ex, &wid, ci, &work, &m.1)?;
        r.acquire(m.2, tau, 0)?;
        let (primary, reads) = creator_side(ex, &m.1, &work);
        ex.meter_add(READ * reads)?;
        if numbered {
            for _ in 0..m.2 {
                serial += 1;
                let unit = Unit { holder: m.1, status: Unit::HELD, flags: if primary { Unit::PRIMARY_PENDING } else { 0 }, acquired_ms: tau, holder_count: 1,
                    history_root: event_root(&Z32, EV_MINTED, tau, &ex.ctx.tx_id, &m.1, &Z32, class_quantity(ci, 1), 0), ..Unit::default() };
                ex.put(unit_key(&wid, ci, serial), unit.enc());
            }
        } else {
            if primary { r.holding.primary_qty += m.2; }
            work.provenance_root = event_root(&work.provenance_root, EV_MINTED, tau, &ex.ctx.tx_id, &m.1, &Z32, class_quantity(ci, m.2), 0);
        }
        r.write(ex, &wid, ci, &work);
    }
    let first = if work.re_edition_of == Z32 { wid } else { work.re_edition_of };
    let asset = ex.ctx.rules.asset;
    for k in seals { ex.put(k, W::rec(0x1717).raw(&first).raw(&asset).done()); }
    ex.put(class_key(&wid, ci), class.enc());
    if !numbered { put_work(ex, &wid, &work); }
    Ok(())
}

/// 0x1409 (`handlers::nft::transfer`).
pub fn transfer(ex: &mut Exec, b: &Body) -> R {
    pre_identity_signer(ex)?;
    let (wid, ci, serial, qty) = (b.b32("workId"), b.u("classIndex") as u8, b.u("serial") as u64, b.u("quantity") as u64);
    let to = b.b32("recipient");
    if serial != 0 { ex.meter_add(READ)?; }
    let (from, tau) = (addr_word(&ex.ctx.actor), ex.ctx.now_ms);
    let mut work = load_work(ex, &wid, 1)?;
    if retired(ex, &work.birth_currency) { return fail(0x3411, d(1, 0)); }
    let mut class = class_for_serial(ex, &wid, ci, serial)?;
    if class.binding != BIND_FREE || class.gift_rule != GIFT_FREE { return Err(shut(2)); }
    if to == from { return fail(0x3408, d(6, 0)); }
    let mut sender = Holder::read(ex, &wid, ci, &work, &from)?;
    let unit = match serial {
        0 if !sender.covers(qty) => return fail(0x3405, d(4, 0)),
        0 => None,
        n => Some(held_unit(ex, &wid, ci, n, &from)?),
    };
    // 5.1: the landing test
    let lands = if held(ex) {
        ex.meter_add(READ)?;
        let ok = proven(ex, &to);
        if !ok { ex.meter_add(RECEIPT_PRICE)?; }
        ok
    } else { true };
    if b.u("fee") != 0 { return fail(0x3417, d(8, 0)); }
    if !lands && !receipt_room(ex, &from, &to, 1, (0, 0))? { return fail(0x341b, d(6, 0)); }
    if !lands {
        keep_for_return(&mut sender, 1);
        class.pending_qty = match class.pending_qty.checked_add(qty) { Some(x) => x, None => return arith() };
        let base = Receipt { sender: from, recipient: to, work_id: wid, class_index: ci, origin: Receipt::TRANSFER, ..Receipt::default() };
        match unit {
            None => {
                let primary_qty = sender.take_marks(qty);
                let avg_basis = sender.holding.avg_basis;
                sender.dispose(qty, tau)?;
                open_receipt(ex, 1, Receipt { quantity: qty, avg_basis, primary_qty, ..base })?;
                work.provenance_root = event_root(&work.provenance_root, EV_RECEIPT_OPENED, tau, &ex.ctx.tx_id, &from, &to, class_quantity(ci, qty), 0);
                put_work(ex, &wid, &work);
            }
            Some(mut u) => {
                sender.dispose(1, tau)?;
                leave(&mut u, tau);
                let id = open_receipt(ex, 1, Receipt { serial, quantity: 1, ..base })?;
                u.holder = Z32;
                u.status = Unit::PENDING;
                u.lock_ref = id;
                u.nonce += 1;
                u.history_root = event_root(&u.history_root, EV_RECEIPT_OPENED, tau, &ex.ctx.tx_id, &from, &to, class_quantity(ci, 1), 0);
                ex.put(unit_key(&wid, ci, serial), u.enc());
            }
        }
        sender.write(ex, &wid, ci, &work);
        ex.put(class_key(&wid, ci), class.enc());
        return Ok(());
    }
    let (to_creator, reads) = creator_side(ex, &to, &work);
    ex.meter_add(READ * reads)?;
    let mut recipient = Holder::read(ex, &wid, ci, &work, &to)?;
    let basis = sender.holding.avg_basis;
    match unit {
        None => {
            let primary = sender.take_marks(qty);
            sender.dispose(qty, tau)?;
            recipient.acquire(qty, tau, basis)?;
            if to_creator { recipient.holding.primary_qty += primary; }
            work.provenance_root = event_root(&work.provenance_root, EV_SENT, tau, &ex.ctx.tx_id, &from, &to, class_quantity(ci, qty), 0);
            put_work(ex, &wid, &work);
        }
        Some(mut u) => {
            let primary = u.flags & Unit::PRIMARY_PENDING != 0;
            sender.dispose(1, tau)?;
            recipient.acquire(1, tau, u.basis)?;
            leave(&mut u, tau);
            u.holder = to;
            u.acquired_ms = tau;
            u.holder_count = u.holder_count.saturating_add(1);
            u.transfer_count = u.transfer_count.saturating_add(1);
            u.nonce += 1;
            if primary && !to_creator { u.flags &= !Unit::PRIMARY_PENDING; }
            u.history_root = event_root(&u.history_root, EV_SENT, tau, &ex.ctx.tx_id, &from, &to, class_quantity(ci, 1), 0);
            ex.put(unit_key(&wid, ci, serial), u.enc());
        }
    }
    sender.write(ex, &wid, ci, &work);
    recipient.write(ex, &wid, ci, &work);
    Ok(())
}

/// `settle`: a receipt's units reach `to` (its recipient, which takes them: `taker`, or its sender, `back`).
fn settle(ex: &mut Exec, tau: u64, cause: &B32, id: &B32, r: &Receipt, to: &B32, taker: bool) -> R {
    let back = !taker;
    let mut work = match get_rec(ex, &work_key(&r.work_id), Work::dec, "a Work that does not decode")? { Some(w) => w, None => return Err(Res::Internal("a receipt's work")) };
    let ck = class_key(&r.work_id, r.class_index);
    let mut class = match get_rec(ex, &ck, Class::dec, "a Class that does not decode")? { Some(c) => c, None => return Err(Res::Internal("a receipt's class")) };
    ex.del(&receipt_key(id));
    if !back {
        let mut sh = Holder::read(ex, &r.work_id, r.class_index, &work, &r.sender)?;
        keep_for_return(&mut sh, -1);
        sh.write(ex, &r.work_id, r.class_index, &work);
    }
    let mut t = Holder::read(ex, &r.work_id, r.class_index, &work, to)?;
    if back { keep_for_return(&mut t, -1); }
    let keep = if back { true } else { let (side, reads) = creator_side(ex, to, &work); ex.meter_add(READ * reads)?; side };
    let kind = if back { EV_RECEIPT_ENDED } else { EV_RECEIPT_TAKEN };
    let n = class_quantity(r.class_index, r.quantity);
    if r.serial == 0 {
        t.acquire(r.quantity, tau, r.avg_basis)?;
        if keep { t.holding.primary_qty += r.primary_qty; }
        work.provenance_root = event_root(&work.provenance_root, kind, tau, cause, &r.sender, &r.recipient, n, 0);
        put_work(ex, &r.work_id, &work);
    } else {
        let uk = unit_key(&r.work_id, r.class_index, r.serial);
        let mut u = match get_rec(ex, &uk, Unit::dec, "a Unit that does not decode")? { Some(u) => u, None => return Err(Res::Internal("a receipt's unit")) };
        t.acquire(1, tau, u.basis)?;
        let first = u.holder_count == 0;
        u.holder = *to;
        u.status = Unit::HELD;
        u.lock_ref = Z32;
        u.acquired_ms = tau;
        u.nonce += 1;
        if !back || first { u.holder_count = u.holder_count.saturating_add(1); }
        if !back && r.origin == Receipt::TRANSFER { u.transfer_count = u.transfer_count.saturating_add(1); }
        if !keep { u.flags &= !Unit::PRIMARY_PENDING; }
        u.history_root = event_root(&u.history_root, kind, tau, cause, &r.sender, &r.recipient, n, 0);
        ex.put(uk, u.enc());
    }
    t.write(ex, &r.work_id, r.class_index, &work);
    class.pending_qty = match class.pending_qty.checked_sub(r.quantity) { Some(x) => x, None => return Err(Res::Internal("pendingQty below a receipt's quantity")) };
    ex.put(ck, class.enc());
    for (side, party) in [(1u8, &r.sender), (2u8, &r.recipient)] {
        let c = count_of(ex, side, party)?;
        let c = match c.checked_sub(1) { Some(c) => c, None => return Err(Res::Internal("a receipt count below 0")) };
        if c == 0 { ex.del(&receipt_count_key(side, party)); } else { ex.put(receipt_count_key(side, party), W::rec(0x1714).u32(c).done()); }
    }
    Ok(())
}

/// 0x1413 (`handlers::nft::receipt_accept`).
pub fn receipt_accept(ex: &mut Exec, b: &Body) -> R {
    pre_identity_signer(ex)?;
    let rid = b.b32("receiptId");
    let r = match get_rec(ex, &receipt_key(&rid), Receipt::dec, "a Receipt that does not decode")? { None => return fail(0x1002, d(1, 0)), Some(r) => r };
    let a = addr_word(&ex.ctx.actor);
    if r.recipient != a { return fail(0x1004, d(1, 0)); }
    if ex.ctx.now_ms >= r.expires_ms { return fail(0x3423, d(1, 0)); }
    let work = match get_rec(ex, &work_key(&r.work_id), Work::dec, "a Work that does not decode")? { Some(w) => w, None => return Err(Res::Internal("a receipt's work")) };
    if retired(ex, &work.birth_currency) { return fail(0x3411, d(1, 0)); }
    let class = match get_rec(ex, &class_key(&r.work_id, r.class_index), Class::dec, "a Class that does not decode")? { Some(c) => c, None => return Err(Res::Internal("a receipt's class")) };
    plain_class(ex, &class)?;
    if class.gift_rule != GIFT_FREE { return Err(shut(1)); }
    if b.u("fee") != 0 { return fail(0x3417, d(2, 0)); }
    let (now, tx) = (ex.ctx.now_ms, ex.ctx.tx_id);
    settle(ex, now, &tx, &rid, &r, &a, true)
}

/// The queue item RECEIPT_END (0x0F86) at `now`: a receipt still open at its expiry goes back to its sender (`handlers::nft::receipt_end_in`). At rule 20 the official return also folds the class's record dates and the
/// fund limits of the class; a plain class has neither record (only operations this executor does not run write them), so the effect is the same.
pub fn receipt_end(ex: &mut Exec, id: &B32, now: u64) -> R {
    let r = match get_rec(ex, &receipt_key(id), Receipt::dec, "a Receipt that does not decode")? { None => return Ok(()), Some(r) => r };
    if r.expires_ms > now { return Ok(()); }
    let class = match get_rec(ex, &class_key(&r.work_id, r.class_index), Class::dec, "a Class that does not decode")? { Some(c) => c, None => return Err(Res::Internal("a receipt's class")) };
    plain_class(ex, &class)?;
    if r.origin != Receipt::MINT && r.origin != Receipt::TRANSFER { return Err(Res::Gap("the return of a receipt of a collective first delivery")); }
    let sender = r.sender;
    settle(ex, now, id, id, &r, &sender, false)
}

/// The rows `receipt_end` reads.
pub fn receipt_end_keys(id: &B32, get: &dyn Fn(&[u8]) -> Option<Vec<u8>>) -> Vec<Vec<u8>> {
    let mut w = vec![receipt_key(id)];
    let Some(r) = get(&receipt_key(id)).and_then(|v| Receipt::dec(&v)) else { return w };
    w.extend([work_key(&r.work_id), class_key(&r.work_id, r.class_index), receipt_count_key(1, &r.sender), receipt_count_key(2, &r.recipient),
        holding_key(&r.work_id, r.class_index, &r.sender), owned_key(1, &r.work_id, &r.sender)]);
    if r.serial != 0 { w.push(unit_key(&r.work_id, r.class_index, r.serial)); }
    if let Some(x) = get(&work_key(&r.work_id)).and_then(|v| Work::dec(&v)) { if nz(&x.collection_id) { w.push(owned_key(2, &x.collection_id, &r.sender)); } }
    w
}

/// 0x140a (`handlers::nft::burn`): the signing wallet's own units (`handlers::nft::burn`).
pub fn burn(ex: &mut Exec, b: &Body) -> R {
    pre_identity_signer(ex)?;
    let (wid, ci, serial, qty) = (b.b32("workId"), b.u("classIndex") as u8, b.u("serial") as u64, b.u("quantity") as u64);
    let (holder, tau) = (addr_word(&ex.ctx.actor), ex.ctx.now_ms);
    // rule 20 (`handlers::nft::before_owner_burn`): the class and the holder's unit are looked at before the burn's own read is charged
    if ex.ctx.rules.version >= 20 && serial != 0 {
        class_for_serial(ex, &wid, ci, serial)?;
        owned_unit(ex, &wid, ci, serial, &holder)?;
    }
    if serial != 0 { ex.meter_add(READ)?; }
    let mut class = class_for_serial(ex, &wid, ci, serial)?;
    let mut work = match get_rec(ex, &work_key(&wid), Work::dec, "a Work that does not decode")? { Some(w) => w, None => return Err(Res::Internal("a class's work")) };
    let mut h = Holder::read(ex, &wid, ci, &work, &holder)?;
    let unit = match serial {
        0 if !h.covers(qty) => return fail(0x3405, d(4, 0)),
        0 => None,
        n => {
            let u = owned_unit(ex, &wid, ci, n, &holder)?;
            // a locked unit: only a bound AT_MINT unit's paired hold ends with a burn, and no rule 12..18 class is bound
            if u.flags & Unit::LOCKS != 0 { return fail(0x341a, d(3, 0)); }
            Some(u)
        }
    };
    class.burned += qty;
    match unit {
        None => {
            h.take_marks(qty);
            h.dispose(qty, tau)?;
            work.provenance_root = event_root(&work.provenance_root, EV_BURNED, tau, &ex.ctx.tx_id, &holder, &Z32, class_quantity(ci, qty), 0);
            put_work(ex, &wid, &work);
        }
        Some(mut u) => {
            h.dispose(1, tau)?;
            leave(&mut u, tau);
            u.status = Unit::BURNED;
            u.holder = Z32;
            u.lock_ref = Z32;
            u.flags = 0;
            u.nonce += 1;
            u.history_root = event_root(&u.history_root, EV_BURNED, tau, &ex.ctx.tx_id, &holder, &Z32, class_quantity(ci, 1), 0);
            ex.put(unit_key(&wid, ci, serial), u.enc());
        }
    }
    h.write(ex, &wid, ci, &work);
    ex.put(class_key(&wid, ci), class.enc());
    Ok(())
}

/// The keys the unit handlers read (the prefetch list of `later::wants`).
pub fn wants_units(op: u16, get: super::r7::Get, b: &Body, who: &B32, tx_id: &B32, signer: &Addr) -> Vec<Vec<u8>> {
    let mut w: Vec<Vec<u8>> = vec![];
    let sw = addr_word(signer);
    let mut party = |w: &mut Vec<Vec<u8>>, wid: &B32, ci: u8, coll: &B32, h: &B32| {
        w.extend([holding_key(wid, ci, h), owned_key(1, wid, h), receipt_count_key(1, h), receipt_count_key(2, h), key(0x0904, &[&word_addr(h).unwrap_or([0; 20])])]);
        if nz(coll) { w.push(owned_key(2, coll, h)); }
        if let Some(a) = word_addr(h) {
            w.push(key(0x0102, &[&a]));
            if let Some(bd) = get(&key(0x0102, &[&a])).and_then(|v| Binding::dec(&v)) {
                w.push(key(0x0101, &[&bd.principal]));
                if let Some(pr) = get(&key(0x0101, &[&bd.principal])).and_then(|v| Principal::dec(&v)) { for x in &pr.merged_from { w.push(key(0x0101, &[x])); } }
            }
        }
    };
    let unit_common = |w: &mut Vec<Vec<u8>>, wid: &B32, ci: u8| {
        w.extend([work_key(wid), class_key(wid, ci), covenant_key(wid)]);
    };
    match op {
        0x1408 => {
            let (wid, ci) = (b.b32("workId"), b.u("classIndex") as u8);
            unit_common(&mut w, &wid, ci);
            w.push(key(0x0101, &[who]));
            if let Some(pr) = get(&key(0x0101, &[who])).and_then(|v| Principal::dec(&v)) { for a in &pr.merged_from { w.push(key(0x0101, &[a])); } }
            let mut coll = Z32;
            let mut creators = vec![];
            let mut wk = None;
            if let Some(x) = get(&work_key(&wid)).and_then(|v| Work::dec(&v)) { coll = x.collection_id; creators = x.creators.clone(); wk = Some(x); }
            if nz(&coll) { w.push(collection_key(&coll)); }
            let mints = mints_of(b);
            party(&mut w, &wid, ci, &coll, &sw);
            let minted = get(&class_key(&wid, ci)).and_then(|v| Class::dec(&v)).map(|c| c.minted).unwrap_or(0);
            let total: u64 = mints.iter().map(|m| m.2).sum();
            for m in &mints { party(&mut w, &wid, ci, &coll, &m.1); }
            for i in 1..=(mints.len() as u32 + 16).min(40) { w.push(key(0x1713, &[&receipt_id(tx_id, i)])); }
            for s in 0..total.min(16) { w.push(unit_key(&wid, ci, minted + 1 + s)); }
            if let Some(x) = wk { for c in &creators { w.push(seal_key(c, &x.content_root)); } }
        }
        0x1409 | 0x140a => {
            let (wid, ci, serial) = (b.b32("workId"), b.u("classIndex") as u8, b.u("serial") as u64);
            unit_common(&mut w, &wid, ci);
            let mut coll = Z32;
            if let Some(x) = get(&work_key(&wid)).and_then(|v| Work::dec(&v)) { coll = x.collection_id; if nz(&coll) { w.push(collection_key(&coll)); } }
            if serial != 0 { w.push(unit_key(&wid, ci, serial)); }
            party(&mut w, &wid, ci, &coll, &sw);
            if op == 0x1409 {
                party(&mut w, &wid, ci, &coll, &b.b32("recipient"));
                w.push(key(0x1713, &[&receipt_id(tx_id, 1)]));
            }
        }
        0x1413 => {
            let rid = b.b32("receiptId");
            w.push(receipt_key(&rid));
            if let Some(r) = get(&receipt_key(&rid)).and_then(|v| Receipt::dec(&v)) {
                unit_common(&mut w, &r.work_id, r.class_index);
                let mut coll = Z32;
                if let Some(x) = get(&work_key(&r.work_id)).and_then(|v| Work::dec(&v)) { coll = x.collection_id; if nz(&coll) { w.push(collection_key(&coll)); } }
                if r.serial != 0 { w.push(unit_key(&r.work_id, r.class_index, r.serial)); }
                party(&mut w, &r.work_id, r.class_index, &coll, &r.sender);
                party(&mut w, &r.work_id, r.class_index, &coll, &r.recipient);
            }
        }
        _ => {}
    }
    w
}
