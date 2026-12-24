//! 0x1405 COLLECTION_CREATE, 0x1407 WORK_CREATE, 0x1411 CLASS_ADD and 0x1410 CREATOR_ACCEPT (the 6529 NFT of rule 12: records Collection 0x1702, Work 0x1703, Covenant 0x1712, Split 0x1715, Class 0x1710),
//! their step-6 checks and handlers, for rules 12 to 18.
//!
//! Source: the official 6529 Validator 0.31.18 (https://github.com/6529-Collections/6529-validator, commit bd0c606, Apache-2.0, Copyright 6529 Collections), re-expressed here, not copied:
//! `chain-tx/src/nft_ops.rs` (bodies, `Open`, `check_collection_create`, `check_work_create`, `check_class_add`, `check_creator_accept`), `chain-tx/src/work/nft.rs` (prices), `chain-exec/src/handlers/nft.rs`
//! (`collection_create`, `work_create`, `class_add`, `creator_accept`, `refuse`, `event_root`, `in_force`), `chain-exec/src/typed/nft.rs` (the records), `chain-exec/src/heirs.rs`.
//! Status: compared with the official handlers on made-up inputs (`tests/official_cases.rs`); NOT verified on a real block. Named gaps (never a guess): rules 19 and 20 (the rights, composition and seed rows of `works::check_class`,
//! `private_identity_class` cleanups), a non-zero `collectionCreateFee` / `workCreateFee` (FEE_POOL), and NFT_MINT / NFT_TRANSFER / NFT_BURN (not here at all).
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

/// Rules 12..=18 only: from 19 the schedule opens more values and rows (a named gap, `later::check` answers "not here").
pub fn supported(r: &Rules) -> bool { (12..=18).contains(&r.version) }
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
        _ => {}
    }
    w
}

#[allow(dead_code)]
fn unused(ex: &Exec) { let _ = number_of(ex, 0, &Z32, &Z32); }
