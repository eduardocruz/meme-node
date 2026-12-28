//! 0xA01 FEE_SPONSOR_SET and 0xA02 FEE_SPONSOR_REVOKE (rule 11 "Fee sponsors"), their step-6 checks, and the SPONSOR_END effects they share.
//!
//! Source: the official 6529 Validator 0.31.18 (https://github.com/6529-Collections/6529-validator, commit bd0c606, Apache-2.0, Copyright 6529 Collections), re-expressed here, not copied:
//! `chain-tx/src/sponsor.rs` (`check_set`, `check_revoke`, the bodies), `chain-tx/src/work/sponsor.rs` (the prices), `chain-exec/src/handlers/sponsor.rs` (`set`, `revoke`, `end_allowance`, `end`),
//! `chain-exec/src/held_money.rs` (`hold`, `pay_out`, `held`) and `chain-exec/src/typed/sponsor.rs` (the two records). The fee-step side (modes 1 and 2) is `sponsor_fee.rs`.
//! Status: matches the official handler on made-up inputs (`tests/official_cases.rs`, `data/official-op-cases.json.gz`); no real block holds either op in a state we can replay
//! (one FEE_SPONSOR_SET on chain, block 76,466, outside the replay data): NOT verified on a real block.
use super::check::{Chk, BOUND, ENUM, FIELD};
use super::member::queue_add;
use super::rec::*;
use super::{fail, Body, Exec, Res, R};
use crate::hash::B32;
use crate::sponsor_fee::Allowance;

/// Holder kind 5, `held_money::KIND`.
pub const ESCROW: u8 = 5;
/// Holder kind 2, the address account.
const ADDRESS: u8 = 2;
/// `work::sponsor::SPONSOR_END`: the flat price the set pays for its queue item.
pub const SPONSOR_END_WORK: u64 = 53_100;
/// SPONSOR_END's queue item kind (0x0F34).
pub const SPONSOR_END: u16 = 0x0f34;
/// A present read, and a credit to an address, at the table the sponsor row keeps (`PriceTable::W1`).
const READ: u64 = 3_700;
const CREDIT: u64 = 11_100;
/// `sponsor::OPS`' `NO_SPONSOR`: the operations an allowance never lists.
pub const NO_SPONSOR: [u16; 9] = [0x903, 0x905, 0x10d, 0x10e, 0xa01, 0xa02, 0x1010, 0x1012, 0x1013];

/// `sponsor::check_set` (step 6), in field order. `signer_word` is entry 0's keyId.
pub fn check_set(b: &Body, not_before: u64, signer_word: &B32, r: &super::Rules) -> Chk {
    let d = |f: u32, i: u32| (f << 16) | i;
    let max = r.def().map(|x| x.max_amount.parse::<u128>().unwrap_or(u128::MAX)).unwrap_or(u128::MAX);
    let max_sponsor_ms = r.def().map_or(0, |x| x.max_sponsor_ms);
    let ben = b.arr("beneficiaries");
    if ben.is_empty() { return Err((BOUND, d(1, 0))); }
    for (i, m) in ben.iter().enumerate() {
        let item = i as u32 + 1;
        let (kind, value) = (m.u("kind") as u8, m.b32("value"));
        if !matches!(kind, 1 | 2) { return Err((ENUM, d(1, item))); }
        let ok = value != Z32 && (kind != 2 || (word_addr(&value).is_some() && value != *signer_word));
        if !ok { return Err((FIELD, d(1, item))); }
    }
    let ops = b.raw_arr("ops");
    if ops.is_empty() { return Err((BOUND, d(2, 0))); }
    for (i, c) in ops.iter().enumerate() {
        let code = Body(c).as_u() as u16;
        if NO_SPONSOR.contains(&code) || !super::official_work::rule_ops(r.version).iter().any(|(o, _, _)| *o == code) { return Err((FIELD, d(2, i as u32 + 1))); }
    }
    let (pa, pb, tc, pd, pf) = (b.u("perActionCap"), b.u("perBeneficiaryCap"), b.u("totalCap"), b.u("perBeneficiaryDayCap"), b.u("perBeneficiaryDayFailCap"));
    if pa == 0 || pa > max { return Err((BOUND, d(3, 0))); }
    if pb > max { return Err((BOUND, d(4, 0))); }
    if tc == 0 || tc > max { return Err((BOUND, d(5, 0))); }
    if pd > max { return Err((BOUND, d(6, 0))); }
    if pf > max { return Err((BOUND, d(7, 0))); }
    let flags = b.u("flags") as u8;
    if (pf > 0) != (flags & 1 != 0) { return Err((FIELD, d(7, 0))); }
    if !matches!(flags, 0 | 1 | 5) || (flags & 4 != 0 && pd == 0) { return Err((FIELD, d(8, 0))); }
    let exp = b.u("expiresAt") as u64;
    if !(exp > not_before && exp - not_before <= max_sponsor_ms) { return Err((FIELD, d(9, 0))); }
    Ok(())
}

/// `sponsor::check_revoke`: `allowanceId` non-zero.
pub fn check_revoke(b: &Body) -> Chk {
    if b.b32("allowanceId") == Z32 { return Err((FIELD, 1 << 16)); }
    Ok(())
}

fn signer(ex: &Exec) -> Result<Addr, Res> {
    match ex.ctx.actor_tag {
        0 | 1 => Ok(ex.ctx.actor),
        _ => Err(Res::Internal("a session key or group key signs no sponsor operation")),
    }
}

/// `typed::put` of a `Balance`: a record at 0 is deleted (the official codec keeps no zero record).
pub(super) fn put_balance(ex: &mut Exec, kind: u8, holder: &B32, asset: &B32, amount: u128) {
    if amount == 0 { ex.del(&key(0x0901, &[&[kind], holder, asset])); } else { ex.set_balance(kind, holder, asset, amount); }
}

/// 0xA01 (`handlers::sponsor::set`): the sponsor, the address that signs, sets an allowance aside and funds it whole.
pub fn set(ex: &mut Exec, b: &Body) -> R {
    let a = signer(ex)?;
    let cur = ex.ctx.rules.asset;
    let expires = b.u("expiresAt") as u64;
    if expires <= ex.ctx.now_ms { return fail(0x100e, 9 << 16); }
    let ben: Vec<(u8, B32)> = b.arr("beneficiaries").iter().map(|m| (m.u("kind") as u8, m.b32("value"))).collect();
    for (i, (k, v)) in ben.iter().enumerate() {
        if *k != 1 { continue; }
        ex.meter_add(READ)?;
        // PERSON (1) or SHARED (2), ACTIVE (1) or HELD (2)
        let ok = ex.principal(v).is_some_and(|p| matches!(p.kind, 1 | 2) && matches!(p.status, 1 | 2));
        if !ok { return fail(0x100f, (1 << 16) | (i as u32 + 1)); }
    }
    let total = b.u("totalCap");
    let aw = addr_word(&a);
    if ex.balance(ADDRESS, &aw, &cur) < total { return fail(0x1007, 5 << 16); }
    let id = super::ids::object_id(&ex.ctx.tx_id, 0, 0x0a01);
    let al = Allowance {
        sponsor: a,
        asset_id: cur,
        beneficiaries: ben,
        ops: b.raw_arr("ops").iter().map(|c| Body(c).as_u() as u16).collect(),
        per_action_cap: b.u("perActionCap"),
        per_beneficiary_cap: b.u("perBeneficiaryCap"),
        total_cap: total,
        per_beneficiary_day_cap: b.u("perBeneficiaryDayCap"),
        per_beneficiary_day_fail_cap: b.u("perBeneficiaryDayFailCap"),
        flags: b.u("flags") as u8,
        expires_at: expires,
    };
    ex.put(key(0x0a01, &[&id]), al.enc());
    // held_money::hold: Balance[ADDRESS a] to Balance[ESCROW id] (rule sets that do not open holder kind 5 stop the block)
    if !ex.ctx.rules.def().is_some_and(|d| d.held_money) { return Err(Res::Internal("held money under a rule set that doesn't open holder kind 5")); }
    if total > 0 {
        let left = ex.balance(ADDRESS, &aw, &cur) - total;
        put_balance(ex, ADDRESS, &aw, &cur, left);
        let h = ex.balance(ESCROW, &id, &cur).checked_add(total).ok_or(Res::Internal("a balance past u128"))?;
        put_balance(ex, ESCROW, &id, &cur, h);
    }
    ex.meter_add(SPONSOR_END_WORK)?;
    queue_add(ex, 1, expires, SPONSOR_END, &id, &[]);
    Ok(())
}

/// `end_allowance`: the allowance's balance to the sponsor's address at once, each slot's SponsorUse and the allowance deleted. An allowance in a retired asset (not the currency in force) is a named gap.
fn end_allowance(ex: &mut Exec, id: &B32, al: &Allowance) -> R {
    let cur = ex.ctx.rules.asset;
    if al.asset_id == cur {
        let x = ex.balance(ESCROW, id, &al.asset_id);
        if x > 0 {
            put_balance(ex, ESCROW, id, &al.asset_id, 0);
            // `credit_unbound`: the sponsor's own ADDRESS balance; its first credit assigns the ADDRESS number
            let sw = addr_word(&al.sponsor);
            let nb = ex.balance(ADDRESS, &sw, &cur).checked_add(x).ok_or(Res::Internal("a balance past u128"))?;
            put_balance(ex, ADDRESS, &sw, &cur, nb);
            if super::member::number_of(ex, 3, &Z32, &sw).is_none() { super::member::numbers_assign(ex, 3, &Z32, &sw); }
        }
    } else if ex.balance(ESCROW, id, &al.asset_id) > 0 {
        return Err(Res::Gap("a sponsor allowance that holds a retired asset (switch::burn) is not modelled"));
    }
    for slot in 0..al.beneficiaries.len() {
        ex.del(&key(0x0a02, &[id, &[slot as u8]]));
    }
    ex.del(&key(0x0a01, &[id]));
    Ok(())
}

/// 0xA02 (`handlers::sponsor::revoke`): the sponsor ends an allowance at once and takes its money back.
pub fn revoke(ex: &mut Exec, b: &Body) -> R {
    let a = signer(ex)?;
    let id = b.b32("allowanceId");
    let Some(raw) = ex.get(&key(0x0a01, &[&id])) else { return fail(0x1002, 1 << 16) };
    let al = Allowance::dec(raw).ok_or(Res::State("typed get of an undecodable 0a01"))?;
    if al.sponsor != a { return fail(0x1004, 0); }
    if ex.balance(ESCROW, &id, &al.asset_id) > 0 { ex.meter_add(CREDIT)?; }
    ex.meter_add(READ * al.beneficiaries.len() as u64)?;
    end_allowance(ex, &id, &al)
}

/// SPONSOR_END's effect when its queue bucket runs (`handlers::sponsor::end`): an allowance that still exists ends as a revoke ends it.
pub fn end(ex: &mut Exec, id: &B32) -> R {
    let Some(raw) = ex.get(&key(0x0a01, &[id])) else { return Ok(()) };
    let al = Allowance::dec(raw).ok_or(Res::State("typed get of an undecodable 0a01"))?;
    end_allowance(ex, id, &al)
}
