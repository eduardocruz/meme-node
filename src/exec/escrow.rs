//! 0xB01 ESCROW_CREATE, 0xB02 ESCROW_FUND, 0xB03 ESCROW_RELEASE, 0xB04 ESCROW_REFUND, 0xB05 ESCROW_CANCEL (rule 11 "Escrow") and ESCROW_END (queue item 0x0F40): the Escrow record (0x0B01),
//! their step-6 checks and handlers.
//!
//! Source: the official 6529 Validator 0.31.18 (https://github.com/6529-Collections/6529-validator, commit bd0c606, Apache-2.0, Copyright 6529 Collections), re-expressed here, not copied:
//! `chain-tx/src/escrow.rs` (bodies, `check_create`, `check_fund`, `check_id`), `chain-tx/src/work/escrow.rs` (the prices), `chain-exec/src/handlers/escrow.rs` (`create`, `fund`, `release`,
//! `refund`, `cancel`, `end`, `time_state`, `pay_prize`), `chain-exec/src/typed/escrow.rs` (the record), `chain-exec/src/held_money.rs` (`hold`, `pay_out`).
//! Status: compared with the official handlers on made-up inputs (`tests/official_cases.rs`, `data/official-op-cases.json.gz`); NOT verified on a real block (no escrow op is in the replayable
//! range). ESCROW_END is written (`end`) but nothing runs the queue item yet (the block-end queue knows no kind 0x0F40): see docs/OFFICIAL-CASES.md.
use super::check::{Chk, Hdr, BOUND, ENUM, FIELD};
use super::member::{number_of, numbers_assign, queue_add};
use super::rec::*;
use super::{fail, Body, Exec, Res, R};
use crate::hash::B32;

/// `Escrow.status`.
pub const FUNDING: u8 = 1;
pub const ACTIVE: u8 = 2;
pub const RELEASED: u8 = 3;
pub const REFUNDED: u8 = 4;
pub const CANCELLED: u8 = 5;
const fn terminal(s: u8) -> bool { matches!(s, RELEASED | REFUNDED | CANCELLED) }
/// Templates and controller kinds.
const CONTROLLED: u16 = 1;
const PRIZE: u16 = 2;
const C_NONE: u8 = 0;
const C_PRINCIPAL: u8 = 1;
const C_ADDRESS: u8 = 2;
/// ESCROW_END's queue kind (`chain_state::queue::ESCROW_END`).
pub const ESCROW_END: u16 = 0x0f40;
/// `escrow::ENTRY` (maxEscrowMs 350 days, escrowSettleMarginMs 7 days, escrowEndRetries 7), the same at every rule 11..19.
pub const MAX_ESCROW_MS: u64 = 30_240_000_000;
pub const SETTLE_MARGIN_MS: u64 = 604_800_000;
pub const END_RETRIES: u8 = 7;
const MAX_RANK: u32 = 16;
/// `work::escrow`: a present read, a credit to an address (the table escrow's row keeps, `PriceTable::W1`), the flat price of ESCROW_END by class, and a prize create's share of the system budget.
const READ: u64 = 3_700;
const CREDIT: u64 = 11_100;
pub const END_CLASS_1: u64 = 23_500;
pub const END_CLASS_2: u64 = 323_200;
pub const fn prize_items(retries: u8) -> u64 { (1 + retries as u64) * END_CLASS_2 }
const ADDRESS: u8 = 2;
const HELD: u8 = 5;
const DAY_MS: u64 = 86_400_000;

/// One payout: `rank` (0 for a payee), the payee address, the amount.
#[derive(Clone, Debug, PartialEq)]
pub struct Payout { pub rank: u8, pub payee: Addr, pub amount: u128 }
/// `typed::escrow::Escrow`: header `0b01 0001`, then the fields in the record's order.
#[derive(Clone, Debug, PartialEq)]
pub struct Escrow {
    pub template: u16, pub funder: Addr, pub controller_kind: u8, pub controller: B32, pub asset: B32, pub target: u128, pub funded: u128, pub status: u8,
    pub decision_id: B32, pub result_time: u64, pub deadline: u64, pub refund_to: Addr, pub end_runs: u8, pub payouts: Vec<Payout>,
}
impl Escrow {
    pub fn enc(&self) -> Vec<u8> {
        let mut w = W::rec(0x0b01).u16(self.template).raw(&self.funder).u8(self.controller_kind).raw(&self.controller).raw(&self.asset).u128(self.target).u128(self.funded).u8(self.status)
            .raw(&self.decision_id).u64(self.result_time).u64(self.deadline).raw(&self.refund_to).u8(self.end_runs).u32(self.payouts.len() as u32);
        for p in &self.payouts { w = w.u8(p.rank).raw(&p.payee).u128(p.amount); }
        w.done()
    }
    pub fn dec(v: &[u8]) -> Option<Escrow> {
        if v.len() < 4 || v[..2] != [0x0b, 0x01] { return None; }
        let mut r = Rd::val(v)?;
        let mut e = Escrow { template: r.u16()?, funder: r.addr()?, controller_kind: r.u8()?, controller: r.b32()?, asset: r.b32()?, target: r.u128()?, funded: r.u128()?, status: r.u8()?,
            decision_id: r.b32()?, result_time: r.u64()?, deadline: r.u64()?, refund_to: r.addr()?, end_runs: r.u8()?, payouts: vec![] };
        let n = r.u32()? as usize;
        if n > 16 { return None; }
        for _ in 0..n { e.payouts.push(Payout { rank: r.u8()?, payee: r.addr()?, amount: r.u128()? }); }
        (r.left() == 0).then_some(e)
    }
}
pub fn escrow_key(id: &B32) -> Vec<u8> { key(0x0b01, &[id]) }

// ---- step 6 ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
fn d(f: u32, i: u32) -> u32 { (f << 16) | i }

/// `escrow::check_create`, in field order.
pub fn check_create(b: &Body, h: &Hdr, r: &super::Rules) -> Chk {
    let max = r.def().map(|x| x.max_amount.parse::<u128>().unwrap_or(u128::MAX)).unwrap_or(u128::MAX);
    let (template, controller_kind) = (b.u("template") as u16, b.u("controllerKind") as u8);
    // 1: CONTROLLED, or DECISION_PRIZE (opened with the rule-11 row)
    let prize = match template { CONTROLLED => false, PRIZE => true, _ => return Err((ENUM, d(1, 0))) };
    if b.b32("assetId") != r.asset { return Err((FIELD, d(2, 0))); }
    let (target, initial) = (b.u("target"), b.u("initialAmount"));
    if target == 0 || target > max { return Err((BOUND, d(3, 0))); }
    if initial > target { return Err((BOUND, d(4, 0))); }
    match (prize, controller_kind) {
        (false, C_PRINCIPAL | C_ADDRESS) | (true, C_NONE) => {}
        (false, _) => return Err((ENUM, d(5, 0))),
        (true, _) => return Err((FIELD, d(5, 0))),
    }
    let controller = b.b32("controller");
    let controller_ok = if prize { controller == Z32 } else { controller != Z32 && (controller_kind != C_ADDRESS || word_addr(&controller).is_some()) };
    if !controller_ok { return Err((FIELD, d(6, 0))); }
    if (b.b32("decisionId") != Z32) != prize { return Err((FIELD, d(7, 0))); }
    let result_time = b.u("resultTime") as u64;
    if (result_time != 0) != prize { return Err((FIELD, d(8, 0))); }
    let deadline = b.u("deadline") as u64;
    let ok = deadline > h.not_before && deadline - h.not_before <= MAX_ESCROW_MS && (!prize || (deadline >= result_time && deadline - result_time >= SETTLE_MARGIN_MS));
    if !ok { return Err((FIELD, d(9, 0))); }
    let refund_to = b.addr("refundTo");
    if refund_to != [0u8; 20] && addr_word(&refund_to) == h.key_id { return Err((FIELD, d(10, 0))); }
    let pays = b.arr("payouts");
    if pays.is_empty() { return Err((BOUND, d(11, 0))); }
    let mut before: Option<(u8, Addr)> = None;
    let mut sum: Option<u128> = Some(0);
    for (i, x) in pays.iter().enumerate() {
        let (rank, payee, amount) = (x.u("rank") as u32, x.addr("payee"), x.u("amount"));
        let ok = amount >= 1 && if !prize { rank == 0 && payee != [0u8; 20] && before.is_none_or(|p| p.1 < payee) } else { payee == [0u8; 20] && (1..=MAX_RANK).contains(&rank) && before.is_none_or(|p| (p.0 as u32) < rank) };
        if !ok { return Err((FIELD, d(11, i as u32 + 1))); }
        before = Some((rank as u8, payee));
        sum = sum.and_then(|s| s.checked_add(amount));
    }
    if sum != Some(target) { return Err((FIELD, d(11, 0))); }
    Ok(())
}
/// `escrow::check_fund`.
pub fn check_fund(b: &Body, r: &super::Rules) -> Chk {
    let max = r.def().map(|x| x.max_amount.parse::<u128>().unwrap_or(u128::MAX)).unwrap_or(u128::MAX);
    if b.b32("escrowId") == Z32 { return Err((FIELD, d(1, 0))); }
    let a = b.u("amount");
    if a == 0 || a > max { return Err((BOUND, d(2, 0))); }
    Ok(())
}
/// `escrow::check_id` (release, refund, cancel).
pub fn check_id(b: &Body) -> Chk {
    if b.b32("escrowId") == Z32 { return Err((FIELD, d(1, 0))); }
    Ok(())
}

// ---- handlers -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
fn signer(ex: &Exec) -> Result<Addr, Res> {
    match ex.ctx.actor_tag {
        0 | 1 => Ok(ex.ctx.actor),
        _ => Err(Res::Internal("a session key or group key signs no escrow operation")),
    }
}
/// `read`: absent is `None`; a value that does not decode is `None` from rule 18 (`escrow_read_strict`) and stops the block before.
fn read(ex: &Exec, id: &B32) -> Result<Option<Escrow>, Res> {
    let Some(v) = ex.get(&escrow_key(id)) else { return Ok(None) };
    match Escrow::dec(v) {
        Some(e) => Ok(Some(e)),
        None if ex.ctx.rules.def().is_some_and(|d| d.escrow_read_strict) => Ok(None),
        None => Err(Res::State("typed get of an undecodable 0b01")),
    }
}
fn load(ex: &Exec, id: &B32) -> Result<Escrow, Res> {
    match read(ex, id)? { Some(e) => Ok(e), None => fail(0x1002, d(1, 0)) }
}
fn check_asset(ex: &Exec, e: &Escrow) -> R { if e.asset != ex.ctx.rules.asset { return fail(0x2b07, 0); } Ok(()) }
fn check_not_terminal(e: &Escrow) -> R { if terminal(e.status) { return fail(0x2b01, 0); } Ok(()) }
fn check_before_deadline(ex: &Exec, e: &Escrow) -> R { if ex.ctx.now_ms >= e.deadline { return fail(0x2b06, 0); } Ok(()) }
fn signed_by_controller(ex: &Exec, a: &Addr, e: &Escrow) -> bool {
    match e.controller_kind {
        C_ADDRESS => word_addr(&e.controller) == Some(*a),
        C_PRINCIPAL => ex.ctx.principal != Z32 && ex.ctx.principal == e.controller,
        _ => false,
    }
}
fn bal(ex: &mut Exec, kind: u8, holder: &B32, asset: &B32, amount: u128) { super::sponsor::put_balance(ex, kind, holder, asset, amount) }
/// `held_money::hold`: `Balance[ADDRESS from]` to `Balance[HELD id]`.
fn hold(ex: &mut Exec, from: &Addr, id: &B32, asset: &B32, amount: u128) -> R {
    if !ex.ctx.rules.def().is_some_and(|d| d.held_money) { return Err(Res::Internal("held money under a rule set that doesn't open holder kind 5")); }
    if amount == 0 { return Ok(()); }
    let fw = addr_word(from);
    let left = ex.balance(ADDRESS, &fw, asset).checked_sub(amount).ok_or(Res::Internal("a debit past the balance"))?;
    bal(ex, ADDRESS, &fw, asset, left);
    let h = ex.balance(HELD, id, asset).checked_add(amount).ok_or(Res::Internal("a balance past u128"))?;
    bal(ex, HELD, id, asset, h);
    Ok(())
}
/// `held_money::pay_out`: the held balance to `Balance[ADDRESS to]` at once; the address's first credit assigns its ADDRESS number (`credit_unbound`).
fn pay_out(ex: &mut Exec, id: &B32, asset: &B32, to: &Addr, amount: u128) -> R {
    if amount == 0 { return Ok(()); }
    let left = ex.balance(HELD, id, asset).checked_sub(amount).ok_or(Res::Internal("a debit past the balance"))?;
    bal(ex, HELD, id, asset, left);
    let tw = addr_word(to);
    let nb = ex.balance(ADDRESS, &tw, asset).checked_add(amount).ok_or(Res::Internal("a balance past u128"))?;
    bal(ex, ADDRESS, &tw, asset, nb);
    if number_of(ex, 3, &Z32, &tw).is_none() { numbers_assign(ex, 3, &Z32, &tw); }
    Ok(())
}
fn pay(ex: &mut Exec, id: &B32, e: &Escrow, to: &Addr, amount: u128) -> R {
    if amount == 0 { return Ok(()); }
    ex.meter_add(CREDIT)?;
    pay_out(ex, id, &e.asset, to, amount)
}
fn refund_all(ex: &mut Exec, id: &B32, mut e: Escrow, end: u8) -> R {
    let (to, funded) = (e.refund_to, e.funded);
    pay(ex, id, &e, &to, funded)?;
    e.funded = 0;
    e.status = end;
    ex.put(escrow_key(id), e.enc());
    Ok(())
}

/// A prize's result time: final and DECIDED, final and not, open or never (`time_state`).
#[derive(Clone, Copy, Debug, PartialEq)]
enum TimeState { Decided, NotDecided, Open, Never }
/// `time_state`: the Result read (charged first when `charge`), the Decision read only when that Result is absent or not final.
fn time_state(ex: &mut Exec, e: &Escrow, charge: bool) -> Result<TimeState, Res> {
    if charge { ex.meter_add(READ)?; }
    if let Some(r) = ex.get(&super::result::result_key(&e.decision_id, e.result_time)) {
        let r = super::result::ResultRecord::dec(r).ok_or(Res::State("typed get of an undecodable 060a"))?;
        if r.settled_height != 0 { return Ok(if r.status == super::result::RESULT_DECIDED { TimeState::Decided } else { TimeState::NotDecided }); }
    }
    if charge { ex.meter_add(READ)?; }
    let Some(dv) = ex.get(&key(0x0601, &[&e.decision_id])) else { return Ok(TimeState::Never) };
    let dec = super::decision_ops::Decision::dec(dv).ok_or(Res::State("typed get of an undecodable 0601"))?;
    let t = e.result_time;
    Ok(match dec.status {
        super::decision_ops::PUBLISHED if dec.next_result_time <= t => TimeState::Open,
        super::decision_ops::ARCHIVED if dec.phase == super::decision_ops::PHASE_SETTLING && dec.next_result_time == t => TimeState::Open,
        _ => TimeState::Never,
    })
}
/// `pay_prize`: each rank's amount split over that rank's winners (the first `amount mod k` one unit more), each share to its entry's author's anchor wallet; an absent entry, a share with no
/// anchor wallet and a rank no winner holds go to `refundTo` in one credit at the end. `charge`: a transaction meters; the queue item does not.
fn pay_prize(ex: &mut Exec, id: &B32, e: &Escrow, charge: bool) -> R {
    let r = ex.get(&super::result::result_key(&e.decision_id, e.result_time)).and_then(|v| super::result::ResultRecord::dec(v)).ok_or(Res::State("typed get of an absent or undecodable 060a"))?;
    let mut to_refund: u128 = 0;
    let add = |a: u128, b: u128| a.checked_add(b).ok_or(Res::Internal("a prize past u128"));
    for x in &e.payouts {
        let winners: Vec<_> = r.winners.iter().filter(|w| w.w8 == x.rank).collect();
        if winners.is_empty() { to_refund = add(to_refund, x.amount)?; continue; }
        let k = winners.len() as u128;
        for (i, w) in winners.iter().enumerate() {
            let share = x.amount / k + u128::from((i as u128) < x.amount % k);
            if charge { ex.meter_add(READ)?; }
            let Some(ev) = ex.get(&key(0x0603, &[&w.entry])) else { to_refund = add(to_refund, share)?; continue };
            if share == 0 { continue; }
            let author: B32 = ev.get(super::decisions::ENTRY_OFF_AUTHOR..super::decisions::ENTRY_OFF_AUTHOR + 32).and_then(|b| b.try_into().ok()).ok_or(Res::State("typed get of an undecodable 0603"))?;
            if charge { ex.meter_add(READ)?; }
            let anchor = ex.principal(&author).filter(|p| p.kind == 1 && p.anchor != [0u8; 20]).map(|p| p.anchor);
            let Some(anchor) = anchor else { to_refund = add(to_refund, share)?; continue };
            if charge { ex.meter_add(CREDIT)?; }
            pay_out(ex, id, &e.asset, &anchor, share)?;
        }
    }
    if to_refund > 0 {
        if charge { ex.meter_add(CREDIT)?; }
        pay_out(ex, id, &e.asset, &e.refund_to, to_refund)?;
    }
    Ok(())
}

/// 0xB01 (`handlers::escrow::create`).
pub fn create(ex: &mut Exec, b: &Body) -> R {
    let a = signer(ex)?;
    let cur = ex.ctx.rules.asset;
    let (template, ck) = (b.u("template") as u16, b.u("controllerKind") as u8);
    let deadline = b.u("deadline") as u64;
    if deadline <= ex.ctx.now_ms { return fail(0x100e, d(9, 0)); }
    if template == CONTROLLED {
        if ck == C_PRINCIPAL {
            let ok = ex.principal(&b.b32("controller")).is_some_and(|p| p.kind == 1 && matches!(p.status, 1 | 2));
            if !ok { return fail(0x100f, d(6, 0)); }
        }
    } else {
        let did = b.b32("decisionId");
        let Some(dv) = ex.get(&key(0x0601, &[&did])) else { return fail(0x1002, d(7, 0)) };
        let dec = super::decision_ops::Decision::dec(dv).ok_or(Res::State("typed get of an undecodable 0601"))?;
        if dec.status != super::decision_ops::PUBLISHED || dec.config.kind != 1 || dec.config.first_result == 0 || dec.next_result_time > b.u("resultTime") as u64 { return fail(0x100f, d(7, 0)); }
    }
    let initial = b.u("initialAmount");
    if ex.balance(ADDRESS, &addr_word(&a), &cur) < initial { return fail(0x1007, d(4, 0)); }
    let id = super::ids::object_id(&ex.ctx.tx_id, 0, 0x0b01);
    let target = b.u("target");
    let refund_to = b.addr("refundTo");
    let e = Escrow {
        template, funder: a, controller_kind: ck, controller: b.b32("controller"), asset: cur, target, funded: initial, status: if initial == target { ACTIVE } else { FUNDING },
        decision_id: b.b32("decisionId"), result_time: b.u("resultTime") as u64, deadline, refund_to: if refund_to == [0u8; 20] { a } else { refund_to }, end_runs: 0,
        payouts: b.arr("payouts").iter().map(|x| Payout { rank: x.u("rank") as u8, payee: x.addr("payee"), amount: x.u("amount") }).collect(),
    };
    ex.put(escrow_key(&id), e.enc());
    hold(ex, &a, &id, &cur, initial)?;
    if template == PRIZE { ex.meter_add(prize_items(END_RETRIES))?; }
    queue_add(ex, 1, deadline, ESCROW_END, &id, &[template as u8]);
    Ok(())
}

/// 0xB02 (`handlers::escrow::fund`).
pub fn fund(ex: &mut Exec, b: &Body) -> R {
    let a = signer(ex)?;
    let id = b.b32("escrowId");
    let mut e = load(ex, &id)?;
    check_asset(ex, &e)?;
    if e.funder != a { return fail(0x1004, 0); }
    check_not_terminal(&e)?;
    check_before_deadline(ex, &e)?;
    let amount = b.u("amount");
    let Some(funded) = e.funded.checked_add(amount).filter(|f| *f <= e.target) else { return fail(0x2b02, d(2, 0)) };
    if ex.balance(ADDRESS, &addr_word(&a), &e.asset) < amount { return fail(0x1007, d(2, 0)); }
    let asset = e.asset;
    hold(ex, &a, &id, &asset, amount)?;
    e.funded = funded;
    if funded == e.target { e.status = ACTIVE; }
    ex.put(escrow_key(&id), e.enc());
    Ok(())
}

/// 0xB03 (`handlers::escrow::release`).
pub fn release(ex: &mut Exec, b: &Body) -> R {
    let a = signer(ex)?;
    let id = b.b32("escrowId");
    let mut e = load(ex, &id)?;
    check_asset(ex, &e)?;
    check_not_terminal(&e)?;
    if e.status != ACTIVE { return fail(0x2b03, 0); }
    if e.template == CONTROLLED {
        if !signed_by_controller(ex, &a, &e) { return fail(0x1004, 0); }
        check_before_deadline(ex, &e)?;
        for x in e.payouts.clone() { pay(ex, &id, &e, &x.payee, x.amount)?; }
    } else {
        if time_state(ex, &e, true)? != TimeState::Decided { return fail(0x2b05, 0); }
        pay_prize(ex, &id, &e, true)?;
    }
    e.funded = 0;
    e.status = RELEASED;
    ex.put(escrow_key(&id), e.enc());
    Ok(())
}

/// 0xB04 (`handlers::escrow::refund`).
pub fn refund(ex: &mut Exec, b: &Body) -> R {
    signer(ex)?;
    let id = b.b32("escrowId");
    let e = load(ex, &id)?;
    check_asset(ex, &e)?;
    check_not_terminal(&e)?;
    let past = ex.ctx.now_ms >= e.deadline;
    let due = if e.template == CONTROLLED { past } else {
        match time_state(ex, &e, true)? {
            TimeState::NotDecided | TimeState::Never => true,
            _ if e.status == ACTIVE => false,
            _ => past,
        }
    };
    if !due { return fail(0x2b04, 0); }
    refund_all(ex, &id, e, REFUNDED)
}

/// 0xB05 (`handlers::escrow::cancel`).
pub fn cancel(ex: &mut Exec, b: &Body) -> R {
    let a = signer(ex)?;
    let id = b.b32("escrowId");
    let e = load(ex, &id)?;
    check_asset(ex, &e)?;
    check_not_terminal(&e)?;
    let entitled = match e.status { FUNDING => e.funder == a, ACTIVE => e.template == CONTROLLED && signed_by_controller(ex, &a, &e), _ => false };
    if !entitled { return fail(0x1004, 0); }
    check_before_deadline(ex, &e)?;
    refund_all(ex, &id, e, CANCELLED)
}

/// ESCROW_END's effect when its queue bucket runs (`handlers::escrow::end`), for the item `(id, due, data)`; returns the case that held (1..=6). A system item: no meter.
pub fn end(ex: &mut Exec, id: &B32, due_time: u64) -> Result<u8, Res> {
    let Some(e) = read(ex, id)? else { return Ok(1) };
    let cur = ex.ctx.rules.asset;
    if e.asset != cur {
        if ex.balance(HELD, id, &e.asset) > 0 { return Err(Res::Gap("an escrow that holds a retired asset (switch::burn) is not modelled")); }
        ex.del(&escrow_key(id));
        return Ok(2);
    }
    if terminal(e.status) { ex.del(&escrow_key(id)); return Ok(3); }
    if e.template == PRIZE && e.status == ACTIVE {
        match time_state(ex, &e, false)? {
            TimeState::Decided => { pay_prize(ex, id, &e, false)?; ex.del(&escrow_key(id)); return Ok(4); }
            TimeState::Open if e.end_runs < END_RETRIES => {
                let due = due_time.checked_add(DAY_MS).ok_or(Res::Internal("a due time past 2^64"))?.max(ex.ctx.now_ms);
                let mut e2 = e.clone();
                e2.end_runs += 1;
                ex.put(escrow_key(id), e2.enc());
                queue_add(ex, 1, due, ESCROW_END, id, &[PRIZE as u8]);
                return Ok(5);
            }
            _ => {}
        }
    }
    pay_out(ex, id, &e.asset, &e.refund_to, e.funded)?;
    ex.del(&escrow_key(id));
    Ok(6)
}
