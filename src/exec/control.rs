//! The identity control rule (rule 11+): ControlChange (0x011d) / ControlPending (0x011e), the decision (`decide`), a change that waits (`propose`), `settle_lapsed`, and the CONTROL_DUE queue item (`due`, 0x0F45).
//!
//! Source: the official 6529 Validator 0.31.18 (https://github.com/6529-Collections/6529-validator, commit bd0c606, Apache-2.0, Copyright 6529 Collections), re-expressed here, not copied:
//! `chain-exec/src/control.rs` (`standing_of`, `decide`, `propose`, `settle_lapsed`, `due`, `lapse_reason`, `lapse_change`, `forget`), `chain-exec/src/typed/shared.rs` (`ControlChange`,
//! `ControlPending`), `chain-exec/src/handlers/membership.rs` (`join`, `remove`) and `chain-tx/src/work.rs` (`control_due_work`).
//!
//! What stops with a named `Gap` (never a guess): a signer that holds a wallet policy of its own (`wallet_rule_met`, the wallet path), a first POLICY_SET that waits (the policy-bearing change),
//! and a due change that a delegate or contract wallet signed (rule 19 flags: none is admitted by the executor's envelope).
use super::member::{bind, bound_wallets, queue_add, rejoin_waits};
use super::rec::*;
use super::{fail, Exec, Res, R};
use crate::hash::B32;

/// The control rule's queue item kind (`control::CONTROL_DUE`).
pub const CONTROL_DUE: u16 = 0x0f45;
/// `envelope::CHANGE_JOIN` / `CHANGE_REMOVE` / `CHANGE_FIRST_POLICY`.
pub const CHANGE_JOIN: u8 = 1;
pub const CHANGE_REMOVE: u8 = 2;
pub const CHANGE_FIRST_POLICY: u8 = 3;
/// `ControlChange::PATH_IDENTITY`, `PENDING`, `LAPSED`.
pub const PATH_IDENTITY: u8 = 1;
pub const PENDING: u8 = 1;
pub const LAPSED: u8 = 2;
/// `memberChangeDelayMs` (rule 11 on: 7 days).
pub const DELAY_MS: u64 = 7 * 86_400_000;
/// `control::MAX_PENDING_PER_WALLET` and `MAX_PENDING_PER_IDENTITY`.
pub const MAX_PENDING_PER_WALLET: usize = 2;
pub const MAX_PENDING_PER_IDENTITY: usize = 32;
/// `control::due_work` at the schedule's prices: 52 reads of 3,700, 32 wallet records of 5,600 and 5,000 of compute (`work::control_due_work`, 376,600).
pub const DUE_WORK: u64 = 52 * 3_700 + 32 * 5_600 + 5_000;
/// `AddressBinding.via`: 8 JOINED, 9 MAJORITY (`control::VIA_MAJORITY`), 1 ANCHOR.
pub const VIA_JOINED: u8 = 8;
pub const VIA_MAJORITY: u8 = 9;
const VIA_ANCHOR: u8 = 1;
/// `Rules::control_since_ms` as a UTC day (rule 11's first day, 20,792) and the clock values at rule 11 on (`seniorDays` 2, probation 7 days).
pub const SINCE_DAY: u64 = 20_792;
pub const SENIOR_DAYS: u64 = 2;
pub const PROBATION_DAYS: u64 = 7;
/// `lapse::*`: why a change lapsed.
pub mod lapse {
    pub const IDENTITY: u8 = 1;
    pub const POLICY: u8 = 2;
    pub const PROPOSER: u8 = 3;
    pub const WALLET_BOUND: u8 = 4;
    pub const REJOIN_WAIT: u8 = 5;
    pub const IDENTITY_FULL: u8 = 6;
    pub const WALLET_GONE: u8 = 7;
    pub const LAST_WALLET: u8 = 8;
    pub const WALLET_RULE: u8 = 10;
    pub const CHAMPION: u8 = 11;
}

pub fn change_key(id: &B32) -> Vec<u8> { key(0x011d, &[id]) }
pub fn pending_key(p: &B32) -> Vec<u8> { key(0x011e, &[p]) }

/// `ControlChange` (0x011d): principalId, kind, proposer, wallet, dueMs, an optional first policy, co-signers, status, reason, lapsedMs, signerKey, path (schemaVersion 1; the rule-19 flags are not kept).
#[derive(Clone, Debug, PartialEq)]
pub struct Change {
    pub principal: B32,
    pub kind: u8,
    pub proposer: Addr,
    pub wallet: Addr,
    pub due_ms: u64,
    pub policy: Option<Policy>,
    pub cosigners: Vec<Addr>,
    pub status: u8,
    pub reason: u8,
    pub lapsed_ms: u64,
    pub signer_key: Addr,
    pub path: u8,
}
impl Change {
    pub fn enc(&self) -> Vec<u8> {
        let mut w = W::rec(0x011d).raw(&self.principal).u8(self.kind).raw(&self.proposer).raw(&self.wallet).u64(self.due_ms);
        w = match &self.policy { None => w.u8(0), Some(p) => p.put(w.u8(1)) };
        w = w.u32(self.cosigners.len() as u32);
        for c in &self.cosigners { w = w.raw(c); }
        w.u8(self.status).u8(self.reason).u64(self.lapsed_ms).raw(&self.signer_key).u8(self.path).done()
    }
    pub fn dec(v: &[u8]) -> Option<Change> {
        if v.len() < 4 || v[2..4] != [0, 1] { return None; }
        let mut r = Rd::val(v)?;
        let (principal, kind, proposer, wallet, due_ms) = (r.b32()?, r.u8()?, r.addr()?, r.addr()?, r.u64()?);
        let policy = match r.u8()? { 0 => None, 1 => Some(Policy::get(&mut r)?), _ => return None };
        let n = r.u32()?;
        let mut cosigners = vec![];
        for _ in 0..n { cosigners.push(r.addr()?); }
        let (status, reason, lapsed_ms, signer_key, path) = (r.u8()?, r.u8()?, r.u64()?, r.addr()?, r.u8()?);
        (r.left() == 0).then_some(Change { principal, kind, proposer, wallet, due_ms, policy, cosigners, status, reason, lapsed_ms, signer_key, path })
    }
}

/// `ControlPending` (0x011e): the pending changes, the wallet that proposed each, and the lapsed ones.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Pending { pub changes: Vec<B32>, pub proposers: Vec<Addr>, pub lapsed: Vec<B32> }
impl Pending {
    pub fn enc(&self) -> Vec<u8> {
        let mut w = W::rec(0x011e).u32(self.changes.len() as u32);
        for c in &self.changes { w = w.raw(c); }
        w = w.u32(self.proposers.len() as u32);
        for c in &self.proposers { w = w.raw(c); }
        w = w.u32(self.lapsed.len() as u32);
        for c in &self.lapsed { w = w.raw(c); }
        w.done()
    }
    pub fn dec(v: &[u8]) -> Option<Pending> {
        let mut r = Rd::val(v)?;
        let n = r.u32()?;
        let mut changes = vec![];
        for _ in 0..n { changes.push(r.b32()?); }
        let n = r.u32()?;
        let mut proposers = vec![];
        for _ in 0..n { proposers.push(r.addr()?); }
        let n = r.u32()?;
        let mut lapsed = vec![];
        for _ in 0..n { lapsed.push(r.b32()?); }
        (r.left() == 0).then_some(Pending { changes, proposers, lapsed })
    }
    fn by(&self, a: &Addr) -> usize { self.proposers.iter().filter(|p| *p == a).count() }
}

/// `pending_of`: ControlPending[p] and whether it is present (a record that does not decode stops).
fn pending_of(ex: &Exec, p: &B32) -> Result<(Pending, bool), Res> {
    match ex.get(&pending_key(p)) {
        None => Ok((Pending::default(), false)),
        Some(v) => Ok((Pending::dec(v).ok_or(Res::State("0x011e ControlPending does not decode"))?, true)),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Standing { Senior, Probation, Junior }

/// `Clock::standing` for a binding's `via` / `boundCycle` at TDH day `n`.
pub fn standing(via: u8, bound_cycle: u32, n: u64) -> Standing {
    if via == VIA_ANCHOR { return Standing::Senior; }
    if via == VIA_JOINED {
        return if n < u64::from(bound_cycle).max(SINCE_DAY) + PROBATION_DAYS { Standing::Probation } else { Standing::Senior };
    }
    if u64::from(bound_cycle) + SENIOR_DAYS <= n { Standing::Senior } else { Standing::Junior }
}

/// p's wallets with their standing, in BoundAt order here (the sorted 0103 rows).
pub struct Wallets { pub list: Vec<(Addr, Standing)> }
impl Wallets {
    pub fn seniors(&self) -> usize { self.list.iter().filter(|(_, s)| *s == Standing::Senior).count() }
    pub fn standing(&self, w: &Addr) -> Option<Standing> { self.list.iter().find(|(x, _)| x == w).map(|(_, s)| *s) }
}

/// `control::standing_of`: Meta read, then each wallet's BoundAt entry and binding (two reads a wallet), charged at the read price. Returns the wallets and Meta's TDH day.
pub fn standing_of(ex: &mut Exec, p: &B32) -> Result<(Wallets, u64), Res> {
    ex.meter_add(super::extras::READ)?;
    let n = u64::from(ex.meta_cycle().ok_or(Res::State("0001 meta"))?);
    let ws = bound_wallets(ex, p);
    ex.meter_add(super::extras::READ * 2 * ws.len() as u64)?;
    let mut list = vec![];
    for a in &ws {
        let b = ex.binding(a).ok_or(Res::State("a BoundAt entry with no binding"))?;
        list.push((*a, standing(b.via, b.bound_cycle, n)));
    }
    Ok((Wallets { list }, n))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome { AtOnce, Waits }

/// The operation a control change of `kind` is (`op_of`).
fn op_of(kind: u8) -> u16 { match kind { CHANGE_JOIN => 0x10f, CHANGE_REMOVE => 0x110, _ => 0x105 } }

/// `control::decide`: every signer (entry 0, then the identity's role-2 co-signers) must be senior (0x2116 NOT_SENIOR naming its signature entry); under wallet rules a co-signer's own record is read (a present
/// one is a `Gap`); the removal of a probationary wallet applies at once; more than half of p's senior wallets signing applies it at once, else it waits.
pub fn decide(ex: &mut Exec, ws: &Wallets, kind: u8, target: Option<&Addr>) -> Result<Outcome, Res> {
    if ex.ctx.actor_tag != 1 { return Err(Res::Gap("a control change signed by other than an identity's wallet")); }
    let first = ex.ctx.actor;
    // `path_of`: an entry 0 that holds a wallet policy of its own is the identity's one signer (the wallet path), not decoded here
    if ex.has(&key(0x0109, &[&addr_word(&first)])) { return Err(Res::Gap("a control change signed by a wallet with its own policy (the wallet path of control::decide)")); }
    let cos = ex.ctx.cosigners.clone();
    let first_cosigner_item = if op_of(kind) == 0x10f { 3u32 } else { 2u32 };
    let mut n = 0usize;
    for (w, item) in std::iter::once((first, 1u32)).chain(cos.iter().enumerate().map(|(j, c)| (*c, first_cosigner_item + j as u32))) {
        if ws.standing(&w) != Some(Standing::Senior) { return fail(0x2116, 0x0200_0000 | item); }
        n += 1;
    }
    // under wallet rules (rule 9) each co-signer's own wallet record is read, 12 RU a byte or an absent read; a present one needs `wallet_rule_met`
    for c in &cos {
        let pol = ex.get(&key(0x0109, &[&addr_word(c)])).map(|x| x.len());
        ex.meter_add(pol.map_or(super::extras::ABSENT, |k| super::extras::POLICY_READ_PER_BYTE * k as u64))?;
        if pol.is_some() { return Err(Res::Gap("a co-signer of a control change holds a wallet policy (wallet_rule_met is not modelled)")); }
    }
    if kind == CHANGE_REMOVE && target.and_then(|t| ws.standing(t)) == Some(Standing::Probation) { return Ok(Outcome::AtOnce); }
    Ok(if 2 * n > ws.seniors() { Outcome::AtOnce } else { Outcome::Waits })
}

/// Deletes the lapsed changes `list` names and empties its lapsed list.
fn clear_lapsed(ex: &mut Exec, list: &mut Pending) {
    for id in list.lapsed.drain(..) { ex.del(&change_key(&id)); }
}

/// `control::settle_lapsed`: ControlPending[p] read (charged as made), its lapsed changes deleted.
pub fn settle_lapsed(ex: &mut Exec, p: &B32) -> R {
    let (mut list, present) = pending_of(ex, p)?;
    ex.meter_add(if present { super::extras::READ } else { super::extras::ABSENT })?;
    if !list.lapsed.is_empty() {
        clear_lapsed(ex, &mut list);
        store_pending(ex, p, &list);
    }
    Ok(())
}

/// `control::propose`: a change that waits memberChangeDelayMs. At most 2 pending changes a proposing wallet and 32 an identity (0x2117, field 0); `ControlChange[id]`, `id = ObjectId(txId, 0, opType)`; its id and
/// proposer appended to ControlPending[p]; a CONTROL_DUE item queued at its due time, whose work is prepaid.
pub fn propose(ex: &mut Exec, p: &B32, kind: u8, wallet: Addr, policy: Option<Policy>) -> R {
    if kind == CHANGE_FIRST_POLICY || policy.is_some() { return Err(Res::Gap("a first POLICY_SET that waits as a pending change (the policy-bearing ControlChange is not modelled)")); }
    let proposer = ex.ctx.actor;
    let (mut list, present) = pending_of(ex, p)?;
    ex.meter_add(if present { super::extras::READ } else { super::extras::ABSENT })?;
    clear_lapsed(ex, &mut list);
    if list.by(&proposer) >= MAX_PENDING_PER_WALLET || list.changes.len() + list.lapsed.len() >= MAX_PENDING_PER_IDENTITY { return fail(0x2117, 0); }
    let id = super::ids::object_id(&ex.ctx.tx_id, 0, op_of(kind));
    ex.meter_add(super::extras::ABSENT)?;
    if ex.has(&change_key(&id)) { return Err(Res::Internal("a control change's id from txId exists already")); }
    let due_ms = ex.ctx.now_ms.checked_add(DELAY_MS).ok_or(Res::Fail(0x1008, 0))?;
    let c = Change { principal: *p, kind, proposer, wallet, due_ms, policy: None, cosigners: ex.ctx.cosigners.clone(), status: PENDING, reason: 0, lapsed_ms: 0, signer_key: proposer, path: PATH_IDENTITY };
    ex.put(change_key(&id), c.enc());
    list.changes.push(id);
    list.proposers.push(proposer);
    ex.put(pending_key(p), list.enc());
    // the queue's head and the due bucket's count, and the CONTROL_DUE item's work, prepaid
    ex.meter_add(2 * super::extras::READ)?;
    ex.meter_add(DUE_WORK)?;
    queue_add(ex, 1, due_ms, CONTROL_DUE, &id, &[]);
    Ok(())
}

/// `unlist`: takes change `id` out of p's pending lists.
fn unlist_change(list: &mut Pending, id: &B32) -> R {
    let i = list.changes.iter().position(|x| x == id).ok_or(Res::Internal("a control change missing from its identity's list"))?;
    if list.proposers.len() != list.changes.len() { return Err(Res::Internal("an identity's pending changes and their proposers differ in length")); }
    list.changes.remove(i);
    list.proposers.remove(i);
    Ok(())
}

/// ControlPending[p] stored; with all three lists empty the record is deleted (official `control::save_pending`).
fn store_pending(ex: &mut Exec, p: &B32, list: &Pending) {
    if list.changes.is_empty() && list.proposers.is_empty() && list.lapsed.is_empty() { ex.del(&pending_key(p)); } else { ex.put(pending_key(p), list.enc()); }
}

/// `forget`: change `id` deleted with its entry in ControlPending[p]; with `clear`, p's lapsed changes too.
fn forget(ex: &mut Exec, p: &B32, id: &B32, clear: bool) -> R {
    ex.del(&change_key(id));
    let (mut list, _) = pending_of(ex, p)?;
    unlist_change(&mut list, id)?;
    if clear { clear_lapsed(ex, &mut list); }
    store_pending(ex, p, &list);
    Ok(())
}

/// `lapse_change`: kept LAPSED with its reason and time, out of p's pending lists and in its lapsed one.
fn lapse_change(ex: &mut Exec, id: &B32, c: Change, reason: u8, now: u64) -> R {
    let p = c.principal;
    let (mut list, _) = pending_of(ex, &p)?;
    unlist_change(&mut list, id)?;
    list.lapsed.push(*id);
    ex.put(pending_key(&p), list.enc());
    ex.put(change_key(id), Change { status: LAPSED, reason, lapsed_ms: now, ..c }.enc());
    Ok(())
}

/// The wallet a binding names as its principal (`policy::bound_to`).
fn bound_to(ex: &Exec, a: &Addr) -> Option<B32> { ex.binding(a).map(|b| b.principal) }

/// `lapse_reason`, in the official order, for change `c` at `now`; `None` while it is still valid.
pub fn lapse_reason(ex: &Exec, c: &Change, now: u64) -> Result<Option<u8>, Res> {
    let p = c.principal;
    let pr = ex.principal(&p).ok_or(Res::State("0101 Principal of a control change"))?;
    if pr.kind != 1 || pr.status != 1 { return Ok(Some(lapse::IDENTITY)); }
    if ex.has(&key(0x0109, &[&p])) { return Ok(Some(lapse::POLICY)); }
    if bound_to(ex, &c.proposer) != Some(p) { return Ok(Some(lapse::PROPOSER)); }
    let reason = match c.kind {
        CHANGE_JOIN => {
            if ex.binding(&c.wallet).is_some() { Some(lapse::WALLET_BOUND) }
            else if rejoin_waits(ex, &c.wallet, &p, now, ex.ctx.rules.rejoin_wait_ms) { Some(lapse::REJOIN_WAIT) }
            else if pr.wallets >= ex.ctx.rules.max_wallets { Some(lapse::IDENTITY_FULL) }
            else { None }
        }
        CHANGE_REMOVE => {
            if ex.binding(&c.wallet).map_or(true, |b| b.principal != p) { Some(lapse::WALLET_GONE) }
            else if pr.wallets < 2 { Some(lapse::LAST_WALLET) }
            else { None }
        }
        _ => return Err(Res::Gap("a first POLICY_SET change coming due (its policy is not modelled)")),
    };
    if reason.is_some() { return Ok(reason); }
    if super::extras::identity_policies(ex.ctx.rules.version) {
        // `wallet_rules_forbid`: the proposer's and each co-signer's own wallet record needs `wallet_rule_met` (not modelled); a joiner with a wallet record of its own is refused
        for a in std::iter::once(&c.proposer).chain(c.cosigners.iter()) {
            if ex.has(&key(0x0109, &[&addr_word(a)])) { return Err(Res::Gap("a due control change whose signer holds a wallet policy (wallet_rule_met is not modelled)")); }
        }
        if c.kind == CHANGE_JOIN && ex.has(&key(0x0109, &[&addr_word(&c.wallet)])) { return Ok(Some(lapse::WALLET_RULE)); }
    }
    Ok(None)
}

/// `control::due`: the CONTROL_DUE item of change `id` due at `due_time`, at block time `ex.ctx.now_ms` (a system item: nothing is metered). A cancelled change leaves nothing; one that is still valid
/// applies (a join binds its wallet with `via` 8, a removal runs `remove_effects`) and is forgotten; else it lapses.
pub fn due(ex: &mut Exec, id: &B32, due_time: u64) -> R {
    let now = ex.ctx.now_ms;
    if due_time > now { return Err(Res::Internal("a CONTROL_DUE item run before its due time")); }
    let Some(v) = ex.get(&change_key(id)) else { return Ok(()) };
    let c = Change::dec(v).ok_or(Res::State("0x011d ControlChange does not decode"))?;
    if c.due_ms != due_time || c.status != PENDING { return Err(Res::Internal("a control change that is not its CONTROL_DUE item's pending change")); }
    let p = c.principal;
    if let Some(reason) = lapse_reason(ex, &c, now)? { return lapse_change(ex, id, c, reason, now); }
    match c.kind {
        CHANGE_JOIN => {
            let cycle = ex.meta_cycle().ok_or(Res::State("0001 meta"))?;
            bind(ex, &c.wallet, &p, VIA_JOINED, Z32, cycle)?;
            super::extras::ptdh_bound_read(ex, &c.wallet)?;
        }
        CHANGE_REMOVE => super::extras::remove_effects(ex, &p, &c.wallet)?,
        _ => return Err(Res::Gap("a first POLICY_SET change coming due")),
    }
    forget(ex, &p, id, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn change_and_pending_round_trip() {
        let c = Change { principal: [1; 32], kind: CHANGE_JOIN, proposer: [2; 20], wallet: [3; 20], due_ms: 7, policy: None, cosigners: vec![[4; 20]], status: PENDING, reason: 0, lapsed_ms: 0, signer_key: [2; 20], path: PATH_IDENTITY };
        assert_eq!(Change::dec(&c.enc()), Some(c.clone()));
        // a join with no co-signer is the 121 bytes the chain holds (block 74,909)
        assert_eq!(Change { cosigners: vec![], ..c }.enc().len(), 121);
        let p = Pending { changes: vec![[5; 32]], proposers: vec![[2; 20]], lapsed: vec![] };
        assert_eq!(Pending::dec(&p.enc()), Some(p.clone()));
        assert_eq!(p.enc().len(), 68);
    }

    #[test]
    fn standing_follows_via_and_day() {
        let day = 20_792u64;
        assert_eq!(standing(VIA_ANCHOR, 5, day), Standing::Senior);
        assert_eq!(standing(VIA_MAJORITY, day as u32, day), Standing::Junior);
        assert_eq!(standing(VIA_MAJORITY, day as u32, day + 2), Standing::Senior);
        assert_eq!(standing(VIA_JOINED, 20_000, day + 6), Standing::Probation);
        assert_eq!(standing(VIA_JOINED, 20_000, day + 7), Standing::Senior);
        assert_eq!(DUE_WORK, 376_600);
    }
}
