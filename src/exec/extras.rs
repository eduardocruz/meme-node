//! Identity extras of rule 10 (0x130 HANDLE_RELEASE, 0x112 IDENTITY_EXIT, 0x122 DELEGATION_MANAGER_SET, 0x123 DELEGATION_MANAGER_REVOKE) and the rule-9+ shape of 0x110 IDENTITY_REMOVE.
//!
//! Source: the official 6529 Validator 0.31.18 (https://github.com/6529-Collections/6529-validator, commit bd0c606, Apache-2.0, Copyright 6529 Collections), re-expressed here, not copied:
//! `chain-exec/src/handlers/identity_extras.rs` (`release`, `give_up`, `exit`, `manager_until`, `manager_set`, `manager_revoke`), `handlers/membership.rs` (`remove`, `leave`),
//! `membership.rs` (`unbind_under`), `bindings/mod.rs` (`policy_unbound`), `control.rs` (`remove_effects`, `settle_lapsed`), `ptdh/mask.rs` (`unbound`), `validator_seat.rs` (`unbound`)
//! and `chain-tx/src/work.rs` (`identity_extras_op_work`). Nothing here is verified against a real block (none of these ops is on chain in the replayed range 37,414..55,539).
//!
//! What is modelled and what stops with a named `Gap` (never a guess): the plain shapes (no pTDH summary of the identity, no policy that names the leaving wallet, no pending control list,
//! no validator seat) run to the official effects and the official meter charges; any shape that needs a record this crate does not decode stops.
use super::member::{log_append, queue_add, unlist};
use super::rec::*;
use super::{fail, Body, Exec, Res, R};
use crate::hash::B32;

/// `Prices::read` / `Prices::absent` at the work tables the executor models (rule 6's table: 3,700 for a present read, 2,400 for an absent one; `Meter` charge of `handlers::*`).
pub const READ: u64 = 3_700;
pub const ABSENT: u64 = 2_400;
/// `chain_tx::work::POLICY_READ_PER_BYTE`: an AccountPolicy read costs 12 RU a byte.
pub const POLICY_READ_PER_BYTE: u64 = 12;
/// `identity_extras::MAX_TERM_S`: a manager's / delegation's longest term, 366 days in seconds.
pub const MAX_TERM_S: u64 = 366 * 86_400;
/// `use_case::SUB_DELEGATION`: the record that appoints a manager.
pub const SUB_DELEGATION: u16 = 998;
/// `use_case::PRIMARY_ADDRESS`.
pub const PRIMARY_ADDRESS: u16 = 997;
/// The 0x1008 ARITHMETIC code.
const ARITHMETIC: u16 = 0x1008;

/// `identity_extras::term_ok`: an expiry (Unix seconds) that is not 0, after the block's second and at most 366 days after it.
pub fn term_ok(expiry: u64, now_ms: u64) -> bool {
    let now = now_ms / 1_000;
    expiry != 0 && expiry > now && expiry - now <= MAX_TERM_S
}

// ---- the rule sets this file reads (`chain_tx::rules::Rules`) -------------------------------------------------------------------------------------------------------------------------------
/// `Rules::identity_policies`: native membership with POLICY_SET v1 (rule 9, wallet rules).
pub fn identity_policies(v: u32) -> bool { v >= 9 }
/// `Rules::ptdh`: the proxy-TDH row (rule 10), which keeps an identity's receiving mask at every unbinding.
pub fn ptdh(v: u32) -> bool { v >= 10 }
/// `Rules::control_rule`: the identity control rule (rule 11), with `fail_closed` and held transfers.
pub fn control_rule(v: u32) -> bool { v >= 11 }
/// `Rules::validator_seat`: VALIDATOR_SEAT_SET opens at rule 12.
pub fn validator_seat(v: u32) -> bool { v >= 12 }

fn pen_due(p: &Pending, now: u64) -> bool { p.effective_ms <= now && p.state & 0x80 == 0 }
/// `policy::settled`: a pending change that is due by `now` is the policy in force; returns (in force, pending still waiting).
fn settled(ap: &AccountPolicy, now: u64) -> (Policy, Option<Pending>) {
    match &ap.pending {
        Some(p) if pen_due(p, now) => (p.policy.clone(), None),
        p => (ap.policy.clone(), p.clone()),
    }
}

// ---- HandleTakeBack (0x0133), `identity_extras::{take_back_live, give_up, takes_back}` ---------------------------------------------------------------------------------------------------------
pub fn take_back_key(p: &B32) -> Vec<u8> { key(0x0133, &[p]) }
fn take_back_val(h: &str) -> Vec<u8> { W::rec(0x0133).bytes(h.as_bytes()).done() }
/// The handle named by `HandleTakeBack[p]`, empty when the record is absent.
pub fn take_back_named(ex: &Exec, p: &B32) -> Result<String, Res> {
    match ex.get(&take_back_key(p)) {
        None => Ok(String::new()),
        Some(v) => String::from_utf8(Rd::val(v).and_then(|mut r| r.bytes()).ok_or(Res::State("typed get of an undecodable 0133"))?).map_err(|_| Res::State("0133 handle is not utf-8")),
    }
}
fn hkey(h: &str) -> Vec<u8> { super::h1xx::handle_key(h) }

/// E15: whether p's take-back record is live: it names a handle still RESERVED with holder p past `tau`.
pub fn take_back_live(ex: &Exec, p: &B32, tau: u64) -> Result<bool, Res> {
    let named = take_back_named(ex, p)?;
    if named.is_empty() { return Ok(false); }
    let held = ex.get(&hkey(&named)).and_then(|v| Handle::dec(v)).ok_or(Res::State("typed get of an absent 0105 named by 0133"))?;
    Ok(held.status == 2 && held.reserved_until > tau && held.principal == *p)
}

/// `identity_extras::takes_back` (E7): `held`, the handle `h`, is RESERVED past `tau` with holder p and is the one name `HandleTakeBack[p]` names.
pub fn takes_back(ex: &Exec, p: &B32, h: &str, held: &Handle, tau: u64) -> Result<bool, Res> {
    if held.status != 2 || held.reserved_until <= tau || held.principal != *p { return Ok(false); }
    Ok(take_back_named(ex, p)? == h)
}

/// `identity_extras::give_up`: the handle `old` that p gives up at `tau` (HANDLE_RELEASE, or a rename that is no take-back) is RESERVED until `until`; held for p (E7) and p's one name to take back
/// (E15) unless p's take-back record is live, in which case it goes to the public cooldown (holder zero) and the record stays.
pub fn give_up(ex: &mut Exec, p: &B32, old: &str, tau: u64, until: u64) -> R {
    let live = take_back_live(ex, p, tau)?;
    let holder = if live { Z32 } else { *p };
    ex.put(hkey(old), Handle { principal: holder, status: 2, since: tau, reserved_until: until }.enc());
    if !live { ex.put(take_back_key(p), take_back_val(old)); }
    Ok(())
}

/// 0x130 HANDLE_RELEASE (`identity_extras::release`): check 1 `Principal[p].handle == expectedCurrent` (0x1001, field 1), check 2 the cooldown's end fits u64 (0x1008, 0); then
/// `Handle[old] = (p, RESERVED, tau, tau + handleCooldownMs)` and `HandleTakeBack[p] = old` through `give_up`, a HANDLE_COOLDOWN_END item (0x0f32, object zero, data the handle) due at the end, and
/// `Principal.handle` emptied. No money moves; no `Meter::add` (the base work 56,200 holds its reads).
pub fn handle_release(ex: &mut Exec, b: &Body) -> R {
    let (p, tau) = (ex.ctx.principal, ex.ctx.now_ms);
    let mut pr = ex.principal(&p).ok_or(Res::State("typed get of an absent 0101"))?;
    if pr.handle != b.s("expectedCurrent") { return fail(0x1001, 0x10000); }
    let until = tau.checked_add(ex.ctx.rules.handle_cooldown_ms).ok_or(Res::Fail(ARITHMETIC, 0))?;
    let old = pr.handle.clone();
    give_up(ex, &p, &old, tau, until)?;
    queue_add(ex, 1, until, 0x0f32, &Z32, old.as_bytes());
    pr.handle = String::new();
    ex.put_principal(&p, &pr);
    Ok(())
}

// ---- the manager test (`identity_extras::manager_until`) and 0x122 / 0x123 --------------------------------------------------------------------------------------------------------------------
fn signing_wallet(ex: &Exec) -> Result<Addr, Res> {
    // principal zero's address account (actor tag 0) or a wallet bound to the principal (tag 1); step 5 lets no other signer sign these ops
    match ex.ctx.actor_tag {
        0 => Ok(ex.ctx.actor),
        1 if ex.ctx.principal != Z32 => Ok(ex.ctx.actor),
        _ => Err(Res::Internal("a delegation signed by no wallet past step 9")),
    }
}
/// A Delegation record `(expiry, source, ...)`: (expiry, source).
fn deleg_head(v: &[u8]) -> Option<(u64, u8)> { let mut r = Rd::val(v)?; Some((r.u64()?, r.u8()?)) }

/// The appointment's expiry when wallet `m` is a manager of (`scope`, `holder`) for `collection`, else `None`: the 998 record (all tokens, token zero) for `collection`, then, only when that does not
/// appoint and `collection` is not every collection, the one for every collection (0x8888..88); it appoints when set on the chain (source != 1 IMPORTED) with a term (`term_ok`); with scope 1,
/// the holder's Principal must be an ACTIVE PERSON; and the holder must not be protected (no AccountPolicy at the holder, nor with scope 2 at the identity its wallet is bound to).
pub fn manager_until(ex: &Exec, m: &Addr, scope: u8, holder: &B32, collection: &Addr) -> Result<Option<u64>, Res> {
    let appointed = |c: &Addr| -> Option<u64> {
        let (k0, _, _) = super::h1xx::deleg_keys(scope, holder, c, m, SUB_DELEGATION, 1, &Z32);
        ex.get(&k0).and_then(|v| deleg_head(v)).filter(|(_, src)| *src != 1).map(|(e, _)| e).filter(|e| term_ok(*e, ex.ctx.now_ms))
    };
    let mut until = appointed(collection);
    if until.is_none() && *collection != [0x88; 20] { until = appointed(&[0x88; 20]); }
    let Some(until) = until else { return Ok(None) };
    if scope == 1 {
        let pr = ex.principal(holder).ok_or(Res::State("typed get of an absent 0101 (manager test)"))?;
        if pr.kind != 1 || pr.status != 1 { return Ok(None); }
    }
    if ex.has(&key(0x0109, &[holder])) { return Ok(None); }
    if scope == 2 {
        if let Some(w) = word_addr(holder) {
            if let Some(bd) = ex.binding(&w) {
                if ex.has(&key(0x0109, &[&bd.principal])) { return Ok(None); }
            }
        }
    }
    Ok(Some(until))
}

fn check_manager(ex: &Exec, m: &Addr, b: &Body) -> Result<u64, Res> {
    manager_until(ex, m, b.u("scope") as u8, &b.b32("holder"), &b.addr("collection"))?.ok_or(Res::Fail(0x2122, 0x20000))
}

/// 0x122 DELEGATION_MANAGER_SET (`identity_extras::manager_set`): check 1 the manager test (0x2122, field 2), check 2 `expiry` a term and at most the appointment's (0x2123, field 8); writes the record as
/// DELEGATION_SET does with source 2 and `setBy` the manager, replacing one with the same key (whose index records stay). Base work 58,300 (the table), no `Meter::add`.
pub fn manager_set(ex: &mut Exec, b: &Body) -> R {
    let m = signing_wallet(ex)?;
    let until = check_manager(ex, &m, b)?;
    let expiry = b.u("expiry") as u64;
    if !term_ok(expiry, ex.ctx.now_ms) || expiry > until { return fail(0x2123, 0x80000); }
    let (scope, holder) = (b.u("scope") as u8, b.b32("holder"));
    let (coll, del, uc, all, tok) = (b.addr("collection"), b.addr("delegate"), b.u("useCase") as u16, b.u("allTokens") as u8, b.b32("tokenId"));
    let (k0, k1, k2) = super::h1xx::deleg_keys(scope, &holder, &coll, &del, uc, all, &tok);
    let existed = ex.has(&k0);
    ex.put(k0, W::rec(0x0120).u64(expiry).u8(2).u64(ex.ctx.height).u64(0).u32(0).raw(&m).done());
    if !existed {
        ex.put(k1, empty_val(0x0121));
        ex.put(k2, empty_val(0x0122));
    }
    Ok(())
}

/// 0x123 DELEGATION_MANAGER_REVOKE (`identity_extras::manager_revoke`): check 1 the manager test (0x2122, field 2); then `remove_present`: the record absent is 0x2120 detail 0, else it and its two index records go.
pub fn manager_revoke(ex: &mut Exec, b: &Body) -> R {
    let m = signing_wallet(ex)?;
    check_manager(ex, &m, b)?;
    let (scope, holder) = (b.u("scope") as u8, b.b32("holder"));
    let (coll, del, uc, all, tok) = (b.addr("collection"), b.addr("delegate"), b.u("useCase") as u16, b.u("allTokens") as u8, b.b32("tokenId"));
    let (k0, k1, k2) = super::h1xx::deleg_keys(scope, &holder, &coll, &del, uc, all, &tok);
    if !ex.has(&k0) { return fail(0x2120, 0); }
    ex.del(&k0);
    ex.del(&k1);
    ex.del(&k2);
    Ok(())
}

/// DELEGATION_SET under the identity extras' rules (rule 10, `identity_extras::delegation_set_rules`, safety row A2), run before the record is written: a record of use case 997 needs scope 1 and a delegate
/// bound to the holder identity at the block (one read of the delegate's AddressBinding, metered at the present or absent price), else 0x2124 field 2; any other use case needs `expiry` a term, else 0x2123 field 6.
pub fn delegation_set_rules(ex: &mut Exec, scope: u8, holder: &B32, b: &Body) -> R {
    if b.u("useCase") as u16 != PRIMARY_ADDRESS {
        if !term_ok(b.u("expiry") as u64, ex.ctx.now_ms) { return fail(0x2123, 0x60000); }
        return Ok(());
    }
    if scope != 1 { return fail(0x2124, 0x20000); }
    let bd = ex.binding(&b.addr("delegate"));
    ex.meter_add(if bd.is_some() { READ } else { ABSENT })?;
    if bd.map_or(true, |x| x.principal != *holder) { return fail(0x2124, 0x20000); }
    Ok(())
}

// ---- IDENTITY_JOIN under the identity control rule (`handlers::membership::join`, `control::{standing_of, decide, settle_lapsed, join_effects}`) ------------------------------------------------------------
/// `Rules::control_since_ms` as a UTC day: the control rule's first entry (rule 11, day 20792, `b 1796428800000` in the schedule).
pub const CONTROL_SINCE_DAY: u64 = 20_792;
/// rule 11's `seniorDays` and `memberChangeDelayMs` in whole days (`chain_tx::control::probation_days`).
pub const SENIOR_DAYS: u64 = 2;
pub const PROBATION_DAYS: u64 = 7;
/// `AddressBinding.via` values: 1 ANCHOR, 8 JOINED, 9 MAJORITY (a wallet a senior majority joined at once).
pub const VIA_MAJORITY: u8 = 9;

/// `Clock::standing` for the binding `via` / `bound_cycle` at TDH day `n`: true when senior.
fn senior(via: u8, bound_cycle: u32, n: u64) -> bool {
    if via == 1 { return true; }
    if via == 8 { return n >= u64::from(bound_cycle).max(CONTROL_SINCE_DAY) + PROBATION_DAYS; }
    u64::from(bound_cycle) + SENIOR_DAYS <= n
}

/// The join of rule 11 and later for an identity with no policy in force: p's Meta and each wallet's BoundAt entry and binding are read for the standing (charged as made), every signer (entry 0 and the
/// identity's co-signers) must be senior, and more than half of p's senior wallets must have signed, else the join waits as a pending change (a named `Gap`: ControlChange / ControlPending / CONTROL_DUE
/// are not modelled here). Applied at once: `settle_lapsed` (ControlPending[p] read, charged), the wallet bound with `via` 9 and `boundCycle` = Meta's day, and the pTDH row's read of the wallet's own PtdhHolder.
pub fn control_join(ex: &mut Exec, p: &B32, w: &Addr) -> R {
    let n = control_gate(ex, p)?;
    super::member::bind(ex, w, p, VIA_MAJORITY, Z32, n as u32)?;
    ptdh_bound_read(ex, w)
}

/// `control::{standing_of, decide, settle_lapsed}` of a control change that applies at once (the part of `control_join` before the binding); returns Meta's TDH day.
pub fn control_gate(ex: &mut Exec, p: &B32) -> Result<u64, Res> {
    if ex.ctx.actor_tag != 1 { return Err(Res::Gap("a control change signed by other than an identity's wallet")); }
    let first = ex.ctx.actor;
    // `path_of`: an entry 0 that holds a wallet policy of its own is the identity's one signer (the wallet path), not decoded here
    if ex.has(&key(0x0109, &[&addr_word(&first)])) { return Err(Res::Gap("a control change signed by a wallet with its own policy (the wallet path of control::decide)")); }
    ex.meter_add(READ)?;
    let n = u64::from(ex.meta_cycle().ok_or(Res::State("0001 meta"))?);
    let ws = super::member::bound_wallets(ex, p);
    ex.meter_add(READ * 2 * ws.len() as u64)?;
    let mut seniors = 0usize;
    let mut standing: Vec<(Addr, bool)> = vec![];
    for a in &ws {
        let b = ex.binding(a).ok_or(Res::State("a BoundAt entry with no binding"))?;
        let s = senior(b.via, b.bound_cycle, n);
        if s { seniors += 1; }
        standing.push((*a, s));
    }
    let is_senior = |a: &Addr| standing.iter().find(|(x, _)| x == a).map(|(_, s)| *s);
    let cos = ex.ctx.cosigners.clone();
    let mut signers = 1usize;
    if is_senior(&first) != Some(true) { return Err(Res::Gap("a control change signed by a wallet that is not senior (0x2116 NOT_SENIOR not modelled)")); }
    for c in &cos {
        if is_senior(c) != Some(true) { return Err(Res::Gap("a control change co-signed by a wallet that is not senior (0x2116 NOT_SENIOR not modelled)")); }
        signers += 1;
    }
    // under wallet rules (rule 9) each co-signer's own wallet record is read, 12 RU a byte or an absent read; one that is present needs `wallet_rule_met`, a `Gap`
    for c in &cos {
        let pol = ex.get(&key(0x0109, &[&addr_word(c)])).map(|x| x.len());
        ex.meter_add(pol.map_or(ABSENT, |k| POLICY_READ_PER_BYTE * k as u64))?;
        if pol.is_some() { return Err(Res::Gap("a co-signer of a control change holds a wallet policy (wallet_rule_met is not modelled)")); }
    }
    if 2 * signers <= seniors { return Err(Res::Gap("a control change signed by no senior majority waits as a pending change (propose / CONTROL_DUE are not modelled)")); }
    // `control::settle_lapsed`
    if ex.has(&key(0x011e, &[p])) { return Err(Res::Gap("control::settle_lapsed with a ControlPending record (lapsed changes are not decoded)")); }
    ex.meter_add(ABSENT)?;
    Ok(n)
}

/// `ptdh::mask::bound`: the wallet's own PtdhHolder is read (present 3,700, absent 2,400), charged by the binding operation; one whose `inKeys` is not 0 sets a bit of the identity's mask (a `Gap`).
pub fn ptdh_bound_read(ex: &mut Exec, w: &Addr) -> R {
    if !ptdh(ex.ctx.rules.version) { return Ok(()); }
    match ex.get(&key(0x0816, &[&[0], &addr_word(w)])) {
        None => ex.meter_add(ABSENT),
        Some(_) => Err(Res::Gap("ptdh::mask::bound with a PtdhHolder of the joining wallet: the receiving-mask upkeep is not modelled")),
    }
}

// ---- unbinding with the rule-9..12 reads (`membership::unbind_under`, `control::remove_effects`) ----------------------------------------------------------------------------------------------------
/// IDENTITY_REMOVE's effects for wallet `w` of `p` (`control::remove_effects` and the caller's `Meter::add`s): the pTDH receiving mask's one read of the identity's PtdhHolder (rule 10: absent 2,400; a present
/// summary needs the mask upkeep, a `Gap`), `unlist`, the UNBIND log entry, 1.9's unbinding rule under identity policies (a policy that names `w` needs `Policy::reduced`, a `Gap`; a pending change that names it goes),
/// the validator seat's read (rule 12: one read; a present seat is a `Gap`), `LeftAt[w] = (now, p)`, and the anchor moved to the lowest bound address when it was `w` (one read per remaining wallet).
pub fn remove_effects(ex: &mut Exec, p: &B32, w: &Addr) -> R {
    let (v, now) = (ex.ctx.rules.version, ex.ctx.now_ms);
    let pr = ex.principal(p).ok_or(Res::State("membership::principal"))?;
    let bd = ex.binding(w).ok_or(Res::Internal("unbinding a wallet with no binding"))?;
    let _ = bd;
    if ptdh(v) {
        // `ptdh::mask::unbound`: the identity's PtdhHolder is read once; absent means no mask, nothing written
        if ex.has(&key(0x0816, &[&[1], p])) { return Err(Res::Gap("ptdh::mask::unbound with a PtdhHolder summary of the identity: the receiving-mask upkeep is not modelled")); }
        ex.meter_add(ABSENT)?;
    }
    unlist(ex, p, w)?;
    log_append(ex, 2, p, w)?;
    if identity_policies(v) {
        if let Some(ap) = ex.policy_record(p) {
            let word = addr_word(w);
            let (inforce, pending) = settled(&ap, now);
            if inforce.member_index(&word).is_some() { return Err(Res::Gap("bindings::policy_unbound: a policy that names the leaving wallet becomes ALL over its remaining members (Policy::reduced is not decoded)")); }
            if pending.as_ref().is_some_and(|pe| pe.policy.member_index(&word).is_some()) {
                let rec = AccountPolicy { policy: inforce, pending: None, seq: ap.seq };
                // a due change moved in first (seq + 1), as `policy::settled` does when the record changes
                let seq = if matches!(&ap.pending, Some(pe) if pen_due(pe, now)) { ap.seq + 1 } else { ap.seq };
                ex.put(key(0x0109, &[p]), AccountPolicy { seq, ..rec }.enc());
            }
        }
    }
    if validator_seat(v) {
        if ex.has(&key(0x0134, &[p])) { return Err(Res::Gap("validator_seat::unbound with a ValidatorSeat record of the identity: the seat's deletion is not modelled")); }
        ex.meter_add(READ)?;
    }
    ex.put(key(0x0114, &[w]), LeftAt { left_ms: now, from: *p }.enc());
    if *w == pr.anchor {
        let (new, n) = super::member::lowest_bound(ex, p).ok_or(Res::State("lowest_bound of an empty identity"))?;
        ex.meter_add(READ * n as u64)?;
        let mut p2 = ex.principal(p).ok_or(Res::State("membership::principal"))?;
        p2.anchor = new;
        ex.put_principal(p, &p2);
    }
    Ok(())
}

/// 0x110 IDENTITY_REMOVE at rule 9 and later (`handlers::membership::remove`): under identity policies the handler first reads p's AccountPolicy (12 RU a byte, or an absent read); check 1 the wallet is the
/// signer, or a policy is in force for p, or (rule 11, the identity control rule, no policy) the control path (0x2112, field 1); check 2 `AddressBinding[wallet]` names p (0x2111, field 1); check 3 at least 2 wallets
/// (0x2110, 0); rule 11 settles lapsed control changes for a self-removal (`ControlPending[p]` read; a present record is a `Gap`); then `remove_effects`. Removing ANOTHER wallet under the control rule with no
/// policy is a control change (a vote of the senior wallets), a `Gap`.
pub fn remove(ex: &mut Exec, b: &Body) -> R {
    let (w, p) = (b.addr("wallet"), ex.ctx.principal);
    let v = ex.ctx.rules.version;
    let pol = ex.get(&key(0x0109, &[&p])).map(|x| x.len());
    ex.meter_add(pol.map_or(ABSENT, |n| POLICY_READ_PER_BYTE * n as u64))?;
    let has_policy = pol.is_some();
    let control = control_rule(v) && !has_policy;
    let other = ex.ctx.actor != w;
    if !(ex.ctx.actor_tag == 1 && (!other || has_policy || control)) { return fail(0x2112, 0x10000); }
    match ex.binding(&w) { Some(x) if x.principal == p => {} _ => return fail(0x2111, 0x10000) }
    let pr = ex.principal(&p).ok_or(Res::State("membership::principal"))?;
    if pr.wallets < 2 { return fail(0x2110, 0); }
    if control && other { return Err(Res::Gap("IDENTITY_REMOVE of another wallet under the identity control rule (a control change decided by the senior wallets)")); }
    // official `handlers::membership::remove`: only the removal of ANOTHER wallet under the control rule is a control change (`decide`, then `settle_lapsed`); a wallet's own removal reads nothing more (65,683: 2,400 RU less)
    remove_effects(ex, &p, &w)
}

/// 0x112 IDENTITY_EXIT (`identity_extras::exit`): principal zero, wallet a leaves `from`: check 1 `AddressBinding[a]` names `from` (0x2111, field 1), check 2 `Principal[from].wallets >= 2` (0x2110, 0), check 3 under identity
/// policies: the handler reads `from`'s AccountPolicy (12 RU a byte, or absent) and a wallet that the policy in force or its pending change names refuses 0x2212 (detail 0); a wallet neither names leaves alone
/// (rule 19's contract-wallet own way out, keyType 3, is not modelled: the executor takes no keyType 3). Then `membership::leave` = `remove_effects`. Rule 11's `fail_closed` refusal of a key that holds a wallet's own rules
/// (0x0209 field 1) cannot be reached: no Principal sits at an address word.
pub fn identity_exit(ex: &mut Exec, b: &Body) -> R {
    if ex.ctx.actor_tag != 0 || ex.ctx.principal != Z32 { return Err(Res::Internal("an exit signed by no address account past step 9")); }
    let (a, from, v, now) = (ex.ctx.actor, b.b32("from"), ex.ctx.rules.version, ex.ctx.now_ms);
    match ex.binding(&a) { Some(x) if x.principal == from => {} _ => return fail(0x2111, 0x10000) }
    let pr = ex.principal(&from).ok_or(Res::State("membership::principal"))?;
    if pr.wallets < 2 { return fail(0x2110, 0); }
    if identity_policies(v) {
        let pol = ex.get(&key(0x0109, &[&from])).map(|x| x.len());
        ex.meter_add(pol.map_or(ABSENT, |n| POLICY_READ_PER_BYTE * n as u64))?;
        if let Some(ap) = ex.policy_record(&from) {
            let word = addr_word(&a);
            let (inforce, pending) = settled(&ap, now);
            let names = |p: &Policy| p.member_index(&word).is_some();
            if names(&inforce) || pending.as_ref().is_some_and(|pe| names(&pe.policy)) { return fail(0x2212, 0); }
        }
    }
    remove_effects(ex, &from, &a)
}

#[cfg(test)]
mod control_join_tests {
    use super::*;
    #[test]
    fn seniority_follows_the_control_clock() {
        // ANCHOR is senior at once; JOINED is probationary for 7 days from the later of its cycle and the rule's first day; others are senior seniorDays after boundCycle
        assert!(senior(1, 20_999, 0));
        assert!(!senior(8, 20_000, 20_798));
        assert!(senior(8, 20_000, 20_799));
        assert!(!senior(9, 20_800, 20_801));
        assert!(senior(9, 20_800, 20_802));
        assert!(senior(7, 0, 20_792));
    }
}
