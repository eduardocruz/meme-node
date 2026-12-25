//! 0x801 PTDH_GRANT (P65 section 10; rules 17+), re-expressed from the official handler `chain-exec/src/handlers/ptdh.rs` (`grant`, v0.31.18, Apache-2.0; no official file is copied),
//! its read-once charging `ptdh/once.rs`, the narrow walk `ptdh/narrow.rs`, owner rule R2 `ptdh/r2.rs`, the step 6 of `chain-tx/src/ptdh_ops.rs` and the prices of `chain-tx/src/work/ptdh.rs`
//! (`GrantShape`). Records and book appends are the ones of `ptdh_book` / `ptdh_row`.
//!
//! Two claims, kept apart. Synthetic: `tools/official-harness/src/bin/opcase.rs` runs the OFFICIAL admission and handler on made-up state (PTDH_GRANT cases) and `tests/official_cases.rs` compares
//! status, code, detail, opWork, handler bytes and every changed row. Real blocks: the four grants of the chain (90,999, 93,097, 95,907, 111,519) are compared with the official write set and RU by the
//! teacher-forced runner (docs/DIFF-60141-TIP.md); no day is verified by it.
//!
//! Named gaps (`Res::Gap`, never a guess): a session key or a bare key as the signer (the handler is wallet-only for a principal), P69's `SignerChange` record (no rule defines it, so nothing is read),
//! and the TDH caps C and T, which need the day's wallet leaves (`hooks.rating_cap`): without the hook the cap tests are skipped and noted (`hooks.cap_unchecked`), as RATING_SET's are.
//! PTDH_REVOKE (0x802) and PTDH_END_SET (0x803) are here (`revoke`, `end_set`; the grant-ending effects are `ptdh_book::end_as_revoke`, run over a recording view and charged read-once). PTDH_RATE (0x804) is not.
use super::check::{Chk, BOUND, ENUM, FIELD};
use super::rec::{addr_word, key, word_addr, Rd, W, Z32};
use super::{fail, Body, Exec, Res, R};
use crate::hash::{k, t, B32};
use crate::ptdh_book::{self as book, Out, Scope};
use crate::ptdh_row::{self as row, Grant, Holder};
use std::collections::{BTreeMap, BTreeSet};
use std::cell::RefCell;
use crate::predict_sys::{Ops, Ov};
use crate::state_predict::View;

const D: fn(u32, u32) -> u32 = |f, i| (f << 16) | i;

// `Rules` keys of the pTDH row at its entry's values (P65 section 11; the release schedule registers none of its own).
const MAX_GRANTEES_PER_TX: usize = 20;
const MAX_GRANTS_PER_GRANTOR: u64 = 4_096;
const MAX_SCOPE_ITEMS: usize = 8;
const MAX_NARROW_SCOPES: u64 = 64;
const MIN_GRANT_AMOUNT: u64 = 1;
/// `chain_tx::ptdh::MAX_END_DAYS`.
const MAX_END_DAYS: u64 = 366;

// codes
const C_CAP: u16 = 0x2801;
const C_SCOPE_TARGET: u16 = 0x2809;
const C_SCOPE_OVERLAP: u16 = 0x280a;
const C_TOO_MANY: u16 = 0x280b;
const C_END_DAY: u16 = 0x280c;
const C_SELF_GRANT: u16 = 0x280d;
const C_GRANTEE_KIND: u16 = 0x280e;
const C_REDUCTION: u16 = 0x280f;
const C_CAP_REP: u16 = 0x2812;
const C_CAP_NIC: u16 = 0x2813;
const C_CAP_WAVE_REP: u16 = 0x2814;
const C_ARITH: u16 = 0x1008;

// the prices (`chain_tx::work::ptdh`, rules 17..19)
const READ: u64 = 3_700;
const ABSENT: u64 = 2_400;
const CAP_WALLET: u64 = 3_700;
const GRANT_ITEM_COMPUTE: u64 = 2_000;
const GRANT_GRANTEE_COMPUTE: u64 = 2_200;
const GRANT_ENTRY_COMPUTE: u64 = 410 + 130;
const WALK_ENTRY_COMPUTE: u64 = (50 + 130) + 2 * (260 + 130);
const IN_BYTES: u64 = 148;
const HOLDER_BYTES: u64 = 229;
const LIST_BYTES: u64 = 111;
const LIST_COUNT_BYTES: u64 = 79;

// scope flag bits (`chain_tx::ptdh_ops::scope`)
const F_UNLIMITED: u8 = 1;
const F_NIC: u8 = 1 << 1;
const F_REP: u8 = 1 << 2;
const F_DECISIONS: u8 = 1 << 3;
const F_WAVE_REP: u8 = 1 << 4;
const F_RESERVED: u8 = 0b1110_0000;
const GRANTEE_PRINCIPAL: u8 = 1;
const GRANTEE_ADDRESS: u8 = 2;
const ALL: B32 = [0xff; 32];

fn lists(s: &Body) -> [Vec<B32>; 4] {
    ["categories", "repWaves", "waves", "decisions"].map(|n| s.raw_arr(n).iter().map(|v| Body(v).as_b32()).collect())
}
fn scope_of(b: &Body) -> Scope {
    let s = Body(b.f("scope"));
    let [categories, rep_waves, waves, decisions] = lists(&s);
    Scope { refs: 0, flags: s.u("flags") as u8, categories, rep_waves, waves, decisions }
}
/// `GrantScope::encode`: flags, then the four lists, each a u32 count and its ids.
fn scope_ce(s: &Scope) -> Vec<u8> {
    let mut v = vec![s.flags];
    for l in [&s.categories, &s.rep_waves, &s.waves, &s.decisions] {
        v.extend_from_slice(&(l.len() as u32).to_be_bytes());
        for id in l { v.extend_from_slice(id); }
    }
    v
}
/// `scopeId = H("6529.PtdhScope.v1", bytes32 keccak256(CE(GrantScope)))`.
pub fn scope_id(s: &Scope) -> B32 { k(&[&t("6529.PtdhScope.v1"), &k(&[&scope_ce(s)])]) }
fn grantees(b: &Body) -> Vec<(u8, B32)> { b.arr("grantees").iter().map(|g| (g.u("kind") as u8, g.b32("id"))).collect() }
fn amounts(b: &Body) -> Vec<u64> { b.raw_arr("amounts").iter().map(|v| Body(v).as_u() as u64).collect() }
fn amount_of(am: &[u64], i: usize) -> u64 { if am.len() == 1 { am[0] } else { am[i] } }
fn items(s: &Scope) -> Vec<(u32, u8, B32)> {
    let mut v = vec![];
    for (w, l) in [&s.categories, &s.rep_waves, &s.waves, &s.decisions].into_iter().enumerate() {
        for id in l { v.push((v.len() as u32 + 1, w as u8, *id)); }
    }
    v
}
fn decision_item(s: &Scope, i: usize) -> u32 { (s.categories.len() + s.rep_waves.len() + s.waves.len() + i + 1) as u32 }
fn wave_item(s: &Scope, i: usize) -> u32 { (s.categories.len() + s.rep_waves.len() + i + 1) as u32 }

/// Step 6 (`ptdh_ops::check_grant`, `check_scope`).
pub fn check_grant(b: &Body) -> Chk {
    let s = scope_of(b);
    let n_items: usize = [&s.categories, &s.rep_waves, &s.waves, &s.decisions].iter().map(|l| l.len()).sum();
    if s.flags & F_RESERVED != 0 { return Err((ENUM, D(1, 0))); }
    let has = |bit: u8| s.flags & bit != 0;
    let overlap = (has(F_UNLIMITED) && (s.flags != F_UNLIMITED || n_items != 0))
        || (has(F_REP) && !s.categories.is_empty())
        || (has(F_WAVE_REP) && !s.rep_waves.is_empty())
        || (has(F_DECISIONS) && (!s.waves.is_empty() || !s.decisions.is_empty()));
    if overlap || (s.flags == 0 && n_items == 0) { return Err((FIELD, D(1, 0))); }
    if n_items > MAX_SCOPE_ITEMS { return Err((BOUND, D(1, MAX_SCOPE_ITEMS as u32 + 1))); }
    let mut before: Option<(u8, B32)> = None;
    for (item, list, id) in items(&s) {
        let ascending = match before { Some((l, prev)) if l == list => id > prev, _ => true };
        if id == Z32 || (list == 0 && id == ALL) || !ascending { return Err((FIELD, D(1, item))); }
        before = Some((list, id));
    }
    let gs = grantees(b);
    if gs.is_empty() || gs.len() > MAX_GRANTEES_PER_TX { return Err((BOUND, D(3, 0))); }
    for (i, (kind, id)) in gs.iter().enumerate() {
        let item = i as u32 + 1;
        if !matches!(*kind, GRANTEE_PRINCIPAL | GRANTEE_ADDRESS) { return Err((ENUM, D(3, item))); }
        if *id == Z32 || (*kind == GRANTEE_ADDRESS && word_addr(id).is_none()) { return Err((FIELD, D(3, item))); }
        if gs[..i].contains(&gs[i]) { return Err((FIELD, D(3, item))); }
    }
    let am = amounts(b);
    if am.len() != 1 && am.len() != gs.len() { return Err((FIELD, D(4, 0))); }
    if let Some(i) = am.iter().position(|a| *a < MIN_GRANT_AMOUNT) { return Err((BOUND, D(4, i as u32 + 1))); }
    Ok(())
}

/// `GrantShape` (the price of a grant's body).
struct Shape { narrow: u64, decision: bool, end_day: bool }
impl Shape {
    /// `GrantShape::prepaid`: the system work one grant queues, prepaid.
    fn prepaid(&self, wallet: bool) -> u64 {
        use crate::ptdh_sys::{activation, end, release};
        let k = self.narrow;
        let mut ru = 0;
        if self.decision { ru += activation(k, wallet).price(); }
        if self.end_day {
            ru += end(k, wallet).price();
            if self.decision { ru += release(k).price(); }
        }
        ru
    }
    /// `queued_bytes`: the new state one grant's queued units write, prepaid at `stateRuPerByte`.
    fn queued_bytes(&self, wallet: bool) -> u64 {
        if !self.decision { return 0; }
        let holders = if wallet { 2 } else { 1 };
        let lapse_settle = if self.end_day { LIST_BYTES + LIST_COUNT_BYTES } else { 0 };
        self.narrow * IN_BYTES + holders * HOLDER_BYTES + lapse_settle
    }
}

fn zero_fields(v: &[u8]) -> bool { v.len() < 4 || v[4..].iter().all(|b| *b == 0) }

/// `ptdh::once::Once`: each record is charged once, the first time the transaction reads it (a present read or an absent one) or writes it unread (the meter's lookup); a later read uses the
/// transaction's current value. The principal's record and the signer wallet's binding are step 9's reads and already charged.
struct Once { seen: BTreeSet<Vec<u8>> }
impl Once {
    fn new(ex: &Exec) -> Once {
        let mut seen = BTreeSet::new();
        if ex.ctx.principal != Z32 {
            seen.insert(key(0x0101, &[&ex.ctx.principal]));
            seen.insert(key(0x0102, &[&ex.ctx.actor]));
        }
        Once { seen }
    }
    fn first(&mut self, ex: &mut Exec, k: &[u8]) -> R {
        if self.seen.insert(k.to_vec()) { ex.meter_add(if ex.has(k) { READ } else { ABSENT })?; }
        Ok(())
    }
    fn get(&mut self, ex: &mut Exec, k: &[u8]) -> Result<Option<Vec<u8>>, Res> {
        self.first(ex, k)?;
        Ok(ex.get(k).cloned())
    }
    fn read_apart(&mut self, k: &[u8]) { self.seen.insert(k.to_vec()); }
    /// `records::write` through the meter, a lookup when unread, then the write as is (PtdhByGrantee's empty record is kept).
    fn put_raw(&mut self, ex: &mut Exec, k: Vec<u8>, v: Vec<u8>) -> R {
        self.first(ex, &k)?;
        ex.put(k, v);
        Ok(())
    }
    /// `typed::put` through the meter: a lookup when unread, then the write; a record whose fields are all zero is deleted.
    fn put(&mut self, ex: &mut Exec, k: Vec<u8>, v: Vec<u8>) -> R {
        self.first(ex, &k)?;
        if zero_fields(&v) { ex.del(&k); } else { ex.put(k, v); }
        Ok(())
    }
}

fn get_holder(o: &mut Once, ex: &mut Exec, id: &B32) -> Result<Holder, Res> {
    match o.get(ex, &row::holder_key(row::PRINCIPAL, id))? {
        None => Ok(Holder::default()),
        Some(v) => Holder::dec(&v).ok_or(Res::State("PtdhHolder")),
    }
}
fn get_out(o: &mut Once, ex: &mut Exec, g: &B32, kind: u8, id: &B32) -> Result<(bool, Out), Res> {
    match o.get(ex, &book::out_key(g, kind, id))? {
        None => Ok((false, Out::default())),
        Some(v) => Ok((true, Out::dec(&v).ok_or(Res::State("PtdhOut"))?)),
    }
}
fn add_u64(x: u64, a: u128) -> Result<u64, Res> { u64::try_from(u128::from(x) + a).or_else(|_| fail(C_ARITH, 0)) }

/// One narrow key as the walk read it (`narrow::NarrowKey`).
struct Narrow { kind: u8, id: B32, wave: B32, out: Out, dead: bool }
impl Narrow {
    fn amount(&self, held: bool) -> u128 { if self.dead { 0 } else { u128::from(self.out.amount) + if held { u128::from(self.out.held) } else { 0 } } }
}
fn largest_decision_in(ks: &[Narrow], w: &B32, held: bool) -> u128 { ks.iter().filter(|k| k.kind == book::KEY_DECISION && k.wave == *w).map(|k| k.amount(held)).max().unwrap_or(0) }
fn largest_total(ks: &[Narrow], held: bool) -> u128 {
    let mut waves: std::collections::BTreeMap<B32, (u128, u128)> = Default::default();
    for k in ks {
        let e = waves.entry(k.wave).or_default();
        if k.kind == book::KEY_WAVE { e.0 += k.amount(held) } else { e.1 = e.1.max(k.amount(held)) }
    }
    waves.into_values().map(|(a, b)| a + b).max().unwrap_or(0)
}
/// `narrow::walk`: entries 0..count of the grantor's PtdhNarrowAt, each with its Out and the Wave's or Decision's status.
fn walk(o: &mut Once, ex: &mut Exec, g: &B32, count: u32) -> Result<Vec<Narrow>, Res> {
    let mut out = vec![];
    for i in 0..count {
        let at = o.get(ex, &book::narrow_at_key(g, i))?.ok_or(Res::State("a narrow key below narrowKeys"))?;
        let mut r = Rd::val(&at).ok_or(Res::State("PtdhNarrowAt"))?;
        let (kind, id) = (r.u8().ok_or(Res::State("PtdhNarrowAt"))?, r.b32().ok_or(Res::State("PtdhNarrowAt"))?);
        let (_, ov) = get_out(o, ex, g, kind, &id)?;
        let (wave, dead) = match kind {
            book::KEY_WAVE => {
                let v = o.get(ex, &key(0x0501, &[&id]))?;
                (id, v.as_deref().and_then(super::r7::Wave::dec).map_or(false, |w| w.status == super::r7::WAVE_CLOSED))
            }
            book::KEY_DECISION => {
                let v = o.get(ex, &key(0x0601, &[&id]))?;
                let st = v.as_deref().and_then(super::decision_ops::Decision::dec).map_or(0, |d| d.status);
                (ov.wave_id, st == super::decision_ops::ENDED || st == super::decision_ops::ARCHIVED)
            }
            _ => return Err(Res::State("a narrow key neither WAVE nor DECISION")),
        };
        out.push(Narrow { kind, id, wave, out: ov, dead });
    }
    Ok(out)
}

struct ScopeKey { kind: u8, id: B32, item: u32, present: bool, out: Out, wave: B32, wave_live: u128 }

/// P, the largest narrow total over the scope's narrow keys after the grant, live amounts only.
fn dec_peak_after(ks: &[ScopeKey], walked: Option<&[Narrow]>) -> Result<u64, Res> {
    let mut p: u128 = 0;
    for k in ks {
        let total = match k.kind {
            book::KEY_WAVE => {
                let all = walked.ok_or(Res::State("a WAVE key with no walk"))?;
                u128::from(k.out.amount) + largest_decision_in(all, &k.id, false)
            }
            _ => k.wave_live + u128::from(k.out.amount),
        };
        p = p.max(total);
    }
    u64::try_from(p).or_else(|_| fail(C_ARITH, 0))
}

/// `book::settle_day`: M when no vote scan of a day at or after M has started, else M + 1. One VoteScan read.
fn settle_day(o: &mut Once, ex: &mut Exec, m: u32) -> Result<u32, Res> {
    let (mut scan_day, mut scanning, mut fin) = (0, 0, 0);
    if let Some(v) = o.get(ex, &key(0x0612, &[]))? {
        let mut r = Rd::val(&v).ok_or(Res::State("VoteScan"))?;
        let bad = Res::State("VoteScan");
        let _ = r.u32().ok_or(Res::State("VoteScan"))?;
        scan_day = r.u32().ok_or(Res::State("VoteScan"))?;
        scanning = r.u8().ok_or(Res::State("VoteScan"))?;
        let _ = r.u32().ok_or(Res::State("VoteScan"))?;
        fin = r.u32().ok_or(bad)?;
    }
    Ok(if fin >= m || (scanning != 0 && scan_day >= m) { m + 1 } else { m })
}
/// `book::append`: `id` to day list `list` of `day`.
fn append(o: &mut Once, ex: &mut Exec, list: u8, day: u32, id: &B32) -> R {
    let ck = book::list_count_key(list, day);
    let count = match o.get(ex, &ck)? { None => 0, Some(v) => Rd::val(&v).and_then(|mut r| r.u32()).ok_or(Res::State("PtdhListCount"))? };
    o.put(ex, book::list_key(list, day, count), W::rec(0x0818).raw(id).done())?;
    o.put(ex, ck, W::rec(0x0819).u32(count + 1).done())
}

fn today(o: &mut Once, ex: &mut Exec) -> Result<u32, Res> {
    let v = o.get(ex, &key(0x0001, &[]))?;
    Ok(v.as_deref().and_then(|v| Rd::val(v)?.u32()).unwrap_or(0))
}

/// PTDH_GRANT (section 10).
pub fn grant(ex: &mut Exec, b: &Body) -> R {
    let g = ex.ctx.principal;
    if g == Z32 || ex.ctx.actor_tag != 1 {
        return Err(Res::Gap("PTDH_GRANT signed by a session key or a bare key (the handler is wallet-only for a principal; the other signers are not modelled)"));
    }
    let o = &mut Once::new(ex);
    let sc = scope_of(b);
    let gs = grantees(b);
    let am = amounts(b);
    let end_day = b.u("endDay") as u32;
    // 1. a cut of g's grants under way (P69's lent-cut queue is defined by no rule)
    if let Some(v) = o.get(ex, &book::reduce_key())? {
        if Rd::val(&v).and_then(|mut r| r.b32()) == Some(g) { return fail(C_REDUCTION, 0); }
    }
    // 2. a whole day to become ACTIVE, an end within 366 days (owner rule R2)
    let n_day = today(o, ex)?;
    if !(u64::from(n_day) + 2 <= u64::from(end_day) && u64::from(end_day) <= u64::from(n_day) + MAX_END_DAYS) { return fail(C_END_DAY, D(2, 0)); }
    // 3. what each item names, in flat order
    let mut decision_waves: Vec<B32> = vec![];
    for (item, which, id) in items(&sc) {
        ex.meter_add(GRANT_ITEM_COMPUTE)?;
        let ok = match which {
            0 => o.get(ex, &key(0x0705, &[&id]))?.is_some(),
            1 => o.get(ex, &key(0x0501, &[&id]))?.is_some(),
            2 => o.get(ex, &key(0x0501, &[&id]))?.as_deref().and_then(super::r7::Wave::dec).map_or(false, |w| w.status == super::r7::WAVE_OPEN),
            _ => {
                let d = o.get(ex, &key(0x0601, &[&id]))?.as_deref().and_then(super::decision_ops::Decision::dec);
                decision_waves.push(d.as_ref().map_or(Z32, |d| d.wave_id));
                d.map_or(false, |d| d.config.credit_source == 1 && !matches!(d.status, super::decision_ops::ENDED | super::decision_ops::ARCHIVED))
            }
        };
        if !ok { return fail(C_SCOPE_TARGET, D(1, item)); }
    }
    // 4. a decision would count twice under its wave's key
    if let Some(i) = decision_waves.iter().position(|w| sc.waves.binary_search(w).is_ok()) { return fail(C_SCOPE_OVERLAP, D(1, decision_item(&sc, i))); }
    // 5. each grantee
    for (i, (kind, id)) in gs.iter().enumerate() {
        let item = i as u32 + 1;
        ex.meter_add(GRANT_GRANTEE_COMPUTE)?;
        if *kind == GRANTEE_PRINCIPAL {
            if *id == g { return fail(C_SELF_GRANT, D(3, item)); }
            let p = o.get(ex, &key(0x0101, &[id]))?.as_deref().and_then(super::rec::Principal::dec);
            // an absent Principal reads as the default record (kind 0, status 0): neither a person nor active
            if !p.is_some_and(|p| p.kind == 1 && matches!(p.status, 1 | 2)) { return fail(C_GRANTEE_KIND, D(3, item)); }
        } else {
            let a = word_addr(id).ok_or(Res::Internal("an ADDRESS grantee step 6 let through"))?;
            let bound_to = o.get(ex, &key(0x0102, &[&a]))?.as_deref().and_then(super::rec::Binding::dec).map_or(Z32, |x| x.principal);
            if bound_to == g { return fail(C_SELF_GRANT, D(3, item)); }
        }
    }
    // 6. room: the grants, and the narrow keys g does not hold yet
    let mut h = get_holder(o, ex, &g)?;
    let mut scope_keys: Vec<ScopeKey> = vec![];
    let mut decisions_seen = 0;
    for (kind, id) in sc.vote_keys() {
        if kind != book::KEY_WAVE && kind != book::KEY_DECISION { continue; }
        let (present, out) = get_out(o, ex, &g, kind, &id)?;
        let (item, wave) = if kind == book::KEY_WAVE {
            let i = sc.waves.binary_search(&id).map_err(|_| Res::State("a WAVE key off the list"))?;
            (wave_item(&sc, i), id)
        } else {
            let i = decisions_seen;
            decisions_seen += 1;
            (decision_item(&sc, i), decision_waves[i])
        };
        scope_keys.push(ScopeKey { kind, id, item, present, out, wave, wave_live: 0 });
    }
    let n = gs.len() as u64;
    let new_keys = scope_keys.iter().filter(|k| !k.present).count() as u64;
    if u64::from(h.grants_out) + n > MAX_GRANTS_PER_GRANTOR || u64::from(h.narrow_keys) + new_keys > MAX_NARROW_SCOPES { return fail(C_TOO_MANY, 0); }
    // 7. the caps: cap(g)'s wallets are charged at the cap's price, then the budget families' RaterBudget, then the decision side
    let fam = sc.families();
    let a: u128 = (0..gs.len()).map(|i| u128::from(amount_of(&am, i))).sum();
    let pr = o.get(ex, &key(0x0101, &[&g]))?.as_deref().and_then(super::rec::Principal::dec).ok_or(Res::State("the grantor's Principal"))?;
    ex.meter_add(CAP_WALLET * u64::from(pr.wallets))?;
    for i in 0..pr.wallets { o.read_apart(&key(0x010a, &[&g, &[i]])); }
    let cap = match ex.ctx.hooks.rating_cap {
        Some(c) => Some(c),
        None if ex.ctx.hooks.cap_unchecked => { ex.note("0x801: cap(g) (TDH wallet leaves) not evaluated, the REP, NIC, wave REP and decision caps are not checked"); None }
        None => return Err(Res::Gap("PTDH_GRANT: cap(g) needs the hook rating_cap (the day's TDH wallet leaves)")),
    };
    let budgets = [(fam.rep, row::REP, h.out_rep, h.used_rep, C_CAP_REP), (fam.nic, row::NIC, h.out_nic, h.used_nic, C_CAP_NIC), (fam.wave_rep, row::WAVE_REP, h.out_wave_rep, h.used_wave_rep, C_CAP_WAVE_REP)];
    for (on, matter, out, used, code) in budgets {
        if !on { continue; }
        let spent = match o.get(ex, &key(0x0703, &[&g, &[matter]]))? { None => 0, Some(v) => super::rec::RaterBudget::dec(&v).ok_or(Res::State("RaterBudget"))?.spent };
        let given_yourself = u128::from(spent).saturating_sub(u128::from(used));
        if cap.is_some_and(|c| given_yourself + u128::from(out) + a > c) { return fail(code, 0); }
    }
    let mut walked: Option<Vec<Narrow>> = None;
    if fam.decisions {
        let wide = sc.flags & (F_UNLIMITED | F_DECISIONS) != 0;
        if wide || !sc.waves.is_empty() {
            ex.meter_add(WALK_ENTRY_COMPUTE * u64::from(h.narrow_keys))?;
            walked = Some(walk(o, ex, &g, h.narrow_keys)?);
        }
        let keys_now: &[Narrow] = walked.as_deref().unwrap_or(&[]);
        let base = [h.out_u, h.held_u, h.out_a, h.held_a].iter().map(|x| u128::from(*x)).sum::<u128>();
        if wide {
            if cap.is_some_and(|td| base + largest_total(keys_now, true) + a > td) { return fail(C_CAP, D(1, 0)); }
        } else {
            for sk in scope_keys.iter_mut() {
                let with_grant = u128::from(sk.out.amount) + u128::from(sk.out.held) + a;
                let contest = if sk.kind == book::KEY_WAVE {
                    with_grant + largest_decision_in(keys_now, &sk.id, true)
                } else {
                    let (counted, live) = match walked.as_deref() {
                        Some(all) => all.iter().find(|n| n.kind == book::KEY_WAVE && n.id == sk.wave).map_or((0, 0), |n| (n.amount(true), n.amount(false))),
                        None => {
                            let (_, wo) = get_out(o, ex, &g, book::KEY_WAVE, &sk.wave)?;
                            (u128::from(wo.amount) + u128::from(wo.held), u128::from(wo.amount))
                        }
                    };
                    sk.wave_live = live;
                    with_grant + counted
                };
                if cap.is_some_and(|td| base + contest > td) { return fail(C_CAP, D(1, sk.item)); }
            }
        }
    }
    // the effects: D is the same for every grant of the transaction
    let d = if fam.decisions { let m = today(o, ex)?; settle_day(o, ex, m)? } else { 0 };
    let entries = u64::from(fam.decisions) + u64::from(end_day != 0);
    let shape = Shape { narrow: (sc.waves.len() + sc.decisions.len()) as u64, decision: fam.decisions, end_day: end_day != 0 };
    let sid = scope_id(&sc);
    let first = h.grants_out;
    let tx_id = ex.ctx.tx_id;
    for (i, (gkind, gid)) in gs.iter().enumerate() {
        let id = super::ids::object_id(&tx_id, i as u32, 0x0811);
        let gk = row::grant_key(&id);
        if o.get(ex, &gk)?.is_some() { return Err(Res::Internal("a grant id taken")); }
        let place = first + i as u32;
        let rec = row::Grant {
            grantor: g, grantee_kind: *gkind, grantee: *gid, scope_id: sid, amount: amount_of(&am, i), end_day,
            status: if fam.decisions { book::PENDING } else { book::ACTIVE }, settle_day: d, list_index: place, ..Default::default()
        };
        o.put(ex, gk, rec.enc())?;
        o.put(ex, book::grant_at_key(&g, place), W::rec(0x0812).raw(&id).done())?;
        o.put_raw(ex, book::by_grantee_key(*gkind, gid, &id), W::rec(0x0813).done())?;
        if fam.decisions { append(o, ex, book::SETTLE, d, &id)?; }
        if end_day != 0 { append(o, ex, book::LAPSE, end_day, &id)?; }
        let wallet = *gkind == GRANTEE_ADDRESS;
        ex.meter_add(entries * GRANT_ENTRY_COMPUTE + shape.prepaid(wallet))?;
        ex.growth += shape.queued_bytes(wallet);
        if ex.ru() > ex.ctx.max_work { return fail(0x1009, 0); }
    }
    // the scope, shared by every grant naming it
    let sk = book::scope_key(&sid);
    let mut stored = match o.get(ex, &sk)? { None => Scope::default(), Some(v) => Scope::dec(&v).ok_or(Res::State("PtdhScope"))? };
    if stored.refs == 0 { stored = Scope { refs: 0, ..sc.clone() }; }
    stored.refs = u32::try_from(u64::from(stored.refs) + n).or_else(|_| fail(C_ARITH, 0))?;
    o.put(ex, sk, stored.enc())?;
    // the live amounts, at once
    let grants = n as u32;
    for sk in scope_keys.iter_mut() {
        sk.out.amount = add_u64(sk.out.amount, a)?;
        sk.out.grants += grants;
        if !sk.present {
            sk.out.narrow_index = h.narrow_keys;
            if sk.kind == book::KEY_DECISION { sk.out.wave_id = sk.wave; }
            o.put(ex, book::narrow_at_key(&g, h.narrow_keys), W::rec(0x0817).u8(sk.kind).raw(&sk.id).done())?;
            h.narrow_keys += 1;
        }
        o.put(ex, book::out_key(&g, sk.kind, &sk.id), sk.out.enc())?;
    }
    if sc.flags & F_UNLIMITED != 0 { h.out_u = add_u64(h.out_u, a)?; } else if sc.flags & F_DECISIONS != 0 { h.out_a = add_u64(h.out_a, a)?; }
    if fam.rep { h.out_rep = add_u64(h.out_rep, a)?; }
    if fam.nic { h.out_nic = add_u64(h.out_nic, a)?; }
    if fam.wave_rep { h.out_wave_rep = add_u64(h.out_wave_rep, a)?; }
    h.dec_peak = h.dec_peak.max(dec_peak_after(&scope_keys, walked.as_deref())?);
    // a new grantor joins the grant scan's list (the pTDH row's activation wrote PtdhScan)
    if h.grants_out == 0 {
        let sv = o.get(ex, &book::scan_key())?.ok_or(Res::State("PtdhScan, which activation writes"))?;
        let mut scan = crate::predict_sys::PtdhScan::dec(&sv).ok_or(Res::State("PtdhScan"))?;
        h.grantor_at = scan.grantors;
        o.put(ex, book::grantor_at_key(scan.grantors), W::rec(0x081a).raw(&g).done())?;
        scan.grantors += 1;
        o.put(ex, book::scan_key(), scan.enc())?;
    }
    h.grants_out += grants;
    let hk = row::holder_key(row::PRINCIPAL, &g);
    o.first(ex, &hk)?;
    if h.is_empty() { ex.del(&hk); } else { ex.put(hk, h.enc()); }
    if ex.ru() > ex.ctx.max_work { return fail(0x1009, 0); }
    Ok(())
}

/// The keys PTDH_GRANT reads, for the prefetch list (a key that is not listed reads as absent).
pub fn wants(get: super::r7::Get, b: &Body, who: &B32, tx_id: &B32) -> Vec<Vec<u8>> {
    let mut w: Vec<Vec<u8>> = vec![key(0x0001, &[]), book::reduce_key(), book::scan_key(), key(0x0612, &[]), key(0x0101, &[who])];
    let sc = scope_of(b);
    for (_, which, id) in items(&sc) { w.push(match which { 0 => key(0x0705, &[&id]), 3 => key(0x0601, &[&id]), _ => key(0x0501, &[&id]) }); }
    let sid = scope_id(&sc);
    w.push(book::scope_key(&sid));
    for (kind, id) in gs_of(b) {
        if kind == GRANTEE_PRINCIPAL { w.push(key(0x0101, &[&id])); } else if let Some(a) = word_addr(&id) { w.push(key(0x0102, &[&a])); }
    }
    w.push(row::holder_key(row::PRINCIPAL, who));
    let h = get(&row::holder_key(row::PRINCIPAL, who)).and_then(|v| Holder::dec(&v)).unwrap_or_default();
    for (kind, id) in sc.vote_keys() {
        if kind == book::KEY_WAVE || kind == book::KEY_DECISION { w.push(book::out_key(who, kind, &id)); }
    }
    for m in [row::REP, row::NIC, row::WAVE_REP] { w.push(key(0x0703, &[who, &[m]])); }
    for i in 0..h.narrow_keys {
        let nk = book::narrow_at_key(who, i);
        w.push(nk.clone());
        if let Some(v) = get(&nk) {
            if let Some((kind, id)) = Rd::val(&v).and_then(|mut r| Some((r.u8()?, r.b32()?))) {
                w.push(book::out_key(who, kind, &id));
                w.push(key(if kind == book::KEY_WAVE { 0x0501 } else { 0x0601 }, &[&id]));
            }
        }
    }
    let end_day = b.u("endDay") as u32;
    let n_day = get(&key(0x0001, &[])).and_then(|v| Rd::val(&v)?.u32()).unwrap_or(0);
    for i in 0..gs_of(b).len() {
        let id = super::ids::object_id(tx_id, i as u32, 0x0811);
        w.push(row::grant_key(&id));
    }
    w.push(book::grant_at_key(who, h.grants_out));
    for i in 0..gs_of(b).len() as u32 { w.push(book::grant_at_key(who, h.grants_out + i)); }
    for (kind, gid) in gs_of(b) { for i in 0..gs_of(b).len() { w.push(book::by_grantee_key(kind, &gid, &super::ids::object_id(tx_id, i as u32, 0x0811))); } }
    w.push(book::grantor_at_key(get(&book::scan_key()).and_then(|v| crate::predict_sys::PtdhScan::dec(&v)).map_or(0, |s| s.grantors)));
    // the day lists: SETTLE at D (M or M + 1) and LAPSE at the end day, with each list's count and the entries the grants append at
    let mut days = vec![];
    if sc.families().decisions { days.push((book::SETTLE, n_day)); days.push((book::SETTLE, n_day + 1)); }
    if end_day != 0 { days.push((book::LAPSE, end_day)); }
    for (list, day) in days {
        let ck = book::list_count_key(list, day);
        w.push(ck.clone());
        let count = get(&ck).and_then(|v| Rd::val(&v)?.u32()).unwrap_or(0);
        for i in 0..=gs_of(b).len() as u32 { w.push(book::list_key(list, day, count + i)); }
    }
    w
}
fn gs_of(b: &Body) -> Vec<(u8, B32)> { grantees(b) }


// ---------------------------------------------------------------------------------------------------- 0x802 PTDH_REVOKE and 0x803 PTDH_END_SET
const C_GRANT_ABSENT: u16 = 0x2802;
const C_LAPSED: u16 = 0x2805;
const C_NOT_LIVE: u16 = 0x2807;
const C_NOT_PARTY: u16 = 0x2808;
const MAX_REVOKES_PER_TX: usize = 16;
const ENDED: u8 = 3;
/// `maxScopeItems`' bound, at which PTDH_END_SET prices its queued units (`work::ptdh::SCOPE_ITEMS_CEILING`).
const SCOPE_ITEMS_CEILING: u64 = 8;

/// PTDH_REVOKE's step 6 (`check_revoke`): 1 to `maxRevokesPerTx` ids (0x0109, field 1), each non-zero and above the one before it (0x010D, field 1 and the item).
pub fn check_revoke(b: &Body) -> Chk {
    let ids = b.raw_arr("grantIds");
    if ids.is_empty() || ids.len() > MAX_REVOKES_PER_TX { return Err((BOUND, D(1, 0))); }
    let mut prev: Option<B32> = None;
    for (i, v) in ids.iter().enumerate() {
        let id: B32 = Body(v).as_b32();
        if id == Z32 || prev.is_some_and(|p| id <= p) { return Err((FIELD, D(1, i as u32 + 1))); }
        prev = Some(id);
    }
    Ok(())
}
/// PTDH_END_SET's step 6 (`check_end_set`): `grantId` non-zero (0x010D, field 1).
pub fn check_end_set(b: &Body) -> Chk { if b.b32("grantId") == Z32 { Err((FIELD, D(1, 0))) } else { Ok(()) } }

/// A recording view of the transaction's state under `Ov`: every key the effects read from below is logged with whether it was there.
struct RecView<'a> { get: &'a dyn Fn(&[u8]) -> Option<Vec<u8>>, scan: &'a dyn Fn(&[u8]) -> Vec<(Vec<u8>, Vec<u8>)>, log: RefCell<BTreeMap<Vec<u8>, bool>> }
impl View for RecView<'_> {
    fn get(&self, k: &[u8]) -> Option<Vec<u8>> {
        let v = (self.get)(k);
        self.log.borrow_mut().entry(k.to_vec()).or_insert(v.is_some());
        v
    }
    fn scan(&self, pre: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
        let r = (self.scan)(pre);
        for (k, _) in &r { self.log.borrow_mut().entry(k.clone()).or_insert(true); }
        r
    }
}
/// `ptdh::end::end_as_revoke` over `prior` (on top of the writes `acc` already holds): the keys it touched (read from below or written) with whether each was present below, the writes, and what ending did.
fn run_end(prior_get: &dyn Fn(&[u8]) -> Option<Vec<u8>>, prior_scan: &dyn Fn(&[u8]) -> Vec<(Vec<u8>, Vec<u8>)>, acc: Ops, id: &B32) -> Result<(BTreeMap<Vec<u8>, bool>, Ops, book::Revoked), Res> {
    let view = RecView { get: prior_get, scan: prior_scan, log: RefCell::new(BTreeMap::new()) };
    let (r, m) = { let mut ov = Ov { prior: &view, m: acc }; let r = book::end_as_revoke(&mut ov, id); (r, ov.m) };
    let rv = r.map_err(|g| Res::Gap(g.name))?;
    let mut touched = view.log.into_inner();
    for k in m.keys() { if !touched.contains_key(k) { let present = prior_get(k).is_some(); touched.insert(k.clone(), present); } }
    Ok((touched, m, rv))
}
fn the_grant(o: &mut Once, ex: &mut Exec, id: &B32, item: u32) -> Result<Grant, Res> {
    match o.get(ex, &row::grant_key(id))? {
        None => fail(C_GRANT_ABSENT, D(1, item)),
        Some(v) => Grant::dec(&v).ok_or(Res::State("PtdhGrant")),
    }
}
/// `is_party`: the grant's grantor or grantee identity's signer; a wallet grantee signing as itself with principal zero; or a bound wallet of the identity an ADDRESS grantee is bound to.
fn is_party(o: &mut Once, ex: &mut Exec, gr: &Grant) -> Result<bool, Res> {
    let p = ex.ctx.principal;
    if p != Z32 {
        if gr.grantor == p || (gr.grantee_kind == row::PRINCIPAL && gr.grantee == p) { return Ok(true); }
        if gr.grantee_kind == row::ADDRESS {
            let a = word_addr(&gr.grantee).ok_or(Res::Internal("an ADDRESS grantee that is no address"))?;
            let bound = o.get(ex, &key(0x0102, &[&a]))?.as_deref().and_then(super::rec::Binding::dec).map_or(Z32, |x| x.principal);
            return Ok(bound == p);
        }
        return Ok(false);
    }
    Ok(gr.grantee_kind == row::ADDRESS && gr.grantee == addr_word(&ex.ctx.actor))
}
fn signer_wallet(ex: &Exec, what: &'static str) -> R {
    // tag 1 is a wallet of the principal, tag 0 with principal zero a pre-identity wallet; a session key, a shared-account actor or a grant is another `Signer` (not modelled)
    if (ex.ctx.actor_tag == 1 && ex.ctx.principal != Z32) || (ex.ctx.actor_tag == 0 && ex.ctx.principal == Z32) { Ok(()) } else { Err(Res::Gap(what)) }
}
/// Charges `touched` once each (the read price when it was there below, the absent price when not) and applies `m`.
fn settle_effects(o: &mut Once, ex: &mut Exec, touched: &BTreeMap<Vec<u8>, bool>, m: Ops) -> R {
    for (k, present) in touched { if o.seen.insert(k.clone()) { ex.meter_add(if *present { READ } else { ABSENT })?; } }
    for (k, v) in m { match v { Some(v) => ex.put(k, v), None => { ex.del(&k); } } }
    Ok(())
}

/// 0x802 (`handlers::ptdh::revoke`).
pub fn revoke(ex: &mut Exec, b: &Body) -> R {
    signer_wallet(ex, "PTDH_REVOKE signed by a session key, a shared-account actor or a grant (only a wallet is modelled)")?;
    let o = &mut Once::new(ex);
    let ids: Vec<B32> = b.raw_arr("grantIds").iter().map(|v| Body(v).as_b32()).collect();
    for (k, id) in ids.iter().enumerate() {
        let item = k as u32 + 1;
        let gr = the_grant(o, ex, id, item)?;
        let party = is_party(o, ex, &gr)?;
        if !party { return fail(C_NOT_PARTY, D(1, item)); }
        if gr.status == ENDED { return fail(C_NOT_LIVE, D(1, item)); }
    }
    for id in &ids {
        let (touched, m, r) = {
            let get = |k: &[u8]| ex.get(k).cloned();
            let scan = |p: &[u8]| ex.st.range(p.to_vec()..).take_while(|(k, _)| k.starts_with(p)).map(|(k, v)| (k.clone(), v.clone())).collect::<Vec<_>>();
            run_end(&get, &scan, Ops::new(), id)?
        };
        settle_effects(o, ex, &touched, m)?;
        if r.release_queued { ex.meter_add(crate::ptdh_sys::release(r.narrow_keys).price())?; }
    }
    Ok(())
}

/// 0x803 (`handlers::ptdh::end_set`).
pub fn end_set(ex: &mut Exec, b: &Body) -> R {
    signer_wallet(ex, "PTDH_END_SET signed by a session key, a shared-account actor or a grant (only a wallet is modelled)")?;
    let o = &mut Once::new(ex);
    let (id, end_day) = (b.b32("grantId"), b.u("endDay") as u32);
    let mut gr = the_grant(o, ex, &id, 0)?;
    let party = is_party(o, ex, &gr)?;
    if !party { return fail(C_NOT_PARTY, D(1, 0)); }
    if gr.status == ENDED { return fail(C_NOT_LIVE, D(1, 0)); }
    let n_day = today(o, ex)?;
    if gr.end_day != 0 && gr.end_day <= n_day { return fail(C_LAPSED, D(1, 0)); }
    let lengthens = gr.end_day != 0 && (end_day == 0 || end_day > gr.end_day);
    if lengthens && (ex.ctx.principal == Z32 || ex.ctx.principal != gr.grantor) { return fail(C_NOT_PARTY, D(1, 0)); }
    // owner rule R2 (`ptdh::r2::end_day_ok`, not `given`): from N + 1 to N + 366, never 0
    let (e, n) = (u64::from(end_day), u64::from(n_day));
    if !(n + 1 <= e && e <= n + MAX_END_DAYS) { return fail(C_END_DAY, D(2, 0)); }
    if end_day == gr.end_day { return Ok(()); }
    let wallet = gr.grantee_kind == row::ADDRESS;
    let mut queued = 0;
    if end_day != 0 {
        queued += crate::ptdh_sys::end(SCOPE_ITEMS_CEILING, wallet).price();
        if gr.settle_day != 0 {
            queued += crate::ptdh_sys::release(SCOPE_ITEMS_CEILING).price();
            ex.growth += LIST_BYTES + LIST_COUNT_BYTES;
        }
    }
    if gr.end_day != 0 { queued += crate::ptdh_sys::skip().price(); }
    ex.meter_add(queued)?;
    gr.end_day = end_day;
    o.put(ex, row::grant_key(&id), gr.enc())?;
    if end_day != 0 { append(o, ex, book::LAPSE, end_day, &id)?; }
    Ok(())
}

/// The keys the two handlers read (the prefetch list): each grant, the party tests' bindings, Meta, and for a revoke the keys the grant-ending effects touch, found by running them over a recording view.
pub fn wants_revoke_end(op: u16, get: super::r7::Get, scan: super::r7::Scan, b: &Body) -> Vec<Vec<u8>> {
    let mut w: Vec<Vec<u8>> = vec![key(0x0001, &[]), key(0x0612, &[])];
    let mut add_grant = |w: &mut Vec<Vec<u8>>, id: &B32| -> Option<Grant> {
        w.push(row::grant_key(id));
        let gr = get(&row::grant_key(id)).and_then(|v| Grant::dec(&v))?;
        if gr.grantee_kind == row::ADDRESS { if let Some(a) = word_addr(&gr.grantee) { w.push(key(0x0102, &[&a])); } }
        Some(gr)
    };
    if op == 0x803 {
        let id = b.b32("grantId");
        let end_day = b.u("endDay") as u32;
        add_grant(&mut w, &id);
        if end_day != 0 {
            let ck = book::list_count_key(book::LAPSE, end_day);
            w.push(ck.clone());
            let count = get(&ck).and_then(|v| Rd::val(&v)?.u32()).unwrap_or(0);
            w.push(book::list_key(book::LAPSE, end_day, count));
        }
        return w;
    }
    let ids: Vec<B32> = b.raw_arr("grantIds").iter().map(|v| Body(v).as_b32()).collect();
    let mut acc = Ops::new();
    for id in &ids {
        let Some(gr) = add_grant(&mut w, id) else { continue };
        if gr.status == ENDED { continue; }
        // the keys the effects touch, the writes of the grants before it kept
        let accg = |k: &[u8]| match acc.get(k) { Some(v) => v.clone(), None => get(k) };
        let accs = |p: &[u8]| scan(p);
        if let Ok((touched, m, _)) = run_end(&|k| accg(k), &accs, acc.clone(), id) {
            w.extend(touched.into_keys());
            acc = m;
        }
    }
    w
}
