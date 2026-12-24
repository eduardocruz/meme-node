//! The pTDH grant bookkeeping (P65 sections 3, 7 and 8) re-expressed from the official executor (6529-validator v0.31.18, Apache-2.0; no official file is copied):
//! `ptdh/book.rs` (`load`, `end`, `cut`, `end_votes`, `activate`, `release`, `delete_grant`, the Out / In / narrow-list / grantor-list / budget / mask bookkeeping and the cursor clamps),
//! `ptdh/mask.rs` (`in_keys_changed`, the receiving mask) and `ptdh/end.rs` (`end_as_revoke`, `end_grant_at`, the P65 walk of the merge's routes unit).
//!
//! No state we hold has a pTDH record, so none of this is matched against a real block ("verified on real blocks": none). It is compared with the official functions on MADE-UP state by
//! `tools/official-harness/src/bin/synthdump.rs` (`data/official-synth-book.json`) and `tests/official_synth_book.rs`: "matches answer key (synthetic)".
//! An official `ExecError::Invariant` (a broken chain invariant) is a named stop (`RollGap`) here.
use crate::day_roll::RollGap;
use crate::exec::rec::{Rd, W};
use crate::hash::B32;
use crate::predict_sys::{key, Ov, PtdhScan};
use crate::ptdh_row::{put_holder, Grant, Holder, ADDRESS, PRINCIPAL};

pub const KEY_UNLIMITED: u8 = 1;
pub const KEY_ALL_DECISIONS: u8 = 5;
pub const KEY_WAVE: u8 = 6;
pub const KEY_DECISION: u8 = 7;
/// `ptdh::status`.
pub const PENDING: u8 = 1;
pub const ACTIVE: u8 = 2;
pub const ENDED: u8 = 3;
/// `ptdh::list`.
pub const LAPSE: u8 = 1;
pub const SETTLE: u8 = 2;
/// `scope::*` flag bits (`chain_tx::ptdh_ops::scope`).
const F_UNLIMITED: u8 = 1;
const F_NIC: u8 = 1 << 1;
const F_REP: u8 = 1 << 2;
const F_DECISIONS: u8 = 1 << 3;
const F_WAVE_REP: u8 = 1 << 4;
pub const LENT_NEXT_NONE: u32 = u32::MAX;

fn stop<T>(name: &'static str, need: &str) -> Result<T, RollGap> {
    Err(RollGap { name, need: need.to_string() })
}
const BELOW_ZERO: &str = "a pTDH amount or count below zero (an invariant of the official code)";
const PAST_MAX: &str = "a pTDH amount or count past its width (an invariant of the official code)";

/// A record write as `records::write` makes it: a value whose fields are all zero is deleted.
fn put_rec(ov: &mut Ov, k: Vec<u8>, v: Vec<u8>) {
    if v[4..].iter().all(|b| *b == 0) { ov.del(k) } else { ov.put(k, v) }
}

// ------------------------------------------------------------------------------------------------------ records
/// `PtdhScope[scopeId]` (0810): `refs` and the `GrantScope` (flags, then four lists: categories, repWaves, waves, decisions, each a u32 count and its ids).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Scope {
    pub refs: u32,
    pub flags: u8,
    pub categories: Vec<B32>,
    pub rep_waves: Vec<B32>,
    pub waves: Vec<B32>,
    pub decisions: Vec<B32>,
}
/// `Families` of a scope.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Families {
    pub rep: bool,
    pub nic: bool,
    pub wave_rep: bool,
    pub decisions: bool,
}
impl Families {
    pub fn budget(&self) -> bool {
        self.rep || self.nic || self.wave_rep
    }
}
impl Scope {
    pub fn dec(v: &[u8]) -> Option<Scope> {
        let mut r = Rd::val(v)?;
        let refs = r.u32()?;
        let flags = r.u8()?;
        let mut lists: [Vec<B32>; 4] = Default::default();
        for l in lists.iter_mut() {
            let n = r.u32()?;
            for _ in 0..n {
                l.push(r.b32()?);
            }
        }
        let [categories, rep_waves, waves, decisions] = lists;
        (r.left() == 0).then_some(Scope { refs, flags, categories, rep_waves, waves, decisions })
    }
    pub fn enc(&self) -> Vec<u8> {
        let mut w = W::rec(0x0810).u32(self.refs).u8(self.flags);
        for l in [&self.categories, &self.rep_waves, &self.waves, &self.decisions] {
            w = w.u32(l.len() as u32);
            for i in l.iter() {
                w = w.raw(i);
            }
        }
        w.done()
    }
    fn has(&self, f: u8) -> bool {
        self.flags & f != 0
    }
    /// `GrantScope::families`.
    pub fn families(&self) -> Families {
        let all = self.has(F_UNLIMITED);
        Families {
            rep: all || self.has(F_REP) || !self.categories.is_empty(),
            nic: all || self.has(F_NIC),
            wave_rep: all || self.has(F_WAVE_REP) || !self.rep_waves.is_empty(),
            decisions: all || self.has(F_DECISIONS) || !self.waves.is_empty() || !self.decisions.is_empty(),
        }
    }
    /// `GrantScope::vote_keys`: UNLIMITED or ALL_DECISIONS alone, else each wave, then each decision, in the scope's order.
    pub fn vote_keys(&self) -> Vec<(u8, B32)> {
        if self.has(F_UNLIMITED) {
            return vec![(KEY_UNLIMITED, [0; 32])];
        }
        if self.has(F_DECISIONS) {
            return vec![(KEY_ALL_DECISIONS, [0; 32])];
        }
        self.waves.iter().map(|w| (KEY_WAVE, *w)).chain(self.decisions.iter().map(|d| (KEY_DECISION, *d))).collect()
    }
}

/// `PtdhOut` (0814): amount, held, grants, narrowIndex, waveId, reduceDay, reduceDen (82 bytes after the header).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Out {
    pub amount: u64,
    pub held: u64,
    pub grants: u32,
    pub narrow_index: u32,
    pub wave_id: B32,
    pub reduce_day: u32,
    pub reduce_den: u64,
}
impl Out {
    pub fn dec(v: &[u8]) -> Option<Out> {
        let mut r = Rd::val(v)?;
        let o = Out { amount: r.u64()?, held: r.u64()?, grants: r.u32()?, narrow_index: r.u32()?, wave_id: r.b32()?, reduce_day: r.u32()?, reduce_den: r.u64()? };
        (r.left() == 0).then_some(o)
    }
    pub fn enc(&self) -> Vec<u8> {
        W::rec(0x0814).u64(self.amount).u64(self.held).u32(self.grants).u32(self.narrow_index).raw(&self.wave_id).u32(self.reduce_day).u64(self.reduce_den).done()
    }
}
/// `PtdhIn` (0815): amount, grants.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct In {
    pub amount: u64,
    pub grants: u32,
}
impl In {
    pub fn dec(v: &[u8]) -> Option<In> {
        let mut r = Rd::val(v)?;
        let i = In { amount: r.u64()?, grants: r.u32()? };
        (r.left() == 0).then_some(i)
    }
    pub fn enc(&self) -> Vec<u8> {
        W::rec(0x0815).u64(self.amount).u32(self.grants).done()
    }
}

pub fn scope_key(id: &B32) -> Vec<u8> { key(0x0810, &[id]) }
pub fn grant_at_key(grantor: &B32, i: u32) -> Vec<u8> { key(0x0812, &[grantor, &i.to_be_bytes()]) }
pub fn by_grantee_key(kind: u8, grantee: &B32, id: &B32) -> Vec<u8> { key(0x0813, &[&[kind], grantee, id]) }
pub fn out_key(grantor: &B32, kind: u8, id: &B32) -> Vec<u8> { key(0x0814, &[grantor, &[kind], id]) }
pub fn in_key(hk: u8, holder: &B32, kind: u8, id: &B32) -> Vec<u8> { key(0x0815, &[&[hk], holder, &[kind], id]) }
pub fn narrow_at_key(grantor: &B32, i: u32) -> Vec<u8> { key(0x0817, &[grantor, &i.to_be_bytes()]) }
pub fn list_key(list: u8, day: u32, i: u32) -> Vec<u8> { key(0x0818, &[&[list], &day.to_be_bytes(), &i.to_be_bytes()]) }
pub fn list_count_key(list: u8, day: u32) -> Vec<u8> { key(0x0819, &[&[list], &day.to_be_bytes()]) }
pub fn grantor_at_key(i: u32) -> Vec<u8> { key(0x081a, &[&i.to_be_bytes()]) }
pub fn scan_key() -> Vec<u8> { key(0x081b, &[]) }
pub fn reduce_key() -> Vec<u8> { key(0x081c, &[]) }
pub fn lent_cut_key() -> Vec<u8> { key(0x081d, &[]) }
pub fn lent_cut_at_key(i: u32) -> Vec<u8> { key(0x081e, &[&i.to_be_bytes()]) }
fn grant_key(id: &B32) -> Vec<u8> { crate::ptdh_row::grant_key(id) }

fn b32_rec(ov: &Ov, k: &[u8], name: &'static str) -> Result<B32, RollGap> {
    let Some(v) = ov.get(k) else { return stop(name, "a pTDH list index below its length with no record (an invariant of the official code)") };
    match Rd::val(&v).and_then(|mut r| r.b32()) {
        Some(b) => Ok(b),
        None => stop("ptdh-layout", "a pTDH index record does not decode"),
    }
}
fn u32_rec(ov: &Ov, k: &[u8]) -> Result<u32, RollGap> {
    let Some(v) = ov.get(k) else { return Ok(0) };
    match Rd::val(&v).and_then(|mut r| r.u32()) {
        Some(b) => Ok(b),
        None => stop("ptdh-layout", "a pTDH count record does not decode"),
    }
}
fn holder(ov: &Ov, kind: u8, id: &B32) -> Result<Holder, RollGap> {
    match ov.get(&crate::ptdh_row::holder_key(kind, id)) {
        None => Ok(Holder::default()),
        Some(v) => Holder::dec(&v).ok_or(RollGap { name: "ptdh-holder-layout", need: format!("PtdhHolder (0816) of {} bytes, expected {}", v.len(), Holder::LEN) }),
    }
}
fn grant_get(ov: &Ov, id: &B32) -> Result<Option<Grant>, RollGap> {
    match ov.get(&grant_key(id)) {
        None => Ok(None),
        Some(v) => Grant::dec(&v).map(Some).ok_or(RollGap { name: "ptdh-grant-layout", need: format!("PtdhGrant (0811) of {} bytes, expected {}", v.len(), Grant::LEN) }),
    }
}
fn grant_put(ov: &mut Ov, id: &B32, g: &Grant) {
    put_rec(ov, grant_key(id), g.enc());
}
/// `PtdhScan` as `typed::get` reads it: absent is all zero (the activation values are written by `ptdh_activate`).
fn scan_get(ov: &Ov) -> Result<PtdhScan, RollGap> {
    match ov.get(&scan_key()) {
        None => Ok(PtdhScan { grantors: 0, scan_day: 0, phase: 0, next: 0, finished_day: 0, lapse_day: 0, lapse_next: 0, settle_cursor: 0, settle_next: 0, start_ms: 0, lent_next: 0, group_tail: 0 }),
        Some(v) => PtdhScan::dec(&v).ok_or(RollGap { name: "ptdh-scan-layout", need: "PtdhScan (081b) does not decode".into() }),
    }
}
fn scan_put(ov: &mut Ov, s: &PtdhScan) {
    put_rec(ov, scan_key(), s.enc());
}

fn add(x: u64, by: i128) -> Result<u64, RollGap> {
    let v = match i128::from(x).checked_add(by) {
        Some(v) => v,
        None => return stop("ptdh-past-max", PAST_MAX),
    };
    if v < 0 {
        return stop("ptdh-below-zero", BELOW_ZERO);
    }
    u64::try_from(v).or_else(|_| stop("ptdh-past-max", PAST_MAX))
}
fn add32(x: u32, by: i64) -> Result<u32, RollGap> {
    let v = match i64::from(x).checked_add(by) {
        Some(v) => v,
        None => return stop("ptdh-past-max", PAST_MAX),
    };
    if v < 0 {
        return stop("ptdh-below-zero", BELOW_ZERO);
    }
    u32::try_from(v).or_else(|_| stop("ptdh-past-max", PAST_MAX))
}

// ------------------------------------------------------------------------------------------------------ the receiving mask (`ptdh/mask.rs`)
/// Sets or clears bit `i` of identity p's receiving mask.
fn set_bit(ov: &mut Ov, p: &B32, i: u8, on: bool) -> Result<(), RollGap> {
    if i > 15 {
        return stop("ptdh-mask-bit", "a BoundAt index past 15 (an invariant of the official code)");
    }
    let bit = 1u16 << i;
    let mut h = holder(ov, PRINCIPAL, p)?;
    let mask = if on { h.receiving_mask | bit } else { h.receiving_mask & !bit };
    if mask != h.receiving_mask {
        h.receiving_mask = mask;
        put_holder(ov, PRINCIPAL, p, &h);
    }
    Ok(())
}
/// `mask::in_keys_changed`: an ADDRESS holder whose `inKeys` became non-zero (or zero) moves its bit in the identity it is bound to; an identity, or a wallet bound to none, has no bit.
pub fn in_keys_changed(ov: &mut Ov, kind: u8, id: &B32, nonzero: bool) -> Result<(), RollGap> {
    if kind != ADDRESS {
        return Ok(());
    }
    if id[..12] != [0u8; 12] {
        return stop("ptdh-address-word", "an ADDRESS holder that is no address word (an invariant of the official code)");
    }
    let Some(b) = ov.get(&key(0x0102, &[&id[12..]])) else { return Ok(()) };
    let mut r = Rd::val(&b).ok_or(RollGap { name: "binding-layout", need: "AddressBinding does not decode".into() })?;
    let (Some(principal), Some(_via), Some(_cid), Some(_cycle), Some(index)) = (r.b32(), r.u8(), r.b32(), r.u32(), r.u8()) else { return stop("binding-layout", "AddressBinding does not decode") };
    set_bit(ov, &principal, index, nonzero)
}

// ------------------------------------------------------------------------------------------------------ `book.rs`
/// A grant as the bookkeeping reads it: the record, its scope's families and its vote keys in scope order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Loaded {
    pub id: B32,
    pub grant: Grant,
    pub families: Families,
    pub keys: Vec<(u8, B32)>,
}
impl Loaded {
    pub fn votes_live(&self) -> bool {
        self.families.decisions && self.grant.votes_ended == 0
    }
    pub fn has_budget(&self) -> bool {
        self.families.budget()
    }
    pub fn deleted_by_end(&self) -> bool {
        self.grant.status == PENDING || (!self.votes_live() && self.grant.held == 0)
    }
}
fn scope_get(ov: &Ov, id: &B32) -> Result<Option<Scope>, RollGap> {
    match ov.get(&scope_key(id)) {
        None => Ok(None),
        Some(v) => Scope::dec(&v).map(Some).ok_or(RollGap { name: "ptdh-scope-layout", need: "PtdhScope (0810) does not decode".into() }),
    }
}
/// `book::load`: the grant with its scope; an absent grant or scope is a broken invariant.
pub fn load(ov: &Ov, id: &B32) -> Result<Loaded, RollGap> {
    let Some(grant) = grant_get(ov, id)? else { return stop("ptdh-grant-absent", "a pTDH grant named by a list or a caller is absent (an invariant of the official code)") };
    let Some(sc) = scope_get(ov, &grant.scope_id)? else { return stop("ptdh-scope-absent", "a pTDH grant's scope is absent (an invariant of the official code)") };
    Ok(Loaded { id: *id, families: sc.families(), keys: sc.vote_keys(), grant })
}
fn vote_scan(ov: &Ov) -> Result<(u32, u8, u32), RollGap> {
    // VoteScan 0612: voters, scanDay, scanning, scanNext, finishedDay
    let Some(v) = ov.get(&key(0x0612, &[])) else { return Ok((0, 0, 0)) };
    let mut r = Rd::val(&v).ok_or(RollGap { name: "vote-scan-layout", need: "VoteScan does not decode".into() })?;
    let (Some(_voters), Some(scan_day), Some(scanning), Some(_next), Some(fin)) = (r.u32(), r.u32(), r.u8(), r.u32(), r.u32()) else { return stop("vote-scan-layout", "VoteScan does not decode") };
    Ok((scan_day, scanning, fin))
}
/// `book::settle_day`: M when no vote scan of a day at or after M has started, else M + 1.
pub fn settle_day(ov: &Ov, m: u32) -> Result<u32, RollGap> {
    let (scan_day, scanning, fin) = vote_scan(ov)?;
    if fin >= m || (scanning != 0 && scan_day >= m) {
        return m.checked_add(1).map_or_else(|| stop("ptdh-past-max", PAST_MAX), Ok);
    }
    Ok(m)
}
/// `book::append`: `id` to day list `list` of `day`.
pub fn append(ov: &mut Ov, list: u8, day: u32, id: &B32) -> Result<(), RollGap> {
    let ck = list_count_key(list, day);
    let count = u32_rec(ov, &ck)?;
    put_rec(ov, list_key(list, day, count), W::rec(0x0818).raw(id).done());
    let next = count.checked_add(1).map_or_else(|| stop("ptdh-past-max", PAST_MAX), Ok)?;
    put_rec(ov, ck, W::rec(0x0819).u32(next).done());
    Ok(())
}
fn mark_settle(ov: &mut Ov, g: &mut Grant, id: &B32, m: u32) -> Result<(), RollGap> {
    let d = settle_day(ov, m)?;
    if d > g.settle_day {
        g.settle_day = d;
        append(ov, SETTLE, d, id)?;
    }
    Ok(())
}
fn in_keys(ov: &mut Ov, kind: u8, id: &B32, by: i64) -> Result<(), RollGap> {
    if by == 0 {
        return Ok(());
    }
    let mut h = holder(ov, kind, id)?;
    let before = h.in_keys;
    h.in_keys = add32(before, by)?;
    let after = h.in_keys;
    put_holder(ov, kind, id, &h);
    if (before == 0) != (after == 0) {
        in_keys_changed(ov, kind, id, after > 0)?;
    }
    Ok(())
}
fn out_get(ov: &Ov, k: &[u8]) -> Result<Option<Out>, RollGap> {
    match ov.get(k) {
        None => Ok(None),
        Some(v) => Out::dec(&v).map(Some).ok_or(RollGap { name: "ptdh-out-layout", need: "PtdhOut (0814) does not decode".into() }),
    }
}
fn in_get(ov: &Ov, k: &[u8]) -> Result<Option<In>, RollGap> {
    match ov.get(k) {
        None => Ok(None),
        Some(v) => In::dec(&v).map(Some).ok_or(RollGap { name: "ptdh-in-layout", need: "PtdhIn (0815) does not decode".into() }),
    }
}
fn in_change(ov: &mut Ov, l: &Loaded, kind: u8, id: &B32, amount: i128, grants: i64) -> Result<(), RollGap> {
    let (hk, who) = (l.grant.grantee_kind, l.grant.grantee);
    match kind {
        KEY_UNLIMITED | KEY_ALL_DECISIONS => {
            let mut h = holder(ov, hk, &who)?;
            let field = if kind == KEY_UNLIMITED { &mut h.in_u } else { &mut h.in_a };
            let before = *field;
            *field = add(before, amount)?;
            let after = *field;
            put_holder(ov, hk, &who, &h);
            match (before == 0, after == 0) {
                (true, false) => in_keys(ov, hk, &who, 1),
                (false, true) => in_keys(ov, hk, &who, -1),
                _ => Ok(()),
            }
        }
        KEY_WAVE | KEY_DECISION => {
            let k = in_key(hk, &who, kind, id);
            let cur = in_get(ov, &k)?;
            let existed = cur.is_some();
            if !existed && (amount < 0 || grants < 0) {
                return stop("ptdh-in-absent", "an ACTIVE grant's narrow key has no PtdhIn (an invariant of the official code)");
            }
            let mut r = cur.unwrap_or_default();
            r.amount = add(r.amount, amount)?;
            r.grants = add32(r.grants, grants)?;
            let gone = r.amount == 0 && r.grants == 0;
            if gone { ov.del(k) } else { ov.put(k, r.enc()) }
            match (existed, gone) {
                (false, false) => in_keys(ov, hk, &who, 1),
                (true, true) => in_keys(ov, hk, &who, -1),
                _ => Ok(()),
            }
        }
        _ => stop("ptdh-vote-key", "a vote key of a reserved kind (an invariant of the official code)"),
    }
}
fn out_change(ov: &mut Ov, grantor: &B32, kind: u8, id: &B32, amount: i128, held: i128, grants: i64) -> Result<(), RollGap> {
    match kind {
        KEY_UNLIMITED | KEY_ALL_DECISIONS => {
            let mut h = holder(ov, PRINCIPAL, grantor)?;
            if kind == KEY_UNLIMITED {
                h.out_u = add(h.out_u, amount)?;
                h.held_u = add(h.held_u, held)?;
            } else {
                h.out_a = add(h.out_a, amount)?;
                h.held_a = add(h.held_a, held)?;
            }
            put_holder(ov, PRINCIPAL, grantor, &h);
            Ok(())
        }
        KEY_WAVE | KEY_DECISION => {
            let k = out_key(grantor, kind, id);
            let Some(mut o) = out_get(ov, &k)? else { return stop("ptdh-out-absent", "a live narrow key of a grant has no PtdhOut (an invariant of the official code)") };
            o.amount = add(o.amount, amount)?;
            o.held = add(o.held, held)?;
            o.grants = add32(o.grants, grants)?;
            if o.amount == 0 && o.held == 0 && o.grants == 0 {
                ov.del(k);
                narrow_remove(ov, grantor, o.narrow_index)
            } else {
                ov.put(k, o.enc());
                Ok(())
            }
        }
        _ => stop("ptdh-vote-key", "a vote key of a reserved kind (an invariant of the official code)"),
    }
}
fn narrow_remove(ov: &mut Ov, grantor: &B32, i: u32) -> Result<(), RollGap> {
    let mut h = holder(ov, PRINCIPAL, grantor)?;
    let Some(last) = h.narrow_keys.checked_sub(1) else { return stop("ptdh-below-zero", BELOW_ZERO) };
    if i != last {
        let lk = narrow_at_key(grantor, last);
        let Some(mv) = ov.get(&lk) else { return stop("ptdh-narrow-at-absent", "a PtdhNarrowAt index below narrowKeys with no record (an invariant of the official code)") };
        let mut r = Rd::val(&mv).ok_or(RollGap { name: "ptdh-layout", need: "PtdhNarrowAt does not decode".into() })?;
        let (Some(mkind), Some(mid)) = (r.u8(), r.b32()) else { return stop("ptdh-layout", "PtdhNarrowAt does not decode") };
        ov.put(narrow_at_key(grantor, i), mv.clone());
        let mk = out_key(grantor, mkind, &mid);
        let Some(mut mo) = out_get(ov, &mk)? else { return stop("ptdh-out-absent", "a live narrow key of a grant has no PtdhOut (an invariant of the official code)") };
        mo.narrow_index = i;
        ov.put(mk, mo.enc());
    }
    ov.del(narrow_at_key(grantor, last));
    h.narrow_keys = last;
    if last == 0 {
        h.dec_peak = 0;
    }
    put_holder(ov, PRINCIPAL, grantor, &h);
    Ok(())
}
fn budget_change(ov: &mut Ov, l: &Loaded, by: i128) -> Result<(), RollGap> {
    if !l.has_budget() || by == 0 {
        return Ok(());
    }
    let g = &l.grant.grantor;
    let mut h = holder(ov, PRINCIPAL, g)?;
    if l.families.rep {
        h.out_rep = add(h.out_rep, by)?;
    }
    if l.families.nic {
        h.out_nic = add(h.out_nic, by)?;
    }
    if l.families.wave_rep {
        h.out_wave_rep = add(h.out_wave_rep, by)?;
    }
    put_holder(ov, PRINCIPAL, g, &h);
    Ok(())
}
fn used_leave(ov: &mut Ov, l: &mut Loaded) -> Result<(), RollGap> {
    let g = l.grant.grantor;
    let gr = &mut l.grant;
    if gr.used_rep == 0 && gr.used_nic == 0 && gr.used_wave_rep == 0 {
        return Ok(());
    }
    let mut h = holder(ov, PRINCIPAL, &g)?;
    h.used_rep = add(h.used_rep, -i128::from(gr.used_rep))?;
    h.used_nic = add(h.used_nic, -i128::from(gr.used_nic))?;
    h.used_wave_rep = add(h.used_wave_rep, -i128::from(gr.used_wave_rep))?;
    (gr.used_rep, gr.used_nic, gr.used_wave_rep) = (0, 0, 0);
    put_holder(ov, PRINCIPAL, &g, &h);
    Ok(())
}
fn votes_to_held(ov: &mut Ov, l: &Loaded, amount: u64, ending: bool) -> Result<(), RollGap> {
    let a = i128::from(amount);
    let grants = if ending { -1 } else { 0 };
    for (kind, id) in &l.keys {
        in_change(ov, l, *kind, id, -a, grants)?;
        out_change(ov, &l.grant.grantor, *kind, id, -a, a, grants)?;
    }
    Ok(())
}
fn votes_leave(ov: &mut Ov, l: &Loaded, amount: u64, ending: bool) -> Result<(), RollGap> {
    let a = i128::from(amount);
    let grants = if ending { -1 } else { 0 };
    for (kind, id) in &l.keys {
        out_change(ov, &l.grant.grantor, *kind, id, -a, 0, grants)?;
    }
    Ok(())
}

/// What `end` did to a grant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ended {
    Deleted,
    Held,
}
/// `book::end`: ends a PENDING or ACTIVE grant as a revoke and a lapse do, on TDH day `m`.
pub fn end(ov: &mut Ov, id: &B32, m: u32) -> Result<Ended, RollGap> {
    let mut l = load(ov, id)?;
    end_loaded(ov, &mut l, m)
}
fn end_loaded(ov: &mut Ov, l: &mut Loaded, m: u32) -> Result<Ended, RollGap> {
    let (status, amount) = (l.grant.status, l.grant.amount);
    if status != PENDING && status != ACTIVE {
        return stop("ptdh-ended-again", "an ENDED grant ended again (an invariant of the official code)");
    }
    let votes = l.votes_live();
    if l.deleted_by_end() {
        if votes {
            votes_leave(ov, l, amount, true)?;
        }
        budget_change(ov, l, -i128::from(amount))?;
        used_leave(ov, l)?;
        delete_grant(ov, &l.id)?;
        return Ok(Ended::Deleted);
    }
    budget_change(ov, l, -i128::from(amount))?;
    used_leave(ov, l)?;
    if votes {
        votes_to_held(ov, l, amount, true)?;
        l.grant.held = add(l.grant.held, i128::from(amount))?;
        let id = l.id;
        mark_settle(ov, &mut l.grant, &id, m)?;
    }
    l.grant.amount = 0;
    l.grant.status = ENDED;
    grant_put(ov, &l.id, &l.grant);
    Ok(Ended::Held)
}
/// `book::cut`: cuts a live grant by `cut` in the reduction of day `day`; `Some(_)` when it ended at 0.
pub fn cut(ov: &mut Ov, id: &B32, cut: u64, day: u32, m: u32) -> Result<Option<Ended>, RollGap> {
    let mut l = load(ov, id)?;
    let (status, amount) = (l.grant.status, l.grant.amount);
    if (status != PENDING && status != ACTIVE) || cut == 0 || cut > amount {
        return stop("ptdh-cut-range", "a cut outside a live grant's amount (an invariant of the official code)");
    }
    let c = i128::from(cut);
    if l.votes_live() {
        if status == ACTIVE {
            votes_to_held(ov, &l, cut, false)?;
            l.grant.held = add(l.grant.held, c)?;
            let mut g = l.grant.clone();
            mark_settle(ov, &mut g, id, m)?;
            l.grant = g;
        } else {
            votes_leave(ov, &l, cut, false)?;
        }
    }
    budget_change(ov, &l, -c)?;
    l.grant.amount = amount - cut;
    l.grant.cut_day = day;
    grant_put(ov, id, &l.grant);
    if l.grant.amount == 0 { end_loaded(ov, &mut l, m).map(Some) } else { Ok(None) }
}
/// What the lent-vote cut did to a grant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LentOutcome {
    Skipped,
    Ended(Ended),
    VotesEnded,
}
/// `book::end_votes`: a majority change's lent-vote cut of one grant.
pub fn end_votes(ov: &mut Ov, id: &B32, m: u32) -> Result<LentOutcome, RollGap> {
    let mut l = load(ov, id)?;
    if l.grant.status == ENDED || !l.votes_live() {
        return Ok(LentOutcome::Skipped);
    }
    if !l.has_budget() {
        return end_loaded(ov, &mut l, m).map(LentOutcome::Ended);
    }
    let amount = l.grant.amount;
    if l.grant.status == ACTIVE {
        votes_to_held(ov, &l, amount, true)?;
        l.grant.held = add(l.grant.held, i128::from(amount))?;
        let mut g = l.grant.clone();
        mark_settle(ov, &mut g, id, m)?;
        l.grant = g;
    } else {
        votes_leave(ov, &l, amount, true)?;
    }
    l.grant.votes_ended = 1;
    grant_put(ov, id, &l.grant);
    Ok(LentOutcome::VotesEnded)
}
/// `book::activate`: the grant settle's activation.
pub fn activate(ov: &mut Ov, id: &B32) -> Result<(), RollGap> {
    let mut l = load(ov, id)?;
    if l.grant.status != PENDING {
        return stop("ptdh-activate", "an activation of a grant that is not PENDING (an invariant of the official code)");
    }
    if l.votes_live() {
        let a = i128::from(l.grant.amount);
        for (kind, k) in l.keys.clone() {
            in_change(ov, &l, kind, &k, a, 1)?;
        }
    }
    l.grant.status = ACTIVE;
    grant_put(ov, id, &l.grant);
    Ok(())
}
/// `book::release`: the grant settle's release; true when an ENDED grant left state.
pub fn release(ov: &mut Ov, id: &B32) -> Result<bool, RollGap> {
    let mut l = load(ov, id)?;
    let h = i128::from(l.grant.held);
    if h == 0 {
        return stop("ptdh-release", "a release of a grant with nothing held (an invariant of the official code)");
    }
    for (kind, k) in &l.keys {
        out_change(ov, &l.grant.grantor, *kind, k, 0, -h, 0)?;
    }
    l.grant.held = 0;
    if l.grant.status == ENDED {
        delete_grant(ov, id)?;
        Ok(true)
    } else {
        grant_put(ov, id, &l.grant);
        Ok(false)
    }
}
/// `book::delete_grant`.
pub fn delete_grant(ov: &mut Ov, id: &B32) -> Result<(), RollGap> {
    let Some(g) = grant_get(ov, id)? else { return stop("ptdh-grant-absent", "a pTDH grant named by a list or a caller is absent (an invariant of the official code)") };
    let grantor = g.grantor;
    let sk = scope_key(&g.scope_id);
    let Some(mut scope) = scope_get(ov, &g.scope_id)? else { return stop("ptdh-scope-absent", "a pTDH grant's scope is absent (an invariant of the official code)") };
    scope.refs = add32(scope.refs, -1)?;
    if scope.refs == 0 { ov.del(sk) } else { ov.put(sk, scope.enc()) }
    let mut h = holder(ov, PRINCIPAL, &grantor)?;
    let Some(last) = h.grants_out.checked_sub(1) else { return stop("ptdh-below-zero", BELOW_ZERO) };
    if g.list_index != last {
        let moved = b32_rec(ov, &grant_at_key(&grantor, last), "ptdh-grant-at-absent")?;
        put_rec(ov, grant_at_key(&grantor, g.list_index), W::rec(0x0812).raw(&moved).done());
        let Some(mut mg) = grant_get(ov, &moved)? else { return stop("ptdh-grant-absent", "a pTDH grant named by a list or a caller is absent (an invariant of the official code)") };
        mg.list_index = g.list_index;
        grant_put(ov, &moved, &mg);
    }
    ov.del(grant_at_key(&grantor, last));
    ov.del(by_grantee_key(g.grantee_kind, &g.grantee, id));
    ov.del(grant_key(id));
    h.grants_out = last;
    clamp_grant_cursors(ov, &grantor, last)?;
    if last == 0 {
        grantor_leave(ov, h.grantor_at)?;
        h.grantor_at = 0;
    }
    put_holder(ov, PRINCIPAL, &grantor, &h);
    Ok(())
}
fn clamp_grant_cursors(ov: &mut Ov, grantor: &B32, len: u32) -> Result<(), RollGap> {
    // PtdhReduce 081c: grantor, day, next, ...
    if let Some(rv) = ov.get(&reduce_key()) {
        let mut r = Rd::val(&rv).ok_or(RollGap { name: "ptdh-layout", need: "PtdhReduce does not decode".into() })?;
        let (Some(g), Some(_day), Some(next)) = (r.b32(), r.u32(), r.u32()) else { return stop("ptdh-layout", "PtdhReduce does not decode") };
        if g == *grantor && next > len {
            let mut nv = rv.clone();
            nv[40..44].copy_from_slice(&len.to_be_bytes());
            put_rec(ov, reduce_key(), nv);
        }
    }
    let mut sc = scan_get(ov)?;
    if sc.lent_next != LENT_NEXT_NONE && sc.lent_next > len {
        let head = u32_rec(ov, &lent_cut_key())?; // LentCut: head, tail
        let at = ov.get(&lent_cut_at_key(head));
        let p = match at.as_deref().and_then(Rd::val).and_then(|mut r| r.b32()) {
            Some(p) => p,
            None if at.is_none() => [0; 32],
            None => return stop("ptdh-layout", "LentCutAt does not decode"),
        };
        if p == *grantor {
            sc.lent_next = len;
            scan_put(ov, &sc);
        }
    }
    Ok(())
}
fn grantor_leave(ov: &mut Ov, i: u32) -> Result<(), RollGap> {
    let mut sc = scan_get(ov)?;
    let Some(last) = sc.grantors.checked_sub(1) else { return stop("ptdh-below-zero", BELOW_ZERO) };
    if i != last {
        let moved = b32_rec(ov, &grantor_at_key(last), "ptdh-grantor-at-absent")?;
        put_rec(ov, grantor_at_key(i), W::rec(0x081a).raw(&moved).done());
        let mut mh = holder(ov, PRINCIPAL, &moved)?;
        mh.grantor_at = i;
        put_holder(ov, PRINCIPAL, &moved, &mh);
    }
    ov.del(grantor_at_key(last));
    sc.grantors = last;
    sc.next = sc.next.min(last);
    scan_put(ov, &sc);
    Ok(())
}

// ------------------------------------------------------------------------------------------------------ `end.rs`: the P65 walk of a merge's routes unit
/// What ending one grant did, for its caller's price (`end::Revoked`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Revoked {
    pub ended: Ended,
    /// k: its scope's WAVE and DECISION items.
    pub narrow_keys: u64,
    /// Whether it queued a release (a SETTLE entry raising `settleDay`).
    pub release_queued: bool,
}
/// `end::end_as_revoke`: ends PENDING or ACTIVE grant `id` exactly as PTDH_REVOKE's effects do. Reads Meta for M only when an ACTIVE grant's decision side moves to held.
pub fn end_as_revoke(ov: &mut Ov, id: &B32) -> Result<Revoked, RollGap> {
    let l = load(ov, id)?;
    let narrow_keys = l.keys.iter().filter(|(k, _)| *k == KEY_WAVE || *k == KEY_DECISION).count() as u64;
    let m = if l.grant.status == ACTIVE && l.votes_live() { u32_rec(ov, &key(0x0001, &[]))? } else { 0 };
    let ended = end(ov, id, m)?;
    let now = grant_get(ov, id)?.unwrap_or_default();
    Ok(Revoked { ended, narrow_keys, release_queued: now.settle_day > l.grant.settle_day })
}
/// One step of ending `g`'s grants (`end::Step`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    Beyond,
    Skipped,
    Ended(Revoked),
}
/// `end::end_grant_at`: ends the grant at `g`'s PtdhGrantAt index `i` as a revoke does, one identity work unit of a MERGE or CLOSE.
pub fn end_grant_at(ov: &mut Ov, g: &B32, i: u32) -> Result<Step, RollGap> {
    if i >= holder(ov, PRINCIPAL, g)?.grants_out {
        return Ok(Step::Beyond);
    }
    let id = b32_rec(ov, &grant_at_key(g, i), "ptdh-grant-at-absent")?;
    let Some(gr) = grant_get(ov, &id)? else { return stop("ptdh-grant-absent", "a listed grant is absent (an invariant of the official code)") };
    if gr.status == ENDED {
        return Ok(Step::Skipped);
    }
    end_as_revoke(ov, &id).map(Step::Ended)
}
