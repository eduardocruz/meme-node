//! The pTDH grant scan with grants on the book (P65 section 8), re-expressed from the official executor (6529-validator v0.31.18, Apache-2.0; no official file is copied): `chain-exec/src/ptdh/scan.rs`
//! (`step_capped`, `next`, `free`, `plan_*`, `apply`, `check`), `chain-exec/src/ptdh/book.rs` (`end`, `cut`, via `ptdh_book`), the prices of `chain-tx/src/work/ptdh.rs` (`ptdh_sys`) and `system.rs`
//! (the step's place and its budget).
//!
//! What it models: the start, phase 1 (each day's LAPSE list: a lapse ends its grant as a revoke does, a stale entry is skipped), phase 2 (each grantor once a scan: the check of C and T, the reduction
//! and its walk of the grantor's grants, each cut to the smallest ratio that applies) and the end. The rule sets of the chain do not define P69 (`signer::defined` is false), so T is C and phase 3 has no
//! queue: the scan goes from phase 2 to its end as a free step. Named gaps, never a guess: the recompute of a grantor over on the decision side (`narrow::walk`: the PtdhNarrowAt walk and the Out
//! totals), a decision-key ratio of the walk (`PtdhOut.reduceDen`), the lent cut (P69).
//!
//! Matched with the official code on real blocks only where `docs/DIFF-60141-TIP.md` says so (the eight scans of the chain from 92,252); the cut and walk paths have no real block and are covered by the
//! unit tests below only.
use crate::day_roll::{bound_wallets, RollGap, WalletLeaves};
use crate::exec::rec::{Rd, W};
use crate::hash::B32;
use crate::predict_sys::{key, u32at, Ov, PtdhScan};
use crate::ptdh_book as book;
use crate::ptdh_row::{self as row, Holder, PRINCIPAL};
use crate::ptdh_sys as sys;

/// `ptdh::scan::FREE_ROOM`: the room a free step needs once a unit has run.
pub const FREE_ROOM: u64 = 3_000;
const NONE: u8 = 0;
const LAPSES: u8 = 1;
const GRANTORS: u8 = 2;
const LENT_CUTS: u8 = 3;

fn gap<T>(name: &'static str, need: impl Into<String>) -> Result<T, RollGap> {
    Err(RollGap { name, need: need.into() })
}

/// What the scan reads besides state: the applied day (`Meta.tdhCycleCurrent`), the block's time and the held wallet leaves (`cap::cap`).
pub struct ScanIn<'a> {
    pub applied: u32,
    pub now_ms: u64,
    pub leaves: Option<&'a WalletLeaves>,
}

/// `votes_first`: a vote scan is under way for a day the grant scan has not finished (the bound let it start), so its units run before the grant scan's this block.
pub fn votes_first(ov: &Ov) -> bool {
    let Some(vs) = ov.get(&key(0x0612, &[])).filter(|v| v.len() >= 21) else { return false };
    // VoteScan: voters u32, scanDay u32, scanning u8, next u32, finishedDay u32
    let (scan_day, scanning) = (u32at(&vs, 8), vs[12]);
    if scanning == 0 {
        return false;
    }
    ov.get(&key(0x081b, &[])).and_then(|v| PtdhScan::dec(&v)).is_some_and(|sc| scan_day > sc.finished_day)
}

/// Whether the scan has anything to do this block (a start, or a scan under way): the day roll's `pending`.
pub fn pending(ov: &Ov, applied: u32) -> bool {
    let Some(sc) = ov.get(&key(0x081b, &[])).and_then(|v| PtdhScan::dec(&v)) else { return false };
    if sc.phase != NONE {
        return true;
    }
    let bound = ov.get(&key(0x010d, &[])).filter(|b| b.len() >= 21).map(|b| u32at(&b, 17)).unwrap_or(0);
    applied > sc.finished_day && bound >= applied
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Free {
    Start(u32),
    LapseBegin(u32),
    LapsePast,
    ToGrantors,
    EndReduce,
    ToLent,
    Done,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Planned {
    Lapse { day: u32, i: u32, grant: Option<B32> },
    GrantorSkip { i: u32 },
    Grantor { i: u32, grantor: B32 },
    Walk { i: u32, grant: B32, cut: Option<u64> },
    WalkSkip { i: u32 },
}

enum Next {
    Idle,
    Free(Free),
    Unit(Planned, u64),
}

/// `PtdhReduce` (0x081c): grantor, day, next, numDec, numBudget, denRep, denNic, denWaveRep, denDec.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Reduce { grantor: B32, day: u32, next: u32, num_dec: u64, num_budget: u64, den_rep: u64, den_nic: u64, den_wave_rep: u64, den_dec: u64 }
impl Reduce {
    fn dec(v: &[u8]) -> Option<Reduce> {
        let mut r = Rd::val(v)?;
        let x = Reduce { grantor: r.b32()?, day: r.u32()?, next: r.u32()?, num_dec: r.u64()?, num_budget: r.u64()?, den_rep: r.u64()?, den_nic: r.u64()?, den_wave_rep: r.u64()?, den_dec: r.u64()? };
        (r.left() == 0).then_some(x)
    }
    fn enc(&self) -> Vec<u8> {
        W::rec(0x081c).raw(&self.grantor).u32(self.day).u32(self.next).u64(self.num_dec).u64(self.num_budget).u64(self.den_rep).u64(self.den_nic).u64(self.den_wave_rep).u64(self.den_dec).done()
    }
}
fn reduce_get(ov: &Ov) -> Result<Option<Reduce>, RollGap> {
    match ov.get(&book::reduce_key()) {
        None => Ok(None),
        Some(v) => Reduce::dec(&v).map(Some).ok_or(RollGap { name: "ptdh-reduce-layout", need: format!("PtdhReduce (081c) of {} bytes does not decode", v.len()) }),
    }
}
fn scan_get(ov: &Ov) -> Result<PtdhScan, RollGap> {
    ov.get(&book::scan_key()).and_then(|v| PtdhScan::dec(&v)).ok_or(RollGap { name: "ptdh-scan-absent", need: "PtdhScan (081b) is absent or does not decode".into() })
}
fn holder_get(ov: &Ov, kind: u8, id: &B32) -> Result<Holder, RollGap> {
    match ov.get(&row::holder_key(kind, id)) {
        None => Ok(Holder::default()),
        Some(v) => Holder::dec(&v).ok_or(RollGap { name: "ptdh-holder-layout", need: format!("PtdhHolder (0816) of {} bytes does not decode", v.len()) }),
    }
}
fn id_at(ov: &Ov, k: &[u8], what: &'static str) -> Result<B32, RollGap> {
    let Some(v) = ov.get(k) else { return gap("ptdh-entry-absent", what) };
    Rd::val(&v).and_then(|mut r| r.b32()).ok_or(RollGap { name: "ptdh-entry-layout", need: what.into() })
}
fn count_of(ov: &Ov, list: u8, day: u32) -> Result<u32, RollGap> {
    match ov.get(&book::list_count_key(list, day)) {
        None => Ok(0),
        Some(v) => Rd::val(&v).and_then(|mut r| r.u32()).ok_or(RollGap { name: "ptdh-count-layout", need: "PtdhListCount does not decode".into() }),
    }
}
fn narrow(l: &book::Loaded) -> u64 {
    l.keys.iter().filter(|(k, _)| *k == book::KEY_WAVE || *k == book::KEY_DECISION).count() as u64
}
fn wallet(l: &book::Loaded) -> bool { l.grant.grantee_kind == row::ADDRESS }

fn next(ov: &Ov, inp: &ScanIn) -> Result<Next, RollGap> {
    let sc = scan_get(ov)?;
    match sc.phase {
        NONE => {
            let bound = ov.get(&key(0x010d, &[])).filter(|b| b.len() >= 21).map(|b| u32at(&b, 17)).unwrap_or(0);
            if inp.applied > sc.finished_day && bound >= inp.applied { Ok(Next::Free(Free::Start(inp.applied))) } else { Ok(Next::Idle) }
        }
        LAPSES => {
            if sc.lapse_next > 0 {
                return plan_lapse(ov, &sc);
            }
            if sc.lapse_day >= sc.scan_day {
                return Ok(Next::Free(Free::ToGrantors));
            }
            let day = sc.lapse_day + 1;
            match count_of(ov, book::LAPSE, day)? {
                0 => Ok(Next::Free(Free::LapsePast)),
                c => Ok(Next::Free(Free::LapseBegin(c))),
            }
        }
        GRANTORS => {
            if let Some(red) = reduce_get(ov)? {
                return if red.next == 0 { Ok(Next::Free(Free::EndReduce)) } else { plan_walk(ov, &red) };
            }
            if sc.next > 0 {
                return plan_grantor(ov, &sc);
            }
            // no rule set defines P69 (`signer::defined`): the move to phase 3 is free and phase 3 has no queue
            Ok(Next::Free(Free::ToLent))
        }
        LENT_CUTS => Ok(Next::Free(Free::Done)),
        _ => gap("ptdh-scan-phase", "a grant scan phase past 3"),
    }
}

fn free(ov: &mut Ov, inp: &ScanIn, f: Free) -> Result<(), RollGap> {
    let mut sc = scan_get(ov)?;
    match f {
        Free::Start(n) => {
            sc.scan_day = n;
            sc.phase = LAPSES;
            sc.start_ms = inp.now_ms;
        }
        Free::LapseBegin(c) => sc.lapse_next = c,
        Free::LapsePast => sc.lapse_day += 1,
        Free::ToGrantors => {
            sc.phase = GRANTORS;
            sc.next = sc.grantors;
        }
        Free::EndReduce => {
            ov.del(book::reduce_key());
            return Ok(());
        }
        Free::ToLent => sc.phase = LENT_CUTS,
        Free::Done => {
            sc.finished_day = sc.scan_day;
            sc.phase = NONE;
            sc.next = 0;
        }
    }
    ov.put(book::scan_key(), sc.enc());
    Ok(())
}

fn plan_lapse(ov: &Ov, sc: &PtdhScan) -> Result<Next, RollGap> {
    let (day, i) = (sc.lapse_day + 1, sc.lapse_next - 1);
    let id = id_at(ov, &book::list_key(book::LAPSE, day, i), "a day list's entry below its cursor is absent")?;
    let acts = ov.get(&row::grant_key(&id)).and_then(|v| row::Grant::dec(&v)).is_some_and(|g| g.end_day == day && (g.status == row::PENDING || g.status == row::ACTIVE));
    if acts {
        let l = book::load(ov, &id)?;
        Ok(Next::Unit(Planned::Lapse { day, i, grant: Some(id) }, sys::end(narrow(&l), wallet(&l)).price()))
    } else {
        Ok(Next::Unit(Planned::Lapse { day, i, grant: None }, sys::skip().price()))
    }
}

fn plan_grantor(ov: &Ov, sc: &PtdhScan) -> Result<Next, RollGap> {
    let i = sc.next - 1;
    let grantor = id_at(ov, &book::grantor_at_key(i), "a PtdhGrantorAt index below the cursor with no record")?;
    let h = holder_get(ov, PRINCIPAL, &grantor)?;
    if h.checked_day == sc.scan_day {
        return Ok(Next::Unit(Planned::GrantorSkip { i }, sys::grantor_skipped().price()));
    }
    let wallets = wallets_read(ov, &grantor)?;
    Ok(Next::Unit(Planned::Grantor { i, grantor }, sys::check(wallets, u64::from(h.narrow_keys)).price()))
}

fn wallets_read(ov: &Ov, p: &B32) -> Result<u64, RollGap> {
    let Some(v) = ov.get(&key(0x0101, &[p])) else { return gap("ptdh-principal-absent", "a grantor has no Principal") };
    let Some(pr) = crate::exec::rec::Principal::dec(&v) else { return gap("ptdh-principal-layout", "Principal does not decode") };
    Ok(u64::from(pr.wallets))
}

type Ratio = (u64, u64);
fn below(a: Ratio, b: Ratio) -> bool { u128::from(a.0) * u128::from(b.1) < u128::from(b.0) * u128::from(a.1) }

fn plan_walk(ov: &Ov, red: &Reduce) -> Result<Next, RollGap> {
    let i = red.next - 1;
    let id = id_at(ov, &book::grant_at_key(&red.grantor, i), "a PtdhGrantAt index below the cursor with no record")?;
    let Some(g) = ov.get(&row::grant_key(&id)).and_then(|v| row::Grant::dec(&v)) else { return gap("ptdh-grant-absent", "a listed grant with no PtdhGrant") };
    if g.status == book::ENDED || g.cut_day == red.day {
        return Ok(Next::Unit(Planned::WalkSkip { i }, sys::walk_skipped().price()));
    }
    let l = book::load(ov, &id)?;
    let mut ratios: Vec<Ratio> = Vec::new();
    for (on, den) in [(l.families.rep, red.den_rep), (l.families.nic, red.den_nic), (l.families.wave_rep, red.den_wave_rep)] {
        if on && den != 0 {
            ratios.push((red.num_budget, den));
        }
    }
    if l.votes_live() {
        for (kind, k) in &l.keys {
            match *kind {
                book::KEY_UNLIMITED | book::KEY_ALL_DECISIONS => {
                    if red.den_dec != 0 {
                        ratios.push((red.num_dec, red.den_dec));
                    }
                }
                _ => {
                    let Some(o) = ov.get(&book::out_key(&red.grantor, *kind, k)).and_then(|v| book::Out::dec(&v)) else { return gap("ptdh-out-absent", "a narrow key with no PtdhOut") };
                    if o.reduce_day == red.day {
                        ratios.push((red.num_dec, o.reduce_den));
                    }
                }
            }
        }
    }
    let smallest = ratios.into_iter().reduce(|a, b| if below(b, a) { b } else { a });
    let Some((n, d)) = smallest else {
        return Ok(Next::Unit(Planned::Walk { i, grant: id, cut: None }, sys::walked(narrow(&l)).price()));
    };
    let left = u128::from(l.grant.amount) * u128::from(n) / u128::from(d);
    let Ok(left) = u64::try_from(left) else { return gap("ptdh-cut-range", "a cut grant above its amount") };
    Ok(Next::Unit(Planned::Walk { i, grant: id, cut: Some(l.grant.amount - left) }, sys::end(narrow(&l), wallet(&l)).price()))
}

fn set_scan(ov: &mut Ov, f: impl FnOnce(&mut PtdhScan)) -> Result<(), RollGap> {
    let mut sc = scan_get(ov)?;
    f(&mut sc);
    ov.put(book::scan_key(), sc.enc());
    Ok(())
}
fn set_reduce_next(ov: &mut Ov, i: u32) -> Result<u32, RollGap> {
    let Some(mut red) = reduce_get(ov)? else { return gap("ptdh-reduce-absent", "a reduction step with no PtdhReduce") };
    let day = red.day;
    red.next = i;
    ov.put(book::reduce_key(), red.enc());
    Ok(day)
}

fn num(x: u128) -> u64 { u64::try_from(x).unwrap_or(u64::MAX) }

/// Runs unit `p`, whose room was `room`; returns its charge.
fn apply(ov: &mut Ov, inp: &ScanIn, p: Planned, room: u64) -> Result<u64, RollGap> {
    match p {
        Planned::Lapse { day, i, grant } => {
            ov.del(book::list_key(book::LAPSE, day, i));
            if i == 0 {
                ov.del(book::list_count_key(book::LAPSE, day));
            }
            set_scan(ov, |sc| sc.lapse_next = i)?;
            if let Some(id) = grant {
                book::end(ov, &id, inp.applied)?;
            }
            Ok(room)
        }
        Planned::GrantorSkip { i } => {
            set_scan(ov, |sc| sc.next = i)?;
            Ok(room)
        }
        Planned::Grantor { i, grantor } => {
            let sc = scan_get(ov)?;
            set_scan(ov, |s| s.next = i)?;
            check(ov, inp, &grantor, sc.scan_day, room)
        }
        Planned::WalkSkip { i } => {
            set_reduce_next(ov, i)?;
            Ok(room)
        }
        Planned::Walk { i, grant, cut } => {
            let day = set_reduce_next(ov, i)?;
            if let Some(c) = cut {
                book::cut(ov, &grant, c, day, inp.applied)?;
            }
            Ok(room)
        }
    }
}

/// A grantor's check (`scan::check`) on scan day `day`: `checkedDay`, C and T (= C) and the over test; over on the decision side the recompute is a named gap; over on a budget family a PtdhReduce starts.
fn check(ov: &mut Ov, inp: &ScanIn, g: &B32, day: u32, room: u64) -> Result<u64, RollGap> {
    let mut h = holder_get(ov, PRINCIPAL, g)?;
    let wallets = wallets_read(ov, g)?;
    let Some(lv) = inp.leaves.filter(|l| l.has_day(inp.applied)) else { return gap("wallet-leaves", format!("the grantor's cap needs the wallet leaves of applied day {}", inp.applied)) };
    let c = lv.cap(inp.applied, &bound_wallets(ov, g)).unwrap_or(0);
    let t = c;
    let charged = sys::check(wallets, 0).price();
    h.checked_day = day;
    let dec = u128::from(h.out_u) + u128::from(h.out_a) + u128::from(h.dec_peak);
    if dec > t {
        return gap("ptdh-recompute", "a grantor over T on the decision side: the recompute over its narrow keys is not modelled (`narrow::walk`)");
    }
    let _ = room;
    let den = |total: u64| if u128::from(total) > c { total } else { 0 };
    let (den_rep, den_nic, den_wave_rep) = (den(h.out_rep), den(h.out_nic), den(h.out_wave_rep));
    if den_rep == 0 && den_nic == 0 && den_wave_rep == 0 {
        row::put_holder(ov, PRINCIPAL, g, &h);
        return Ok(charged);
    }
    let red = Reduce { grantor: *g, day, next: h.grants_out, num_dec: num(t), num_budget: num(c), den_rep, den_nic, den_wave_rep, den_dec: 0 };
    row::put_holder(ov, PRINCIPAL, g, &h);
    ov.put(book::reduce_key(), red.enc());
    Ok(charged)
}

/// `ptdh::scan::step`: the block's share of the grant scan with `budget` RU of the system budget left for it. Returns the RU it used. Its free steps run before the block's first unit or while 3,000 RU remain; its
/// first unit always runs and reads PtdhScan, Meta and VoteScan for the rest (`block_start`).
pub fn run(ov: &mut Ov, inp: &ScanIn, budget: u64) -> Result<u64, RollGap> {
    let mut used = 0u64;
    let mut ran = false;
    loop {
        match next(ov, inp)? {
            Next::Idle => return Ok(used),
            Next::Free(f) => {
                if ran && used.saturating_add(FREE_ROOM) > budget {
                    return Ok(used);
                }
                free(ov, inp, f)?;
            }
            Next::Unit(p, room) => {
                if ran && used.saturating_add(room) > budget {
                    return Ok(used);
                }
                let charged = apply(ov, inp, p, room)?;
                let cursor = if ran { 0 } else { sys::block_start().price() };
                ran = true;
                used = used.saturating_add(charged).saturating_add(cursor);
            }
        }
    }
}
