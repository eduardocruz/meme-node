//! The pTDH row's system work with a non-empty book, re-expressed from the official executor (6529-validator v0.31.18, Apache-2.0; no official file is copied):
//! the unit prices of `chain-tx/src/work/ptdh.rs` (the prices lane: reads at the rule set's read price, compute from cost_bench's record operations) and the grant settle `chain-exec/src/ptdh/settle.rs`
//! (P65 section 8), which runs `ptdh_book::activate` / `release` over the SETTLE day lists.
//!
//! No state we hold has a grant, so none of this is matched against a real block ("verified on real blocks": none). `tools/official-harness/src/bin/synthbook.rs` runs the official settle on made-up
//! state with several budgets and `tests/official_synth_book.rs` compares units, price used, and writes ("matches answer key (synthetic)").
use crate::day_roll::RollGap;
use crate::exec::rec::Rd;
use crate::hash::B32;
use crate::predict_sys::{key, Ov, PtdhScan};
use crate::ptdh_book::{self as book, Loaded, ACTIVE, PENDING, SETTLE};
use crate::ptdh_row::{Grant, ADDRESS};

/// The rule set's present-read price (`Rules::prices().read()`: 3,700 at every rule from 5; the official dump `data/official-synth-book.json` "p65"`.holder_read`).
pub const READ: u64 = 3_700;
/// `ptdh::scan::FREE_ROOM`: the room a free step needs once a unit has run.
pub const FREE_ROOM: u64 = 3_000;

// ------------------------------------------------------------------------------------------------------ `work::ptdh` (the prices lane)
const OVERLAY_OP: u64 = 130;
const DECODE_LARGE: u64 = 260 + OVERLAY_OP;
const DECODE_SMALL: u64 = 50 + OVERLAY_OP;
const WRITE_LARGE: u64 = 510 + OVERLAY_OP;
const WRITE_SMALL: u64 = 260 + OVERLAY_OP;
const DELETE: u64 = 60 + OVERLAY_OP;
const UNIT: u64 = 510;
const fn up_100(x: u64) -> u64 { x.div_ceil(100) * 100 }
/// `ops`: the unit's compute with the write of the step's cursor (a large write).
const fn ops(dl: u64, ds: u64, wl: u64, ws: u64, de: u64) -> u64 { up_100(dl * DECODE_LARGE + ds * DECODE_SMALL + (wl + 1) * WRITE_LARGE + ws * WRITE_SMALL + de * DELETE + UNIT) }
/// `Unit { reads, writes, compute }`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unit { pub reads: u64, pub writes: u64, pub compute: u64 }
impl Unit {
    pub const fn price(&self) -> u64 { self.reads * READ + self.compute }
    const fn worse(a: Unit, b: Unit) -> Unit {
        Unit { reads: if a.reads > b.reads { a.reads } else { b.reads }, writes: if a.writes > b.writes { a.writes } else { b.writes }, compute: if a.compute > b.compute { a.compute } else { b.compute } }
    }
}
struct Deletion { reads: u64, writes: u64, ops: [u64; 5] }
const fn deletion(k: u64) -> Deletion { Deletion { reads: 2 * k + 7, writes: 4 * k + 11, ops: [k + 3, k + 4, k + 5, k + 2, 2 * k + 4] } }
pub const fn activation(k: u64, wallet: bool) -> Unit {
    let w = wallet as u64;
    Unit { reads: 4 + k + 2 * w, writes: 4 + k + w, compute: ops(3 + 2 * w, 1 + k, 2 + w, k, 2) }
}
pub const fn release(k: u64) -> Unit {
    let d = deletion(k);
    Unit { reads: 4 + k + d.reads, writes: 2 + d.writes, compute: ops(3 + k + d.ops[0], 1 + d.ops[1], d.ops[2], d.ops[3], 2 + d.ops[4]) }
}
const fn end_path(k: u64, wallet: bool, walk: bool) -> Unit {
    let w = wallet as u64;
    let (first, dels) = if walk { (2, 0) } else { (1, 2) };
    let active = Unit { reads: first + 2 * k + 5 + 2 * w, writes: 2 * k + 6 + w + dels, compute: ops(4 + k + 2 * w, first + k + 1, 3 + k + w, 2 + k, dels) };
    let d = deletion(k);
    let pending = Unit { reads: 1 + 3 + k + d.reads, writes: d.writes + dels, compute: ops(3 + k + d.ops[0], 1 + d.ops[1], d.ops[2], d.ops[3], d.ops[4] + dels) };
    Unit::worse(active, pending)
}
/// A lapse, a cut and a lent-vote cut of a grant: one price, the worst of their paths.
pub const fn end(k: u64, wallet: bool) -> Unit { Unit::worse(end_path(k, wallet, false), end_path(k, wallet, true)) }
/// A grant phase 2's walk passes and keeps (`work::ptdh::walked`): PtdhReduce, its PtdhGrantAt entry, the grant, its scope and k Out.
pub const fn walked(k: u64) -> Unit { Unit { reads: 4 + k, writes: 0, compute: ops(3 + k, 1, 0, 0, 0) } }
/// A grant the walk skips, cut that day or ENDED (`work::ptdh::walk_skipped`).
pub const fn walk_skipped() -> Unit { Unit { reads: 3, writes: 0, compute: ops(2, 1, 0, 0, 0) } }
/// Phase 2 passing a grantor already checked this scan (`work::ptdh::grantor_skipped`).
pub const fn grantor_skipped() -> Unit { Unit { reads: 3, writes: 0, compute: ops(2, 1, 0, 0, 0) } }
/// The recompute part of a grantor's check (`work::ptdh::recompute`): 3 reads a narrow key and the Out's `reduceDen` written for each of `over`.
pub const fn recompute(narrow: u64, over: u64) -> Unit { Unit { reads: 3 * narrow, writes: over, compute: up_100(narrow * (2 * DECODE_LARGE + DECODE_SMALL) + over * WRITE_LARGE) } }
/// A grantor's check with its recompute, one unit (`work::ptdh::check`); `narrow` 0 is the check alone.
pub const fn check(wallets: u64, narrow: u64) -> Unit {
    let rec = recompute(narrow, narrow);
    Unit { reads: 6 + wallets + rec.reads, writes: 2 + rec.writes, compute: ops(5, 1 + wallets, 2, 0, 0) + rec.compute }
}
/// What a step's first unit in a block reads beside its own records: PtdhScan, Meta and VoteScan.
pub const fn block_start() -> Unit { Unit { reads: 3, writes: 0, compute: up_100(2 * DECODE_LARGE + DECODE_SMALL) } }
/// A day-list entry that does not act.
pub const fn skip() -> Unit { Unit { reads: 2, writes: 2, compute: ops(1, 1, 0, 0, 2) } }

fn narrow(l: &Loaded) -> u64 { l.keys.iter().filter(|(k, _)| *k == book::KEY_WAVE || *k == book::KEY_DECISION).count() as u64 }
fn wallet(l: &Loaded) -> bool { l.grant.grantee_kind == ADDRESS }

// ------------------------------------------------------------------------------------------------------ `settle.rs`
/// One unit of the settle (`settle::Unit`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SettleUnit { Activated, Released, ReleasedDeleted, Skipped }
/// What a block's share of the settle did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Settled { pub used: u64, pub units: Vec<SettleUnit> }

fn stop<T>(name: &'static str, need: &str) -> Result<T, RollGap> { Err(RollGap { name, need: need.to_string() }) }
fn scan_get(ov: &Ov) -> Result<PtdhScan, RollGap> {
    match ov.get(&book::scan_key()) {
        None => Ok(PtdhScan { grantors: 0, scan_day: 0, phase: 0, next: 0, finished_day: 0, lapse_day: 0, lapse_next: 0, settle_cursor: 0, settle_next: 0, start_ms: 0, lent_next: 0, group_tail: 0 }),
        Some(v) => PtdhScan::dec(&v).ok_or(RollGap { name: "ptdh-scan-layout", need: "PtdhScan (081b) does not decode".into() }),
    }
}
fn put_zero_deletes(ov: &mut Ov, k: Vec<u8>, v: Vec<u8>) { if v[4..].iter().all(|b| *b == 0) { ov.del(k) } else { ov.put(k, v) } }
fn vote_finished_day(ov: &Ov) -> Result<u32, RollGap> {
    let Some(v) = ov.get(&key(0x0612, &[])) else { return Ok(0) };
    let mut r = Rd::val(&v).ok_or(RollGap { name: "vote-scan-layout", need: "VoteScan does not decode".into() })?;
    let (Some(_), Some(_), Some(_), Some(_), Some(fin)) = (r.u32(), r.u32(), r.u8(), r.u32(), r.u32()) else { return stop("vote-scan-layout", "VoteScan does not decode") };
    Ok(fin)
}
fn list_count(ov: &Ov, day: u32) -> Result<u32, RollGap> {
    let Some(v) = ov.get(&book::list_count_key(SETTLE, day)) else { return Ok(0) };
    Rd::val(&v).and_then(|mut r| r.u32()).ok_or(RollGap { name: "ptdh-layout", need: "PtdhListCount does not decode".into() })
}
fn grant_alone(ov: &Ov, id: &B32) -> Result<Option<Grant>, RollGap> {
    match ov.get(&crate::ptdh_row::grant_key(id)) {
        None => Ok(None),
        Some(v) => Grant::dec(&v).map(Some).ok_or(RollGap { name: "ptdh-grant-layout", need: "PtdhGrant does not decode".into() }),
    }
}
enum Entry { Skip, Activate(B32), Release(B32) }
/// `settle::plan`: entry `i` of day `day`'s list, worked out before it runs, with its price.
fn plan(ov: &Ov, day: u32, i: u32) -> Result<(Entry, u64), RollGap> {
    let k = book::list_key(SETTLE, day, i);
    let Some(v) = ov.get(&k) else { return stop("ptdh-settle-entry", "a SETTLE entry below its cursor is absent (an invariant of the official code)") };
    let id = Rd::val(&v).and_then(|mut r| r.b32()).ok_or(RollGap { name: "ptdh-layout", need: "PtdhList does not decode".into() })?;
    let Some(g) = grant_alone(ov, &id)?.filter(|g| g.settle_day == day) else { return Ok((Entry::Skip, skip().price())) };
    match (g.status == PENDING, g.held > 0) {
        (true, false) => { let l = book::load(ov, &id)?; Ok((Entry::Activate(id), activation(narrow(&l), wallet(&l)).price())) }
        (false, true) => { let l = book::load(ov, &id)?; Ok((Entry::Release(id), release(narrow(&l)).price())) }
        (false, false) if g.status == ACTIVE => Ok((Entry::Skip, skip().price())),
        (false, false) => stop("ptdh-settle-ended", "an ENDED grant with nothing to settle (an invariant of the official code)"),
        (true, true) => stop("ptdh-settle-pending-held", "a PENDING grant with an amount held (an invariant of the official code)"),
    }
}
/// `settle::step_capped`: the block's share of the grant settle, `budget` RU of the system budget; stops before a unit once `max_units` units have run.
pub fn settle_step(ov: &mut Ov, budget: u64, max_units: usize) -> Result<Settled, RollGap> {
    let mut out = Settled::default();
    let mut ran = false;
    loop {
        let sc = scan_get(ov)?;
        let day = sc.settle_cursor;
        if sc.settle_next == 0 {
            if day > vote_finished_day(ov)? { return Ok(out); }
            if ran && out.used.saturating_add(FREE_ROOM) > budget { return Ok(out); }
            let sc2 = match list_count(ov, day)? {
                0 => PtdhScan { settle_cursor: day.checked_add(1).map_or_else(|| stop("ptdh-past-max", "a settle day past 2^32"), Ok)?, ..sc },
                c => PtdhScan { settle_next: c, ..sc },
            };
            put_zero_deletes(ov, book::scan_key(), sc2.enc());
            continue;
        }
        let i = sc.settle_next - 1;
        let (entry, price) = plan(ov, day, i)?;
        if out.units.len() >= max_units || (ran && out.used.saturating_add(price) > budget) { return Ok(out); }
        let cursor = if ran { 0 } else { block_start().price() };
        ran = true;
        ov.del(book::list_key(SETTLE, day, i));
        if i == 0 { ov.del(book::list_count_key(SETTLE, day)); }
        put_zero_deletes(ov, book::scan_key(), PtdhScan { settle_next: i, ..sc }.enc());
        out.used = out.used.saturating_add(price).saturating_add(cursor);
        out.units.push(match entry {
            Entry::Skip => SettleUnit::Skipped,
            Entry::Activate(id) => { book::activate(ov, &id)?; SettleUnit::Activated }
            Entry::Release(id) => if book::release(ov, &id)? { SettleUnit::ReleasedDeleted } else { SettleUnit::Released },
        });
    }
}
