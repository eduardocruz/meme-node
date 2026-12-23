//! The units of a rule-10 identity merge that walk and move RATINGS (docs/EXECUTOR.md update 15q): official `chain-exec/src/bindings/merge.rs::unit_in` under `Form::Native`
//! (stages 2 to 5, commit bd0c606, read only, never built or run) over the rating lists of `chain-exec/src/ratings/lists.rs`.
//!
//! One generic implementation over any row store (`Rows`: the transaction's `Exec` for the units `IDENTITY_MERGE` runs itself, the day roll's `Ov` for the MERGE_WORK step of later blocks), so the
//! tx and the system step cannot drift apart. It reads the state it walks (the real counts and rows come from the snapshot of the replay); nothing here knows how many ratings a side gave.
//!
//! * stage 2: q's leftover (`0901` kind 1) moves to q's anchor wallet: a leftover that exists is a named gap; the unit is 5,500 RU.
//! * stage 3: the routes unit (5,000 RU): a GRANT counter of q (`0003` kind 7), a policy (`0109`) or a validator authorization (`0c12`) is a named gap; q's default route `0907` and FeeSpend `0130` go.
//! * stage 4, matters REP (1), NIC (2), wave REP (3): while q's `RaterBudget.count` of the matter is above 0, ONE unit moves q's LAST rating (`RatingAt[q, m, count - 1]`): it leaves q's list (`lists::reduce_one`
//!   with num 0 = `remove`: totals -value / -1 rater, rows `0701`, `0702`, the `0706` slot, `0703` spent and count, the rater leaves the matter's list `0707` / `0708` / `070a` when it was the last) and is added to p's
//!   rating of the same target and category (`lists::set`: a new one at p's next index keeping q's `updatedHeight`, p entering the matter's list when it is p's first; or added to p's value, p's
//!   `updatedHeight` and `viaGrant` kept, the rating removed when the sum is 0). A rating whose target is p or one of p's aliases (`mergedFrom`) is deleted, not moved; at matter 3 the test is the wave's
//!   `controller` (`0501`). 22,000 RU (22,500 at matter 3). With nothing left the matter moves on for free.
//! * stage 5, the same matters over p's list: the matter's first unit takes p's count (`next` 0): none = a 3,000 RU unit that moves on; else one unit a rating, walking `next` down: 3,000 RU to read, plus
//!   22,000 when its target is q or one of q's aliases (the rating is removed as above). The unit that lowers `next` to 0 moves to the next matter. After matter 3 the aliases unit (5,000 RU) gives p's
//!   `mergedFrom` q and q's own aliases.
//!
//! Gaps kept (named, never a guess): a leftover, grants, a policy or authorization of q, the P65 grants walk (`grantsOut`), stage 7's handle and stage 8's aliases (in `day_roll`), keepHandle.
use crate::exec::h1xx::MergeWork;
use crate::exec::rec::{empty_val, Principal, RaterBudget, Rating, Rd, Total, W, Z32};
use crate::hash::B32;
use crate::predict_sys::{key, Ov};
use std::collections::BTreeMap;

/// A named stop: the state the merge walks is not modelled (the executor turns it into its usual gap).
#[derive(Debug, Clone, PartialEq)]
pub struct MergeGap(pub &'static str);

pub const PRICE_LEFTOVER: u64 = 5_500;
pub const PRICE_ROUTES: u64 = 5_000;
pub const PRICE_RATING: u64 = 22_000;
pub const PRICE_WAVE_READ: u64 = 500;
pub const PRICE_RATING_READ: u64 = 3_000;
pub const PRICE_ALIASES: u64 = 5_000;
const ALL: B32 = [0xff; 32];

/// A key-value store the merge units read and write.
pub trait Rows {
    fn rget(&self, k: &[u8]) -> Option<Vec<u8>>;
    fn rput(&mut self, k: Vec<u8>, v: Vec<u8>);
    fn rdel(&mut self, k: Vec<u8>);
}
impl Rows for Ov<'_> {
    fn rget(&self, k: &[u8]) -> Option<Vec<u8>> { self.get(k) }
    fn rput(&mut self, k: Vec<u8>, v: Vec<u8>) { self.put(k, v) }
    fn rdel(&mut self, k: Vec<u8>) { self.del(k) }
}
impl Rows for crate::exec::Exec {
    fn rget(&self, k: &[u8]) -> Option<Vec<u8>> { self.get(k).cloned() }
    fn rput(&mut self, k: Vec<u8>, v: Vec<u8>) { self.put(k, v) }
    fn rdel(&mut self, k: Vec<u8>) { self.del(&k); }
}
/// A plain map (tests).
impl Rows for BTreeMap<Vec<u8>, Vec<u8>> {
    fn rget(&self, k: &[u8]) -> Option<Vec<u8>> { self.get(k).cloned() }
    fn rput(&mut self, k: Vec<u8>, v: Vec<u8>) { self.insert(k, v); }
    fn rdel(&mut self, k: Vec<u8>) { self.remove(&k); }
}

/// What the units of one call did: units and RU per kind, and the rows touched per family (puts, deletes of present rows).
#[derive(Debug, Default, Clone)]
pub struct Stats {
    pub units: BTreeMap<&'static str, (u32, u64)>,
    pub fam: BTreeMap<u16, (u32, u32)>,
}
impl Stats {
    pub fn total_units(&self) -> u32 { self.units.values().map(|x| x.0).sum() }
    pub fn line(&self) -> String {
        let u = self.units.iter().map(|(k, (n, ru))| format!("{k}:{n}x ({ru} RU)")).collect::<Vec<_>>().join(" ");
        let f = self.fam.iter().map(|(t, (p, d))| format!("{t:04x}:p{p}/d{d}")).collect::<Vec<_>>().join(" ");
        format!("units [{u}] rows touched (puts/dels) [{f}]")
    }
}
/// The store with the row counts.
struct Counted<'a, R: Rows> {
    r: &'a mut R,
    fam: BTreeMap<u16, (u32, u32)>,
}
impl<R: Rows> Rows for Counted<'_, R> {
    fn rget(&self, k: &[u8]) -> Option<Vec<u8>> { self.r.rget(k) }
    fn rput(&mut self, k: Vec<u8>, v: Vec<u8>) {
        self.fam.entry(u16::from_be_bytes([k[0], k[1]])).or_default().0 += 1;
        self.r.rput(k, v)
    }
    fn rdel(&mut self, k: Vec<u8>) {
        if self.r.rget(&k).is_some() {
            self.fam.entry(u16::from_be_bytes([k[0], k[1]])).or_default().1 += 1;
        }
        self.r.rdel(k)
    }
}

type G<T> = Result<T, MergeGap>;
fn gap<T>(why: &'static str) -> G<T> { Err(MergeGap(why)) }

fn principal<R: Rows>(r: &R, x: &B32) -> G<Principal> {
    r.rget(&key(0x0101, &[x])).and_then(|v| Principal::dec(&v)).ok_or(MergeGap("a merge side's principal is absent or not decoded"))
}
fn budget<R: Rows>(r: &R, x: &B32, m: u8) -> G<RaterBudget> {
    match r.rget(&key(0x0703, &[x, &[m]])) {
        None => Ok(RaterBudget::default()),
        Some(v) => RaterBudget::dec(&v).ok_or(MergeGap("0703 does not decode")),
    }
}
/// The raters of a matter: `0708` for REP and NIC, `070a[3]` for the wave REP (absent = 0).
fn raters<R: Rows>(r: &R, m: u8) -> G<u32> {
    match m {
        1 | 2 => {
            let v = r.rget(&key(0x0708, &[])).ok_or(MergeGap("0708 (the rating scan) is absent"))?;
            let sc = crate::day_roll::RatingScan::dec(&v).ok_or(MergeGap("0708 does not decode"))?;
            Ok(if m == 1 { sc.raters1 } else { sc.raters2 })
        }
        3 => Ok(r.rget(&key(0x070a, &[&[3]])).and_then(|v| Rd::val(&v)?.u32()).unwrap_or(0)),
        _ => gap("a rating matter other than 1, 2, 3"),
    }
}
fn set_raters<R: Rows>(r: &mut R, m: u8, n: u32) -> G<()> {
    match m {
        1 | 2 => {
            let v = r.rget(&key(0x0708, &[])).ok_or(MergeGap("0708 (the rating scan) is absent"))?;
            let mut sc = crate::day_roll::RatingScan::dec(&v).ok_or(MergeGap("0708 does not decode"))?;
            if m == 1 { sc.raters1 = n } else { sc.raters2 = n }
            r.rput(key(0x0708, &[]), sc.enc());
        }
        3 => {
            if n == 0 { r.rdel(key(0x070a, &[&[3]])) } else { r.rput(key(0x070a, &[&[3]]), W::rec(0x070a).u32(n).done()) }
        }
        _ => return gap("a rating matter other than 1, 2, 3"),
    }
    Ok(())
}

/// `lists::add_totals`: the category's total, and ALL's for REP and a wave's REP; a row whose last rater leaves is deleted (census, block 50,604).
fn add_totals<R: Rows>(r: &mut R, tk: u8, target: &B32, m: u8, cat: &B32, dsum: i128, dr: i64) -> G<()> {
    let mut cats = vec![*cat];
    if m == 1 || m == 3 {
        cats.push(ALL);
    }
    for c in cats {
        let k = key(0x0704, &[&[tk], target, &[m], &c]);
        let mut t = r.rget(&k).and_then(|v| Total::dec(&v)).unwrap_or_default();
        t.sum = t.sum.checked_add(dsum).ok_or(MergeGap("a rating total past int128"))?;
        t.raters = if dr >= 0 { t.raters.checked_add(dr as u64) } else { t.raters.checked_sub(dr.unsigned_abs()) }.ok_or(MergeGap("a total's raters below zero"))?;
        if t.raters == 0 && dr < 0 { r.rdel(k) } else { r.rput(k, t.enc()) }
    }
    Ok(())
}
fn respend(spent: u64, old: i64, new: i64) -> G<u64> {
    let v = spent as i128 - old.unsigned_abs() as i128 + new.unsigned_abs() as i128;
    u64::try_from(v).map_err(|_| MergeGap("a rater's spent out of range"))
}

#[derive(Clone, Copy)]
struct RKey { rater: B32, m: u8, tk: u8, target: B32, cat: B32 }
impl RKey {
    fn rating(&self) -> Vec<u8> { key(0x0701, &[&self.rater, &[self.m], &[self.tk], &self.target, &self.cat]) }
    fn by_target(&self) -> Vec<u8> { key(0x0702, &[&[self.tk], &self.target, &[self.m], &self.cat, &self.rater]) }
}
fn at_slot<R: Rows>(r: &R, rater: &B32, m: u8, i: u32) -> Option<(u8, B32, B32)> {
    let v = r.rget(&key(0x0706, &[rater, &[m], &i.to_be_bytes()]))?;
    let mut d = Rd::val(&v)?;
    Some((d.u8()?, d.b32()?, d.b32()?))
}
fn put_slot<R: Rows>(r: &mut R, rater: &B32, m: u8, i: u32, tk: u8, target: &B32, cat: &B32) {
    r.rput(key(0x0706, &[rater, &[m], &i.to_be_bytes()]), W::rec(0x0706).u8(tk).raw(target).raw(cat).done());
}

/// `lists::add` (a new rating): the next index of the rater's list, the rater added to the matter's list when it is its first.
fn add_rating<R: Rows>(r: &mut R, k: &RKey, value: i64, updated: u64, via: Option<B32>) -> G<()> {
    let bk = key(0x0703, &[&k.rater, &[k.m]]);
    let mut rb = match r.rget(&bk) {
        Some(v) => RaterBudget::dec(&v).ok_or(MergeGap("0703 does not decode"))?,
        None => {
            let i = raters(r, k.m)?;
            r.rput(key(0x0707, &[&[k.m], &i.to_be_bytes()]), W::rec(0x0707).raw(&k.rater).done());
            set_raters(r, k.m, i.checked_add(1).ok_or(MergeGap("a rater list past 2^32"))?)?;
            RaterBudget { spent: 0, count: 0, rater_index: i }
        }
    };
    let i = rb.count;
    put_slot(r, &k.rater, k.m, i, k.tk, &k.target, &k.cat);
    r.rput(k.rating(), Rating { value, updated, via_grant: via, index: i }.enc());
    r.rput(k.by_target(), empty_val(0x0702));
    add_totals(r, k.tk, &k.target, k.m, &k.cat, value as i128, 1)?;
    rb.spent = respend(rb.spent, 0, value)?;
    rb.count = i.checked_add(1).ok_or(MergeGap("a rater's ratings past 2^32"))?;
    r.rput(bk, rb.enc());
    Ok(())
}

/// `lists::remove`: the rating leaves its totals, its rows and its rater's list by swap; a rater left with none leaves the matter's list.
fn remove_rating<R: Rows>(r: &mut R, k: &RKey, old: &Rating) -> G<()> {
    add_totals(r, k.tk, &k.target, k.m, &k.cat, -(old.value as i128), -1)?;
    r.rdel(k.rating());
    r.rdel(k.by_target());
    let bk = key(0x0703, &[&k.rater, &[k.m]]);
    let mut rb = r.rget(&bk).and_then(|v| RaterBudget::dec(&v)).ok_or(MergeGap("a rating whose rater has no RaterBudget"))?;
    rb.spent = respend(rb.spent, old.value, 0)?;
    let last = rb.count.checked_sub(1).ok_or(MergeGap("a rating outside its rater's list"))?;
    if old.index != last {
        let (tk, target, cat) = at_slot(r, &k.rater, k.m, last).ok_or(MergeGap("a rating index below the count with no 0706 slot"))?;
        put_slot(r, &k.rater, k.m, old.index, tk, &target, &cat);
        let mk = RKey { tk, target, cat, ..*k };
        let mut mr = r.rget(&mk.rating()).and_then(|v| Rating::dec(&v)).ok_or(MergeGap("a 0706 slot naming no rating"))?;
        mr.index = old.index;
        r.rput(mk.rating(), mr.enc());
    }
    r.rdel(key(0x0706, &[&k.rater, &[k.m], &last.to_be_bytes()]));
    rb.count = last;
    if rb.count == 0 {
        r.rdel(bk);
        remove_rater(r, k.m, rb.rater_index)
    } else {
        r.rput(bk, rb.enc());
        Ok(())
    }
}
/// `lists::remove_rater`: the rater at `idx` leaves the matter's list by swap; while the matter is scanned the cursor never points past the list's end.
fn remove_rater<R: Rows>(r: &mut R, m: u8, idx: u32) -> G<()> {
    let last = raters(r, m)?.checked_sub(1).ok_or(MergeGap("a rater outside the matter's list"))?;
    if idx != last {
        let lv = r.rget(&key(0x0707, &[&[m], &last.to_be_bytes()])).ok_or(MergeGap("a rater index below the count with no 0707"))?;
        let moved = Rd::val(&lv).and_then(|mut d| d.b32()).ok_or(MergeGap("0707 does not decode"))?;
        r.rput(key(0x0707, &[&[m], &idx.to_be_bytes()]), lv);
        let mk = key(0x0703, &[&moved, &[m]]);
        let mut mb = r.rget(&mk).and_then(|v| RaterBudget::dec(&v)).ok_or(MergeGap("a listed rater with no RaterBudget"))?;
        mb.rater_index = idx;
        r.rput(mk, mb.enc());
    }
    r.rdel(key(0x0707, &[&[m], &last.to_be_bytes()]));
    set_raters(r, m, last)?;
    if let Some(v) = r.rget(&key(0x0708, &[])) {
        let mut sc = crate::day_roll::RatingScan::dec(&v).ok_or(MergeGap("0708 does not decode"))?;
        if sc.matter == m && sc.next > last {
            sc.next = last;
            r.rput(key(0x0708, &[]), sc.enc());
        }
    }
    Ok(())
}

/// `lists::reduce_one(rater, m, i, 0, 1)`: the rater's i-th rating is removed.
fn reduce_to_zero<R: Rows>(r: &mut R, rater: &B32, m: u8, i: u32) -> G<(RKey, Rating)> {
    let (tk, target, cat) = at_slot(r, rater, m, i).ok_or(MergeGap("a rating list entry (0706) is absent"))?;
    let k = RKey { rater: *rater, m, tk, target, cat };
    let old = r.rget(&k.rating()).and_then(|v| Rating::dec(&v)).ok_or(MergeGap("a rating list entry without its rating"))?;
    remove_rating(r, &k, &old)?;
    Ok((k, old))
}

#[derive(Debug, PartialEq, Clone, Copy)]
pub enum Moved { Deleted, Moved, Added, Cancelled }

/// Step 4's unit: q's last rating of matter m leaves q's list; unless it names p or one of p's aliases it is added to p's rating (`move_rating`).
fn move_rating<R: Rows>(r: &mut R, q: &B32, p: &B32, m: u8, aliases: &[B32]) -> G<Moved> {
    let i = budget(r, q, m)?.count.checked_sub(1).ok_or(MergeGap("a rating list with nothing left"))?;
    let (k, old) = reduce_to_zero(r, q, m, i)?;
    let names_p = if m == 3 {
        let c = r.rget(&key(0x0501, &[&k.target])).and_then(|v| crate::exec::r7::Wave::dec(&v)).and_then(|w| w.controller).unwrap_or(Z32);
        aliases.contains(&c)
    } else {
        k.tk == 1 && aliases.contains(&k.target)
    };
    if names_p {
        return Ok(Moved::Deleted);
    }
    let pk = RKey { rater: *p, ..k };
    let Some(mine) = r.rget(&pk.rating()).and_then(|v| Rating::dec(&v)) else {
        add_rating(r, &pk, old.value, old.updated, None)?;
        return Ok(Moved::Moved);
    };
    let sum = mine.value.checked_add(old.value).ok_or(MergeGap("a merged rating past int64"))?;
    if sum == 0 {
        remove_rating(r, &pk, &mine)?;
        return Ok(Moved::Cancelled);
    }
    add_totals(r, pk.tk, &pk.target, pk.m, &pk.cat, old.value as i128, 0)?;
    let bk = key(0x0703, &[p, &[pk.m]]);
    let mut rb = r.rget(&bk).and_then(|v| RaterBudget::dec(&v)).ok_or(MergeGap("p's rating has no RaterBudget"))?;
    rb.spent = respend(rb.spent, mine.value, sum)?;
    r.rput(bk, rb.enc());
    r.rput(pk.rating(), Rating { value: sum, ..mine }.enc());
    Ok(Moved::Added)
}

enum One { Free, Unit(u64, &'static str), Beyond }

fn one<R: Rows>(r: &mut R, mw: &mut MergeWork) -> G<One> {
    let (q, p) = (mw.from, mw.into);
    match mw.stage {
        2 => {
            // q's leftover goes to its anchor wallet's address account: a leftover that exists is not modelled
            let left = r.rget(&key(0x0901, &[&[1], &q, &mw.asset])).and_then(|v| Rd::val(&v)?.u128()).unwrap_or(0);
            if left != 0 {
                return gap("q holds a leftover balance (stage 2 moves it to q's anchor wallet: not modelled)");
            }
            mw.stage = 3;
            mw.next = 1;
            Ok(One::Unit(PRICE_LEFTOVER, "leftover"))
        }
        3 => {
            if r.rget(&key(0x0003, &[&[7], &q])).is_some() {
                return gap("q granted (stage 3 revokes each grant: not modelled)");
            }
            if r.rget(&key(0x0109, &[&q])).is_some() || r.rget(&key(0x0c12, &[&q])).is_some() {
                return gap("q holds a policy or a validator authorization (the routes unit ends them: not modelled)");
            }
            r.rdel(key(0x0907, &[&q, &Z32]));
            r.rdel(key(0x0130, &[&q]));
            mw.stage = 4;
            mw.matter = 1;
            mw.next = 0;
            Ok(One::Unit(PRICE_ROUTES, "routes"))
        }
        4 => {
            let m = mw.matter;
            if !(1..=3).contains(&m) {
                return gap("stage 4 at a matter other than 1, 2, 3");
            }
            if budget(r, &q, m)?.count != 0 {
                let mut aliases = vec![p];
                aliases.extend(principal(r, &p)?.merged_from);
                let what = move_rating(r, &q, &p, m, &aliases)?;
                let name = match (what, m) {
                    (Moved::Deleted, _) => "rating-deleted",
                    (Moved::Moved, _) => "rating-moved",
                    (Moved::Added, _) => "rating-added",
                    (Moved::Cancelled, _) => "rating-cancelled",
                };
                return Ok(One::Unit(PRICE_RATING + if m == 3 { PRICE_WAVE_READ } else { 0 }, name));
            }
            if m < 3 { mw.matter += 1 } else { mw.stage = 5; mw.matter = 1; mw.next = 0 }
            Ok(One::Free)
        }
        5 => {
            let m = mw.matter;
            if (1..=3).contains(&m) {
                let after = if m == 3 { 0 } else { m + 1 };
                let mut next = mw.next;
                if next == 0 {
                    next = budget(r, &p, m)?.count as u64;
                    if next == 0 {
                        mw.matter = after;
                        return Ok(One::Unit(PRICE_RATING_READ, "p-empty-read"));
                    }
                }
                let i = next - 1;
                if i == 0 { mw.matter = after; mw.next = 0 } else { mw.next = i }
                let idx = u32::try_from(i).map_err(|_| MergeGap("a rating index past 2^32"))?;
                let (tk, target, _) = at_slot(r, &p, m, idx).ok_or(MergeGap("p's rating at next is absent"))?;
                let mut theirs = vec![q];
                theirs.extend(principal(r, &q)?.merged_from);
                let names_q = if m == 3 {
                    let c = r.rget(&key(0x0501, &[&target])).and_then(|v| crate::exec::r7::Wave::dec(&v)).and_then(|w| w.controller).unwrap_or(Z32);
                    theirs.contains(&c)
                } else {
                    tk == 1 && theirs.contains(&target)
                };
                if names_q {
                    reduce_to_zero(r, &p, m, idx)?;
                    return Ok(One::Unit(PRICE_RATING_READ + PRICE_RATING, "p-rating-deleted"));
                }
                return Ok(One::Unit(PRICE_RATING_READ, "p-rating-read"));
            }
            let (pp, qq) = (principal(r, &p)?, principal(r, &q)?);
            let mut aliases = pp.merged_from.clone();
            aliases.push(q);
            aliases.extend(qq.merged_from.iter().copied());
            r.rput(key(0x0101, &[&p]), Principal { merged_from: aliases, ..pp }.enc());
            mw.stage = 7;
            mw.matter = 0;
            mw.next = 0;
            Ok(One::Unit(PRICE_ALIASES, "aliases"))
        }
        _ => Ok(One::Beyond),
    }
}

/// The next COSTED unit of stages 2 to 5 with the free moves that lead to it (`merges::unit_of`): `mw` is updated, the rows are written; the caller writes `mw` back. `Ok(None)`: the merge is past stage 5
/// (stage 7's statement slots and handle, stage 8's close are the caller's). Counts go into `stats`.
pub fn next_unit<R: Rows>(rows: &mut R, mw: &mut MergeWork, stats: &mut Stats) -> G<Option<u64>> {
    let mut c = Counted { r: rows, fam: BTreeMap::new() };
    let out = loop {
        match one(&mut c, mw)? {
            One::Free => continue,
            One::Beyond => break None,
            One::Unit(ru, what) => {
                let e = stats.units.entry(what).or_default();
                e.0 += 1;
                e.1 += ru;
                break Some(ru);
            }
        }
    };
    for (t, (p, d)) in c.fam {
        let e = stats.fam.entry(t).or_default();
        e.0 += p;
        e.1 += d;
    }
    Ok(out)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::exec::rec::Total;

    type M = BTreeMap<Vec<u8>, Vec<u8>>;
    const P: B32 = [0xa1; 32];
    const Q: B32 = [0xb2; 32];
    const T1: B32 = [0x71; 32];
    const T2: B32 = [0x72; 32];
    const T3: B32 = [0x73; 32];
    const CAT: B32 = [0xca; 32];
    const ASSET: B32 = [0x65; 32];

    pub fn base() -> M {
        let mut m = M::new();
        let mut pp = Principal::new(1, 1, [1; 20], "");
        pp.wallets = 1;
        m.insert(key(0x0101, &[&P]), pp.enc());
        let mut qq = Principal::new(1, 1, [2; 20], "");
        qq.status = 3;
        qq.merged_into = Some(P);
        m.insert(key(0x0101, &[&Q]), qq.enc());
        m.insert(key(0x0708, &[]), crate::day_roll::RatingScan { raters1: 0, raters2: 0, scan_day: 0, matter: 0, next: 0, finished_day: 0 }.enc());
        m
    }
    /// What `RATING_SET` leaves: the same rows through the module's own `add_rating`.
    pub fn rate(m: &mut M, rater: &B32, matter: u8, target: &B32, value: i64, updated: u64) {
        let k = RKey { rater: *rater, m: matter, tk: 1, target: *target, cat: if matter == 1 { CAT } else { Z32 } };
        add_rating(m, &k, value, updated, None).unwrap();
    }
    pub fn mw(stage: u8, matter: u8) -> MergeWork {
        MergeWork { from: Q, into: P, day: 1, stage, matter, next: 0, due_place: 0, merge_id: [9; 32], unit_fee: 1, units_paid: 100, payer: [3; 20], asset: ASSET }
    }
    fn total(m: &M, t: &B32, mat: u8, cat: &B32) -> Option<Total> { m.get(&key(0x0704, &[&[1], t, &[mat], cat])).and_then(|v| Total::dec(v)) }
    fn count(m: &M, x: &B32, mat: u8) -> u32 { budget(m, x, mat).unwrap().count }
    fn run_all(m: &mut M, w: &mut MergeWork) -> Stats {
        let mut s = Stats::default();
        while w.stage <= 5 {
            next_unit(m, w, &mut s).unwrap();
        }
        s
    }

    /// q gave three REP ratings (targets T1, T2 and p itself) and p one of T1: stage 4 moves T2 into p's list, T1 adds to p's, the one naming p is deleted; the totals follow.
    #[test]
    fn three_ratings_of_q_walk_into_p() {
        let mut m = base();
        rate(&mut m, &Q, 1, &T1, 500, 10);
        rate(&mut m, &Q, 1, &T2, -300, 11);
        rate(&mut m, &Q, 1, &P, 70, 12);
        rate(&mut m, &P, 1, &T1, 100, 20);
        assert_eq!((count(&m, &Q, 1), count(&m, &P, 1), raters(&m, 1).unwrap()), (3, 1, 2));
        let mut w = mw(4, 1);
        let mut s = Stats::default();
        // unit 1: q's LAST rating (the one naming p) is deleted
        assert_eq!(next_unit(&mut m, &mut w, &mut s).unwrap(), Some(22_000));
        assert_eq!(count(&m, &Q, 1), 2);
        assert!(total(&m, &P, 1, &CAT).is_none(), "the rating of p itself leaves the totals");
        // unit 2: T2's rating moves to p (p's second)
        assert_eq!(next_unit(&mut m, &mut w, &mut s).unwrap(), Some(22_000));
        assert_eq!((count(&m, &Q, 1), count(&m, &P, 1)), (1, 2));
        let r = Rating::dec(&m[&key(0x0701, &[&P, &[1], &[1], &T2, &CAT])]).unwrap();
        assert_eq!((r.value, r.updated, r.index), (-300, 11, 1), "q's updatedHeight is kept, p's next index");
        // unit 3: T1's rating adds to p's own (600), p's updatedHeight is kept
        assert_eq!(next_unit(&mut m, &mut w, &mut s).unwrap(), Some(22_000));
        assert_eq!(count(&m, &Q, 1), 0);
        assert!(!m.contains_key(&key(0x0703, &[&Q, &[1]])), "q's budget row leaves with its last rating");
        let r = Rating::dec(&m[&key(0x0701, &[&P, &[1], &[1], &T1, &CAT])]).unwrap();
        assert_eq!((r.value, r.updated, r.index), (600, 20, 0));
        let t = total(&m, &T1, 1, &CAT).unwrap();
        assert_eq!((t.sum, t.raters), (600, 1), "q's and p's ratings of T1 are one rating of p");
        assert_eq!(total(&m, &T1, 1, &ALL).unwrap().sum, 600);
        assert_eq!(total(&m, &T2, 1, &CAT).unwrap().sum, -300);
        assert_eq!(budget(&m, &P, 1).unwrap().spent, 900);
        // q left the matter's rater list: p is the only rater
        assert_eq!(raters(&m, 1).unwrap(), 1);
        assert_eq!(Rd::val(&m[&key(0x0707, &[&[1], &0u32.to_be_bytes()])]).unwrap().b32().unwrap(), P);
        // stage 4 goes on for free to stage 5, whose three matters: p's two ratings (3,000 each: neither names q), then NIC and wave (3,000 each, p has none), then the aliases unit
        let mut units = vec![];
        loop {
            match next_unit(&mut m, &mut w, &mut s).unwrap() {
                Some(ru) => units.push(ru),
                None => break,
            }
            if w.stage == 7 { break; }
        }
        assert_eq!(units, vec![3_000, 3_000, 3_000, 3_000, 5_000]);
        assert_eq!(principal(&m, &P).unwrap().merged_from, vec![Q]);
        assert_eq!((w.stage, w.matter, w.next), (7, 0, 0));
        assert_eq!(s.units["rating-deleted"], (1, 22_000));
        assert_eq!(s.fam[&0x0703].1, 1);
    }

    /// Stage 5 deletes p's rating of q (and of q's aliases); the walk goes down from p's count.
    #[test]
    fn p_ratings_of_q_are_deleted_by_stage_5() {
        let mut m = base();
        rate(&mut m, &P, 1, &T1, 5, 1);
        rate(&mut m, &P, 1, &Q, 9, 2);
        rate(&mut m, &P, 1, &T2, 7, 3);
        let mut w = mw(5, 1);
        let mut s = Stats::default();
        assert_eq!(next_unit(&mut m, &mut w, &mut s).unwrap(), Some(3_000)); // index 2: T2
        assert_eq!(next_unit(&mut m, &mut w, &mut s).unwrap(), Some(25_000)); // index 1: Q, deleted
        assert_eq!(count(&m, &P, 1), 2);
        assert!(total(&m, &Q, 1, &CAT).is_none());
        assert_eq!(next_unit(&mut m, &mut w, &mut s).unwrap(), Some(3_000)); // index 0: T1
        assert_eq!((w.matter, w.next), (2, 0));
    }

    /// A wave's REP (matter 3) is deleted when the wave's controller is p, moved otherwise; 22,500 RU.
    #[test]
    fn a_wave_rating_moves_or_is_deleted_by_its_controller() {
        let mut m = base();
        for (w, c) in [(T1, P), (T2, T3)] {
            let g = crate::exec::r7::GRef::default();
            let wv = crate::exec::r7::Wave { version: 1, controller: Some(c), wave_type: 1, status: 1, read: g, post: g, admin: g, policy_version: 1, policy_hash: Z32, cid: vec![0; 36], decision_count: 0, origin: 1 };
            m.insert(key(0x0501, &[&w]), wv.enc());
            let k = RKey { rater: Q, m: 3, tk: 2, target: w, cat: Z32 };
            add_rating(&mut m, &k, 40, 5, None).unwrap();
        }
        assert_eq!(raters(&m, 3).unwrap(), 1);
        let mut wk = mw(4, 3);
        let mut s = Stats::default();
        assert_eq!(next_unit(&mut m, &mut wk, &mut s).unwrap(), Some(22_500)); // T2 (last): moves
        assert!(m.contains_key(&key(0x0701, &[&P, &[3], &[2], &T3, &Z32])) || m.contains_key(&key(0x0701, &[&P, &[3], &[2], &T2, &Z32])));
        assert_eq!(next_unit(&mut m, &mut wk, &mut s).unwrap(), Some(22_500)); // T1: its controller is p, deleted
        assert_eq!(s.units["rating-deleted"].0, 1);
        assert_eq!(count(&m, &Q, 3), 0);
        assert_eq!(raters(&m, 3).unwrap(), 1, "q left the wave list, p entered it");
        assert_eq!(total(&m, &T2, 3, &Z32).map(|t| t.raters), None, "wave totals live under tk 2, not 1");
    }

    /// Two matters at once: every matter of every side is walked, units are counted per kind and rows per family.
    #[test]
    fn a_whole_walk_counts_units_and_rows() {
        let mut m = base();
        for (i, t) in [T1, T2, T3].iter().enumerate() {
            rate(&mut m, &Q, 1, t, 10 * (i as i64 + 1), 1);
        }
        rate(&mut m, &Q, 2, &T1, 4, 1);
        let mut w = mw(2, 0);
        let s = run_all(&mut m, &mut w);
        assert_eq!(s.units["rating-moved"], (4, 88_000));
        assert_eq!(s.units["leftover"].0 + s.units["routes"].0, 2);
        assert_eq!(s.units["p-rating-read"].0, 3 + 1, "p now holds three REP and one NIC rating, each read once");
        assert_eq!((count(&m, &P, 1), count(&m, &P, 2), count(&m, &Q, 1)), (3, 1, 0));
        // leftover, routes, 4 moved, p's 3 + 1 rating reads, the empty wave read, the aliases unit
        assert_eq!(s.total_units(), 1 + 1 + 4 + 4 + 1 + 1);
        assert!(s.line().contains("0701:p"));
    }

    #[test]
    fn gaps_are_named() {
        let mut m = base();
        m.insert(key(0x0901, &[&[1], &Q, &ASSET]), W::rec(0x0901).u128(5).done());
        let mut w = mw(2, 0);
        assert!(next_unit(&mut m, &mut w, &mut Stats::default()).is_err());
        let mut m = base();
        m.insert(key(0x0003, &[&[7], &Q]), W::rec(0x0003).u64(2).done());
        let mut w = mw(3, 0);
        assert!(next_unit(&mut m, &mut w, &mut Stats::default()).is_err());
    }
}
