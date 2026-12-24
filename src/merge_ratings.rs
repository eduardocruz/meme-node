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
//! Attribution: the unit logic follows `chain-exec/src/bindings/merge.rs`, `merges/mod.rs` and `merges/queue.rs` of github.com/6529-Collections/6529-validator v0.31.18 (Apache-2.0, copyright its authors), re-expressed here over `Rows`;
//! no official file is copied (docs/OFFICIAL-ANSWER-KEY.md, Licence and attribution).
//!
//! Gaps kept (named, never a guess): a leftover, grants, a policy or authorization of q, the P65 grants walk (`grantsOut`), the validator authorization `0c12` of the routes unit, the P65 grants walk (`grantsOut` above 0), keepHandle. Stages 7 and 8 (statement slots, the handle unit, the close with aliases) are `late_unit`.
use crate::exec::h1xx::MergeWork;
use crate::exec::rec::{empty_val, Capability, SessionKey, Principal, RaterBudget, Rating, Rd, Total, W, Z32};
use crate::hash::B32;
use crate::predict_sys::{key, Ov};
use std::collections::BTreeMap;

/// A named stop: the state the merge walks is not modelled (the executor turns it into its usual gap).
#[derive(Debug, Clone, PartialEq)]
pub struct MergeGap(pub &'static str);

pub const PRICE_LEFTOVER: u64 = 5_500;
pub const PRICE_ROUTES: u64 = 5_000;
/// `bindings::merge::work::GRANT_READ` / `GRANT_REVOKE`.
pub const PRICE_GRANT_READ: u64 = 3_000;
pub const PRICE_GRANT_REVOKE: u64 = 15_700;
/// Rule 18 (`Rules::devices`): the present read price a revoking unit adds (3,000 + 19,400 = 22,400 in the official draft).
pub const PRICE_DEVICE_READ: u64 = 3_700;
pub const PRICE_LEFTOVER_NUMBER: u64 = 1_000;
pub const PRICE_SEAT_READ: u64 = 3_000;
pub const PRICE_SEAT_DELETE: u64 = 2_500;
pub const PRICE_RATING: u64 = 22_000;
pub const PRICE_WAVE_READ: u64 = 500;
pub const PRICE_RATING_READ: u64 = 3_000;
pub const PRICE_ALIASES: u64 = 5_000;
/// The P65 unit (`chain_tx::merges::p65_unit`: `work::ptdh::end(8, true)` + `release(8)` + 3,000, at the pTDH row's prices; equal at rules 10 to 19, `data/official-synth-book.json` "p65"), its weight in `unitFee`s
/// (`p65_weight`: its price over the dearest unit's 25,000, rounded up) and the room it needs in the MERGE_WORK step (`p65_unit` + `STEP_PER_UNIT`).
pub const PRICE_P65: u64 = 319_000;
pub const P65_WEIGHT: u64 = 13;
/// Stage 3's `matter` while the P65 walk runs (`bindings::merge::P65_WALK`).
pub const P65_WALK: u8 = 1;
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

/// What the rule set and the block add to a unit: the validator seat (rule 12 on: the routes unit reads q's `0134` seat, 3,000 RU, and deletes it, 2,500 more), the pTDH row (rule 10 on: the routes unit reads q's PtdhHolder
/// inside its price; q's `grantsOut` above 0 starts the P65 walk, a named gap here) and the block height (the leftover's ADDRESS number is written at it; 0 = unknown, a leftover is then a named gap).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Ctx { pub seat: bool, pub ptdh: bool, pub height: u64, /** the block's time in ms (0 = unknown: a grant's revocation is then a named gap) */ pub now_ms: u64, /** rule 18 on (`Rules::devices`): messaging devices, a revoking unit reads the key's MlsDevice */ pub devices: bool }
impl Default for Ctx { fn default() -> Ctx { Ctx { seat: false, ptdh: true, height: 0, now_ms: 0, devices: false } } }
impl Ctx {
    /// The context of a block at `slot` and `height` (rule 10 from `SLOT_R10`, the seat from `SLOT_R12`).
    pub fn at(slot: u64, height: u64) -> Ctx { Ctx { seat: slot >= crate::fork_table::SLOT_R12, ptdh: slot >= crate::fork_table::SLOT_R10, height, now_ms: crate::state::GENESIS_MS + slot * crate::state::SLOT_MS, devices: slot >= crate::fork_table::SLOT_R18 } }
}

fn bal_u128<R: Rows>(r: &R, k: &[u8]) -> u128 { r.rget(k).and_then(|v| v.get(4..20).map(|b| u128::from_be_bytes(b.try_into().unwrap()))).unwrap_or(0) }
fn set_bal<R: Rows>(r: &mut R, k: Vec<u8>, a: u128) {
    if a == 0 { if r.rget(&k).is_some() { r.rdel(k); } } else { r.rput(k, W::rec(0x0901).u128(a).done()); }
}
/// Official `money::credit_unbound`: `Balance[ADDRESS a]` (kind 2) in `asset` grows by `amount` and a first credit assigns the address word its ADDRESS number (`0003` kind 3 counter + 1, `0004`, `0005`, at `height`).
fn credit_unbound<R: Rows>(r: &mut R, a: &[u8; 20], asset: &B32, amount: u128, height: u64) -> G<()> {
    let mut word = [0u8; 32];
    word[12..].copy_from_slice(a);
    let k = key(0x0901, &[&[2], &word, asset]);
    let sum = bal_u128(r, &k).checked_add(amount).ok_or(MergeGap("a balance overflows 2^128"))?;
    set_bal(r, k, sum);
    let mut k5 = key(0x0005, &[&[3], &[0u8; 32]]);
    k5.extend(word);
    if r.rget(&k5).is_some() { return Ok(()); }
    let c3 = key(0x0003, &[&[3], &[0u8; 32]]);
    let Some(old) = r.rget(&c3).filter(|v| v.len() == 12) else { return gap("no 0003 kind-3 counter (ADDRESS numbers) in the pre-state") };
    let num = u64::from_be_bytes(old[4..12].try_into().unwrap());
    r.rput(c3, W::rec(0x0003).u64(num + 1).done());
    r.rput(key(0x0004, &[&[3], &[0u8; 32], &num.to_be_bytes()]), W::rec(0x0004).raw(&word).u64(height).done());
    r.rput(k5, W::rec(0x0005).u64(num).u64(height).done());
    Ok(())
}

/// Official `consensus::auth::end_authorization` (5.7's merge, step 3; 8.1): the merged account `q`'s authorization ends. Each key its `KeyAuthAt` list names that is NAMED becomes DROPPED with `changedDay` = `day`, its
/// ValidatorAuth (`0c12`, never deleted) keeps its record with `keys` 0, q leaves the candidate list when it is on it (`roster::candidate_remove`: the last entry moves whole into its place, the moved account's `candidateAt`
/// follows, `RosterScan.candidates` falls and `next` is clamped), and `AccountKeys` (8.1's hook, `entries::keys_put(None)`) goes. Returns the keys dropped, in list order, for their payout routes.
/// Layouts: `0c12` 102 bytes (`keys` +68, `listed` +69, `candidateAt` +70), `0c13` 92 bytes (`status` +86, `changedDay` +87), `0c16` 24 bytes (`next` +8, `candidates` +16). A record of another shape is a named stop.
pub fn end_authorization<R: Rows>(r: &mut R, q: &B32, day: u32) -> G<Vec<B32>> {
    let vk = key(0x0c12, &[q]);
    let Some(mut va) = r.rget(&vk) else { return Ok(Vec::new()) };
    if va.len() != 102 { return gap("ValidatorAuth (0c12) of another length than 102"); }
    let listed = va[69];
    let mut out = Vec::new();
    for i in 0..listed {
        let Some(at) = r.rget(&key(0x0c14, &[q, &[i]])).filter(|v| v.len() == 36) else { return gap("a key list with a gap (KeyAuthAt)") };
        let kid: B32 = at[4..36].try_into().unwrap();
        let kk = key(0x0c13, &[&kid]);
        let Some(mut rec) = r.rget(&kk).filter(|v| v.len() == 92) else { return gap("a listed key with no KeyAuth") };
        if rec[86] == 1 {
            rec[86] = 2;
            rec[87..91].copy_from_slice(&day.to_be_bytes());
            r.rput(kk, rec);
            out.push(kid);
        }
    }
    va[68] = 0;
    let cand_at = u32::from_be_bytes(va[70..74].try_into().unwrap());
    if cand_at != 0 {
        let sk = key(0x0c16, &[]);
        let Some(mut sc) = r.rget(&sk).filter(|v| v.len() == 24) else { return gap("RosterScan (0c16) absent or of another length than 24") };
        let count = u32::from_be_bytes(sc[16..20].try_into().unwrap());
        let (i, Some(last)) = (cand_at - 1, count.checked_sub(1)) else { return gap("an account leaving a candidate list it is not on") };
        if i != last {
            let Some(moved) = r.rget(&key(0x0c15, &[&last.to_be_bytes()])).filter(|v| v.len() >= 36) else { return gap("a candidate list with a gap") };
            let la: B32 = moved[4..36].try_into().unwrap();
            r.rput(key(0x0c15, &[&i.to_be_bytes()]), moved);
            let lk = key(0x0c12, &[&la]);
            let Some(mut lv) = r.rget(&lk).filter(|v| v.len() == 102) else { return gap("a candidate with no ValidatorAuth") };
            lv[70..74].copy_from_slice(&(i + 1).to_be_bytes());
            r.rput(lk, lv);
        }
        r.rdel(key(0x0c15, &[&last.to_be_bytes()]));
        va[70..74].copy_from_slice(&0u32.to_be_bytes());
        let next = u32::from_be_bytes(sc[8..12].try_into().unwrap()).min(last);
        sc[8..12].copy_from_slice(&next.to_be_bytes());
        sc[16..20].copy_from_slice(&last.to_be_bytes());
        r.rput(sk, sc);
    }
    // the moved account's record may be q's own (a one-entry list): write q's after the moves
    r.rput(vk, va);
    let ak = key(0x0c21, &[q]);
    if r.rget(&ak).is_some() { r.rdel(ak); }
    Ok(out)
}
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

/// q's `PtdhHolder.grantsOut` (0 with no record; `PtdhHolder[(PRINCIPAL, q)]`, `grantsOut` at byte 108).
fn q_grants_out<R: Rows>(r: &R, q: &B32) -> G<u32> {
    match r.rget(&key(0x0816, &[&[1], q])) {
        None => Ok(0),
        Some(h) if h.len() == crate::ptdh_row::Holder::LEN => Ok(u32::from_be_bytes(h[108..112].try_into().unwrap())),
        Some(_) => gap("q's PtdhHolder (0816) does not decode"),
    }
}
struct RowsView<'a, R: Rows>(&'a R);
impl<R: Rows> crate::state_predict::View for RowsView<'_, R> {
    fn get(&self, k: &[u8]) -> Option<Vec<u8>> { self.0.rget(k) }
    fn scan(&self, _pre: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> { Vec::new() }
}
/// Runs a pTDH bookkeeping function (`ptdh_book`, which works on an overlay) over `r` and writes what it changed back; a broken invariant of the official code is a named stop and writes nothing.
fn with_ov<R: Rows, T>(r: &mut R, f: impl FnOnce(&mut Ov) -> Result<T, crate::day_roll::RollGap>) -> G<T> {
    let (res, writes) = {
        let view = RowsView(&*r);
        let mut ov = Ov { prior: &view, m: Default::default() };
        let res = f(&mut ov);
        (res, ov.m)
    };
    let t = res.map_err(|e| MergeGap(e.name))?;
    for (k, v) in writes {
        match v {
            Some(v) => r.rput(k, v),
            None => r.rdel(k),
        }
    }
    Ok(t)
}

fn one<R: Rows>(r: &mut R, mw: &mut MergeWork, cx: &Ctx) -> G<One> {
    let (q, p) = (mw.from, mw.into);
    match mw.stage {
        2 => {
            // official `unit_in` stage 2 under native membership: q's leftover (`Balance[PRINCIPAL q]`) goes whole to q's anchor wallet's address account (its first credit assigns the ADDRESS number): 5,500 RU, 1,000 more
            // when it moves one; with no anchor the leftover stays and the unit still counts
            let lk = key(0x0901, &[&[1], &q, &mw.asset]);
            let amount = bal_u128(r, &lk);
            let mut ru = PRICE_LEFTOVER;
            if amount != 0 {
                let anchor = principal(r, &q)?.anchor;
                if anchor != [0u8; 20] {
                    if cx.height == 0 { return gap("q holds a leftover balance (stage 2 moves it to q's anchor wallet) and the block height is not known here"); }
                    set_bal(r, lk, 0);
                    credit_unbound(r, &anchor, &mw.asset, amount, cx.height)?;
                    ru += PRICE_LEFTOVER_NUMBER;
                }
            }
            mw.stage = 3;
            mw.next = 1;
            Ok(One::Unit(ru, "leftover"))
        }
        3 if cx.ptdh && mw.matter == P65_WALK => {
            // P61, 5.7's item 7: the P65 walk, down from q's `grantsOut`, clamped to the list as it stands now (`bindings/merge.rs`, `ptdh::end::end_grant_at`)
            let c = mw.next.min(u64::from(q_grants_out(r, &q)?));
            if c > 0 {
                let i = u32::try_from(c - 1).map_err(|_| MergeGap("a grant index past 2^32"))?;
                match with_ov(r, |ov| crate::ptdh_book::end_grant_at(ov, &q, i))? {
                    crate::ptdh_book::Step::Beyond => return gap("a P65 walk past grantsOut"),
                    crate::ptdh_book::Step::Skipped | crate::ptdh_book::Step::Ended(_) => {}
                }
            }
            let next = c.saturating_sub(1);
            if next == 0 {
                mw.stage = 4;
                mw.matter = 1;
                mw.next = 0;
            } else {
                mw.next = next;
            }
            Ok(One::Unit(PRICE_P65, "p65-walk"))
        }
        3 => {
            // the grants q gave, one unit each from `next` (the GRANT counter `0003[7, q]` is the count + 1), official `bindings/merge.rs` `unit_in` stage 3:
            // a grant whose Capability is absent or not ACTIVE costs GRANT_READ (3,000) and changes nothing; an ACTIVE one is revoked (`handlers/grant.rs::revoke_grant`:
            // version + 1, status REVOKED, the grantor's `grants` - 1, its ACTIVE session key under this grant REVOKED at the block height with `sessionKeys` - 1, a
            // NAMESPACE_CLEANUP item due now) for GRANT_READ + GRANT_REVOKE (18,700). From rule 18 (`Ctx::devices`) the key's `MlsDevice` goes with it and the unit pays one more read.
            if let Some(c) = r.rget(&key(0x0003, &[&[7], &q])) {
                let next = c.get(4..12).map(|b| u64::from_be_bytes(b.try_into().unwrap())).unwrap_or(u64::MAX);
                if mw.next < next {
                    let gid: B32 = r.rget(&key(0x0004, &[&[7], &q, &mw.next.to_be_bytes()])).and_then(|v| v.get(4..36).map(|b| b.try_into().unwrap())).ok_or(MergeGap("a grant number has no NumberToId row"))?;
                    let gk = key(0x0301, &[&gid]);
                    let cap = r.rget(&gk).and_then(|v| Capability::dec(&v));
                    let live = match &cap { Some(c) => c.status == 2, None => { if r.rget(&gk).is_some() { return gap("a Capability does not decode") } false } };
                    if live && (cx.height == 0 || cx.now_ms == 0) { return gap("q has a live grant to revoke and the block height or time is not known here"); }
                    mw.next += 1;
                    if !live { return Ok(One::Unit(PRICE_GRANT_READ, "grant-read")); }
                    let mut cap = cap.unwrap();
                    cap.version = cap.version.checked_add(1).ok_or(MergeGap("a grant's version past 2^32"))?;
                    cap.status = 4;
                    let (grantor, grantee) = (cap.grantor, cap.grantee);
                    r.rput(gk, cap.enc());
                    let mut pg = principal(r, &grantor)?;
                    pg.grants = pg.grants.checked_sub(1).ok_or(MergeGap("a grantor's grants below zero"))?;
                    let sk = key(0x0201, &[&grantor, &grantee]);
                    let mut ends_key = false;
                    if let Some(mut sess) = r.rget(&sk).and_then(|v| SessionKey::dec(&v)) {
                        if sess.status == 1 && sess.grant_id == gid {
                            ends_key = true;
                            sess.status = 2;
                            sess.revoked_height = cx.height;
                            r.rput(sk, sess.enc());
                            pg.session_keys = pg.session_keys.checked_sub(1).ok_or(MergeGap("a grantor's sessionKeys below zero"))?;
                        }
                    }
                    r.rput(key(0x0101, &[&grantor]), pg.enc());
                    let data = [&grantor[..], &grantee[..]].concat();
                    queue_add_expiry(r, cx.now_ms, cx.now_ms, 0x0f33, &gid, &data);
                    // messaging devices (rule 18 on, `handlers::devices::end_with_key`): the revoked key's MlsDevice goes when present, and every revoking unit pays the read (3,700) either way
                    if cx.devices {
                        if ends_key { let dk = key(0x0205, &[&grantor, &grantee]); if r.rget(&dk).is_some() { r.rdel(dk); } }
                        return Ok(One::Unit(PRICE_GRANT_READ + PRICE_GRANT_REVOKE + PRICE_DEVICE_READ, "grant-revoked"));
                    }
                    return Ok(One::Unit(PRICE_GRANT_READ + PRICE_GRANT_REVOKE, "grant-revoked"));
                }
            }
            // the routes unit: q's default route, then the authorization it names ends (`consensus::auth::end_authorization`: each NAMED key becomes DROPPED on the block's day, q leaves the candidate list,
            // AccountKeys goes) and each such key's route, then q's policy and fee allowance
            let dropped = if r.rget(&key(0x0c12, &[&q])).is_some() {
                if cx.now_ms == 0 { return gap("q holds a validator authorization and the block time is unknown (the routes unit drops its keys on the block's day)"); }
                end_authorization(r, &q, (cx.now_ms / 86_400_000) as u32)?
            } else { Vec::new() };
            let mut ru = PRICE_ROUTES;
            // with the pTDH row the routes unit reads q's PtdhHolder inside its price and, when `grantsOut` is above 0, the P65 walk follows (`bindings/merge.rs`, `after`)
            let mut grants_out = 0u32;
            if cx.ptdh {
                grants_out = q_grants_out(r, &q)?;
            }
            for k in [key(0x0907, &[&q, &Z32])].into_iter().chain(dropped.iter().map(|kid| key(0x0907, &[&q, kid]))).chain([key(0x0109, &[&q]), key(0x0130, &[&q])]) {
                if r.rget(&k).is_some() { r.rdel(k); }
            }
            if cx.seat {
                let sk = key(0x0134, &[&q]);
                ru += PRICE_SEAT_READ;
                if r.rget(&sk).is_some() { r.rdel(sk); ru += PRICE_SEAT_DELETE; }
            }
            if grants_out > 0 {
                mw.stage = 3;
                mw.matter = P65_WALK;
                mw.next = u64::from(grants_out);
            } else {
                mw.stage = 4;
                mw.matter = 1;
                mw.next = 0;
            }
            Ok(One::Unit(ru, "routes"))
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
    next_unit_in(rows, mw, stats, &Ctx::default())
}
/// `next_unit` under the rule set and block of `cx`.
pub fn next_unit_in<R: Rows>(rows: &mut R, mw: &mut MergeWork, stats: &mut Stats, cx: &Ctx) -> G<Option<u64>> {
    let mut c = Counted { r: rows, fam: BTreeMap::new() };
    let out = loop {
        match one(&mut c, mw, cx)? {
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

/// 0x0105 Handle key: `0105 | len u32 | bytes`.
fn handle_key(h: &str) -> Vec<u8> { key(0x0105, &[&(h.len() as u32).to_be_bytes(), h.as_bytes()]) }

/// Official `chain_state::queue::add` (queue 1, EXPIRY, day buckets) over any row store: the head `1101` (absent = zeros; `pending == 0` resets it to `(day(now), 0, 0)`), the bucket count `1104` of
/// `max(head bucket, day(due))` (the item's `seq`), the item `1102` and the head with `pending + 1`. Same rows as `exec::member::queue_add`.
fn queue_add_expiry<R: Rows>(r: &mut R, now: u64, due: u64, kind: u16, obj: &B32, data: &[u8]) {
    const DAY: u64 = 86_400_000;
    let hk = key(0x1101, &[&[1]]);
    let head = r.rget(&hk).and_then(|v| { let mut x = Rd::val(&v)?; Some((x.u64()?, x.u64()?, x.u64()?)) }).unwrap_or((0, 0, 0));
    let (hb, hs) = if head.2 == 0 { (now / DAY, 0) } else { (head.0, head.1) };
    let bucket = hb.max(due / DAY);
    let bk = key(0x1104, &[&[1], &bucket.to_be_bytes()]);
    let seq = r.rget(&bk).and_then(|v| Rd::val(&v)?.u64()).unwrap_or(0);
    r.rput(bk, W::rec(0x1104).u64(seq + 1).done());
    r.rput(key(0x1102, &[&[1], &bucket.to_be_bytes(), &seq.to_be_bytes()]), W::rec(0x1102).u16(kind).u64(due).raw(obj).bytes(data).done());
    r.rput(hk, W::rec(0x1101).u64(hb).u64(hs).u64(head.2 + 1).done());
}

pub const PRICE_STATEMENT_SLOT: u64 = 3_500;
pub const PRICE_HANDLE: u64 = 15_700;
pub const PRICE_CLOSE: u64 = 5_000;
/// `bindings::cost::RECORD`: one record per alias q's close re-points.
pub const PRICE_CLOSE_PER_ALIAS: u64 = 2_500;
/// `chain_tx::merges::STATEMENT_SLOTS`.
pub const STATEMENT_SLOTS: u64 = 64;
/// `handleCooldownMs` (0x060A) of every rule set held: 30 days.
pub const HANDLE_COOLDOWN_MS: u64 = 2_592_000_000;

/// What a merge unit of stage 7 or 8 did.
#[derive(Debug, Clone, PartialEq)]
pub struct Late { pub ru: u64, pub ended: bool, pub what: &'static str }

/// The units of stages 7 and 8 (official `bindings::merge::unit_in` under `Form::Native`, rule version 10 on), shared by the transaction and the MERGE_WORK step:
/// * stage 7, `next` 1..=64: q's statement slot `next` (`0106`, deleted only when present), 3,500 RU; then the handle unit, 15,700 RU: q's handle (when it holds one) becomes a RESERVED record with no principal, `since` the block time and
///   `reservedUntil` = block time + `handleCooldownMs`, with a HANDLE_COOLDOWN_END item (0x0F32, due at `reservedUntil`, the handle as data) added to the expiry queue; q's profile `0104` is removed (when present), q's handle emptied; stage 8.
/// * stage 8, the close: each alias of q (`mergedFrom`) gets `mergedInto` p, q becomes MERGED (4) with no aliases and MergeWork is deleted: 5,000 RU + 2,500 per alias (`ended`).
/// `now_ms` is the block time. A merge at another stage is `Ok(None)`.
pub fn late_unit<R: Rows>(rows: &mut R, mw: &mut MergeWork, now_ms: u64, cooldown_ms: u64) -> G<Option<Late>> {
    let (q, p) = (mw.from, mw.into);
    match mw.stage {
        7 => {
            let slot = mw.next.max(1);
            if slot <= STATEMENT_SLOTS {
                let sk = crate::exec::statements::statement_key(&q, slot as u8);
                if rows.rget(&sk).is_some() { rows.rdel(sk); }
                mw.next = slot + 1;
                return Ok(Some(Late { ru: PRICE_STATEMENT_SLOT, ended: false, what: "statement" }));
            }
            let Some(mut qq) = rows.rget(&key(0x0101, &[&q])).and_then(|v| Principal::dec(&v)) else { return Err(MergeGap("the principal of a queued merge's source is absent")) };
            if !qq.handle.is_empty() {
                let until = now_ms.checked_add(cooldown_ms).ok_or(MergeGap("a cooldown past 2^64 ms"))?;
                rows.rput(handle_key(&qq.handle), W::rec(0x0105).raw(&Z32).u8(2).u64(now_ms).u64(until).done());
                queue_add_expiry(rows, now_ms, until, 0x0f32, &Z32, qq.handle.as_bytes());
            }
            let pk = key(0x0104, &[&q]);
            if rows.rget(&pk).is_some() { rows.rdel(pk); }
            qq.handle = String::new();
            rows.rput(key(0x0101, &[&q]), qq.enc());
            mw.stage = 8;
            Ok(Some(Late { ru: PRICE_HANDLE, ended: false, what: "handle" }))
        }
        8 => {
            let Some(mut qq) = rows.rget(&key(0x0101, &[&q])).and_then(|v| Principal::dec(&v)) else { return Err(MergeGap("the principal of a queued merge's source is absent")) };
            for a in qq.merged_from.clone() {
                let Some(mut pa) = rows.rget(&key(0x0101, &[&a])).and_then(|v| Principal::dec(&v)) else { return Err(MergeGap("an alias of a queued merge's source has no principal")) };
                pa.merged_into = Some(p);
                rows.rput(key(0x0101, &[&a]), pa.enc());
            }
            let n = qq.merged_from.len() as u64;
            qq.status = 4;
            qq.merged_from = vec![];
            rows.rput(key(0x0101, &[&q]), qq.enc());
            rows.rdel(key(0x0113, &[&p]));
            Ok(Some(Late { ru: PRICE_CLOSE + PRICE_CLOSE_PER_ALIAS * n, ended: true, what: "close" }))
        }
        _ => Ok(None),
    }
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

    /// Official stage 3 per grant (`bindings/merge.rs`): a live grant is revoked (version + 1, grantor counts down, its key revoked, NAMESPACE_CLEANUP queued) for 18,700 RU;
    /// a revoked or absent one costs 3,000 and changes nothing. Not matched against a real block (no chain grant has been revoked by a merge in the state we hold).
    #[test]
    fn stage_3_revokes_each_grant() {
        let mut m = base();
        let grantee: B32 = [0x44; 32];
        let (g1, g2): (B32, B32) = ([0x91; 32], [0x92; 32]);
        let mut pq = principal(&m, &Q).unwrap();
        pq.grants = 1;
        pq.session_keys = 1;
        m.insert(key(0x0101, &[&Q]), pq.enc());
        let cap = |st| Capability { version: 3, grantor: Q, grantee_kind: 1, grantee, ops: vec![], flags: 0, scopes: vec![], budgets: vec![], not_before: 0, expires_at: 0, accept_mode: 0, status: st, predecessor: None, created_height: 5 };
        m.insert(key(0x0301, &[&g1]), cap(2).enc());
        m.insert(key(0x0301, &[&g2]), cap(4).enc());
        m.insert(key(0x0201, &[&Q, &grantee]), SessionKey { key_type: 1, public_key: vec![1; 32], grant_id: g1, status: 1, added_height: 6, revoked_height: 0, lanes_used: 0 }.enc());
        m.insert(key(0x0003, &[&[7], &Q]), W::rec(0x0003).u64(3).done());
        m.insert(key(0x0004, &[&[7], &Q, &1u64.to_be_bytes()]), W::rec(0x0004).raw(&g1).u64(5).done());
        m.insert(key(0x0004, &[&[7], &Q, &2u64.to_be_bytes()]), W::rec(0x0004).raw(&g2).u64(5).done());
        let mut w = mw(3, 0);
        w.next = 1;
        let cx = Ctx { seat: false, ptdh: false, height: 777, now_ms: 3 * 86_400_000 + 5, devices: false };
        assert_eq!(next_unit_in(&mut m, &mut w, &mut Stats::default(), &cx), Ok(Some(18_700)));
        let c1 = Capability::dec(&m[&key(0x0301, &[&g1])]).unwrap();
        assert_eq!((c1.status, c1.version), (4, 4));
        let pq = principal(&m, &Q).unwrap();
        assert_eq!((pq.grants, pq.session_keys), (0, 0));
        let sk = SessionKey::dec(&m[&key(0x0201, &[&Q, &grantee])]).unwrap();
        assert_eq!((sk.status, sk.revoked_height), (2, 777));
        let it = &m[&key(0x1102, &[&[1], &3u64.to_be_bytes(), &0u64.to_be_bytes()])];
        assert_eq!(Rd::val(it).unwrap().u16(), Some(0x0f33));
        assert_eq!(w.next, 2);
        // the revoked one: read only, nothing changes
        let before = m.clone();
        assert_eq!(next_unit_in(&mut m, &mut w, &mut Stats::default(), &cx), Ok(Some(3_000)));
        assert_eq!(m, before);
        assert_eq!(w.next, 3);
        // without a height or time a live grant is a named gap
        let mut m2 = base();
        let mut pq = principal(&m2, &Q).unwrap();
        pq.grants = 1;
        m2.insert(key(0x0101, &[&Q]), pq.enc());
        m2.insert(key(0x0301, &[&g1]), cap(2).enc());
        m2.insert(key(0x0003, &[&[7], &Q]), W::rec(0x0003).u64(2).done());
        m2.insert(key(0x0004, &[&[7], &Q, &1u64.to_be_bytes()]), W::rec(0x0004).raw(&g1).u64(5).done());
        let mut w = mw(3, 0);
        w.next = 1;
        assert!(next_unit(&mut m2, &mut w, &mut Stats::default()).is_err());
    }

    /// Official stage 2 (rule 10): q's leftover goes whole to q's anchor wallet's address account; its first credit assigns the ADDRESS number (`0003` kind 3 counter, `0004`, `0005`); 5,500 + 1,000 RU.
    #[test]
    fn stage_2_moves_a_leftover_to_the_anchor_wallet() {
        let mut m = base();
        let anchor = m.get(&key(0x0101, &[&Q])).and_then(|v| Principal::dec(&v)).unwrap().anchor;
        m.insert(key(0x0901, &[&[1], &Q, &ASSET]), W::rec(0x0901).u128(5).done());
        m.insert(key(0x0003, &[&[3], &[0u8; 32]]), W::rec(0x0003).u64(7).done());
        let mut w = mw(2, 0);
        let cx = Ctx { seat: false, ptdh: true, height: 55_000, now_ms: 0, devices: false };
        assert_eq!(next_unit_in(&mut m, &mut w, &mut Stats::default(), &cx), Ok(Some(PRICE_LEFTOVER + PRICE_LEFTOVER_NUMBER)));
        assert_eq!(w.stage, 3);
        assert!(m.get(&key(0x0901, &[&[1], &Q, &ASSET])).is_none(), "q's record goes at 0");
        let mut word = [0u8; 32];
        word[12..].copy_from_slice(&anchor);
        assert_eq!(m.get(&key(0x0901, &[&[2], &word, &ASSET])).unwrap().clone(), W::rec(0x0901).u128(5).done());
        assert_eq!(m.get(&key(0x0003, &[&[3], &[0u8; 32]])).unwrap().clone(), W::rec(0x0003).u64(8).done());
        // no leftover: 5,500 and nothing moves
        let mut m = base();
        let mut w = mw(2, 0);
        assert_eq!(next_unit_in(&mut m, &mut w, &mut Stats::default(), &cx), Ok(Some(PRICE_LEFTOVER)));
    }

    /// Official stage 3: q's policy (`0109`) and fee allowance go with its routes, plain removes; from rule 12 the unit also reads q's seat (3,000) and deletes it (2,500) when q has one; a PtdhHolder with
    /// `grantsOut` above 0 starts the P65 walk (the walk itself is compared with the official code in tests/official_synth_book.rs), one with none changes nothing.
    #[test]
    fn stage_3_deletes_the_policy_and_under_the_seat_the_seat() {
        let mut m = base();
        m.insert(key(0x0109, &[&Q]), vec![1, 9, 0, 1]);
        m.insert(key(0x0134, &[&Q]), vec![1, 0x34, 0, 1]);
        let mut holder = vec![0u8; 130];
        holder[..4].copy_from_slice(&[8, 0x16, 0, 1]);
        m.insert(key(0x0816, &[&[1], &Q]), holder.clone());
        let mut w = mw(3, 0);
        let plain = Ctx { seat: false, ptdh: true, height: 1, now_ms: 0, devices: false };
        assert_eq!(next_unit_in(&mut m.clone(), &mut w.clone(), &mut Stats::default(), &plain), Ok(Some(PRICE_ROUTES)));
        let cx = Ctx { seat: true, ..plain };
        assert_eq!(next_unit_in(&mut m, &mut w, &mut Stats::default(), &cx), Ok(Some(PRICE_ROUTES + PRICE_SEAT_READ + PRICE_SEAT_DELETE)));
        assert!(m.get(&key(0x0109, &[&Q])).is_none() && m.get(&key(0x0134, &[&Q])).is_none());
        // no seat under the seat rule: the read only
        let mut m = base();
        let mut w = mw(3, 0);
        assert_eq!(next_unit_in(&mut m, &mut w, &mut Stats::default(), &cx), Ok(Some(PRICE_ROUTES + PRICE_SEAT_READ)));
        // grantsOut 1: the P65 walk
        let mut m = base();
        holder[108..112].copy_from_slice(&1u32.to_be_bytes());
        m.insert(key(0x0816, &[&[1], &Q]), holder);
        let mut w = mw(3, 0);
        // the routes unit is priced as before and leaves the P65 walk: stage 3 at matter 1, `next` = grantsOut
        assert_eq!(next_unit_in(&mut m, &mut w, &mut Stats::default(), &plain), Ok(Some(PRICE_ROUTES)));
        assert_eq!((w.stage, w.matter, w.next), (3, P65_WALK, 1));
        // grantsOut 1 with no PtdhGrantAt record is a broken invariant of the official code: a named stop
        assert!(next_unit_in(&mut m, &mut w, &mut Stats::default(), &plain).is_err());
    }

    /// Official `end_authorization` (consensus/auth.rs) inside the routes unit: each NAMED key becomes DROPPED on the block's day and loses its route, q leaves the candidate list (the last entry moves into its place),
    /// `0c12` stays with `keys` 0, AccountKeys goes. Synthetic (no real block holds a merging q with an authorization): matches the official code's own test, re-expressed.
    #[test]
    fn stage_3_ends_the_validator_authorization() {
        let mut m = base();
        let (k1, k2, other) = ([0x61u8; 32], [0x62u8; 32], [0x77u8; 32]);
        let auth = |keys: u8, listed: u8, cand: u32| { let mut v = vec![0u8; 102]; v[..4].copy_from_slice(&[0x0c, 0x12, 0, 1]); v[68] = keys; v[69] = listed; v[70..74].copy_from_slice(&cand.to_be_bytes()); v };
        m.insert(key(0x0c12, &[&Q]), auth(2, 2, 1));
        m.insert(key(0x0c12, &[&other]), auth(1, 1, 2));
        let keyauth = |status: u8| { let mut v = vec![0u8; 92]; v[..4].copy_from_slice(&[0x0c, 0x13, 0, 1]); v[4..36].copy_from_slice(&Q); v[86] = status; v };
        m.insert(key(0x0c13, &[&k1]), keyauth(1));
        m.insert(key(0x0c13, &[&k2]), keyauth(2));
        for (i, k) in [k1, k2].iter().enumerate() { m.insert(key(0x0c14, &[&Q, &[i as u8]]), W::rec(0x0c14).raw(k).done()); }
        m.insert(key(0x0c15, &[&0u32.to_be_bytes()]), W::rec(0x0c15).raw(&Q).u64(5).done());
        m.insert(key(0x0c15, &[&1u32.to_be_bytes()]), W::rec(0x0c15).raw(&other).u64(9).done());
        m.insert(key(0x0c16, &[]), W::rec(0x0c16).u32(0).u32(2).u32(0).u32(2).u32(0).done());
        m.insert(key(0x0c21, &[&Q]), vec![0x0c, 0x21, 0, 1]);
        m.insert(key(0x0907, &[&Q, &k1]), vec![9, 7, 0, 1]);
        m.insert(key(0x0907, &[&Q, &k2]), vec![9, 7, 0, 1]);
        let mut w = mw(3, 0);
        let cx = Ctx { seat: false, ptdh: true, height: 1, now_ms: 3 * 86_400_000 + 5, devices: false };
        assert_eq!(next_unit_in(&mut m, &mut w, &mut Stats::default(), &cx), Ok(Some(PRICE_ROUTES)));
        let k1r = m.get(&key(0x0c13, &[&k1])).unwrap();
        assert_eq!((k1r[86], u32::from_be_bytes(k1r[87..91].try_into().unwrap())), (2, 3), "NAMED -> DROPPED on day 3");
        assert_eq!(m.get(&key(0x0c13, &[&k2])).unwrap()[87..91], [0; 4], "an already DROPPED key is left as it is");
        assert!(m.get(&key(0x0907, &[&Q, &k1])).is_none() && m.get(&key(0x0907, &[&Q, &k2])).is_some(), "only the keys that were dropped now lose their route");
        let qa = m.get(&key(0x0c12, &[&Q])).unwrap();
        assert_eq!((qa[68], u32::from_be_bytes(qa[70..74].try_into().unwrap())), (0, 0));
        let oa = m.get(&key(0x0c12, &[&other])).unwrap();
        assert_eq!(u32::from_be_bytes(oa[70..74].try_into().unwrap()), 1, "the moved candidate follows");
        assert_eq!(&m.get(&key(0x0c15, &[&0u32.to_be_bytes()])).unwrap()[4..36], &other[..]);
        assert!(m.get(&key(0x0c15, &[&1u32.to_be_bytes()])).is_none());
        let sc = m.get(&key(0x0c16, &[])).unwrap();
        assert_eq!((u32::from_be_bytes(sc[8..12].try_into().unwrap()), u32::from_be_bytes(sc[16..20].try_into().unwrap())), (1, 1), "next clamped, candidates - 1");
        assert!(m.get(&key(0x0c21, &[&Q])).is_none());
    }

    /// Rule 18 (`Rules::devices`), `bindings/merge.rs` stage 3: a revoking unit reads the key's device (22,400 in all) and deletes `MlsDevice[(grantor, keyId)]` when the key it revokes held one. Synthetic.
    #[test]
    fn stage_3_with_devices_deletes_the_revoked_keys_device_and_pays_the_read() {
        let mut m = base();
        let (grantee, g1): (B32, B32) = ([0x44; 32], [0x91; 32]);
        let mut pq = principal(&m, &Q).unwrap();
        pq.grants = 1;
        pq.session_keys = 1;
        m.insert(key(0x0101, &[&Q]), pq.enc());
        m.insert(key(0x0301, &[&g1]), Capability { version: 3, grantor: Q, grantee_kind: 1, grantee, ops: vec![], flags: 0, scopes: vec![], budgets: vec![], not_before: 0, expires_at: 0, accept_mode: 0, status: 2, predecessor: None, created_height: 5 }.enc());
        m.insert(key(0x0201, &[&Q, &grantee]), SessionKey { key_type: 1, public_key: vec![1; 32], grant_id: g1, status: 1, added_height: 6, revoked_height: 0, lanes_used: 0 }.enc());
        m.insert(key(0x0205, &[&Q, &grantee]), vec![2, 5, 0, 1]);
        m.insert(key(0x0003, &[&[7], &Q]), W::rec(0x0003).u64(2).done());
        m.insert(key(0x0004, &[&[7], &Q, &1u64.to_be_bytes()]), W::rec(0x0004).raw(&g1).u64(5).done());
        let mut w = mw(3, 0);
        w.next = 1;
        let cx = Ctx { seat: false, ptdh: true, height: 777, now_ms: 3 * 86_400_000 + 5, devices: true };
        assert_eq!(next_unit_in(&mut m, &mut w, &mut Stats::default(), &cx), Ok(Some(22_400)));
        assert!(m.get(&key(0x0205, &[&Q, &grantee])).is_none());
    }
}
