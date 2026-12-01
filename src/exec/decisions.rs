//! 0x609 SETTLEMENT_REQUEST, 0x60a VOTE_RELEASE and 0x605 SUBMISSION_WITHDRAW (spec V66; 0.29.0 `settlement::request` 0x1033bb3a0, `vote::release` 0x1033c6030,
//! `submission::withdraw` 0x103264c60; [BIN], no tx on chain yet). 0x609 and 0x60a are RU-modelled and refused with a named `Gap` at the part the spec does not decode.
use super::r7::*;
use super::rec::*;
use super::{fail, Body, Exec, Res, R};
use crate::hash::B32;


/// 0601 value offsets (absolute, tag included; V70.6 `Decision::to_fields` slots, checked against the known ones: version @36, "has entries" flag @41, groups @43 / @79, entryCount @305 + 8g):
/// status u8 @40 (V71.3 names: 1 draft, 2 published, 3 ended, 4 archived); after the config (`177 + 8g` bytes from @115): occurrence u32 @292 + 8g, due time u64 @296 + 8g, **phase** u8 @304 + 8g
/// (V71.3: 1 `open`, 2 `settling`; archive stores 2 iff the result is still to be settled, `schedule_step` writes 1 for status 4; "archived with a result still to settle" = status 4 and phase 2).
/// V71.3 in-memory neighbours (wire offsets not mapped): `+0x190` frozen (the first entry exists), `+0x192` origin (1 native, 2 legacy), `+0x194` designation, `+0x195` livePauses.
pub const DEC_OFF_STATUS: usize = 40;
pub fn dec_g(dv: &[u8]) -> Option<usize> {
    let base = 4 + super::submission::DEC_FIXED + super::submission::DEC_CONFIG_BASE;
    (dv.len() >= base && (dv.len() - base) % 8 == 0).then(|| (dv.len() - base) / 8)
}
/// The result window of V65.4 / V66.1 / V66.3: status 2 with the due time set and reached, or status 4 with phase 2.
pub fn in_result_window(dv: &[u8], now: u64) -> bool {
    let Some(g) = dec_g(dv) else { return false };
    let (due, phase) = (u64::from_be_bytes(dv[296 + 8 * g..304 + 8 * g].try_into().unwrap()), dv[304 + 8 * g]);
    (dv[DEC_OFF_STATUS] == 2 && due != 0 && now >= due) || (dv[DEC_OFF_STATUS] == 4 && phase == 2)
}

pub const SETTLEMENT_BASE_WORK: u64 = 48_100;
pub const RELEASE_BASE_WORK: u64 = 59_900;

/// RU of a 0x609: sig + 48,100 + the settle step's own charge (V66.3, bounded by 64 n + 5,000 compute and 52 n + 4,000 records, n = 3,700) + 50 x (146 if nonce 0 + the step's new bytes).
/// The step's charge is `settle_charge` (V73.3: n x livePauses + 52 n + 4,000 per entry + 64 n + 5,000 when the pass ends); its new bytes are not decoded: the caller supplies them.
pub fn settlement_ru(sig: u64, nonce: u64, step_work: u64, step_new_bytes: u64) -> u64 { sig + SETTLEMENT_BASE_WORK + step_work + 50 * ((if nonce == 0 { 146 } else { 0 }) + step_new_bytes) }
/// RU of a 0x60a (V66.2): sig + 59,900 + `charge_walk(n_votes, n_entries)` + 50 x (146 if nonce 0) (no new bytes: removals and rewrites). The walk charge is `n_votes x c1 + n_entries x c2`
/// with c1, c2 two of the ten Work-table words (V66.2: which ones is [INF]).
pub fn release_ru(sig: u64, nonce: u64, walk_charge: u64) -> u64 { sig + RELEASE_BASE_WORK + walk_charge + 50 * if nonce == 0 { 146 } else { 0 } }

/// `Work::of` (V73.1 [BIN]): the eleven words from the table's n (+0x10) and m (+0x18); table 2 (rule 7) is n 3,700, m 2,400. Only w0 and w1 are used by a caller of this batch (`charge_walk`).
pub fn work_words(n: u64, m: u64) -> [u64; 11] { [2 * n + 500, 3 * n + 1_500, m + 3 * n + 5_000, 3 * n, 3 * n + 3_000, 5 * n + 3_000, 5 * n + 5_000, 3 * n + 500, 7 * n + 5_000, 2 * n, n] }
pub const TABLE2_N: u64 = 3_700;
pub const TABLE2_M: u64 = 2_400;

/// `settlement::request` Limits(n) (V73.3 [BIN]): (n, 52 n + 4,000, 64 n + 5,000). Charged inside `settle_step`: `n x livePauses` once per call, 52 n + 4,000 per entry examined (before it is
/// read), 64 n + 5,000 once when the pass ends. This corrects V72.7 (12,600 / 18,500 are NOT the settle charges).
pub fn settle_limits(n: u64) -> (u64, u64, u64) { (n, 52 * n + 4_000, 64 * n + 5_000) }
pub fn settle_charge(n: u64, live_pauses: u64, entries: u64, finished: bool) -> u64 {
    let (pause, entry, end) = settle_limits(n);
    pause * live_pauses + entry * entries + if finished { end } else { 0 }
}

/// The meter (V73.2 [BIN]): total = work + base + (envelope + written) x price, every add saturating; `add` / `prepay` end in 0x1009 WORK_EXHAUSTED (detail 0) and set the flag when total > limit;
/// `wrote` only sets the flag (checked at the next charge). **The limit's source is [INF]: the tx's own work bound (`maxWork`, `Ctx::max_work`)**, named `METER_LIMIT_IS_TX_MAX_WORK`; the
/// executor's `Exec::meter_add` / `run::apply` compare RU with it the same way (RU = sig work + base + work + 50 x bytes), so they already model this meter.
pub const METER_LIMIT_IS_TX_MAX_WORK: bool = true;
#[derive(Clone, Debug, Default)]
pub struct Meter { pub limit: u64, pub base: u64, pub price: u64, pub work: u64, pub envelope: u64, pub written: u64, pub exhausted: bool }
impl Meter {
    pub fn total(&self) -> u64 { self.work.saturating_add(self.base).saturating_add(self.envelope.saturating_add(self.written).saturating_mul(self.price)) }
    fn check(&mut self) -> Result<(), (u16, u32)> { if self.total() > self.limit { self.exhausted = true; Err((0x1009, 0)) } else { Ok(()) } }
    pub fn add(&mut self, n: u64) -> Result<(), (u16, u32)> { self.work = self.work.saturating_add(n); self.check() }
    pub fn prepay(&mut self, bytes: u64) -> Result<(), (u16, u32)> { self.written = self.written.saturating_add(bytes); self.check() }
}

/// 0x60a (V73.4 [BIN]): the walk visits the voter's votes from the last index downwards, `steps = min(count, max)` with max = Rules +0x458 = maxVotesPerVoter = 256; a vote is kept iff the
/// decision status is 3 or 4 and one byte of the entry record is 1, every other vote is released (0607 / 060e removed, |weight| subtracted from 0609 f0). `charge_walk` = examined x w0 +
/// released x w1 (7,900 and 12,600 at table 2); a full walk costs 256 x 20,500 = 5,248,000.
pub const MAX_VOTES_PER_VOTER: u64 = 256;
pub fn walk_steps(count: u64, max: u64) -> u64 { count.min(max) }
pub fn release_walk_charge(examined: u64, released: u64, w: &[u64; 11]) -> u64 { examined * w[0] + released * w[1] }

/// 0609 voter_budget value (V73.5 [BIN + data]): key `0609 | voter | decision` (66), value 36 bytes = header + f0 u64 + f1 u32 + f2 u64 + f3 u32 + f4 u64 (positions only: f0 is a weight total
/// decreased per released vote, f1 the number of live votes, f3 a leave-list slot with u32 max = none; the other names are [INF] and not used in a wire spec).
#[derive(Clone, Debug, PartialEq)]
pub struct VoterBudget { pub f0: u64, pub f1: u32, pub f2: u64, pub f3: u32, pub f4: u64 }
impl VoterBudget {
    pub fn enc(&self) -> Vec<u8> { W::rec(0x0609).u64(self.f0).u32(self.f1).u64(self.f2).u32(self.f3).u64(self.f4).done() }
    pub fn dec(v: &[u8]) -> Option<VoterBudget> { let mut r = Rd::val(v)?; let b = VoterBudget { f0: r.u64()?, f1: r.u32()?, f2: r.u64()?, f3: r.u32()?, f4: r.u64()? }; (r.left() == 0).then_some(b) }
    /// `budget_store`: f1 != 0 puts the record; f1 == 0 with f3 == u32 max removes it; f1 == 0 with another f3 runs `leave_list` first, then removes.
    pub fn store_action(&self) -> &'static str { if self.f1 != 0 { "put" } else if self.f3 == u32::MAX { "remove" } else { "leave_list+remove" } }
}

/// 0x609 `settlement::request` / `count_request` (V66.3): 0601 absent 0x1002 d 0x10000; then the status gate (0x2606), the occurrence / due-time gate (0x261b d 0x20000) and
/// `settle_step`. The 0601 fields those gates read (status byte, next occurrence, schedule flag, due time) are not located in the 351 + 8g layout, and the write set of `settle_step`
/// (060a result rows, entry scores, 0604 history) is not decoded: the handler refuses with a `Gap` after the existence check rather than guess.
pub fn settlement_request(ex: &mut Exec, b: &Body) -> R {
    let dec = b.b32("decisionId");
    let dv = ex.get(&key(0x0601, &[&dec])).cloned().ok_or(Res::Fail(0x1002, 0x10000))?;
    let g = dec_g(&dv).ok_or(Res::State("0601 value size is not 351 + 8 g"))?;
    let st = dv[DEC_OFF_STATUS];
    if !(st == 2 || (st == 4 && dv[304 + 8 * g] == 2)) { return fail(0x2606, 0x10000); }
    let (occ, due) = (u32::from_be_bytes(dv[292 + 8 * g..296 + 8 * g].try_into().unwrap()), u64::from_be_bytes(dv[296 + 8 * g..304 + 8 * g].try_into().unwrap()));
    if st == 2 && (b.u("occurrence") != u128::from(occ) || due == 0 || ex.ctx.now_ms < due) { return fail(0x261b, 0x20000); }
    ex.note("0x609: the schedule-flag part of 0x261b (config byte +0xdd) only rejects and is not evaluated");
    Err(Res::Gap("0x609 SETTLEMENT_REQUEST: `settle_step` building blocks are decoded (exec::result: score / keep with the V72 tie key, the three 060a shapes, outcomeHash = config outcome_template_hash, pauses::opening, X / Y), but `schedule_step` needs `series::next_time` (new occurrence / due time or status 3), which is not decoded, and the in-memory config offsets (+0xa0 time_lock, +0xa8 hash, +0xdd kind, +0xe1 winners, +0x108 due) are not mapped to the 0601 wire layout"))
}

/// 0609 voter_budget key `0609 | voter | decision` [BIN V73.5; also the data: V42.5, 163 keys, 113 distinct first fields = voters, 10 distinct second fields = decisions]; V66.2's "(decision, voter)" is superseded.
pub const VOTER_BUDGET_VOTER_FIRST: bool = true;
pub fn budget_key(dec: &B32, voter: &B32) -> Vec<u8> { if VOTER_BUDGET_VOTER_FIRST { key(0x0609, &[voter, dec]) } else { key(0x0609, &[dec, voter]) } }

/// 0x60a `vote::release` (V66.2): (1) 0609 absent 0x1002 d 0x20000; (2) `vote::reducing` 0x261c (a 0611 job of the voter) [not evaluated: the 0611 key is not a per-voter key]; (3) 0601; (4) `votes::walk`
/// over the voter's 060e rows, each vote removed from 0607 and the 060e list swap-removed; (5) `charge_walk`; (6) `budget_store` rewrites 0609, nothing released is 0x100c. V73.4 / V73.5 pin the constants (`release_walk_charge`, `MAX_VOTES_PER_VOTER`, `VoterBudget`) and the 0609 key `voter | decision`; **V70.5: no principal check**. What the walk still needs is the
/// removal itself (0607 / 060e key orders, the vote's weight and entry effects, the entry byte that keeps a vote): the handler refuses with a `Gap` after the 0609 existence check.
pub fn vote_release(ex: &mut Exec, b: &Body) -> R {
    let (dec, voter) = (b.b32("decisionId"), b.b32("voter"));
    if !ex.has(&budget_key(&dec, &voter)) { return fail(0x1002, 0x20000); }
    ex.note("0x60a: `vote::reducing` (0x261c) is not evaluated; whether another principal may release `voter`'s votes is open (V66.2)");
    Err(Res::Gap("0x60a VOTE_RELEASE: the walk's vote removal (0607 / 060e keys, the vote weight and the entry byte of the keep test, leave_list) is not decoded; V73 pinned the constants (charge_walk, cap 256) and the 0609 record only"))
}

/// 0603 entry offsets (absolute, 4-byte tag included) of the value `submission::entry_value` writes (V61.2): decision b32 @4, author b32 @36, a u32 = 1 @68 (the entry **version**: V66.1 `withdraw`
/// compares `expectedVersion` with it and writes `version + 1` [INF: slot 3 is the version]), a u8 = 1 @72 (the **active byte** of V66.1 [INF: slot 4]), manifest @73, then the
/// length-prefixed content cid, whose length moves the index field: index u32 @ `178 + len(cid)`.
pub const ENTRY_OFF_DECISION: usize = 4;
pub const ENTRY_OFF_AUTHOR: usize = 36;
pub const ENTRY_OFF_VERSION: usize = 68;
pub const ENTRY_OFF_ACTIVE: usize = 72;
pub const ENTRY_ACTIVE: u8 = 1;
/// "status inactive" of V66.1: the value is not given; 0 (a bool byte) [INF: ENTRY_INACTIVE].
pub const ENTRY_INACTIVE: u8 = 0;
pub fn entry_off_index(v: &[u8]) -> Option<usize> {
    let len = u32::from_be_bytes(v.get(105..109)?.try_into().ok()?) as usize;
    let o = 178 + len;
    (v.len() == o + 4 + 8 + 8 + 1).then_some(o)
}
fn u32_at(v: &[u8], o: usize) -> u32 { u32::from_be_bytes(v[o..o + 4].try_into().unwrap()) }
/// `decisions::entry_leave` / `entry::leave` (V66.1, V69.4) as a swap-remove of the decision's entry list [BIN skeleton]: read the 0610 row of the entry's index, write the last row's entry id
/// into that index, rewrite the moved entry's 0603 with its new index, remove the last 0610 row, then read and write 0605 `author_entries` (count - 1) and take 1 off the decision's
/// entry counter (0601, the dword `x.604` increments) [INF: that this counter is the one `leave` changes, V66.1 says "entry counters"]. The entry's own 0603 is rewritten by the caller.
pub fn entry_leave(ex: &mut Exec, entry_id: &B32, ev: &[u8]) -> R {
    let off = entry_off_index(ev).ok_or(Res::State("0603 value does not have the 0x604 layout"))?;
    let dec: B32 = ev[ENTRY_OFF_DECISION..ENTRY_OFF_DECISION + 32].try_into().unwrap();
    let author: B32 = ev[ENTRY_OFF_AUTHOR..ENTRY_OFF_AUTHOR + 32].try_into().unwrap();
    let idx = u32_at(ev, off);
    let dk = key(0x0601, &[&dec]);
    let mut dv = ex.get(&dk).cloned().ok_or(Res::State("0601 of an entry's decision"))?;
    if dv.len() < 4 + super::submission::DEC_FIXED + super::submission::DEC_CONFIG_BASE || (dv.len() - 4 - super::submission::DEC_FIXED - super::submission::DEC_CONFIG_BASE) % 8 != 0 { return Err(Res::State("0601 value size is not 351 + 8 g")); }
    let g = (dv.len() - 4 - super::submission::DEC_FIXED - super::submission::DEC_CONFIG_BASE) / 8;
    let co = super::submission::DEC_OFF_COUNT_BASE + 8 * g;
    let count = u32_at(&dv, co);
    if count == 0 || idx >= count { return Err(Res::State("entry index outside the decision's entry list")); }
    let last = count - 1;
    let row = |i: u32| key(0x0610, &[&dec, &i.to_be_bytes()]);
    if ex.get(&row(idx)).and_then(|v| Rd::val(v)?.b32()) != Some(*entry_id) { return Err(Res::State("0610 row of the entry's index does not name the entry")); }
    if idx != last {
        let moved = ex.get(&row(last)).and_then(|v| Rd::val(v)?.b32()).ok_or(Res::State("last 0610 row"))?;
        ex.put(row(idx), W::rec(0x0610).raw(&moved).done());
        let mk = key(0x0603, &[&moved]);
        let mut mv = ex.get(&mk).cloned().ok_or(Res::State("0603 of the moved entry"))?;
        let mo = entry_off_index(&mv).ok_or(Res::State("0603 of the moved entry"))?;
        mv[mo..mo + 4].copy_from_slice(&idx.to_be_bytes());
        ex.put(mk, mv);
    }
    ex.del(&row(last));
    let ak = key(0x0605, &[&dec, &author]);
    let n = ex.get(&ak).and_then(|v| Rd::val(v)?.u8()).ok_or(Res::State("0605 author_entries of the entry's author"))?;
    ex.put(ak, W::rec(0x0605).u8(n.checked_sub(1).ok_or(Res::Internal("author entry count underflow"))?).done());
    dv[co..co + 4].copy_from_slice(&last.to_be_bytes());
    ex.put(dk, dv);
    Ok(())
}

/// 0x605 `submission::withdraw` (V66.1; status offsets V70.6): (1) 0603 (0x1002 d 0x10000); (2) author == tx principal (0x1004 d 0x10000); (3) version (0x1001 d 0x20000); (4) active byte (0x2609 d 0x10000);
/// (5) 0601 and the result-window test (0x2601 d 0x10000: `in_result_window`); (6) `entry_leave(3)`; (7) put 0603 (inactive, version + 1). 0 new bytes, no `Meter::add`. Votes already cast on the entry are not released (V66.1 [INF]).
pub fn withdraw(ex: &mut Exec, b: &Body) -> R {
    let eid = b.b32("entryId");
    let ek = key(0x0603, &[&eid]);
    let mut ev = ex.get(&ek).cloned().ok_or(Res::Fail(0x1002, 0x10000))?;
    if ev.len() < ENTRY_OFF_ACTIVE + 1 { return Err(Res::State("0603 value too short")); }
    if ev[ENTRY_OFF_AUTHOR..ENTRY_OFF_AUTHOR + 32] != ex.ctx.principal { return fail(0x1004, 0x10000); }
    if u128::from(u32_at(&ev, ENTRY_OFF_VERSION)) != b.u("expectedVersion") { return fail(0x1001, 0x20000); }
    if ev[ENTRY_OFF_ACTIVE] != ENTRY_ACTIVE { return fail(0x2609, 0x10000); }
    let dec_id: B32 = ev[ENTRY_OFF_DECISION..ENTRY_OFF_DECISION + 32].try_into().unwrap();
    let dv = ex.get(&key(0x0601, &[&dec_id])).cloned().ok_or(Res::State("0601 of the entry's decision"))?;
    if in_result_window(&dv, ex.ctx.now_ms) { return fail(0x2601, 0x10000); }
    entry_leave(ex, &eid, &ev)?;
    ev[ENTRY_OFF_ACTIVE] = ENTRY_INACTIVE;
    let v = u32_at(&ev, ENTRY_OFF_VERSION).checked_add(1).ok_or(Res::Internal("entry version overflow"))?;
    ev[ENTRY_OFF_VERSION..ENTRY_OFF_VERSION + 4].copy_from_slice(&v.to_be_bytes());
    ex.put(ek, ev);
    Ok(())
}
/// Keys 0x605 reads: the entry, its decision, the author's 0605, the entry's 0610 row and the last one, and the entry moved into its slot.
pub fn want_withdraw(get: Get, b: &Body) -> Vec<Vec<u8>> { want_leave(get, &b.b32("entryId")) }
/// Keys `entry_leave` of entry `eid` reads (see `want_withdraw`).
pub fn want_leave(get: Get, eid: &B32) -> Vec<Vec<u8>> {
    let mut want = vec![key(0x0603, &[eid])];
    let Some(ev) = get(&key(0x0603, &[eid])) else { return want };
    let (Some(off), true) = (entry_off_index(&ev), ev.len() >= 72) else { return want };
    let dec: B32 = ev[4..36].try_into().unwrap();
    let author: B32 = ev[36..68].try_into().unwrap();
    want.extend([key(0x0601, &[&dec]), key(0x0605, &[&dec, &author]), key(0x0610, &[&dec, &ev[off..off + 4]])]);
    if let Some(dv) = get(&key(0x0601, &[&dec])).filter(|v| v.len() >= 4 + super::submission::DEC_FIXED + super::submission::DEC_CONFIG_BASE) {
        let g = (dv.len() - 4 - super::submission::DEC_FIXED - super::submission::DEC_CONFIG_BASE) / 8;
        let co = super::submission::DEC_OFF_COUNT_BASE + 8 * g;
        if let Some(c) = dv.get(co..co + 4).map(|x| u32::from_be_bytes(x.try_into().unwrap())).filter(|c| *c > 0) {
            let lk = key(0x0610, &[&dec, &(c - 1).to_be_bytes()]);
            if let Some(m) = get(&lk).and_then(|v| Rd::val(&v)?.b32()) { want.push(key(0x0603, &[&m])); }
            want.push(lk);
        }
    }
    want
}

pub fn want_settlement(b: &Body) -> Vec<Vec<u8>> { vec![key(0x0601, &[&b.b32("decisionId")])] }
pub fn want_release(b: &Body) -> Vec<Vec<u8>> { let (d, v) = (b.b32("decisionId"), b.b32("voter")); vec![budget_key(&d, &v), key(0x0601, &[&d])] }

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exec::r7::th::*;
    use crate::exec::Status;
    use crate::opschema::Val;
    const DEC: B32 = [0xd1; 32];
    fn sbody() -> Val { Val::Struct(vec![("decisionId".into(), Val::BytesN(DEC.to_vec())), ("occurrence".into(), Val::Uint(1)), ("maxEntries".into(), Val::Uint(16))]) }
    fn rbody(voter: B32) -> Val { Val::Struct(vec![("decisionId".into(), Val::BytesN(DEC.to_vec())), ("voter".into(), Val::BytesN(voter.to_vec()))]) }
    // ---- 0x605 ----
    use crate::exec::submission::{entry_value, DEC_CONFIG_BASE, DEC_FIXED, DEC_OFF_COUNT_BASE};
    const OTHER: B32 = [0xb8; 32];
    fn eid(i: u8) -> B32 { [0xe0 + i; 32] }
    /// A decision (g = 2) with `n` entries: entry i at index i, authors: entries 0 and 2 by P, entry 1 by OTHER.
    fn wstore(n: u32) -> Store {
        let mut st = Store::new();
        let mut dv = vec![0u8; 4 + DEC_FIXED + DEC_CONFIG_BASE + 16];
        dv[..4].copy_from_slice(&[6, 1, 0, 1]);
        dv[DEC_OFF_COUNT_BASE + 16..DEC_OFF_COUNT_BASE + 20].copy_from_slice(&n.to_be_bytes());
        st.insert(key(0x0601, &[&DEC]), dv);
        let (mut by_p, mut by_o) = (0u8, 0u8);
        for i in 0..n {
            let author = if i == 1 { by_o += 1; OTHER } else { by_p += 1; P };
            st.insert(key(0x0603, &[&eid(i as u8)]), entry_value(&DEC, &author, &[0x33; 32], &[0x44; 36], i, 1_794_000_000_000));
            st.insert(key(0x0610, &[&DEC, &i.to_be_bytes()]), W::rec(0x0610).raw(&eid(i as u8)).done());
        }
        st.insert(key(0x0605, &[&DEC, &P]), W::rec(0x0605).u8(by_p).done());
        st.insert(key(0x0605, &[&DEC, &OTHER]), W::rec(0x0605).u8(by_o).done());
        st
    }
    fn wbody(i: u8, ver: u32) -> Val { Val::Struct(vec![("entryId".into(), Val::BytesN(eid(i).to_vec())), ("expectedVersion".into(), Val::Uint(ver as u128))]) }
    fn wants_w(st: &Store, b: &Val) -> Vec<Vec<u8>> {
        let get = |k: &[u8]| st.get(k).cloned();
        let mut w = vec![key(0x0101, &[&P]), key(0x0109, &[&P])];
        w.extend(want_withdraw(&get, &Body(b)));
        w
    }
    #[test]
    fn withdraw_swap_removes_and_rewrites() {
        let st = wstore(3);
        let b = wbody(0, 1);
        let (o, ns) = same_on_mini(&st, &wants_w(&st, &b), 0x605, &b);
        assert_eq!(o.status, Status::Ok, "{:?}", o.notes);
        let ns = ns.unwrap();
        // the last entry moved into slot 0, its 0603 carries the new index; slot 2 is gone; the withdrawn entry is inactive at version 2
        assert_eq!(ns[&key(0x0610, &[&DEC, &0u32.to_be_bytes()])], W::rec(0x0610).raw(&eid(2)).done());
        assert!(!ns.contains_key(&key(0x0610, &[&DEC, &2u32.to_be_bytes()])));
        let m = &ns[&key(0x0603, &[&eid(2)])];
        assert_eq!(u32_at(m, entry_off_index(m).unwrap()), 0);
        let w = &ns[&key(0x0603, &[&eid(0)])];
        assert_eq!((w[ENTRY_OFF_ACTIVE], u32_at(w, ENTRY_OFF_VERSION)), (ENTRY_INACTIVE, 2));
        assert_eq!(ns[&key(0x0605, &[&DEC, &P])], W::rec(0x0605).u8(1).done());
        let d = &ns[&key(0x0601, &[&DEC])];
        assert_eq!(u32_at(d, DEC_OFF_COUNT_BASE + 16), 2);
        // 0 new bytes (rewrites and one delete), no meter: work = the base
        assert_eq!((o.growth, o.work), (0, 58_200));
        assert_eq!(o.ru, 58_200);
    }
    #[test]
    fn withdraw_in_the_result_window_is_refused() {
        let mut st = wstore(3);
        let mut dv = st[&key(0x0601, &[&DEC])].clone();
        let g = dec_g(&dv).unwrap();
        // archived with phase 2: the result is still to be settled
        dv[DEC_OFF_STATUS] = 4;
        dv[304 + 8 * g] = 2;
        st.insert(key(0x0601, &[&DEC]), dv.clone());
        assert_eq!(run(&st, 0x605, &wbody(0, 1)).0.status, Status::Fail(0x2601, 0x10000));
        // open with the due time reached
        dv[DEC_OFF_STATUS] = 2;
        dv[296 + 8 * g..304 + 8 * g].copy_from_slice(&1_000u64.to_be_bytes());
        st.insert(key(0x0601, &[&DEC]), dv.clone());
        assert_eq!(run(&st, 0x605, &wbody(0, 1)).0.status, Status::Fail(0x2601, 0x10000));
        dv[296 + 8 * g..304 + 8 * g].copy_from_slice(&u64::MAX.to_be_bytes());
        st.insert(key(0x0601, &[&DEC]), dv);
        assert_eq!(run(&st, 0x605, &wbody(0, 1)).0.status, Status::Ok);
    }
    #[test]
    fn withdraw_of_the_last_entry_and_refusals() {
        let st = wstore(3);
        let (o, ns) = run(&st, 0x605, &wbody(2, 1));
        assert_eq!(o.status, Status::Ok);
        let ns = ns.unwrap();
        assert!(!ns.contains_key(&key(0x0610, &[&DEC, &2u32.to_be_bytes()])));
        assert_eq!(ns[&key(0x0610, &[&DEC, &0u32.to_be_bytes()])], W::rec(0x0610).raw(&eid(0)).done());
        // someone else's entry, a stale version, an inactive entry, an unknown entry
        assert_eq!(run(&st, 0x605, &wbody(1, 1)).0.status, Status::Fail(0x1004, 0x10000));
        assert_eq!(run(&st, 0x605, &wbody(0, 2)).0.status, Status::Fail(0x1001, 0x20000));
        let (_, ns) = run(&st, 0x605, &wbody(0, 1));
        assert_eq!(run(&ns.unwrap(), 0x605, &wbody(0, 2)).0.status, Status::Fail(0x2609, 0x10000));
        assert_eq!(run(&st, 0x605, &wbody(9, 1)).0.status, Status::Fail(0x1002, 0x10000));
    }
    #[test]
    fn settlement_request_refuses_after_the_existence_check() {
        let mut st = Store::new();
        assert_eq!(run(&st, 0x609, &sbody()).0.status, Status::Fail(0x1002, 0x10000));
        st.insert(key(0x0601, &[&DEC]), vec![0; 355]);
        // status 0 is neither open nor archived-with-a-result: 0x2606
        assert_eq!(run(&st, 0x609, &sbody()).0.status, Status::Fail(0x2606, 0x10000));
        let mut dv = vec![0u8; 355];
        dv[DEC_OFF_STATUS] = 2;
        dv[292..296].copy_from_slice(&1u32.to_be_bytes());
        dv[296..304].copy_from_slice(&1_700_000_000_000u64.to_be_bytes());
        st.insert(key(0x0601, &[&DEC]), dv.clone());
        let (o, ns) = same_on_mini(&st, &want_settlement(&Body(&sbody())), 0x609, &sbody());
        assert!(matches!(o.status, Status::Gap(m) if m.contains("settle_step")));
        // a wrong occurrence or a due time in the future: 0x261b d 0x20000
        let wrong = Val::Struct(vec![("decisionId".into(), Val::BytesN(DEC.to_vec())), ("occurrence".into(), Val::Uint(2)), ("maxEntries".into(), Val::Uint(16))]);
        assert_eq!(run(&st, 0x609, &wrong).0.status, Status::Fail(0x261b, 0x20000));
        dv[296..304].copy_from_slice(&u64::MAX.to_be_bytes());
        st.insert(key(0x0601, &[&DEC]), dv);
        assert_eq!(run(&st, 0x609, &sbody()).0.status, Status::Fail(0x261b, 0x20000));
        st.insert(key(0x0601, &[&DEC]), vec![0; 355]);
        let mut d2 = vec![0u8; 355];
        d2[DEC_OFF_STATUS] = 2;
        d2[292..296].copy_from_slice(&1u32.to_be_bytes());
        d2[296..304].copy_from_slice(&1_700_000_000_000u64.to_be_bytes());
        st.insert(key(0x0601, &[&DEC]), d2);
        assert!(ns.is_none() && o.writes.is_empty());
        assert_eq!(o.work, SETTLEMENT_BASE_WORK);
        assert_eq!(settlement_ru(90_000, 0, 0, 0), 90_000 + 48_100 + 50 * 146);
    }
    #[test]
    fn vote_release_refuses_after_the_budget_check() {
        let voter = [0x66; 32];
        let mut st = Store::new();
        assert_eq!(run(&st, 0x60a, &rbody(voter)).0.status, Status::Fail(0x1002, 0x20000));
        st.insert(budget_key(&DEC, &voter), W::rec(0x0609).u64(0).u64(0).u64(0).u32(0).u32(0).done());
        let b = rbody(voter);
        let (o, _) = same_on_mini(&st, &want_release(&Body(&b)), 0x60a, &b);
        assert!(matches!(o.status, Status::Gap(m) if m.contains("walk")));
        assert_eq!(release_ru(90_000, 1, 11_100), 90_000 + 59_900 + 11_100);
    }
}
