//! 0x609 SETTLEMENT_REQUEST, 0x60a VOTE_RELEASE and 0x605 SUBMISSION_WITHDRAW (spec V66; 0.29.0 `settlement::request` 0x1033bb3a0, `vote::release` 0x1033c6030,
//! `submission::withdraw` 0x103264c60; [BIN], no tx on chain yet). 0x609 and 0x60a are RU-modelled and refused with a named `Gap` at the part the spec does not decode.
use super::r7::*;
use super::result::*;
use super::series::View;
use super::vote::{hist_key, EntryView};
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

/// 0x609 maxEntries bound: `(maxEntries - 1) as u16 >= Rules +0x456` (maxActiveEntries, 1,024 at the v7 schedule) is 0x109 d 0x30000 [BIN V75.3].
pub const MAX_ACTIVE_ENTRIES: u128 = 1_024;
/// The `time` argument of `settle_step` (stored as the 060a settledHeight): the block time in ms [INF: SETTLED_TIME_IS_MS; the field is named "height" but V70.4 / V71.2 call it the call's time].
pub const SETTLED_TIME_IS_MS: bool = true;
/// 0614 pause_at row: key `0614 | decisionId | index u32`, value (from u64, until u64 [0 = open ended], pauseId u32), 24 bytes with the header.
pub fn pause_key(dec: &B32, idx: u32) -> Vec<u8> { key(0x0614, &[dec, &idx.to_be_bytes()]) }
fn pause_dec(v: &[u8]) -> Option<(u64, u64, u32)> { let mut r = Rd::val(v)?; Some((r.u64()?, r.u64()?, r.u32()?)) }
fn pause_enc(r: (u64, u64, u32)) -> Vec<u8> { W::rec(0x0614).u64(r.0).u64(r.1).u32(r.2).done() }

/// 0x609 `settlement::request` / `count_request` / `settle_step` (V66.3, V70.3, V72, V73, V75). Body: decisionId b32, occurrence u32, maxEntries u16.
/// Checks: decisionId zero 0x10d d 0x10000; maxEntries 0 or > 1,024 0x109 d 0x30000; 0601 absent 0x1002 d 0x10000; status 2, or 4 with phase 2, else 0x2606 d 0x10000; for status 2 the occurrence must
/// equal nextOccurrence and the due time be set and reached else 0x261b d 0x20000 (the schedule-flag part is not evaluated). `settle_step`: reads 060a `decisionId | due u64` (a record whose stage is
/// not 1 is an internal error), charges `n x livePauses`, runs `pauses::opening` at X = the due time (swap-removing expired 0614 rows, livePauses decremented). **Pause open:** put 060a skipped
/// (status 1, stage 3, pauseId), `schedule_step`, put 0601. **No entries (entryCount 0):** charges 64 n + 5,000, put 060a decided (hash = config outcome_template_hash, next 0), `schedule_step`, put 0601.
/// **Entries present: a named Gap** (the scoring loop is decoded in `exec::result` but the Entry's 0604 row range slot, the final-score write and which entries leave are not located).
pub fn settlement_request(ex: &mut Exec, b: &Body) -> R {
    let dec = b.b32("decisionId");
    if dec == Z32 { return fail(0x10d, 0x10000); }
    let max_entries = b.u("maxEntries");
    if max_entries == 0 || max_entries > MAX_ACTIVE_ENTRIES { return fail(0x109, 0x30000); }
    let mut dv = ex.get(&key(0x0601, &[&dec])).cloned().ok_or(Res::Fail(0x1002, 0x10000))?;
    let v = View::of(&dv).ok_or(Res::State("0601 value size is not 355 + 8 g (+ 32)"))?;
    let st = dv[DEC_OFF_STATUS];
    if !(st == 2 || (st == 4 && v.phase(&dv) == 2)) { return fail(0x2606, 0x10000); }
    let (occ, x) = (v.occurrence(&dv), v.due(&dv));
    if st == 2 && (b.u("occurrence") != u128::from(occ) || x == 0 || ex.ctx.now_ms < x) { return fail(0x261b, 0x20000); }
    ex.note("0x609: the schedule-flag part of 0x261b (config byte +0xdd) only rejects and is not evaluated");
    let rk = result_key(&dec, x);
    if let Some(rec) = ex.get(&rk).map(|r| ResultRecord::dec(r)) {
        let rec = rec.ok_or(Res::State("060a value"))?;
        if rec.stage != 1 { return Err(Res::Internal("a due occurrence whose Result is already final")); }
    }
    let n = settle_limits(TABLE2_N).0;
    let live = u32::from(v.live_pauses(&dv));
    ex.meter_add(n * u64::from(live))?;
    let mut rows = vec![];
    for i in 0..live { rows.push(ex.get(&pause_key(&dec, i)).and_then(|r| pause_dec(r)).ok_or(Res::State("0614 row of a live pause"))?); }
    let (opened, pid, _, removed, kept) = pauses_opening(&rows, x);
    if !removed.is_empty() {
        for (i, r) in kept.iter().enumerate() { if rows.get(i) != Some(r) { ex.put(pause_key(&dec, i as u32), pause_enc(*r)); } }
        for i in kept.len()..rows.len() { ex.del(&pause_key(&dec, i as u32)); }
        v.set_live_pauses(&mut dv, kept.len() as u8);
    }
    let (height, now) = (ex.ctx.height, ex.ctx.now_ms);
    if opened {
        ex.put(rk, settle_skipped(occ, pid.unwrap_or(0), height).enc());
        v.schedule_step(&mut dv, height, now)?;
        ex.put(key(0x0601, &[&dec]), dv);
        return Ok(());
    }
    if v.entry_count(&dv) != 0 {
        return settle_with_entries(ex, &dec, dv, &v, rk, occ, x, max_entries as u32, height, now);
    }
    ex.meter_add(settle_limits(TABLE2_N).2)?;
    ex.put(rk, settle_decided(occ, vec![], v.outcome_hash(&dv), height).enc());
    v.schedule_step(&mut dv, height, now)?;
    ex.put(key(0x0601, &[&dec]), dv);
    Ok(())
}

/// 0609 voter_budget key `0609 | voter | decision` [BIN V73.5; also the data: V42.5, 163 keys, 113 distinct first fields = voters, 10 distinct second fields = decisions]; V66.2's "(decision, voter)" is superseded.
pub const VOTER_BUDGET_VOTER_FIRST: bool = true;
pub fn budget_key(dec: &B32, voter: &B32) -> Vec<u8> { if VOTER_BUDGET_VOTER_FIRST { key(0x0609, &[voter, dec]) } else { key(0x0609, &[dec, voter]) } }

/// 0607 vote, 060e vote_at, 060f voter_at and 0612 vote_scan keys and values (V76.2): keys are voter first, then decision. 0607 `voter | decision | entry` value (i64 amount, u64 version, u32 index; 24 bytes
/// with the header), 060e `voter | decision | BE32 index` value = entryId, 060f `BE32 slot` value (voter b32, decision b32) [INF: the slot key is the bare u32], 0612 value (voters u32, scanDay u32,
/// scanMatter u8, scanNext u32, finishedDay u32).
pub fn vote_key(voter: &B32, dec: &B32, entry: &B32) -> Vec<u8> { key(0x0607, &[voter, dec, entry]) }
pub fn vote_at_key(voter: &B32, dec: &B32, idx: u32) -> Vec<u8> { key(0x060e, &[voter, dec, &idx.to_be_bytes()]) }
pub fn vote_value(amount: i64, version: u64, index: u32) -> Vec<u8> { W::rec(0x0607).u64(amount as u64).u64(version).u32(index).done() }
pub fn vote_dec(v: &[u8]) -> Option<(i64, u64, u32)> { let mut r = Rd::val(v)?; Some((r.u64()? as i64, r.u64()?, r.u32()?)) }
/// Metered wallet reads of `decisions::vote::set` (VOTE_SET 0x606, spec V91.3 [BIN + data, 22 of 22 blocks]): `VoteInputs::credit` is read, at 3,700 per bound wallet, only when
/// |new| > |old| (every first vote with a non-zero amount) or the sign flips (new != 0, old != 0, signs differ); a removal and a same-sign shrink or equal amount read nothing.
/// Returns the Meter amount: `n_wallets x 3,700` or 0. (No VOTE_SET handler exists in this executor yet: the helper is the rule for it.)
pub fn vote_set_credit_meter(new: i64, old: i64, n_wallets: u64) -> u64 {
    let grows = new.unsigned_abs() > old.unsigned_abs();
    let flips = new != 0 && old != 0 && (new < 0) != (old < 0);
    if grows || flips { n_wallets * 3_700 } else { 0 }
}
/// 0611 reduction job predicate and arithmetic (spec V94.1 / V94.2 [BIN]; pure helpers, the scan step that calls them is not part of the tx executor). `credit` is `ScanCredit::credit`.
/// Returns the job mode when a job is created: no job iff (not r13) and credit >= B, with r13 = (endedHeight >= f2 and f1 > maxVotesPerVoter), B = f4 for credit scope 2 else f0; mode = 1 + (endedHeight < f2).
pub fn scan_job_mode(ended_height: u64, bud: &VoterBudget, scope: u8, max_votes_per_voter: u64, credit: u128) -> Option<u8> {
    let r13 = ended_height >= bud.f2 && u64::from(bud.f1) > max_votes_per_voter;
    let b = u128::from(if scope == 2 { bud.f4 } else { bud.f0 });
    if !r13 && credit >= b { None } else { Some(1 + u8::from(ended_height < bud.f2)) }
}
/// A live vote under a job (V94.2): mode 1 only moves the cursor; mode 2 scope 2 sets sign x min(|old|, num); scope 1 keeps it when den <= num, else trunc(old x num / den) toward zero.
pub fn reduce_vote(old: i64, scope: u8, mode: u8, num: u64, den: u64) -> i64 {
    if mode == 1 { return old; }
    if scope == 2 { return old.signum() * old.unsigned_abs().min(num) as i64; }
    if den <= num { old } else { (i128::from(old) * i128::from(num) / i128::from(den)) as i64 }
}
/// Work-table-2 prices of a scan voter step (V94.2): 21,500 for a finished decision, else 14,100 + 3,700 x `ScanCredit::reads` (source 1: N + 1; source 4: 1; others 0 with ptdh off).
pub fn voter_step_price(finished: bool, credit_reads: u64) -> u64 { if finished { 21_500 } else { 14_100 + 3_700 * credit_reads } }
/// A job step: 11,100 + 11,600 (vote unchanged) / 23,500 (shrunk) / 30,900 (removed) = 22,700 / 34,600 / 42,000.
pub fn job_step_price(outcome: JobVote) -> u64 { 11_100 + match outcome { JobVote::Unchanged => 11_600, JobVote::Shrunk => 23_500, JobVote::Removed => 30_900 } }
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum JobVote { Unchanged, Shrunk, Removed }
pub fn voter_at_key(slot: u32) -> Vec<u8> { key(0x060f, &[&slot.to_be_bytes()]) }
pub fn scan_key() -> Vec<u8> { key(0x0612, &[]) }
pub fn scan_value(r: (u32, u32, u8, u32, u32)) -> Vec<u8> { W::rec(0x0612).u32(r.0).u32(r.1).u8(r.2).u32(r.3).u32(r.4).done() }
pub fn scan_dec(v: &[u8]) -> Option<(u32, u32, u8, u32, u32)> { let mut r = Rd::val(v)?; Some((r.u32()?, r.u32()?, r.u8()?, r.u32()?, r.u32()?)) }

/// `leave_list` (V76.2): swap-remove of 060f `slot`: the last row moves in and its 0609 f3 becomes the slot; 0612 voters = n - 1 and scanNext = min(n - 1, scanNext). An empty list or a slot
/// beyond the end is an error.
pub fn leave_list(ex: &mut Exec, slot: u32) -> R {
    let mut sc = ex.get(&scan_key()).and_then(|v| scan_dec(v)).ok_or(Res::State("0612 vote scan record"))?;
    let n = sc.0;
    if n == 0 || slot >= n { return Err(Res::Internal("slot beyond the list")); }
    let last = n - 1;
    if slot != last {
        let row = ex.get(&voter_at_key(last)).cloned().ok_or(Res::State("060f last row"))?;
        let (mv, md): (B32, B32) = (row[4..36].try_into().map_err(|_| Res::State("060f row"))?, row[36..68].try_into().map_err(|_| Res::State("060f row"))?);
        ex.put(voter_at_key(slot), row);
        let mut mb = ex.get(&budget_key(&md, &mv)).and_then(|v| VoterBudget::dec(v)).ok_or(Res::State("0609 of the moved voter"))?;
        mb.f3 = slot;
        ex.put(budget_key(&md, &mv), mb.enc());
    }
    ex.del(&voter_at_key(last));
    sc.0 = last;
    sc.3 = sc.3.min(last);
    ex.put(scan_key(), scan_value(sc));
    Ok(())
}

/// `votes::remove` (official `decisions/votes.rs`, rule 7 on): the vote at `VoteAt[idx]` leaves the voter's list by swap, `spent` untouched: the 0607 is deleted, when the slot is not the last one put 060e[idx] := the
/// last id and the moved 0607 with index := idx, delete 060e[last], `f1 := last`. `len` is the list length before it.
pub fn remove_at(ex: &mut Exec, voter: &B32, dec: &B32, bud: &mut VoterBudget, idx: u32, eid: &B32, len: u32) -> Result<(), Res> {
    ex.get(&vote_key(voter, dec, eid)).and_then(|v| vote_dec(v)).ok_or(Res::State("0607 of a listed vote"))?;
    ex.del(&vote_key(voter, dec, eid));
    let last = len - 1;
    if idx != last {
        let moved: B32 = ex.get(&vote_at_key(voter, dec, last)).and_then(|v| v.get(4..36)?.try_into().ok()).ok_or(Res::State("060e last row"))?;
        ex.put(vote_at_key(voter, dec, idx), W::rec(0x060e).raw(&moved).done());
        let (ma, mver, _) = ex.get(&vote_key(voter, dec, &moved)).and_then(|v| vote_dec(v)).ok_or(Res::State("0607 of the moved vote"))?;
        ex.put(vote_key(voter, dec, &moved), vote_value(ma, mver, idx));
    }
    ex.del(&vote_at_key(voter, dec, last));
    bud.f1 = last;
    Ok(())
}

/// One vote release (the body of `votes::release` [BIN]): `0609.f0 -= |amount|`, then `remove_at`. `len` is the list length before the release.
pub fn release_at(ex: &mut Exec, voter: &B32, dec: &B32, bud: &mut VoterBudget, idx: u32, eid: &B32, len: u32) -> Result<(), Res> {
    let (amount, _version, _) = ex.get(&vote_key(voter, dec, eid)).and_then(|v| vote_dec(v)).ok_or(Res::State("0607 of a listed vote"))?;
    bud.f0 = bud.f0.checked_sub(amount.unsigned_abs()).ok_or(Res::Internal("f0 underflow"))?;
    remove_at(ex, voter, dec, bud, idx, eid, len)
}

/// `votes::walk` (0x103372530 [BIN]): visits `min(f1, cap)` of the voter's votes from the last index down; a vote is released iff the decision status is 3 or 4 or the entry's active byte is not 1
/// (0607 deleted, |amount| off 0609 f0, 060e swap-removed, f1 down by one). Returns (examined, released). With `now` (the vote::set path) the whole list covered (`f1 <= cap`) sets 0609 f2 := now.
/// The meter charge (`charge_walk`) and the `budget_store` are the caller's.
pub fn walk_release(ex: &mut Exec, voter: &B32, dec: &B32, bud: &mut VoterBudget, status: u8, cap: u64, now: Option<u64>) -> Result<(u64, u64), Res> {
    let (count, mut len) = (u64::from(bud.f1), bud.f1);
    let (steps, mut released) = (walk_steps(count, cap), 0u64);
    for i in 0..steps {
        let idx = (count - 1 - i) as u32;
        let eid: B32 = ex.get(&vote_at_key(voter, dec, idx)).and_then(|v| v.get(4..36)?.try_into().ok()).ok_or(Res::State("060e row of the voter's vote list"))?;
        let ev = ex.get(&key(0x0603, &[&eid])).ok_or(Res::State("0603 of a voted entry"))?;
        let active = entry_off_active(ev).map(|o| ev[o]).ok_or(Res::State("0603 value does not have the 0x604 layout"))?;
        if !(status == 3 || status == 4 || active != ENTRY_ACTIVE) { continue; }
        release_at(ex, voter, dec, bud, idx, &eid, len)?;
        len -= 1;
        released += 1;
    }
    bud.f1 = len;
    if let (Some(h), true) = (now, count <= cap) { bud.f2 = h; }
    Ok((steps, released))
}
/// 0x60a `vote::release` [BIN V66.2, V73.4, V76.2]. Body decisionId b32, voter b32; **no principal check** (V70.5). Order: (1) 0609 `voter | decision` absent 0x1002 d 0x20000; (2) `vote::reducing`
/// 0x261c (a 0611 job of the voter) [not evaluated: noted]; (3) 0601 (status byte); (4) `votes::walk`: from the last vote down, `min(count, cap)` steps (cap 256); a vote is **released iff the decision
/// status is 3 or 4, or the entry's active byte (field 7) is not 1**; each release subtracts |amount| from 0609 f0 (underflow = internal error), deletes the 0607, swap-removes the 060e slot (the
/// last vote moves in: put 060e, put its 0607 with the new index, delete the last 060e); (5) `charge_walk` = examined x 7,900 + released x 12,600 (then the 0x1009 test); (6) nothing released 0x100c;
/// `budget_store`: f1 (the new length) != 0 put 0609, f1 == 0 with f3 == u32 max remove, f1 == 0 with a slot `leave_list` then remove.
pub fn vote_release(ex: &mut Exec, b: &Body) -> R { vote_release_cap(ex, b, MAX_VOTES_PER_VOTER) }
pub fn vote_release_cap(ex: &mut Exec, b: &Body, cap: u64) -> R {
    let (dec, voter) = (b.b32("decisionId"), b.b32("voter"));
    let bk = budget_key(&dec, &voter);
    let mut bud = ex.get(&bk).cloned().ok_or(Res::Fail(0x1002, 0x20000)).and_then(|v| VoterBudget::dec(&v).ok_or(Res::State("0609 value")))?;
    if super::vote::reducing(ex, &voter, &dec) { return fail(0x261c, 0); }
    let status = ex.get(&key(0x0601, &[&dec])).map(|v| v[DEC_OFF_STATUS]).ok_or(Res::State("0601 of the budget's decision"))?;
    let (steps, released) = walk_release(ex, &voter, &dec, &mut bud, status, cap, None)?;
    ex.meter_add(release_walk_charge(steps, released, &work_words(TABLE2_N, TABLE2_M)))?;
    if released == 0 { return fail(0x100c, 0); }
    if bud.f1 != 0 { ex.put(bk, bud.enc()); return Ok(()); }
    if bud.f3 != u32::MAX { leave_list(ex, bud.f3)?; }
    ex.del(&bk);
    Ok(())
}


/// 0603 entry offsets (absolute, 4-byte tag included) of the value `submission::entry_value` writes (V61.2): decision b32 @4, author b32 @36, a u32 = 1 @68 (the entry **version**: V66.1 `withdraw`
/// compares `expectedVersion` with it and writes `version + 1` [INF: slot 3 is the version]), a u8 = 1 @72 (field 4), the **active byte** is field 7 (V76.2), manifest @73, then the
/// length-prefixed content cid, whose length moves the index field: index u32 @ `178 + len(cid)`.
pub const ENTRY_OFF_DECISION: usize = 4;
pub const ENTRY_OFF_AUTHOR: usize = 36;
pub const ENTRY_OFF_VERSION: usize = 68;
pub const ENTRY_ACTIVE: u8 = 1;
/// The entry's active byte after `entry::leave(reason 3)` (EXECUTOR-0604-0605-0606 1.3: 1 active, 3 withdrawn = the leave reason; V66.1's "inactive" had no value).
pub const ENTRY_INACTIVE: u8 = 3;
pub fn entry_off_index(v: &[u8]) -> Option<usize> {
    let len = u32::from_be_bytes(v.get(105..109)?.try_into().ok()?) as usize;
    let o = 178 + len;
    (v.len() == o + 4 + 8 + 8 + 1).then_some(o)
}
/// The active byte is field 7 of the entry (V76.2: the 0603 byte +0xd5 read by the vote walk; V61.2 field 7 `u8 = 1`): value offset `109 + len(cid)` = the index offset - 69.
pub fn entry_off_active(v: &[u8]) -> Option<usize> { entry_off_index(v).map(|o| o - 69) }
fn u32_at(v: &[u8], o: usize) -> u32 { u32::from_be_bytes(v[o..o + 4].try_into().unwrap()) }
/// `decisions::entry_leave` / `entry::leave` (V66.1, V69.4) as a swap-remove of the decision's entry list [BIN skeleton]: read the 0610 row of the entry's index, write the last row's entry id
/// into that index, rewrite the moved entry's 0603 with its new index, remove the last 0610 row, then read and write 0605 `author_entries` (count - 1) and take 1 off the decision's
/// entry counter (0601, the dword `x.604` increments) [INF: that this counter is the one `leave` changes, V66.1 says "entry counters"]. The entry's own 0603 is rewritten by the caller.
pub fn entry_leave(ex: &mut Exec, entry_id: &B32, ev: &[u8]) -> R {
    let (dk, dv) = entry_leave_writes(ex, entry_id, ev)?;
    ex.put(dk, dv);
    Ok(())
}
/// `entry_leave` without the final put of the decision: the swap-remove puts and deletes, then endedHeight and the 0605 count; returns the decision key and its rewritten value (entryCount - 1, endedHeight := height)
/// for the caller to put after the entry's own 0603 (spec 3.2: "then put 0603 (active := 3, version + 1) and put 0601"). `entry::leave` needs the entry active and entryCount > 0 (else an internal error).
pub fn entry_leave_writes(ex: &mut Exec, entry_id: &B32, ev: &[u8]) -> Result<(Vec<u8>, Vec<u8>), Res> { entry_leave_writes_opt(ex, entry_id, ev, None) }
/// `entry_leave_writes` with the 0605-at-zero reading forced (`Some(true)` deletes the row, `Some(false)` puts count 0; `None` = the rule's reading). Only `vote::approve`'s probe knob passes `Some`.
pub fn entry_leave_writes_opt(ex: &mut Exec, entry_id: &B32, ev: &[u8], zero_delete: Option<bool>) -> Result<(Vec<u8>, Vec<u8>), Res> {
    let off = entry_off_index(ev).ok_or(Res::State("0603 value does not have the 0x604 layout"))?;
    if ev[off - 69] != ENTRY_ACTIVE { return Err(Res::Internal("entry::leave of an entry that is not active")); }
    let dec: B32 = ev[ENTRY_OFF_DECISION..ENTRY_OFF_DECISION + 32].try_into().unwrap();
    let author: B32 = ev[ENTRY_OFF_AUTHOR..ENTRY_OFF_AUTHOR + 32].try_into().unwrap();
    let idx = u32_at(ev, off);
    let dk = key(0x0601, &[&dec]);
    let mut dv = ex.get(&dk).cloned().ok_or(Res::State("0601 of an entry's decision"))?;
    let d = super::vote::DecView::parse(&dv)?;
    let co = d.off_count();
    let count = d.entry_count;
    if count == 0 { return Err(Res::Internal("entry::leave: entryCount is 0")); }
    if idx >= count { return Err(Res::State("entry index outside the decision's entry list")); }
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
    // V95 [BIN `entry::leave` 0x1033c8b79]: `records::remove` of 0610[last] on BOTH branches (index == last: the withdrawn entry's own row, the only 0610 write)
    ex.del(&row(last));
    let h = ex.ctx.height;
    let ak = key(0x0605, &[&dec, &author]);
    let n = ex.get(&ak).and_then(|v| Rd::val(v)?.u8()).ok_or(Res::State("0605 author_entries of the entry's author"))?;
    // [INF, block 54,436] from rule 9 the row is deleted when the author's count reaches 0: the author's next entry in this decision is charged the 135 new bytes again (real RU
    // 198,300 = 191,550 + 50 x 135 for a principal whose only entry was withdrawn at 54,325, rule 9). Up to rule 8 the row stays at 0 (the state root of 51,260 matches the put of
    // count 0: `testdata/executor_0604_0606.json`). Probe `EXEC_0605_ZERO=keep|delete` forces either reading at every rule.
    let left = n.checked_sub(1).ok_or(Res::Internal("author entry count underflow"))?;
    if left == 0 && zero_delete.unwrap_or_else(|| delete_0605_at_zero(ex.ctx.rules.version)) {
        ex.del(&ak);
    } else {
        ex.put(ak, W::rec(0x0605).u8(left).done());
    }
    dv[co..co + 4].copy_from_slice(&last.to_be_bytes());
    let eo = d.off_ended();
    dv[eo..eo + 8].copy_from_slice(&h.to_be_bytes());
    Ok((dk, dv))
}

/// Whether a withdrawal that takes an author's count to 0 deletes the 0605 row (rule 9 and later, [INF] block 54,436) or leaves it at 0 (rules up to 8, verified at 51,260).
pub fn delete_0605_at_zero(rule_version: u32) -> bool {
    match std::env::var("EXEC_0605_ZERO").as_deref() {
        Ok("keep") => false,
        Ok("delete") => true,
        _ => rule_version >= 9,
    }
}

/// 0x605 `submission::withdraw` (V66.1; status offsets V70.6): (1) 0603 (0x1002 d 0x10000); (2) author == tx principal (0x1004 d 0x10000); (3) version (0x1001 d 0x20000); (4) active byte (0x2609 d 0x10000);
/// (5) 0601 and the result-window test (0x2601 d 0x10000: `in_result_window`); (6) `entry_leave(3)`; (7) put 0603 (inactive, version + 1). 0 new bytes, no `Meter::add`. Votes already cast on the entry are not released (V66.1 [INF]).
pub fn withdraw(ex: &mut Exec, b: &Body) -> R {
    let eid = b.b32("entryId");
    let ek = key(0x0603, &[&eid]);
    let mut ev = ex.get(&ek).cloned().ok_or(Res::Fail(0x1002, 0x10000))?;
    let ao = entry_off_active(&ev).ok_or(Res::State("0603 value does not have the 0x604 layout"))?;
    if ev[ENTRY_OFF_AUTHOR..ENTRY_OFF_AUTHOR + 32] != ex.ctx.principal { return fail(0x1004, 0x10000); }
    if u128::from(u32_at(&ev, ENTRY_OFF_VERSION)) != b.u("expectedVersion") { return fail(0x1001, 0x20000); }
    if ev[ao] != ENTRY_ACTIVE { return fail(0x2609, 0x10000); }
    let dec_id: B32 = ev[ENTRY_OFF_DECISION..ENTRY_OFF_DECISION + 32].try_into().unwrap();
    let dv = ex.get(&key(0x0601, &[&dec_id])).cloned().ok_or(Res::State("0601 of the entry's decision"))?;
    if super::vote::DecView::parse(&dv)?.pending(ex.ctx.now_ms) { return fail(0x2601, 0x10000); }
    let (dk, dnew) = entry_leave_writes(ex, &eid, &ev)?;
    ev[ao] = ENTRY_INACTIVE;
    let v = u32_at(&ev, ENTRY_OFF_VERSION).checked_add(1).ok_or(Res::Internal("entry version overflow"))?;
    ev[ENTRY_OFF_VERSION..ENTRY_OFF_VERSION + 4].copy_from_slice(&v.to_be_bytes());
    ex.put(ek, ev);
    ex.put(dk, dnew);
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

/// Keys 0x609 reads: 0601, 060a at the due time, every live 0614 pause row.
pub fn want_settlement(get: Get, b: &Body) -> Vec<Vec<u8>> {
    let dec = b.b32("decisionId");
    let mut want = vec![key(0x0601, &[&dec])];
    if let Some(dv) = get(&key(0x0601, &[&dec])) {
        if let Some(v) = View::of(&dv) {
            want.push(result_key(&dec, v.due(&dv)));
            want.extend((0..u32::from(v.live_pauses(&dv))).map(|i| pause_key(&dec, i)));
            // a count with entries (`settle_with_entries`): the Result (read above), every DecisionEntryAt row (the closing leaves swap them), each entry, its retained history and its author's AuthorEntries
            for i in 0..v.entry_count(&dv) {
                let rk = key(0x0610, &[&dec, &i.to_be_bytes()]);
                want.push(rk.clone());
                let Some(eid) = get(&rk).and_then(|x| Rd::val(&x)?.b32()) else { continue };
                want.push(key(0x0603, &[&eid]));
                if let Some(ev) = get(&key(0x0603, &[&eid])) {
                    if let Ok(ew) = EntryView::parse(&ev) { want.extend((ew.hist_start..ew.hist_count).map(|h| hist_key(&eid, h))); }
                    if ev.len() >= ENTRY_OFF_AUTHOR + 32 { want.push(key(0x0605, &[&dec, &ev[ENTRY_OFF_AUTHOR..ENTRY_OFF_AUTHOR + 32]])); }
                }
            }
        }
    }
    want
}
/// Keys 0x60a reads: 0609, 0601, per walked index the 060e row, the voted entry's 0603 and 0607, the 060e of the last index and the moved vote's 0607, and for a finished list the 0612 / 060f /
/// moved voter's 0609 keys.
pub fn want_release(get: Get, b: &Body) -> Vec<Vec<u8>> {
    let (d, v) = (b.b32("decisionId"), b.b32("voter"));
    let mut want = vec![budget_key(&d, &v), key(0x0611, &[]), key(0x0601, &[&d])];
    let Some(bud) = get(&budget_key(&d, &v)).and_then(|x| VoterBudget::dec(&x)) else { return want };
    let n = bud.f1;
    let steps = walk_steps(u64::from(n), MAX_VOTES_PER_VOTER) as u32;
    for i in 0..steps {
        let idx = n - 1 - i;
        want.push(vote_at_key(&v, &d, idx));
        if let Some(e) = get(&vote_at_key(&v, &d, idx)).and_then(|x| x.get(4..36).map(|s| s.to_vec())) { want.extend([key(0x0603, &[&e]), key(0x0607, &[&v, &d, &e])]); }
    }
    if n > 0 { want.push(vote_at_key(&v, &d, n - 1)); }
    // any listed vote can be moved into a freed slot: its 0607 and the 060e rows are all read; a finished list also leaves the 060f list
    for i in 0..n {
        if let Some(e) = get(&vote_at_key(&v, &d, i)).and_then(|x| x.get(4..36).map(|s| s.to_vec())) { want.extend([vote_at_key(&v, &d, i), key(0x0607, &[&v, &d, &e])]); }
    }
    want.push(scan_key());
    if bud.f3 != u32::MAX {
        want.extend([voter_at_key(bud.f3)]);
        if let Some(sc) = get(&scan_key()).and_then(|x| scan_dec(&x)) {
            if sc.0 > 0 {
                want.push(voter_at_key(sc.0 - 1));
                if let Some(row) = get(&voter_at_key(sc.0 - 1)).filter(|r| r.len() == 68) { let (mv, md): (B32, B32) = (row[4..36].try_into().unwrap(), row[36..68].try_into().unwrap()); want.push(budget_key(&md, &mv)); }
            }
        }
    }
    want
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exec::r7::th::*;
    use crate::exec::series::{View, CFG_GAPS, CFG_OUTCOME_HASH, CFG_ROLLING, DEC_BASE_LEN, DEC_CONFIG_AT, SLOT_DUE, SLOT_ENDED_HEIGHT, SLOT_ENTRY_COUNT, SLOT_LIVE_PAUSES, SLOT_OCCURRENCE, SLOT_STATUS};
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
        dv[DEC_CONFIG_AT + CFG_GAPS + 3] = 2;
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
    /// [INF, block 54,436] the author's last withdrawn entry deletes the 0605 row (the next entry of the author is "first" again: +135 bytes of RU).
    #[test]
    fn withdrawing_an_authors_last_entry_deletes_the_0605_row() {
        let st = wstore(1);
        let b = wbody(0, 1);
        let (o, ns) = same_on_mini(&st, &wants_w(&st, &b), 0x605, &b);
        assert_eq!(o.status, Status::Ok, "{:?}", o.notes);
        // the mini store's rules are rule 8 (the verified put of count 0); rule 9 deletes the row
        assert_eq!(ns.unwrap()[&key(0x0605, &[&DEC, &P])], W::rec(0x0605).u8(0).done());
    }
    #[test]
    fn the_0605_row_is_deleted_at_zero_from_rule_9_only() {
        assert!(!delete_0605_at_zero(7) && !delete_0605_at_zero(8) && delete_0605_at_zero(9) && delete_0605_at_zero(10));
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
        assert_eq!((w[entry_off_active(w).unwrap()], u32_at(w, ENTRY_OFF_VERSION)), (ENTRY_INACTIVE, 2));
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
        dv[DEC_CONFIG_AT] = 1; // kind 1 with a first result
        dv[DEC_CONFIG_AT + 93 + 7] = 1;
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
        // V95 spec 3.2: 0610[last] is deleted on every withdraw (here it is the withdrawn entry's own row, the only 0610 write)
        assert!(!ns.contains_key(&key(0x0610, &[&DEC, &2u32.to_be_bytes()])));
        assert_eq!(ns[&key(0x0610, &[&DEC, &0u32.to_be_bytes()])], W::rec(0x0610).raw(&eid(0)).done());
        // someone else's entry, a stale version, an inactive entry, an unknown entry
        assert_eq!(run(&st, 0x605, &wbody(1, 1)).0.status, Status::Fail(0x1004, 0x10000));
        assert_eq!(run(&st, 0x605, &wbody(0, 2)).0.status, Status::Fail(0x1001, 0x20000));
        let (_, ns) = run(&st, 0x605, &wbody(0, 1));
        assert_eq!(run(&ns.unwrap(), 0x605, &wbody(0, 2)).0.status, Status::Fail(0x2609, 0x10000));
        assert_eq!(run(&st, 0x605, &wbody(9, 1)).0.status, Status::Fail(0x1002, 0x10000));
    }
    /// A 0601 value (g gaps, no creditor) with the fields 0x609 reads.
    fn sdec(gaps: &[u64], rolling: u8, status: u8, occ: u32, due: u64, entries: u32, live: u8) -> Vec<u8> {
        use crate::exec::series::*;
        let g = gaps.len();
        let mut v = vec![0u8; DEC_BASE_LEN + 8 * g];
        v[..4].copy_from_slice(&[6, 1, 0, 1]);
        let at = DEC_CONFIG_AT + CFG_GAPS;
        v[at..at + 4].copy_from_slice(&(g as u32).to_be_bytes());
        for (i, x) in gaps.iter().enumerate() { v[at + 4 + 8 * i..at + 12 + 8 * i].copy_from_slice(&x.to_be_bytes()); }
        let s = 8 * g;
        v[DEC_CONFIG_AT + CFG_ROLLING + s] = rolling;
        v[DEC_CONFIG_AT + CFG_OUTCOME_HASH + s..DEC_CONFIG_AT + CFG_OUTCOME_HASH + s + 32].copy_from_slice(&[0xab; 32]);
        v[SLOT_STATUS] = status;
        v[SLOT_OCCURRENCE + s..SLOT_OCCURRENCE + s + 4].copy_from_slice(&occ.to_be_bytes());
        v[SLOT_DUE + s..SLOT_DUE + s + 8].copy_from_slice(&due.to_be_bytes());
        v[SLOT_ENTRY_COUNT + s..SLOT_ENTRY_COUNT + s + 4].copy_from_slice(&entries.to_be_bytes());
        v[SLOT_LIVE_PAUSES + s] = live;
        v
    }
    // due just before the test context's block time
    const DUE: u64 = 1_794_699_999_000;
    fn sb(occ: u32, max: u32) -> Val { Val::Struct(vec![("decisionId".into(), Val::BytesN(DEC.to_vec())), ("occurrence".into(), Val::Uint(occ as u128)), ("maxEntries".into(), Val::Uint(max as u128))]) }
    fn wants_s(st: &Store, b: &Val) -> Vec<Vec<u8>> {
        let get = |k: &[u8]| st.get(k).cloned();
        want_settlement(&get, &Body(b))
    }
    #[test]
    fn settlement_checks() {
        let mut st = Store::new();
        assert_eq!(run(&st, 0x609, &sb(1, 16)).0.status, Status::Fail(0x1002, 0x10000));
        let z = Val::Struct(vec![("decisionId".into(), Val::BytesN(vec![0; 32])), ("occurrence".into(), Val::Uint(1)), ("maxEntries".into(), Val::Uint(5))]);
        assert_eq!(run(&st, 0x609, &z).0.status, Status::Fail(0x10d, 0x10000));
        for m in [0, 1025] { assert_eq!(run(&st, 0x609, &sb(1, m)).0.status, Status::Fail(0x109, 0x30000)); }
        st.insert(key(0x0601, &[&DEC]), sdec(&[], 0, 1, 1, DUE, 0, 0));
        assert_eq!(run(&st, 0x609, &sb(1, 1024)).0.status, Status::Fail(0x2606, 0x10000), "a draft");
        st.insert(key(0x0601, &[&DEC]), sdec(&[], 0, 2, 1, DUE, 0, 0));
        assert_eq!(run(&st, 0x609, &sb(2, 16)).0.status, Status::Fail(0x261b, 0x20000), "wrong occurrence");
        st.insert(key(0x0601, &[&DEC]), sdec(&[], 0, 2, 1, u64::MAX, 0, 0));
        assert_eq!(run(&st, 0x609, &sb(1, 16)).0.status, Status::Fail(0x261b, 0x20000), "not due");
        assert_eq!(settlement_ru(90_000, 0, 0, 0), 90_000 + 48_100 + 50 * 146);
    }
    #[test]
    fn settlement_decides_an_empty_decision_and_schedules_the_next_occurrence() {
        let mut st = Store::new();
        st.insert(key(0x0601, &[&DEC]), sdec(&[3_600_000, 7_200_000], 0, 2, 0, DUE, 0, 0));
        // occurrence 0 is the first (V75.1 vector: counter 0 settles occurrence 1 at base + gaps[0])
        let b = sb(0, 16);
        let (o, ns) = same_on_mini(&st, &wants_s(&st, &b), 0x609, &b);
        assert_eq!(o.status, Status::Ok, "{:?}", o.notes);
        let ns = ns.unwrap();
        let rec = ResultRecord::dec(&ns[&result_key(&DEC, DUE)]).unwrap();
        assert_eq!((rec.status, rec.stage, rec.next, rec.outcome_hash, rec.winners.len(), rec.occurrence), (2, 3, 0, [0xab; 32], 0, 0));
        let dv = &ns[&key(0x0601, &[&DEC])];
        let v = View::of(dv).unwrap();
        assert_eq!((v.occurrence(dv), v.due(dv), dv[DEC_OFF_STATUS]), (1, DUE + 3_600_000, 2), "the next occurrence is after now, so the next due is 1h after the base unless missed");
        assert_eq!(o.writes.iter().map(|w| w.tag).collect::<Vec<_>>(), vec![0x060a, 0x0601]);
        assert_eq!(o.work, SETTLEMENT_BASE_WORK + settle_limits(TABLE2_N).2, "the end charge 64 n + 5,000");
        // the same call again hits a final result: internal error
        let (o2, _) = run(&ns, 0x609, &sb(1, 16));
        assert!(!matches!(o2.status, Status::Ok));
        // the last occurrence of a finite series: status 3 and endedHeight = the block height, due and occurrence unchanged
        let mut s2 = Store::new();
        s2.insert(key(0x0601, &[&DEC]), sdec(&[3_600_000], 0, 2, 1, DUE, 0, 0));
        let (o, ns) = run(&s2, 0x609, &sb(1, 16));
        assert_eq!(o.status, Status::Ok, "{:?}", o.notes);
        let dv = &ns.unwrap()[&key(0x0601, &[&DEC])];
        let v = View::of(dv).unwrap();
        assert_eq!((dv[DEC_OFF_STATUS], v.occurrence(dv), v.due(dv)), (3, 1, DUE));
        assert_eq!(&dv[SLOT_ENDED_HEIGHT + v.s..SLOT_ENDED_HEIGHT + v.s + 8], &ctx().height.to_be_bytes());
    }
    /// A 0603 value (`typed::Entry`, official 0.31.18): decision, author, version 1, origin, manifest hash, a 3-byte cid, the status byte and the numbers `count::settle_step` reads.
    fn sentry(dec: &B32, author: u8, total: i128, hist: (u32, u32), last_inc: (u64, u64, u32), list_index: u32) -> Vec<u8> {
        let mut v = vec![0x06, 0x03, 0, 1];
        v.extend(dec); v.extend([author; 32]); v.extend(1u32.to_be_bytes()); v.push(1); v.extend([0u8; 32]); v.extend(3u32.to_be_bytes()); v.extend([9u8; 3]);
        v.push(1); v.extend((total as u128).to_be_bytes()); v.extend(0u128.to_be_bytes()); v.extend(0u64.to_be_bytes());
        v.extend(last_inc.0.to_be_bytes()); v.extend(last_inc.1.to_be_bytes()); v.extend(last_inc.2.to_be_bytes());
        v.extend(hist.0.to_be_bytes()); v.extend(hist.1.to_be_bytes()); v.extend(list_index.to_be_bytes()); v.extend(0u64.to_be_bytes()); v.extend(0u64.to_be_bytes()); v.push(0);
        v
    }
    /// The count with entries (`count::settle_step`; real block 71,549 is the one chain check): three entries, two winners, a time lock of 100 ms. The history of each entry is one record at t = 0 (`totalAfter` = the total, `integralAt` 0),
    /// so every score is its total; the tie of the two best entries goes to the later last increase, and the rest to the smaller entry id. The closing unit leaves the winners (status 2, rank, resultTime, version + 1), swap-removes the list,
    /// keeps the Result's `next` = 3 and charges one unit each plus the closing unit; a pass of two units writes the COUNTING Result with `next` 2 and charges two units only.
    #[test]
    fn settlement_with_entries_scores_ranks_and_leaves_the_winners() {
        use crate::exec::series::*;
        let (e1, e2, e3) = ([1u8; 32], [2u8; 32], [3u8; 32]);
        let mut st = Store::new();
        let mut dv = sdec(&[], 0, 2, 1, DUE, 3, 0);
        dv[DEC_CONFIG_AT + CFG_WINNERS] = 2;
        dv[DEC_CONFIG_AT + CFG_TIME_LOCK..DEC_CONFIG_AT + CFG_TIME_LOCK + 8].copy_from_slice(&100u64.to_be_bytes());
        st.insert(key(0x0601, &[&DEC]), dv);
        for (i, (e, total, inc)) in [(e1, 50i128, (5u64, 5u64, 0u32)), (e2, 70, (4, 4, 0)), (e3, 70, (9, 9, 1))].into_iter().enumerate() {
            st.insert(key(0x0603, &[&e]), sentry(&DEC, i as u8 + 1, total, (0, 1), inc, i as u32));
            st.insert(key(0x0610, &[&DEC, &(i as u32).to_be_bytes()]), W::rec(0x0610).raw(&e).done());
            st.insert(key(0x0604, &[&e, &0u32.to_be_bytes()]), W::rec(0x0604).u64(0).u128(total as u128).u128(0).done());
            st.insert(key(0x0605, &[&DEC, &[i as u8 + 1; 32]]), W::rec(0x0605).u8(1).done());
        }
        let b = sb(1, 16);
        let (o, ns) = run(&st, 0x609, &b);
        assert_eq!(o.status, Status::Ok, "{:?}", o.notes);
        let ns = ns.unwrap();
        let rec = ResultRecord::dec(&ns[&result_key(&DEC, DUE)]).unwrap();
        assert_eq!((rec.status, rec.stage, rec.next, rec.winners.len()), (2, 3, 3, 2));
        assert_eq!(rec.winners.iter().map(|w| (w.entry, w.w8, w.score)).collect::<Vec<_>>(), vec![(e3, 1, 70), (e2, 2, 70)], "ties go to the later last increase");
        assert_eq!(o.work, SETTLEMENT_BASE_WORK + 3 * settle_limits(TABLE2_N).1 + settle_limits(TABLE2_N).2);
        let ev = |e: &B32| ns[&key(0x0603, &[e])].clone();
        let oa = entry_off_active(&ev(&e3)).unwrap();
        assert_eq!((ev(&e3)[oa], ev(&e2)[oa], ev(&e1)[oa]), (2, 2, 1), "winners leave ACTIVE, the third stays");
        assert_eq!(u32::from_be_bytes(ev(&e3)[ENTRY_OFF_VERSION..ENTRY_OFF_VERSION + 4].try_into().unwrap()), 2);
        assert_eq!(ev(&e3)[oa + 89], 1);
        let dv = &ns[&key(0x0601, &[&DEC])];
        assert_eq!(View::of(dv).unwrap().entry_count(dv), 1, "two entries left the list");
        // a pass of two units stops short: the Result is COUNTING with the kept list and `next` 2
        let (o2, ns2) = run(&st, 0x609, &sb(1, 2));
        assert_eq!(o2.status, Status::Ok, "{:?}", o2.notes);
        let rec2 = ResultRecord::dec(&ns2.unwrap()[&result_key(&DEC, DUE)]).unwrap();
        assert_eq!((rec2.status, rec2.stage, rec2.next, rec2.winners.len()), (0, 1, 2, 2));
        assert_eq!(o2.work, SETTLEMENT_BASE_WORK + 2 * settle_limits(TABLE2_N).1);
    }
    #[test]
    fn settlement_pause_skips_and_swap_removes() {
        let mut st = Store::new();
        st.insert(key(0x0601, &[&DEC]), sdec(&[3_600_000, 7_200_000], 0, 2, 0, DUE, 0, 2));
        st.insert(pause_key(&DEC, 0), pause_enc((0, DUE - 1, 1))); // ended before X: removed
        st.insert(pause_key(&DEC, 1), pause_enc((0, 0, 2))); // open
        let b = sb(0, 16);
        let (o, ns) = same_on_mini(&st, &wants_s(&st, &b), 0x609, &b);
        assert_eq!(o.status, Status::Ok, "{:?}", o.notes);
        let ns = ns.unwrap();
        let rec = ResultRecord::dec(&ns[&result_key(&DEC, DUE)]).unwrap();
        assert_eq!((rec.status, rec.stage, rec.pause_id, rec.settled_height, rec.winners.len()), (1, 3, 2, ctx().height, 0));
        assert_eq!(pause_dec(&ns[&pause_key(&DEC, 0)]), Some((0, 0, 2)), "the last row moved into slot 0");
        assert!(!ns.contains_key(&pause_key(&DEC, 1)));
        let dv = &ns[&key(0x0601, &[&DEC])];
        assert_eq!(View::of(dv).unwrap().live_pauses(dv), 1);
        assert_eq!(o.work, SETTLEMENT_BASE_WORK + 2 * 3_700, "n x livePauses, no end charge on the skipped path [INF]");
    }
    #[test]
    fn settlement_with_entries_needs_the_entry_rows() {
        // the decision says 3 entries but no DecisionEntryAt row is held: an absent row below activeEntries is a state error of the official code, not a score
        let mut st = Store::new();
        st.insert(key(0x0601, &[&DEC]), sdec(&[], 0, 2, 1, DUE, 3, 0));
        let b = sb(1, 2);
        let (o, ns) = same_on_mini(&st, &wants_s(&st, &b), 0x609, &b);
        assert!(!matches!(o.status, Status::Ok), "{:?}", o.status);
        assert!(ns.is_none() && o.writes.is_empty());
    }
    #[test]
    fn vote_release_checks_and_ru() {
        let voter = [0x66; 32];
        let st = Store::new();
        assert_eq!(run(&st, 0x60a, &rbody(voter)).0.status, Status::Fail(0x1002, 0x20000));
        assert_eq!(release_ru(90_000, 1, 11_100), 90_000 + 59_900 + 11_100);
    }

    #[test]
    fn v94_job_predicate_reduction_and_prices() {
        let bud = |f0, f1, f2, f4| VoterBudget { f0, f1, f2, f3: 0, f4 };
        // credit < spent, scope 1, the decision ended before the budget height: a mode-2 job (the 6 committed jobs)
        assert_eq!(scan_job_mode(10, &bud(100, 3, 50, 9), 1, 256, 60), Some(2));
        assert_eq!(scan_job_mode(60, &bud(100, 3, 50, 9), 1, 256, 60), Some(1));
        assert_eq!(scan_job_mode(10, &bud(100, 3, 50, 9), 1, 256, 100), None);
        assert_eq!(scan_job_mode(10, &bud(100, 3, 50, 9), 2, 256, 9), None);
        assert_eq!(scan_job_mode(60, &bud(100, 300, 50, 9), 2, 256, 1_000), Some(1)); // r13: too many votes
        assert_eq!((reduce_vote(3, 1, 2, 2, 5), reduce_vote(-3, 1, 2, 2, 5), reduce_vote(3, 1, 2, 5, 5), reduce_vote(-9, 2, 2, 4, 0), reduce_vote(7, 1, 1, 1, 9)), (1, -1, 3, -4, 7));
        assert_eq!((job_step_price(JobVote::Unchanged), job_step_price(JobVote::Shrunk), job_step_price(JobVote::Removed)), (22_700, 34_600, 42_000));
        assert_eq!((voter_step_price(true, 5), voter_step_price(false, 4)), (21_500, 28_900));
    }
    #[test]
    fn vote_set_reads_the_credit_only_when_the_vote_grows_or_flips() {
        // V91.3: 50276 (104,886 -> 100,000) shrinks: 0; 50451 (89,000 -> 89,815) and 50465 (69 -> 42,000) grow: N; a first vote grows from 0
        assert_eq!(vote_set_credit_meter(100_000, 104_886, 3), 0);
        assert_eq!(vote_set_credit_meter(89_815, 89_000, 3), 3 * 3_700);
        assert_eq!(vote_set_credit_meter(42_000, 69, 3), 3 * 3_700);
        assert_eq!(vote_set_credit_meter(5, 0, 2), 2 * 3_700);
        // removal, equal amount: no read; a flip with a smaller or equal magnitude reads
        assert_eq!(vote_set_credit_meter(0, 7, 3), 0);
        assert_eq!(vote_set_credit_meter(7, 7, 3), 0);
        assert_eq!(vote_set_credit_meter(-3, 7, 3), 3 * 3_700);
        assert_eq!(vote_set_credit_meter(3, -7, 1), 3_700);
        assert_eq!(vote_set_credit_meter(0, 0, 3), 0);
    }
}


/// The official rank order of a count (`decisions/score.rs::rank_order`): score descending, then the last increase's time, height and ordinal descending, then the entry id ascending.
fn ranks_above(a: &Winner, b: &Winner) -> bool {
    (b.score, b.w64a, b.w64b, b.w32).cmp(&(a.score, a.w64a, a.w64b, a.w32)).then(a.entry.cmp(&b.entry)) == std::cmp::Ordering::Less
}

/// `score::search` (`decisions/score.rs`): the newest record of `[first, next)` with `t <= x` (`t < x` when strict) by binary search, each probe read from state.
fn history_search(ex: &Exec, id: &B32, first: u32, next: u32, x: i128, strict: bool) -> Result<Option<(u64, i128, i128)>, Res> {
    let (mut lo, mut hi, mut found) = (first, next, None);
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let r = ex.get(&hist_key(id, mid)).and_then(|v| { let mut r = Rd::val(v)?; Some((r.u64()?, r.u128()? as i128, r.u128()? as i128)) }).ok_or(Res::State("an entry's retained history record is absent"))?;
        let holds = if strict { i128::from(r.0) < x } else { i128::from(r.0) <= x };
        if holds { found = Some(r); lo = mid + 1; } else { hi = mid; }
    }
    Ok(found)
}
/// `score::score` (`decisions/score.rs`) of entry `id` at the count time `d` with time lock `lock`.
fn entry_score(ex: &Exec, id: &B32, first: u32, next: u32, d: u64, lock: u64) -> Result<i128, Res> {
    if lock == 0 {
        return Ok(history_search(ex, id, first, next, i128::from(d), true)?.map_or(0, |r| r.1));
    }
    let a_of = |r: Option<(u64, i128, i128)>, x: u64| -> Result<i128, Res> {
        let Some((t, total, at)) = r else { return Ok(0) };
        let dt = x.checked_sub(t).ok_or(Res::Internal("A(x) from a record after x"))?;
        total.checked_mul(i128::from(dt)).and_then(|v| v.checked_add(at)).ok_or(Res::Internal("an entry's score past int128"))
    };
    let a_d = a_of(history_search(ex, id, first, next, i128::from(d), false)?, d)?;
    let from = i128::from(d) - i128::from(lock);
    let rf = history_search(ex, id, first, next, from, false)?;
    let a_from = match rf { Some(_) => a_of(rf, u64::try_from(from).map_err(|_| Res::Internal("D - L below 0"))?)?, None => 0 };
    Ok(a_d.checked_sub(a_from).ok_or(Res::Internal("an entry's score past int128"))?.div_euclid(i128::from(lock)))
}

/// `count::settle_step` past the opening, with entries (`decisions/count.rs`, official 0.31.18; the 0x609 handler is `handlers/settlement.rs`): at most `max_entries` scoring units over the decision's
/// DecisionEntryAt (0610) list from the Result's `next`, each reading the entry (0603) and its retained history (0604), then the closing unit (every kept entry leaves as WINNER, rank 1.., the Result DECIDED
/// and final, the schedule step) once `next` has reached `activeEntries`; a pass that stops short writes the Result as COUNTING (stage 1) with the kept list and `next`.
#[allow(clippy::too_many_arguments)]
fn settle_with_entries(ex: &mut Exec, dec: &B32, mut dv: Vec<u8>, v: &View, rk: Vec<u8>, occ: u32, at_d: u64, n_units: u32, height: u64, now: u64) -> R {
    let (_, unit_price, close_price) = settle_limits(TABLE2_N);
    let active = v.entry_count(&dv);
    let w = usize::from(v.winners_per_result(&dv));
    let lock = v.time_lock(&dv);
    let mut r = match ex.get(&rk) { Some(b) => ResultRecord::dec(b).ok_or(Res::State("060a value"))?, None => settle_counting(occ) };
    let mut units = 0u32;
    while r.next < active && units < n_units {
        ex.meter_add(unit_price)?;
        let eid = ex.get(&key(0x0610, &[dec, &r.next.to_be_bytes()])).and_then(|b| Rd::val(b)?.b32()).ok_or(Res::State("a DecisionEntryAt entry below activeEntries is absent"))?;
        let ev = ex.get(&key(0x0603, &[&eid])).cloned().ok_or(Res::State("an ACTIVE entry's Entry is absent"))?;
        let ew = EntryView::parse(&ev)?;
        let sc = entry_score(ex, &eid, ew.hist_start, ew.hist_count, at_d, lock)?;
        let (o, u64at, u32at) = (ew.oa, |o: usize| u64::from_be_bytes(ev[o..o + 8].try_into().unwrap()), |o: usize| u32::from_be_bytes(ev[o..o + 4].try_into().unwrap()));
        let c = Winner { entry: eid, w8: 0, score: sc, w64a: u64at(o + 41), w64b: u64at(o + 49), w32: u32at(o + 57) };
        let at = r.winners.iter().take_while(|k| ranks_above(k, &c)).count();
        if at < w { r.winners.insert(at, c); r.winners.truncate(w); }
        r.next += 1;
        units += 1;
    }
    if r.next == active {
        ex.meter_add(close_price)?;
        let mut ranked = vec![];
        for (i, wn) in r.winners.clone().into_iter().enumerate() {
            let rank = u8::try_from(i + 1).map_err(|_| Res::Internal("more than 255 winners"))?;
            let ek = key(0x0603, &[&wn.entry]);
            let mut ev = ex.get(&ek).cloned().ok_or(Res::State("a kept entry's Entry is absent"))?;
            let oa = entry_off_active(&ev).ok_or(Res::State("0603 value does not have the 0x604 layout"))?;
            let (dk, ndv) = entry_leave_writes(ex, &wn.entry, &ev)?;
            ex.put(dk, ndv);
            ev[oa] = 2; // WINNER
            let ver = u32::from_be_bytes(ev[ENTRY_OFF_VERSION..ENTRY_OFF_VERSION + 4].try_into().unwrap()).checked_add(1).ok_or(Res::Internal("an entry's version past 2^32"))?;
            ev[ENTRY_OFF_VERSION..ENTRY_OFF_VERSION + 4].copy_from_slice(&ver.to_be_bytes());
            ev[oa + 81..oa + 89].copy_from_slice(&at_d.to_be_bytes()); // resultTime
            ev[oa + 89] = rank;
            ex.put(ek, ev);
            ranked.push(Winner { w8: rank, ..wn });
        }
        // the closing unit keeps `next` (= activeEntries scored): the real Result of 71,549 holds 27 there (`count.rs` sets only status, winners, outcomeHash, settledHeight and stage)
        r = ResultRecord { status: RESULT_DECIDED, winners: ranked, outcome_hash: v.outcome_hash(&dv), settled_height: height, stage: STAGE_FINAL, ..r };
        // the decision as the leaves left it
        dv = ex.get(&key(0x0601, &[dec])).cloned().ok_or(Res::State("0601 of the decision"))?;
        v.schedule_step(&mut dv, height, now)?;
        ex.put(rk, r.enc());
        ex.put(key(0x0601, &[dec]), dv);
        return Ok(());
    }
    ex.put(rk, r.enc());
    ex.put(key(0x0601, &[dec]), dv);
    Ok(())
}
