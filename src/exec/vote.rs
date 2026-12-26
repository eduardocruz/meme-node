//! 0x606 VOTE_SET (spec EXECUTOR-0604-0605-0606 section 4; 0.29.0 `decisions::vote::set` 0x1033c39f0, `entry::change`, `votes::{budget_create, budget_store, remove}`; [BIN]) and the
//! 0601 DecisionConfig reader the three decision ops (0x604, 0x605, 0x606) share.
//!
//! Paths the spec leaves open (section 8) stop with a named `Res::Gap` (or a note, where the value is a model of the spec) instead of a guess; `docs/EXECUTOR.md` lists them:
//! the per-block ordinal counter (8.4), the walk retry (8.2), `prune` deletes (8.3), a non-zero vote GroupRef (8.6), `vote::approve` of a kind-2 decision (8.7).
use super::decisions::*;
use super::rec::*;
use super::series::{View, CFG_MAX_WINNERS, CFG_THRESHOLD, SLOT_OCCURRENCE, SLOT_STATUS, CFG_FIRST_RESULT, CFG_GAPS, CFG_KIND, CFG_MAX_ENTRIES_AUTHOR, CFG_TIME_LOCK, DEC_BASE_LEN, DEC_CONFIG_AT, SLOT_DUE, SLOT_ENDED_HEIGHT, SLOT_ENTRY_COUNT, SLOT_PHASE};
use super::r7::{Get, Scan};
use super::submission::{DEC_OFF_SUBMIT_GROUP, DEC_OFF_VERSION};
use super::{fail, Body, Exec, Res, R};
use crate::hash::B32;

/// The fields of a 0601 value the three ops read (V75.2 table; offsets are absolute: header 4 + slots, config at 115; `cs` = 32 with a creditor shifts every config field after it, `8 g` every one after the gaps).
#[derive(Clone, Debug)]
pub struct DecView {
    /// slot shift after the config: 8 g + creditor bytes
    pub s: usize,
    pub version: u32,
    pub wave: B32,
    pub status: u8,
    pub submit_group: (B32, u32),
    pub vote_group: (B32, u32),
    pub kind: u8,
    pub credit_source: u8,
    /// config `credit_param` wire bytes c+2..c+34 [INF: the b32 the credit reads as its rating category; V96 8.4 names it "config +0x18 (b32)" in the binary's struct, and the wire has no other b32 there]
    pub credit_param: B32,
    /// config `creditor`: the optional b32 after the one-byte presence flag at c+34 (the `cs` = 32 bytes)
    pub creditor: Option<B32>,
    /// config `credit_scope` (1: the budget spent counts, 2: each vote alone) [INF: this is the "budget scope" the VoteSet body names]
    pub scope: u8,
    pub min_vote: i64,
    pub max_vote: i64,
    pub per_entry_cap: u64,
    pub part_start: u64,
    pub part_end: u64,
    pub vote_start: u64,
    pub vote_end: u64,
    pub first_result: u64,
    pub time_lock: u64,
    pub max_per_author: u8,
    pub due: u64,
    pub disposition: u8,
    pub entry_count: u32,
    pub ended_height: u64,
    /// config `threshold` (wire c+157+s, i64) and `max_winners` (c+173+s, u32; 0 = unlimited) and the decision's `nextOccurrence` (slot 292+s, u32): what `vote::approve` reads [BIN V96 8.7]
    pub threshold: i64,
    pub max_winners: u32,
    pub next_occurrence: u32,
}
pub fn be64(v: &[u8], o: usize) -> Result<u64, Res> { Ok(u64::from_be_bytes(v.get(o..o + 8).ok_or(Res::State("0601 value too short"))?.try_into().unwrap())) }
pub fn be32(v: &[u8], o: usize) -> Result<u32, Res> { Ok(u32::from_be_bytes(v.get(o..o + 4).ok_or(Res::State("0601 value too short"))?.try_into().unwrap())) }
fn b32at(v: &[u8], o: usize) -> Result<B32, Res> { Ok(v.get(o..o + 32).ok_or(Res::State("0601 value too short"))?.try_into().unwrap()) }
fn u8at(v: &[u8], o: usize) -> Result<u8, Res> { v.get(o).copied().ok_or(Res::State("0601 value too short")) }
impl DecView {
    pub fn parse(dv: &[u8]) -> Result<DecView, Res> {
        let vw = View::of(dv).ok_or(Res::State("0601 value size is not 355 + 8 g (+ 32 with a creditor)"))?;
        let (cs, s) = (vw.cs, vw.s);
        let c = DEC_CONFIG_AT;
        let before = |o: usize| c + o + cs; // a config field between the creditor and the gaps list
        Ok(DecView {
            s,
            version: be32(dv, DEC_OFF_VERSION)?,
            wave: b32at(dv, 4)?,
            status: u8at(dv, DEC_OFF_STATUS)?,
            submit_group: (b32at(dv, DEC_OFF_SUBMIT_GROUP)?, be32(dv, DEC_OFF_SUBMIT_GROUP + 32)?),
            vote_group: (b32at(dv, DEC_OFF_SUBMIT_GROUP + 36)?, be32(dv, DEC_OFF_SUBMIT_GROUP + 68)?),
            kind: u8at(dv, c + CFG_KIND)?,
            credit_source: u8at(dv, c + 1)?,
            credit_param: b32at(dv, c + 2)?,
            creditor: if cs == 32 { Some(b32at(dv, c + 35)?) } else { None },
            scope: u8at(dv, before(35))?,
            min_vote: be64(dv, before(37))? as i64,
            max_vote: be64(dv, before(45))? as i64,
            per_entry_cap: be64(dv, before(53))?,
            part_start: be64(dv, before(61))?,
            part_end: be64(dv, before(69))?,
            vote_start: be64(dv, before(77))?,
            vote_end: be64(dv, before(85))?,
            first_result: be64(dv, c + CFG_FIRST_RESULT + cs)?,
            time_lock: be64(dv, c + CFG_TIME_LOCK + s)?,
            max_per_author: u8at(dv, c + CFG_MAX_ENTRIES_AUTHOR + s)?,
            due: be64(dv, SLOT_DUE + s)?,
            disposition: u8at(dv, SLOT_PHASE + s)?,
            entry_count: be32(dv, SLOT_ENTRY_COUNT + s)?,
            ended_height: be64(dv, SLOT_ENDED_HEIGHT + s)?,
            threshold: be64(dv, c + CFG_THRESHOLD + s)? as i64,
            max_winners: be32(dv, c + CFG_MAX_WINNERS + s)?,
            next_occurrence: be32(dv, SLOT_OCCURRENCE + s)?,
        })
    }
    pub fn off_count(&self) -> usize { SLOT_ENTRY_COUNT + self.s }
    pub fn off_ended(&self) -> usize { SLOT_ENDED_HEIGHT + self.s }
    /// "history on": `entry::change` writes the 0604 history rows iff the decision is kind 1 with a first result [BIN, V93.2].
    pub fn history(&self) -> bool { self.kind == 1 && self.first_result != 0 }
    /// kind 1 with a first result and the decision closing: status 4 with disposition 2, or status 2 and the due time reached [BIN, V66.1 step 5 / V57.4].
    pub fn pending(&self, now: u64) -> bool { self.history() && ((self.status == 4 && self.disposition == 2) || (self.status == 2 && now >= self.due)) }
    /// participation window: closed when start > now, or end != 0 and now > end.
    pub fn in_participation(&self, now: u64) -> bool { !(self.part_start > now || (self.part_end != 0 && now > self.part_end)) }
    pub fn in_voting(&self, now: u64) -> bool { !(self.vote_start > now || (self.vote_end != 0 && now > self.vote_end)) }
}
const _: () = { let _ = (DEC_BASE_LEN, CFG_GAPS); };

/// The 0603 entry fields `entry::change` / the vote checks read, by value offset (the cid length moves everything after it).
#[derive(Clone, Debug)]
pub struct EntryView { pub decision: B32, pub active: u8, pub total: i128, pub integral: i128, pub last_time: u64, pub hist_start: u32, pub hist_count: u32, pub oa: usize }
impl EntryView {
    pub fn parse(ev: &[u8]) -> Result<EntryView, Res> {
        let oa = entry_off_active(ev).ok_or(Res::State("0603 value does not have the 0x604 layout"))?;
        let i128at = |o: usize| -> Result<i128, Res> { Ok(i128::from_be_bytes(ev.get(o..o + 16).ok_or(Res::State("0603 short"))?.try_into().unwrap())) };
        Ok(EntryView {
            decision: ev[ENTRY_OFF_DECISION..ENTRY_OFF_DECISION + 32].try_into().unwrap(),
            active: ev[oa],
            total: i128at(oa + 1)?,
            integral: i128at(oa + 17)?,
            last_time: be64(ev, oa + 33)?,
            hist_start: be32(ev, oa + 61)?,
            hist_count: be32(ev, oa + 65)?,
            oa,
        })
    }
}
fn put_u64(v: &mut [u8], o: usize, x: u64) { v[o..o + 8].copy_from_slice(&x.to_be_bytes()); }
fn put_u32(v: &mut [u8], o: usize, x: u32) { v[o..o + 4].copy_from_slice(&x.to_be_bytes()); }
fn put_i128(v: &mut [u8], o: usize, x: i128) { v[o..o + 16].copy_from_slice(&x.to_be_bytes()); }

/// 0604 EntryHistoryAt: key `0604 | entryId | BE32 index`, value t u64, totalAfter i128, integralAt i128 (44 bytes with the header).
pub fn hist_key(eid: &B32, idx: u32) -> Vec<u8> { key(0x0604, &[eid, &idx.to_be_bytes()]) }
pub fn hist_value(t: u64, total: i128, integral: i128) -> Vec<u8> { W::rec(0x0604).u64(t).u128(total as u128).u128(integral as u128).done() }

/// The room flag of `vote::set` (V91.3, [BIN 0x1033c4292..0x1033c43cf]): 0 = the credit is read (|new| > |old|, or both non-zero with the sign flipped), 1 = not.
pub fn room_flag(new: i64, old: i64) -> u8 {
    let grows = new.unsigned_abs() > old.unsigned_abs();
    let flips = new != 0 && old != 0 && (new < 0) != (old < 0);
    if grows || flips { 0 } else { 1 }
}

/// `vote::reducing` (0x1033c66d0, V95 [BIN]): the singleton 0611 job row exists and its first b32 is the voter and its second the decision; nothing else of the job is read and no read is metered.
pub fn reducing(ex: &Exec, voter: &B32, dec: &B32) -> bool {
    ex.get(&key(0x0611, &[])).and_then(|v| { let mut r = Rd::val(v)?; Some(r.b32()? == *voter && r.b32()? == *dec) }).unwrap_or(false)
}

/// `budget_store`: f1 != 0 puts the row; f1 == 0 leaves the list (when f3 is a slot) and removes it.
fn store_budget(ex: &mut Exec, bk: &[u8], b: &VoterBudget) -> R {
    if b.f1 != 0 { ex.put(bk.to_vec(), b.enc()); return Ok(()); }
    if b.f3 != u32::MAX { leave_list(ex, b.f3)?; }
    ex.del(bk);
    Ok(())
}

/// 0x606 `decisions::vote::set` (spec 4.1 order, 4.2 writes). The voter is the tx principal.
pub fn vote_set(ex: &mut Exec, b: &Body) -> R {
    let (dec_id, eid) = (b.b32("decisionId"), b.b32("entryId"));
    let new = b.i("amount") as i64;
    let voter = ex.ctx.principal;
    let (now, height) = (ex.ctx.now_ms, ex.ctx.height);
    // 1. a vote reduction under way
    if reducing(ex, &voter, &dec_id) { return fail(0x261c, 0); }
    // 2. the decision
    let dk = key(0x0601, &[&dec_id]);
    let dv = ex.get(&dk).cloned().ok_or(Res::Fail(0x1002, 0x10000))?;
    let d = DecView::parse(&dv)?;
    // 3. the vote row and the entry (an entry of another decision counts as absent)
    let vk = vote_key(&voter, &dec_id, &eid);
    let mut vote = match ex.get(&vk) { Some(v) => Some(vote_dec(v).ok_or(Res::State("0607 value"))?), None => None };
    let old = vote.map(|v| v.0).unwrap_or(0);
    let mut walk_released = 0u64;
    let ek = key(0x0603, &[&eid]);
    let entry = match ex.get(&ek) { Some(v) => { let e = EntryView::parse(v)?; (e.decision == dec_id).then_some(e) } None => None };
    let entry_active = entry.as_ref().map(|e| e.active == ENTRY_ACTIVE).unwrap_or(false);
    // 4. the removal bypass: skips checks 5, 8 and 10
    let bypass = vote.is_some() && new == 0 && (matches!(d.status, 3 | 4) || !entry_active);
    if d.status != 2 && !bypass { return fail(0x2606, 0x10000); }
    if u128::from(d.version) != b.u("expectedConfigVersion") { return fail(0x1001, 0x20000); }
    if u128::from(d.scope) != b.u("budgetScope") { return fail(0x260e, 0x60000); }
    if !bypass {
        if d.pending(now) { return fail(0x2601, 0x10000); }
        if !d.in_voting(now) { return fail(0x2602, 0x10000); }
    }
    let Some(entry) = entry else { return fail(0x2616, 0x30000) };
    if entry.active != ENTRY_ACTIVE && !bypass { return fail(0x2609, 0x30000); }
    // 11. room flag, 12. eligibility and credit freshness (flag 0 only)
    let flag = room_flag(new, old);
    if flag == 0 {
        // 8.6 settled statically (0.29.0): `VoteInputs::member` 0x103256170 is one `jmp Reader::is_member` (r9d = 0), the same code as `SubmitInputs::member`, and `vote::set` passes the Decision's
        // GroupRef at +0x160 (value offset 79) with the voter: the read model of the submit group (V63) applies unchanged; a zero GroupRef is a member with no read.
        let (vg, vv) = d.vote_group;
        let voter_p = voter;
        if !super::submission::is_member(ex, &vg, vv, &voter_p, &|_e: &Exec| String::new())? { return fail(0x260a, 0x10000); }
        if matches!(d.credit_source, 1 | 3) {
            let day = ex.ctx.day();
            let stale = ex.meta_cycle().map(|c| u64::from(c) + 2 < day).unwrap_or(false);
            if stale { return fail(0x2614, 0); }
        }
    }
    // 13. priorVoteVersion
    if b.u("priorVoteVersion") != u128::from(vote.map(|v| v.1).unwrap_or(0)) { return fail(0x1001, 0x50000); }
    // 14. the budget row
    let bk = budget_key(&dec_id, &voter);
    let mut bud = match ex.get(&bk) { Some(v) => Some(VoterBudget::dec(v).ok_or(Res::State("0609 value"))?), None => None };
    // V97 [BIN]: the removal bypass (a vote exists, amount 0, decision status 3/4 or the entry inactive) is `votes::release` + `budget_store` + `charge_walk(0, 1)` = 12,600: no `entry::change`
    // (no 0603 / 0604 write) and no ordinal increment
    if bypass {
        let (_, _, idx) = vote.ok_or(Res::State("0607"))?;
        let mut b0 = bud.take().ok_or(Res::State("0609 of a voter with a vote"))?;
        let len = b0.f1;
        super::decisions::release_at(ex, &voter, &dec_id, &mut b0, idx, &eid, len)?;
        let w = super::decisions::work_words(super::decisions::TABLE2_N, super::decisions::TABLE2_M);
        ex.meter_add(super::decisions::release_walk_charge(0, 1, &w))?;
        store_budget(ex, &bk, &b0)?;
        return Ok(());
    }
    // 15. amount checks (not for a removal)
    if new != 0 {
        if new < 0 && d.min_vote >= 0 { return fail(0x2604, 0x40000); }
        if new < d.min_vote || new > d.max_vote { return fail(0x260c, 0x40000); }
        if d.per_entry_cap != 0 && new.unsigned_abs() > d.per_entry_cap { return fail(0x260b, 0x40000); }
        // 16. `Room::test` (flag 0 only): the credit read is N metered reads, N = the voter's bound wallets (V90.9)
        if flag == 0 {
            // V92: only credit source 1, or 3 with ptdh on, meters 3,700 x N bound wallets (N = 0103 rows); every other source reads nothing (supersedes the "constant 3" of spec 8.1)
            let bound = super::member::bound_wallets(ex, &voter);
            let n = bound.len() as u64;
            let base_meter = if d.credit_source == 1 || (d.credit_source == 3 && ex.ctx.rules.ptdh) { vote_set_credit_meter(new, old, n) } else { 0 };
            // Rule 10, block 55,122 (header RU 241,500 vs the model's 237,800: +3,700 = one metered read) is the one known gap; run 44 showed that the first fit (one more read when the credit meters
            // at all) never fired there, so the decision's credit source or the vote is not on that path. Default 1 (run 45: the 14 source-1 votes of 55,122..56,041 all showed +3,700 with ptdh wrongly false; the one source-4 vote matched; fixed: ptdh is on from rule 10); the sweep (scripts/sweep_ru.sh) tries the modes against every 0x606 of
            // 54,978..57,973: 1 = +3,700 when the credit read meters (source 1 / 3, vote grows or flips); 2 = +3,700 for every non-removal vote at ptdh; 3 = +3,700 for a first vote (old == 0)
            // at ptdh; 4 = +3,700 when the vote grows or flips (any source). EXEC_VOTE_TRACE=1 prints every vote's features.
            let mode = std::env::var("EXEC_VOTE_EXTRA_MODE").ok().and_then(|v| v.parse::<u32>().ok()).unwrap_or(1);
            let grows = new.unsigned_abs() > old.unsigned_abs() || (old != 0 && (new < 0) != (old < 0));
            let extra = if !ex.ctx.rules.ptdh { 0 } else { match mode { 1 if base_meter != 0 => 3_700, 2 => 3_700, 3 if old == 0 => 3_700, 4 if grows => 3_700, _ => 0 } };
            if std::env::var("EXEC_VOTE_TRACE").is_ok() {
                eprintln!("[vote-trace] h={height} src={} scope={} old={old} new={new} n_wallets={n} base_meter={base_meter} extra={extra} mode={mode} spent={} votes={} ptdh={} voter={} wallets={:?}", d.credit_source, d.scope, bud.as_ref().map(|x| x.f0).unwrap_or(0), bud.as_ref().map(|x| x.f1).unwrap_or(0), ex.ctx.rules.ptdh, hex::encode(&voter[..4]), bound.iter().map(|a| hex::encode(&a[..4])).collect::<Vec<_>>());
            }
            // From the pTDH row a source-1 credit is read as `ptdh::credit::credit` reads it (`ptdh_credit` below): the PtdhHolder (one read, the +3,700 fitted above), then Out / In records only as far as `need`
            // requires. `extra` is replaced by those exact reads for that case.
            let ptdh_src1 = ex.ctx.rules.ptdh && d.credit_source == 1;
            let credit_meter = base_meter + if ptdh_src1 { 0 } else { extra };
            // REP credit (source 4), official `decisions::credit::credit`: no creditor the 0704 RatingTotal (target kind 1, the voter, matter 1, category = creditParam) sum, else the creditor's 0701 Rating value
            // (creditor, matter 1, target kind 1, the voter, creditParam); absent reads 0 and a value below 0 counts as 0. It reads state only (no TDH list), so it is exact here (block 71,499: credit 1 refuses
            // spent + 1 > credit under DECISION scope, the walk releases the dead entry's vote).
            let rep_credit: Option<i128> = if d.credit_source == 4 {
                let k = match d.creditor {
                    Some(c) => key(0x0701, &[&c, &[1], &[1], &voter, &d.credit_param]),
                    None => key(0x0704, &[&[1], &voter, &[1], &d.credit_param]),
                };
                let val: i128 = match (d.creditor.is_some(), ex.get(&k)) {
                    (_, None) => 0,
                    (true, Some(r)) => Rating::dec(r).map(|r| r.value as i128).ok_or(Res::State("0701 of the creditor"))?,
                    (false, Some(r)) => Total::dec(r).map(|t| t.sum).ok_or(Res::State("0704 rating total"))?,
                };
                Some(val.max(0))
            } else { None };
            let (an, ao) = (i128::from(new.unsigned_abs()), i128::from(old.unsigned_abs()));
            let (an0, ao0) = (an, ao);
            let mut pt_reads = 0u64;
            let need0 = if d.scope == 2 { an0 } else { (bud.as_ref().map(|x| x.f0).unwrap_or(0) as i128 - ao0 + an0).max(0) };
            let tdh_cap = if d.credit_source == 1 && base_meter != 0 { ex.ctx.hooks.rating_cap.or_else(|| ex.tdh_cap(&voter)) } else { None };
            let pt_credit: Option<i128> = match tdh_cap {
                Some(t) if ptdh_src1 => { let (c, r) = ptdh_credit(ex, &voter, &d.wave, &dec_id, t, need0 as u128)?; pt_reads = r; Some(c.min(i128::MAX as u128) as i128) }
                Some(t) => Some(t.min(i128::MAX as u128) as i128),
                None => None,
            };
            let credit: Option<i128> = match pt_credit.map(|c| c as u128).or(ex.ctx.hooks.rating_cap) { Some(c) => Some(c.min(i128::MAX as u128) as i128), None if rep_credit.is_some() => rep_credit, None if ex.ctx.hooks.cap_unchecked => { ex.note("0x606: the credit value (cap) is unknown: the 0x2603 room test is skipped"); None } None => return Err(Res::Gap("0x606: the credit value needs the rating_cap hook")) };
            // V95 [BIN `Room::test` 0x1033c54a0]: (a) the credit read FIRST (charged even when the test then refuses: a 0x2603 and a 0x260d refusal both pay it), (b) the room test, (c) the votes limit
            // The Watcher holds no day list for the day of the vote (`day_roll::held_cap` is None): the exact path reads nothing past the PtdhHolder it cannot size, so the fitted +3,700 (the holder read,
            // run 45: block 54,978 real RU 233,700) stays; with a held list the exact reads replace it.
            let credit_meter = if ptdh_src1 && tdh_cap.is_none() { credit_meter + extra } else { credit_meter };
            ex.meter_add(credit_meter + pt_reads * 3_700)?;
            loop {
                let spent = bud.as_ref().map(|x| x.f0).unwrap_or(0) as i128;
                let mut refusal: Option<(u16, u32)> = None;
                if let Some(credit) = credit {
                    let ok = if d.scope == 2 { an <= credit } else { spent - ao + an <= credit };
                    if !ok { refusal = Some((0x2603, 0x40000)); }
                }
                if refusal.is_none() && old == 0 && u64::from(bud.as_ref().map(|x| x.f1).unwrap_or(0)) >= ex.ctx.rules.max_votes_per_voter { refusal = Some((0x260d, 0)); }
                let Some((code, detail)) = refusal else { break };
                // the walk retry (0x1033c4993..0x1033c4aaa): the budget row exists and endedHeight >= its mark f2, for a 0x260d refusal and for a 0x2603 refusal under scope 1 with the credit alone sufficient
                let gate = bud.as_ref().map(|x| d.ended_height >= x.f2).unwrap_or(false) && (code == 0x260d || (d.scope == 1 && credit.map(|c| an <= c).unwrap_or(false)));
                if !gate { return fail(code, detail); }
                if !ex.ctx.hooks.walk_retry {
                    return Err(Res::Gap("0x606: Room::test refused 0x2603 / 0x260d with endedHeight >= budget f2: the walk retry (`votes::walk`, `charge_walk`, a second Room::test) is switched off (Hooks::walk_retry = false; on by default since V97, docs/EXECUTOR.md Update 9)"));
                }
                // `votes::walk` then `charge_walk` (examined x w0 + released x w1) then the test again; the walk sets f2 := height when it covered the whole list, which ends the loop on the next gate test
                let b0 = bud.as_mut().unwrap();
                let f2_before = b0.f2;
                let (examined, released) = super::decisions::walk_release(ex, &voter, &dec_id, b0, d.status, ex.ctx.rules.max_votes_per_voter, Some(height))?;
                walk_released += released;
                if released == 0 && bud.as_ref().map(|x| x.f2) == Some(f2_before) { return Err(Res::Gap("0x606: the walk retry made no progress (the binary repeats it until the meter runs out: 0x1009); not modelled")); }
                let w = super::decisions::work_words(super::decisions::TABLE2_N, super::decisions::TABLE2_M);
                ex.meter_add(super::decisions::release_walk_charge(examined, released, &w))?;
                // the walk may have moved this voter's own vote to another index
                vote = match ex.get(&vk) { Some(v) => Some(vote_dec(v).ok_or(Res::State("0607 value"))?), None => None };
            }
        }
    }
    // 17. nothing changes
    if new == old {
        // [BIN 0x1033c4a67] a walk that released something is persisted by `budget_store` even when the vote itself does not change
        if walk_released != 0 { if let Some(b0) = bud { store_budget(ex, &bk, &b0)?; } }
        return Ok(());
    }
    // ---- writes (4.2) ----
    let mut ev = ex.get(&ek).cloned().ok_or(Res::State("0603"))?;
    // 1. entry::change
    entry_change(ex, &eid, &ek, ev, &entry, &d, old, new, now, height)?;
    // 2. budget_create
    let existed = bud.is_some();
    let mut bd = match bud {
        Some(x) => x,
        None => {
            let mut sc = ex.get(&scan_key()).and_then(|v| scan_dec(v)).ok_or(Res::State("0612 vote scan record"))?;
            let slot = sc.0;
            ex.put(voter_at_key(slot), W::rec(0x060f).raw(&voter).raw(&dec_id).done());
            sc.0 = slot.checked_add(1).ok_or(Res::Internal("voter list overflow"))?;
            ex.put(scan_key(), scan_value(sc));
            VoterBudget { f0: 0, f1: 0, f2: height, f3: slot, f4: 0 }
        }
    };
    // 3. spent and peak
    bd.f0 = bd.f0.checked_sub(old.unsigned_abs()).ok_or(Res::Internal("budget spent underflow"))?.checked_add(new.unsigned_abs()).ok_or(Res::Internal("budget spent overflow"))?;
    bd.f4 = bd.f4.max(new.unsigned_abs());
    // 4. the vote row and its index
    if old != 0 && new == 0 {
        let (_, _, index) = vote.unwrap();
        let last = bd.f1.checked_sub(1).ok_or(Res::State("0609 live votes 0 with a vote row"))?;
        ex.del(&vk);
        if index < last {
            let moved: B32 = ex.get(&vote_at_key(&voter, &dec_id, last)).and_then(|v| Rd::val(v)?.b32()).ok_or(Res::State("060e last row"))?;
            ex.put(vote_at_key(&voter, &dec_id, index), W::rec(0x060e).raw(&moved).done());
            let (ma, mv, _) = ex.get(&vote_key(&voter, &dec_id, &moved)).and_then(|v| vote_dec(v)).ok_or(Res::State("0607 of the moved vote"))?;
            ex.put(vote_key(&voter, &dec_id, &moved), vote_value(ma, mv, index));
        }
        ex.del(&vote_at_key(&voter, &dec_id, last));
        bd.f1 = last;
    } else if old != 0 {
        let (_, _, index) = vote.unwrap();
        ex.put(vk, vote_value(new, height, index));
    } else {
        let i = bd.f1;
        ex.put(vk, vote_value(new, height, i));
        ex.put(vote_at_key(&voter, &dec_id, i), W::rec(0x060e).raw(&eid).done());
        bd.f1 = i.checked_add(1).ok_or(Res::Internal("live votes overflow"))?;
    }
    // 5. budget_store
    if bd.f1 != 0 {
        ex.put(bk, bd.enc());
    } else {
        if bd.f3 != u32::MAX { leave_list(ex, bd.f3)?; }
        if existed { ex.del(&bk); }
    }
    // 6. a kind-2 decision runs `vote::approve`
    if d.kind == 2 { return approve(ex, &eid, &dec_id); }
    Ok(())
}

/// `vote::approve` 0x1033c5620 (kind 2; V96 8.7 [BIN]): entry total < threshold or the winners cap reached: nothing. Else `Meter::add(w2 = 18,500)`, `nextResultTime == u64::MAX` is an internal error,
/// `resultTime = max(nextResultTime + 1, now)`; then `entry::leave(reason 2)` (active byte 2, version + 1), put 0603, put 060a at (decision, resultTime) {occurrence = the OLD nextOccurrence, status 2 decided,
/// stage 3, origin 1, pauseId 0, one winner row (u8 = 1, score = the entry total, Entry w88 / w90 / wc4)}, nextOccurrence + 1, nextResultTime := resultTime, status 3 iff the new nextOccurrence == max_winners
/// (never for 0), put 0601. **Gaps kept named, both words 0:** the 060a `pauseId`-adjacent count word and the `next` word (V96 5: which zero word is which is [INF]; no kind-2 decision exists on chain),
/// so `next` is written 0 and `pause_id` 0; the entryCount / endedHeight that `entry::leave` changes are merged into the one final 0601 put [INF: the spec lists both under leave and the last put as the decision's].
pub const APPROVE_NEXT_WORD_IS_ZERO: &str = "vote::approve 060a: the u32 words `pauseId`/`next` are both 0 (V96 5: which is count and which is next is [INF], no kind-2 decision on chain)";
/// Probe knobs of `vote::approve` (docs/EXECUTOR.md 14zg). Every field is false / None in the modelled behaviour; `EXEC_APPROVE_*` set them from the environment (`Hooks::approve` overrides, for tests).
/// They exist because block 56,401 is the first approval on chain (the 0.29.0 binary was read, the rule-10 validator was not) and its state root is the only data: one Mac replay per setting names the reading
/// that reproduces the header root (`scripts/sweep_run48.sh`).
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct ApproveOpts {
    /// `EXEC_APPROVE_OFF=1`: the vote only, no approval (tells whether the approval is the diverging part at all).
    pub off: bool,
    /// `EXEC_APPROVE_0605=keep|delete`: the author's 0605 count row when the approved entry was the author's last one (default: the rule's reading, delete from rule 9).
    pub zero_0605: Option<bool>,
    /// `EXEC_APPROVE_SETTLED=now`: the 060a settledHeight is the block time in ms (default: the height, [BIN 0.29.0 rcx = ctx + 8]).
    pub settled_now: bool,
    /// `EXEC_APPROVE_KEY=now`: the 060a key time is `now` (default: max(nextResultTime + 1, now)).
    pub key_now: bool,
    /// `EXEC_APPROVE_WORDS=zero`: the winner row's three entry words (stamp time, height, ordinal) are 0 (default: the entry's words after this vote's `entry::change`).
    pub zero_words: bool,
    /// `EXEC_APPROVE_ENDED=keep`: the decision's endedHeight is not touched by the approval (default: `entry::leave` stores the height).
    pub keep_ended: bool,
    /// `EXEC_APPROVE_OCC=new`: the 060a occurrence is the NEW nextOccurrence (default: the old one).
    pub occ_new: bool,
}
impl ApproveOpts {
    pub fn from_env() -> ApproveOpts {
        let e = |n: &str| std::env::var(n).ok();
        ApproveOpts {
            off: e("EXEC_APPROVE_OFF").is_some(),
            zero_0605: match e("EXEC_APPROVE_0605").as_deref() { Some("keep") => Some(false), Some("delete") => Some(true), _ => None },
            settled_now: e("EXEC_APPROVE_SETTLED").as_deref() == Some("now"),
            key_now: e("EXEC_APPROVE_KEY").as_deref() == Some("now"),
            zero_words: e("EXEC_APPROVE_WORDS").as_deref() == Some("zero"),
            keep_ended: e("EXEC_APPROVE_ENDED").as_deref() == Some("keep"),
            occ_new: e("EXEC_APPROVE_OCC").as_deref() == Some("new"),
        }
    }
}
fn approve(ex: &mut Exec, eid: &B32, dec_id: &B32) -> R {
    let opts = ex.ctx.hooks.approve.unwrap_or_else(ApproveOpts::from_env);
    let ek = key(0x0603, &[eid]);
    let dk = key(0x0601, &[dec_id]);
    let ev = ex.get(&ek).cloned().ok_or(Res::State("0603 of the voted entry"))?;
    let dv = ex.get(&dk).cloned().ok_or(Res::State("0601 of the voted decision"))?;
    let (d, entry) = (DecView::parse(&dv)?, EntryView::parse(&ev)?);
    let (now, height) = (ex.ctx.now_ms, ex.ctx.height);
    if std::env::var("EXEC_VOTE_TRACE").is_ok() {
        // numbers only: what the approval decides on (no ids)
        eprintln!("[approve-trace] h={height} kind={} threshold={} total={} max_winners={} next_occurrence={} due={} entry_count={} status={} ended_height={} opts={:?}", d.kind, d.threshold, entry.total, d.max_winners, d.next_occurrence, d.due, d.entry_count, d.status, d.ended_height, opts);
    }
    if opts.off { return Ok(()); }
    if entry.total < i128::from(d.threshold) { return Ok(()); }
    if d.max_winners != 0 && d.next_occurrence >= d.max_winners { return Ok(()); }
    ex.meter_add(work_words(TABLE2_N, TABLE2_M)[2])?;
    if d.due == u64::MAX { return Err(Res::Internal("vote::approve: nextResultTime is u64::MAX")); }
    let result_time = if opts.key_now { now } else { (d.due + 1).max(now) };
    // 1. entry::leave, reason 2 (the active byte 2)
    let (_, mut dnew) = super::decisions::entry_leave_writes_opt(ex, eid, &ev, opts.zero_0605)?;
    if opts.keep_ended { let eo = d.off_ended(); dnew[eo..eo + 8].copy_from_slice(&d.ended_height.to_be_bytes()); }
    // 2. the approved entry
    let mut ev2 = ev.clone();
    ev2[entry.oa] = 2;
    let ver = be32(&ev2, ENTRY_OFF_VERSION)?.checked_add(1).ok_or(Res::Internal("entry version overflow"))?;
    ev2[ENTRY_OFF_VERSION..ENTRY_OFF_VERSION + 4].copy_from_slice(&ver.to_be_bytes());
    // `vote::approve` also stamps the entry's `resultTime` (Option<u64>) BEFORE it calls `entry::leave` ([BIN 0.31.1 0x103471ce7 / 0x103471cee: `mov [entry + 0xa0], resultTime`, `mov byte [entry + 0xd6], 1`;
    // the same two stores sit in the 0.29.0 `approve`; `Entry::to_fields` 0x103386440 serialises 0x98 (u64), 0xa0 (u64), 0xd6 (u8) as the last three fields, after the list index]):
    // the value tail `[createdMs u64][resultTime u64][some u8]` goes from `[now][0][0]` to `[now][resultTime][1]`. The 0.29.0 read of 14zg missed it: this is the 0603 difference of block 56,401.
    let io = entry_off_index(&ev2).ok_or(Res::State("0603 value does not have the 0x604 layout"))?;
    ev2[io + 12..io + 20].copy_from_slice(&result_time.to_be_bytes());
    ev2[io + 20] = 1;
    ex.put(ek, ev2);
    // 3. the 060a row (hash = the config outcome_template_hash)
    let vw = View::of(&dv).ok_or(Res::State("0601 size"))?;
    let (w64a, w64b, w32) = if opts.zero_words { (0, 0, 0) } else { (be64(&ev, entry.oa + 41)?, be64(&ev, entry.oa + 49)?, be32(&ev, entry.oa + 57)?) };
    let w = super::result::Winner { entry: *eid, w8: 1, score: entry.total, w64a, w64b, w32 };
    let new_occ = d.next_occurrence.checked_add(1).ok_or(Res::Internal("nextOccurrence overflow"))?;
    let rec = super::result::ResultRecord { occurrence: if opts.occ_new { new_occ } else { d.next_occurrence }, status: super::result::RESULT_DECIDED, pause_id: 0, winners: vec![w], outcome_hash: vw.outcome_hash(&dv), settled_height: if opts.settled_now { now } else { height }, stage: super::result::STAGE_FINAL, next: 0, origin: super::result::ORIGIN_NATIVE };
    ex.put(super::result::result_key(dec_id, result_time), rec.enc());
    // 4. the decision
    dnew[SLOT_OCCURRENCE + d.s..SLOT_OCCURRENCE + d.s + 4].copy_from_slice(&new_occ.to_be_bytes());
    dnew[SLOT_DUE + d.s..SLOT_DUE + d.s + 8].copy_from_slice(&result_time.to_be_bytes());
    if new_occ == d.max_winners { dnew[SLOT_STATUS] = 3; }
    ex.put(dk, dnew);
    ex.note(APPROVE_NEXT_WORD_IS_ZERO);
    Ok(())
}


/// `entry::change(entry, now, newTotal)` 0x1033c94c0 [BIN]: prune, integral, total := total - old + new, the 0604 row, lastTime and (a growth outside a pending close) the (time, height, EntryOrdinal) stamp, then the put of the 0603.
/// Shared by `vote_set` and the vote scan's job step (`day_roll`, which runs it on a scratch `Exec` over the overlay).
#[allow(clippy::too_many_arguments)]
pub fn entry_change(ex: &mut Exec, eid: &B32, ek: &[u8], mut ev: Vec<u8>, entry: &EntryView, d: &DecView, old: i64, new: i64, now: u64, height: u64) -> R {
    let ek = ek.to_vec();
    let hist = d.history();
    // 8.3 `entry::prune` 0x1033c9150 [BIN 0.29.0]: at most TWO passes (the compiled code is a peeled loop with no back edge). A pass needs count - start > 1, reads the 0604 row start + 1 (`typed::get_present`,
    // no `Meter::add`: unmetered) and, when its time (the first u64) < due - timeLock (signed 128-bit), removes row start (`records::remove` = `Metered::delete`: `meter::record` with new size 0,
    // so growth 0 and no work credit) and moves start up by one. The new start is stored in the entry (0603 +61 of the value) and is what the rest of `entry::change` sees.
    let mut hist_start = entry.hist_start;
    if hist {
        for _ in 0..2 {
            if entry.hist_count.saturating_sub(hist_start) <= 1 { break; }
            let nk = hist_key(&eid, hist_start.checked_add(1).ok_or(Res::Internal("history start overflow"))?);
            let next = ex.get(&nk).ok_or(Res::State("0604 history row start + 1"))?;
            let t = Rd::val(next).and_then(|mut r| r.u64()).ok_or(Res::State("0604 value"))?;
            if i128::from(t) >= i128::from(d.due) - i128::from(d.time_lock) { break; }
            ex.del(&hist_key(&eid, hist_start));
            hist_start += 1;
        }
    }
    if now < entry.last_time { return Err(Res::Internal("entry::change: time going backwards")); }
    let integral = entry.total.checked_mul(i128::from(now - entry.last_time)).and_then(|x| entry.integral.checked_add(x)).ok_or(Res::Internal("entry integral overflow"))?;
    ex.note("0x606: the entry total is the signed sum of the votes (spec 8.7 [INF])");
    let new_total = entry.total.checked_sub(i128::from(old)).and_then(|x| x.checked_add(i128::from(new))).ok_or(Res::Internal("entry total overflow"))?;
    let (mut hist_count, mut overwritten) = (entry.hist_count, false);
    if hist {
        overwritten = now == entry.last_time && entry.hist_count > hist_start;
        let idx = if overwritten { entry.hist_count - 1 } else { entry.hist_count };
        ex.put(hist_key(&eid, idx), hist_value(now, new_total, integral));
        if !overwritten { hist_count = hist_count.checked_add(1).ok_or(Res::Internal("history count overflow"))?; }
    }
    let _ = overwritten;
    let oa = entry.oa;
    put_u64(&mut ev, oa + 33, now);
    put_i128(&mut ev, oa + 1, new_total);
    put_i128(&mut ev, oa + 17, integral);
    put_u32(&mut ev, oa + 61, hist_start);
    put_u32(&mut ev, oa + 65, hist_count);
    let ordinal = ex.ctx.hooks.entry_ordinal;
    if new_total > entry.total && !d.pending(now) {
        let Some(ord) = ordinal else { return Err(Res::Gap("0x606: the per-block ordinal counter (wc4 of the entry) is not known (spec 8.4)")) };
        put_u64(&mut ev, oa + 41, now);
        put_u64(&mut ev, oa + 49, height);
        put_u32(&mut ev, oa + 57, ord);
    }
    if let Some(o) = ordinal { ex.ctx.hooks.entry_ordinal = Some(o.wrapping_add(1)); }
    ex.put(ek, ev);
    Ok(())
}

/// Keys 0x606 reads or rewrites (a put over an existing key must find it in the prefetch, or its size would count as new): the decision, the entry and its history rows, the vote and budget rows, the voter's
/// wallets, Meta, the 0612 record and the 060f / 060e / 0607 / 0609 rows a removal or a first vote moves.
pub fn want_vote_set(get: Get, scan: Scan, who: &B32, b: &Body) -> Vec<Vec<u8>> {
    let (dec, eid) = (b.b32("decisionId"), b.b32("entryId"));
    let mut want = vec![key(0x0611, &[]), key(0x0601, &[&dec]), key(0x0603, &[&eid]), vote_key(who, &dec, &eid), budget_key(&dec, who), scan_key(), key(0x0001, &[]), key(0x0101, &[who])];
    want.extend(scan(&key(0x0103, &[who])).into_iter().map(|(k, _)| k));
    if let Some(dv) = get(&key(0x0601, &[&dec])).and_then(|v| DecView::parse(&v).ok()) {
        let (vg, vv) = dv.vote_group;
        super::r7::want_member(get, scan, &mut want, &super::r7::GRef { id: vg, ver: vv }, who);
        // REP credit (source 4): the voter's 0704 RatingTotal, or the creditor's 0701 Rating
        if dv.credit_source == 4 {
            want.push(match dv.creditor { Some(c) => key(0x0701, &[&c, &[1], &[1], who, &dv.credit_param]), None => key(0x0704, &[&[1], who, &[1], &dv.credit_param]) });
        }
    }
    if let Some(e) = get(&key(0x0603, &[&eid])).and_then(|v| EntryView::parse(&v).ok()) {
        if e.hist_count > 0 { want.push(hist_key(&eid, e.hist_count - 1)); }
        want.push(hist_key(&eid, e.hist_count));
        want.push(hist_key(&eid, e.hist_start + 1));
        want.push(hist_key(&eid, e.hist_start + 2));
        want.push(hist_key(&eid, e.hist_start));
    }
    if let Some(bd) = get(&budget_key(&dec, who)).and_then(|v| VoterBudget::dec(&v)) {
        for i in 0..bd.f1 {
            want.push(vote_at_key(who, &dec, i));
            // the release walk (`votes::walk`) reads each voted entry's 0603 (a retry after Room::test refused)
            if let Some(e) = get(&vote_at_key(who, &dec, i)).and_then(|x| x.get(4..36).map(|s| s.to_vec())) { want.extend([key(0x0607, &[who, &dec, &e]), key(0x0603, &[&e])]); }
        }
        want.push(vote_at_key(who, &dec, bd.f1));
        if bd.f3 != u32::MAX { want.push(voter_at_key(bd.f3)); }
    }
    // a kind-2 decision runs `vote::approve`: the entry leaves (0610 rows, 0605, the moved entry) and a 060a row is put (a new key: not read)
    if get(&key(0x0601, &[&dec])).and_then(|v| DecView::parse(&v).ok()).is_some_and(|d| d.kind == 2) { want.extend(want_leave(get, &eid)); }
    if let Some(sc) = get(&scan_key()).and_then(|x| scan_dec(&x)) {
        want.push(voter_at_key(sc.0));
        if sc.0 > 0 {
            want.push(voter_at_key(sc.0 - 1));
            if let Some(row) = get(&voter_at_key(sc.0 - 1)).filter(|r| r.len() == 68) {
                let (mv, md): (B32, B32) = (row[4..36].try_into().unwrap(), row[36..68].try_into().unwrap());
                want.push(budget_key(&md, &mv));
            }
        }
    }
    want
}

/// P65 section 5's pTDH credit of source 1 (official `ptdh/credit.rs` `credit`, Apache-2.0, re-expressed; P69's `SignerChange` is not defined at any rule set we hold, so T is `cap(p)` and the factor 10,000),
/// read as VOTE_SET reads it: every record one charged read (`Reader::read`, present or absent), only as far as `need` requires. `t` is `cap(p)`; the N wallet reads of `cap` are the caller's.
/// Returns the credit and the number of reads made after them (the PtdhHolder is always the first).
fn ptdh_credit(ex: &Exec, p: &B32, wave: &B32, dec: &B32, t: u128, need: u128) -> Result<(u128, u64), Res> {
    use crate::ptdh_row::{Holder, KEY_DECISION, KEY_WAVE};
    let mut reads = 1u64;
    let Some(hv) = ex.get(&key(0x0816, &[&[1], p])) else { return Ok((t, reads)) };
    let h = Holder::dec(hv).ok_or(Res::State("0816 PtdhHolder"))?;
    let mut out = u128::from(h.out_u) + u128::from(h.held_u) + u128::from(h.out_a) + u128::from(h.held_a);
    if h.narrow_keys > 0 {
        for (k, kid) in [(KEY_WAVE, wave), (KEY_DECISION, dec)] {
            reads += 1;
            if let Some(v) = ex.get(&key(0x0814, &[p, &[k], kid])) { let mut r = Rd::val(v).ok_or(Res::State("0814 PtdhOut"))?; out += u128::from(r.u64().ok_or(Res::State("0814"))?) + u128::from(r.u64().ok_or(Res::State("0814"))?); }
        }
    }
    let mut total = t.saturating_sub(out) + u128::from(h.in_u) + u128::from(h.in_a);
    if need <= total { return Ok((total, reads)); }
    let in_records = |reads: &mut u64, kind: u8, id: &B32, h: &Holder| -> Result<u128, Res> {
        let mut sum = 0u128;
        if h.holds_in_records() {
            for (k, kid) in [(KEY_WAVE, wave), (KEY_DECISION, dec)] {
                *reads += 1;
                if let Some(v) = ex.get(&key(0x0815, &[&[kind], id, &[k], kid])) { sum += u128::from(Rd::val(v).and_then(|mut r| r.u64()).ok_or(Res::State("0815 PtdhIn"))?); }
            }
        }
        Ok(sum)
    };
    total += in_records(&mut reads, 1, p, &h)?;
    for i in 0..16u8 {
        if h.receiving_mask & (1 << i) == 0 { continue; }
        let w = ex.get(&key(0x010a, &[p, &[i]])).and_then(|v| Rd::val(v)?.addr()).ok_or(Res::State("0816 receiving-mask bit past the identity's wallets"))?;
        let mut word = [0u8; 32];
        word[12..].copy_from_slice(&w);
        reads += 1;
        if let Some(wv) = ex.get(&key(0x0816, &[&[2], &word])) {
            let wh = Holder::dec(wv).ok_or(Res::State("0816 PtdhHolder of a wallet"))?;
            total += u128::from(wh.in_u) + u128::from(wh.in_a);
            total += in_records(&mut reads, 2, &word, &wh)?;
        }
    }
    Ok((total, reads))
}
