//! 0x610 DECISION_CREATE, 0x603 DECISION_OPEN, 0x611 DECISION_ARCHIVE (rule 7, P61 1.16): the Decision record (0x0601), its policy record (0x060D) and their step-6 checks.
//!
//! Source: the official 6529 Validator 0.31.18 (https://github.com/6529-Collections/6529-validator, commit bd0c606, Apache-2.0, Copyright 6529 Collections), re-expressed here, not copied:
//! `chain-tx/src/decision_ops.rs` (`check_decision_create`, `check_decision_open`, `check_decision_archive`, `config_rules`), `chain-exec/src/handlers/lifecycle.rs` (`create`, `open`, `archive`,
//! `policy_hash`, `groups_and_credit`), `chain-exec/src/typed/waves.rs` (`Decision`, `DecisionPolicy`), `chain-exec/src/decisions/mod.rs` (`due`, `counted`) and
//! `chain-exec/src/waves/membership.rs` (`Reader::is_manager`: the controller is a manager with no read).
//! Status: compared with the official handler on made-up inputs (`tests/official_cases.rs`); NOT verified on a real block (one of each is on chain: 0x611 at 77,724, 0x610 at 91,231 and 0x603 at 91,239,
//! all past the replay data). The admin-group branch of `is_manager` is `r7::is_member` (the 0.27.1 model), not compared.
use super::check::{Chk, BOUND, ENUM, FIELD};
use super::r7::{role_key, GRef, Wave, ROLE_MANAGER, WAVE_OPEN};
use super::rec::*;
use super::{fail, Body, Exec, Res, R};
use crate::hash::B32;

/// `Decision.status`.
pub const DRAFT: u8 = 1;
pub const PUBLISHED: u8 = 2;
pub const ENDED: u8 = 3;
pub const ARCHIVED: u8 = 4;
/// `Decision.phase`.
pub const PHASE_OPEN: u8 = 1;
pub const PHASE_SETTLING: u8 = 2;
/// The rule values the checks and handlers read (`Rules`, constant over rules 7..19 in the shipped schedule).
pub const MAX_DECISIONS_PER_WAVE: u32 = 64;
pub const MAX_ENTRIES_PER_AUTHOR: u8 = 255;
pub const MIN_GAP_MS: u64 = 3_600_000;
pub const MAX_GAP_MS: u64 = 6_307_200_000_000;
pub const MAX_TIME_LOCK_MS: u64 = 2_592_000_000;
pub const MAX_VOTE_ABS: i128 = 9_007_199_254_740_991;
const RANK: u8 = 1;
const APPROVE: u8 = 2;
const CREDIT_TDH: u8 = 1;
const CREDIT_REP: u8 = 4;
const READ: u64 = 3_700;

/// `DecisionConfig` (P40 8.7's 21 fields and P61 1.16's four).
#[derive(Clone, Debug, PartialEq, Default)]
pub struct DConfig {
    pub kind: u8,
    pub credit_source: u8,
    pub credit_param: B32,
    pub creditor: B32,
    pub credit_scope: u8,
    pub credit_mode: u8,
    pub min_vote: i64,
    pub max_vote: i64,
    pub per_entry_cap: u64,
    pub participation_start: u64,
    pub participation_end: u64,
    pub voting_start: u64,
    pub voting_end: u64,
    pub first_result: u64,
    pub gaps: Vec<u64>,
    pub rolling: bool,
    pub schedule_end: u64,
    pub time_lock: u64,
    pub winners_per_result: u8,
    pub max_entries_per_author: u8,
    pub outcome_template_hash: B32,
    pub ballots: u8,
    pub threshold: i64,
    pub hold_ms: u64,
    pub max_winners: u32,
}
impl DConfig {
    pub fn of_body(b: &Body) -> DConfig {
        DConfig {
            kind: b.u("kind") as u8,
            credit_source: b.u("creditSource") as u8,
            credit_param: b.b32("creditParam"),
            creditor: b.opt_b32("creditor").unwrap_or(Z32),
            credit_scope: b.u("creditScope") as u8,
            credit_mode: b.u("creditMode") as u8,
            min_vote: b.i("minVote") as i64,
            max_vote: b.i("maxVote") as i64,
            per_entry_cap: b.u("perEntryCap") as u64,
            participation_start: b.u("participationStart") as u64,
            participation_end: b.u("participationEnd") as u64,
            voting_start: b.u("votingStart") as u64,
            voting_end: b.u("votingEnd") as u64,
            first_result: b.u("firstResult") as u64,
            gaps: b.raw_arr("gaps").iter().map(|g| Body(g).as_u() as u64).collect(),
            rolling: b.bool("rolling"),
            schedule_end: b.u("scheduleEnd") as u64,
            time_lock: b.u("timeLock") as u64,
            winners_per_result: b.u("winnersPerResult") as u8,
            max_entries_per_author: b.u("maxEntriesPerAuthor") as u8,
            outcome_template_hash: b.b32("outcomeTemplateHash"),
            ballots: b.u("ballots") as u8,
            threshold: b.i("threshold") as i64,
            hold_ms: b.u("holdMs") as u64,
            max_winners: b.u("maxWinners") as u32,
        }
    }
    /// The CE of the struct (also the record field's): an optional is a presence byte then the value.
    pub fn put(&self, w: W) -> W {
        let w = w.u8(self.kind).u8(self.credit_source).raw(&self.credit_param).opt32(&(self.creditor != Z32).then_some(self.creditor)).u8(self.credit_scope).u8(self.credit_mode);
        let w = w.u64(self.min_vote as u64).u64(self.max_vote as u64).u64(self.per_entry_cap).u64(self.participation_start).u64(self.participation_end).u64(self.voting_start).u64(self.voting_end).u64(self.first_result);
        let mut w = w.u32(self.gaps.len() as u32);
        for g in &self.gaps { w = w.u64(*g); }
        w.u8(self.rolling as u8).u64(self.schedule_end).u64(self.time_lock).u8(self.winners_per_result).u8(self.max_entries_per_author).raw(&self.outcome_template_hash).u8(self.ballots).u64(self.threshold as u64).u64(self.hold_ms).u32(self.max_winners)
    }
    pub fn get(r: &mut Rd) -> Option<DConfig> {
        let (kind, credit_source, credit_param) = (r.u8()?, r.u8()?, r.b32()?);
        let creditor = match r.u8()? { 0 => Z32, 1 => r.b32()?, _ => return None };
        let (credit_scope, credit_mode) = (r.u8()?, r.u8()?);
        let (min_vote, max_vote) = (r.u64()? as i64, r.u64()? as i64);
        let (per_entry_cap, participation_start, participation_end, voting_start, voting_end, first_result) = (r.u64()?, r.u64()?, r.u64()?, r.u64()?, r.u64()?, r.u64()?);
        let n = r.u32()? as usize;
        let mut gaps = vec![];
        for _ in 0..n { gaps.push(r.u64()?); }
        Some(DConfig { kind, credit_source, credit_param, creditor, credit_scope, credit_mode, min_vote, max_vote, per_entry_cap, participation_start, participation_end, voting_start, voting_end, first_result, gaps,
            rolling: r.u8()? != 0, schedule_end: r.u64()?, time_lock: r.u64()?, winners_per_result: r.u8()?, max_entries_per_author: r.u8()?, outcome_template_hash: r.b32()?, ballots: r.u8()?, threshold: r.u64()? as i64, hold_ms: r.u64()?, max_winners: r.u32()? })
    }
}

fn put_ref(w: W, g: &GRef) -> W { w.raw(&g.id).u32(g.ver) }
fn get_ref(r: &mut Rd) -> Option<GRef> { Some(GRef { id: r.b32()?, ver: r.u32()? }) }

/// `Decision[decisionId]` (0x0601).
#[derive(Clone, Debug, PartialEq)]
pub struct Decision {
    pub wave_id: B32,
    pub config_version: u32,
    pub status: u8,
    pub frozen: bool,
    pub origin: u8,
    pub submit: GRef,
    pub vote: GRef,
    pub config: DConfig,
    pub next_occurrence: u32,
    pub next_result_time: u64,
    pub phase: u8,
    pub active_entries: u32,
    pub designation: u8,
    pub policy_hash: B32,
    pub pause_seq: u32,
    pub live_pauses: u8,
    pub left_height: u64,
    /// Rule 20 (official `typed/waves.rs`, `schema2(ever_main_stage)`): a decision created from rule 20 is a schema-2 record with this trailing bool; older records keep schema 1 and their bytes.
    pub ever_main_stage: Option<bool>,
}
impl Decision {
    pub fn enc(&self) -> Vec<u8> {
        let w = W::rec(0x0601).raw(&self.wave_id).u32(self.config_version).u8(self.status).u8(self.frozen as u8).u8(self.origin);
        let w = put_ref(put_ref(w, &self.submit), &self.vote);
        let w = self.config.put(w).u32(self.next_occurrence).u64(self.next_result_time).u8(self.phase).u32(self.active_entries).u8(self.designation).raw(&self.policy_hash).u32(self.pause_seq).u8(self.live_pauses).u64(self.left_height);
        match self.ever_main_stage {
            None => w.done(),
            Some(m) => {
                let mut v = w.u8(m as u8).done();
                v[2..4].copy_from_slice(&[0, 2]);
                v
            }
        }
    }
    pub fn dec(v: &[u8]) -> Option<Decision> {
        let mut r = Rd::val(v)?;
        let (wave_id, config_version, status, frozen, origin) = (r.b32()?, r.u32()?, r.u8()?, r.u8()? != 0, r.u8()?);
        let (submit, vote) = (get_ref(&mut r)?, get_ref(&mut r)?);
        let config = DConfig::get(&mut r)?;
        let d = Decision { wave_id, config_version, status, frozen, origin, submit, vote, config, next_occurrence: r.u32()?, next_result_time: r.u64()?, phase: r.u8()?, active_entries: r.u32()?, designation: r.u8()?, policy_hash: r.b32()?, pause_seq: r.u32()?, live_pauses: r.u8()?, left_height: r.u64()?, ever_main_stage: None };
        let mut d = d;
        if v[2..4] == [0, 2] {
            d.ever_main_stage = Some(r.u8()? != 0);
        }
        (r.left() == 0).then_some(d)
    }
}
/// `DecisionPolicy[(decisionId, version)]` (0x060D).
pub fn policy_value(submit: &GRef, vote: &GRef, cid: &[u8], c: &DConfig, activation: u64) -> Vec<u8> {
    c.put(put_ref(put_ref(W::rec(0x060d), submit), vote).bytes(cid)).u64(activation).done()
}
/// `lifecycle::policy_hash`: keccak256 of the CE of (submitGroup, voteGroup, metadataCid, config), no header.
pub fn policy_hash(submit: &GRef, vote: &GRef, cid: &[u8], c: &DConfig) -> B32 {
    let w = c.put(put_ref(put_ref(W::rec(0), submit), vote).bytes(cid)).done();
    crate::hash::k(&[&w[4..]])
}

/// `decisions::counted`: a RANK decision with a result time.
pub fn counted(d: &Decision) -> bool { d.config.kind == RANK && d.config.first_result != 0 }
/// `decisions::due`.
pub fn due(d: &Decision, tau: u64) -> bool {
    counted(d) && ((d.status == PUBLISHED && tau >= d.next_result_time) || (d.status == ARCHIVED && d.phase == PHASE_SETTLING))
}

// ---- step 6 ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
fn d(f: u32, i: u32) -> u32 { (f << 16) | i }
fn group_ref_ok(b: &Body, field: u32) -> Chk {
    if b.b32("groupId") == Z32 && b.u("version") != 0 { return Err((FIELD, d(field, 0))); }
    Ok(())
}
/// `config_rules`, in field order; `field` names the body field, the config field is the item.
pub fn check_config(c: &DConfig, field: u32) -> Chk {
    let bad = |code: u16, item: u32| Err((code, d(field, item)));
    let mva = MAX_VOTE_ABS;
    if !matches!(c.kind, RANK | APPROVE) { return bad(ENUM, 1); }
    if !matches!(c.credit_source, CREDIT_TDH | CREDIT_REP) { return bad(ENUM, 2); }
    let rep = c.credit_source == CREDIT_REP;
    if (!rep && c.credit_param != Z32) || (rep && (c.credit_param == Z32 || c.credit_param == [0xff; 32])) { return bad(FIELD, 3); }
    if !rep && c.creditor != Z32 { return bad(FIELD, 4); }
    if !matches!(c.credit_scope, 1 | 2) { return bad(ENUM, 5); }
    if c.credit_mode != 1 { return bad(ENUM, 6); }
    if !(-mva..=0).contains(&(c.min_vote as i128)) { return bad(BOUND, 7); }
    if !(1..=mva).contains(&(c.max_vote as i128)) { return bad(BOUND, 8); }
    if c.per_entry_cap as i128 > mva { return bad(BOUND, 9); }
    if c.participation_end != 0 && c.participation_end < c.participation_start { return bad(FIELD, 11); }
    if c.voting_end != 0 && c.voting_end < c.voting_start { return bad(FIELD, 13); }
    if c.first_result == 0 && (!c.gaps.is_empty() || c.rolling || c.schedule_end != 0) { return bad(FIELD, 14); }
    if c.gaps.iter().any(|g| !(MIN_GAP_MS..=MAX_GAP_MS).contains(g)) { return bad(BOUND, 15); }
    if c.rolling && c.gaps.is_empty() { return bad(FIELD, 15); }
    if c.schedule_end != 0 && c.schedule_end <= c.first_result { return bad(FIELD, 17); }
    if c.time_lock > MAX_TIME_LOCK_MS { return bad(BOUND, 18); }
    if !(1..=16).contains(&c.winners_per_result) { return bad(BOUND, 19); }
    if !(1..=MAX_ENTRIES_PER_AUTHOR).contains(&c.max_entries_per_author) { return bad(BOUND, 20); }
    if c.ballots != 1 { return bad(ENUM, 22); }
    let approve = c.kind == APPROVE;
    if (approve && c.threshold < 1) || (!approve && c.threshold != 0) { return bad(FIELD, 23); }
    if c.hold_ms != 0 { return bad(FIELD, 24); }
    if !approve && c.max_winners != 0 { return bad(FIELD, 25); }
    if approve {
        for (item, ok) in [(14, c.first_result == 0), (18, c.time_lock == 0), (19, c.winners_per_result == 1)] {
            if !ok { return bad(FIELD, item); }
        }
    }
    Ok(())
}
/// 0x610 step 6.
pub fn check_create(b: &Body) -> Chk {
    if b.b32("waveId") == Z32 { return Err((FIELD, d(1, 0))); }
    if b.u("expectedVersion") == 0 { return Err((BOUND, d(2, 0))); }
    group_ref_ok(&Body(b.f("submitGroup")), 3)?;
    group_ref_ok(&Body(b.f("voteGroup")), 4)?;
    let cid = b.bytes("metadataCid");
    if !cid.is_empty() && !super::check::is_cid(&cid) { return Err((super::check::CID, d(5, 0))); }
    check_config(&DConfig::of_body(&Body(b.f("decision"))), 6)
}
/// 0x603 step 6.
pub fn check_open(b: &Body) -> Chk {
    if b.b32("decisionId") == Z32 { return Err((FIELD, d(1, 0))); }
    if b.u("expectedConfigVersion") == 0 { return Err((BOUND, d(2, 0))); }
    if b.u("workCreditAU") != 0 { return Err((FIELD, d(3, 0))); }
    if b.u("workFundTokens") != 0 { return Err((FIELD, d(4, 0))); }
    Ok(())
}
/// 0x611 step 6.
pub fn check_archive(b: &Body) -> Chk {
    if b.b32("decisionId") == Z32 { return Err((FIELD, d(1, 0))); }
    if b.u("expectedConfigVersion") == 0 { return Err((BOUND, d(2, 0))); }
    if b.u("disposition") != 1 { return Err((ENUM, d(3, 0))); }
    Ok(())
}

// ---- handlers -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
fn wave_of(ex: &Exec, id: &B32) -> Result<Option<Wave>, Res> {
    match ex.get(&key(0x0501, &[id])) { None => Ok(None), Some(v) => Wave::dec(v).map(Some).ok_or(Res::State("typed get of an undecodable 0501")) }
}
fn decision_of(ex: &Exec, id: &B32) -> Result<Decision, Res> {
    match ex.get(&key(0x0601, &[id])) { None => fail(0x1002, 1 << 16), Some(v) => Decision::dec(v).ok_or(Res::State("typed get of an undecodable 0601")) }
}
/// `isManager(W, p)` as the tx's membership reader asks it (`Reader::is_manager`): the controller holds with no read; else the ADMIN role row (one read) with no expiry; else the admin group
/// (a zero admin group is nobody); else the row while it has not expired. 0x1004 naming field 1.
fn manages(ex: &mut Exec, wave_id: &B32, w: &Wave) -> R {
    let p = ex.ctx.principal;
    if w.controller == Some(p) { return Ok(()); }
    ex.meter_add(READ)?;
    let row = ex.get(&role_key(wave_id, &p, ROLE_MANAGER)).and_then(|v| super::r7::RoleGrant::dec(v));
    if matches!(&row, Some(g) if g.expires == 0) { return Ok(()); }
    if w.admin.id != Z32 {
        ex.note("0x603 / 0x610 / 0x611: the admin-group branch of isManager is the 0.27.1 model (r7::is_member), not compared with the official reader");
        if super::submission::is_member(ex, &w.admin.id, w.admin.ver, &p, &|_| String::new())? { return Ok(()); }
    }
    if matches!(&row, Some(g) if ex.ctx.now_ms < g.expires) { return Ok(()); }
    fail(0x1004, 1 << 16)
}
fn resolves(ex: &Exec, g: &GRef) -> bool {
    g.id == Z32 || if g.ver == 0 { ex.has(&key(0x0401, &[&g.id])) } else { ex.has(&key(0x0402, &[&g.id, &g.ver.to_be_bytes()])) }
}

/// 0x610 DECISION_CREATE (`lifecycle::create`).
pub fn create(ex: &mut Exec, b: &Body) -> R {
    let wid = b.b32("waveId");
    let Some(mut wave) = wave_of(ex, &wid)? else { return fail(0x1002, 1 << 16) };
    if wave.status != WAVE_OPEN { return fail(0x2501, 1 << 16); }
    manages(ex, &wid, &wave)?;
    if wave.version != b.u("expectedVersion") as u32 { return fail(0x1001, 2 << 16); }
    if wave.decision_count >= MAX_DECISIONS_PER_WAVE { return fail(0x2505, 0); }
    let gref = |n: &str| { let g = Body(b.f(n)); GRef { id: g.b32("groupId"), ver: g.u("version") as u32 } };
    let (submit, vote) = (gref("submitGroup"), gref("voteGroup"));
    let c = DConfig::of_body(&Body(b.f("decision")));
    for (field, g) in [(3u32, &submit), (4, &vote)] {
        if !resolves(ex, g) { return fail(0x2401, field << 16); }
    }
    if c.credit_source == CREDIT_REP && !ex.has(&key(0x0705, &[&c.credit_param])) { return fail(0x2703, (6 << 16) | 3); }
    if c.creditor != Z32 && !ex.has(&key(0x0101, &[&c.creditor])) { return fail(0x100f, (6 << 16) | 4); }
    let cid = b.bytes("metadataCid");
    let h = ex.ctx.height;
    let id = super::ids::object_id(&ex.ctx.tx_id, 0, 0x0601);
    let dec = Decision {
        wave_id: wid, config_version: 1, status: DRAFT, frozen: false, origin: 1, submit, vote, config: c.clone(), next_occurrence: 0, next_result_time: c.first_result, phase: PHASE_OPEN, active_entries: 0,
        designation: 0, policy_hash: policy_hash(&submit, &vote, &cid, &c), pause_seq: 0, live_pauses: 0, left_height: 0,
        ever_main_stage: (ex.ctx.rules.version >= 20).then_some(false),
    };
    ex.put(key(0x0601, &[&id]), dec.enc());
    ex.put(key(0x060d, &[&id, &1u32.to_be_bytes()]), policy_value(&submit, &vote, &cid, &c, h));
    wave.decision_count += 1;
    ex.put(key(0x0501, &[&wid]), wave.enc());
    if super::member::number_of(ex, 9, &Z32, &id).is_none() { super::member::numbers_assign(ex, 9, &Z32, &id); }
    Ok(())
}

/// 0x603 DECISION_OPEN (`lifecycle::open`): nothing is queued or paid.
pub fn open(ex: &mut Exec, b: &Body) -> R {
    let id = b.b32("decisionId");
    let mut dec = decision_of(ex, &id)?;
    let wave = wave_of(ex, &dec.wave_id)?.ok_or(Res::State("a decision's Wave"))?;
    if wave.status != WAVE_OPEN { return fail(0x2501, 1 << 16); }
    manages(ex, &dec.wave_id, &wave)?;
    if dec.config_version != b.u("expectedConfigVersion") as u32 { return fail(0x1001, 2 << 16); }
    if dec.status != DRAFT { return fail(0x2607, 1 << 16); }
    if dec.config.first_result != 0 && dec.config.first_result <= ex.ctx.now_ms { return fail(0x260f, 1 << 16); }
    dec.status = PUBLISHED;
    dec.next_occurrence = 0;
    dec.next_result_time = dec.config.first_result;
    ex.put(key(0x0601, &[&id]), dec.enc());
    Ok(())
}

/// 0x611 DECISION_ARCHIVE (`lifecycle::archive`): any manager archives a DRAFT; a PUBLISHED or ENDED decision only its wave's controller.
pub fn archive(ex: &mut Exec, b: &Body) -> R {
    let id = b.b32("decisionId");
    let mut dec = decision_of(ex, &id)?;
    let mut wave = wave_of(ex, &dec.wave_id)?.ok_or(Res::State("a decision's Wave"))?;
    manages(ex, &dec.wave_id, &wave)?;
    if dec.config_version != b.u("expectedConfigVersion") as u32 { return fail(0x1001, 2 << 16); }
    if !matches!(dec.status, DRAFT | PUBLISHED | ENDED) { return fail(0x2606, 1 << 16); }
    if dec.status != DRAFT && ex.ctx.principal != wave.controller.unwrap_or(Z32) { return fail(0x1004, 1 << 16); }
    if dec.designation != 0 { return fail(0x2503, 1 << 16); }
    let was_due = due(&dec, ex.ctx.now_ms);
    dec.status = ARCHIVED;
    dec.phase = if was_due { PHASE_SETTLING } else { PHASE_OPEN };
    dec.left_height = ex.ctx.height;
    ex.put(key(0x0601, &[&id]), dec.enc());
    wave.decision_count = wave.decision_count.checked_sub(1).ok_or(Res::Internal("a wave's decisions below its live ones"))?;
    ex.put(key(0x0501, &[&dec.wave_id]), wave.enc());
    Ok(())
}
