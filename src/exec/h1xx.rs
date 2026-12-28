//! Handlers 0x101, 0x102, 0x103, 0x10d, 0x10e, 0x10f, 0x110, 0x120, 0x121 (OPS-HANDLERS-1xx sections 3-8, 9h). [BIN] ordered
//! conditions; nothing here occurs on the archived chain.
use super::member::*;
use super::rec::*;
use super::{fail, Body, Exec, Res, R};
use crate::hash::B32;
use std::collections::BTreeMap;

/// `keys::handle` 0x1032b7da0: `0105 || u32 BE len || handle bytes` (STATE-FAMILIES-A 0105; the record is `123 + h` bytes, not `119 + h`).
pub fn handle_key(h: &str) -> Vec<u8> { key(0x0105, &[&(h.len() as u32).to_be_bytes(), h.as_bytes()]) }

/// Free-handle test shared by 0x101, 0x103: status 1 -> HANDLE_TAKEN, status 2 with `reservedUntil > now` -> HANDLE_RESERVED.
fn handle_free(ex: &Exec, h: &str, detail: u32) -> R {
    if let Some(r) = ex.get(&handle_key(h)).and_then(|v| Handle::dec(v)) {
        if r.status == 1 { return fail(0x2103, detail); }
        if r.status == 2 && r.reserved_until > ex.ctx.now_ms { return fail(0x2104, detail); }
    }
    Ok(())
}

/// 0x101 `identity::create` 0x10321e060. Rule >= 6: native membership path (section 4). Rules 1..5: legacy path (9h, order only):
/// with a `legacyId` the model stops (`tdh::cluster_of` and the reservation checks are not decoded); without one it runs steps 1-7
/// and notes that the `Meter::add(bind work)` amounts are unknown.
pub fn identity_create(ex: &mut Exec, b: &Body) -> R {
    if ex.ctx.actor_tag != 0 { return Err(Res::Internal("IDENTITY_CREATE signed by other than principal zero")); }
    let native = ex.ctx.rules.version >= 6;
    // rule 8 (spec V82.4 [data + BIN negative]): IDENTITY_CREATE meters ONE more read of 3,700 than rule 7 (block 50449, empty handle, RU 226,200 = the rule-7 model 222,500 + 3,700; the same
    // +3,700 is in its rule-8 bound). The fit is to that one block and holds, out of sample, for the creates at 51428 and 52000 (V89.11); its place in the handler order is not pinned.
    // The cause of that read (spec V79.6, OPS-HANDLERS-1xx 0x10f step 5 [BIN, 0.29.0 join]): the rule-8 bind records `boundCycle = 0001 Meta.tdhCycleCurrent` instead of 0.
    // The join path (via 8) already reads Meta for it; the rule-8 create does the same read, so its 0102 row carries the cycle (a value, not a size: the 50449 root differed with 0).
    // [INF] the `via` byte of a rule-8 create stays 1 (the 0.30.0 binary is not archived); if a root still differs at 50449 the next candidate is 8.
    let bound_cycle = if ex.ctx.rules.version >= 8 { ex.meter_add(3_700)?; ex.meta_cycle().ok_or(Res::State("0001 meta (rule-8 IDENTITY_CREATE bound cycle)"))? } else { 0 };
    let (signer, now, height) = (ex.ctx.actor, ex.ctx.now_ms, ex.ctx.height);
    let handle = b.s("handle");
    let cid = b.bytes("profileDocCid");
    if b.opt("legacyId").is_some() {
        return Err(if native { Res::Internal("a legacyId step 6 refuses under native membership") } else { Res::Gap("legacy IDENTITY_CREATE with a legacyId (0108 reservation, tdh::cluster_of)") });
    }
    if !native && ex.tdh_current_day().is_none() { return fail(0x210a, 0); }
    let pid = object_id(&ex.ctx.tx_id, 0, 0x101);
    if ex.has(&key(0x0101, &[&pid])) { return Err(Res::Internal("new principal exists already")); }
    if ex.has(&key(0x0102, &[&signer])) { return fail(0x2101, 0); }
    if rejoin_waits(ex, &signer, &pid, now, ex.ctx.rules.rejoin_wait_ms) { return fail(0x210e, 0); }
    if !handle.is_empty() { handle_free(ex, &handle, 0x20000)?; }
    numbers_assign(ex, 1, &Z32, &pid);
    ex.put_principal(&pid, &Principal::new(1, height, signer, &handle));
    bind(ex, &signer, &pid, 1, Z32, bound_cycle)?;
    if !native { ex.note("legacy create: Meter::add(bind work) amount not decoded"); }
    if !handle.is_empty() {
        let since = if native { now } else { height };
        ex.put(handle_key(&handle), Handle { principal: pid, status: 1, since, reserved_until: 0 }.enc());
    }
    if !native {
        ex.put(key(0x0104, &[&pid]), Profile { version: 1, doc: cid, updated: height }.enc());
    } else if !cid.is_empty() {
        ex.put(key(0x0104, &[&pid]), Profile { version: 1, doc: cid, updated: height }.enc());
    }
    Ok(())
}

/// 0x102 `profile::replace` 0x10320eb00. An absent `0104` reads as `Profile { version 0, doc empty }` [INF, block 47396 (V77 candidate)]: the principal there was
/// created natively with an empty `profileDocCid` (no `0104` row), the tx carries `expectedVersion` 0, and the header RU (142,300 = 90,000 + 37,300 + 50 x (146 + 154))
/// is that of a fresh 154-byte `0104` (64 + 34 key + 56 value), not of a rewrite. A stored row keeps the typed-get path (version compare, NO_CHANGE).
pub fn profile_replace(ex: &mut Exec, b: &Body) -> R {
    let pid = ex.ctx.principal;
    if ex.ctx.actor_tag == 3 && !ex.ctx.grant_scopes.is_empty() && !ex.ctx.grant_scopes.iter().any(|s| s.0 == 0x101 && s.1 == pid) { return fail(0x1005, 0); }
    let mut p = match ex.get(&key(0x0104, &[&pid])) {
        Some(v) => Profile::dec(v).ok_or(Res::State("typed get of an undecodable 0104"))?,
        None => Profile { version: 0, doc: Vec::new(), updated: 0 },
    };
    if p.version as u128 != b.u("expectedVersion") { return fail(0x1001, 0x10000); }
    let doc = b.bytes("docCid");
    if doc == p.doc { return fail(0x100c, 0x20000); }
    p.version = p.version.checked_add(1).ok_or(Res::Fail(0x1008, 0x10000))?;
    p.doc = doc;
    p.updated = ex.ctx.height;
    ex.put(key(0x0104, &[&pid]), p.enc());
    Ok(())
}

/// 0x103 `handle::claim` 0x1031bf420.
pub fn handle_claim(ex: &mut Exec, b: &Body) -> R {
    // 0x065d / 0x065e of the rule-8 schedule entry, unchanged through rule set 20
    const HANDLE_MIN_TDH: u128 = 1_000;
    const HANDLE_CLAIM_WAIT_MS: u64 = 2_592_000_000;
    let pid = ex.ctx.principal;
    let mut p = ex.principal(&pid).ok_or(Res::State("typed get of an absent 0101"))?;
    let (new, cur) = (b.s("handle"), b.s("expectedCurrent"));
    // rule 10 (identity extras, official `handle::claim` with `Rules::identity_extras`, E7 / E15): the claimant's own RESERVED name that `HandleTakeBack[p]` names is a TAKE-BACK: it passes check 2 while reserved, skips
    // rule 8's limits and writes no `0132 HandleClaimAt`, deletes `HandleTakeBack[p]`, and the name it gives up goes to the public cooldown (holder zero) instead of being held for p
    let extras = ex.ctx.rules.version >= 10;
    let take_back = extras && match ex.get(&handle_key(&new)).and_then(|v| Handle::dec(v)) {
        Some(h) => super::extras::takes_back(ex, &pid, &new, &h, ex.ctx.now_ms)?,
        None => false,
    };
    // rule 8 (V86.2 / V86.7; official `handle::claim`): P40's checks 1 and 2 come first; then `claim_limits` meters N x (cap work 3,700 + the binding read 3,700) for N = the claimant's bound wallets (clusters not
    // deduplicated; the cap of 16 only bounds the admission). The three reads of Meta, IdentitySwitch and HandleClaimAt are in the opWork (`base_op_work`), so a refused or take-back claim pays no wallets.
    let r8 = ex.ctx.rules.version >= 8;
    if p.handle != cur { return fail(0x1001, 0x20000); }
    if !take_back { handle_free(ex, &new, 0x10000)?; }
    // rule 8's limits (official `handles::claim_limits`: a 3 or 4 byte name is held back, one claim per 30 days, seasoned TDH >= 1,000) refuse claims this handler would accept, and their failure results are not
    // coded: each is a named gap, never an accepted claim. The TDH test reads the whole held cap, which the seasoned cap cannot exceed, so it never stops a claim the chain accepted; a claim with 1,000 held but not
    // seasoned is not caught.
    if r8 && !take_back {
        if matches!(new.len(), 3 | 4) { return Err(Res::Gap("HANDLE_CLAIM of a 3 or 4 byte handle (claim_limits: short names are held back)")); }
        let last = ex.get(&key(0x0132, &[&pid])).and_then(|v| Rd::val(v)?.u64());
        if last.is_some_and(|at| ex.ctx.now_ms < at.saturating_add(HANDLE_CLAIM_WAIT_MS)) { return Err(Res::Gap("HANDLE_CLAIM within 30 days of the last one (claim_limits: HANDLE_CLAIM_WAIT)")); }
        if ex.tdh_cap(&pid).is_some_and(|c| c < HANDLE_MIN_TDH) { return Err(Res::Gap("HANDLE_CLAIM with TDH under handleMinTdh (claim_limits: HANDLE_TDH_LOW)")); }
    }
    if r8 && !take_back { ex.meter_add(3_700 * 2 * p.wallets as u64)?; }
    let now = ex.ctx.now_ms;
    // rule 8: the claim time of the identity, `0132 | id` = `01320001 | u64` (new family, 110 bytes)
    if r8 && !take_back { ex.put(key(0x0132, &[&pid]), W::rec(0x0132).u64(now).done()); }
    ex.put(handle_key(&new), Handle { principal: pid, status: 1, since: now, reserved_until: 0 }.enc());
    if take_back { ex.del(&super::extras::take_back_key(&pid)); }
    if !cur.is_empty() {
        let cooldown = ex.ctx.rules.handle_cooldown_ms;
        let until = now.saturating_add(cooldown);
        if extras && !take_back {
            // E7, E15: a rename's old name is held for p as a release's is, unless p's take-back record is live
            super::extras::give_up(ex, &pid, &cur, now, until)?;
        } else {
            ex.put(handle_key(&cur), Handle { principal: Z32, status: 2, since: now, reserved_until: until }.enc());
        }
        queue_add(ex, 1, until, 0x0f32, &Z32, cur.as_bytes());
    }
    p.handle = new;
    ex.put_principal(&pid, &p);
    Ok(())
}

/// `signer::identity_checks` gate for 0x10d / 0x10e (section 3), run before the handler.
pub fn gate_keep_leave(ex: &Exec, op: u16) -> R {
    let pid = ex.ctx.principal;
    let p = ex.principal(&pid).ok_or(Res::State("typed get of an absent 0101"))?;
    if p.status != 2 { return fail(0x2109, 0); }
    if op == 0x10e { return Ok(()); }
    let h = ex.get(&key(0x0110, &[&pid])).and_then(|v| Hold::dec(v)).ok_or(Res::Internal("a HELD principal with no Hold"))?;
    if !h.seniors.contains(&ex.ctx.actor) || h.contested != 0 { return fail(0x210b, 0); }
    if ex.has(&key(0x0111, &[&pid, &ex.ctx.actor])) { return fail(0x210b, 0); }
    Ok(())
}

/// 0x10d `held::keep` 0x103272f70.
pub fn keep(ex: &mut Exec, _b: &Body) -> R {
    if ex.ctx.actor_tag != 1 { return Err(Res::Internal("IDENTITY_KEEP signed by other than a wallet")); }
    let (pid, w) = (ex.ctx.principal, ex.ctx.actor);
    ex.put(key(0x0111, &[&pid, &w]), empty_val(0x0111));
    let Some(mut h) = ex.get(&key(0x0110, &[&pid])).and_then(|v| Hold::dec(v)) else { return Ok(()) };
    ex.meter_add(5000)?;
    let ends = ex.ctx.now_ms.checked_add(ex.ctx.rules.keep_wait_ms).ok_or(Res::Internal("a KEEP round past 2^64 ms"))?;
    h.keep_ends_ms = ends;
    ex.put(key(0x0110, &[&pid]), h.enc());
    queue_add(ex, 1, ends, 0x0f3f, &pid, &[]);
    ex.note("held::keep_due (queue item 0x0f3f consumer, rule::apply_target) is not run by the op");
    Ok(())
}

/// 0x10e `held::leave` 0x103273540.
pub fn leave(ex: &mut Exec, _b: &Body) -> R {
    if ex.ctx.actor_tag != 1 { return Err(Res::Internal("IDENTITY_LEAVE signed by other than a wallet")); }
    let (pid, w) = (ex.ctx.principal, ex.ctx.actor);
    ex.del(&key(0x0111, &[&pid, &w]));
    unbind(ex, &pid, &w)?;
    ex.meter_add(1000)?;
    let day = (ex.ctx.now_ms / 86_400_000) as u32;
    ex.put(key(0x0112, &[&pid, &w]), W::rec(0x0112).u32(day).done());
    fix_anchor(ex, &pid)?;
    Ok(())
}

/// 0x10f `membership::join` 0x103287e70 (rule 6).
pub fn join(ex: &mut Exec, b: &Body) -> R {
    let (w, pid, now) = (b.addr("wallet"), ex.ctx.principal, ex.ctx.now_ms);
    if ex.binding(&w).is_some() { return fail(0x2101, 0x10000); }
    // rule 9 (wallet rules, official `wallet::check_joiner`): a joiner that has its own policy record (0109 of its address word) fails 0x2212 naming field 1; the read itself is metered (tx_exec JOIN_RULE9_EXTRA_RU)
    if ex.ctx.rules.version >= 9 && ex.has(&key(0x0109, &[&addr_word(&w)])) { return fail(0x2212, 0x10000); }
    if rejoin_waits(ex, &w, &pid, now, ex.ctx.rules.rejoin_wait_ms) { return fail(0x210e, 0x10000); }
    let p = ex.principal(&pid).ok_or(Res::State("membership::principal"))?;
    if p.wallets >= ex.ctx.rules.max_wallets { return fail(0x210f, 0); }
    // rule 11, the identity control rule: with no policy in force for p the join is a control change (`handlers::membership::join`); p's AccountPolicy is read first, 12 RU a byte or an absent read
    if super::extras::control_rule(ex.ctx.rules.version) {
        let pol = ex.get(&key(0x0109, &[&pid])).map(|x| x.len());
        ex.meter_add(pol.map_or(super::extras::ABSENT, |n| super::extras::POLICY_READ_PER_BYTE * n as u64))?;
        if pol.is_none() { return super::extras::control_join(ex, &pid, &w); }
    }
    let cycle = ex.meta_cycle().ok_or(Res::State("0001 meta"))?;
    bind(ex, &w, &pid, 8, Z32, cycle)?;
    super::extras::ptdh_bound_read(ex, &w)
}

/// 0.3.23 model of 0x113 (`EXEC_MERGE_INCLUDE=0`): the NET effect of the merge between snapshots 53358 and 55057 written at inclusion. [INF] throughout: the handler was not read; the effects are the net diff of the one real merge (block 54,963, spec run 32, snapshots 53358 -> 55057):
/// the source principal `from` (one wallet A, no handle) goes to status 4 with `merged_into` = the signer's principal (0101 60 -> 92 bytes), the destination's 0101 grows by one `merged_from`
/// entry (67 -> 99 bytes), the wallet moves: `0102|A` = destination, via 5, no cid, bound_cycle = Meta cycle, index = the destination's next slot (0x5137, 1), 0103 and 010a move, and the
/// membership log gets two changes (remove kind 2, bind kind 1: 0117 changes +2, wallets +-0 in the snapshot diff). Everything else is a named Gap (several wallets, a handle to keep,
/// a state `unbind` does not cover, a source that is not a plain active principal, a full destination, an existing 011c row). Work: `base_op_work(0x113)` fitted to RU 527,400; maxWork 4,077,500 follows the wallet's
/// `maxUnits` 48 and is not checked. The stepped merge (0x114, MERGE_RUNNING) is not wired.
pub fn identity_merge_final(ex: &mut Exec, b: &Body) -> R {
    let into = ex.ctx.principal;
    if into == Z32 { return Err(Res::Gap("IDENTITY_MERGE signed by a bare wallet (no destination principal)")); }
    let from = b.b32("from");
    if from == into { return Err(Res::Gap("IDENTITY_MERGE of a principal into itself (result code not decoded)")); }
    if b.u("keepHandle") != 0 { return Err(Res::Gap("IDENTITY_MERGE keepHandle (the handle move is not decoded)")); }
    let src = ex.principal(&from).ok_or(Res::Gap("IDENTITY_MERGE: the source principal is absent (result code not decoded)"))?;
    let dst = ex.principal(&into).ok_or(Res::State("merge: destination principal"))?;
    if src.status != 1 || dst.status != 1 || src.merged_into.is_some() { return Err(Res::Gap("IDENTITY_MERGE of a principal that is not active, or already merged (result codes not decoded)")); }
    if src.kind != dst.kind { return Err(Res::Gap("IDENTITY_MERGE of two principals of different kinds (result code not decoded)")); }
    // check 4 (`merged_from`) and the handle unit are modelled: stage 5's aliases unit and `merge_ratings::late_unit` (stage 7 handle, stage 8 close) re-express the official `bindings::merge` units
    if dst.merged_from.len() + 1 + src.merged_from.len() > MERGE_MAX_ALIASES { return Err(Res::Gap("IDENTITY_MERGE over maxMergedAliases (0x1006 not modelled)")); }
    let ws = bound_wallets(ex, &from);
    if ws.len() != 1 || src.wallets != 1 { return Err(Res::Gap("IDENTITY_MERGE of a source with other than one bound wallet (the multi-wallet merge is not decoded)")); }
    // each entry after entry 0 and the first consent adds `per_entry_in` to the opWork (the base work counts one)
    ex.meter_add(MERGE_PER_ENTRY * ex.ctx.hooks.merge_extra_entries)?;
    if dst.wallets >= ex.ctx.rules.max_wallets { return Err(Res::Gap("IDENTITY_MERGE into a full principal (MERGE_OVER_CAP code not decoded)")); }
    let a = ws[0];
    let cycle = ex.meta_cycle().ok_or(Res::State("0001 meta"))?;
    unbind(ex, &from, &a)?;
    log_append(ex, 2, &from, &a)?;
    bind(ex, &a, &into, 5, Z32, cycle)?;
    let mut s2 = ex.principal(&from).ok_or(Res::State("merge: source"))?;
    s2.status = 4;
    s2.merged_into = Some(into);
    ex.put_principal(&from, &s2);
    let mut d2 = ex.principal(&into).ok_or(Res::State("merge: destination"))?;
    d2.merged_from.push(from);
    ex.put_principal(&into, &d2);
    // 011c: a family that does not exist at snapshot 53358 and has one row (key 2 B, value 20 B: two u64 words, 1 and 1) at 55057; the only identity merge of the interval is this one [INF: a merge counter pair; any other source is possible]
    let k = key(0x011c, &[]);
    if ex.has(&k) { return Err(Res::Gap("IDENTITY_MERGE with an existing 011c row (the counter update is not decoded)")); }
    ex.put(k, W::rec(0x011c).u64(1).u64(1).done());
    ex.note("IDENTITY_MERGE effects, order and work are fitted to the single real merge (block 54,963) [INF]");
    Ok(())
}


/// Whether 0x113 writes what the official handler writes AT INCLUSION (default) or the net effect of the whole merge (`EXEC_MERGE_INCLUDE=0`, 0.3.23).
pub fn merge_inclusion() -> bool { std::env::var("EXEC_MERGE_INCLUDE").map_or(true, |v| v != "0") }

/// `chain_tx::merges::DEAREST_UNIT` (`unitFee = base fee for RU x 25,000`) and `FIXED_UNITS` (72) of `units_most`.
pub const MERGE_DEAREST_UNIT: u64 = 25_000;
pub const MERGE_FIXED_UNITS: u64 = 72;
/// Official `bindings::merge::work` prices of the units a transaction runs for a merge of one wallet with no ratings, grants, leftover or statements.
pub const MERGE_LEFTOVER: u64 = 5_500;
pub const MERGE_ROUTES: u64 = 5_000;
pub const MERGE_RATING_READ: u64 = 3_000;
pub const MERGE_ALIASES: u64 = 5_000;
pub const MERGE_STATEMENT_SLOT: u64 = 3_500;
pub const MERGE_PER_CAP_WALLET: u64 = 3_700;
pub const MERGE_PER_MOVED_WALLET: u64 = 2 * 3_700 + 2_400 + 4_000;
/// 0.3.30, the official start of IDENTITY_MERGE (`chain_tx::merges::start_op_work`: `v6_op_work(read 3,700, absent 2,400, [wallet signer], 13 present + 4 absent reads, 15,300 compute)`) and each entry after entry 0
/// (`per_entry_in`: AddressBinding present 3,700 + Receivable absent 2,400 + under wallet rules, rule 9, the wallet's AccountPolicy read 3,700). `base_op_work(0x113, 10)` is their sum for the one role-5 entry.
pub const MERGE_START_WORK: u64 = 95_000;
/// `maxMergedAliases` (0x061A) at the release schedule's value (`chain_tx::merges::KEYS_MERGES`).
pub const MERGE_MAX_ALIASES: usize = 8;
pub const MERGE_PER_ENTRY: u64 = 3_700 + 2_400 + 3_700;
/// The pTDH row (rule 10, `Rules::ptdh`): check 7 reads q's PtdhHolder and check 8 p's, each charged flat at the read price (`merges::ptdh_holder_read`, 3,700 whether present or not); each moved wallet's
/// `ptdh::mask::bound` reads the wallet's PtdhHolder (present 3,700, absent 2,400) and, when its `inKeys` is not 0, p's too and writes the mask (not modelled: a named gap).
pub const MERGE_PTDH_READ: u64 = 3_700;
pub const MERGE_PTDH_ABSENT: u64 = 2_400;

/// The fields of a PtdhHolder (family 0x0816, key holderKind u8 + holder b32) a merge reads: `used` (REP, NIC, wave REP), `grantsOut`, `inKeys`.
pub struct PtdhHold { pub used: [u64; 3], pub grants_out: u32, pub in_keys: u32 }
pub fn ptdh_holder(ex: &Exec, kind: u8, id: &B32) -> Result<Option<PtdhHold>, Res> {
    let Some(v) = ex.get(&key(0x0816, &[&[kind], id])) else { return Ok(None) };
    let mut r = Rd::val(v).ok_or(Res::State("0816"))?;
    let mut f = [0u64; 13];
    for x in f.iter_mut() { *x = r.u64().ok_or(Res::State("0816"))?; }
    let (grants_out, _narrow, in_keys) = (r.u32().ok_or(Res::State("0816"))?, r.u32().ok_or(Res::State("0816"))?, r.u32().ok_or(Res::State("0816"))?);
    Ok(Some(PtdhHold { used: [f[7], f[8], f[9]], grants_out, in_keys }))
}
/// Stage 7's statement slots (`chain_tx::statements::SLOTS`).
pub const MERGE_SLOTS: u64 = 64;

/// `MergeWorkKeyed` (0x0113 keyed by `into`, official `typed::MergeWorkKeyed`): from, into, day u32, stage, matter, next u64, duePlace u64, mergeId, unitFee u128, unitsPaid u64, reservePayer (20), reserveAsset (32).
#[derive(Clone, Debug, PartialEq)]
pub struct MergeWork {
    pub from: B32, pub into: B32, pub day: u32, pub stage: u8, pub matter: u8, pub next: u64, pub due_place: u64,
    pub merge_id: B32, pub unit_fee: u128, pub units_paid: u64, pub payer: Addr, pub asset: B32,
}
impl MergeWork {
    pub fn enc(&self) -> Vec<u8> {
        W::rec(0x0113).raw(&self.from).raw(&self.into).u32(self.day).u8(self.stage).u8(self.matter).u64(self.next).u64(self.due_place)
            .raw(&self.merge_id).u128(self.unit_fee).u64(self.units_paid).raw(&self.payer).raw(&self.asset).done()
    }
    pub fn dec(v: &[u8]) -> Option<MergeWork> {
        let mut r = Rd::val(v)?;
        Some(MergeWork { from: r.b32()?, into: r.b32()?, day: r.u32()?, stage: r.u8()?, matter: r.u8()?, next: r.u64()?, due_place: r.u64()?, merge_id: r.b32()?, unit_fee: r.u128()?, units_paid: r.u64()?, payer: r.addr()?, asset: r.b32()? })
    }
}
pub fn merge_work_key(into: &B32) -> Vec<u8> { key(0x0113, &[into]) }

/// Official `held_money` / `money` moves on the kind rows (`Balance[(kind, holder, asset)]`, a record at 0 is deleted).
fn set_bal(ex: &mut Exec, kind: u8, holder: &B32, asset: &B32, amount: u128) {
    let k = key(0x0901, &[&[kind], holder, asset]);
    if amount == 0 { ex.del(&k); } else { ex.set_balance(kind, holder, asset, amount); }
}

/// The units a transaction runs of a merge (`merges::run_units`, `bindings::merge::unit_in` under `Form::Native`), for the shapes whose units are fully read from the official source:
/// q without leftover, grants, ratings, handle, routes, policy; p without ratings. Stage 2 (leftover, 5,500), stage 3 (routes, 5,000; the GRANT counter of q absent), the free moves of stage 4,
/// stage 5's three first units of a matter with no rating of p (3,000 each) and the aliases unit (5,000), then stage 7's statement slots (3,500, a present row deleted), one unit each.
/// Returns the units run and their RU; `mw` is written back by the caller.
/// The rule set and block facts a merge unit reads (`merges::unit_of`: the validator seat from rule 12, messaging devices from rule 18, the pTDH row, the block's height and time).
fn merge_ctx(ex: &Exec) -> crate::merge_ratings::Ctx {
    crate::merge_ratings::Ctx { seat: ex.ctx.rules.version >= 12, ptdh: ex.ctx.rules.ptdh, height: ex.ctx.height, now_ms: ex.ctx.now_ms, devices: ex.ctx.rules.version >= 18 }
}
fn merge_units(ex: &mut Exec, mw: &mut MergeWork, max_units: u64, room: u64, stats: &mut crate::merge_ratings::Stats) -> Result<(u64, u64, bool), Res> {
    let (mut ran, mut ru_total) = (0u64, 0u64);
    while ran < max_units {
        if ex.ctx.max_work.saturating_sub(ex.ru()) < room { break; }
        let mut ended = false;
        let ru = if (2..=5).contains(&mw.stage) {
            // stages 2 to 5 (leftover, routes, q's ratings moved into p's list, p's ratings walked, the aliases unit) with the free moves that lead to the unit: `merge_ratings::next_unit` (docs/EXECUTOR.md 15q)
            match crate::merge_ratings::next_unit_in(ex, mw, stats, &merge_ctx(ex)) {
                Ok(Some(ru)) => ru,
                Ok(None) => return Err(Res::Gap("IDENTITY_MERGE: a merge unit past stage 5 reached through the free moves")),
                Err(g) => return Err(Res::Gap(g.0)),
            }
        } else {
            // stages 7 (q's statement slots one unit each, then the handle unit) and 8 (the close: q MERGED, its aliases re-pointed, MergeWork deleted), shared with the MERGE_WORK step (`merge_ratings::late_unit`)
            let now = ex.ctx.now_ms;
            match crate::merge_ratings::late_unit(ex, mw, now, crate::merge_ratings::HANDLE_COOLDOWN_MS) {
                Ok(Some(l)) => {
                    let e = stats.units.entry(l.what).or_default();
                    e.0 += 1;
                    e.1 += l.ru;
                    ended = l.ended;
                    l.ru
                }
                Ok(None) => return Err(Res::Gap("IDENTITY_MERGE: a merge at a stage the transaction does not run")),
                Err(g) => return Err(Res::Gap(g.0)),
            }
        };
        ex.meter_add(ru)?;
        ran += 1;
        ru_total += ru;
        // the unit that ends the merge deleted MergeWork itself (official `run_units` stops at the unit that deletes it)
        if ended { return Ok((ran, ru_total, true)); }
        ex.put(merge_work_key(&mw.into), mw.enc());
    }
    Ok((ran, ru_total, false))
}

/// 0x113 IDENTITY_MERGE (rule 10): what the OFFICIAL handler writes at inclusion (public validator `chain-exec/src/handlers/merges.rs`, `merges/mod.rs`, `bindings/merge.rs`, commit bd0c606),
/// for the one shape seen on chain (block 54,963: one wallet moves, `maxUnits` 48): the reserve `U x unitFee` is held from entry 0's address account (`Balance` kind 5 under `mergeId`), q's wallet moves to p
/// (`via` 5, `boundCycle` the Meta cycle, log UNBIND then BIND), q is MERGING (status 3, 0 wallets, `mergedInto` p) and `MergeWork[p]` (0x0113 keyed by p, 198 bytes) is written; then up to `maxUnits` units
/// run (stage 2, the routes unit, three first units of stage 5, the aliases unit that gives p's `mergedFrom` q, then q's statement slots one unit each) and the return pays the units run from the reserve back to
/// the payer, `unitsPaid` lowered. With `maxUnits` 48 and U = 73 the merge is NOT over (6 units + 42 slots run; 22 slots, the handle unit and the close are left): q stays MERGING, `MergeWork[p]` stays with
/// `next` 43 and `duePlace` 0, the reserve keeps 25 `unitFee`, and no 011c row exists until the rating scan meets p or q (`merges::queue::meet`). The whole merge ends later in the MERGE_WORK step, status 4.
pub fn identity_merge(ex: &mut Exec, b: &Body) -> R {
    if !merge_inclusion() { return identity_merge_final(ex, b); }
    let into = ex.ctx.principal;
    if into == Z32 { return Err(Res::Gap("IDENTITY_MERGE signed by a bare wallet (no destination principal)")); }
    if ex.ctx.actor_tag != 1 { return Err(Res::Gap("IDENTITY_MERGE signed by other than a wallet of the destination")); }
    let from = b.b32("from");
    if from == into { return Err(Res::Gap("IDENTITY_MERGE of a principal into itself (result code not decoded)")); }
    if b.u("keepHandle") != 0 { return Err(Res::Gap("IDENTITY_MERGE keepHandle (the handle move is not decoded)")); }
    let src = ex.principal(&from).ok_or(Res::Gap("IDENTITY_MERGE: the source principal is absent (result code not decoded)"))?;
    let dst = ex.principal(&into).ok_or(Res::State("merge: destination principal"))?;
    if src.status != 1 || dst.status != 1 || src.merged_into.is_some() { return Err(Res::Gap("IDENTITY_MERGE of a principal that is not active, or already merged (result codes not decoded)")); }
    if src.kind != dst.kind { return Err(Res::Gap("IDENTITY_MERGE of two principals of different kinds (result code not decoded)")); }
    // check 4 (`merged_from`) and the handle unit are modelled: stage 5's aliases unit and `merge_ratings::late_unit` (stage 7 handle, stage 8 close) re-express the official `bindings::merge` units
    if dst.merged_from.len() + 1 + src.merged_from.len() > MERGE_MAX_ALIASES { return Err(Res::Gap("IDENTITY_MERGE over maxMergedAliases (0x1006 not modelled)")); }
    let ws = bound_wallets(ex, &from);
    if ws.len() != src.wallets as usize { return Err(Res::Gap("IDENTITY_MERGE of a source whose bound wallets are not its wallet count")); }
    // each entry after entry 0 and the first consent adds `per_entry_in` to the opWork (`base_op_work` counts one; `tx_exec` hands the count over)
    ex.meter_add(MERGE_PER_ENTRY * ex.ctx.hooks.merge_extra_entries)?;
    // check 3 (official `merge`): both sides' wallets within maxWalletsPerIdentity, else IDENTITY_FULL (0x210F, field 0)
    if dst.wallets as u16 + src.wallets as u16 > ex.ctx.rules.max_wallets as u16 { return fail(0x210f, 0); }
    // 1. MergeWork[p] and MergeWork[q] absent (0x2114), and no singleton
    if ex.has(&merge_work_key(&into)) || ex.has(&merge_work_key(&from)) || ex.has(&key(0x0113, &[])) { return Err(Res::Gap("IDENTITY_MERGE while a merge is under way (MERGE_RUNNING not modelled)")); }
    // 2. a rating reduction of p or q (0x2705)
    if let Some(j) = ex.get(&key(0x0709, &[])).and_then(|v| Rd::val(v)?.b32()) {
        if j == into || j == from { return Err(Res::Gap("IDENTITY_MERGE while a reduction of p's or q's ratings runs (0x2705 not modelled)")); }
    }
    // 5. ratings of either side are walked by stages 4 and 5 (`merge_ratings`, docs/EXECUTOR.md 15q): U counts them (n_p + 2 n_q, matters 1, 2 and 3 of RaterBudget.count)
    let count_of = |ex: &Exec, x: &B32| -> Result<u64, Res> {
        let mut n = 0u64;
        for m in 1..=3u8 {
            if let Some(v) = ex.get(&key(0x0703, &[x, &[m]])) { n += RaterBudget::dec(v).ok_or(Res::State("0703"))?.count as u64; }
        }
        Ok(n)
    };
    let (n_p, n_q) = (count_of(ex, &into)?, count_of(ex, &from)?);
    // q's GRANT counter (kind 7), validator authorization, policy and PtdhHolder-free shape
    if ex.has(&key(0x0003, &[&[7], &from])) { return Err(Res::Gap("IDENTITY_MERGE of a source that granted (stage 3 revokes each grant: not modelled)")); }
    if src.grants != 0 || src.session_keys != 0 { return Err(Res::Gap("IDENTITY_MERGE of a source with grants or session keys")); }
    if ex.has(&key(0x0109, &[&from])) || ex.has(&key(0x0c12, &[&from])) { return Err(Res::Gap("IDENTITY_MERGE of a source with a policy or a validator authorization (the routes unit deletes them)")); }
    let (ru_fee, cur) = (ex.ctx.hooks.merge_ru_fee.ok_or(Res::Gap("IDENTITY_MERGE: the block's base fee for RU is not known to the handler"))?, ex.ctx.hooks.merge_currency);
    let r = ex.ctx.actor;
    // meter of the checks: check 5 reads the caps of p's and q's wallets (3,700 a wallet)
    ex.meter_add(MERGE_PER_CAP_WALLET * (dst.wallets as u64 + src.wallets as u64))?;
    // with the pTDH row (rule 10): check 7 reads q's PtdhHolder (U counts each grant q gave 13 units, `grantsOut`), check 8 reads p's (`usedRep`, `usedNic`, `usedWaveRep` must be 0, else 0x2118); each flat 3,700
    if ex.ctx.rules.ptdh {
        ex.meter_add(MERGE_PTDH_READ)?;
        if ptdh_holder(ex, 1, &from)?.is_some_and(|h| h.grants_out != 0) { return Err(Res::Gap("IDENTITY_MERGE of a source that lent TDH (grantsOut: the P65 walk and its 13 units in U are not modelled)")); }
        ex.meter_add(MERGE_PTDH_READ)?;
        if ptdh_holder(ex, 1, &into)?.is_some_and(|h| h.used.iter().any(|u| *u != 0)) { return Err(Res::Gap("IDENTITY_MERGE into a principal with lent TDH in use (MERGE_TDH_LENT 0x2118 not modelled)")); }
    }
    // 7. U = n_p + 2 n_q + grants (1, the counter absent) + 72; unitFee = base fee x 25,000; the reserve `U x unitFee` is compared to `Balance[ADDRESS r]`
    let units = n_p + 2 * n_q + 1 + MERGE_FIXED_UNITS;
    let unit_fee = ru_fee.checked_mul(MERGE_DEAREST_UNIT as u128).ok_or(Res::Gap("unitFee past 2^128"))?;
    let amount = unit_fee.checked_mul(units as u128).ok_or(Res::Gap("reserve past 2^128"))?;
    let rk = addr_word(&r);
    let bal_r = ex.balance(2, &rk, &cur);
    if bal_r < amount { return Err(Res::Gap("IDENTITY_MERGE: the payer's address balance is below the reserve (0x1007 not modelled)")); }
    // effect 1: the reserve (`held_money::hold`): Balance[ADDRESS r] -> Balance[(5, mergeId, cur)]
    let merge_id = object_id(&ex.ctx.tx_id, 0, 0x113);
    set_bal(ex, 2, &rk, &cur, bal_r - amount);
    set_bal(ex, 5, &merge_id, &cur, amount);
    // effect 3: step 1 (`merges::start`): q's wallets move to p ascending by address, each charged `per_moved_wallet` (13,800 RU) as it moves, `via` 5, its `cid` kept, `boundCycle` the merge's day; the log takes UNBIND then BIND
    let day = ex.meta_cycle().ok_or(Res::State("0001 meta"))?;
    let a = ws.first().copied().unwrap_or([0u8; 20]);
    for w in &ws {
        ex.meter_add(MERGE_PER_MOVED_WALLET)?;
        if ex.ctx.rules.ptdh {
            // `membership::bind_merged` with the pTDH row: the wallet's PtdhHolder is read; a holder with `inKeys` sets p's receiving-mask bit (p's holder read, the mask write): not modelled
            match ptdh_holder(ex, 2, &addr_word(w))? {
                None => ex.meter_add(MERGE_PTDH_ABSENT)?,
                Some(h) if h.in_keys == 0 => ex.meter_add(MERGE_PTDH_READ)?,
                Some(_) => return Err(Res::Gap("IDENTITY_MERGE of a wallet that is the grantee of a TDH lend (p's receiving mask would be written: not modelled)")),
            }
        }
        let cid = ex.binding(w).map(|x| x.cid).unwrap_or(Z32);
        // `membership::unbind_under` under the validator seat (rule 12+): q's seat is read, one read charged as made (`SEAT_UNBIND_READS`); the seat itself goes when it names the wallet (not modelled: a gap)
        if ex.ctx.rules.version >= 12 {
            ex.meter_add(MERGE_PTDH_READ)?;
            if ex.has(&key(0x0134, &[&from])) { return Err(Res::Gap("IDENTITY_MERGE of a source holding a validator seat (validator_seat::unbound is not modelled)")); }
        }
        // native membership's unbinding (`membership::unbind_under` with no policy rule): the wallet leaves BoundAt by swap, an UNBIND is logged; no incident moves and no validator hook runs (`bindings::unbind` is [L] only)
        unlist(ex, &from, w)?;
        log_append(ex, 2, &from, w)?;
        bind(ex, w, &into, 5, cid, day)?;
    }
    let mut s2 = ex.principal(&from).ok_or(Res::State("merge: source"))?;
    s2.status = 3;
    s2.merged_into = Some(into);
    ex.put_principal(&from, &s2);
    let mut mw = MergeWork { from, into, day, stage: 2, matter: 0, next: 0, due_place: 0, merge_id, unit_fee, units_paid: units, payer: r, asset: cur };
    ex.put(merge_work_key(&into), mw.enc());
    // effects 4 and 5: the units (each starts while `unitRoom` of maxWork remains) and the return
    let room = MERGE_DEAREST_UNIT + 800 * 50;
    let mut stats = crate::merge_ratings::Stats::default();
    let (ran, _, ended) = merge_units(ex, &mut mw, b.u("maxUnits") as u64, room, &mut stats)?;
    merge_settle(ex, &mut mw, ran, ended)?;
    if std::env::var("EXEC_MERGE_DUMP").is_ok_and(|v| v == "1") {
        eprintln!("[merge-dump] 0x113 at block {}: p {} q {} wallet {} U {units} unitFee {unit_fee} reserve {amount} units run {ran} MergeWork stage {} matter {} next {} unitsPaid {} payer balance {} -> {}",
            ex.ctx.height, hex::encode(&into[..4]), hex::encode(&from[..4]), hex::encode(a), mw.stage, mw.matter, mw.next, mw.units_paid, bal_r, ex.balance(2, &rk, &cur));
        eprintln!("[merge-dump] 0x113 ratings: p gave {n_p}, q gave {n_q}; U = {n_p} + 2 x {n_q} + 1 + {MERGE_FIXED_UNITS} = {units}; the transaction's units: {}", stats.line());
        let mut fams: BTreeMap<u16, (u32, u32)> = BTreeMap::new();
        for w in &ex.writes { let e = fams.entry(w.tag).or_default(); if w.removed { e.1 += 1 } else { e.0 += 1 } }
        eprintln!("[merge-dump] families written (puts/dels): {}", fams.iter().map(|(t, (p, d))| format!("{t:04x}:p{p}/d{d}")).collect::<Vec<_>>().join(" "));
        for w in ex.writes.iter().filter(|w| !w.removed) { if let Some(v) = ex.get(&w.key) { eprintln!("[merge-dump] row {} = {}", hex::encode(&w.key), hex::encode(v)); } }
    }
    ex.note("IDENTITY_MERGE inclusion writes and work follow the official handler (no fitted RU since 0.3.30); the real header RU 527,400 of block 54,963 is reproduced term by term (docs/EXECUTOR.md 15t)");
    Ok(())
}

/// Official `merges::settle` (`handlers::merges::{merge, step}`): when the merge ended in this transaction (point 4) one `unitFee` goes to FEE_POOL if it held a place in the chain's queue and the rest of the reserve
/// (which holds what the units would have been paid) to the reservePayer; else the units run are paid back to the payer from the reserve and `unitsPaid` falls, `MergeWork` rewritten.
fn merge_settle(ex: &mut Exec, mw: &mut MergeWork, ran: u64, ended: bool) -> R {
    let (merge_id, cur, unit_fee, into) = (mw.merge_id, mw.asset, mw.unit_fee, mw.into);
    let rk = addr_word(&mw.payer);
    if ended {
        if mw.due_place != 0 { pay_unit_fee(ex, &merge_id, &cur, unit_fee)?; }
        let rest = ex.balance(5, &merge_id, &cur);
        if rest != 0 {
            set_bal(ex, 5, &merge_id, &cur, 0);
            let now_r = ex.balance(2, &rk, &cur);
            set_bal(ex, 2, &rk, &cur, now_r + rest);
        }
    } else if ran > 0 {
        let covered = ran.min(mw.units_paid);
        let back = unit_fee * covered as u128;
        let held = ex.balance(5, &merge_id, &cur);
        set_bal(ex, 5, &merge_id, &cur, held - back);
        let now_r = ex.balance(2, &rk, &cur);
        set_bal(ex, 2, &rk, &cur, now_r + back);
        mw.units_paid -= covered;
        ex.put(merge_work_key(&into), mw.enc());
    }
    Ok(())
}

/// 0x114 IDENTITY_MERGE_STEP (rule 10, official `handlers::merges::step`): more units of the merge into `into`, at the sender's cost. `MergeWork[into]` must exist (0x1002, field 1); the reserve and
/// `Balance[ADDRESS reservePayer]` are read, 3,700 present or 2,400 absent each (admission counted both present and the transaction started without them: `step_reserve_reads`); a transaction with a principal adds
/// the envelope's 9,800 (`step_principal_extra`); units run up to `maxUnits` while 72,550 RU of maxWork remain (`step_unit_room`, the unit room and the return's 151 bytes at 50); then the return to the reservePayer.
pub fn identity_merge_step(ex: &mut Exec, b: &Body) -> R {
    let into = b.b32("into");
    let Some(v) = ex.get(&merge_work_key(&into)) else { return fail(0x1002, 0x10000) };
    let mut mw = MergeWork::dec(v).ok_or(Res::State("0x0113 MergeWork does not decode"))?;
    if ex.ctx.principal != Z32 { ex.meter_add(9_800)?; }
    for k in [key(0x0901, &[&[5], &mw.merge_id, &mw.asset]), key(0x0901, &[&[2], &addr_word(&mw.payer), &mw.asset])] {
        let c = if ex.has(&k) { MERGE_PTDH_READ } else { MERGE_PTDH_ABSENT };
        ex.meter_add(c)?;
    }
    let room = MERGE_DEAREST_UNIT + 800 * 50 + 151 * 50;
    let mut stats = crate::merge_ratings::Stats::default();
    let (ran, _, ended) = merge_units(ex, &mut mw, b.u("maxUnits") as u64, room, &mut stats)?;
    merge_settle(ex, &mut mw, ran, ended)
}

/// Official `merges::reserve::pay_fee` (`held_money::pay_fee`) for a merge that held a place in the chain's queue and is ended by a transaction (`merges::settle`, point 4): one `unitFee` moves from the reserve
/// (`Balance[(5, mergeId, cur)]`) into FEE_POOL (kind 0x0b) and `FeeShares.unassigned` (`0a07` bytes 20..36, all-zero while absent). Nothing moves while the reserve has no record. Same as `day_roll::pay_fee` on the
/// overlay; differential in `tests/official_synth_book.rs`.
pub fn pay_unit_fee(ex: &mut Exec, merge_id: &B32, cur: &B32, amount: u128) -> R {
    if amount == 0 || ex.get(&key(0x0901, &[&[5], merge_id, cur])).is_none() { return Ok(()); }
    let held = ex.balance(5, merge_id, cur);
    if held < amount { return Err(Res::Gap("a merge's reserve holds less than the fee it pays (the official handler stops the block)")); }
    set_bal(ex, 5, merge_id, cur, held - amount);
    let pool = crate::tx_exec::fee_pool();
    let had = ex.balance(0x0b, &pool, cur);
    set_bal(ex, 0x0b, &pool, cur, had + amount);
    let k = vec![0x0a, 0x07];
    let mut v7 = match ex.get(&k).cloned() {
        Some(v) if v.len() == 36 => v,
        Some(_) => return Err(Res::Gap("the FeeShares record 0a07 is not 36 bytes")),
        None => crate::predict_sys::val(0x0a07, &[&[0u8; 8], &[0u8; 8], &[0u8; 16]]),
    };
    let un = u128::from_be_bytes(v7[20..36].try_into().unwrap()) + amount;
    v7[20..36].copy_from_slice(&un.to_be_bytes());
    ex.put(k, v7);
    Ok(())
}

/// 0x110 `membership::remove` 0x103288300 (rule 6).
pub fn remove(ex: &mut Exec, b: &Body) -> R {
    let (w, pid, now) = (b.addr("wallet"), ex.ctx.principal, ex.ctx.now_ms);
    match ex.binding(&w) { Some(x) if x.principal == pid => {} _ => return fail(0x2111, 0x10000) }
    let p = ex.principal(&pid).ok_or(Res::State("membership::principal"))?;
    if p.wallets < 2 { return fail(0x2110, 0); }
    unlist(ex, &pid, &w)?;
    log_append(ex, 2, &pid, &w)?;
    ex.put(key(0x0114, &[&w]), LeftAt { left_ms: now, from: pid }.enc());
    if w == p.anchor {
        let (new, n) = lowest_bound(ex, &pid).ok_or(Res::State("lowest_bound of an empty identity"))?;
        // price per remaining wallet: table 0 and 2: 3700, table 1: 500 (OPS-HANDLERS-1xx 9d)
        let price = if ex.ctx.rules.work_selector == 1 { 500 } else { 3700 };
        ex.meter_add(price * n as u64)?;
        let mut p2 = ex.principal(&pid).ok_or(Res::State("membership::principal"))?;
        p2.anchor = new;
        ex.put_principal(&pid, &p2);
    }
    Ok(())
}

pub fn deleg_keys(scope: u8, holder: &B32, coll: &Addr, del: &Addr, uc: u16, all: u8, tok: &B32) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let (u, a) = (uc.to_be_bytes(), [all]);
    let s = [scope];
    (
        key(0x0120, &[&s, holder, coll, del, &u, &a, tok]),
        key(0x0121, &[del, &s, holder, coll, &u, &a, tok]),
        key(0x0122, &[coll, &s, holder, del, &u, &a, tok]),
    )
}

/// 0x120 `delegation::set` 0x103275d00 (rule 6): no failure code of its own.
pub fn delegation_set(ex: &mut Exec, b: &Body) -> R {
    let (scope, holder) = match ex.ctx.actor_tag {
        0 => (2u8, addr_word(&ex.ctx.actor)),
        _ => {
            if ex.ctx.principal == Z32 { return Err(Res::Internal("a delegation signed by no wallet past step 9")); }
            (1u8, ex.ctx.principal)
        }
    };
    let (coll, del, uc, all, tok) = (b.addr("collection"), b.addr("delegate"), b.u("useCase") as u16, b.u("allTokens") as u8, b.b32("tokenId"));
    // rule 10 identity extras (safety row A2): a term for every use case but 997, which needs a delegate bound to the holder identity
    if ex.ctx.rules.version >= 10 { super::extras::delegation_set_rules(ex, scope, &holder, b)?; }
    let (k0, k1, k2) = deleg_keys(scope, &holder, &coll, &del, uc, all, &tok);
    let existed = ex.has(&k0);
    let val = W::rec(0x0120).u64(b.u("expiry") as u64).u8(2).u64(ex.ctx.height).u64(0).u32(0).raw(&ex.ctx.actor).done();
    ex.put(k0, val);
    if !existed {
        ex.put(k1, empty_val(0x0121));
        ex.put(k2, empty_val(0x0122));
    }
    Ok(())
}

/// 0x124 DELEGATION_RENOUNCE (rule 10; official `handlers::identity_extras::renounce`, v0.31.18, Apache-2.0): the delegate (the signing wallet, tied to the body by step 6) deletes a record that names it:
/// 0x2120 when the record is absent, else the record and its two index records go. No holder check (the holder may be anyone); a renounced 998 record ends a manager's right.
pub fn delegation_renounce(ex: &mut Exec, b: &Body) -> R {
    let (scope, holder) = (b.u("scope") as u8, b.b32("holder"));
    let (coll, del, uc, all, tok) = (b.addr("collection"), b.addr("delegate"), b.u("useCase") as u16, b.u("allTokens") as u8, b.b32("tokenId"));
    let (k0, k1, k2) = deleg_keys(scope, &holder, &coll, &del, uc, all, &tok);
    if !ex.has(&k0) { return fail(0x2120, 0); }
    ex.del(&k0);
    ex.del(&k1);
    ex.del(&k2);
    Ok(())
}

/// 0x121 `delegation::revoke` 0x103275ff0 (rule 6).
pub fn delegation_revoke(ex: &mut Exec, b: &Body) -> R {
    if ex.ctx.actor_tag != 0 && ex.ctx.principal == Z32 { return Err(Res::Internal("a delegation signed by no wallet past step 9")); }
    let (scope, holder) = (b.u("scope") as u8, b.b32("holder"));
    if scope == 2 && ex.ctx.principal != Z32 {
        let ok = word_addr(&holder).and_then(|a| ex.binding(&a)).map(|x| x.principal == ex.ctx.principal).unwrap_or(false);
        if !ok { return fail(0x2121, 0x20000); }
    }
    let (coll, del, uc, all, tok) = (b.addr("collection"), b.addr("delegate"), b.u("useCase") as u16, b.u("allTokens") as u8, b.b32("tokenId"));
    let (k0, k1, k2) = deleg_keys(scope, &holder, &coll, &del, uc, all, &tok);
    if !ex.has(&k0) { return fail(0x2120, 0); }
    ex.del(&k0);
    ex.del(&k1);
    ex.del(&k2);
    Ok(())
}
