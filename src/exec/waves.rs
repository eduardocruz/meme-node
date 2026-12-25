//! 0x504 MODERATION_DECIDE, 0x501 WAVE_CREATE, 0x502 WAVE_POLICY_REPLACE, 0x503 WAVE_CLOSE (spec V69; 0.29.0 `handlers::waves::*` 0x1032ecdd0..0x1032f1160, `lifecycle::policy_replace`
//! 0x1033bcab0, `decisions::entry_leave` 0x103262fa0; [BIN], no tx on chain yet). Layouts: `r7.rs`.
use super::decisions::{entry_leave, want_leave};
use super::member::{numbers_assign, object_id};
use super::r7::*;
use super::rec::*;
use super::{fail, Body, Exec, Res, R};
use crate::hash::B32;

pub const MODERATE_BASE_WORK: u64 = 41_400;
/// The removal action of V69.4 ("for the removal action `entry_leave`"): the action numbers are not in the spec; 2 is a placeholder [INF: MOD_ACTION_REMOVE].
pub const MOD_ACTION_REMOVE: u8 = 2;
/// Meter charged per subject by "the meter for the subject loop" (V69.4, 0x1009 when over budget): the amount is not given; the per-subject reads are plain gets (V65.8), so 0 [INF: MOD_SUBJECT_METER].
pub const MOD_SUBJECT_METER: u64 = 0;
/// A subject whose decision belongs to another wave: 0x2504 SUBJECT_NOT_IN_WAVE (V69.4, [INF] "the code is in the table but its store was not seen"); detail `field 4 << 16 | item` [INF].
pub const SUBJECT_FIELD: u32 = 4;

/// 0506 moderation value (V47.1, V69.4): action u8, policy version u32, subject version u32, until u64, reasonHash b32, subjectId b32 = 81 (+ the 4-byte tag; record 215). Key (wave, subject).
pub fn moderation_value(action: u8, policy_version: u32, subject_version: u32, until: u64, reason: &B32, subject: &B32) -> Vec<u8> {
    W::rec(0x0506).u8(action).u32(policy_version).u32(subject_version).u64(until).raw(reason).raw(subject).done()
}
/// RU (V69.4): sig + 41,400 + 3,700 x reads + 50 x (215 x subjects [+ 146 if nonce 0]) (+ the swap-remove's rewrites, which add no bytes).
pub fn moderate_ru(sig: u64, nonce: u64, reads: u64, subjects: u64) -> u64 { sig + MODERATE_BASE_WORK + 3_700 * reads + 50 * ((if nonce == 0 { 146 } else { 0 }) + 215 * subjects) }

/// 0x504 `moderation_decide` (V69.4): `open_wave`; `is_manager`, failing that a moderator 0403 row (one metered `Reader::read`) else 0x1004 d 0x10000; `policyVersion` against the wave's
/// policy version (0x1001 d 0x20000); `until` overflow 0x1008 d 0x40000 (taken as `now + until` overflowing [INF]); per subject: 0603 (0x1002), its 0601 decision must belong to the wave (0x2504),
/// 0506 read, `records::write` 0506, and for the removal action `entry_leave`. An existing 0506 row would be a `records::write` on an existing key (V69.4): refused as a `Gap` (that path is not decoded).
/// The subject's `version` is stored, not compared with the entry's [INF: V69.4 lists no compare].
pub fn moderation_decide(ex: &mut Exec, b: &Body) -> R {
    let wid = b.b32("waveId");
    let w = open_wave(ex, &wid)?;
    let me = ex.ctx.principal;
    if !is_manager(ex, &wid, &w, &me)? {
        ex.meter_add(3_700)?;
        let ok = ex.get(&role_key(&wid, &me, ROLE_MODERATOR)).and_then(|v| RoleGrant::dec(v)).map_or(false, |g| g.expires == 0 || g.expires > ex.ctx.now_ms); // `is_moderator`: role 2 (V70.2); its expiry rule is taken as `is_manager`'s [INF]
        if !ok { return fail(0x1004, 0x10000); }
    }
    let pv = b.u("policyVersion") as u32;
    if pv != w.policy_version { return fail(0x1001, 0x20000); }
    let (action, until) = (b.u("action") as u8, b.u("until") as u64);
    if ex.ctx.now_ms.checked_add(until).is_none() { return fail(0x1008, 0x40000); }
    let reason = b.b32("reasonHash");
    for (i, s) in b.arr("subjects").iter().enumerate() {
        let item = i as u32 + 1;
        ex.meter_add(MOD_SUBJECT_METER)?;
        let sid = s.b32("subjectId");
        let ev = ex.get(&key(0x0603, &[&sid])).cloned().ok_or(Res::Fail(0x1002, (SUBJECT_FIELD << 16) | item))?;
        let dec: B32 = ev.get(4..36).ok_or(Res::State("0603 value too short"))?.try_into().unwrap();
        let dv = ex.get(&key(0x0601, &[&dec])).cloned().ok_or(Res::State("0601 of the subject's decision"))?;
        if dv.get(4..36) != Some(&wid[..]) { return fail(0x2504, (SUBJECT_FIELD << 16) | item); }
        let mk = key(0x0506, &[&wid, &sid]);
        if ex.has(&mk) { return Err(Res::Gap("0x504: a 0506 row already exists for the subject (`records::write` on an existing key / an update path is not decoded)")); }
        ex.put(mk, moderation_value(action, pv, s.u("version") as u32, until, &reason, &sid));
        if action == MOD_ACTION_REMOVE { entry_leave(ex, &sid, &ev)?; }
    }
    Ok(())
}
/// Keys 0x504 reads: the wave and manager keys, the moderator row, and per subject its 0603, 0601, 0506 and (removal) the whole entry list of its decision.
pub fn want_moderate(get: Get, scan: Scan, who: &B32, b: &Body) -> Vec<Vec<u8>> {
    let wid = b.b32("waveId");
    let mut want = vec![role_key(&wid, who, ROLE_MODERATOR)];
    want_manager(get, scan, &mut want, &wid, who);
    for s in b.arr("subjects") {
        let sid = s.b32("subjectId");
        want.extend([key(0x0506, &[&wid, &sid]), key(0x0603, &[&sid])]);
        let Some(ev) = get(&key(0x0603, &[&sid])).filter(|v| v.len() >= 36) else { continue };
        let dec: B32 = ev[4..36].try_into().unwrap();
        want.push(key(0x0601, &[&dec]));
        if b.u("action") as u8 == MOD_ACTION_REMOVE {
            // several removals in one tx change the list the next one reads: take the whole list of the decision
            want.extend(want_leave(get, &sid));
            for (k, v) in scan(&key(0x0610, &[&dec])) {
                want.push(k);
                if let Some(m) = Rd::val(&v).and_then(|mut r| r.b32()) { want.extend(want_leave(get, &m)); }
            }
        }
    }
    want
}

pub const CREATE_BASE_WORK: u64 = 53_800;
pub const POLICY_BASE_WORK: u64 = 57_100;
pub const CLOSE_BASE_WORK: u64 = 40_400;
/// `numbers::assign` kind of a wave (V65 note: kind 8 for a wave, kind 10 an entry, 9 a decision), scope 32 zero bytes (V64.5).
pub const WAVE_NUMBER_KIND: u8 = 8;

fn gref(v: &crate::opschema::Val) -> GRef { let b = Body(v); GRef { id: b.b32("groupId"), ver: b.u("version") as u32 } }

/// RU of a 0x501 (V69.1): sig + 53,800 + 3,700 x reads (1 controller + 3 groups) + 50 x (222 + 329 + 179 + 302 [+ 146 if nonce 0]); the 302 holds when the kind-8 counter exists.
pub fn create_ru(sig: u64, nonce: u64) -> u64 { sig + CREATE_BASE_WORK + 3_700 * 4 + 50 * ((if nonce == 0 { 146 } else { 0 }) + 222 + 329 + 179 + 302) }

/// 0x501 `wave_create` (V69.1): `check_controller` (field 2), `resolve` readGroup / postGroup (fields 3 / 4), `resolve_admin` (field 5; the admin group must not be the open group, 0x1004), waveId =
/// object_id(txId, 0, 0x501); writes in order: 0502 (waveId, 1), `policy_hash` (not stored anywhere the 227-byte layout can hold), 0501 (version 1, status 1, policyVersion 1, decisionCount 0, 64-byte tail zero [INF]),
/// 0403 manager row of the controller word (role 1, version 1, expiresAt 0; grantor = the tx principal [INF]; V70.2: member = the controller word), `numbers::assign(kind 8)`. The wave's `metadataCid` is not stored in 0501.
pub fn wave_create(ex: &mut Exec, b: &Body) -> R {
    let ctl = b.opt_b32("controller");
    check_controller(ex, ctl, 2)?;
    let (rg, pg, ag) = (gref(b.f("readGroup")), gref(b.f("postGroup")), gref(b.f("adminGroup")));
    resolve(ex, &rg, 3)?;
    resolve(ex, &pg, 4)?;
    resolve_admin(ex, &ag, 5)?;
    let me = ex.ctx.principal;
    let wid = object_id(&ex.ctx.tx_id, 0, 0x501);
    let pv = policy_value(rg, pg, ag, ex.ctx.height);
    let ph = policy_hash(&pv);
    ex.put(key(0x0502, &[&wid, &1u32.to_be_bytes()]), pv);
    let w = Wave { wave_type: b.u("waveType") as u8, controller: Some(ctl.unwrap_or(me)), version: 1, status: WAVE_OPEN, read: rg, post: pg, admin: ag, policy_version: 1, policy_hash: ph, cid: b.bytes("metadataCid"), decision_count: 0, origin: 1 };
    ex.put(key(0x0501, &[&wid]), w.enc());
    ex.put(role_key(&wid, &ctl.unwrap_or(me), ROLE_MANAGER), RoleGrant { version: 1, grantor: me, expires: 0 }.enc());
    numbers_assign(ex, WAVE_NUMBER_KIND, &Z32, &wid);
    Ok(())
}

/// RU of a 0x502 wave form that changes a group (official `handlers/waves.rs`; the binary-era V69.2 model also read the controller): sig + 57,100 + 3,700 x (is_manager reads + 3 group reads) + 50 x (222 [+ 146 if nonce 0]).
pub fn policy_ru(sig: u64, nonce: u64, manager_reads: u64) -> u64 { sig + POLICY_BASE_WORK + 3_700 * (manager_reads + 3) + 50 * ((if nonce == 0 { 146 } else { 0 }) + 222) }

/// 0x502 `wave_policy_replace`, wave form (V69.2): `open_wave`, `is_manager` (0x1004 d 0x10000); `decisionId` present is `lifecycle::policy_replace` (a decision's policy and config: the 060d / 0601
/// DecisionConfig encoding is not decoded) and refuses with a `Gap`. Without it: `check_controller(newController)` (field 5), `resolve` read / post (6 / 7), `resolve_admin` (8), a changed admin or read group
/// by a non-controller 0x1004 d 0x80000, `expectedVersion != version` 0x1001 d 0x20000, an identical policy 0x100c, then put 0502 (policy version + 1; the 0502 key carries the new version `nv` = the record version + 1) and put 0501 (version + 1, policyVersion + 1, the three refs, the controller).
pub fn wave_policy_replace(ex: &mut Exec, b: &Body) -> R {
    let wid = b.b32("waveId");
    let w = open_wave(ex, &wid)?;
    let me = ex.ctx.principal;
    if !is_manager(ex, &wid, &w, &me)? { return fail(0x1004, 0x10000); }
    if b.opt_b32("decisionId").is_some() { return Err(Res::Gap("0x502 with a decisionId is `lifecycle::policy_replace`: the decision policy / config rows (0601, 060d) are not decoded (V69.2)")); }
    // Official `handlers/waves.rs` `wave_policy_replace` (v0.31.18, Apache-2.0, re-expressed): the controller read only when a new controller is named (and only the wave's controller may name one, field 5),
    // a changed admin group is the controller's alone (field 8), `expectedVersion` is the Wave's `version` (field 2), then the three group reads; a refusal 0x100c needs the groups, the controller and the
    // metadata CID all unchanged; a WavePolicy row (version + 1) is written only when a group changed, the Wave always (version + 1, the new CID).
    let nc = b.opt_b32("newController").filter(|c| *c != Z32);
    let (rg, pg, ag) = (gref(b.f("readGroup")), gref(b.f("postGroup")), gref(b.f("adminGroup")));
    if nc.is_some() && w.controller != Some(me) { return fail(0x1004, 0x50000); }
    if ag != w.admin && w.controller != Some(me) { return fail(0x1004, 0x80000); }
    if b.u("expectedVersion") != u128::from(w.version) { return fail(0x1001, 0x20000); }
    if let Some(c) = nc { check_controller(ex, Some(c), 5)?; }
    resolve(ex, &rg, 6)?;
    resolve(ex, &pg, 7)?;
    if ag == w.admin { resolve(ex, &ag, 8)?; } else { resolve_admin(ex, &ag, 8)?; }
    let groups_change = rg != w.read || pg != w.post || ag != w.admin;
    let controller = nc.or(w.controller);
    let cid = b.bytes("metadataCid");
    if !groups_change && cid == w.cid && controller == w.controller { return fail(0x100c, 0); }
    let nv = w.version.checked_add(1).ok_or(Res::Internal("wave version overflow"))?;
    let mut nw = Wave { controller, version: nv, cid, ..w.clone() };
    if groups_change {
        let npv = w.policy_version.checked_add(1).ok_or(Res::Internal("wave policy version overflow"))?;
        let pv = policy_value(rg, pg, ag, ex.ctx.height);
        nw.policy_hash = policy_hash(&pv);
        nw.policy_version = npv;
        nw.read = rg;
        nw.post = pg;
        nw.admin = ag;
        ex.put(key(0x0502, &[&wid, &npv.to_be_bytes()]), pv);
    }
    ex.put(key(0x0501, &[&wid]), nw.enc());
    Ok(())
}

/// RU of a 0x503 (V69.3): sig + 40,400 + 50 x (146 if nonce 0) (no Reader reads, no new bytes).
pub fn close_ru(sig: u64, nonce: u64) -> u64 { sig + CLOSE_BASE_WORK + 50 * if nonce == 0 { 146 } else { 0 } }

/// 0x503 `wave_close` (V69.3): `open_wave`, only the wave's controller (0x1004 d 0x10000), `expectedVersion != version` (0x1001 d 0x20000 [INF detail]), live decisions 0x2506, then 0501 with version + 1 and status 2.
/// The decision count is the u32 `+0xcc` of the in-memory 0501 (V71.3; wire slot `r7::WAVE_OFF_DECISION_COUNT` = 226 [BIN V73.7]): non-zero -> 0x2506 (WAVE_HAS_DECISIONS, detail 0 [INF]).
/// If the count reads 0 but a 0601 value still names the wave, the count is stale for that record: a named `Gap` rather than closing a wave that has decisions.
pub fn wave_close(ex: &mut Exec, b: &Body) -> R {
    let wid = b.b32("waveId");
    let w = open_wave(ex, &wid)?;
    if w.controller != Some(ex.ctx.principal) { return fail(0x1004, 0x10000); }
    if b.u("expectedVersion") != u128::from(w.policy_version) { return fail(0x1001, 0x20000); }
    if w.decision_count != 0 { return fail(0x2506, 0); }
    if wave_has_decisions(ex, &wid) { return Err(Res::Gap("0x503: a 0601 decision names the wave while the 0501 decision count (@226) reads 0: the count is stale for this record")); }
    ex.put(key(0x0501, &[&wid]), Wave { version: w.version + 1, status: WAVE_CLOSED, ..w }.enc());
    Ok(())
}

/// Keys of 0x501 / 0x502 / 0x503 (see `r7::wants`).
pub fn want_wave(op: u16, get: Get, scan: Scan, who: &B32, b: &Body) -> Vec<Vec<u8>> {
    let mut want = vec![];
    match op {
        0x501 => {
            want.extend([key(0x0101, &[&b.opt_b32("controller").unwrap_or(*who)]), key(0x0003, &[&[WAVE_NUMBER_KIND], &Z32])]);
            for f in ["readGroup", "postGroup"] { want_resolve(&mut want, &gref(b.f(f))); }
            want_resolve_admin(&mut want, get, &gref(b.f("adminGroup")));
        }
        0x502 => {
            let wid = b.b32("waveId");
            want_manager(get, scan, &mut want, &wid, who);
            want.push(key(0x0101, &[&b.opt_b32("newController").unwrap_or(*who)]));
            for f in ["readGroup", "postGroup"] { want_resolve(&mut want, &gref(b.f(f))); }
            want_resolve_admin(&mut want, get, &gref(b.f("adminGroup")));
            if let Some(w) = get(&key(0x0501, &[&wid])).and_then(|v| Wave::dec(&v)) { want.push(key(0x0502, &[&wid, &(w.version + 1).to_be_bytes()])); want.push(key(0x0502, &[&wid, &(w.policy_version + 1).to_be_bytes()])); }
        }
        _ => {
            want.push(key(0x0501, &[&b.b32("waveId")]));
            want.extend(scan(&key(0x0601, &[])).into_iter().map(|x| x.0));
        }
    }
    want
}

#[cfg(test)]
mod tests_wave {
    use super::*;
    use crate::exec::record_size;
    use crate::exec::r7::th::*;
    use crate::exec::Status;
    use crate::opschema::Val;
    const G_READ: B32 = [0x61; 32];
    const G_POST: B32 = [0x62; 32];
    const G_ADMIN: B32 = [0x63; 32];
    fn gv(id: &B32, ver: u32) -> Val { Val::Struct(vec![("groupId".into(), Val::BytesN(id.to_vec())), ("version".into(), Val::Uint(ver as u128))]) }
    fn cbody(admin: &B32) -> Val {
        Val::Struct(vec![("waveType".into(), Val::Uint(1)), ("controller".into(), Val::Opt(None)), ("readGroup".into(), gv(&G_READ, 1)), ("postGroup".into(), gv(&G_POST, 0)), ("adminGroup".into(), gv(admin, 1)), ("metadataCid".into(), Val::Bytes(vec![0x44; 36]))])
    }
    fn gstore() -> Store {
        let mut st = Store::new();
        st.insert(key(0x0101, &[&P]), principal_rec());
        let def = |id: &B32| crate::exec::submission::GroupDef { mode: 1, clauses: vec![], incl: vec![], excl: vec![], incl_refs: 0, excl_refs: 0 }.enc(id);
        st.insert(key(0x0402, &[&G_READ, &1u32.to_be_bytes()]), def(&G_READ));
        st.insert(key(0x0401, &[&G_POST]), Group { version: 1, controller: P, visibility: 1, active_from: 1, origin: 1 }.enc());
        st.insert(key(0x0402, &[&G_ADMIN, &1u32.to_be_bytes()]), def(&G_ADMIN));
        st.insert(key(0x0003, &[&[WAVE_NUMBER_KIND], &Z32]), u64_val(0x0003, 1097));
        st
    }
    fn wants_w(op: u16, st: &Store, b: &Val) -> Vec<Vec<u8>> {
        let get = |k: &[u8]| st.get(k).cloned();
        let scan = |p: &[u8]| st.range(p.to_vec()..).take_while(|(k, _)| k.starts_with(p)).map(|(k, v)| (k.clone(), v.clone())).collect::<Vec<_>>();
        let mut w = vec![key(0x0101, &[&P]), key(0x0109, &[&P])];
        w.extend(crate::exec::r7::wants(op, &get, &scan, &P, &Body(b), ctx().now_ms));
        w
    }
    #[test]
    fn wave_create_write_set_and_ru() {
        let st = gstore();
        let b = cbody(&G_ADMIN);
        let (o, ns) = same_on_mini(&st, &wants_w(0x501, &st, &b), 0x501, &b);
        assert_eq!(o.status, Status::Ok, "{:?}", o.notes);
        let ns = ns.unwrap();
        let wid = crate::exec::ids::object_id(&ctx().tx_id, 0, 0x501);
        let sizes: Vec<(u16, u64)> = o.writes.iter().map(|w| (w.tag, record_size(&w.key, &ns[&w.key]))).collect();
        assert_eq!(sizes, vec![(0x0502, 222), (0x0501, 329), (0x0403, 179), (0x0004, 151), (0x0005, 151), (0x0003, 111)]);
        // the counter existed: only the two number rows are new (302)
        assert_eq!(o.growth, 222 + 329 + 179 + 302);
        // no controller named: the signer needs no read (block 91,034), so the 3 group reads only
        assert_eq!(o.work, CREATE_BASE_WORK + 3 * 3_700);
        assert_eq!(o.ru, create_ru(0, 1) - 3_700);
        let w = Wave::dec(&ns[&key(0x0501, &[&wid])]).unwrap();
        assert_eq!((w.version, w.status, w.controller, w.admin, w.post.ver), (1, WAVE_OPEN, Some(P), GRef { id: G_ADMIN, ver: 1 }, 0));
        assert_eq!(RoleGrant::dec(&ns[&role_key(&wid, &P, ROLE_MANAGER)]), Some(RoleGrant { version: 1, grantor: P, expires: 0 }));
        assert_eq!(rd_u64(&ns[&key(0x0003, &[&[WAVE_NUMBER_KIND], &Z32])]), Some(1098));
        assert_eq!(ns[&key(0x0004, &[&[WAVE_NUMBER_KIND], &Z32, &1097u64.to_be_bytes()])][4..36], wid);
        // a zero admin group passes (official `GroupRef::is_none`, block 91034); a missing one is 0x2401 with the field index
        assert_eq!(run(&st, 0x501, &cbody(&Z32)).0.status, Status::Ok);
        assert_eq!(run(&st, 0x501, &cbody(&[0x7f; 32])).0.status, Status::Fail(0x2401, 0x50000));
        let mut s2 = gstore();
        s2.remove(&key(0x0402, &[&G_READ, &1u32.to_be_bytes()]));
        assert_eq!(run(&s2, 0x501, &cbody(&G_ADMIN)).0.status, Status::Fail(0x2401, 0x30000));
        // the signer as controller (none named) is not read (official `check_controller`), so a missing Principal record of the signer fails nothing here
        let mut s3 = gstore();
        s3.remove(&key(0x0101, &[&P]));
        assert_eq!(run(&s3, 0x501, &cbody(&G_ADMIN)).0.status, Status::Ok);
    }
    fn pstore() -> (Store, B32) {
        let st = gstore();
        let (_, ns) = run(&st, 0x501, &cbody(&G_ADMIN));
        (ns.unwrap(), crate::exec::ids::object_id(&ctx().tx_id, 0, 0x501))
    }
    fn pbody(wid: &B32, ver: u32, read: &B32) -> Val {
        Val::Struct(vec![
            ("waveId".into(), Val::BytesN(wid.to_vec())), ("expectedVersion".into(), Val::Uint(ver as u128)), ("decisionId".into(), Val::Opt(None)), ("expectedConfigVersion".into(), Val::Uint(0)),
            ("newController".into(), Val::Opt(None)), ("readGroup".into(), gv(read, 1)), ("postGroup".into(), gv(&G_POST, 0)), ("adminGroup".into(), gv(&G_ADMIN, 1)),
            ("submitGroup".into(), gv(&Z32, 0)), ("voteGroup".into(), gv(&Z32, 0)), ("metadataCid".into(), Val::Bytes(vec![])), ("decision".into(), Val::Opt(None)),
        ])
    }
    #[test]
    fn policy_replace_close_and_refusals() {
        let (st, wid) = pstore();
        let mut st = st;
        // a second read group
        let g2 = [0x64; 32];
        st.insert(key(0x0402, &[&g2, &1u32.to_be_bytes()]), crate::exec::submission::GroupDef { mode: 1, clauses: vec![], incl: vec![], excl: vec![], incl_refs: 0, excl_refs: 0 }.enc(&g2));
        let b = pbody(&wid, 1, &g2);
        let (o, ns) = same_on_mini(&st, &wants_w(0x502, &st, &b), 0x502, &b);
        assert_eq!(o.status, Status::Ok, "{:?}", o.notes);
        let ns = ns.unwrap();
        let w = Wave::dec(&ns[&key(0x0501, &[&wid])]).unwrap();
        assert_eq!((w.version, w.policy_version, w.read.id), (2, 2, g2));
        assert_eq!(record_size(&key(0x0502, &[&wid, &2u32.to_be_bytes()]), &ns[&key(0x0502, &[&wid, &2u32.to_be_bytes()])]), 222);
        assert_eq!(o.growth, 222);
        // manager reads: the controller is a manager with no read; 3 group reads (the controller read is only for a named new controller)
        assert_eq!(o.ru, policy_ru(0, 1, 0) - 0);
        assert_eq!(run(&st, 0x502, &pbody(&wid, 2, &g2)).0.status, Status::Fail(0x1001, 0x20000));
        // official `wave_policy_replace`: a refusal 0x100c needs the groups, the controller and the metadata CID all unchanged; a changed CID alone is a change (the Wave's version moves, no new WavePolicy)
        let w0 = Wave::dec(&st[&key(0x0501, &[&wid])]).unwrap();
        let same = |cid: Vec<u8>| { let mut b = pbody(&wid, 1, &G_READ); if let Val::Struct(f) = &mut b { f[10].1 = Val::Bytes(cid); } b };
        assert_eq!(run(&st, 0x502, &same(w0.cid.clone())).0.status, Status::Fail(0x100c, 0));
        let (o2, ns2) = run(&st, 0x502, &same(vec![1, 2, 3]));
        assert_eq!(o2.status, Status::Ok);
        let w2 = Wave::dec(&ns2.unwrap()[&key(0x0501, &[&wid])]).unwrap();
        assert_eq!((w2.version, w2.policy_version, w2.cid), (2, 1, vec![1, 2, 3]));
        let mut with_dec = pbody(&wid, 1, &g2);
        if let Val::Struct(f) = &mut with_dec { f[2].1 = Val::Opt(Some(Box::new(Val::BytesN(vec![1; 32])))); }
        assert!(matches!(run(&st, 0x502, &with_dec).0.status, Status::Gap(_)));
        // 0x503
        let cb = |ver: u32| Val::Struct(vec![("waveId".into(), Val::BytesN(wid.to_vec())), ("expectedVersion".into(), Val::Uint(ver as u128)), ("disposition".into(), Val::Uint(0))]);
        let (o, ns) = same_on_mini(&st, &wants_w(0x503, &st, &cb(1)), 0x503, &cb(1));
        assert_eq!(o.status, Status::Ok, "{:?}", o.notes);
        let w = Wave::dec(&ns.unwrap()[&key(0x0501, &[&wid])]).unwrap();
        assert_eq!((w.version, w.status), (2, WAVE_CLOSED));
        assert_eq!((o.growth, o.ru), (0, CLOSE_BASE_WORK));
        assert_eq!(close_ru(90_000, 0), 90_000 + 40_400 + 7_300);
        assert_eq!(run(&st, 0x503, &cb(5)).0.status, Status::Fail(0x1001, 0x20000));
        // a decision of the wave: Gap; a closed wave: 0x2501
        let mut s2 = st.clone();
        let mut dv = vec![0u8; 400];
        dv[4..36].copy_from_slice(&wid);
        s2.insert(key(0x0601, &[&[0xd1; 32]]), dv);
        let (o, _) = same_on_mini(&s2, &wants_w(0x503, &s2, &cb(1)), 0x503, &cb(1));
        assert!(matches!(o.status, Status::Gap(_)));
        // V71.3: the decision count u32 of the wave (`+0xcc`, wire @226 [BIN V73.7]) non-zero is 0x2506
        let mut s4 = st.clone();
        s4.insert(key(0x0501, &[&wid]), Wave { decision_count: 2, ..Wave::dec(&st[&key(0x0501, &[&wid])]).unwrap() }.enc());
        assert_eq!(s4[&key(0x0501, &[&wid])][226..230], 2u32.to_be_bytes());
        assert_eq!(s4[&key(0x0501, &[&wid])].len(), 231);
        assert_eq!(s4[&key(0x0501, &[&wid])][230], 1, "origin native");
        assert_eq!(s4[&key(0x0501, &[&wid])][40..42], [1, 1], "type, status");
        assert_eq!(s4[&key(0x0501, &[&wid])][150..154], 1u32.to_be_bytes(), "policyVersion = 1 at create");
        assert_eq!(run(&s4, 0x503, &cb(1)).0.status, Status::Fail(0x2506, 0));
        let (_, closed) = run(&st, 0x503, &cb(1));
        assert_eq!(run(&closed.unwrap(), 0x503, &cb(2)).0.status, Status::Fail(0x2501, 0x10000));
        // not the controller
        let mut s3 = st.clone();
        s3.insert(key(0x0501, &[&wid]), Wave { controller: Some([0x99; 32]), ..Wave::dec(&st[&key(0x0501, &[&wid])]).unwrap() }.enc());
        assert_eq!(run(&s3, 0x503, &cb(1)).0.status, Status::Fail(0x1004, 0x10000));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exec::r7::th::*;
    use crate::exec::submission::{entry_value, DEC_CONFIG_BASE, DEC_FIXED, DEC_OFF_COUNT_BASE};
    use crate::exec::Status;
    use crate::opschema::Val;
    const WAVE: B32 = [0xe1; 32];
    const ADMIN: B32 = [0xad; 32];
    const DEC: B32 = [0xd1; 32];
    fn eid(i: u8) -> B32 { [0xe0 + i; 32] }
    fn mstore() -> Store {
        let mut st = Store::new();
        st.insert(key(0x0501, &[&WAVE]), wave_with(GRef { id: ADMIN, ver: 1 }, [0x99; 32]).enc());
        st.insert(role_key(&WAVE, &P, ROLE_MODERATOR), RoleGrant { version: 1, grantor: [0x99; 32], expires: 0 }.enc());
        // decision of the wave with three entries
        let mut dv = vec![0u8; 4 + DEC_FIXED + DEC_CONFIG_BASE + 16];
        dv[..4].copy_from_slice(&[6, 1, 0, 1]);
        dv[4..36].copy_from_slice(&WAVE);
        dv[DEC_OFF_COUNT_BASE + 16..DEC_OFF_COUNT_BASE + 20].copy_from_slice(&3u32.to_be_bytes());
        dv[crate::exec::series::DEC_CONFIG_AT + crate::exec::series::CFG_GAPS + 3] = 2;
        st.insert(key(0x0601, &[&DEC]), dv);
        for i in 0..3u32 {
            st.insert(key(0x0603, &[&eid(i as u8)]), entry_value(&DEC, &[0xc0 + i as u8; 32], &[0x33; 32], &[0x44; 36], i, 1_794_000_000_000));
            st.insert(key(0x0610, &[&DEC, &i.to_be_bytes()]), W::rec(0x0610).raw(&eid(i as u8)).done());
            st.insert(key(0x0605, &[&DEC, &[0xc0 + i as u8; 32]]), W::rec(0x0605).u8(1).done());
        }
        st
    }
    fn mbody(action: u8, subjects: &[u8], pv: u32, until: u64) -> Val {
        Val::Struct(vec![
            ("waveId".into(), Val::BytesN(WAVE.to_vec())), ("policyVersion".into(), Val::Uint(pv as u128)), ("action".into(), Val::Uint(action as u128)),
            ("subjects".into(), Val::Arr(subjects.iter().map(|i| Val::Struct(vec![("subjectId".into(), Val::BytesN(eid(*i).to_vec())), ("version".into(), Val::Uint(1))])).collect())),
            ("reasonHash".into(), Val::BytesN(vec![0x5a; 32])), ("until".into(), Val::Uint(until as u128)),
        ])
    }
    fn wants_m(st: &Store, b: &Val) -> Vec<Vec<u8>> {
        let get = |k: &[u8]| st.get(k).cloned();
        let scan = |p: &[u8]| st.range(p.to_vec()..).take_while(|(k, _)| k.starts_with(p)).map(|(k, v)| (k.clone(), v.clone())).collect::<Vec<_>>();
        let mut w = vec![key(0x0101, &[&P]), key(0x0109, &[&P])];
        w.extend(want_moderate(&get, &scan, &P, &Body(b)));
        w
    }
    #[test]
    fn moderation_record_is_81_bytes_215_per_subject() {
        let st = mstore();
        let b = mbody(1, &[0, 1], 1, 0);
        let (o, ns) = same_on_mini(&st, &wants_m(&st, &b), 0x504, &b);
        assert_eq!(o.status, Status::Ok, "{:?}", o.notes);
        let ns = ns.unwrap();
        let v = &ns[&key(0x0506, &[&WAVE, &eid(1)])];
        assert_eq!(v.len(), 4 + 81);
        assert_eq!(crate::exec::record_size(&key(0x0506, &[&WAVE, &eid(1)]), v), 215);
        assert_eq!(v[4], 1);
        assert_eq!(&v[5..9], &1u32.to_be_bytes());
        assert_eq!(&v[v.len() - 32..], &eid(1));
        // not a manager (the admin group's 0402 is absent -> false): one manager read + one admin definition read + the moderator row read = 3 reads
        assert_eq!((o.growth, o.work), (2 * 215, MODERATE_BASE_WORK + 3 * 3_700));
        assert_eq!(o.ru, moderate_ru(0, 1, 3, 2));
        assert_eq!(o.writes.iter().map(|w| w.tag).collect::<Vec<_>>(), vec![0x0506, 0x0506]);
    }
    #[test]
    fn removal_leaves_the_entry_list() {
        let st = mstore();
        let b = mbody(MOD_ACTION_REMOVE, &[0, 2], 1, 0);
        let (o, ns) = same_on_mini(&st, &wants_m(&st, &b), 0x504, &b);
        assert_eq!(o.status, Status::Ok, "{:?}", o.notes);
        let ns = ns.unwrap();
        // entry 0 leaves (entry 2 moves into slot 0), then entry 2 (now at index 0, the list has 2 rows) leaves: entry 1 moves into slot 0
        assert_eq!(ns[&key(0x0610, &[&DEC, &0u32.to_be_bytes()])], W::rec(0x0610).raw(&eid(1)).done());
        assert!(!ns.contains_key(&key(0x0610, &[&DEC, &1u32.to_be_bytes()])) && !ns.contains_key(&key(0x0610, &[&DEC, &2u32.to_be_bytes()])));
    }
    #[test]
    fn refusals_of_v69_4() {
        let st = mstore();
        assert_eq!(run(&st, 0x504, &mbody(1, &[0], 2, 0)).0.status, Status::Fail(0x1001, 0x20000));
        assert_eq!(run(&st, 0x504, &mbody(1, &[0], 1, u64::MAX)).0.status, Status::Fail(0x1008, 0x40000));
        assert_eq!(run(&st, 0x504, &mbody(1, &[7], 1, 0)).0.status, Status::Fail(0x1002, 0x40001));
        let mut s2 = mstore();
        s2.remove(&role_key(&WAVE, &P, ROLE_MODERATOR));
        assert_eq!(run(&s2, 0x504, &mbody(1, &[0], 1, 0)).0.status, Status::Fail(0x1004, 0x10000));
        let mut s3 = mstore();
        let mut dv = s3[&key(0x0601, &[&DEC])].clone();
        dv[4..36].copy_from_slice(&[0x01; 32]);
        s3.insert(key(0x0601, &[&DEC]), dv);
        assert_eq!(run(&s3, 0x504, &mbody(1, &[0], 1, 0)).0.status, Status::Fail(0x2504, 0x40001));
        // a second decision on the same subject: a 0506 row exists
        let (_, ns) = run(&st, 0x504, &mbody(1, &[0], 1, 0));
        assert!(matches!(run(&ns.unwrap(), 0x504, &mbody(1, &[0], 1, 0)).0.status, Status::Gap(_)));
    }
}
