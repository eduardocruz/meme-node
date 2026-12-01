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
        let ok = ex.get(&role_key(&wid, &me, ROLE_MODERATOR)).and_then(|v| RoleGrant::dec(v)).map_or(false, |g| g.expires == 0 || g.expires > ex.ctx.now_ms);
        if !ok { return fail(0x1004, 0x10000); }
    }
    let pv = b.u("policyVersion") as u32;
    if pv != w.version { return fail(0x1001, 0x20000); }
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
