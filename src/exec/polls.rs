//! 0x607 POLL_CREATE and 0x608 POLL_BALLOT_SET (spec V67, 0.29.0 `polls::create` 0x1032ec330, `polls::ballot` 0x1032eb5e0; [BIN], no tx on chain yet).
//! 0x607 is a poll creation, not a vote op (V65.1); the ballot op writes the new 060c family (V67.2: "no import wrote it").
use super::member::{object_id, queue_add};
use super::r7::*;
use super::rec::*;
use super::{fail, Body, Exec, Res, R};
use crate::hash::B32;

/// Base opWork [BIN V50.1].
pub const CREATE_BASE_WORK: u64 = 63_900;
pub const BALLOT_BASE_WORK: u64 = 55_800;
/// V67.1: a wave holds at most 16 polls (`0613 poll_count > 15` is 0x261a POLL_LIMIT).
pub const POLL_LIMIT_COUNT: u16 = 15;
/// 0x608 flat `Meter::add` (V67.2 step 5): the amount is not read in the spec; one read unit [INF: BALLOT_FLAT_METER].
pub const BALLOT_FLAT_METER: u64 = 3_700;
/// The 1102 queue item the poll-close step is queued as (V67.1 "queue::add (the close item at closeTime, objectRef the poll)"): the kind and the item data are not
/// in the spec. 0xf34..0xf3b are the queue kinds 0.27.1 never uses (STATE-FAMILIES-DECODED 1.5); 0xf34 is the first, taken as a placeholder [INF: POLL_CLOSE_KIND]
/// and an empty data vector [INF]. The first on-chain 0x607 shows the real kind in its 1102 row.
pub const POLL_CLOSE_KIND: u16 = 0x0f34;
/// `Meter::prepay` of the close step (V67.1): the amount is unknown, taken as 0 [INF: POLL_PREPAY]; a non-zero value would add to the work.
pub const POLL_PREPAY: u64 = 0;
/// 0x607 `get_present` of 0d03 `tdh_day` (snapshotDay) failing: the code is not in the spec (the check only rejects); NOT_FOUND on the snapshot item [INF].
pub const SNAPSHOT_MISSING: (u16, u32) = (0x1002, 0x80000);

/// 060b poll value (V47.1 types, V42.4 / V43 offsets [data]; 125 + 4 n bytes including the 4-byte tag):
/// waveId b32 @4, optionsHash b32 @36, optionCount u8 @68, maxChoices u8 @69, closeTime u64 @70, then the 46 bytes @78..123 = snapshotDay u32, a b32 (zero at create), minTdh u64,
/// onlyPosters u8, a u8 (zero) [INF: the field-to-body mapping of these five; sizes and the position of the byte-122 bool are data], n u32 tallies @124, a closed flag u8 last [INF].
pub const POLL_OFF_OPTIONS: usize = 68;
pub const POLL_OFF_MAXCH: usize = 69;
pub const POLL_OFF_WAVE: usize = 4;
pub const POLL_OFF_SNAPSHOT: usize = 78;
pub const POLL_OFF_MIN_TDH: usize = 114;
pub const POLL_OFF_ONLY_POSTERS: usize = 122;
pub const POLL_OFF_TALLIES: usize = 124;
#[derive(Clone, Debug, PartialEq)]
pub struct Poll { pub wave: B32, pub options_hash: B32, pub n: u8, pub max_choices: u8, pub close: u64, pub snapshot_day: u32, pub min_tdh: u64, pub only_posters: bool, pub tallies: Vec<u32>, pub closed: bool }
impl Poll {
    pub fn enc(&self) -> Vec<u8> {
        let mut w = W::rec(0x060b).raw(&self.wave).raw(&self.options_hash).u8(self.n).u8(self.max_choices).u64(self.close).u32(self.snapshot_day).raw(&Z32).u64(self.min_tdh).u8(self.only_posters as u8).u8(0);
        for t in &self.tallies { w = w.u32(*t); }
        w.u8(self.closed as u8).done()
    }
    pub fn dec(v: &[u8]) -> Option<Poll> {
        if v.len() < 125 { return None; }
        let mut r = Rd::val(v)?;
        let (wave, options_hash, n, max_choices, close, snapshot_day) = (r.b32()?, r.b32()?, r.u8()?, r.u8()?, r.u64()?, r.u32()?);
        r.b32()?;
        let (min_tdh, only_posters) = (r.u64()?, r.u8()? != 0);
        r.u8()?;
        let mut tallies = vec![];
        for _ in 0..n { tallies.push(r.u32()?); }
        let closed = r.u8()? != 0;
        if v.len() != 125 + 4 * n as usize { return None; }
        Some(Poll { wave, options_hash, n, max_choices, close, snapshot_day, min_tdh, only_posters, tallies, closed })
    }
}
/// 0613 poll_count (wave): u16 [BIN V67.1 "(u16)"]. V67.1 prices a first record at 105 bytes, which does not match a 6-byte value (104); the u16 is taken.
pub fn count_value(n: u16) -> Vec<u8> { W::rec(0x0613).u16(n).done() }

/// RU of a 0x607 (V67.1 corrected to the data size of 060b: record 64 + key 34 + value 125 + 4 n): sig + 63,900 + 3,700 x reads + 50 x (223 + 4 n + 0613 [104 when new] + queue rows
/// + 146 if nonce 0). `reads` is the `is_manager` count (1 + the admin group's), `queue_bytes` the 1101 / 1102 / 1104 growth.
pub fn create_ru(sig: u64, nonce: u64, reads: u64, n: u64, count_new: bool, queue_bytes: u64) -> u64 {
    sig + CREATE_BASE_WORK + 3_700 * reads + 50 * ((if nonce == 0 { 146 } else { 0 }) + 223 + 4 * n + if count_new { 104 } else { 0 } + queue_bytes)
}

/// 0x607 `polls::create` order (V67.1): wave (0x1002 / 0x2501 d 0x10000), `is_manager` (0x1004 d 0x10000), `0001` meta day == snapshotDay (0x1001 d 0x80000), poll count
/// (0x261a), pollId = object_id(txId, 0, 0x60b), 0d03 (snapshotDay) present, writes 060b, 0613, the close item, prepay. Field-limit checks of `Op::check`
/// (optionCount, maxChoices, closeTime) only reject and are not evaluated.
pub fn poll_create(ex: &mut Exec, b: &Body) -> R {
    let wid = b.b32("waveId");
    let w = open_wave(ex, &wid)?;
    let me = ex.ctx.principal;
    if !is_manager(ex, &wid, &w, &me)? { return fail(0x1004, 0x10000); }
    let snap = b.u("snapshotDay") as u32;
    if ex.meta_cycle() != Some(snap) { return fail(0x1001, 0x80000); }
    let ck = key(0x0613, &[&wid]);
    let cnt = ex.get(&ck).and_then(|v| Rd::val(v)?.u16());
    if cnt.unwrap_or(0) > POLL_LIMIT_COUNT { return fail(0x261a, 0); }
    let pid = object_id(&ex.ctx.tx_id, 0, 0x60b);
    if !ex.has(&key(0x0d03, &[&snap.to_be_bytes()])) { return fail(SNAPSHOT_MISSING.0, SNAPSHOT_MISSING.1); }
    let n = b.u("optionCount") as u8;
    let poll = Poll { wave: wid, options_hash: b.b32("optionsHash"), n, max_choices: b.u("maxChoices") as u8, close: b.u("closeTime") as u64, snapshot_day: snap, min_tdh: b.u("minTdh") as u64, only_posters: b.bool("onlyPosters"), tallies: vec![0; n as usize], closed: false };
    ex.put(key(0x060b, &[&pid]), poll.enc());
    ex.put(ck, count_value(cnt.map_or(1, |c| c + 1)));
    queue_add(ex, 1, poll.close, POLL_CLOSE_KIND, &pid, &[]);
    ex.meter_add(POLL_PREPAY)
}

/// 060c poll_ballot (poll, voter) [BIN V67.2: key 2 + 32 + 32; the value is [INF]]: u32 version, u8 k, k x u8 option index (ascending, distinct).
pub fn ballot_value(version: u32, sel: &[u8]) -> Vec<u8> { let mut w = W::rec(0x060c).u32(version).u8(sel.len() as u8); for s in sel { w = w.u8(*s); } w.done() }
pub fn ballot_dec(v: &[u8]) -> Option<(u32, Vec<u8>)> { let mut r = Rd::val(v)?; let ver = r.u32()?; let k = r.u8()?; let mut s = vec![]; for _ in 0..k { s.push(r.u8()?); } Some((ver, s)) }

/// 0x608 `polls::ballot` order (V67.2). Body (the wire is NOT pinned, V65.1; the executor-internal contract): pollId b32, selection (list of u8 option indices), priorVersion u32.
/// (1) 060b (0x1002 d 0x10000); (2) 0102 of the signer wallet, unbound 0x2111 d 0x40000; (3) closed 0x2617 d 0x10000; (4) the voter's TDH at the snapshot day below `minTdh`
/// 0x2619 d 0x40000 (TDH comes from `hooks.tdh_weight` per bound wallet; `Gap` when a wallet is missing); (5) flat meter; (6) `onlyPosters`: `is_member(post group)` else 0x260a d 0x10000;
/// (7) 060c: same selection 0x100c, priorVersion mismatch 0x1001 d 0x30000, too many or out-of-range 0x2618 d 0x20000; (8) tallies moved, put 060c, put 060b.
pub fn poll_ballot(ex: &mut Exec, b: &Body) -> R {
    let pid = b.b32("pollId");
    let pk = key(0x060b, &[&pid]);
    let mut poll = ex.get(&pk).and_then(|v| Poll::dec(v)).ok_or(Res::Fail(0x1002, 0x10000))?;
    if ex.ctx.actor_tag == 3 { return Err(Res::Gap("0x608 by a session key: which wallet's 0102 binding is read is not decoded")); }
    if ex.binding(&ex.ctx.actor).is_none() { return fail(0x2111, 0x40000); }
    if poll.closed { return fail(0x2617, 0x10000); }
    let voter = ex.ctx.principal;
    if poll.min_tdh > 0 {
        let mut total = 0u64;
        for wl in super::member::bound_wallets(ex, &voter) {
            total = total.saturating_add(*ex.ctx.hooks.tdh_weight.get(&wl).ok_or(Res::Gap("0x608: `tdh::as_read` at the snapshot day needs the wallet's TDH (hooks.tdh_weight)"))?);
        }
        if total < poll.min_tdh { return fail(0x2619, 0x40000); }
    }
    ex.meter_add(BALLOT_FLAT_METER)?;
    if poll.only_posters {
        let wave = ex.get(&key(0x0501, &[&poll.wave])).and_then(|v| Wave::dec(v)).ok_or(Res::State("0501 of the poll's wave"))?;
        if !super::submission::is_member(ex, &wave.post.id, wave.post.ver, &voter, &|_| String::new())? { return fail(0x260a, 0x10000); }
    }
    let bk = key(0x060c, &[&pid, &voter]);
    let old = ex.get(&bk).and_then(|v| ballot_dec(v));
    let mut sel: Vec<u8> = b.raw_arr("selection").iter().map(|v| match v { crate::opschema::Val::Uint(x) => *x as u8, _ => 255 }).collect();
    sel.sort_unstable();
    let (old_ver, old_sel) = old.clone().unwrap_or((0, vec![]));
    if old.is_some() && sel == old_sel { return fail(0x100c, 0); }
    if b.u("priorVersion") as u32 != old_ver { return fail(0x1001, 0x30000); }
    if sel.len() > poll.max_choices as usize || sel.iter().any(|s| *s >= poll.n) || sel.windows(2).any(|p| p[0] == p[1]) { return fail(0x2618, 0x20000); }
    for s in &old_sel { poll.tallies[*s as usize] = poll.tallies[*s as usize].saturating_sub(1); }
    for s in &sel { poll.tallies[*s as usize] += 1; }
    ex.put(bk, ballot_value(old_ver + 1, &sel));
    ex.put(pk, poll.enc());
    Ok(())
}

/// Keys 0x607 reads: the wave and manager keys, 0001, 0613 (wave), 0d03 (snapshotDay) and the close item's queue keys.
pub fn want_create(get: Get, scan: Scan, who: &B32, b: &Body, slot_ms: u64) -> Vec<Vec<u8>> {
    let wid = b.b32("waveId");
    let mut want = vec![key(0x0001, &[]), key(0x0613, &[&wid]), key(0x0d03, &[&(b.u("snapshotDay") as u32).to_be_bytes()])];
    want_manager(get, scan, &mut want, &wid, who);
    want.extend(queue_keys(get, slot_ms, b.u("closeTime") as u64));
    want
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exec::r7::th::*;
    use crate::exec::Status;
    use crate::opschema::Val;

    const WAVE: B32 = [0xe1; 32];
    const ADMIN: B32 = [0xad; 32];
    const DAY: u32 = 20_790;
    fn cbody(n: u8, close: u64, snap: u32) -> Val {
        Val::Struct(vec![
            ("waveId".into(), Val::BytesN(WAVE.to_vec())), ("optionsHash".into(), Val::BytesN(vec![0x55; 32])), ("optionCount".into(), Val::Uint(n as u128)), ("maxChoices".into(), Val::Uint(2)),
            ("closeTime".into(), Val::Uint(close as u128)), ("minTdh".into(), Val::Uint(0)), ("onlyPosters".into(), Val::Bool(false)), ("snapshotDay".into(), Val::Uint(snap as u128)),
        ])
    }
    /// A wave whose admin group is the open... not allowed (admin must exist), so the principal is the wave's manager through a 0403 row (one metered read, no group read).
    fn store() -> Store {
        let mut m = Store::new();
        m.insert(key(0x0501, &[&WAVE]), wave_with(GRef { id: ADMIN, ver: 1 }, P).enc());
        m.insert(role_key(&WAVE, &P, ROLE_MANAGER), RoleGrant { version: 1, grantor: P, expires: 0 }.enc());
        m.insert(key(0x0001, &[]), W::rec(0x0001).u32(DAY).done());
        m.insert(key(0x0d03, &[&DAY.to_be_bytes()]), W::rec(0x0d03).u64(1).done());
        m
    }
    fn wants(st: &Store, b: &Val) -> Vec<Vec<u8>> {
        let get = |k: &[u8]| st.get(k).cloned();
        let scan = |p: &[u8]| st.range(p.to_vec()..).take_while(|(k, _)| k.starts_with(p)).map(|(k, v)| (k.clone(), v.clone())).collect::<Vec<_>>();
        let mut w = vec![key(0x0101, &[&P]), key(0x0109, &[&P])];
        w.extend(want_create(&get, &scan, &P, &Body(b), ctx().now_ms));
        w
    }
    #[test]
    fn poll_layout_is_125_plus_4n() {
        for n in [4u8, 5, 18] {
            let p = Poll { wave: WAVE, options_hash: [1; 32], n, max_choices: 2, close: 5, snapshot_day: 7, min_tdh: 9, only_posters: true, tallies: vec![0; n as usize], closed: false };
            let v = p.enc();
            assert_eq!(v.len(), 125 + 4 * n as usize, "class E values are 141..197 bytes (V42.4)");
            assert_eq!(v[POLL_OFF_OPTIONS], n);
            assert_eq!(v[POLL_OFF_ONLY_POSTERS], 1);
            assert_eq!(Poll::dec(&v), Some(p));
        }
    }
    #[test]
    fn create_writes_poll_count_and_close_item() {
        let st = store();
        let b = cbody(4, 1_795_000_000_000, DAY);
        let (o, ns) = same_on_mini(&st, &wants(&st, &b), 0x607, &b);
        assert_eq!(o.status, Status::Ok, "{:?}", o.notes);
        let ns = ns.unwrap();
        let pid = crate::exec::ids::object_id(&ctx().tx_id, 0, 0x60b);
        assert_eq!(ns[&key(0x060b, &[&pid])].len(), 141);
        assert_eq!(ns[&key(0x0613, &[&WAVE])], W::rec(0x0613).u16(1).done());
        let tags: Vec<u16> = o.writes.iter().map(|w| w.tag).collect();
        assert_eq!(tags, vec![0x060b, 0x0613, 0x1104, 0x1102, 0x1101]);
        // work: 63,900 + one metered read (the 0403 manager row grants), growth 223 + 16 + 104 (0613) + the queue rows
        assert_eq!(o.work, CREATE_BASE_WORK + 3_700);
        assert_eq!(o.growth, 223 + 16 + 104 + 87 + 133 + 95, "060b + 0613 + 1104 + 1102 + 1101 (new head)");
        assert_eq!(o.ru, create_ru(0, 1, 1, 4, true, 87 + 133 + 95));
        let item = ns.iter().find(|(k, _)| k[..2] == [0x11, 0x02]).unwrap().1;
        assert_eq!(&item[4..6], &POLL_CLOSE_KIND.to_be_bytes());
        assert_eq!(&item[6..14], &1_795_000_000_000u64.to_be_bytes());
        assert_eq!(&item[14..46], &pid);
    }
    #[test]
    fn refusals_of_v67_1() {
        let b = cbody(4, 1_795_000_000_000, DAY);
        let st = store();
        // stale snapshot day
        assert_eq!(run(&st, 0x607, &cbody(4, 1_795_000_000_000, DAY - 1)).0.status, Status::Fail(0x1001, 0x80000));
        // 16 polls already
        let mut s2 = store();
        s2.insert(key(0x0613, &[&WAVE]), count_value(16));
        assert_eq!(run(&s2, 0x607, &b).0.status, Status::Fail(0x261a, 0));
        s2.insert(key(0x0613, &[&WAVE]), count_value(15));
        let (o, ns) = run(&s2, 0x607, &b);
        assert_eq!(o.status, Status::Ok);
        assert_eq!(ns.unwrap()[&key(0x0613, &[&WAVE])], count_value(16));
        // closed wave, absent wave, non-manager
        let mut s3 = store();
        let mut w = wave_with(GRef { id: ADMIN, ver: 1 }, P);
        w.status = WAVE_CLOSED;
        s3.insert(key(0x0501, &[&WAVE]), w.enc());
        assert_eq!(run(&s3, 0x607, &b).0.status, Status::Fail(0x2501, 0x10000));
        let mut s4 = store();
        s4.remove(&key(0x0501, &[&WAVE]));
        assert_eq!(run(&s4, 0x607, &b).0.status, Status::Fail(0x1002, 0x10000));
        // not a manager: no 0403 row and the admin group's 0402 is absent (absent definition is false)
        let mut s5 = store();
        s5.remove(&role_key(&WAVE, &P, ROLE_MANAGER));
        assert_eq!(run(&s5, 0x607, &b).0.status, Status::Fail(0x1004, 0x10000));
        // an expired manager row does not grant
        let mut s6 = store();
        s6.insert(role_key(&WAVE, &P, ROLE_MANAGER), RoleGrant { version: 1, grantor: P, expires: 5 }.enc());
        assert_eq!(run(&s6, 0x607, &b).0.status, Status::Fail(0x1004, 0x10000));
        // no 0d03 item for the snapshot day
        let mut s7 = store();
        s7.remove(&key(0x0d03, &[&DAY.to_be_bytes()]));
        assert_eq!(run(&s7, 0x607, &b).0.status, Status::Fail(SNAPSHOT_MISSING.0, SNAPSHOT_MISSING.1));
    }
    #[test]
    fn manager_through_the_admin_group_reads_its_group() {
        // no 0403 row: is_manager = 1 read + is_member(admin group: definition read) = 2 reads; the admin group lists the principal inline
        let mut st = store();
        st.remove(&role_key(&WAVE, &P, ROLE_MANAGER));
        let def = crate::exec::submission::GroupDef { mode: 1, clauses: vec![], incl: vec![(1, P)], excl: vec![], incl_refs: 0, excl_refs: 0 };
        st.insert(key(0x0402, &[&ADMIN, &1u32.to_be_bytes()]), def.enc(&ADMIN));
        let b = cbody(3, 1_795_000_000_000, DAY);
        let (o, _) = same_on_mini(&st, &wants(&st, &b), 0x607, &b);
        assert_eq!(o.status, Status::Ok, "{:?}", o.notes);
        assert_eq!(o.work, CREATE_BASE_WORK + 2 * 3_700);
    }

    // ---- 0x608 ----
    const VOTER_WALLET: [u8; 20] = [9; 20];
    fn ballot_store(min_tdh: u64, posters: bool) -> (Store, B32) {
        let mut st = store();
        let b = cbody(4, 1_795_000_000_000, DAY);
        let (_, ns) = run(&st, 0x607, &b);
        st = ns.unwrap();
        let pid = crate::exec::ids::object_id(&ctx().tx_id, 0, 0x60b);
        let mut p = Poll::dec(&st[&key(0x060b, &[&pid])]).unwrap();
        p.min_tdh = min_tdh;
        p.only_posters = posters;
        st.insert(key(0x060b, &[&pid]), p.enc());
        st.insert(key(0x0102, &[&VOTER_WALLET]), Binding { principal: P, via: 1, cid: [0; 32], bound_cycle: 1, index: 0 }.enc());
        st.insert(key(0x0103, &[&P, &VOTER_WALLET]), W::rec(0x0103).done());
        (st, pid)
    }
    fn bbody(pid: &B32, sel: &[u8], prior: u32) -> Val {
        Val::Struct(vec![("pollId".into(), Val::BytesN(pid.to_vec())), ("selection".into(), Val::Arr(sel.iter().map(|s| Val::Uint(*s as u128)).collect())), ("priorVersion".into(), Val::Uint(prior as u128))])
    }
    fn run_ballot(st: &Store, b: &Val, tdh: Option<u64>) -> (crate::exec::Outcome, Option<Store>) {
        let mut c = ctx();
        c.actor = VOTER_WALLET;
        if let Some(t) = tdh { c.hooks.tdh_weight.insert(VOTER_WALLET, t); }
        let hdr = crate::exec::check::Hdr { principal: P, key_id: Z32, auth_ref: None, not_before: 0 };
        crate::exec::run::apply(st, c, &hdr, 0x608, b)
    }
    #[test]
    fn ballot_moves_tallies_and_writes_060c() {
        let (st, pid) = ballot_store(0, false);
        let (o, ns) = run_ballot(&st, &bbody(&pid, &[2, 0], 0), None);
        assert_eq!(o.status, Status::Ok, "{:?}", o.notes);
        let ns = ns.unwrap();
        assert_eq!(Poll::dec(&ns[&key(0x060b, &[&pid])]).unwrap().tallies, vec![1, 0, 1, 0]);
        assert_eq!(ballot_dec(&ns[&key(0x060c, &[&pid, &P])]), Some((1, vec![0, 2])));
        assert_eq!(o.writes.iter().map(|w| w.tag).collect::<Vec<_>>(), vec![0x060c, 0x060b]);
        assert_eq!(o.work, BALLOT_BASE_WORK + BALLOT_FLAT_METER);
        // the same selection again: NO_CHANGE; a changed one with the stale prior version: 0x1001; the right prior version moves the tallies
        assert_eq!(run_ballot(&ns, &bbody(&pid, &[0, 2], 1), None).0.status, Status::Fail(0x100c, 0));
        assert_eq!(run_ballot(&ns, &bbody(&pid, &[1], 0), None).0.status, Status::Fail(0x1001, 0x30000));
        let (o3, ns3) = run_ballot(&ns, &bbody(&pid, &[1], 1), None);
        assert_eq!(o3.status, Status::Ok);
        assert_eq!(Poll::dec(&ns3.unwrap()[&key(0x060b, &[&pid])]).unwrap().tallies, vec![0, 1, 0, 0]);
    }
    #[test]
    fn ballot_refusals() {
        let (st, pid) = ballot_store(0, false);
        // more than maxChoices (2), an out-of-range option
        assert_eq!(run_ballot(&st, &bbody(&pid, &[0, 1, 2], 0), None).0.status, Status::Fail(0x2618, 0x20000));
        assert_eq!(run_ballot(&st, &bbody(&pid, &[4], 0), None).0.status, Status::Fail(0x2618, 0x20000));
        // unbound signer
        let mut s2 = st.clone();
        s2.remove(&key(0x0102, &[&VOTER_WALLET]));
        assert_eq!(run_ballot(&s2, &bbody(&pid, &[1], 0), None).0.status, Status::Fail(0x2111, 0x40000));
        // closed poll
        let mut s3 = st.clone();
        let mut p = Poll::dec(&s3[&key(0x060b, &[&pid])]).unwrap();
        p.closed = true;
        s3.insert(key(0x060b, &[&pid]), p.enc());
        assert_eq!(run_ballot(&s3, &bbody(&pid, &[1], 0), None).0.status, Status::Fail(0x2617, 0x10000));
        // unknown poll
        assert_eq!(run_ballot(&st, &bbody(&[1; 32], &[1], 0), None).0.status, Status::Fail(0x1002, 0x10000));
        // minTdh: below -> 0x2619, enough -> ok, unknown TDH -> Gap
        let (s4, pid4) = ballot_store(100, false);
        assert_eq!(run_ballot(&s4, &bbody(&pid4, &[1], 0), Some(99)).0.status, Status::Fail(0x2619, 0x40000));
        assert_eq!(run_ballot(&s4, &bbody(&pid4, &[1], 0), Some(100)).0.status, Status::Ok);
        assert!(matches!(run_ballot(&s4, &bbody(&pid4, &[1], 0), None).0.status, Status::Gap(_)));
        // onlyPosters: the wave's post group is the open group -> everybody is a poster; a closed post group without the voter refuses
        let (s5, pid5) = ballot_store(0, true);
        assert_eq!(run_ballot(&s5, &bbody(&pid5, &[1], 0), None).0.status, Status::Ok);
        let mut s6 = s5.clone();
        let mut w = wave_with(GRef { id: ADMIN, ver: 1 }, P);
        w.post = GRef { id: [0xb0; 32], ver: 1 };
        s6.insert(key(0x0501, &[&WAVE]), w.enc());
        s6.insert(key(0x0402, &[&[0xb0; 32], &1u32.to_be_bytes()]), crate::exec::submission::GroupDef { mode: 1, clauses: vec![], incl: vec![], excl: vec![], incl_refs: 0, excl_refs: 0 }.enc(&[0xb0; 32]));
        assert_eq!(run_ballot(&s6, &bbody(&pid5, &[1], 0), None).0.status, Status::Fail(0x260a, 0x10000));
    }
}
