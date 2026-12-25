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
/// The 1102 queue item the poll-close step is queued as (V67.1 "queue::add (the close item at closeTime, objectRef the poll)"):
/// [BIN V73.8: kind 0x0f37 (the 0x0f34 placeholder was wrong), due = closeTime, objectRef = pollId, data = closeTime as a BE u64 (8 bytes), record 141].
pub const POLL_CLOSE_KIND: u16 = 0x0f37;
/// `Meter::prepay(169)` of the close step (V73.8 [BIN]): 169 bytes priced like written bytes = 169 x 50 = 8,450 RU (the 169 itself is the bytes reserved for the close run [INF]).
pub const POLL_PREPAY_BYTES: u64 = 169;
pub const POLL_PREPAY: u64 = POLL_PREPAY_BYTES * 50;
/// 0x607 `get_present` of 0d03 `tdh_day` (snapshotDay) failing: the code is not in the spec (the check only rejects); NOT_FOUND on the snapshot item [INF].
pub const SNAPSHOT_MISSING: (u16, u32) = (0x1002, 0x80000);

/// 060b poll value [BIN V76.3 `Poll::to_fields` + data: lengths 141..197 = 133 + 4 n for n in {2, 3, 4, 8, 9, 13, 16}]: waveId b32 @4, optionsHash b32 @36, optionCount u8 @68, maxChoices u8 @69,
/// closeTime u64 @70, snapshotDay u32 @78, tdh_root b32 @82 (the 0d03 record's wallet root, copied at create [INF]), minTdh u64 @114, onlyPosters u8 @122, **status u8 @123 (1 open, 2 closed)**,
/// **voter counter u32 @124**, tally count u32 @128, tallies u32 each from @132, a last byte [INF name, 0].
pub const POLL_OFF_OPTIONS: usize = 68;
pub const POLL_OFF_MAXCH: usize = 69;
pub const POLL_OFF_WAVE: usize = 4;
pub const POLL_OFF_SNAPSHOT: usize = 78;
pub const POLL_OFF_MIN_TDH: usize = 114;
pub const POLL_OFF_ONLY_POSTERS: usize = 122;
pub const POLL_OFF_STATUS: usize = 123;
pub const POLL_OFF_VOTERS: usize = 124;
pub const POLL_OFF_TALLIES: usize = 132;
pub const POLL_OPEN: u8 = 1;
pub const POLL_CLOSED: u8 = 2;
#[derive(Clone, Debug, PartialEq)]
pub struct Poll { pub wave: B32, pub options_hash: B32, pub n: u8, pub max_choices: u8, pub close: u64, pub snapshot_day: u32, pub tdh_root: B32, pub min_tdh: u64, pub only_posters: bool, pub status: u8, pub voters: u32, pub tallies: Vec<u32>, pub last: u8 }
impl Poll {
    pub fn enc(&self) -> Vec<u8> {
        let mut w = W::rec(0x060b).raw(&self.wave).raw(&self.options_hash).u8(self.n).u8(self.max_choices).u64(self.close).u32(self.snapshot_day).raw(&self.tdh_root).u64(self.min_tdh)
            .u8(self.only_posters as u8).u8(self.status).u32(self.voters).u32(self.tallies.len() as u32);
        for t in &self.tallies { w = w.u32(*t); }
        w.u8(self.last).done()
    }
    pub fn dec(v: &[u8]) -> Option<Poll> {
        let mut r = Rd::val(v)?;
        let (wave, options_hash, n, max_choices, close, snapshot_day, tdh_root) = (r.b32()?, r.b32()?, r.u8()?, r.u8()?, r.u64()?, r.u32()?, r.b32()?);
        let (min_tdh, only_posters, status, voters, cnt) = (r.u64()?, r.u8()? != 0, r.u8()?, r.u32()?, r.u32()? as usize);
        let mut tallies = vec![];
        for _ in 0..cnt { tallies.push(r.u32()?); }
        let last = r.u8()?;
        (r.left() == 0 && v.len() == 133 + 4 * cnt && cnt == n as usize).then_some(Poll { wave, options_hash, n, max_choices, close, snapshot_day, tdh_root, min_tdh, only_posters, status, voters, tallies, last })
    }
}
/// 0613 poll_count (wave): u16 [BIN V67.1 "(u16)"]. V67.1 prices a first record at 105 bytes, which does not match a 6-byte value (104); the u16 is taken.
pub fn count_value(n: u16) -> Vec<u8> { W::rec(0x0613).u16(n).done() }

/// RU of a 0x607 (V67.1 corrected to the data size of 060b: record 64 + key 34 + value 133 + 4 n, V76.3): sig + 63,900 + 3,700 x reads + 50 x (231 + 4 n + 0613 [104 when new] + queue rows
/// + 146 if nonce 0). `reads` is the `is_manager` count (1 + the admin group's), `queue_bytes` the 1101 / 1102 / 1104 growth.
pub fn create_ru(sig: u64, nonce: u64, reads: u64, n: u64, count_new: bool, queue_bytes: u64) -> u64 {
    sig + CREATE_BASE_WORK + 3_700 * reads + 50 * ((if nonce == 0 { 146 } else { 0 }) + 231 + 4 * n + if count_new { 104 } else { 0 } + queue_bytes)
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
    let Some(day_rec) = ex.get(&key(0x0d03, &[&snap.to_be_bytes()])).cloned() else { return fail(SNAPSHOT_MISSING.0, SNAPSHOT_MISSING.1) };
    // 0d03: boundary u64, tdhRuleId b32, cutoffNumber u64, cutoffHash b32, cutoffTimestamp u64, walletRoot b32 (the poll's tdh_root [INF: walletRoot])
    let tdh_root = { let mut r = Rd::val(&day_rec).ok_or(Res::State("0d03"))?; let _ = (r.u64(), r.b32(), r.u64(), r.b32(), r.u64()); r.b32().unwrap_or(Z32) };
    let n = b.u("optionCount") as u8;
    // the poll's last byte is `origin` (official `handlers/polls.rs` `create`: `origin: NATIVE` = 1; block 103,175)
    let poll = Poll { wave: wid, options_hash: b.b32("optionsHash"), n, max_choices: b.u("maxChoices") as u8, close: b.u("closeTime") as u64, snapshot_day: snap, min_tdh: b.u("minTdh") as u64, tdh_root, only_posters: b.bool("onlyPosters"), status: POLL_OPEN, voters: 0, tallies: vec![0; n as usize], last: 1 };
    ex.put(key(0x060b, &[&pid]), poll.enc());
    ex.put(ck, count_value(cnt.map_or(1, |c| c + 1)));
    queue_add(ex, 1, poll.close, POLL_CLOSE_KIND, &pid, &poll.close.to_be_bytes());
    ex.meter_add(POLL_PREPAY)
}

/// 060c poll_ballot (poll, voter) [BIN V73.6]: key `060c | pollId | principal` (key 66), value = two u32 (selection bitmask, version) after the header = 12 bytes [header form INF].
pub fn ballot_value(selection: u32, version: u32) -> Vec<u8> { W::rec(0x060c).u32(selection).u32(version).done() }
pub fn ballot_dec(v: &[u8]) -> Option<(u32, u32)> { let mut r = Rd::val(v)?; let sel = r.u32()?; Some((sel, r.u32()?)) }
/// 0x608 `polls::ballot` [BIN V73.6]. Body (60 bytes): pollId b32, selection u32 (a bitmask: bit i = option i), priorVersion u32, voter address bytes[20]. Order and codes (detail = 1-based field << 16):
/// (1) 060b absent 0x1002 d 0x10000; (2) status != 1 or `now >= closeTime` 0x2617 d 0x10000 (before the binding read); (3) 0102 of the **body's voter address**, its identity word must equal the
/// tx principal else 0x2111 d 0x40000; (4) the wallet's TDH leaf at the snapshot day: absent or below minTdh 0x2619 d 0x40000 (`hooks.tdh_weight`, only answerable with `hooks.tdh_held`: V76.4); (5) onlyPosters only: one flat 3,700 `Meter::add`, `is_member(post group)` else `is_manager`, else 0x260a d 0x10000; (6) 060c: priorVersion != stored version 0x1001 d 0x30000;
/// `(selection >> optionCount) != 0` (skipped when optionCount >= 32) or popcount > maxChoices 0x2618 d 0x20000; selection == stored selection 0x100c; (7) tallies moved bit by bit,
/// first ballot (stored version 0) bumps the voter counter (u32 @124, checked), put 060b then put 060c (selection, stored version + 1).
pub fn poll_ballot(ex: &mut Exec, b: &Body) -> R {
    let pid = b.b32("pollId");
    let pk = key(0x060b, &[&pid]);
    let mut poll = ex.get(&pk).and_then(|v| Poll::dec(v)).ok_or(Res::Fail(0x1002, 0x10000))?;
    if poll.status != POLL_OPEN || ex.ctx.now_ms >= poll.close { return fail(0x2617, 0x10000); }
    let (voter_addr, voter) = (b.addr("wallet"), ex.ctx.principal);
    if ex.binding(&voter_addr).map(|bd| bd.principal) != Some(voter) { return fail(0x2111, 0x40000); }
    // `TdhInputs::leaf_under` (V76.4): unmetered, from the node's held day lists; an address with no leaf, or a leaf below minTdh (also when minTdh is 0 for an absent address), is 0x2619
    if !ex.ctx.hooks.tdh_held { return Err(Res::Gap("0x608: the node's held TDH day lists for the poll's snapshot day are not available (hooks.tdh_held); the real handler answers an internal error here, never a tx result")); }
    // official `polls::ballot` step 4: the leaf under the poll's wallet root (`tdh::as_read`); its identity TDH against minTdh; the ballot is keyed by the leaf's cid, not by the principal (step 6)
    let mut ballot_who = voter;
    match ex.ctx.hooks.tdh_leaf.get(&voter_addr) {
        Some((cid, t)) if *t >= poll.min_tdh => ballot_who = *cid,
        Some(_) => return fail(0x2619, 0x40000),
        None => match ex.ctx.hooks.tdh_weight.get(&voter_addr) { Some(t) if *t >= poll.min_tdh => {} _ => return fail(0x2619, 0x40000) },
    }
    if poll.only_posters {
        ex.meter_add(BALLOT_FLAT_METER)?;
        let wave = ex.get(&key(0x0501, &[&poll.wave])).and_then(|v| Wave::dec(v)).ok_or(Res::State("0501 of the poll's wave"))?;
        let poster = super::submission::is_member(ex, &wave.post.id, wave.post.ver, &voter, &|_| String::new())?;
        if !poster && !is_manager(ex, &poll.wave, &wave, &voter)? { return fail(0x260a, 0x10000); }
    }
    let bk = key(0x060c, &[&pid, &ballot_who]);
    let (old_sel, old_ver) = ex.get(&bk).and_then(|v| ballot_dec(v)).unwrap_or((0, 0));
    let sel = b.u("selection") as u32;
    if b.u("priorVersion") as u32 != old_ver { return fail(0x1001, 0x30000); }
    if (poll.n < 32 && sel >> poll.n != 0) || sel.count_ones() > u32::from(poll.max_choices) { return fail(0x2618, 0x20000); }
    if sel == old_sel { return fail(0x100c, 0); }
    let new_ver = old_ver.checked_add(1).ok_or(Res::Internal("ballot version overflow"))?;
    for i in 0..poll.n.min(32) {
        if old_sel >> i & 1 == 1 { poll.tallies[i as usize] = poll.tallies[i as usize].saturating_sub(1); }
        if sel >> i & 1 == 1 { poll.tallies[i as usize] += 1; }
    }
    if old_ver == 0 { poll.voters = poll.voters.checked_add(1).ok_or(Res::Internal("poll voter counter overflow"))?; }
    let pv = poll.enc();
    ex.put(pk, pv);
    ex.put(bk, ballot_value(sel, new_ver));
    Ok(())
}

/// Keys 0x608 reads: the poll, the voter address's 0102, the principal's 060c, and for onlyPosters the wave with its post group and manager keys.
pub fn want_ballot(get: Get, scan: Scan, who: &B32, b: &Body) -> Vec<Vec<u8>> {
    let pid = b.b32("pollId");
    let mut want = vec![key(0x060b, &[&pid]), key(0x0102, &[&b.addr("wallet")]), key(0x060c, &[&pid, who])];
    if let Some(p) = get(&key(0x060b, &[&pid])).and_then(|v| Poll::dec(&v)) {
        if p.only_posters {
            want_manager(get, scan, &mut want, &p.wave, who);
            if let Some(w) = get(&key(0x0501, &[&p.wave])).and_then(|v| Wave::dec(&v)) { want_member(get, scan, &mut want, &w.post, who); }
        }
    }
    want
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
        m.insert(key(0x0501, &[&WAVE]), wave_with(GRef { id: ADMIN, ver: 1 }, [0x99; 32]).enc());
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
    fn poll_layout_is_133_plus_4n() {
        for n in [4u8, 5, 18] {
            let p = Poll { wave: WAVE, options_hash: [1; 32], n, max_choices: 2, close: 5, snapshot_day: 7, tdh_root: [2; 32], min_tdh: 9, only_posters: true, status: POLL_OPEN, voters: 3, tallies: vec![0; n as usize], last: 0 };
            let v = p.enc();
            assert_eq!(v.len(), 133 + 4 * n as usize, "class E values are 141..197 bytes");
            assert_eq!((v[POLL_OFF_STATUS], v[POLL_OFF_VOTERS..POLL_OFF_VOTERS + 4].to_vec(), v[128..132].to_vec()), (1, 3u32.to_be_bytes().to_vec(), (n as u32).to_be_bytes().to_vec()));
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
        assert_eq!(ns[&key(0x060b, &[&pid])].len(), 133 + 16);
        assert_eq!(ns[&key(0x0613, &[&WAVE])], W::rec(0x0613).u16(1).done());
        let tags: Vec<u16> = o.writes.iter().map(|w| w.tag).collect();
        assert_eq!(tags, vec![0x060b, 0x0613, 0x1104, 0x1102, 0x1101]);
        // work: 63,900 + one metered read (the 0403 manager row grants), growth 223 + 16 + 104 (0613) + the queue rows
        assert_eq!(o.work, CREATE_BASE_WORK + 3_700 + POLL_PREPAY);
        assert_eq!(o.growth, 231 + 16 + 104 + 87 + 141 + 95, "060b + 0613 + 1104 + 1102 + 1101 (new head)");
        assert_eq!(o.ru, create_ru(0, 1, 1, 4, true, 87 + 141 + 95) + POLL_PREPAY);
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
        let mut w = wave_with(GRef { id: ADMIN, ver: 1 }, [0x99; 32]);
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
        assert_eq!(o.work, CREATE_BASE_WORK + 2 * 3_700 + POLL_PREPAY);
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
        let mask = sel.iter().fold(0u32, |m, i| m | 1 << i);
        Val::Struct(vec![("pollId".into(), Val::BytesN(pid.to_vec())), ("selection".into(), Val::Uint(mask as u128)), ("priorVersion".into(), Val::Uint(prior as u128)), ("wallet".into(), Val::Addr(VOTER_WALLET))])
    }
    fn run_ballot(st: &Store, b: &Val, tdh: Option<u64>) -> (crate::exec::Outcome, Option<Store>) {
        let mut c = ctx();
        c.actor = VOTER_WALLET;
        c.hooks.tdh_held = true;
        c.hooks.tdh_weight.insert(VOTER_WALLET, tdh.unwrap_or(1000));
        let hdr = crate::exec::check::Hdr { principal: P, key_id: Z32, auth_ref: None, not_before: 0 };
        crate::exec::run::apply(st, c, &hdr, 0x608, b)
    }
    /// A store where the first ballot is possible: the poll's voter counter slot is not located (POLL_VOTER_COUNTER_OFF), so tests run with a counter slot patched in through
    /// the same code path by pre-seeding a stored ballot (version >= 1) when they need a successful change.
    fn seeded(st: &Store, pid: &B32, sel: u32, ver: u32) -> Store {
        let mut s = st.clone();
        s.insert(key(0x060c, &[pid, &P]), ballot_value(sel, ver));
        s
    }
    #[test]
    fn first_ballot_bumps_the_voter_counter_once() {
        let (st, pid) = ballot_store(0, false);
        let (o, ns) = run_ballot(&st, &bbody(&pid, &[2, 0], 0), None);
        assert_eq!(o.status, Status::Ok, "{:?}", o.notes);
        let ns = ns.unwrap();
        let p = Poll::dec(&ns[&key(0x060b, &[&pid])]).unwrap();
        assert_eq!((p.voters, p.tallies.clone()), (1, vec![1, 0, 1, 0]));
        assert_eq!(&ns[&key(0x060b, &[&pid])][POLL_OFF_VOTERS..POLL_OFF_VOTERS + 4], &1u32.to_be_bytes());
        assert_eq!(ns[&key(0x060c, &[&pid, &P])], ballot_value(0b101, 1));
        // a changed ballot leaves the counter alone
        let (_, ns2) = run_ballot(&ns, &bbody(&pid, &[1], 1), None);
        assert_eq!(Poll::dec(&ns2.unwrap()[&key(0x060b, &[&pid])]).unwrap().voters, 1);
        // the counter overflows -> internal error
        let mut s3 = st.clone();
        let mut p = Poll::dec(&s3[&key(0x060b, &[&pid])]).unwrap();
        p.voters = u32::MAX;
        s3.insert(key(0x060b, &[&pid]), p.enc());
        assert!(matches!(run_ballot(&s3, &bbody(&pid, &[1], 0), None).0.status, Status::Internal(_)));
    }
    #[test]
    fn ballot_moves_tallies_and_writes_060c() {
        let (st, pid) = ballot_store(0, false);
        // a change of an existing ballot 0b0101 (version 1) -> 0b0010: the tallies of options 0 and 2 drop, option 1 rises; version 2
        let mut s = seeded(&st, &pid, 0b0101, 1);
        let mut p = Poll::dec(&s[&key(0x060b, &[&pid])]).unwrap();
        p.tallies = vec![1, 0, 1, 0];
        s.insert(key(0x060b, &[&pid]), p.enc());
        let (o, ns) = run_ballot(&s, &bbody(&pid, &[1], 1), None);
        assert_eq!(o.status, Status::Ok, "{:?}", o.notes);
        let ns = ns.unwrap();
        assert_eq!(Poll::dec(&ns[&key(0x060b, &[&pid])]).unwrap().tallies, vec![0, 1, 0, 0]);
        assert_eq!(ns[&key(0x060c, &[&pid, &P])], ballot_value(0b10, 2));
        assert_eq!(hex::encode(&ns[&key(0x060c, &[&pid, &P])]), "060c00010000000200000002");
        assert_eq!(o.writes.iter().map(|w| w.tag).collect::<Vec<_>>(), vec![0x060b, 0x060c], "put 060b, then put 060c");
        assert_eq!(o.work, BALLOT_BASE_WORK, "no flat meter without onlyPosters (V73.6 corrected V67.2)");
        // the same selection again: NO_CHANGE; a stale prior version 0x1001; a non-bit-4 selection with 3 bits and maxChoices 2: 0x2618
        assert_eq!(run_ballot(&s, &bbody(&pid, &[0, 2], 1), None).0.status, Status::Fail(0x100c, 0));
        assert_eq!(run_ballot(&s, &bbody(&pid, &[1], 0), None).0.status, Status::Fail(0x1001, 0x30000));
        assert_eq!(run_ballot(&s, &bbody(&pid, &[0, 1, 2], 1), None).0.status, Status::Fail(0x2618, 0x20000));
        assert_eq!(run_ballot(&s, &bbody(&pid, &[4], 1), None).0.status, Status::Fail(0x2618, 0x20000));
    }
    #[test]
    fn ballot_refusals() {
        let (st, pid) = ballot_store(0, false);
        // unbound voter address, and a binding of another identity
        let mut s2 = st.clone();
        s2.remove(&key(0x0102, &[&VOTER_WALLET]));
        assert_eq!(run_ballot(&s2, &bbody(&pid, &[1], 0), None).0.status, Status::Fail(0x2111, 0x40000));
        let mut s2b = st.clone();
        s2b.insert(key(0x0102, &[&VOTER_WALLET]), Binding { principal: [0x77; 32], via: 1, cid: [0; 32], bound_cycle: 1, index: 0 }.enc());
        assert_eq!(run_ballot(&s2b, &bbody(&pid, &[1], 0), None).0.status, Status::Fail(0x2111, 0x40000));
        // closed poll (status 2), and a poll past its close time is closed BEFORE the binding is read
        let mut s3 = st.clone();
        let mut p = Poll::dec(&s3[&key(0x060b, &[&pid])]).unwrap();
        p.status = POLL_CLOSED;
        s3.insert(key(0x060b, &[&pid]), p.enc());
        assert_eq!(run_ballot(&s3, &bbody(&pid, &[1], 0), None).0.status, Status::Fail(0x2617, 0x10000));
        let mut s3b = s2.clone();
        let mut p = Poll::dec(&s3b[&key(0x060b, &[&pid])]).unwrap();
        p.close = ctx().now_ms;
        s3b.insert(key(0x060b, &[&pid]), p.enc());
        assert_eq!(run_ballot(&s3b, &bbody(&pid, &[1], 0), None).0.status, Status::Fail(0x2617, 0x10000));
        // unknown poll
        assert_eq!(run_ballot(&st, &bbody(&[1; 32], &[1], 0), None).0.status, Status::Fail(0x1002, 0x10000));
        // priorVersion 1 against no ballot; a first ballot of selection 0 is NO_CHANGE
        assert_eq!(run_ballot(&st, &bbody(&pid, &[1], 1), None).0.status, Status::Fail(0x1001, 0x30000));
        assert_eq!(run_ballot(&st, &bbody(&pid, &[], 0), None).0.status, Status::Fail(0x100c, 0));
        // minTdh: below -> 0x2619, enough -> reaches the first-ballot Gap, unknown TDH -> Gap
        let (s4, pid4) = ballot_store(100, false);
        assert_eq!(run_ballot(&s4, &bbody(&pid4, &[1], 0), Some(99)).0.status, Status::Fail(0x2619, 0x40000));
        assert_eq!(run_ballot(&s4, &bbody(&pid4, &[1], 0), Some(100)).0.status, Status::Ok);
        // an address with no TDH leaf is 0x2619 even with minTdh 0; a node without the held day lists cannot answer (never a tx result)
        let mut c = ctx();
        c.actor = VOTER_WALLET;
        c.hooks.tdh_held = true;
        let hdr = crate::exec::check::Hdr { principal: P, key_id: Z32, auth_ref: None, not_before: 0 };
        assert_eq!(crate::exec::run::apply(&st, c.clone(), &hdr, 0x608, &bbody(&pid, &[1], 0)).0.status, Status::Fail(0x2619, 0x40000));
        c.hooks.tdh_held = false;
        assert!(matches!(crate::exec::run::apply(&st, c, &hdr, 0x608, &bbody(&pid, &[1], 0)).0.status, Status::Gap(m) if m.contains("held TDH")));
        // onlyPosters: one flat 3,700; the open post group makes everybody a poster; a closed one refuses unless the voter is a manager (P holds the wave's manager row here)
        let (s5, pid5) = ballot_store(0, true);
        let s5 = seeded(&s5, &pid5, 1, 1);
        let (o5, _) = run_ballot(&s5, &bbody(&pid5, &[1], 1), None);
        assert_eq!((o5.status, o5.work), (Status::Ok, BALLOT_BASE_WORK + BALLOT_FLAT_METER));
        let mut s6 = s5.clone();
        let mut w = wave_with(GRef { id: ADMIN, ver: 1 }, [0x99; 32]);
        w.post = GRef { id: [0xb0; 32], ver: 1 };
        s6.insert(key(0x0501, &[&WAVE]), w.enc());
        s6.insert(key(0x0402, &[&[0xb0; 32], &1u32.to_be_bytes()]), crate::exec::submission::GroupDef { mode: 1, clauses: vec![], incl: vec![], excl: vec![], incl_refs: 0, excl_refs: 0 }.enc(&[0xb0; 32]));
        assert_eq!(run_ballot(&s6, &bbody(&pid5, &[1], 1), None).0.status, Status::Ok, "a manager passes the post-group test");
        s6.remove(&role_key(&WAVE, &P, ROLE_MANAGER));
        assert_eq!(run_ballot(&s6, &bbody(&pid5, &[1], 1), None).0.status, Status::Fail(0x260a, 0x10000));
    }
    #[test]
    fn ballot_prefetch_matches() {
        let (st, pid) = ballot_store(0, true);
        let st = seeded(&st, &pid, 1, 1);
        let b = bbody(&pid, &[1], 1);
        let get = |k: &[u8]| st.get(k).cloned();
        let scan = |p: &[u8]| st.range(p.to_vec()..).take_while(|(k, _)| k.starts_with(p)).map(|(k, v)| (k.clone(), v.clone())).collect::<Vec<_>>();
        let mut w = vec![key(0x0101, &[&P]), key(0x0109, &[&P])];
        w.extend(want_ballot(&get, &scan, &P, &Body(&b)));
        let mini: Store = w.iter().filter_map(|k| st.get(k).map(|v| (k.clone(), v.clone()))).collect();
        let (a, _) = run_ballot(&st, &b, None);
        let (m, _) = run_ballot(&mini, &b, None);
        assert_eq!((a.status, a.work, a.writes.len()), (m.status, m.work, m.writes.len()));
    }
}
