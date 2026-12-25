//! Rule-7 mechanics shared by the group, wave, role, poll and decision ops (0x401-0x404, 0x501-0x504, 0x605, 0x607-0x60a). Spec STATE-TRANSITION V65.2
//! (`is_manager`, `groups_and_credit`), V67 (polls), V68.1 (`check_controller`, `check_categories`), V69 (waves); the byte layouts are V42.3 / V47 (data-sized).
//! Nothing here is on chain yet: every item is [BIN] skeleton unless the constant says [INF]. Inferred names are listed in docs/EXECUTOR.md (rule-7 ops).
use super::rec::*;
use super::submission::{is_member, resolve_group_version, GroupDef, CLAUSE_MATTER, MEMBER_READ, TOTAL_MATTER};
use super::{fail, Exec, Res, R};
use crate::hash::B32;

/// Role numbers of 0403 [BIN V70.2]: `is_manager` reads role 1, `is_moderator` role 2.
pub const ROLE_MANAGER: u8 = 1;
pub const ROLE_MODERATOR: u8 = 2;
/// 0501 status byte [BIN V69.1 "status 1 (open)", V69.3 "status byte 2 (closed)"].
pub const WAVE_OPEN: u8 = 1;
pub const WAVE_CLOSED: u8 = 2;

/// `GroupRef(bytes32 groupId, uint32 version)` = 36 bytes, id first (V42.3).
#[derive(Clone, Copy, Debug, PartialEq, Default)]
pub struct GRef { pub id: B32, pub ver: u32 }
impl GRef {
    fn put(self, w: W) -> W { w.raw(&self.id).u32(self.ver) }
    fn get(r: &mut Rd) -> Option<GRef> { Some(GRef { id: r.b32()?, ver: r.u32()? }) }
}

/// 0501 wave, 231 value bytes with the tag [BIN V73.7 `Wave::to_fields` order + data: 1,096 of 1,096 imported values are 231 bytes]. Value offsets:
/// version u32 @4, controller b32 @8 [INF: the controller principal; zero = none], type u8 @40, status u8 @41 (1 open, 2 closed), read GroupRef @42, post @78, admin @114,
/// policyVersion u32 @150, policy hash b32 @154, metadataCid bytes (u32 length + data, 36 bytes at the data's size) @186, decisionCount u32 @226 (end of the cid when it is 36 bytes),
/// origin u8 @230 (1 native, 2 legacy). Three GroupRefs only (V42.3's five-ref reading is superseded: submit / vote refs live in the decision). The wave has no `created` word.
/// The cid is written as the body's `metadataCid` [INF]: a 36-byte one gives the 231 / 329-byte record; the offsets of decisionCount and origin follow the cid's length.
pub const CREATED_IS_MS: bool = true;
#[derive(Clone, Debug, PartialEq)]
pub struct Wave { pub version: u32, pub controller: Option<B32>, pub wave_type: u8, pub status: u8, pub read: GRef, pub post: GRef, pub admin: GRef, pub policy_version: u32, pub policy_hash: B32, pub cid: Vec<u8>, pub decision_count: u32, pub origin: u8 }
pub const WAVE_OFF_VERSION: usize = 4;
pub const WAVE_OFF_POLICY_VERSION: usize = 150;
pub const WAVE_OFF_DECISION_COUNT: usize = 226;
pub const WAVE_OFF_STATUS: usize = 41;
/// `policy_hash` (V76.1 [BIN]): keccak256 of the 0502 value without its 4-byte header (116 bytes: three GroupRefs, then the block height u64 BE), no tag and no length prefix; the 0501 b32 @154 is
/// the hash of the current policy.
pub fn policy_hash(policy_value_0502: &[u8]) -> B32 { crate::hash::k(&[&policy_value_0502[4..]]) }
impl Wave {
    pub fn enc(&self) -> Vec<u8> {
        let w = W::rec(0x0501).u32(self.version).raw(&self.controller.unwrap_or(Z32)).u8(self.wave_type).u8(self.status);
        let w = self.admin.put(self.post.put(self.read.put(w)));
        w.u32(self.policy_version).raw(&self.policy_hash).bytes(&self.cid).u32(self.decision_count).u8(self.origin).done()
    }
    pub fn dec(v: &[u8]) -> Option<Wave> {
        let mut r = Rd::val(v)?;
        let version = r.u32()?;
        let c = r.b32()?;
        let (wave_type, status) = (r.u8()?, r.u8()?);
        let (read, post, admin) = (GRef::get(&mut r)?, GRef::get(&mut r)?, GRef::get(&mut r)?);
        let (policy_version, policy_hash, cid) = (r.u32()?, r.b32()?, r.bytes()?);
        let w = Wave { version, controller: if c == Z32 { None } else { Some(c) }, wave_type, status, read, post, admin, policy_version, policy_hash, cid, decision_count: r.u32()?, origin: r.u8()? };
        (r.left() == 0).then_some(w)
    }
}
/// 0502 wave_policy (waveId, version): three GroupRefs and the block height (V76.1), 116 value bytes (V42.3: 120 with the tag).
pub fn policy_value(read: GRef, post: GRef, admin: GRef, created: u64) -> Vec<u8> { admin.put(post.put(read.put(W::rec(0x0502)))).u64(created).done() }

/// 0403 role_grant value [BIN V70.2 `RoleGrant::to_fields`]: version u32, grantor b32, expiresAt u64 (48 bytes with the tag, record 179). expiresAt 0 = never.
#[derive(Clone, Debug, PartialEq)]
pub struct RoleGrant { pub version: u32, pub grantor: B32, pub expires: u64 }
impl RoleGrant {
    pub fn enc(&self) -> Vec<u8> { W::rec(0x0403).u32(self.version).raw(&self.grantor).u64(self.expires).done() }
    pub fn dec(v: &[u8]) -> Option<RoleGrant> { let mut r = Rd::val(v)?; Some(RoleGrant { version: r.u32()?, grantor: r.b32()?, expires: r.u64()? }) }
}
/// V70.2 [BIN `keys::role_grant`]: key = `0403 | scope b32 | role u8 | member b32` (67 bytes; the role sits between scope and member).
pub fn role_key(scope: &B32, member: &B32, role: u8) -> Vec<u8> { key(0x0403, &[scope, &[role], member]) }

/// 0401 group, 46 value bytes (the real 47059 group `G0401`: u32 version, b32 controller, u8 = 1, u64 ms time, u8 = 2).
/// V71.3 [BIN, names from `group_json`]: the u8 at `+0x2c` is **visibility** (1 = public), the u64 at `+0x20` **activeFrom**, the u8 at `+0x2d` **origin**
/// (1 native, 2 legacy: the imported fixture ends in 2). `group_create` stores visibility 1 and origin 1; the source word of activeFrom is not read (open):
/// the tx time in ms is written [INF: CREATED_IS_MS].
#[derive(Clone, Debug, PartialEq)]
pub struct Group { pub version: u32, pub controller: B32, pub visibility: u8, pub active_from: u64, pub origin: u8 }
impl Group {
    pub fn enc(&self) -> Vec<u8> { W::rec(0x0401).u32(self.version).raw(&self.controller).u8(self.visibility).u64(self.active_from).u8(self.origin).done() }
    pub fn dec(v: &[u8]) -> Option<Group> { let mut r = Rd::val(v)?; Some(Group { version: r.u32()?, controller: r.b32()?, visibility: r.u8()?, active_from: r.u64()?, origin: r.u8()? }) }
}

fn reads(ex: &mut Exec, k: u64) -> R { ex.meter_add(MEMBER_READ * k) }

/// `open_wave(scope)` (V68.1): 0501 absent 0x1002 (detail `item << 16`), status != 1 0x2501 WAVE_CLOSED. A plain get, no meter.
pub fn open_wave(ex: &Exec, id: &B32) -> Result<Wave, Res> {
    let v = ex.get(&key(0x0501, &[id])).ok_or(Res::Fail(0x1002, 0x10000))?;
    let w = Wave::dec(v).ok_or(Res::State("0501 value is not the 231-byte wave layout (V42.3)"))?;
    if w.status != WAVE_OPEN { return fail(0x2501, 0x10000); }
    Ok(w)
}

/// `Reader::is_manager(principal, wave)` (V65.2, V70.2 `0x1033903c0`): one metered read of the 0403 role row (role 1); a row with expiresAt 0 is a manager at once; otherwise
/// `is_member(admin group)`, otherwise a row with `now < expiresAt`; an expired grant is ignored, not deleted.
pub fn is_manager(ex: &mut Exec, wave_id: &B32, w: &Wave, who: &B32) -> Result<bool, Res> {
    // Official `waves/membership.rs` `Reader::is_manager` (v0.31.18, Apache-2.0, re-expressed): the wave's controller is a manager before any read is made (no 0403 read, no metered read).
    if w.controller == Some(*who) { return Ok(true); }
    reads(ex, 1)?;
    let row = ex.get(&role_key(wave_id, who, ROLE_MANAGER)).and_then(|v| RoleGrant::dec(v));
    if matches!(&row, Some(g) if g.expires == 0) { return Ok(true); }
    if is_member(ex, &w.admin.id, w.admin.ver, who, &|_| String::new())? { return Ok(true); }
    Ok(matches!(&row, Some(g) if ex.ctx.now_ms < g.expires))
}

/// `check_controller(controller)` (V68.1): one metered `Reader::read` of 0101; the controller defaults to the tx principal; absent or not active (status 1) is
/// 0x100f TARGET_INACTIVE (detail `field << 16`).
pub fn check_controller(ex: &mut Exec, controller: Option<B32>, field: u32) -> R {
    // official `handlers/groups.rs::check_controller` (v0.31.18, Apache-2.0): the signer itself needs no read; another's Principal is one charged read, and must be a PERSON that is ACTIVE (block 91,034: a
    // WAVE_CREATE with no controller named charges no read)
    let c = controller.filter(|c| *c != Z32).unwrap_or(ex.ctx.principal);
    if c == ex.ctx.principal { return Ok(()); }
    reads(ex, 1)?;
    match ex.principal(&c) { Some(p) if p.status == 1 && p.kind == 1 => Ok(()), _ => fail(0x100f, field << 16) }
}
/// `check_categories(clauses)` (V68.1): per metric-2 clause one metered read of 0705, absent 0x2703 CATEGORY_NOT_FOUND (detail = clause index << 16 [INF base 0]).
pub fn check_categories(ex: &mut Exec, clauses: &[(u8, B32)]) -> R {
    for (i, (metric, cat)) in clauses.iter().enumerate() {
        if *metric != 2 { continue; }
        reads(ex, 1)?;
        if !ex.has(&key(0x0705, &[cat])) { return fail(0x2703, (i as u32) << 16); }
    }
    Ok(())
}
/// Number of metric-2 clauses (`c2` of the RU formulas).
pub fn metric2(clauses: &[(u8, B32)]) -> u64 { clauses.iter().filter(|c| c.0 == 2).count() as u64 }

/// `resolve(groupRef)` (V69.1): one metered read, version != 0 reads 0402 (group, version), version 0 reads 0401; absent 0x2401 GROUP_NOT_FOUND, detail
/// `field << 16`. A zero group id is the open group and is not read [INF: RESOLVE_ZERO_IS_OPEN, as `is_member`].
pub fn resolve(ex: &mut Exec, g: &GRef, field: u32) -> R {
    if g.id == Z32 { return Ok(()); }
    reads(ex, 1)?;
    let present = if g.ver != 0 { ex.has(&key(0x0402, &[&g.id, &g.ver.to_be_bytes()])) } else { ex.has(&key(0x0401, &[&g.id])) };
    if present { Ok(()) } else { fail(0x2401, field << 16) }
}
/// `resolve_admin` (V69.1): `resolve`, and the admin group must not be the open group (0x1004, detail `field << 16`).
pub fn resolve_admin(ex: &mut Exec, g: &GRef, field: u32) -> R {
    // Official `handlers::waves::resolve_admin`: a zero group is accepted; otherwise the Group (version 0) and its GroupDef are read, and a def that
    // admits everyone (ALL_CLAUSES with no clauses) is refused 0x1004.
    if g.id == Z32 { return Ok(()); }
    let version = if g.ver == 0 {
        reads(ex, 1)?;
        match ex.get(&key(0x0401, &[&g.id])).and_then(|v| Group::dec(v)) { Some(gr) => gr.version, None => return fail(0x2401, field << 16) }
    } else { g.ver };
    reads(ex, 1)?;
    let Some(def) = ex.get(&key(0x0402, &[&g.id, &version.to_be_bytes()])).and_then(|v| crate::exec::submission::GroupDef::dec(v)) else { return fail(0x2401, field << 16) };
    if def.mode == 2 && def.clauses.is_empty() { return fail(0x1004, field << 16); }
    Ok(())
}

/// Decisions of a wave: V65.6 / V69.3 keep a "decision count" in 0501, but the 227-byte layout has no field for it. Every 0601 value starts with the wave id
/// (slot 0, b32 at +4 [INF, V42.3: the group ids sit at +43 / +79 after a b32 and a u32]); when no decision names the wave the count is certainly 0.
pub fn wave_has_decisions(ex: &Exec, wave: &B32) -> bool {
    let p = key(0x0601, &[]);
    ex.st.range(p.clone()..).take_while(|(k, _)| k.starts_with(&p)).any(|(_, v)| v.len() >= 36 && &v[4..36] == wave)
}

// ---- prefetch ('want' lists of the forward executor's mini store) ----
pub type Get<'a> = &'a dyn Fn(&[u8]) -> Option<Vec<u8>>;
pub type Scan<'a> = &'a dyn Fn(&[u8]) -> Vec<(Vec<u8>, Vec<u8>)>;

/// Keys `queue::add` (queue 1) reads for an item due at `due`: the head 1101 and the bucket 1104 of `max(head bucket, day(due))`.
pub fn queue_keys(get: Get, slot_ms: u64, due: u64) -> Vec<Vec<u8>> {
    let head = get(&[0x11, 0x01, 1]).and_then(|v| (v.len() == 28).then(|| u64::from_be_bytes(v[4..12].try_into().unwrap())));
    let day = |ms: u64| ms / 86_400_000;
    let mut out = vec![vec![0x11, 0x01, 1]];
    for hb in [head.unwrap_or(day(slot_ms)), day(slot_ms)] {
        let mut kb = vec![0x11, 0x04, 1];
        kb.extend(hb.max(day(due)).to_be_bytes());
        out.push(kb);
    }
    out
}
/// Every key `is_member(group, member)` may read: the 0401 / 0402 rows at the resolved version, every 0404 row of the group (all versions), the member's 0103 wallet
/// rows, the clause ratings (0701, matter `CLAUSE_MATTER`, and the rater's 0101) and totals (0704).
pub fn want_member(get: Get, scan: Scan, want: &mut Vec<Vec<u8>>, g: &GRef, member: &B32) {
    if g.id == Z32 { return; }
    let ev = resolve_group_version(&|k| get(k), &g.id, g.ver);
    want.extend([key(0x0401, &[&g.id]), key(0x0402, &[&g.id, &ev.to_be_bytes()])]);
    want.extend(scan(&key(0x0404, &[&g.id])).into_iter().map(|x| x.0));
    want.push(key(0x0101, &[member]));
    want.extend(scan(&key(0x0103, &[member])).into_iter().map(|x| x.0));
    if let Some(def) = get(&key(0x0402, &[&g.id, &ev.to_be_bytes()])).and_then(|v| GroupDef::dec(&v)) {
        for c in &def.clauses {
            match c.metric {
                2 => want.extend([key(0x0701, &[&c.rater, &[CLAUSE_MATTER], &[1], member, &c.category]), key(0x0101, &[&c.rater])]),
                3 => want.push(key(0x0704, &[&[1], member, &[TOTAL_MATTER], &Z32])),
                _ => {}
            }
        }
    }
}
/// Keys of `open_wave` + `is_manager`: the 0501 row, the 0403 manager row of the principal and the admin group's membership keys.
pub fn want_manager(get: Get, scan: Scan, want: &mut Vec<Vec<u8>>, wave_id: &B32, who: &B32) {
    want.extend([key(0x0501, &[wave_id]), role_key(wave_id, who, ROLE_MANAGER)]);
    if let Some(w) = get(&key(0x0501, &[wave_id])).and_then(|v| Wave::dec(&v)) { want_member(get, scan, want, &w.admin, who); }
}
/// Keys of `resolve` for a GroupRef: the 0401 row (version 0) or the 0402 row.
pub fn want_resolve(want: &mut Vec<Vec<u8>>, g: &GRef) {
    if g.id == Z32 { return; }
    want.push(if g.ver != 0 { key(0x0402, &[&g.id, &g.ver.to_be_bytes()]) } else { key(0x0401, &[&g.id]) });
}

/// `resolve_admin` also reads the GroupDef of a version-0 group's current version (official `handlers/waves.rs` `resolve_admin`; block 107,472 replaced the admin group by one named at version 0).
pub fn want_resolve_admin(want: &mut Vec<Vec<u8>>, get: Get, g: &GRef) {
    want_resolve(want, g);
    if g.id != Z32 && g.ver == 0 {
        if let Some(gr) = get(&key(0x0401, &[&g.id])).and_then(|v| Group::dec(&v)) { want.push(key(0x0402, &[&g.id, &gr.version.to_be_bytes()])); }
    }
}

/// The prefetch list of one rule-7 op (everything the handler of `op` reads besides the envelope's 0101 / 0109 / 0301 keys, which the caller adds).
pub fn wants(op: u16, get: Get, scan: Scan, who: &B32, b: &super::Body, slot_ms: u64) -> Vec<Vec<u8>> {
    match op {
        0x607 => super::polls::want_create(get, scan, who, b, slot_ms),
        0x608 => super::polls::want_ballot(get, scan, who, b),
        0x401..=0x404 => super::groups::want_group(op, get, scan, who, b),
        0x501..=0x503 => super::waves::want_wave(op, get, scan, who, b),
        0x504 => super::waves::want_moderate(get, scan, who, b),
        0x605 => super::decisions::want_withdraw(get, b),
        0x606 => super::vote::want_vote_set(get, scan, who, b),
        0x609 => super::decisions::want_settlement(get, b),
        0x60a => super::decisions::want_release(get, b),
        _ => vec![],
    }
}

#[cfg(test)]
pub mod th {
    //! Test harness: run one op through `apply` on a store, and run it again on a mini store holding only the keys the op's `wants` list names; the two runs must agree
    //! (a missed prefetch makes reads silently empty, which this catches).
    use super::*;
    use crate::exec::check::Hdr;
    use crate::exec::run::apply;
    use crate::exec::{Ctx, Outcome, Rules};
    use crate::opschema::Val;
    use std::collections::BTreeMap;
    pub type Store = BTreeMap<Vec<u8>, Vec<u8>>;
    pub const P: B32 = [0xa7; 32];
    pub fn hexb(s: &str) -> Vec<u8> { (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect() }
    pub fn ctx() -> Ctx {
        let mut c = Ctx::new(Rules::chain(7));
        c.principal = P;
        c.actor_tag = 1;
        c.height = 47_100;
        c.now_ms = 1_794_700_000_000;
        c.tx_id = [0x77; 32];
        c
    }
    pub fn run(st: &Store, op: u16, body: &Val) -> (Outcome, Option<Store>) {
        let c = ctx();
        let hdr = Hdr { principal: P, key_id: Z32, auth_ref: None, not_before: 0 };
        apply(st, c, &hdr, op, body)
    }
    pub fn principal_rec() -> Vec<u8> { Principal::new(1, 1, [9; 20], "p").enc() }
    pub fn mini(st: &Store, wants: &[Vec<u8>]) -> Store { wants.iter().filter_map(|k| st.get(k).map(|v| (k.clone(), v.clone()))).collect() }
    /// Run on the full store and on the prefetched mini store; assert identical status, work and writes; return the full run.
    pub fn same_on_mini(st: &Store, wants: &[Vec<u8>], op: u16, body: &Val) -> (Outcome, Option<Store>) {
        let (o, ns) = run(st, op, body);
        let (o2, _) = run(&mini(st, wants), op, body);
        assert_eq!((&o.status, o.work, o.growth), (&o2.status, o2.work, o2.growth), "prefetch missed a key: full {:?} vs mini {:?}", o.status, o2.status);
        assert_eq!(o.writes, o2.writes);
        (o, ns)
    }
    pub fn wave_with(admin: GRef, ctl: B32) -> Wave { Wave { wave_type: 1, controller: Some(ctl), version: 1, status: WAVE_OPEN, read: GRef::default(), post: GRef::default(), admin, policy_version: 1, policy_hash: [0; 32], cid: vec![0x63; 36], decision_count: 0, origin: 1 } }
}

#[cfg(test)]
mod vector_tests {
    use super::*;
    /// `testdata/rule7_v70.json` (spec `rule7_ru.json` vectors of V70.1 / V70.2): the 0403 row bytes and the `is_member` read order.
    #[test]
    fn v70_vectors() {
        use super::super::submission::GroupDef;
        let v: serde_json::Value = serde_json::from_str(include_str!("../../testdata/rule7_v70.json")).unwrap();
        let h = |s: &str| -> B32 { (0..32).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect::<Vec<_>>().try_into().unwrap() };
        let (mut rows, mut orders) = (0, 0);
        for x in v["vectors"].as_array().unwrap() {
            let (i, e) = (&x["input"], &x["expected"]);
            match x["kind"].as_str().unwrap() {
                "r7.role_grant_row" => {
                    let (scope, member, grantor) = (h(i["scope"].as_str().unwrap()), h(i["member"].as_str().unwrap()), h(i["grantor"].as_str().unwrap()));
                    let k = role_key(&scope, &member, i["role"].as_u64().unwrap() as u8);
                    let val = RoleGrant { version: i["version"].as_u64().unwrap() as u32, grantor, expires: i["expires_at"].as_u64().unwrap() }.enc();
                    let hx = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
                    assert_eq!((hx(&k), hx(&val)), (e["key"].as_str().unwrap().to_string(), e["value"].as_str().unwrap().to_string()), "{}", x["name"]);
                    assert_eq!(super::super::record_size(&k, &val), e["record"].as_u64().unwrap());
                    rows += 1;
                }
                "r7.is_member_order" => {
                    // run `is_member` for a group with one metric-2 clause / one 0404 row and count the metered reads
                    let n = member_reads(i["version_zero"].as_bool().unwrap(), i["clauses"].as_array().map_or(0, |c| c.len()), i["member_rows"].as_u64().unwrap_or(0) as u32);
                    assert_eq!(n, e["reads"].as_u64().unwrap(), "{}", x["name"]);
                    orders += 1;
                }
                _ => {}
            }
        }
        assert_eq!((rows, orders), (2, 3));
    }
    /// Metered reads of `is_member` for a group of the given shape: a version-0 ref reads 0401 first, a pinned ref only 0402 (V70.1).
    fn member_reads(version_zero: bool, clauses: usize, member_rows: u32) -> u64 {
        use super::super::submission::{row_key, Clause, KIND_PRINCIPAL, SIDE_INCLUDE};
        let (g, me, cat, rater) = ([0x71; 32], [0xa7; 32], [0x72; 32], [0x73; 32]);
        let mut st = std::collections::BTreeMap::new();
        st.insert(key(0x0401, &[&g]), Group { version: 1, controller: me, visibility: 1, active_from: 1, origin: 1 }.enc());
        let cl: Vec<Clause> = (0..clauses).map(|_| Clause { metric: 2, category: cat, rater, min: 1, max: 10 }).collect();
        st.insert(key(0x0402, &[&g, &1u32.to_be_bytes()]), GroupDef { mode: 0, clauses: cl, incl: vec![], excl: vec![], incl_refs: member_rows, excl_refs: 0 }.enc(&g));
        if member_rows > 0 { st.insert(row_key(&g, 1, KIND_PRINCIPAL, SIDE_INCLUDE, &me), W::rec(0x0404).done()); }
        st.insert(key(0x0701, &[&rater, &[CLAUSE_MATTER], &[1], &me, &cat]), Rating { value: 5, updated: 1, via_grant: None, index: 0 }.enc());
        let mut c = super::th::ctx();
        c.principal = me;
        let mut ex = Exec::new(st, c, 0);
        assert!(is_member(&mut ex, &g, if version_zero { 0 } else { 1 }, &me, &|_| String::new()).unwrap());
        ex.work / MEMBER_READ
    }
    /// An expired manager grant is ignored (V70.2): with a row whose expiry has passed the principal is a manager only through the admin group; a live expiry grants after the group test (2 reads).
    #[test]
    fn manager_expiry_semantics() {
        use super::th::*;
        let wid = [0xe1; 32];
        let mk = |expires: u64, admin_lists_me: bool| {
            let mut st = Store::new();
            let w = wave_with(GRef { id: [0xad; 32], ver: 1 }, [0x99; 32]);
            st.insert(key(0x0501, &[&wid]), w.enc());
            st.insert(role_key(&wid, &P, ROLE_MANAGER), RoleGrant { version: 1, grantor: P, expires }.enc());
            let def = GroupDef { mode: 1, clauses: vec![], incl: if admin_lists_me { vec![(1, P)] } else { vec![] }, excl: vec![], incl_refs: 0, excl_refs: 0 };
            st.insert(key(0x0402, &[&[0xad; 32], &1u32.to_be_bytes()]), def.enc(&[0xad; 32]));
            let mut ex = Exec::new(st, ctx(), 0);
            let w = Wave::dec(ex.get(&key(0x0501, &[&wid])).unwrap()).unwrap();
            let r = is_manager(&mut ex, &wid, &w, &P).unwrap();
            (r, ex.work / MEMBER_READ)
        };
        let now = ctx().now_ms;
        assert_eq!(mk(0, false), (true, 1), "expiresAt 0: manager at once");
        assert_eq!(mk(now + 1, false), (true, 2), "live expiry: after the admin group test");
        assert_eq!(mk(now, false), (false, 2), "expired: ignored");
        assert_eq!(mk(5, true), (true, 2), "expired grant but the admin group lists the principal");
    }
    /// `testdata/rule7_ops.json` (V50.1 / V65..V69 numbers) against the code.
    #[test]
    fn rule7_ops_json_matches_the_code() {
        let v: serde_json::Value = serde_json::from_str(include_str!("../../testdata/rule7_ops.json")).unwrap();
        for (op, w) in v["base_work"].as_object().unwrap() {
            let id = u16::from_str_radix(&op[2..], 16).unwrap();
            assert_eq!(super::super::base_op_work(id, 7), w.as_u64(), "base work of {op}");
            assert_eq!(super::super::base_op_work(id, 6), None, "{op} is a rule-7 op");
        }
        let n4 = super::super::polls::Poll { wave: Z32, options_hash: Z32, n: 4, max_choices: 1, close: 0, snapshot_day: 0, tdh_root: Z32, min_tdh: 0, only_posters: false, status: 1, voters: 0, tallies: vec![0; 4], last: 0 };
        let r = &v["record_sizes"];
        assert_eq!(record_size_of(&key(0x060b, &[&Z32]), &n4.enc()), r["060b_n4"].as_u64().unwrap());
        assert_eq!(record_size_of(&key(0x0613, &[&Z32]), &super::super::polls::count_value(1)), r["0613_new"].as_u64().unwrap());
    }
    /// V65.1 wire sizes of the 0.29.0 ops added to the schema: 0x607 body 87 bytes, 0x609 38 bytes (b32 + u32 + u16), 0x60a 64 bytes; the primary names are the registry's.
    #[test]
    fn new_op_wires_have_the_v65_sizes() {
        use crate::opschema::{decode_body, schema, Val};
        let s = schema();
        for (op, name, len) in [(0x607u16, "PollCreate", 87usize), (0x608, "PollBallotSet", 60), (0x609, "SettlementRequest", 38), (0x60a, "VoteRelease", 64)] {
            assert_eq!(s.op(op, 1).unwrap().0, name);
            let (v, used) = decode_body(s, op, 1, &vec![0u8; len]).unwrap();
            assert_eq!(used, len, "{name}");
            assert!(matches!(v, Val::Struct(_)));
            assert!(decode_body(s, op, 1, &vec![0u8; len - 1]).is_err(), "{name} one byte short");
        }
        assert_eq!(crate::ops::lookup(0x608), Some(("POLL_BALLOT_SET", "PollBallotSet")));
    }
    fn record_size_of(k: &[u8], v: &[u8]) -> u64 { super::super::record_size(k, v) }
}
