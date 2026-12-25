//! 0x401 GROUP_CREATE, 0x402 GROUP_REPLACE, 0x403 ROLE_GRANT, 0x404 ROLE_REVOKE (spec V68; 0.29.0 `handlers::groups::*` 0x10325bf80..0x10325ea40; [BIN], no tx on chain yet).
//! Layouts: `r7.rs` (0401, 0403) and `submission::GroupDef` (0402, V63.2).
use super::member::object_id;
use super::r7::*;
use super::rec::*;
use super::submission::{is_member, Clause, GroupDef};
use super::{fail, Body, Exec, Res, R};
use crate::hash::B32;

pub const CREATE_BASE_WORK: u64 = 45_700;
pub const REPLACE_BASE_WORK: u64 = 53_100;
pub const GRANT_BASE_WORK: u64 = 50_800;
pub const REVOKE_BASE_WORK: u64 = 48_800;

/// Parsed definition fields of a 0x401 / 0x402 body.
struct Def { mode: u8, clauses: Vec<Clause>, incl: Vec<(u8, B32)>, excl: Vec<(u8, B32)>, hash: Option<B32> }
fn def_of(b: &Body) -> Def {
    let mem = |name: &str| b.arr(name).iter().map(|m| (m.u("kind") as u8, m.b32("value"))).collect::<Vec<_>>();
    Def {
        mode: b.u("predicateMode") as u8,
        clauses: b.arr("clauses").iter().map(|c| Clause { metric: c.u("metric") as u8, category: c.b32("category"), rater: c.b32("rater"), min: c.i("min") as i64, max: c.i("max") as i64 }).collect(),
        incl: mem("includes"),
        excl: mem("excludes"),
        hash: b.opt_b32("defHash"),
    }
}
fn cats(d: &Def) -> Vec<(u8, B32)> { d.clauses.iter().map(|c| (c.metric, c.category)).collect() }
/// The `definition(...)` value (V68.1 / V63.2): the 0402 row. `defHash` is the body's; an absent one is the hash of the definition, whose formula is not decoded: a `Gap`.
/// 0404 member edges are not written by these handlers (V68.6), so both ref counts are 0 and the inline lists carry the members.
fn definition(d: &Def, gid: &B32, height: u64) -> Result<Vec<u8>, Res> {
    let _ = gid;
    let h = d.hash.ok_or(Res::Gap("0x401 / 0x402: body.defHash is absent, the chain computes it; the formula of the definition hash is not decoded"))?;
    Ok(GroupDef { mode: d.mode, clauses: d.clauses.clone(), incl: d.incl.clone(), excl: d.excl.clone(), incl_refs: 0, excl_refs: 0 }.enc_h(&h, height))
}
/// 0402 record bytes = 167 + 33 k + 81 c with k the inline members (V68.2).
pub fn def_bytes(c: u64, k: u64) -> u64 { 167 + 33 * k + 81 * c }
/// RU of a 0x401 (V68.2): sig + 45,700 + 3,700 x (1 + c2) + 50 x (148 + 167 + 33 k + 81 c [+ 146 if nonce 0]).
pub fn create_ru(sig: u64, nonce: u64, c: u64, c2: u64, k: u64) -> u64 { sig + CREATE_BASE_WORK + 3_700 * (1 + c2) + 50 * ((if nonce == 0 { 146 } else { 0 }) + 148 + def_bytes(c, k)) }
/// RU of a 0x402 (V68.3): sig + 53,100 + 3,700 x (1 + c2) + 50 x (167 + 33 k + 81 c [+ 146]).
pub fn replace_ru(sig: u64, nonce: u64, c: u64, c2: u64, k: u64) -> u64 { sig + REPLACE_BASE_WORK + 3_700 * (1 + c2) + 50 * ((if nonce == 0 { 146 } else { 0 }) + def_bytes(c, k)) }

/// 0x401 `group_create` (V68.2): `check_controller` (field 1), `check_categories`, groupId = object_id(txId, 0, 0x401), `records::write` 0401 then 0402 (groupId, 1). The 0401 value: version 1, the
/// controller (default the tx principal), both flag bytes the constant 1 (V70.6: `mov [..], 0x101`; the body's `visibility` is not stored there) and the creation time in ms ([INF CREATED_IS_MS]). Admission limits (<= 16 items, ranges) only reject.
pub fn group_create(ex: &mut Exec, b: &Body) -> R {
    let d = def_of(b);
    let ctl = b.opt_b32("controller");
    check_controller(ex, ctl, 1)?;
    check_categories(ex, &cats(&d))?;
    let gid = object_id(&ex.ctx.tx_id, 0, 0x401);
    let (me, now, h) = (ex.ctx.principal, ex.ctx.now_ms, ex.ctx.height);
    let def = definition(&d, &gid, h)?;
    ex.put(key(0x0401, &[&gid]), Group { version: 1, controller: ctl.unwrap_or(me), visibility: 1, active_from: now, origin: 1 }.enc());
    ex.put(key(0x0402, &[&gid, &1u32.to_be_bytes()]), def);
    Ok(())
}

/// 0x402 `group_replace` (V68.3): 0401 (0x2401 d 0x10000), tx principal == controller (0x1004 d 0x10000), `check_controller(newController)` (field 3) and `check_categories`, 0402 (groupId, expectedVersion + 1)
/// present is 0x1001 d 0x20000 (an `expectedVersion` other than the current one is the same refusal [INF]), an equal definition and controller 0x100c, then put 0402 (version + 1) and 0401 (version + 1, controller).
pub fn group_replace(ex: &mut Exec, b: &Body) -> R {
    let gid = b.b32("groupId");
    let g = ex.get(&key(0x0401, &[&gid])).and_then(|v| Group::dec(v)).ok_or(Res::Fail(0x2401, 0x10000))?;
    let me = ex.ctx.principal;
    if g.controller != me { return fail(0x1004, 0x10000); }
    let d = def_of(b);
    let nc = b.opt_b32("newController");
    check_controller(ex, nc, 3)?;
    check_categories(ex, &cats(&d))?;
    let ev = b.u("expectedVersion");
    if ev != u128::from(g.version) || ex.has(&key(0x0402, &[&gid, &(g.version + 1).to_be_bytes()])) { return fail(0x1001, 0x20000); }
    let controller = nc.unwrap_or(me);
    let cur = ex.get(&key(0x0402, &[&gid, &g.version.to_be_bytes()])).and_then(|v| GroupDef::dec(v));
    if controller == g.controller && cur.map_or(false, |c| c.mode == d.mode && c.clauses == d.clauses && c.incl == d.incl && c.excl == d.excl) { return fail(0x100c, 0); }
    let nv = g.version + 1;
    let def = definition(&d, &gid, ex.ctx.height)?;
    ex.put(key(0x0402, &[&gid, &nv.to_be_bytes()]), def);
    ex.put(key(0x0401, &[&gid]), Group { version: nv, controller, active_from: ex.ctx.now_ms, ..g }.enc());
    Ok(())
}

/// RU of a 0x403 (V68.4): sig + 50,800 + 3,700 x is_manager reads + 50 x (179 when the row is new [+ 146 if nonce 0]).
pub fn grant_ru(sig: u64, nonce: u64, manager_reads: u64, row_new: bool) -> u64 { sig + GRANT_BASE_WORK + 3_700 * manager_reads + 50 * ((if nonce == 0 { 146 } else { 0 }) + if row_new { 179 } else { 0 }) }
/// 0x403 `role_grant` (V68.4): `open_wave(scopeId)`, `is_manager` (0x1004 d 0x10000), 0101 of `member` active (0x100f d 0x30000; a plain read), the existing 0403 row (scope, member, role), a role above the
/// issuer's own (0x2402 d 0x40000: the role order is open, V68.6, **not evaluated**), `expectedVersion` against the row's version (0 when absent) 0x1001 d 0x50000, `expiresAt` non-zero and <= now 0x100e d 0x40000,
/// then put 0403 (version + 1, grantor = the tx principal, expiresAt).
pub fn role_grant(ex: &mut Exec, b: &Body) -> R {
    let scope = b.b32("scopeId");
    let w = open_wave(ex, &scope)?;
    let me = ex.ctx.principal;
    if !is_manager(ex, &scope, &w, &me)? { return fail(0x1004, 0x10000); }
    let member = b.b32("member");
    if !matches!(ex.principal(&member), Some(p) if p.status == 1) { return fail(0x100f, 0x30000); }
    let rk = role_key(&scope, &member, b.u("role") as u8);
    let row = ex.get(&rk).and_then(|v| RoleGrant::dec(v));
    ex.note("0x403: ROLE_EXCEEDS_ISSUER (0x2402) is not evaluated (the role order is not decoded, V68.6); it only rejects");
    if b.u("expectedVersion") != u128::from(row.as_ref().map_or(0, |r| r.version)) { return fail(0x1001, 0x50000); }
    let exp = b.u("expiresAt") as u64;
    if exp != 0 && exp <= ex.ctx.now_ms { return fail(0x100e, 0x40000); }
    ex.put(rk, RoleGrant { version: row.map_or(0, |r| r.version) + 1, grantor: me, expires: exp }.enc());
    Ok(())
}

/// RU of a 0x404 (V68.5): sig + 48,800 + 3,700 x reads (the admin group's `is_member` reads; 0 when the holder revokes its own role) + 0 new bytes (+ 50 x 146 if nonce 0).
pub fn revoke_ru(sig: u64, nonce: u64, reads: u64) -> u64 { sig + REVOKE_BASE_WORK + 3_700 * reads + 50 * if nonce == 0 { 146 } else { 0 } }
/// 0x404 `role_revoke` (V68.5): 0403 (0x1002 d 0x10000), 0501 of the scope (a plain read; `open_wave` is not used: a closed wave may revoke; absent 0x1002 d 0x10000 [INF]), `expectedVersion` vs the row
/// (0x1001 d 0x40000), the caller must be the role holder (`member`) or a member of the wave's admin group (0x1004 d 0x10000), then `records::remove` 0403.
pub fn role_revoke(ex: &mut Exec, b: &Body) -> R {
    let (scope, member) = (b.b32("scopeId"), b.b32("member"));
    let rk = role_key(&scope, &member, b.u("role") as u8);
    let row = ex.get(&rk).and_then(|v| RoleGrant::dec(v)).ok_or(Res::Fail(0x1002, 0x10000))?;
    let w = ex.get(&key(0x0501, &[&scope])).and_then(|v| Wave::dec(v)).ok_or(Res::Fail(0x1002, 0x10000))?;
    if b.u("expectedVersion") != u128::from(row.version) { return fail(0x1001, 0x40000); }
    let me = ex.ctx.principal;
    if me != member && !is_member(ex, &w.admin.id, w.admin.ver, &me, &|_| String::new())? { return fail(0x1004, 0x10000); }
    ex.del(&rk);
    Ok(())
}

/// Keys of the group and role ops (see `r7::wants`).
pub fn want_group(op: u16, get: Get, scan: Scan, who: &B32, b: &Body) -> Vec<Vec<u8>> {
    let mut want = vec![];
    let cat_keys = |want: &mut Vec<Vec<u8>>| for c in b.arr("clauses") { if c.u("metric") == 2 { want.push(key(0x0705, &[&c.b32("category")])); } };
    match op {
        0x401 => {
            want.push(key(0x0101, &[&b.opt_b32("controller").unwrap_or(*who)]));
            cat_keys(&mut want);
        }
        0x402 => {
            let gid = b.b32("groupId");
            want.extend([key(0x0401, &[&gid]), key(0x0101, &[&b.opt_b32("newController").unwrap_or(*who)])]);
            cat_keys(&mut want);
            if let Some(g) = get(&key(0x0401, &[&gid])).and_then(|v| Group::dec(&v)) {
                want.extend([key(0x0402, &[&gid, &g.version.to_be_bytes()]), key(0x0402, &[&gid, &(g.version + 1).to_be_bytes()])]);
            }
        }
        0x403 => {
            let (scope, member) = (b.b32("scopeId"), b.b32("member"));
            want_manager(get, scan, &mut want, &scope, who);
            want.extend([key(0x0101, &[&member]), role_key(&scope, &member, b.u("role") as u8)]);
        }
        _ => {
            let (scope, member) = (b.b32("scopeId"), b.b32("member"));
            want.extend([role_key(&scope, &member, b.u("role") as u8), key(0x0501, &[&scope])]);
            if let Some(w) = get(&key(0x0501, &[&scope])).and_then(|v| Wave::dec(&v)) { want_member(get, scan, &mut want, &w.admin, who); }
        }
    }
    want
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exec::r7::th::*;
    use crate::exec::{record_size, Status};
    use crate::opschema::Val;
    // The real group of block 47059's decision (spec V63 fixture, the same strings as the 0x604 tests): 0401 (46 bytes) and 0402 (146 bytes: mode 2, one metric-2 clause).
    const G0401: &str = "04010001000000014ca2726e9ddbe687e3395cccf404fd3075603eeffba2738f2593f0ae04a4a76001000001a1da65286802";
    const G0402: &str = "0402000134087c825adc2b18171a86c17a2dc8c6ec9b28ae0934802c5d6f726f390907a2020000000102c0f9c96930ecfc1f1041e89ca61d665c597f6396f591848b042fbfd9bc5a81392064a5cec21afa69d5e134a5ff453c664edba7e5144c70b16c5f946dbf9447810000000000000001001fffffffffffff00000000000000000000000000000000000000000000b4fe";
    fn b32_at(h: &[u8], o: usize) -> B32 { h[o..o + 32].try_into().unwrap() }
    fn clause_val(metric: u8, cat: &B32, rater: &B32, min: i128, max: i128) -> Val {
        Val::Struct(vec![("metric".into(), Val::Uint(metric as u128)), ("category".into(), Val::BytesN(cat.to_vec())), ("rater".into(), Val::BytesN(rater.to_vec())), ("min".into(), Val::Int(min)), ("max".into(), Val::Int(max))])
    }
    fn member_val(kind: u8, v: &B32) -> Val { Val::Struct(vec![("kind".into(), Val::Uint(kind as u128)), ("value".into(), Val::BytesN(v.to_vec()))]) }
    fn cbody(ctl: Option<B32>, mode: u8, vis: u8, hash: Option<B32>, clauses: Vec<Val>, incl: Vec<Val>) -> Val {
        Val::Struct(vec![
            ("controller".into(), Val::Opt(ctl.map(|c| Box::new(Val::BytesN(c.to_vec()))))), ("visibility".into(), Val::Uint(vis as u128)),
            ("defHash".into(), Val::Opt(hash.map(|c| Box::new(Val::BytesN(c.to_vec()))))), ("predicateMode".into(), Val::Uint(mode as u128)),
            ("clauses".into(), Val::Arr(clauses)), ("includes".into(), Val::Arr(incl)), ("excludes".into(), Val::Arr(vec![])),
        ])
    }
    fn wants_g(op: u16, st: &Store, b: &Val) -> Vec<Vec<u8>> {
        let get = |k: &[u8]| st.get(k).cloned();
        let scan = |p: &[u8]| st.range(p.to_vec()..).take_while(|(k, _)| k.starts_with(p)).map(|(k, v)| (k.clone(), v.clone())).collect::<Vec<_>>();
        let mut w = vec![key(0x0101, &[&P]), key(0x0109, &[&P])];
        w.extend(crate::exec::r7::wants(op, &get, &scan, &P, &Body(b), ctx().now_ms));
        w
    }
    fn run_at(st: &Store, op: u16, b: &Val, height: u64, now: u64) -> (crate::exec::Outcome, Option<Store>) {
        let mut c = ctx();
        c.height = height;
        c.now_ms = now;
        let hdr = crate::exec::check::Hdr { principal: P, key_id: Z32, auth_ref: None, not_before: 0 };
        crate::exec::run::apply(st, c, &hdr, op, b)
    }
    /// 0x401 with the 47059 group's definition reproduces its 0401 and 0402 records byte for byte (the import wrote the same codecs), and the RU shape of V68.2.
    #[test]
    fn group_create_reproduces_the_real_records() {
        let (r1, r2) = (hexb(G0401), hexb(G0402));
        let ctl = b32_at(&r1, 8);
        let (cat, rater, defh) = (b32_at(&r2, 4 + 32 + 1 + 4 + 1), b32_at(&r2, 4 + 32 + 1 + 4 + 1 + 32), b32_at(&r2, 4));
        let mut st = Store::new();
        st.insert(key(0x0101, &[&ctl]), principal_rec());
        st.insert(key(0x0705, &[&cat]), W::rec(0x0705).done());
        let b = cbody(Some(ctl), 2, 2, Some(defh), vec![clause_val(2, &cat, &rater, 1, 0x1f_ffff_ffff_ffff)], vec![]);
        let (o, ns) = {
            let w = wants_g(0x401, &st, &b);
            let (o, ns) = run_at(&st, 0x401, &b, 46_334, 1_794_665_425_000);
            let (o2, _) = run_at(&mini(&st, &w), 0x401, &b, 46_334, 1_794_665_425_000);
            assert_eq!((&o.status, o.work, o.growth), (&o2.status, o2.work, o2.growth), "prefetch");
            (o, ns)
        };
        assert_eq!(o.status, Status::Ok, "{:?}", o.notes);
        let ns = ns.unwrap();
        let gid = crate::exec::ids::object_id(&ctx().tx_id, 0, 0x401);
        // the imported group's last byte is 2; `group_create` writes the constant 1 there (V70.6)
        let mut r1c = r1.clone();
        *r1c.last_mut().unwrap() = 1;
        assert_eq!(ns[&key(0x0401, &[&gid])], r1c);
        assert_eq!(ns[&key(0x0402, &[&gid, &1u32.to_be_bytes()])], r2);
        assert_eq!(o.writes.iter().map(|w| w.tag).collect::<Vec<_>>(), vec![0x0401, 0x0402]);
        assert_eq!((o.growth, o.work), (148 + def_bytes(1, 0), CREATE_BASE_WORK + 2 * 3_700));
        assert_eq!(record_size(&key(0x0401, &[&gid]), &r1), 148);
        assert_eq!(o.ru, create_ru(0, 1, 1, 1, 0));
        // the absent category: 0x2703 with the clause index; an inactive controller: 0x100f; no defHash: a named Gap
        let mut s2 = st.clone();
        s2.remove(&key(0x0705, &[&cat]));
        assert_eq!(run_at(&s2, 0x401, &b, 1, 1).0.status, Status::Fail(0x2703, 0));
        let mut s3 = st.clone();
        s3.remove(&key(0x0101, &[&ctl]));
        assert_eq!(run_at(&s3, 0x401, &b, 1, 1).0.status, Status::Fail(0x100f, 0x10000));
        let nb = cbody(Some(ctl), 2, 2, None, vec![], vec![]);
        assert!(matches!(run_at(&st, 0x401, &nb, 1, 1).0.status, Status::Gap(m) if m.contains("defHash")));
    }
    fn created() -> (Store, B32) {
        let mut st = Store::new();
        st.insert(key(0x0101, &[&P]), principal_rec());
        let b = cbody(None, 1, 1, Some([0x11; 32]), vec![], vec![member_val(1, &[0x21; 32])]);
        let (o, ns) = run(&st, 0x401, &b);
        assert_eq!(o.status, Status::Ok);
        (ns.unwrap(), crate::exec::ids::object_id(&ctx().tx_id, 0, 0x401))
    }
    #[test]
    fn group_replace_versions_and_refusals() {
        let (st, gid) = created();
        let rb = |ver: u32, incl: Vec<Val>, nc: Option<B32>| {
            Val::Struct(vec![
                ("groupId".into(), Val::BytesN(gid.to_vec())), ("expectedVersion".into(), Val::Uint(ver as u128)), ("newController".into(), Val::Opt(nc.map(|c| Box::new(Val::BytesN(c.to_vec()))))),
                ("defHash".into(), Val::Opt(Some(Box::new(Val::BytesN(vec![0x12; 32]))))), ("predicateMode".into(), Val::Uint(1)), ("clauses".into(), Val::Arr(vec![])), ("includes".into(), Val::Arr(incl)), ("excludes".into(), Val::Arr(vec![])),
            ])
        };
        let b = rb(1, vec![member_val(1, &[0x21; 32]), member_val(2, &[0x22; 32])], None);
        let (o, ns) = {
            let w = wants_g(0x402, &st, &b);
            let (o, ns) = run(&st, 0x402, &b);
            let (o2, _) = run(&mini(&st, &w), 0x402, &b);
            assert_eq!((&o.status, o.work, o.growth), (&o2.status, o2.work, o2.growth), "prefetch");
            (o, ns)
        };
        assert_eq!(o.status, Status::Ok, "{:?}", o.notes);
        let ns = ns.unwrap();
        let g2 = Group::dec(&ns[&key(0x0401, &[&gid])]).unwrap();
        assert_eq!((g2.version, g2.active_from, g2.origin), (2, ctx().now_ms, 1), "V75.4: replace re-stamps activeFrom with the block time");
        let d2 = GroupDef::dec(&ns[&key(0x0402, &[&gid, &2u32.to_be_bytes()])]).unwrap();
        assert_eq!(d2.incl.len(), 2);
        // the old version row stays; one new 0402 row of 167 + 33 x 2; the 0401 rewrite adds nothing; no read (no new controller named: official `check_controller` reads only another's Principal)
        assert!(ns.contains_key(&key(0x0402, &[&gid, &1u32.to_be_bytes()])));
        assert_eq!((o.growth, o.work), (def_bytes(0, 2), REPLACE_BASE_WORK));
        assert_eq!(o.ru, replace_ru(0, 1, 0, 0, 2) - 3_700);
        assert_eq!(run(&st, 0x402, &rb(2, vec![], None)).0.status, Status::Fail(0x1001, 0x20000));
        assert_eq!(run(&ns, 0x402, &rb(1, vec![], None)).0.status, Status::Fail(0x1001, 0x20000));
        // the same definition and controller: NO_CHANGE
        assert_eq!(run(&st, 0x402, &rb(1, vec![member_val(1, &[0x21; 32])], None)).0.status, Status::Fail(0x100c, 0));
        // another principal is not the controller; an unknown group
        let mut s2 = st.clone();
        s2.insert(key(0x0401, &[&gid]), Group { controller: [0x99; 32], ..Group::dec(&st[&key(0x0401, &[&gid])]).unwrap() }.enc());
        assert_eq!(run(&s2, 0x402, &rb(1, vec![], None)).0.status, Status::Fail(0x1004, 0x10000));
        let mut s3 = st.clone();
        s3.remove(&key(0x0401, &[&gid]));
        assert_eq!(run(&s3, 0x402, &rb(1, vec![], None)).0.status, Status::Fail(0x2401, 0x10000));
    }
    // ---- roles ----
    const WAVE: B32 = [0xe1; 32];
    const MEMBER: B32 = [0x4d; 32];
    fn rstore() -> Store {
        let mut st = Store::new();
        st.insert(key(0x0501, &[&WAVE]), wave_with(GRef { id: [0xad; 32], ver: 1 }, [0x99; 32]).enc());
        st.insert(role_key(&WAVE, &P, ROLE_MANAGER), RoleGrant { version: 1, grantor: P, expires: 0 }.enc());
        st.insert(key(0x0101, &[&MEMBER]), principal_rec());
        st
    }
    fn gb(role: u8, exp: u64, ver: u32) -> Val {
        Val::Struct(vec![("scopeId".into(), Val::BytesN(WAVE.to_vec())), ("role".into(), Val::Uint(role as u128)), ("member".into(), Val::BytesN(MEMBER.to_vec())), ("expiresAt".into(), Val::Uint(exp as u128)), ("expectedVersion".into(), Val::Uint(ver as u128))])
    }
    fn rb4(role: u8, ver: u32) -> Val {
        Val::Struct(vec![("scopeId".into(), Val::BytesN(WAVE.to_vec())), ("role".into(), Val::Uint(role as u128)), ("member".into(), Val::BytesN(MEMBER.to_vec())), ("expectedVersion".into(), Val::Uint(ver as u128))])
    }
    #[test]
    fn role_grant_then_revoke() {
        let st = rstore();
        let b = gb(2, 0, 0);
        let (o, ns) = same_on_mini(&st, &wants_g(0x403, &st, &b), 0x403, &b);
        assert_eq!(o.status, Status::Ok, "{:?}", o.notes);
        let ns = ns.unwrap();
        let rk = role_key(&WAVE, &MEMBER, 2);
        assert_eq!(RoleGrant::dec(&ns[&rk]), Some(RoleGrant { version: 1, grantor: P, expires: 0 }));
        assert_eq!((o.growth, o.work), (179, GRANT_BASE_WORK + 3_700));
        assert_eq!(o.ru, grant_ru(0, 1, 1, true));
        // renewal: the row's version is the expectedVersion; the stale one is 0x1001 d 0x50000; a past expiry is 0x100e
        let (o2, ns2) = run(&ns, 0x403, &gb(2, 1_900_000_000_000, 1));
        assert_eq!((o2.status, o2.growth), (Status::Ok, 0));
        assert_eq!(RoleGrant::dec(&ns2.unwrap()[&rk]).unwrap().version, 2);
        assert_eq!(run(&ns, 0x403, &gb(2, 0, 0)).0.status, Status::Fail(0x1001, 0x50000));
        assert_eq!(run(&st, 0x403, &gb(2, 5, 0)).0.status, Status::Fail(0x100e, 0x40000));
        let mut s3 = st.clone();
        s3.remove(&key(0x0101, &[&MEMBER]));
        assert_eq!(run(&s3, 0x403, &gb(2, 0, 0)).0.status, Status::Fail(0x100f, 0x30000));
        let mut s4 = st.clone();
        s4.remove(&role_key(&WAVE, &P, ROLE_MANAGER));
        assert_eq!(run(&s4, 0x403, &gb(2, 0, 0)).0.status, Status::Fail(0x1004, 0x10000));
        // revoke: by a manager through the admin group, or by the holder
        let r = rb4(2, 1);
        let mut s5 = ns.clone();
        s5.insert(key(0x0402, &[&[0xad; 32], &1u32.to_be_bytes()]), crate::exec::submission::GroupDef { mode: 1, clauses: vec![], incl: vec![(1, P)], excl: vec![], incl_refs: 0, excl_refs: 0 }.enc(&[0xad; 32]));
        let (o3, ns3) = same_on_mini(&s5, &wants_g(0x404, &s5, &r), 0x404, &r);
        assert_eq!(o3.status, Status::Ok, "{:?}", o3.notes);
        assert!(!ns3.unwrap().contains_key(&rk));
        assert_eq!((o3.growth, o3.work), (0, REVOKE_BASE_WORK + 3_700));
        assert_eq!(o3.ru, revoke_ru(0, 1, 1));
        assert_eq!(run(&ns, 0x404, &rb4(2, 9)).0.status, Status::Fail(0x1001, 0x40000));
        assert_eq!(run(&ns, 0x404, &rb4(3, 1)).0.status, Status::Fail(0x1002, 0x10000));
        // a caller that is neither the holder nor in the admin group (its 0402 is absent -> false)
        assert_eq!(run(&ns, 0x404, &r).0.status, Status::Fail(0x1004, 0x10000));
    }
}
