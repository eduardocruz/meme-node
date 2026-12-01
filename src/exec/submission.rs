//! 0x604 SUBMISSION_CREATE (spec V57.2, V60, V61): RU model plus the executed write set (0603, 0610, 0605, 0601, numbers kind 10).
//! RU = sigWork + 62,900 + 3,700 x member reads + 50 x (146 if nonce 0 + 0603 (297 + len contentCid) + 0610 138 + numbers 302 [+ 0605 135 on an author's first entry]
//! [+ 111 when the (kind, decision) counter is new]). The read count is state (the wave's group definition and clauses; 3 at blocks 47059/47062, V60.2).
pub const BASE_WORK: u64 = 62_900;
pub const MEMBER_READ: u64 = 3_700;
pub fn submission_ru(sig: u64, nonce: u64, member_reads: u64, content_cid_len: u64, first_entry_of_author: bool, counter_new: bool) -> u64 {
    let bytes = if nonce == 0 { 146 } else { 0 } + 297 + content_cid_len + 138 + 302 + if first_entry_of_author { 135 } else { 0 } + if counter_new { 111 } else { 0 };
    sig + BASE_WORK + MEMBER_READ * member_reads + 50 * bytes
}

use super::member::numbers_assign;
use super::rec::*;
use super::{fail, Body, Exec, Res, R};
use crate::hash::B32;

/// Fixed bytes of the 0601 value around the DecisionConfig (V61.3): 17 slots, config is slot 7 (`177 + 8 g` bytes), the rest is 174 bytes.
pub const DEC_FIXED: usize = 174;
pub const DEC_CONFIG_BASE: usize = 177;
/// Absolute offsets (4-byte record header included) of the decision fields the op touches [BIN V61.3].
pub const DEC_OFF_VERSION: usize = 4 + 32; // slot 1 u32, compared with expectedConfigVersion [INF: that this is the slot of the 0x1001 test, from the frame offset]
pub const DEC_OFF_FLAG: usize = 41; // slot 3, set to 1 by every entry
pub const DEC_OFF_SUBMIT_GROUP: usize = 43; // slot 5 GroupRef (b32 + u32 version) [INF: slot 5 = submitGroup, slot 6 = voteGroup, DecisionCreate field order]
pub const DEC_OFF_COUNT_BASE: usize = 305; // + 8 g: slot 11 u32 entryCount
/// Entry constants (V61.2): slots 3, 4, 7 = 1, the rest 0 except the index and the two now_ms. Meanings are inferred names only.
pub const ENTRY_CONST_U32_3: u32 = 1;
pub const ENTRY_CONST_U8_4: u8 = 1;
pub const ENTRY_CONST_U8_7: u8 = 1;
/// numbers::assign(kind 10, scope 0) [BIN kind; V61.4: no scope argument, scope = 32 zero bytes].
pub const ENTRY_NUMBER_KIND: u8 = 10;
/// Reader meter per read (Work table +0x10 at rule 6/7).
pub fn member_meter(ex: &Exec) -> u64 { let _ = ex; MEMBER_READ }

pub fn entry_value(decision: &B32, author: &B32, manifest: &B32, cid: &[u8], index: u32, now: u64) -> Vec<u8> {
    W::rec(0x0603).raw(decision).raw(author).u32(ENTRY_CONST_U32_3).u8(ENTRY_CONST_U8_4).raw(manifest).bytes(cid).u8(ENTRY_CONST_U8_7)
        .u128(0).u128(0).u64(now).u64(0).u64(0).u32(0).u32(0).u32(0).u32(index).u64(now).u64(0).u8(0).done()
}

/// GroupRef version 0 means "the group's current version": `Reader::is_member` 0x103394db0 branches on the ref's u32 (`edx == 0` -> `keys::group` 0401 read first,
/// then the 0402 read at the version found there; else `keys::group_def` directly). The current version is taken as the first u32 of the 0401 value (Group layout
/// u32, b32, u8, u64, u8: V47/V53) [INF: that this u32 is the version].
pub const GROUP_VERSION_OFF: usize = 4;
pub fn resolve_group_version(get: &dyn Fn(&[u8]) -> Option<Vec<u8>>, g: &B32, ver: u32) -> u32 {
    if ver != 0 { return ver; }
    get(&key(0x0401, &[g])).filter(|v| v.len() >= GROUP_VERSION_OFF + 4).map(|v| u32::from_be_bytes(v[GROUP_VERSION_OFF..GROUP_VERSION_OFF + 4].try_into().unwrap())).unwrap_or(0)
}
fn hx(b: &[u8]) -> String { b.iter().map(|x| format!("{x:02x}")).collect() }
fn leak(s: String) -> &'static str { Box::leak(s.into_boxed_str()) }

/// Diagnostic of a refused membership: both groups of the decision, their 0402 / 0401 values and every 0404 row of the group (all versions).
fn diag(ex: &Exec, dv: &[u8], dec: &B32, member: &B32, tried: (&B32, u32, u32)) -> String {
    let mut o = format!("0x604 NOT_ELIGIBLE diag: decision {} 0601 value ({} bytes) {}; member word {}; tried submit group {} ref version {} resolved {}", hx(dec), dv.len(), hx(dv), hx(member), hx(tried.0), tried.1, tried.2);
    for (name, off) in [("submit", DEC_OFF_SUBMIT_GROUP), ("vote", DEC_OFF_SUBMIT_GROUP + 36)] {
        let g: B32 = dv[off..off + 32].try_into().unwrap();
        let rv = u32::from_be_bytes(dv[off + 32..off + 36].try_into().unwrap());
        let ev = resolve_group_version(&|k| ex.get(k).cloned(), &g, rv);
        o += &format!(" | {name} group {} ref ver {rv} (resolved {ev}): 0401 {} 0402 {}", hx(&g), ex.get(&key(0x0401, &[&g])).map(|v| hx(v)).unwrap_or("absent".into()), ex.get(&key(0x0402, &[&g, &ev.to_be_bytes()])).map(|v| hx(v)).unwrap_or("absent".into()));
        let prefix = key(0x0404, &[&g]);
        let rows: Vec<String> = ex.st.range(prefix.clone()..).take_while(|(k, _)| k.starts_with(&prefix)).take(40).map(|(k, v)| format!("{}={}", hx(k), hx(v))).collect();
        o += &format!(" 0404 rows (all versions, max 40; key = 0404|group|ver u32|kind|side|member): [{}]", rows.join(","));
    }
    o
}

/// `Reader::is_member`, as far as decoded. Reads: `group` 0401 and `group_def` 0402 (two meters), then the evidence row of the 0404 index: V41 shows 0404 holds
/// the members of a group *including the members its clauses select (materialised)*, key `0404 | group | version u32 | side u8 (= 1 in all 1,740 rows) | kind u8 (1, 2) | member b32`;
/// a hit admits the author at the third read, before any clause is evaluated (matches the 3 reads of 47059/47062 for the clause groups 4 and 10 too).
/// A miss on a group with clauses (0402 value above 65 bytes) would need `clause_value` evaluation: not decoded, a Gap that carries the evidence dump.
fn is_member(ex: &mut Exec, g: &B32, ref_ver: u32, member: &B32, dump: &dyn Fn(&Exec) -> String) -> Result<bool, Res> {
    let ver = resolve_group_version(&|k| ex.get(k).cloned(), g, ref_ver);
    ex.meter_add(MEMBER_READ)?;
    let Some(def) = ex.get(&key(0x0402, &[g, &ver.to_be_bytes()])).cloned() else { return Ok(false) };
    ex.meter_add(MEMBER_READ)?;
    if !ex.has(&key(0x0401, &[g])) { return Ok(false) }
    ex.meter_add(MEMBER_READ)?;
    let prefix = key(0x0404, &[g, &ver.to_be_bytes()]);
    let hit = ex.st.range(prefix.clone()..).take_while(|(k, _)| k.starts_with(&prefix)).any(|(k, _)| k.len() == 72 && k[38] == MEMBER_SIDE && &k[40..72] == member);
    if !hit && def.len() != 65 {
        ex.note(leak(format!("0x604 clause group not admitted by a 0404 row; clause_value evaluation is not decoded. {}", dump(ex))));
        return Err(Res::Gap("0x604: the submit group has clauses (0402 value above 65 bytes) and the author has no 0404 row: clause_value evaluation is not decoded (see the diag note)"));
    }
    Ok(hit)
}
/// The `side` byte of the 0404 rows that admit a member (1 in all 1,740 rows of the import) [INF: 1 = include].
pub const MEMBER_SIDE: u8 = 1;

/// 0x604 `submission::create` 0x103264210 (V57.2 checks, V61.6 order). Checks other than the version (0x1001), the member test (0x260a) and the
/// missing decision (0x1002) are not evaluated: they only reject, and a rejected tx never appears on chain (note).
pub fn submission_create(ex: &mut Exec, b: &Body) -> R {
    let dec = b.b32("decisionId");
    let dk = key(0x0601, &[&dec]);
    let mut dv = ex.get(&dk).cloned().ok_or(Res::Fail(0x1002, 0x10000))?;
    if dv.len() < 4 + DEC_FIXED + DEC_CONFIG_BASE || (dv.len() - 4 - DEC_FIXED - DEC_CONFIG_BASE) % 8 != 0 { return Err(Res::State("0601 value size is not 351 + 8 g")); }
    let g = (dv.len() - 4 - DEC_FIXED - DEC_CONFIG_BASE) / 8;
    let u32at = |v: &[u8], o: usize| u32::from_be_bytes(v[o..o + 4].try_into().unwrap());
    if u128::from(u32at(&dv, DEC_OFF_VERSION)) != b.u("expectedConfigVersion") { return fail(0x1001, 0x20000); }
    ex.note("0x604: the window/state checks 0x2601 0x2501 0x2606 0x2608 and the limits 0x2605 0x2615 are not evaluated (config fields not decoded; they only reject)");
    let author = ex.ctx.principal;
    let sg: B32 = dv[DEC_OFF_SUBMIT_GROUP..DEC_OFF_SUBMIT_GROUP + 32].try_into().unwrap();
    let sv = u32at(&dv, DEC_OFF_SUBMIT_GROUP + 32);
    let dumper = |e: &Exec| diag(e, &dv, &dec, &author, (&sg, sv, resolve_group_version(&|k| e.get(k).cloned(), &sg, sv)));
    if !is_member(ex, &sg, sv, &author, &dumper)? {
        let d = dumper(ex);
        ex.note(leak(d));
        return fail(0x260a, 0x10000);
    }
    let co = DEC_OFF_COUNT_BASE + 8 * g;
    let index = u32at(&dv, co);
    let eid = super::ids::object_id(&ex.ctx.tx_id, 0, 0x603);
    let now = ex.ctx.now_ms;
    ex.put(key(0x0603, &[&eid]), entry_value(&dec, &author, &b.b32("manifestHash"), &b.bytes("contentCid"), index, now));
    ex.put(key(0x0610, &[&dec, &index.to_be_bytes()]), W::rec(0x0610).raw(&eid).done());
    let ak = key(0x0605, &[&dec, &author]);
    let cnt = ex.get(&ak).and_then(|v| Rd::val(v)?.u8()).unwrap_or(0);
    ex.put(ak, W::rec(0x0605).u8(cnt.checked_add(1).ok_or(Res::Internal("author entry count overflow"))?).done());
    dv[DEC_OFF_FLAG] = 1;
    let ni = index.checked_add(1).ok_or(Res::Internal("entry counter overflow"))?;
    dv[co..co + 4].copy_from_slice(&ni.to_be_bytes());
    ex.put(dk, dv);
    numbers_assign(ex, ENTRY_NUMBER_KIND, &Z32, &eid);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exec::check::Hdr;
    use crate::exec::record_size;
    use crate::exec::run::apply;
    use crate::exec::{Ctx, Rules, Status};
    use crate::opschema::Val;
    use std::collections::BTreeMap;

    #[test]
    fn blocks_47059_and_47062() {
        assert_eq!(submission_ru(90_000, 1, 3, 36, false, false), 202_650);
        assert_eq!(submission_ru(90_000, 2, 3, 36, false, false), 202_650);
    }
    const DEC: B32 = [0xd1; 32];
    const GRP: B32 = [0x61; 32];
    const AUTHOR: B32 = [0xa7; 32];
    fn decision(g: usize, ver: u32, count: u32) -> Vec<u8> {
        let mut v = vec![0u8; 4 + DEC_FIXED + DEC_CONFIG_BASE + 8 * g];
        v[..4].copy_from_slice(&[6, 1, 0, 1]);
        v[DEC_OFF_VERSION..DEC_OFF_VERSION + 4].copy_from_slice(&ver.to_be_bytes());
        v[DEC_OFF_SUBMIT_GROUP..DEC_OFF_SUBMIT_GROUP + 32].copy_from_slice(&GRP);
        v[DEC_OFF_SUBMIT_GROUP + 32..DEC_OFF_SUBMIT_GROUP + 36].copy_from_slice(&1u32.to_be_bytes());
        let co = DEC_OFF_COUNT_BASE + 8 * g;
        v[co..co + 4].copy_from_slice(&count.to_be_bytes());
        v
    }
    fn store(g: usize, author_count: Option<u8>, counter: bool) -> BTreeMap<Vec<u8>, Vec<u8>> {
        let mut m = BTreeMap::new();
        m.insert(key(0x0601, &[&DEC]), decision(g, 4, 7));
        m.insert(key(0x0402, &[&GRP, &1u32.to_be_bytes()]), vec![0u8; 65]);
        m.insert(key(0x0401, &[&GRP]), vec![0u8; 50]);
        m.insert(key(0x0404, &[&GRP, &1u32.to_be_bytes(), &[1], &[0], &AUTHOR]), W::rec(0x0404).done());
        if let Some(c) = author_count { m.insert(key(0x0605, &[&DEC, &AUTHOR]), W::rec(0x0605).u8(c).done()); }
        if counter { m.insert(key(0x0003, &[&[10], &Z32]), u64_val(0x0003, 925)); }
        m
    }
    fn body(cid_len: usize) -> Val {
        Val::Struct(vec![
            ("decisionId".into(), Val::BytesN(DEC.to_vec())),
            ("expectedConfigVersion".into(), Val::Uint(4)),
            ("manifestHash".into(), Val::BytesN(vec![0x33; 32])),
            ("contentCid".into(), Val::Bytes(vec![0x44; cid_len])),
        ])
    }
    fn run(st: &BTreeMap<Vec<u8>, Vec<u8>>, cid: usize) -> (crate::exec::Outcome, Option<BTreeMap<Vec<u8>, Vec<u8>>>) {
        let mut ctx = Ctx::new(Rules::chain(7));
        ctx.principal = AUTHOR;
        ctx.actor_tag = 1;
        ctx.height = 47_059;
        ctx.now_ms = 1_800_000_000_000;
        let hdr = Hdr { principal: AUTHOR, key_id: Z32, auth_ref: None, not_before: 0 };
        apply(st, ctx, &hdr, 0x604, &body(cid))
    }
    /// V60/V61: blocks 47059/47062: author with a 0605 row, existing kind-10 counter, group without clauses, 3 reads, 36-byte cid -> RU 202,650 incl. sigWork 90,000.
    #[test]
    fn write_set_and_ru_of_47059() {
        let st = store(2, Some(1), true);
        let (o, ns) = run(&st, 36);
        assert_eq!(o.status, Status::Ok, "{:?}", o.notes);
        assert_eq!(90_000 + o.ru, 202_650);
        assert_eq!(o.growth, 773);
        let sizes: Vec<(u16, u64)> = o.writes.iter().map(|w| { let v = ns.as_ref().unwrap().get(&w.key).unwrap(); (w.tag, record_size(&w.key, v)) }).collect();
        assert_eq!(sizes, vec![(0x0603, 333), (0x0610, 138), (0x0605, 135), (0x0601, 64 + 34 + 4 + 351 + 16), (0x0004, 151), (0x0005, 151), (0x0003, 111)]);
        let ns = ns.unwrap();
        let d = &ns[&key(0x0601, &[&DEC])];
        assert_eq!(d.len(), 4 + 351 + 16);
        assert_eq!(d[DEC_OFF_FLAG], 1);
        let co = DEC_OFF_COUNT_BASE + 16;
        assert_eq!(u32::from_be_bytes(d[co..co + 4].try_into().unwrap()), 8);
        assert_eq!(ns[&key(0x0605, &[&DEC, &AUTHOR])], W::rec(0x0605).u8(2).done());
        assert_eq!(ns[&key(0x0610, &[&DEC, &7u32.to_be_bytes()])].len(), 36);
        let e = ns.iter().find(|(k, _)| k[..2] == [6, 3]).unwrap().1;
        assert_eq!(e.len(), 4 + 231);
        assert_eq!(rd_u64(&ns[&key(0x0003, &[&[10], &Z32])]), Some(926));
    }
    #[test]
    fn first_entry_of_author_adds_the_0605_row() {
        let (o, _) = run(&store(0, None, true), 36);
        assert_eq!(o.status, Status::Ok);
        assert_eq!(90_000 + o.ru, 202_650 + 50 * 135);
    }
    #[test]
    fn not_a_member_and_stale_version() {
        let mut st = store(0, Some(1), true);
        st.remove(&key(0x0404, &[&GRP, &1u32.to_be_bytes(), &[1], &[0], &AUTHOR]));
        assert_eq!(run(&st, 36).0.status, Status::Fail(0x260a, 0x10000));
        let mut st = store(0, Some(1), true);
        st.insert(key(0x0601, &[&DEC]), decision(0, 5, 0));
        assert_eq!(run(&st, 36).0.status, Status::Fail(0x1001, 0x20000));
    }
    #[test]
    fn ref_version_zero_resolves_through_0401_and_failure_carries_a_diagnostic() {
        let mut st = store(0, Some(1), true);
        let mut d = decision(0, 4, 7);
        d[DEC_OFF_SUBMIT_GROUP + 32..DEC_OFF_SUBMIT_GROUP + 36].copy_from_slice(&0u32.to_be_bytes());
        st.insert(key(0x0601, &[&DEC]), d);
        let mut g = vec![0u8; 50];
        g[GROUP_VERSION_OFF..GROUP_VERSION_OFF + 4].copy_from_slice(&1u32.to_be_bytes());
        st.insert(key(0x0401, &[&GRP]), g);
        let (o, _) = run(&st, 36);
        assert_eq!(o.status, Status::Ok);
        assert_eq!(90_000 + o.ru, 202_650);
        st.remove(&key(0x0404, &[&GRP, &1u32.to_be_bytes(), &[1], &[0], &AUTHOR]));
        let (o, _) = run(&st, 36);
        assert_eq!(o.status, Status::Fail(0x260a, 0x10000));
        assert!(o.notes.iter().any(|n| n.contains("NOT_ELIGIBLE diag") && n.contains("resolved 1")));
    }
    #[test]
    fn clause_group_is_admitted_by_its_materialised_0404_row_at_three_reads() {
        let mut st = store(0, Some(1), true);
        st.insert(key(0x0402, &[&GRP, &1u32.to_be_bytes()]), vec![0u8; 146]);
        let (o, _) = run(&st, 36);
        assert_eq!(o.status, Status::Ok);
        assert_eq!(90_000 + o.ru, 202_650);
        st.remove(&key(0x0404, &[&GRP, &1u32.to_be_bytes(), &[1], &[0], &AUTHOR]));
        let (o, _) = run(&st, 36);
        assert!(matches!(o.status, Status::Gap(_)));
        assert!(o.notes.iter().any(|n| n.contains("0x604 NOT_ELIGIBLE diag")));
    }
}
