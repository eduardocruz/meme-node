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
pub fn hx_pub(b: &[u8]) -> String { hx(b) }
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
        if let Some(def) = ex.get(&key(0x0402, &[&g, &ev.to_be_bytes()])).and_then(|v| GroupDef::dec(v)) {
            for (i, c) in def.clauses.iter().enumerate() {
                o += &format!(" clause {i}: metric {} category {} rater {} min {} max {}", c.metric, hx(&c.category), hx(&c.rater), c.min, c.max);
                if c.metric == 2 { o += &rating_evidence(ex, member, &c.rater, &c.category); }
                if c.metric == 3 { o += &format!(" 0704 total {:?}", ex.get(&key(0x0704, &[&[1], member, &[TOTAL_MATTER], &Z32])).map(|v| hx(v))); }
            }
        }
    }
    o
}

/// One clause of a 0402 group definition (81 bytes on the wire, V63.1): metric u8, category b32, rater b32, min i64, max i64.
#[derive(Clone, Debug, PartialEq)]
pub struct Clause { pub metric: u8, pub category: B32, pub rater: B32, pub min: i64, pub max: i64 }
/// 0402 value after the 4-byte header (V63.2): b32, mode u8, clauses (u32 + n x 81), includes (u32 + n x 33), excludes (u32 + n x 33), u32 inclRefs, u32 exclRefs, u64.
/// An inline member is kind u8 (1 = principal id, else a wallet word) + b32.
#[derive(Clone, Debug, PartialEq)]
pub struct GroupDef { pub mode: u8, pub clauses: Vec<Clause>, pub incl: Vec<(u8, B32)>, pub excl: Vec<(u8, B32)>, pub incl_refs: u32, pub excl_refs: u32 }
impl GroupDef {
    pub fn dec(v: &[u8]) -> Option<GroupDef> {
        let mut r = Rd::val(v)?;
        r.b32()?;
        let mode = r.u8()?;
        let mut clauses = vec![];
        for _ in 0..r.u32()? { clauses.push(Clause { metric: r.u8()?, category: r.b32()?, rater: r.b32()?, min: r.u64()? as i64, max: r.u64()? as i64 }); }
        let mut lists = vec![];
        for _ in 0..2 { let mut l = vec![]; for _ in 0..r.u32()? { l.push((r.u8()?, r.b32()?)); } lists.push(l); }
        let (incl_refs, excl_refs) = (r.u32()?, r.u32()?);
        r.u64()?;
        let excl = lists.pop()?;
        Some(GroupDef { mode, clauses, incl: lists.pop()?, excl, incl_refs, excl_refs })
    }
    pub fn enc(&self, id: &B32) -> Vec<u8> { self.enc_h(id, 0) }
    /// `enc` with the trailing u64 = the creation height (the real 47059 group ends in 0xb4fe = 46,334, the import block).
    pub fn enc_h(&self, id: &B32, height: u64) -> Vec<u8> {
        let mut w = W::rec(0x0402).raw(id).u8(self.mode).u32(self.clauses.len() as u32);
        for c in &self.clauses { w = w.u8(c.metric).raw(&c.category).raw(&c.rater).u64(c.min as u64).u64(c.max as u64); }
        w = w.u32(self.incl.len() as u32);
        for (k, m) in &self.incl { w = w.u8(*k).raw(m); }
        w = w.u32(self.excl.len() as u32);
        for (k, m) in &self.excl { w = w.u8(*k).raw(m); }
        w.u32(self.incl_refs).u32(self.excl_refs).u64(height).done()
    }
}
/// Rating matter byte of metric 2 (key `0701 | rater | matter | targetKind 1 | member | category`, 100 bytes): 1 [Mac snapshot 46635: this rater has 334 0701 rows, all matter 1 / tk 1, one on the author in this category; V63 "probably 2" was wrong].
pub const CLAUSE_MATTER: u8 = 1;
/// Matter of metric 3 (`rating_total`, V63.3: matter 2, zero category).
pub const TOTAL_MATTER: u8 = 2;
/// Member kinds of the 0404 rows: 1 = principal id, 2 = wallet word. Sides: 1 = include, 2 = exclude.
pub const KIND_PRINCIPAL: u8 = 1;
pub const KIND_WALLET: u8 = 2;
pub const SIDE_INCLUDE: u8 = 1;
pub const SIDE_EXCLUDE: u8 = 2;

/// 0404 `present(group, version, kind, side, member)`: key `0404 | group | version u32 | kind u8 | side u8 | member b32` [BIN V63.4; the 1,740 rows of V41 all have kind 1 and sides 1 / 2].
pub fn row_key(g: &B32, ver: u32, kind: u8, side: u8, member: &B32) -> Vec<u8> { key(0x0404, &[g, &ver.to_be_bytes(), &[kind], &[side], member]) }

/// Wide evidence for a metric-2 clause that read no rating (one Mac run settles the key shape): (a) every 0701 row of the rater (cap 40), (b) every 0701 row whose key
/// holds the member word anywhere (cap 40), (c) 0702 reverse-index rows and 0704 totals of the member or the rater (cap 20 each), (d) the member word as the executor
/// holds it and whether 0101 has it, (e) the rater's 0701 row count and whether 0101 has the rater.
fn rating_evidence(ex: &Exec, member: &B32, rater: &B32, cat: &B32) -> String {
    let scan = |tag: u16, cap: usize, f: &dyn Fn(&[u8]) -> bool| -> Vec<String> {
        let p = key(tag, &[]);
        ex.st.range(p.clone()..).take_while(|(k, _)| k.starts_with(&p)).filter(|(k, _)| f(k)).take(cap).map(|(k, v)| format!("{}={}", hx(k), hx(v))).collect()
    };
    let contains = |k: &[u8], w: &B32| k.windows(32).any(|x| x == w);
    let rater_rows: Vec<String> = { let p = key(0x0701, &[rater]); ex.st.range(p.clone()..).take_while(|(k, _)| k.starts_with(&p)).take(40).map(|(k, v)| format!("{}={}", hx(k), hx(v))).collect() };
    let rater_count = { let p = key(0x0701, &[rater]); ex.st.range(p.clone()..).take_while(|(k, _)| k.starts_with(&p)).count() };
    let on_member = scan(0x0701, 40, &|k| contains(k, member));
    let on_cat = scan(0x0701, 20, &|k| contains(k, cat) && contains(k, rater));
    let rev = scan(0x0702, 20, &|k| contains(k, member));
    let tot: Vec<String> = scan(0x0704, 20, &|k| contains(k, member) || contains(k, rater));
    format!(" RATING EVIDENCE (expected key 0701|rater|matter {CLAUSE_MATTER}|tk 1|member|category): (a) 0701 rows of the rater (cap 40) [{}]; (b) 0701 rows containing the member word (cap 40) [{}]; (b2) 0701 rows with rater and category (cap 20) [{}]; (c) 0702 rows on the member (cap 20) [{}] and 0704 rows on the member or rater (cap 20) [{}]; (d) member word {} (0101 present: {}); (e) rater {} 0701 row count {rater_count} (0101 present: {})",
        rater_rows.join(","), on_member.join(","), on_cat.join(","), rev.join(","), tot.join(","), hx(member), ex.has(&key(0x0101, &[member])), hx(rater), ex.has(&key(0x0101, &[rater])))
}
/// `waves::membership::Reader::is_member` 0x103394db0 in the order of V63.4. Every `present`, `wallets` and metered `clause_value` is one `Meter::add` of 3,700; the
/// group-definition read is the first. A zero group id is open (0 reads); an absent definition is charged and false. A clause metric that is not decoded
/// (metric 1 `Reader::cap` without the `rating_cap` hook, metric 4 precomputed, metric 2 with a zero rater) is a `Res::Gap` carrying the evidence dump.
pub fn is_member(ex: &mut Exec, g: &B32, ref_ver: u32, member: &B32, dump: &dyn Fn(&Exec) -> String) -> Result<bool, Res> {
    if *g == Z32 { return Ok(true) }
    // a GroupRef of version 0 reads the group record 0401 first (`keys::group` read, 0x103394db0 `edx == 0` branch): one metered read [INF: metered; with it the
    // Mac's 47059 is 3 reads = 0401 + 0402 + the one metric-2 clause]
    if ref_ver == 0 { ex.meter_add(MEMBER_READ)?; }
    let ver = resolve_group_version(&|k| ex.get(k).cloned(), g, ref_ver);
    ex.meter_add(MEMBER_READ)?;
    let Some(raw) = ex.get(&key(0x0402, &[g, &ver.to_be_bytes()])).cloned() else { return Ok(false) };
    let def = GroupDef::dec(&raw).ok_or(Res::State("0402 value does not decode as V63.2"))?;
    let wallets: Vec<B32> = super::member::bound_wallets(ex, member).iter().map(addr_word).collect();
    // inline list, then the rows of `side` when `refs` > 0; true on a hit
    let scan = |ex: &mut Exec, list: &[(u8, B32)], refs: u32, side: u8| -> Result<bool, Res> {
        for (kind, m) in list {
            if *kind == KIND_PRINCIPAL { if m == member { return Ok(true) } continue }
            ex.meter_add(MEMBER_READ)?;
            if wallets.contains(m) { return Ok(true) }
        }
        if refs == 0 { return Ok(false) }
        ex.meter_add(MEMBER_READ)?;
        if ex.has(&row_key(g, ver, KIND_PRINCIPAL, side, member)) { return Ok(true) }
        ex.meter_add(MEMBER_READ)?;
        for w in &wallets {
            ex.meter_add(MEMBER_READ)?;
            if ex.has(&row_key(g, ver, KIND_WALLET, side, w)) { return Ok(true) }
        }
        Ok(false)
    };
    if scan(ex, &def.excl, def.excl_refs, SIDE_EXCLUDE)? { return Ok(false) }
    if scan(ex, &def.incl, def.incl_refs, SIDE_INCLUDE)? { return Ok(true) }
    if def.mode == 1 { return Ok(false) }
    for (i, c) in def.clauses.iter().enumerate() {
        let gap = |ex: &mut Exec, why: &'static str| { let d = dump(ex); ex.note(leak(format!("0x604 clause {i} (metric {}) not evaluable: {why}. {d}", c.metric))); Res::Gap("0x604: a group clause needs an undecoded clause_value (see the diag note)") };
        let v: i64 = match c.metric {
            1 => match ex.ctx.hooks.rating_cap { Some(cap) => cap.min(i64::MAX as u128) as i64, None => return Err(gap(ex, "metric 1 Reader::cap needs the rating_cap hook")) },
            2 => {
                if c.rater == Z32 { return Err(gap(ex, "metric 2 with a zero rater takes the other branch [INF], not decoded")) }
                ex.meter_add(MEMBER_READ)?;
                ex.get(&key(0x0701, &[&c.rater, &[CLAUSE_MATTER], &[1], member, &c.category])).and_then(|v| Rating::dec(v)).map(|r| r.value).unwrap_or(0)
            }
            3 => {
                ex.meter_add(MEMBER_READ)?;
                ex.get(&key(0x0704, &[&[1], member, &[TOTAL_MATTER], &Z32])).and_then(|v| Total::dec(v)).map(|t| t.sum.clamp(i64::MIN as i128, i64::MAX as i128) as i64).unwrap_or(0)
            }
            _ => return Err(gap(ex, "metric 4 (precomputed u16 on the Reader) or an unknown metric")),
        };
        if v < c.min || v > c.max { return Ok(false) }
    }
    Ok(true)
}

/// 0x604 `submission::create` 0x103264210 (spec EXECUTOR-0604-0605-0606 2.1, [BIN V57.2]). Order: (1) decision absent 0x1002 d 0x10000; (2) the wave is not open 0x2501 d 0x10000; (3) status != 2 0x2606 d 0x10000;
/// (4) config version 0x1001 d 0x20000; (5) kind 1 with a first result and the due time reached 0x2601 d 0x10000; (6) participation window 0x2608 d 0x10000; (7) the submit group's `member` 0x260a d 0x10000 (the only
/// metered reads; a zero GroupRef is a member with none); (8) the author's 0605 count >= maxEntriesPerAuthor 0x2605 d 0; (9) entryCount >= Rules maxActiveEntries 0x2615 d 0.
pub fn submission_create(ex: &mut Exec, b: &Body) -> R {
    use super::vote::DecView;
    let dec = b.b32("decisionId");
    let dk = key(0x0601, &[&dec]);
    let mut dv = ex.get(&dk).cloned().ok_or(Res::Fail(0x1002, 0x10000))?;
    let d = DecView::parse(&dv)?;
    let g = d.s / 8;
    let u32at = |v: &[u8], o: usize| u32::from_be_bytes(v[o..o + 4].try_into().unwrap());
    let now = ex.ctx.now_ms;
    super::r7::open_wave(ex, &d.wave).map_err(|e| match e { Res::Fail(0x1002, _) => Res::State("0501 wave of a decision is absent"), x => x })?;
    if d.status != 2 { return fail(0x2606, 0x10000); }
    if u128::from(d.version) != b.u("expectedConfigVersion") { return fail(0x1001, 0x20000); }
    if d.kind == 1 && d.first_result != 0 && now >= d.due { return fail(0x2601, 0x10000); }
    if !d.in_participation(now) { return fail(0x2608, 0x10000); }
    let author = ex.ctx.principal;
    let (sg, sv) = d.submit_group;
    let dumper = |e: &Exec| diag(e, &dv, &dec, &author, (&sg, sv, resolve_group_version(&|k| e.get(k).cloned(), &sg, sv)));
    if !is_member(ex, &sg, sv, &author, &dumper)? {
        let d = dumper(ex);
        ex.note(leak(d));
        return fail(0x260a, 0x10000);
    }
    let ak0 = key(0x0605, &[&dec, &author]);
    let have = ex.get(&ak0).and_then(|v| Rd::val(v)?.u8());
    if have.unwrap_or(0) >= d.max_per_author { return fail(0x2605, 0); }
    if u64::from(d.entry_count) >= ex.ctx.rules.max_active_entries { return fail(0x2615, 0); }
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
    /// The Mac's 47059 (V63 fixture): submit group, its 0401 and 0402 (146 bytes = 65 + 81: mode 2, one clause: metric 2, category c0f9.., rater 2064.., min 1, max 0x1fffffffffffff), ref version 0.
    const GRP_HEX: &str = "2252489b19ac0e12484184d9d91e87129a29193570ff010becbb0bae824732b4";
    const G0401: &str = "04010001000000014ca2726e9ddbe687e3395cccf404fd3075603eeffba2738f2593f0ae04a4a76001000001a1da65286802";
    const G0402: &str = "0402000134087c825adc2b18171a86c17a2dc8c6ec9b28ae0934802c5d6f726f390907a2020000000102c0f9c96930ecfc1f1041e89ca61d665c597f6396f591848b042fbfd9bc5a81392064a5cec21afa69d5e134a5ff453c664edba7e5144c70b16c5f946dbf9447810000000000000001001fffffffffffff00000000000000000000000000000000000000000000b4fe";
    const AUTHOR: B32 = [0xa7; 32];
    const WAVE_ID: B32 = [0x77; 32];
    fn hexb(s: &str) -> Vec<u8> { (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect() }
    fn grp() -> B32 { hexb(GRP_HEX).try_into().unwrap() }
    fn rater() -> B32 { hexb(G0402)[4 + 32 + 1 + 4 + 1 + 32..][..32].try_into().unwrap() }
    fn category() -> B32 { hexb(G0402)[4 + 32 + 1 + 4 + 1..][..32].try_into().unwrap() }
    fn decision(g: usize, ver: u32, count: u32, ref_ver: u32) -> Vec<u8> {
        let mut v = vec![0u8; 4 + DEC_FIXED + DEC_CONFIG_BASE + 8 * g];
        v[..4].copy_from_slice(&[6, 1, 0, 1]);
        v[4..36].copy_from_slice(&WAVE_ID);
        v[40] = 2; // open
        v[crate::exec::series::DEC_CONFIG_AT + crate::exec::series::CFG_GAPS + 3] = g as u8;
        v[crate::exec::series::DEC_CONFIG_AT + crate::exec::series::CFG_MAX_ENTRIES_AUTHOR + 8 * g] = 100;
        v[DEC_OFF_VERSION..DEC_OFF_VERSION + 4].copy_from_slice(&ver.to_be_bytes());
        v[DEC_OFF_SUBMIT_GROUP..DEC_OFF_SUBMIT_GROUP + 32].copy_from_slice(&grp());
        v[DEC_OFF_SUBMIT_GROUP + 32..DEC_OFF_SUBMIT_GROUP + 36].copy_from_slice(&ref_ver.to_be_bytes());
        let co = DEC_OFF_COUNT_BASE + 8 * g;
        v[co..co + 4].copy_from_slice(&count.to_be_bytes());
        v
    }
    fn rating_row(value: i64) -> Vec<u8> { Rating { value, updated: 1, via_grant: None, index: 0 }.enc() }
    fn rating_key() -> Vec<u8> { key(0x0701, &[&rater(), &[CLAUSE_MATTER], &[1], &AUTHOR, &category()]) }
    /// The 47059 shape: ref version 0 (0401 read), 0402 with one metric-2 clause, the author rated 5 by the clause's rater: 3 reads.
    fn store(g: usize, author_count: Option<u8>, counter: bool) -> BTreeMap<Vec<u8>, Vec<u8>> {
        let mut m = BTreeMap::new();
        m.insert(key(0x0601, &[&DEC]), decision(g, 4, 7, 0));
        m.insert(key(0x0501, &[&WAVE_ID]), crate::exec::r7::Wave { wave_type: 1, controller: Some([1; 32]), version: 1, status: crate::exec::r7::WAVE_OPEN, read: Default::default(), post: Default::default(), admin: Default::default(), policy_version: 1, policy_hash: [0; 32], cid: vec![0x63; 36], decision_count: 1, origin: 1 }.enc());
        m.insert(key(0x0401, &[&grp()]), hexb(G0401));
        m.insert(key(0x0402, &[&grp(), &1u32.to_be_bytes()]), hexb(G0402));
        m.insert(rating_key(), rating_row(5));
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
    /// Mac snapshot 46635: a 0701 row is a 100-byte key (0701 + rater + matter + tk + member + category, matter 1) with a 25-byte value (4-byte header, value i64,
    /// updated u64, viaGrant opt32 = 1 byte when absent, index u32); the clause compares the first field.
    #[test]
    fn rating_row_is_a_100_byte_key_with_a_25_byte_value() {
        assert_eq!(CLAUSE_MATTER, 1);
        assert_eq!(rating_key().len(), 100);
        let v = rating_row(5);
        assert_eq!(v.len(), 25);
        assert_eq!(&v[4..12], &5i64.to_be_bytes());
        let mut v2 = v.clone();
        v2[12..20].copy_from_slice(&99u64.to_be_bytes()); // `updated` must not be what the clause reads
        assert_eq!(Rating::dec(&v2).unwrap().value, 5);
        let mut st = store(0, Some(1), true);
        st.insert(rating_key(), v2);
        let (o, _) = run(&st, 36);
        assert_eq!((o.status, 90_000 + o.ru), (Status::Ok, 202_650));
        let neg = { let mut st = store(0, Some(1), true); st.insert(rating_key(), rating_row(-3)); run(&st, 36).0.status };
        assert_eq!(neg, Status::Fail(0x260a, 0x10000));
    }
    #[test]
    fn real_group_def_decodes_and_round_trips() {
        let d = GroupDef::dec(&hexb(G0402)).unwrap();
        assert_eq!(d, GroupDef { mode: 2, clauses: vec![Clause { metric: 2, category: category(), rater: rater(), min: 1, max: 0x1f_ffff_ffff_ffff }], incl: vec![], excl: vec![], incl_refs: 0, excl_refs: 0 });
        assert_eq!(d.enc(&hexb(G0402)[4..36].try_into().unwrap())[4..], hexb(G0402)[4..hexb(G0402).len() - 8].iter().chain(&[0u8; 8]).cloned().collect::<Vec<u8>>()[..]);
        assert_eq!(hexb(G0402).len(), 65 + 81);
    }
    #[test]
    fn not_a_member_and_stale_version() {
        let mut st = store(0, Some(1), true);
        st.insert(rating_key(), rating_row(0)); // below min 1
        let (o, _) = run(&st, 36);
        assert_eq!(o.status, Status::Fail(0x260a, 0x10000));
        assert!(o.notes.iter().any(|n| n.contains("NOT_ELIGIBLE diag") && n.contains("RATING EVIDENCE") && n.contains("(e) rater")));
        let mut st = store(0, Some(1), true);
        st.remove(&rating_key()); // no rating: value 0
        assert_eq!(run(&st, 36).0.status, Status::Fail(0x260a, 0x10000));
        let mut st = store(0, Some(1), true);
        st.insert(key(0x0601, &[&DEC]), decision(0, 5, 0, 0));
        assert_eq!(run(&st, 36).0.status, Status::Fail(0x1001, 0x20000));
    }
    /// V63 vectors (`r7.is_member`): the read count and the result of each shape, built through the real state.
    fn reads_of(def: GroupDef, rows: &[Vec<u8>], extra: &[(Vec<u8>, Vec<u8>)]) -> (i64, Status) {
        let mut st = store(0, Some(1), true);
        st.insert(key(0x0402, &[&grp(), &1u32.to_be_bytes()]), def.enc(&grp()));
        st.insert(key(0x0601, &[&DEC]), decision(0, 4, 7, 1));
        st.remove(&rating_key());
        for r in rows { st.insert(r.clone(), W::rec(0x0404).done()); }
        for (k, v) in extra { st.insert(k.clone(), v.clone()); }
        let (o, _) = run(&st, 36);
        (if o.status == Status::Ok { ((90_000 + o.ru) as i64 - 202_650) / 3_700 + 3 } else { -1 }, o.status)
    }
    fn plain(mode: u8, clauses: Vec<Clause>, incl_refs: u32, excl_refs: u32) -> GroupDef { GroupDef { mode, clauses, incl: vec![], excl: vec![], incl_refs, excl_refs } }
    fn cl(metric: u8, min: i64, max: i64) -> Clause { Clause { metric, category: category(), rater: rater(), min, max } }
    #[test]
    fn v63_vectors() {
        let g = grp();
        // principal listed in the include rows: def + present = 2 reads
        let (n, s) = reads_of(plain(0, vec![], 5, 0), &[row_key(&g, 1, KIND_PRINCIPAL, SIDE_INCLUDE, &AUTHOR)], &[]);
        assert_eq!((n, s), (2, Status::Ok));
        // rows only, no wallets, listed by neither, mode 0 and no clauses: def + present + wallets = 3 reads, member (the model's 5-read-with-2-wallets shape needs bound wallets)
        let (n, s) = reads_of(plain(0, vec![], 5, 0), &[], &[]);
        assert_eq!((n, s), (3, Status::Ok));
        // closed group (mode 1), not listed: denied
        let (_, s) = reads_of(plain(1, vec![], 5, 0), &[], &[]);
        assert_eq!(s, Status::Fail(0x260a, 0x10000));
        // an exclusion row wins over the include row
        let (_, s) = reads_of(plain(0, vec![], 5, 5), &[row_key(&g, 1, KIND_PRINCIPAL, SIDE_INCLUDE, &AUTHOR), row_key(&g, 1, KIND_PRINCIPAL, SIDE_EXCLUDE, &AUTHOR)], &[]);
        assert_eq!(s, Status::Fail(0x260a, 0x10000));
        // two metric-2 clauses both pass: def + 2 = 3 reads
        let (n, s) = reads_of(plain(0, vec![cl(2, 1, 9), cl(2, 1, 9)], 0, 0), &[], &[(rating_key(), rating_row(5))]);
        assert_eq!((n, s), (3, Status::Ok));
        // the first failing clause ends the scan (its meter is charged)
        let (_, s) = reads_of(plain(0, vec![cl(2, 6, 9), cl(2, 1, 9)], 0, 0), &[], &[(rating_key(), rating_row(5))]);
        assert_eq!(s, Status::Fail(0x260a, 0x10000));
        // metric 3 reads 0704 matter 2 (sum), metric 1 / 4 are a Gap with the dump
        let tot = (key(0x0704, &[&[1], &AUTHOR, &[TOTAL_MATTER], &Z32]), Total { sum: 7, raters: 1 }.enc());
        let (_, s) = reads_of(plain(0, vec![cl(3, 7, 7)], 0, 0), &[], &[tot]);
        assert_eq!(s, Status::Ok);
        let (_, s) = reads_of(plain(0, vec![cl(4, 0, 9)], 0, 0), &[], &[]);
        assert!(matches!(s, Status::Gap(_)));
    }
}
