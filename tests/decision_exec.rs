//! The 114 vectors of the spec's EXECUTOR-0604-0605-0606 (`conformance/vectors/executor_0604_0606.json`, spec PR #175; public chain-derived data, copied to `testdata/`):
//! SUBMISSION_CREATE (0x604), SUBMISSION_WITHDRAW (0x605) and VOTE_SET (0x606) as handlers over a record store.
//!
//! * `exec0604.tx` (60): the vector's abstract pre-state (decision / entry / vote / budget flags) is translated into the real record layouts (0601, 0603, 0607, 0609, 060e, 060f, 0612, 0610, 0605, 0501, 0401 / 0402,
//!   0704, 0103, 0001, 0003) and the op runs through `exec::run::apply`. Compared: result code and detail, metered reads, new bytes, RU, and the ordered write list (family, put or delete, key, full value where the
//!   vector gives one, changed fields otherwise).
//! * `exec0604.block` (52): the header RU of each canonical block is recomputed from the vector's reads and new bytes with this crate's base work, read price and byte price (the pre-state of those blocks is flags, not state).
//! * `replay.cmd` (1): the python replay, not run here.
//!
//! The key field order of 0607 / 0609 / 060e is an inference in the spec (section 8.5); the executor keeps voter-first (`exec::decisions`), the vectors write decision-first, so those keys are compared as the
//! multiset of their 32-byte fields. 0612 is a singleton in the executor and a per-decision label in the vectors: compared by family. Two vectors depend on a gap and are asserted to stop with the named `Gap`.
use meme_node::exec::check::Hdr;
use meme_node::exec::decisions::{budget_key, scan_value, vote_at_key, vote_key, vote_value, voter_at_key, VoterBudget, ENTRY_OFF_AUTHOR, ENTRY_OFF_VERSION};
use meme_node::exec::r7::{GRef, Group, Wave, WAVE_OPEN};
use meme_node::exec::rec::{key, u64_val, Total, Z32, W};
use meme_node::exec::run::apply;
use meme_node::exec::series::{CFG_TIME_LOCK, DEC_BASE_LEN, DEC_CONFIG_AT, SLOT_DUE, SLOT_ENDED_HEIGHT, SLOT_ENTRY_COUNT, SLOT_PHASE};
use meme_node::exec::submission::{entry_value, Clause, GroupDef, DEC_OFF_SUBMIT_GROUP, DEC_OFF_VERSION, TOTAL_MATTER};
use meme_node::exec::vote::{DecView, EntryView};
use meme_node::exec::{base_op_work, Ctx, Rules, Status};
use meme_node::opschema::Val;
use serde_json::Value;
use std::collections::BTreeMap;

type Store = BTreeMap<Vec<u8>, Vec<u8>>;
const WAVE: [u8; 32] = [0x77; 32];
const GROUP: [u8; 32] = [0xcc; 32];

fn hx(v: &Value) -> Vec<u8> {
    let s = v.as_str().unwrap();
    let s = s.strip_prefix("hex:").unwrap_or(s);
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
}
fn b32(v: &Value) -> [u8; 32] { hx(v).try_into().unwrap() }
fn tohex(b: &[u8]) -> String { b.iter().map(|x| format!("{x:02x}")).collect() }
fn u(v: &Value) -> u64 { v.as_u64().unwrap() }
fn i(v: &Value) -> i64 { v.as_i64().unwrap() }
fn put64(v: &mut [u8], o: usize, x: u64) { v[o..o + 8].copy_from_slice(&x.to_be_bytes()); }
fn put32(v: &mut [u8], o: usize, x: u32) { v[o..o + 4].copy_from_slice(&x.to_be_bytes()); }

/// A 0601 value (g = 0, no creditor) from the vector's decision dict.
fn decision_value(d: &Value, vote_group: bool, submit_group: bool, vote_reads: u64) -> Vec<u8> {
    let mut v = vec![0u8; DEC_BASE_LEN];
    v[..4].copy_from_slice(&[6, 1, 0, 1]);
    v[4..36].copy_from_slice(&WAVE);
    put32(&mut v, DEC_OFF_VERSION, u(&d["config_version"]) as u32);
    v[40] = u(&d["status"]) as u8;
    if submit_group { v[DEC_OFF_SUBMIT_GROUP..DEC_OFF_SUBMIT_GROUP + 32].copy_from_slice(&GROUP); }
    if vote_group { v[DEC_OFF_SUBMIT_GROUP + 36..DEC_OFF_SUBMIT_GROUP + 68].copy_from_slice(&GROUP); put32(&mut v, DEC_OFF_SUBMIT_GROUP + 68, if vote_reads == 3 { 0 } else { 1 }); }
    let c = DEC_CONFIG_AT;
    v[c] = u(&d["kind"]) as u8;
    // V94.5: the vectors carry the real credit source (N reads only for source 1); no translation
    v[c + 1] = u(&d["credit_source"]) as u8;
    v[c + 35] = u(&d["budget_scope"]) as u8;
    put64(&mut v, c + 37, i(&d["min_vote"]) as u64);
    put64(&mut v, c + 45, i(&d["max_vote"]) as u64);
    put64(&mut v, c + 53, u(&d["per_entry_cap"]));
    put64(&mut v, c + 61, u(&d["start"]));
    put64(&mut v, c + 69, u(&d["end"]));
    put64(&mut v, c + 77, u(&d["start"]));
    put64(&mut v, c + 85, u(&d["end"]));
    put64(&mut v, c + 93, u(&d["first_result"]));
    v[c + 123] = u(&d["max_entries_per_author"]) as u8;
    put64(&mut v, SLOT_DUE, u(&d["due"]));
    v[SLOT_PHASE] = u(&d["disposition"]) as u8;
    put32(&mut v, SLOT_ENTRY_COUNT, u(&d["entry_count"]) as u32);
    if let Some(t) = d.get("time_lock").and_then(|x| x.as_u64()) { put64(&mut v, DEC_CONFIG_AT + CFG_TIME_LOCK, t); }
    if let Some(h) = d.get("ended_height").and_then(|x| x.as_u64()) { put64(&mut v, SLOT_ENDED_HEIGHT, h); }
    v
}
fn wave_value(open: bool) -> Vec<u8> {
    let w = Wave { wave_type: 1, controller: Some([1; 32]), version: 1, status: if open { WAVE_OPEN } else { 2 }, read: GRef::default(), post: GRef::default(), admin: GRef::default(), policy_version: 1, policy_hash: [0; 32], cid: vec![0x63; 36], decision_count: 1, origin: 1 };
    w.enc()
}
/// A 0603 value for `eid` of the vector's entry dict (36-byte cid).
fn entry_val(dec: &[u8; 32], author: &[u8; 32], e: &Value, index: u32) -> Vec<u8> {
    let mut v = entry_value(dec, author, &[0x33; 32], &[0x44; 36], index, 7);
    let ev = EntryView::parse(&v).unwrap();
    let oa = ev.oa;
    v[oa] = e.get("active").map(|a| u(a) as u8).unwrap_or(1);
    if let Some(t) = e.get("version") { put32(&mut v, ENTRY_OFF_VERSION, u(t) as u32); }
    if let Some(t) = e.get("total") { v[oa + 1..oa + 17].copy_from_slice(&(t.as_i64().unwrap() as i128).to_be_bytes()); }
    if let Some(t) = e.get("integral") { v[oa + 17..oa + 33].copy_from_slice(&(t.as_i64().unwrap() as i128).to_be_bytes()); }
    if let Some(t) = e.get("last_time") { put64(&mut v, oa + 33, u(t)); }
    if let Some(t) = e.get("hist_start") { put32(&mut v, oa + 61, u(t) as u32); }
    if let Some(t) = e.get("hist_count") { put32(&mut v, oa + 65, u(t) as u32); }
    v
}

struct Case { st: Store, ctx: Ctx, hdr: Hdr, body: Val, op: u16, manifest_zero: bool, voters_pre: u64 }

fn build(v: &Value) -> Case {
    let inp = &v["input"];
    let op = u16::from_str_radix(inp["op"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
    let (tx, c, pre) = (&inp["tx"], &inp["ctx"], &inp["pre"]);
    let principal = b32(&tx["principal"]);
    let mut rules = Rules::chain(8);
    let mut st = Store::new();
    let mut now = u(&c["time_ms"]);
    let d = &pre["decision"];
    if d["exists"].as_bool().unwrap_or(false) || op == 0x605 {
        rules.max_active_entries = u(&d["max_active"]);
        rules.max_votes_per_voter = u(&d["max_votes_per_voter"]);
    }
    let member = pre.get("member");
    let m_reads = member.map(|m| u(&m["reads"])).unwrap_or(0);
    let m_ok = member.map(|m| m["ok"].as_bool().unwrap()).unwrap_or(true);
    let dec_id = if op == 0x605 { b32(&pre["entry"]["decision"]) } else { b32(&tx["decisionId"]) };
    let mut voters_pre = 0;
    if op == 0x605 || d["exists"].as_bool().unwrap() {
        let dv = decision_value(d, op == 0x606 && m_reads != 0, op == 0x604 && m_reads != 0, m_reads);
        st.insert(key(0x0601, &[&dec_id]), dv);
        st.insert(key(0x0501, &[&WAVE]), wave_value(d["wave_open"].as_bool().unwrap()));
    }
    // meta day: stale = the Meta day + 2 < today (a stale vector moves the clock forward five days so the day is not 0)
    let stale = pre.get("stale").and_then(|x| x.as_bool()).unwrap_or(false);
    if stale { now += 5 * 86_400_000; }
    let day = now / 86_400_000;
    st.insert(key(0x0001, &[]), W::rec(0x0001).u32(if stale { 0 } else { day as u32 }).done());
    // submit group (0x604): ref version 0 -> 0401 + 0402 + one metric-3 clause = 3 reads; the member passes with a 0704 total in range
    if (op == 0x604 && m_reads == 3) || (op == 0x606 && m_reads != 0) {
        // 3 reads: ref version 0 (0401 + 0402 + one clause); 2 reads: ref version 1 (0402 + one clause)
        st.insert(key(0x0401, &[&GROUP]), Group { version: 1, controller: [1; 32], visibility: 1, active_from: 0, origin: 1 }.enc());
        let def = GroupDef { mode: 2, clauses: vec![Clause { metric: 3, category: Z32, rater: Z32, min: 1, max: i64::MAX }], incl: vec![], excl: vec![], incl_refs: 0, excl_refs: 0 };
        st.insert(key(0x0402, &[&GROUP, &1u32.to_be_bytes()]), def.enc(&GROUP));
        if m_ok { st.insert(key(0x0704, &[&[1], &principal, &[TOTAL_MATTER], &Z32]), Total { sum: 5, raters: 1 }.enc()); }
    } else if op == 0x604 {
        assert!(m_ok && m_reads == 0, "{}", v["name"]);
    }
    let mut ctx = Ctx::new(rules);
    ctx.principal = principal;
    ctx.actor_tag = 1;
    ctx.height = u(&c["height"]);
    ctx.now_ms = now;
    ctx.tx_id = b32(&c["tx_id"]);
    ctx.sig_work = 90_000;
    if let Some(w) = inp.get("hooks").and_then(|h| h.get("walk_retry")).and_then(|x| x.as_bool()) { ctx.hooks.walk_retry = w; }
    let hdr = Hdr { principal, key_id: Z32, auth_ref: None, not_before: 0 };
    let mut manifest_zero = false;
    let body = match op {
        0x604 => {
            let mut mh = b32(&tx["manifestHash"]);
            if mh == Z32 { manifest_zero = true; mh = [0x5a; 32]; }
            let author = principal;
            let have = pre["author_row"].as_bool().unwrap() || u(&pre["author_count"]) > 0;
            if have { st.insert(key(0x0605, &[&dec_id, &author]), W::rec(0x0605).u8(u(&pre["author_count"]) as u8).done()); }
            st.insert(key(0x0003, &[&[10], &Z32]), u64_val(0x0003, u(&pre["number"])));
            Val::Struct(vec![("decisionId".into(), Val::BytesN(dec_id.to_vec())), ("expectedConfigVersion".into(), Val::Uint(u(&tx["expectedConfigVersion"]) as u128)), ("manifestHash".into(), Val::BytesN(mh.to_vec())), ("contentCid".into(), Val::Bytes(hx(&tx["contentCid"])))])
        }
        0x605 => {
            let e = &pre["entry"];
            let eid = b32(&tx["entryId"]);
            let n = u(&d["entry_count"]) as u32;
            let idx = e.get("index").and_then(|x| x.as_u64()).unwrap_or(0) as u32;
            if e["exists"].as_bool().unwrap() {
            st.insert(key(0x0603, &[&eid]), entry_val(&dec_id, &b32(&e["author"]), e, idx));
            st.insert(key(0x0610, &[&dec_id, &idx.to_be_bytes()]), W::rec(0x0610).raw(&eid).done());
            st.insert(key(0x0605, &[&dec_id, &b32(&e["author"])]), W::rec(0x0605).u8(u(&pre["author_count"]) as u8).done());
            }
            if e["exists"].as_bool().unwrap() && idx + 1 < n {
                let lid = b32(&pre["last_entry_id"]);
                st.insert(key(0x0610, &[&dec_id, &(n - 1).to_be_bytes()]), W::rec(0x0610).raw(&lid).done());
                st.insert(key(0x0603, &[&lid]), entry_val(&dec_id, &b32(&e["author"]), &serde_json::json!({}), n - 1));
            }
            Val::Struct(vec![("entryId".into(), Val::BytesN(eid.to_vec())), ("expectedVersion".into(), Val::Uint(u(&tx["expectedVersion"]) as u128))])
        }
        _ => {
            let e = &pre["entry"];
            let eid = b32(&tx["entryId"]);
            if e["exists"].as_bool().unwrap() {
                let edec = if e["in_decision"].as_bool().unwrap() { dec_id } else { [0xee; 32] };
                st.insert(key(0x0603, &[&eid]), entry_val(&edec, &[0x99; 32], e, 0));
                for h in e["hist_start"].as_u64().unwrap_or(0)..e["hist_count"].as_u64().unwrap_or(0) {
                    // optional `pre.history_times`: the time of row h (default: never old enough to prune)
                    let t = pre.get("history_times").and_then(|a| a.get((h - e["hist_start"].as_u64().unwrap_or(0)) as usize)).and_then(|x| x.as_u64()).unwrap_or(u64::MAX);
                    st.insert(key(0x0604, &[&eid, &(h as u32).to_be_bytes()]), W::rec(0x0604).u64(t).u128(0).u128(0).done());
                }
            }
            let (vote, bud) = (&pre["vote"], &pre["budget"]);
            let nvoters = u(&d["voters"]);
            if !bud.is_null() {
                let b = VoterBudget { f0: u(&bud["f0"]), f1: u(&bud["f1"]) as u32, f2: u(&bud["f2"]), f3: u(&bud["f3"]) as u32, f4: u(&bud["f4"]) };
                voters_pre = nvoters.max(u64::from(b.f3) + 1);
                st.insert(key(0x0609, &[&principal, &dec_id]), b.enc());
                debug_assert_eq!(budget_key(&dec_id, &principal), key(0x0609, &[&principal, &dec_id]));
                st.insert(voter_at_key(b.f3), W::rec(0x060f).raw(&principal).raw(&dec_id).done());
                let (vi, last_id) = (if vote.is_null() { u32::MAX } else { u(&vote["index"]) as u32 }, pre.get("last_entry_id").filter(|x| !x.is_null()).map(b32));
                for slot in 0..b.f1 {
                    // V97 `pre.listed`: the voter list in slot order [{entry_id, amount, active}]; absent: entry a0+slot x32, amount 1, and `pre.listed_active` {slot: active byte}
                    let row = pre.get("listed").and_then(|l| l.get(slot as usize));
                    let id: [u8; 32] = if slot == vi { eid } else if let Some(r) = row { b32(&r["entry_id"]) } else if slot + 1 == b.f1 && last_id.is_some() { last_id.unwrap() } else { [slot as u8 + 0xa0; 32] };
                    st.insert(vote_at_key(&principal, &dec_id, slot), W::rec(0x060e).raw(&id).done());
                    let active = row.map(|r| u(&r["active"])).or_else(|| pre.get("listed_active").and_then(|m| m.get(slot.to_string())).and_then(|x| x.as_u64()));
                    if let (Some(a), true) = (active, slot != vi) {
                        st.insert(key(0x0603, &[&id]), entry_val(&dec_id, &[0x98; 32], &serde_json::json!({"active": a}), slot));
                    }
                    if slot != vi { st.insert(vote_key(&principal, &dec_id, &id), W::rec(0x0607).u64(row.map(|r| u(&r["amount"])).unwrap_or(1)).u64(1).u32(slot).done()); }
                }
            } else { voters_pre = nvoters; }
            if !vote.is_null() { st.insert(vote_key(&principal, &dec_id, &eid), W::rec(0x0607).u64(i(&vote["amount"]) as u64).u64(u(&vote["version"])).u32(u(&vote["index"]) as u32).done()); }
            st.insert(key(0x0612, &[]), scan_value((voters_pre as u32, 0, 0, voters_pre as u32, 0)));
            for w in 0..u(&pre["n_wallets"]) { let mut a = [0u8; 20]; a[0] = w as u8 + 1; st.insert(key(0x0103, &[&principal, &a]), vec![1, 3, 0, 1]); }
            ctx.hooks.rating_cap = Some(pre["credit"].as_u64().map(u128::from).unwrap_or(u128::MAX));
            // V95: `vote::reducing` = the singleton 0611 row names this voter (first b32) and this decision (second); the old `reducing: true` vector means a job of this voter and decision
            let job = match pre.get("job").filter(|x| !x.is_null()) {
                Some(j) => Some((b32(&j["voter"]), b32(&j["decision"]))),
                None if pre.get("reducing").and_then(|x| x.as_bool()).unwrap_or(false) => Some((principal, dec_id)),
                None => None,
            };
            if let Some((v, dd)) = job { st.insert(key(0x0611, &[]), W::rec(0x0611).raw(&v).raw(&dd).u8(2).u32(1).u64(1).u64(2).u64(0).done()); }
            ctx.hooks.entry_ordinal = Some(pre.get("ordinal").and_then(|x| x.as_u64()).unwrap_or(0) as u32);
            Val::Struct(vec![("decisionId".into(), Val::BytesN(dec_id.to_vec())), ("expectedConfigVersion".into(), Val::Uint(u(&tx["expectedConfigVersion"]) as u128)), ("entryId".into(), Val::BytesN(eid.to_vec())), ("amount".into(), Val::Int(i(&tx["amount"]) as i128)), ("priorVoteVersion".into(), Val::Uint(u(&tx["priorVoteVersion"]) as u128)), ("budgetScope".into(), Val::Uint(u(&tx["budgetScope"]) as u128))])
        }
    };
    Case { st, ctx, hdr, body, op, manifest_zero, voters_pre }
}

/// Key normal form: the 32-byte fields of the 0607 / 0609 / 060e keys as a sorted multiset (voter-first or decision-first), 0612 by family only.
fn canon(k: &[u8]) -> Vec<u8> {
    let fam = u16::from_be_bytes([k[0], k[1]]);
    match fam {
        0x0612 => k[..2].to_vec(),
        0x0607 | 0x0609 | 0x060e => {
            let tail = if fam == 0x060e { 4 } else { 0 };
            let body = &k[2..k.len() - tail];
            let mut chunks: Vec<&[u8]> = body.chunks(32).collect();
            chunks.sort();
            let mut o = k[..2].to_vec();
            for c in chunks { o.extend_from_slice(c); }
            o.extend_from_slice(&k[k.len() - tail..]);
            o
        }
        _ => k.to_vec(),
    }
}

fn check_fields(fam: &str, fields: &Value, val: &[u8], voters_pre: u64, name: &str) {
    let Some(f) = fields.as_object() else { return };
    for (k, want) in f {
        let got: i128 = match (fam, k.as_str()) {
            ("0603", n) => {
                let ev = EntryView::parse(val).unwrap();
                let oa = ev.oa;
                let r64 = |o: usize| u64::from_be_bytes(val[o..o + 8].try_into().unwrap()) as i128;
                let r32 = |o: usize| u32::from_be_bytes(val[o..o + 4].try_into().unwrap()) as i128;
                match n {
                    "total" => ev.total,
                    "integral" => ev.integral,
                    "lastTime" => ev.last_time as i128,
                    "w88" => r64(oa + 41),
                    "w90" => r64(oa + 49),
                    "wc4" => r32(oa + 57),
                    "hist_count" => ev.hist_count as i128,
                    "hist_start" => ev.hist_start as i128,
                    "index" => r32(oa + 69),
                    "active" => ev.active as i128,
                    "version" => r32(ENTRY_OFF_VERSION),
                    _ => panic!("{name}: field {n}"),
                }
            }
            ("0601", "entryCount") => DecView::parse(val).unwrap().entry_count as i128,
            ("0601", "endedHeight") => DecView::parse(val).unwrap().ended_height as i128,
            ("0601", "flag") => val[41] as i128,
            ("0607", "index") => u32::from_be_bytes(val[20..24].try_into().unwrap()) as i128,
            ("0612", "voters") => {
                let got = u32::from_be_bytes(val[4..8].try_into().unwrap()) as i128;
                let want = if want == "-1" { voters_pre as i128 - 1 } else { want.as_i64().unwrap() as i128 };
                assert_eq!(got, want, "{name}: 0612 voters");
                continue;
            }
            ("0612", "scanNext") => {
                let got = u32::from_be_bytes(val[13..17].try_into().unwrap()) as i128;
                assert_eq!(got, (voters_pre as i128 - 1).min(voters_pre as i128), "{name}: 0612 scanNext");
                continue;
            }
            _ => panic!("{name}: unknown field {fam}.{k}"),
        };
        assert_eq!(got, want.as_i64().unwrap() as i128, "{name}: {fam}.{k}");
    }
}

fn run_tx(v: &Value) -> Option<&'static str> {
    let name = v["name"].as_str().unwrap();
    let case = build(v);
    let exp = &v["expected"];
    let (o, ns) = apply(&case.st, case.ctx.clone(), &case.hdr, case.op, &case.body);
    let base = base_op_work(case.op, 8).unwrap();
    let (code, detail) = match &o.status { Status::Ok => (0, 0), Status::Fail(c, d) => (*c as u64, *d as u64), s => panic!("{name}: {s:?} {:?}", o.notes) };
    assert_eq!((code, detail), (u(&exp["code"]), u(&exp["detail"])), "{name}: code / detail");
    // optional `expected.extra_work`: work that is not a read (the walk's `charge_walk`)
    let extra = exp.get("extra_work").and_then(|x| x.as_u64()).unwrap_or(0);
    let reads = (o.work - base - extra) / 3_700;
    assert_eq!((o.work - base - extra) % 3_700, 0, "{name}: meter is not a multiple of the read price");
    assert_eq!(reads, u(&exp["reads"]), "{name}: reads");
    assert_eq!(o.growth, u(&exp["new_bytes"]), "{name}: new bytes");
    let inp = &v["input"];
    let env = (if u(&inp["tx"]["nonce"]) == 0 { 146 } else { 0 }) + if inp["ctx"]["marker_new"].as_bool().unwrap() { 90 } else { 0 };
    assert_eq!(90_000 + o.work + 50 * (o.growth + env), u(&exp["ru"]), "{name}: RU");
    let want = exp["writes"].as_array().unwrap();
    assert_eq!(o.writes.len(), want.len(), "{name}: write count {:?}", o.writes.iter().map(|w| (tohex(&w.key[..2]), w.removed)).collect::<Vec<_>>());
    for (n, (w, e)) in o.writes.iter().zip(want).enumerate() {
        let fam = e["fam"].as_str().unwrap();
        assert_eq!(tohex(&w.key[..2]), fam, "{name}: write {n} family");
        assert_eq!(w.removed, e["op"] == "del", "{name}: write {n} op");
        if v["source"].as_str().map(|x| x.contains("V97")).unwrap_or(false) { assert_eq!(tohex(&w.key), tohex(&hx(&e["key"])), "{name}: write {n} exact key (voter-first 0607 / 0609 / 060e, bare 0612)"); } else { assert_eq!(tohex(&canon(&w.key)), tohex(&canon(&hx(&e["key"]))), "{name}: write {n} key"); }
        if w.removed { continue; }
        let mut val = ns.as_ref().unwrap().get(&w.key).unwrap().clone();
        if let Some(ev) = e["value"].as_str() {
            if case.manifest_zero && fam == "0603" { val[73..105].fill(0); }
            assert_eq!(tohex(&val), ev, "{name}: write {n} ({fam}) value");
        }
        check_fields(fam, &e["fields"], &val, case.voters_pre, name);
    }
    None
}

#[test]
fn the_126_vectors() {
    let doc: Value = serde_json::from_str(include_str!("../testdata/executor_0604_0606.json")).unwrap();
    let vs = doc["vectors"].as_array().unwrap();
    assert_eq!(vs.len(), 126);
    let (mut tx, mut blocks, mut cmd, mut gaps) = (0, 0, 0, vec![]);
    for v in vs {
        match v["kind"].as_str().unwrap() {
            "exec0604.tx" => { if let Some(g) = run_tx(v) { gaps.push((v["name"].as_str().unwrap().to_string(), g)); } tx += 1; }
            "exec0604.block" => {
                let (e, inp) = (&v["expected"], &v["input"]);
                let op = u16::from_str_radix(inp["op"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
                let model = 90_000 + base_op_work(op, 8).unwrap() + 3_700 * u(&e["reads"]) + 50 * u(&e["new_bytes"]);
                // the header RU is the model plus 50 x the envelope bytes: the nonce record (146) and a new 0904 marker (90)
                let extra = u(&e["ru"]).checked_sub(model).unwrap_or_else(|| panic!("{}: RU below the model", v["name"]));
                assert!([0, 146, 90, 236].iter().any(|b| 50 * b == extra), "{}: RU {} is not model {} + an envelope", v["name"], e["ru"], model);
                blocks += 1;
            }
            "replay.cmd" => cmd += 1,
            k => panic!("{k}"),
        }
    }
    eprintln!("tx vectors {tx} (gap-asserted: {gaps:?}), block vectors {blocks}, replay.cmd {cmd}");
    assert_eq!((tx, blocks, cmd), (73, 52, 1));
    assert!(gaps.is_empty());
}


/// Walk retry (spec 8.2, `Hooks::walk_retry`, UNVERIFIED: no vector exists): a 0x260d refusal with endedHeight >= the budget mark f2 runs `votes::walk`, which releases the vote on the
/// inactive entry, charges 1 x 7,900 + 1 x 12,600, sets f2 := height (whole list covered) and tests again: the vote is then cast.
#[test]
fn the_walk_retry_releases_an_inactive_entrys_vote_and_casts_the_new_vote() {
    let doc: Value = serde_json::from_str(include_str!("../testdata/executor_0604_0606.json")).unwrap();
    let mut v = doc["vectors"].as_array().unwrap().iter().find(|x| x["name"].as_str().unwrap().contains("votes limit 0x260d pays the credit reads")).unwrap().clone();
    let mut case = build(&v);
    let principal = b32(&v["input"]["tx"]["principal"]);
    let dec_id = b32(&v["input"]["tx"]["decisionId"]);
    {
        let dk = key(0x0601, &[&dec_id]);
        let mut dv = case.st[&dk].clone();
        let off = DecView::parse(&dv).unwrap().off_ended();
        dv[off..off + 8].copy_from_slice(&9u64.to_be_bytes());
        case.st.insert(dk, dv);
    }
    let old_eid = [0xa0u8; 32];
    case.st.insert(key(0x0603, &[&old_eid]), entry_val(&dec_id, &[0x99; 32], &serde_json::json!({"active": 3}), 5));
    case.st.insert(vote_at_key(&principal, &dec_id, 0), W::rec(0x060e).raw(&old_eid).done());
    case.st.insert(vote_key(&principal, &dec_id, &old_eid), vote_value(1, 1, 0));
    // switched off: the named Gap
    case.ctx.hooks.walk_retry = false;
    let (o, _) = apply(&case.st, case.ctx.clone(), &case.hdr, case.op, &case.body);
    assert!(matches!(o.status, Status::Gap(_)), "{:?}", o.status);
    case.ctx.hooks.walk_retry = true;
    let (o, ns) = apply(&case.st, case.ctx.clone(), &case.hdr, case.op, &case.body);
    assert_eq!(o.status, Status::Ok, "{:?}", o.notes);
    // credit reads 3 x 3,700 + the walk 7,900 + 12,600 on top of the base work
    assert_eq!(o.work - base_op_work(case.op, 8).unwrap(), 3 * 3_700 + 7_900 + 12_600);
    let ns = ns.unwrap();
    assert!(!ns.contains_key(&vote_key(&principal, &dec_id, &old_eid)), "the released vote's 0607 is gone");
    let b = VoterBudget::dec(&ns[&budget_key(&dec_id, &principal)]).unwrap();
    // spent 1 - 1 + 10, one live vote (the new one), mark f2 = the block height
    assert_eq!((b.f0, b.f1, b.f2), (10, 1, 100));
    let eid = b32(&v["input"]["tx"]["entryId"]);
    assert!(ns.contains_key(&vote_key(&principal, &dec_id, &eid)));
}

/// Spec 8.3 [BIN `entry::prune` 0x1033c9150]: at most two passes; each removes row `start` when row `start + 1` is older than due - timeLock; the deletes add no growth and no work; the entry keeps
/// the new `hist_start`. Same tx with rows too new to prune: identical work and growth, no deletes.
#[test]
fn entry_change_prunes_at_most_two_history_rows_without_work_or_growth() {
    let doc: Value = serde_json::from_str(include_str!("../testdata/executor_0604_0606.json")).unwrap();
    let mut v = doc["vectors"].as_array().unwrap().iter().find(|x| x["name"].as_str().unwrap().contains("[BIN] v history row 146")).unwrap().clone();
    v["input"]["pre"]["entry"]["hist_count"] = serde_json::json!(4);
    let eid = b32(&v["input"]["tx"]["entryId"]);
    let run = |ts: [u64; 4]| {
        let mut case = build(&v);
        for (i, t) in ts.iter().enumerate() {
            case.st.insert(key(0x0604, &[&eid, &(i as u32).to_be_bytes()]), W::rec(0x0604).u64(*t).u128(0).u128(0).done());
        }
        apply(&case.st, case.ctx.clone(), &case.hdr, case.op, &case.body)
    };
    let (keep, kns) = run([u64::MAX; 4]);
    assert_eq!(keep.status, Status::Ok, "{:?}", keep.notes);
    assert!(keep.writes.iter().all(|w| !w.removed));
    let (o, ns) = run([1, 2, 3, 4]);
    assert_eq!(o.status, Status::Ok, "{:?}", o.notes);
    assert_eq!((o.work, o.growth), (keep.work, keep.growth), "deletes credit neither the meter nor the growth");
    let dels: Vec<_> = o.writes.iter().filter(|w| w.removed).map(|w| w.key.clone()).collect();
    assert_eq!(dels, vec![key(0x0604, &[&eid, &0u32.to_be_bytes()]), key(0x0604, &[&eid, &1u32.to_be_bytes()])], "two passes, never a third");
    let (ns, kns) = (ns.unwrap(), kns.unwrap());
    let ev = EntryView::parse(&ns[&key(0x0603, &[&eid])]).unwrap();
    assert_eq!((ev.hist_start, ev.hist_count), (2, 5));
    assert_eq!(EntryView::parse(&kns[&key(0x0603, &[&eid])]).unwrap().hist_start, 0);
    assert!(!ns.contains_key(&key(0x0604, &[&eid, &0u32.to_be_bytes()])) && ns.contains_key(&key(0x0604, &[&eid, &2u32.to_be_bytes()])));
}

/// Spec V97 (PR 179): the 29 checked prune / walk-retry / bypass vectors (BIN, static; no chain data contains one). Exact keys (voter-first 0607 / 0609 / 060e, bare 0612).
#[test]
fn the_v97_prune_walk_and_bypass_vectors() {
    let doc: Value = serde_json::from_str(include_str!("../testdata/executor_prune_walk_verified.json")).unwrap();
    let vs = doc["vectors"].as_array().unwrap();
    assert_eq!(vs.len(), 29);
    for v in vs { assert!(run_tx(v).is_none()); }
}

/// Silence the unused-import lint for items the translator names only in `debug_assert`.
#[allow(dead_code)]

/// Spec V96 8.7 [BIN `vote::approve` 0x1033c5620]: a kind-2 decision approves the entry whose total reaches the threshold inside the VOTE_SET that raised it: 18,500 work, the entry leaves (active byte 2,
/// version + 1), one 060a row {occurrence = old nextOccurrence, decided, final, native, one winner row with u8 = 1} at max(nextResultTime + 1, now), nextOccurrence + 1, status 3 at max_winners.
#[test]
fn vote_approve_of_a_kind_2_decision() {
    use meme_node::exec::result::{result_key, ResultRecord};
    use meme_node::exec::series::{View, CFG_KIND, CFG_MAX_WINNERS, CFG_THRESHOLD, SLOT_OCCURRENCE, SLOT_STATUS};
    let doc: Value = serde_json::from_str(include_str!("../testdata/executor_0604_0606.json")).unwrap();
    let v = doc["vectors"].as_array().unwrap().iter().find(|x| x["name"].as_str().unwrap().contains("[BIN] v history row 146")).unwrap().clone();
    let (eid, dec_id) = (b32(&v["input"]["tx"]["entryId"]), b32(&v["input"]["tx"]["decisionId"]));
    let run = |threshold: i64, max_winners: u32, occ: u32, next_time: u64| {
        let mut case = build(&v);
        let dk = key(0x0601, &[&dec_id]);
        let mut dv = case.st[&dk].clone();
        let s = View::of(&dv).unwrap().s;
        dv[DEC_CONFIG_AT + CFG_KIND] = 2;
        put64(&mut dv, DEC_CONFIG_AT + CFG_THRESHOLD + s, threshold as u64);
        put32(&mut dv, DEC_CONFIG_AT + CFG_MAX_WINNERS + s, max_winners);
        put32(&mut dv, SLOT_OCCURRENCE + s, occ);
        put64(&mut dv, SLOT_DUE + s, next_time);
        // the entry is the decision's only listed entry (0610 row 0, index 0, one entry of its author)
        let co = DecView::parse(&dv).unwrap().off_count();
        put32(&mut dv, co, 1);
        case.st.insert(dk, dv);
        let ek = key(0x0603, &[&eid]);
        let mut ev = case.st[&ek].clone();
        let (io, author): (usize, [u8; 32]) = (meme_node::exec::decisions::entry_off_index(&ev).unwrap(), ev[ENTRY_OFF_AUTHOR..ENTRY_OFF_AUTHOR + 32].try_into().unwrap());
        put32(&mut ev, io, 0);
        case.st.insert(ek, ev);
        case.st.insert(key(0x0610, &[&dec_id, &0u32.to_be_bytes()]), W::rec(0x0610).raw(&eid).done());
        case.st.insert(key(0x0605, &[&dec_id, &author]), W::rec(0x0605).u8(1).done());
        let r = apply(&case.st, case.ctx.clone(), &case.hdr, case.op, &case.body);
        (case, r)
    };
    // below the threshold: nothing happens and no work is charged
    let (_c0, (o0, n0)) = run(i64::MAX, 3, 0, 0);
    assert_eq!(o0.status, Status::Ok, "{:?}", o0.notes);
    assert!(n0.unwrap().keys().all(|k| k[..2] != [0x06, 0x0a]));
    // total reached: approved
    let (c1, (o1, n1)) = run(i64::MIN, 3, 0, 0);
    assert_eq!(o1.status, Status::Ok, "{:?}", o1.notes);
    assert_eq!(o1.work - o0.work, 18_500, "the Meter::add of w2");
    let ns = n1.unwrap();
    let now = c1.ctx.now_ms;
    let rec = ResultRecord::dec(&ns[&result_key(&dec_id, now.max(1))]).expect("060a at max(nextResultTime + 1, now)");
    assert_eq!((rec.occurrence, rec.status, rec.stage, rec.origin, rec.pause_id, rec.next, rec.winners.len()), (0, 2, 3, 1, 0, 0, 1));
    assert_eq!((rec.winners[0].entry, rec.winners[0].w8), (eid, 1));
    assert_eq!(rec.settled_height, c1.ctx.height);
    let ev = EntryView::parse(&ns[&key(0x0603, &[&eid])]).unwrap();
    assert_eq!(ev.active, 2);
    assert_eq!(rec.winners[0].score, ev.total);
    let dv = &ns[&key(0x0601, &[&dec_id])];
    let (vw, d) = (View::of(dv).unwrap(), DecView::parse(dv).unwrap());
    assert_eq!((d.next_occurrence, d.due, dv[SLOT_STATUS]), (1, now.max(1), 2), "{}", vw.s);
    assert_eq!(d.entry_count + 1, DecView::parse(&c1.st[&key(0x0601, &[&dec_id])]).unwrap().entry_count, "entry::leave took one off the counter");
    // the last winner ends the decision; a reached cap does nothing; the key time is nextResultTime + 1 when that is later than now
    let (_, (_, n2)) = run(i64::MIN, 1, 0, 0);
    assert_eq!(n2.unwrap()[&key(0x0601, &[&dec_id])][SLOT_STATUS], 3);
    let (_, (o3, n3)) = run(i64::MIN, 1, 1, 0);
    assert_eq!(o3.status, Status::Ok);
    assert!(n3.unwrap().keys().all(|k| k[..2] != [0x06, 0x0a]));
    let (_, (o4, n4)) = run(i64::MIN, 0, 7, now + 1000);
    assert_eq!(o4.status, Status::Ok);
    let n4 = n4.unwrap();
    assert!(n4.contains_key(&result_key(&dec_id, now + 1001)));
    assert_eq!(ResultRecord::dec(&n4[&result_key(&dec_id, now + 1001)]).unwrap().occurrence, 7);
    assert_ne!(n4[&key(0x0601, &[&dec_id])][SLOT_STATUS], 3, "max_winners 0 is unlimited");
    let (_, (o5, _)) = run(i64::MIN, 3, 0, u64::MAX);
    assert!(matches!(o5.status, Status::Internal(_)), "nextResultTime u64::MAX is an internal error: {:?}", o5.status);
}


/// docs/EXECUTOR.md 14zg: block 56,401 (and 56,403) is a VOTE_SET of 7,620,852 on a decision whose entries are priced like a kind-2 approval: the header RU is 23,100 above the same vote on a
/// kind-1 decision with a history row (18,500 `Meter::add(w2)` + 238 new bytes of the 060a row = 30,400, minus the 146-byte 0604 history row = 7,300). The writes of the approval on a two-entry
/// decision at rule 10: swap-remove of the 0610 list, the author's 0605 row deleted, the entry inactive (active 2, version + 1), one 060a row, the decision counters. The probe knobs each change one of them.
#[test]
fn approval_of_one_of_two_entries_at_rule_10_and_its_probe_knobs() {
    use meme_node::exec::decisions::entry_off_index;
    use meme_node::exec::result::{result_key, ResultRecord};
    use meme_node::exec::series::{View, CFG_KIND, CFG_MAX_WINNERS, CFG_THRESHOLD, SLOT_OCCURRENCE, SLOT_STATUS};
    use meme_node::exec::vote::ApproveOpts;
    let doc: Value = serde_json::from_str(include_str!("../testdata/executor_0604_0606.json")).unwrap();
    let v = doc["vectors"].as_array().unwrap().iter().find(|x| x["name"].as_str().unwrap().contains("[BIN] v history row 146")).unwrap().clone();
    let (eid, dec_id) = (b32(&v["input"]["tx"]["entryId"]), b32(&v["input"]["tx"]["decisionId"]));
    let amount = v["input"]["tx"]["amount"].as_i64().unwrap();
    let other = [0x5eu8; 32];
    let other_author = [0x5au8; 32];
    let setup = |kind2: bool| {
        let mut case = build(&v);
        case.ctx.rules.version = 10;
        let dk = key(0x0601, &[&dec_id]);
        let mut dv = case.st[&dk].clone();
        let s = View::of(&dv).unwrap().s;
        if kind2 {
            dv[DEC_CONFIG_AT + CFG_KIND] = 2;
            put64(&mut dv, DEC_CONFIG_AT + CFG_THRESHOLD + s, amount as u64);
            put32(&mut dv, DEC_CONFIG_AT + CFG_MAX_WINNERS + s, 9);
            put32(&mut dv, SLOT_OCCURRENCE + s, 0);
            put64(&mut dv, SLOT_DUE + s, 0);
        }
        // two listed entries: the voted one at index 0 (author a) and another at index 1 (author b), one entry each
        let co = DecView::parse(&dv).unwrap().off_count();
        put32(&mut dv, co, 2);
        case.st.insert(dk, dv);
        let ek = key(0x0603, &[&eid]);
        let mut ev = case.st[&ek].clone();
        let (io, author): (usize, [u8; 32]) = (entry_off_index(&ev).unwrap(), ev[ENTRY_OFF_AUTHOR..ENTRY_OFF_AUTHOR + 32].try_into().unwrap());
        put32(&mut ev, io, 0);
        case.st.insert(ek, ev);
        case.st.insert(key(0x0603, &[&other]), entry_val(&dec_id, &other_author, &serde_json::json!({}), 1));
        case.st.insert(key(0x0610, &[&dec_id, &0u32.to_be_bytes()]), W::rec(0x0610).raw(&eid).done());
        case.st.insert(key(0x0610, &[&dec_id, &1u32.to_be_bytes()]), W::rec(0x0610).raw(&other).done());
        case.st.insert(key(0x0605, &[&dec_id, &author]), W::rec(0x0605).u8(1).done());
        case.st.insert(key(0x0605, &[&dec_id, &other_author]), W::rec(0x0605).u8(1).done());
        (case, author)
    };
    let ru = |o: &meme_node::exec::Outcome| 90_000 + o.work + 50 * o.growth;
    // the kind-1 vector as it is (history row on): the baseline of the decomposition
    let (hist_case, _) = setup(false);
    let (oh, _) = apply(&hist_case.st, hist_case.ctx.clone(), &hist_case.hdr, hist_case.op, &hist_case.body);
    assert_eq!(oh.status, Status::Ok, "{:?}", oh.notes);
    let (case, author) = setup(true);
    let (o, ns) = apply(&case.st, case.ctx.clone(), &case.hdr, case.op, &case.body);
    assert_eq!(o.status, Status::Ok, "{:?}", o.notes);
    // 18,500 + 50 x 238 (the 060a row: 64 + 42 key + 132 value) - 50 x 146 (no history row on a kind-2 decision)
    assert_eq!(ru(&o) as i64 - ru(&oh) as i64, 18_500 + 50 * 238 - 50 * 146, "the approval class of 56,401 / 56,403: +23,100 over a kind-1 vote with a history row");
    let ns = ns.unwrap();
    let (now, height) = (case.ctx.now_ms, case.ctx.height);
    // 0610: the voted entry's slot takes the last entry, the last slot is gone, the moved 0603 holds index 0
    assert_eq!(ns[&key(0x0610, &[&dec_id, &0u32.to_be_bytes()])], W::rec(0x0610).raw(&other).done());
    assert!(!ns.contains_key(&key(0x0610, &[&dec_id, &1u32.to_be_bytes()])));
    let mv = &ns[&key(0x0603, &[&other])];
    assert_eq!(u32::from_be_bytes(mv[entry_off_index(mv).unwrap()..][..4].try_into().unwrap()), 0);
    // 0605: the approved entry's author had one entry: row deleted (rule 9 and later); the other author keeps hers
    assert!(!ns.contains_key(&key(0x0605, &[&dec_id, &author])));
    assert_eq!(ns[&key(0x0605, &[&dec_id, &other_author])], W::rec(0x0605).u8(1).done());
    // the approved entry: inactive (2), version + 1, total = the vote; one 060a at max(nextResultTime + 1, now) with the words of this vote's stamp
    let ev = EntryView::parse(&ns[&key(0x0603, &[&eid])]).unwrap();
    assert_eq!((ev.active, ev.total), (2, i128::from(amount)));
    // run49: `vote::approve` stamps the entry's `resultTime` (Option<u64>: payload at +0xa0, flag at +0xd6 of the struct) = the 060a key time; the value tail `[createdMs][resultTime][some]` goes
    // from `[.., 0, 0]` to `[.., resultTime, 1]` (the first unchecked difference of block 56,401's 0603 row); nothing else of the tail and no other entry changes.
    let (before, after) = (&case.st[&key(0x0603, &[&eid])], &ns[&key(0x0603, &[&eid])]);
    let io = entry_off_index(after).unwrap();
    assert_eq!((&before[io + 4..io + 12], &before[io + 12..io + 21]), (&after[io + 4..io + 12], &[0u8; 9][..]), "before: [createdMs][0][0]");
    assert_eq!((u64::from_be_bytes(after[io + 12..io + 20].try_into().unwrap()), after[io + 20]), (now.max(1), 1), "after: resultTime = the 060a key time, flag some");
    assert_eq!(&mv[entry_off_index(mv).unwrap() + 4..], &case.st[&key(0x0603, &[&other])][entry_off_index(mv).unwrap() + 4..], "the moved entry's tail is untouched");
    let rec = ResultRecord::dec(&ns[&result_key(&dec_id, now.max(1))]).unwrap();
    let w = &rec.winners[0];
    assert_eq!((rec.occurrence, rec.status, rec.stage, rec.origin, rec.settled_height, rec.winners.len()), (0, 2, 3, 1, height, 1));
    assert_eq!((w.entry, w.w8, w.score, w.w64a, w.w64b, w.w32), (eid, 1, i128::from(amount), now, height, 7));
    let d = DecView::parse(&ns[&key(0x0601, &[&dec_id])]).unwrap();
    assert_eq!((d.entry_count, d.ended_height, d.next_occurrence, d.due, d.status), (1, height, 1, now.max(1), 2));
    // the knobs, one at a time (a hook overrides the environment)
    let with = |f: &dyn Fn(&mut ApproveOpts)| {
        let (mut c, _) = setup(true);
        let mut a = ApproveOpts::default();
        f(&mut a);
        c.ctx.hooks.approve = Some(a);
        let (o, ns) = apply(&c.st, c.ctx.clone(), &c.hdr, c.op, &c.body);
        assert_eq!(o.status, Status::Ok, "{:?}", o.notes);
        (o, ns.unwrap())
    };
    let (_, k) = with(&|a| a.zero_0605 = Some(false));
    assert_eq!(k[&key(0x0605, &[&dec_id, &author])], W::rec(0x0605).u8(0).done(), "keep: the row stays at count 0");
    let (off, k) = with(&|a| a.off = true);
    assert!(k.keys().all(|x| x[..2] != [0x06, 0x0a]) && off.work + 18_500 == o.work, "off: no approval, no work");
    let (_, k) = with(&|a| a.settled_now = true);
    assert_eq!(ResultRecord::dec(&k[&result_key(&dec_id, now.max(1))]).unwrap().settled_height, now);
    let (_, k) = with(&|a| a.zero_words = true);
    let r = ResultRecord::dec(&k[&result_key(&dec_id, now.max(1))]).unwrap();
    assert_eq!((r.winners[0].w64a, r.winners[0].w64b, r.winners[0].w32), (0, 0, 0));
    let (_, k) = with(&|a| a.keep_ended = true);
    assert_eq!(DecView::parse(&k[&key(0x0601, &[&dec_id])]).unwrap().ended_height, 0);
    let (_, k) = with(&|a| a.occ_new = true);
    assert_eq!(ResultRecord::dec(&k[&result_key(&dec_id, now.max(1))]).unwrap().occurrence, 1);
    let (_, k) = with(&|a| a.key_now = true);
    assert!(k.contains_key(&result_key(&dec_id, now)));
    let _ = SLOT_STATUS;
}

/// Block 54,978 (rule 10, a 0x606 at credit source 1, the voter's day list not held): the Watcher holds no `cap(p)` for the voter's day, so the room test is skipped and the
/// PtdhHolder read stays (233,700 = 230,000 + 3,700). The exact path (`rating_cap` known and large) reads the same one record.
#[test]
fn a_source_1_vote_at_ptdh_without_a_held_day_list_keeps_the_holder_read() {
    let doc: Value = serde_json::from_str(include_str!("../testdata/executor_0604_0606.json")).unwrap();
    let v = doc["vectors"].as_array().unwrap().iter().find(|x| x["name"].as_str().unwrap().contains("[BIN] v history row 146")).unwrap().clone();
    let dec_id = b32(&v["input"]["tx"]["decisionId"]);
    let run = |ptdh: bool, source: u8, cap: Option<u128>| {
        let mut case = build(&v);
        case.ctx.rules.version = if ptdh { 10 } else { 8 };
        case.ctx.rules.ptdh = ptdh;
        let dk = key(0x0601, &[&dec_id]);
        let mut dv = case.st[&dk].clone();
        dv[DEC_CONFIG_AT + 1] = source;
        case.st.insert(dk, dv);
        // a real Meta day (the vector's synthetic clock gives day 0, whose cap is 0): no list of it is held
        case.st.insert(key(0x0001, &[]), W::rec(0x0001).u32(20_791).done());
        case.ctx.hooks.rating_cap = cap;
        case.ctx.hooks.cap_unchecked = cap.is_none();
        let (o, _) = apply(&case.st, case.ctx.clone(), &case.hdr, case.op, &case.body);
        assert_eq!(o.status, Status::Ok, "ptdh {ptdh} source {source} cap {cap:?}: {:?}", o.notes);
        o.work
    };
    let unknown = run(true, 1, None);
    let exact = run(true, 1, Some(u128::MAX));
    let no_ptdh = run(false, 1, None);
    assert_eq!(unknown, exact, "no held list: the holder read of the exact path (one 3,700)");
    assert_eq!(unknown, no_ptdh + 3_700, "ptdh adds the holder read over the pre-ptdh meter");
}

fn _use() { let _ = (ENTRY_OFF_AUTHOR, SLOT_ENDED_HEIGHT); }
