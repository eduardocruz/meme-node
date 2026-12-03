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
use meme_node::exec::series::{DEC_BASE_LEN, DEC_CONFIG_AT, SLOT_DUE, SLOT_ENDED_HEIGHT, SLOT_ENTRY_COUNT, SLOT_PHASE};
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
    ctx.hooks.walk_retry = inp.get("hooks").and_then(|h| h.get("walk_retry")).and_then(|x| x.as_bool()).unwrap_or(false);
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
                    let t = pre.get("history_times").and_then(|a| a.get(h as usize)).and_then(|x| x.as_u64()).unwrap_or(u64::MAX);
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
                    let id: [u8; 32] = if slot == vi { eid } else if slot + 1 == b.f1 && last_id.is_some() { last_id.unwrap() } else { [slot as u8 + 0xa0; 32] };
                    st.insert(vote_at_key(&principal, &dec_id, slot), W::rec(0x060e).raw(&id).done());
                    // optional `pre.listed_active`: {"<slot>": active byte} makes the listed vote's entry exist with that active byte (the walk reads it)
                    if let Some(a) = pre.get("listed_active").and_then(|m| m.get(slot.to_string())).and_then(|x| x.as_u64()) {
                        st.insert(key(0x0603, &[&id]), entry_val(&dec_id, &[0x98; 32], &serde_json::json!({"active": a}), slot));
                    }
                    if slot != vi { st.insert(vote_key(&principal, &dec_id, &id), W::rec(0x0607).u64(1).u64(1).u32(slot).done()); }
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
        assert_eq!(tohex(&canon(&w.key)), tohex(&canon(&hx(&e["key"]))), "{name}: write {n} key");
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
    // default off: the named Gap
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

const PROPOSED: &str = "docs/conformance-proposed/executor_prune_walk.json";

/// Run the proposed vectors (static model, unverified) through the same translator and checks as the spec vectors.
#[test]
fn the_proposed_prune_and_walk_vectors_replay() {
    let doc: Value = serde_json::from_str(&std::fs::read_to_string(PROPOSED).unwrap()).unwrap();
    let vs = doc["vectors"].as_array().unwrap();
    assert_eq!(vs.len(), 6);
    for v in vs {
        assert_eq!(v["source"], "static-model, unverified");
        assert!(run_tx(v).is_none());
    }
}

/// Regenerates the proposed vectors: `GEN_PROPOSED=1 cargo test --release --test decision_exec -- --ignored gen_proposed`. The expected side is this executor's output, so the file is a model, not data.
#[test]
#[ignore]
fn gen_proposed() {
    if std::env::var("GEN_PROPOSED").is_err() { return; }
    let doc: Value = serde_json::from_str(include_str!("../testdata/executor_0604_0606.json")).unwrap();
    let find = |n: &str| doc["vectors"].as_array().unwrap().iter().find(|x| x["name"].as_str().unwrap().contains(n)).unwrap().clone();
    let hist = find("[BIN] v history row 146");
    let limit = find("votes limit 0x260d pays the credit reads");
    let mut out = vec![];
    let mut mk = |name: &str, why: &str, mut base: Value, patch: &dyn Fn(&mut Value), reads: u64, extra: u64| {
        patch(&mut base);
        base["name"] = name.into();
        base["source"] = "static-model, unverified".into();
        base["evidence"] = "static-model".into();
        base["why"] = why.into();
        let case = build(&base);
        let (o, ns) = apply(&case.st, case.ctx.clone(), &case.hdr, case.op, &case.body);
        let (code, detail) = match &o.status { Status::Ok => (0, 0), Status::Fail(c, d) => (*c as u64, *d as u64), s => panic!("{name}: {s:?}") };
        let base_work = base_op_work(case.op, 8).unwrap();
        assert_eq!(o.work - base_work - extra, reads * 3_700, "{name}");
        let ns = ns.unwrap_or_default();
        let env = if base["input"]["tx"]["nonce"] == 0 { 146 } else { 0 };
        let mut writes = vec![];
        for w in &o.writes {
            let fam = tohex(&w.key[..2]);
            let mut e = serde_json::json!({"fam": fam, "key": tohex(&w.key), "op": if w.removed { "del" } else { "put" }, "value": Value::Null, "fields": {}});
            if !w.removed {
                let val = &ns[&w.key];
                if fam == "0603" {
                    let ev = EntryView::parse(val).unwrap();
                    e["fields"] = serde_json::json!({"total": ev.total as i64, "integral": ev.integral as i64, "lastTime": ev.last_time, "hist_start": ev.hist_start, "hist_count": ev.hist_count});
                } else { e["value"] = tohex(val).into(); }
            }
            writes.push(e);
        }
        let mut exp = serde_json::json!({"code": code, "detail": detail, "reads": reads, "new_bytes": o.growth, "ru": 90_000 + o.work + 50 * (o.growth + env), "writes": writes});
        if extra != 0 { exp["extra_work"] = extra.into(); }
        base["expected"] = exp;
        out.push(base);
    };
    let times = |a: &[u64]| serde_json::json!(a);
    let hh = |v: &mut Value, n: u64, t: &[u64]| { v["input"]["pre"]["entry"]["hist_count"] = n.into(); v["input"]["pre"]["history_times"] = times(t); };
    mk("PROP prune: two old rows, both pass", "hist_count 4, row times 1,2,3,4 all < due - timeLock (1e15): pass 1 deletes row 0, pass 2 deletes row 1, never a third; hist_start 2; the deletes add no work and no new bytes; then 0604[4] is put and hist_count 5 (BIN entry::prune 0x1033c9150)", hist.clone(), &|v| hh(v, 4, &[1, 2, 3, 4]), 3, 0);
    mk("PROP prune: second pass stops at a row that is not old", "row times 1,2,1e15,1e15: pass 1 (row 1 t=2 < limit) deletes row 0; pass 2 reads row 2 (t = 1e15 = limit, not <) and stops; hist_start 1", hist.clone(), &|v| hh(v, 4, &[1, 2, 1_000_000_000_000_000, 1_000_000_000_000_000]), 3, 0);
    mk("PROP prune: row start+1 exactly at the limit is kept", "row 1 time == due - timeLock: the test is strictly less, nothing is deleted, hist_start 0", hist.clone(), &|v| hh(v, 4, &[1, 1_000_000_000_000_000, 1_000_000_000_000_000, 1_000_000_000_000_000]), 3, 0);
    let walk = |v: &mut Value, ended: u64| { v["input"]["pre"]["decision"]["ended_height"] = ended.into(); v["input"]["pre"]["listed_active"] = serde_json::json!({"0": 3}); v["input"]["hooks"] = serde_json::json!({"walk_retry": true}); };
    mk("PROP walk retry: 0x260d with endedHeight > f2 releases the inactive entry's vote and casts", "maxVotesPerVoter 1, budget f1 1 f2 5, the listed vote's entry has active byte 3, endedHeight 9 >= 5: Room::test refuses 0x260d, votes::walk examines 1 and releases 1 (deletes its 0607 and 060e), sets f2 := height 100 (the whole list was covered), charge_walk = 1 x 7,900 + 1 x 12,600 = 20,500, second Room::test passes; the credit read (3 x 3,700) is paid once (BIN vote::set 0x1033c4993..0x1033c4aaa, votes::walk, charge_walk)", limit.clone(), &|v| walk(v, 9), 3, 20_500);
    mk("PROP walk retry: endedHeight == f2 passes the gate", "same as above with endedHeight 5 == f2 5: the gate is >=", limit.clone(), &|v| walk(v, 5), 3, 20_500);
    mk("PROP walk retry: endedHeight < f2 does not retry", "endedHeight 4 < f2 5: the first Room::test result stands, 0x260d detail 0, the credit reads are paid, no walk, no writes", limit.clone(), &|v| { walk(v, 4); }, 3, 0);
    let file = serde_json::json!({"area": "executor prune and walk retry", "doc": "docs/conformance-proposed/README.md", "source": "static-model, unverified", "count": out.len(), "vectors": out});
    std::fs::write(PROPOSED, serde_json::to_string_pretty(&file).unwrap() + "\n").unwrap();
}

/// Silence the unused-import lint for items the translator names only in `debug_assert`.
#[allow(dead_code)]
fn _use() { let _ = (ENTRY_OFF_AUTHOR, SLOT_ENDED_HEIGHT); }
