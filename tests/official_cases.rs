//! Handlers against the OFFICIAL handlers on made-up inputs (docs/OFFICIAL-CASES.md).
//!
//! `data/official-op-cases.json.gz` is written by `tools/official-harness/src/bin/opcase.rs`: each line is a small synthetic state (hex rows), one signed transaction of one op, a rule version of the release
//! schedule, and the OFFICIAL answer (`chain_exec::tx::admit_signed_at` then `execute_signed`): rejected at step 6 with code and detail, or executed with its result, the meter's opWork, the handler's
//! new state bytes and the rows the handler changed (the envelope's nonce and Receivable rows left out). This test replays every line through `meme_node::exec::run::apply` and compares all of it.
//! "matches the answer key (synthetic)" means exactly this: no real block holds these cases. `OFFICIAL_CASES_REPORT=1` prints every difference.
use meme_node::exec::check::Hdr;
use meme_node::exec::rec::*;
use meme_node::exec::run::apply;
use meme_node::exec::*;
use meme_node::hash::{unhex, B32};
use meme_node::opschema::decode_tx;
use meme_node::tx::parse_tx;
use serde_json::Value;
use std::collections::BTreeMap;
use std::io::Read;

type Store = BTreeMap<Vec<u8>, Vec<u8>>;

fn lines() -> Vec<Value> {
    let raw = std::fs::read("data/official-op-cases.json.gz").unwrap();
    let mut s = String::new();
    flate2::read::GzDecoder::new(&raw[..]).read_to_string(&mut s).unwrap();
    s.lines().map(|l| serde_json::from_str(l).unwrap()).collect()
}
fn h(v: &Value) -> Vec<u8> { unhex(v.as_str().unwrap()).unwrap() }
fn recover(s: &meme_node::tx::SignedTx, id: &B32) -> Addr {
    use k256::ecdsa::{RecoveryId, Signature as Sig, VerifyingKey};
    let g = s.signatures.iter().find(|x| x.sig.len() == 65).unwrap();
    let v = if g.sig[64] >= 27 { g.sig[64] - 27 } else { g.sig[64] };
    let vk = VerifyingKey::recover_from_prehash(id, &Sig::from_slice(&g.sig[..64]).unwrap(), RecoveryId::from_byte(v).unwrap()).unwrap();
    let hh = meme_node::hash::k(&[&vk.to_sec1_point(false).as_bytes()[1..]]);
    hh[12..].try_into().unwrap()
}
/// Rows the envelope writes whatever the op (the nonce and the signer's Receivable): not the handler's.
fn envelope_row(k: &[u8]) -> bool { k.starts_with(&[0x02, 0x02]) || k.starts_with(&[0x09, 0x04]) }

/// NFT cases at rules 19 and 20 whose body uses a value only the official step 6 admits.
const GAPS: usize = 7;

#[test]
fn handlers_match_the_official_ones_on_synthetic_cases() {
    let report = std::env::var("OFFICIAL_CASES_REPORT").is_ok();
    let (mut bad, mut n, mut gaps) = (vec![], 0, 0);
    for c in lines() {
        n += 1;
        let name = c["name"].as_str().unwrap().to_string();
        let tx = h(&c["tx"]);
        let (d, s) = (decode_tx(&tx).unwrap(), parse_tx(&tx).unwrap());
        let mut before = Store::new();
        for kv in c["state"].as_array().unwrap() { before.insert(h(&kv[0]), h(&kv[1])); }
        let rule = c["rule"].as_u64().unwrap() as u32;
        let mut rules = Rules::chain(rule);
        rules.asset = h(&c["currency"]).try_into().unwrap();
        let mut ctx = Ctx::new(rules);
        ctx.height = c["height"].as_u64().unwrap();
        ctx.now_ms = c["now_ms"].as_u64().unwrap();
        ctx.tx_id = d.tx_id;
        ctx.principal = s.env.principal;
        ctx.actor = recover(&s, &d.tx_id);
        ctx.actor_tag = if s.env.principal == Z32 { 0 } else { 1 };
        ctx.key_id = s.env.key_id;
        ctx.max_work = s.env.max_work;
        ctx.sig_work = 0;
        // PTDH_GRANT: cap(g) as the official handler computed it from the case's TDH day lists (the executor has no such lists)
        if let Some(cap) = c.get("cap").and_then(|v| v.as_str()) { ctx.hooks.rating_cap = Some(cap.parse().unwrap()); }
        let hdr = Hdr { principal: s.env.principal, key_id: s.env.key_id, auth_ref: s.env.auth_ref, not_before: s.env.not_before };
        let (o, after) = apply(&before, ctx.clone(), &hdr, d.op_type, &d.body);
        // the prefetch list of the routed ops (`exec::later::wants`, what `tx_exec` hands `apply`): the same answer and the same writes from a store that holds only the listed keys
        if meme_node::exec::later::OPS.contains(&d.op_type) && !matches!(c["answer"]["kind"].as_str(), Some("reject" | "inadmissible")) {
            let get = |k: &[u8]| before.get(k).cloned();
            let scan = |p: &[u8]| before.range(p.to_vec()..).take_while(|(k, _)| k.starts_with(p)).map(|(k, v)| (k.clone(), v.clone())).collect::<Vec<_>>();
            let qn = |q: u8, due: u64| {
                let head = before.get(&key(0x1101, &[&[q]])).and_then(|v| (v.len() == 28).then(|| u64::from_be_bytes(v[4..12].try_into().unwrap())));
                let day = |ms: u64| ms / 86_400_000;
                let mut out = vec![key(0x1101, &[&[q]])];
                for hb in [head.unwrap_or(day(ctx.now_ms)), day(ctx.now_ms)] { out.push(key(0x1104, &[&[q], &hb.max(day(due)).to_be_bytes()])); }
                out
            };
            let q1 = |due: u64| qn(1, due);
            let mut w = meme_node::exec::later::wants(d.op_type, &get, &scan, &s.env.principal, &meme_node::exec::Body(&d.body), &d.tx_id, &ctx.rules.asset, &ctx.actor, &q1);
            // `tx_exec` adds the market queue's keys of an ORDER_CREATE (ORDER_END at `expiresMs`)
            if d.op_type == 0x140c { w.extend(qn(4, meme_node::exec::Body(&d.body).u("expiresMs") as u64)); }
            let mini: Store = w.iter().filter_map(|k| before.get(k).map(|v| (k.clone(), v.clone()))).collect();
            let (o2, after2) = apply(&mini, ctx.clone(), &hdr, d.op_type, &d.body);
            if (&o.status, o.work, o.growth) != (&o2.status, o2.work, o2.growth) || o.writes != o2.writes { bad.push((name.clone(), vec![format!("prefetch list misses a key: full {:?} work {} vs listed {:?} work {}", o.status, o.work, o2.status, o2.work)])); }
            let _ = after2;
        }
        let a = &c["answer"];
        let mut diffs: Vec<String> = vec![];
        match a["kind"].as_str().unwrap() {
            "reject" | "inadmissible" => {
                let want = (a["code"].as_u64().unwrap() as u16, a["detail"].as_u64().unwrap() as u32);
                if o.status != Status::CheckReject(want.0, want.1) { diffs.push(format!("status {:?}, official rejects {want:x?}", o.status)); }
            }
            _ => {
                let (code, detail) = (a["code"].as_u64().unwrap() as u16, a["detail"].as_u64().unwrap() as u32);
                let want = if code == 0 { Status::Ok } else { Status::Fail(code, detail) };
                if o.status != want { diffs.push(format!("status {:?}, official {want:?} (notes {:?})", o.status, o.notes)); }
                else {
                    if o.work != a["op_work"].as_u64().unwrap() { diffs.push(format!("work {} vs official opWork {}", o.work, a["op_work"])); }
                    if code == 0 {
                        if o.growth != a["handler_bytes"].as_u64().unwrap() { diffs.push(format!("growth {} vs official handler bytes {}", o.growth, a["handler_bytes"])); }
                        let after = after.unwrap();
                        let mut want_rows: BTreeMap<Vec<u8>, Option<Vec<u8>>> = BTreeMap::new();
                        for kv in a["changed"].as_array().unwrap() {
                            let k = h(&kv[0]);
                            if !envelope_row(&k) { want_rows.insert(k, if kv[1].is_null() { None } else { Some(h(&kv[1])) }); }
                        }
                        let mut got: BTreeMap<Vec<u8>, Option<Vec<u8>>> = BTreeMap::new();
                        for (k, v) in &after { if before.get(k) != Some(v) { got.insert(k.clone(), Some(v.clone())); } }
                        for k in before.keys() { if !after.contains_key(k) { got.insert(k.clone(), None); } }
                        for (k, v) in &want_rows { match got.get(k) { None => diffs.push(format!("official row {} missing here", hex(k))), Some(g) if g != v => diffs.push(format!("row {} differs: ours {:?} official {:?}", hex(k), g.as_ref().map(|x| hex(x)), v.as_ref().map(|x| hex(x)))), _ => {} } }
                        for k in got.keys() { if !want_rows.contains_key(k) { diffs.push(format!("our row {} is not in the official diff", hex(k))); } }
                    }
                }
            }
        }
        // from rule 19 the official step 6 admits more NFT values: our refusal there is a named gap (`tx_exec` reports the block as unsupported), counted below
        if !diffs.is_empty() && rule >= 19 && (0x1405..=0x1413).contains(&d.op_type) && matches!(o.status, Status::CheckReject(..)) { gaps += 1; continue; }
        if !diffs.is_empty() { bad.push((name, diffs)); }
    }
    let mut kinds: BTreeMap<String, usize> = BTreeMap::new();
    for c in lines() { let a = &c["answer"]; *kinds.entry(format!("{} op 0x{:x} code 0x{:x}", a["kind"].as_str().unwrap(), c["op"].as_u64().unwrap(), a["code"].as_u64().unwrap())).or_default() += 1; }
    if report { eprintln!("{n} cases: {kinds:?}"); }
    if report { for (n, d) in &bad { eprintln!("{n}:\n  {}", d.join("\n  ")); } }
    assert!(n > 0, "no cases");
    assert_eq!(gaps, GAPS, "step-6 refusals of values opened since rule 19");
    assert!(bad.is_empty(), "{} of {n} synthetic cases differ from the official handlers (OFFICIAL_CASES_REPORT=1 lists them); first: {:?}", bad.len(), bad.first());
}
fn hex(b: &[u8]) -> String { meme_node::hash::hex0x(b) }
