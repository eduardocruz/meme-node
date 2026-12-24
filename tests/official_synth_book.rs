//! Synthetic differential: our pTDH grant bookkeeping (`ptdh_book`) against the official `ptdh::book` / `ptdh::end` / `ptdh::mask` on MADE-UP state
//! (`tools/official-harness/src/bin/synthbook.rs` -> `data/official-synth-book.json`). "matches answer key (synthetic)": no real block exercises these paths
//! (no pTDH record exists on the chain we hold), so this is NOT "verified on real blocks".
use meme_node::predict_sys::Ov;
use meme_node::ptdh_book as b;
use meme_node::state_predict::View;
use serde_json::Value;
use std::collections::BTreeMap;

struct Mem(BTreeMap<Vec<u8>, Vec<u8>>);
impl View for Mem {
    fn get(&self, k: &[u8]) -> Option<Vec<u8>> { self.0.get(k).cloned() }
    fn scan(&self, pre: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> { self.0.range(pre.to_vec()..).take_while(|(k, _)| k.starts_with(pre)).map(|(k, v)| (k.clone(), v.clone())).collect() }
}
fn pairs(v: &Value) -> Vec<(Vec<u8>, Option<Vec<u8>>)> {
    v.as_array().unwrap().iter().map(|e| (hex::decode(e[0].as_str().unwrap()).unwrap(), e[1].as_str().map(|s| hex::decode(s).unwrap()))).collect()
}
fn gid(n: u64) -> [u8; 32] { [0xa0 + n as u8; 32] }
fn ident(n: u64) -> [u8; 32] { [0x10 + n as u8; 32] }
fn wallet(n: u64) -> [u8; 20] { [0x20 + n as u8; 20] }

fn ended(e: b::Ended) -> String { format!("{e:?}") }
fn run(ov: &mut Ov, op: &Value) -> String {
    let n = |k: &str| op[k].as_u64().unwrap_or(0);
    let err = |_| "error".to_string();
    match op["op"].as_str().unwrap() {
        "end" => b::end(ov, &gid(n("id")), n("m") as u32).map(ended).unwrap_or_else(|_| "error".into()),
        "cut" => match b::cut(ov, &gid(n("id")), n("cut"), n("day") as u32, n("m") as u32) {
            Ok(None) => "None".into(),
            Ok(Some(e)) => format!("Some({e:?})"),
            Err(_) => "error".into(),
        },
        "end_votes" => match b::end_votes(ov, &gid(n("id")), n("m") as u32) {
            Ok(b::LentOutcome::Ended(e)) => format!("Ended({e:?})"),
            Ok(o) => format!("{o:?}"),
            Err(_) => "error".into(),
        },
        "activate" => b::activate(ov, &gid(n("id"))).map(|_| "()".to_string()).unwrap_or_else(err),
        "release" => b::release(ov, &gid(n("id"))).map(|x| x.to_string()).unwrap_or_else(err),
        "revoke" => b::end_as_revoke(ov, &gid(n("id"))).map(|r| format!("{:?} k={} rq={}", r.ended, r.narrow_keys, r.release_queued)).unwrap_or_else(err),
        "grant_at" => match b::end_grant_at(ov, &ident(n("g")), n("i") as u32) {
            Ok(b::Step::Ended(r)) => format!("Ended({:?} k={} rq={})", r.ended, r.narrow_keys, r.release_queued),
            Ok(s) => format!("{s:?}"),
            Err(_) => "error".into(),
        },
        "in_keys_changed" => {
            let kind = n("kind") as u8;
            let id = if kind == 2 { let mut w = [0u8; 32]; w[12..].copy_from_slice(&wallet(n("w"))); w } else { ident(n("w")) };
            b::in_keys_changed(ov, kind, &id, op["nonzero"].as_bool().unwrap()).map(|_| "()".to_string()).unwrap_or_else(err)
        }
        "cooldown" | "queue_add" => {
            let it = meme_node::block_end::queue::Item { kind: 0x0f32, due_time: n("due"), object_ref: [0; 32], data: op["handle"].as_str().unwrap().as_bytes().to_vec() };
            if op["op"] == "cooldown" {
                let rule = if op["extras"].as_bool().unwrap() { 10 } else { 9 };
                meme_node::block_end::expiry::run_item(ov, &it, n("now"), rule).map(|_| "()".to_string()).unwrap_or_else(|_| "error".into())
            } else {
                meme_node::block_end::queue::add(ov, 1, n("now"), &it).map(|(b, s)| format!("{b}:{s}")).unwrap_or_else(|_| "error".into())
            }
        }
        "queue_run" => {
            let rule = if op["extras"].as_bool().unwrap() { 10 } else { 9 };
            match meme_node::block_end::expiry::run(ov, n("now"), rule, n("max"), n("budget")) {
                Ok(r) => r.ran.iter().map(|(b, s)| format!("{b}:{s}")).collect::<Vec<_>>().join(","),
                Err(_) => "error".into(),
            }
        }
        "settle" => match meme_node::ptdh_sys::settle_step(ov, n("budget"), n("max") as usize) {
            Ok(r) => {
                use meme_node::ptdh_sys::SettleUnit::*;
                let names: Vec<&str> = r.units.iter().map(|u| match u { Activated => "activate", Released => "release", ReleasedDeleted => "release+delete", Skipped => "settleSkip" }).collect();
                format!("{}:{}", r.used, names.join(","))
            }
            Err(_) => "error".into(),
        },
        o => panic!("op {o}"),
    }
}

#[test]
fn our_grant_bookkeeping_equals_the_official_functions_on_made_up_state() {
    let d: Value = serde_json::from_str(include_str!("../data/official-synth-book.json")).unwrap();
    let mut n = 0;
    for sc in d["scenarios"].as_array().unwrap() {
        let name = sc["name"].as_str().unwrap();
        let base: BTreeMap<Vec<u8>, Vec<u8>> = pairs(&sc["base"]).into_iter().filter_map(|(k, v)| v.map(|v| (k, v))).collect();
        let mem = Mem(base.clone());
        let mut ov = Ov { prior: &mem, m: Default::default() };
        for (i, op) in sc["ops"].as_array().unwrap().iter().enumerate() {
            let want = sc["results"][i].as_str().unwrap();
            assert_eq!(run(&mut ov, op), want, "{name}: op {i} {op}");
        }
        let norm = |w: Vec<(Vec<u8>, Option<Vec<u8>>)>| -> BTreeMap<Vec<u8>, Option<Vec<u8>>> { w.into_iter().filter(|(k, v)| base.get(k) != v.as_ref()).collect() };
        let ours = norm(ov.m.iter().map(|(k, v)| (k.clone(), v.clone())).collect());
        let theirs = norm(pairs(&sc["writes"]));
        assert_eq!(ours, theirs, "{name}: writes");
        assert!(name.contains("not yet due") || name.contains("waits") || !theirs.is_empty(), "{name}: a scenario that writes nothing proves nothing");
        n += 1;
    }
    assert_eq!(n, 31, "scenarios");
}

/// The merge's P65 walk (`merge_ratings`, stage 3 at `matter` 1): the units take index `min(next, grantsOut) - 1` down to 0, each priced at the official P65 unit; the state it leaves is the official one.
#[test]
fn the_merge_walk_leaves_the_official_state_and_prices() {
    use meme_node::exec::h1xx::MergeWork;
    use meme_node::merge_ratings::{next_unit_in, Ctx, Stats, PRICE_P65, P65_WEIGHT};
    let d: Value = serde_json::from_str(include_str!("../data/official-synth-book.json")).unwrap();
    for p in d["p65"].as_array().unwrap() {
        assert_eq!((p["unit"].as_u64().unwrap(), p["weight"].as_u64().unwrap()), (PRICE_P65, P65_WEIGHT), "rule {}", p["rule"]);
        assert_eq!((p["room"].as_u64().unwrap(), p["step_room"].as_u64().unwrap()), (PRICE_P65 + 800 * 50, PRICE_P65 + 800 * 50 + 7_550), "rule {}", p["rule"]);
    }
    let sc = d["scenarios"].as_array().unwrap().iter().find(|s| s["name"] == "merge walk").unwrap();
    let base: BTreeMap<Vec<u8>, Vec<u8>> = pairs(&sc["base"]).into_iter().filter_map(|(k, v)| v.map(|v| (k, v))).collect();
    let mut m = base.clone();
    let mut mw = MergeWork { from: ident(1), into: ident(9), day: 0, stage: 3, matter: 1, next: 4, due_place: 0, merge_id: [0; 32], unit_fee: 0, units_paid: 0, payer: [0; 20], asset: [0; 32] };
    let cx = Ctx { seat: false, ptdh: true, height: 1, now_ms: 0, devices: false };
    let mut units = 0;
    while mw.stage == 3 {
        assert_eq!(next_unit_in(&mut m, &mut mw, &mut Stats::default(), &cx), Ok(Some(PRICE_P65)));
        units += 1;
    }
    assert_eq!((units, mw.stage, mw.matter, mw.next), (4, 4, 1, 0));
    let mut want = base;
    for (k, v) in pairs(&sc["writes"]) {
        match v { Some(v) => { want.insert(k, v); } None => { want.remove(&k); } }
    }
    assert_eq!(m, want);
}

/// The item prices of HANDLE_COOLDOWN_END and the identity extras, at every schedule entry of the release: ours are the official table's.
#[test]
fn the_cooldown_item_costs_and_extras_equal_the_official_table() {
    let d: Value = serde_json::from_str(include_str!("../data/official-synth-book.json")).unwrap();
    let rows = d["cooldown"].as_array().unwrap();
    assert_eq!(rows.len(), 19);
    for r in rows {
        let rule = r["rule"].as_u64().unwrap() as u32;
        if rule < 6 { continue; } // the queue run is modelled from the native rule sets only
        let it = meme_node::block_end::queue::Item { kind: 0x0f32, due_time: 1, object_ref: [0; 32], data: b"x".to_vec() };
        let ours = meme_node::block_end::expiry::item_cost(&it, rule).unwrap();
        let theirs = r["item"].as_u64().unwrap() + if r["extras"].as_bool().unwrap() { r["read"].as_u64().unwrap() } else { 0 };
        assert_eq!(ours, theirs, "rule {rule}");
        assert_eq!(meme_node::block_end::expiry::extras(rule), r["extras"].as_bool().unwrap(), "rule {rule}");
    }
}

/// The unit prices of the pTDH system work (`ptdh_sys`) equal the official `work::ptdh` at rule 10's table, for 0 to 8 narrow keys, wallet grantee or not.
#[test]
fn the_ptdh_unit_prices_equal_the_official_table() {
    use meme_node::ptdh_sys::{activation, block_start, end, release, skip};
    let d: Value = serde_json::from_str(include_str!("../data/official-synth-book.json")).unwrap();
    let mut n = 0;
    for r in d["ptdh_prices"].as_array().unwrap() {
        if let Some(k) = r["k"].as_u64() {
            let w = r["wallet"].as_bool().unwrap();
            assert_eq!(activation(k, w).price(), r["activation"].as_u64().unwrap(), "activation k {k} wallet {w}");
            assert_eq!(end(k, w).price(), r["end"].as_u64().unwrap(), "end k {k} wallet {w}");
            assert_eq!(release(k).price(), r["release"].as_u64().unwrap(), "release k {k}");
            n += 1;
        } else {
            assert_eq!((block_start().price(), skip().price()), (r["block_start"].as_u64().unwrap(), r["skip"].as_u64().unwrap()));
        }
    }
    assert_eq!(n, 18);
}
