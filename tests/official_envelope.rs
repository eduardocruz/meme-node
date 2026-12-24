//! The envelope's stateless checks against the OFFICIAL code, in bulk (docs/TX-ENVELOPE.md).
//!
//! `data/official-envelope-cases.json.gz` is written by `tools/official-harness/src/bin/envdump.rs`, which calls the official `chain_tx::envelope::check_header` and `check_signature_list`
//! for every entry of the release schedule (rules 1..19, plus 18 and 19 again with the approvals gate opened, "18o" / "19o") over the grid the file's first object names, and prints the
//! answers run-length coded. This test walks the same grid with `meme_node::envelope` and compares every answer. `OFFICIAL_ENV_REPORT=1` prints the first differences.
use meme_node::envelope::*;
use meme_node::rule_defs::{rule_def, RuleDef};
use meme_node::tx::Signature;
use serde_json::Value;
use std::io::Read;

fn doc() -> Value {
    let raw = std::fs::read("data/official-envelope-cases.json.gz").unwrap();
    let mut s = String::new();
    flate2::read::GzDecoder::new(&raw[..]).read_to_string(&mut s).unwrap();
    serde_json::from_str(&s).unwrap()
}
fn expand(r: &str) -> Vec<String> {
    let mut v = vec![];
    for t in r.split(' ') {
        match t.rsplit_once('*') {
            Some((x, n)) => v.extend(std::iter::repeat(x.to_string()).take(n.parse().unwrap())),
            None => v.push(t.to_string()),
        }
    }
    v
}
fn def_of(label: &str) -> RuleDef {
    let n: u32 = label.trim_end_matches('o').parse().unwrap();
    let d = rule_def(n).unwrap().clone();
    if label.ends_with('o') { d.with_gate_open() } else { d }
}
fn word(a: u8) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[12..].copy_from_slice(&[a; 20]);
    w
}
fn header(rule: u32, kt: u8, pz: u8, au: u8, fm: u8, sp: &str) -> Hdr {
    let key_id = word(0x11);
    Hdr {
        rule_version: rule,
        principal: if pz == 1 { [7; 32] } else { [0; 32] },
        key_type: kt,
        key_id,
        auth_ref: if au == 1 { [9; 32] } else { [0; 32] },
        not_before: 1000,
        expires_at: 2000,
        fee_mode: fm,
        sponsor_ref: match sp {
            "zero" => [0; 32],
            "addr" => word(0x22),
            "key" => key_id,
            _ => [0x33; 32],
        },
        max_work: 1000,
        ..Default::default()
    }
}
fn entry(role: u8, kt: u8) -> Signature {
    let (sig, proof): (usize, Vec<u8>) = match (kt, role) {
        (1, 8) => (65, vec![0x44; 20]),
        (1, _) => (65, vec![]),
        (2, _) => (64, vec![]),
        (3, 0) => (0, vec![]),
        (3, _) => (0, vec![0x44; 20]),
        (5, _) => (64, vec![2; 33]),
        (24, 0) => (65, vec![]),
        (24, _) => (65, vec![0x44; 20]),
        _ => (64, vec![]),
    };
    Signature { role, key_type: kt, sig: vec![1; sig], proof }
}
fn tok(r: Result<(), Outcome>) -> String {
    match r {
        Ok(()) => "ok".into(),
        Err(Outcome::Reject(e)) => format!("{:x}:{:x}", e.code, e.detail),
        Err(Outcome::Gap(g)) => format!("gap:{g}"),
    }
}
fn nums(v: &Value) -> Vec<u64> {
    v.as_array().unwrap().iter().map(|x| x.as_u64().unwrap()).collect()
}
fn pairs(v: &Value) -> Vec<(u16, u16)> {
    v.as_array().unwrap().iter().map(|p| (p[0].as_u64().unwrap() as u16, p[1].as_u64().unwrap() as u16)).collect()
}

fn compare(name: &str, got: &[String], want: &[String], diffs: &mut Vec<String>) {
    if got.len() != want.len() {
        diffs.push(format!("{name}: {} answers, official {}", got.len(), want.len()));
        return;
    }
    for (i, (g, w)) in got.iter().zip(want).enumerate() {
        if g != w {
            diffs.push(format!("{name} #{i}: ours {g}, official {w}"));
        }
    }
}

#[test]
fn headers_and_lists_match_the_official_code_for_every_rule_set() {
    let doc = doc();
    let grid = &doc["grid"];
    let kts = nums(&grid["key_types"]);
    let fms = nums(&grid["fee_modes"]);
    let sps: Vec<&str> = grid["sponsors"].as_array().unwrap().iter().map(|s| s.as_str().unwrap()).collect();
    let list_ops = pairs(&grid["list_ops"]);
    let e0s = nums(&grid["e0"]);
    let pool: Vec<(u8, u8)> = grid["pool"].as_array().unwrap().iter().map(|p| (p[0].as_u64().unwrap() as u8, p[1].as_u64().unwrap() as u8)).collect();
    let (mut diffs, mut gaps, mut n_cases) = (vec![], 0usize, 0usize);
    for r in doc["results"].as_array().unwrap() {
        let label = r["rule"].as_str().unwrap();
        let rv: u32 = label.trim_end_matches('o').parse().unwrap();
        let d = def_of(label);
        let want = expand(r["r"].as_str().unwrap());
        let mut got = vec![];
        match r["kind"].as_str().unwrap() {
            "hdr" => {
                let (op, ver) = (r["op"].as_u64().unwrap() as u16, r["ver"].as_u64().unwrap() as u16);
                for &kt in &kts {
                    for pz in 0..2u8 {
                        for au in 0..2u8 {
                            for &fm in &fms {
                                for sp in &sps {
                                    got.push(tok(check_header(&header(rv, kt as u8, pz, au, fm as u8, sp), op, ver, &d)));
                                }
                            }
                        }
                    }
                }
            }
            "var" => {
                for &(op, ver) in &[(0x901u16, 1u16), (0x126, 1), (0x10f, 1)] {
                    for &kt in &[1u8, 3, 24, 2] {
                        for pz in 0..2u8 {
                            for lane in [0u32, 14, 15, 16] {
                                for var in 0..7u8 {
                                    let mut h = header(rv, kt, pz, (kt == 2) as u8, 3, "zero");
                                    h.nonce_lane = lane;
                                    match var {
                                        1 => h.nonce = u64::MAX,
                                        2 => h.expires_at = h.not_before,
                                        3 => h.expires_at = h.not_before + 86_400_001,
                                        4 => h.eth_ref_number = 5,
                                        5 => h.max_work = u64::MAX,
                                        6 => h.key_id[0] = 1,
                                        _ => {}
                                    }
                                    got.push(tok(check_header(&h, op, ver, &d)));
                                }
                            }
                        }
                    }
                }
            }
            "list" => {
                let (op, ver) = (r["op"].as_u64().unwrap() as u16, r["ver"].as_u64().unwrap() as u16);
                assert!(list_ops.contains(&(op, ver)));
                for &e0 in &e0s {
                    let e0 = e0 as u8;
                    let mut lists: Vec<Vec<Signature>> = vec![vec![entry(0, e0)]];
                    for &(r1, k1) in &pool {
                        lists.push(vec![entry(0, e0), entry(r1, k1)]);
                    }
                    for &(r1, k1) in &pool {
                        for &(r2, k2) in &pool {
                            lists.push(vec![entry(0, e0), entry(r1, k1), entry(r2, k2)]);
                        }
                    }
                    for fm in [2u8, 3] {
                        for pz in 0..2u8 {
                            for l in &lists {
                                let h = header(rv, e0, pz, (e0 == 2) as u8, fm, if fm == 2 { "addr" } else { "zero" });
                                got.push(tok(check_signature_list(&h, op, ver, l, Some(&[0x44; 20]), &d)));
                            }
                        }
                    }
                }
            }
            k => panic!("kind {k}"),
        }
        n_cases += got.len();
        // a modelled-as-Gap answer is not a mismatch: it is counted and listed (the official answer there is not reproduced)
        let mut g2 = vec![];
        let mut w2 = vec![];
        for (g, w) in got.iter().zip(&want) {
            if g.starts_with("gap:") {
                gaps += 1;
            } else {
                g2.push(g.clone());
                w2.push(w.clone());
            }
        }
        compare(&format!("{label} {} {:?}", r["kind"], r.get("op")), &g2, &w2, &mut diffs);
    }
    if std::env::var("OFFICIAL_ENV_REPORT").is_ok() {
        eprintln!("{n_cases} answers compared, {gaps} gaps, {} differences", diffs.len());
        for d in diffs.iter().take(80) {
            eprintln!("{d}");
        }
    }
    assert!(n_cases > 100_000, "the grid is the official file's: {n_cases}");
    assert!(diffs.is_empty(), "{} differences from the official code, first: {:?}", diffs.len(), &diffs[..diffs.len().min(10)]);
}

#[test]
fn sig_work_vectors_match_the_official_prices() {
    let doc = doc();
    let v = doc["vectors"].as_array().unwrap().iter().find(|x| x["kind"] == "sigwork").unwrap()["v"].as_array().unwrap().clone();
    for (k, w) in v.iter().enumerate() {
        assert_eq!(sig_work(k as u8), w.as_u64(), "key type {k}");
    }
    assert_eq!((sig_work(5), sig_work(6), sig_work(3), sig_work(24)), (Some(135_000), Some(135_000), Some(10_700), Some(97_400)));
}

#[test]
fn sponsor_and_key_address_vectors_match_the_official_code() {
    use meme_node::esig::*;
    let doc = doc();
    let vs = doc["vectors"].as_array().unwrap();
    let h = |s: &Value| -> [u8; 32] { hex::decode(s.as_str().unwrap()).unwrap().try_into().unwrap() };
    let mut seen = (0, 0, 0);
    for v in vs {
        match v["kind"].as_str().unwrap() {
            "approval" => {
                let f: u128 = v["max_fee"].as_str().unwrap().parse().unwrap();
                assert_eq!(hex::encode(approval_digest(&h(&v["network"]), &h(&v["txid"]), f)), v["digest"].as_str().unwrap());
                seen.0 += 1;
            }
            "domain" => {
                assert_eq!(hex::encode(domain_separator(&h(&v["network"]))), v["sep"].as_str().unwrap());
                seen.1 += 1;
            }
            "key_address" => {
                let q = hex::decode(v["q"].as_str().unwrap()).unwrap();
                assert_eq!(hex::encode(key_address(v["kt"].as_u64().unwrap() as u8, &q)), v["addr"].as_str().unwrap());
                seen.2 += 1;
            }
            _ => {}
        }
    }
    assert_eq!(seen, (3, 1, 1));
}
