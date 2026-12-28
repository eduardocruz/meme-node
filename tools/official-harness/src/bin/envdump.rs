// SPDX-License-Identifier: Apache-2.0
//! Dumps what the official step-5 envelope checks (`chain_tx::envelope::check_header`, `check_signature_list`) answer for a grid of headers and signature lists under every rule version of
//! the schedule (and rule versions 18 / 19 again with the approvals gate open, called "18o" / "19o"), plus the sigWork of every key type and a few signature vectors
//! (`sig::verify_p256_tx`, `ids::key_address`, `sponsor::approval_digest`). One JSON line per (rule, op, kind): the answers of the grid in a fixed nesting order, run-length coded.
//! No keys, no state. The grid is printed on the first line, so `tests/official_envelope.rs` walks the same one (docs/TX-ENVELOPE.md).
//! Links the official `chain-tx` crate (Apache-2.0, https://github.com/6529-Collections/6529-validator, v0.31.18, commit bd0c606) as a path dependency.
use chain_tx::codes::Reject;
use chain_tx::envelope::{check_header, check_signature_list, SignedTx};
use chain_tx::header::{SigEntry, TxHeader};
use chain_tx::schedule::{decode_schedule_file, Schedule};
use chain_tx::schema::Value;

fn tok(r: Result<(), Reject>) -> String {
    match r {
        Ok(()) => "ok".into(),
        Err(e) => format!("{:x}:{:x}", e.code, e.detail),
    }
}
fn rle(v: &[String]) -> String {
    let mut out: Vec<String> = vec![];
    let mut i = 0;
    while i < v.len() {
        let mut j = i;
        while j < v.len() && v[j] == v[i] {
            j += 1;
        }
        out.push(if j - i > 1 { format!("{}*{}", v[i], j - i) } else { v[i].clone() });
        i = j;
    }
    out.join(" ")
}
fn word(a: u8) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[12..].copy_from_slice(&[a; 20]);
    w
}
const KTS: [u8; 7] = [1, 2, 3, 4, 5, 6, 24];
const SPONSORS: [&str; 4] = ["zero", "addr", "key", "bad"];
fn header(rule: u32, kt: u8, pz: u8, au: u8, fm: u8, sp: &str) -> TxHeader {
    let key_id = word(0x11);
    TxHeader {
        rule_version: rule,
        principal: if pz == 1 { [7; 32] } else { [0; 32] },
        key_type: kt,
        key_id,
        auth_ref: if au == 1 { [9; 32] } else { [0; 32] },
        nonce_lane: 0,
        nonce: 0,
        not_before: 1000,
        expires_at: 2000,
        eth_ref_number: 0,
        eth_ref_hash: [0; 32],
        fee_mode: fm,
        sponsor_ref: match sp {
            "zero" => [0; 32],
            "addr" => word(0x22),
            "key" => key_id,
            _ => [0x33; 32],
        },
        max_fee: 0,
        max_work: 1000,
        tip_per_ru: 0,
    }
}
fn tx(op: u16, ver: u16, h: TxHeader, sigs: Vec<SigEntry>) -> SignedTx {
    SignedTx { network_id: [0; 32], header: h, op_type: op, op_version: ver, body: Value::Struct(vec![Value::Bytes(vec![0x44; 20])]), signatures: sigs }
}
// the signature-entry forms: (role, key type) with the lengths the list rules want
fn entry(role: u8, kt: u8) -> SigEntry {
    let (sig, proof): (usize, Vec<u8>) = match (kt, role) {
        (1, 8) => (65, vec![0x44; 20]),
        (1, _) | (2, _) => (if kt == 1 { 65 } else { 64 }, vec![]),
        (3, 0) => (0, vec![]),
        (3, _) => (0, vec![0x44; 20]),
        (5, 8) => (64, vec![2; 33]),
        (5, _) => (64, vec![2; 33]),
        (24, 0) => (65, vec![]),
        (24, _) => (65, vec![0x44; 20]),
        _ => (64, vec![]),
    };
    SigEntry { role, key_type: kt, sig: vec![1; sig], proof }
}
const POOL: [(u8, u8); 12] = [(1, 1), (2, 1), (2, 3), (2, 5), (2, 24), (4, 1), (4, 3), (5, 1), (5, 24), (6, 5), (8, 1), (8, 5)];
const E0: [u8; 5] = [1, 2, 3, 5, 24];

fn main() {
    let p = std::env::args().nth(1).expect("usage: envdump <schedule-v1-v19.bin>");
    let net: [u8; 32] = hex::decode("f2da16732d8b1807cf341522824d9942be9c3d21def66ac1ee79610191c7dedf").unwrap().try_into().unwrap();
    let s = Schedule::new(decode_schedule_file(&std::fs::read(p).unwrap()).expect("schedule file"), net);
    let hdr_ops: [(u16, u16); 19] = [
        (0x901, 1), (0x101, 1), (0x126, 1), (0x127, 1), (0xa01, 1), (0x903, 1), (0x10d, 1), (0x10f, 1), (0x113, 1), (0x105, 2), (0x1004, 1), (0x1010, 1), (0x128, 1), (0xd01, 1), (0x140, 1), (0x1501, 1), (0x105, 1), (0x112, 1), (0x701, 1),
    ];
    let list_ops: [(u16, u16); 8] = [(0x901, 1), (0x10f, 1), (0x113, 1), (0x10d, 1), (0x105, 2), (0x126, 1), (0x1004, 1), (0x128, 1)];
    let fms_h: [u8; 5] = [0, 1, 2, 3, 4];
    let t2 = |v: &[(u16, u16)]| v.iter().map(|x| vec![x.0, x.1]).collect::<Vec<_>>();
    let pl: Vec<Vec<u8>> = POOL.iter().map(|x| vec![x.0, x.1]).collect();
    println!("{}", serde_json::json!({"grid": {"key_types": KTS, "sponsors": SPONSORS, "fee_modes": fms_h, "hdr_ops": t2(&hdr_ops), "list_ops": t2(&list_ops), "e0": E0, "pool": pl, "list_rules": [6,9,10,11,12,17,18,"18o",19,"19o",20,"20o"]}}));
    let mut labels: Vec<(String, chain_tx::rules::Rules)> = vec![];
    for i in 0..s.entries().len() {
        let r = s.rules(i).expect("rules").clone();
        let rv = s.entries()[i].rule_version;
        labels.push((rv.to_string(), r.clone()));
        if rv == 18 || rv == 19 || rv == 20 {
            let mut o = r.clone();
            o.approvals_contract = chain_tx::approvals::APPROVALS_CONTRACT;
            labels.push((format!("{rv}o"), o));
        }
    }
    for (label, rules) in &labels {
        let rv: u32 = label.trim_end_matches('o').parse().unwrap();
        for &(op, ver) in &hdr_ops {
            let mut out = vec![];
            for &kt in &KTS {
                for pz in 0..2u8 {
                    for au in 0..2u8 {
                        for &fm in &fms_h {
                            for sp in SPONSORS {
                                let t = tx(op, ver, header(rv, kt, pz, au, fm, sp), vec![]);
                                let r = std::panic::catch_unwind(|| check_header(&t, rules));
                                out.push(match r {
                                    Ok(r) => tok(r),
                                    Err(_) => "panic".into(),
                                });
                            }
                        }
                    }
                }
            }
            println!("{{\"rule\":\"{label}\",\"kind\":\"hdr\",\"op\":{op},\"ver\":{ver},\"r\":\"{}\"}}", rle(&out));
        }
        // one-at-a-time header variations (op 0x901 and WALLET_DELEGATE_SET): lane, nonce, window, eth ref, max work
        let mut out = vec![];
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
                                6 => h.key_id = word(0).map(|b| b).into_iter().enumerate().map(|(i, b)| if i == 0 { 1 } else { b }).collect::<Vec<u8>>().try_into().unwrap(),
                                _ => {}
                            }
                            let t = tx(op, ver, h, vec![]);
                            out.push(tok(check_header(&t, rules)));
                        }
                    }
                }
            }
        }
        println!("{{\"rule\":\"{label}\",\"kind\":\"var\",\"r\":\"{}\"}}", rle(&out));
        let in_list = [6u32, 9, 10, 11, 12, 17, 18, 19, 20].contains(&rv);
        if in_list {
            for &(op, ver) in &list_ops {
                let mut out = vec![];
                for &e0 in &E0 {
                    let mut lists: Vec<Vec<SigEntry>> = vec![vec![entry(0, e0)]];
                    for &(r1, k1) in &POOL {
                        lists.push(vec![entry(0, e0), entry(r1, k1)]);
                    }
                    for &(r1, k1) in &POOL {
                        for &(r2, k2) in &POOL {
                            lists.push(vec![entry(0, e0), entry(r1, k1), entry(r2, k2)]);
                        }
                    }
                    for fm in [2u8, 3] {
                        for pz in 0..2u8 {
                            for l in &lists {
                                let t = tx(op, ver, header(rv, e0, pz, (e0 == 2) as u8, fm, if fm == 2 { "addr" } else { "zero" }), l.clone());
                                let r = std::panic::catch_unwind(|| check_signature_list(&t, rules));
                                out.push(match r {
                                    Ok(r) => tok(r),
                                    Err(_) => "panic".into(),
                                });
                            }
                        }
                    }
                }
                println!("{{\"rule\":\"{label}\",\"kind\":\"list\",\"op\":{op},\"ver\":{ver},\"r\":\"{}\"}}", rle(&out));
            }
        }
    }
    // sigWork of every key type; p256 vectors
    let sw: Vec<String> = (0u8..=30).map(|k| chain_tx::work::sig_work(k).map_or("null".into(), |w| w.to_string())).collect();
    println!("{{\"kind\":\"sigwork\",\"v\":[{}]}}", sw.join(","));
    let nid = [0x25u8; 32];
    for (t, f) in [([0x11u8; 32], 100u128), ([0x12; 32], 0), ([0xab; 32], u128::MAX)] {
        println!("{{\"kind\":\"approval\",\"network\":\"{}\",\"txid\":\"{}\",\"max_fee\":\"{f}\",\"digest\":\"{}\"}}", hex::encode(nid), hex::encode(t), hex::encode(chain_tx::sponsor::approval_digest(&nid, &t, f)));
    }
    println!("{{\"kind\":\"domain\",\"network\":\"{}\",\"sep\":\"{}\"}}", hex::encode(nid), hex::encode(chain_tx::envelope::domain_separator(&nid)));
    let q = [2u8; 33];
    println!("{{\"kind\":\"key_address\",\"kt\":5,\"q\":\"{}\",\"addr\":\"{}\"}}", hex::encode(q), hex::encode(chain_tx::ids::key_address(5, &q)));
}
