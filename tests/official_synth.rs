//! Synthetic differential: our pTDH row code against the official functions on MADE-UP state (`tools/official-harness/src/bin/synthdump.rs` -> `data/official-synth-ptdh.json`).
//! "matches answer key (synthetic)": no real block exercises these paths (no pTDH record exists on the chain we hold), so this is NOT "verified on real blocks".
use meme_node::predict_sys::Ov;
use meme_node::ptdh_row::{credit, room_reads, scan_cut, PRINCIPAL};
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

#[test]
fn our_ptdh_row_equals_the_official_functions_on_made_up_state() {
    let d: Value = serde_json::from_str(include_str!("../data/official-synth-ptdh.json")).unwrap();
    let (g, grant, p, wave, dec, w0) = ([0x91u8; 32], [0x92u8; 32], [0x41u8; 32], [0x77u8; 32], [0x78u8; 32], [0x55u8; 20]);
    let mut n = 0;
    for sc in d["scenarios"].as_array().unwrap() {
        let name = sc["name"].as_str().unwrap();
        let base: BTreeMap<Vec<u8>, Vec<u8>> = pairs(&sc["base"]).into_iter().filter_map(|(k, v)| v.map(|v| (k, v))).collect();
        let mem = Mem(base.clone());
        let mut ov = Ov { prior: &mem, m: Default::default() };
        let res = &sc["result"];
        if let Some(rest) = name.strip_prefix("scan_cut matter ") {
            let m: u8 = rest[..1].parse().unwrap();
            let (via, cut) = if rest.contains("session key") { ([0x6au8; 32], 150) } else if rest.contains("wallet rating") { ([0u8; 32], 150) } else if rest.contains("cut all") { (grant, 400) } else { (grant, 150) };
            assert_eq!(scan_cut(&mut ov, &g, m, &via, cut).unwrap(), res.as_bool().unwrap(), "{name}");
        } else if name.starts_with("credit") {
            let t: u128 = res["t"].as_str().unwrap().parse().unwrap();
            let need: u128 = res["need"].as_str().unwrap().parse().unwrap();
            let want: u128 = res["credit"].as_str().unwrap().parse().unwrap();
            assert_eq!(credit(&ov, &p, &[w0], &wave, &dec, t, need).unwrap(), want, "{name}");
        } else if name.starts_with("room_reads") {
            assert_eq!(room_reads(&ov, &p).unwrap(), res.as_u64().unwrap(), "{name}");
        } else {
            panic!("unknown scenario {name}");
        }
        // the writes, normalised: a write that leaves a row as the base has it is no write
        let norm = |w: Vec<(Vec<u8>, Option<Vec<u8>>)>| -> BTreeMap<Vec<u8>, Option<Vec<u8>>> { w.into_iter().filter(|(k, v)| base.get(k) != v.as_ref()).collect() };
        let ours = norm(ov.m.iter().map(|(k, v)| (k.clone(), v.clone())).collect());
        let theirs = norm(pairs(&sc["writes"]));
        assert_eq!(ours, theirs, "{name}: writes");
        n += 1;
    }
    assert!(n >= 40, "{n} scenarios");
    let _ = PRINCIPAL;
}
