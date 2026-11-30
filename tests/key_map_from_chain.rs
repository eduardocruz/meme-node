//! The validator-pubkey map maintains itself: keys come from the section-4 grants of the block bodies and from the registry (`0c13`) records, the
//! bundled files are only the fallback. With `MEME_DATA` holding the chain (and the Mac export for day 20787), the whole day-20787 roster and the late
//! keys resolve with `validator-pubkeys-late.txt` removed. Skips without data.
use meme_node::{data, hash::*, header};
use std::collections::BTreeMap;
use std::path::PathBuf;

fn data_dir() -> Option<PathBuf> {
    std::env::var("MEME_DATA").ok().map(PathBuf::from).filter(|p| p.join("bodies-all").is_dir())
}

/// The id-checked keys of a `<id> <pubkey>` list.
fn list(txt: &str) -> BTreeMap<String, Vec<u8>> {
    let mut m = BTreeMap::new();
    for l in txt.lines().filter(|l| !l.trim().is_empty()) {
        let mut it = l.split_whitespace();
        if let (Some(id), Some(pk)) = (it.next(), it.next()) {
            if let Ok(pk) = unhex(pk) {
                if pk.len() == 48 && format!("0x{}", hex::encode(header::key_id(&pk))) == id {
                    m.insert(id.to_string(), pk);
                }
            }
        }
    }
    m
}

#[test]
fn roster_20787_and_late_keys_resolve_from_bodies_and_records_without_the_late_file() {
    let Some(d) = data_dir() else {
        eprintln!("MEME_DATA not set: skipped (synthetic checks: unit tests of data.rs, tests/light_grant_keys.rs)");
        return;
    };
    // files and records, the late file left out
    let mut base: BTreeMap<String, Vec<u8>> = list(include_str!("../testdata/validator-pubkeys.txt"));
    base.extend(list(include_str!("../testdata/validator-pubkeys-registry-extra.txt")));
    let reg = meme_node::consensus::rosterfit::load_registry(include_str!("../testdata/consensus/registry-0c13.txt")).unwrap();
    for (id, r) in &reg {
        if header::key_id(&r.pk) == *id {
            base.insert(hex0x(id), r.pk.clone());
        }
    }
    for (id, pk) in meme_node::consensus::roster::ce_pubkeys(include_bytes!("../testdata/consensus/rosters/day-20769.ce")).unwrap() {
        if header::key_id(&pk) == id {
            base.insert(hex0x(&id), pk);
        }
    }
    let late = list(include_str!("../testdata/validator-pubkeys-late.txt"));
    assert!(late.len() >= 4);
    // the grants of the bodies (pre-scan)
    let grants = data::scan_grant_pubkeys(&data::body_chunk_files(&d).unwrap()).unwrap();
    for (id, pk) in &grants {
        assert_eq!(*id, hex0x(&header::key_id(pk)), "grant key ids recompute");
    }
    let mut map = base.clone();
    let added = grants.iter().filter(|(id, pk)| map.insert((*id).clone(), (*pk).clone()).is_none()).count();
    eprintln!("{} keys from files + records, {added} more only from grants", base.len());
    for (id, pk) in &late {
        assert_eq!(map.get(id), Some(pk), "late key {id} resolves without the late file");
    }
    // the day-20787 roster of the Mac export (the committed name, or the run-5 rename of the later snapshot)
    let cand = ["roster-current-20787.json", "roster-current-20787.run5-20261130.json"];
    let Some(rj) = cand.iter().map(|n| d.join(n)).find(|p| p.exists()) else {
        eprintln!("no roster-current-20787 in MEME_DATA: roster check skipped");
        return;
    };
    let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(rj).unwrap()).unwrap();
    let ids: Vec<String> = v["keys"].as_array().unwrap().iter().filter_map(|k| k["key_id"].as_str().map(|s| s.to_string())).collect();
    assert_eq!(ids.len(), 330);
    let only_grants = ids.iter().filter(|id| !base.contains_key(*id)).count();
    for id in &ids {
        assert!(map.contains_key(id), "roster key {id} unresolved");
    }
    eprintln!("all {} roster keys of day 20787 resolve; {only_grants} of them only through grants", ids.len());
}
