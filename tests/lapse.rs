//! Lease-end rule, lapse queue and the 22:00 roster fix (spec LAPSE.md; STATE-TRANSITION V11.2) against the real commit 37601.
use meme_node::roster_derive::*;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

#[test]
fn lease_rule_boundaries() {
    let day = 86_400_000u64;
    assert!(lease_ended(0, 0, 7 * day, LEASE_MS));
    assert!(!lease_ended(0, 0, 7 * day - 1, LEASE_MS));
    // max(t_first, t_last): a later t_first (grant) pushes the end out
    assert!(!lease_ended(day, 0, 7 * day, LEASE_MS));
    assert!(lease_ended(day, 0, 8 * day, LEASE_MS));
    // no wrap at the top of u64
    assert!(!lease_ended(u64::MAX, u64::MAX, u64::MAX, LEASE_MS));
    // active window: 24 h, never for t_last 0 or first-day keys
    assert!(is_active(10 * day, false, 11 * day));
    assert!(!is_active(10 * day, false, 11 * day + 1));
    assert!(!is_active(0, false, 1));
    assert!(!is_active(10 * day, true, 10 * day));
}

#[test]
fn fix_block_detection() {
    let t = 20784 * 86_400_000u64 + FIX_OFFSET_MS;
    assert_eq!(fix_between(t - 30_000, t), Some((t, 20785)));
    assert_eq!(fix_between(t - 60_000, t - 30_000), None);
    assert_eq!(fix_between(t, t + 30_000), None);
    assert_eq!(fix_between(t - 30_000, t + 60_000), Some((t, 20785)));
}

#[test]
fn apportion_largest_remainder() {
    assert_eq!(apportion(10, &[1, 1, 1]), vec![4, 3, 3]);
    assert_eq!(apportion(10, &[5000, 5000]), vec![5, 5]);
    assert_eq!(apportion(7, &[]), Vec::<u64>::new());
    assert_eq!(apportion(7, &[0, 0]), vec![0, 0]);
}

/// State before commit 37601 -> the fix writes of the commit, without any vote information (no `touches`).
#[test]
fn fix_37601_from_state_alone() {
    let dir = Path::new("testdata/state-full");
    let (mut rec, commits) = meme_node::state::load_snapshot_and_commits(dir).unwrap();
    let mut actual = None;
    for c in commits {
        let seq = c["seq"].as_u64().unwrap();
        let ops: Vec<(Vec<u8>, Option<Vec<u8>>)> = c["ops"].as_array().unwrap().iter().map(|o| (hex::decode(o[0].as_str().unwrap()).unwrap(), if o[1] == "put" { Some(hex::decode(o[2].as_str().unwrap()).unwrap()) } else { None })).collect();
        if seq == 37601 { actual = Some(ops); break; }
        for (k, v) in ops { match v { Some(v) => { rec.insert(k, v); } None => { rec.remove(&k); } } }
    }
    let actual: BTreeMap<_, _> = actual.unwrap().into_iter().collect();
    let rosters = meme_node::consensus::rosterfit::rosters_from_text(&std::fs::read_to_string("testdata/consensus/day-rosters.txt").unwrap()).unwrap();
    let prev: BTreeSet<_> = accounts_of_keys(&rec, &rosters[&20784]);
    let t = 20784 * 86_400_000u64 + FIX_OFFSET_MS;
    let f = fix_predict(&rec, 20785, t, &prev, &BTreeMap::new(), None).unwrap();
    assert_eq!(f.lapsed, vec![59, 71, 159, 243]);
    assert_eq!(f.counts, (310, 290, 641_952_070, 631_340_065, 213_058));
    for (k, v) in &f.ops {
        assert_eq!(actual.get(k), Some(v), "op {} differs", hex::encode(k));
    }
    // every fix-family op of the real commit is predicted
    let fam = |k: &[u8]| matches!(k[1], 0x16 | 0x17 | 0x22 | 0x23) && k[0] == 0x0c;
    let pred: BTreeSet<_> = f.ops.iter().map(|x| x.0.clone()).collect();
    for k in actual.keys().filter(|k| fam(k)) { assert!(pred.contains(k), "missed {}", hex::encode(k)); }
}
