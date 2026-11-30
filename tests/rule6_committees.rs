//! Rule-6 blocks (43511..) of the Mac export: the seats of every vote equal the committee size the roster of the vote's day gives
//! (`votes::committee_size`, C = 1), with the served rosters `roster-current-20786.json` (319 keys) and `roster-current-20787*.json`
//! (330 keys). Runs with `MEME_DATA=<spec>/spec/data` and the export in it; skips without it. Reads blocks only, no verification.
use meme_node::follower::blocks::BlockMessage;
use meme_node::light::archive;
use meme_node::{body, votes};
use std::collections::BTreeMap;
use std::path::PathBuf;

const FIRST_RULE6: u64 = 43_511;
const DAY_20787_FIRST_SLOT: u64 = 47_520;

fn roster_keys(d: &PathBuf, name: &str) -> Option<usize> {
    let j: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(d.join(name)).ok()?).ok()?;
    Some(j["keys"].as_array()?.len())
}

#[test]
fn rule6_vote_committees_match_the_served_rosters() {
    let Some(d) = std::env::var("MEME_DATA").ok().map(PathBuf::from).filter(|p| p.join("canonical-chain.txt").exists()) else {
        eprintln!("MEME_DATA not set: skipped");
        return;
    };
    let (Some(n86), Some(n87)) = (roster_keys(&d, "roster-current-20786.json"), roster_keys(&d, "roster-current-20787.json")) else {
        eprintln!("roster-current-2078[67].json missing: skipped");
        return;
    };
    let (mut blocks, mut vts, mut bad) = (0u64, 0u64, 0u64);
    let mut sizes: BTreeMap<usize, u64> = BTreeMap::new();
    let mut tip = 0;
    archive::for_each_canonical(&d, |h, raw| {
        if h < FIRST_RULE6 {
            return Ok(());
        }
        let m = BlockMessage::parse(&raw)?;
        assert_eq!(m.header.rule, 6, "height {h}");
        let b = body::parse_body(&m.body)?;
        blocks += 1;
        tip = h;
        for (sid, items) in &b.sections {
            if *sid != 3 {
                continue;
            }
            for it in items {
                let v = votes::parse_vote(it)?;
                let n = if v.slot < DAY_20787_FIRST_SLOT { n86 } else { n87 };
                vts += 1;
                *sizes.entry(v.seats.len()).or_default() += 1;
                if v.seats.len() != votes::committee_size(n, v.slot) {
                    bad += 1;
                    eprintln!("block {h}: vote slot {} has {} seats, roster gives {}", v.slot, v.seats.len(), votes::committee_size(n, v.slot));
                }
            }
        }
        Ok(())
    })
    .unwrap();
    eprintln!("rule-6 blocks {FIRST_RULE6}..={tip}: {blocks} blocks, {vts} votes, seats histogram {sizes:?}, layout mismatches {bad}");
    if tip >= FIRST_RULE6 {
        assert_eq!(blocks, tip - FIRST_RULE6 + 1);
        assert_eq!(bad, 0);
        assert!(sizes.keys().all(|s| (40..=42).contains(s)), "seats 40..=42: {sizes:?}");
    }
}
