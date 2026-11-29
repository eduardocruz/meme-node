//! Replay of the archived chain through `consensus::fc_store` (docs/FORKCHOICE-RUST.md). Needs the spec repo's
//! `spec/data` (with `bodies-all/*.gz`): set `MEME_DATA`; without it the test reports that it was skipped.
use meme_node::consensus::fc_replay::{replay_with, RosterSource};
use std::path::{Path, PathBuf};

/// Last height of the original archive (headers-all-parents.txt, rosters and the stored 0c1a records stop here). The spec
/// data may also hold the later Mac chain export (`bodies-all/bodies-39200-*.txt.gz`, `headers-39200-*.txt`): those blocks
/// have no parent graph or 0c1a records, so the replay (and its counts, finalized 5390 / justified 5391) is pinned to
/// the archive range by handing it a view of the data folder without the later body files.
const ARCHIVE_TIP: u64 = 39_199;

/// A temp folder that links every file of `d` except the body files starting after `ARCHIVE_TIP`.
fn archive_view(d: &Path) -> PathBuf {
    let v = std::env::temp_dir().join(format!("meme-fc-archive-view-{}-{:?}", std::process::id(), std::thread::current().id()).replace(['(', ')', ' '], ""));
    let _ = std::fs::remove_dir_all(&v);
    std::fs::create_dir_all(v.join("bodies-all")).unwrap();
    for e in std::fs::read_dir(d).unwrap().flatten() {
        if e.file_name() != "bodies-all" {
            let _ = std::os::unix::fs::symlink(e.path(), v.join(e.file_name()));
        }
    }
    for e in std::fs::read_dir(d.join("bodies-all")).unwrap().flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        let start: u64 = name.strip_prefix("bodies-").and_then(|n| n.split('-').next()).and_then(|n| n.parse().ok()).unwrap_or(0);
        if start <= ARCHIVE_TIP {
            std::os::unix::fs::symlink(e.path(), v.join("bodies-all").join(&name)).unwrap();
        }
    }
    v
}

fn data() -> Option<String> {
    let d = std::env::var("MEME_DATA").ok();
    if d.is_none() {
        eprintln!("MEME_DATA not set: skipping the archive replay");
    }
    d
}

#[test]
fn archive_replay_head_and_finality() {
    let Some(d) = data() else { return };
    let v = archive_view(Path::new(&d));
    let r = replay_with(&v, RosterSource::Live).expect("replay");
    let _ = std::fs::remove_dir_all(&v);
    assert_eq!(r.tip_height, ARCHIVE_TIP);
    eprintln!("{}", serde_json::to_string_pretty(&r).unwrap());
    assert_eq!(r.blocks_rejected, 0);
    assert_eq!(r.votes_rejected, 0);
    // the head never sits on a side branch that diverged more than 16 slots ago, and ends on the canonical tip
    assert_eq!(r.deep_reorg_violations, 0);
    assert!(r.final_head_is_tip);
    // the head of the slot (before its own votes) is on the canonical chain in nearly every slot
    assert!(r.head_canonical * 100 >= r.slots * 99, "{} of {}", r.head_canonical, r.slots);
    // finalized: the store, the FFG tracker and the spec's tip prediction (FINALITY 15.5) agree
    assert!(r.store_finalized_eq_tracker);
    assert_eq!(r.store_finalized.0, 5390);
    assert_eq!(r.store_justified.0, 5391);
    // tracker vs the stored 0c1a versions: every step after the snapshot, outcome AND the stored tallies A and B
    // (FINALITY 15.8: weights of the vote's own slot day, inactive keys 0, first credit fixes the weight)
    assert!(r.steps_compared >= 50, "{}", r.steps_compared);
    assert_eq!(r.steps_matched, r.steps_compared, "{:?}", r.step_mismatches);
    assert!(r.steps_ab_compared + 1 >= r.steps_compared, "{} {}", r.steps_ab_compared, r.steps_compared);
    assert_eq!(r.steps_ab_matched, r.steps_ab_compared, "A {} B {} of {}", r.steps_a_matched, r.steps_b_matched, r.steps_ab_compared);
    // and every distinct stored 0c1a version (380, A, B, Y, bits, checkpoints) shows up in order among the replayed versions
    assert_eq!(r.versions_matched, r.versions_total);
    assert!(r.versions_total >= 380, "{}", r.versions_total);
    assert_eq!(r.last_stored_match, Some(true));
    // event 6 is delivered one call late (15.9 item 4), so it must never meet a store whose justified epoch moved on twice
    assert!(r.weight_events_stale * 10 <= r.weight_events, "{} stale of {}", r.weight_events_stale, r.weight_events);
}

/// The archived `rosters/*.ce` day files are TDH-cycle rosters, not the chain's per-day 0c17 records (no `active` flags,
/// other key sets): under the 15.8 rules they must NOT reproduce the stored tallies, which is the negative control.
#[test]
fn archive_replay_ce_rosters_are_not_the_chain_rosters() {
    let Some(d) = data() else { return };
    let v = archive_view(Path::new(&d));
    let r = replay_with(&v, RosterSource::Ce).expect("replay");
    let _ = std::fs::remove_dir_all(&v);
    eprintln!("ce rosters: steps {} outcome-matched {} A {} B {} A&B {} of {}, versions {} of {}", r.steps_compared, r.steps_matched, r.steps_a_matched, r.steps_b_matched, r.steps_ab_matched, r.steps_ab_compared, r.versions_matched, r.versions_total);
    assert!(r.steps_ab_matched < r.steps_ab_compared);
}
