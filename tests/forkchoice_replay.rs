//! Replay of the archived chain through `consensus::fc_store` (docs/FORKCHOICE-RUST.md). Needs the spec repo's
//! `spec/data` (with `bodies-all/*.gz`): set `MEME_DATA`; without it the test reports that it was skipped.
use meme_node::consensus::fc_replay::{replay_with, RosterSource};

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
    let r = replay_with(std::path::Path::new(&d), RosterSource::Live).expect("replay");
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
    let r = replay_with(std::path::Path::new(&d), RosterSource::Ce).expect("replay");
    eprintln!("ce rosters: steps {} outcome-matched {} A {} B {} A&B {} of {}, versions {} of {}", r.steps_compared, r.steps_matched, r.steps_a_matched, r.steps_b_matched, r.steps_ab_matched, r.steps_ab_compared, r.versions_matched, r.versions_total);
    assert!(r.steps_ab_matched < r.steps_ab_compared);
}
