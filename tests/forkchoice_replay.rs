//! Replay of the archived chain through `consensus::fc_store` (docs/FORKCHOICE-RUST.md). Needs the spec repo's
//! `spec/data` (with `bodies-all/*.gz`): set `MEME_DATA`; without it the test reports that it was skipped.
use meme_node::consensus::fc_replay::replay;

#[test]
fn archive_replay_head_and_finality() {
    let Ok(d) = std::env::var("MEME_DATA") else {
        eprintln!("MEME_DATA not set: skipping the archive replay");
        return;
    };
    let r = replay(std::path::Path::new(&d)).expect("replay");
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
    // tracker vs the stored 0c1a versions: every step after the snapshot
    assert!(r.steps_compared >= 50, "{}", r.steps_compared);
    assert_eq!(r.steps_matched, r.steps_compared, "{:?}", r.step_mismatches);
    assert_eq!(r.last_stored_match, Some(true));
}
