//! Every vote of the archived chain passes the `Votes::apply` structural rules (VERIFIER C10).
//! Set `MEME_BODIES` to the concatenated `bodies-all` JSON lines (all 39,347 stored blocks, forks included), e.g.
//! `zcat spec/data/bodies-all/*.gz > /tmp/bodies.jsonl`. Without it the test only reports that it was skipped.
use meme_node::votes_check;

#[test]
fn every_archived_vote_passes_apply() {
    let Ok(p) = std::env::var("MEME_BODIES") else {
        eprintln!("MEME_BODIES not set: skipping the full-archive vote check");
        return;
    };
    let r = votes_check::run(std::path::Path::new(&p)).expect("bodies readable");
    assert_eq!(r["blocks_violating"], 0, "first violation: {}", r["first_violation"]);
    assert!(r["votes"].as_u64().unwrap() > 70_000);
    // the inclusion window is tight: no stored vote is more than one epoch old
    assert!(r["inclusion_lag_epochs"].as_object().unwrap().keys().all(|k| k == "0" || k == "1"));
}
