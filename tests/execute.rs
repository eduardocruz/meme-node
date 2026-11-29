//! `meme-node execute` on the real archive (docs/EXECUTOR.md). Set `MEME_DATA` to the spec repo's `spec/data` (with `bodies-all/*.gz` and
//! `canonical-chain.txt`); without it the tests only report that they were skipped. Each run re-executes the 826 blocks 37415..=38240 over an
//! on-disk state loaded from the 37414 snapshot, a few seconds in release mode.
use meme_node::execute::{run, Opts};

fn opts(tag: &str, to: u64, no_borrowed: bool) -> Option<Opts> {
    let data = std::env::var("MEME_DATA").ok()?;
    let dir = std::env::temp_dir().join(format!("meme-execute-{tag}-{}", std::process::id()));
    std::fs::remove_dir_all(&dir).ok();
    Some(Opts { data: data.into(), sf: None, state_dir: dir, from: 37414, to, report: None, verbose: false, no_borrowed })
}

#[test]
fn every_state_root_matches_the_header() {
    let Some(o) = opts("full", 38240, false) else {
        eprintln!("MEME_DATA not set: skipping the archive run");
        return;
    };
    let dir = o.state_dir.clone();
    let r = run(&o).expect("run");
    std::fs::remove_dir_all(dir).ok();
    assert!(r.first_divergence.is_none(), "{:?}", r.first_divergence);
    assert_eq!((r.snapshot_height, r.executed, r.matched), (37414, 826, 826));
    // the derived write set is the real commit, op for op, in every block
    assert_eq!((r.writes_equal, r.ops_applied), (826, 94_997));
    assert_eq!((r.final_app_leaves, r.final_reg_leaves), (4606, 4475));
}

/// Past the export there is no commit at all (no input can come from one): the run still matches every header up to 38436 and stops at 38437
/// (two section-4 joins in the last slot of an epoch; the cause is not found, docs/EXECUTOR.md).
#[test]
fn runs_past_the_commit_export_without_any_commit_input() {
    let Some(o) = opts("past", 39199, true) else {
        eprintln!("MEME_DATA not set: skipping the archive run");
        return;
    };
    let dir = o.state_dir.clone();
    let r = run(&o).expect("run");
    std::fs::remove_dir_all(dir).ok();
    assert_eq!((r.executed, r.matched), (1023, 1022));
    assert_eq!(r.first_divergence.expect("38437 is not matched yet").height, 38437);
}
