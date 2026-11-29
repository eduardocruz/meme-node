//! `meme-node execute` on the real archive (docs/EXECUTOR.md). Set `MEME_DATA` to the spec repo's `spec/data` (with `bodies-all/*.gz` and
//! `canonical-chain.txt`); without it the tests only report that they were skipped. Each run re-executes the 826 blocks 37415..=38240 over an
//! on-disk state loaded from the 37414 snapshot, a few seconds in release mode.
use meme_node::execute::{run, Opts};

fn opts(tag: &str, no_borrowed: bool) -> Option<Opts> {
    let data = std::env::var("MEME_DATA").ok()?;
    let dir = std::env::temp_dir().join(format!("meme-execute-{tag}-{}", std::process::id()));
    std::fs::remove_dir_all(&dir).ok();
    Some(Opts { data: data.into(), sf: None, state_dir: dir, from: 37414, to: 38240, report: None, verbose: false, no_borrowed })
}

#[test]
fn every_state_root_matches_the_header() {
    let Some(o) = opts("full", false) else {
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
    // the only inputs still borrowed from the real commits
    assert_eq!((r.borrowed_weight_lookups, r.borrowed_ident_lookups), (304, 1));
    assert_eq!((r.final_app_leaves, r.final_reg_leaves), (4606, 4475));
}

#[test]
fn without_the_borrowed_inputs_the_run_stops_at_the_first_weight_leaf() {
    let Some(o) = opts("noborrow", true) else {
        eprintln!("MEME_DATA not set: skipping the archive run");
        return;
    };
    let dir = o.state_dir.clone();
    let r = run(&o).expect("run");
    std::fs::remove_dir_all(dir).ok();
    let d = r.first_divergence.expect("a block must need a borrowed input");
    assert_eq!((d.height, d.family.as_str()), (37874, "0c12"));
    assert_eq!(r.matched, 459);
}
