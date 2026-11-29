//! Runs the spec repo's conformance vector pack (copied to testdata/conformance-vectors) against the Rust code.
//! Not-implemented kinds are listed in the report, never counted as passes; any failure fails the test.
use meme_node::conformance::{run, Opts};
use std::path::PathBuf;

#[test]
fn spec_vector_pack_has_no_failures() {
    let r = run(&Opts { vectors: PathBuf::from("testdata/conformance-vectors"), testdata: PathBuf::from("testdata") }).unwrap();
    for f in &r.files {
        for x in &f.failures {
            eprintln!("FAIL {} {} [{}]: {}", f.file, x.name, x.kind, x.detail);
        }
    }
    // The replay vectors read `testdata/archive/bodies-all`, which is not in the repo (docs/CHAIN-DATA.md); without it they may fail on the missing
    // archive and nothing else may fail.
    let have_archive = std::path::Path::new("testdata/archive/bodies-all").is_dir();
    if !have_archive {
        let other: Vec<_> = r.files.iter().flat_map(|f| f.failures.iter().filter(|x| x.kind != "replay.cmd").map(|x| x.name.clone())).collect();
        assert!(other.is_empty(), "non-replay vectors failed: {other:?}");
        assert_eq!(r.totals.total, 1059);
        eprintln!("testdata/archive/bodies-all not present: replay.cmd vectors not checked");
        return;
    }
    assert_eq!(r.totals.fail, 0);
    // guard against the runner silently skipping implemented kinds
    assert_eq!(r.totals.total, 1081);
    // the vectors without a Rust port are the `replay.cmd` of round_finish.json and walk_start.json (`tools/walk_start.py --check`, a replay of the 826 commits through the Python model) (`tools/round_finish.py --check`, a replay of the 38240-era commit log
    // through the Python model); the same writes are checked by the executor (tests/execute.rs: write sets equal op for op to 37415..38240)
    let ni: Vec<_> = r.files.iter().flat_map(|f| f.by_kind.iter().filter(|(_, c)| c.not_implemented > 0).map(|(k, _)| k.clone())).collect();
    assert!(r.totals.not_implemented <= 2 && ni.iter().all(|k| k == "replay.cmd"), "a kind lost its Rust implementation: {ni:?}");
    assert!(r.totals.pass >= 1079, "pass count regressed: {}", r.totals.pass);
}
