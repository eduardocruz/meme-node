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
    assert_eq!(r.totals.fail, 0);
    // guard against the runner silently skipping implemented kinds
    assert_eq!(r.totals.total, 1029);
    assert_eq!(r.totals.not_implemented, 0, "a kind lost its Rust implementation");
    assert!(r.totals.pass >= 1029, "pass count regressed: {}", r.totals.pass);
}
