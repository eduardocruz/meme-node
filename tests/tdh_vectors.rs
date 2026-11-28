//! Runs the 124 TDH v1.4 conformance vectors (same pass/refuse semantics as spec/check_tdh.py).
//! The runner lives in `meme_node::tdh::vectors` so `meme-node verify-all` (T1) shares it.
#[test]
fn all_tdh_vectors() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/tdh-vectors");
    let (ok, bad) = meme_node::tdh::vectors::run_dir(&dir).unwrap();
    for (name, errs) in &bad {
        println!("FAIL {name}");
        for e in errs.iter().take(6) {
            println!("      {e}");
        }
    }
    println!("{ok} passed, {} failed", bad.len());
    assert_eq!(ok + bad.len(), 124);
    assert!(bad.is_empty(), "{} of 124 vectors failed", bad.len());
}
