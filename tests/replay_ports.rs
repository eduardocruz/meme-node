//! The native replay ports against the output of the spec Python tools (run once as reference, static data only; the outputs are
//! stored under `testdata/reference/`). The ports must print the same numbers, line by line.
use std::path::Path;

fn testdata() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata")
}

#[test]
fn settlement_check_matches_python() {
    let td = testdata();
    let want = std::fs::read_to_string(td.join("reference/settlement_check.stdout")).unwrap();
    let out = meme_node::replay::settlement_check(&td.join("state-full")).unwrap();
    assert_eq!(out.rc, 0, "{}", out.stdout);
    assert_eq!(out.stdout, want);
    // claims ledger (claims.py dump of the tool `settle`)
    let r = meme_node::settle::check(&td.join("state-full")).unwrap();
    let mut raw = String::new();
    std::io::Read::read_to_string(&mut flate2::read::GzDecoder::new(std::fs::File::open(td.join("reference/settlement_check.claims.json.gz")).unwrap()), &mut raw).unwrap();
    let want: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(r.claims_json(), want);
    assert_eq!(r.claims.values().map(|s| s.len()).sum::<usize>(), 2750);
}

#[test]
fn proposer_replay_matches_python() {
    let td = testdata();
    let want = std::fs::read_to_string(td.join("reference/proposer_replay.stdout")).unwrap();
    let out = meme_node::replay::proposer_replay(&td).unwrap();
    assert_eq!(out.rc, 0, "{}", out.stdout);
    assert_eq!(out.stdout, want);
}

/// The roster of every day replayed with the `first` / `active` flags: root, W, X, F, vote-field and stored-record match, fix block,
/// lease removals and the largest account share, identical to the table of `roster_replay.py`.
#[test]
fn roster_roots_match_python() {
    let td = testdata();
    let want = std::fs::read_to_string(td.join("reference/roster_replay.table")).unwrap();
    let out = meme_node::replay::roster_replay(&td).unwrap();
    assert_eq!(out.stdout, want);
    assert!(out.stdout.contains(" True True ("), "the stored 0c17 records of the later days must match");
}
