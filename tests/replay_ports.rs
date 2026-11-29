//! The native replay ports against the output of the spec Python tools (run once as reference, static data only; the outputs are
//! stored under `testdata/reference/`). The ports must print the same numbers, line by line.
use std::path::Path;

/// The archive replays need `testdata/archive/bodies-all` (not in this repo; see docs/CHAIN-DATA.md, `scripts/link_chain_data.sh`).
fn have_archive() -> bool {
    let ok = testdata().join("archive/bodies-all").is_dir();
    if !ok {
        eprintln!("testdata/archive/bodies-all not present (link it from MEME_DATA, see docs/CHAIN-DATA.md): skipped");
    }
    ok
}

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
    if !have_archive() {
        return;
    }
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
    if !have_archive() {
        return;
    }
    let td = testdata();
    let want = std::fs::read_to_string(td.join("reference/roster_replay.table")).unwrap();
    let out = meme_node::replay::roster_replay(&td).unwrap();
    assert_eq!(out.stdout, want);
    assert!(out.stdout.contains(" True True ("), "the stored 0c17 records of the later days must match");
}

/// The same replay through the public `derive_rosters` entry (what `verify-all` C4 and S5 use): every day 20770..20785 is derived by rule and
/// its rosterRoot equals the vote field x of the day; the days that have a stored 0c17 record equal it.
#[test]
fn derive_rosters_is_rule_derived_for_all_16_days() {
    if !have_archive() {
        return;
    }
    let td = testdata();
    let r = meme_node::replay::derive_rosters(&meme_node::replay::RosterInputs { archive: td.join("archive"), anchor: td.join("consensus/anchor.hex"), genesis: td.join("genesis/roster"), state: td.join("state-full") }).unwrap();
    assert_eq!(r.len(), 16);
    assert_eq!((r[0].day, r[15].day), (20770, 20785));
    assert!(r.iter().all(|d| d.x_match == Some(true)), "x_match: {:?}", r.iter().map(|d| (d.day, d.x_match)).collect::<Vec<_>>());
    assert_eq!(r.iter().filter(|d| d.record_match == Some(true)).count(), 7);
    assert!(r.iter().all(|d| d.record_match != Some(false)));
    assert_eq!(r[15].keys.len(), 310);
    assert!(r.iter().all(|d| d.keys.windows(2).all(|w| w[0] < w[1])));
}
