//! `meme-node execute` on the real archive (docs/EXECUTOR.md). Set `MEME_DATA` to the spec repo's `spec/data` (with `bodies-all/*.gz` and
//! `canonical-chain.txt`); without it the tests only report that they were skipped. Each run re-executes the 826 blocks 37415..=38240 over an
//! on-disk state loaded from the 37414 snapshot, a few seconds in release mode.
use meme_node::execute::{run, Opts};

fn opts(tag: &str, to: u64, no_borrowed: bool) -> Option<Opts> {
    let data = std::env::var("MEME_DATA").ok()?;
    let dir = std::env::temp_dir().join(format!("meme-execute-{tag}-{}", std::process::id()));
    std::fs::remove_dir_all(&dir).ok();
    Some(Opts { data: data.into(), sf: None, state_dir: dir, from: 37414, to, report: None, trace: None, verbose: false, no_borrowed, save_resume: false, snapshot: None, fee_cover: Default::default(), guess: Default::default() })
}

/// The Mac chain export of 2026-11-29 (`bodies-all/bodies-39200-42391.txt.gz`; the canonical chain is derived from its headers) is in the data folder.
fn has_export(o: &Opts) -> bool {
    o.data.join("bodies-all/bodies-39200-42391.txt.gz").exists()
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

/// Past the export there is no commit at all (no input can come from one): the run matches every header of the archive, 37415..=39199
/// (the block 38437 and 38601 / 38651 rules: docs/EXECUTOR.md).
#[test]
fn runs_past_the_commit_export_without_any_commit_input() {
    let Some(o) = opts("past", 39199, true) else {
        eprintln!("MEME_DATA not set: skipping the archive run");
        return;
    };
    let dir = o.state_dir.clone();
    let r = run(&o).expect("run");
    std::fs::remove_dir_all(dir).ok();
    assert!(r.first_divergence.is_none(), "{:?}", r.first_divergence);
    assert_eq!((r.executed, r.matched), (1785, 1785));
}

/// Asking for blocks beyond the archive (a fresh chain export has not landed) is not an error: every archived block still matches and the first
/// block without data is reported as "no data" (no panic, no bogus divergence).
#[test]
fn range_beyond_the_archive_reports_no_data() {
    let Some(o) = opts("beyond", 39210, true) else {
        eprintln!("MEME_DATA not set: skipping the archive run");
        return;
    };
    if has_export(&o) {
        eprintln!("the data folder holds the 39200.. export: the no-data case is not exercised");
        return;
    }
    let dir = o.state_dir.clone();
    let r = run(&o).expect("run");
    std::fs::remove_dir_all(dir).ok();
    assert_eq!((r.executed, r.matched), (1785, 1785));
    let d = r.first_divergence.expect("no data past 39199");
    assert_eq!(d.height, 39200);
    assert!(d.kind.starts_with("no data"), "{}", d.kind);
    assert!(r.tdh_days.contains(&20785) && r.tdh_days.contains(&20786));
}

/// Block 39596 (the first transaction block after the archive: one BalanceTransfer, STATE-TRANSITION V17) executes: the executed resources and
/// the results root equal the header (`tx_exec`), and the state root equals f8 (the fee is credited to FEE_POOL and moved into the block's own
/// `0a06` share). Needs the 2026-11-29 export in `MEME_DATA`.
#[test]
fn transaction_block_39596_matches_its_header() {
    let Some(o) = opts("tx39596", 39596, true) else {
        eprintln!("MEME_DATA not set: skipping the archive run");
        return;
    };
    if !has_export(&o) {
        eprintln!("no 39200.. export in the data folder: skipping");
        return;
    }
    let dir = o.state_dir.clone();
    let r = run(&o).expect("run");
    std::fs::remove_dir_all(dir).ok();
    assert!(r.first_divergence.is_none(), "{:?}", r.first_divergence);
    assert_eq!((r.executed, r.matched, r.tx_blocks, r.txs), (2182, 2182, 1, 1));
}

/// With the block-end fee payout (V18), the day roll (V20: the 0910 cursor and the metered `attest::clean`) and the round finish with the off-roster step of a
/// re-registration (V21: `off_roster::remove` at 40678) the run matches every header from 37415 to 40708 (3294 blocks, the day-20786 TDH apply included);
/// block 40709 (the first settlement walk since 38240) is the next divergence (no commit to diagnose with). If that is fixed this test moves on.
#[test]
fn run_past_the_day_roll_matches_to_40708() {
    let Some(o) = opts("tx-after", 42391, true) else {
        eprintln!("MEME_DATA not set: skipping the archive run");
        return;
    };
    if !has_export(&o) {
        eprintln!("no 39200.. export in the data folder: skipping");
        return;
    }
    let dir = o.state_dir.clone();
    let r = run(&o).expect("run");
    std::fs::remove_dir_all(dir).ok();
    // since 40721 (budgeted 010d call), 43301 (Rejoin) the whole range 37415..=42391 matches
    assert!(r.first_divergence.is_none(), "{:?}", r.first_divergence);
    assert_eq!(r.matched, 42391 - 37414, "{} blocks matched", r.matched);
}

/// The export run 2 (2026-11-29, `bodies-all/bodies-39200-43316.txt.gz`, blocks 42392..43316) is in the data folder; its `canonical-chain.txt` may end at 42391.
fn has_run2(o: &Opts) -> bool {
    o.data.join("bodies-all/bodies-39200-43316.txt.gz").exists()
}

/// V22 (the settlement walk starts at 40709 with `n_a = n_b = n_c = 287`, the day-roll `n_c`, total 290; the prune of 0922/0923/0924 of day 20785) plus the two
/// rules found with it (a grant drops the already-ended key rows of an account; a state-2 key that holds a unit of the day is settled, not retired; see
/// docs/EXECUTOR.md): every header root matches 37415..=40717 (3303 blocks; the 010d binding scan runs `c1` = the count of the second pair steps per phase, 13 here, not 4).
/// Block 40718 (the tenth step of the scan, the sixth walk block, cursor (199,1) -> (222,1)) is the next divergence. Needs the run-2 export, which also exercises the loader (highest-range chunk, canonical chain extended past 42391).
#[test]
fn walk_start_v22_runs_the_executor_past_40709() {
    let Some(o) = opts("v22", 43316, true) else {
        eprintln!("MEME_DATA not set: skipping the archive run");
        return;
    };
    if !has_run2(&o) {
        eprintln!("no 39200-43316 export (run 2) in the data folder: skipping");
        return;
    }
    let dir = o.state_dir.clone();
    let r = run(&o).expect("run");
    std::fs::remove_dir_all(dir).ok();
    assert!(r.matched >= 3303, "{} blocks matched", r.matched);
    // 37415..=43510 match since 40721 (budgeted 010d call) and 43301 (Rejoin); 43511 is the rule-6 identity import
    match r.first_divergence {
        Some(d) => {
            assert!(d.height >= 43511, "{:?}", d);
            // a stop is a named divergence, never an error: state_root, 'unsupported:' or 'no data:'
            assert!(d.kind == "state_root" || d.kind.starts_with("unsupported:") || d.kind.starts_with("no data:") || d.kind == "writes", "{}", d.kind);
        }
        None => assert_eq!(r.matched, 43316 - 37414, "{} blocks matched", r.matched),
    }
}

/// Rule 6 (STATE-TRANSITION V31, `predict_import`): the identity import's first calls 43511..43543 plus the rule-6 schedule entry reproduce every header
/// `state_root` (and the write set of every commit, op for op). The import file is not archived: the unit content is read from the run-5 state log
/// (`state-full/state-log-commits-42595-43859.jsonl.gz`), everything else is derived. Needs the run-5 data folder; skipped otherwise. 43544 is the next
/// divergence: the settlement walk of day 20786 and the 010d binding scan under rule 6 are not modelled (docs/IDENTITY-IMPORT.md).
/// Now the whole run-5 range: the walk of day 20786 (43544..43557), the rule-6 010d pass, the roster scan and the grants of 43586 are modelled, so every header
/// root 37415..=43875 matches (the bodies of run 5 reach 43875).
#[test]
fn rule6_import_matches_the_header_roots_43511_to_43543() {
    let Some(o) = opts("rule6", 43875, false) else {
        eprintln!("MEME_DATA not set: skipping the archive run");
        return;
    };
    let log = std::fs::read_dir(o.data.join("state-full")).ok().into_iter().flatten().flatten().any(|e| e.file_name().to_string_lossy().ends_with("-43859.jsonl.gz"));
    if !log || !o.data.join("bodies-all/bodies-43582-43875.txt.gz").exists() || !o.data.join("tdh-account-weights-all-20787.json").exists() {
        eprintln!("no run-5 export (state log to 43859, bodies to 43581, TDH table of day 20787) in the data folder: skipping");
        return;
    }
    let dir = o.state_dir.clone();
    let r = run(&o).expect("run");
    std::fs::remove_dir_all(dir).ok();
    assert!(r.first_divergence.is_none(), "{:?}", r.first_divergence);
    assert_eq!(r.matched, 43875 - 37414, "{} blocks matched", r.matched);
}
