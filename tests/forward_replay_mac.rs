//! Env-gated forward replay (the Mac check): seeds the executor from the kept 46635 snapshot with `--no-borrowed` and runs to `MEME_REPLAY_TO` (default 49230).
//! Needs `MEME_SPEC_DATA` (the spec repo's `spec/data`, V96 or later: it holds `tdh-account-weights-all-20789.json` and `tdh-wallet-leaves-20789.json`) and `MEME_SNAPSHOT_46635`
//! (the kept snapshot file; it is not in the spec repo and not in the sandbox). Without them the test prints what is missing and passes. It writes only into a temp dir.
//! Run: `MEME_SPEC_DATA=.../spec/data MEME_SNAPSHOT_46635=... cargo test --release --test forward_replay_mac -- --nocapture`
use std::process::Command;

#[test]
fn the_replay_gets_past_block_49195_or_names_its_first_stop() {
    let (Ok(data), Ok(snap)) = (std::env::var("MEME_SPEC_DATA"), std::env::var("MEME_SNAPSHOT_46635")) else {
        eprintln!("skipped: set MEME_SPEC_DATA (spec/data with the V96 files) and MEME_SNAPSHOT_46635 (the kept 46635 snapshot; absent from the sandbox)");
        return;
    };
    for f in ["tdh-account-weights-all-20789.json", "tdh-wallet-leaves-20789.json"] {
        assert!(std::path::Path::new(&data).join(f).is_file(), "missing {f} in {data}: update the spec clone (git pull --ff-only)");
    }
    let to = std::env::var("MEME_REPLAY_TO").unwrap_or_else(|_| "49230".into());
    let out = std::env::temp_dir().join(format!("forward-replay-test-{}", std::process::id()));
    std::fs::create_dir_all(&out).unwrap();
    let st = Command::new(env!("CARGO_BIN_EXE_meme-node"))
        .args(["execute", "--data", &data, "--snapshot", &snap, "--state-dir"])
        .arg(out.join("state"))
        .args(["--from", "46635", "--to", &to, "--no-borrowed", "--report"])
        .arg(out.join("report.json"))
        .arg("-v")
        .output()
        .expect("meme-node");
    let log = String::from_utf8_lossy(&st.stderr).to_string() + &String::from_utf8_lossy(&st.stdout);
    let summary = std::fs::read_to_string(out.join("summary.json")).unwrap_or_default();
    eprintln!("{}\nsummary.json: {summary}", log.lines().rev().take(25).collect::<Vec<_>>().into_iter().rev().collect::<Vec<_>>().join("\n"));
    let v: serde_json::Value = serde_json::from_str(&summary).expect("summary.json was not written: the run ended before the report");
    std::fs::remove_dir_all(&out).ok();
    match v["first_stop_block"].as_u64() {
        None => eprintln!("every block to {to} matched"),
        Some(b) => {
            eprintln!("FIRST STOP: block {b}, kind {}, reason {}", v["first_stop_kind"], v["reason"]);
            assert!(b > 49195, "the replay still stops at or before 49195: block {b}: {}", v["reason"]);
        }
    }
}

/// Env-gated, from the kept 49,502 snapshot (what the 0.2.0 watcher seeds from): the run of 49,503..`MEME_REPLAY_TO` (default 55,539, the end of the exported bodies) must get past block 50,449
/// (IDENTITY_CREATE with an empty handle, RU 226,200: fixed by the rule-8 +3,700 read) and prints its first stop. Expected next stops, all NAMED gaps and not mismatches: 54,114 (POLICY_SET v2),
/// 54,447 (IDENTITY_JOIN), 54,963 (IDENTITY_MERGE, rule 10); a state-root mismatch anywhere before them is a real finding to report with the printed `words:` line.
/// Needs `MEME_SPEC_DATA` = a spec `spec/data` folder that also holds the chain exports (data/chain-exports commit 56941fc: `bodies-all/` and `headers-*` through 55,539) and `MEME_SNAPSHOT_49502`.
/// Run on the Mac: `MEME_SPEC_DATA=<spec>/data MEME_SNAPSHOT_49502=<snapshot file> cargo test --release --test forward_replay_mac from_49502 -- --nocapture`
#[test]
fn from_49502_the_replay_gets_past_block_50449() {
    let (Ok(data), Ok(snap)) = (std::env::var("MEME_SPEC_DATA"), std::env::var("MEME_SNAPSHOT_49502")) else {
        eprintln!("skipped: set MEME_SPEC_DATA (spec/data with the chain exports through 55,539) and MEME_SNAPSHOT_49502 (the kept 49,502 snapshot; absent from the sandbox)");
        return;
    };
    let to = std::env::var("MEME_REPLAY_TO").unwrap_or_else(|_| "55539".into());
    let out = std::env::temp_dir().join(format!("forward-replay-49502-{}", std::process::id()));
    std::fs::create_dir_all(&out).unwrap();
    let st = Command::new(env!("CARGO_BIN_EXE_meme-node"))
        .args(["execute", "--data", &data, "--snapshot", &snap, "--state-dir"])
        .arg(out.join("state"))
        .args(["--from", "49502", "--to", &to, "--no-borrowed", "--report"])
        .arg(out.join("report.json"))
        .arg("-v")
        .output()
        .expect("meme-node");
    let log = String::from_utf8_lossy(&st.stderr).to_string() + &String::from_utf8_lossy(&st.stdout);
    let summary = std::fs::read_to_string(out.join("summary.json")).unwrap_or_default();
    eprintln!("{}\nsummary.json: {summary}", log.lines().rev().take(25).collect::<Vec<_>>().into_iter().rev().collect::<Vec<_>>().join("\n"));
    let v: serde_json::Value = serde_json::from_str(&summary).expect("summary.json was not written");
    std::fs::remove_dir_all(&out).ok();
    if let Some(b) = v["first_stop_block"].as_u64() {
        eprintln!("FIRST STOP: block {b}, kind {}, reason {}", v["first_stop_kind"], v["reason"]);
        assert!(b > 50_449, "the replay still stops at or before block 50,449: {}", v["reason"]);
    }
}
