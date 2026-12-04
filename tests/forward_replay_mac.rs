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
