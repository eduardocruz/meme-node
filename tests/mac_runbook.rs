//! `scripts/mac_runbook.sh` in dry-run mode, in a temp HOME: it prints every command, changes nothing, and refuses the official install's secret folders.
use std::path::PathBuf;
use std::process::Command;

fn script() -> PathBuf { PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("scripts/mac_runbook.sh") }
fn run(home: &std::path::Path, args: &[&str], env: &[(&str, &str)]) -> (i32, String, String) {
    let mut c = Command::new("bash");
    c.arg(script()).args(args).env("HOME", home).env_remove("TOR_FETCH_APPROVED_BY_EDUARDO");
    for (k, v) in env { c.env(k, v); }
    let o = c.output().expect("bash");
    (o.status.code().unwrap_or(-1), String::from_utf8_lossy(&o.stdout).into_owned(), String::from_utf8_lossy(&o.stderr).into_owned())
}
fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("mac-runbook-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}
fn listing(d: &std::path::Path) -> Vec<String> { std::fs::read_dir(d).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect() }

#[test]
fn dry_run_prints_every_step_and_changes_nothing() {
    let home = tmp("dry");
    let (rc, out, err) = run(&home, &[], &[]);
    assert_eq!(rc, 0, "{out}{err}");
    assert!(out.contains("DRY-RUN"));
    for n in 1..=6 { assert!(out.contains(&format!("STEP {n}: ")), "step {n}\n{out}"); }
    // the commands of every changing step are printed, not run
    for c in ["eth_days_fetch.py plan", "eth_days_fetch.py fetch 20789 20789", "tdh_derive_days.py --days 20789 20789 --write-data", "forward_replay.sh", "git -C", "pull --ff-only", "cargo build --release", "dashboard --canonical", "--port 6529", "package_mac_app.sh", "127.0.0.1:9251"] {
        assert!(out.contains(c), "missing {c:?}\n{out}");
    }
    assert!(out.contains("STEP 2: DRY") && out.contains("STEP 5: DRY"));
    // nothing created in HOME, nothing published or signed
    assert!(listing(&home).is_empty(), "{:?}", listing(&home));
    for bad in ["release.sh", "--publish", "git tag", "launchctl", "git push"] { assert!(!out.contains(bad), "{bad}\n{out}"); }
    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn the_tor_fetch_needs_both_the_flag_and_eduardos_variable_and_apply() {
    let home = tmp("tor");
    for (args, env) in [(vec!["--steps", "2"], vec![]), (vec!["--steps", "2", "--fetch-tor"], vec![]), (vec!["--steps", "2", "--apply"], vec![("TOR_FETCH_APPROVED_BY_EDUARDO", "yes")]), (vec!["--steps", "2", "--fetch-tor"], vec![("TOR_FETCH_APPROVED_BY_EDUARDO", "yes")])] {
        let (rc, out, err) = run(&home, &args, &env);
        assert_eq!(rc, 0, "{out}{err}");
        assert!(out.contains("STEP 2: DRY") && out.contains("commands printed only"), "{args:?}\n{out}");
    }
    assert!(listing(&home).is_empty());
    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn the_official_installs_secret_folders_and_other_data_are_refused() {
    let home = tmp("guard");
    for sub in ["keys", "signer", "secrets", "tor", "keys/x", "other"] {
        let p = home.join("Library/Application Support/6529-validator").join(sub);
        let (rc, _, err) = run(&home, &["--data", p.to_str().unwrap(), "--steps", "5"], &[]);
        assert_eq!(rc, 3, "{sub}: {err}");
        assert!(err.contains("REFUSED"), "{err}");
    }
    // chain/ alone is allowed (read-only use)
    let p = home.join("Library/Application Support/6529-validator/chain");
    let (rc, _, err) = run(&home, &["--data", p.to_str().unwrap(), "--steps", "5"], &[]);
    assert_eq!(rc, 0, "{err}");
    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn help_and_unknown_options() {
    let home = tmp("help");
    let (rc, out, _) = run(&home, &["--help"], &[]);
    assert_eq!(rc, 0);
    assert!(out.contains("DRY-RUN BY DEFAULT") && out.contains("HARD RULES"));
    assert_eq!(run(&home, &["--bogus"], &[]).0, 2);
    let _ = std::fs::remove_dir_all(&home);
}

fn live(home: &std::path::Path, json: Option<String>) -> String {
    let dir = home.join(".meme-watcher");
    if let Some(j) = json { std::fs::create_dir_all(&dir).unwrap(); std::fs::write(dir.join("live-status.json"), j).unwrap(); }
    let (rc, out, err) = run(home, &["--steps", "6"], &[]);
    assert_eq!(rc, 0, "{out}{err}");
    out
}
fn now() -> u64 { std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() }

#[test]
fn live_check_reads_a_fresh_stale_or_missing_status_and_never_touches_the_follower() {
    let home = tmp("live");
    // missing: SKIP with a plain message
    let out = live(&home, None);
    assert!(out.contains("live-status: SKIP") && out.contains("not written live-status.json"), "{out}");
    assert!(out.contains("STEP 6: SKIP"), "{out}");
    // fresh and following (epoch seconds): the plain sentence is shown; the two pages do not answer here, so the step as a whole is not a PASS
    let fresh = format!(r#"{{"state":"following","latest_block_seen":49300,"blocks_verified":49300,"lag_blocks":0,"lag_minutes":0,"peers_connected":3,"plain":"Following the chain, 0 blocks behind.","updated_at":{}}}"#, now() - 10);
    let out = live(&home, Some(fresh));
    assert!(out.contains("live-status: PASS  Following the chain, 0 blocks behind."), "{out}");
    assert!(out.contains("page http://127.0.0.1:6540/: FAIL") && out.contains("/api/report: FAIL"), "{out}");
    assert!(out.contains("STEP 6: FAIL") && out.contains("a page does not answer"), "{out}");
    // behind is fine too, ISO time
    let iso = "2999-01-01T00:00:00Z".to_string();
    let behind = format!(r#"{{"state":"behind","plain":"Catching up.","updated_at":"{iso}"}}"#);
    assert!(live(&home, Some(behind)).contains("live-status: PASS  Catching up."));
    // stale: older than 2 minutes
    let stale = format!(r#"{{"state":"following","plain":"Following.","updated_at":{}}}"#, now() - 600);
    let out = live(&home, Some(stale));
    assert!(out.contains("live-status: FAIL  The status is stale: last update 10 min ago."), "{out}");
    // not following
    let off = format!(r#"{{"state":"offline","plain":"No peers.","updated_at":{}}}"#, now());
    assert!(live(&home, Some(off)).contains("live-status: FAIL  The follower is not following (state offline). No peers."));
    // unreadable
    assert!(live(&home, Some("not json".into())).contains("live-status: FAIL  live-status.json cannot be read"));
    // read-only: the file is untouched and nothing else was created in HOME
    assert_eq!(std::fs::read_to_string(home.join(".meme-watcher/live-status.json")).unwrap(), "not json");
    assert_eq!(listing(&home.join(".meme-watcher")), vec!["live-status.json".to_string()]);
    let _ = std::fs::remove_dir_all(&home);
}

/// V96: the two day-20789 files are committed in the spec repo, so step 2 reports them and skips the Tor fetch; when they are absent it says to pull the spec clone first and still only prints the gated commands.
#[test]
fn step_2_skips_when_the_spec_repo_files_are_present_and_points_to_the_pull_when_not() {
    let home = tmp("step2");
    let data = tmp("step2-data");
    let (rc, out, err) = run(&home, &["--steps", "2", "--data", data.to_str().unwrap()], &[]);
    assert_eq!(rc, 0, "{out}{err}");
    assert!(out.contains("absent:  tdh-wallet-leaves-20789.json") && out.contains("pull --ff-only") && out.contains("STEP 2: DRY"), "{out}");
    std::fs::write(data.join("tdh-account-weights-all-20789.json"), "{}").unwrap();
    std::fs::write(data.join("tdh-wallet-leaves-20789.json"), "{\"matches_chain_wallet_root\":false}").unwrap();
    std::fs::write(data.join("tdh-residual-20789.json"), "{}").unwrap();
    let (rc, out, err) = run(&home, &["--steps", "2", "--data", data.to_str().unwrap()], &[]);
    assert_eq!(rc, 0, "{out}{err}");
    assert!(out.contains("STEP 2: SKIP") && out.contains("no Tor fetch needed for 20789"), "{out}");
    assert!(out.contains("present: tdh-residual-20789.json") && out.contains("do NOT hash to the chain's wallet_root"), "{out}");
    assert!(listing(&home).is_empty());
    let _ = std::fs::remove_dir_all(&home);
    let _ = std::fs::remove_dir_all(&data);
}
