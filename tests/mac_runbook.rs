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
    for n in 1..=5 { assert!(out.contains(&format!("STEP {n}: ")), "step {n}\n{out}"); }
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
