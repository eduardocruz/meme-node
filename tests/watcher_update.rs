//! Self-update end to end against a local fake release server (loopback HTTP, throwaway test keys):
//! good update, bad signature, wrong sha, downgrade refused, unknown key, interrupted download, rollback.
//! No real network, no real key: the test keys are fixed bytes that exist only in this file.
use ed25519_dalek::SigningKey;
use meme_node::update::{self, sign, Check, Options};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

const TARGET: &str = "linux-x86_64";

enum Resp {
    Body(Vec<u8>),
    /// Announce the full length, send only this many bytes, then close.
    Truncated(Vec<u8>, usize),
}

struct Server {
    port: u16,
    routes: Arc<Mutex<HashMap<String, Resp>>>,
}

impl Server {
    fn start() -> Self {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let routes: Arc<Mutex<HashMap<String, Resp>>> = Arc::default();
        let r = routes.clone();
        std::thread::spawn(move || {
            for s in l.incoming() {
                let Ok(mut s) = s else { continue };
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let path = req.split_whitespace().nth(1).unwrap_or("/").to_string();
                let path = path.split('?').next().unwrap().to_string();
                let routes = r.lock().unwrap();
                match routes.get(&path) {
                    Some(Resp::Body(b)) => {
                        let _ = write!(s, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", b.len());
                        let _ = s.write_all(b);
                    }
                    Some(Resp::Truncated(b, n)) => {
                        let _ = write!(s, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", b.len());
                        let _ = s.write_all(&b[..*n]);
                    }
                    None => {
                        let _ = write!(s, "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                    }
                }
            }
        });
        Self { port, routes }
    }
    fn base(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }
    fn put(&self, path: &str, r: Resp) {
        self.routes.lock().unwrap().insert(path.to_string(), r);
    }
    fn set_releases(&self, rels: Vec<Value>) {
        self.put("/repos/eduardocruz/meme-node/releases", Resp::Body(serde_json::to_vec(&rels).unwrap()));
    }
}

static N: AtomicU32 = AtomicU32::new(0);
fn tmp() -> PathBuf {
    let d = std::env::temp_dir().join(format!("watcher-update-test-{}-{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn key(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}
fn keys(k: &SigningKey) -> Vec<sign::ReleaseKey> {
    let p = k.verifying_key().to_bytes();
    vec![sign::ReleaseKey { id: sign::key_id(&p), public: p, revoked: false }]
}

/// Archive entries as `(path, bytes)`.
fn targz_files(files: &[(&str, &[u8])]) -> Vec<u8> {
    let gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    let mut b = tar::Builder::new(gz);
    for (path, bin) in files {
        let mut h = tar::Header::new_gnu();
        h.set_path(path).unwrap();
        h.set_size(bin.len() as u64);
        h.set_mode(0o755);
        h.set_cksum();
        b.append(&h, *bin).unwrap();
    }
    b.into_inner().unwrap().finish().unwrap()
}

/// The Linux package layout (scripts/package_linux.sh): a directory with the binary, the installer and the units.
fn targz(bin: &[u8]) -> Vec<u8> {
    targz_files(&[("meme-watcher-0.2.0-linux-x86_64/meme-watcher", bin), ("meme-watcher-0.2.0-linux-x86_64/install_linux.sh", b"#!/bin/sh"), ("meme-watcher-0.2.0-linux-x86_64/deploy/meme-watcher.service", b"[Unit]")])
}

#[derive(Default)]
struct Mods {
    min_version: Option<&'static str>,
    /// Serve these bytes instead of the signed artifact.
    swap_artifact: Option<Vec<u8>>,
    /// Flip a byte of the manifest after signing.
    tamper_manifest: bool,
    truncate_at: Option<usize>,
    /// Archive bytes to sign and serve instead of the Linux layout.
    archive: Option<Vec<u8>>,
    /// Download URL host override (for the host allow-list test).
    evil_url: bool,
    /// Sign the manifest for this platform instead of the real one.
    manifest_target: Option<&'static str>,
}

/// Build, sign (with `signer`) and publish a release `version` on the fake server; returns its API JSON.
fn publish(srv: &Server, signer: &SigningKey, version: &str, bin: &[u8], m: Mods) -> Value {
    let dir = tmp();
    let art = dir.join(sign::artifact_name(version, m.manifest_target.unwrap_or(TARGET)));
    let tgz = m.archive.clone().unwrap_or_else(|| targz(bin));
    std::fs::write(&art, &tgz).unwrap();
    let s = sign::sign_artifact(signer, &art, version, m.manifest_target.unwrap_or(TARGET), m.min_version.unwrap_or("0.1.0"), "2026-11-29", None).unwrap();
    let name = sign::artifact_name(version, TARGET); // the asset names this platform looks for, whatever the manifest inside says
    let mut manifest = std::fs::read(&s.manifest_path).unwrap();
    if m.tamper_manifest {
        let i = manifest.iter().position(|b| *b == b'0').unwrap();
        manifest[i] = b'1';
    }
    let sig = std::fs::read(&s.sig_path).unwrap();
    let served = m.swap_artifact.unwrap_or(tgz);
    srv.put(&format!("/dl/{name}.manifest.json"), Resp::Body(manifest));
    srv.put(&format!("/dl/{name}.sig"), Resp::Body(sig));
    match m.truncate_at {
        Some(n) => srv.put(&format!("/dl/{name}"), Resp::Truncated(served, n)),
        None => srv.put(&format!("/dl/{name}"), Resp::Body(served)),
    }
    let url = |n: &str| if m.evil_url { format!("https://evil.example/{n}") } else { format!("{}/dl/{n}", srv.base()) };
    json!({"tag_name": format!("v{version}"), "draft": false, "prerelease": false, "assets": [
        {"name": name, "browser_download_url": url(&name)},
        {"name": format!("{name}.manifest.json"), "browser_download_url": url(&format!("{name}.manifest.json"))},
        {"name": format!("{name}.sig"), "browser_download_url": url(&format!("{name}.sig"))},
    ]})
}

struct Env {
    srv: Server,
    o: Options,
    exe: PathBuf,
}

fn env(current: &str, trusted: &SigningKey) -> Env {
    let srv = Server::start();
    let root = tmp();
    let bindir = root.join("bin");
    std::fs::create_dir_all(&bindir).unwrap();
    let exe = bindir.join("meme-watcher");
    std::fs::write(&exe, b"OLD BINARY").unwrap();
    let o = Options {
        api_base: srv.base(),
        repo: update::DEFAULT_RELEASE_REPO.into(),
        proxy: None,
        data_dir: root.join("home"),
        exe: exe.clone(),
        keys: keys(trusted),
        target: TARGET.into(),
        current: current.into(),
        force: false,
        prerelease: false,
        to: None,
        health_check: false,
    };
    Env { srv, o, exe }
}

fn untouched(e: &Env) {
    assert_eq!(std::fs::read(&e.exe).unwrap(), b"OLD BINARY");
    let dir = e.exe.parent().unwrap();
    let names: Vec<_> = std::fs::read_dir(dir).unwrap().map(|d| d.unwrap().file_name().to_string_lossy().to_string()).collect();
    assert_eq!(names, vec!["meme-watcher"], "no stray files next to the binary: {names:?}");
    if let Ok(rd) = std::fs::read_dir(e.o.data_dir.join("update")) {
        for d in rd {
            let n = d.unwrap().file_name().to_string_lossy().to_string();
            assert!(!n.ends_with(".part"), "partial download left behind: {n}");
        }
    }
}

fn err(r: anyhow::Result<impl std::fmt::Debug>) -> String {
    format!("{:#}", r.unwrap_err())
}

#[test]
fn good_update_then_rollback_toggle() {
    let k = key(1);
    let e = env("0.1.0", &k);
    let r = publish(&e.srv, &k, "0.2.0", b"NEW BINARY v0.2.0", Mods::default());
    let old = publish(&e.srv, &k, "0.1.0", b"whatever", Mods::default());
    e.srv.set_releases(vec![old, r]);

    match update::check(&e.o).unwrap() {
        Check::Available(c) => assert_eq!(c.version.to_string(), "0.2.0"),
        c => panic!("{c:?}"),
    }
    untouched(&e); // a check changes nothing

    let a = update::apply(&e.o).unwrap().unwrap();
    assert_eq!((a.from.as_str(), a.to.as_str()), ("0.1.0", "0.2.0"));
    assert_eq!(std::fs::read(&e.exe).unwrap(), b"NEW BINARY v0.2.0");
    assert_eq!(std::fs::read(&a.prev).unwrap(), b"OLD BINARY");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&e.exe).unwrap().permissions().mode() & 0o777, 0o755);
    }
    let names: Vec<_> = std::fs::read_dir(e.exe.parent().unwrap()).unwrap().map(|d| d.unwrap().file_name().to_string_lossy().to_string()).collect();
    assert!(!names.iter().any(|n| n.ends_with(".new") || n.ends_with(".swap")), "{names:?}");
    let st = update::read_status(&e.o.data_dir);
    assert_eq!(st["state"], "installed");
    assert_eq!(st["latest"], "0.2.0");

    // Rollback restores the old binary and keeps the new one as .prev; again toggles back.
    let (from, to) = update::rollback(&e.o).unwrap();
    assert_eq!((from.as_str(), to.as_str()), ("0.2.0", "0.1.0"));
    assert_eq!(std::fs::read(&e.exe).unwrap(), b"OLD BINARY");
    assert_eq!(std::fs::read(&a.prev).unwrap(), b"NEW BINARY v0.2.0");
    assert_eq!(update::read_status(&e.o.data_dir)["state"], "rolled-back");
    update::rollback(&e.o).unwrap();
    assert_eq!(std::fs::read(&e.exe).unwrap(), b"NEW BINARY v0.2.0");
}

#[test]
fn up_to_date_and_no_releases() {
    let k = key(1);
    let e = env("0.2.0", &k);
    e.srv.set_releases(vec![]);
    assert!(matches!(update::check(&e.o).unwrap(), Check::UpToDate { latest: None }));
    e.srv.set_releases(vec![publish(&e.srv, &k, "0.2.0", b"x", Mods::default())]);
    assert!(matches!(update::check(&e.o).unwrap(), Check::UpToDate { .. }));
    assert!(update::apply(&e.o).unwrap().is_none());
    untouched(&e);
}

#[test]
fn bad_signature_and_tampered_manifest_refused() {
    let k = key(1);
    let e = env("0.1.0", &k);
    e.srv.set_releases(vec![publish(&e.srv, &k, "0.2.0", b"NEW", Mods { tamper_manifest: true, ..Default::default() })]);
    let m = err(update::apply(&e.o));
    assert!(m.contains("bad signature"), "{m}");
    untouched(&e);
    assert_eq!(update::read_status(&e.o.data_dir)["state"], "update-failed");
}

#[test]
fn unknown_key_refused_and_empty_key_list_refused() {
    let trusted = key(1);
    let e = env("0.1.0", &trusted);
    e.srv.set_releases(vec![publish(&e.srv, &key(2), "0.2.0", b"NEW", Mods::default())]);
    let m = err(update::apply(&e.o));
    assert!(m.contains("unknown key"), "{m}");
    untouched(&e);
    let mut o = e.o.clone();
    o.keys = vec![];
    let m = err(update::apply(&o));
    assert!(m.contains("no release keys"), "{m}");
    untouched(&e);
    // A revoked key is refused even though it is in the list.
    let mut o = e.o.clone();
    o.keys = keys(&key(2));
    o.keys[0].revoked = true;
    assert!(err(update::apply(&o)).contains("revoked"));
    untouched(&e);
}

#[test]
fn wrong_sha_refused_before_swap() {
    let k = key(1);
    let e = env("0.1.0", &k);
    let good = targz(b"NEW BINARY");
    let mut evil = good.clone();
    let last = evil.len() - 5;
    evil[last] ^= 0xff; // same size, different bytes
    e.srv.set_releases(vec![publish(&e.srv, &k, "0.2.0", b"NEW BINARY", Mods { swap_artifact: Some(evil), ..Default::default() })]);
    let m = err(update::apply(&e.o));
    assert!(m.contains("sha256 mismatch"), "{m}");
    untouched(&e);
}

#[test]
fn artifact_longer_or_shorter_than_signed_size_refused() {
    let k = key(1);
    let e = env("0.1.0", &k);
    let mut longer = targz(b"NEW BINARY");
    longer.extend_from_slice(b"trailing");
    e.srv.set_releases(vec![publish(&e.srv, &k, "0.2.0", b"NEW BINARY", Mods { swap_artifact: Some(longer), ..Default::default() })]);
    assert!(err(update::apply(&e.o)).contains("signed manifest says"));
    untouched(&e);
}

#[test]
fn downgrade_refused_unless_forced() {
    let k = key(1);
    let e = env("0.3.0", &k);
    e.srv.set_releases(vec![publish(&e.srv, &k, "0.2.0", b"OLDER", Mods::default())]);
    // Newest release is older than what runs: nothing to do, nothing changes.
    assert!(update::apply(&e.o).unwrap().is_none());
    untouched(&e);
    // Asking for the older one explicitly is a downgrade: refused.
    let mut o = e.o.clone();
    o.to = Some("0.2.0".into());
    assert!(err(update::apply(&o)).contains("refusing downgrade"));
    untouched(&e);
    // --force allows it (signature and min_version still apply).
    o.force = true;
    let a = update::apply(&o).unwrap().unwrap();
    assert_eq!((a.from.as_str(), a.to.as_str()), ("0.3.0", "0.2.0"));
    assert_eq!(std::fs::read(&e.exe).unwrap(), b"OLDER");
}

#[test]
fn replayed_asset_under_newer_tag_is_skipped() {
    // A genuine old signed release replayed under a newer tag name.
    let k = key(1);
    let e = env("0.1.0", &k);
    let mut r = publish(&e.srv, &k, "0.1.0", b"REPLAY", Mods::default());
    r["tag_name"] = "v0.9.0".into();
    // asset names carry 0.1.0, so the 0.9.0 lookup finds no assets: the release is skipped
    e.srv.set_releases(vec![r]);
    assert!(matches!(update::check(&e.o).unwrap(), Check::UpToDate { latest: None }));
    untouched(&e);
}

#[test]
fn min_version_enforced_even_with_force() {
    let k = key(1);
    let e = env("0.1.0", &k);
    e.srv.set_releases(vec![publish(&e.srv, &k, "0.5.0", b"NEW", Mods { min_version: Some("0.4.0"), ..Default::default() })]);
    let mut o = e.o.clone();
    assert!(err(update::apply(&o)).contains("needs at least version 0.4.0"));
    o.force = true;
    assert!(err(update::apply(&o)).contains("needs at least version 0.4.0"));
    untouched(&e);
}

#[test]
fn interrupted_download_changes_nothing() {
    let k = key(1);
    let e = env("0.1.0", &k);
    e.srv.set_releases(vec![publish(&e.srv, &k, "0.2.0", b"NEW BINARY", Mods { truncate_at: Some(10), ..Default::default() })]);
    let m = err(update::apply(&e.o));
    assert!(m.contains("interrupted") || m.contains("download"), "{m}");
    untouched(&e);
    // The next try works once the server is whole again.
    e.srv.set_releases(vec![publish(&e.srv, &k, "0.2.0", b"NEW BINARY", Mods::default())]);
    assert!(update::apply(&e.o).unwrap().is_some());
    assert_eq!(std::fs::read(&e.exe).unwrap(), b"NEW BINARY");
}

#[test]
fn download_host_outside_github_refused() {
    let k = key(1);
    let e = env("0.1.0", &k);
    e.srv.set_releases(vec![publish(&e.srv, &k, "0.2.0", b"NEW", Mods { evil_url: true, ..Default::default() })]);
    assert!(err(update::apply(&e.o)).contains("GitHub only"));
    untouched(&e);
}

#[test]
fn rollback_needs_a_recorded_unmodified_prev() {
    let k = key(1);
    let e = env("0.1.0", &k);
    assert!(err(update::rollback(&e.o)).contains("nothing to roll back"));
    e.srv.set_releases(vec![publish(&e.srv, &k, "0.2.0", b"NEW", Mods::default())]);
    let a = update::apply(&e.o).unwrap().unwrap();
    std::fs::write(&a.prev, b"TAMPERED").unwrap();
    assert!(err(update::rollback(&e.o)).contains("changed on disk"));
    assert_eq!(std::fs::read(&e.exe).unwrap(), b"NEW");
}

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_meme-watcher")
}

fn run(args: &[&str]) -> (bool, String, String) {
    let o = std::process::Command::new(bin()).args(args).output().unwrap();
    (o.status.success(), String::from_utf8_lossy(&o.stdout).to_string(), String::from_utf8_lossy(&o.stderr).to_string())
}

#[test]
fn version_flag_format() {
    let (ok, out, _) = run(&["--version"]);
    assert!(ok);
    let l = out.trim();
    let re_ok = l.strip_prefix("meme-watcher ").and_then(|r| r.split_once(" (")).and_then(|(v, rest)| {
        let rest = rest.strip_suffix(')')?;
        let (sha, date) = rest.split_once(", ")?;
        Some(v == env!("CARGO_PKG_VERSION") && (sha == "unknown" || (sha.len() == 7 && sha.bytes().all(|b| b.is_ascii_hexdigit()))) && date.len() == 10 && date.as_bytes()[4] == b'-' && date.as_bytes()[7] == b'-')
    });
    assert_eq!(re_ok, Some(true), "{l}");
    let (ok, out, _) = run(&["status", "--port", "1"]);
    assert!(ok);
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["product"], "meme-watcher");
    assert_eq!(v["version"], env!("CARGO_PKG_VERSION"));
}

#[test]
fn keygen_and_sign_roundtrip_via_cli() {
    let d = tmp();
    let keyf = d.join("release.key");
    let (ok, out, err) = run(&["release", "keygen", "--out", keyf.to_str().unwrap()]);
    assert!(ok, "{err}");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&keyf).unwrap().permissions().mode() & 0o777, 0o600);
    }
    // Never overwrites.
    assert!(!run(&["release", "keygen", "--out", keyf.to_str().unwrap()]).0);
    // The public key entry printed is accepted by the key-list parser.
    let json_start = out.find('{').unwrap();
    let entry: Value = serde_json::from_str(&out[json_start..]).unwrap();
    let keys = sign::parse_keys(&json!({"schema": 1, "keys": [entry]}).to_string()).unwrap();
    assert!(!out.contains(&std::fs::read_to_string(&keyf).unwrap().trim().to_string()), "the private seed must not be printed");

    let art = d.join(sign::artifact_name("0.2.0", TARGET));
    std::fs::write(&art, targz(b"BIN")).unwrap();
    let (ok, _, err) = run(&["release", "sign", "--key", keyf.to_str().unwrap(), "--artifact", art.to_str().unwrap(), "--version", "0.2.0", "--target", TARGET]);
    assert!(ok, "{err}");
    let m = std::fs::read(format!("{}.manifest.json", art.display())).unwrap();
    let s = std::fs::read(format!("{}.sig", art.display())).unwrap();
    let man = sign::verify_manifest(&keys, &m, &s).unwrap();
    assert_eq!((man.version.as_str(), man.target.as_str()), ("0.2.0", TARGET));
    // Wrong artifact name is refused.
    let bad = d.join("other.tar.gz");
    std::fs::write(&bad, b"x").unwrap();
    assert!(!run(&["release", "sign", "--key", keyf.to_str().unwrap(), "--artifact", bad.to_str().unwrap(), "--version", "0.2.0", "--target", TARGET]).0);
    // A key file readable by others is refused.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&keyf, std::fs::Permissions::from_mode(0o644)).unwrap();
        let (ok, _, err) = run(&["release", "sign", "--key", keyf.to_str().unwrap(), "--artifact", art.to_str().unwrap(), "--version", "0.2.0", "--target", TARGET]);
        assert!(!ok && err.contains("accessible to other users"), "{err}");
    }
}

#[test]
fn keygen_refuses_inside_a_git_work_tree() {
    let d = tmp();
    std::fs::create_dir_all(d.join(".git")).unwrap();
    let keyf: &Path = &d.join("sub-release.key");
    let (ok, _, err) = run(&["release", "keygen", "--out", keyf.to_str().unwrap()]);
    assert!(!ok && err.contains("git work tree"), "{err}");
    assert!(!keyf.exists());
}

#[test]
fn shipped_binary_refuses_updates_without_embedded_keys_or_a_proper_name() {
    // This test binary is not named meme-watcher once copied here, and the embedded key list is empty until the
    // real release key is committed: either way `update` must refuse rather than act.
    let d = tmp();
    let copy = d.join("not-the-watcher");
    std::fs::copy(bin(), &copy).unwrap();
    let o = std::process::Command::new(&copy).args(["update", "--check", "--data-dir", d.join("h").to_str().unwrap()]).output().unwrap();
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("not named meme-watcher"));
}

#[test]
fn macos_app_layout_updates_core_and_tray_and_rolls_back_both() {
    let k = key(1);
    let e = env("0.1.0", &k);
    // Lay the installed binary out like Meme Watcher.app/Contents/MacOS with a tray binary beside it.
    let tray = e.exe.with_file_name("meme-watcher-tray");
    std::fs::write(&tray, b"OLD TRAY").unwrap();
    let mac = targz_files(&[
        ("Meme Watcher.app/Contents/Info.plist", b"<plist/>"),
        ("Meme Watcher.app/Contents/MacOS/meme-watcher-tray", b"NEW TRAY"),
        ("Meme Watcher.app/Contents/MacOS/meme-watcher", b"NEW CORE"),
    ]);
    e.srv.set_releases(vec![publish(&e.srv, &k, "0.2.0", b"", Mods { archive: Some(mac), ..Default::default() })]);
    update::apply(&e.o).unwrap().unwrap();
    assert_eq!(std::fs::read(&e.exe).unwrap(), b"NEW CORE");
    assert_eq!(std::fs::read(&tray).unwrap(), b"NEW TRAY");
    assert_eq!(std::fs::read(e.exe.with_file_name("meme-watcher.prev")).unwrap(), b"OLD BINARY");
    assert_eq!(std::fs::read(e.exe.with_file_name("meme-watcher-tray.prev")).unwrap(), b"OLD TRAY");
    update::rollback(&e.o).unwrap();
    assert_eq!(std::fs::read(&e.exe).unwrap(), b"OLD BINARY");
    assert_eq!(std::fs::read(&tray).unwrap(), b"OLD TRAY");
}

#[test]
fn archive_without_the_binary_is_refused() {
    let k = key(1);
    let e = env("0.1.0", &k);
    let bad = targz_files(&[("meme-watcher-0.2.0-linux-x86_64/readme.txt", b"hi"), ("deploy/meme-watcher", b"not the core")]);
    e.srv.set_releases(vec![publish(&e.srv, &k, "0.2.0", b"", Mods { archive: Some(bad), ..Default::default() })]);
    assert!(err(update::apply(&e.o)).contains("contains no meme-watcher"));
    untouched(&e);
}

#[test]
fn run_serves_status_on_loopback() {
    let port = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let home = tmp();
    let mut child = std::process::Command::new(bin()).args(["run", "--port", &port.to_string(), "--home", home.to_str().unwrap()]).current_dir(&home).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).spawn().unwrap();
    let mut body = None;
    for _ in 0..50 {
        std::thread::sleep(std::time::Duration::from_millis(100));
        if let Ok(mut s) = std::net::TcpStream::connect(("127.0.0.1", port)) {
            write!(s, "GET /api/status HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").unwrap();
            let mut t = String::new();
            s.read_to_string(&mut t).unwrap();
            body = t.split_once("\r\n\r\n").map(|x| x.1.to_string());
            break;
        }
    }
    let (ok, cli, _) = run(&["status", "--port", &port.to_string()]);
    let _ = child.kill();
    let _ = child.wait();
    let v: Value = serde_json::from_str(&body.expect("status endpoint did not come up")).unwrap();
    assert_eq!(v["version"], env!("CARGO_PKG_VERSION"));
    assert!(["starting", "offline"].contains(&v["state"].as_str().unwrap()), "{v}");
    assert!(v["update_available"].is_null());
    assert_eq!(v["dashboard_url"], format!("http://127.0.0.1:{port}/"));
    assert!(ok && serde_json::from_str::<Value>(&cli).unwrap()["version"] == env!("CARGO_PKG_VERSION"));
}

// ---------------------------------------------------------------------------------------------- health check, platform, plain language

#[cfg(unix)]
fn script(version_line: &str, exit: i32) -> Vec<u8> {
    format!("#!/bin/sh\necho \"{version_line}\"\nexit {exit}\n").into_bytes()
}

/// The new binary starts and reports the new version: the update stays, and the status says so in plain words.
#[cfg(unix)]
#[test]
fn health_check_passes_when_the_new_binary_reports_its_version() {
    let k = key(1);
    let mut e = env("0.1.0", &k);
    e.o.health_check = true;
    e.srv.set_releases(vec![publish(&e.srv, &k, "0.2.0", &script("meme-watcher 0.2.0 (abc1234, 2026-12-03)", 0), Mods::default())]);
    let a = update::apply(&e.o).unwrap().unwrap();
    assert_eq!(a.to, "0.2.0");
    assert!(std::fs::read(&e.exe).unwrap().starts_with(b"#!/bin/sh"));
    let st = update::read_status(&e.o.data_dir);
    assert_eq!(st["state"], "installed");
    assert_eq!(st["plain"], "Updated to version 0.2.0. Restart Meme Watcher to use it.");
}

/// A new binary that reports another version, exits with an error, or cannot start at all is rolled back automatically: the old binary is byte for byte
/// where it was, nothing is left beside it, and the status says "Update failed, kept the old version".
#[cfg(unix)]
#[test]
fn failed_health_check_puts_the_old_version_back() {
    let k = key(1);
    let cases: [(&str, Vec<u8>); 3] = [("wrong version", script("meme-watcher 0.9.9 (x, y)", 0)), ("exits with an error", script("meme-watcher 0.2.0 (x, y)", 3)), ("cannot start", b"not a program".to_vec())];
    for (tag, bin) in cases {
        let mut e = env("0.1.0", &k);
        e.o.health_check = true;
        e.srv.set_releases(vec![publish(&e.srv, &k, "0.2.0", &bin, Mods::default())]);
        let m = err(update::apply(&e.o));
        assert!(m.contains("did not start properly") && m.contains("old version was put back"), "{tag}: {m}");
        untouched(&e);
        assert!(!e.o.data_dir.join("update/state.json").exists(), "{tag}: no update is recorded");
        let st = update::read_status(&e.o.data_dir);
        assert_eq!(st["state"], "update-failed", "{tag}");
        assert!(st["plain"].as_str().unwrap().starts_with("Update failed, kept the old version"), "{tag}: {st}");
    }
}

/// A release signed for another platform (valid signature, wrong `target`) is refused before anything is downloaded or written.
#[test]
fn manifest_for_another_platform_is_refused() {
    let k = key(1);
    let e = env("0.1.0", &k);
    e.srv.set_releases(vec![publish(&e.srv, &k, "0.2.0", b"NEW", Mods { manifest_target: Some("macos-aarch64"), ..Default::default() })]);
    let m = err(update::apply(&e.o));
    assert!(m.contains("manifest is for target") && m.contains("macos-aarch64"), "{m}");
    untouched(&e);
}

/// What the menu and the dashboard say: plain sentences for every state, and none of the technical words.
#[test]
fn status_sentences_are_plain_language() {
    let t = |s: &str, l: Option<&str>, m: Option<&str>| update::plain_text(s, "0.2.0", l, m);
    assert_eq!(t("up-to-date", None, None), "You're up to date (version 0.2.0).");
    assert!(t("available", Some("0.3.0"), None).starts_with("A newer version is available (0.3.0). To get it,"));
    assert_eq!(t("check-failed", None, Some("this computer could not reach the update server")), "Couldn't check: this computer could not reach the update server. Nothing was changed.");
    assert_eq!(t("updating", None, None), "Updating...");
    assert_eq!(t("rolled-back", None, None), "Went back to the previous version. Restart Meme Watcher to use it.");
    assert_eq!(t("update-failed", None, Some("no network")), "Update failed, kept the old version (no network).");
    assert!(t("check-failed", None, None).contains("Nothing was changed"));
    assert_eq!(t("", None, None), "Updates have not been checked yet.");
    for s in ["up-to-date", "available", "updating", "installed", "rolled-back", "update-failed", "check-failed"] {
        let x = t(s, Some("0.3.0"), None).to_lowercase();
        assert!(!["sha", "signature", "manifest", "ed25519", "tar.gz"].iter().any(|w| x.contains(w)), "{x}");
    }
}

/// Every outcome of a manual check maps to one plain sentence plus a time, for the page's "Check for update" button.
#[test]
fn check_outcomes_map_to_plain_words_with_a_time() {
    use meme_node::update::check_outcome;
    let k = key(1);
    let e = env("0.2.0", &k);
    // the release list answers 404 (a private or missing repo): the same thing Eduardo's Mac saw
    let v = check_outcome("0.2.0", &update::check(&e.o), 1_700_000_000);
    assert_eq!((v["ok"].clone(), v["state"].clone()), (false.into(), "check-failed".into()));
    assert!(v["plain"].as_str().unwrap().starts_with("Couldn't check: the place where updates are published could not be found"), "{v}");
    assert!(v["detail"].as_str().unwrap().contains("HTTP 404"));
    // no release published yet
    e.srv.set_releases(vec![]);
    let v = check_outcome("0.2.0", &update::check(&e.o), 1_700_000_000);
    assert_eq!((v["ok"].clone(), v["state"].clone()), (true.into(), "up-to-date".into()));
    assert_eq!(v["plain"], "You're up to date (version 0.2.0). No newer release has been published yet.");
    assert!(v["checked"].as_str().unwrap().starts_with("2023-11-14T"));
    // up to date with a release of the same version
    e.srv.set_releases(vec![publish(&e.srv, &k, "0.2.0", b"x", Mods::default())]);
    let v = check_outcome("0.2.0", &update::check(&e.o), 1_700_000_000);
    assert_eq!(v["plain"], "You're up to date (version 0.2.0).");
    // a newer signed release
    e.srv.set_releases(vec![publish(&e.srv, &k, "0.3.0", b"x", Mods::default())]);
    let v = check_outcome("0.2.0", &update::check(&e.o), 1_700_000_000);
    assert_eq!((v["ok"].clone(), v["state"].clone(), v["latest"].clone()), (true.into(), "available".into(), "0.3.0".into()));
    assert!(v["plain"].as_str().unwrap().starts_with("A newer version is available (0.3.0)."));
    // a release signed by a key this build does not trust
    e.srv.set_releases(vec![publish(&e.srv, &key(9), "0.3.0", b"x", Mods::default())]);
    let v = check_outcome("0.2.0", &update::check(&e.o), 1_700_000_000);
    assert_eq!((v["ok"].clone(), v["state"].clone()), (false.into(), "check-failed".into()));
    assert!(v["plain"].as_str().unwrap().starts_with("Couldn't check: the update on offer is not signed by a key this version trusts"), "{v}");
    assert!(v["detail"].as_str().unwrap().contains("unknown key"));
}

#[test]
fn failure_reasons_are_said_in_plain_words() {
    use meme_node::update::plain_reason;
    let cases = [
        ("release repo not found or private: eduardocruz/meme-node (HTTP 404). Set X", "the place where updates are published could not be found"),
        ("HTTP 404", "the place where updates are published could not be found"),
        ("request failed: io: Connection refused", "could not reach the update server"),
        ("download failed: timed out", "could not reach the update server"),
        ("HTTP 403 rate limit exceeded", "limiting requests"),
        ("HTTP 503", "having problems"),
        ("bad signature: refusing", "not signed by a key this version trusts"),
        ("signed by unknown key abcd: refusing", "not signed by a key this version trusts"),
        ("no release keys are embedded in this binary: refusing every update", "not signed by a key this version trusts"),
        ("release list is not JSON", "not in the expected form"),
        ("manifest is for target \"linux-x86_64\", this is macos-aarch64", "no update has been published for this kind of computer"),
        ("this executable is not named meme-watcher (x)", "cannot update itself"),
        ("something nobody planned for", "something unexpected went wrong"),
    ];
    for (raw, want) in cases {
        let p = plain_reason(raw);
        assert!(p.contains(want), "{raw} -> {p}");
        assert!(!p.ends_with('.'), "{p}");
        assert!(!["http", "sha256", "manifest", "ed25519", "tar.gz"].iter().any(|w| p.to_lowercase().contains(w)), "{p}");
    }
    // the 404 sentence tells the person what it means
    assert!(plain_reason("HTTP 404").contains("no update has been published"));
}

/// An unreachable update server is reported (and recorded) in plain words, never as silence.
#[test]
fn an_unreachable_server_is_recorded_as_a_plain_failure() {
    let k = key(1);
    let mut e = env("0.2.0", &k);
    e.o.api_base = "http://127.0.0.1:1".into();
    let v = update::check_now(&e.o);
    assert_eq!((v["ok"].clone(), v["state"].clone()), (false.into(), "check-failed".into()));
    assert!(v["plain"].as_str().unwrap().starts_with("Couldn't check: "), "{v}");
    let st = update::read_status(&e.o.data_dir);
    assert_eq!(st["state"], "check-failed");
    assert!(st["plain"].as_str().unwrap().starts_with("Couldn't check: "));
}
