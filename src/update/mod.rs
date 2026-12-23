//! Meme Watcher self-update: signed releases from GitHub Releases, verified before anything is written over the
//! running binary, with a rollback path (docs/WATCHER-RELEASES.md).
//!
//! Flow: list releases (GitHub API, no auth) -> pick the newest release that has this target's artifact, manifest
//! and `.sig` -> download manifest + signature, verify the Ed25519 signature with the embedded key list -> policy
//! (product, target, version, anti-downgrade, `min_version`) -> download the artifact, check size and sha256 against
//! the signed manifest -> unpack the one binary -> write it next to the running executable, fsync -> keep the old
//! binary as `meme-watcher.prev` -> atomic rename over the executable. Nothing else is touched: no restart, no other
//! process, no other file. Update traffic is separate from the 6529 P2P traffic and never carries operator identity.
pub mod net;
pub mod sign;

use crate::version::{self, Semver};
use anyhow::{anyhow, bail, ensure, Context, Result};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sign::{Manifest, ReleaseKey};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// The compiled-in release source (`owner/name` on GitHub). This is the ONE line to change when releases move to a
/// separate public releases-only repository. Overridable at run time by `$MEME_WATCHER_RELEASE_REPO` or `--repo`.
/// The source is not trusted: every release must still verify against the embedded release keys.
pub const DEFAULT_RELEASE_REPO: &str = "eduardocruz/meme-node";
/// Environment variable that overrides [`DEFAULT_RELEASE_REPO`] (the flag `--repo` wins over it).
pub const RELEASE_REPO_ENV: &str = "MEME_WATCHER_RELEASE_REPO";
pub const BIN_NAME: &str = "meme-watcher";
const MAX_BINARY: u64 = 256 << 20;
const MAX_ARTIFACT: u64 = 300 << 20;

#[derive(Debug, Clone)]
pub struct Options {
    pub api_base: String,
    pub repo: String,
    pub proxy: Option<String>,
    /// The watcher's own home (`~/.meme-watcher`): holds `update/` (status, state, partial downloads).
    pub data_dir: PathBuf,
    /// The executable to replace. Normally `current_exe()`.
    pub exe: PathBuf,
    pub keys: Vec<ReleaseKey>,
    pub target: String,
    pub current: String,
    /// Allow a downgrade or a reinstall of the same version (never bypasses `min_version` or the signature).
    pub force: bool,
    pub prerelease: bool,
    /// Install exactly this version instead of the newest one.
    pub to: Option<String>,
    /// After the swap, start the new binary (`--version`) and require it to report the new version; otherwise put the old one back.
    /// Always true for the real binary; only tests that install placeholder bytes turn it off.
    pub health_check: bool,
}

/// The watcher's home: `$MEME_WATCHER_HOME`, else systemd's `$STATE_DIRECTORY` (the units make it the only writable
/// state path), else `~/.meme-watcher`.
pub fn default_home() -> Result<PathBuf> {
    if let Ok(h) = std::env::var("MEME_WATCHER_HOME") {
        if !h.is_empty() {
            return Ok(PathBuf::from(h));
        }
    }
    if let Ok(h) = std::env::var("STATE_DIRECTORY") {
        if let Some(first) = h.split(':').next().filter(|f| !f.is_empty()) {
            return Ok(PathBuf::from(first));
        }
    }
    Ok(PathBuf::from(std::env::var("HOME").map_err(|_| anyhow!("no HOME: pass --data-dir"))?).join(".meme-watcher"))
}

/// Validate `owner/name` (GitHub charset, exactly one slash, no `..`).
pub fn parse_repo(s: &str) -> Result<String> {
    let s = s.trim();
    let ok_part = |p: &str| !p.is_empty() && p != "." && p != ".." && p.len() <= 100 && p.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
    let mut it = s.split('/');
    match (it.next(), it.next(), it.next()) {
        (Some(o), Some(n), None) if ok_part(o) && ok_part(n) => Ok(s.to_string()),
        _ => bail!("invalid release repo {s:?}: expected owner/name (letters, digits, '-', '_', '.')"),
    }
}

/// Pick the release repo: explicit flag, else `$MEME_WATCHER_RELEASE_REPO` (non-empty), else the compiled-in default.
pub fn resolve_repo(flag: Option<&str>, env: Option<&str>) -> Result<String> {
    match flag.filter(|f| !f.is_empty()).or(env.filter(|e| !e.trim().is_empty())) {
        Some(r) => parse_repo(r),
        None => Ok(DEFAULT_RELEASE_REPO.into()),
    }
}

impl Options {
    /// Options for the running binary: its own executable, the embedded keys, GitHub.
    pub fn for_current(data_dir: Option<PathBuf>, proxy: Option<String>, api_base: Option<String>, repo: Option<String>) -> Result<Self> {
        let repo = resolve_repo(repo.as_deref(), std::env::var(RELEASE_REPO_ENV).ok().as_deref())?;
        let data_dir = match data_dir {
            Some(d) => d,
            None => default_home()?,
        };
        crate::follower::store::guard_path(&data_dir)?;
        let exe = std::env::current_exe().context("current_exe")?.canonicalize().context("canonicalize current_exe")?;
        ensure!(exe.file_name().and_then(|n| n.to_str()) == Some(BIN_NAME), "this executable is not named {BIN_NAME} ({}): self-update only replaces a binary called {BIN_NAME}", exe.display());
        Ok(Self {
            api_base: api_base.unwrap_or_else(|| net::DEFAULT_API.into()),
            repo,
            proxy,
            data_dir,
            exe,
            keys: sign::embedded_keys()?,
            target: version::platform(),
            current: version::VERSION.into(),
            force: false,
            prerelease: false,
            to: None,
            health_check: true,
        })
    }
    fn http(&self, secs: u64) -> Result<net::Http> {
        net::Http::new(&self.api_base, self.proxy.as_deref(), &version::user_agent(), Duration::from_secs(secs))
    }
    fn dir(&self) -> PathBuf {
        self.data_dir.join("update")
    }
}

#[derive(Debug, Clone)]
pub struct Candidate {
    pub tag: String,
    pub version: Semver,
    pub manifest: Manifest,
    pub artifact_url: String,
}

#[derive(Debug)]
pub enum Check {
    /// Nothing newer than the running version (latest seen, if any).
    UpToDate { latest: Option<String> },
    Available(Candidate),
}

struct Rel {
    version: Semver,
    tag: String,
    urls: [String; 3],
}

fn list_releases(o: &Options, http: &net::Http) -> Result<Vec<Rel>> {
    let url = format!("{}/repos/{}/releases?per_page=50", o.api_base.trim_end_matches('/'), o.repo);
    let body = http.get_bytes(&url, "application/vnd.github+json", 4 << 20).map_err(|e| {
        if e.to_string().starts_with("HTTP 404") {
            anyhow!("release repo not found or private: {} (HTTP 404). Set {RELEASE_REPO_ENV}=owner/name or pass --repo, or see docs/WATCHER-RELEASES.md", o.repo)
        } else {
            e
        }
    })?;
    let v: Value = serde_json::from_slice(&body).context("release list is not JSON")?;
    let arr = v.as_array().ok_or_else(|| anyhow!("release list is not an array"))?;
    let mut out = Vec::new();
    for r in arr {
        if r["draft"].as_bool().unwrap_or(false) {
            continue;
        }
        let Some(tag) = r["tag_name"].as_str() else { continue };
        let Some(ver) = tag.strip_prefix('v').and_then(|t| Semver::parse(t).ok()) else { continue };
        if (ver.is_prerelease() || r["prerelease"].as_bool().unwrap_or(false)) && !o.prerelease {
            continue;
        }
        let art = sign::artifact_name(&ver.to_string(), &o.target);
        let names = [art.clone(), format!("{art}.manifest.json"), format!("{art}.sig")];
        let find = |n: &str| r["assets"].as_array().and_then(|a| a.iter().find(|x| x["name"].as_str() == Some(n))).and_then(|x| x["browser_download_url"].as_str()).map(str::to_string);
        if let (Some(a), Some(m), Some(s)) = (find(&names[0]), find(&names[1]), find(&names[2])) {
            out.push(Rel { version: ver, tag: tag.to_string(), urls: [a, m, s] });
        }
    }
    out.sort_by(|a, b| b.version.cmp(&a.version));
    Ok(out)
}

/// Find the newest applicable release and verify its signed manifest. Network reads only.
pub fn check(o: &Options) -> Result<Check> {
    let cur = Semver::parse(&o.current)?;
    let http = o.http(60)?;
    let rels = list_releases(o, &http)?;
    let pick = match &o.to {
        Some(t) => {
            let want = Semver::parse(t.trim_start_matches('v'))?;
            rels.into_iter().find(|r| r.version == want).ok_or_else(|| anyhow!("no release {want} with assets for {}", o.target))?
        }
        None => match rels.into_iter().next() {
            Some(r) => r,
            None => return Ok(Check::UpToDate { latest: None }),
        },
    };
    if pick.version <= cur && !o.force {
        if pick.version < cur && o.to.is_some() {
            bail!("refusing downgrade from {cur} to {}: pass --force to allow it", pick.version);
        }
        return Ok(Check::UpToDate { latest: Some(pick.version.to_string()) });
    }
    let mbytes = http.get_bytes(&pick.urls[1], "application/octet-stream", sign::MANIFEST_MAX as u64)?;
    let sbytes = http.get_bytes(&pick.urls[2], "application/octet-stream", sign::SIG_MAX as u64)?;
    let m = sign::verify_manifest(&o.keys, &mbytes, &sbytes)?;
    // Policy, on the verified manifest only.
    ensure!(m.product == version::PRODUCT, "manifest is for product {:?}", m.product);
    ensure!(m.target == o.target, "manifest is for target {:?}, this is {}", m.target, o.target);
    ensure!(m.version == pick.version.to_string(), "manifest version {} does not match release tag {}", m.version, pick.tag);
    ensure!(m.artifact == sign::artifact_name(&m.version, &m.target), "manifest names an unexpected artifact {:?}", m.artifact);
    ensure!(m.size > 0 && m.size <= MAX_ARTIFACT, "manifest size {} out of range", m.size);
    let mv = Semver::parse(&m.version)?;
    let min = Semver::parse(&m.min_version)?;
    ensure!(cur >= min, "this release needs at least version {min} installed (you have {cur}): install it by hand, see docs/WATCHER-RELEASES.md");
    if mv <= cur {
        ensure!(o.force, "refusing downgrade from {cur} to {mv}: pass --force to allow it");
    }
    Ok(Check::Available(Candidate { tag: pick.tag, version: mv, manifest: m, artifact_url: pick.urls[0].clone() }))
}

#[derive(Debug)]
pub struct Applied {
    pub from: String,
    pub to: String,
    pub prev: PathBuf,
}

fn sibling(exe: &Path, suffix: &str) -> PathBuf {
    let mut n = exe.file_name().unwrap_or_default().to_os_string();
    n.push(suffix);
    exe.with_file_name(n)
}

fn sha_file(p: &Path) -> Result<String> {
    let mut f = std::fs::File::open(p).with_context(|| format!("open {}", p.display()))?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = std::io::Read::read(&mut f, &mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex::encode(h.finalize()))
}

fn sync_dir(p: &Path) {
    if let Some(d) = p.parent() {
        if let Ok(f) = std::fs::File::open(d) {
            let _ = f.sync_all();
        }
    }
}

/// Files the updater manages: the core binary, and (inside a macOS app bundle) the tray binary beside it.
const TRAY_NAME: &str = "meme-watcher-tray";

fn members(o: &Options) -> Vec<(&'static str, PathBuf)> {
    let mut v = vec![(BIN_NAME, o.exe.clone())];
    let tray = o.exe.with_file_name(TRAY_NAME);
    if tray.is_file() {
        v.push((TRAY_NAME, tray));
    }
    v
}

/// Unpack the wanted members from the tar.gz next to their destinations as `<dest>.new` (mode 0755, fsync).
/// Archive layouts: Linux `meme-watcher-<v>-linux-<arch>/meme-watcher` (plus installer files, ignored), macOS
/// `Meme Watcher.app/Contents/MacOS/{meme-watcher,meme-watcher-tray}`. Returns the names unpacked.
fn unpack_members(artifact: &Path, wanted: &[(&'static str, PathBuf)]) -> Result<Vec<&'static str>> {
    let f = std::fs::File::open(artifact)?;
    let mut ar = tar::Archive::new(flate2::read::GzDecoder::new(f));
    let mut done: Vec<&'static str> = vec![];
    for e in ar.entries()? {
        let mut e = e?;
        let path = e.path()?.to_path_buf();
        let Some(fname) = path.file_name().and_then(|n| n.to_str()).map(str::to_string) else { continue };
        let Some((name, dest)) = wanted.iter().find(|(n, _)| *n == fname) else { continue };
        let comps: Vec<_> = path.components().map(|c| c.as_os_str().to_string_lossy().to_string()).collect();
        if comps.iter().any(|c| c == ".." || c == "deploy") || done.contains(name) || !e.header().entry_type().is_file() {
            continue;
        }
        ensure!(e.size() > 0 && e.size() <= MAX_BINARY, "artifact entry {fname} has an unreasonable size {}", e.size());
        let new = sibling(dest, ".new");
        let mut out = {
            let mut o = std::fs::OpenOptions::new();
            o.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                o.mode(0o755);
            }
            o.open(&new).with_context(|| format!("write {} (is the install directory writable?)", new.display()))?
        };
        let n = std::io::copy(&mut e, &mut out)?;
        ensure!(n == e.size(), "short read from artifact");
        out.flush()?;
        out.sync_all()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&new, std::fs::Permissions::from_mode(0o755))?;
        }
        done.push(name);
    }
    ensure!(done.contains(&BIN_NAME), "artifact contains no {BIN_NAME} binary");
    Ok(done)
}

/// `meme-watcher update`: check, download, verify, swap. Returns None when already up to date.
pub fn apply(o: &Options) -> Result<Option<Applied>> {
    write_status(o, "updating", None, None);
    let res = apply_inner(o);
    match &res {
        Ok(Some(a)) => write_status(o, "installed", Some(&a.to), Some(&format!("updated {} -> {}; restart to run it", a.from, a.to))),
        Ok(None) => write_status(o, "up-to-date", None, None),
        Err(e) => write_status(o, "update-failed", None, Some(&format!("{e:#}"))),
    }
    res
}

fn apply_inner(o: &Options) -> Result<Option<Applied>> {
    let cand = match check(o)? {
        Check::UpToDate { .. } => return Ok(None),
        Check::Available(c) => c,
    };
    let m = &cand.manifest;
    let dir = o.dir();
    std::fs::create_dir_all(&dir)?;
    let part = dir.join(format!("{}.part", m.artifact));
    let http = o.http(30 * 60)?;
    let got = http.download(&cand.artifact_url, &part, m.size)?;
    if !got.eq_ignore_ascii_case(&m.sha256) {
        let _ = std::fs::remove_file(&part);
        bail!("sha256 mismatch: artifact is {got}, the signed manifest says {}: refusing", m.sha256);
    }
    // Verified. Only now does anything get written next to the running binary.
    let wanted = members(o);
    let r = (|| -> Result<Applied> {
        let unpacked = unpack_members(&part, &wanted)?;
        let mut swapped: Vec<PathBuf> = vec![];
        let mut shas = serde_json::Map::new();
        // Tray first, core last: the core is the one that matters if anything fails half way.
        for (name, dest) in wanted.iter().rev() {
            if !unpacked.contains(name) {
                continue;
            }
            match swap_in(dest) {
                Ok(old_sha) => {
                    shas.insert((*name).to_string(), old_sha.into());
                    swapped.push(dest.clone());
                }
                Err(e) => {
                    for d in &swapped {
                        let _ = restore_prev(d);
                    }
                    return Err(e);
                }
            }
        }
        sync_dir(&o.exe);
        resign_bundle(&o.exe);
        // Post-swap health check: the new core must start and report the new version, or everything swapped goes back.
        if o.health_check {
            if let Err(e) = health_check(&o.exe, &cand.version.to_string()) {
                for d in &swapped {
                    let _ = restore_prev(d);
                }
                sync_dir(&o.exe);
                resign_bundle(&o.exe);
                bail!("the new version did not start properly ({e:#}); the old version was put back");
            }
        }
        write_state(o, &o.current, &Value::Object(shas), &cand.version.to_string())?;
        Ok(Applied { from: o.current.clone(), to: cand.version.to_string(), prev: sibling(&o.exe, ".prev") })
    })();
    let _ = std::fs::remove_file(&part);
    for (_, d) in &wanted {
        let _ = std::fs::remove_file(sibling(d, ".new"));
    }
    r.map(Some)
}

/// Keep `dest` as `dest.prev` (hard link, or copy), then atomically rename `dest.new` over it. Returns the old sha256.
fn swap_in(dest: &Path) -> Result<String> {
    let new = sibling(dest, ".new");
    let prev = sibling(dest, ".prev");
    let old_sha = sha_file(dest)?;
    let _ = std::fs::remove_file(&prev);
    if std::fs::hard_link(dest, &prev).is_err() {
        std::fs::copy(dest, &prev).with_context(|| format!("write {}", prev.display()))?;
        std::fs::File::open(&prev)?.sync_all()?;
    }
    std::fs::rename(&new, dest).with_context(|| format!("replace {}", dest.display()))?;
    Ok(old_sha)
}

fn restore_prev(dest: &Path) -> Result<()> {
    std::fs::rename(sibling(dest, ".prev"), dest)?;
    Ok(())
}

/// Inside `Meme Watcher.app` the binaries are part of the bundle's ad-hoc code signature; refresh it (best effort,
/// only when the executable sits in `*.app/Contents/MacOS` and `codesign` exists).
fn resign_bundle(exe: &Path) {
    let Some(app) = exe.parent().and_then(Path::parent).and_then(Path::parent) else { return };
    if app.extension().and_then(|e| e.to_str()) == Some("app") && exe.parent().map(|p| p.ends_with("Contents/MacOS")).unwrap_or(false) {
        let _ = std::process::Command::new("codesign").args(["--force", "--deep", "--sign", "-"]).arg(app).output();
    }
}

/// `meme-watcher rollback`: swap the previous binary back (and keep the replaced one as `.prev`, so it toggles).
pub fn rollback(o: &Options) -> Result<(String, String)> {
    let prev = sibling(&o.exe, ".prev");
    ensure!(prev.is_file(), "no previous binary ({}): nothing to roll back to", prev.display());
    let st = read_state(o).ok_or_else(|| anyhow!("no update state in {}: refusing to restore an unrecorded binary", o.dir().display()))?;
    let shas = st["prev_sha256"].as_object().ok_or_else(|| anyhow!("update state has no prev_sha256"))?;
    // Verify every recorded previous file before touching anything.
    let todo: Vec<(&'static str, PathBuf, String)> = members(o)
        .into_iter()
        .filter_map(|(n, d)| shas.get(n).and_then(Value::as_str).map(|s| (n, d, s.to_string())))
        .filter(|(_, d, _)| sibling(d, ".prev").is_file())
        .collect();
    ensure!(todo.iter().any(|(n, _, _)| *n == BIN_NAME), "update state does not describe the previous {BIN_NAME}");
    for (_, d, want) in &todo {
        let have = sha_file(&sibling(d, ".prev"))?;
        ensure!(&have == want, "the previous binary {} changed on disk since the update (sha256 {have}, recorded {want}): refusing", d.display());
    }
    let prev_version = st["prev_version"].as_str().unwrap_or("?").to_string();
    let now_version = st["version"].as_str().unwrap_or("?").to_string();
    let mut new_shas = serde_json::Map::new();
    for (name, dest, _) in &todo {
        let prev = sibling(dest, ".prev");
        let swap = sibling(dest, ".swap");
        let cur_sha = sha_file(dest)?;
        let _ = std::fs::remove_file(&swap);
        std::fs::hard_link(dest, &swap).or_else(|_| std::fs::copy(dest, &swap).map(|_| ())).with_context(|| format!("write {}", swap.display()))?;
        std::fs::rename(&prev, dest).with_context(|| format!("replace {}", dest.display()))?;
        std::fs::rename(&swap, &prev)?;
        new_shas.insert((*name).to_string(), cur_sha.into());
    }
    sync_dir(&o.exe);
    resign_bundle(&o.exe);
    write_state(o, &prev_version, &Value::Object(new_shas), &now_version)?;
    write_status(o, "rolled-back", None, Some(&format!("rolled back {now_version} -> {prev_version}; restart to run it")));
    Ok((now_version, prev_version))
}

fn state_path(o: &Options) -> PathBuf {
    o.dir().join("state.json")
}
fn read_state(o: &Options) -> Option<Value> {
    serde_json::from_slice(&std::fs::read(state_path(o)).ok()?).ok()
}
/// `prev_*` describe the binary kept at `.prev`; `version` is the one now installed.
fn write_state(o: &Options, prev_version: &str, prev_shas: &Value, version: &str) -> Result<()> {
    atomic_write(&state_path(o), &serde_json::to_vec_pretty(&json!({"version": version, "prev_version": prev_version, "prev_sha256": prev_shas, "updated": crate::civil::iso(now())}))?)
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn atomic_write(p: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(d) = p.parent() {
        std::fs::create_dir_all(d)?;
    }
    let tmp = sibling(p, ".tmp");
    {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, p)?;
    Ok(())
}

/// Record the outcome of the last update action for the dashboard and the JSON status. Best effort.
pub fn write_status(o: &Options, state: &str, latest: Option<&str>, message: Option<&str>) {
    let v = json!({
        "state": state, "current": o.current, "latest": latest, "checked": crate::civil::iso(now()), "message": message,
        "plain": plain_text(state, &o.current, latest, message),
        "update_available": state == "available",
    });
    let _ = atomic_write(&o.dir().join("status.json"), v.to_string().as_bytes());
}

/// The sentence the menu and the dashboard show for an update state, in plain language (no version-control, signature or hash jargon).
pub fn plain_text(state: &str, current: &str, latest: Option<&str>, message: Option<&str>) -> String {
    let why = message.filter(|m| !m.is_empty()).map(|m| format!(" ({m})")).unwrap_or_default();
    match state {
        "up-to-date" => format!("You're up to date (version {current})."),
        "available" => format!("A newer version is available ({}). To get it, choose \"Install update\" in the menu bar app (or run `meme-watcher update`), then restart Meme Watcher.", latest.unwrap_or("?")),
        "updating" => "Updating...".into(),
        "installed" => format!("Updated to version {}. Restart Meme Watcher to use it.", latest.unwrap_or("?")),
        "rolled-back" => "Went back to the previous version. Restart Meme Watcher to use it.".into(),
        "update-failed" => format!("Update failed, kept the old version{why}."),
        "check-failed" => match message.filter(|m| !m.is_empty()) {
            Some(m) => format!("Couldn't check: {}. Nothing was changed.", m.trim_end_matches('.')),
            None => "Couldn't check for a newer version just now. Nothing was changed.".into(),
        },
        _ => "Updates have not been checked yet.".into(),
    }
}

/// A failed update check, said in plain words for a person (no HTTP codes, signatures or hashes in the sentence). The
/// raw error is kept apart for the logs and the tooltip. The returned text has no trailing full stop.
pub fn plain_reason(err: &str) -> String {
    let e = err.to_lowercase();
    let has = |needles: &[&str]| needles.iter().any(|n| e.contains(n));
    if has(&["release repo not found", "http 404"]) {
        "the place where updates are published could not be found (it does not exist or is not public), so no update has been published for this version yet".into()
    } else if has(&["bad signature", "signed by unknown key", "is revoked", "no release keys", "unsupported signature", "bad embedded key"]) {
        "the update on offer is not signed by a key this version trusts, so it was refused".into()
    } else if has(&["http 403", "http 429", "rate limit"]) {
        "the update server is limiting requests right now, try again in a few minutes".into()
    } else if has(&["http 500", "http 502", "http 503", "http 504"]) {
        "the update server is having problems right now, try again later".into()
    } else if has(&["request failed", "download failed", "download interrupted", "dns", "connect", "timed out", "timeout", "network", "bad proxy"]) {
        "this computer could not reach the update server, check that you are online".into()
    } else if has(&["manifest is for target", "no release"]) {
        "no update has been published for this kind of computer yet".into()
    } else if has(&["not json", "not an array", "manifest", "sha256", "schema", "redirect", "refusing url"]) {
        "the answer from the update server was not in the expected form, so it was ignored".into()
    } else if has(&["needs at least version"]) {
        "the newest version needs an older step installed first, see the update notes".into()
    } else if has(&["is not named", "current_exe", "canonicalize"]) {
        "this copy of Meme Watcher cannot update itself (it is not the installed app)".into()
    } else {
        "something unexpected went wrong".into()
    }
}

/// The result of one manual check as the JSON the page shows: `ok`, `state` (`up-to-date`, `available` or `check-failed`),
/// `plain` (the sentence), `current`, `latest`, `checked` (UTC time), `checked_at` (unix seconds) and, on a failure, `detail` (the raw error).
pub fn check_outcome(current: &str, r: &Result<Check>, at: u64) -> Value {
    let (state, latest, message, detail, extra) = match r {
        Ok(Check::UpToDate { latest }) => ("up-to-date", latest.clone(), None, None, if latest.is_none() { " No newer release has been published yet." } else { "" }),
        Ok(Check::Available(c)) => ("available", Some(c.version.to_string()), None, None, ""),
        Err(e) => ("check-failed", None, Some(plain_reason(&format!("{e:#}"))), Some(format!("{e:#}")), ""),
    };
    json!({
        "ok": state != "check-failed", "state": state, "current": current, "latest": latest,
        "plain": format!("{}{extra}", plain_text(state, current, latest.as_deref(), message.as_deref())),
        "checked": crate::civil::iso(at), "checked_at": at, "detail": detail,
    })
}

/// A manual "Check for update": run the check, record it in `status.json`, and return the page's JSON. Never panics, never silent.
pub fn check_now(o: &Options) -> Value {
    let r = check_and_record(o);
    check_outcome(&o.current, &r, now())
}

/// Start the freshly installed core binary (`--version`, at most 10 s) and require it to report `version`.
fn health_check(exe: &Path, version: &str) -> Result<()> {
    use std::io::Read;
    use std::process::{Command, Stdio};
    let mut c = Command::new(exe).arg("--version").stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().with_context(|| format!("start {}", exe.display()))?;
    let t0 = std::time::Instant::now();
    let status = loop {
        if let Some(s) = c.try_wait()? {
            break s;
        }
        if t0.elapsed() > Duration::from_secs(10) {
            let _ = c.kill();
            let _ = c.wait();
            bail!("it did not answer within 10 seconds");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let mut out = String::new();
    if let Some(mut so) = c.stdout.take() {
        let _ = so.take(4096).read_to_string(&mut out);
    }
    ensure!(status.success(), "it exited with an error");
    ensure!(out.contains(&format!("{BIN_NAME} {version}")), "it reports {:?} instead of version {version}", out.trim());
    Ok(())
}

/// Read the status file for the dashboard (no network). `Null` when there is none.
pub fn read_status(data_dir: &Path) -> Value {
    std::fs::read(data_dir.join("update").join("status.json")).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or(Value::Null)
}

/// `meme-watcher update --check`: one line of outcome, and the status file updated.
pub fn check_and_record(o: &Options) -> Result<Check> {
    match check(o) {
        Ok(c) => {
            match &c {
                Check::UpToDate { latest } => write_status(o, "up-to-date", latest.as_deref(), None),
                Check::Available(k) => write_status(o, "available", Some(&k.version.to_string()), Some(&format!("{} is available (signed, verified)", k.version))),
            }
            Ok(c)
        }
        Err(e) => {
            write_status(o, "check-failed", None, Some(&plain_reason(&format!("{e:#}"))));
            Err(e)
        }
    }
}

/// Opt-in background check (`--auto-check-hours N`): only checks and logs, and installs only with `auto_update`.
/// Never restarts anything: a newer binary on disk takes effect when the operator restarts the watcher.
pub fn spawn_auto(o: Options, hours: u64, auto_update: bool, exit_after_update: bool) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let log = |s: &str| eprintln!("[update] {s}");
        loop {
            if auto_update {
                match apply(&o) {
                    Ok(Some(a)) => {
                        log(&format!("installed {} (was {}); the running process keeps the old version until you restart it", a.to, a.from));
                        if exit_after_update {
                            log("exiting so the supervisor starts the new version");
                            std::process::exit(0);
                        }
                    }
                    Ok(None) => log(&format!("up to date ({})", o.current)),
                    Err(e) => log(&format!("update failed, nothing changed: {e:#}")),
                }
            } else {
                match check_and_record(&o) {
                    Ok(Check::Available(c)) => log(&format!("version {} is available (running {}): run `meme-watcher update` to install it", c.version, o.current)),
                    Ok(Check::UpToDate { .. }) => log(&format!("up to date ({})", o.current)),
                    Err(e) => log(&format!("check failed: {e:#}")),
                }
            }
            std::thread::sleep(Duration::from_secs(hours.max(1) * 3600));
        }
    })
}

#[cfg(test)]
mod repo_tests {
    use super::*;
    #[test]
    fn repo_parse() {
        assert_eq!(parse_repo("a/b").unwrap(), "a/b");
        assert_eq!(parse_repo(" Org-1/meme.watcher_x ").unwrap(), "Org-1/meme.watcher_x");
        for bad in ["", "a", "a/", "/b", "a/b/c", "a/..", "../b", "a b/c", "a/b?x=1", "https://github.com/a/b", "a/b#"] {
            assert!(parse_repo(bad).is_err(), "{bad}");
        }
    }
    #[test]
    fn repo_precedence() {
        assert_eq!(resolve_repo(None, None).unwrap(), DEFAULT_RELEASE_REPO);
        assert_eq!(resolve_repo(None, Some("")).unwrap(), DEFAULT_RELEASE_REPO);
        assert_eq!(resolve_repo(None, Some("e/env")).unwrap(), "e/env");
        assert_eq!(resolve_repo(Some("f/flag"), Some("e/env")).unwrap(), "f/flag");
        assert!(resolve_repo(None, Some("bad")).is_err());
        assert!(parse_repo(DEFAULT_RELEASE_REPO).is_ok());
    }
}
