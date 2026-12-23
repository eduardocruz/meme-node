//! Platform-independent half of the Meme Watcher menu-bar app (docs/WATCHER-MAC.md).
//!
//! No GUI crate is used here, so everything is unit-tested on Linux: the status JSON parser, the
//! status-to-menu model, the icon choice, the loopback-only status client and the LaunchAgent plist.
//! The AppKit/tray glue lives in `src/bin/meme_watcher_tray.rs` (macOS only, behind `--features tray`).
//!
//! Status contract (GET `http://127.0.0.1:<port>/api/status`, loopback only, JSON object, every field optional):
//! `state` (starting|following|synced|needs_update|offline|error), `version`, `verified_height`, `finalized_height`,
//! `head_height`, `update_available` (a version string, or null/absent), `dashboard_url`, `error`, and for newer chain rules
//! `first_unsupported_height` / `first_unsupported_reason` (state `needs_update`: new chain rules this build cannot fully verify).
//! A few aliases are accepted (`latest_verified_height`, `latest_version`, `update.version`).
use serde_json::Value;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Default loopback port of the watcher status endpoint / dashboard (6529 is left to the official validator).
pub const DEFAULT_PORT: u16 = 6540;
/// LaunchAgent label: unique to this app, never shared with the official validator's agent.
pub const LAUNCH_AGENT_LABEL: &str = "org.memenode.meme-watcher";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchState {
    /// Process is up but no status yet, or the status endpoint is not answering.
    Offline,
    Starting,
    Following,
    Synced,
    /// The chain uses rules newer than this build: blocks are only partly verified, or verification is stopped. Update the app.
    NeedsUpdate,
    Error,
}

impl WatchState {
    pub fn label(self) -> &'static str {
        match self {
            WatchState::Offline => "Offline",
            WatchState::Starting => "Starting",
            WatchState::Following => "Following",
            WatchState::Synced => "Synced",
            WatchState::NeedsUpdate => "Needs update \u{2014} new chain rules",
            WatchState::Error => "Error",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatcherStatus {
    pub state: WatchState,
    pub version: Option<String>,
    pub verified_height: Option<u64>,
    pub finalized_height: Option<u64>,
    pub head_height: Option<u64>,
    pub update_available: Option<String>,
    pub dashboard_url: Option<String>,
    pub error: Option<String>,
    pub first_unsupported_height: Option<u64>,
    pub first_unsupported_reason: Option<String>,
    /// Blocks verified only in part (new chain rules seen, e.g. rule 6 identity import); shown when non-zero.
    pub partially_verified_blocks: Option<u64>,
    /// Executor level: `off`, `tracking`, `waiting`, `halted` or `mismatch`; shown when not `off`.
    pub state_root_check: Option<String>,
    pub state_root_reexecuted_height: Option<u64>,
    /// The plain sentence of the last update check (`update.plain` of the status: "You're up to date (version X).", "Couldn't check: ..."); shown in the menu.
    pub update_plain: Option<String>,
}

impl WatcherStatus {
    pub fn offline() -> Self {
        WatcherStatus { state: WatchState::Offline, version: None, verified_height: None, finalized_height: None, head_height: None, update_available: None, dashboard_url: None, error: None, first_unsupported_height: None, first_unsupported_reason: None, partially_verified_blocks: None, state_root_check: None, state_root_reexecuted_height: None, update_plain: None }
    }

    /// Lenient parse: unknown or missing fields are ignored, an unknown `state` becomes Error.
    pub fn parse(json: &str) -> Result<Self, String> {
        let v: Value = serde_json::from_str(json).map_err(|e| format!("status is not JSON: {e}"))?;
        if !v.is_object() {
            return Err("status is not a JSON object".into());
        }
        let u = |keys: &[&str]| keys.iter().find_map(|k| v.get(*k).and_then(Value::as_u64));
        let s = |keys: &[&str]| keys.iter().find_map(|k| v.get(*k).and_then(Value::as_str)).map(str::to_string);
        let state = match s(&["state"]).as_deref().map(str::to_ascii_lowercase).as_deref() {
            None | Some("starting") | Some("init") => WatchState::Starting,
            Some("following") | Some("syncing") | Some("catching_up") => WatchState::Following,
            Some("synced") | Some("synchronized") | Some("in_sync") => WatchState::Synced,
            Some("needs_update") | Some("needs-update") => WatchState::NeedsUpdate,
            Some("offline") | Some("disconnected") => WatchState::Offline,
            Some(_) => WatchState::Error,
        };
        let update_available = s(&["update_available", "latest_version"])
            .or_else(|| v.pointer("/update/version").and_then(Value::as_str).map(str::to_string))
            .filter(|x| !x.is_empty());
        Ok(WatcherStatus {
            state,
            version: s(&["version"]),
            verified_height: u(&["verified_height", "latest_verified_height"]),
            finalized_height: u(&["finalized_height"]),
            head_height: u(&["head_height"]),
            update_available,
            dashboard_url: s(&["dashboard_url"]),
            error: s(&["error"]),
            first_unsupported_height: u(&["first_unsupported_height"]),
            first_unsupported_reason: s(&["first_unsupported_reason"]),
            partially_verified_blocks: u(&["partially_verified_blocks"]),
            state_root_check: s(&["state_root_check"]),
            state_root_reexecuted_height: u(&["state_root_reexecuted_height"]),
            update_plain: v.pointer("/update/plain").and_then(Value::as_str).map(str::trim).filter(|x| !x.is_empty()).map(str::to_string),
        })
    }
}

/// Which template glyph to show. Template images are monochrome, so the state is a badge shape, not a colour.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IconKind {
    Following,
    Synced,
    Error,
    Update,
}

impl IconKind {
    /// File stem of `assets/` (`<stem>.png`, 44x44 @2x, black on transparent).
    pub fn asset_stem(self) -> &'static str {
        match self {
            IconKind::Following => "watcher-following",
            IconKind::Synced => "watcher-synced",
            IconKind::Error => "watcher-error",
            IconKind::Update => "watcher-update",
        }
    }
}

pub fn icon_for(s: &WatcherStatus) -> IconKind {
    match s.state {
        WatchState::Error | WatchState::Offline => IconKind::Error,
        // the update badge: new chain rules are fixed by updating
        WatchState::NeedsUpdate => IconKind::Update,
        _ if s.update_available.is_some() => IconKind::Update,
        WatchState::Synced => IconKind::Synced,
        WatchState::Starting | WatchState::Following => IconKind::Following,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Action {
    OpenDashboard,
    CheckUpdates,
    /// Only offered while the status reports an update: runs `meme-watcher update` (signature-verified) and restarts the core.
    InstallUpdate,
    ToggleStartAtLogin,
    Quit,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MenuItem {
    /// Disabled text line.
    Info(String),
    Action { action: Action, label: String },
    Toggle { action: Action, label: String, checked: bool },
    Separator,
}

fn height(h: Option<u64>) -> String {
    h.map(|n| n.to_string()).unwrap_or_else(|| "n/a".into())
}

/// The whole menu for a status. `start_at_login` is read from disk by the caller.
pub fn build_menu(s: &WatcherStatus, start_at_login: bool) -> Vec<MenuItem> {
    use MenuItem::{Info, Separator, Toggle};
    let mut m = vec![Info(format!("Meme Watcher: {}", s.state.label()))];
    if let (WatchState::Error | WatchState::NeedsUpdate, Some(e)) = (s.state, &s.error) {
        m.push(Info(format!("Problem: {e}")));
    }
    if s.state == WatchState::NeedsUpdate {
        match (s.first_unsupported_height, &s.first_unsupported_reason) {
            (Some(h), Some(r)) => m.push(Info(format!("First unsupported: height {h}, {r}"))),
            (None, Some(r)) => m.push(Info(format!("First unsupported: {r}"))),
            _ => {}
        }
        if s.update_available.is_none() {
            m.push(Info("No newer version found yet: use Check for updates".into()));
        }
    }
    m.push(Info(format!("Latest verified height: {}", height(s.verified_height))));
    m.push(Info(format!("Finalized height: {}", height(s.finalized_height))));
    m.push(Info(format!("Head height: {}", height(s.head_height))));
    if let Some(n) = s.partially_verified_blocks.filter(|n| *n > 0) {
        m.push(Info(format!("Partly verified blocks (new chain rules): {n}")));
    }
    if let Some(c) = s.state_root_check.as_deref().filter(|c| *c != "off") {
        m.push(Info(match s.state_root_reexecuted_height {
            Some(h) => format!("State-root check: {c} (re-executed to height {h})"),
            None => format!("State-root check: {c}"),
        }));
    }
    m.push(Info(format!("Version: {}", s.version.as_deref().unwrap_or("unknown"))));
    if let Some(u) = &s.update_available {
        m.push(Info(format!("A newer version is available: {u}")));
    }
    if let Some(p) = &s.update_plain {
        m.push(Info(format!("Last update check: {p}")));
    }
    m.push(Separator);
    m.push(MenuItem::Action { action: Action::OpenDashboard, label: "Open dashboard".into() });
    m.push(MenuItem::Action { action: Action::CheckUpdates, label: "Check for updates".into() });
    if let Some(u) = &s.update_available {
        m.push(MenuItem::Action { action: Action::InstallUpdate, label: format!("Install the newer version ({u})") });
    }
    m.push(Toggle { action: Action::ToggleStartAtLogin, label: "Start at login".into(), checked: start_at_login });
    m.push(Separator);
    m.push(MenuItem::Action { action: Action::Quit, label: "Quit Meme Watcher".into() });
    m
}

/// What the menu-bar app tells the person after "Check for updates": the same plain sentence the page shows, never nothing.
/// `status` is `update/status.json` read after `meme-watcher update --check` finished (the check writes it on success and on failure) and `since_secs` the
/// time the click happened: a file older than that is not this check's result. `ran` is false when the command could not be started or exited with an error;
/// `output` is what it printed (stdout and stderr).
pub fn update_check_notice(status: Option<&Value>, since_secs: u64, ran: bool, output: &str) -> String {
    let fresh = status.and_then(|v| {
        let plain = v["plain"].as_str().map(str::trim).filter(|p| !p.is_empty())?;
        // ISO times in one format sort as text; a result older than the click (minus a little clock slack) belongs to an earlier check
        let not_older = v["checked"].as_str().is_some_and(|at| at >= crate::civil::iso(since_secs.saturating_sub(2)).as_str());
        not_older.then(|| plain.to_string())
    });
    if let Some(p) = fresh {
        return p;
    }
    let line = output.lines().rev().map(str::trim).find(|l| !l.is_empty());
    match (ran, line) {
        (true, Some(l)) => l.to_string(),
        (false, Some(l)) => format!("Couldn't check: {}. Nothing was changed.", l.trim_end_matches('.')),
        (_, None) => "Couldn't check for a newer version just now: the check gave no answer. Nothing was changed.".into(),
    }
}

/// An AppleScript `display notification` command for a text (quotes and backslashes escaped, one line, at most 240 characters).
pub fn notification_script(text: &str) -> String {
    let t: String = text.chars().map(|c| if c.is_control() { ' ' } else { c }).take(240).collect();
    let t = t.replace('\\', "\\\\").replace('"', "\\\"");
    format!("display notification \"{t}\" with title \"Meme Watcher\"")
}

/// Hover text of the status item.
pub fn tooltip(s: &WatcherStatus) -> String {
    match s.state {
        WatchState::Synced | WatchState::Following => format!("Meme Watcher: {} at {}", s.state.label().to_lowercase(), height(s.verified_height)),
        other => format!("Meme Watcher: {}", other.label().to_lowercase()),
    }
}

pub fn status_addr(port: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], port))
}

pub fn dashboard_url(s: &WatcherStatus, port: u16) -> String {
    s.dashboard_url.clone().filter(|u| u.starts_with("http://127.0.0.1") || u.starts_with("http://localhost")).unwrap_or_else(|| format!("http://127.0.0.1:{port}/"))
}

/// GET `/api/status` on 127.0.0.1 only. Any failure yields an Offline status (the tray never panics on it).
pub fn fetch_status(port: u16) -> WatcherStatus {
    fetch_status_raw(port).and_then(|b| WatcherStatus::parse(&b)).unwrap_or_else(|_| WatcherStatus::offline())
}

pub fn fetch_status_raw(port: u16) -> Result<String, String> {
    let addr = status_addr(port);
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_millis(800)).map_err(|e| e.to_string())?;
    s.set_read_timeout(Some(Duration::from_secs(2))).ok();
    s.set_write_timeout(Some(Duration::from_secs(2))).ok();
    write!(s, "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nAccept: application/json\r\n\r\n").map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    s.take(1 << 20).read_to_end(&mut buf).map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&buf);
    let (head, body) = text.split_once("\r\n\r\n").ok_or("no HTTP body")?;
    if !head.starts_with("HTTP/1.1 200") && !head.starts_with("HTTP/1.0 200") {
        return Err(format!("status endpoint answered: {}", head.lines().next().unwrap_or("")));
    }
    Ok(body.to_string())
}

/// `~/Library/LaunchAgents/<label>.plist`
pub fn launch_agent_path(home: &Path) -> PathBuf {
    home.join("Library/LaunchAgents").join(format!("{LAUNCH_AGENT_LABEL}.plist"))
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

/// LaunchAgent that starts the tray app (which starts the watcher core) at login.
pub fn launch_agent_plist(program: &Path) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">\n<dict>\n\t<key>Label</key>\n\t<string>{LAUNCH_AGENT_LABEL}</string>\n\t<key>ProgramArguments</key>\n\t<array>\n\t\t<string>{}</string>\n\t</array>\n\t<key>RunAtLoad</key>\n\t<true/>\n\t<key>KeepAlive</key>\n\t<false/>\n\t<key>ProcessType</key>\n\t<string>Interactive</string>\n</dict>\n</plist>\n",
        xml_escape(&program.to_string_lossy())
    )
}

pub fn start_at_login_enabled(home: &Path) -> bool {
    launch_agent_path(home).is_file()
}

/// Writes (or removes) only this app's own plist; never lists or touches other agents.
pub fn set_start_at_login(home: &Path, program: &Path, on: bool) -> std::io::Result<()> {
    let p = launch_agent_path(home);
    if on {
        if let Some(d) = p.parent() {
            std::fs::create_dir_all(d)?;
        }
        std::fs::write(&p, launch_agent_plist(program))
    } else {
        match std::fs::remove_file(&p) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_full_status() {
        let s = WatcherStatus::parse(r#"{"state":"synced","version":"0.2.0","verified_height":1234,"finalized_height":1200,"update_available":"0.3.0"}"#).unwrap();
        assert_eq!(s.state, WatchState::Synced);
        assert_eq!((s.verified_height, s.finalized_height), (Some(1234), Some(1200)));
        assert_eq!(s.update_available.as_deref(), Some("0.3.0"));
        assert_eq!(icon_for(&s), IconKind::Update);
    }

    #[test]
    fn aliases_and_unknowns() {
        let s = WatcherStatus::parse(r#"{"state":"following","latest_verified_height":7,"update":{"version":"1.0.0"},"extra":1}"#).unwrap();
        assert_eq!(s.verified_height, Some(7));
        assert_eq!(s.update_available.as_deref(), Some("1.0.0"));
        assert_eq!(WatcherStatus::parse(r#"{"state":"weird"}"#).unwrap().state, WatchState::Error);
        assert!(WatcherStatus::parse("[]").is_err());
        assert!(WatcherStatus::parse("nope").is_err());
        assert_eq!(WatcherStatus::parse(r#"{"update_available":null}"#).unwrap().update_available, None);
    }

    #[test]
    fn icon_choice() {
        let mut s = WatcherStatus::offline();
        assert_eq!(icon_for(&s), IconKind::Error);
        s.state = WatchState::Following;
        assert_eq!(icon_for(&s), IconKind::Following);
        s.state = WatchState::Synced;
        assert_eq!(icon_for(&s), IconKind::Synced);
        s.update_available = Some("9.9.9".into());
        assert_eq!(icon_for(&s), IconKind::Update);
        s.state = WatchState::Error;
        assert_eq!(icon_for(&s), IconKind::Error);
    }

    #[test]
    fn menu_contents() {
        let s = WatcherStatus::parse(r#"{"state":"synced","version":"0.2.0","verified_height":10,"finalized_height":8,"update_available":"0.3.0"}"#).unwrap();
        let m = build_menu(&s, true);
        let text: Vec<String> = m.iter().filter_map(|i| if let MenuItem::Info(t) = i { Some(t.clone()) } else { None }).collect();
        assert_eq!(text, ["Meme Watcher: Synced", "Latest verified height: 10", "Finalized height: 8", "Head height: n/a", "Version: 0.2.0", "A newer version is available: 0.3.0"]);
        assert!(m.contains(&MenuItem::Toggle { action: Action::ToggleStartAtLogin, label: "Start at login".into(), checked: true }));
        for a in [Action::OpenDashboard, Action::CheckUpdates, Action::InstallUpdate, Action::Quit] {
            assert!(m.iter().any(|i| matches!(i, MenuItem::Action { action, .. } if *action == a)));
        }
        assert!(m.contains(&MenuItem::Action { action: Action::InstallUpdate, label: "Install the newer version (0.3.0)".into() }));
        let off = build_menu(&WatcherStatus::offline(), false);
        assert!(off.contains(&MenuItem::Info("Meme Watcher: Offline".into())));
        assert!(off.contains(&MenuItem::Info("Latest verified height: n/a".into())));
        assert!(!off.iter().any(|i| matches!(i, MenuItem::Info(t) if t.starts_with("Update"))));
        assert!(!off.iter().any(|i| matches!(i, MenuItem::Action { action: Action::InstallUpdate, .. })));
    }

    #[test]
    fn new_status_fields_in_menu() {
        let s = WatcherStatus::parse(r#"{"state":"following","verified_height":9,"partially_verified_blocks":3,"state_root_check":"tracking","state_root_reexecuted_height":8}"#).unwrap();
        let t: Vec<String> = build_menu(&s, false).iter().filter_map(|i| if let MenuItem::Info(t) = i { Some(t.clone()) } else { None }).collect();
        assert!(t.contains(&"Partly verified blocks (new chain rules): 3".to_string()));
        assert!(t.contains(&"State-root check: tracking (re-executed to height 8)".to_string()));
        let z = WatcherStatus::parse(r#"{"state":"following","partially_verified_blocks":0,"state_root_check":"off"}"#).unwrap();
        assert!(!build_menu(&z, false).iter().any(|i| matches!(i, MenuItem::Info(t) if t.starts_with("Partly") || t.starts_with("State-root"))));
    }

    #[test]
    fn needs_update_state() {
        let j = r#"{"state":"needs_update","version":"0.2.0","verified_height":10,"error":"Needs update: new chain rules seen","first_unsupported_height":12,"first_unsupported_reason":"unknown tx type 0x0a01 v1","update_available":"0.3.0"}"#;
        let s = WatcherStatus::parse(j).unwrap();
        assert_eq!(s.state, WatchState::NeedsUpdate);
        assert_eq!(s.state.label(), "Needs update \u{2014} new chain rules");
        assert_eq!(icon_for(&s), IconKind::Update);
        let m = build_menu(&s, false);
        let text: Vec<String> = m.iter().filter_map(|i| if let MenuItem::Info(t) = i { Some(t.clone()) } else { None }).collect();
        assert!(text[0].contains("Needs update"));
        assert!(text.iter().any(|t| t.contains("First unsupported: height 12")));
        assert!(text.iter().any(|t| t.contains("A newer version is available: 0.3.0")), "update_available stays visible");
        assert!(m.iter().any(|i| matches!(i, MenuItem::Action { action: Action::InstallUpdate, .. })));
        assert!(tooltip(&s).contains("needs update"));
        // with no update found yet the menu says where to look
        let s2 = WatcherStatus::parse(r#"{"state":"needs_update"}"#).unwrap();
        assert!(build_menu(&s2, false).iter().any(|i| matches!(i, MenuItem::Info(t) if t.contains("Check for updates"))));
    }

    #[test]
    fn dashboard_url_is_loopback_only() {
        let mut s = WatcherStatus::offline();
        assert_eq!(dashboard_url(&s, 6540), "http://127.0.0.1:6540/");
        s.dashboard_url = Some("http://evil.example/".into());
        assert_eq!(dashboard_url(&s, 6540), "http://127.0.0.1:6540/");
        s.dashboard_url = Some("http://127.0.0.1:7000/".into());
        assert_eq!(dashboard_url(&s, 6540), "http://127.0.0.1:7000/");
    }

    #[test]
    fn plist_and_toggle_touch_only_own_file() {
        let dir = std::env::temp_dir().join(format!("mw-la-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let la = dir.join("Library/LaunchAgents");
        std::fs::create_dir_all(&la).unwrap();
        std::fs::write(la.join("other.agent.plist"), "x").unwrap();
        assert!(!start_at_login_enabled(&dir));
        set_start_at_login(&dir, Path::new("/Applications/Meme Watcher.app/Contents/MacOS/meme-watcher-tray"), true).unwrap();
        assert!(start_at_login_enabled(&dir));
        let t = std::fs::read_to_string(launch_agent_path(&dir)).unwrap();
        assert!(t.contains(LAUNCH_AGENT_LABEL) && t.contains("RunAtLoad") && t.contains("Meme Watcher.app"));
        set_start_at_login(&dir, Path::new("/x"), false).unwrap();
        set_start_at_login(&dir, Path::new("/x"), false).unwrap();
        assert!(!start_at_login_enabled(&dir));
        assert!(la.join("other.agent.plist").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn fetch_status_from_loopback_server() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let h = std::thread::spawn(move || {
            let (mut c, _) = l.accept().unwrap();
            let mut b = [0u8; 512];
            let n = c.read(&mut b).unwrap();
            assert!(String::from_utf8_lossy(&b[..n]).starts_with("GET /api/status"));
            let body = r#"{"state":"following","verified_height":5}"#;
            write!(c, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
        });
        let s = fetch_status(port);
        h.join().unwrap();
        assert_eq!((s.state, s.verified_height), (WatchState::Following, Some(5)));
        // nothing listening now: Offline, no panic
        assert_eq!(fetch_status(port).state, WatchState::Offline);
    }

    #[test]
    fn the_update_check_always_ends_in_a_plain_sentence() {
        let since = 1_800_000_000u64;
        let at = |d: i64| crate::civil::iso((since as i64 + d) as u64);
        // the check wrote its result after the click: that sentence is shown as it is
        let up = serde_json::json!({"state": "up-to-date", "checked": at(3), "plain": "You're up to date (version 0.3.11)."});
        assert_eq!(update_check_notice(Some(&up), since, true, "meme-watcher 0.3.11\nup to date"), "You're up to date (version 0.3.11).");
        let bad = serde_json::json!({"state": "check-failed", "checked": at(1), "plain": "Couldn't check: this computer could not reach the update server, check that you are online. Nothing was changed."});
        assert!(update_check_notice(Some(&bad), since, false, "Error: request failed").starts_with("Couldn't check:"));
        // an older file is not this check's result: the command's own last line is used, in plain words when it failed
        let old = serde_json::json!({"state": "up-to-date", "checked": at(-3600), "plain": "You're up to date (version 0.3.10)."});
        assert_eq!(update_check_notice(Some(&old), since, true, "x\nup to date\n"), "up to date");
        assert_eq!(update_check_notice(Some(&old), since, false, "Error: boom\n"), "Couldn't check: Error: boom. Nothing was changed.");
        // nothing at all still says something
        for (st, ran, out) in [(None, false, ""), (None, true, "  \n"), (Some(&old), true, "")] {
            let t = update_check_notice(st, since, ran, out);
            assert!(t.starts_with("Couldn't check"), "{t}");
        }
    }

    #[test]
    fn the_menu_shows_the_last_update_sentence_and_the_notification_script_is_quoted() {
        let s = WatcherStatus::parse(r#"{"state":"following","version":"0.3.11","update":{"state":"up-to-date","plain":"You're up to date (version 0.3.11)."}}"#).unwrap();
        assert_eq!(s.update_plain.as_deref(), Some("You're up to date (version 0.3.11)."));
        assert!(build_menu(&s, false).iter().any(|i| matches!(i, MenuItem::Info(t) if t == "Last update check: You're up to date (version 0.3.11).")));
        let none = WatcherStatus::parse(r#"{"state":"following","update":null}"#).unwrap();
        assert!(!build_menu(&none, false).iter().any(|i| matches!(i, MenuItem::Info(t) if t.starts_with("Last update check"))));
        assert_eq!(notification_script("a \"b\" \\ c\nd"), "display notification \"a \\\"b\\\" \\\\ c d\" with title \"Meme Watcher\"");
    }
}
