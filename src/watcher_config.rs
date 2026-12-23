//! Persistent follower settings of Meme Watcher: `<home>/config.json` (default `~/.meme-watcher/config.json`).
//!
//! Why: the menu-bar app starts the core as `meme-watcher run <MEME_WATCHER_ARGS>`. Before this file existed the follower's SOCKS address and peers
//! file lived only in that environment variable, so a restart of the app without it left the core with "no follower configured".
//!
//! Content (public, no secrets): `{"schema":1,"socks":"127.0.0.1:9150","peers":"/path/peers.txt","auto_check_hours":6}`, every field optional.
//! Precedence in the core, highest first: command-line flag (the tray passes `MEME_WATCHER_ARGS` through, so that env var still overrides),
//! then `MEME_WATCHER_SOCKS` / `MEME_WATCHER_PEERS`, then this file, then (peers only) `<home>/peers.txt`, then the built-in default.
//! The core writes the file whenever a flag changes one of the values, so a one-time `MEME_WATCHER_ARGS="--socks ... --peers ..."` is remembered.
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const FILE: &str = "config.json";
/// The update check interval the tray used before this file existed (`--auto-check-hours 6`).
pub const DEFAULT_AUTO_CHECK_HOURS: u64 = 6;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatcherConfig {
    #[serde(default)]
    pub schema: u32,
    /// SOCKS5 address of the follower's own Tor, `host:port`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socks: Option<String>,
    /// Path of the dial list.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peers: Option<String>,
    /// Update check interval in hours (0 = off).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_check_hours: Option<u64>,
    /// Direct-internet fallback for bootstrap peers when every onion dial failed (docs/FOLLOWER.md section 7). Absent = on. `false` = Tor only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clearnet: Option<bool>,
    /// First height whose full block contents are kept on this computer (`light/bodies`). Absent = 37,415 (the first block after the start state that ships with the program; before 0.3.29: 43,511). `0` = off: only the newest 64 blocks.
    /// `MEME_WATCHER_KEEP_FROM` wins over this.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keep_bodies_from_height: Option<u64>,
}

/// Whether the direct-internet fallback is on: `MEME_WATCHER_CLEARNET` (`0`/`false`/`off`/`no` = off, `1`/`true`/`on`/`yes` = on) wins, then the
/// `clearnet` key of `config.json`, then the default, which is on (Eduardo's decision card of 2026-12-23). Anything unreadable falls back to the default.
pub fn clearnet_enabled(env: Option<&str>, cfg: &WatcherConfig) -> bool {
    match env.map(|e| e.trim().to_ascii_lowercase()).as_deref() {
        Some("0" | "false" | "off" | "no") => false,
        Some("1" | "true" | "on" | "yes") => true,
        _ => cfg.clearnet.unwrap_or(true),
    }
}

impl WatcherConfig {
    pub fn path(home: &Path) -> PathBuf {
        home.join(FILE)
    }

    /// A missing or unreadable file reads as the empty config (never an error: a broken file must not stop the watcher).
    pub fn load(home: &Path) -> Self {
        std::fs::read_to_string(Self::path(home)).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default()
    }

    /// Atomic write (temp file then rename), mode 0600.
    pub fn save(&self, home: &Path) -> Result<()> {
        std::fs::create_dir_all(home).with_context(|| format!("create {}", home.display()))?;
        let mut c = self.clone();
        c.schema = 1;
        let tmp = home.join(format!("{FILE}.tmp"));
        std::fs::write(&tmp, serde_json::to_vec_pretty(&c)?)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
        }
        std::fs::rename(&tmp, Self::path(home))?;
        Ok(())
    }

    /// Overlay the values given on the command line; returns true when the stored config changed.
    pub fn remember(&mut self, socks: Option<String>, peers: Option<String>, auto_check_hours: Option<u64>) -> bool {
        let mut changed = false;
        if let Some(s) = socks {
            changed |= self.socks.as_ref() != Some(&s);
            self.socks = Some(s);
        }
        if let Some(p) = peers {
            changed |= self.peers.as_ref() != Some(&p);
            self.peers = Some(p);
        }
        if let Some(h) = auto_check_hours {
            changed |= self.auto_check_hours != Some(h);
            self.auto_check_hours = Some(h);
        }
        changed
    }
}

/// The arguments after `run` that the menu-bar app passes to the core. `env` is `MEME_WATCHER_ARGS` when set (it overrides everything and is
/// used as is); otherwise the stored config is turned into flags, with the update check interval defaulting to 6 hours as before.
pub fn tray_args(env: Option<&str>, cfg: &WatcherConfig) -> Vec<String> {
    if let Some(e) = env {
        return e.split_whitespace().map(str::to_string).collect();
    }
    let mut a = vec![];
    if let Some(s) = &cfg.socks {
        a.extend(["--socks".to_string(), s.clone()]);
    }
    if let Some(p) = &cfg.peers {
        a.extend(["--peers".to_string(), p.clone()]);
    }
    a.extend(["--auto-check-hours".to_string(), cfg.auto_check_hours.unwrap_or(DEFAULT_AUTO_CHECK_HOURS).to_string()]);
    a
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clearnet_switch_order() {
        let mut c = WatcherConfig::default();
        assert!(clearnet_enabled(None, &c), "default on");
        assert!(!clearnet_enabled(Some("0"), &c));
        assert!(!clearnet_enabled(Some(" OFF "), &c));
        c.clearnet = Some(false);
        assert!(!clearnet_enabled(None, &c));
        assert!(!clearnet_enabled(Some("garbage"), &c), "unreadable env falls through to the file");
        assert!(clearnet_enabled(Some("1"), &c), "env beats the file");
    }

    fn tmp(n: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("mw-config-{n}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn a_missing_or_broken_file_is_the_empty_config() {
        let d = tmp("missing");
        assert_eq!(WatcherConfig::load(&d), WatcherConfig::default());
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(WatcherConfig::path(&d), "not json").unwrap();
        assert_eq!(WatcherConfig::load(&d), WatcherConfig::default());
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn flags_are_remembered_and_survive_a_restart_without_the_env_var() {
        let d = tmp("persist");
        // first run: started with MEME_WATCHER_ARGS="--socks 127.0.0.1:9150 --peers /p/peers.txt --auto-check-hours 12"
        let mut c = WatcherConfig::load(&d);
        assert!(c.remember(Some("127.0.0.1:9150".into()), Some("/p/peers.txt".into()), Some(12)));
        c.save(&d).unwrap();
        // restart with no env: the tray builds its args from the file, and the core reads the same file
        let back = WatcherConfig::load(&d);
        assert_eq!((back.socks.as_deref(), back.peers.as_deref(), back.auto_check_hours), (Some("127.0.0.1:9150"), Some("/p/peers.txt"), Some(12)));
        assert_eq!(tray_args(None, &back), ["--socks", "127.0.0.1:9150", "--peers", "/p/peers.txt", "--auto-check-hours", "12"]);
        // same values again: nothing to write
        let mut again = back.clone();
        assert!(!again.remember(Some("127.0.0.1:9150".into()), None, None));
        // a different value is a change
        assert!(again.remember(Some("127.0.0.1:9050".into()), None, None));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(WatcherConfig::path(&d)).unwrap().permissions().mode() & 0o777, 0o600);
        }
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn env_overrides_the_file_and_the_default_stays_six_hours() {
        let cfg = WatcherConfig { schema: 1, socks: Some("127.0.0.1:9150".into()), peers: None, auto_check_hours: None, clearnet: None, keep_bodies_from_height: None };
        assert_eq!(tray_args(Some("--auto-check-hours 1"), &cfg), ["--auto-check-hours", "1"]);
        assert_eq!(tray_args(None, &cfg), ["--socks", "127.0.0.1:9150", "--auto-check-hours", "6"]);
        assert_eq!(tray_args(None, &WatcherConfig::default()), ["--auto-check-hours", "6"]);
    }
}
