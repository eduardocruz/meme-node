//! The JSON status of a running Meme Watcher (`GET http://127.0.0.1:6540/api/status`, loopback only), the contract read by
//! the menu-bar app (`src/watcher_tray.rs`) and `meme-watcher status`.
//!
//! Fields: `state` (starting|following|synced|offline|error), `version`, `git_sha`, `build_date`, `target`, `product`,
//! `verified_height`, `finalized_height`, `head_height`, `update_available` (version string or null), `update` (the
//! last recorded update status), `dashboard_url`, `error`.
//!
//! Heights come from the follower's own store (`<follower-dir>/chain/blocks/<height:012>-<root8>.bin`): the highest stored
//! block is the latest verified-or-stored height. `finalized_height` and `head_height` are not known to the watcher yet and
//! are left out. `synced` means a block was stored in the last 3 minutes, `following` means the follower runs but has not.
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Mutex, OnceLock};

pub const DEFAULT_PORT: u16 = 6540;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Follower {
    /// No follower in this process (not configured, or the build has no `live` feature).
    Off = 0,
    Starting = 1,
    Running = 2,
    Failed = 3,
}

static STATE: AtomicU8 = AtomicU8::new(0);
static NOTE: Mutex<Option<String>> = Mutex::new(None);
static DIR: OnceLock<PathBuf> = OnceLock::new();

pub fn set_follower(s: Follower, note: Option<String>) {
    STATE.store(s as u8, Ordering::SeqCst);
    *NOTE.lock().unwrap() = note;
}

pub fn set_follower_dir(p: PathBuf) {
    let _ = DIR.set(p);
}

/// Highest stored height and the mtime (unix secs) of the newest block file.
pub fn scan_blocks(dir: &Path) -> Option<(u64, u64)> {
    let mut best: Option<(u64, u64)> = None;
    for e in std::fs::read_dir(dir.join("chain").join("blocks")).ok()?.flatten() {
        let name = e.file_name();
        let name = name.to_string_lossy();
        let Some(h) = name.get(..12).and_then(|d| d.parse::<u64>().ok()) else { continue };
        let m = e.metadata().ok().and_then(|m| m.modified().ok()).and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_secs()).unwrap_or(0);
        best = Some(match best {
            Some((bh, bm)) => (bh.max(h), bm.max(m)),
            None => (h, m),
        });
    }
    best
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Build the status object. `home` is the watcher's home (for the update status), `port` the port this server listens on.
pub fn status_json(home: Option<&Path>, port: u16, product: &str) -> Value {
    let upd = home.map(crate::update::read_status).unwrap_or(Value::Null);
    let update_available = if upd["state"] == "available" { upd["latest"].clone() } else { Value::Null };
    let blocks = DIR.get().and_then(|d| scan_blocks(d));
    let st = match STATE.load(Ordering::SeqCst) {
        1 => Follower::Starting,
        2 => Follower::Running,
        3 => Follower::Failed,
        _ => Follower::Off,
    };
    let note = NOTE.lock().unwrap().clone();
    let (state, error) = match st {
        Follower::Off => ("offline", Some(note.unwrap_or_else(|| "no follower is running in this process".into()))),
        Follower::Starting => ("starting", None),
        Follower::Failed => ("error", Some(note.unwrap_or_else(|| "follower stopped".into()))),
        Follower::Running => match blocks {
            Some((_, m)) if now().saturating_sub(m) < 180 => ("synced", None),
            _ => ("following", None),
        },
    };
    let mut v = crate::version::info_json();
    v["product"] = product.into();
    v["state"] = state.into();
    v["verified_height"] = blocks.map(|b| json!(b.0)).unwrap_or(Value::Null);
    v["update_available"] = update_available;
    v["update"] = upd;
    v["dashboard_url"] = format!("http://127.0.0.1:{port}/").into();
    if let Some(e) = error {
        v["error"] = e.into();
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn status_shape_and_heights() {
        let d = std::env::temp_dir().join(format!("wstatus-{}", std::process::id()));
        let b = d.join("follower").join("chain").join("blocks");
        std::fs::create_dir_all(&b).unwrap();
        std::fs::write(b.join("000000000041-abcdef12.bin"), b"x").unwrap();
        std::fs::write(b.join("000000000040-abcdef11.bin"), b"x").unwrap();
        std::fs::write(b.join("junk"), b"x").unwrap();
        assert_eq!(scan_blocks(&d.join("follower")).map(|x| x.0), Some(41));
        std::fs::create_dir_all(d.join("update")).unwrap();
        std::fs::write(d.join("update").join("status.json"), r#"{"state":"available","latest":"0.3.0"}"#).unwrap();
        let v = status_json(Some(&d), 6540, "meme-watcher");
        assert_eq!(v["update_available"], "0.3.0");
        assert_eq!(v["state"], "offline");
        assert_eq!(v["version"], crate::version::VERSION);
        assert_eq!(v["dashboard_url"], "http://127.0.0.1:6540/");
        let _ = std::fs::remove_dir_all(&d);
    }
}
