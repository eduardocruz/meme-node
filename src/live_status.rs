//! Live status of the Meme Watcher's follower, in plain language: `<home>/live-status.json` (default `~/.meme-watcher/live-status.json`).
//!
//! Written by the running core every `EVERY_SECS` seconds and right after each new block (atomic temp file then rename, mode 0600), read by the Watcher page
//! and the `meme-node dashboard` page (`GET /api/live`). It holds numbers and fixed sentences only: never an address, an onion name, a peer id or a key.
//! Passive: it reads counters the follower already keeps; it sends nothing on the network.
//!
//! ```json
//! {"schema":1,"state":"following","latest_block_seen":49500,"blocks_verified":49497,"lag_blocks":3,"lag_minutes":2,
//!  "peers_connected":1,"plain":"Following the network: 3 blocks behind","updated_at":"2026-12-03T10:00:00Z","updated_at_unix":1796292000}
//! ```
//! `state` is `connecting`, `following`, `behind` or `stopped`. A file older than `STALE_SECS` (2 minutes) is shown as "No recent update".
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

pub const FILE: &str = "live-status.json";
pub const EVERY_SECS: u64 = 15;
pub const STALE_SECS: u64 = 120;
/// Slots (30 s) behind the peer's head that still count as following (the same tolerance the status page uses).
pub const FOLLOW_SLOTS: u64 = crate::watcher_status::SYNC_SLOTS;

static DIRTY: AtomicBool = AtomicBool::new(false);

/// A new block was accepted: write the file at the next tick of the writer (within a second).
pub fn note_new_block() {
    DIRTY.store(true, Ordering::SeqCst);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LiveState {
    Connecting,
    Following,
    Behind,
    Stopped,
}
impl LiveState {
    pub fn as_str(self) -> &'static str {
        match self {
            LiveState::Connecting => "connecting",
            LiveState::Following => "following",
            LiveState::Behind => "behind",
            LiveState::Stopped => "stopped",
        }
    }
}

/// What the follower knows right now (all counters, nothing identifying).
#[derive(Clone, Debug, Default)]
pub struct Inputs {
    /// `Off`/`Failed` = stopped, `Starting` = connecting, `Running` = depends on peers and lag.
    pub follower: Option<crate::watcher_status::Follower>,
    pub peers: u32,
    pub latest_seen: Option<u64>,
    pub verified: Option<u64>,
    pub tip_slot: Option<u64>,
    pub peer_head_slot: Option<u64>,
}

fn plural(n: u64, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// The document for `inp` at unix time `now`.
pub fn build(inp: &Inputs, now: u64) -> Value {
    use crate::watcher_status::Follower;
    let lag_blocks = match (inp.latest_seen, inp.verified) {
        (Some(n), Some(v)) => Some(n.saturating_sub(v)),
        _ => None,
    };
    let lag_slots = match (inp.peer_head_slot, inp.tip_slot) {
        (Some(p), Some(t)) => Some(p.saturating_sub(t)),
        _ => None,
    };
    // 30 s per slot; without slots, a block is about one slot
    let lag_minutes = lag_slots.or(lag_blocks).map(|s| (s * 30 + 30) / 60);
    let state = match inp.follower {
        None | Some(Follower::Off) | Some(Follower::Failed) => LiveState::Stopped,
        Some(Follower::Starting) => LiveState::Connecting,
        Some(Follower::Running) if inp.peers == 0 => LiveState::Connecting,
        Some(Follower::Running) => {
            if lag_slots.is_some_and(|s| s > FOLLOW_SLOTS) || (lag_slots.is_none() && lag_blocks.is_some_and(|b| b > FOLLOW_SLOTS)) {
                LiveState::Behind
            } else {
                LiveState::Following
            }
        }
    };
    let plain = match state {
        LiveState::Stopped => "The follower is not running.".to_string(),
        LiveState::Connecting if inp.peers == 0 && inp.follower == Some(Follower::Running) => "Waiting for peers".to_string(),
        LiveState::Connecting => "Connecting to the network...".to_string(),
        LiveState::Following | LiveState::Behind if inp.verified.is_none() => format!("Connected to {}, waiting for the first block", plural(inp.peers as u64, "peer", "peers")),
        LiveState::Following => match lag_blocks {
            Some(0) | None => "Following the network: up to date".to_string(),
            Some(n) => format!("Following the network: {} behind", plural(n, "block", "blocks")),
        },
        LiveState::Behind => format!("Catching up: {} behind (about {})", plural(lag_blocks.unwrap_or(0), "block", "blocks"), plural(lag_minutes.unwrap_or(0), "minute", "minutes")),
    };
    json!({
        "schema": 1,
        "state": state.as_str(),
        "latest_block_seen": inp.latest_seen,
        "blocks_verified": inp.verified,
        "lag_blocks": lag_blocks,
        "lag_minutes": lag_minutes,
        "peers_connected": inp.peers,
        "plain": plain,
        "updated_at": crate::civil::iso(now),
        "updated_at_unix": now,
    })
}

pub fn path(home: &Path) -> PathBuf {
    home.join(FILE)
}

/// Atomic write, mode 0600.
pub fn write(home: &Path, doc: &Value) -> std::io::Result<()> {
    std::fs::create_dir_all(home)?;
    let tmp = home.join(format!("{FILE}.tmp"));
    std::fs::write(&tmp, doc.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
    }
    std::fs::rename(&tmp, path(home))
}

/// The file as the pages show it: the document plus `stale` (true when older than `STALE_SECS`, unreadable, or from the future by more than a minute) and, when
/// stale or missing, a `plain` that says so ("No recent update" / "Live status is not available yet."). Never an error.
pub fn read_for_display(home: Option<&Path>, now: u64) -> Value {
    let Some(doc) = home.and_then(|h| std::fs::read(path(h)).ok()).and_then(|b| serde_json::from_slice::<Value>(&b).ok()).filter(Value::is_object) else {
        return json!({"available": false, "stale": true, "plain": "Live status is not available yet."});
    };
    let at = doc["updated_at_unix"].as_u64();
    let stale = at.is_none_or(|t| now.saturating_sub(t) > STALE_SECS || t > now + 60);
    let mut v = doc;
    v["available"] = true.into();
    v["stale"] = stale.into();
    if stale {
        v["plain"] = "No recent update".into();
    }
    v
}

/// The core's own counters as `Inputs`.
pub fn current_inputs() -> Inputs {
    crate::watcher_status::live_inputs()
}

/// Start the writer thread: the file is rewritten every `EVERY_SECS` seconds and within a second of a new block.
pub fn spawn_writer(home: PathBuf) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let mut last = 0u64;
        loop {
            let now = crate::watcher_status::now_secs();
            if DIRTY.swap(false, Ordering::SeqCst) || now.saturating_sub(last) >= EVERY_SECS {
                let _ = write(&home, &build(&current_inputs(), now));
                last = now;
            }
            std::thread::sleep(Duration::from_secs(1));
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::watcher_status::Follower;

    fn inp(f: Follower, peers: u32, seen: Option<u64>, ver: Option<u64>, tip: Option<u64>, head: Option<u64>) -> Inputs {
        Inputs { follower: Some(f), peers, latest_seen: seen, verified: ver, tip_slot: tip, peer_head_slot: head }
    }

    #[test]
    fn sentences_for_each_state() {
        let p = |i: Inputs| build(&i, 1_800_000_000)["plain"].as_str().unwrap().to_string();
        assert_eq!(p(inp(Follower::Running, 0, None, None, None, None)), "Waiting for peers");
        assert_eq!(p(inp(Follower::Starting, 0, None, None, None, None)), "Connecting to the network...");
        assert_eq!(p(inp(Follower::Off, 0, None, None, None, None)), "The follower is not running.");
        assert_eq!(p(inp(Follower::Failed, 0, None, None, None, None)), "The follower is not running.");
        assert_eq!(p(inp(Follower::Running, 1, None, None, None, None)), "Connected to 1 peer, waiting for the first block");
        assert_eq!(p(inp(Follower::Running, 1, Some(100), Some(97), Some(1000), Some(1003))), "Following the network: 3 blocks behind");
        assert_eq!(p(inp(Follower::Running, 2, Some(100), Some(99), Some(1000), Some(1001))), "Following the network: 1 block behind");
        assert_eq!(p(inp(Follower::Running, 2, Some(100), Some(100), Some(1000), Some(1000))), "Following the network: up to date");
        let b = build(&inp(Follower::Running, 1, Some(200), Some(100), Some(1000), Some(1100)), 1_800_000_000);
        assert_eq!((b["state"].as_str(), b["lag_blocks"].as_u64(), b["lag_minutes"].as_u64()), (Some("behind"), Some(100), Some(50)));
        assert_eq!(b["plain"], "Catching up: 100 blocks behind (about 50 minutes)");
    }

    #[test]
    fn writer_is_atomic_private_and_staleness_is_handled() {
        let home = std::env::temp_dir().join(format!("mw-live-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        // missing file: clean degradation
        let m = read_for_display(Some(&home), 1_800_000_000);
        assert_eq!((m["available"].as_bool(), m["stale"].as_bool(), m["plain"].as_str()), (Some(false), Some(true), Some("Live status is not available yet.")));
        assert_eq!(read_for_display(None, 1)["available"], false);
        let doc = build(&inp(Follower::Running, 1, Some(100), Some(97), Some(1000), Some(1003)), 1_800_000_000);
        write(&home, &doc).unwrap();
        assert!(!home.join("live-status.json.tmp").exists(), "temp file renamed away");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(path(&home)).unwrap().permissions().mode() & 0o777, 0o600);
        }
        // fresh
        let f = read_for_display(Some(&home), 1_800_000_060);
        assert_eq!((f["stale"].as_bool(), f["plain"].as_str()), (Some(false), Some("Following the network: 3 blocks behind")));
        // exactly 2 minutes is still fresh, one second more is stale
        assert_eq!(read_for_display(Some(&home), 1_800_000_000 + STALE_SECS)["stale"], false);
        let s = read_for_display(Some(&home), 1_800_000_000 + STALE_SECS + 1);
        assert_eq!((s["stale"].as_bool(), s["plain"].as_str()), (Some(true), Some("No recent update")));
        // a broken file is "not available", not an error
        std::fs::write(path(&home), "{ nope").unwrap();
        assert_eq!(read_for_display(Some(&home), 1_800_000_000)["available"], false);
        let _ = std::fs::remove_dir_all(&home);
    }

    /// The file never carries an address, an onion name, a peer id or a key, whatever the follower's state.
    #[test]
    fn the_file_holds_no_addresses_onions_or_peer_ids() {
        let ipv4 = |t: &str| t.split(|c: char| !(c.is_ascii_digit() || c == '.')).any(|w| w.split('.').count() == 4 && w.split('.').all(|p| !p.is_empty() && p.parse::<u16>().is_ok()));
        for f in [Follower::Off, Follower::Starting, Follower::Running, Follower::Failed] {
            for peers in [0, 1, 7] {
                let t = build(&inp(f, peers, Some(49_500), Some(49_497), Some(53_000), Some(53_003)), 1_796_292_000).to_string();
                assert!(!ipv4(&t), "{t}");
                for bad in [".onion", "12D3Koo", "Qm", "/ip4", "/onion3", "/tcp", "socks", "0x"] {
                    assert!(!t.contains(bad), "{bad} in {t}");
                }
                let keys: Vec<String> = serde_json::from_str::<Value>(&t).unwrap().as_object().unwrap().keys().cloned().collect();
                assert_eq!(keys, ["blocks_verified", "latest_block_seen", "lag_blocks", "lag_minutes", "peers_connected", "plain", "schema", "state", "updated_at", "updated_at_unix"].iter().map(|s| s.to_string()).fold(vec![], |mut a, k| { a.push(k); a.sort(); a }));
            }
        }
    }
}
