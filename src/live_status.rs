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
    /// Blocks per minute the verified tip advanced over the last few minutes (`RateTracker`); None until there is enough history.
    pub blocks_per_minute: Option<f64>,
}

/// Head progress over a sliding window of recent samples, for "catching up at about N blocks per minute".
#[derive(Default, Debug)]
pub struct RateTracker {
    samples: std::collections::VecDeque<(u64, u64)>,
}
impl RateTracker {
    /// Samples older than this are dropped.
    pub const WINDOW_SECS: u64 = 300;
    /// The history must span at least this long before a rate is given.
    pub const MIN_SPAN_SECS: u64 = 60;
    /// Record the verified height at unix time `now`. A height that went backwards (a reorg, a restart from a checkpoint) restarts the history.
    pub fn record(&mut self, now: u64, verified: Option<u64>) {
        let Some(v) = verified else { return };
        if self.samples.back().is_some_and(|&(t, h)| v < h || now < t) {
            self.samples.clear();
        }
        self.samples.push_back((now, v));
        while self.samples.front().is_some_and(|&(t, _)| now.saturating_sub(t) > Self::WINDOW_SECS) {
            self.samples.pop_front();
        }
    }
    /// Blocks per minute over the window, None when the history is too short or the tip did not move.
    pub fn per_minute(&self) -> Option<f64> {
        let (&(t0, h0), &(t1, h1)) = (self.samples.front()?, self.samples.back()?);
        if t1.saturating_sub(t0) < Self::MIN_SPAN_SECS || h1 <= h0 {
            return None;
        }
        Some((h1 - h0) as f64 * 60.0 / (t1 - t0) as f64)
    }
}

/// "about 17 days", "about 3.5 days", "about 30 hours", "about 50 minutes": days from 2 days up (one decimal under 10 days), hours from 90 minutes up.
pub fn duration_text(minutes: u64) -> String {
    let one = |n: u64, unit: &str| format!("about {n} {unit}{}", if n == 1 { "" } else { "s" });
    if minutes < 90 {
        one(minutes, "minute")
    } else if minutes < 2 * 24 * 60 {
        one((minutes + 30) / 60, "hour")
    } else if minutes < 10 * 24 * 60 {
        let d = (minutes as f64 / 1440.0 * 10.0).round() / 10.0;
        format!("about {d:.1} days")
    } else {
        one((minutes + 720) / 1440, "day")
    }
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
    let rate = inp.blocks_per_minute.filter(|r| r.is_finite() && *r > 0.0);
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
        LiveState::Behind => {
            let mut t = format!("Catching up: {} behind ({})", plural(lag_blocks.unwrap_or(0), "block", "blocks"), duration_text(lag_minutes.unwrap_or(0)));
            if let Some(r) = rate {
                t.push_str(&format!(", catching up at about {} per minute", plural(r.round().max(1.0) as u64, "block", "blocks")));
            }
            t
        }
    };
    json!({
        "schema": 1,
        "state": state.as_str(),
        "latest_block_seen": inp.latest_seen,
        "blocks_verified": inp.verified,
        "lag_blocks": lag_blocks,
        "lag_minutes": lag_minutes,
        "lag_text": lag_minutes.map(duration_text),
        "blocks_per_minute": rate.map(|r| (r * 10.0).round() / 10.0),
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
        let mut rate = RateTracker::default();
        loop {
            let now = crate::watcher_status::now_secs();
            if DIRTY.swap(false, Ordering::SeqCst) || now.saturating_sub(last) >= EVERY_SECS {
                let mut inp = current_inputs();
                rate.record(now, inp.verified);
                inp.blocks_per_minute = rate.per_minute();
                let _ = write(&home, &build(&inp, now));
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
        Inputs { follower: Some(f), peers, latest_seen: seen, verified: ver, tip_slot: tip, peer_head_slot: head, blocks_per_minute: None }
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
        assert_eq!(b["lag_text"], "about 50 minutes");
        // days, not minutes, for a long way behind: 49229 blocks of 30 s is about 17 days
        let far = build(&inp(Follower::Running, 1, Some(59_576 + 49_229), Some(59_576), Some(63_727), Some(63_727 + 49_229)), 1_800_000_000);
        assert_eq!((far["lag_minutes"].as_u64(), far["lag_text"].as_str()), (Some(24_615), Some("about 17 days")));
        assert_eq!(far["plain"], "Catching up: 49229 blocks behind (about 17 days)");
        assert!(far["blocks_per_minute"].is_null());
    }

    #[test]
    fn time_behind_is_in_days_and_hours_not_minutes() {
        for (m, t) in [(0, "about 0 minutes"), (1, "about 1 minute"), (89, "about 89 minutes"), (90, "about 2 hours"), (1500, "about 25 hours"), (2879, "about 48 hours"), (2880, "about 2.0 days"), (5040, "about 3.5 days"), (14_399, "about 10.0 days"), (14_400, "about 10 days"), (24_696, "about 17 days")] {
            assert_eq!(duration_text(m), t, "{m}");
        }
    }

    #[test]
    fn catch_up_rate_comes_from_the_last_minutes_of_head_progress() {
        let mut r = RateTracker::default();
        r.record(1000, Some(500));
        assert_eq!(r.per_minute(), None, "one sample is not a rate");
        r.record(1030, Some(520));
        assert_eq!(r.per_minute(), None, "less than a minute of history");
        r.record(1120, Some(560));
        assert_eq!(r.per_minute().map(|x| x.round() as u64), Some(30));
        // old samples fall out of the window
        r.record(1700, Some(560));
        assert_eq!(r.per_minute(), None, "the tip did not move: no rate");
        // going backwards restarts the history
        r.record(1760, Some(100));
        assert_eq!(r.per_minute(), None);
        let mut i = inp(Follower::Running, 1, Some(300), Some(100), Some(1000), Some(1400));
        i.blocks_per_minute = Some(29.6);
        let b = build(&i, 1_800_000_000);
        assert_eq!(b["plain"], "Catching up: 200 blocks behind (about 3 hours), catching up at about 30 blocks per minute");
        assert_eq!(b["blocks_per_minute"].as_f64(), Some(29.6));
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
                assert_eq!(keys, ["blocks_per_minute", "blocks_verified", "latest_block_seen", "lag_blocks", "lag_minutes", "lag_text", "peers_connected", "plain", "schema", "state", "updated_at", "updated_at_unix"].iter().map(|s| s.to_string()).fold(vec![], |mut a, k| { a.push(k); a.sort(); a }));
            }
        }
    }
}
