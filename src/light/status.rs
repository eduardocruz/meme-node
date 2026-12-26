//! Status of the Meme Watcher: a JSON document (file `light/status.json`, log line, optional loopback-only HTTP endpoint).
use super::verifier::{Failure, Tally};
use serde::Serialize;
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::{Arc, Mutex};

#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct ExecCatchup {
    pub source: &'static str,
    /// The block the executor started catching up from, the next height it needs, and the tip it is heading for.
    pub from: u64,
    pub next: u64,
    pub to: u64,
    pub local_blocks: u64,
    pub peer_blocks: u64,
}

/// The background ledger replay from the oldest kept snapshot over the blocks stored on this computer (`LightNode::replay_tick`, docs/EXECUTOR.md update 15j).
#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct ExecReplay {
    /// `running`, `waiting_for_blocks` (the next block is not stored here), `waiting_for_snapshot` (behind a failed block, no kept snapshot above it yet), `waiting_for_tdh_list` (the block needs a TDH day list; derived or fetched, then it runs again), `done`, `stopped`, or `not_started` (the pinned start is wanted but the identity import data or the stored blocks are missing; `plain` says which).
    pub state: &'static str,
    /// The kept snapshot it started from, the height it has run up to, and where it ends (the state the live check started from, or the tip).
    pub from: u64,
    pub at: u64,
    pub to: u64,
    /// Blocks whose recomputed ledger equalled the header's, and failures it recorded.
    pub matched: u64,
    pub failures: u64,
    /// The version of this program, which made (or is making) this result.
    pub version: &'static str,
    /// The version whose result this run replaces, when it runs again after an update (None for a first run).
    pub again_of: Option<String>,
    /// Where the replay started from: `pinned 37414` (the start state that ships with the program, which makes Nov 30 and Dec 1 possible), `kept snapshot <height>`, or `none`.
    pub seed: String,
    /// One line for people.
    pub plain: String,
}

#[derive(Serialize, Clone, Debug)]
pub struct Status {
    pub product: &'static str,
    pub mode: &'static str,
    /// The three heights of the menu-bar contract (src/watcher_tray.rs).
    pub verified_height: Option<u64>,
    pub finalized_height: Option<u64>,
    pub head_height: Option<u64>,
    pub height: Option<u64>,
    pub slot: Option<u64>,
    pub tip: Option<String>,
    pub head: Option<String>,
    pub head_is_tip: bool,
    pub justified_epoch: u64,
    pub finalized_epoch: u64,
    pub finalized_root: String,
    pub blocks_verified: u64,
    /// Failed checks of any kind (hard refusals and soft failures).
    pub verify_failures: u64,
    pub hard_refusals: u64,
    pub side_blocks: u64,
    pub head_not_tip_blocks: u64,
    pub peer_head_slot: Option<u64>,
    pub checks: BTreeMap<String, Tally>,
    pub last_failures: Vec<Failure>,
    pub rss_kb: Option<u64>,
    pub peak_rss_kb: Option<u64>,
    pub uptime_s: u64,
    pub blocks_per_s: f64,
    pub state_snapshot_verified: Option<bool>,
    /// Executor level (opt in, `light::exec_check`): the state root re-derived from a trusted pre-state, per block. Absent when the level is off.
    /// Independent of `checks` (header, proposer, FFG, votes): `exec_root` there is the same per-block verdict as a counter.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exec: Option<super::exec_check::ExecStatus>,
    /// Day rosters derived from the verified blocks (`light/rosters.rs`): which days are confirmed, what TDH table is awaited.
    pub rosters: super::rosters::FeedStatus,
    /// This build met chain data newer than it understands (docs/LIGHT-MODE.md, newer chain rules). Blocks are then only partly verified, or verification is stopped.
    pub needs_update: bool,
    /// Of `needs_update`: the cause is a version this build does not know (a newer rule, an unreadable format, an unknown transaction type). When false, blocks are only
    /// partly verified because known work is not modelled yet (ledger recomputation, no state snapshot) and no update is needed.
    pub update_required: bool,
    /// Plain language: how many blocks are fully verified (state recomputed) and how many only partly, and why. Always present.
    pub verification_summary: String,
    /// While the executor is catching up to the tip: where it is and where its next blocks come from (`local` = already on disk and being run now,
    /// `waiting_for_peer` = the next block is not on disk and no request was answered yet, `peer` = being fetched from the peer). None when it is at the tip or off.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exec_catchup: Option<ExecCatchup>,
    /// The background ledger replay over stored blocks (None when there is nothing to replay).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exec_replay: Option<ExecReplay>,
    /// The verified TDH day lists fetched from a peer (`tdh_fetch`): days held, the day being fetched, days that failed, one plain line.
    pub tdh_tables: super::tdh_fetch::TdhReport,
    /// One line for people (menu, log) when `needs_update`.
    pub unsupported: Option<String>,
    pub compat: super::compat::Compat,
    /// Saved block contents (`bodies.rs`): how many blocks, how many bytes, from which height, the budget and the backfill's progress.
    pub bodies: super::bodies::BodiesReport,
}

fn proc_kb(key: &str) -> Option<u64> {
    std::fs::read_to_string("/proc/self/status").ok()?.lines().find_map(|l| l.strip_prefix(key)?.split_whitespace().next()?.parse().ok())
}
pub fn rss_kb() -> Option<u64> {
    proc_kb("VmRSS:")
}
pub fn peak_rss_kb() -> Option<u64> {
    proc_kb("VmHWM:")
}

/// Serve the latest status JSON on `127.0.0.1:port` (loopback only, read only, any request path). Returns the bound address.
pub fn serve(port: u16, latest: Arc<Mutex<String>>) -> anyhow::Result<SocketAddr> {
    let l = TcpListener::bind(("127.0.0.1", port))?;
    let addr = l.local_addr()?;
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            let mut s = s;
            let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(2)));
            let mut buf = [0u8; 512];
            let _ = s.read(&mut buf);
            let body = latest.lock().map(|g| g.clone()).unwrap_or_default();
            let _ = write!(s, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body);
        }
    });
    Ok(addr)
}
