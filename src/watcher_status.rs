//! The JSON status of a running Meme Watcher (`GET http://127.0.0.1:6540/api/status`, loopback only), the contract read by
//! the menu-bar app (`src/watcher_tray.rs`) and `meme-watcher status`.
//!
//! Fields: `state` (starting|following|synced|needs_update|offline|error), `version`, `git_sha`, `build_date`, `target`, `product`,
//! `verified_height`, `finalized_height`, `head_height`, `state_root_check` (off|waiting|tracking|halted|mismatch), `state_root_reexecuted_height`,
//! `state_root_reexecuted_blocks` (the opt-in executor level, separate from `verified_height`), `update_available` (version string or null), `update` (the
//! last recorded update status), `dashboard_url`, `error`.
//!
//! Heights come from the follower's own store (`<follower-dir>/chain/blocks/<height:012>-<root8>.bin`): the highest stored
//! block is the latest verified-or-stored height. In light mode (docs/LIGHT-MODE.md) the verifier publishes its own numbers
//! with `set_light`: `verified_height` is the tip that passed every hard check, `finalized_height` the height of the block
//! the FFG tracker finalized, `head_height` the fork-choice head, plus `head_slot` / `peer_head_slot` and the full verifier
//! report under `light`. Without light mode `finalized_height` and `head_height` are left out. `synced` means the tip is
//! within `SYNC_SLOTS` slots of the peer's head (light) or a block was stored in the last 3 minutes; `following` otherwise.
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use std::sync::{Mutex, OnceLock};

pub const DEFAULT_PORT: u16 = 6540;

/// One block with transactions, in plain words, for the page's activity feed.
#[derive(Clone, Debug)]
struct Activity {
    height: u64,
    at: u64,
    txs: Vec<(String, u32)>,
}
const FEED_MAX: usize = 40;
static FEED: Mutex<VecDeque<Activity>> = Mutex::new(VecDeque::new());
static TOTALS: Mutex<BTreeMap<String, u64>> = Mutex::new(BTreeMap::new());
/// Unix time (this machine's clock) of the last block this process accepted.
static LAST_BLOCK_AT: AtomicU64 = AtomicU64::new(0);
/// The network's real tip height as the peer served it, and when (unix).
static NET_HEIGHT: AtomicU64 = AtomicU64::new(0);
static NET_HEIGHT_AT: AtomicU64 = AtomicU64::new(0);

fn plain_kind(op: u16) -> String {
    match op {
        0x901 => "transfer".into(),
        0x701 => "rating".into(),
        0x102 => "profile change".into(),
        0x301 | 0x302 | 0x303 => "capability change".into(),
        o => crate::ops::lookup(o).map(|(n, _)| n.to_ascii_lowercase().replace('_', " ")).unwrap_or_else(|| format!("operation 0x{o:x}")),
    }
}

/// Called by the follower for each block the verifier accepted: remembers what happened in it (counts per kind of transaction).
pub fn note_block(m: &crate::follower::blocks::BlockMessage) {
    LAST_BLOCK_AT.store(now(), Ordering::SeqCst);
    set_fork_stall(None);
    crate::live_status::note_new_block();
    grid_set(m.header.slot, m.header.height, if m.header.rule > crate::fork_schedule::MODELLED_RULE { b'a' } else { b'g' });
    let body = crate::body::parse_body(&m.body).ok();
    let ntx: u64 = body.as_ref().map(|b| b.sections.iter().filter(|(sid, _)| *sid == crate::body::SECTION_TXS).map(|(_, i)| i.len() as u64).sum()).unwrap_or(0);
    if m.header.height > DAYS_HI.load(Ordering::SeqCst) {
        DAYS_HI.store(m.header.height, Ordering::SeqCst);
        let mut d = DAYS.lock().unwrap_or_else(|e| e.into_inner());
        let a = d.entry(chain_day(m.header.slot)).or_default();
        if a.blocks == 0 {
            a.first = m.header.height;
        }
        a.last = m.header.height;
        a.blocks += 1;
        a.txs += ntx;
        let save = m.header.height % 25 == 0;
        drop(d);
        if save {
            save_days();
        }
    }
    let Some(body) = body else { return };
    let mut kinds: BTreeMap<String, u32> = BTreeMap::new();
    for (sid, items) in &body.sections {
        if *sid != crate::body::SECTION_TXS {
            continue;
        }
        for t in items {
            let k = crate::tx::parse_tx(t).map(|x| plain_kind(x.op_type)).unwrap_or_else(|_| "other".into());
            *kinds.entry(k).or_default() += 1;
        }
    }
    if kinds.is_empty() {
        return;
    }
    {
        let mut t = TOTALS.lock().unwrap_or_else(|e| e.into_inner());
        for (k, n) in &kinds {
            *t.entry(k.clone()).or_default() += *n as u64;
        }
    }
    let mut f = FEED.lock().unwrap_or_else(|e| e.into_inner());
    f.push_back(Activity { height: m.header.height, at: now(), txs: kinds.into_iter().collect() });
    while f.len() > FEED_MAX {
        f.pop_front();
    }
}

pub fn set_network_height(h: u64) {
    NET_HEIGHT.store(h, Ordering::SeqCst);
    NET_HEIGHT_AT.store(now(), Ordering::SeqCst);
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Follower {
    /// No follower in this process (not configured, or the build has no `live` feature).
    Off = 0,
    Starting = 1,
    Running = 2,
    Failed = 3,
}

static STATE: AtomicU8 = AtomicU8::new(0);
/// Open peer connections (a count; the follower dials one peer at a time today).
static PEERS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// How the current peer connection runs: 0 unknown, 1 onion (Tor), 2 direct internet (the clearnet fallback).
static TRANSPORT: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

pub fn set_transport(direct: bool) {
    TRANSPORT.store(if direct { 2 } else { 1 }, Ordering::SeqCst);
}

/// `onion` or `direct internet` while a peer is connected, `None` otherwise.
pub fn transport_label() -> Option<&'static str> {
    transport_of(PEERS.load(Ordering::SeqCst), TRANSPORT.load(Ordering::SeqCst))
}

fn transport_of(peers: u32, t: u8) -> Option<&'static str> {
    if peers == 0 {
        return None;
    }
    match t {
        1 => Some("onion"),
        2 => Some("direct internet"),
        _ => None,
    }
}

/// The one sentence the page shows when the connection is direct (it tells the peers the user's IP address).
pub const DIRECT_NOTE: &str = "Connected over the normal internet, so the other computers can see your IP address.";

pub fn peer_connected() {
    PEERS.fetch_add(1, Ordering::SeqCst);
}
pub fn peer_disconnected() {
    let _ = PEERS.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| Some(n.saturating_sub(1)));
}

/// The counters the live status file is built from (docs: `live_status`).
pub fn live_inputs() -> crate::live_status::Inputs {
    let st = match STATE.load(Ordering::SeqCst) {
        1 => Follower::Starting,
        2 => Follower::Running,
        3 => Follower::Failed,
        _ => Follower::Off,
    };
    let l = LIGHT.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let nh = NET_HEIGHT.load(Ordering::SeqCst);
    let verified = l.as_ref().and_then(|l| l.verified);
    crate::live_status::Inputs {
        follower: Some(st),
        peers: PEERS.load(Ordering::SeqCst),
        latest_seen: if nh > 0 { Some(nh.max(verified.unwrap_or(0))) } else { verified },
        verified,
        tip_slot: l.as_ref().and_then(|l| l.tip_slot),
        peer_head_slot: l.as_ref().and_then(|l| l.peer_head_slot),
        blocks_per_minute: None,
    }
}
static NOTE: Mutex<Option<String>> = Mutex::new(None);
static DIR: OnceLock<PathBuf> = OnceLock::new();
static LIGHT: Mutex<Option<Light>> = Mutex::new(None);
/// The peer speaks a protocol or message version newer than this build (identify, chain-status, by-range records): why.
static PROTOCOL: Mutex<Option<String>> = Mutex::new(None);

/// Record that the peer's protocol is newer than this build. The state becomes `needs_update` and stays so for the process.
pub fn set_protocol_unsupported(why: &str) {
    let mut g = PROTOCOL.lock().unwrap_or_else(|e| e.into_inner());
    if g.is_none() {
        *g = Some(why.to_string());
    }
}

/// A tip this many slots (30 s each) behind the peer's announced head still counts as synced (status is polled every 30 s).
pub const SYNC_SLOTS: u64 = 4;

/// What the light-mode verifier publishes for `/api/status`.
#[derive(Clone, Debug, Default)]
pub struct Light {
    pub verified: Option<u64>,
    pub finalized: Option<u64>,
    pub head: Option<u64>,
    pub tip_slot: Option<u64>,
    pub peer_head_slot: Option<u64>,
    /// The verifier's own status document (`light::status::Status` as JSON).
    pub report: Value,
}

/// Set while the peer's chain continues from another block than our tip; shown in plain words and cleared when a block is accepted again.
static FORK_STALL: Mutex<Option<String>> = Mutex::new(None);
/// The last branch switch the verifier made, in plain words (kept for the page).
static FORK_LAST: Mutex<Option<String>> = Mutex::new(None);
pub fn set_fork_last(w: Option<String>) {
    *FORK_LAST.lock().unwrap_or_else(|e| e.into_inner()) = w;
    set_fork_stall(None);
}

/// The verifier went back to `h`: executor-matched ranges above it are not the chain any more and are cut (the blocks show amber again until re-executed).
pub fn forget_exec_above(h: u64) {
    let mut g = GREEN.lock().unwrap_or_else(|e| e.into_inner());
    let before = g.clone();
    g.retain(|r| r.0 <= h);
    for r in g.iter_mut() {
        r.1 = r.1.min(h);
    }
    if *g != before {
        if let Some(dir) = DIR.get() {
            let doc = json!({"ranges": g.iter().map(|r| json!([r.0, r.1])).collect::<Vec<_>>()});
            let tmp = dir.join("green-ranges.json.tmp");
            if std::fs::write(&tmp, doc.to_string()).is_ok() {
                let _ = std::fs::rename(&tmp, green_file(dir));
            }
        }
    }
}

/// `ranges` without the heights `lo..=hi`.
fn cut_ranges(ranges: &[(u64, u64)], lo: u64, hi: u64) -> Vec<(u64, u64)> {
    let mut out = vec![];
    for &(a, b) in ranges {
        if b < lo || a > hi {
            out.push((a, b));
            continue;
        }
        if a < lo {
            out.push((a, lo - 1));
        }
        if b > hi {
            out.push((hi + 1, b));
        }
    }
    out
}

/// Heights `lo..=hi` are not green any more (this version's replay found them unchecked). Saved like `note_exec_range`.
pub fn forget_exec_range(lo: u64, hi: u64) {
    let mut g = GREEN.lock().unwrap_or_else(|e| e.into_inner());
    let before = g.clone();
    let out = cut_ranges(&before, lo, hi);
    if out != before {
        *g = out;
        if let Some(dir) = DIR.get() {
            let doc = json!({"ranges": g.iter().map(|r| json!([r.0, r.1])).collect::<Vec<_>>()});
            let tmp = dir.join("green-ranges.json.tmp");
            if std::fs::write(&tmp, doc.to_string()).is_ok() {
                let _ = std::fs::rename(&tmp, green_file(dir));
            }
        }
    }
}

pub fn set_fork_stall(w: Option<String>) {
    *FORK_STALL.lock().unwrap_or_else(|e| e.into_inner()) = w;
}

pub fn set_light(l: Light) {
    apply_exec_report(&l.report["exec"]);
    *LIGHT.lock().unwrap() = Some(l);
}

/// What the executor level reports for the day view: its matched runs (green, remembered and saved) and its failures (purple).
fn apply_exec_report(e: &Value) {
    // blocks this version's background replay found unchecked or mismatching are not green any more (an older version's replay may have shown them green); everything else it showed stays
    // until the new replay has run over it
    if let Some(rs) = e["retracted_ranges"].as_array() {
        for r in rs {
            if let (Some(a), Some(b)) = (r[0].as_u64(), r[1].as_u64()) {
                forget_exec_range(a, b);
            }
        }
    }
    // the executor's matched runs are fully verified: remembered (and saved) so the day view shows those blocks green. After a re-anchor there are several runs.
    if let Some(rs) = e["matched_ranges"].as_array() {
        for r in rs {
            if let (Some(a), Some(b)) = (r[0].as_u64(), r[1].as_u64()) {
                note_exec_range(a, b);
            }
        }
    } else if let (Some(p), Some(r)) = (e["pre_state_height"].as_u64(), e["reexecuted_height"].as_u64()) {
        if r > p {
            note_exec_range(p + 1, r);
        }
    }
    if let Some(f) = e["failures"].as_array() {
        set_failures(f.clone());
    }
}

/// The note shown for a replay failure that an older version of this program wrote: this version's replay runs over the block again.
pub const OLDER_VERSION_NOTE: &str = "from an older version (will be rechecked)";

/// A failure the background replay found and an OLDER version of this program wrote (or one written before versions were recorded): not a finding of this version, the replay checks the block again.
fn older_replay_failure(f: &Value) -> bool {
    f["replay"].as_bool() == Some(true) && f["version"].as_str() != Some(env!("CARGO_PKG_VERSION"))
}

/// Blocks whose re-executed ledger did not match the header's, and the blocks skipped behind each (`exec-failures.json`, written by the executor level). Shown purple in the day view.
static FAILS: Mutex<Vec<Value>> = Mutex::new(Vec::new());

fn failures_file(dir: &Path) -> PathBuf {
    dir.join("light").join("exec-failures.json")
}

pub fn set_failures(v: Vec<Value>) {
    *FAILS.lock().unwrap_or_else(|e| e.into_inner()) = v;
}

fn load_failures(dir: &Path) {
    let Ok(t) = std::fs::read_to_string(failures_file(dir)) else { return };
    let Ok(v) = serde_json::from_str::<Value>(&t) else { return };
    if let Some(a) = v["failures"].as_array() {
        let mut g = FAILS.lock().unwrap_or_else(|e| e.into_inner());
        if g.is_empty() {
            *g = a.clone();
        }
    }
}

/// `(from, to, plain reason, failed height)` of every block range the checker skipped behind a failed block: from the failed block up to the snapshot it re-anchored on, or to the tip while it waits.
fn purple_ranges() -> Vec<(u64, u64, String, u64)> {
    purple_of(&FAILS.lock().unwrap_or_else(|e| e.into_inner()))
}

fn purple_of(fails: &[Value]) -> Vec<(u64, u64, String, u64)> {
    fails
        .iter()
        .filter_map(|f| {
            if older_replay_failure(f) || f["resolved_at"].as_u64().is_some() {
                return None;
            }
            let h = f["height"].as_u64()?;
            let plain = f["plain"].as_str().unwrap_or("The checker skipped this block").to_string();
            Some((h, f["anchor_height"].as_u64().unwrap_or(u64::MAX), plain, h))
        })
        .collect()
}

/// `/api/failures`: the failures list in full, plain words first (public data: heights, roots, reasons).
pub fn failures_json() -> Value {
    failures_view(FAILS.lock().unwrap_or_else(|e| e.into_inner()).clone())
}

fn failures_view(all: Vec<Value>) -> Value {
    // a replay failure an older version wrote stays in the list (nothing is deleted), marked, and is not counted: this version's replay checks that block again
    let older = all.iter().filter(|x| older_replay_failure(x)).count();
    let f: Vec<Value> = all
        .into_iter()
        .map(|mut x| {
            let o = older_replay_failure(&x);
            if let Some(m) = x.as_object_mut() {
                m.insert("from_older_version".into(), o.into());
                if o {
                    m.insert("note".into(), OLDER_VERSION_NOTE.into());
                }
            }
            x
        })
        .collect();
    let now = f.len() - older;
    json!({"count": now, "older_version_count": older, "older_version_note": if older > 0 { Value::from(OLDER_VERSION_NOTE) } else { Value::Null }, "open": f.iter().filter(|x| x["anchor_height"].is_null() && x["from_older_version"] != true && x["resolved_at"].as_u64().is_none()).count(), "failures": f, "skipped_ranges": purple_of(&f).iter().map(|r| json!({"from": r.0, "to": if r.1 == u64::MAX { Value::Null } else { json!(r.1) }, "reason": r.2})).collect::<Vec<_>>()})
}

/// Inclusive height ranges whose state root the executor re-executed and found equal to the header's (merged, sorted). Saved in `green-ranges.json`
/// next to `days.json`, so a restart or a backfill of `headers.log` does not forget them. Only the day view reads it (cells `a` inside a range show as `g`).
static GREEN: Mutex<Vec<(u64, u64)>> = Mutex::new(Vec::new());

/// Where the Watcher keeps the contents of a block it has: the follower's block folder, or the light verifier's recent window.
fn block_file(dir: &Path, height: u64) -> Option<PathBuf> {
    let prefix = format!("{height:012}-");
    for sub in [["chain", "blocks"], ["light", "recent"]] {
        let Ok(rd) = std::fs::read_dir(dir.join(sub[0]).join(sub[1])) else { continue };
        for e in rd.flatten() {
            if e.file_name().to_string_lossy().starts_with(&prefix) {
                return Some(e.path());
            }
        }
    }
    None
}

/// Transactions of one stored block message, counted by op code; the second number counts transactions whose op code could not be read.
fn op_counts(raw: &[u8]) -> Option<(BTreeMap<u16, u32>, u32)> {
    let m = crate::follower::blocks::BlockMessage::parse(raw).ok()?;
    let body = crate::body::parse_body(&m.body).ok()?;
    let mut counts: BTreeMap<u16, u32> = BTreeMap::new();
    let mut unreadable = 0u32;
    for (sid, items) in &body.sections {
        if *sid != crate::body::SECTION_TXS {
            continue;
        }
        for t in items {
            match crate::tx::parse_tx(t) {
                Ok(x) => *counts.entry(x.op_type).or_default() += 1,
                Err(_) => unreadable += 1,
            }
        }
    }
    Some((counts, unreadable))
}

/// `/api/block/<height>/txs` for one data folder: the kinds of transactions in a block, read from the block file the Watcher holds.
pub fn block_txs_in(dir: &Path, height: u64) -> Value {
    // the follower's block folder, then the light verifier's recent window, then the saved (compressed) segments
    let counted = block_file(dir, height).and_then(|p| std::fs::read(p).ok()).or_else(|| crate::light::bodies::read_raw(&dir.join("light"), height)).and_then(|raw| op_counts(&raw));
    match counted {
        Some((c, bad)) => crate::tx_types::block_json(height, Some(&c), bad),
        None => crate::tx_types::block_json(height, None, 0),
    }
}

pub fn block_txs_json(height: u64) -> Value {
    match DIR.get() {
        Some(d) => block_txs_in(d, height),
        None => crate::tx_types::block_json(height, None, 0),
    }
}

/// Running tally of transaction kinds over the block files already read (each height once), so later calls only read new files.
#[derive(Default)]
struct Seen {
    done: std::collections::HashSet<u64>,
    counts: BTreeMap<u16, u64>,
    /// Segment start -> file length when it was counted.
    segs: BTreeMap<u64, u64>,
    blocks: u64,
    txs: u64,
}
static SEEN: Mutex<Option<(PathBuf, Seen)>> = Mutex::new(None);
/// One call reads files for at most this long; the rest is picked up by the next call (the page asks again every minute).
const SCAN_BUDGET_MS: u128 = 1500;

pub fn txtypes_in(dir: &Path) -> Value {
    let (counts, blocks, txs, complete) = seen_in(dir);
    crate::tx_types::types_json(&counts, blocks, txs, complete)
}

/// `/api/typespage` data: the same counts as `/api/txtypes`, merged with the whole op registry (see `tx_types::types_page_json`).
pub fn typespage_in(dir: &Path) -> Value {
    let (counts, blocks, _txs, complete) = seen_in(dir);
    crate::tx_types::types_page_json(&counts, blocks, complete)
}

fn seen_in(dir: &Path) -> (BTreeMap<u16, u64>, u64, u64, bool) {
    let mut guard = SEEN.lock().unwrap_or_else(|e| e.into_inner());
    if guard.as_ref().is_none_or(|(d, _)| d != dir) {
        *guard = Some((dir.to_path_buf(), Seen::default()));
    }
    let seen = &mut guard.as_mut().unwrap().1;
    let mut todo: Vec<(u64, PathBuf)> = vec![];
    for sub in [["chain", "blocks"], ["light", "recent"]] {
        let Ok(rd) = std::fs::read_dir(dir.join(sub[0]).join(sub[1])) else { continue };
        for e in rd.flatten() {
            let name = e.file_name();
            if let Some(h) = name.to_string_lossy().get(..12).and_then(|d| d.parse::<u64>().ok()) {
                if !seen.done.contains(&h) {
                    todo.push((h, e.path()));
                }
            }
        }
    }
    todo.sort();
    let t0 = std::time::Instant::now();
    let mut complete = true;
    // the saved segments (light/bodies): each file is read again only when it has grown since it was counted
    for (start, p) in crate::light::bodies::segment_files(&dir.join("light")) {
        let len = std::fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
        if seen.segs.get(&start) == Some(&len) {
            continue;
        }
        if t0.elapsed().as_millis() > SCAN_BUDGET_MS {
            complete = false;
            break;
        }
        let mut hs: Vec<(u64, Vec<u8>)> = crate::light::bodies::read_segment(&p).into_iter().collect();
        hs.sort_by_key(|x| x.0);
        for (h, raw) in hs {
            if seen.done.contains(&h) {
                continue;
            }
            let Some((c, bad)) = op_counts(&raw) else { continue };
            seen.done.insert(h);
            seen.blocks += 1;
            seen.txs += c.values().map(|n| *n as u64).sum::<u64>() + bad as u64;
            for (o, n) in c {
                *seen.counts.entry(o).or_default() += n as u64;
            }
        }
        seen.segs.insert(start, len);
    }
    for (h, p) in todo {
        if seen.done.contains(&h) {
            continue;
        }
        if t0.elapsed().as_millis() > SCAN_BUDGET_MS {
            complete = false;
            break;
        }
        let Some((c, bad)) = std::fs::read(&p).ok().and_then(|raw| op_counts(&raw)) else { continue };
        seen.done.insert(h);
        seen.blocks += 1;
        seen.txs += c.values().map(|n| *n as u64).sum::<u64>() + bad as u64;
        for (o, n) in c {
            *seen.counts.entry(o).or_default() += n as u64;
        }
    }
    (seen.counts.clone(), seen.blocks, seen.txs, complete)
}

/// `/api/txtypes`: every kind of transaction we know about, how well the Watcher understands it, and how many were seen.
pub fn txtypes_json() -> Value {
    match DIR.get() {
        Some(d) => txtypes_in(d),
        None => crate::tx_types::types_json(&BTreeMap::new(), 0, 0, true),
    }
}

/// `/api/typespage`: every kind of transaction, grouped, for the separate `/types` page.
pub fn typespage_json() -> Value {
    match DIR.get() {
        Some(d) => typespage_in(d),
        None => crate::tx_types::types_page_json(&BTreeMap::new(), 0, true),
    }
}

fn green_file(dir: &Path) -> PathBuf {
    dir.join("green-ranges.json")
}

fn merge_ranges(v: &mut Vec<(u64, u64)>, lo: u64, hi: u64) -> bool {
    if lo > hi || v.iter().any(|&(a, b)| a <= lo && hi <= b) {
        return false;
    }
    v.push((lo, hi));
    v.sort();
    let mut out: Vec<(u64, u64)> = Vec::new();
    for &(a, b) in v.iter() {
        match out.last_mut() {
            Some(l) if a <= l.1.saturating_add(1) => l.1 = l.1.max(b),
            _ => out.push((a, b)),
        }
    }
    *v = out;
    true
}

/// The executor matched the header state roots of heights `lo..=hi` (an unbroken run). Never lowers or removes anything already recorded.
pub fn note_exec_range(lo: u64, hi: u64) {
    let changed = merge_ranges(&mut GREEN.lock().unwrap_or_else(|e| e.into_inner()), lo, hi);
    if changed {
        if let Some(dir) = DIR.get() {
            let doc = json!({"ranges": GREEN.lock().unwrap_or_else(|e| e.into_inner()).iter().map(|r| json!([r.0, r.1])).collect::<Vec<_>>()});
            let tmp = dir.join("green-ranges.json.tmp");
            if std::fs::write(&tmp, doc.to_string()).is_ok() {
                let _ = std::fs::rename(&tmp, green_file(dir));
            }
        }
    }
}

fn load_green(dir: &Path) {
    let Ok(t) = std::fs::read_to_string(green_file(dir)) else { return };
    let Ok(v) = serde_json::from_str::<Value>(&t) else { return };
    let mut g = GREEN.lock().unwrap_or_else(|e| e.into_inner());
    for r in v["ranges"].as_array().into_iter().flatten() {
        if let (Some(a), Some(b)) = (r[0].as_u64(), r[1].as_u64()) {
            merge_ranges(&mut g, a, b);
        }
    }
}

fn in_green(g: &[(u64, u64)], h: u64) -> bool {
    g.iter().any(|&(a, b)| a <= h && h <= b)
}

pub fn set_follower(s: Follower, note: Option<String>) {
    STATE.store(s as u8, Ordering::SeqCst);
    *NOTE.lock().unwrap() = note;
}

pub fn set_follower_dir(p: PathBuf) {
    load_days(&p);
    load_green(&p);
    load_failures(&p);
    let _ = DIR.set(p);
}

/// Per-block picture of one chain day: one cell per 30 s slot. `st` is `g` (verified, nothing skipped), `a` (accepted, but part of the
/// checks could not run: rule newer than this build models), `r` (refused: failed our checks) or `.` (no block seen in that slot).
#[derive(Clone)]
struct Grid {
    st: Vec<u8>,
    h: Vec<u32>,
}
static GRID: Mutex<BTreeMap<u32, Grid>> = Mutex::new(BTreeMap::new());

fn day_start(d: u32) -> u64 {
    if d <= 20770 {
        0
    } else {
        2880 * (d as u64 - 20770) - 1440
    }
}

fn grid_set(slot: u64, height: u64, ch: u8) {
    let d = chain_day(slot);
    let i = (slot - day_start(d)) as usize;
    if i >= 2880 {
        return;
    }
    let mut g = GRID.lock().unwrap_or_else(|e| e.into_inner());
    let e = g.entry(d).or_insert_with(|| Grid { st: vec![b'.'; 2880], h: vec![0; 2880] });
    // a refusal never hides an accepted block of the same slot, and a partial mark is never turned back into a full one
    if ch == b'g' && e.st[i] == b'a' {
        return;
    }
    if ch == b'r' && (e.st[i] == b'g' || e.st[i] == b'a') {
        return;
    }
    e.st[i] = ch;
    e.h[i] = height as u32;
}

/// The follower refused a block (it failed our checks): shown red in the day view.
pub fn note_refused(slot: u64, height: u64) {
    grid_set(slot, height, b'r');
}

/// Rebuild the per-block picture of past days from `light/headers.log` (length-prefixed signed headers of every accepted block).
pub fn backfill_headers(path: PathBuf, len: u64) {
    std::thread::spawn(move || {
        let Ok(b) = std::fs::read(&path) else { return };
        let b = &b[..(len as usize).min(b.len())];
        let mut o = 0usize;
        while o + 4 <= b.len() {
            let n = u32::from_be_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]) as usize;
            o += 4;
            if o + n > b.len() {
                break;
            }
            if let Ok(h) = crate::header::parse_header(&b[o..o + n]) {
                grid_set(h.slot, h.height, if h.rule > crate::fork_schedule::MODELLED_RULE { b'a' } else { b'g' });
            }
            o += n;
        }
    });
}

/// `/api/day?d=20787`: the cells of one chain day. `h` holds the block height per slot (0 where `st` is `.`).
pub fn day_json(day: u32) -> Value {
    let g = GRID.lock().unwrap_or_else(|e| e.into_inner());
    let green = GREEN.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let purple = purple_ranges();
    match g.get(&day) {
        Some(e) => {
            // a block accepted under a newer rule (`a`) whose state root the executor re-executed and matched is fully verified: shown `g`
            // green first (a matched block is verified); else purple (skipped behind a failed block, up to its re-anchor); else amber
            let in_purple = |h: u64| purple.iter().any(|r| r.0 <= h && h <= r.1);
            let st: Vec<u8> = e.st.iter().zip(&e.h).map(|(&c, &h)| if c == b'a' && in_green(&green, h as u64) { b'g' } else if c == b'a' && in_purple(h as u64) { b'p' } else { c }).collect();
            let (mut full, mut partial, mut failed, mut skipped) = (0u32, 0u32, 0u32, 0u32);
            for &c in &st {
                match c {
                    b'g' => full += 1,
                    b'a' => partial += 1,
                    b'r' => failed += 1,
                    b'p' => skipped += 1,
                    _ => {}
                }
            }
            let (lo, hi) = (e.h.iter().copied().filter(|&h| h > 0).min().unwrap_or(0) as u64, e.h.iter().copied().max().unwrap_or(0) as u64);
            let fl: Vec<Value> = purple.iter().filter(|r| r.0 <= hi && r.1 >= lo).map(|r| json!({"from": r.0, "to": if r.1 == u64::MAX { Value::Null } else { json!(r.1) }, "reason": r.2, "failed_height": r.3})).collect();
            json!({"day": day, "start_slot": day_start(day), "slots": if day == 20770 { 1440 } else { 2880 }, "st": String::from_utf8_lossy(&st), "h": e.h, "full": full, "partial": partial, "failed": failed, "purple": skipped, "skipped": fl})
        }
        None => json!({"day": day, "start_slot": day_start(day), "slots": if day == 20770 { 1440 } else { 2880 }, "st": "", "h": []}),
    }
}

/// What was checked on one chain day (UTC calendar day; `day = 20770 + (slot + 1440) / 2880`, genesis at 12:00 UTC of day 20770).
#[derive(Clone, Debug, Default)]
struct DayAgg {
    first: u64,
    last: u64,
    blocks: u64,
    txs: u64,
}
static DAYS: Mutex<BTreeMap<u32, DayAgg>> = Mutex::new(BTreeMap::new());
/// Highest height already counted in `DAYS` (a restart re-meets blocks after the last checkpoint: never count one twice).
static DAYS_HI: AtomicU64 = AtomicU64::new(0);

pub fn chain_day(slot: u64) -> u32 {
    (20770 + (slot + 1440) / 2880) as u32
}

fn days_file(dir: &Path) -> PathBuf {
    dir.join("days.json")
}

fn load_days(dir: &Path) {
    let Ok(t) = std::fs::read_to_string(days_file(dir)) else { return };
    let Ok(v) = serde_json::from_str::<Value>(&t) else { return };
    let mut m = DAYS.lock().unwrap_or_else(|e| e.into_inner());
    for d in v["days"].as_array().into_iter().flatten() {
        if let (Some(day), Some(f), Some(l), Some(b), Some(x)) = (d["day"].as_u64(), d["first"].as_u64(), d["last"].as_u64(), d["blocks"].as_u64(), d["txs"].as_u64()) {
            m.insert(day as u32, DayAgg { first: f, last: l, blocks: b, txs: x });
        }
    }
    DAYS_HI.store(v["hi"].as_u64().unwrap_or(0), Ordering::SeqCst);
}

fn days_json() -> Vec<Value> {
    let days = DAYS.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let grid_days: Vec<u32> = GRID.lock().unwrap_or_else(|e| e.into_inner()).keys().copied().collect();
    let mut out: BTreeMap<u32, Value> = BTreeMap::new();
    for (d, a) in &days {
        let (full, partial, failed, purple) = day_counts(*d);
        out.insert(*d, json!({"day": d, "first": a.first, "last": a.last, "blocks": a.blocks, "txs": a.txs, "full": full, "partial": partial, "failed": failed, "purple": purple}));
    }
    // days known only from the per-block picture (rebuilt from headers.log): no transaction count, but the honest block counts
    for d in grid_days {
        if out.contains_key(&d) {
            continue;
        }
        let v = day_json(d);
        let hs: Vec<u64> = v["h"].as_array().into_iter().flatten().filter_map(|x| x.as_u64()).filter(|&h| h > 0).collect();
        let (full, partial, failed, purple) = (v["full"].as_u64().unwrap_or(0), v["partial"].as_u64().unwrap_or(0), v["failed"].as_u64().unwrap_or(0), v["purple"].as_u64().unwrap_or(0));
        out.insert(d, json!({"day": d, "first": hs.iter().min(), "last": hs.iter().max(), "blocks": full + partial + failed + purple, "txs": Value::Null, "full": full, "partial": partial, "failed": failed, "purple": purple}));
    }
    out.into_values().collect()
}

/// Blocks of a chain day seen in the day grid: fully verified (`g`, including `a` cells the executor matched) and only partly verified (`a`).
fn day_counts(day: u32) -> (u32, u32, u32, u32) {
    let v = day_json(day);
    (v["full"].as_u64().unwrap_or(0) as u32, v["partial"].as_u64().unwrap_or(0) as u32, v["failed"].as_u64().unwrap_or(0) as u32, v["purple"].as_u64().unwrap_or(0) as u32)
}

fn save_days() {
    let Some(dir) = DIR.get() else { return };
    let doc = json!({"hi": DAYS_HI.load(Ordering::SeqCst), "days": days_json()});
    let tmp = dir.join("days.json.tmp");
    if std::fs::write(&tmp, doc.to_string()).is_ok() {
        let _ = std::fs::rename(&tmp, days_file(dir));
    }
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

pub fn now_secs() -> u64 {
    now()
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Build the status object. `home` is the watcher's home (for the update status), `port` the port this server listens on.
/// Fields added for newer chain rules (always present): `needs_update` (bool), `partially_verified_blocks`, `unknown_tx_blocks`,
/// `first_unsupported_height`, `first_unsupported_reason`, `verification_stopped_at`; the state is `needs_update` while either is true.
pub fn status_json(home: Option<&Path>, port: u16, product: &str) -> Value {
    let upd = home.map(crate::update::read_status).unwrap_or(Value::Null);
    let update_available = if upd["state"] == "available" { upd["latest"].clone() } else { Value::Null };
    let blocks = DIR.get().and_then(|d| scan_blocks(d));
    let light = LIGHT.lock().unwrap().clone();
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
        Follower::Running => match (&light, blocks) {
            (Some(l), _) => match (l.tip_slot, l.peer_head_slot) {
                (Some(t), Some(p)) if t + SYNC_SLOTS >= p => ("synced", None),
                _ => ("following", None),
            },
            (None, Some((_, m))) if now().saturating_sub(m) < 180 => ("synced", None),
            _ => ("following", None),
        },
    };
    // Newer chain rules: the light verifier's own compat report (partial verification, stopped), or the peer's protocol being newer.
    let proto = PROTOCOL.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let compat = light.as_ref().map(|l| l.report["compat"].clone()).unwrap_or(Value::Null);
    let light_headline = light.as_ref().and_then(|l| l.report["unsupported"].as_str().map(str::to_string));
    // `needs_update` / state `needs_update` only when the cause is a version this build does not know (a newer rule, an unreadable format, an unknown
    // transaction type, the peer's protocol). Blocks that are only partly verified because known work is not modelled yet (ledger recomputation,
    // no state snapshot) are `partially_verified`, in plain words, and need no update.
    let needs_update = compat["update_required"].as_bool().unwrap_or(false) || proto.is_some();
    let partial_only = !needs_update && compat["needs_update"].as_bool().unwrap_or(false);
    let (state, error) = if needs_update && matches!(st, Follower::Running | Follower::Failed) {
        let why = proto.as_ref().map(|p| format!("Needs update: the peer's protocol is newer than this build: {p}")).or(light_headline).unwrap_or_else(|| "Needs update: new chain rules".into());
        ("needs_update", Some(why))
    } else {
        (state, error)
    };
    let mut v = crate::version::info_json();
    v["product"] = product.into();
    v["state"] = state.into();
    v["needs_update"] = needs_update.into();
    v["update_required"] = needs_update.into();
    // plain sentence when blocks are only partly checked and no update is needed (null otherwise)
    v["partial_verification_note"] = if partial_only { crate::light::compat::PARTIAL_PLAIN.into() } else { Value::Null };
    v["partially_verified_blocks"] = compat["partially_verified_blocks"].as_u64().unwrap_or(0).into();
    // blocks accepted on header, signature and block maker only because their body layout is newer than this version understands
    v["layout_newer_blocks"] = compat["layout_newer_blocks"].as_u64().unwrap_or(0).into();
    v["layout_newer_note"] = match (compat["layout_newer_blocks"].as_u64().unwrap_or(0), compat["last_layout_newer_height"].as_u64()) {
        (n, Some(h)) if n > 0 => crate::light::compat::layout_plain(h).into(),
        _ => Value::Null,
    };
    v["unknown_tx_blocks"] = compat["unknown_tx_blocks"].as_u64().unwrap_or(0).into();
    v["first_unsupported_height"] = compat["first_unsupported_height"].clone();
    v["first_unsupported_reason"] = match (&compat["first_unsupported_reason"], &proto) {
        (Value::String(r), _) => r.clone().into(),
        (_, Some(p)) => format!("peer protocol: {p}").into(),
        _ => Value::Null,
    };
    v["verification_stopped_at"] = compat["stopped_at"].clone();
    // plain language: fully verified (state recomputed) vs partially verified, and why
    v["verification_summary"] = light.as_ref().and_then(|l| l.report["verification_summary"].as_str().map(|x| x.into())).unwrap_or(Value::Null);
    v["verified_height"] = match &light {
        Some(l) => l.verified.map(|h| json!(h)).unwrap_or(Value::Null),
        None => blocks.map(|b| json!(b.0)).unwrap_or(Value::Null),
    };
    if let Some(l) = &light {
        v["finalized_height"] = l.finalized.map(|h| json!(h)).unwrap_or(Value::Null);
        v["head_height"] = l.head.map(|h| json!(h)).unwrap_or(Value::Null);
        v["head_slot"] = l.tip_slot.map(|h| json!(h)).unwrap_or(Value::Null);
        v["peer_head_slot"] = l.peer_head_slot.map(|h| json!(h)).unwrap_or(Value::Null);
        v["light"] = l.report.clone();
    }
    // Executor level (docs/LIGHT-MODE.md): the state root re-derived from a trusted pre-state. Its own fields, never folded into `verified_height`
    // (which means header, proposer, FFG and vote checks): `off` unless the watcher was given an executor directory; `tracking`, `waiting`, `halted`
    // or `mismatch` otherwise. `state_root_reexecuted_height` is the highest height whose root was re-executed and matched, null if none.
    let exec = light.as_ref().map(|l| l.report["exec"].clone()).unwrap_or(Value::Null);
    // the saved block contents: count, bytes, first height, budget warning, backfill progress, and the one plain line for the page
    v["bodies"] = light.as_ref().map(|l| l.report["bodies"].clone()).unwrap_or(Value::Null);
    v["bodies_line"] = v["bodies"]["plain"].clone();
    v["bodies_warning"] = v["bodies"]["warning"].clone();
    v["exec_catchup"] = light.as_ref().map(|l| l.report["exec_catchup"].clone()).unwrap_or(Value::Null);
    // the background ledger replay over the blocks stored on this computer (null when there is none): state, from / at / to, matched, failures, one plain line
    v["exec_replay"] = light.as_ref().map(|l| l.report["exec_replay"].clone()).unwrap_or(Value::Null);
    // the verified TDH day lists the ledger check fetches from a peer: `have` (days), `fetching` (day or null), `failed` ([{day, reason}]); the plain line is for the page footer
    v["tdh_tables"] = light.as_ref().map(|l| l.report["tdh_tables"].clone()).unwrap_or(Value::Null);
    v["tdh_tables_line"] = v["tdh_tables"]["plain"].clone();
    v["peers_connected"] = PEERS.load(Ordering::SeqCst).into();
    // plain words: how the peer connection runs (null while no peer is connected); the note is only there for a direct connection
    let tl = transport_label();
    v["transport"] = tl.map(Value::from).unwrap_or(Value::Null);
    v["transport_note"] = if tl == Some("direct internet") { DIRECT_NOTE.into() } else { Value::Null };
    v["fork_last"] = FORK_LAST.lock().unwrap_or_else(|e| e.into_inner()).clone().map(Value::from).unwrap_or(Value::Null);
    v["fork_stall"] = FORK_STALL.lock().unwrap_or_else(|e| e.into_inner()).clone().map(Value::from).unwrap_or(Value::Null);
    v["state_root_check"] = exec["state"].as_str().unwrap_or("off").into();
    v["state_root_reexecuted_height"] = exec["reexecuted_height"].clone();
    v["state_root_reexecuted_blocks"] = exec["matched"].clone();
    let lb = LAST_BLOCK_AT.load(Ordering::SeqCst);
    v["last_block_seconds_ago"] = if lb > 0 { json!(now().saturating_sub(lb)) } else { Value::Null };
    let nh = NET_HEIGHT.load(Ordering::SeqCst);
    v["network_height"] = if nh > 0 { json!(nh) } else { Value::Null };
    v["activity"] = FEED.lock().unwrap_or_else(|e| e.into_inner()).iter().rev().take(15).map(|a| json!({"height": a.height, "seconds_ago": now().saturating_sub(a.at), "txs": a.txs.iter().map(|(k, n)| json!({"kind": k, "count": n})).collect::<Vec<_>>()})).collect::<Vec<_>>().into();
    v["days"] = days_json().into();
    // the blocks the ledger check skipped behind a failed block (count and the first few, in plain words; the full list is /api/failures)
    {
        let f = failures_json();
        v["exec_failures"] = json!({"count": f["count"], "older_version_count": f["older_version_count"], "older_version_note": f["older_version_note"], "open": f["open"], "first": f["failures"].as_array().map(|a| a.iter().filter(|x| x["from_older_version"] != true).take(5).map(|x| json!({"height": x["height"], "plain": x["plain"], "anchor_height": x["anchor_height"], "kind": x["kind"]})).collect::<Vec<_>>()).unwrap_or_default()});
    }
    v["activity_totals"] = json!(*TOTALS.lock().unwrap_or_else(|e| e.into_inner()));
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
    #[test]
    fn a_block_click_lists_the_transaction_kinds_it_holds_and_says_so_when_it_cannot() {
        let d = std::env::temp_dir().join(format!("txtypes-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("chain").join("blocks")).unwrap();
        std::fs::create_dir_all(d.join("light").join("recent")).unwrap();
        let mut with_txs = None;
        let mut empty = None;
        for l in std::fs::read_to_string("testdata/blocks-dump.txt").unwrap().lines() {
            let j: Value = serde_json::from_str(l).unwrap();
            let hdr = hex::decode(j["header"].as_str().unwrap()).unwrap();
            let body = hex::decode(j["body"].as_str().unwrap()).unwrap();
            let raw = crate::follower::blocks::BlockMessage::encode(&hdr, &body[..j["body_len"].as_u64().unwrap() as usize - 2]);
            let slot = if j["has_txs"].as_bool().unwrap() { &mut with_txs } else { &mut empty };
            if slot.is_none() {
                *slot = Some((j["height"].as_u64().unwrap(), raw));
            }
        }
        let (h1, r1) = with_txs.unwrap();
        let (h0, r0) = empty.unwrap();
        std::fs::write(d.join("chain").join("blocks").join(format!("{h1:012}-aabbccdd.bin")), r1).unwrap();
        std::fs::write(d.join("light").join("recent").join(format!("{h0:012}-aabbccdd.bin")), r0).unwrap();
        let v = block_txs_in(&d, h1);
        assert_eq!(v["available"], true);
        assert!(v["total"].as_u64().unwrap() > 0, "{v}");
        assert_eq!(v["types"][0]["name"], "Send");
        assert_eq!(v["types"][0]["code"], "0x901");
        assert!(!v.to_string().contains("0x0901"));
        let v = block_txs_in(&d, h0);
        assert_eq!((v["available"].clone(), v["total"].clone(), v["plain"].clone()), (true.into(), 0.into(), "No transactions in this block.".into()));
        let v = block_txs_in(&d, 1);
        assert_eq!((v["available"].clone(), v["plain"].clone()), (false.into(), "We don't have this block's contents on this computer yet.".into()));
        // the list counts each stored block once
        let l = txtypes_in(&d);
        assert_eq!((l["blocks_scanned"].clone(), l["scan_complete"].clone()), (2.into(), true.into()));
        let send = l["types"].as_array().unwrap().iter().find(|x| x["name"] == "Send").unwrap();
        assert!(send["seen"].as_u64().unwrap() > 0);
        assert_eq!(txtypes_in(&d)["blocks_scanned"], 2);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn day_grid_marks_blocks_and_refusals() {
        // day 20790 starts at slot 2880 * 20 - 1440 = 56160
        grid_set(56160, 100, b'g');
        grid_set(56161, 101, b'a');
        grid_set(56161, 101, b'g'); // a partial mark stays partial
        grid_set(56163, 103, b'r');
        grid_set(56160, 100, b'r'); // a refusal never hides an accepted block
        let v = day_json(20790);
        let st = v["st"].as_str().unwrap();
        assert_eq!(&st[..4], "ga.r");
        assert_eq!(v["h"][1], 101);
        assert_eq!(v["slots"], 2880);
        assert_eq!(day_json(20770)["slots"], 1440);
        assert_eq!(chain_day(56160), 20790);
        assert_eq!(chain_day(56159), 20789);
    }

    use super::*;

    #[test]
    fn executor_matched_blocks_turn_green_and_the_rest_stay_amber() {
        // day 20791 starts at slot 59040; heights 5000.. are not used by any other test
        for i in 0..6u64 {
            grid_set(59040 + i, 5000 + i, b'a');
        }
        grid_set(59047, 5007, b'r');
        let st0 = day_json(20791)["st"].as_str().unwrap().to_string();
        assert_eq!(&st0[..8], "aaaaaa.r", "before the executor reports: all amber");
        // the executor re-executed 5001..=5003 and stopped at a mismatch at 5004 (reexecuted height 5003, pre-state 5000)
        let report = json!({"exec": {"state": "mismatch", "pre_state_height": 5000, "reexecuted_height": 5003, "matched": 3}});
        set_light(Light { verified: Some(5006), report, ..Default::default() });
        let v = day_json(20791);
        assert_eq!(&v["st"].as_str().unwrap()[..8], "agggaa.r", "5001..=5003 green, the pre-state block and 5004+ stay amber, a refusal stays red");
        assert_eq!((v["full"].as_u64(), v["partial"].as_u64()), (Some(3), Some(3)));
        // backfilling the same heights again (a restart reading headers.log) cannot undo it: the overlay is derived, never written into the grid
        for i in 0..6u64 {
            grid_set(59040 + i, 5000 + i, b'a');
        }
        assert_eq!(&day_json(20791)["st"].as_str().unwrap()[..6], "agggaa");
        // the day counts in /api/status carry the same numbers
        DAYS.lock().unwrap().insert(20791, DayAgg { first: 5000, last: 5005, blocks: 6, txs: 0 });
        let d = days_json();
        let x = d.iter().find(|x| x["day"] == 20791).unwrap();
        assert_eq!((x["full"].as_u64(), x["partial"].as_u64()), (Some(3), Some(3)));
    }

    #[test]
    fn blocks_skipped_behind_a_failed_block_are_purple_until_the_re_anchor_and_green_after_it() {
        // heights 7,000,005..=7,000,016 on slots 8,000,000..; the ledger did not match at 7,000,008, the executor re-anchored on the snapshot at 7,000,011 and matched 7,000,012..=7,000,014
        let day = chain_day(8_000_000);
        for i in 0..12u64 {
            grid_set(8_000_000 + i, 60_005 + i, b'a');
        }
        grid_set(8_000_012, 60_017, b'r');
        let report = json!({"exec": {"state": "tracking", "matched_ranges": [[60_012u64, 60_014u64]], "failures": [
            {"height": 60_008u64, "kind": "state_root_mismatch", "plain": "The checker's ledger for this block differs from the network's", "anchor_height": 60_011u64}]}});
        apply_exec_report(&report["exec"]);
        let v = day_json(day);
        let i0 = (8_000_000 - day_start(day)) as usize;
        // 05,06,07 amber (before the failure) | 08,09,10,11 purple (the failure up to the anchor) | 12,13,14 green (matched after it) | 15,16 amber | refusal red
        assert_eq!(&v["st"].as_str().unwrap()[i0..i0 + 13], "aaappppgggaar");
        assert_eq!((v["full"].as_u64(), v["partial"].as_u64(), v["purple"].as_u64(), v["failed"].as_u64()), (Some(3), Some(5), Some(4), Some(1)));
        // the reason reaches the page through /api/day
        let sk = &v["skipped"][0];
        assert_eq!((sk["from"].as_u64(), sk["to"].as_u64()), (Some(60_008), Some(60_011)));
        assert!(sk["reason"].as_str().unwrap().contains("differs from the network"));
        // the list at /api/failures and the status summary
        let f = failures_json();
        assert_eq!((f["count"].as_u64(), f["open"].as_u64()), (Some(1), Some(0)));
        assert_eq!(f["skipped_ranges"][0]["to"], 60_011);
        // the day counts carry the purple blocks (not as amber, not as failed)
        DAYS.lock().unwrap().insert(day, DayAgg { first: 60_005, last: 60_017, blocks: 13, txs: 0 });
        let d = days_json();
        let x = d.iter().find(|x| x["day"] == day).unwrap();
        assert_eq!((x["full"].as_u64(), x["partial"].as_u64(), x["purple"].as_u64(), x["failed"].as_u64()), (Some(3), Some(5), Some(4), Some(1)));
        // a failure still waiting for a snapshot: the skipped range is open-ended (to = null) and covers every later block of the day
        let report = json!({"exec": {"failures": [{"height": 60_008u64, "kind": "state_root_mismatch", "plain": "The checker's ledger for this block differs from the network's", "anchor_height": null}]}});
        apply_exec_report(&report["exec"]);
        let v = day_json(day);
        assert_eq!(&v["st"].as_str().unwrap()[i0..i0 + 13], "aaappppgggppr", "matched blocks stay green; the later blocks are purple while the snapshot is awaited");
        assert!(v["skipped"][0]["to"].is_null());
        assert_eq!(failures_json()["open"], 1);
        set_failures(vec![]);
    }

    #[test]
    fn day_counts_are_honest_per_day() {
        let start = |d: u32| 2880 * (d as u64 - 20770) - 1440;
        // 20800: every block fully verified (rule <= 5 style `g`); 20801: ledger-unchecked `a`; 20802: one refusal among `g`; 20803: only a refusal
        for i in 0..5u64 {
            grid_set(start(20800) + i, 90_000 + i, b'g');
            grid_set(start(20801) + i, 91_000 + i, b'a');
            grid_set(start(20802) + i, 92_000 + i, b'g');
        }
        grid_set(start(20802) + 5, 92_005, b'r');
        grid_set(start(20803), 93_000, b'r');
        let c = |d| {
            let v = day_json(d);
            (v["full"].as_u64().unwrap(), v["partial"].as_u64().unwrap(), v["failed"].as_u64().unwrap())
        };
        assert_eq!(c(20800), (5, 0, 0), "a day of all g cells has nothing partial or failed");
        assert_eq!(c(20801), (0, 5, 0), "ledger-unchecked cells count as partial, never as full");
        assert_eq!(c(20802), (5, 0, 1));
        assert_eq!(c(20803), (0, 0, 1));
        // days known only from the grid (no live aggregate) still appear in /api/status with the same counts and no transaction count
        let d = days_json();
        let x = d.iter().find(|x| x["day"] == 20801).expect("grid-only day listed");
        assert_eq!((x["full"].as_u64(), x["partial"].as_u64(), x["failed"].as_u64(), x["blocks"].as_u64()), (Some(0), Some(5), Some(0), Some(5)));
        assert!(x["txs"].is_null());
        assert_eq!((x["first"].as_u64(), x["last"].as_u64()), (Some(91_000), Some(91_004)));
        // a matched executor range turns only the cells inside it green
        note_exec_range(91_001, 91_002);
        assert_eq!(c(20801), (2, 3, 0));
    }

    #[test]
    fn a_fork_at_the_tip_is_reported_in_plain_words_and_cleared() {
        set_fork_stall(Some("the network's block 7 builds on aaaa but this node's tip is bbbb".into()));
        let d = std::env::temp_dir().join(format!("wfork-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        assert!(status_json(Some(&d), 6540, "meme-watcher")["fork_stall"].as_str().unwrap().contains("builds on"));
        set_fork_stall(None);
        assert!(status_json(Some(&d), 6540, "meme-watcher")["fork_stall"].is_null());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_branch_switch_forgets_the_matched_range_above_the_return_height() {
        // a private copy of the logic on a local list is not enough: use the global one with heights no other test touches
        note_exec_range(200_000, 200_100);
        forget_exec_above(200_040);
        let g = GREEN.lock().unwrap().clone();
        assert!(in_green(&g, 200_040) && !in_green(&g, 200_041), "{g:?}");
        forget_exec_above(199_999);
        assert!(!in_green(&GREEN.lock().unwrap(), 200_000));
    }

    #[test]
    fn transport_words() {
        assert_eq!(transport_of(0, 2), None, "no peer, no transport");
        assert_eq!(transport_of(1, 0), None);
        assert_eq!(transport_of(1, 1), Some("onion"));
        assert_eq!(transport_of(2, 2), Some("direct internet"));
        assert!(DIRECT_NOTE.starts_with("Connected over the normal internet") && DIRECT_NOTE.contains("IP address"));
    }

    #[test]
    fn the_catch_up_source_and_peer_count_reach_the_status() {
        let d = std::env::temp_dir().join(format!("wcatch-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let report = json!({"exec": {"state": "waiting"}, "exec_catchup": {"source": "waiting_for_peer", "from": 100, "next": 150, "to": 400, "local_blocks": 50, "peer_blocks": 0}});
        set_light(Light { verified: Some(400), report, ..Default::default() });
        let v = status_json(Some(&d), 6540, "meme-watcher");
        assert_eq!((v["exec_catchup"]["source"].as_str(), v["exec_catchup"]["next"].as_u64(), v["exec_catchup"]["local_blocks"].as_u64()), (Some("waiting_for_peer"), Some(150), Some(50)));
        assert!(v["peers_connected"].is_u64());
        assert!(v.get("transport").is_some() && v.get("transport_note").is_some());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn green_ranges_merge_and_survive_a_restart() {
        let mut v = vec![];
        assert!(merge_ranges(&mut v, 10, 20));
        assert!(merge_ranges(&mut v, 21, 30), "adjacent ranges join");
        assert!(!merge_ranges(&mut v, 12, 15), "already covered");
        assert!(merge_ranges(&mut v, 50, 60));
        assert_eq!(v, vec![(10, 30), (50, 60)]);
        assert!(in_green(&v, 30) && !in_green(&v, 31) && in_green(&v, 50));
        // saved file, read back by a new process (load_green)
        let d = std::env::temp_dir().join(format!("wgreen-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(green_file(&d), r#"{"ranges":[[7000,7009],[7010,7019]]}"#).unwrap();
        load_green(&d);
        assert!(in_green(&GREEN.lock().unwrap(), 7015));
        grid_set(61920 + 200, 7015, b'a'); // day 20792
        assert_eq!(day_json(20792)["st"].as_str().unwrap().as_bytes()[200], b'g');
        std::fs::write(green_file(&d), "not json").unwrap();
        load_green(&d); // a broken file is ignored
        let _ = std::fs::remove_dir_all(&d);
    }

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
        // light mode: the verifier's numbers win, `synced` follows the peer's head slot
        set_follower(Follower::Running, None);
        set_light(Light { verified: Some(39199), finalized: Some(39100), head: Some(39199), tip_slot: Some(43144), peer_head_slot: Some(43146), report: json!({"mode": "light"}) });
        let v = status_json(Some(&d), 6540, "meme-watcher");
        assert_eq!((v["verified_height"].as_u64(), v["finalized_height"].as_u64(), v["head_height"].as_u64()), (Some(39199), Some(39100), Some(39199)));
        assert_eq!(v["state"], "synced");
        assert_eq!(v["light"]["mode"], "light");
        set_light(Light { verified: Some(100), finalized: Some(0), head: Some(100), tip_slot: Some(100), peer_head_slot: Some(43146), report: Value::Null });
        assert_eq!(status_json(Some(&d), 6540, "meme-watcher")["state"], "following");
        // executor level: absent = off; present = its own fields, and `verified_height` is untouched
        assert_eq!((status_json(Some(&d), 6540, "meme-watcher")["state_root_check"].as_str(), status_json(Some(&d), 6540, "meme-watcher")["state_root_reexecuted_height"].is_null()), (Some("off"), true));
        set_light(Light { verified: Some(43900), finalized: Some(43800), head: Some(43900), tip_slot: Some(1), peer_head_slot: Some(1), report: json!({"mode": "light", "exec": {"state": "tracking", "reexecuted_height": 43899, "matched": 24, "mismatched": 0}}) });
        let v = status_json(Some(&d), 6540, "meme-watcher");
        assert_eq!((v["state_root_check"].as_str(), v["state_root_reexecuted_height"].as_u64(), v["state_root_reexecuted_blocks"].as_u64(), v["verified_height"].as_u64()), (Some("tracking"), Some(43899), Some(24), Some(43900)));
        set_light(Light { verified: Some(100), finalized: Some(0), head: Some(100), tip_slot: Some(100), peer_head_slot: Some(43146), report: Value::Null });
        // the tray parser reads the same document
        let t = crate::watcher_tray::WatcherStatus::parse(&status_json(Some(&d), 6540, "meme-watcher").to_string()).unwrap();
        assert_eq!((t.verified_height, t.finalized_height, t.head_height), (Some(100), Some(0), Some(100)));
        // newer chain rules: the light verifier's compat report turns the state into needs_update, update_available stays
        let compat = json!({"needs_update": true, "update_required": true, "partially_verified_blocks": 7, "unknown_tx_blocks": 7, "first_unsupported_height": 39500, "first_unsupported_reason": "unknown tx type 0x0a01 v1", "stopped_at": null});
        set_light(Light { verified: Some(39500), finalized: Some(39400), head: Some(39500), tip_slot: Some(43146), peer_head_slot: Some(43146), report: json!({"mode": "light", "compat": compat, "unsupported": "Needs update: new chain rules seen, blocks are only partially verified: unknown tx type 0x0a01 v1"}) });
        let v = status_json(Some(&d), 6540, "meme-watcher");
        assert_eq!(v["state"], "needs_update");
        assert_eq!((v["needs_update"].as_bool(), v["unknown_tx_blocks"].as_u64(), v["first_unsupported_height"].as_u64()), (Some(true), Some(7), Some(39500)));
        assert_eq!(v["first_unsupported_reason"], "unknown tx type 0x0a01 v1");
        assert_eq!(v["update_available"], "0.3.0");
        assert!(v["error"].as_str().unwrap().contains("Needs update"));
        let t = crate::watcher_tray::WatcherStatus::parse(&v.to_string()).unwrap();
        assert_eq!((t.state, t.first_unsupported_height), (crate::watcher_tray::WatchState::NeedsUpdate, Some(39500)));
        assert_eq!(t.update_available.as_deref(), Some("0.3.0"));
        // partly verified because known work is not modelled (no state snapshot, rules whose state is not recomputed): plain note, state stays, no update asked for
        let compat = json!({"needs_update": true, "update_required": false, "partially_verified_blocks": 7, "unknown_tx_blocks": 0, "first_unsupported_height": 39500, "first_unsupported_reason": "rule 6 is in the schedule but its state root is not recomputed for this block: no state snapshot", "stopped_at": null});
        set_light(Light { verified: Some(39500), finalized: Some(39400), head: Some(39500), tip_slot: Some(43146), peer_head_slot: Some(43146), report: json!({"mode": "light", "compat": compat, "unsupported": "Blocks are still being checked for signatures and block makers; the full ledger check is not available for these blocks yet (no update needed). Detail: x"}) });
        let v = status_json(Some(&d), 6540, "meme-watcher");
        assert_eq!((v["state"].as_str(), v["needs_update"].as_bool(), v["update_required"].as_bool(), v["partially_verified_blocks"].as_u64()), (Some("synced"), Some(false), Some(false), Some(7)));
        assert!(v["partial_verification_note"].as_str().unwrap().contains("no update needed"));
        assert!(v["error"].is_null());
        // a follower that failed on the peer's protocol also reads needs_update; without it the old behaviour stands
        set_light(Light { verified: Some(1), finalized: Some(0), head: Some(1), tip_slot: Some(1), peer_head_slot: Some(1), report: json!({"mode": "light"}) });
        assert_eq!(status_json(Some(&d), 6540, "meme-watcher")["needs_update"], false);
        set_follower(Follower::Failed, Some("peer session ended".into()));
        assert_eq!(status_json(Some(&d), 6540, "meme-watcher")["state"], "error");
        set_protocol_unsupported("peer protocol_version /6529/2 differs from this build's /6529/1");
        let v = status_json(Some(&d), 6540, "meme-watcher");
        assert_eq!((v["state"].as_str(), v["needs_update"].as_bool()), (Some("needs_update"), Some(true)));
        assert!(v["error"].as_str().unwrap().contains("protocol is newer"));
        *PROTOCOL.lock().unwrap() = None;
        let _ = std::fs::remove_dir_all(&d);
    }
}

#[cfg(test)]
mod replay_version_tests {
    use super::*;

    #[test]
    fn a_replay_failure_of_an_older_version_is_listed_marked_and_not_counted_nor_purple() {
        let me = env!("CARGO_PKG_VERSION");
        let mk = |h: u64, v: Option<&str>, replay: bool| json!({"height": h, "kind": "state_root_mismatch", "plain": "p", "anchor_height": h + 5, "version": v, "replay": replay});
        let all = vec![mk(1_000, Some("0.3.21"), true), mk(2_000, None, true), mk(3_000, Some(me), true), mk(4_000, Some("0.3.21"), false)];
        let f = failures_view(all.clone());
        // the two old replay entries are marked and left out of the count; this version's own and a live check's failure are counted
        assert_eq!((f["count"].as_u64(), f["older_version_count"].as_u64()), (Some(2), Some(2)));
        assert_eq!(f["failures"].as_array().unwrap().len(), 4, "nothing is removed from the list");
        assert_eq!(f["failures"][0]["note"], OLDER_VERSION_NOTE);
        assert_eq!(f["failures"][2]["from_older_version"], false);
        assert_eq!(purple_of(&all).iter().map(|r| r.0).collect::<Vec<_>>(), vec![3_000, 4_000]);
    }

    #[test]
    fn forgetting_a_range_cuts_it_out_of_the_green_ranges() {
        assert_eq!(cut_ranges(&[(10, 50), (60, 70)], 20, 62), vec![(10, 19), (63, 70)]);
        assert_eq!(cut_ranges(&[(10, 50)], 0, 100), vec![]);
        assert_eq!(cut_ranges(&[(10, 50)], 51, 60), vec![(10, 50)]);
    }
}
