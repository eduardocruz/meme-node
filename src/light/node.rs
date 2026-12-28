//! `LightNode`: verifier plus persistence. Accepted blocks append their signed header to `light/headers.log` (kept
//! forever, about 0.5 KB each) and their full message to `light/recent/` (bodies are pruned once the block is older than
//! `keep_bodies` blocks below the finalized height). Refused blocks go to `light/rejected/` (capped). The checkpoint
//! (`light/checkpoint.json`) is written every `checkpoint_every` accepted blocks, on demand and at shutdown.
use super::compat;
use super::exec_check::ExecCheck;
use super::persist::{write_atomic, Ckpt};
use super::refdata::RefData;
use super::state_check::StateCheck;
use super::status::{self, Status};
use super::verifier::*;
use crate::follower::blocks::BlockMessage;
use crate::hash::*;
use anyhow::{Context, Result};
use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Instant;

#[derive(Clone, Debug)]
pub struct NodeCfg {
    pub checkpoint_every: u64,
    /// Bodies kept below the finalized height (the recent window).
    pub keep_bodies: u64,
    /// First height whose full block contents are kept for good (compressed segments in `light/bodies/`, `bodies.rs`). None = off: only the recent window is kept.
    pub keep_bodies_from: Option<u64>,
    /// Size at which the kept contents are reported as over budget (nothing is deleted automatically).
    pub bodies_budget: u64,
    /// Directory with a state snapshot and commit log for the state-root check (read only).
    pub state_dir: Option<PathBuf>,
    /// Opt in to the executor level (docs/LIGHT-MODE.md): the directory `meme-node execute --save-resume` wrote (a store at height N and
    /// `exec-resume.json`). It is only read; the watcher advances its own copy in `light/exec/`. Off by default.
    pub exec_dir: Option<PathBuf>,
    /// `<home>/kept-snapshots`: state snapshots (up to 6) the executor level starts from when `light/exec` holds no store and no `exec_dir` is given, and
    /// that it writes every 2,880 matched blocks. The newest one at or below the tip is used; without any the executor level stays off.
    pub kept_dir: Option<PathBuf>,
    /// Optional, read only: the validator's `chain/` folder (or `chain/<id>`). Only `lists/roster` is opened, and only to fill a day roster the executor lacks when the
    /// roster feed cannot supply it; a roster is used only if its root is a vote field x of that day (or equals the snapshot's 0c17). Off by default.
    pub validator_chain: Option<PathBuf>,
    /// Tests only: a synthetic start state for the background replay's pinned seed and the answer about the identity import data (`replay_seed::Override`). None = the bundled state.
    pub replay_seed: Option<super::replay_seed::Override>,
    /// The Watcher derives a TDH day list the replay lacks from public Ethereum data and its own groups (`tdh_derive_live`, a background thread, read-only RPC). Off in tests and the CLI.
    pub eth_derive: bool,
}

impl Default for NodeCfg {
    fn default() -> Self {
        Self { checkpoint_every: 256, keep_bodies: 64, keep_bodies_from: None, bodies_budget: super::bodies::BUDGET_BYTES, state_dir: None, exec_dir: None, kept_dir: None, validator_chain: None, replay_seed: None, eth_derive: false }
    }
}

const REJECTED_CAP: usize = 100;
/// Blocks run from disk per pass of the executor's catch-up (the rest goes on in later passes, so the follower is never held up for long).
const DISK_CHUNK: u64 = 2_048;
/// A catch-up plan that could not start (or whose refetch ended) is looked at again this often.
const REPLAN_EVERY: std::time::Duration = std::time::Duration::from_secs(60);
/// Blocks older than the recent window are moved into the compressed segments in batches of at least this many (one write each).
const COMPACT_BATCH: usize = 64;
/// An in-memory checkpoint of the verifier every this many accepted blocks, and how many are kept: the points a branch switch can return to.
const RING_EVERY: u64 = 8;
const RING_KEEP: usize = 6;
/// Every this many blocks the ring entry is also written to `light/ring/<height>.json` (the newest `RING_FILES` are kept), so a restart does not leave the node
/// with a single checkpoint at its tip: a competing block at the tip is then still switchable, whatever happened before the restart.
const RING_DISK_EVERY: u64 = 16;
const RING_FILES: usize = 4;
/// Deepest branch switch taken (blocks above the common ancestor) and at most this many in an hour; a competing block at the tip is one or two deep.
pub const MAX_ROLLBACK: u64 = 8;
const MAX_ROLLBACKS_PER_HOUR: usize = 6;
const FORK_TRY_EVERY: std::time::Duration = std::time::Duration::from_secs(20);

/// What a branch switch did (for the log and the status page).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForkReport {
    pub old_tip: (u64, B32),
    pub ancestor: u64,
    /// Height the verifier is back at (an in-memory checkpoint at or below the ancestor); blocks above it are fetched and verified again.
    pub resumed_at: u64,
    pub reexec: bool,
}

pub struct LightNode {
    pub v: LightVerifier,
    dir: PathBuf,
    hdr: File,
    hdr_len: u64,
    refetch: Option<super::refetch::Refetch>,
    recent: VecDeque<(u64, PathBuf)>,
    /// Compressed segments of the blocks older than the recent window (`keep_bodies_from`).
    bodies: super::bodies::BodyStore,
    backfill: Option<super::bodies::Backfill>,
    /// The executor did not advance from this height when last run from disk: not tried again until the tip moves.
    disk_stuck: Option<(u64, u64)>,
    chain_scan: Option<Instant>,
    roster_logged: std::collections::BTreeSet<String>,
    since_ckpt: u64,
    cfg: NodeCfg,
    started: Instant,
    verified_this_run: u64,
    log: Vec<String>,
    pub peer_head_slot: Option<u64>,
    /// Height of the finalized block (last time it was found in the fork-choice window).
    fin_height: Option<u64>,
    supply_tick: u64,
    /// The verifier panicked on a block: it is halted (state may be half-updated, so no checkpoint is written any more) and says why.
    halted: Option<String>,
    ring: VecDeque<Ckpt>,
    fork_times: VecDeque<Instant>,
    last_fork_try: Option<Instant>,
    pub fork_rollbacks: u64,
    /// The background ledger replay from the oldest kept snapshot (`replay_open`, `replay_tick`), while it runs.
    replay: Option<Replay>,
    /// What a finished replay leaves (`exec-replay-done.json`): its matched runs go on being reported, it is never started again.
    replay_done: Option<ReplayDone>,
    /// Matched runs an OLDER version's replay left (progress or done file): still reported (the day view must not flash back to amber) until this version's replay has run over them.
    replay_stale: Vec<[u64; 2]>,
    /// When `replay_open` looks again while there is no replay and no marker (no usable snapshot yet, a store that could not be opened).
    replay_open_at: Option<Instant>,
    /// The last "no replay" line, so the periodic look does not repeat it.
    replay_note: Option<String>,
    /// One plain sentence while the pinned start (37,414) is wanted but not possible (the identity import data or the stored blocks are missing); shown with the replay's status.
    replay_hint: Option<String>,
    /// Set while the pinned start waits for the saved blocks to arrive (no replay is running then).
    replay_wait: Option<String>,
    /// When `exec_behind_tick` may plan the refetch of the executor's missing blocks again.
    replan_at: Option<Instant>,
    /// The verified TDH day lists fetched from a peer (`tdh_fetch`): the item index, the store and the paced fetch plan.
    tdh: super::tdh_fetch::TdhFetch,
    /// Days the executor or the replay stopped at for want of a TDH list, with what is needed to derive them (`tdh_derive_live`), the running derivation and the days it failed on.
    derive_needs: Vec<super::tdh_derive_live::Need>,
    derive_job: Option<super::tdh_derive_live::Job>,
    derive_failed: std::collections::BTreeMap<u32, (String, Instant)>,
}

/// Directory (under `light/`) of the replay's own executor store: a second store, never the live one. Its failures list is `light/exec-replay-failures.json`.
pub const REPLAY_DIR: &str = "exec-replay";
/// Written when the replay has reached the state the live check started from: `{from, to, matched, failures, runs}`.
pub const REPLAY_DONE_FILE: &str = "exec-replay-done.json";
/// The replay's runs so far (so a restart still reports them): `{from, runs}`.
const REPLAY_PROGRESS_FILE: &str = "exec-replay-progress.json";
/// Blocks the replay runs per call at most, and the verified headers it holds in memory at a time.
const REPLAY_CHUNK: usize = 8;
const REPLAY_WINDOW: u64 = 4_096;
/// A replay waiting for blocks or a snapshot looks again this often.
const REPLAY_RECHECK: std::time::Duration = std::time::Duration::from_secs(2);
/// With no replay and no result of this version, `replay_open` looks again this often (from `replay_tick`).
const REPLAY_REOPEN: std::time::Duration = std::time::Duration::from_secs(300);

struct Replay {
    ex: ExecCheck,
    /// The kept snapshot it started from (its first block is `from + 1`).
    from: u64,
    /// Not before this instant: after every run of blocks it waits as long as the run took, so it never takes more than half of one core.
    next_at: Instant,
    /// Verified header roots of the window it is in (`headers.log`): a stored block is run only when its root is the verified one.
    roots: std::collections::HashMap<u64, B32>,
    waiting: Option<&'static str>,
    stopped: Option<String>,
    /// Matched runs over all sessions (`REPLAY_PROGRESS_FILE`) plus this one.
    runs: Vec<[u64; 2]>,
    since_ckpt: u64,
    warned_bad: Option<u64>,
    /// The version whose result this run replaces (None: the first run).
    previous: Option<String>,
    /// Ranges the failures of this replay left unchecked (see `ReplayDone::retracted`).
    retracted: Vec<[u64; 2]>,
    /// Where it started from: `pinned 37414` (the bundled state, `replay_seed`) or `kept snapshot <height>`.
    seed: String,
    /// The days of the verified fetched lists (`tdh_fetch`) that were in the store when this replay loaded its tables.
    tdh_days: Vec<u32>,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
struct ReplayDone {
    from: u64,
    to: u64,
    matched: u64,
    failures: u64,
    runs: Vec<[u64; 2]>,
    /// The binary version that wrote it (None: before 0.3.25). A different version runs the replay again from the oldest usable snapshot.
    #[serde(default)]
    version: Option<String>,
    /// Block ranges this replay found unchecked (a failed block up to its re-anchor): they are not green, whatever an older version showed.
    #[serde(default)]
    retracted: Vec<[u64; 2]>,
    /// Where the replay started from (`pinned 37414` or `kept snapshot <height>`); None: before 0.3.29 (a kept snapshot).
    #[serde(default)]
    seed: Option<String>,
    /// The Waves v1 file was on this computer when the replay finished (a pinned result without it is not final once the file is there: block 46,328 could not run).
    #[serde(default)]
    waves: bool,
    /// The days of the verified fetched TDH lists the replay had when it loaded its tables: a day that arrives after that runs the replay again (the lists replace derived tables).
    #[serde(default)]
    tdh_days: Vec<u32>,
    /// Greens an OLDER version's run left that this run has not run over (and did not contradict): they stay on show after this run is done, and over the next restart.
    #[serde(default)]
    carried: Vec<[u64; 2]>,
}

fn merge_runs(v: &mut Vec<[u64; 2]>, add: &[[u64; 2]]) {
    v.extend_from_slice(add);
    v.sort();
    let mut out: Vec<[u64; 2]> = vec![];
    for r in v.iter() {
        match out.last_mut() {
            Some(l) if r[0] <= l[1].saturating_add(1) => l[1] = l[1].max(r[1]),
            _ => out.push(*r),
        }
    }
    *v = out;
}

/// `runs` without the heights in `cut` (both sorted and merged).
fn subtract_runs(runs: &[[u64; 2]], cut: &[[u64; 2]]) -> Vec<[u64; 2]> {
    let mut out = vec![];
    for r in runs {
        let mut lo = r[0];
        let mut alive = true;
        for c in cut {
            if c[1] < lo || c[0] > r[1] {
                continue;
            }
            if c[0] > lo {
                out.push([lo, c[0] - 1]);
            }
            if c[1] >= r[1] {
                alive = false;
                break;
            }
            lo = c[1] + 1;
        }
        if alive {
            out.push([lo, r[1]]);
        }
    }
    out
}

/// The three numbers the menu-bar app shows (`/api/status`: verified_height, finalized_height, head_height).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Heights {
    /// Highest block that passed every hard check, in chain order.
    pub verified: Option<u64>,
    /// Height of the block the FFG tracker has finalized (None until the first finalization is seen).
    pub finalized: Option<u64>,
    /// Height of the fork-choice head among the blocks we hold (>= verified when a side branch won).
    pub head: Option<u64>,
    pub tip_slot: Option<u64>,
    /// Head slot announced by the peer (chain-status field E; a slot, not a height: slots have gaps).
    pub peer_head_slot: Option<u64>,
}

impl LightNode {
    /// `data_dir` is the watcher's own data directory (already guarded by the caller); everything lives in `light/` below it.
    pub fn open(data_dir: &Path, cfg: NodeCfg) -> Result<Self> {
        let dir = data_dir.join("light");
        for d in ["recent", "rejected", "state"] {
            fs::create_dir_all(dir.join(d))?;
        }
        let mut rd = RefData::bundled()?;
        let extra = rd.extend_from(&dir)?;
        let mut log = Vec::new();
        if extra > 0 {
            log.push(format!("light: {extra} extra roster/key entries loaded from light/"));
        }
        let mut ck: Option<Ckpt> = match fs::read(dir.join("checkpoint.json")) {
            Ok(b) => Some(serde_json::from_slice(&b).context("checkpoint.json does not parse; delete it to resync from genesis")?),
            Err(_) => None,
        };
        if let Some(c) = ck.as_mut() {
            c.roster_queue = fs::read_to_string(dir.join("roster-queue.jsonl")).unwrap_or_default();
        }
        let hpath = dir.join("headers.log");
        let mut hdr_len = 0;
        let mut v = match &ck {
            Some(c) => {
                hdr_len = c.hdr_log_len;
                log.push(format!("light: resumed from checkpoint at height {} (slot {})", c.height, c.slot));
                LightVerifier::from_checkpoint(rd, c).context("restoring the checkpoint")?
            }
            None => {
                log.push("light: no checkpoint, starting from the genesis block".to_string());
                LightVerifier::new(rd)
            }
        };
        v.feed.load_supply_at_start(&dir);
        log.extend(v.feed.drain_log());
        let hdr = OpenOptions::new().create(true).append(true).open(&hpath)?;
        hdr.set_len(hdr_len.min(hdr.metadata()?.len()))?;
        let hdr_len = hdr.metadata()?.len();
        crate::watcher_status::backfill_headers(hpath.clone(), hdr_len);
        if let Some(sd) = &cfg.state_dir {
            match StateCheck::open(sd, &dir.join("state")) {
                Ok(s) => {
                    log.push(format!("light: state check on (snapshot dir given), store at seq {}", s.seq()));
                    v.state = Some(s);
                }
                Err(e) => log.push(format!("light: state check OFF: {e:#}")),
            }
        }
        let exec_work = dir.join("exec");
        let has_kept = cfg.kept_dir.as_ref().is_some_and(|k| !super::exec_check::list_kept(k).is_empty());
        if cfg.exec_dir.is_some() || exec_work.join(crate::execute::RESUME_FILE).exists() || has_kept {
            let tdh_dirs = vec![dir.clone(), exec_work.clone(), cfg.exec_dir.clone().unwrap_or_default(), PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata/consensus")];
            // an explicit seed directory wins; otherwise the OLDEST kept snapshot at or below the verifier's tip (`ExecCheck::open_from_kept`)
            let opened = match (cfg.exec_dir.as_deref(), cfg.kept_dir.as_deref()) {
                (None, Some(k)) if !exec_work.join(crate::execute::RESUME_FILE).exists() || super::exec_check::stale_divergence(&exec_work).is_some() => ExecCheck::open_from_kept(&exec_work, k, v.tip.as_ref().map(|t| t.height).unwrap_or(0), tdh_dirs),
                (seed, _) => ExecCheck::open(&exec_work, seed, tdh_dirs),
            };
            match opened {
                Ok(mut e) => {
                    log.push(format!("light: executor level on (state root re-executed, pre-state at height {}); NOT a check of signatures, proposers, FFG or votes", e.height()));
                    e.set_kept_dir(cfg.kept_dir.clone());
                    if let Some(n) = e.take_retired_note() {
                        log.push(n);
                    }
                    if e.skipping() {
                        log.push("light: the executor is waiting behind a block whose ledger did not match; it continues from the next kept snapshot above it (exec-failures.json)".to_string());
                    }
                    v.exec = Some(e);
                }
                Err(e) => log.push(format!("light: executor level OFF: {e:#}")),
            }
        }
        let mut recent: Vec<(u64, PathBuf)> = fs::read_dir(dir.join("recent"))?
            .filter_map(|e| e.ok())
            .filter_map(|e| {
                let n = e.file_name().to_string_lossy().to_string();
                Some((n.split('-').next()?.parse().ok()?, e.path()))
            })
            .collect();
        recent.sort();
        let bodies = super::bodies::BodyStore::open(&dir);
        let dir_for_tdh = dir.clone();
        let mut n = Self { v, dir, hdr, hdr_len, recent: recent.into(), bodies, backfill: None, disk_stuck: None, chain_scan: None, roster_logged: Default::default(), since_ckpt: 0, cfg, started: Instant::now(), verified_this_run: 0, log, peer_head_slot: None, fin_height: ck.as_ref().and_then(|c| c.fin_height), supply_tick: 0, halted: None, refetch: None, ring: VecDeque::new(), fork_times: VecDeque::new(), last_fork_try: None, fork_rollbacks: 0, replay: None, replay_done: None, replay_stale: vec![], replay_open_at: None, replay_note: None, replay_hint: None, replay_wait: None, replan_at: None, tdh: super::tdh_fetch::TdhFetch::open(&dir_for_tdh), derive_needs: vec![], derive_job: None, derive_failed: Default::default() };
        n.refresh_fin();
        // blocks older than the recent window that an older layout left in recent/ move into the segments (never deleted before they are read back from there)
        n.prune_recent(true);
        // older points a branch switch can return to: the ring files of the previous run (never above the state the node resumed from)
        n.load_ring_files();
        // the state the node resumed from is the newest point a branch switch can return to
        if let Some(c) = n.v.to_checkpoint(n.hdr_len) {
            n.ring.push_back(c);
        }
        n.exec_catch_up();
        n.replay_open();
        Ok(n)
    }

    /// After a restart the executor may be behind the verifier's tip: feed it the accepted blocks still in `recent/` (no verifier check is repeated).
    /// When the first block it needs is no longer there (the window is 64 blocks), the blocks are fetched again from the peer instead (`refetch_*`, driven
    /// by `follower::live::run`); live blocks are skipped with the reason "catching up" meanwhile. A halt for a missing TDH table ends when the table is there.
    fn exec_catch_up(&mut self) {
        // a failure met while catching up may have a kept snapshot above it: re-anchor and go on from there (bounded: every pass moves the store up)
        for _ in 0..8 {
            if !self.exec_catch_up_once() {
                break;
            }
        }
    }

    /// The executor's periodic check (the follower calls it every poll, and the catch-up calls it when it stops): when the executor is waiting behind a failed
    /// block and a kept snapshot above it exists, re-anchor on it and bring it to the tip from the local blocks. No new block is needed. True when it re-anchored.
    pub fn exec_tick(&mut self) -> bool {
        let tip = self.v.tip.as_ref().map(|t| t.height).unwrap_or(0);
        self.offer_rosters();
        if self.v.exec.as_mut().is_some_and(|e| e.retry_if_tdh_arrived()) {
            self.log.push("light: the executor was waiting for a TDH day table; it is there now, the block is run again".to_string());
        }
        let retry = self.v.exec.as_mut().is_some_and(|e| e.take_retry());
        self.exec_behind_tick(tip);
        if let Some(ex) = self.v.exec.as_mut() {
            let own = ex.matched_runs();
            ex.mark_reverified(&own);
        }
        if !retry && !self.v.exec.as_ref().is_some_and(|e| e.can_reanchor(tip)) {
            return false;
        }
        let before = self.v.exec.as_ref().map(|e| e.height());
        self.refetch = None;
        self.exec_catch_up();
        let ex = self.v.exec.as_mut();
        ex.map(|e| e.height()) != before
    }

    /// The executor is below the tip and nothing holds it (no halt, no failed block it waits behind): the stored blocks in between are run in order by `run_from_disk` (the follower's pump,
    /// in small chunks, no peer needed). This only makes sure the blocks it lacks get fetched when they are not stored (`plan_refetch`), and looks again after a plan that could not start
    /// (every `REPLAN_EVERY`). A live block that arrives while the executor is behind is skipped, never a halt.
    fn exec_behind_tick(&mut self, tip: u64) {
        let Some(ex) = self.v.exec.as_mut() else { return };
        let _ = ex.take_behind();
        // a plan that could not start (headers missing, ...) is tried again after a while
        if ex.pause_reason().is_some_and(|w| w.starts_with("state recomputation not started") || w.starts_with("state recomputation stopped")) && self.refetch.is_none() && self.replan_at.is_none_or(|t| Instant::now() >= t) {
            ex.set_pause(None);
        }
        if !ex.can_run_to(tip) || self.refetch.is_some() {
            return;
        }
        let from = ex.height();
        if self.body_for(from + 1).is_some() {
            return; // run_from_disk takes it from here
        }
        self.replan_at = Some(Instant::now() + REPLAN_EVERY);
        self.plan_refetch();
    }

    /// One pass of the catch-up. True when the pass ended on a failure that has a snapshot above it (the caller goes round again).
    fn exec_catch_up_once(&mut self) -> bool {
        self.offer_rosters();
        if let Some(ex) = self.v.exec.as_mut() {
            if ex.clear_halt_if_data() {
                self.log.push(format!("light: the data the executor was waiting for is there now; state recomputation resumes at height {}", ex.height() + 1));
            }
        }
        let (Some(ex), Some(tip)) = (self.v.exec.as_mut(), self.v.tip.as_ref().map(|t| t.height)) else { return false };
        if ex.skipping() {
            // behind a failed block: continue from a kept snapshot above it when there is one (the blocks up to it stay unverified), else keep waiting
            match ex.try_reanchor(tip) {
                Ok(Some(a)) => self.log.push(format!("light: the executor re-anchored on the kept snapshot at height {a} (the blocks between the failed block and {a} stay unchecked); it continues from there")),
                Ok(None) => return false,
                Err(e) => {
                    self.log.push(format!("light: re-anchoring the executor failed: {e:#}"));
                    return false;
                }
            }
            ex.take_reanchored();
        }
        let ex = self.v.exec.as_mut().expect("exec");
        let from = ex.height();
        if ex.halted().is_some() || from >= tip {
            return false;
        }
        if self.body_for(from + 1).is_none() {
            self.plan_refetch();
            return false;
        }
        let mut n = 0u64;
        for h in from + 1..=tip.min(from + DISK_CHUNK) {
            let Some(raw) = self.body_for(h) else { break };
            let Ok(m) = BlockMessage::parse(&raw) else { break };
            if m.header.height != h {
                break;
            }
            let ex = self.v.exec.as_mut().expect("exec");
            ex.on_block(&m.header, &m.root, &m.body);
            n += 1;
            // behind a block it cannot run yet (a TDH day list, a roster, a failed block): the rest waits, it is not skipped one by one
            if ex.halted().is_some() || ex.skipping() {
                break;
            }
        }
        let ex = self.v.exec.as_mut().expect("exec");
        if n > 0 || from < tip {
            self.log.push(format!("light: executor caught up {n} block(s) from disk (pre-state {from}, tip {tip}, executor now at {}{})", ex.height(), ex.halted().map(|w| format!(", halted: {w}")).unwrap_or_default()));
        }
        // the run met a failed block: is there a snapshot above it?
        self.v.exec.as_ref().is_some_and(|e| e.can_reanchor(tip))
    }

    /// The full block message (header, body, votes) of `height` if this computer holds it: the recent window first, then the compressed segments.
    pub fn body_for(&mut self, height: u64) -> Option<Vec<u8>> {
        if let Some((_, p)) = self.recent.iter().find(|(h, _)| *h == height) {
            if let Ok(b) = fs::read(p) {
                return Some(b);
            }
        }
        self.bodies.get(height)
    }

    fn body_held(&self, height: u64) -> bool {
        self.recent.iter().any(|(h, _)| *h == height) || self.bodies.contains(height)
    }

    /// The recent window keeps the newest `keep_bodies` blocks below the finalized height. Older files: with `keep_bodies_from` set, those at or above it are moved into
    /// the compressed segments (in batches of `COMPACT_BATCH`, or all of them when `force`), and a file is removed only after its block reads back from the segment;
    /// those below it, and all of them when the setting is off, are removed as before.
    fn prune_recent(&mut self, force: bool) {
        let floor = self.fin_height.unwrap_or(0).saturating_sub(self.cfg.keep_bodies);
        let keep_from = self.cfg.keep_bodies_from.unwrap_or(u64::MAX);
        while self.recent.front().is_some_and(|(h, _)| *h < floor && *h < keep_from) {
            if let Some((_, p)) = self.recent.pop_front() {
                let _ = fs::remove_file(p);
            }
        }
        let due = self.recent.iter().take_while(|(h, _)| *h < floor).count();
        if due == 0 || (!force && due < COMPACT_BATCH) {
            return;
        }
        let mut batch: Vec<(u64, Vec<u8>)> = vec![];
        for (h, p) in self.recent.iter().take(due) {
            match fs::read(p) {
                Ok(b) => batch.push((*h, b)),
                Err(e) => {
                    self.log.push(format!("light: could not read {} to move it into the saved blocks: {e}", p.display()));
                    break;
                }
            }
        }
        if let Err(e) = self.bodies.append(&batch) {
            self.log.push(format!("light: ERROR saving {} block(s) into light/bodies: {e:#}; the files stay in recent/", batch.len()));
            return;
        }
        let mut moved = 0;
        for (h, _) in &batch {
            if !self.bodies.contains(*h) {
                break;
            }
            if let Some((_, p)) = self.recent.pop_front() {
                let _ = fs::remove_file(p);
                moved += 1;
            }
        }
        if moved > 0 {
            self.log.push(format!("light: moved {moved} block(s) from recent/ into the saved blocks (light/bodies)"));
        }
    }

    /// What the page and /api/status say about the saved block contents.
    pub fn bodies_report(&self) -> super::bodies::BodiesReport {
        let rt = super::bodies::recent_totals(&self.dir.join("recent"));
        let mut r = super::bodies::BodiesReport::build(self.cfg.keep_bodies_from, self.cfg.bodies_budget, self.bodies.totals(), self.bodies.range(), rt, self.backfill.as_ref().map(|b| b.report()));
        if self.cfg.keep_bodies_from.is_some() && self.backfill.is_none() {
            r.backfill = Some(super::bodies::BackfillReport { state: "waiting", plain: "Waiting to see which blocks are missing.".into(), ..Default::default() });
        }
        r
    }

    /// Plan the backfill once: the verified blocks at or above `keep_bodies_from` whose contents are not on disk.
    fn backfill_plan(&mut self) {
        let Some(k) = self.cfg.keep_bodies_from else { return };
        if self.backfill.is_some() {
            return;
        }
        let hdrs = super::bodies::header_index(&self.dir.join("headers.log"), self.hdr_len, k);
        let b = super::bodies::Backfill::plan(hdrs, |h| self.body_held(h));
        let r = b.report();
        self.log.push(format!("light: saved block contents: {} verified block(s) from height {k} are missing on this computer; {}", r.wanted_total, if r.wanted_total == 0 { "nothing to fetch".to_string() } else { "fetching them again from the connected peer when the node is at the tip (passive, read only)".to_string() }));
        self.backfill = Some(b);
    }

    /// True while contents are still being fetched again.
    pub fn backfill_active(&self) -> bool {
        self.cfg.keep_bodies_from.is_some() && self.backfill.as_ref().is_none_or(|b| b.active())
    }

    /// The peer's chain-status says it serves block bodies only from this slot on (when it reports one).
    pub fn set_peer_oldest_body_slot(&mut self, s: Option<u64>) {
        if let Some(b) = self.backfill.as_mut() {
            b.set_oldest_body_slot(s);
        }
    }

    /// The next passive `chain-tdh-lists` request for the verified day lists the ledger check needs, if one is due (at most one every few seconds; the stored blocks are searched for
    /// `TdhDailyApply` items first, from the local store, no request). Only while the node is at the tip.
    pub fn tdh_next(&mut self, behind: bool) -> Option<crate::follower::tdh_lists::ListsRequest> {
        self.derive_poll();
        if behind || self.v.tip.is_none() {
            return None;
        }
        let tip = self.v.tip.as_ref().map(|t| t.height).unwrap_or(0);
        let lo = self.bodies.range().map(|r| r.0).unwrap_or(u64::MAX).min(self.recent.front().map(|r| r.0).unwrap_or(u64::MAX));
        if lo != u64::MAX && self.tdh_scan_to(tip) {
            let (recent, bodies) = (&self.recent, &mut self.bodies);
            self.tdh.scan(lo, tip, |h| {
                if let Some((_, p)) = recent.iter().find(|(x, _)| *x == h) {
                    if let Ok(b) = fs::read(p) {
                        return Some(b);
                    }
                }
                bodies.get(h)
            });
        }
        for l in self.tdh.drain_log() {
            self.log.push(format!("light: {l}"));
        }
        let r = self.tdh.next_request(Instant::now());
        for l in self.tdh.drain_log() {
            self.log.push(format!("light: {l}"));
        }
        r
    }

    /// Collect what the replay and the live check lack for a day roll, keep one derivation running (`tdh_derive_live`), and put its result in the store the executor reads. A day a peer
    /// already served is not derived. A failure is tried again after `RETRY_AFTER`; nothing unverified is ever stored.
    fn derive_poll(&mut self) {
        if !self.cfg.eth_derive {
            return;
        }
        let mut needs: Vec<super::tdh_derive_live::Need> = vec![];
        if let Some(r) = self.replay.as_mut() {
            needs.extend(r.ex.take_tdh_need());
        }
        if let Some(e) = self.v.exec.as_mut() {
            needs.extend(e.take_tdh_need());
        }
        for n in needs {
            self.tdh.add_item(&n.item, n.height);
            if !self.derive_needs.iter().any(|x| x.day == n.day) {
                self.derive_needs.push(n);
            }
        }
        for l in self.tdh.drain_log() {
            self.log.push(format!("light: {l}"));
        }
        if let Some(j) = &self.derive_job {
            let lines: Vec<String> = std::mem::take(&mut *j.lines.lock().unwrap());
            for l in lines {
                self.log.push(format!("light: {l}"));
            }
            if j.handle.is_finished() {
                let j = self.derive_job.take().expect("job");
                let day = j.day;
                match j.handle.join() {
                    Ok(Ok(line)) => {
                        self.log.push(format!("light: {line}"));
                        self.derive_needs.retain(|n| n.day != day);
                        self.replay_recheck_tables();
                        self.exec_tick();
                    }
                    Ok(Err(e)) => {
                        self.log.push(format!("light: the Watcher could not derive the TDH list of day {day} now: {e:#}; it tries again later"));
                        self.derive_failed.insert(day, (format!("{e:#}"), Instant::now()));
                    }
                    Err(_) => {
                        self.derive_failed.insert(day, ("the derivation stopped unexpectedly".to_string(), Instant::now()));
                    }
                }
            }
            return;
        }
        let have = super::tdh_fetch::verified_days(&self.dir);
        self.derive_needs.retain(|n| !have.contains(&n.day));
        self.derive_failed.retain(|_, (_, at)| at.elapsed() < super::tdh_fetch::RETRY_AFTER);
        if let Some(n) = self.derive_needs.iter().find(|n| !self.derive_failed.contains_key(&n.day)).cloned() {
            self.log.push(format!("light: the replay needs the TDH list of day {}; no peer holds old days, so the Watcher derives it from public Ethereum data and the chain's own wallet groups (checked against the on-chain item before use)", n.day));
            self.derive_job = Some(super::tdh_derive_live::spawn(self.dir.clone(), n));
        }
    }

    /// A line about the derivation for `tdh_tables.plain` (None when nothing is being derived).
    fn derive_line(&self) -> Option<String> {
        if let Some(j) = &self.derive_job {
            return Some(format!("The Watcher is deriving the day-{} token-holder list from public Ethereum data and the chain's own wallet groups (first time: several minutes). {}", j.day, super::tdh_derive_live::rpc_plain()));
        }
        self.derive_failed.iter().next().map(|(d, (why, _))| format!("The day-{d} token-holder list could not be derived yet ({why}); the Watcher tries again later. {}", super::tdh_derive_live::rpc_plain()))
    }

    fn tdh_scan_to(&self, tip: u64) -> bool {
        self.tdh.report(Instant::now()).scanned_to < tip
    }

    /// The answer (whole frame, or why there is none) to the request of `tdh_next`.
    pub fn tdh_deliver(&mut self, req: &crate::follower::tdh_lists::ListsRequest, resp: std::result::Result<Vec<u8>, String>) {
        let before = self.tdh.have().len();
        self.tdh.deliver(req, resp, Instant::now());
        for l in self.tdh.drain_log() {
            self.log.push(format!("light: {l}"));
        }
        if self.tdh.have().len() != before {
            self.replay_recheck_tables();
            // a store waiting behind a missing table goes on at once (`exec_tick` does it too)
            self.exec_tick();
        }
    }

    pub fn tdh_active(&self) -> bool {
        self.tdh.active()
    }

    /// A finished replay ran with the tables of its start; a verified day list that came after it replaces a derived table, so the replay runs again (a running replay reloads tables only when one is missing).
    fn replay_recheck_tables(&mut self) {
        let days = super::tdh_fetch::verified_days(&self.dir);
        if self.replay_done.as_ref().is_some_and(|d| days.iter().any(|x| !d.tdh_days.contains(x))) {
            self.log.push("light: a verified TDH day list arrived after the background replay finished; the replay runs again with it".to_string());
            self.replay_done = None;
            self.replay_open_at = None;
        }
    }

    /// `(slot, count)` of the next passive by-range request for missing contents, if one is due. Only while the node is at the tip (`behind` false) and the
    /// executor's own catch-up is not asking the peer; the first calls look in the local raw store (`chain/raw`) instead of the network.
    pub fn backfill_next(&mut self, behind: bool) -> Option<(u64, u32)> {
        self.cfg.keep_bodies_from?;
        if behind || self.refetch_active() || self.v.tip.is_none() {
            return None;
        }
        self.backfill_plan();
        let raw = self.dir.parent().map(|p| p.join("chain").join("raw"));
        let b = self.backfill.as_mut()?;
        if !b.local_pass_over() {
            let got = raw.map(|r| b.take_local(&r)).unwrap_or_default();
            self.backfill_store(got);
            return None;
        }
        self.backfill.as_mut()?.next_request(Instant::now())
    }

    /// The answer to the request of `backfill_next`.
    pub fn backfill_deliver(&mut self, items: &[Vec<u8>]) {
        let Some(b) = self.backfill.as_mut() else { return };
        let got = b.accept(items);
        self.backfill_store(got);
    }

    pub fn backfill_error(&mut self) {
        if let Some(b) = self.backfill.as_mut() {
            b.note_error();
        }
    }

    fn backfill_store(&mut self, got: Vec<(u64, Vec<u8>)>) {
        if got.is_empty() {
            return;
        }
        if let Err(e) = self.bodies.append(&got) {
            self.log.push(format!("light: ERROR saving fetched block contents: {e:#}"));
            return;
        }
        // the executor may be waiting for exactly these blocks
        self.disk_stuck = None;
    }

    /// Run up to `max` blocks of the executor's catch-up that are saved on disk (recent window or segments). Returns how many were run. A pass that did not move the executor
    /// is not repeated until the tip moves.
    fn run_from_disk(&mut self, max: usize) -> usize {
        let tip = self.v.tip.as_ref().map(|t| t.height).unwrap_or(0);
        let Some(ex) = self.v.exec.as_ref() else { return 0 };
        let from = ex.height();
        if self.refetch.is_some() || ex.halted().is_some() || ex.skipping() || from >= tip || self.disk_stuck == Some((from, tip)) {
            return 0;
        }
        let mut blocks = vec![];
        for h in from + 1..=tip.min(from + max as u64) {
            let Some(m) = self.body_for(h).and_then(|raw| BlockMessage::parse(&raw).ok()).filter(|m| m.header.height == h) else { break };
            blocks.push(m);
        }
        if blocks.is_empty() {
            self.disk_stuck = Some((from, tip));
            return 0;
        }
        let n = blocks.len();
        self.feed_exec(&blocks);
        if self.v.exec.as_ref().map(|e| e.height()) == Some(from) {
            self.disk_stuck = Some((from, tip));
        } else if let Some(ex) = self.v.exec.as_ref() {
            if ex.height() >= tip {
                self.log.push(format!("light: the executor is at the tip again (height {}), run from the saved blocks on disk", ex.height()));
            }
        }
        n
    }

    /// Start re-fetching the blocks between the executor's height and the verifier's tip. Needs every one of them in the verified header log.
    fn plan_refetch(&mut self) {
        let (Some(ex), Some(tip)) = (self.v.exec.as_mut(), self.v.tip.as_ref().map(|t| t.height)) else { return };
        let (from, pinned) = (ex.height(), ex.seeded_pinned());
        // the gap limit is about FETCHING blocks: the ones the local raw store holds do not count against it
        let held = self.dir.parent().map(|p| super::refetch::local_cover(&p.join("chain").join("raw"), from, tip)).unwrap_or(0);
        let planned = super::refetch::verified_roots(&self.dir.join("headers.log"), self.hdr_len, from, tip).and_then(|roots| super::refetch::Refetch::plan_with_local(from, ex.last_root(), ex.parent_slot(), tip, roots, pinned, held));
        match planned {
            Ok(r) => {
                ex.set_pause(Some(format!("catching up: fetching blocks {}..={} from the peer again to bring the state recomputation to the tip", from + 1, tip)));
                self.log.push(format!("light: the executor is at height {from}, the tip {tip}: fetching {} block(s) from the peer again (passive, at most {} per request, one request every {} s)", tip - from, super::refetch::PER_REQUEST, super::refetch::MIN_INTERVAL.as_secs()));
                let mut r = r;
                // the blocks the watcher already holds in `chain/raw` (every answer it ever received) are used first; only the missing heights go to the peer
                if let Some(raw) = self.dir.parent().map(|p| p.join("chain").join("raw")) {
                    let idx = super::refetch::index_local(&raw, from, tip);
                    if !idx.is_empty() {
                        self.log.push(format!("light: {} of those block(s) are already in the local raw store; the peer is asked only for the missing ones", idx.len()));
                    }
                    r.set_local(idx);
                }
                self.refetch = Some(r);
            }
            Err(e) => {
                ex.set_pause(Some(format!("state recomputation not started: {e:#}")));
                self.log.push(format!("light: state recomputation not started: {e:#}"));
            }
        }
    }

    /// True while blocks are being fetched again for the executor.
    pub fn refetch_active(&self) -> bool {
        self.refetch.as_ref().is_some_and(|r| r.active())
    }

    /// `(slot, count)` of the next passive by-range request, if one is due (rate limited). The caller sends it and calls `refetch_deliver` or `refetch_error`.
    pub fn refetch_next(&mut self) -> Option<(u64, u32)> {
        self.refetch_use_local(super::refetch::LOCAL_PER_CALL);
        let r = self.refetch.as_mut()?;
        if r.has_local_next() {
            return None; // more blocks are held locally: take them on the next call instead of asking the peer
        }
        r.next_request(Instant::now())
    }

    /// Height of the next block the refetch wants (for naming the raw capture of its answer).
    pub fn refetch_next_height(&self) -> Option<u64> {
        self.refetch.as_ref().map(|r| r.next_height())
    }

    /// Feed the executor from the local raw store (at most `LOCAL_PER_CALL` blocks per call).
    fn refetch_use_local(&mut self, max: usize) -> usize {
        // blocks the node holds in its recent window or saved bodies (a live block that arrived while the catch-up ran) are as good as the raw store's: no request to the peer for them
        if let Some((next, to)) = self.refetch.as_ref().filter(|r| r.active()).map(|r| (r.next_height(), r.to())) {
            for h in next..=to.min(next + max as u64) {
                if self.refetch.as_ref().is_some_and(|r| r.holds_local(h)) {
                    continue;
                }
                let Some(raw) = self.body_for(h) else { break };
                if let Some(r) = self.refetch.as_mut() {
                    r.offer_local(h, raw);
                }
            }
        }
        let Some(r) = self.refetch.as_mut() else { return 0 };
        let blocks = r.take_local(max);
        if blocks.is_empty() {
            return 0;
        }
        let n = blocks.len();
        if self.feed_exec(&blocks) {
            return n;
        }
        self.refetch_progress();
        n
    }

    /// Run up to `max` blocks of the executor's catch-up that are already on disk (the local raw store), with no peer involved at all. Returns how many were run.
    /// The follower calls this while it is dialing, backing off or idle, so a bad Tor connection never stops the executor.
    pub fn refetch_pump_local(&mut self, max: usize) -> usize {
        self.exec_tick();
        let n = self.refetch_use_local(max);
        let n = if n == 0 { self.run_from_disk(max) } else { n };
        // the live check has nothing to run: the background replay over stored blocks gets the turn (paced, see `replay_tick`)
        if n == 0 { self.replay_tick(max) } else { n }
    }

    /// True while the background replay has work (the follower then keeps its idle loop ticking quickly).
    pub fn replay_active(&self) -> bool {
        self.replay.as_ref().is_some_and(|r| r.stopped.is_none())
    }

    fn body_available(&self, h: u64) -> bool {
        self.recent.iter().any(|(x, _)| *x == h) || self.bodies.contains(h)
    }

    /// Start the background replay when it is needed: the live check started above the OLDEST kept snapshot that has stored blocks after it (it re-anchored after a failure, or
    /// it was seeded from a newer snapshot), so the blocks between that snapshot and the live check's start were never recomputed (they stay amber). The replay seeds its own store
    /// from that oldest usable snapshot and runs the stored blocks forward (`replay_tick`) until it reaches the state the live check started from. Needs no peer.
    fn replay_open(&mut self) {
        if self.replay.is_some() || self.replay_done.is_some() {
            return;
        }
        // looked at again every REPLAY_REOPEN while there is neither a replay nor a result of this version (a snapshot or the blocks may appear later; a store that could not be opened is replaced)
        self.replay_open_at = Some(Instant::now() + REPLAY_REOPEN);
        let ver = super::exec_check::BUILD_VERSION;
        let mut previous: Option<String> = None;
        let tip = self.v.tip.as_ref().map(|t| t.height).unwrap_or(0);
        // where the replay starts: the bundled state at 37,414 when the identity import data and the blocks from 37,415 are here, else the oldest usable kept snapshot (`replay_seed::decide`)
        let decision = match (self.cfg.kept_dir.is_some(), self.v.exec.as_ref()) {
            (true, Some(live)) => Some(self.replay_decide(live.pre_state_height(), tip)),
            _ => None,
        };
        // a result of THIS version is final; the result of another version (or of one that did not record its version) is only kept on show until this version's replay has run over it
        if let Some(d) = fs::read_to_string(self.dir.join(REPLAY_DONE_FILE)).ok().and_then(|t| serde_json::from_str::<ReplayDone>(&t).ok()) {
            if d.version.as_deref() == Some(ver) {
                // a result from a kept snapshot is not final once the pinned start has become possible (the identity import data was put in place after it): it runs again from 37,414
                let pinned_now = decision.as_ref().is_some_and(|x| matches!(x.choice, super::replay_seed::Choice::Pinned | super::replay_seed::Choice::Wait));
                let was_pinned = d.seed.as_deref() == Some(super::replay_seed::pinned_label(self.pinned_height()).as_str());
                // a pinned result that ran without the waves file (46,328 was a named gap) runs again when the file has come since
                let waves_since = was_pinned && !d.waves && self.waves_present();
                // a verified TDH day list (fetched from a peer) that came after the replay loaded its tables: the replay runs again with it
                let tdh_since = super::tdh_fetch::verified_days(&self.dir).iter().any(|x| !d.tdh_days.contains(x));
                if ((was_pinned && !waves_since) || (!was_pinned && !pinned_now)) && !tdh_since {
                    merge_runs(&mut self.replay_stale, &subtract_runs(&d.carried, &d.retracted));
                    self.replay_done = Some(d);
                    self.replay_hint = None;
                    self.replay_wait = None;
                    return;
                }
                previous = Some(if tdh_since { "the same start, before the verified TDH day lists from a peer were here".to_string() } else if was_pinned { "the pinned start, before the waves import data was here".to_string() } else { "a kept snapshot, before the identity import data was here".to_string() });
            } else {
                previous = Some(d.version.clone().unwrap_or_else(|| "an older version".into()));
            }
            // what that run itself took back (a block it failed on) is not shown green again by the next version's start
            merge_runs(&mut self.replay_stale, &subtract_runs(&d.runs, &d.retracted));
            merge_runs(&mut self.replay_stale, &subtract_runs(&d.carried, &d.retracted));
        }
        let (Some(kept), Some(live), Some(decision)) = (self.cfg.kept_dir.clone(), self.v.exec.as_ref(), decision) else { return };
        let live_pre = live.pre_state_height();
        self.replay_hint = decision.hint.clone();
        self.replay_wait = None;
        let (want_pinned, kept_pick) = match decision.choice {
            super::replay_seed::Choice::Pinned => (true, None),
            super::replay_seed::Choice::Kept(h) => (false, Some(h)),
            super::replay_seed::Choice::Wait => {
                let line = decision.hint.clone().unwrap_or_default();
                self.replay_wait = Some(line.clone());
                self.replay_say(format!("light: background ledger replay waits: {line}"));
                return;
            }
            super::replay_seed::Choice::Nothing => {
                self.replay_say(format!("light: no background ledger replay: no kept snapshot below the live check's start ({live_pre}) has its next block stored on this computer ({} kept){}", super::exec_check::list_kept(&kept).len(), decision.hint.as_deref().map(|h| format!("; {h}")).unwrap_or_default()));
                return;
            }
        };
        let work = self.dir.join(REPLAY_DIR);
        let pinned_seed = super::replay_seed::pinned_label(self.pinned_height());
        let mut tdh_dirs = vec![self.dir.clone(), self.dir.join("exec"), self.cfg.exec_dir.clone().unwrap_or_default()];
        if want_pinned && self.cfg.replay_seed.is_none() {
            // the bundled TDH inputs come after the user's own folders: a file the user put there wins
            match super::replay_seed::install_inputs(&self.dir) {
                Ok(d) => tdh_dirs.push(d),
                Err(e) => {
                    self.replay_say(format!("light: background ledger replay not started: the bundled TDH inputs cannot be written: {e:#}"));
                    return;
                }
            }
        }
        tdh_dirs.push(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata/consensus"));
        // the progress of an earlier run: only the one of THIS version and of the same kind of start is gone on from (its store is where it stopped); any other starts again
        let progress = fs::read_to_string(self.dir.join(REPLAY_PROGRESS_FILE)).ok().and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok());
        let prog_runs: Vec<[u64; 2]> = progress.as_ref().and_then(|p| serde_json::from_value(p["runs"].clone()).ok()).unwrap_or_default();
        let prog_ver = progress.as_ref().and_then(|p| p["version"].as_str().map(String::from));
        let prog_pinned = progress.as_ref().and_then(|p| p["seed"].as_str()).is_some_and(|x| x == pinned_seed);
        let same_kind = prog_pinned == want_pinned;
        let resumable = progress.is_some() && prog_ver.as_deref() == Some(ver) && same_kind && work.join(crate::execute::RESUME_FILE).exists();
        let mut opened = None;
        let mut runs = vec![];
        let mut seed = if want_pinned { pinned_seed.clone() } else { String::new() };
        if resumable {
            match ExecCheck::open_from_kept(&work, &kept, tip, tdh_dirs.clone()) {
                Ok(ex) => {
                    merge_runs(&mut runs, &prog_runs);
                    seed = progress.as_ref().and_then(|p| p["seed"].as_str().map(String::from)).unwrap_or(seed);
                    opened = Some(ex);
                }
                Err(e) => self.replay_say(format!("light: the background replay's store of the earlier run cannot be used ({e:#}); it is removed and the replay starts again from the oldest usable kept snapshot")),
            }
        } else if let Some(pv) = &prog_ver {
            if pv != ver {
                previous = Some(pv.clone());
            }
        } else if progress.is_some() || work.join(crate::execute::RESUME_FILE).exists() {
            previous.get_or_insert_with(|| "an older version".into());
        }
        if opened.is_none() {
            // what an earlier run left is not this version's: its greens stay on show (never flashed back to amber) until this replay runs over them
            let prog_retracted: Vec<[u64; 2]> = progress.as_ref().and_then(|p| serde_json::from_value(p["retracted"].clone()).ok()).unwrap_or_default();
            merge_runs(&mut self.replay_stale, &subtract_runs(&prog_runs, &prog_retracted));
            let _ = fs::remove_dir_all(&work);
            let _ = fs::remove_file(super::exec_check::failures_path(&work));
            if want_pinned {
                let root = match &self.cfg.replay_seed {
                    Some(o) => Ok(o.dir.clone()),
                    None => super::replay_seed::install_seed(&self.dir),
                };
                let started = root.and_then(|root| ExecCheck::open_from_kept_exact(&work, &root, self.pinned_height(), tdh_dirs));
                match started {
                    Ok(ex) => {
                        seed = pinned_seed.clone();
                        opened = Some(ex);
                    }
                    Err(e) => {
                        self.replay_say(format!("light: background ledger replay not started: the bundled start state at {} cannot be used: {e:#}", self.pinned_height()));
                        return;
                    }
                }
            } else {
                let Some(pick) = kept_pick else { return };
                match ExecCheck::open_from_kept_exact(&work, &kept, pick, tdh_dirs) {
                    Ok(ex) => {
                        seed = format!("kept snapshot {pick}");
                        opened = Some(ex);
                    }
                    Err(e) => {
                        self.replay_say(format!("light: background ledger replay not started: {e:#}"));
                        return;
                    }
                }
            }
        }
        let Some(mut ex) = opened else { return };
        // the replay re-anchors on the REAL kept snapshots above a failed block, whatever it was seeded from
        ex.set_kept_dir(Some(kept.clone()));
        if seed.is_empty() {
            seed = format!("kept snapshot {}", ex.pre_state_height());
        }
        let from = if want_pinned { self.pinned_height() } else { ex.pre_state_height() };
        let again = previous.as_ref().map(|p| format!(" (again: this version is {ver}, the earlier result was from {p})")).unwrap_or_default();
        let what = if want_pinned { format!("the bundled start state at height {} (seed {})", self.pinned_height(), seed) } else { format!("the kept snapshot at height {}", ex.height()) };
        self.log.push(format!("light: background ledger replay from {what} (the live check starts at {live_pre}, the tip is {tip}): the stored blocks are run in small steps, no peer needed{again}"));
        self.replay_note = None;
        let r = Replay { from, ex, next_at: Instant::now(), roots: Default::default(), waiting: None, stopped: None, runs, since_ckpt: 0, warned_bad: None, retracted: vec![], previous, seed, tdh_days: super::tdh_fetch::verified_days(&self.dir) };
        self.replay_progress(&r);
        self.replay = Some(r);
    }

    /// The Waves v1 file is on this computer (`~/.meme-watcher/genesis/waves`, `MEME_WAVES_FILE`).
    fn waves_present(&self) -> bool {
        crate::waves_file::locate(&[self.dir.clone(), self.dir.join("exec"), self.cfg.exec_dir.clone().unwrap_or_default()]).is_some()
    }

    /// The height of the pinned start state (the bundled one, or the test override).
    fn pinned_height(&self) -> u64 {
        self.cfg.replay_seed.as_ref().map(|o| o.height).unwrap_or(super::replay_seed::HEIGHT)
    }

    /// What `replay_seed::decide` looks at, read from this computer (the header log is read only when the identity import data is there).
    fn replay_decide(&self, live_pre: u64, tip: u64) -> super::replay_seed::Decision {
        use super::replay_seed as rs;
        let dirs = vec![self.dir.clone(), self.dir.join("exec"), self.cfg.exec_dir.clone().unwrap_or_default()];
        let pinned = self.pinned_height();
        let identities = match &self.cfg.replay_seed {
            Some(o) => o.identities.clone(),
            None => rs::identities(&dirs),
        };
        let mut first_header = false;
        if identities == rs::Identities::Ready && live_pre > pinned && tip > pinned {
            first_header = super::refetch::verified_roots(&self.dir.join("headers.log"), self.hdr_len, pinned, pinned + 1).is_ok_and(|m| m.contains_key(&(pinned + 1)));
        }
        let list = self.cfg.kept_dir.as_ref().map(|k| super::exec_check::list_kept(k)).unwrap_or_default();
        let facts = rs::Facts {
            pinned,
            identities,
            live_pre,
            tip,
            first_header,
            first_block: self.body_available(pinned + 1),
            bodies_arriving: self.backfill_active(),
            keep_from_above: self.cfg.keep_bodies_from.filter(|k| *k > pinned + 1),
            kept: list.iter().map(|k| (k.height, self.body_available(k.height + 1))).collect(),
        };
        rs::decide(&facts)
    }

    /// One "no replay" line per distinct text (the periodic look at `replay_open` must not repeat itself).
    fn replay_say(&mut self, line: String) {
        if self.replay_note.as_deref() != Some(line.as_str()) {
            self.replay_note = Some(line.clone());
            self.log.push(line);
        }
    }

    /// The replay's runs so far and the version that made them (`REPLAY_PROGRESS_FILE`): a restart of the same version goes on from its store, another version starts again.
    fn replay_progress(&self, r: &Replay) {
        let doc = serde_json::json!({"version": super::exec_check::BUILD_VERSION, "from": r.from, "runs": r.runs, "retracted": r.retracted, "seed": r.seed});
        let _ = write_atomic(&self.dir.join(REPLAY_PROGRESS_FILE), doc.to_string().as_bytes());
    }

    /// One paced step of the background replay: at most `REPLAY_CHUNK` stored blocks, then it waits as long as the step took (at most half of one core). Returns how many blocks it ran.
    /// Every block is run only when its root is the one the verifier logged for that height; it is shown green only when the recomputed state root equals the header's. At the first
    /// mismatch (or block the executor cannot run) it records the failure (`exec-failures.json`, the live check's list) and re-anchors on the next kept snapshot, like the live check.
    pub fn replay_tick(&mut self, max: usize) -> usize {
        self.derive_poll();
        if self.replay.is_none() && self.replay_done.is_none() && self.replay_open_at.is_none_or(|t| Instant::now() >= t) {
            self.replay_open();
        }
        let Some(mut r) = self.replay.take() else { return 0 };
        if Instant::now() < r.next_at || r.stopped.is_some() {
            self.replay = Some(r);
            return 0;
        }
        let t0 = Instant::now();
        let (n, finished) = self.replay_run(&mut r, max);
        if finished {
            self.replay_finish(r);
            return n;
        }
        let spent = t0.elapsed();
        r.next_at = Instant::now() + if n > 0 { spent.max(std::time::Duration::from_millis(10)) } else { REPLAY_RECHECK };
        self.replay = Some(r);
        n
    }

    /// The replay runs over every stored block up to the verified tip (one process over 37,415..tip: the live check may be seeded far above its start, and may be behind or waiting for a
    /// day list; the replay does not depend on it). It is done when it reaches the tip it started its last step at.
    fn replay_goal(&self) -> u64 {
        self.v.tip.as_ref().map(|t| t.height).unwrap_or(0)
    }

    fn replay_run(&mut self, r: &mut Replay, max: usize) -> (usize, bool) {
        let tip = self.v.tip.as_ref().map(|t| t.height).unwrap_or(0);
        let goal = self.replay_goal();
        r.waiting = None;
        if r.ex.skipping() {
            // a TDH table the block needed may have arrived (the verified store of `tdh_fetch`, or a file in a folder): the block is run again, its failure entry stays (marked resolved when it runs)
            if r.ex.retry_if_tdh_arrived() {
                self.log.push("light: the background replay was waiting for a TDH day table; it is there now, the block is run again".to_string());
            }
            // a roster the executor lacked may have arrived (the verifier's roster feed): then the block is simply run again
            self.replay_offer_rosters(r);
            if !r.ex.take_retry() {
                let live_pre = self.v.exec.as_ref().map(|e| e.pre_state_height());
                self.replay_adopt(r, live_pre);
                if r.ex.can_reanchor(tip) {
                    match r.ex.try_reanchor(tip) {
                        Ok(Some(a)) => {
                            r.ex.take_reanchored();
                            self.log.push(format!("light: the background replay re-anchored on the kept snapshot at height {a} (the blocks between its failed block and {a} stay unchecked)"));
                            self.replay_adopt(r, live_pre);
                        }
                        Ok(None) => {}
                        Err(e) => {
                            self.log.push(format!("light: the background replay stopped: re-anchoring failed: {e:#}"));
                            r.stopped = Some(format!("re-anchoring failed: {e:#}"));
                            return (0, false);
                        }
                    }
                } else {
                    r.waiting = Some(if r.ex.waits_for_tdh_table() { "waiting_for_tdh_list" } else { "waiting_for_snapshot" });
                    return (0, false);
                }
            }
        }
        if r.ex.halted().is_some() && !r.ex.clear_halt_if_data() {
            let why = r.ex.halted().unwrap_or_default().to_string();
            self.log.push(format!("light: the background replay stopped: {why}"));
            r.stopped = Some(why);
            return (0, false);
        }
        let from = r.ex.height();
        if from >= goal {
            return (0, true);
        }
        if !r.roots.contains_key(&(from + 1)) {
            let top = goal.min(from + REPLAY_WINDOW);
            r.roots = super::refetch::verified_roots(&self.dir.join("headers.log"), self.hdr_len, from, top).unwrap_or_default();
        }
        let mut n = 0usize;
        for h in from + 1..=goal.min(from + max.min(REPLAY_CHUNK) as u64) {
            let Some(raw) = self.body_for(h) else {
                r.waiting = Some("waiting_for_blocks");
                break;
            };
            let m = BlockMessage::parse(&raw).ok().filter(|m| m.header.height == h && r.roots.get(&h) == Some(&m.root) && m.body_acceptable());
            let Some(m) = m else {
                r.waiting = Some("waiting_for_blocks");
                if r.warned_bad != Some(h) {
                    r.warned_bad = Some(h);
                    self.log.push(format!("light: the background replay cannot use the stored block {h}: it is not the block the verifier logged for that height (it waits for a good copy)"));
                }
                break;
            };
            r.ex.on_block(&m.header, &m.root, &m.body);
            n += 1;
            if r.ex.skipping() || r.ex.halted().is_some() {
                break;
            }
        }
        if n > 0 {
            r.since_ckpt += n as u64;
            merge_runs(&mut r.runs, &r.ex.matched_runs());
            // a failure an older version recorded for a block this run has now matched is resolved (kept in the list, marked)
            let own = r.ex.matched_runs();
            let mut changed = r.ex.mark_reverified(&own);
            if let Some(live) = self.v.exec.as_mut() {
                changed |= live.mark_reverified(&own);
            }
            if changed {
                self.log.push("light: failures an older version recorded for blocks this version has recomputed and matched are marked resolved in exec-failures.json (kept, not removed)".to_string());
            }
            if r.ex.skipping() {
                let live_pre = self.v.exec.as_ref().map(|e| e.pre_state_height());
                self.replay_adopt(r, live_pre);
            }
            if r.since_ckpt >= 512 {
                r.since_ckpt = 0;
                let _ = r.ex.checkpoint();
                self.replay_progress(r);
            }
        }
        (n, false)
    }

    /// Hand the replay the day rosters the verifier's roster feed confirmed (and those its own state can rebuild), like `offer_rosters` does for the live check.
    fn replay_offer_rosters(&mut self, r: &mut Replay) {
        for (d, ros) in self.v.feed.confirmed() {
            if !r.ex.has_roster(d as u64) {
                r.ex.offer_roster(d as u64, ros.keys.clone(), crate::state_predict::DayW { w: ros.weights.clone(), act: ros.active.clone() });
            }
        }
        let _ = r.ex.offer_from_state();
    }

    /// Record the replay's failures in the live check's list (`exec-failures.json`; nothing there is ever removed).
    fn replay_adopt(&mut self, r: &mut Replay, open_until: Option<u64>) {
        // A green is taken back only for a block THIS run really failed on (the ledger it computed differs from the header's). The blocks skipped behind a failed block (up to its
        // re-anchor, or while it waits for a snapshot) were not contradicted by anything: an older run (or the live check) that recomputed and matched them keeps its green until this
        // run has run over them (they show purple only where nothing recomputed them). A block this version cannot run at all ("unsupported") is not a contradiction either.
        let mut gone: Vec<[u64; 2]> = vec![];
        for f in r.ex.failures().iter().filter(|f| f.resolved_at.is_none() && f.kind != "unsupported") {
            gone.push([f.height, f.height]);
        }
        r.retracted.clear();
        merge_runs(&mut r.retracted, &gone);
        if let Some(live) = self.v.exec.as_mut() {
            if live.adopt_failures(r.ex.failures(), open_until) {
                self.log.push(format!("light: the background replay recorded {} failure(s) in exec-failures.json", r.ex.failures().len()));
            }
        }
    }

    /// The replay reached the state the live check started from: it is done. Its failures are in the live list, its matched runs stay in the status, its store is removed (it is a
    /// full copy of the ledger), and a marker keeps it from starting again.
    fn replay_finish(&mut self, mut r: Replay) {
        let live_pre = self.v.exec.as_ref().map(|e| e.pre_state_height());
        merge_runs(&mut r.runs, &r.ex.matched_runs());
        self.replay_adopt(&mut r, live_pre);
        let _ = r.ex.checkpoint();
        let (to, failures) = (r.ex.height(), r.ex.failures().len() as u64);
        let matched: u64 = r.runs.iter().map(|x| x[1] - x[0] + 1).sum();
        let done = ReplayDone { from: r.from, to, matched, failures, runs: r.runs.clone(), version: Some(super::exec_check::BUILD_VERSION.into()), retracted: r.retracted.clone(), seed: Some(r.seed.clone()), waves: self.waves_present(), tdh_days: r.tdh_days.clone(), carried: subtract_runs(&self.replay_stale, &r.retracted) };
        self.log.push(format!("light: the background ledger replay is done: from block {} to {to}, {matched} block(s) recomputed and equal to the header, {failures} failure(s) recorded", r.from + 1));
        let _ = write_atomic(&self.dir.join(REPLAY_DONE_FILE), &serde_json::to_vec(&done).unwrap_or_default());
        drop(r);
        let _ = fs::remove_dir_all(self.dir.join(REPLAY_DIR));
        let _ = fs::remove_file(self.dir.join(REPLAY_PROGRESS_FILE));
        self.replay_done = Some(done);
        // this version's result is on show next to what the older results showed and this run did not contradict (never back to amber because a run ended)
        self.replay_recheck_tables();
    }

    /// Ranges this version's replay found unchecked (see `ReplayDone::retracted`).
    fn replay_retracted(&self) -> Vec<[u64; 2]> {
        let mut v = vec![];
        if let Some(d) = &self.replay_done {
            merge_runs(&mut v, &d.retracted);
        }
        if let Some(r) = &self.replay {
            merge_runs(&mut v, &r.retracted);
        }
        v
    }

    /// The replay's matched runs (this session's and earlier ones, and what an older version's replay showed until this one has run over it) for the status. A block this version's
    /// replay found unchecked or mismatching is never in it.
    fn replay_runs(&self) -> Vec<[u64; 2]> {
        let mut v = self.replay_stale.clone();
        merge_runs(&mut v, &self.replay_own_runs());
        subtract_runs(&v, &self.replay_retracted())
    }

    /// Only what THIS version's replay matched (no older result).
    fn replay_own_runs(&self) -> Vec<[u64; 2]> {
        let mut v = vec![];
        if let Some(d) = &self.replay_done {
            merge_runs(&mut v, &d.runs);
        }
        if let Some(r) = &self.replay {
            merge_runs(&mut v, &r.runs);
            merge_runs(&mut v, &r.ex.matched_runs());
        }
        subtract_runs(&v, &self.replay_retracted())
    }

    fn replay_status(&self) -> Option<status::ExecReplay> {
        let ver = super::exec_check::BUILD_VERSION;
        // one more sentence when the pinned start (Nov 30, Dec 1) is wanted but not possible yet
        let hint = |plain: String| match &self.replay_hint {
            Some(h) => format!("{plain}. {h}"),
            None => plain,
        };
        if let Some(r) = &self.replay {
            let (at, to) = (r.ex.height(), self.replay_goal());
            let matched: u64 = self.replay_own_runs().iter().map(|x| x[1] - x[0] + 1).sum();
            let failures = r.ex.failures().len() as u64;
            let state = if r.stopped.is_some() { "stopped" } else { r.waiting.unwrap_or("running") };
            let mut plain = format!("Recomputing the ledger from block {}, now at {at} of tip {to}", r.from + 1);
            if let Some(p) = &r.previous {
                plain.push_str(&format!(" (again after an update: the earlier result was from {p})"));
            }
            match state {
                "waiting_for_blocks" => plain.push_str(&format!(" (waiting: block {} is not stored on this computer)", at + 1)),
                "waiting_for_snapshot" => plain.push_str(" (waiting for a saved state above the block it could not check)"),
                "waiting_for_tdh_list" => plain.push_str(&format!(" (waiting for the day-{} token-holder list that block {} needs: the Watcher derives it from public Ethereum data and its own groups, or fetches it from a peer; it then continues by itself)", r.ex.waiting_for().and_then(|w| w.0).map(|d| d.to_string()).unwrap_or_else(|| "?".into()), at + 1)),
                "stopped" => plain.push_str(&format!(" (stopped: {})", r.stopped.as_deref().unwrap_or(""))),
                _ => {}
            }
            return Some(status::ExecReplay { state, from: r.from, at, to, matched, failures, version: ver, again_of: r.previous.clone(), seed: r.seed.clone(), plain: hint(plain) });
        }
        if let Some(d) = &self.replay_done {
            let seed = d.seed.clone().unwrap_or_else(|| format!("kept snapshot {}", d.from));
            return Some(status::ExecReplay { state: "done", from: d.from, at: d.to, to: d.to, matched: d.matched, failures: d.failures, version: ver, again_of: None, seed, plain: hint(format!("Recomputed the ledger from block {} to {}: {} block(s) equal to the network's, {} could not be checked", d.from + 1, d.to, d.matched, d.failures)) });
        }
        // no replay yet: the pinned start waits for the saved blocks, or is wanted and cannot start (the sentence says what is missing)
        let line = self.replay_wait.clone().or_else(|| self.replay_hint.clone())?;
        let state = if self.replay_wait.is_some() { "waiting_for_blocks" } else { "not_started" };
        let to = self.replay_goal();
        let seed = if self.replay_wait.is_some() { super::replay_seed::pinned_label(self.pinned_height()) } else { "none".to_string() };
        Some(status::ExecReplay { state, from: self.pinned_height(), at: self.pinned_height(), to, matched: 0, failures: 0, version: ver, again_of: None, seed, plain: line })
    }

    /// One plain sentence about the live ledger check: where it is, where it is going (the tip) and, if it is not moving, what it waits for.
    fn exec_plain(&self) -> String {
        let Some(ex) = self.v.exec.as_ref() else { return String::new() };
        let (at, tip) = (ex.height(), self.v.tip.as_ref().map(|t| t.height).unwrap_or(0));
        let head = format!("The ledger check is now at block {at} of {tip}");
        if let Some(w) = ex.halted() {
            return format!("{head}: stopped ({w}).");
        }
        if let Some(block) = ex.waits_for_newer_version() {
            return format!("{head}: waiting for a newer version of Meme Watcher (block {block} uses a ledger rule this version does not know). Blocks are still followed and checked for signatures and block makers; after the update the ledger check continues by itself from block {block}.");
        }
        if let Some((day, plain)) = ex.waiting_for() {
            return match day {
                Some(d) => format!("{head}: waiting for the day-{d} token-holder list (the Watcher derives it from public Ethereum data and its own groups, or fetches it from a peer). It then continues by itself with the stored blocks up to the tip."),
                None => format!("{head}: waiting ({plain}); it continues from a saved state above that block when one exists."),
            };
        }
        if let Some(r) = self.refetch.as_ref().filter(|r| r.active()) {
            return format!("{head}: getting the blocks it is missing (next block {}; {} from this computer, {} from the peer).", r.next_height(), r.local_hits, r.fetched.saturating_sub(r.local_hits));
        }
        if let Some(w) = ex.pause_reason() {
            return format!("{head}: paused ({w}).");
        }
        if at < tip {
            return format!("{head}: running the stored blocks in order ({} to go), then it follows the tip block by block.", tip - at);
        }
        format!("{head}: up to date, following the tip block by block.")
    }

    /// Where the executor's catch-up stands and where its next blocks come from (see `status::ExecCatchup`).
    pub fn exec_catchup(&self) -> Option<status::ExecCatchup> {
        let r = self.refetch.as_ref().filter(|r| r.active())?;
        let source = if r.has_local_next() {
            "local"
        } else if r.peer_blocks() > 0 {
            "peer"
        } else {
            "waiting_for_peer"
        };
        Some(status::ExecCatchup { source, from: r.from, next: r.next_height(), to: r.to(), local_blocks: r.local_hits, peer_blocks: r.peer_blocks() })
    }

    /// Hand the executor the day rosters the verifier's roster feed has confirmed against the chain (exact key sets and weights), for the days it lacks.
    fn offer_rosters(&mut self) {
        let (Some(ex), feed) = (self.v.exec.as_mut(), &self.v.feed) else { return };
        let mut added = vec![];
        for (d, r) in feed.confirmed() {
            if !ex.has_roster(d as u64) && ex.offer_roster(d as u64, r.keys.clone(), crate::state_predict::DayW { w: r.weights.clone(), act: r.active.clone() }) {
                added.push(d);
            }
        }
        if !added.is_empty() {
            self.log.push(format!("light: the executor took the confirmed rosters of day(s) {added:?} from the roster feed"));
        }
        // the executor's own state: a day with a 0c17 record whose roster can be rebuilt (root equal to the record's)
        let notes = ex.offer_from_state();
        let wanted = ex.wanted_roster_day();
        let feed_why = wanted.map(|d| feed.why_not(d as u64));
        let mut lines: Vec<String> = notes.into_iter().map(|n| format!("light: roster: {n}")).collect();
        if let (Some(d), Some(why)) = (wanted, feed_why) {
            // still missing after the feed and the state: say why, once per distinct text
            self.offer_chain_rosters();
            let still = self.v.exec.as_ref().and_then(|e| e.wanted_roster_day());
            if still == Some(d) {
                lines.push(format!("light: roster of day {d} is NOT offered: the roster feed says: {why}; no 0c17 record in the executor's state rebuilds to it; {}", if self.cfg.validator_chain.is_some() { "the validator folder (MEME_WATCHER_VALIDATOR_CHAIN) holds no checked file for it" } else { "no validator folder is configured (MEME_WATCHER_VALIDATOR_CHAIN)" }));
            }
        } else {
            self.offer_chain_rosters();
        }
        for l in lines {
            if self.roster_logged.insert(l.clone()) {
                self.log.push(l);
            }
        }
    }

    /// Fallback when the roster feed has not supplied a day (default path): the optional validator folder's `lists/roster`, read only. At open and then at most once a
    /// minute; the votes of the blocks in `recent/` supply the roster roots a file is checked against. The first scan logs one line per file and candidate day.
    fn offer_chain_rosters(&mut self) {
        let Some(chain) = self.cfg.validator_chain.clone() else { return };
        if self.chain_scan.is_some_and(|t| t.elapsed() < std::time::Duration::from_secs(60)) {
            return;
        }
        let first = self.chain_scan.is_none();
        self.chain_scan = Some(Instant::now());
        let mut votes_x = std::collections::BTreeMap::new();
        for (_, p) in self.recent.iter() {
            if let Ok(raw) = fs::read(p) {
                if let Ok(m) = BlockMessage::parse(&raw) {
                    crate::execute::vote_roots(&m.body, &mut votes_x);
                }
            }
        }
        let Some(ex) = self.v.exec.as_mut() else { return };
        match ex.offer_from_chain_folder(&chain, &votes_x) {
            Ok(notes) => {
                let taken = notes.iter().any(|n| n.contains("from the chain folder's lists/roster"));
                if first || taken {
                    for n in notes {
                        self.log.push(format!("light: roster folder: {n}"));
                    }
                }
            }
            Err(e) => {
                if first {
                    self.log.push(format!("light: roster folder {} not usable: {e:#}", chain.display()));
                }
            }
        }
    }

    /// Run re-fetched blocks through the executor. True when it stopped (its reason is logged and the episode ended).
    fn feed_exec(&mut self, blocks: &[BlockMessage]) -> bool {
        self.offer_rosters();
        let Some(ex) = self.v.exec.as_mut() else { return true };
        for m in blocks {
            let o = ex.catch_up_block(&m.header, &m.root, &m.body);
            if o != super::exec_check::ExecOutcome::Match {
                let why = match o {
                    super::exec_check::ExecOutcome::Skip { why, .. } | super::exec_check::ExecOutcome::Mismatch(why) => why,
                    super::exec_check::ExecOutcome::Match => String::new(),
                };
                // the executor reports its own reason from here on (halted); the blocks after it are not fetched
                self.log.push(format!("light: fetching again stopped at block {}: {why}", m.header.height));
                ex.set_pause(None);
                self.refetch = None;
                // a failure with a kept snapshot above it: re-anchor now and replay from the anchor (local raw blocks first), no new block needed
                if self.v.exec.as_ref().is_some_and(|e| e.skipping()) {
                    self.exec_catch_up();
                }
                return true;
            }
        }
        false
    }

    pub fn refetch_error(&mut self, e: &str) {
        if let Some(r) = self.refetch.as_mut() {
            r.note_error(e);
        }
        self.refetch_progress();
    }

    /// The raw block records of an answer to the request of `refetch_next`.
    pub fn refetch_deliver(&mut self, items: &[Vec<u8>]) {
        let Some(r) = self.refetch.as_mut() else { return };
        if self.v.exec.is_none() {
            return;
        }
        match r.accept(items) {
            Ok(blocks) => {
                if self.feed_exec(&blocks) {
                    return;
                }
            }
            Err(e) => self.log.push(format!("light: re-fetched blocks refused: {e:#}")),
        }
        self.refetch_progress();
    }

    fn refetch_progress(&mut self) {
        let Some(r) = self.refetch.as_mut() else { return };
        let Some(ex) = self.v.exec.as_mut() else { return };
        if let Some(why) = r.failed.clone() {
            ex.set_pause(Some(format!("state recomputation stopped: could not fetch the blocks it needs again ({why})")));
            self.log.push(format!("light: state recomputation stopped: {why}"));
            self.refetch = None;
            return;
        }
        if !r.done() {
            return;
        }
        let tip = self.v.tip.as_ref().map(|t| t.height).unwrap_or(r.to());
        if tip > r.to() {
            let ext = super::refetch::verified_roots(&self.dir.join("headers.log"), self.hdr_len, r.to(), tip).and_then(|roots| r.extend(tip, roots));
            if let Err(e) = ext {
                r.fail(format!("{e:#}"));
                self.refetch_progress();
            }
            return;
        }
        ex.set_pause(None);
        self.log.push(format!("light: the executor is at the tip again (height {}); {} block(s) were fetched again", ex.height(), r.fetched));
        self.refetch = None;
    }

    /// Plain-language state of the verification since this process started, for the status page and the log.
    pub fn verification_summary(&self) -> String {
        let full = self.v.fully_recomputed;
        let partial = self.v.compat.partially_verified_blocks;
        let mut s = format!("{full} block(s) of the newer rules fully verified (state root recomputed and equal to the header's), {partial} partially verified (checked for format, signatures, votes and finality, but the state was not recomputed)");
        match self.v.exec.as_ref().map(|e| e.status()) {
            None => s.push_str(". State recomputation is off: no state snapshot is available."),
            Some(e) => {
                if let Some(h) = e.reexecuted_height {
                    s.push_str(&format!(". State recomputed up to height {h}"));
                }
                if let Some(w) = e.halted {
                    s.push_str(&format!(". Recomputation stopped: {w}"));
                } else if e.reexecuted_height.is_none() {
                    s.push_str(&format!(". Waiting for the first block after the state snapshot at height {}", e.pre_state_height));
                }
            }
        }
        if self.v.exec.is_some() {
            s.push_str(&format!(". {}", self.exec_plain()));
        }
        if let Some(p) = self.replay_status().filter(|p| p.state != "done") {
            s.push_str(&format!(". {}", p.plain));
        }
        if let Some(r) = self.refetch.as_ref().filter(|r| r.active()) {
            s.push_str(&format!(". Catching up: getting the blocks it needs again (next height {} of {}; {} taken from the local store, {} from the peer)", r.next_height(), r.to(), r.local_hits, r.fetched - r.local_hits));
        }
        if let Some(r) = self.v.compat.last_unsupported_reason.as_deref() {
            s.push_str(&format!(". Last reason a block was only partly verified: {r}"));
        }
        s
    }

    pub fn drain_log(&mut self) -> Vec<String> {
        std::mem::take(&mut self.log)
    }

    pub fn tip(&self) -> Option<(u64, B32)> {
        self.v.tip()
    }

    pub fn tip_slot(&self) -> Option<u64> {
        self.v.tip.as_ref().map(|t| t.slot)
    }

    fn refresh_fin(&mut self) {
        let fin_root = self.v.fc.store.finalized().root;
        if let Some(w) = self.v.fc.window.iter().find(|w| w.root == fin_root) {
            self.fin_height = Some(w.height);
        }
    }

    pub fn heights(&self) -> Heights {
        let head_root = self.v.head();
        let tip = self.v.tip.as_ref();
        let head = self.v.fc.window.iter().find(|w| w.root == head_root).map(|w| w.height).or(tip.map(|t| t.height));
        Heights { verified: tip.map(|t| t.height), finalized: self.fin_height, head: head.max(tip.map(|t| t.height)), tip_slot: tip.map(|t| t.slot), peer_head_slot: self.peer_head_slot }
    }

    /// A block from a range answer: it must extend the tip (the caller checks the linkage of the answer).
    pub fn on_chain_block(&mut self, m: &BlockMessage, raw: &[u8]) -> BlockReport {
        if let Some(r) = self.halted_report(m) {
            return r;
        }
        let rep = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.v.on_block(m))) {
            Ok(r) => r,
            Err(p) => return self.on_panic(m, p),
        };
        self.after(&rep, m, raw);
        if rep.accepted && !rep.duplicate && m.header.height % RING_EVERY == 0 {
            if let Some(c) = self.v.to_checkpoint(self.hdr_len) {
                if m.header.height % RING_DISK_EVERY == 0 {
                    self.write_ring_file(&c);
                }
                self.ring.push_back(c);
                while self.ring.len() > RING_KEEP {
                    self.ring.pop_front();
                }
            }
        }
        rep
    }

    fn ring_dir(&self) -> PathBuf {
        self.dir.join("ring")
    }

    fn write_ring_file(&mut self, c: &Ckpt) {
        let d = self.ring_dir();
        let r = fs::create_dir_all(&d).and_then(|_| serde_json::to_vec(c).map_err(std::io::Error::other)).and_then(|b| write_atomic(&d.join(format!("{}.json", c.height)), &b).map_err(std::io::Error::other));
        if let Err(e) = r {
            self.log.push(format!("light: could not write a ring checkpoint: {e}"));
            return;
        }
        self.prune_ring_files(None);
    }

    /// Ring files sorted by height; `above`: delete those above this height as well (they belong to a branch that was left).
    fn prune_ring_files(&mut self, above: Option<u64>) {
        let mut v: Vec<(u64, PathBuf)> = fs::read_dir(self.ring_dir()).into_iter().flatten().flatten().filter_map(|e| Some((e.file_name().to_str()?.strip_suffix(".json")?.parse().ok()?, e.path()))).collect();
        v.sort();
        if let Some(a) = above {
            for (h, p) in v.iter().filter(|(h, _)| *h > a) {
                let _ = (h, fs::remove_file(p));
            }
            v.retain(|(h, _)| *h <= a);
        }
        for (_, p) in v.iter().take(v.len().saturating_sub(RING_FILES)) {
            let _ = fs::remove_file(p);
        }
    }

    fn load_ring_files(&mut self) {
        let top = self.v.tip.as_ref().map(|t| t.height).unwrap_or(0);
        let mut v: Vec<(u64, PathBuf)> = fs::read_dir(self.ring_dir()).into_iter().flatten().flatten().filter_map(|e| Some((e.file_name().to_str()?.strip_suffix(".json")?.parse().ok()?, e.path()))).collect();
        v.sort();
        for (h, p) in v {
            if h >= top {
                let _ = fs::remove_file(&p); // not behind the resume point: stale
                continue;
            }
            match fs::read(&p).ok().and_then(|b| serde_json::from_slice::<Ckpt>(&b).ok()) {
                Some(c) if c.height == h && c.hdr_log_len <= self.hdr_len => self.ring.push_back(c),
                _ => {
                    let _ = fs::remove_file(&p);
                }
            }
        }
    }

    /// Height and slot of each block of our own chain in the retained window, newest first (the tip, then its parents).
    fn own_chain(&self) -> Vec<(u64, u64, B32)> {
        let mut out = vec![];
        let Some(t) = self.v.tip.as_ref() else { return out };
        let mut root = t.root;
        while let Some(w) = self.v.fc.window.iter().find(|w| w.root == root) {
            out.push((w.height, w.slot, w.root));
            if w.height == 0 {
                break;
            }
            root = w.parent;
        }
        if out.is_empty() {
            out.push((t.height, t.slot, t.root));
        }
        out
    }

    /// Test hook: the finalized height the node believes in.
    pub fn set_finalized_height(&mut self, h: Option<u64>) {
        self.fin_height = h;
    }

    /// The slot to ask the peer from when the network's next block does not build on our tip: the slot of our own block `MAX_ROLLBACK` below the tip (never below
    /// the finalized height). None when a probe was made a moment ago, or when there is no tip.
    pub fn fork_probe_slot(&mut self) -> Option<u64> {
        if self.last_fork_try.is_some_and(|t| t.elapsed() < FORK_TRY_EVERY) {
            return None;
        }
        let own = self.own_chain();
        let (th, _, _) = *own.first()?;
        let floor = th.saturating_sub(MAX_ROLLBACK).max(self.fin_height.unwrap_or(0));
        let slot = own.iter().rev().find(|(h, _, _)| *h >= floor).map(|(_, s, _)| *s)?;
        self.last_fork_try = Some(Instant::now());
        Some(slot)
    }

    /// The peer's blocks (a consecutive linked run from its canonical chain, as served for a by-range request) show that the block above our tip builds on another
    /// block than our tip. If the run shares a block with our own chain below the tip, and everything above that block is not finalized and at most `MAX_ROLLBACK`
    /// deep, the verifier goes back to its newest in-memory checkpoint at or below that block (what a restart from a checkpoint would do), `headers.log` and
    /// `recent/` are cut to match, and an executor that had run past it is reseeded from its newest kept snapshot. The blocks above are then fetched and verified
    /// again, in full, like any other block: nothing from the peer's branch is trusted without every check. Both roots are logged.
    pub fn fork_resolve(&mut self, run: &[BlockMessage]) -> Result<ForkReport> {
        anyhow::ensure!(self.halted.is_none(), "the verifier is halted");
        let tip = self.v.tip.as_ref().map(|t| (t.height, t.root)).ok_or_else(|| anyhow::anyhow!("no tip"))?;
        anyhow::ensure!(run.windows(2).all(|w| w[1].header.height == w[0].header.height + 1 && w[1].header.parent == w[0].root), "the peer's run of blocks is not consecutive and linked");
        let own = self.own_chain();
        let at = |h: u64| own.iter().find(|(x, _, _)| *x == h).map(|(_, _, r)| *r);
        let anc = run.iter().rev().find(|m| at(m.header.height) == Some(m.root)).ok_or_else(|| anyhow::anyhow!("the peer's blocks share no block with our recent chain (retained window): cannot find where the branches split"))?;
        let ah = anc.header.height;
        anyhow::ensure!(ah < tip.0, "the peer's chain contains our tip: there is no fork to resolve");
        let theirs_above = run.iter().find(|m| m.header.height == ah + 1).ok_or_else(|| anyhow::anyhow!("the peer's run ends at the common block"))?;
        anyhow::ensure!(at(ah + 1) != Some(theirs_above.root), "the blocks above the common block are identical");
        let depth = tip.0 - ah;
        anyhow::ensure!(depth <= MAX_ROLLBACK, "the branches split {depth} blocks below our tip (limit {MAX_ROLLBACK}): not switching automatically");
        if let Some(f) = self.fin_height {
            anyhow::ensure!(ah >= f, "the branches split at height {ah}, below the finalized height {f}: never rolled back");
        }
        let now = Instant::now();
        while self.fork_times.front().is_some_and(|t| now.duration_since(*t) > std::time::Duration::from_secs(3600)) {
            self.fork_times.pop_front();
        }
        anyhow::ensure!(self.fork_times.len() < MAX_ROLLBACKS_PER_HOUR, "{MAX_ROLLBACKS_PER_HOUR} branch switches in the last hour: stopping, something is wrong");
        let idx = self.ring.iter().rposition(|c| c.height <= ah).ok_or_else(|| anyhow::anyhow!("no in-memory checkpoint at or below height {ah} yet (taken every {RING_EVERY} blocks)"))?;
        let ck = self.ring.remove(idx).expect("index");
        self.ring.truncate(idx);
        let ck_h = ck.height;
        self.prune_ring_files(Some(ck_h));
        self.log.push(format!(
            "light: FORK at height {}: our tip {} is not on the network's chain (it continues from {} with block {}); common block {} at height {ah}; going back to height {ck_h} (depth {depth}) and verifying the network's branch from there",
            tip.0, hex::encode(&tip.1[..4]), hex::encode(&anc.root[..4]), hex::encode(&theirs_above.root[..4]), hex::encode(&anc.root[..4])
        ));
        // the verifier: restored from the in-memory checkpoint, the executor and the state check moved over
        let (exec, state) = (self.v.exec.take(), self.v.state.take());
        let mut rd = RefData::bundled()?;
        rd.extend_from(&self.dir)?;
        let mut v = LightVerifier::from_checkpoint(rd, &ck).context("restoring the in-memory checkpoint")?;
        v.feed.load_supply_at_start(&self.dir);
        v.state = state;
        v.exec = exec;
        self.v = v;
        // headers.log and recent/ cut back to the checkpoint
        let keep = ck.hdr_log_len.min(self.hdr_len);
        self.hdr.set_len(keep)?;
        self.hdr_len = keep;
        while let Some((h, p)) = self.recent.back().cloned() {
            if h <= ck_h {
                break;
            }
            let _ = fs::remove_file(&p);
            self.recent.pop_back();
        }
        // an executor that ran past the checkpoint ran blocks of the losing branch: its store is no longer a chain state; reseed it from the newest kept snapshot
        let mut reexec = false;
        if self.v.exec.as_ref().is_some_and(|e| e.height() > ck_h) {
            reexec = true;
            let work = self.dir.join("exec");
            self.v.exec = None;
            let _ = fs::remove_dir_all(&work);
            match self.cfg.kept_dir.clone() {
                Some(k) => {
                    let tdh_dirs = vec![self.dir.clone(), work.clone(), self.cfg.exec_dir.clone().unwrap_or_default(), PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata/consensus")];
                    match ExecCheck::open_from_kept_pick(&work, &k, ck_h, tdh_dirs, true) {
                        Ok(e) => {
                            self.log.push(format!("light: the executor had run past the common block; reseeded from the kept snapshot at height {}", e.height()));
                            self.v.exec = Some(e);
                        }
                        Err(e) => self.log.push(format!("light: executor level OFF after the branch switch: {e:#}")),
                    }
                }
                None => self.log.push("light: executor level OFF after the branch switch (no kept snapshots to reseed from)".to_string()),
            }
        }
        crate::watcher_status::forget_exec_above(ck_h);
        self.refetch = None;
        self.fork_times.push_back(now);
        self.fork_rollbacks += 1;
        let _ = self.checkpoint();
        self.exec_catch_up();
        crate::watcher_status::set_fork_last(Some(format!("The network chose a different block at height {}; this app switched to the network's branch (went back {depth} block(s)) and checked it again.", tip.0)));
        Ok(ForkReport { old_tip: tip, ancestor: ah, resumed_at: ck_h, reexec })
    }

    /// A verifier that panicked stays halted: its state may be half-updated, so it neither goes on nor writes a checkpoint
    /// (a restart resumes from the last good one and meets the same block again, visibly).
    fn halted_report(&mut self, m: &BlockMessage) -> Option<BlockReport> {
        let why = self.halted.clone()?;
        Some(BlockReport { height: m.header.height, root: m.root, unsupported: Some(why), ..Default::default() })
    }

    fn on_panic(&mut self, m: &BlockMessage, p: Box<dyn std::any::Any + Send>) -> BlockReport {
        let msg = p.downcast_ref::<&str>().map(|s| s.to_string()).or_else(|| p.downcast_ref::<String>().cloned()).unwrap_or_else(|| "unknown".into());
        let why = format!("internal error while verifying block {} ({msg}): verification halted, this build probably does not handle the block", m.header.height);
        self.log.push(format!("light: HALTED: {why}"));
        self.v.compat.unreadable_blocks += 1;
        self.v.compat.note(Some(m.header.height), &why);
        self.v.compat.stop_at(Some(m.header.height));
        self.halted = Some(why.clone());
        BlockReport { height: m.header.height, root: m.root, unsupported: Some(why), ..Default::default() }
    }

    /// A message (by-range item or gossip) whose record format is newer than this build reads. `height` is the best guess, if any.
    /// `chain`: it came from the answer to our own request (authentic enough to stop on); gossip needs several before it counts.
    pub fn note_unsupported_format(&mut self, height: Option<u64>, reason: &str, chain: bool) {
        let c = &mut self.v.compat;
        if chain {
            c.unreadable_blocks += 1;
            c.note(height, reason);
            c.stop_at(height);
            self.log.push(format!("light: NEEDS UPDATE: {reason}; verification is stopped at the block before it"));
        } else {
            c.unsupported_gossip += 1;
            if c.reasons.len() < 16 && !c.reasons.iter().any(|r| r == reason) {
                c.reasons.push(reason.to_string());
            }
            if c.unsupported_gossip == compat::GOSSIP_THRESHOLD {
                c.note_with(height, &format!("{reason} (seen in {} gossip messages)", compat::GOSSIP_THRESHOLD), true);
                self.log.push(format!("light: NEEDS UPDATE: gossip carries blocks this build cannot read: {reason}"));
            }
        }
    }

    pub fn compat(&self) -> &compat::Compat {
        &self.v.compat
    }

    /// A gossip block: next block of the chain, a side block, or too far ahead (counted, left to the range request).
    pub fn on_gossip_block(&mut self, m: &BlockMessage, raw: &[u8]) -> BlockReport {
        if let Some(r) = self.halted_report(m) {
            return r;
        }
        let next = match self.v.tip() {
            None => m.header.height == 0,
            Some((h, r)) => m.header.height == h + 1 && m.header.parent == r,
        };
        if next {
            return self.on_chain_block(m, raw);
        }
        let rep = if self.v.tip().is_some_and(|(h, _)| m.header.height > h + 1) {
            self.log.push(format!("light: gossip block {} is ahead of tip, left to the range request", m.header.height));
            BlockReport { height: m.header.height, root: m.root, ..Default::default() }
        } else {
            match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.v.on_side_block(m))) {
                Ok(r) => r,
                Err(p) => return self.on_panic(m, p),
            }
        };
        if let Some(w) = &rep.unsupported {
            self.log.push(format!("light: gossip block {} not processed: {w}", m.header.height));
        }
        for f in &rep.failures {
            self.log.push(format!("light: FAIL block {} check {}: {}", f.height, f.check, f.why));
        }
        rep
    }

    fn after(&mut self, rep: &BlockReport, m: &BlockMessage, raw: &[u8]) {
        for f in &rep.failures {
            self.log.push(format!("light: FAIL block {} check {}: {}", f.height, f.check, f.why));
        }
        let name = format!("{:012}-{}", m.header.height, hex::encode(&m.root[..4]));
        if rep.duplicate {
            return;
        }
        if let Some(w) = &rep.unsupported {
            self.log.push(format!("light: block {} NOT PROCESSED, needs a newer build: {w}. Verification stands still here (not a refusal, nothing is stored as rejected).", m.header.height));
            return;
        }
        for r in &rep.partial {
            self.log.push(format!("light: block {} PARTIALLY verified: {r}", m.header.height));
        }
        if !rep.accepted {
            crate::watcher_status::note_refused(m.header.slot, m.header.height);
            self.log.push(format!("light: block {} REFUSED (not stored in the chain, kept in rejected/)", m.header.height));
            let rj = self.dir.join("rejected");
            if fs::read_dir(&rj).map(|d| d.count()).unwrap_or(0) < REJECTED_CAP {
                let _ = fs::write(rj.join(format!("{name}.bin")), raw);
            }
            return;
        }
        // header log, then the recent window
        let hb = &raw[8..8 + m.header.size];
        let mut rec = (hb.len() as u32).to_be_bytes().to_vec();
        rec.extend_from_slice(hb);
        if let Err(e) = self.hdr.write_all(&rec) {
            self.log.push(format!("light: ERROR writing headers.log: {e}"));
        }
        self.hdr_len += rec.len() as u64;
        let p = self.dir.join("recent").join(format!("{name}.bin"));
        if let Err(e) = fs::write(&p, raw) {
            self.log.push(format!("light: ERROR writing recent block: {e}"));
        } else {
            self.recent.push_back((m.header.height, p));
        }
        self.after_feed();
        self.refresh_fin();
        self.prune_recent(false);
        self.since_ckpt += 1;
        self.verified_this_run += 1;
        if self.since_ckpt >= self.cfg.checkpoint_every {
            if let Err(e) = self.checkpoint() {
                self.log.push(format!("light: ERROR writing checkpoint: {e:#}"));
            }
        }
        // the executor re-anchored on a kept snapshot while handling this block: bring it up to the tip (recent/ first, then the local raw store and the peer)
        if self.v.exec.as_mut().is_some_and(|e| e.take_reanchored()) {
            self.log.push(format!("light: the executor re-anchored while handling block {}; catching up to the tip", m.header.height));
            self.exec_catch_up();
        }
    }

    /// Roster feed housekeeping after an accepted block: look for new TDH weights (often while a roster waits for them, rarely otherwise),
    /// log what the feed reported and write each newly confirmed day roster to `light/rosters-derived.txt` (same format as `rosters.txt`;
    /// it is a record, never read back, so a wrong derivation cannot feed itself).
    fn after_feed(&mut self) {
        self.supply_tick += 1;
        if self.supply_tick % if self.v.feed.is_blocked() { 8 } else { 256 } == 0 {
            self.v.feed.poll_supply(&self.dir);
        }
        for d in self.v.feed.take_confirmed() {
            if let Some(r) = self.v.feed.roster(d as u64) {
                let line = format!("{d} {} {}\n", r.keys.len(), r.keys.iter().map(hex::encode).collect::<Vec<_>>().join(","));
                if let Err(e) = OpenOptions::new().create(true).append(true).open(self.dir.join("rosters-derived.txt")).and_then(|mut f| f.write_all(line.as_bytes())) {
                    self.log.push(format!("light: ERROR writing rosters-derived.txt: {e}"));
                }
            }
        }
        let l = self.v.feed.drain_log();
        self.log.extend(l);
    }

    pub fn checkpoint(&mut self) -> Result<()> {
        if self.halted.is_some() {
            return Ok(());
        }
        self.hdr.sync_data().ok();
        self.prune_recent(true);
        if let Some(s) = self.v.state.as_mut() {
            s.checkpoint()?;
        }
        if let Some(e) = self.v.exec.as_mut() {
            e.checkpoint()?;
            if let Some(k) = self.cfg.kept_dir.as_ref() {
                match e.keep_snapshot_if_due(k) {
                    Ok(Some(h)) => self.log.push(format!("light: kept a state snapshot at height {h} in {}", k.display())),
                    Ok(None) => {}
                    Err(err) => self.log.push(format!("light: could not keep a state snapshot: {err:#}")),
                }
            }
        }
        if self.v.exec.is_some() {
            let sum = self.verification_summary();
            self.log.push(format!("light: {sum}"));
        }
        self.refresh_fin();
        if let Some(mut c) = self.v.to_checkpoint(self.hdr_len) {
            c.fin_height = self.fin_height;
            write_atomic(&self.dir.join("roster-queue.jsonl"), c.roster_queue.as_bytes())?;
            write_atomic(&self.dir.join("checkpoint.json"), &serde_json::to_vec(&c)?)?;
        }
        self.since_ckpt = 0;
        Ok(())
    }

    pub fn status(&self) -> Status {
        let up = self.started.elapsed().as_secs_f64().max(0.001);
        let fc = &self.v.fc.store;
        let head = self.v.head();
        let tip = self.v.tip.as_ref();
        let hs = self.heights();
        Status {
            product: "Meme Watcher",
            verified_height: hs.verified,
            finalized_height: hs.finalized,
            head_height: hs.head,
            mode: "light",
            height: tip.map(|t| t.height),
            slot: tip.map(|t| t.slot),
            tip: tip.map(|t| hex::encode(&t.root[..8])),
            head: tip.map(|_| hex::encode(&head[..8])),
            head_is_tip: tip.is_some_and(|t| t.root == head),
            justified_epoch: fc.justified().epoch,
            finalized_epoch: self.v.ffg.rec.finalized.0,
            finalized_root: hex::encode(&self.v.ffg.rec.finalized.1[..8]),
            blocks_verified: self.v.blocks_verified,
            verify_failures: self.v.total_failures,
            hard_refusals: self.v.hard_refusals,
            side_blocks: self.v.side_blocks,
            head_not_tip_blocks: self.v.head_not_tip,
            peer_head_slot: self.peer_head_slot,
            checks: self.v.counters.clone(),
            last_failures: self.v.failures.iter().rev().take(10).cloned().collect(),
            rss_kb: status::rss_kb(),
            peak_rss_kb: status::peak_rss_kb(),
            uptime_s: up as u64,
            blocks_per_s: self.verified_this_run as f64 / up,
            state_snapshot_verified: self.v.state.as_ref().map(|s| s.snapshot_verified),
            exec: self.v.exec.as_ref().map(|e| {
                let mut s = e.status();
                // the blocks the background replay recomputed and matched are fully verified too: the day view shows them green
                let mut runs: Vec<[u64; 2]> = s.matched_ranges.clone();
                merge_runs(&mut runs, &self.replay_runs());
                s.matched_ranges = subtract_runs(&runs, &self.replay_retracted());
                s.retracted_ranges = self.replay_retracted();
                s.plain = self.exec_plain();
                s
            }),
            exec_replay: self.replay_status(),
            tdh_tables: { let mut t = self.tdh.report(Instant::now()); if let Some(l) = self.derive_line() { t.plain = l; } t },
            rosters: self.v.feed.status(),
            needs_update: self.v.compat.needs_update,
            update_required: self.v.compat.update_required,
            verification_summary: self.verification_summary(),
            exec_catchup: self.exec_catchup(),
            unsupported: self.v.compat.headline(),
            compat: self.v.compat.clone(),
            bodies: self.bodies_report(),
        }
    }

    /// Write `light/status.json` and return the JSON text.
    pub fn write_status(&self) -> String {
        let j = serde_json::to_string_pretty(&self.status()).unwrap_or_default();
        let _ = write_atomic(&self.dir.join("status.json"), j.as_bytes());
        j
    }

    pub fn status_line(&self) -> String {
        let s = self.status();
        format!(
            "light: height={:?} head_is_tip={} justified={} finalized={} verified={} failures={} refused={} partial={} needs_update={} rss_mb={} {:.0} blocks/s",
            s.height,
            s.head_is_tip,
            s.justified_epoch,
            s.finalized_epoch,
            s.blocks_verified,
            s.verify_failures,
            s.hard_refusals,
            s.compat.partially_verified_blocks,
            s.needs_update,
            s.rss_kb.unwrap_or(0) / 1024,
            s.blocks_per_s
        )
    }
}

/// Offline repair for a node whose only verifier checkpoint is at a tip that lost a fork (nothing at or below the common block to go back to): replay the
/// canonical blocks `0..=to` of the chain export (`meme-node execute --data`'s folder) through a throw-away light node, with every check the live node runs,
/// and write the verifier state at `to` as `light/ring/<to>.json` of the watcher's light folder. The next start loads it as a branch-switch point; the node
/// then goes back to `to`, refetches the blocks above it from the network and verifies them again. No network, nothing of the live node is changed except the
/// new ring file. Refuses when the replayed header log is not a prefix of the live one (another chain). Returns the number of blocks replayed.
pub fn rebuild_ring_checkpoint(data: &Path, light: &Path, to: u64) -> Result<u64> {
    let root = light.parent().ok_or_else(|| anyhow::anyhow!("the light folder has no parent"))?.join("light-ring-tmp");
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(root.join("light"))?;
    for f in ["rosters.txt", "pubkeys.txt", super::rosters::SUPPLY_FILE] {
        if light.join(f).is_file() {
            fs::copy(light.join(f), root.join("light").join(f))?;
        }
    }
    let result = (|| -> Result<u64> {
        let mut node = LightNode::open(&root, NodeCfg { checkpoint_every: u64::MAX, ..Default::default() })?;
        let mut n = 0u64;
        crate::execute::for_each_canonical(data, to, |h, header, body| {
            let (m, raw) = BlockMessage::from_export(&header, &body).with_context(|| format!("block {h} of the export"))?;
            let rep = node.on_chain_block(&m, &raw);
            if !rep.accepted {
                anyhow::bail!("block {h} was not accepted by the verifier while rebuilding ({:?}{})", rep.failures.first().map(|f| f.check.clone()), rep.unsupported.as_ref().map(|u| format!(", {u}")).unwrap_or_default());
            }
            n += 1;
            if h % 5000 == 0 {
                eprintln!("[light-ring] verified up to {h}");
            }
            Ok(true)
        })?;
        let c = node.v.to_checkpoint(node.hdr_len).ok_or_else(|| anyhow::anyhow!("the verifier cannot checkpoint here"))?;
        anyhow::ensure!(c.height == to, "rebuilt to height {} not {to}", c.height);
        // the header log of the replay must be the first bytes of the live one
        let mine = fs::read(root.join("light/headers.log"))?;
        let live = fs::read(light.join("headers.log")).unwrap_or_default();
        let len = c.hdr_log_len as usize;
        anyhow::ensure!(mine.len() >= len && live.len() >= len && mine[..len] == live[..len], "the replayed header log is not the beginning of the live node's headers.log (another chain, or an incomplete log): not writing a ring file");
        let d = light.join("ring");
        fs::create_dir_all(&d)?;
        write_atomic(&d.join(format!("{to}.json")), &serde_json::to_vec(&c)?)?;
        Ok(n)
    })();
    let _ = fs::remove_dir_all(&root);
    result
}

#[cfg(test)]
mod keep_tests {
    use super::*;

    fn fresh(name: &str, keep_from: Option<u64>) -> (PathBuf, LightNode) {
        let d = std::env::temp_dir().join(format!("keep-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join("light").join("recent")).unwrap();
        let n = LightNode::open(&d, NodeCfg { keep_bodies_from: keep_from, ..Default::default() }).unwrap();
        (d, n)
    }
    fn put(d: &Path, n: &mut LightNode, h: u64) {
        let p = d.join("light").join("recent").join(format!("{h:012}-aabbccdd.bin"));
        fs::write(&p, vec![(h % 251) as u8; 500]).unwrap();
        n.recent.push_back((h, p));
    }

    #[test]
    fn pruning_keeps_the_contents_at_or_above_the_start_height_and_drops_the_rest() {
        let (d, mut n) = fresh("prune", Some(1_000));
        for h in 900..1_400 {
            put(&d, &mut n, h);
        }
        n.fin_height = Some(1_300);
        n.prune_recent(false);
        // below the start height: gone as before; the 64-block window above the finalized height minus 64 stays in recent/; the rest is in the segments
        for h in 900..1_000 {
            assert!(n.body_for(h).is_none(), "height {h} is below the start height and outside the window");
        }
        for h in 1_000..1_400 {
            assert_eq!(n.body_for(h), Some(vec![(h % 251) as u8; 500]), "height {h} must still be readable");
        }
        assert_eq!(n.recent.front().map(|x| x.0), Some(1_236), "the window is {} blocks below the finalized height", n.cfg.keep_bodies);
        assert!(n.bodies.contains(1_000) && n.bodies.contains(1_235) && !n.bodies.contains(1_236));
        let files = fs::read_dir(d.join("light").join("recent")).unwrap().count();
        assert_eq!(files, 164, "only the window is left as files");
        let r = n.bodies_report();
        assert_eq!((r.bodies_kept, r.first_height, r.last_height), (400, Some(1_000), Some(1_399)));
        assert_eq!(r.bytes_on_disk, n.bodies.totals().1 + 164 * 500, "size accounting: segment bytes plus the recent files");
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn with_the_setting_off_the_old_window_applies() {
        let (d, mut n) = fresh("off", None);
        for h in 900..1_400 {
            put(&d, &mut n, h);
        }
        n.fin_height = Some(1_300);
        n.prune_recent(true);
        assert!(n.body_for(1_235).is_none() && n.body_for(1_236).is_some());
        assert_eq!(n.bodies.totals(), (0, 0));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn the_per_file_layout_of_an_older_run_moves_into_segments_at_start_and_survives_a_restart() {
        let (d, mut n) = fresh("migrate", Some(1_000));
        for h in 1_000..1_200 {
            put(&d, &mut n, h);
        }
        n.fin_height = Some(1_150);
        let v: Vec<u64> = n.recent.iter().map(|x| x.0).collect();
        assert_eq!(v.len(), 200);
        n.prune_recent(true);
        assert!(n.bodies.contains(1_000) && n.bodies.contains(1_085) && !n.bodies.contains(1_086), "heights below fin-64 = 1086 move");
        drop(n);
        // a new run reads the segments and the remaining files, and finds every block
        let mut n2 = LightNode::open(&d, NodeCfg { keep_bodies_from: Some(1_000), ..Default::default() }).unwrap();
        for h in 1_000..1_200 {
            assert_eq!(n2.body_for(h), Some(vec![(h % 251) as u8; 500]), "height {h}");
        }
        let _ = fs::remove_dir_all(&d);
    }
}
