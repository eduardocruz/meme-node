//! Executor-verified level of the Meme Watcher (docs/LIGHT-MODE.md, "Executor-verified level"): for every block the light verifier accepts, run the
//! executor (`state_predict::predict_tx`, the code behind `meme-node execute`) over a trusted pre-state, apply the predicted writes to an on-disk store
//! and compare the resulting `StateCommitment` with the header's `state_root`.
//!
//! This is a separate claim from the verifier's other checks: it says "the header's state root was re-derived from the previous state and the body",
//! it says nothing about signatures, proposers, FFG or votes, and it never changes what the verifier accepts or refuses (a block is accepted or refused
//! on the hard checks alone). Opt in only: without an executor directory the verifier behaves exactly as before.
//!
//! Trusted pre-state: the directory written by `meme-node execute --save-resume` (an on-disk store at height N plus `exec-resume.json`: the
//! Beside accumulators, the day rosters and key weights, and the root of block N). The watcher copies it into `<data-dir>/light/exec/` and advances
//! the copy; the seed is never touched. The store may contain identity-phase records (rule 6, 43511+), so it stays on the machine that made it.
//!
//! Fail closed, per block:
//! * `Match`: the executed state root equals the header's.
//! * `Mismatch`: executed and different (or the executed resources / results root differ from the header's). The store is then no longer a
//!   state of the chain: the executor halts for good (a marker file keeps a restart from reusing the store).
//! * `Skip`: not executed, with the reason. Every reason that is not "before the pre-state" halts the executor, because a block that was not
//!   executed leaves the store one block behind: a later block can then no longer be compared. Halting never marks anything as verified.
//!
//! What can stop it (`unsupported` skips, reported as partially verified): a header rule above 6, the rule-6 identity import window (43511..=43647,
//! needs the export's state log), a TDH weights table missing for a day the block applies, any transaction the executor does not model (every
//! op but BalanceTransfer from a bare secp256k1 wallet to an address, failure paths), a vote whose key weights are unknown, and every panic or error
//! inside the executor.
use crate::beside::ListAcc;
use crate::body::parse_body;
use crate::diskstate::{read_gz, snapshot_records, DiskCfg, DiskState};
use crate::day_roll::WalletLeaves;
use crate::execute::{fold_beside, missing_tdh_day, tx_header_check, DiskView, Resume, RESUME_FILE};
use crate::hash::{B32, NETWORK_ID};
use crate::header::Header;
use crate::predict_sys::TdhTables;
use crate::state::{commitment, listacc_root, parse_schedule, schedule_root, SchedEntry, Words, GENESIS_MS, SLOT_MS};
use crate::state_predict::{derive_roster_next, predict_tx, Ctx, DayW};
use crate::statestore::{Op, StateStore};
use crate::tx_exec::{InvalidTx, Unsupported};
use anyhow::{anyhow, bail, Result};
use serde::Serialize;
use std::collections::{BTreeMap, VecDeque};
use std::path::{Path, PathBuf};

/// Highest header rule the executor models: the schedule of `execute::known_schedule` has the real entries of rules 6 to 10, and the forward executor
/// (`state_predict::predict_tx`, `day_roll`, `exec/*`) is the one `meme-node execute` runs (rule 6 offline to 43875, rules 7 and 8 reproduced on the Mac
/// through 49194; rule 9 is modelled like rule 8 by the executor, `tx_exec` rule versions 6..=10 (rule 10 is rule 9 plus the v10 params; 0x113 / 0x114 are named gaps), docs/EXECUTOR.md). A block of a higher rule halts it. What the executor cannot do inside a rule it reports itself (`Unsupported`,
/// missing TDH table or wallet leaves), and the block then stays partially verified with that reason.
pub const EXEC_RULE: u32 = 10;
/// Snapshots kept for re-anchoring (`<home>/kept-snapshots/<height>/`), and how many blocks apart they are taken.
pub const KEEP_MAX: usize = 6;
pub const KEEP_EVERY: u64 = 2880;
/// Files of a kept snapshot: the `6529STATE1` state (gzip) and `exec-resume.json` (Beside accumulators, rosters, root of the snapshot's block).
pub const KEPT_STATE: &str = "state.snap.gz";
/// The rule-6 identity import (`predict_import`) needs the export's state log; without it the executor cannot run these blocks.
pub const IMPORT_RANGE: (u64, u64) = (43511, 43647);
/// Marker written next to the store when a block did not match: the store is not a chain state any more.
pub const DIVERGED_FILE: &str = "exec-diverged.json";
const RECENT: usize = 16;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExecOutcome {
    /// The executed state root equals the header's.
    Match,
    /// Executed, and the root (or the transaction results) differ from the header's.
    Mismatch(String),
    /// Not executed. `unsupported`: the executor lacks a rule, an op or data (the block counts as partially verified).
    Skip { why: String, unsupported: bool },
}

#[derive(Serialize, Clone, Debug)]
pub struct ExecRecent {
    pub height: u64,
    /// `match`, `mismatch` or `skip`.
    pub result: &'static str,
    pub why: String,
}

/// What `/api/status` shows under `light.exec` (only when the executor level is on).
#[derive(Serialize, Clone, Debug)]
pub struct ExecStatus {
    /// Always `state_root_reexecuted`: this block of the status is about the executor only, never about signatures, proposers, FFG or votes.
    pub level: &'static str,
    /// `tracking` (every block since the pre-state matched), `waiting` (blocks still below the pre-state), `mismatch` or `halted`.
    pub state: &'static str,
    pub pre_state_height: u64,
    /// Highest height whose state root was re-executed and matched, in an unbroken run from the pre-state. None until the first match.
    pub reexecuted_height: Option<u64>,
    pub matched: u64,
    pub mismatched: u64,
    pub skipped: u64,
    pub tx_blocks_matched: u64,
    pub halted: Option<String>,
    pub first_mismatch: Option<ExecRecent>,
    pub recent: Vec<ExecRecent>,
    pub persist_error: Option<String>,
}

/// A kept snapshot: `<kept>/<height>/{state.snap.gz, exec-resume.json}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Kept {
    pub height: u64,
    pub dir: PathBuf,
}

/// The complete kept snapshots of a directory, by height. A directory without both files (an interrupted write, a `.tmp`) is not listed.
pub fn list_kept(kept: &Path) -> Vec<Kept> {
    let mut v: Vec<Kept> = std::fs::read_dir(kept)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let dir = e.path();
            let height = e.file_name().to_str()?.parse::<u64>().ok()?;
            (dir.join(KEPT_STATE).is_file() && dir.join(RESUME_FILE).is_file()).then_some(Kept { height, dir })
        })
        .collect();
    v.sort_by_key(|k| k.height);
    v
}

/// How the watcher picks the snapshot to start the forward run from: the highest one at or below `at_most` (the verifier's tip). Blocks of the chain
/// before its height are not executed (stay at the level without state recomputation); None when no snapshot qualifies.
pub fn pick_kept(list: &[Kept], at_most: u64) -> Option<Kept> {
    list.iter().filter(|k| k.height <= at_most).max_by_key(|k| k.height).cloned()
}

pub struct ExecCheck {
    dir: PathBuf,
    disk: DiskState,
    height: u64,
    last_root: B32,
    th: ListAcc,
    td: ListAcc,
    b32: B32,
    rosters: BTreeMap<u64, Vec<B32>>,
    dw: BTreeMap<u64, DayW>,
    parent_slot: Option<u64>,
    sched: Vec<SchedEntry>,
    tdh: TdhTables,
    leaves: WalletLeaves,
    tdh_dirs: Vec<PathBuf>,
    last_kept: u64,
    /// While set, live blocks are skipped (not halting) with this reason: the executor is being brought up to the tip with blocks fetched from peers.
    pause: Option<String>,
    halt_day: Option<u32>,
    halted: Option<String>,
    st: ExecStatus,
    recent: VecDeque<ExecRecent>,
}

fn copy_dir(from: &Path, to: &Path) -> Result<()> {
    std::fs::create_dir_all(to)?;
    for e in std::fs::read_dir(from)? {
        let e = e?;
        let (src, dst) = (e.path(), to.join(e.file_name()));
        if e.file_type()?.is_dir() {
            copy_dir(&src, &dst)?;
        } else if e.file_name() != "LOCK" {
            std::fs::copy(&src, &dst)?;
        }
    }
    Ok(())
}

/// The rule schedule through rule 8: the same function `execute::run` uses (`execute::known_schedule`), so the models live in one place.
fn schedule_with_rule6() -> Result<Vec<SchedEntry>> {
    Ok(crate::execute::known_schedule(&parse_schedule(include_bytes!("../../testdata/state-full/schedule-v1-v5.bin"))?, 9))
}

impl ExecCheck {
    /// `work` is the watcher's own executor directory (`<data-dir>/light/exec`). If it holds no store yet it is seeded by copying `seed` (the
    /// directory of `meme-node execute --save-resume`); the seed itself is only read. `tdh_dirs`: where `tdh-account-weights[-all]-<day>.json` tables are looked up.
    pub fn open(work: &Path, seed: Option<&Path>, tdh_dirs: Vec<PathBuf>) -> Result<ExecCheck> {
        if let Ok(b) = std::fs::read_to_string(work.join(DIVERGED_FILE)) {
            bail!("the executor store in {} stopped matching the chain earlier ({}); delete the directory to reseed it from a fresh `meme-node execute --save-resume` run", work.display(), b.trim());
        }
        if !work.join(RESUME_FILE).exists() {
            let seed = seed.ok_or_else(|| anyhow!("no executor store in {} and no seed directory given", work.display()))?;
            if !seed.join(RESUME_FILE).exists() {
                bail!("{} has no {RESUME_FILE}: write it with `meme-node execute --save-resume`", seed.display());
            }
            if seed.canonicalize().ok() == work.canonicalize().ok() {
                bail!("the seed and the working directory are the same directory");
            }
            // the resume record goes last: a copy that was interrupted has no record, so the next start copies again
            std::fs::create_dir_all(work)?;
            for e in std::fs::read_dir(work)? {
                let p = e?.path();
                if p.is_file() {
                    std::fs::remove_file(&p)?;
                }
            }
            copy_dir(seed, work)?;
        }
        Self::from_dir(work, tdh_dirs)
    }

    fn from_dir(work: &Path, tdh_dirs: Vec<PathBuf>) -> Result<ExecCheck> {
        let r = Resume::load(work)?;
        let cfg = DiskCfg { mem_limit: 8 << 20, cache_bytes: 8 << 20, max_segs: 4, fsync: false, trie_cache_bytes: 8 << 20 };
        let disk = DiskState::open(work, cfg)?;
        if disk.seq() != r.height {
            bail!("executor store in {} is at seq {} but {RESUME_FILE} says height {} (interrupted write): delete the directory to reseed it", work.display(), disk.seq(), r.height);
        }
        let tdh = TdhTables::load(&tdh_dirs)?;
        let leaves = WalletLeaves::load(&tdh_dirs).unwrap_or_default();
        let st = ExecStatus { level: "state_root_reexecuted", state: "waiting", pre_state_height: r.height, reexecuted_height: None, matched: 0, mismatched: 0, skipped: 0, tx_blocks_matched: 0, halted: None, first_mismatch: None, recent: vec![], persist_error: None };
        Ok(ExecCheck { dir: work.to_path_buf(), disk, height: r.height, last_root: r.block_root, th: r.th, td: r.td, b32: r.b32, rosters: r.rosters, dw: r.dw, parent_slot: r.parent_slot, sched: schedule_with_rule6()?, tdh, leaves, tdh_dirs, last_kept: r.height, pause: None, halt_day: None, halted: None, st, recent: VecDeque::new() })
    }

    /// Seed `work` (which must hold no store) from the kept snapshot with the highest height that is `<= at_most` (the verifier's tip, so the blocks after it
    /// can still be fed), and open it. Errors say why there is none; the caller then stays at the level without the executor.
    pub fn open_from_kept(work: &Path, kept: &Path, at_most: u64, tdh_dirs: Vec<PathBuf>) -> Result<ExecCheck> {
        if let Ok(b) = std::fs::read_to_string(work.join(DIVERGED_FILE)) {
            bail!("the executor store in {} stopped matching the chain earlier ({}); delete the directory to reseed it", work.display(), b.trim());
        }
        if work.join(RESUME_FILE).exists() {
            return Self::from_dir(work, tdh_dirs);
        }
        let list = list_kept(kept);
        let Some(pick) = pick_kept(&list, at_most) else {
            bail!("no kept snapshot at or below height {at_most} in {} ({} kept)", kept.display(), list.len());
        };
        std::fs::create_dir_all(work)?;
        for e in std::fs::read_dir(work)? {
            let p = e?.path();
            if p.is_file() {
                std::fs::remove_file(&p)?;
            }
        }
        let r = Resume::load(&pick.dir)?;
        if r.height != pick.height {
            bail!("kept snapshot {} says height {}", pick.dir.display(), r.height);
        }
        let raw = read_gz(&pick.dir.join(KEPT_STATE))?;
        let (seq, mut it) = snapshot_records(&raw)?;
        if seq != pick.height {
            bail!("kept snapshot {} holds state at height {seq}", pick.dir.display());
        }
        let cfg = DiskCfg { mem_limit: 8 << 20, cache_bytes: 8 << 20, max_segs: 4, fsync: false, trie_cache_bytes: 8 << 20 };
        let mut disk = DiskState::open(work, cfg)?;
        disk.load_snapshot(seq, &mut it)?;
        drop(raw);
        disk.checkpoint()?;
        drop(disk);
        // the resume record goes last: an interrupted seeding has none, so the next start seeds again
        r.save(work)?;
        Self::from_dir(work, tdh_dirs)
    }

    /// Write the executor's current state as a kept snapshot (`<kept>/<height>/`) when `KEEP_EVERY` blocks have matched since the last one, and prune to `KEEP_MAX`.
    /// Only a store that matched up to its height (not halted, not diverged) is ever kept. Returns the height kept, if any.
    pub fn keep_snapshot_if_due(&mut self, kept: &Path) -> Result<Option<u64>> {
        if self.halted.is_some() || self.st.mismatched > 0 || self.st.reexecuted_height != Some(self.height) || self.height < self.last_kept + KEEP_EVERY {
            return Ok(None);
        }
        self.keep_snapshot(kept).map(Some)
    }

    pub fn keep_snapshot(&mut self, kept: &Path) -> Result<u64> {
        use std::io::Write;
        self.disk.checkpoint()?;
        let dir = kept.join(self.height.to_string());
        let tmp = kept.join(format!("{}.tmp", self.height));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp)?;
        let n = self.disk.range(&[], None)?.count() as u64;
        let mut w = flate2::write::GzEncoder::new(std::io::BufWriter::new(std::fs::File::create(tmp.join(KEPT_STATE))?), flate2::Compression::new(1));
        w.write_all(b"6529STATE1")?;
        w.write_all(&self.height.to_be_bytes())?;
        w.write_all(&n.to_be_bytes())?;
        for kv in self.disk.range(&[], None)? {
            let (k, v) = kv?;
            w.write_all(&(k.len() as u32).to_be_bytes())?;
            w.write_all(&k)?;
            w.write_all(&(v.len() as u32).to_be_bytes())?;
            w.write_all(&v)?;
        }
        w.finish()?.flush()?;
        Resume { height: self.height, block_root: self.last_root, state_root: [0; 32], th: self.th.clone(), td: self.td.clone(), b32: self.b32, rosters: self.rosters.clone(), dw: self.dw.clone(), parent_slot: self.parent_slot }.save(&tmp)?;
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::rename(&tmp, &dir)?;
        self.last_kept = self.height;
        let all = list_kept(kept);
        for old in all.iter().take(all.len().saturating_sub(KEEP_MAX)) {
            let _ = std::fs::remove_dir_all(&old.dir);
        }
        Ok(self.height)
    }

    /// Height of the last block the store has executed (the pre-state height until the first block).
    pub fn height(&self) -> u64 {
        self.height
    }

    pub fn last_root(&self) -> B32 {
        self.last_root
    }

    pub fn parent_slot(&self) -> Option<u64> {
        self.parent_slot
    }

    pub fn set_pause(&mut self, why: Option<String>) {
        self.pause = why;
    }

    /// Execute a block that was fetched to catch up, even while live blocks are paused.
    pub fn catch_up_block(&mut self, h: &Header, root: &B32, body: &[u8]) -> ExecOutcome {
        let p = self.pause.take();
        let o = self.on_block(h, root, body);
        self.pause = p;
        o
    }

    /// A halt for missing TDH weights ends when the table is there. Reloads the tables and wallet leaves; true when the executor was un-halted
    /// (its store is exactly where it stopped: the block that could not run was never applied). Never un-halts a diverged store.
    pub fn clear_halt_if_data(&mut self) -> bool {
        let (Some(day), Some(_)) = (self.halt_day, self.halted.as_ref()) else { return false };
        if self.dir.join(DIVERGED_FILE).exists() {
            return false;
        }
        if let Ok(t) = TdhTables::load(&self.tdh_dirs) {
            self.tdh = t;
        }
        if let Ok(l) = WalletLeaves::load(&self.tdh_dirs) {
            self.leaves = l;
        }
        if self.tdh.has_day(day) {
            self.halted = None;
            self.halt_day = None;
            true
        } else {
            false
        }
    }

    pub fn halted(&self) -> Option<&str> {
        self.halted.as_deref()
    }

    pub fn status(&self) -> ExecStatus {
        let mut s = self.st.clone();
        s.recent = self.recent.iter().cloned().collect();
        s.halted = self.halted.clone();
        s.state = if s.mismatched > 0 {
            "mismatch"
        } else if self.halted.is_some() {
            "halted"
        } else if s.matched > 0 {
            "tracking"
        } else {
            "waiting"
        };
        s
    }

    pub fn checkpoint(&mut self) -> Result<()> {
        self.disk.checkpoint()
    }

    fn record(&mut self, h: u64, o: &ExecOutcome) {
        let (result, why) = match o {
            ExecOutcome::Match => ("match", String::new()),
            ExecOutcome::Mismatch(w) => ("mismatch", w.clone()),
            ExecOutcome::Skip { why, .. } => ("skip", why.clone()),
        };
        match o {
            ExecOutcome::Match => {
                self.st.matched += 1;
                self.st.reexecuted_height = Some(h);
            }
            ExecOutcome::Mismatch(_) => self.st.mismatched += 1,
            ExecOutcome::Skip { .. } => self.st.skipped += 1,
        }
        let r = ExecRecent { height: h, result, why };
        if matches!(o, ExecOutcome::Mismatch(_)) && self.st.first_mismatch.is_none() {
            self.st.first_mismatch = Some(r.clone());
        }
        if self.recent.len() >= RECENT {
            self.recent.pop_front();
        }
        self.recent.push_back(r);
    }

    fn halt(&mut self, why: String, unsupported: bool) -> ExecOutcome {
        self.halted = Some(why.clone());
        ExecOutcome::Skip { why, unsupported }
    }

    /// The store has applied block `height` but no root was compared: halt, and mark the store so that a restart does not trust it.
    fn abandon(&mut self, height: u64, why: String) -> ExecOutcome {
        let _ = std::fs::write(self.dir.join(DIVERGED_FILE), format!("height {height} {why}\n"));
        self.halt(format!("unsupported: {why}"), true)
    }

    /// Run one accepted block, in chain order. Never panics: a panic inside the executor halts it (the store may be half-written).
    pub fn on_block(&mut self, h: &Header, root: &B32, body: &[u8]) -> ExecOutcome {
        let o = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.step(h, root, body))) {
            Ok(o) => o,
            Err(p) => {
                let msg = p.downcast_ref::<&str>().map(|s| s.to_string()).or_else(|| p.downcast_ref::<String>().cloned()).unwrap_or_else(|| "unknown".into());
                self.halt(format!("unsupported: internal error in the executor at block {} ({msg}); the store may be half-written", h.height), true)
            }
        };
        self.record(h.height, &o);
        o
    }

    fn step(&mut self, h: &Header, root: &B32, body: &[u8]) -> ExecOutcome {
        if let Some(w) = &self.pause {
            return ExecOutcome::Skip { why: w.clone(), unsupported: false };
        }
        if let Some(w) = &self.halted {
            return ExecOutcome::Skip { why: format!("executor halted: {w}"), unsupported: false };
        }
        if h.height <= self.height {
            return ExecOutcome::Skip { why: format!("at or below the executor's pre-state (height {})", self.height), unsupported: false };
        }
        if h.height != self.height + 1 {
            return self.halt(format!("gap: the executor is at height {}, block {} arrived; the blocks in between were not executed (run `meme-node execute --save-resume` over them and reseed)", self.height, h.height), false);
        }
        if h.parent != self.last_root {
            return self.halt(format!("the pre-state is not on this chain: block {} does not build on the block {} the executor stopped at", h.height, self.height), false);
        }
        if h.rule > EXEC_RULE {
            return self.halt(format!("unsupported: header rule {} (the executor models rules up to {EXEC_RULE})", h.rule), true);
        }
        if (IMPORT_RANGE.0..=IMPORT_RANGE.1).contains(&h.height) {
            return self.halt(format!("unsupported: block {} is in the rule-6 identity import ({}..={}), which needs the export's state log (local-only data)", h.height, IMPORT_RANGE.0, IMPORT_RANGE.1), true);
        }
        let parsed = match parse_body(body) {
            Ok(b) => b,
            Err(e) => return self.halt(format!("unsupported: body not readable by the executor: {e:#}"), true),
        };
        if let Some(day) = missing_tdh_day(&parsed, &self.tdh) {
            // a table may have been dropped into the directory since: look again before giving up
            if let Ok(t) = TdhTables::load(&self.tdh_dirs) {
                self.tdh = t;
            }
            if let Ok(l) = WalletLeaves::load(&self.tdh_dirs) {
                self.leaves = l;
            }
            if missing_tdh_day(&parsed, &self.tdh).is_some() {
                self.halt_day = Some(day);
                return self.halt(format!("unsupported: no data: TDH weights of day {day} (tdh-account-weights[-all]-{day}.json): the state of this block cannot be recomputed until that table is added"), true);
            }
        }
        let predicted = {
            let view = DiskView(&self.disk);
            let cx = Ctx { rosters: &self.rosters, dw: &self.dw, parent_slot: self.parent_slot, tdh: Some(&self.tdh), seq: Some(h.height), import: None, fee_cover: Default::default(), guess: Default::default(), leaves: Some(&self.leaves) };
            predict_tx(body, &view, &cx)
        };
        let (ops, txr): (Vec<Op>, _) = match predicted {
            Ok(x) => x,
            Err(e) => {
                let why = e.chain().find_map(|c| c.downcast_ref::<Unsupported>().map(|u| u.to_string()).or_else(|| c.downcast_ref::<InvalidTx>().map(|u| u.to_string()))).unwrap_or_else(|| format!("{e:#}"));
                return self.halt(format!("unsupported: {why}"), true);
            }
        };
        if let Some(d) = tx_header_check(h.height, h, txr.as_ref()) {
            let why = format!("{}: executed {:?}, header {:?}", d.kind, d.predicted, d.real);
            self.halted = Some(why.clone());
            return ExecOutcome::Mismatch(why);
        }
        if let Err(e) = self.disk.apply_commit(h.height, &ops) {
            return self.halt(format!("store error: {e:#}"), false);
        }
        self.parent_slot = Some(h.slot);
        // roster(D+1), written by the 22:00 fix of this block, is rebuilt from the new state
        for (k, v) in &ops {
            if k.len() == 6 && k[0] == 0x0c && k[1] == 0x17 && v.is_some() {
                let d = u32::from_be_bytes(k[2..6].try_into().unwrap()) as u64;
                if let (false, Some(prev)) = (self.rosters.contains_key(&d), self.rosters.get(&(d - 1))) {
                    let (ids, w) = derive_roster_next(&DiskView(&self.disk), prev, GENESIS_MS + h.slot * SLOT_MS);
                    self.rosters.insert(d, ids);
                    self.dw.insert(d, w);
                }
            }
        }
        // from here the store has moved past the last matched block: whatever follows that is not a Match leaves it unusable (marker file)
        if let Err(e) = fold_beside(&mut self.th, &mut self.td, &mut self.b32, h.height, &parsed) {
            return self.abandon(h.height, format!("store advanced but the Beside accumulators could not be extended: {e:#}"));
        }
        let computed = match self.commitment_of(h) {
            Ok(c) => c,
            Err(e) => return self.abandon(h.height, format!("store advanced but the state root is not computable: {e:#}")),
        };
        if computed != h.state_root {
            let why = format!("state root: executed {} header {}", hex::encode(computed), hex::encode(h.state_root));
            self.halted = Some(why.clone());
            let _ = std::fs::write(self.dir.join(DIVERGED_FILE), format!("height {} {}\n", h.height, why));
            return ExecOutcome::Mismatch(why);
        }
        self.height = h.height;
        self.last_root = *root;
        self.st.tx_blocks_matched += txr.is_some() as u64;
        // the store is at `height` and so is the record: written after every matched block (a crash in between is caught at the next start)
        let rec = Resume { height: h.height, block_root: *root, state_root: h.state_root, th: self.th.clone(), td: self.td.clone(), b32: self.b32, rosters: self.rosters.clone(), dw: self.dw.clone(), parent_slot: self.parent_slot };
        if let Err(e) = rec.save(&self.dir) {
            self.st.persist_error = Some(format!("{e:#}"));
        }
        ExecOutcome::Match
    }

    fn commitment_of(&self, h: &Header) -> Result<B32> {
        let ((t1, _), (t2, _)) = self.disk.roots()?;
        let slot_start_ms = GENESIS_MS + SLOT_MS * h.slot;
        let day = (slot_start_ms / 86_400_000) as u32;
        let roster = |d: u32| -> Option<B32> { self.disk.get(&[&[0x0c, 0x17][..], &d.to_be_bytes()].concat()).ok().flatten().and_then(|v| v.get(4..36).and_then(|x| x.try_into().ok())) };
        let (rd, rd1, nd) = match (roster(day), roster(day + 1)) {
            (Some(r), Some(r1)) => (r, r1, ((day as u64 + 1) * 86_400_000 - GENESIS_MS) / SLOT_MS),
            (Some(r), None) => (r, [0; 32], 0),
            (None, _) => return Err(anyhow!("no roster record for day {day}")),
        };
        let rule = self.sched.iter().filter(|e| e.a <= h.slot).map(|e| e.version).max().unwrap_or(1);
        let w = Words {
            r: NETWORK_ID,
            tree1: t1,
            tree2: t2,
            b80: self.b32,
            tdh: listacc_root("6529.TdhCycleAcc.v1", self.td.count, &self.td.peaks),
            roster_d: rd,
            roster_d1: rd1,
            txh: listacc_root("6529.TxHistory.v2", self.th.count, &self.th.peaks),
            sched: schedule_root(&self.sched, h.slot),
            height: h.height,
            slot_start_ms,
            epoch: h.slot / 8,
            next_day_slot: nd,
            rule,
        };
        Ok(commitment(&w))
    }
}
