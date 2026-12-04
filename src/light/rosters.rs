//! Day rosters derived by rule from the blocks the Meme Watcher verifies (`replay::ChainState`, the streaming form of the roster replay that
//! `meme-node verify-all` runs over the archive). Every accepted block is fed in, in chain order; at the 22:00 line of each UTC day the roster of
//! the next day is built from the genesis roster file, the section-4 key grants and rejoins, the vote credit that keeps keys active, the lease
//! pass and the TDH weights of the applied day.
//!
//! What a live node must still bring in from outside the chain is exactly one thing: the **TDH weight table of each day the chain applies**
//! (account address -> identity final TDH). Days 20764..20785 are bundled; later days are read from `<data-dir>/light/tdh-weights.txt`
//! (lines `day wallet weight`, same shape as `testdata/consensus/account-weights.txt`; `docs/LIGHT-MODE.md` says how to produce it). When the
//! table of a day is not there yet the feed does not guess: blocks queue (bounded, persisted) and the roster of that day is built the moment
//! the file has the day; until then the checks that need the roster are counted Skips.
//!
//! A derived roster is **used only after the chain confirms it**: the votes of a day name the root of the roster they were cast under
//! (vote field x). The roster is usable once every x seen for that day equals the root of the derived roster (its keys, weights and the
//! first / active flags are all in that root), and is withdrawn if any other x shows up. Nothing is a Pass on a roster the chain did not confirm.
use crate::hash::*;
use crate::replay::{ChainSnap, ChainState, MissingTdh, RosterEntry, RosterEvent};
use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::path::Path;
use std::time::SystemTime;

/// Name of the supplied TDH weight file inside `<data-dir>/light/`.
pub const SUPPLY_FILE: &str = "tdh-weights.txt";
/// Queued blocks (bytes, in memory and in `roster-queue.jsonl`) while a TDH table is missing. About 5 MB per UTC day on the archive's vote density.
const QUEUE_CAP_BYTES: usize = 48 << 20;
const DAYS_KEPT: usize = 4;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DayState {
    /// Derived, no vote of the day seen yet.
    Unconfirmed,
    /// Every vote field x seen for the day equals the derived roster root.
    Confirmed,
    /// A vote names another roster root: the derivation does not reproduce the chain's roster.
    Mismatch,
}

/// A derived day roster, usable only while its state is `Confirmed`.
#[derive(Clone, Debug)]
pub struct DayRoster {
    pub keys: Vec<B32>,
    pub weights: BTreeMap<B32, u64>,
    pub owners: BTreeMap<B32, [u8; 20]>,
    /// Weight of the keys that count as active (voted within the last day, not first-day keys), 0 for the others.
    pub active: BTreeMap<B32, u64>,
    pub root: B32,
    pub state: DayState,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct FeedStatus {
    /// `active`, `unavailable` (cannot derive: see `reason`) or `dead` (derivation stopped by an error).
    pub state: String,
    pub reason: Option<String>,
    pub built_days: Vec<u32>,
    pub confirmed_days: Vec<u32>,
    pub unconfirmed_days: Vec<u32>,
    pub mismatch_days: Vec<u32>,
    pub applied_tdh_day: Option<u32>,
    pub tdh_days: Option<(u32, u32)>,
    /// The roster of this day is due and waits for the TDH table of `waiting_for_tdh_day`.
    pub due_day: Option<u32>,
    pub waiting_for_tdh_day: Option<u32>,
    pub queued_blocks: usize,
    pub queued_kb: usize,
}

#[derive(Serialize, Deserialize)]
struct FeedSnap {
    chain: ChainSnap,
    /// Derived-roster states are recomputed from the chain snapshot; only the mismatch notes need to persist (a withdrawn day stays withdrawn).
    withdrawn: Vec<u32>,
}

enum Mode {
    Active,
    Unavailable(String),
    Dead(String),
}

pub struct RosterFeed {
    cs: Option<ChainState>,
    mode: Mode,
    queue: VecDeque<RosterEvent>,
    queue_bytes: usize,
    days: BTreeMap<u32, DayRoster>,
    withdrawn: Vec<u32>,
    /// Bumps whenever a day becomes usable or stops being usable (the verifier drops its caches).
    version: u64,
    /// Log lines for the node (new roster, mismatch, table arrived, ...).
    log: Vec<String>,
    /// Days that became Confirmed since the last [`RosterFeed::take_confirmed`].
    newly_confirmed: Vec<u32>,
    supply_stamp: Option<(SystemTime, u64)>,
    leaf_stamp: Option<Vec<(u32, bool, (SystemTime, u64))>>,
    since_prune: u32,
    /// TDH days the feed started with (verified against the chain); the supply file does not replace them.
    fixed_days: Vec<u32>,
}

pub fn bundled_tables() -> Result<HashMap<u32, HashMap<String, u64>>> {
    let mut out: HashMap<u32, HashMap<String, u64>> = HashMap::new();
    let j: serde_json::Value = serde_json::from_str(include_str!("../../testdata/archive/tdh-account-weights-20764-20784.json"))?;
    for (d, m) in j.as_object().ok_or_else(|| anyhow!("bundled TDH table is not an object"))? {
        let mut mm = HashMap::new();
        for (a, w) in m.as_object().ok_or_else(|| anyhow!("bad TDH day map"))? {
            mm.insert(a.clone(), w.as_u64().ok_or_else(|| anyhow!("TDH weight is not an integer"))?);
        }
        out.insert(d.parse()?, mm);
    }
    let j: serde_json::Value = serde_json::from_str(include_str!("../../testdata/consensus/tdh-account-weights-20785.json"))?;
    let mut mm = HashMap::new();
    for (a, w) in j["weights"].as_object().ok_or_else(|| anyhow!("bundled 20785 TDH table has no weights"))? {
        mm.insert(a.clone(), w.as_u64().ok_or_else(|| anyhow!("TDH weight is not an integer"))?);
    }
    out.insert(j["day"].as_u64().ok_or_else(|| anyhow!("no day in the 20785 table"))? as u32, mm);
    Ok(out)
}

/// `day wallet weight` lines (`#` comments), wallet as 40 hex digits with or without `0x`.
pub fn parse_supply(text: &str) -> Result<HashMap<u32, HashMap<String, u64>>> {
    let mut out: HashMap<u32, HashMap<String, u64>> = HashMap::new();
    for (i, l) in text.lines().enumerate() {
        let l = l.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.len() != 3 {
            return Err(anyhow!("{SUPPLY_FILE} line {}: expected `day wallet weight`", i + 1));
        }
        let day: u32 = f[0].parse().with_context(|| format!("{SUPPLY_FILE} line {}: day", i + 1))?;
        let w = f[1].trim_start_matches("0x").to_ascii_lowercase();
        if w.len() != 40 || !w.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(anyhow!("{SUPPLY_FILE} line {}: wallet is not 20 bytes of hex", i + 1));
        }
        let wt: u64 = f[2].parse().with_context(|| format!("{SUPPLY_FILE} line {}: weight", i + 1))?;
        out.entry(day).or_default().insert(format!("0x{w}"), wt);
    }
    Ok(out)
}

fn day_roster(entries: Vec<RosterEntry>, root: B32) -> DayRoster {
    let mut r = DayRoster { keys: vec![], weights: BTreeMap::new(), owners: BTreeMap::new(), active: BTreeMap::new(), root, state: DayState::Unconfirmed };
    for e in entries {
        r.keys.push(e.key_id);
        r.weights.insert(e.key_id, e.weight);
        r.owners.insert(e.key_id, e.account);
        r.active.insert(e.key_id, if e.active { e.weight } else { 0 });
    }
    r.keys.sort();
    r
}

impl RosterFeed {
    /// A feed that starts at the genesis block (the first block fed must be height 0), with the bundled TDH tables of days 20764..20785.
    pub fn new(a0: B32) -> Result<Self> {
        Self::with_tables(a0, bundled_tables()?)
    }

    /// Same with the given tables (tests drop a day to exercise the wait for a table). The days given are the "bundled" days:
    /// the supply file cannot replace them.
    pub fn with_tables(a0: B32, tables: HashMap<u32, HashMap<String, u64>>) -> Result<Self> {
        let have: Vec<u32> = tables.keys().copied().collect();
        let cs = ChainState::new_live(include_bytes!("../../testdata/genesis/roster"), a0, tables)?;
        let mut f = Self::with(Some(cs), Mode::Active);
        f.fixed_days = have;
        Ok(f)
    }

    /// A feed that cannot derive anything (a checkpoint without roster state: the chain history it needs was not seen).
    pub fn unavailable(_a0: B32, why: &str) -> Self {
        Self::with(None, Mode::Unavailable(why.to_string()))
    }

    fn with(cs: Option<ChainState>, mode: Mode) -> Self {
        RosterFeed { cs, mode, queue: VecDeque::new(), queue_bytes: 0, days: BTreeMap::new(), withdrawn: vec![], version: 0, log: vec![], newly_confirmed: vec![], supply_stamp: None, leaf_stamp: None, since_prune: 0, fixed_days: (20764..=20785).collect() }
    }

    pub fn version(&self) -> u64 {
        self.version
    }
    pub fn drain_log(&mut self) -> Vec<String> {
        std::mem::take(&mut self.log)
    }
    pub fn take_confirmed(&mut self) -> Vec<u32> {
        std::mem::take(&mut self.newly_confirmed)
    }
    /// Why the feed is off, when it is (for the checkpoint).
    pub fn off_reason(&self) -> Option<String> {
        match &self.mode {
            Mode::Active => None,
            Mode::Unavailable(w) | Mode::Dead(w) => Some(w.clone()),
        }
    }
    pub fn is_blocked(&self) -> bool {
        self.cs.as_ref().is_some_and(|c| c.due_day().is_some())
    }

    /// The derived roster of `day`, only when the chain confirmed it.
    pub fn roster(&self, day: u64) -> Option<&DayRoster> {
        self.days.get(&(day as u32)).filter(|r| r.state == DayState::Confirmed)
    }

    /// Every roster the chain confirmed (day, roster): the exact day rosters and key weights the verifier itself votes with.
    pub fn confirmed(&self) -> impl Iterator<Item = (u32, &DayRoster)> {
        self.days.iter().filter(|(_, r)| r.state == DayState::Confirmed).map(|(d, r)| (*d, r))
    }

    /// Why there is no usable derived roster for `day` (a Skip reason).
    pub fn why_not(&self, day: u64) -> String {
        match &self.mode {
            Mode::Unavailable(w) => return format!("no roster for day {day}: roster derivation is off ({w})"),
            Mode::Dead(w) => return format!("no roster for day {day}: roster derivation stopped ({w})"),
            Mode::Active => {}
        }
        let d = day as u32;
        if let Some(r) = self.days.get(&d) {
            return match r.state {
                DayState::Unconfirmed => format!("no roster for day {day}: derived, but no vote of that day has confirmed its root yet"),
                DayState::Mismatch => format!("no roster for day {day}: the derived roster root differs from the one the voters name (inputs or TDH table wrong, roster withdrawn)"),
                DayState::Confirmed => format!("no roster for day {day}"),
            };
        }
        match self.cs.as_ref().and_then(|c| c.due_day().map(|due| (due, c.missing_tdh()))) {
            Some((due, Some(w))) if d >= due => format!("no roster for day {day}: waiting for the TDH weights of day {w} ({SUPPLY_FILE}); {} blocks queued", self.queue.len()),
            _ => format!("no roster for day {day}: not derived yet (the chain has not reached its 22:00 fix)"),
        }
    }

    pub fn status(&self) -> FeedStatus {
        let (state, reason) = match &self.mode {
            Mode::Active => ("active", None),
            Mode::Unavailable(w) => ("unavailable", Some(w.clone())),
            Mode::Dead(w) => ("dead", Some(w.clone())),
        };
        let of = |s: DayState| -> Vec<u32> { self.days.iter().filter(|(_, r)| r.state == s).map(|(d, _)| *d).collect() };
        let td = self.cs.as_ref().map(|c| c.tdh_days()).unwrap_or_default();
        FeedStatus {
            state: state.to_string(),
            reason,
            built_days: self.days.keys().copied().collect(),
            confirmed_days: of(DayState::Confirmed),
            unconfirmed_days: of(DayState::Unconfirmed),
            mismatch_days: of(DayState::Mismatch),
            applied_tdh_day: self.cs.as_ref().and_then(|c| c.applied_tdh()),
            tdh_days: td.first().zip(td.last()).map(|(a, b)| (*a, *b)),
            due_day: self.cs.as_ref().and_then(|c| c.due_day()),
            waiting_for_tdh_day: self.cs.as_ref().filter(|c| c.due_day().is_some()).and_then(|c| c.missing_tdh()),
            queued_blocks: self.queue.len(),
            queued_kb: self.queue_bytes / 1024,
        }
    }

    /// A vote field x read from a block that is being verified (before the block is fed). Confirms or withdraws the derived roster of the day.
    pub fn observe_x(&mut self, day: u64, x: B32) {
        if let Some(c) = self.cs.as_mut() {
            c.observe_x(day as u32, x);
            self.evaluate(day as u32);
        }
    }

    fn evaluate(&mut self, d: u32) {
        let Some(c) = self.cs.as_ref() else { return };
        let xs = c.x_seen(d);
        let Some(r) = self.days.get_mut(&d) else { return };
        let new = if xs.is_empty() {
            DayState::Unconfirmed
        } else if xs.iter().all(|x| *x == r.root) {
            DayState::Confirmed
        } else {
            DayState::Mismatch
        };
        if new != r.state {
            let was = std::mem::replace(&mut r.state, new.clone());
            self.version += 1;
            match new {
                DayState::Confirmed => {
                    self.log.push(format!("light: roster of day {d} derived by rule and confirmed by the voters' roster root ({} keys)", r.keys.len()));
                    self.newly_confirmed.push(d);
                }
                DayState::Mismatch => {
                    if !self.withdrawn.contains(&d) {
                        self.withdrawn.push(d);
                    }
                    self.log.push(format!("light: WARNING roster of day {d}: the derived root differs from the root the voters name, the derived roster is withdrawn (was {was:?}); checks that need it are skipped"));
                }
                DayState::Unconfirmed => {}
            }
        }
    }

    /// Feed one accepted block (in chain order). Never fails: an error stops the derivation and is reported in the status.
    pub fn on_block(&mut self, ev: RosterEvent) {
        if !matches!(self.mode, Mode::Active) {
            return;
        }
        let sz = ev.bytes();
        self.queue.push_back(ev);
        self.queue_bytes += sz;
        self.drain();
        if self.queue_bytes > QUEUE_CAP_BYTES {
            let why = format!("TDH weights missing for too long ({} blocks queued, {} MB): supply {SUPPLY_FILE} and resync from genesis (delete light/checkpoint.json)", self.queue.len(), self.queue_bytes >> 20);
            self.die(why);
        }
    }

    fn die(&mut self, why: String) {
        self.log.push(format!("light: roster derivation STOPPED: {why}"));
        self.mode = Mode::Dead(why);
        self.queue.clear();
        self.queue_bytes = 0;
        self.version += 1;
    }

    /// Apply queued blocks while nothing is missing.
    pub fn drain(&mut self) {
        loop {
            let Some(cs) = self.cs.as_mut() else { return };
            if cs.due_day().is_some() {
                match cs.try_fix() {
                    Ok(Some(d)) => {
                        let (es, root) = (cs.entries(d), cs.root(d));
                        if let (Some(es), Some(root)) = (es, root) {
                            self.days.insert(d, day_roster(es, root));
                            while self.days.len() > DAYS_KEPT {
                                let k = *self.days.keys().next().unwrap();
                                self.days.remove(&k);
                            }
                            self.log.push(format!("light: roster of day {d} derived ({} keys), waiting for a vote of that day to confirm it", self.days[&d].keys.len()));
                            self.version += 1;
                            self.evaluate(d);
                        }
                    }
                    Ok(None) => {}
                    Err(e) if e.downcast_ref::<MissingTdh>().is_some() => return,
                    Err(e) => return self.die(format!("{e:#}")),
                }
                continue;
            }
            let Some(ev) = self.queue.pop_front() else { return };
            self.queue_bytes = self.queue_bytes.saturating_sub(ev.bytes());
            let cs = self.cs.as_mut().expect("checked above");
            if let Err(e) = cs.apply(&ev) {
                return self.die(format!("block {}: {e:#}", ev.height));
            }
            let (eb, day) = (ev.slot / 8, (1_794_571_200 + 30 * ev.slot) / 86_400);
            self.since_prune += 1;
            if self.since_prune >= 64 {
                self.since_prune = 0;
                cs.prune(eb, day as u32);
            }
            // the votes of this block may confirm a day
            if !ev.votes.is_empty() {
                let built: Vec<u32> = self.days.keys().copied().collect();
                for d in built {
                    self.evaluate(d);
                }
            }
        }
    }

    /// Read `<dir>/tdh-weights.txt` when it changed. Days the chain already needs are applied at once and the queue drains.
    /// Tables of bundled days (verified) are never replaced. Returns whether anything new was loaded.
    pub fn poll_supply(&mut self, dir: &Path) -> bool {
        let leaves = self.poll_leaf_files(dir);
        let p = dir.join(SUPPLY_FILE);
        let Ok(md) = std::fs::metadata(&p) else { return leaves };
        let stamp = (md.modified().unwrap_or(SystemTime::UNIX_EPOCH), md.len());
        if self.supply_stamp == Some(stamp) {
            return false;
        }
        self.supply_stamp = Some(stamp);
        self.load_supply(&p) || leaves
    }

    /// Day tables from wallet-leaf lists in `dir` (`tdh-wallet-leaves-own-<day>.json`, the validator's own `days/<day>.bin` as published in the spec repo, or
    /// `tdh-wallet-leaves-<day>.json`): the weight of a wallet is its leaf's `identity_final`, the same table the executor builds from them (`TdhTables::apply_own_leaves`).
    /// This is a supply of the same kind as `tdh-weights.txt`, for the days the file lacks; the roster it yields is still used only once a vote's x confirms it.
    /// An `own` list wins over the plain one of the same day. Returns whether a table was added.
    fn poll_leaf_files(&mut self, dir: &Path) -> bool {
        let Ok(rd) = std::fs::read_dir(dir) else { return false };
        let mut files: Vec<(u32, bool, std::path::PathBuf, (SystemTime, u64))> = vec![];
        for e in rd.filter_map(|e| e.ok()) {
            let n = e.file_name().to_string_lossy().to_string();
            let Some(rest) = n.strip_prefix("tdh-wallet-leaves-").and_then(|r| r.strip_suffix(".json")) else { continue };
            let (own, day) = match rest.strip_prefix("own-") {
                Some(d) => (true, d),
                None => (false, rest),
            };
            let Ok(day) = day.parse::<u32>() else { continue };
            let Ok(md) = e.metadata() else { continue };
            files.push((day, own, e.path(), (md.modified().unwrap_or(SystemTime::UNIX_EPOCH), md.len())));
        }
        files.sort();
        let stamp: Vec<_> = files.iter().map(|f| (f.0, f.1, f.3)).collect();
        if self.leaf_stamp.as_ref() == Some(&stamp) {
            return false;
        }
        self.leaf_stamp = Some(stamp);
        let Some(cs) = self.cs.as_mut() else { return false };
        let mut added = vec![];
        let mut done: Vec<u32> = vec![];
        // own lists first (sorted: false < true, so walk in reverse per day)
        for (day, own, p, _) in files.iter().rev() {
            if self.fixed_days.contains(day) || done.contains(day) {
                continue;
            }
            let parsed = std::fs::read_to_string(p).map_err(anyhow::Error::from).and_then(|t| crate::day_roll::WalletLeaves::parse(&t));
            match parsed {
                Ok((d, leaves)) if d == *day => {
                    let m: HashMap<String, u64> = leaves.iter().map(|(w, l)| (format!("0x{}", hex::encode(w)), l.identity_final)).collect();
                    cs.add_tdh_day(*day, m);
                    done.push(*day);
                    added.push((*day, *own));
                }
                Ok((d, _)) => self.log.push(format!("light: {} ignored: it holds day {d}", p.display())),
                Err(e) => self.log.push(format!("light: {} ignored: {e:#}", p.display())),
            }
        }
        if added.is_empty() {
            return false;
        }
        added.sort();
        self.log.push(format!("light: TDH weights of day(s) {:?} built from wallet-leaf lists", added.iter().map(|a| a.0).collect::<Vec<_>>()));
        self.drain();
        true
    }

    fn load_supply(&mut self, p: &Path) -> bool {
        let text = match std::fs::read_to_string(p) {
            Ok(t) => t,
            Err(e) => {
                self.log.push(format!("light: cannot read {SUPPLY_FILE}: {e}"));
                return false;
            }
        };
        let tables = match parse_supply(&text) {
            Ok(t) => t,
            Err(e) => {
                self.log.push(format!("light: {SUPPLY_FILE} ignored: {e:#}"));
                return false;
            }
        };
        let Some(cs) = self.cs.as_mut() else { return false };
        let mut added = vec![];
        for (d, m) in tables {
            if self.fixed_days.contains(&d) {
                continue; // bundled and cross-checked against the chain
            }
            cs.add_tdh_day(d, m);
            added.push(d);
        }
        added.sort();
        if added.is_empty() {
            return false;
        }
        self.log.push(format!("light: {SUPPLY_FILE}: TDH weights of day(s) {added:?} loaded"));
        self.drain();
        true
    }

    /// Load the supply file at start (before blocks come in).
    pub fn load_supply_at_start(&mut self, dir: &Path) {
        let p = dir.join(SUPPLY_FILE);
        if let Ok(md) = std::fs::metadata(&p) {
            self.supply_stamp = Some((md.modified().unwrap_or(SystemTime::UNIX_EPOCH), md.len()));
            self.load_supply(&p);
        }
        self.poll_leaf_files(dir);
    }

    // ---------------------------------------------------------------- checkpoint

    /// JSON of the feed state (without the queue) and the queue as JSON lines.
    pub fn to_checkpoint(&self) -> Option<(serde_json::Value, String)> {
        let cs = self.cs.as_ref()?;
        if !matches!(self.mode, Mode::Active) {
            return None;
        }
        let snap = FeedSnap { chain: cs.snapshot(), withdrawn: self.withdrawn.clone() };
        let q: String = self.queue.iter().map(|e| event_line(e) + "\n").collect();
        Some((serde_json::to_value(&snap).ok()?, q))
    }

    /// Restore from a checkpoint. `queue` is the content of `roster-queue.jsonl` written with it.
    pub fn from_checkpoint(a0: B32, snap: &serde_json::Value, queue: &str) -> Result<Self> {
        let s: FeedSnap = serde_json::from_value(snap.clone()).context("roster feed snapshot")?;
        let cs = ChainState::restore_live(&s.chain, include_bytes!("../../testdata/genesis/roster"), a0, bundled_tables()?)?;
        let mut f = Self::with(Some(cs), Mode::Active);
        f.withdrawn = s.withdrawn.clone();
        for l in queue.lines().filter(|l| !l.trim().is_empty()) {
            let ev = parse_event_line(l)?;
            f.queue_bytes += ev.bytes();
            f.queue.push_back(ev);
        }
        // rebuild the derived days that are still in the replay
        let built = f.cs.as_ref().map(|c| c.built_days()).unwrap_or_default();
        for d in built {
            if let (Some(es), Some(root)) = (f.cs.as_ref().and_then(|c| c.entries(d)), f.cs.as_ref().and_then(|c| c.root(d))) {
                f.days.insert(d, day_roster(es, root));
            }
        }
        let keep: Vec<u32> = f.days.keys().rev().take(DAYS_KEPT).copied().collect();
        f.days.retain(|d, _| keep.contains(d));
        let ds: Vec<u32> = f.days.keys().copied().collect();
        for d in ds {
            if s.withdrawn.contains(&d) {
                if let Some(r) = f.days.get_mut(&d) {
                    r.state = DayState::Mismatch;
                }
            } else {
                f.evaluate(d);
            }
        }
        f.log.clear();
        f.newly_confirmed.clear();
        f.version += 1;
        Ok(f)
    }
}

// ---- queue file: one JSON object per block, hex for the bytes

#[derive(Serialize, Deserialize)]
struct EventLine {
    h: u64,
    s: u64,
    r: String,
    rv: String,
    sc: Vec<u32>,
    a: Vec<String>,
    v: Vec<String>,
}

fn event_line(e: &RosterEvent) -> String {
    let l = EventLine { h: e.height, s: e.slot, r: hex::encode(e.root), rv: hex::encode(&e.reveal), sc: e.scans.clone(), a: e.auth.iter().map(hex::encode).collect(), v: e.votes.iter().map(hex::encode).collect() };
    serde_json::to_string(&l).unwrap_or_default()
}

fn parse_event_line(l: &str) -> Result<RosterEvent> {
    let e: EventLine = serde_json::from_str(l).context("roster-queue line")?;
    Ok(RosterEvent {
        height: e.h,
        slot: e.s,
        root: unhex32(&e.r)?,
        reveal: unhex(&e.rv)?,
        scans: e.sc,
        auth: e.a.iter().map(|x| unhex(x)).collect::<Result<_>>()?,
        votes: e.v.iter().map(|x| unhex(x)).collect::<Result<_>>()?,
        has_body: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn td() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata")
    }
    fn a0() -> B32 {
        let anchor = unhex(std::fs::read_to_string(td().join("consensus/anchor.hex")).unwrap().trim()).unwrap();
        crate::consensus::model::anchor_mix(&crate::consensus::model::genesis_files_root(&anchor).unwrap())
    }

    #[test]
    fn supply_file_format() {
        let t = parse_supply("# comment\n20786 0x00112233445566778899aabbccddeeff00112233 42\n20786 00112233445566778899AABBCCDDEEFF00112234 7\n\n20787 00112233445566778899aabbccddeeff00112233 9\n").unwrap();
        assert_eq!(t[&20786].len(), 2);
        assert_eq!(t[&20786]["0x00112233445566778899aabbccddeeff00112233"], 42);
        assert_eq!(t[&20786]["0x00112233445566778899aabbccddeeff00112234"], 7, "wallets are lower-cased");
        assert_eq!(t[&20787].len(), 1);
        assert!(parse_supply("20786 0x1234 1\n").is_err(), "short wallet");
        assert!(parse_supply("20786 00112233445566778899aabbccddeeff00112233\n").is_err(), "missing weight");
    }

    /// Whole life of a live feed on the archive: a TDH table is missing so blocks queue, the checkpoint (state + queue) survives a restart,
    /// the supply file drops in, the queue drains, and the days end up confirmed with the roots the voters name.
    #[test]
    fn queue_checkpoint_and_supply_file() {
        if !td().join("archive/bodies-all").is_dir() {
            eprintln!("testdata/archive/bodies-all not present (see docs/CHAIN-DATA.md): skipped");
            return;
        }
        let evs = crate::replay::roster_events(&td().join("archive")).unwrap();
        let mut tables = bundled_tables().unwrap();
        let table = tables.remove(&20783).unwrap();
        let mut f = RosterFeed::with_tables(a0(), tables).unwrap();
        let mut blocked = None;
        let mut cut = 0;
        for (i, e) in evs.iter().enumerate() {
            f.on_block(e.clone());
            if blocked.is_none() && f.is_blocked() {
                blocked = Some(i);
            }
            if blocked.is_some_and(|b| i >= b + 50) {
                cut = i + 1;
                break;
            }
        }
        assert!(blocked.is_some());
        let st = f.status();
        assert_eq!((st.waiting_for_tdh_day, st.queued_blocks), (Some(20783), 50), "{st:?}");
        assert!(f.why_not(20784).contains("waiting for the TDH weights of day 20783"), "{}", f.why_not(20784));
        // restart: the state and the queue come back
        let (snap, queue) = f.to_checkpoint().expect("an active feed checkpoints");
        let mut g = RosterFeed::from_checkpoint(a0(), &snap, &queue).unwrap();
        assert_eq!(g.status().queued_blocks, 50);
        // the supply file arrives (a day the feed was not started with, so it is accepted)
        let dir = std::env::temp_dir().join(format!("meme-feed-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(SUPPLY_FILE), table.iter().map(|(a, w)| format!("20783 {a} {w}\n")).collect::<String>()).unwrap();
        // the restored feed knows the bundled tables (all of them), so it is not blocked once the queue drains
        g.drain();
        assert!(!g.is_blocked() && g.status().queued_blocks == 0, "{:?}", g.status());
        // the original (still without the table) loads the file and catches up the same way
        assert!(f.poll_supply(&dir));
        assert!(!f.is_blocked() && f.status().queued_blocks == 0);
        for e in &evs[cut..] {
            f.on_block(e.clone());
            g.on_block(e.clone());
        }
        for x in [&f, &g] {
            let s = x.status();
            assert!(s.mismatch_days.is_empty(), "{s:?}");
            assert!(s.confirmed_days.contains(&20785), "{s:?}");
        }
        assert_eq!(f.roster(20785).unwrap().root, g.roster(20785).unwrap().root);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Wallet-leaf lists in the light folder (the validator's own `days/<day>.bin` as published) supply the table of a day like `tdh-weights.txt`; bundled days are not replaced.
    #[test]
    fn wallet_leaf_lists_supply_a_day_table() {
        let mut f = RosterFeed::new(a0()).unwrap();
        let dir = std::env::temp_dir().join(format!("meme-feed-leaves-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let leaf = |day: u32| serde_json::json!({"format": 1, "day": day, "leaves": [{"wallet": format!("0x{}", "ab".repeat(20)), "cid": format!("0x{}", "cd".repeat(32)), "identity_final": 5, "wallet_final": 5, "n_wallets": 1}]}).to_string();
        std::fs::write(dir.join("tdh-wallet-leaves-own-20791.json"), leaf(20791)).unwrap();
        std::fs::write(dir.join("tdh-wallet-leaves-20784.json"), leaf(20784)).unwrap(); // a bundled day: ignored
        assert!(f.poll_supply(&dir));
        let log = f.drain_log().join("\n");
        assert!(log.contains("[20791]") && log.contains("wallet-leaf lists"), "{log}");
        assert!(!f.poll_supply(&dir), "unchanged files are not read again");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A feed that cannot derive says so, never invents a roster, and the reason is what a Skip reports.
    #[test]
    fn unavailable_feed_gives_no_roster_and_a_reason() {
        let f = RosterFeed::unavailable(a0(), "the checkpoint predates roster derivation");
        assert!(f.roster(20786).is_none());
        assert!(f.why_not(20786).contains("predates roster derivation"));
        assert_eq!(f.status().state, "unavailable");
        assert!(f.to_checkpoint().is_none());
    }
}
