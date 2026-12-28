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

/// Highest header rule the executor models: the schedule of `execute::known_schedule` has the real entries of rules 6 to 10 (rule 11's entry is unknown: it is searched, see `adopt_rule_entry`), and the forward executor
/// (`state_predict::predict_tx`, `day_roll`, `exec/*`) is the one `meme-node execute` runs (rule 6 offline to 43875, rules 7 and 8 reproduced on the Mac
/// through 49194; rule 9 is modelled like rule 8 by the executor, `tx_exec` rule versions 6..=10 (rule 10 is rule 9 plus the v10 params; 0x113 / 0x114 are named gaps), docs/EXECUTOR.md). A block of a higher rule halts it. What the executor cannot do inside a rule it reports itself (`Unsupported`,
/// missing TDH table or wallet leaves), and the block then stays partially verified with that reason.
/// Rule 11 (from block 57,776, slot 61,920, the sponsorship day) is modelled as rule 10 [INF]: the executor takes every `>= 10` behaviour for it, and the schedule entry
/// (part of the state commitment) is searched against the header's state root at the first rule-11 block (docs/EXECUTOR.md 14zj).
pub const EXEC_RULE: u32 = crate::fork_table::MAX_RULE;
/// Schedule entries found by `adopt_rule_entry` (one `<version> <hex>` per line), kept next to the store so a restart still has them.
pub const RULE_ENTRIES_FILE: &str = "rule-entries.txt";
/// Snapshots kept for re-anchoring (`<home>/kept-snapshots/<height>/`), and how many blocks apart they are taken.
pub const KEEP_MAX: usize = 6;
/// A kept directory that contains a file of this name is PINNED: the keeper never evicts it and it does not count toward `KEEP_MAX`.
/// The Watcher still seeds from the oldest kept directory, pinned or not (`pick_kept`). Create it with `touch <kept>/<height>/PINNED`.
pub const PINNED_MARKER: &str = "PINNED";
/// Written into the executor store (`work/`) when it was seeded from a PINNED kept snapshot, so a restart still knows: the refetch gap limit does not apply to it.
pub const PINNED_SEED_FILE: &str = "pinned-seed";
/// From this rule on, the state the FIRST block of a new rule runs on is saved as a PINNED kept snapshot before the block is run: whatever the block then does (unknown rule, a wrong
/// implementation of it), a state below the activation stays on disk and is never rotated away. Rules up to 19 were all supported before they could be pinned.
pub const FIRST_PINNED_RULE: u32 = 20;
pub const KEEP_EVERY: u64 = 2880;
/// Files of a kept snapshot: the `6529STATE1` state (gzip) and `exec-resume.json` (Beside accumulators, rosters, root of the snapshot's block).
pub const KEPT_STATE: &str = "state.snap.gz";
/// The rule-6 identity import (`predict_import`) needs the export's state log; without it the executor cannot run these blocks.
pub const IMPORT_RANGE: (u64, u64) = (43511, 43647);
/// First block of the rule-7 import (day 20788, slot 50,400): not modelled.
pub const RULE7_IMPORT_FIRST: u64 = 46_328;
/// The last block of the rule-7 import on the chain (46,328..=46,338, the census of the chain's own state log): the plan is dropped after it once the cursor is done.
pub const RULE7_IMPORT_LAST: u64 = 46_338;
/// Marker written next to the store when a block did not match: the store is not a chain state any more.
/// The lists beside the state (`execute::save_beside_lists`).
/// The wallet groups at the first block of the latest UTC day the store ran (`ExecCheck::day_members`).
pub const DAY_MEMBERS_FILE: &str = "day-members.json";
pub const BESIDE_FILE: &str = "exec-beside-lists.json";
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
    /// Inclusive height ranges re-executed and matched since the process started (several after a re-anchor).
    pub matched_ranges: Vec<[u64; 2]>,
    /// Every recorded failure (`exec-failures.json`), oldest first.
    pub failures: Vec<ExecFailure>,
    /// Ranges the background replay of THIS version found unchecked or mismatching (failed block up to its re-anchor): shown green before by an older version, they turn non-green.
    pub retracted_ranges: Vec<[u64; 2]>,
    /// One plain sentence for people: where the check is, where it is going and what it waits for (filled in by the node, which knows the tip).
    pub plain: String,
}

/// A kept snapshot: `<kept>/<height>/{state.snap.gz, exec-resume.json}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Kept {
    pub height: u64,
    pub dir: PathBuf,
    /// The directory holds a `PINNED` marker: never evicted, not counted toward `KEEP_MAX`.
    pub pinned: bool,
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
            (dir.join(KEPT_STATE).is_file() && dir.join(RESUME_FILE).is_file()).then_some(Kept { height, pinned: dir.join(PINNED_MARKER).exists(), dir })
        })
        .collect();
    v.sort_by_key(|k| k.height);
    v
}

/// Evict the oldest unpinned kept snapshots beyond `KEEP_MAX`; pinned ones are never removed and are not counted.
pub fn prune_kept(all: &[Kept]) {
    let unpinned: Vec<&Kept> = all.iter().filter(|k| !k.pinned).collect();
    for old in unpinned.iter().take(unpinned.len().saturating_sub(KEEP_MAX)) {
        let _ = std::fs::remove_dir_all(&old.dir);
    }
}

/// How the watcher picks the snapshot to start the forward run from: the LOWEST one at or below `at_most` (the verifier's tip), so every block from the
/// oldest kept snapshot on is executed and checked; later snapshots are used only to re-anchor after a failure. Blocks of the chain before its height are
/// not executed (stay at the level without state recomputation); None when no snapshot qualifies.
pub fn pick_kept(list: &[Kept], at_most: u64) -> Option<Kept> {
    list.iter().filter(|k| k.height <= at_most).min_by_key(|k| k.height).cloned()
}

/// Which kept snapshot `open_from_kept_with` seeds from.
#[derive(Clone, Copy)]
enum KeptPick {
    Oldest,
    Newest,
    Exact(u64),
}

pub struct ExecCheck {
    dir: PathBuf,
    /// None only while the store is being replaced by a re-anchor (or after one failed): every use then reports a closed store.
    disk: Option<DiskState>,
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
    /// The rule-6 identity import (blocks 43,511..=43,647) read from the export's state log; loaded when the executor reaches those blocks and dropped after them.
    import: Option<crate::predict_import::ImportOracle>,
    /// The rule-7 waves import (kind 2, blocks 46,328..=46,338) read from the Waves v1 file (`MEME_WAVES_FILE`, `<home>/genesis/waves`); loaded when the executor reaches those
    /// blocks and dropped after them. Without the file block 46,328 stays the named gap.
    waves: Option<crate::predict_waves::WavesPlan>,
    last_kept: u64,
    /// While set, live blocks are skipped (not halting) with this reason: the executor is being brought up to the tip with blocks fetched from peers.
    pause: Option<String>,
    halt_day: Option<u32>,
    /// What the last missing-TDH-table stop needs to derive that day (`tdh_derive_live`): taken by the node.
    tdh_need: Option<super::tdh_derive_live::Need>,
    /// The chain's wallet groups (`AddressBinding` rows by principal) of the state the FIRST block of a UTC day runs on, kept for that day (`Source::Membership` takes the groups kept at the day's first block, not
    /// those of the block that applies the day's TDH item, which comes about 18 minutes later). Written next to the store (`day-members.json`) so a restart inside that window still has it.
    day_members: Option<(u32, Vec<Vec<String>>)>,
    /// The two lists kept beside the state that the commitment's slots 11 (ethInputRoot, rule 13) and 15 (outbox, rule 18) are formed from (`block_end::commitment_slots`), as `meme-node execute` carries them
    /// (sidecar `exec-beside-lists.json` next to `exec-resume.json`). `beside_known` is false for a state that holds an EthInput and has no sidecar of its height: such a block is then a named gap.
    eth_acc: ListAcc,
    outbox_acc: ListAcc,
    beside_known: bool,
    halted: Option<String>,
    st: ExecStatus,
    recent: VecDeque<ExecRecent>,
    /// Blocks whose executed state root did not match the header's (docs/EXECUTOR.md, update 14q): recorded, never fatal.
    failures: Vec<ExecFailure>,
    /// Index into `failures` of the failure the store is still stuck behind (None: the store is a chain state at `height` and executes on).
    skipping: Option<usize>,
    kept_dir: Option<PathBuf>,
    /// Kept snapshots that were refused as anchors (not on this chain).
    rejected: std::collections::BTreeSet<u64>,
    reanchored: bool,
    /// Set when a roster arrived for the day a recorded failure was waiting for: the failure was withdrawn and the block is to be executed again.
    retry: bool,
    /// Unbroken runs of matched heights since the process started (the status shows them as the green ranges).
    runs: Vec<(u64, u64)>,
    /// The store was seeded from a PINNED kept snapshot (`PINNED_SEED_FILE` in the store directory).
    pinned_seed: bool,
    /// The height of the last live block that arrived while the executor was behind (it was skipped, not a halt): the node then runs the stored blocks in between.
    behind_at: Option<u64>,
    /// Set when this open retried a store an older version had marked diverged (the node logs it).
    retired_note: Option<String>,
}

/// The failures list sits next to the executor store directory, named after it (`<data-dir>/light/exec` -> `<data-dir>/light/exec-failures.json`): public data only (heights, roots, plain words).
pub fn failures_path(work: &Path) -> PathBuf {
    work.with_file_name(format!("{}-failures.json", work.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "exec".into())))
}

/// One block whose re-executed state root did not equal the header's. The executor records it, skips ahead to the next kept snapshot above it and goes on from there.
#[derive(Serialize, serde::Deserialize, Clone, Debug, PartialEq)]
pub struct ExecFailure {
    pub height: u64,
    /// `state_root_mismatch` or `tx_results_mismatch`.
    pub kind: String,
    /// The technical reason (what differed).
    pub reason: String,
    /// The same in plain words, for the page.
    pub plain: String,
    pub predicted_root: Option<String>,
    pub header_root: Option<String>,
    /// First differing family, when it is known (it is not without the real commit: then null).
    pub first_family: Option<String>,
    /// Families (4-hex tags) the executor wrote in this block, as a hint where to look.
    pub families_written: Vec<String>,
    /// The kept snapshot height the executor re-anchored on; None while it is still waiting for one.
    pub anchor_height: Option<u64>,
    pub at: u64,
    /// The binary version that wrote this entry (None: written by a version before 0.3.25, which did not record it).
    #[serde(default)]
    pub version: Option<String>,
    /// True when the background replay found it (`adopt_failures`): such an entry written by an OLDER version is shown as "from an older version (will be rechecked)".
    #[serde(default)]
    pub replay: bool,
    /// Set (seconds since the epoch) when the data this failure was waiting for (a TDH day table) arrived and the block was executed again. The entry is never removed; the page
    /// and the skipped ranges no longer count it as open.
    #[serde(default)]
    pub resolved_at: Option<u64>,
}

/// The version of this binary: stamped on every failure and on the background replay's progress and done files, so a new version recomputes what an older one decided.
pub const BUILD_VERSION: &str = env!("CARGO_PKG_VERSION");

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

/// The failures list of a previous run (a missing or broken file is an empty list).
pub fn load_failures(path: &Path) -> Vec<ExecFailure> {
    std::fs::read_to_string(path).ok().and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok()).and_then(|v| serde_json::from_value(v["failures"].clone()).ok()).unwrap_or_default()
}

fn now_secs() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// The day tables of the executor: the derived tables of the folders, then the validator's OWN wallet-leaf lists (`tdh-wallet-leaves-own-<day>.json`) over them, exactly as `execute::run`
/// builds them (a day whose own list is present is defined by it: day 20787 has no derived table at all, so a 37,414 seed needs it from 43,543 on).
pub(crate) fn load_tdh(dirs: &[PathBuf]) -> Result<TdhTables> {
    // the verified day lists fetched from a peer (`light/tdh/day-<N>/`, `tdh_fetch`) come first: a list whose root was checked against the chain's wins over any bundled or derived file of its day
    let dirs = super::tdh_fetch::expand_dirs(dirs);
    let mut t = TdhTables::load(&dirs)?;
    t.apply_own_leaves(&dirs)?;
    Ok(t)
}

/// The wallet leaves of the folders, the verified fetched days first (see `load_tdh`).
pub(crate) fn load_leaves(dirs: &[PathBuf]) -> Result<WalletLeaves> {
    let l = WalletLeaves::load(&super::tdh_fetch::expand_dirs(dirs))?;
    // the tx executor reads the held day lists for `cap(p)` (rating cap, pTDH credit, poll ballots) as `meme-node execute` does (`execute::run`): the Watcher's own lists, verified ones first
    crate::day_roll::set_held_leaves(&l);
    Ok(l)
}

/// The rule schedule through `EXEC_RULE` (real entries of rules 6 to 10, rule 11 only when known): the same function `execute::run` uses (`execute::known_schedule`), so the models live in one place.
pub(crate) fn schedule_with_rule6() -> Result<Vec<SchedEntry>> {
    Ok(crate::execute::known_schedule(&parse_schedule(include_bytes!("../../testdata/state-full/schedule-v1-v5.bin"))?, EXEC_RULE))
}

/// `schedule_with_rule6` plus the entries an earlier run found in `dir` (`RULE_ENTRIES_FILE`): only a version the schedule lacks, at the table's activation slot.
pub(crate) fn schedule_with_found_entries(dir: &Path) -> Result<Vec<SchedEntry>> {
    let mut s = schedule_with_rule6()?;
    for e in load_found_entries(dir) {
        if !s.iter().any(|x| x.version == e.version) {
            s.push(e);
        }
    }
    Ok(s)
}

/// The entries of `RULE_ENTRIES_FILE` (a missing file, a bad line or an entry that does not fit the fork table's row is skipped).
pub(crate) fn load_found_entries(dir: &Path) -> Vec<SchedEntry> {
    let Ok(t) = std::fs::read_to_string(dir.join(RULE_ENTRIES_FILE)) else { return vec![] };
    t.lines().filter_map(|l| {
        let (v, h) = l.split_once(' ')?;
        crate::fork_table::parse_entry_hex(v.parse().ok()?, h).ok()
    }).collect()
}

/// Remember an entry that reproduced a header's state root (appended; written through a temp file so a crash leaves the old list).
pub(crate) fn save_found_entry(dir: &Path, e: &SchedEntry) -> std::io::Result<()> {
    let mut t = std::fs::read_to_string(dir.join(RULE_ENTRIES_FILE)).unwrap_or_default();
    t.push_str(&format!("{} {}\n", e.version, hex::encode(crate::fork_table::entry_bytes(e))));
    let p = dir.join(RULE_ENTRIES_FILE);
    let tmp = p.with_extension("txt.tmp");
    std::fs::write(&tmp, t)?;
    std::fs::rename(&tmp, &p)
}

/// The writer version and the failed height of an `exec-diverged.json` text: `height <h> <reason>` on the first line, `version <v>` on a later one (written since 0.3.74; a mark without it is from an older version).
pub fn diverged_parts(text: &str) -> (Option<u64>, Option<String>) {
    let h = text.split_whitespace().nth(1).and_then(|x| x.parse::<u64>().ok());
    let v = text.lines().rev().find_map(|l| l.strip_prefix("version ").map(|x| x.trim().to_string()));
    (h, v)
}

/// A divergence mark in `work` that an OLDER version of the binary wrote (a missing version counts as older): this build may have fixed the block, so it is tried again.
/// The height is returned. A mark of this very version is final (no loop): the executor stays off until the store is replaced.
pub fn stale_divergence(work: &Path) -> Option<u64> {
    let t = std::fs::read_to_string(work.join(DIVERGED_FILE)).ok()?;
    let (h, v) = diverged_parts(&t);
    if v.as_deref() == Some(BUILD_VERSION) { None } else { h }
}

/// Where a stale divergence is retried from: the newest kept snapshot below the failed block, or a seed directory whose record is below it.
pub enum RetrySource<'a> {
    Kept(&'a Path),
    Seed(&'a Path),
}

/// Move the files of a store that applied a block that did not match (a mark from an older version) into `<work>-aside-<ts>-h<height>` next to it: renamed, never deleted.
/// The mark itself becomes `exec-diverged-<ts>.json` in there. `exec-failures.json` (beside the directory) is not touched: its entries are marked resolved only once the block re-matches.
/// Returns the aside directory. Files that are not part of the store (TDH tables, found rule entries) stay where they are.
fn move_store_aside(work: &Path, fh: u64) -> Result<PathBuf> {
    let ts = now_secs();
    let name = work.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "exec".into());
    let mut aside = work.with_file_name(format!("{name}-aside-{ts}-h{fh}"));
    let mut n = 1;
    while aside.exists() {
        aside = work.with_file_name(format!("{name}-aside-{ts}-{n}-h{fh}"));
        n += 1;
    }
    std::fs::create_dir_all(&aside)?;
    for e in std::fs::read_dir(work)? {
        let e = e?;
        let fname = e.file_name().to_string_lossy().into_owned();
        if !e.path().is_file() || fname.starts_with("tdh-") || fname == RULE_ENTRIES_FILE || fname == failures_path(work).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default() {
            continue;
        }
        let to = if fname == DIVERGED_FILE { aside.join(format!("exec-diverged-{ts}.json")) } else { aside.join(&fname) };
        std::fs::rename(e.path(), to)?;
    }
    Ok(aside)
}

/// If `work` holds a divergence mark from an older version, re-attempt: pick where the store restarts, move the bad store aside and return `(failed height, restart height, aside dir)`.
/// The store applied the failed block's writes (that is why the mark exists) and has no way back, so its state at or after that height is never trusted: the restart is the newest kept
/// snapshot below the failed block (or the seed). Nothing is moved when there is no such start (the caller then refuses as before). A mark of this version: `Ok(None)`.
pub fn retry_stale_divergence(work: &Path, src: RetrySource) -> Result<Option<(u64, u64, PathBuf)>> {
    let Some(fh) = stale_divergence(work) else { return Ok(None) };
    let start = match src {
        RetrySource::Kept(k) => list_kept(k).iter().filter(|x| x.height < fh).map(|x| x.height).max(),
        RetrySource::Seed(s) => Resume::load(s).ok().map(|r| r.height).filter(|h| *h < fh),
    };
    let Some(start) = start else { return Ok(None) };
    let aside = move_store_aside(work, fh)?;
    Ok(Some((fh, start, aside)))
}

fn retired_text(fh: u64, start: u64, aside: &Path) -> String {
    format!("light: the executor store stopped matching at block {fh} under an older version; this version ({BUILD_VERSION}) tries again from the kept snapshot at {start} (the old store is moved to {}, not deleted; exec-failures.json keeps its entries)", aside.display())
}

impl ExecCheck {
    /// The waves import's cursor `050b` in the store names a finished import (doneHeight != 0).
    fn waves_cursor_done(&self) -> bool {
        use crate::state_predict::View;
        let Some(disk) = self.disk.as_ref() else { return false };
        DiskView(disk).get(&[0x05, 0x0b]).is_some_and(|v| v.len() == 68 && v[60..68] != [0u8; 8])
    }

    /// `work` is the watcher's own executor directory (`<data-dir>/light/exec`). If it holds no store yet it is seeded by copying `seed` (the
    /// directory of `meme-node execute --save-resume`); the seed itself is only read. `tdh_dirs`: where `tdh-account-weights[-all]-<day>.json` tables are looked up.
    pub fn open(work: &Path, seed: Option<&Path>, tdh_dirs: Vec<PathBuf>) -> Result<ExecCheck> {
        let retired = match seed {
            Some(sd) => retry_stale_divergence(work, RetrySource::Seed(sd))?,
            None => None,
        };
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
                if p.is_file() && retired.is_none() {
                    std::fs::remove_file(&p)?;
                }
            }
            copy_dir(seed, work)?;
        }
        let mut e = Self::from_dir(work, tdh_dirs)?;
        if let Some((fh, start, aside)) = retired {
            e.after_retry(fh, start, &aside);
        }
        Ok(e)
    }

    fn from_dir(work: &Path, tdh_dirs: Vec<PathBuf>) -> Result<ExecCheck> {
        let r = Resume::load(work)?;
        let cfg = DiskCfg { mem_limit: 8 << 20, cache_bytes: 8 << 20, max_segs: 4, fsync: false, trie_cache_bytes: 8 << 20 };
        let disk = DiskState::open(work, cfg)?;
        if disk.seq() != r.height {
            bail!("executor store in {} is at seq {} but {RESUME_FILE} says height {} (interrupted write): delete the directory to reseed it", work.display(), disk.seq(), r.height);
        }
        let tdh = load_tdh(&tdh_dirs)?;
        let leaves = load_leaves(&tdh_dirs).unwrap_or_default();
        let (eth_acc, outbox_acc, beside_known) = crate::execute::load_beside_lists(work, r.height, &disk);
        let day_members: Option<(u32, Vec<Vec<String>>)> = std::fs::read(work.join(DAY_MEMBERS_FILE)).ok().and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok()).and_then(|v| Some((v["day"].as_u64()? as u32, serde_json::from_value(v["groups"].clone()).ok()?)));
        let st = ExecStatus { level: "state_root_reexecuted", state: "waiting", pre_state_height: r.height, reexecuted_height: None, matched: 0, mismatched: 0, skipped: 0, tx_blocks_matched: 0, halted: None, first_mismatch: None, recent: vec![], persist_error: None, matched_ranges: vec![], failures: vec![], retracted_ranges: vec![], plain: String::new() };
        let failures = load_failures(&failures_path(work));
        // a failure that is still open at the block right after this store's height: the store stays behind it until a snapshot above it is kept
        let mut skipping = failures.iter().position(|f| f.anchor_height.is_none() && f.resolved_at.is_none() && f.height == r.height + 1);
        // a failure for a missing TDH day table did not move the store: after a restart the block is simply run again, which finds the table (a verified or derived day) or asks for it again
        // (`tdh_need`, which a restart lost); the failure entry stays and is marked resolved once the block runs
        let mut retry = false;
        let mut retried_note = None;
        // a block an OLDER version could not run or did not reproduce, with the store intact below it (no divergence mark): this version may support it, so it is run again. The entry
        // stays (marked resolved once the block matches); if it fails again it carries this version and is not retried until the next one.
        if let Some(i) = skipping {
            if failures[i].version.as_deref() != Some(BUILD_VERSION) && !work.join(DIVERGED_FILE).exists() {
                skipping = None;
                retry = true;
                retried_note = Some(format!("light: block {} stopped the ledger check under an older version; this version ({BUILD_VERSION}) runs it again from the saved state at height {}", failures[i].height, r.height));
            }
        }
        if let Some(i) = skipping {
            if failures[i].kind == "unsupported" && (failures[i].reason.contains("TDH weights of day ") || failures[i].reason.contains("handle fixes file not available")) && !work.join(DIVERGED_FILE).exists() {
                skipping = None;
                retry = true;
            }
        }
        Ok(ExecCheck { dir: work.to_path_buf(), disk: Some(disk), height: r.height, last_root: r.block_root, th: r.th, td: r.td, b32: r.b32, rosters: r.rosters, dw: r.dw, parent_slot: r.parent_slot, sched: schedule_with_found_entries(work)?, tdh, leaves, tdh_dirs, import: None, waves: None, last_kept: r.height, pause: None, halt_day: None, tdh_need: None, day_members, eth_acc, outbox_acc, beside_known, halted: None, st, recent: VecDeque::new(), failures, skipping, kept_dir: None, rejected: Default::default(), reanchored: false, retry, runs: vec![], pinned_seed: work.join(PINNED_SEED_FILE).exists(), behind_at: None, retired_note: retried_note })
    }

    /// Seed `work` (which must hold no store) from the kept snapshot with the lowest height that is `<= at_most` (the verifier's tip, so the blocks after it
    /// can still be fed), and open it. Errors say why there is none; the caller then stays at the level without the executor.
    pub fn open_from_kept(work: &Path, kept: &Path, at_most: u64, tdh_dirs: Vec<PathBuf>) -> Result<ExecCheck> {
        Self::open_from_kept_pick(work, kept, at_most, tdh_dirs, false)
    }

    /// Like `open_from_kept`; `newest`: take the highest snapshot at or below `at_most` instead of the lowest. Used after a branch switch, where the blocks below
    /// the snapshot were already checked and only a state at or below the common block is needed.
    pub fn open_from_kept_pick(work: &Path, kept: &Path, at_most: u64, tdh_dirs: Vec<PathBuf>, newest: bool) -> Result<ExecCheck> {
        Self::open_from_kept_with(work, kept, at_most, tdh_dirs, if newest { KeptPick::Newest } else { KeptPick::Oldest })
    }

    /// Like `open_from_kept`, but the kept snapshot of exactly this height (the background replay picks the oldest one whose following blocks are on this computer, which
    /// need not be the oldest one there is). Errors when there is none. A store that already exists in `work` is continued as it is, whatever its height.
    pub fn open_from_kept_exact(work: &Path, kept: &Path, height: u64, tdh_dirs: Vec<PathBuf>) -> Result<ExecCheck> {
        Self::open_from_kept_with(work, kept, u64::MAX, tdh_dirs, KeptPick::Exact(height))
    }

    fn open_from_kept_with(work: &Path, kept: &Path, at_most: u64, tdh_dirs: Vec<PathBuf>, how: KeptPick) -> Result<ExecCheck> {
        // a store that stopped matching: it is replaced by the lowest kept snapshot above the failed block (re-anchor), or refused when there is none
        let mut failed_at: Option<u64> = None;
        let mut how = how;
        // a mark an older version wrote: this build tries the block again, from the newest kept snapshot below it (the bad store is moved aside, not deleted)
        let retired = retry_stale_divergence(work, RetrySource::Kept(kept))?;
        if let Some((_, start, _)) = &retired {
            how = KeptPick::Exact(*start);
        }
        if let Ok(b) = std::fs::read_to_string(work.join(DIVERGED_FILE)) {
            let fh = b.split_whitespace().nth(1).and_then(|x| x.parse::<u64>().ok());
            match fh {
                Some(fh) if list_kept(kept).iter().any(|k| k.height > fh && k.height <= at_most) => failed_at = Some(fh),
                _ => bail!("the executor store in {} stopped matching the chain earlier ({}); delete the directory to reseed it", work.display(), b.trim()),
            }
        }
        if failed_at.is_none() && work.join(RESUME_FILE).exists() {
            let mut e = Self::from_dir(work, tdh_dirs)?;
            e.kept_dir = Some(kept.to_path_buf());
            return Ok(e);
        }
        let list = list_kept(kept);
        let pick = match failed_at {
            Some(fh) => list.iter().filter(|k| k.height > fh && k.height <= at_most).min_by_key(|k| k.height).cloned(),
            None => match how {
                KeptPick::Newest => list.iter().filter(|k| k.height <= at_most).max_by_key(|k| k.height).cloned(),
                KeptPick::Exact(h) => list.iter().find(|k| k.height == h).cloned(),
                KeptPick::Oldest => pick_kept(&list, at_most),
            },
        };
        let Some(pick) = pick else {
            bail!("no kept snapshot at or below height {at_most} in {} ({} kept)", kept.display(), list.len());
        };
        std::fs::create_dir_all(work)?;
        for e in std::fs::read_dir(work)? {
            let p = e?.path();
            // after a retry the old store is already aside; what is left (TDH tables, found rule entries) stays
            if p.is_file() && retired.is_none() {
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
        if pick.pinned {
            std::fs::write(work.join(PINNED_SEED_FILE), b"seeded from a PINNED kept snapshot\n")?;
        }
        // the lists beside the state of that snapshot (rules 13 / 18), when it has them; then the resume record last: an interrupted seeding has none, so the next start seeds again
        if let Ok(b) = std::fs::read(pick.dir.join(BESIDE_FILE)) {
            std::fs::write(work.join(BESIDE_FILE), b)?;
        }
        r.save(work)?;
        let mut e = Self::from_dir(work, tdh_dirs)?;
        e.kept_dir = Some(kept.to_path_buf());
        if let Some((fh, start, aside)) = retired {
            e.after_retry(fh, start, &aside);
        }
        if let Some(fh) = failed_at {
            if let Some(f) = e.failures.iter_mut().find(|f| f.height == fh && f.anchor_height.is_none()) {
                f.anchor_height = Some(pick.height);
            }
            e.save_failures();
        }
        Ok(e)
    }

    /// Write the executor's current state as a kept snapshot (`<kept>/<height>/`) when `KEEP_EVERY` blocks have matched since the last one, and prune to `KEEP_MAX`.
    /// Only a store that matched up to its height (not halted, not diverged) is ever kept. Returns the height kept, if any.
    pub fn keep_snapshot_if_due(&mut self, kept: &Path) -> Result<Option<u64>> {
        if self.halted.is_some() || self.skipping.is_some() || self.st.reexecuted_height != Some(self.height) || self.height < self.last_kept + KEEP_EVERY {
            return Ok(None);
        }
        self.keep_snapshot(kept).map(Some)
    }

    pub fn keep_snapshot(&mut self, kept: &Path) -> Result<u64> {
        self.keep_snapshot_as(kept, false)
    }

    /// `pin`: the directory gets the `PINNED` marker (written before it is renamed into place), so the keeper never evicts it.
    fn keep_snapshot_as(&mut self, kept: &Path, pin: bool) -> Result<u64> {
        use std::io::Write;
        self.disk_mut()?.checkpoint()?;
        let dir = kept.join(self.height.to_string());
        let tmp = kept.join(format!("{}.tmp", self.height));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp)?;
        let n = self.disk_ref()?.range(&[], None)?.count() as u64;
        let mut w = flate2::write::GzEncoder::new(std::io::BufWriter::new(std::fs::File::create(tmp.join(KEPT_STATE))?), flate2::Compression::new(1));
        w.write_all(b"6529STATE1")?;
        w.write_all(&self.height.to_be_bytes())?;
        w.write_all(&n.to_be_bytes())?;
        for kv in self.disk_ref()?.range(&[], None)? {
            let (k, v) = kv?;
            w.write_all(&(k.len() as u32).to_be_bytes())?;
            w.write_all(&k)?;
            w.write_all(&(v.len() as u32).to_be_bytes())?;
            w.write_all(&v)?;
        }
        w.finish()?.flush()?;
        Resume { height: self.height, block_root: self.last_root, state_root: [0; 32], th: self.th.clone(), td: self.td.clone(), b32: self.b32, rosters: self.rosters.clone(), dw: self.dw.clone(), parent_slot: self.parent_slot }.save(&tmp)?;
        crate::execute::save_beside_lists(&tmp, self.height, &self.eth_acc, &self.outbox_acc)?;
        if pin {
            std::fs::write(tmp.join(PINNED_MARKER), b"state below a new ledger rule; kept so the ledger check can always start again from below it\n")?;
        }
        if dir.join(PINNED_MARKER).exists() {
            // never replace a pinned snapshot (it is a seed chosen by the operator)
            let _ = std::fs::remove_dir_all(&tmp);
            self.last_kept = self.height;
            return Ok(self.height);
        }
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::rename(&tmp, &dir)?;
        self.last_kept = self.height;
        let all = list_kept(kept);
        prune_kept(&all);
        Ok(self.height)
    }

    /// Height of the last block the store has executed (the pre-state height until the first block).
    /// The retried failure no longer holds the executor back: the block is run again (the entry stays open until it matches).
    fn after_retry(&mut self, fh: u64, start: u64, aside: &Path) {
        if self.skipping.is_some_and(|i| self.failures.get(i).is_some_and(|f| f.height == fh)) {
            self.skipping = None;
        }
        self.retired_note = Some(retired_text(fh, start, aside));
    }

    /// One line when this open moved a store that an older version had marked diverged aside and restarted from a kept snapshot (taken once).
    pub fn take_retired_note(&mut self) -> Option<String> {
        self.retired_note.take()
    }

    pub fn height(&self) -> u64 {
        self.height
    }

    /// Height of the state this store started from (the kept snapshot it was seeded or last re-anchored on).
    pub fn pre_state_height(&self) -> u64 {
        self.st.pre_state_height
    }

    /// The unbroken runs of matched heights since this store was opened.
    pub fn matched_runs(&self) -> Vec<[u64; 2]> {
        self.runs.iter().map(|r| [r.0, r.1]).collect()
    }

    /// Record failures found by the background replay (`LightNode::replay_tick`) in this store's failures list (`exec-failures.json`), so the page and `/api/failures` show
    /// them. Never removes anything and never makes the store wait behind them: a failure whose height and kind are already listed is left alone (only its anchor is filled in
    /// when the listed one has none and the replay re-anchored), a new one is appended. `open_until`: what an open failure (the replay is still stuck behind it) reports as its anchor.
    /// True when the list changed (and was saved).
    pub fn adopt_failures(&mut self, from: &[ExecFailure], open_until: Option<u64>) -> bool {
        let mut changed = false;
        for f in from {
            let anchor = f.anchor_height.or(open_until);
            // the same entry (height, kind, reason) written by the same version; an entry of another version at the same height is a different, older finding and stays next to the new one
            match self.failures.iter().position(|x| x.height == f.height && x.kind == f.kind && x.reason == f.reason && x.version == f.version) {
                Some(i) => {
                    // an adopted one: follow the replay's anchor; one of this store's own (skipping index) is never touched
                    if self.skipping != Some(i) && self.failures[i].anchor_height != anchor && self.failures[i].at == f.at {
                        self.failures[i].anchor_height = anchor;
                        changed = true;
                    }
                    if self.skipping != Some(i) && self.failures[i].resolved_at != f.resolved_at && self.failures[i].at == f.at {
                        self.failures[i].resolved_at = f.resolved_at;
                        changed = true;
                    }
                }
                None if !self.failures.iter().any(|x| x.height == f.height && x.kind == f.kind && x.version == f.version) => {
                    self.failures.push(ExecFailure { anchor_height: anchor, replay: true, ..f.clone() });
                    changed = true;
                }
                None => {}
            }
        }
        if changed {
            self.save_failures();
        }
        changed
    }

    pub fn last_root(&self) -> B32 {
        self.last_root
    }

    /// True when the store was seeded from a PINNED snapshot: it may replay forward from there however far behind the tip that is.
    pub fn seeded_pinned(&self) -> bool {
        self.pinned_seed
    }

    pub fn parent_slot(&self) -> Option<u64> {
        self.parent_slot
    }

    /// True when the executor can run the next blocks on its own: not halted, not behind a failed block, not paused by a refetch, and below `tip`.
    pub fn can_run_to(&self, tip: u64) -> bool {
        self.halted.is_none() && self.skipping.is_none() && self.pause.is_none() && self.height < tip
    }

    /// The reason of the current pause (a refetch under way, or a plan that could not start), if any.
    pub fn pause_reason(&self) -> Option<&str> {
        self.pause.as_deref()
    }

    /// True once after a live block arrived while the executor was behind it.
    pub fn take_behind(&mut self) -> bool {
        self.behind_at.take().is_some()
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
        if let Ok(t) = load_tdh(&self.tdh_dirs) {
            self.tdh = t;
        }
        if let Ok(l) = load_leaves(&self.tdh_dirs) {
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
        s.matched_ranges = self.runs.iter().map(|r| [r.0, r.1]).collect();
        s.failures = self.failures.clone();
        s.state = if self.waits_for_newer_version().is_some() {
            // not a mismatch: nothing differed, this version just cannot run the block
            "halted"
        } else if self.skipping.is_some() {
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
        match self.disk.as_mut() {
            Some(d) => d.checkpoint(),
            None => Ok(()),
        }
    }

    fn disk_ref(&self) -> Result<&DiskState> {
        self.disk.as_ref().ok_or_else(|| anyhow!("the executor store is closed (a re-anchor failed)"))
    }

    fn disk_mut(&mut self) -> Result<&mut DiskState> {
        self.disk.as_mut().ok_or_else(|| anyhow!("the executor store is closed (a re-anchor failed)"))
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
                match self.runs.last_mut() {
                    Some(l) if l.1 + 1 == h => l.1 = h,
                    _ => self.runs.push((h, h)),
                }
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
    fn abandon(&mut self, h: &Header, why: String) -> ExecOutcome {
        self.cannot(h, format!("unsupported: {why}"), "The checker could not finish this block".into(), true)
    }

    /// Run one accepted block, in chain order. Never panics: a panic inside the executor halts it (the store may be half-written).
    pub fn on_block(&mut self, h: &Header, root: &B32, body: &[u8]) -> ExecOutcome {
        let o = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.step(h, root, body))) {
            Ok(o) => o,
            Err(p) => {
                let msg = p.downcast_ref::<&str>().map(|s| s.to_string()).or_else(|| p.downcast_ref::<String>().cloned()).unwrap_or_else(|| "unknown".into());
                self.cannot(h, format!("unsupported: internal error in the executor at block {} ({msg}); the store may be half-written", h.height), "The checker hit an internal error on this block".into(), true)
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
        if let Some(idx) = self.skipping {
            // the store is stuck behind a failed block: look for a kept snapshot above it (the chain's own state); until there is one, this block is skipped (purple)
            match self.try_reanchor(h.height) {
                Ok(Some(a)) if a < h.height => {
                    return ExecOutcome::Skip { why: format!("re-anchored on the kept snapshot at height {a}; catching up to block {}", h.height), unsupported: false };
                }
                Ok(Some(_)) => {}
                Ok(None) => {
                    let f = &self.failures[idx];
                    return ExecOutcome::Skip { why: format!("ledger check skipped: block {} could not be checked or did not match the network's ledger ({}); waiting for a saved state snapshot above it to continue from", f.height, f.kind), unsupported: true };
                }
                Err(e) => {
                    return self.halt(format!("re-anchoring failed: {e:#}"), false);
                }
            }
        }
        if h.height <= self.height {
            return ExecOutcome::Skip { why: format!("at or below the executor's pre-state (height {})", self.height), unsupported: false };
        }
        if h.height != self.height + 1 {
            // never a halt: the executor is simply behind this block. The node runs the stored blocks in order (`LightNode::run_from_disk`, then a refetch from the peer for the ones it
            // does not hold) and goes on to the tip; this block is skipped (not checked) meanwhile and `behind_since` lets the node see that the executor needs the catch-up.
            self.behind_at = Some(h.height);
            return ExecOutcome::Skip { why: format!("catching up: the executor is at height {}, block {} arrived; it runs the stored blocks in between first", self.height, h.height), unsupported: false };
        }
        self.behind_at = None;
        if h.parent != self.last_root {
            return self.halt(format!("the pre-state is not on this chain: block {} does not build on the block {} the executor stopped at", h.height, self.height), false);
        }
        if h.rule >= FIRST_PINNED_RULE && self.parent_slot.is_some_and(|s| h.rule > crate::fork_table::rule_at_slot(s)) {
            if let Some(k) = self.kept_dir.clone() {
                // a failure to save is reported, never a reason to stop
                if let Err(e) = self.keep_snapshot_as(&k, true) {
                    self.st.persist_error = Some(format!("the snapshot below rule {} could not be saved: {e:#}", h.rule));
                }
            }
        }
        if h.rule > EXEC_RULE {
            return self.cannot(h, format!("unsupported: header rule {} (the executor models rules up to {EXEC_RULE})", h.rule), format!("The checker doesn't know this block's ledger rule yet (rule {}); a newer version of Meme Watcher is needed", h.rule), false);
        }
        // block 46,328 is the rule-7 activation: besides the day roll it starts the second import (groups `0401` / `0402`, clusters `0108`, wave, decision, category and rating records, `050b`
        // doneHeight), 11 blocks (46,328..=46,338) and 44,775 ops by the census of the chain's own state log. Its content is a captured file (the Waves v1 file, `waves_file` /
        // `predict_waves`, docs/EXECUTOR.md 15r): with it the blocks are executed; without it (or with a file that is not the schedule's) this block is a NAMED gap (the store then
        // waits for a kept snapshot above the import), never a root mismatch.
        if (RULE7_IMPORT_FIRST..=RULE7_IMPORT_LAST).contains(&h.height) && self.waves.is_none() && !self.waves_cursor_done() {
            match crate::waves_file::load(&self.tdh_dirs) {
                Ok(Some(p)) => self.waves = Some(p),
                Ok(None) => {
                    return self.cannot(h, format!("unsupported: no data: waves import file not available (~/.meme-watcher/genesis/waves or MEME_WAVES_FILE): block {RULE7_IMPORT_FIRST} starts the rule-7 import (46,328..=46,338: groups, clusters, waves, decisions, categories, ratings), whose rows come from a file the chain does not carry; give the checker that file (docs/EXECUTOR.md 15r) or use a kept snapshot above block 46,338 (for example a seed made with `seed-kept` from a real snapshot)"), "The checker needs the waves import file to verify the rule-7 import (blocks 46,328 to 46,338); it continues from a saved state above them".into(), false);
                }
                Err(e) => {
                    return self.cannot(h, format!("unsupported: no data: the waves import file does not check out: {e:#}"), "The waves import file on this computer is not the one the network used".into(), false);
                }
            }
        }
        if h.height > RULE7_IMPORT_LAST && self.waves.is_some() && self.waves_cursor_done() {
            self.waves = None;
        }
        let parsed = match parse_body(body) {
            Ok(b) => b,
            Err(e) => return self.cannot(h, format!("unsupported: body not readable by the executor: {e:#}"), "The checker cannot read this block's body".into(), false),
        };
        if let Some(day) = missing_tdh_day(&parsed, &self.tdh) {
            // a table may have been dropped into the directory since: look again before giving up
            if let Ok(t) = load_tdh(&self.tdh_dirs) {
                self.tdh = t;
            }
            if let Ok(l) = load_leaves(&self.tdh_dirs) {
                self.leaves = l;
            }
            if missing_tdh_day(&parsed, &self.tdh).is_some() {
                self.halt_day = Some(day);
                // the item of this block (part of the verified body) and the chain's own wallet groups at the state this block runs on: the Watcher can derive the day's list from them
                if let (Some(item), Some(disk)) = (crate::execute::daily_items(&parsed).into_iter().find(|d| d.0 == day).map(|d| d.1.to_vec()), self.disk.as_ref()) {
                    let utc = ((GENESIS_MS + h.slot * SLOT_MS) / 86_400_000) as u32;
                    let members = match &self.day_members {
                        Some((d, g)) if *d == utc => g.clone(),
                        _ => super::tdh_derive_live::members_from_state(&|p| crate::state_predict::View::scan(&DiskView(disk), p)),
                    };
                    self.tdh_need = Some(super::tdh_derive_live::Need { day, item, height: h.height, members });
                }
                return self.cannot(h, format!("unsupported: no data: TDH weights of day {day} (tdh-account-weights[-all]-{day}.json): the state of this block cannot be recomputed until that table is added"), format!("The checker is missing the weights table of day {day}"), false);
            }
        }
        self.resolve_tdh_failure(h.height);
        // without the slot of the previous block every slot-dependent family (checkpoints, fee shares, FFG, votes) is left out and the root "mismatches"
        if self.parent_slot.is_none() {
            return self.cannot(h, "unsupported: no data: the slot of the snapshot's block is unknown (exec-resume.json has no parent_slot); seed it again with `meme-node seed-kept`".into(), "The checker's saved state has no slot for its last block; it needs to be seeded again".into(), false);
        }
        // a vote of a day whose roster the executor lacks cannot be credited: the prediction would silently leave the vote families out and the root would
        // "mismatch" for a reason that is not the chain's. Say what is missing instead (the verifier's roster feed supplies it, see `offer_roster`).
        if let Some(day) = missing_vote_roster_day(&parsed, &self.rosters, &self.dw) {
            return self.cannot(h, format!("unsupported: no data: the roster of day {day} (a vote of that day is in this block); a seed made with `seed-kept` carries only the days of the data folder, the roster feed of the verifier supplies the others"), format!("The checker is missing the validator roster of day {day}"), false);
        }
        // the rule-6 identity import (43,511..=43,647) is a state transition over a captured file the chain does not carry: its units are read from the export's state log
        // (`state-log-commits-<a>-<b>.jsonl.gz`, a <= 43,511 and b >= 43,647) in one of the data folders. Without it the block is a NAMED gap, not a root mismatch.
        if h.height > crate::predict_import::LAST_CALL {
            self.import = None;
        } else if h.height >= crate::predict_import::FIRST_CALL && self.import.is_none() {
            let dirs: Vec<PathBuf> = self.tdh_dirs.iter().flat_map(|d| [d.clone(), d.join("state-full")]).collect();
            // MEME_IDENTITIES_FILE set: the file wins over a state log (the cross-check run); a file that is not the schedule's is a named gap, never ignored
            if std::env::var_os(crate::import_file::ENV).is_some() {
                match crate::import_file::load(&[]) {
                    Ok(o) => self.import = o,
                    Err(e) => {
                        return self.cannot(h, format!("unsupported: no data: the identity import file does not check out: {e:#}"), "The identity import file on this computer is not the one the network used".into(), false);
                    }
                }
            }
            if self.import.is_none() {
                self.import = dirs.iter().find_map(|d| crate::predict_import::ImportOracle::load(d).ok().flatten());
            }
            if self.import.is_none() {
                // the Identities v1 file (MEME_IDENTITIES_FILE or <home>/genesis/identities), the real source of the import; a file that is not the schedule's is a named gap too
                match crate::import_file::load(&self.tdh_dirs) {
                    Ok(o) => self.import = o,
                    Err(e) => {
                        return self.cannot(h, format!("unsupported: no data: the identity import file does not check out: {e:#}"), "The identity import file on this computer is not the one the network used".into(), false);
                    }
                }
            }
            if self.import.is_none() {
                return self.cannot(h, format!("unsupported: no data: the rule-6 identity import (blocks {}..={}) needs the identity import file (identity import file not available: ~/.meme-watcher/genesis/identities or MEME_IDENTITIES_FILE) or the state log of the chain export (state-log-commits-<a>-<b>.jsonl.gz with a <= {} and b >= {}) in the Watcher's data folder (light/, light/exec/ or the exec dir)", crate::predict_import::FIRST_CALL, crate::predict_import::LAST_CALL, crate::predict_import::FIRST_CALL, crate::predict_import::LAST_CALL), "The checker needs the chain export's state log to verify the identity import of blocks 43,511 to 43,647".into(), false);
            }
        }
        // rule 13's handle corrections (block 66,391) come from a private file beside the identities file (`handle_fix_import`); looked for until the import's cursor is written
        if h.rule >= 13 && crate::handle_fix_import::loaded().is_none() && self.disk.as_ref().is_some_and(|d| d.get(&crate::handle_fix_import::key(0x013c, &[])).ok().flatten().is_none()) {
            crate::handle_fix_import::load_from_dirs(&self.tdh_dirs);
            if crate::handle_fix_import::loaded().is_none() {
                return self.cannot(h, format!("unsupported: no data: rule 13's handle corrections (block 66,391) need the private handle fixes file (handle fixes file not available: ~/.meme-watcher/genesis/{} or MEME_HANDLE_FIXES_FILE)", crate::handle_fix_import::file_name()), crate::handle_fix_import::MISSING_PLAIN.into(), false);
            }
        }
        // the head's and the outbox's lists are carried beside the state: `block_end` then runs rule 13's EthInput and rule 18's outbox, and the commitment's slots 11 / 15 are formed below
        crate::block_end::ETH_LEAVES.lock().unwrap().clear();
        crate::block_end::set_beside_carried(self.beside_known);
        // the first block of a UTC day: the groups of the state it runs on are what the TDH of that day is grouped by
        let utc_day = |slot: u64| ((GENESIS_MS + slot * SLOT_MS) / 86_400_000) as u32;
        if self.parent_slot.map(utc_day) != Some(utc_day(h.slot)) || self.day_members.as_ref().is_none_or(|d| d.0 > utc_day(h.slot)) {
            if self.day_members.as_ref().map(|d| d.0) != Some(utc_day(h.slot)) {
                if let Some(disk) = self.disk.as_ref() {
                    let g = super::tdh_derive_live::members_from_state(&|p| crate::state_predict::View::scan(&DiskView(disk), p));
                    let _ = std::fs::write(self.dir.join(DAY_MEMBERS_FILE), serde_json::json!({"day": utc_day(h.slot), "groups": g}).to_string());
                    self.day_members = Some((utc_day(h.slot), g));
                }
            }
        }
        let predicted = {
            let Some(disk) = self.disk.as_ref() else { return self.halt("the executor store is closed (a re-anchor failed)".into(), false) };
            let view = DiskView(disk);
            let cx = Ctx { rosters: &self.rosters, dw: &self.dw, parent_slot: self.parent_slot, tdh: Some(&self.tdh), seq: Some(h.height), import: self.import.as_ref(), waves: self.waves.as_ref(), fee_cover: Default::default(), guess: Default::default(), leaves: Some(&self.leaves) };
            predict_tx(body, &view, &cx)
        };
        let (ops, txr): (Vec<Op>, _) = match predicted {
            Ok(x) => x,
            Err(e) => {
                let why = e.chain().find_map(|c| c.downcast_ref::<Unsupported>().map(|u| u.to_string()).or_else(|| c.downcast_ref::<InvalidTx>().map(|u| u.to_string()))).unwrap_or_else(|| format!("{e:#}"));
                return self.cannot(h, format!("unsupported: {why}"), "The checker doesn't handle something in this block yet".into(), false);
            }
        };
        // diagnostic (default off): the write set of one block, for `meme-node ops-vs-snapshot` (EXEC_OPS_DUMP_H = height, EXEC_OPS_DUMP = file, default <work>/ops-<height>.jsonl)
        if std::env::var("EXEC_OPS_DUMP_H").ok().and_then(|v| v.parse::<u64>().ok()) == Some(h.height) {
            let path = std::env::var("EXEC_OPS_DUMP").map(PathBuf::from).unwrap_or_else(|_| self.dir.join(format!("ops-{}.jsonl", h.height)));
            let text: String = ops.iter().map(|(k, v)| format!("{}\n", serde_json::json!([hex::encode(k), v.as_ref().map(hex::encode)]))).collect();
            let _ = std::fs::write(&path, text);
        }
        if let Some(d) = tx_header_check(h.height, h, txr.as_ref()) {
            let why = format!("{}: executed {:?}, header {:?}", d.kind, d.predicted, d.real);
            return self.fail(h, "tx_results_mismatch", why, "The transactions of this block were executed differently from the network's result".into(), None, None, vec![], false);
        }
        let families: Vec<String> = { let mut f: Vec<u16> = ops.iter().filter(|(k, _)| k.len() >= 2).map(|(k, _)| u16::from_be_bytes([k[0], k[1]])).collect(); f.sort_unstable(); f.dedup(); f.into_iter().take(40).map(|t| format!("{t:04x}")).collect() };
        if let Err(e) = self.disk_mut().and_then(|d| d.apply_commit(h.height, &ops)) {
            return self.halt(format!("store error: {e:#}"), false);
        }
        self.parent_slot = Some(h.slot);
        // roster(D+1), written by the 22:00 fix of this block, is rebuilt from the new state
        for (k, v) in &ops {
            if k.len() == 6 && k[0] == 0x0c && k[1] == 0x17 && v.is_some() {
                let d = u32::from_be_bytes(k[2..6].try_into().unwrap()) as u64;
                if let (false, Some(prev)) = (self.rosters.contains_key(&d), self.rosters.get(&(d - 1))) {
                    let (ids, w) = crate::state_predict::derive_roster_next_l(&DiskView(self.disk.as_ref().expect("store")), prev, GENESIS_MS + h.slot * SLOT_MS, Some(&self.leaves));
                    self.rosters.insert(d, ids);
                    self.dw.insert(d, w);
                }
            }
        }
        // from here the store has moved past the last matched block: whatever follows that is not a Match leaves it unusable (marker file)
        if let Err(e) = fold_beside(&mut self.th, &mut self.td, &mut self.b32, h.height, &parsed) {
            return self.abandon(h, format!("store advanced but the Beside accumulators could not be extended: {e:#}"));
        }
        // slots 11 and 15 of the commitment (rules 13 and 18): the block's Ethereum item leaves join `ethItemAcc`, the roots are read from the state after the block
        for leaf in std::mem::take(&mut *crate::block_end::ETH_LEAVES.lock().unwrap()) {
            self.eth_acc.push(leaf);
        }
        let slots = {
            let rule_now = crate::fork_table::rule_at_slot(h.slot);
            let Some(disk) = self.disk.as_ref() else { return self.abandon(h, "the executor store is closed".into()) };
            let get = |k: &[u8]| disk.get(k).ok().flatten();
            match crate::block_end::commitment_slots(&get, rule_now, &self.eth_acc, &mut self.outbox_acc) {
                Ok(x) => x,
                Err(e) => return self.abandon(h, format!("{e}")),
            }
        };
        let mut computed = match self.commitment_of(h, &slots) {
            Ok(c) => c,
            Err(e) => return self.abandon(h, format!("store advanced but the state root is not computable: {e:#}")),
        };
        // a header of a rule newer than every schedule entry held (rule 11, whose entry is in no binary we hold): the tree roots are ours, only the rule word and the schedule root
        // are in doubt, so the candidate entries are tried against the header's state root. An entry that reproduces it is kept (and saved next to the store) [INF] until the real one is read.
        if computed != h.state_root && self.entry_missing(h) {
            match self.adopt_rule_entry(h, &slots) {
                Ok(Some(name)) => {
                    eprintln!("[exec_check] rule-{} schedule entry candidate `{name}` reproduces the header state root of block {} (INF: the entry is in no binary)", h.rule, h.height);
                    computed = h.state_root;
                }
                Ok(None) => {
                    let why = format!("unsupported: the rule-{} schedule entry is unknown: none of the candidate entries reproduces the state root of block {} (the entry is in no binary we hold, docs/EXECUTOR.md 14zj; set {} to the entry read from a newer validator release); executed {} header {}; words {}", h.rule, h.height, crate::fork_table::RULE11_ENTRY_ENV, hex::encode(computed), hex::encode(h.state_root), self.words_text(h));
                    return self.fail(h, "unsupported", why, format!("The checker does not know the ledger rule {} schedule entry yet", h.rule), None, None, families, true);
                }
                Err(e) => return self.abandon(h, format!("the rule-{} schedule entry search failed: {e:#}", h.rule)),
            }
        }
        if computed != h.state_root {
            let why = format!("state root: executed {} header {}", hex::encode(computed), hex::encode(h.state_root));
            return self.fail(h, "state_root_mismatch", why, "The checker's ledger for this block differs from the network's".into(), Some(hex::encode(computed)), Some(hex::encode(h.state_root)), families, true);
        }
        self.height = h.height;
        self.last_root = *root;
        self.st.tx_blocks_matched += txr.is_some() as u64;
        // the store is at `height` and so is the record: written after every matched block (a crash in between is caught at the next start)
        let rec = Resume { height: h.height, block_root: *root, state_root: h.state_root, th: self.th.clone(), td: self.td.clone(), b32: self.b32, rosters: self.rosters.clone(), dw: self.dw.clone(), parent_slot: self.parent_slot };
        if let Err(e) = rec.save(&self.dir).and_then(|_| crate::execute::save_beside_lists(&self.dir, h.height, &self.eth_acc, &self.outbox_acc)) {
            self.st.persist_error = Some(format!("{e:#}"));
        }
        ExecOutcome::Match
    }

    /// A block whose executed result differs from the header's: recorded (and saved), the store is no longer a chain state (`store_moved`: it applied the block's writes, so a marker keeps a restart
    /// from reusing it), and the executor skips ahead to the next kept snapshot above the block. Never halts.
    #[allow(clippy::too_many_arguments)]
    fn fail(&mut self, h: &Header, kind: &str, reason: String, plain: String, predicted: Option<String>, header_root: Option<String>, families: Vec<String>, store_moved: bool) -> ExecOutcome {
        if store_moved {
            let _ = std::fs::write(self.dir.join(DIVERGED_FILE), format!("height {} {}\nversion {}\n", h.height, reason, BUILD_VERSION));
        }
        let idx = match self.failures.iter().position(|f| f.height == h.height && f.anchor_height.is_none()) {
            // the same block fails again (for instance the table that arrived did not fix it): the entry is open again
            Some(i) => {
                let f = &mut self.failures[i];
                f.resolved_at = None;
                f.version = Some(BUILD_VERSION.into());
                f.kind = kind.into();
                f.reason = reason.clone();
                f.plain = plain;
                f.replay = false;
                i
            }
            None => {
                self.failures.push(ExecFailure { height: h.height, kind: kind.into(), reason: reason.clone(), plain, predicted_root: predicted, header_root, first_family: None, families_written: families, anchor_height: None, at: now_secs(), version: Some(BUILD_VERSION.into()), replay: false, resolved_at: None });
                self.failures.len() - 1
            }
        };
        self.skipping = Some(idx);
        self.save_failures();
        if kind == "unsupported" {
            ExecOutcome::Skip { why: reason, unsupported: true }
        } else {
            ExecOutcome::Mismatch(reason)
        }
    }

    /// A block the executor cannot check (a rule, op, Gap, missing table or internal error): recorded like a mismatch (kind `unsupported`), skipped, re-anchored on a kept snapshot above it. Never halts.
    fn cannot(&mut self, h: &Header, why: String, plain: String, store_moved: bool) -> ExecOutcome {
        self.fail(h, "unsupported", why, plain, None, None, vec![], store_moved)
    }

    fn save_failures(&mut self) {
        let p = failures_path(&self.dir);
        let doc = serde_json::json!({"failures": self.failures});
        let tmp = p.with_extension("json.tmp");
        if std::fs::write(&tmp, doc.to_string()).is_ok() {
            let _ = std::fs::rename(&tmp, &p);
        }
    }

    pub fn set_kept_dir(&mut self, k: Option<PathBuf>) {
        self.kept_dir = k;
    }

    pub fn failures(&self) -> &[ExecFailure] {
        &self.failures
    }

    /// True while the store is behind a failed block and waits for a snapshot above it.
    pub fn skipping(&self) -> bool {
        self.skipping.is_some()
    }

    /// True once after a re-anchor (the caller then runs the catch-up to the tip).
    pub fn take_reanchored(&mut self) -> bool {
        std::mem::take(&mut self.reanchored)
    }

    /// True when the executor holds the roster of `day` (key ids and weights).
    pub fn has_roster(&self, day: u64) -> bool {
        self.rosters.contains_key(&day) && self.dw.contains_key(&day)
    }

    /// Give the executor the roster of a day it lacks (a snapshot seeded with `seed-kept` carries only the days the data folder has). The caller passes
    /// rosters the chain confirmed (`RosterFeed::confirmed`: every vote field x of the day names this roster's root). Never replaces a roster it holds.
    /// True when it was added.
    pub fn offer_roster(&mut self, day: u64, ids: Vec<B32>, w: DayW) -> bool {
        if self.has_roster(day) {
            return false;
        }
        self.rosters.insert(day, ids);
        self.dw.insert(day, w);
        self.withdraw_roster_failure(day);
        true
    }

    /// A failure recorded for a missing roster of `day` (the store did not move) is withdrawn when the roster is there: the block is executed again from the executor's height.
    fn withdraw_roster_failure(&mut self, day: u64) {
        let Some(idx) = self.skipping else { return };
        let f = &self.failures[idx];
        if f.anchor_height.is_none() && f.kind == "unsupported" && f.reason.contains(&format!("the roster of day {day} ")) && !self.dir.join(DIVERGED_FILE).exists() {
            self.failures.remove(idx);
            self.skipping = None;
            self.retry = true;
            self.save_failures();
        }
    }

    /// True once after a failure was withdrawn because its missing roster arrived (the caller then runs the catch-up).
    pub fn take_retry(&mut self) -> bool {
        std::mem::take(&mut self.retry)
    }

    /// The day whose TDH table the failure the store waits behind is missing (`unsupported: no data: TDH weights of day N ...`), when it is such a failure and still open.
    fn tdh_wait_day(&self) -> Option<u32> {
        let f = &self.failures[self.skipping?];
        if f.anchor_height.is_some() || f.kind != "unsupported" || f.resolved_at.is_some() {
            return None;
        }
        f.reason.split("TDH weights of day ").nth(1)?.split_whitespace().next()?.parse().ok()
    }

    /// The need of the last stop for a missing TDH day table, once (see `tdh_derive_live`).
    pub fn take_tdh_need(&mut self) -> Option<super::tdh_derive_live::Need> {
        self.tdh_need.take()
    }

    /// The block of a ledger rule this version does not know, when the store waits below it.
    pub fn waits_for_newer_version(&self) -> Option<u64> {
        let f = &self.failures[self.skipping?];
        (f.anchor_height.is_none() && f.kind == "unsupported" && f.reason.starts_with("unsupported: header rule ")).then_some(f.height)
    }

    /// The day whose TDH list the executor waits for, and the plain words of the failure it waits behind (for the status sentence).
    pub fn waiting_for(&self) -> Option<(Option<u32>, String)> {
        let f = &self.failures[self.skipping?];
        Some((self.tdh_wait_day(), f.plain.clone()))
    }

    /// True while the store waits behind a failure for a missing TDH day table (the replay then says so instead of "waiting for a saved state").
    pub fn waits_for_tdh_table(&self) -> bool {
        self.tdh_wait_day().is_some()
    }

    /// A failure for a missing TDH table ends when the table is there: the verified store (`light/tdh/day-<N>/`, `tdh_fetch`) or a file somebody dropped into one of the folders. The store did not
    /// move behind such a failure (the block was never applied), so the block is simply run again from the executor's height; `take_retry` then tells the caller to run the catch-up. The failure entry
    /// is NOT removed: it stays in `exec-failures.json` and is marked resolved (`resolved_at`) once the block has been executed with the table. True when a retry was armed.
    pub fn retry_if_tdh_arrived(&mut self) -> bool {
        let Some(day) = self.tdh_wait_day() else { return false };
        if self.dir.join(DIVERGED_FILE).exists() {
            return false;
        }
        // cheap look first: a file of the day in one of the folders (this runs every few seconds while the store waits)
        let n = |p: &str| format!("{p}{day}.json");
        let names = [n("tdh-account-weights-"), n("tdh-account-weights-all-"), n("tdh-wallet-leaves-own-")];
        let here = self.tdh_dirs.iter().any(|d| names.iter().any(|f| d.join(f).is_file()) || d.join("tdh").join(format!("day-{day}")).join(&names[2]).is_file());
        if !here {
            return false;
        }
        if let Ok(t) = load_tdh(&self.tdh_dirs) {
            self.tdh = t;
        }
        if let Ok(l) = load_leaves(&self.tdh_dirs) {
            self.leaves = l;
        }
        if !self.tdh.has_day(day) {
            return false;
        }
        self.skipping = None;
        self.retry = true;
        true
    }

    /// Failures written by an OLDER version whose block this version has since re-executed and matched (`runs`: the live check's and the replay's matched ranges of this run) are marked
    /// resolved (kept in the list, never removed). An entry of this version is never touched here. True when the list changed (and was saved).
    pub fn mark_reverified(&mut self, runs: &[[u64; 2]]) -> bool {
        let now = now_secs();
        let mut changed = false;
        for (i, f) in self.failures.iter_mut().enumerate() {
            if self.skipping == Some(i) || f.resolved_at.is_some() || f.version.as_deref() == Some(BUILD_VERSION) || !runs.iter().any(|r| r[0] <= f.height && f.height <= r[1]) {
                continue;
            }
            f.resolved_at = Some(now);
            changed = true;
        }
        if changed {
            self.save_failures();
        }
        changed
    }

    /// The block at `height` got past the TDH-table check: a failure that was waiting for a table at this height is resolved (kept, marked).
    fn resolve_tdh_failure(&mut self, height: u64) {
        let mut changed = false;
        for f in self.failures.iter_mut().filter(|f| f.height == height && f.anchor_height.is_none() && f.resolved_at.is_none() && f.reason.contains("no data: TDH weights of day ")) {
            f.resolved_at = Some(now_secs());
            changed = true;
        }
        if changed {
            self.save_failures();
        }
    }

    /// The day of the roster a recorded failure is waiting for, when the executor is behind such a failure and does not hold it.
    pub fn wanted_roster_day(&self) -> Option<u64> {
        let f = &self.failures[self.skipping?];
        let day: u64 = f.reason.split("the roster of day ").nth(1)?.split_whitespace().next()?.parse().ok()?;
        (!self.has_roster(day)).then_some(day)
    }

    /// Day rosters rebuilt from the executor's own state: a day with a `0c17` record after the days held and no roster is derived from 0c13 / 0c15 / 0c12 and taken when the
    /// root recomputed from it equals the record's root (`execute::rosters_from_state`). Returns the notes (one per day tried).
    pub fn offer_from_state(&mut self) -> Vec<String> {
        let Some(disk) = self.disk.as_ref() else { return vec![] };
        let (_, mut r17, ..) = crate::execute::roster_inputs(&DiskView(disk));
        let top = self.rosters.keys().copied().max().unwrap_or(0);
        r17.retain(|d, _| *d > top && !(self.rosters.contains_key(d) && self.dw.contains_key(d)));
        if r17.is_empty() {
            return vec![];
        }
        let before: Vec<u64> = r17.keys().copied().collect();
        let notes = crate::execute::rosters_from_state(&DiskView(disk), &r17, &mut self.rosters, &mut self.dw);
        for d in before {
            if self.has_roster(d) {
                self.withdraw_roster_failure(d);
            }
        }
        notes
    }

    /// Fallback for a day roster the roster feed could not supply: the validator folder's `lists/roster` (read only; see `execute::rosters_from_chain_folder`). Never replaces a held roster.
    pub fn offer_from_chain_folder(&mut self, chain: &Path, votes_x: &BTreeMap<u64, std::collections::BTreeSet<B32>>) -> Result<Vec<String>> {
        let Some(disk) = self.disk.as_ref() else { return Ok(vec![]) };
        let before: Vec<u64> = self.rosters.keys().copied().collect();
        let notes = crate::execute::rosters_from_chain_folder(disk, chain, votes_x, &mut self.rosters, &mut self.dw)?;
        let new: Vec<u64> = self.rosters.keys().copied().filter(|d| !before.contains(d)).collect();
        for d in new {
            self.withdraw_roster_failure(d);
        }
        Ok(notes)
    }

    /// True when the executor waits behind a failed block and a usable kept snapshot above it exists (not above `at_most`): `try_reanchor` would move it.
    pub fn can_reanchor(&self, at_most: u64) -> bool {
        let (Some(idx), Some(kept)) = (self.skipping, self.kept_dir.as_ref()) else { return false };
        let fh = self.failures[idx].height;
        list_kept(kept).iter().any(|k| k.height > fh && k.height <= at_most && !self.rejected.contains(&k.height))
    }

    /// While stuck behind a failed block: re-anchor on the lowest kept snapshot above it that is not above `at_most` (the chain's own state, seeded like `seed-kept`). Returns the snapshot's height
    /// when it re-anchored. The snapshot is checked by the chain itself: the next block must build on its block root, else the executor halts as for any wrong pre-state.
    pub fn try_reanchor(&mut self, at_most: u64) -> Result<Option<u64>> {
        let (Some(idx), Some(kept)) = (self.skipping, self.kept_dir.clone()) else { return Ok(None) };
        let fh = self.failures[idx].height;
        let Some(pick) = list_kept(&kept).into_iter().filter(|k| k.height > fh && k.height <= at_most && !self.rejected.contains(&k.height)).min_by_key(|k| k.height) else { return Ok(None) };
        let r = Resume::load(&pick.dir)?;
        if r.height != pick.height {
            self.rejected.insert(pick.height);
            bail!("kept snapshot {} says height {}", pick.dir.display(), r.height);
        }
        let raw = read_gz(&pick.dir.join(KEPT_STATE))?;
        let (seq, mut it) = snapshot_records(&raw)?;
        if seq != pick.height {
            self.rejected.insert(pick.height);
            bail!("kept snapshot {} holds state at height {seq}", pick.dir.display());
        }
        // close the store, replace its files with the snapshot, reopen
        self.disk = None;
        for e in std::fs::read_dir(&self.dir)? {
            let p = e?.path();
            if p.is_file() {
                std::fs::remove_file(&p)?;
            }
        }
        let cfg = DiskCfg { mem_limit: 8 << 20, cache_bytes: 8 << 20, max_segs: 4, fsync: false, trie_cache_bytes: 8 << 20 };
        let mut disk = DiskState::open(&self.dir, cfg)?;
        disk.load_snapshot(seq, &mut it)?;
        drop(raw);
        disk.checkpoint()?;
        r.save(&self.dir)?;
        self.disk = Some(disk);
        self.height = r.height;
        self.last_root = r.block_root;
        self.th = r.th;
        self.td = r.td;
        self.b32 = r.b32;
        // a day roster the executor was given (roster feed, validator folder) and the snapshot's resume lacks is kept: rosters are facts of the chain, not of a height
        let (old_r, old_dw) = (std::mem::take(&mut self.rosters), std::mem::take(&mut self.dw));
        self.rosters = r.rosters;
        self.dw = r.dw;
        for (d, ids) in old_r {
            if let (false, Some(w)) = (self.has_roster(d), old_dw.get(&d)) {
                self.rosters.insert(d, ids);
                self.dw.insert(d, w.clone());
            }
        }
        self.parent_slot = r.parent_slot;
        self.last_kept = r.height;
        self.st.pre_state_height = r.height;
        self.skipping = None;
        self.reanchored = true;
        self.failures[idx].anchor_height = Some(pick.height);
        self.save_failures();
        Ok(Some(pick.height))
    }

    fn commitment_of(&self, h: &Header, slots: &(B32, B32)) -> Result<B32> {
        Ok(crate::rule19::commit::commitment19(&self.words_with(h, &self.sched)?, &slots.0, &slots.1))
    }

    /// The header's rule is newer than the newest schedule entry in force at its slot.
    fn entry_missing(&self, h: &Header) -> bool {
        // only for rules whose entry is not in a release we hold (rule 11, `Evidence::HeaderOnly`); the table's rules 1..=10 have theirs, and a header that claims a rule the slot does not have is a plain mismatch
        h.rule > 10 && h.rule <= EXEC_RULE && h.rule == crate::fork_table::rule_at_slot(h.slot) && h.rule > self.sched.iter().filter(|e| e.a <= h.slot).map(|e| e.version).max().unwrap_or(1)
    }

    /// Try the candidate entries for `h.rule` (`execute::find_rule_entry`); the one that reproduces the header's state root becomes the schedule and is saved.
    fn adopt_rule_entry(&mut self, h: &Header, slots: &(B32, B32)) -> Result<Option<String>> {
        let mut err = None;
        let found = crate::execute::find_rule_entry(&self.sched, h.rule, h.slot, |v| match self.words_with(h, v) {
            Ok(w) => crate::rule19::commit::commitment19(&w, &slots.0, &slots.1) == h.state_root,
            Err(e) => { err = Some(e); false }
        });
        if let Some(e) = err {
            return Err(e);
        }
        let Some((name, v)) = found else { return Ok(None) };
        if let Some(e) = v.iter().find(|e| e.version == h.rule) {
            if let Err(e) = save_found_entry(&self.dir, e) {
                self.st.persist_error = Some(format!("rule entry not saved: {e}"));
            }
        }
        self.sched = v;
        Ok(Some(name))
    }

    /// The public commitment words of a block (roots, no state content) as text, for a search outside the process.
    fn words_text(&self, h: &Header) -> String {
        match self.words_with(h, &self.sched) {
            Ok(w) => format!("rule {} height {} slot_start_ms {} epoch {} tree1 {} tree2 {} b80 {} tdh {} roster_d {} roster_d1 {} next_day_slot {} txh {} sched {}", w.rule, w.height, w.slot_start_ms, w.epoch, hex::encode(w.tree1), hex::encode(w.tree2), hex::encode(w.b80), hex::encode(w.tdh), hex::encode(w.roster_d), hex::encode(w.roster_d1), w.next_day_slot, hex::encode(w.txh), hex::encode(w.sched)),
            Err(e) => format!("(not computable: {e:#})"),
        }
    }

    fn words_with(&self, h: &Header, sched: &[SchedEntry]) -> Result<Words> {
        let ((t1, _), (t2, _)) = self.disk_ref()?.roots()?;
        let slot_start_ms = GENESIS_MS + SLOT_MS * h.slot;
        let day = (slot_start_ms / 86_400_000) as u32;
        let roster = |d: u32| -> Option<B32> { self.disk_ref().ok()?.get(&[&[0x0c, 0x17][..], &d.to_be_bytes()].concat()).ok().flatten().and_then(|v| v.get(4..36).and_then(|x| x.try_into().ok())) };
        let (rd, rd1, nd) = match (roster(day), roster(day + 1)) {
            (Some(r), Some(r1)) => (r, r1, ((day as u64 + 1) * 86_400_000 - GENESIS_MS) / SLOT_MS),
            (Some(r), None) => (r, [0; 32], 0),
            (None, _) => return Err(anyhow!("no roster record for day {day}")),
        };
        let rule = sched.iter().filter(|e| e.a <= h.slot).map(|e| e.version).max().unwrap_or(1);
        Ok(Words {
            r: NETWORK_ID,
            tree1: t1,
            tree2: t2,
            b80: self.b32,
            tdh: listacc_root("6529.TdhCycleAcc.v1", self.td.count, &self.td.peaks),
            roster_d: rd,
            roster_d1: rd1,
            txh: listacc_root("6529.TxHistory.v2", self.th.count, &self.th.peaks),
            sched: schedule_root(sched, h.slot),
            height: h.height,
            slot_start_ms,
            epoch: h.slot / 8,
            next_day_slot: nd,
            rule,
        })
    }
}

/// The day of the first vote in the block whose roster (ids or weights) is not held; None when every vote's day is covered or the block has no votes.
fn missing_vote_roster_day(b: &crate::body::Body, rosters: &BTreeMap<u64, Vec<B32>>, dw: &BTreeMap<u64, DayW>) -> Option<u64> {
    let votes = b.sections.iter().find(|s| s.0 == 3)?;
    for it in &votes.1 {
        let v = crate::votes::parse_vote(it).ok()?;
        let day = crate::consensus::model::day_of_slot(v.slot);
        if !rosters.contains_key(&day) || !dw.contains_key(&day) {
            return Some(day);
        }
    }
    None
}

#[cfg(test)]
mod sched_tests {
    use super::*;
    /// The Watcher's schedule holds the real entries up to rule 10 (rule 11 only when its entry is known): the rule word and schedule root of a rule-10 block (55,058, slot 59,195) equal the CLI's.
    #[test]
    fn the_watcher_schedule_reaches_the_executor_rule() {
        let s = schedule_with_rule6().unwrap();
        let known11 = crate::fork_table::entry(11).is_some();
        assert_eq!(EXEC_RULE, 19);
        assert!(known11);
        assert_eq!(s.iter().map(|e| e.version).max(), Some(19), "rules 12..19 come from the public validator's schedule (fork_table::SCHEDULE_V19)");
        let cli = crate::execute::known_schedule(&parse_schedule(include_bytes!("../../testdata/state-full/schedule-v1-v5.bin")).unwrap(), 10);
        assert_eq!(crate::state::schedule_root(&s, 59_195), crate::state::schedule_root(&cli, 59_195));
        // a block before rule 10 does not see the entry
        assert_ne!(crate::state::schedule_root(&s, 59_039), crate::state::schedule_root(&s, 59_040));
        // the last rule-10 block (57,775, slot 61,919) has the rule-10 root with or without a rule-11 entry
        assert_eq!(crate::state::schedule_root(&s, 61_919), crate::state::schedule_root(&cli, 61_919));
    }

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("meme-node-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// An entry found at the first rule-11 block is saved next to the store and comes back with the schedule after a restart; lines that do not fit the table are ignored.
    #[test]
    fn a_found_rule_11_entry_survives_a_restart() {
        let d = tmp("rule-entries");
        let base = schedule_with_rule6().unwrap();
        assert!(load_found_entries(&d).is_empty());
        let e = SchedEntry { version: 11, params: vec![(0x061d, 6400u32.to_be_bytes().to_vec())], a: crate::fork_table::SLOT_R11, b: GENESIS_MS + crate::fork_table::SLOT_R11 * SLOT_MS, word: [0; 32] };
        save_found_entry(&d, &e).unwrap();
        // junk lines: wrong slot, wrong version word, not hex
        let late = SchedEntry { a: 61_921, ..e.clone() };
        let mut t = std::fs::read_to_string(d.join(RULE_ENTRIES_FILE)).unwrap();
        t.push_str(&format!("11 {}\n10 {}\nx zz\n", hex::encode(crate::fork_table::entry_bytes(&late)), hex::encode(crate::fork_table::entry_bytes(&e))));
        std::fs::write(d.join(RULE_ENTRIES_FILE), t).unwrap();
        let s = schedule_with_found_entries(&d).unwrap();
        assert_eq!(s.len(), base.len() + (crate::fork_table::entry(11).is_none() as usize));
        if crate::fork_table::entry(11).is_none() {
            assert_eq!(s.last().map(|x| (x.version, x.a)), Some((11, 61_920)));
            assert_ne!(crate::state::schedule_root(&s, 61_920), crate::state::schedule_root(&base, 61_920));
            assert_eq!(crate::state::schedule_root(&s, 61_919), crate::state::schedule_root(&base, 61_919));
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A store stopped behind a missing TDH table goes on when the table is in the verified store (`light/tdh/day-<N>/`), keeps its failure entry (marked resolved only once the block
    /// has run with the table), and a table of another day or a failure of another kind does not arm a retry.
    #[test]
    fn a_missing_tdh_table_failure_is_retried_when_the_verified_day_arrives_and_is_never_removed() {
        let light = tmp("tdh-retry-light");
        let root = super::super::replay_seed::install_seed(&tmp("tdh-retry-seed")).unwrap();
        let mut ex = ExecCheck::open_from_kept_exact(&tmp("tdh-retry-work"), &root, super::super::replay_seed::HEIGHT, vec![light.clone()]).unwrap();
        let mk = |reason: &str| ExecFailure { height: ex.height() + 1, kind: "unsupported".into(), reason: reason.into(), plain: "p".into(), predicted_root: None, header_root: None, first_family: None, families_written: vec![], anchor_height: None, at: 1, version: None, replay: false, resolved_at: None };
        ex.failures.push(mk("unsupported: no data: TDH weights of day 20792 (tdh-account-weights[-all]-20792.json): the state of this block cannot be recomputed until that table is added"));
        ex.skipping = Some(0);
        assert_eq!(ex.tdh_wait_day(), Some(20_792));
        assert!(!ex.retry_if_tdh_arrived(), "no table yet");
        // a verified list of ANOTHER day does not help
        let put = |day: u32| {
            let dd = light.join("tdh").join(format!("day-{day}"));
            std::fs::create_dir_all(&dd).unwrap();
            let leaf = format!("{}{}{}{}01", hex::encode([7u8; 20]), hex::encode([9u8; 32]), hex::encode(500u64.to_be_bytes()), hex::encode(500u64.to_be_bytes()));
            std::fs::write(dd.join(format!("tdh-wallet-leaves-own-{day}.json")), format!("{{\"format\":1,\"day\":{day},\"leaves\":[\"{leaf}\"]}}")).unwrap();
        };
        put(20_791);
        assert!(!ex.retry_if_tdh_arrived());
        put(20_792);
        assert!(ex.retry_if_tdh_arrived());
        assert!(ex.tdh.has_day(20_792) && ex.leaves.has_day(20_792));
        assert!(!ex.skipping() && ex.take_retry());
        // the entry is still there, still open until the block runs; running the block past the table check resolves it
        assert_eq!((ex.failures.len(), ex.failures[0].resolved_at), (1, None));
        ex.resolve_tdh_failure(ex.height() + 1);
        assert_eq!(ex.failures.len(), 1);
        assert!(ex.failures[0].resolved_at.is_some());
        // a failure of another kind (a mismatch) never arms a retry
        ex.failures.push(ExecFailure { kind: "state_root_mismatch".into(), reason: "state root: no data: TDH weights of day 20793".into(), height: ex.height() + 2, ..ex.failures[0].clone() });
        ex.failures[1].resolved_at = None;
        ex.skipping = Some(1);
        put(20_793);
        assert!(!ex.retry_if_tdh_arrived());
        for d in [light] {
            let _ = std::fs::remove_dir_all(d);
        }
    }
}
