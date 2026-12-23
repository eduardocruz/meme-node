//! The pinned start state of the background replay (docs/EXECUTOR.md update 15s).
//!
//! The Watcher's background replay (`LightNode::replay_open`) normally starts from the OLDEST kept snapshot, which is far above Nov 30 and Dec 1 (blocks 43,511..=47,659), so
//! those days could never turn green. The repository's own state after block 37,414 (`testdata/state-full/state-snapshot-37414.snap.gz`, 9,281 records, public chain data) is a start
//! state that ships with the program: when the inputs below are on this computer the replay starts there instead and runs 37,415 -> the live check's start (rules 1..5, the rule-6
//! identity import, rule 6, the rule-7 waves import), marking every block whose recomputed state root equals the header green.
//!
//! What the pinned replay needs, and where the Watcher gets each part:
//!
//! | input | source |
//! |---|---|
//! | the state after 37,414 | embedded (`SNAPSHOT_GZ`), written to `light/replay-seed/37414/state.snap.gz` |
//! | the resume record (beside accumulators, header root and slot of block 37,414, day rosters) | embedded (`RESUME_GZ`, made with `meme-node seed-kept` from the public chain export), written next to it |
//! | TDH weights of days 20785, 20786 (`tdh-account-weights[-all]-<day>.json`) | embedded (`testdata/consensus`), written to `light/replay-inputs/` |
//! | the validator's own wallet lists of days 20787 and 20788 (`tdh-wallet-leaves-own-<day>.json`, public, from block 43,543 and 46,3xx) | embedded (`data/*.json.gz`), written to `light/replay-inputs/` |
//! | day rosters after 20784, the schedule entries of rules 1..10 | the executor's own state and the embedded schedule (`schedule-v1-v5.bin`, `fork_table`), the verifier's roster feed |
//! | the verified headers 37,415.. | `light/headers.log` (the verifier's own log) |
//! | the blocks 37,415..=47,659 | `light/bodies` (kept contents; `keep_bodies_from_height` now defaults to 37,415, `chain/raw` first, then peers) |
//! | the Identities v1 file (rule-6 import, blocks 43,511..=43,647) | `~/.meme-watcher/genesis/identities` (private, extracted from the official app, never in the repository) |
//! | the Waves v1 file (rule-7 import, blocks 46,328..=46,338) | `~/.meme-watcher/genesis/waves` (same) |
//!
//! A file the user put in `light/` (or `light/exec`) with the same name as a bundled input wins over the bundled one (`TdhTables::load`: the first directory with a name wins).
use super::exec_check::KEPT_STATE;
use crate::execute::RESUME_FILE;
use anyhow::{Context, Result};
use std::path::{Path, PathBuf};

/// The height of the bundled state (the block it is the state AFTER).
pub const HEIGHT: u64 = 37_414;
/// Its first block to run.
pub const FIRST_BLOCK: u64 = HEIGHT + 1;
/// Folder of the Watcher's `light/` folder that holds the seed as a kept-snapshot layout: `replay-seed/37414/{state.snap.gz, exec-resume.json}`.
pub const SEED_DIR: &str = "replay-seed";
/// Folder of the Watcher's `light/` folder that holds the bundled TDH inputs.
pub const INPUTS_DIR: &str = "replay-inputs";
/// The `exec_replay.seed` text of a replay that started from the bundled state.
pub const SEED_PINNED: &str = "pinned 37414";

/// The `exec_replay.seed` text for a start state at `height` (`SEED_PINNED` for the bundled one).
pub fn pinned_label(height: u64) -> String {
    format!("pinned {height}")
}

/// Tests only: a synthetic start state in the kept-snapshot layout (`<dir>/<height>/{state.snap.gz, exec-resume.json}`) and the answer about the identity import data, in place
/// of the bundled state and the file on disk.
#[derive(Clone, Debug)]
pub struct Override {
    pub height: u64,
    pub dir: PathBuf,
    pub identities: Identities,
}

/// The plain sentence shown when the identity import data is not on this computer.
pub const IDENTITIES_MISSING: &str = "Nov 30 and Dec 1 need the identity import data (a file inside the official app): put it at ~/.meme-watcher/genesis/identities";

static SNAPSHOT_GZ: &[u8] = include_bytes!("../../testdata/state-full/state-snapshot-37414.snap.gz");
static RESUME_GZ: &[u8] = include_bytes!("../../data/replay-seed-37414-resume.json.gz");

/// (file name, bytes, gzip?) of the bundled TDH inputs.
static INPUTS: [(&str, &[u8], bool); 5] = [
    ("tdh-account-weights-20785.json", include_bytes!("../../testdata/consensus/tdh-account-weights-20785.json"), false),
    ("tdh-account-weights-20786.json", include_bytes!("../../testdata/consensus/tdh-account-weights-20786.json"), false),
    ("tdh-account-weights-all-20786.json", include_bytes!("../../testdata/consensus/tdh-account-weights-all-20786.json"), false),
    ("tdh-wallet-leaves-own-20787.json", include_bytes!("../../data/tdh-wallet-leaves-own-20787.json.gz"), true),
    ("tdh-wallet-leaves-own-20788.json", include_bytes!("../../data/tdh-wallet-leaves-own-20788.json.gz"), true),
];

fn gunzip(b: &[u8]) -> Result<Vec<u8>> {
    use std::io::Read;
    let mut o = Vec::new();
    flate2::read::MultiGzDecoder::new(b).read_to_end(&mut o)?;
    Ok(o)
}

/// Write `bytes` to `path` through a temporary file, unless the file already holds exactly them.
fn put(path: &Path, bytes: &[u8]) -> Result<()> {
    if std::fs::read(path).ok().as_deref() == Some(bytes) {
        return Ok(());
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, bytes).with_context(|| format!("writing {}", tmp.display()))?;
    std::fs::rename(&tmp, path).with_context(|| format!("replacing {}", path.display()))?;
    Ok(())
}

/// Lay the bundled start state out as a kept-snapshot folder under `light/replay-seed/` and return that folder (the `kept` argument of `ExecCheck::open_from_kept_exact`).
pub fn install_seed(light: &Path) -> Result<PathBuf> {
    let root = light.join(SEED_DIR);
    let dir = root.join(HEIGHT.to_string());
    std::fs::create_dir_all(&dir)?;
    // the resume record goes last: a folder without it is not listed as a kept snapshot
    put(&dir.join(KEPT_STATE), SNAPSHOT_GZ)?;
    put(&dir.join(RESUME_FILE), &gunzip(RESUME_GZ)?)?;
    Ok(root)
}

/// The bundled validator-own wallet list of `day` (`tdh-wallet-leaves-own-<day>.json`, days 20787 and 20788; public, root-checked) as JSON text. The CLI `execute` falls back to these when its
/// data folder has no such file, so a replay never silently prices day 20788 with the Ethereum-derived substitute (docs/EXECUTOR.md 15x).
pub fn bundled_own_list(day: u32) -> Option<String> {
    let name = format!("tdh-wallet-leaves-own-{day}.json");
    let (_, bytes, gz) = INPUTS.iter().find(|i| i.0 == name)?;
    let raw = if *gz { gunzip(bytes).ok()? } else { bytes.to_vec() };
    String::from_utf8(raw).ok()
}

/// The days that have a bundled own list.
pub fn bundled_own_days() -> Vec<u32> {
    INPUTS.iter().filter_map(|i| i.0.strip_prefix("tdh-wallet-leaves-own-")?.strip_suffix(".json")?.parse().ok()).collect()
}

/// Write the bundled TDH inputs to `light/replay-inputs/` and return that folder.
pub fn install_inputs(light: &Path) -> Result<PathBuf> {
    let dir = light.join(INPUTS_DIR);
    std::fs::create_dir_all(&dir)?;
    for (name, bytes, gz) in INPUTS.iter() {
        if *gz {
            put(&dir.join(name), &gunzip(bytes)?)?;
        } else {
            put(&dir.join(name), bytes)?;
        }
    }
    Ok(dir)
}

/// The names of the bundled TDH inputs (for the status and the tests).
pub fn input_names() -> Vec<&'static str> {
    INPUTS.iter().map(|i| i.0).collect()
}

/// The state of the identity import data on this computer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Identities {
    /// No file (`~/.meme-watcher/genesis/identities`, `MEME_IDENTITIES_FILE`).
    Absent,
    /// A file is there but it does not hash to the schedule's `importFileHash` (or cannot be read): the text says why, in plain words.
    Wrong(String),
    /// The file is the schedule's file.
    Ready,
}

/// Look for the identity import file the way the executor does (`import_file::locate`) and check its keccak256 against the schedule's `importFileHash`.
pub fn identities(dirs: &[PathBuf]) -> Identities {
    let Some(p) = crate::import_file::locate(dirs) else { return Identities::Absent };
    match crate::import_file::hash_matches(&p) {
        Ok(true) => Identities::Ready,
        Ok(false) => Identities::Wrong(format!("The identity import data at {} is not the file the network used", p.display())),
        Err(e) => Identities::Wrong(format!("The identity import data at {} cannot be read ({e:#})", p.display())),
    }
}

/// What the replay looks at when it chooses its start state.
#[derive(Debug, Clone)]
pub struct Facts {
    /// The height of the start state (`HEIGHT`; another one only in tests).
    pub pinned: u64,
    pub identities: Identities,
    /// Where the live check starts (the replay's end) and the verifier's tip.
    pub live_pre: u64,
    pub tip: u64,
    /// The verified header of block 37,415 is in the header log, and its contents are stored on this computer.
    pub first_header: bool,
    pub first_block: bool,
    /// The contents of the missing blocks are still being fetched again (the backfill has work or has not planned yet).
    pub bodies_arriving: bool,
    /// The configured first kept height is above 37,415 (the user's own setting): the blocks cannot arrive by themselves.
    pub keep_from_above: Option<u64>,
    /// Kept snapshots by height (ascending), with whether the block after each is stored.
    pub kept: Vec<(u64, bool)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Choice {
    /// Start from the bundled state at 37,414.
    Pinned,
    /// Start from the oldest usable kept snapshot (the earlier behaviour).
    Kept(u64),
    /// The pinned start is wanted but the blocks have not arrived yet: do not start anything (a replay from a kept snapshot would be final for this version).
    Wait,
    /// No replay: nothing below the live check's start can be recomputed.
    Nothing,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    pub choice: Choice,
    /// One plain sentence for the status when the pinned start is not (yet) possible.
    pub hint: Option<String>,
}

/// The seed selection: pure, so every branch is tested. The pinned start needs the identity import file, the stored blocks and headers from 37,415, and a live check that starts above 37,414.
pub fn decide(f: &Facts) -> Decision {
    let kept_pick = || f.kept.iter().find(|(h, stored)| *h < f.live_pre && *h < f.tip && *stored).map(|(h, _)| *h);
    let fallback = |hint: Option<String>| Decision { choice: kept_pick().map(Choice::Kept).unwrap_or(Choice::Nothing), hint };
    if f.live_pre <= f.pinned || f.tip <= f.pinned {
        return fallback(None);
    }
    match &f.identities {
        Identities::Absent => return fallback(Some(IDENTITIES_MISSING.to_string())),
        Identities::Wrong(why) => return fallback(Some(format!("{why}: Nov 30 and Dec 1 need the identity import data (a file inside the official app) at ~/.meme-watcher/genesis/identities"))),
        Identities::Ready => {}
    }
    if !f.first_header {
        return fallback(Some(format!("Nov 30 and Dec 1 cannot be recomputed yet: this computer has no verified block headers back to block {}", f.pinned + 1)));
    }
    if f.first_block {
        return Decision { choice: Choice::Pinned, hint: None };
    }
    if f.bodies_arriving {
        return Decision { choice: Choice::Wait, hint: Some(format!("Nov 30 and Dec 1: waiting for the saved block contents from block {} to arrive", f.pinned + 1)) };
    }
    let why = match f.keep_from_above {
        Some(k) => format!("the saved block contents start at block {k}: set keep_bodies_from_height to {} in ~/.meme-watcher/config.json", f.pinned + 1),
        None => format!("the blocks from {} on are not stored on this computer and the peers do not have them", f.pinned + 1),
    };
    fallback(Some(format!("Nov 30 and Dec 1 cannot be recomputed: {why}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts() -> Facts {
        Facts { pinned: HEIGHT, identities: Identities::Ready, live_pre: 47_659, tip: 60_000, first_header: true, first_block: true, bodies_arriving: false, keep_from_above: None, kept: vec![(44_000, true), (47_659, true)] }
    }

    #[test]
    fn the_bundled_state_is_a_complete_kept_snapshot() {
        let d = std::env::temp_dir().join(format!("meme-replay-seed-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let root = install_seed(&d).unwrap();
        let kept = super::super::exec_check::list_kept(&root);
        assert_eq!(kept.iter().map(|k| k.height).collect::<Vec<_>>(), vec![HEIGHT]);
        let r = crate::execute::Resume::load(&root.join(HEIGHT.to_string())).unwrap();
        assert_eq!((r.height, r.parent_slot), (HEIGHT, Some(41_331)));
        // twice is the same, and an interrupted copy is repaired
        install_seed(&d).unwrap();
        let inp = install_inputs(&d).unwrap();
        for n in input_names() {
            assert!(inp.join(n).is_file(), "{n}");
        }
        // the bundled tables load the way the executor loads them
        let t = super::super::exec_check::load_tdh(&[inp.clone()]).unwrap();
        for day in [20785u32, 20786, 20787, 20788] {
            assert!(t.has_day(day), "day {day}");
        }
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn the_pinned_start_needs_the_file_the_headers_and_the_first_block() {
        assert_eq!(decide(&facts()), Decision { choice: Choice::Pinned, hint: None });
        // no file: the kept-snapshot replay as before, with the plain sentence
        let d = decide(&Facts { identities: Identities::Absent, ..facts() });
        assert_eq!((d.choice, d.hint.as_deref()), (Choice::Kept(44_000), Some(IDENTITIES_MISSING)));
        assert!(!IDENTITIES_MISSING.contains("keccak") && IDENTITIES_MISSING.contains("~/.meme-watcher/genesis/identities"));
        // a file that is not the schedule's
        let d = decide(&Facts { identities: Identities::Wrong("The identity import data at /x is not the file the network used".into()), ..facts() });
        assert_eq!(d.choice, Choice::Kept(44_000));
        assert!(d.hint.unwrap().contains("not the file the network used"));
        // no verified header for block 37,415
        let d = decide(&Facts { first_header: false, ..facts() });
        assert_eq!(d.choice, Choice::Kept(44_000));
        assert!(d.hint.unwrap().contains("no verified block headers"));
    }

    #[test]
    fn missing_blocks_wait_while_they_are_arriving_and_fall_back_when_they_cannot() {
        let d = decide(&Facts { first_block: false, bodies_arriving: true, ..facts() });
        assert_eq!(d.choice, Choice::Wait);
        assert!(d.hint.unwrap().contains("waiting for the saved block contents"));
        let d = decide(&Facts { first_block: false, ..facts() });
        assert_eq!(d.choice, Choice::Kept(44_000));
        assert!(d.hint.unwrap().contains("not stored on this computer"));
        let d = decide(&Facts { first_block: false, keep_from_above: Some(43_511), ..facts() });
        assert!(d.hint.unwrap().contains("keep_bodies_from_height to 37415"));
    }

    #[test]
    fn nothing_to_replay_when_the_live_check_starts_at_or_below_the_seed() {
        let d = decide(&Facts { live_pre: 37_414, ..facts() });
        assert_eq!(d, Decision { choice: Choice::Nothing, hint: None });
        // the kept replay still needs a snapshot below the live check's start whose next block is stored
        let d = decide(&Facts { identities: Identities::Absent, kept: vec![(47_659, true)], live_pre: 47_659, ..facts() });
        assert_eq!(d.choice, Choice::Nothing);
        let d = decide(&Facts { identities: Identities::Absent, kept: vec![(40_000, false), (44_000, true)], ..facts() });
        assert_eq!(d.choice, Choice::Kept(44_000));
    }
}
