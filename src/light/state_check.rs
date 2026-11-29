//! State-root check of the Meme Watcher, where state is available. A state directory holds a snapshot
//! (`state-snapshot-<seq>.snap.gz`, format `6529STATE1`) and a commit log (`state-log-commits.jsonl.gz`). When the verifier
//! reaches the snapshot height the snapshot is loaded into a `DiskState` (bounded memory, incremental trie-root cache) and
//! accepted only if its commitment (both trie roots, the Beside accumulators the verifier built from the blocks, the roster
//! roots, the schedule root) equals that block's header `state_root`. From then on every commit of the log is applied and
//! the recomputed root is compared with the header of the same height. Heights without a commit are a counted skip.
//! A live node has no commit source (executing blocks is a later phase), so this check is exercised on the archive.
use crate::beside::ListAcc;
use crate::diskstate::{self, DiskCfg, DiskState};
use crate::hash::*;
use crate::header::Header;
use crate::state::{self, listacc_root, schedule_root, SchedEntry, Words, GENESIS_MS, SLOT_MS};
use crate::statestore::StateStore;
use anyhow::{anyhow, Result};
use std::io::BufRead;
use std::path::{Path, PathBuf};

type Lines = Box<dyn Iterator<Item = std::io::Result<String>>>;

pub struct StateCheck {
    dir: PathBuf,
    snapshot: PathBuf,
    commits: PathBuf,
    ds: Option<DiskState>,
    lines: Option<Lines>,
    pending: Option<(u64, Vec<crate::statestore::Op>)>,
    snap_seq: u64,
    pub snapshot_verified: bool,
    pub commits_applied: u64,
    pub roots_matched: u64,
}

impl StateCheck {
    /// `state_dir` holds the snapshot and commit log (read only); `store_dir` is the watcher's own `DiskState` directory.
    pub fn open(state_dir: &Path, store_dir: &Path) -> Result<Self> {
        let snapshot = std::fs::read_dir(state_dir)?
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .find(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with("state-snapshot-") && n.ends_with(".snap.gz")))
            .ok_or_else(|| anyhow!("no state-snapshot-*.snap.gz in the state dir"))?;
        let raw = diskstate::read_gz(&snapshot)?;
        let (snap_seq, _) = diskstate::snapshot_records(&raw)?;
        let cfg = DiskCfg { mem_limit: 8 << 20, cache_bytes: 8 << 20, max_segs: 4, fsync: false, trie_cache_bytes: 8 << 20 };
        let ds = DiskState::open(store_dir, cfg)?;
        let loaded = ds.seq() > 0;
        let snapshot_verified = loaded && store_dir.join("VERIFIED").exists();
        let mut s = StateCheck { dir: store_dir.to_path_buf(), snapshot, commits: state_dir.join("state-log-commits.jsonl.gz"), ds: Some(ds), lines: None, pending: None, snap_seq, snapshot_verified, commits_applied: 0, roots_matched: 0 };
        s.open_lines()?;
        Ok(s)
    }

    fn open_lines(&mut self) -> Result<()> {
        let f = std::fs::File::open(&self.commits)?;
        let mut it: Lines = Box::new(std::io::BufReader::new(flate2::read::GzDecoder::new(f)).lines());
        it.next(); // header line
        self.lines = Some(it);
        Ok(())
    }

    pub fn seq(&self) -> u64 {
        self.ds.as_ref().map(|d| d.seq()).unwrap_or(0)
    }

    fn commitment_of(ds: &DiskState, h: &Header, th: &ListAcc, td: &ListAcc, b32: B32, sched: &[SchedEntry]) -> Result<B32> {
        let ((t1, _), (t2, _)) = ds.roots()?;
        let roster = |d: u32| -> Result<Option<B32>> {
            let mut key = vec![0x0c, 0x17];
            key.extend(d.to_be_bytes());
            Ok(ds.get(&key)?.and_then(|v| v.get(4..36).and_then(|x| x.try_into().ok())))
        };
        let slot_start_ms = GENESIS_MS + SLOT_MS * h.slot;
        let day = (slot_start_ms / 86_400_000) as u32;
        let rd = roster(day)?.ok_or_else(|| anyhow!("no roster record for day {day} in the state"))?;
        let (rd1, nd) = match roster(day + 1)? {
            Some(r) => (r, ((day as u64 + 1) * 86_400_000 - GENESIS_MS) / SLOT_MS),
            None => ([0u8; 32], 0),
        };
        let w = Words {
            r: NETWORK_ID,
            tree1: t1,
            tree2: t2,
            b80: b32,
            tdh: listacc_root("6529.TdhCycleAcc.v1", td.count, &td.peaks),
            roster_d: rd,
            roster_d1: rd1,
            txh: listacc_root("6529.TxHistory.v2", th.count, &th.peaks),
            sched: schedule_root(sched, h.slot),
            height: h.height,
            slot_start_ms,
            epoch: h.slot / 8,
            next_day_slot: nd,
            rule: h.rule,
        };
        Ok(state::commitment(&w))
    }

    /// `Ok(Some(true/false))` = compared, `Ok(None)` = no verified state for this height.
    pub fn on_block(&mut self, h: &Header, th: &ListAcc, td: &ListAcc, b32: B32, sched: &[SchedEntry]) -> Result<Option<bool>> {
        if h.height < self.snap_seq {
            return Ok(None);
        }
        let Some(mut ds) = self.ds.take() else { return Ok(None) };
        let r = (|| -> Result<Option<bool>> {
            if h.height == self.snap_seq && ds.seq() == 0 {
                let raw = diskstate::read_gz(&self.snapshot)?;
                let (seq, mut it) = diskstate::snapshot_records(&raw)?;
                ds.load_snapshot(seq, &mut it)?;
                let ok = Self::commitment_of(&ds, h, th, td, b32, sched)? == h.state_root;
                self.snapshot_verified = ok;
                if ok {
                    std::fs::write(self.dir.join("VERIFIED"), b"1")?;
                    ds.checkpoint()?;
                }
                return Ok(Some(ok));
            }
            if !self.snapshot_verified || ds.seq() == 0 {
                return Ok(None);
            }
            if h.height <= ds.seq() {
                return Ok(None);
            }
            // next commit of the log
            loop {
                let (seq, ops) = match self.pending.take() {
                    Some(p) => p,
                    None => {
                        let Some(line) = self.lines.as_mut().and_then(|l| l.next()) else { return Ok(None) };
                        diskstate::parse_commit_line(&line?)?
                    }
                };
                if seq <= ds.seq() {
                    continue;
                }
                if seq != h.height {
                    self.pending = Some((seq, ops));
                    return Ok(None); // no commit for this height
                }
                ds.apply_commit(seq, &ops)?;
                self.commits_applied += 1;
                let ok = Self::commitment_of(&ds, h, th, td, b32, sched)? == h.state_root;
                self.roots_matched += ok as u64;
                return Ok(Some(ok));
            }
        })();
        self.ds = Some(ds);
        r
    }

    pub fn checkpoint(&mut self) -> Result<()> {
        if let Some(d) = self.ds.as_mut() {
            d.checkpoint()?;
        }
        Ok(())
    }
}
