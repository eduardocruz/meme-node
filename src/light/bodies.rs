//! Kept block contents (docs/LIGHT-MODE.md, "Keeping the contents of blocks"): the full block message (header, body, votes: everything the executor needs to
//! recompute the ledger) of every block from a chosen height on, so a ledger re-check after a fix can run from disk without downloading the blocks again.
//!
//! Layout, under `light/bodies/`:
//! * `seg-<start>.bin.gz`: the blocks `start .. start+SEG_BLOCKS` (start a multiple of `SEG_BLOCKS`). Append-only: every write adds one gzip member, which holds a run of
//!   records `u64 height BE | u32 length BE | raw block message`. A reader decodes all members (a later record of the same height wins).
//! * `index.json`: for each segment its file length and the height ranges it holds. It is a cache: a segment whose length differs from the index (or that the index
//!   does not know) is read again at open, and a missing or unreadable index is rebuilt from the segment files. Nothing in here is trusted as chain data: a block is
//!   authenticated against the verified header log by the one who uses it (`refetch`, `Backfill::accept`).
//!
//! Nothing is ever deleted here. The 500 MB budget is only reported (`BodiesReport`); the user decides.
use crate::follower::blocks::BlockMessage;
use crate::hash::B32;
use anyhow::Result;
use flate2::{read::MultiGzDecoder, write::GzEncoder, Compression};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Blocks per segment file.
pub const SEG_BLOCKS: u64 = 256;
/// Default first height whose contents are kept: the first block after the start state that ships with the program (37,414), so the background replay can recompute Nov 30
/// (day 20787, from block 43,511) and Dec 1 from it (`light::replay_seed`). The blocks 37,415..=43,510 are about 6,100 small blocks (a few MB); before 0.3.29 the default was 43,511.
pub const DEFAULT_KEEP_FROM: u64 = 37_415;
/// Total budget for the kept contents (segments plus the recent window). Only reported; never enforced by deleting.
pub const BUDGET_BYTES: u64 = 500 * 1024 * 1024;
const INDEX_FILE: &str = "index.json";

/// The first kept height from the environment (`MEME_WATCHER_KEEP_FROM`), then `config.json`, then the default. `0` means off (the old 64-block window).
pub fn keep_from_height(env: Option<&str>, cfg: Option<u64>) -> Option<u64> {
    let pick = env.and_then(|e| e.trim().parse::<u64>().ok()).or(cfg).unwrap_or(DEFAULT_KEEP_FROM);
    (pick > 0).then_some(pick)
}

fn seg_start(h: u64) -> u64 {
    h - h % SEG_BLOCKS
}
fn seg_path(dir: &Path, start: u64) -> PathBuf {
    dir.join(format!("seg-{start:012}.bin.gz"))
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
struct SegInfo {
    /// File length in bytes when the index was written.
    len: u64,
    /// Inclusive height ranges held.
    ranges: Vec<(u64, u64)>,
}

impl SegInfo {
    fn contains(&self, h: u64) -> bool {
        self.ranges.iter().any(|(a, b)| *a <= h && h <= *b)
    }
    fn count(&self) -> u64 {
        self.ranges.iter().map(|(a, b)| b - a + 1).sum()
    }
    fn from_heights(len: u64, hs: &BTreeSet<u64>) -> Self {
        let mut ranges: Vec<(u64, u64)> = vec![];
        for &h in hs {
            match ranges.last_mut() {
                Some(r) if r.1 + 1 == h => r.1 = h,
                _ => ranges.push((h, h)),
            }
        }
        Self { len, ranges }
    }
    fn heights(&self) -> BTreeSet<u64> {
        self.ranges.iter().flat_map(|(a, b)| *a..=*b).collect()
    }
}

#[derive(Serialize, Deserialize, Default)]
struct IndexFile {
    seg_blocks: u64,
    segs: BTreeMap<u64, SegInfo>,
}

/// All records of one segment file, tolerating a truncated tail (an interrupted write): whatever decoded before the damage is returned.
pub fn read_segment(path: &Path) -> HashMap<u64, Vec<u8>> {
    let mut out = HashMap::new();
    let Ok(f) = std::fs::File::open(path) else { return out };
    let mut buf = Vec::new();
    let _ = MultiGzDecoder::new(f).read_to_end(&mut buf);
    let mut o = 0usize;
    while o + 12 <= buf.len() {
        let h = u64::from_be_bytes(buf[o..o + 8].try_into().unwrap());
        let n = u32::from_be_bytes(buf[o + 8..o + 12].try_into().unwrap()) as usize;
        o += 12;
        if o + n > buf.len() {
            break;
        }
        out.insert(h, buf[o..o + n].to_vec());
        o += n;
    }
    out
}

fn encode_member(blocks: &[(u64, &[u8])]) -> Result<Vec<u8>> {
    let mut raw = Vec::new();
    for (h, b) in blocks {
        raw.extend_from_slice(&h.to_be_bytes());
        raw.extend_from_slice(&(b.len() as u32).to_be_bytes());
        raw.extend_from_slice(b);
    }
    let mut e = GzEncoder::new(Vec::new(), Compression::new(6));
    e.write_all(&raw)?;
    Ok(e.finish()?)
}

/// The block message of `height` from the files of a Watcher's `light/` folder (the recent window, then the segments), without a `BodyStore`.
/// For readers in other threads (`/api/block/<h>/txs`, the type counts). The last segment read is cached.
pub fn read_raw(light: &Path, height: u64) -> Option<Vec<u8>> {
    if let Ok(rd) = std::fs::read_dir(light.join("recent")) {
        let prefix = format!("{height:012}-");
        for e in rd.flatten() {
            if e.file_name().to_string_lossy().starts_with(&prefix) {
                if let Ok(b) = std::fs::read(e.path()) {
                    return Some(b);
                }
            }
        }
    }
    static CACHE: std::sync::Mutex<Option<(PathBuf, u64, HashMap<u64, Vec<u8>>)>> = std::sync::Mutex::new(None);
    let p = seg_path(&light.join("bodies"), seg_start(height));
    let len = std::fs::metadata(&p).ok()?.len();
    let mut g = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    if g.as_ref().is_none_or(|(cp, cl, _)| *cp != p || *cl != len) {
        *g = Some((p.clone(), len, read_segment(&p)));
    }
    g.as_ref().and_then(|(_, _, m)| m.get(&height).cloned())
}

/// Every segment file of a `light/` folder, oldest first (for the scans that count transactions).
pub fn segment_files(light: &Path) -> Vec<(u64, PathBuf)> {
    let mut v: Vec<(u64, PathBuf)> = std::fs::read_dir(light.join("bodies")).into_iter().flatten().flatten().filter_map(|e| Some((e.file_name().to_str()?.strip_prefix("seg-")?.strip_suffix(".bin.gz")?.parse().ok()?, e.path()))).collect();
    v.sort();
    v
}

pub struct BodyStore {
    dir: PathBuf,
    segs: BTreeMap<u64, SegInfo>,
    cache: Option<(u64, HashMap<u64, Vec<u8>>)>,
}

impl BodyStore {
    /// `light` is the Watcher's `light/` folder. Reads the index and checks it against the files (a changed or unknown segment is read again). Creates nothing.
    pub fn open(light: &Path) -> Self {
        let dir = light.join("bodies");
        let idx: IndexFile = std::fs::read(dir.join(INDEX_FILE)).ok().and_then(|b| serde_json::from_slice(&b).ok()).filter(|i: &IndexFile| i.seg_blocks == SEG_BLOCKS).unwrap_or_default();
        let mut s = Self { dir, segs: BTreeMap::new(), cache: None };
        let mut changed = false;
        for (start, p) in segment_files(light) {
            let len = std::fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
            match idx.segs.get(&start) {
                Some(i) if i.len == len => {
                    s.segs.insert(start, i.clone());
                }
                _ => {
                    let hs: BTreeSet<u64> = read_segment(&p).into_keys().collect();
                    s.segs.insert(start, SegInfo::from_heights(len, &hs));
                    changed = true;
                }
            }
        }
        changed |= idx.segs.len() != s.segs.len();
        if changed {
            let _ = s.save_index();
        }
        s
    }

    fn save_index(&self) -> Result<()> {
        std::fs::create_dir_all(&self.dir)?;
        let b = serde_json::to_vec(&IndexFile { seg_blocks: SEG_BLOCKS, segs: self.segs.clone() })?;
        super::persist::write_atomic(&self.dir.join(INDEX_FILE), &b)
    }

    pub fn contains(&self, h: u64) -> bool {
        self.segs.get(&seg_start(h)).is_some_and(|i| i.contains(h))
    }

    /// The block message of `h`. One segment is decoded and cached, so a run of consecutive heights reads each file once.
    pub fn get(&mut self, h: u64) -> Option<Vec<u8>> {
        let start = seg_start(h);
        if !self.segs.get(&start)?.contains(h) {
            return None;
        }
        if self.cache.as_ref().is_none_or(|(s, _)| *s != start) {
            self.cache = Some((start, read_segment(&seg_path(&self.dir, start))));
        }
        self.cache.as_ref().and_then(|(_, m)| m.get(&h).cloned())
    }

    /// Add blocks (height, raw message), skipping heights already held. Each touched segment gets one new gzip member, synced to disk, then the index is rewritten.
    /// Returns how many were new. On an error nothing the caller holds should be deleted.
    pub fn append(&mut self, blocks: &[(u64, Vec<u8>)]) -> Result<usize> {
        let mut by_seg: BTreeMap<u64, Vec<(u64, &[u8])>> = BTreeMap::new();
        let mut seen = BTreeSet::new();
        for (h, b) in blocks {
            if !self.contains(*h) && seen.insert(*h) {
                by_seg.entry(seg_start(*h)).or_default().push((*h, b.as_slice()));
            }
        }
        std::fs::create_dir_all(&self.dir)?;
        let mut n = 0;
        for (start, mut v) in by_seg {
            v.sort_by_key(|x| x.0);
            let member = encode_member(&v)?;
            let p = seg_path(&self.dir, start);
            let mut f = std::fs::OpenOptions::new().create(true).append(true).open(&p)?;
            f.write_all(&member)?;
            f.sync_data()?;
            let len = f.metadata()?.len();
            let mut hs = self.segs.get(&start).map(|i| i.heights()).unwrap_or_default();
            hs.extend(v.iter().map(|x| x.0));
            n += v.len();
            self.segs.insert(start, SegInfo::from_heights(len, &hs));
            if self.cache.as_ref().is_some_and(|(s, _)| *s == start) {
                self.cache = None;
            }
        }
        self.save_index()?;
        Ok(n)
    }

    /// Blocks held and bytes of the segment files.
    pub fn totals(&self) -> (u64, u64) {
        (self.segs.values().map(|i| i.count()).sum(), self.segs.values().map(|i| i.len).sum())
    }

    /// Lowest and highest height held.
    pub fn range(&self) -> Option<(u64, u64)> {
        let lo = self.segs.values().find_map(|i| i.ranges.first().map(|r| r.0))?;
        let hi = self.segs.values().rev().find_map(|i| i.ranges.last().map(|r| r.1))?;
        Some((lo, hi))
    }
}

/// What `/api/status` says about the kept contents (`light.bodies`), and the plain line for the page.
#[derive(Serialize, Clone, Debug, Default, PartialEq)]
pub struct BodiesReport {
    /// The setting: first height whose contents are kept (None = off, only the last 64 blocks).
    pub keep_from: Option<u64>,
    /// Blocks whose contents are on this computer (segments plus the recent window) and the bytes they take.
    pub bodies_kept: u64,
    pub bytes_on_disk: u64,
    pub first_height: Option<u64>,
    pub last_height: Option<u64>,
    pub budget_bytes: u64,
    pub over_budget: bool,
    /// Plain words, set only when the budget would be exceeded. Nothing is deleted automatically.
    pub warning: Option<String>,
    /// The one line shown on the page.
    pub plain: String,
    pub backfill: Option<BackfillReport>,
}

impl BodiesReport {
    pub fn build(keep_from: Option<u64>, budget: u64, store: (u64, u64), range: Option<(u64, u64)>, recent: (u64, u64, Option<u64>, Option<u64>), backfill: Option<BackfillReport>) -> Self {
        let (count, bytes) = (store.0 + recent.0, store.1 + recent.1);
        let first = [range.map(|r| r.0), recent.2].into_iter().flatten().min();
        let last = [range.map(|r| r.1), recent.3].into_iter().flatten().max();
        let mb = |b: u64| (b as f64 / 1_048_576.0 * 10.0).round() / 10.0;
        let over = bytes > budget;
        let mut plain = match first {
            Some(a) => format!("Saved the contents of {count} blocks ({} MB), from height {a}.", mb(bytes)),
            None => "Saved the contents of 0 blocks (0 MB).".to_string(),
        };
        if keep_from.is_none() {
            plain.push_str(" Only the newest blocks are kept (the setting is off).");
        }
        let warning = over.then(|| format!("The saved blocks take {} MB, which is over the {} MB limit. Nothing was deleted: you decide what to do (for example raise the limit or move the start height up in config.json).", mb(bytes), budget / 1_048_576));
        Self { keep_from, bodies_kept: count, bytes_on_disk: bytes, first_height: first, last_height: last, budget_bytes: budget, over_budget: over, warning, plain, backfill }
    }
}

#[derive(Serialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct BackfillReport {
    /// planning | fetching | waiting | paused | done
    pub state: &'static str,
    /// Verified blocks at or above the start height whose contents were missing when counted, still wanted, given up on ("not available from peers"), and fetched so far.
    pub wanted_total: u64,
    pub remaining: u64,
    pub not_available_from_peers: u64,
    pub fetched_from_peers: u64,
    pub found_locally: u64,
    pub plain: String,
}

pub const PER_REQUEST: u32 = 32;
/// One request per this long while following the tip (the live follower always goes first; backfill only runs when it is not behind).
pub const MIN_INTERVAL: Duration = Duration::from_secs(3);
const MAX_INTERVAL: Duration = Duration::from_secs(60);
/// Unusable answers in a row after which the episode pauses until the next start.
const MAX_EMPTY: u32 = 20;
/// Heights looked up in the local raw store per call.
pub const LOCAL_CHUNK: u64 = 4_096;

/// (height, slot, root) of every verified header in the first `len` bytes of `headers.log` with height >= `lo`.
pub fn header_index(headers_log: &Path, len: u64, lo: u64) -> Vec<(u64, u64, B32)> {
    let Ok(b) = std::fs::read(headers_log) else { return vec![] };
    let b = &b[..(len as usize).min(b.len())];
    let (mut o, mut m) = (0usize, BTreeMap::new());
    while o + 4 <= b.len() {
        let n = u32::from_be_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]) as usize;
        o += 4;
        if o + n > b.len() {
            break;
        }
        if let Ok(h) = crate::header::parse_header(&b[o..o + n]) {
            if h.height >= lo {
                m.insert(h.height, (h.slot, crate::header::block_root(&h)));
            }
        }
        o += n;
    }
    m.into_iter().map(|(h, (s, r))| (h, s, r)).collect()
}

/// Fetching again the contents of verified blocks that were pruned before the keep-from setting existed: passive `chain-blocks` by-range requests on the
/// follower's existing peer connection, only while the node is at the tip, rate limited, every answer authenticated against the verified header log (root and
/// body root) before it is stored. Same trust model as `refetch`: a peer cannot substitute a block.
#[derive(Debug)]
pub struct Backfill {
    /// Heights still wanted, with the slot to ask from and the verified root.
    missing: BTreeMap<u64, (u64, B32)>,
    unavailable: BTreeSet<u64>,
    wanted_total: u64,
    inflight: Option<(u64, u32)>,
    last: Option<Instant>,
    errors: u32,
    empty: u32,
    pub fetched: u64,
    pub local_hits: u64,
    paused: Option<String>,
    local_cursor: Option<u64>,
    /// Slot below which the peer says it no longer serves block bodies (from chain-status when the peer reports it): heights below it are given up on at once.
    oldest_body_slot: Option<u64>,
}

impl Backfill {
    /// `headers`: the verified headers at or above the start height; `held`: whether a height's contents are already on disk.
    pub fn plan(headers: Vec<(u64, u64, B32)>, held: impl Fn(u64) -> bool) -> Self {
        let missing: BTreeMap<u64, (u64, B32)> = headers.into_iter().filter(|(h, _, _)| !held(*h)).map(|(h, s, r)| (h, (s, r))).collect();
        let first = missing.keys().next().copied();
        Self { wanted_total: missing.len() as u64, missing, unavailable: BTreeSet::new(), inflight: None, last: None, errors: 0, empty: 0, fetched: 0, local_hits: 0, paused: None, local_cursor: first, oldest_body_slot: None }
    }

    pub fn set_oldest_body_slot(&mut self, s: Option<u64>) {
        self.oldest_body_slot = s;
    }

    pub fn active(&self) -> bool {
        self.paused.is_none() && !self.missing.is_empty()
    }

    pub fn is_done(&self) -> bool {
        self.missing.is_empty()
    }

    /// One chunk of the local raw store (`chain/raw`, every answer ever received): the heights found there, authenticated like a peer's answer. Returns blocks to store;
    /// empty when the local pass is over. Call until `local_pass_over()`.
    pub fn take_local(&mut self, raw_dir: &Path) -> Vec<(u64, Vec<u8>)> {
        let Some(from) = self.local_cursor else { return vec![] };
        let to = from.saturating_add(LOCAL_CHUNK);
        let next = self.missing.range(to..).next().map(|(h, _)| *h);
        self.local_cursor = next;
        let idx = super::refetch::index_local(raw_dir, from.saturating_sub(1), to - 1);
        let mut out = vec![];
        for (h, raw) in idx {
            if let Some((_, root)) = self.missing.get(&h) {
                if BlockMessage::parse(&raw).ok().is_some_and(|m| m.header.height == h && m.root == *root && m.body_acceptable()) {
                    self.missing.remove(&h);
                    self.local_hits += 1;
                    out.push((h, raw));
                }
            }
        }
        out
    }

    pub fn local_pass_over(&self) -> bool {
        self.local_cursor.is_none()
    }

    fn interval(&self) -> Duration {
        (MIN_INTERVAL * 2u32.saturating_pow(self.errors.min(5))).min(MAX_INTERVAL)
    }

    /// `(slot to ask from, block count)` when a request is due.
    pub fn next_request(&mut self, now: Instant) -> Option<(u64, u32)> {
        if self.paused.is_some() || !self.local_pass_over() || self.last.is_some_and(|t| now.duration_since(t) < self.interval()) {
            return None;
        }
        if let Some(oldest) = self.oldest_body_slot {
            let old: Vec<u64> = self.missing.iter().filter(|(_, (s, _))| *s < oldest).map(|(h, _)| *h).collect();
            for h in old {
                self.missing.remove(&h);
                self.unavailable.insert(h);
            }
        }
        let (&m, &(slot, _)) = self.missing.iter().next()?;
        let mut count = 1u32;
        while count < PER_REQUEST && self.missing.contains_key(&(m + count as u64)) {
            count += 1;
        }
        self.inflight = Some((m, count));
        self.last = Some(now);
        Some((slot, count))
    }

    /// An answer failed in transit (timeout, refused, peer gone). Backs the request rate off.
    pub fn note_error(&mut self) {
        self.errors += 1;
        self.inflight = None;
    }

    /// The raw block records of an answer. Returns the blocks to store. Blocks not wanted, with the wrong root or a body that does not match its header are
    /// ignored. Heights the answer skipped over, or an empty answer, are marked "not available from peers" and not asked for again in this run.
    pub fn accept(&mut self, items: &[Vec<u8>]) -> Vec<(u64, Vec<u8>)> {
        self.errors = 0;
        let Some((start, count)) = self.inflight.take() else { return vec![] };
        let span = start..start + count as u64;
        let mut out = vec![];
        let mut first_seen: Option<u64> = None;
        for raw in items {
            let Ok(m) = BlockMessage::parse(raw) else { continue };
            let h = m.header.height;
            if first_seen.is_none() && span.contains(&h) {
                first_seen = Some(h);
            }
            if self.missing.get(&h).is_some_and(|(_, r)| *r == m.root) && m.body_acceptable() {
                self.missing.remove(&h);
                self.fetched += 1;
                out.push((h, raw.clone()));
            }
        }
        if out.is_empty() {
            // nothing usable: the asked heights below what the peer returned (or all of them when it returned nothing) are given up on
            let upto = first_seen.unwrap_or(span.end);
            let gone: Vec<u64> = self.missing.range(start..upto.max(start + 1)).map(|(h, _)| *h).collect();
            for h in gone {
                self.missing.remove(&h);
                self.unavailable.insert(h);
            }
            self.empty += 1;
            if self.empty >= MAX_EMPTY {
                self.paused = Some(format!("the connected peer gave no usable blocks {MAX_EMPTY} times in a row; it probably no longer serves these blocks. Stopped until the next start."));
            }
        } else {
            self.empty = 0;
            if let Some(f) = first_seen.filter(|f| *f > start) {
                let gone: Vec<u64> = self.missing.range(start..f).map(|(h, _)| *h).collect();
                for h in gone {
                    self.missing.remove(&h);
                    self.unavailable.insert(h);
                }
            }
        }
        out
    }

    pub fn report(&self) -> BackfillReport {
        let state = if self.missing.is_empty() {
            "done"
        } else if self.paused.is_some() {
            "paused"
        } else if self.last.is_none() && self.fetched == 0 {
            "waiting"
        } else {
            "fetching"
        };
        let (rem, na) = (self.missing.len() as u64, self.unavailable.len() as u64);
        let plain = match state {
            "done" if na == 0 => "Every block from the start height has its contents on this computer.".to_string(),
            "done" => format!("Fetching missing blocks is finished. {na} block(s) are not available from peers; they cannot be re-checked from this computer."),
            "paused" => format!("Fetching missing blocks is paused: {}", self.paused.clone().unwrap_or_default()),
            _ => format!("Fetching missing blocks again: {rem} left of {}{}.", self.wanted_total, if na > 0 { format!(", {na} not available from peers") } else { String::new() }),
        };
        BackfillReport { state, wanted_total: self.wanted_total, remaining: rem, not_available_from_peers: na, fetched_from_peers: self.fetched, found_locally: self.local_hits, plain }
    }
}

/// Size and heights of the per-block files of the recent window: (files, bytes, lowest height, highest height).
pub fn recent_totals(recent: &Path) -> (u64, u64, Option<u64>, Option<u64>) {
    let (mut n, mut bytes, mut lo, mut hi) = (0u64, 0u64, None::<u64>, None::<u64>);
    for e in std::fs::read_dir(recent).into_iter().flatten().flatten() {
        let Some(h) = e.file_name().to_str().and_then(|s| s.split('-').next()?.parse::<u64>().ok()) else { continue };
        n += 1;
        bytes += e.metadata().map(|m| m.len()).unwrap_or(0);
        lo = Some(lo.map_or(h, |x| x.min(h)));
        hi = Some(hi.map_or(h, |x| x.max(h)));
    }
    (n, bytes, lo, hi)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("bodies-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }
    fn blk(h: u64) -> Vec<u8> {
        (0..300).map(|i| ((h * 31 + i) % 251) as u8).collect()
    }

    #[test]
    fn segments_round_trip_and_the_index_survives_a_reopen() {
        let d = tmp("rt");
        let mut s = BodyStore::open(&d);
        let first: Vec<(u64, Vec<u8>)> = (43_511..43_600).map(|h| (h, blk(h))).collect();
        assert_eq!(s.append(&first).unwrap(), 89);
        // a second write to the same segment adds a member; blocks across a segment border go to two files
        let second: Vec<(u64, Vec<u8>)> = (43_600..43_800).map(|h| (h, blk(h))).collect();
        assert_eq!(s.append(&second).unwrap(), 200);
        assert_eq!(s.append(&second).unwrap(), 0, "heights already held are not written twice");
        for h in [43_511, 43_599, 43_600, 43_799] {
            assert_eq!(s.get(h), Some(blk(h)), "height {h}");
        }
        assert_eq!(s.get(43_510), None);
        assert_eq!(s.get(43_800), None);
        assert_eq!(s.range(), Some((43_511, 43_799)));
        let files = segment_files(&d);
        assert_eq!(files.iter().map(|f| f.0).collect::<Vec<_>>(), vec![43_264, 43_520, 43_776], "segment starts are multiples of {SEG_BLOCKS}");
        let (count, bytes) = s.totals();
        assert_eq!(count, 289);
        assert_eq!(bytes, files.iter().map(|f| std::fs::metadata(&f.1).unwrap().len()).sum::<u64>(), "size accounting equals the files");
        // reopen: same answers from the index
        let mut s2 = BodyStore::open(&d);
        assert_eq!(s2.totals(), (count, bytes));
        assert_eq!(s2.get(43_700), Some(blk(43_700)));
        // the standalone reader used by the page sees the same bytes
        assert_eq!(read_raw(&d, 43_650), Some(blk(43_650)));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_missing_or_stale_index_is_rebuilt_from_the_files() {
        let d = tmp("idx");
        let mut s = BodyStore::open(&d);
        s.append(&(1_000..1_010).map(|h| (h, blk(h))).collect::<Vec<_>>()).unwrap();
        std::fs::remove_file(d.join("bodies").join(INDEX_FILE)).unwrap();
        let mut s2 = BodyStore::open(&d);
        assert_eq!(s2.totals().0, 10);
        assert_eq!(s2.get(1_005), Some(blk(1_005)));
        // an index that disagrees with a file's length (a write that did not reach the index) is read again
        std::fs::write(d.join("bodies").join(INDEX_FILE), b"not json").unwrap();
        assert_eq!(BodyStore::open(&d).totals().0, 10);
        // a truncated tail keeps what decoded
        let p = seg_path(&d.join("bodies"), 768);
        let n = std::fs::metadata(&p).unwrap().len();
        let f = std::fs::OpenOptions::new().write(true).open(&p).unwrap();
        f.set_len(n - 4).unwrap();
        assert!(BodyStore::open(&d).totals().0 <= 10);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_report_counts_both_places_and_warns_over_budget_without_deleting() {
        let r = BodiesReport::build(Some(43_511), BUDGET_BYTES, (1_000, 700_000), Some((43_511, 44_510)), (64, 80_000, Some(60_000), Some(60_063)), None);
        assert_eq!((r.bodies_kept, r.bytes_on_disk, r.first_height, r.last_height), (1_064, 780_000, Some(43_511), Some(60_063)));
        assert!(!r.over_budget && r.warning.is_none());
        assert!(r.plain.starts_with("Saved the contents of 1064 blocks (0.7 MB), from height 43511"), "{}", r.plain);
        let big = BodiesReport::build(Some(43_511), 1_000_000, (1_000, 900_000), Some((43_511, 44_510)), (64, 200_000, None, None), None);
        assert!(big.over_budget && big.warning.as_deref().unwrap().contains("Nothing was deleted"));
        let off = BodiesReport::build(None, BUDGET_BYTES, (0, 0), None, (64, 80_000, Some(5), Some(68)), None);
        assert!(off.plain.contains("setting is off"));
    }

    #[test]
    fn the_setting_resolves_env_then_config_then_default_and_zero_is_off() {
        assert_eq!(keep_from_height(None, None), Some(DEFAULT_KEEP_FROM));
        assert_eq!(DEFAULT_KEEP_FROM, 37_415);
        assert_eq!(keep_from_height(None, Some(50_000)), Some(50_000));
        assert_eq!(keep_from_height(Some("60000"), Some(50_000)), Some(60_000));
        assert_eq!(keep_from_height(Some("0"), Some(50_000)), None);
        assert_eq!(keep_from_height(None, Some(0)), None);
        assert_eq!(keep_from_height(Some("junk"), None), Some(DEFAULT_KEEP_FROM));
    }

    #[test]
    fn backfill_plans_only_missing_heights_and_gives_up_honestly() {
        let hdrs: Vec<(u64, u64, B32)> = (100..140).map(|h| (h, h * 2, [h as u8; 32])).collect();
        let mut b = Backfill::plan(hdrs, |h| h < 110);
        assert_eq!(b.report().wanted_total, 30);
        assert!(b.take_local(Path::new("/nonexistent")).is_empty() && b.local_pass_over());
        let t0 = Instant::now();
        // the first request starts at the lowest missing height's own slot and asks for at most PER_REQUEST blocks
        assert_eq!(b.next_request(t0), Some((220, 30)));
        assert_eq!(b.next_request(t0 + Duration::from_millis(100)), None, "rate limited");
        // an empty answer: those heights are not available from peers and the episode moves on
        assert!(b.accept(&[]).is_empty());
        let r = b.report();
        assert_eq!((r.remaining, r.not_available_from_peers), (0, 30));
        assert_eq!(r.state, "done");
        assert!(r.plain.contains("not available from peers"));
        // many empty answers in a row pause the episode
        let hdrs: Vec<(u64, u64, B32)> = (1..=2_000).map(|h| (h, h, [1; 32])).collect();
        let mut b = Backfill::plan(hdrs, |_| false);
        while !b.local_pass_over() {
            b.take_local(Path::new("/nonexistent"));
        }
        let mut t = t0;
        for _ in 0..MAX_EMPTY {
            t += MAX_INTERVAL;
            assert!(b.next_request(t).is_some());
            b.accept(&[]);
        }
        assert_eq!(b.report().state, "paused");
        assert_eq!(b.next_request(t + MAX_INTERVAL), None);
        // the peer's oldest body slot gives up the older heights without any request
        let hdrs: Vec<(u64, u64, B32)> = (1..=100).map(|h| (h, h, [1; 32])).collect();
        let mut b = Backfill::plan(hdrs, |_| false);
        while !b.local_pass_over() {
            b.take_local(Path::new("/nonexistent"));
        }
        b.set_oldest_body_slot(Some(60));
        assert_eq!(b.next_request(t0).map(|r| r.0), Some(60));
        assert_eq!(b.report().not_available_from_peers, 59);
    }
}
