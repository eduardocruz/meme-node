//! Re-fetching blocks from the peer for the executor level (docs/LIGHT-MODE.md, "State recomputation for rules 6 to 8").
//!
//! When the executor starts from a kept snapshot (or is resumed after a halt) it is behind the verifier's tip, and the blocks in between are no longer in
//! `recent/` (64 blocks). This module plans and checks the passive `chain-blocks` by-range requests that fetch them again. It does no I/O on the network:
//! `follower::live::run` asks `next_request`, sends the by-range request over the watcher's existing peer connection, and hands the answer to `accept`.
//! Nothing is ever published; every request is a read.
//!
//! Authentication: a re-fetched block is used only if its block root equals the root of the header the verifier already verified and logged in
//! `headers.log` at that height (signature, proposer and votes were checked then), and it links to the previous block. A peer cannot substitute a block.
//!
//! Bounds: at most `PER_REQUEST` blocks per request, one request per `MIN_INTERVAL`, `MAX_REQUESTS` per episode, a gap of at most `MAX_BLOCKS` blocks
//! (a bigger gap is refused with the reason: import a newer snapshot), `MAX_EMPTY` unusable answers in a row end the episode. Memory is the root map of the gap.
use crate::follower::blocks::{BlockMessage, BlocksResponse};
use crate::hash::B32;
use anyhow::{anyhow, bail, ensure, Result};
use std::collections::HashMap;
use std::path::Path;
use std::time::{Duration, Instant};

pub const PER_REQUEST: u32 = 16;
pub const MIN_INTERVAL: Duration = Duration::from_secs(2);
pub const MAX_REQUESTS: u32 = 1_500;
pub const MAX_BLOCKS: u64 = 20_000;
pub const MAX_EMPTY: u32 = 3;
/// Blocks taken from the local raw store per call (the executor runs them in the caller's thread).
pub const LOCAL_PER_CALL: usize = 128;

/// The block roots of the verified headers of `headers.log` (u32 length, header bytes, repeated) for heights in `(lo, hi]`, read from the first `len` bytes.
pub fn verified_roots(headers_log: &Path, len: u64, lo: u64, hi: u64) -> Result<HashMap<u64, B32>> {
    let b = std::fs::read(headers_log).map_err(|e| anyhow!("reading {}: {e}", headers_log.display()))?;
    let b = &b[..(len as usize).min(b.len())];
    let (mut o, mut m) = (0usize, HashMap::new());
    while o + 4 <= b.len() {
        let n = u32::from_be_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]) as usize;
        o += 4;
        if o + n > b.len() {
            break;
        }
        if let Ok(h) = crate::header::parse_header(&b[o..o + n]) {
            if h.height > lo && h.height <= hi {
                m.insert(h.height, crate::header::block_root(&h));
            }
        }
        o += n;
    }
    Ok(m)
}

/// Raw block records already on disk: the watcher keeps every `chain-blocks` answer it ever received as `<chain>/raw/<ms>-blocks-<start>-<count>.bin`
/// (the response frame as it came). Returns height -> raw block record for heights in `(lo, hi]` from every readable file whose start is near the range.
/// An unreadable or truncated file is skipped, never an error; nothing here is trusted: `Refetch::take_local` authenticates each block against the verified header log.
pub fn index_local(raw_dir: &Path, lo: u64, hi: u64) -> HashMap<u64, Vec<u8>> {
    let mut out = HashMap::new();
    let Ok(rd) = std::fs::read_dir(raw_dir) else { return out };
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        // <ms>-blocks-<start>-<count>.bin ; the answer may start below `start` (the peer's batch boundary)
        let mut it = name.trim_end_matches(".bin").split('-');
        let (Some(_), Some("blocks"), Some(start)) = (it.next(), it.next(), it.next().and_then(|x| x.parse::<u64>().ok())) else { continue };
        if start + 64 < lo || start > hi {
            continue;
        }
        let Ok(bytes) = std::fs::read(e.path()) else { continue };
        let Ok(items) = BlocksResponse::decode_frame(&bytes) else { continue };
        for raw in items.0 {
            if let Ok(m) = BlockMessage::parse(&raw) {
                if m.header.height > lo && m.header.height <= hi {
                    out.entry(m.header.height).or_insert(raw);
                }
            }
        }
    }
    out
}

/// How many heights of `(lo, hi]` the local raw store covers, counted from the file NAMES only (`<ms>-blocks-<start>-<count>.bin`: nothing is read or decoded, so it is cheap
/// for tens of thousands of blocks). An estimate for the `MAX_BLOCKS` limit only; the blocks themselves are authenticated one by one when they are used.
pub fn local_cover(raw_dir: &Path, lo: u64, hi: u64) -> u64 {
    let Ok(rd) = std::fs::read_dir(raw_dir) else { return 0 };
    let mut ranges: Vec<(u64, u64)> = vec![];
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        let mut it = name.trim_end_matches(".bin").split('-');
        let (Some(_), Some("blocks"), Some(start), Some(count)) = (it.next(), it.next(), it.next().and_then(|x| x.parse::<u64>().ok()), it.next().and_then(|x| x.parse::<u64>().ok())) else { continue };
        if count == 0 {
            continue;
        }
        let (a, b) = (start.max(lo + 1), (start + count - 1).min(hi));
        if a <= b {
            ranges.push((a, b));
        }
    }
    ranges.sort();
    let (mut total, mut top) = (0u64, lo);
    for (a, b) in ranges {
        let a = a.max(top + 1);
        if b >= a {
            total += b - a + 1;
            top = b;
        }
    }
    total
}

#[derive(Debug)]
pub struct Refetch {
    /// Next height wanted, the root its parent must have, and the slot to ask the peer from (it answers from the first block whose slot is >= it).
    next: u64,
    anchor: B32,
    next_slot: u64,
    to: u64,
    roots: HashMap<u64, B32>,
    requests: u32,
    max_requests: u32,
    empty: u32,
    last: Option<Instant>,
    pub fetched: u64,
    pub failed: Option<String>,
    /// Raw block records found in the local store (`index_local`), by height; consumed in order by `take_local`.
    local: HashMap<u64, Vec<u8>>,
    /// Blocks that came from the local store (not from the peer).
    pub local_hits: u64,
    pub from: u64,
}

impl Refetch {
    /// Plan the fetch of heights `from_height + 1 ..= to`. `from_root` / `from_slot` are the block `from_height`'s root and slot.
    /// `pinned`: the executor was seeded from a PINNED snapshot (the operator chose that seed on purpose): the `MAX_BLOCKS` limit does not apply and the request budget grows with the gap.
    pub fn plan(from_height: u64, from_root: B32, from_slot: Option<u64>, to: u64, roots: HashMap<u64, B32>, pinned: bool) -> Result<Self> {
        Self::plan_with_local(from_height, from_root, from_slot, to, roots, pinned, 0)
    }

    /// Like `plan`; `held`: how many of the wanted blocks are already on this computer (the local raw store, see `local_cover`). The `MAX_BLOCKS` limit exists to avoid FETCHING that many
    /// blocks from the peer, so only the blocks that are not held count against it.
    pub fn plan_with_local(from_height: u64, from_root: B32, from_slot: Option<u64>, to: u64, roots: HashMap<u64, B32>, pinned: bool, held: u64) -> Result<Self> {
        ensure!(to > from_height, "nothing to fetch: the tip {to} is not above {from_height}");
        let to_fetch = (to - from_height).saturating_sub(held);
        ensure!(pinned || to_fetch <= MAX_BLOCKS, "the executor is {} blocks behind the tip (limit {MAX_BLOCKS} blocks to fetch; {held} of them are already on this computer): import a newer snapshot instead of fetching that many blocks", to - from_height);
        let from_slot = from_slot.ok_or_else(|| anyhow!("the snapshot's resume record has no parent slot, so the by-range request cannot be placed"))?;
        if let Some(missing) = (from_height + 1..=to).find(|h| !roots.contains_key(h)) {
            bail!("height {missing} is not in the verified header log, so a re-fetched block could not be authenticated");
        }
        Ok(Self { next: from_height + 1, anchor: from_root, next_slot: from_slot + 1, to, roots, requests: 0, max_requests: if pinned { MAX_REQUESTS.max(((to - from_height) / PER_REQUEST as u64 + 1).saturating_mul(2).min(u32::MAX as u64) as u32) } else { MAX_REQUESTS }, empty: 0, last: None, fetched: 0, failed: None, local: HashMap::new(), local_hits: 0, from: from_height })
    }

    pub fn set_local(&mut self, m: HashMap<u64, Vec<u8>>) {
        self.local = m;
    }
    /// True while the next wanted height is held locally (the caller should take it before asking the peer).
    /// True when the raw record of `h` is already held for `take_local`.
    pub fn holds_local(&self, h: u64) -> bool {
        self.local.contains_key(&h)
    }

    /// A raw block record the node holds elsewhere (the recent window, the saved bodies): used like the local raw store's, authenticated the same way by `take_local`.
    pub fn offer_local(&mut self, h: u64, raw: Vec<u8>) {
        if h >= self.next && h <= self.to {
            self.local.entry(h).or_insert(raw);
        }
    }

    pub fn has_local_next(&self) -> bool {
        self.active() && self.local.contains_key(&self.next)
    }

    /// Up to `LOCAL_PER_CALL` consecutive blocks from the local store, authenticated like a peer's answer (parse, links to the previous block, root equal to
    /// the verified header's). The first block that fails (corrupt file, a fork's sibling, a wrong block) is dropped from the local map and ends this call
    /// without failing the episode: the peer is asked for that height instead.
    pub fn take_local(&mut self, max: usize) -> Vec<BlockMessage> {
        let mut out = vec![];
        while !self.done() && out.len() < max.max(1) {
            let Some(raw) = self.local.get(&self.next) else { break };
            let ok = BlockMessage::parse(raw).ok().filter(|m| m.header.height == self.next && m.header.parent == self.anchor && self.roots.get(&m.header.height) == Some(&m.root))
                // the block root covers the header only: the body must also hash to the header's body root (a flipped byte on disk must not reach the executor)
                .filter(|m| m.body_acceptable());
            let Some(m) = ok else {
                self.local.remove(&self.next);
                break;
            };
            self.local.remove(&self.next);
            self.anchor = m.root;
            self.next_slot = m.header.slot + 1;
            self.next += 1;
            self.fetched += 1;
            self.local_hits += 1;
            out.push(m);
        }
        out
    }

    /// Blocks taken from the peer so far (not from the local store).
    pub fn peer_blocks(&self) -> u64 {
        self.fetched - self.local_hits
    }

    pub fn done(&self) -> bool {
        self.next > self.to
    }
    pub fn active(&self) -> bool {
        self.failed.is_none() && !self.done()
    }
    pub fn to(&self) -> u64 {
        self.to
    }
    pub fn next_height(&self) -> u64 {
        self.next
    }

    /// The tip moved while fetching: also fetch up to `to` (roots of the new heights from the verified header log).
    pub fn extend(&mut self, to: u64, roots: HashMap<u64, B32>) -> Result<()> {
        ensure!(to >= self.to, "the tip went backwards");
        for h in self.to + 1..=to {
            let r = roots.get(&h).ok_or_else(|| anyhow!("height {h} is not in the verified header log"))?;
            self.roots.insert(h, *r);
        }
        self.to = to;
        Ok(())
    }

    /// `(slot to ask from, block count)` when a request is due; None when finished, failed, over budget or asked less than `MIN_INTERVAL` ago.
    pub fn next_request(&mut self, now: Instant) -> Option<(u64, u32)> {
        if !self.active() || self.last.is_some_and(|t| now.duration_since(t) < MIN_INTERVAL) {
            return None;
        }
        if self.requests >= self.max_requests {
            self.failed = Some(format!("gave up after {} requests", self.max_requests));
            return None;
        }
        self.requests += 1;
        self.last = Some(now);
        let want = (self.to - self.next + 1).min(PER_REQUEST as u64) as u32;
        Some((self.next_slot, want))
    }

    pub fn fail(&mut self, why: impl Into<String>) {
        if self.failed.is_none() {
            self.failed = Some(why.into());
        }
    }

    /// An answer failed in transit (timeout, refused): counts as an unusable answer.
    pub fn note_error(&mut self, e: &str) {
        self.empty += 1;
        if self.empty >= MAX_EMPTY {
            self.fail(format!("{MAX_EMPTY} requests in a row gave no usable blocks (last: {e})"));
        }
    }

    /// The raw block records of an answer. Returns the blocks to execute, in order. A block that is not the verified one (wrong root, wrong parent, a gap) ends
    /// the episode with the reason; blocks below the wanted height (the peer answers from its batch boundary) are dropped.
    pub fn accept(&mut self, items: &[Vec<u8>]) -> Result<Vec<BlockMessage>> {
        if items.len() > PER_REQUEST as usize {
            self.fail(format!("the peer returned {} blocks for a request of at most {PER_REQUEST}", items.len()));
            bail!("{}", self.failed.clone().unwrap_or_default());
        }
        let mut out = vec![];
        for raw in items {
            let m = match BlockMessage::parse(raw) {
                Ok(m) => m,
                Err(e) => {
                    self.note_error(&format!("unreadable block: {e:#}"));
                    bail!("unreadable block in the answer: {e:#}");
                }
            };
            if m.header.height < self.next {
                continue;
            }
            if self.done() {
                break;
            }
            if m.header.height != self.next || m.header.parent != self.anchor {
                self.fail(format!("the answer does not continue at height {} (got height {}): the blocks are not consecutive or do not link", self.next, m.header.height));
                bail!("{}", self.failed.clone().unwrap_or_default());
            }
            if self.roots.get(&m.header.height) != Some(&m.root) {
                self.fail(format!("block {} from the peer is not the block this node verified (its root differs from the logged header)", m.header.height));
                bail!("{}", self.failed.clone().unwrap_or_default());
            }
            if !m.body_acceptable() {
                self.fail(format!("block {} from the peer has a body that does not match its header's body root", m.header.height));
                bail!("{}", self.failed.clone().unwrap_or_default());
            }
            self.anchor = m.root;
            self.next_slot = m.header.slot + 1;
            self.next += 1;
            self.fetched += 1;
            out.push(m);
        }
        if out.is_empty() {
            self.note_error("empty answer");
        } else {
            self.empty = 0;
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rate_limit_budget_and_gap_bounds() {
        let roots: HashMap<u64, B32> = (101..=140).map(|h| (h, [h as u8; 32])).collect();
        let mut r = Refetch::plan(100, [1; 32], Some(500), 140, roots.clone(), false).unwrap();
        let t0 = Instant::now();
        assert_eq!(r.next_request(t0), Some((501, 16)));
        assert_eq!(r.next_request(t0 + Duration::from_millis(500)), None, "one request per interval");
        assert!(r.next_request(t0 + MIN_INTERVAL).is_some());
        assert!(Refetch::plan(100, [1; 32], Some(500), 100 + MAX_BLOCKS + 1, HashMap::new(), false).unwrap_err().to_string().contains("import a newer snapshot"));
        assert!(Refetch::plan(100, [1; 32], Some(500), 141, roots, false).unwrap_err().to_string().contains("not in the verified header log"));
        assert!(Refetch::plan(100, [1; 32], None, 140, HashMap::new(), false).is_err());
        let mut r = Refetch::plan(100, [1; 32], Some(5), 101, HashMap::from([(101, [0; 32])]), false).unwrap();
        r.requests = r.max_requests;
        assert_eq!(r.next_request(Instant::now()), None);
        assert!(r.failed.as_deref().unwrap().contains("gave up"));
        // unusable answers in a row end the episode
        let mut r = Refetch::plan(100, [1; 32], Some(5), 101, HashMap::from([(101, [0; 32])]), false).unwrap();
        for _ in 0..MAX_EMPTY {
            r.note_error("timeout");
        }
        assert!(!r.active());
    }

    #[test]
    fn a_pinned_seed_is_exempt_from_the_gap_limit() {
        let gap = MAX_BLOCKS + 1_609; // the Mac: 21,609 behind the tip
        let roots: HashMap<u64, B32> = (101..=100 + gap).map(|h| (h, [1; 32])).collect();
        assert!(Refetch::plan(100, [1; 32], Some(500), 100 + gap, roots.clone(), false).unwrap_err().to_string().contains("import a newer snapshot"));
        let r = Refetch::plan(100, [1; 32], Some(500), 100 + gap, roots, true).expect("pinned: no gap limit");
        assert!(r.max_requests >= (gap / PER_REQUEST as u64) as u32, "the request budget covers the whole gap");
        // the headers of the gap are still required: pinned only lifts the size limit
        assert!(Refetch::plan(100, [1; 32], Some(500), 100 + gap, HashMap::new(), true).unwrap_err().to_string().contains("not in the verified header log"));
    }

    #[test]
    fn blocks_held_locally_do_not_count_against_the_gap_limit() {
        let gap = MAX_BLOCKS + 5_000;
        let roots: HashMap<u64, B32> = (101..=100 + gap).map(|h| (h, [1; 32])).collect();
        // 5,001 held: 20,000 left to fetch, at the limit
        assert!(Refetch::plan_with_local(100, [1; 32], Some(500), 100 + gap, roots.clone(), false, 5_001).is_ok());
        // 4,999 held: 20,001 left to fetch: refused, and the words say how many are held
        let e = Refetch::plan_with_local(100, [1; 32], Some(500), 100 + gap, roots, false, 4_999).unwrap_err().to_string();
        assert!(e.contains("import a newer snapshot") && e.contains("4999 of them are already on this computer"), "{e}");
    }

    #[test]
    fn local_cover_counts_heights_from_the_file_names_only() {
        let d = std::env::temp_dir().join(format!("meme-local-cover-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        for (n, c) in [(101u64, 16u64), (111, 16), (200, 4), (1000, 5)] {
            // empty files: the names are all that is read
            std::fs::write(d.join(format!("17960000{n}-blocks-{n}-{c}.bin")), b"").unwrap();
        }
        std::fs::write(d.join("1796-chain-status.bin"), b"").unwrap();
        // (100, 300]: 101..=116 and 111..=126 overlap (26 distinct) + 200..=203 (4); 1000.. is out of range
        assert_eq!(local_cover(&d, 100, 300), 26 + 4);
        assert_eq!(local_cover(&d, 110, 300), 16 + 4, "only heights above lo");
        assert_eq!(local_cover(&d.join("missing"), 0, 10), 0);
        let _ = std::fs::remove_dir_all(&d);
    }
}
