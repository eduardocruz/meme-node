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
use crate::follower::blocks::BlockMessage;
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

#[derive(Debug)]
pub struct Refetch {
    /// Next height wanted, the root its parent must have, and the slot to ask the peer from (it answers from the first block whose slot is >= it).
    next: u64,
    anchor: B32,
    next_slot: u64,
    to: u64,
    roots: HashMap<u64, B32>,
    requests: u32,
    empty: u32,
    last: Option<Instant>,
    pub fetched: u64,
    pub failed: Option<String>,
}

impl Refetch {
    /// Plan the fetch of heights `from_height + 1 ..= to`. `from_root` / `from_slot` are the block `from_height`'s root and slot.
    pub fn plan(from_height: u64, from_root: B32, from_slot: Option<u64>, to: u64, roots: HashMap<u64, B32>) -> Result<Self> {
        ensure!(to > from_height, "nothing to fetch: the tip {to} is not above {from_height}");
        ensure!(to - from_height <= MAX_BLOCKS, "the executor is {} blocks behind the tip (limit {MAX_BLOCKS}): import a newer snapshot instead of fetching that many blocks", to - from_height);
        let from_slot = from_slot.ok_or_else(|| anyhow!("the snapshot's resume record has no parent slot, so the by-range request cannot be placed"))?;
        if let Some(missing) = (from_height + 1..=to).find(|h| !roots.contains_key(h)) {
            bail!("height {missing} is not in the verified header log, so a re-fetched block could not be authenticated");
        }
        Ok(Self { next: from_height + 1, anchor: from_root, next_slot: from_slot + 1, to, roots, requests: 0, empty: 0, last: None, fetched: 0, failed: None })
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
        if self.requests >= MAX_REQUESTS {
            self.failed = Some(format!("gave up after {MAX_REQUESTS} requests"));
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
        let mut r = Refetch::plan(100, [1; 32], Some(500), 140, roots.clone()).unwrap();
        let t0 = Instant::now();
        assert_eq!(r.next_request(t0), Some((501, 16)));
        assert_eq!(r.next_request(t0 + Duration::from_millis(500)), None, "one request per interval");
        assert!(r.next_request(t0 + MIN_INTERVAL).is_some());
        assert!(Refetch::plan(100, [1; 32], Some(500), 100 + MAX_BLOCKS + 1, HashMap::new()).unwrap_err().to_string().contains("import a newer snapshot"));
        assert!(Refetch::plan(100, [1; 32], Some(500), 141, roots).unwrap_err().to_string().contains("not in the verified header log"));
        assert!(Refetch::plan(100, [1; 32], None, 140, HashMap::new()).is_err());
        let mut r = Refetch::plan(100, [1; 32], Some(5), 101, HashMap::from([(101, [0; 32])])).unwrap();
        r.requests = MAX_REQUESTS;
        assert_eq!(r.next_request(Instant::now()), None);
        assert!(r.failed.as_deref().unwrap().contains("gave up"));
        // unusable answers in a row end the episode
        let mut r = Refetch::plan(100, [1; 32], Some(5), 101, HashMap::from([(101, [0; 32])])).unwrap();
        for _ in 0..MAX_EMPTY {
            r.note_error("timeout");
        }
        assert!(!r.active());
    }
}
