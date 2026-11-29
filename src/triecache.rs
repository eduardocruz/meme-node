//! Incremental trie-hash cache (docs/MEMORY.md, "Incremental roots"). Caches the hash and leaf count of inner trie
//! nodes (sub-tries with at least two leaves) keyed by (tree, depth, path prefix). A root computation streams the leaves
//! in path order exactly like `statestore::stream_root`, but whenever it reaches a node that is cached it skips the whole
//! range with one seek instead of rehashing it. A write to path `p` removes the cached nodes on `p`'s root path (one per
//! depth), so after a commit only the touched paths and their siblings' ranges are read again.
//!
//! The cache is bounded: each entry is accounted at `ENTRY_COST` bytes and when the budget is exceeded the deepest
//! entries are evicted first (shallow nodes cover the most leaves), and nodes deeper than the last eviction depth are
//! not cached until space frees up. An evicted node is just recomputed from the leaves, so the result is the same
//! bit for bit whatever the budget (0 disables the cache).
use crate::hash::{k, t, u, B32};
use anyhow::Result;
use std::collections::HashMap;

const ZERO: B32 = [0; 32];
/// Accounted bytes per cached node: 80-byte table slot (33-byte key, 40-byte value, padding), a control byte, and the
/// slack of a power-of-two table at its worst load (measured RSS stays inside budget with this figure).
pub const ENTRY_COST: usize = 160;

type Key = [u8; 33];
type Leaf = (B32, B32);
pub type LeafIter<'a> = Box<dyn Iterator<Item = Result<Leaf>> + 'a>;

fn bit(p: &B32, i: usize) -> bool {
    (p[i >> 3] >> (7 - (i & 7))) & 1 == 1
}

fn same_prefix(a: &B32, b: &B32, depth: usize) -> bool {
    let full = depth >> 3;
    if a[..full] != b[..full] {
        return false;
    }
    let rem = depth & 7;
    rem == 0 || (a[full] ^ b[full]) >> (8 - rem) == 0
}

/// `path` with every bit at index >= depth cleared.
fn masked(path: &B32, depth: usize) -> B32 {
    let mut o = *path;
    let full = depth >> 3;
    let rem = depth & 7;
    if full < 32 {
        o[full] &= if rem == 0 { 0 } else { 0xffu8 << (8 - rem) };
        for b in &mut o[full + 1..] {
            *b = 0;
        }
    }
    o
}

/// First path after the range of the `depth`-bit prefix of `path`; None when that range reaches the end of the tree.
fn succ_prefix(path: &B32, depth: usize) -> Option<B32> {
    let mut o = masked(path, depth);
    for i in (0..depth).rev() {
        if !bit(&o, i) {
            o[i >> 3] |= 0x80 >> (i & 7);
            return Some(o);
        }
        o[i >> 3] &= !(0x80 >> (i & 7));
    }
    None
}

fn key_of(tree: u8, path: &B32, depth: usize) -> Key {
    let mut o = [0u8; 33];
    o[0] = tree;
    o[1..].copy_from_slice(&masked(path, depth));
    o
}

#[derive(Default, Debug, Clone, Copy)]
pub struct CacheStats {
    pub hits: u64,
    pub misses: u64,
    pub inserts: u64,
    pub evicted: u64,
    pub invalidated: u64,
}

pub struct TrieCache {
    /// One table per depth (0..=256).
    buckets: Vec<HashMap<Key, (B32, u64)>>,
    entries: usize,
    budget: usize,
    /// Highest depth that ever held an entry (bounds the invalidation walk).
    hi: usize,
    /// Nodes deeper than this are not inserted (set when an eviction dropped that depth).
    depth_cap: usize,
    pub stats: CacheStats,
}

impl TrieCache {
    pub fn new(budget_bytes: usize) -> TrieCache {
        TrieCache { buckets: (0..=256).map(|_| HashMap::new()).collect(), entries: 0, budget: budget_bytes, hi: 0, depth_cap: 256, stats: CacheStats::default() }
    }

    pub fn bytes(&self) -> usize {
        self.entries * ENTRY_COST
    }
    pub fn len(&self) -> usize {
        self.entries
    }
    pub fn is_empty(&self) -> bool {
        self.entries == 0
    }
    pub fn budget(&self) -> usize {
        self.budget
    }

    pub fn clear(&mut self) {
        for b in &mut self.buckets {
            *b = HashMap::new();
        }
        self.entries = 0;
        self.hi = 0;
        self.depth_cap = 256;
    }

    fn get(&mut self, tree: u8, depth: usize, path: &B32) -> Option<(B32, usize)> {
        if self.entries == 0 {
            return None;
        }
        match self.buckets[depth].get(&key_of(tree, path, depth)) {
            Some(&(h, n)) => {
                self.stats.hits += 1;
                Some((h, n as usize))
            }
            None => {
                self.stats.misses += 1;
                None
            }
        }
    }

    fn insert(&mut self, tree: u8, depth: usize, path: &B32, h: B32, n: usize) {
        if depth > self.depth_cap || self.budget < ENTRY_COST {
            return;
        }
        if (self.entries + 1) * ENTRY_COST > self.budget && !self.make_room(depth) {
            return;
        }
        if self.buckets[depth].insert(key_of(tree, path, depth), (h, n as u64)).is_none() {
            self.entries += 1;
        }
        self.hi = self.hi.max(depth);
        self.stats.inserts += 1;
    }

    /// Evict (deepest first) until at least 1/16 of the budget is free; false if only entries at or above `depth` are
    /// left, in which case the new node is simply not cached.
    fn make_room(&mut self, depth: usize) -> bool {
        let want = ((self.budget / 16) / ENTRY_COST).max(1);
        let target = (self.budget / ENTRY_COST).saturating_sub(want);
        while self.entries > target {
            let Some(d) = (0..=self.hi).rev().find(|&d| !self.buckets[d].is_empty()) else { break };
            if d <= depth {
                self.depth_cap = depth.saturating_sub(1).min(self.depth_cap);
                return (self.entries + 1) * ENTRY_COST <= self.budget && depth <= self.depth_cap;
            }
            let over = self.entries - target;
            let victims: Vec<Key> = self.buckets[d].keys().take(over).copied().collect();
            for v in &victims {
                self.buckets[d].remove(v);
            }
            self.entries -= victims.len();
            self.buckets[d].shrink_to_fit();
            self.stats.evicted += victims.len() as u64;
            if self.buckets[d].is_empty() {
                self.depth_cap = self.depth_cap.min(d.saturating_sub(1));
            }
        }
        depth <= self.depth_cap
    }

    /// A leaf at `path` of tree `tree` changed: drop every cached node on its root path.
    pub fn invalidate(&mut self, tree: u8, path: &B32) {
        if self.entries == 0 {
            return;
        }
        for d in 0..=self.hi {
            let b = &mut self.buckets[d];
            if b.remove(&key_of(tree, path, d)).is_some() {
                self.entries -= 1;
                self.stats.invalidated += 1;
                if b.capacity() > 256 && b.len() * 4 < b.capacity() {
                    b.shrink_to_fit();
                }
            }
        }
        if self.entries * ENTRY_COST < self.budget / 2 {
            self.depth_cap = 256;
        }
    }
}

/// Peekable leaf stream that can jump to a path and counts the leaves it covers (yielded or skipped).
struct Feed<'a> {
    it: LeafIter<'a>,
    head: Option<Leaf>,
    n: usize,
    seek: &'a dyn Fn(Option<&B32>) -> LeafIter<'a>,
}

impl Feed<'_> {
    fn peek(&mut self) -> Result<Option<Leaf>> {
        if self.head.is_none() {
            self.head = self.it.next().transpose()?;
        }
        Ok(self.head)
    }
    fn next(&mut self) -> Result<Option<Leaf>> {
        let r = self.peek()?;
        if r.is_some() {
            self.head = None;
            self.n += 1;
        }
        Ok(r)
    }
    /// Skip the rest of the `depth`-bit prefix range of `path` (`cnt` leaves, one of them already consumed).
    fn skip(&mut self, path: &B32, depth: usize, cnt: usize) {
        self.n += cnt - 1;
        self.head = None;
        self.it = (self.seek)(succ_prefix(path, depth).as_ref());
    }
}

fn sub(f: &mut Feed<'_>, c: &mut TrieCache, tree: u8, depth: usize, first: Leaf) -> Result<B32> {
    if let Some((h, cnt)) = c.get(tree, depth, &first.0) {
        f.skip(&first.0, depth, cnt);
        return Ok(h);
    }
    let n0 = f.n;
    match f.peek()? {
        Some(nx) if same_prefix(&nx.0, &first.0, depth) => {
            let (l, r) = if !bit(&first.0, depth) {
                let l = sub(f, c, tree, depth + 1, first)?;
                let r = match f.peek()? {
                    Some(nx) if same_prefix(&nx.0, &first.0, depth) => {
                        let rf = f.next()?.unwrap();
                        sub(f, c, tree, depth + 1, rf)?
                    }
                    _ => ZERO,
                };
                (l, r)
            } else {
                (ZERO, sub(f, c, tree, depth + 1, first)?)
            };
            let h = k(&[&t("6529.StateNode.v1"), &l, &r]);
            c.insert(tree, depth, &first.0, h, f.n - n0 + 1);
            Ok(h)
        }
        _ => Ok(k(&[&t("6529.StateLeaf.v1"), &first.0, &first.1])),
    }
}

/// Tagged trie root of tree `tree` and its leaf count, bit-identical to `statestore::stream_root` over the same leaves.
/// `seek(start)` must return the leaves of the tree with path >= `start` in path order (`None`: no leaves).
pub fn cached_root<'a>(tag: &str, tree: u8, cache: &mut TrieCache, seek: &'a dyn Fn(Option<&B32>) -> LeafIter<'a>) -> Result<(B32, usize)> {
    let mut f = Feed { it: seek(Some(&ZERO)), head: None, n: 0, seek };
    let h = match f.next()? {
        None => ZERO,
        Some(first) => sub(&mut f, cache, tree, 0, first)?,
    };
    Ok((k(&[&t(tag), &u(f.n as u64), &h]), f.n))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefix_helpers() {
        let mut p = [0u8; 32];
        p[0] = 0b1010_1111;
        p[1] = 0xff;
        assert_eq!(masked(&p, 4)[0], 0b1010_0000);
        assert_eq!(masked(&p, 4)[1], 0);
        assert_eq!(masked(&p, 8)[0], 0b1010_1111);
        assert_eq!(masked(&p, 256), p);
        assert_eq!(succ_prefix(&p, 4).unwrap()[0], 0b1011_0000);
        assert_eq!(succ_prefix(&p, 3).unwrap()[0], 0b1100_0000);
        let all = [0xffu8; 32];
        assert!(succ_prefix(&all, 5).is_none());
        assert!(succ_prefix(&all, 0).is_none());
        assert_eq!(succ_prefix(&ZERO, 256).unwrap()[31], 1);
    }
}
