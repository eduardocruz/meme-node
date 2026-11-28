//! Ordered key-value state behind a trait (docs/MEMORY.md, "Disk-backed state"). `MemState` wraps the in-memory
//! `BTreeMap` model of `state.rs`; `diskstate::DiskState` is the disk-backed implementation. Both must produce the
//! same two trie roots (app trie, registration trie) after every commit.
use crate::hash::{k, t, u, B32};
use anyhow::{anyhow, Result};
use std::collections::BTreeMap;
use std::ops::Bound;

const ZERO: B32 = [0; 32];
pub const APP_TAG: &str = "6529.AppStateRoot.v1";
pub const REG_TAG: &str = "6529.RegistrationRoot.v1";

/// One write of a commit: key -> `Some(value)` (put) or `None` (delete).
pub type Op = (Vec<u8>, Option<Vec<u8>>);
pub type Kv = (Vec<u8>, Vec<u8>);
pub type KvIter<'a> = Box<dyn Iterator<Item = Result<Kv>> + 'a>;
/// Both trie roots: (app, registration), each as (root, leaf count), as `state::roots`.
pub type Roots = ((B32, usize), (B32, usize));

/// Registration trie keys start with this byte, everything else is in the app trie.
pub fn is_registration(key: &[u8]) -> bool {
    key.first() == Some(&0x0c)
}

/// Trie path of a state key.
pub fn path_of(key: &[u8]) -> B32 {
    k(&[&t("6529.StatePath.v1"), key])
}

pub trait StateStore {
    /// Sequence (block height) of the last applied commit; 0 for an empty store.
    fn seq(&self) -> u64;
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>>;
    /// Live records with `start <= key < end` in key order (`end` None = unbounded).
    fn range<'a>(&'a self, start: &[u8], end: Option<&[u8]>) -> Result<KvIter<'a>>;
    /// Apply one commit atomically; `seq` must be greater than the current one.
    fn apply_commit(&mut self, seq: u64, ops: &[Op]) -> Result<()>;
    /// Fill an empty store from a snapshot taken after commit `seq`.
    fn load_snapshot(&mut self, seq: u64, recs: &mut dyn Iterator<Item = Kv>) -> Result<()>;
    /// The two state trie roots.
    fn roots(&self) -> Result<Roots>;

    fn scan_prefix<'a>(&'a self, prefix: &[u8]) -> Result<KvIter<'a>> {
        let mut end = prefix.to_vec();
        while let Some(l) = end.pop() {
            if l != 0xff {
                end.push(l + 1);
                return self.range(prefix, Some(&end));
            }
        }
        self.range(prefix, None)
    }
}

/// The in-memory state: the whole record map (`state::load_records` / `state_predict::Rec`).
#[derive(Default, Clone)]
pub struct MemState {
    pub rec: BTreeMap<Vec<u8>, Vec<u8>>,
    pub seq: u64,
}

impl MemState {
    pub fn new() -> Self {
        Self::default()
    }
}

impl StateStore for MemState {
    fn seq(&self) -> u64 {
        self.seq
    }
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        Ok(self.rec.get(key).cloned())
    }
    fn range<'a>(&'a self, start: &[u8], end: Option<&[u8]>) -> Result<KvIter<'a>> {
        let hi = end.map(|e| Bound::Excluded(e.to_vec())).unwrap_or(Bound::Unbounded);
        Ok(Box::new(self.rec.range((Bound::Included(start.to_vec()), hi)).map(|(a, b)| Ok((a.clone(), b.clone())))))
    }
    fn apply_commit(&mut self, seq: u64, ops: &[Op]) -> Result<()> {
        if seq <= self.seq {
            return Err(anyhow!("commit {seq} not after {}", self.seq));
        }
        for (key, v) in ops {
            match v {
                Some(v) => {
                    self.rec.insert(key.clone(), v.clone());
                }
                None => {
                    self.rec.remove(key);
                }
            }
        }
        self.seq = seq;
        Ok(())
    }
    fn load_snapshot(&mut self, seq: u64, recs: &mut dyn Iterator<Item = Kv>) -> Result<()> {
        if self.seq != 0 || !self.rec.is_empty() {
            return Err(anyhow!("load_snapshot into a non-empty store"));
        }
        self.rec.extend(recs);
        self.seq = seq;
        Ok(())
    }
    fn roots(&self) -> Result<Roots> {
        Ok(crate::state::roots(&self.rec))
    }
}

/// Peekable stream of (path, value hash) leaves in path order that also counts what it yields.
struct Feed<I: Iterator<Item = Result<(B32, B32)>>> {
    it: I,
    head: Option<(B32, B32)>,
    n: usize,
}

impl<I: Iterator<Item = Result<(B32, B32)>>> Feed<I> {
    fn peek(&mut self) -> Result<Option<(B32, B32)>> {
        if self.head.is_none() {
            self.head = self.it.next().transpose()?;
        }
        Ok(self.head)
    }
    fn next(&mut self) -> Result<Option<(B32, B32)>> {
        let r = self.peek()?;
        if r.is_some() {
            self.head = None;
            self.n += 1;
        }
        Ok(r)
    }
}

fn bit(p: &B32, i: usize) -> bool {
    (p[i >> 3] >> (7 - (i & 7))) & 1 == 1
}

/// Do `a` and `b` agree on their first `depth` bits?
fn same_prefix(a: &B32, b: &B32, depth: usize) -> bool {
    let full = depth >> 3;
    if a[..full] != b[..full] {
        return false;
    }
    let rem = depth & 7;
    rem == 0 || (a[full] ^ b[full]) >> (8 - rem) == 0
}

/// Hash of the sub-trie at `depth` whose first (already consumed) leaf is `first`; same recursion as `state::node_hash`
/// but over a stream, so only the current path of the trie (at most 256 frames) is resident.
fn sub<I: Iterator<Item = Result<(B32, B32)>>>(f: &mut Feed<I>, depth: usize, first: (B32, B32)) -> Result<B32> {
    match f.peek()? {
        Some(nx) if same_prefix(&nx.0, &first.0, depth) => {
            let (l, r) = if !bit(&first.0, depth) {
                let l = sub(f, depth + 1, first)?;
                let r = match f.peek()? {
                    Some(nx) if same_prefix(&nx.0, &first.0, depth) => {
                        let rf = f.next()?.unwrap();
                        sub(f, depth + 1, rf)?
                    }
                    _ => ZERO,
                };
                (l, r)
            } else {
                (ZERO, sub(f, depth + 1, first)?)
            };
            Ok(k(&[&t("6529.StateNode.v1"), &l, &r]))
        }
        _ => Ok(k(&[&t("6529.StateLeaf.v1"), &first.0, &first.1])),
    }
}

/// Tagged trie root over leaves (path, K(value)) sorted by path, streamed; equals `state::tree_root`.
pub fn stream_root<I: Iterator<Item = Result<(B32, B32)>>>(tag: &str, leaves: I) -> Result<(B32, usize)> {
    let mut f = Feed { it: leaves, head: None, n: 0 };
    let h = match f.next()? {
        None => ZERO,
        Some(first) => sub(&mut f, 0, first)?,
    };
    Ok((k(&[&t(tag), &u(f.n as u64), &h]), f.n))
}
