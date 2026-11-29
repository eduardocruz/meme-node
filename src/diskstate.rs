//! Disk-backed `StateStore`: a tiny LSM (memtable + immutable sorted segment files) with a byte-bounded LRU read
//! cache, a write-ahead log of commits, and a second LSM that keeps the trie leaves (path -> K(value)) in path order so
//! the two state roots are computed by streaming, never by loading the state.
//!
//! Layout of a store directory:
//! - `META`: text, atomically replaced at each checkpoint: `seq`, `next_id`, `loading`, then `data <file>` / `idx <file>`
//!   lines, oldest segment first.
//! - `data-NNNNNNNN.seg`, `idx-NNNNNNNN.seg`: segment files (format below). `data` maps key -> value, `idx` maps
//!   `tree byte | StatePath` -> `K(value)` (tree byte 0 = app trie, 1 = registration trie).
//! - `wal.log`: commits since the last checkpoint: `u32 len | body | 8-byte keccak prefix`, body = `u64 seq | u32 n |
//!   n x (u32 klen | key | u8 flag | [u32 vlen | value])`. A torn tail is dropped on open.
//!
//! Segment: `"MSEG1\0\0\0"`, records `u32 klen | key | u8 flag (0 delete, 1 put) | [u32 vlen | value]` in key order,
//! a sparse index (every 32nd record: `u32 klen | key | u64 offset`), footer `u64 index_off | u64 records | u64
//! index_entries | "MSEGEND1"`. Only the sparse index of each segment is resident; a lookup reads one block.
use crate::hash::{k, B32};
use crate::triecache::{cached_root, CacheStats, LeafIter, TrieCache};
use crate::statestore::{is_registration, path_of, stream_root, Kv, KvIter, MemState, Op, Roots, StateStore, APP_TAG, REG_TAG};
use anyhow::{anyhow, bail, Result};
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::iter::Peekable;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};

const MAGIC: &[u8; 8] = b"MSEG1\0\0\0";
const END: &[u8; 8] = b"MSEGEND1";
const BLOCK: u64 = 32;

type Rec = (Vec<u8>, Option<Vec<u8>>);
type RecIter<'a> = Box<dyn Iterator<Item = Result<Rec>> + 'a>;

#[derive(Clone, Debug)]
pub struct DiskCfg {
    /// Checkpoint (flush memtables to segments, truncate the WAL) when memtables hold this many bytes.
    pub mem_limit: usize,
    /// Byte budget of the LRU read cache.
    pub cache_bytes: usize,
    /// Merge all segments of an LSM into one when it has more than this many.
    pub max_segs: usize,
    /// fsync the WAL after every commit.
    pub fsync: bool,
    /// Byte budget of the incremental trie-hash cache (`triecache`); 0 disables it (every root rehashes all leaves).
    pub trie_cache_bytes: usize,
}

impl Default for DiskCfg {
    fn default() -> Self {
        DiskCfg { mem_limit: 32 << 20, cache_bytes: 16 << 20, max_segs: 4, fsync: true, trie_cache_bytes: 16 << 20 }
    }
}

// ---------------------------------------------------------------- segments

struct Seg {
    file: File,
    index: Vec<(Vec<u8>, u64)>,
    data_end: u64,
}

fn rd32(b: &[u8], o: usize) -> Result<usize> {
    Ok(u32::from_be_bytes(b.get(o..o + 4).ok_or_else(|| anyhow!("short record"))?.try_into()?) as usize)
}

fn parse_block(b: &[u8]) -> Result<Vec<Rec>> {
    let mut out = vec![];
    let mut o = 0;
    while o < b.len() {
        let kl = rd32(b, o)?;
        let key = b.get(o + 4..o + 4 + kl).ok_or_else(|| anyhow!("short key"))?.to_vec();
        o += 4 + kl;
        let flag = *b.get(o).ok_or_else(|| anyhow!("short flag"))?;
        o += 1;
        if flag == 1 {
            let vl = rd32(b, o)?;
            out.push((key, Some(b.get(o + 4..o + 4 + vl).ok_or_else(|| anyhow!("short value"))?.to_vec())));
            o += 4 + vl;
        } else {
            out.push((key, None));
        }
    }
    Ok(out)
}

impl Seg {
    fn open(path: &Path) -> Result<Seg> {
        let file = File::open(path)?;
        let len = file.metadata()?.len();
        if len < 8 + 32 {
            bail!("segment {} too short", path.display());
        }
        let mut f = [0u8; 32];
        file.read_exact_at(&mut f, len - 32)?;
        if &f[24..] != END {
            bail!("segment {} has no footer", path.display());
        }
        let data_end = u64::from_be_bytes(f[..8].try_into()?);
        let nidx = u64::from_be_bytes(f[16..24].try_into()?) as usize;
        let mut ib = vec![0u8; (len - 32 - data_end) as usize];
        file.read_exact_at(&mut ib, data_end)?;
        let mut index = Vec::with_capacity(nidx);
        let mut o = 0;
        for _ in 0..nidx {
            let kl = rd32(&ib, o)?;
            let key = ib[o + 4..o + 4 + kl].to_vec();
            let off = u64::from_be_bytes(ib[o + 4 + kl..o + 12 + kl].try_into()?);
            index.push((key, off));
            o += 12 + kl;
        }
        Ok(Seg { file, index, data_end })
    }

    fn block(&self, i: usize) -> Result<Vec<Rec>> {
        let from = self.index[i].1;
        let to = self.index.get(i + 1).map(|x| x.1).unwrap_or(self.data_end);
        let mut buf = vec![0u8; (to - from) as usize];
        self.file.read_exact_at(&mut buf, from)?;
        parse_block(&buf)
    }

    /// Block that may hold `key`: the last one whose first key is <= `key`.
    fn block_for(&self, key: &[u8]) -> Option<usize> {
        self.index.partition_point(|(f, _)| f.as_slice() <= key).checked_sub(1)
    }

    fn get(&self, key: &[u8]) -> Result<Option<Option<Vec<u8>>>> {
        let Some(i) = self.block_for(key) else { return Ok(None) };
        Ok(self.block(i)?.into_iter().find(|(kk, _)| kk.as_slice() == key).map(|(_, v)| v))
    }

    fn iter<'a>(&'a self, start: &[u8]) -> RecIter<'a> {
        Box::new(SegIter { seg: self, blk: self.block_for(start).unwrap_or(0), cur: vec![].into_iter(), start: start.to_vec(), })
    }
}

struct SegIter<'a> {
    seg: &'a Seg,
    blk: usize,
    cur: std::vec::IntoIter<Rec>,
    start: Vec<u8>,
}

impl Iterator for SegIter<'_> {
    type Item = Result<Rec>;
    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if let Some(r) = self.cur.next() {
                if r.0 < self.start {
                    continue;
                }
                return Some(Ok(r));
            }
            if self.blk >= self.seg.index.len() {
                return None;
            }
            match self.seg.block(self.blk) {
                Ok(b) => {
                    self.cur = b.into_iter();
                    self.blk += 1;
                }
                Err(e) => {
                    self.blk = usize::MAX;
                    return Some(Err(e));
                }
            }
        }
    }
}

fn write_segment<'a>(path: &Path, it: impl Iterator<Item = Result<Rec>> + 'a) -> Result<()> {
    let mut w = BufWriter::new(File::create(path)?);
    w.write_all(MAGIC)?;
    let mut off = 8u64;
    let mut index: Vec<(Vec<u8>, u64)> = vec![];
    let mut n = 0u64;
    for r in it {
        let (key, v) = r?;
        if n % BLOCK == 0 {
            index.push((key.clone(), off));
        }
        w.write_all(&(key.len() as u32).to_be_bytes())?;
        w.write_all(&key)?;
        off += 5 + key.len() as u64;
        match v {
            Some(v) => {
                w.write_all(&[1])?;
                w.write_all(&(v.len() as u32).to_be_bytes())?;
                w.write_all(&v)?;
                off += 4 + v.len() as u64;
            }
            None => w.write_all(&[0])?,
        }
        n += 1;
    }
    for (key, o) in &index {
        w.write_all(&(key.len() as u32).to_be_bytes())?;
        w.write_all(key)?;
        w.write_all(&o.to_be_bytes())?;
    }
    w.write_all(&off.to_be_bytes())?;
    w.write_all(&n.to_be_bytes())?;
    w.write_all(&(index.len() as u64).to_be_bytes())?;
    w.write_all(END)?;
    w.flush()?;
    w.get_ref().sync_all()?;
    Ok(())
}

// ---------------------------------------------------------------- merged iteration

/// Newest-first merge of sorted sources; the newest entry of a key wins, tombstones are hidden.
struct Merge<'a> {
    srcs: Vec<Peekable<RecIter<'a>>>,
    end: Option<Vec<u8>>,
    keep_tombstones: bool,
}

impl Iterator for Merge<'_> {
    type Item = Result<Rec>;
    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let mut min: Option<Vec<u8>> = None;
            for s in self.srcs.iter_mut() {
                match s.peek() {
                    Some(Err(_)) => return Some(Err(s.next().unwrap().unwrap_err())),
                    Some(Ok((key, _))) => {
                        if min.as_ref().map(|m| key < m).unwrap_or(true) {
                            min = Some(key.clone());
                        }
                    }
                    None => {}
                }
            }
            let min = min?;
            if self.end.as_ref().map(|e| &min >= e).unwrap_or(false) {
                return None;
            }
            let mut win: Option<Rec> = None;
            for s in self.srcs.iter_mut() {
                if matches!(s.peek(), Some(Ok((key, _))) if *key == min) {
                    let r = s.next().unwrap().unwrap();
                    win.get_or_insert(r);
                }
            }
            let (key, v) = win.unwrap();
            if v.is_none() && !self.keep_tombstones {
                continue;
            }
            return Some(Ok((key, v)));
        }
    }
}

// ---------------------------------------------------------------- one LSM

struct Lsm {
    dir: PathBuf,
    prefix: &'static str,
    mem: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    mem_bytes: usize,
    segs: Vec<(String, Seg)>,
}

impl Lsm {
    fn new(dir: &Path, prefix: &'static str) -> Lsm {
        Lsm { dir: dir.to_path_buf(), prefix, mem: BTreeMap::new(), mem_bytes: 0, segs: vec![] }
    }

    fn put(&mut self, key: Vec<u8>, v: Option<Vec<u8>>) {
        self.mem_bytes += key.len() + v.as_ref().map(|x| x.len()).unwrap_or(0) + 48;
        self.mem.insert(key, v);
    }

    /// `Some(None)` = deleted here, `None` = unknown to this LSM.
    fn get_raw(&self, key: &[u8]) -> Result<Option<Option<Vec<u8>>>> {
        if let Some(v) = self.mem.get(key) {
            return Ok(Some(v.clone()));
        }
        for (_, s) in self.segs.iter().rev() {
            if let Some(v) = s.get(key)? {
                return Ok(Some(v));
            }
        }
        Ok(None)
    }

    fn merged<'a>(&'a self, start: &[u8], end: Option<&[u8]>, with_mem: bool, keep_tombstones: bool) -> Merge<'a> {
        let mut srcs: Vec<Peekable<RecIter<'a>>> = vec![];
        if with_mem {
            let it: RecIter<'a> = Box::new(self.mem.range(start.to_vec()..).map(|(a, b)| Ok((a.clone(), b.clone()))));
            srcs.push(it.peekable());
        }
        for (_, s) in self.segs.iter().rev() {
            srcs.push(s.iter(start).peekable());
        }
        Merge { srcs, end: end.map(|e| e.to_vec()), keep_tombstones }
    }

    fn range<'a>(&'a self, start: &[u8], end: Option<&[u8]>) -> KvIter<'a> {
        Box::new(self.merged(start, end, true, false).map(|r| r.map(|(a, b)| (a, b.unwrap()))))
    }

    fn seg_name(&self, id: u64) -> String {
        format!("{}-{:08}.seg", self.prefix, id)
    }

    fn flush(&mut self, next_id: &mut u64) -> Result<()> {
        if self.mem.is_empty() {
            return Ok(());
        }
        let name = self.seg_name(*next_id);
        *next_id += 1;
        let path = self.dir.join(&name);
        write_segment(&path, self.mem.iter().map(|(a, b)| Ok((a.clone(), b.clone()))))?;
        self.segs.push((name, Seg::open(&path)?));
        self.mem.clear();
        self.mem_bytes = 0;
        Ok(())
    }

    /// Merge every segment into one (dropping tombstones, since nothing older remains). Returns the replaced file names.
    fn compact(&mut self, next_id: &mut u64) -> Result<Vec<String>> {
        let name = self.seg_name(*next_id);
        *next_id += 1;
        let path = self.dir.join(&name);
        write_segment(&path, self.merged(&[], None, false, false))?;
        let seg = Seg::open(&path)?;
        let old = std::mem::replace(&mut self.segs, vec![(name, seg)]);
        Ok(old.into_iter().map(|x| x.0).collect())
    }
}

// ---------------------------------------------------------------- LRU cache

struct Lru {
    cap: usize,
    bytes: usize,
    tick: u64,
    map: HashMap<Vec<u8>, (Option<Vec<u8>>, u64)>,
    order: BTreeMap<u64, Vec<u8>>,
}

impl Lru {
    fn new(cap: usize) -> Lru {
        Lru { cap, bytes: 0, tick: 0, map: HashMap::new(), order: BTreeMap::new() }
    }
    fn cost(key: &[u8], v: &Option<Vec<u8>>) -> usize {
        key.len() + v.as_ref().map(|x| x.len()).unwrap_or(0) + 64
    }
    fn get(&mut self, key: &[u8]) -> Option<Option<Vec<u8>>> {
        let (v, old) = self.map.get_mut(key)?;
        self.order.remove(old);
        self.tick += 1;
        *old = self.tick;
        self.order.insert(self.tick, key.to_vec());
        Some(v.clone())
    }
    fn remove(&mut self, key: &[u8]) {
        if let Some((v, t)) = self.map.remove(key) {
            self.order.remove(&t);
            self.bytes -= Self::cost(key, &v);
        }
    }
    fn insert(&mut self, key: &[u8], v: Option<Vec<u8>>) {
        self.remove(key);
        let c = Self::cost(key, &v);
        if c > self.cap {
            return;
        }
        self.tick += 1;
        self.bytes += c;
        self.order.insert(self.tick, key.to_vec());
        self.map.insert(key.to_vec(), (v, self.tick));
        while self.bytes > self.cap {
            let Some((_, oldest)) = self.order.pop_first() else { break };
            if let Some((v, _)) = self.map.remove(&oldest) {
                self.bytes -= Self::cost(&oldest, &v);
            }
        }
    }
}

// ---------------------------------------------------------------- the store

pub struct DiskState {
    dir: PathBuf,
    cfg: DiskCfg,
    data: Lsm,
    idx: Lsm,
    seq: u64,
    next_id: u64,
    loading: bool,
    wal: File,
    cache: RefCell<Lru>,
    tcache: RefCell<TrieCache>,
}

fn idx_key(key: &[u8]) -> Vec<u8> {
    let mut a = Vec::with_capacity(33);
    a.push(is_registration(key) as u8);
    a.extend(path_of(key));
    a
}

fn enc_commit(seq: u64, ops: &[Op]) -> Vec<u8> {
    let mut b = seq.to_be_bytes().to_vec();
    b.extend((ops.len() as u32).to_be_bytes());
    for (key, v) in ops {
        b.extend((key.len() as u32).to_be_bytes());
        b.extend(key);
        match v {
            Some(v) => {
                b.push(1);
                b.extend((v.len() as u32).to_be_bytes());
                b.extend(v);
            }
            None => b.push(0),
        }
    }
    b
}

fn dec_commit(b: &[u8]) -> Result<(u64, Vec<Op>)> {
    let seq = u64::from_be_bytes(b.get(..8).ok_or_else(|| anyhow!("short wal"))?.try_into()?);
    let n = rd32(b, 8)?;
    let mut o = 12;
    let mut ops = Vec::with_capacity(n);
    for _ in 0..n {
        let kl = rd32(b, o)?;
        let key = b.get(o + 4..o + 4 + kl).ok_or_else(|| anyhow!("short wal key"))?.to_vec();
        o += 4 + kl;
        let flag = *b.get(o).ok_or_else(|| anyhow!("short wal flag"))?;
        o += 1;
        if flag == 1 {
            let vl = rd32(b, o)?;
            ops.push((key, Some(b.get(o + 4..o + 4 + vl).ok_or_else(|| anyhow!("short wal value"))?.to_vec())));
            o += 4 + vl;
        } else {
            ops.push((key, None));
        }
    }
    Ok((seq, ops))
}

impl DiskState {
    /// Open (or create) a store in `dir`.
    pub fn open(dir: &Path, cfg: DiskCfg) -> Result<DiskState> {
        std::fs::create_dir_all(dir)?;
        let mut data = Lsm::new(dir, "data");
        let mut idx = Lsm::new(dir, "idx");
        let (mut seq, mut next_id, mut loading) = (0u64, 1u64, false);
        let mut live: Vec<String> = vec![];
        if let Ok(meta) = std::fs::read_to_string(dir.join("META")) {
            for l in meta.lines() {
                let (a, b) = l.split_once(' ').ok_or_else(|| anyhow!("bad META line {l}"))?;
                match a {
                    "seq" => seq = b.parse()?,
                    "next_id" => next_id = b.parse()?,
                    "loading" => loading = b == "1",
                    "data" => data.segs.push((b.to_string(), Seg::open(&dir.join(b))?)),
                    "idx" => idx.segs.push((b.to_string(), Seg::open(&dir.join(b))?)),
                    _ => bail!("unknown META key {a}"),
                }
                if a == "data" || a == "idx" {
                    live.push(b.to_string());
                }
            }
        }
        if loading {
            bail!("store in {} holds an interrupted snapshot load; delete it and load again", dir.display());
        }
        // segments from an interrupted checkpoint are garbage
        for e in std::fs::read_dir(dir)? {
            let name = e?.file_name().to_string_lossy().to_string();
            if name.ends_with(".seg") && !live.contains(&name) {
                std::fs::remove_file(dir.join(&name))?;
            }
        }
        let mut wal = OpenOptions::new().read(true).write(true).create(true).truncate(false).open(dir.join("wal.log"))?;
        let mut raw = vec![];
        wal.read_to_end(&mut raw)?;
        let mut o = 0;
        let mut good = 0;
        let mut me = DiskState { dir: dir.to_path_buf(), cache: RefCell::new(Lru::new(cfg.cache_bytes)), tcache: RefCell::new(TrieCache::new(cfg.trie_cache_bytes)), cfg, data, idx, seq, next_id, loading: false, wal: wal.try_clone()? };
        while o + 4 <= raw.len() {
            let len = u32::from_be_bytes(raw[o..o + 4].try_into()?) as usize;
            let Some(body) = raw.get(o + 4..o + 4 + len) else { break };
            let Some(ck) = raw.get(o + 4 + len..o + 12 + len) else { break };
            if k(&[body])[..8] != *ck {
                break;
            }
            let (s, ops) = dec_commit(body)?;
            if s > me.seq {
                me.apply_mem(&ops);
                me.seq = s;
            }
            o += 12 + len;
            good = o;
        }
        wal.set_len(good as u64)?;
        wal.seek(SeekFrom::End(0))?;
        me.wal = wal;
        Ok(me)
    }

    fn apply_mem(&mut self, ops: &[Op]) {
        for (key, v) in ops {
            let ik = idx_key(key);
            self.tcache.get_mut().invalidate(ik[0], &ik[1..].try_into().unwrap());
            self.idx.put(ik, v.as_ref().map(|v| k(&[v]).to_vec()));
            self.cache.get_mut().remove(key);
            self.data.put(key.clone(), v.clone());
        }
    }

    fn write_meta(&self, seq: u64) -> Result<()> {
        let mut s = format!("seq {}\nnext_id {}\nloading {}\n", seq, self.next_id, self.loading as u8);
        for (n, _) in &self.data.segs {
            s += &format!("data {n}\n");
        }
        for (n, _) in &self.idx.segs {
            s += &format!("idx {n}\n");
        }
        let tmp = self.dir.join("META.tmp");
        let mut f = File::create(&tmp)?;
        f.write_all(s.as_bytes())?;
        f.sync_all()?;
        std::fs::rename(&tmp, self.dir.join("META"))?;
        Ok(())
    }

    /// Flush the memtables to segments, compact if there are too many, publish META and empty the WAL.
    pub fn checkpoint(&mut self) -> Result<()> {
        self.data.flush(&mut self.next_id)?;
        self.idx.flush(&mut self.next_id)?;
        let mut dead = vec![];
        if self.data.segs.len() > self.cfg.max_segs {
            dead.extend(self.data.compact(&mut self.next_id)?);
        }
        if self.idx.segs.len() > self.cfg.max_segs {
            dead.extend(self.idx.compact(&mut self.next_id)?);
        }
        self.write_meta(self.seq)?;
        for n in dead {
            let _ = std::fs::remove_file(self.dir.join(n));
        }
        if !self.loading {
            self.wal.set_len(0)?;
            self.wal.seek(SeekFrom::Start(0))?;
        }
        Ok(())
    }

    fn maybe_checkpoint(&mut self) -> Result<()> {
        if self.data.mem_bytes + self.idx.mem_bytes > self.cfg.mem_limit {
            self.checkpoint()?;
        }
        Ok(())
    }

    /// Bytes currently held on disk by this store (segments and WAL).
    pub fn disk_bytes(&self) -> u64 {
        std::fs::read_dir(&self.dir).map(|d| d.filter_map(|e| e.ok()).filter_map(|e| e.metadata().ok()).map(|m| m.len()).sum()).unwrap_or(0)
    }

    pub fn segment_counts(&self) -> (usize, usize) {
        (self.data.segs.len(), self.idx.segs.len())
    }

    /// Root of one trie through the incremental cache (`triecache::cached_root`): only ranges whose cached node was
    /// invalidated by a write since the last call are read and rehashed.
    fn tree_root(&self, tree: u8, tag: &str) -> Result<(B32, usize)> {
        let seek = |start: Option<&B32>| -> LeafIter<'_> {
            let Some(start) = start else { return Box::new(std::iter::empty()) };
            let mut s = vec![tree];
            s.extend(start);
            let e = [tree + 1];
            Box::new(self.idx.range(&s, Some(&e)).map(|r| {
                r.and_then(|(key, v)| Ok((<B32>::try_from(&key[1..])?, <B32>::try_from(v.as_slice())?)))
            }))
        };
        cached_root(tag, tree, &mut self.tcache.borrow_mut(), &seek)
    }

    /// Statistics of the trie-hash cache: (entries, accounted bytes, counters).
    pub fn trie_cache_stats(&self) -> (usize, usize, CacheStats) {
        let c = self.tcache.borrow();
        (c.len(), c.bytes(), c.stats)
    }

    /// Both roots by streaming every leaf, ignoring the cache (the reference the cache must equal).
    pub fn roots_uncached(&self) -> Result<Roots> {
        let one = |tree: u8, tag: &str| {
            let (s, e) = ([tree], [tree + 1]);
            stream_root(tag, self.idx.range(&s, Some(&e)).map(|r| r.and_then(|(key, v)| Ok((<B32>::try_from(&key[1..])?, <B32>::try_from(v.as_slice())?)))))
        };
        Ok((one(0, APP_TAG)?, one(1, REG_TAG)?))
    }
}

impl StateStore for DiskState {
    fn seq(&self) -> u64 {
        self.seq
    }

    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        if let Some(v) = self.cache.borrow_mut().get(key) {
            return Ok(v);
        }
        let v = self.data.get_raw(key)?.flatten();
        self.cache.borrow_mut().insert(key, v.clone());
        Ok(v)
    }

    fn range<'a>(&'a self, start: &[u8], end: Option<&[u8]>) -> Result<KvIter<'a>> {
        Ok(self.data.range(start, end))
    }

    fn apply_commit(&mut self, seq: u64, ops: &[Op]) -> Result<()> {
        if seq <= self.seq {
            bail!("commit {seq} not after {}", self.seq);
        }
        let body = enc_commit(seq, ops);
        let mut rec = (body.len() as u32).to_be_bytes().to_vec();
        rec.extend(&body);
        rec.extend(&k(&[&body])[..8]);
        self.wal.write_all(&rec)?;
        if self.cfg.fsync {
            self.wal.sync_data()?;
        }
        self.apply_mem(ops);
        self.seq = seq;
        self.maybe_checkpoint()
    }

    fn load_snapshot(&mut self, seq: u64, recs: &mut dyn Iterator<Item = Kv>) -> Result<()> {
        if self.seq != 0 || !self.data.segs.is_empty() || !self.data.mem.is_empty() {
            bail!("load_snapshot into a non-empty store");
        }
        self.loading = true;
        self.tcache.get_mut().clear();
        for (key, v) in recs {
            self.idx.put(idx_key(&key), Some(k(&[&v]).to_vec()));
            self.data.put(key, Some(v));
            if self.data.mem_bytes + self.idx.mem_bytes > self.cfg.mem_limit {
                self.checkpoint()?;
            }
        }
        self.seq = seq;
        self.loading = false;
        self.tcache.get_mut().clear();
        self.checkpoint()
    }

    fn roots(&self) -> Result<Roots> {
        Ok((self.tree_root(0, APP_TAG)?, self.tree_root(1, REG_TAG)?))
    }
}

// ---------------------------------------------------------------- snapshot and commit-log readers

/// Parse `6529STATE1 | u64 commit | u64 count | count x (u32 klen | key | u32 vlen | value) | trailer` (decompressed).
pub struct SnapshotIter<'a> {
    raw: &'a [u8],
    o: usize,
    left: usize,
}

pub fn snapshot_records(raw: &[u8]) -> Result<(u64, SnapshotIter<'_>)> {
    if raw.len() < 26 || &raw[..10] != b"6529STATE1" {
        bail!("bad snapshot magic");
    }
    let seq = u64::from_be_bytes(raw[10..18].try_into()?);
    let n = u64::from_be_bytes(raw[18..26].try_into()?) as usize;
    Ok((seq, SnapshotIter { raw, o: 26, left: n }))
}

impl Iterator for SnapshotIter<'_> {
    type Item = Kv;
    fn next(&mut self) -> Option<Kv> {
        if self.left == 0 {
            return None;
        }
        self.left -= 1;
        let kl = u32::from_be_bytes(self.raw[self.o..self.o + 4].try_into().ok()?) as usize;
        let key = self.raw[self.o + 4..self.o + 4 + kl].to_vec();
        self.o += 4 + kl;
        let vl = u32::from_be_bytes(self.raw[self.o..self.o + 4].try_into().ok()?) as usize;
        let v = self.raw[self.o + 4..self.o + 4 + vl].to_vec();
        self.o += 4 + vl;
        Some((key, v))
    }
}

pub fn read_gz(path: &Path) -> Result<Vec<u8>> {
    let mut raw = vec![];
    flate2::read::GzDecoder::new(File::open(path)?).read_to_end(&mut raw)?;
    Ok(raw)
}

/// Decode one line of `state-log-commits.jsonl`: (seq, ops).
pub fn parse_commit_line(l: &str) -> Result<(u64, Vec<Op>)> {
    let c: serde_json::Value = serde_json::from_str(l)?;
    let seq = c["seq"].as_u64().ok_or_else(|| anyhow!("no seq"))?;
    let mut ops = vec![];
    for op in c["ops"].as_array().ok_or_else(|| anyhow!("no ops"))? {
        let key = hex::decode(op[0].as_str().ok_or_else(|| anyhow!("bad op"))?)?;
        ops.push(if op[1] == "put" { (key, Some(hex::decode(op[2].as_str().ok_or_else(|| anyhow!("bad op"))?)?)) } else { (key, None) });
    }
    Ok((seq, ops))
}

// ---------------------------------------------------------------- comparison driver (tests and the CLI)

#[derive(Debug, Default)]
pub struct CompareReport {
    pub snapshot_seq: u64,
    pub snapshot_records: usize,
    pub commits: usize,
    pub root_matches: usize,
    pub first_mismatch: Option<u64>,
    pub final_app: (B32, usize),
    pub final_reg: (B32, usize),
    pub final_records_equal: bool,
    pub disk_bytes: u64,
    pub segments: (usize, usize),
}

/// Load the snapshot and replay every commit of `dir` (`testdata/state-full`) into a `MemState` and a `DiskState` at
/// `store_dir`, comparing both trie roots after the snapshot and after every commit.
pub fn compare_replay(dir: &Path, store_dir: &Path, cfg: DiskCfg) -> Result<CompareReport> {
    let raw = read_gz(&dir.join("state-snapshot-37414.snap.gz"))?;
    let (sseq, it) = snapshot_records(&raw)?;
    let recs: Vec<Kv> = it.collect();
    let mut mem = MemState::new();
    let mut disk = DiskState::open(store_dir, cfg)?;
    mem.load_snapshot(sseq, &mut recs.iter().cloned())?;
    disk.load_snapshot(sseq, &mut recs.into_iter())?;
    let mut rep = CompareReport { snapshot_seq: sseq, snapshot_records: mem.rec.len(), ..Default::default() };
    if mem.roots()? != disk.roots()? {
        rep.first_mismatch = Some(sseq);
    }
    let log = String::from_utf8(read_gz(&dir.join("state-log-commits.jsonl.gz"))?)?;
    for l in log.lines().skip(1) {
        let (seq, ops) = parse_commit_line(l)?;
        mem.apply_commit(seq, &ops)?;
        disk.apply_commit(seq, &ops)?;
        rep.commits += 1;
        if mem.roots()? == disk.roots()? {
            rep.root_matches += 1;
        } else {
            rep.first_mismatch.get_or_insert(seq);
        }
    }
    (rep.final_app, rep.final_reg) = disk.roots()?;
    let a: Vec<Kv> = mem.range(&[], None)?.collect::<Result<_>>()?;
    let b: Vec<Kv> = disk.range(&[], None)?.collect::<Result<_>>()?;
    rep.final_records_equal = a == b;
    rep.disk_bytes = disk.disk_bytes();
    rep.segments = disk.segment_counts();
    Ok(rep)
}

/// Disk store only: load the snapshot and apply every commit, computing the roots every `root_every` commits (and at
/// the end). Returns (commits applied, final roots).
pub fn replay_disk_only(dir: &Path, store_dir: &Path, cfg: DiskCfg, root_every: usize) -> Result<(usize, Roots)> {
    let raw = read_gz(&dir.join("state-snapshot-37414.snap.gz"))?;
    let (sseq, mut it) = snapshot_records(&raw)?;
    let mut disk = DiskState::open(store_dir, cfg)?;
    disk.load_snapshot(sseq, &mut it)?;
    drop(raw);
    let log = String::from_utf8(read_gz(&dir.join("state-log-commits.jsonl.gz"))?)?;
    let mut n = 0;
    let (mut nroots, mut spent) = (0u32, std::time::Duration::ZERO);
    for l in log.lines().skip(1) {
        let (seq, ops) = parse_commit_line(l)?;
        disk.apply_commit(seq, &ops)?;
        n += 1;
        if root_every > 0 && n % root_every == 0 {
            let t0 = std::time::Instant::now();
            disk.roots()?;
            spent += t0.elapsed();
            nroots += 1;
        }
    }
    if nroots > 0 {
        let (e, b, st) = disk.trie_cache_stats();
        eprintln!("{nroots} roots in {:.3} s ({:.3} ms each); trie cache {e} entries, {b} bytes, {st:?}", spent.as_secs_f64(), spent.as_secs_f64() * 1e3 / nroots as f64);
    }
    Ok((n, disk.roots()?))
}

/// Peak resident set (kB) of this process, from `/proc/self/status` (`VmHWM`); None off Linux.
pub fn peak_rss_kb() -> Option<u64> {
    std::fs::read_to_string("/proc/self/status").ok()?.lines().find_map(|l| l.strip_prefix("VmHWM:")?.split_whitespace().next()?.parse().ok())
}

#[derive(Debug)]
pub struct SyntheticReport {
    pub records: u64,
    pub app: (B32, usize),
    pub reg: (B32, usize),
    pub disk_bytes: u64,
    pub segments: (usize, usize),
    pub peak_rss_kb: Option<u64>,
    /// Time of the first (cold) roots call, and the mean of the roots calls after each of the 5 commits (ms).
    pub cold_root_ms: f64,
    pub warm_root_ms: f64,
    pub cache_entries: usize,
    pub cache_bytes: usize,
}

/// Fill a fresh store with `n` synthetic records (about 100 bytes each, a quarter in the registration trie), apply a few
/// commits, read some keys and compute both roots; the generator streams, so RSS shows the store's own footprint.
pub fn synthetic(store_dir: &Path, n: u64, cfg: DiskCfg) -> Result<SyntheticReport> {
    let mut disk = DiskState::open(store_dir, cfg)?;
    let rec = |i: u64| -> Kv {
        let mut key = vec![if i % 4 == 0 { 0x0c } else { 0x09 }, 0x12];
        key.extend(i.to_be_bytes());
        let mut v = vec![0, 0, 0, 1];
        v.extend((0..96u64).map(|j| (i.wrapping_mul(2654435761).wrapping_add(j) >> 3) as u8));
        (key, v)
    };
    // generated in key order (non-registration keys first, then 0x0c) without holding the records
    let mut it = (0..n).filter(|i| i % 4 != 0).chain((0..n).filter(|i| i % 4 == 0)).map(rec);
    disk.load_snapshot(1, &mut it)?;
    let step = (n / 1000).max(1);
    let t0 = std::time::Instant::now();
    disk.roots()?;
    let cold_root_ms = t0.elapsed().as_secs_f64() * 1e3;
    let mut warm = 0.0;
    for c in 0..5u64 {
        let ops: Vec<Op> = (0..1000u64).map(|j| {
            let (key, mut v) = rec((j * step + c) % n);
            if j % 7 == 0 { (key, None) } else { v[4] ^= c as u8 + 1; (key, Some(v)) }
        }).collect();
        disk.apply_commit(2 + c, &ops)?;
        let t0 = std::time::Instant::now();
        disk.roots()?;
        warm += t0.elapsed().as_secs_f64() * 1e3 / 5.0;
    }
    for j in 0..20_000u64 {
        let _ = disk.get(&rec(j * 7 % n).0)?;
    }
    let (app, reg) = disk.roots()?;
    let (cache_entries, cache_bytes, _) = disk.trie_cache_stats();
    Ok(SyntheticReport { records: n, app, reg, disk_bytes: disk.disk_bytes(), segments: disk.segment_counts(), peak_rss_kb: peak_rss_kb(), cold_root_ms, warm_root_ms: warm, cache_entries, cache_bytes })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::statestore::stream_root;

    fn tmp(name: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("meme-node-diskstate-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        p
    }

    #[test]
    fn roots_equal_on_all_826_commits() {
        let d = tmp("826");
        let cfg = DiskCfg { mem_limit: 64 << 10, cache_bytes: 64 << 10, max_segs: 3, fsync: false, ..Default::default() };
        let r = compare_replay(Path::new("testdata/state-full"), &d, cfg).unwrap();
        assert_eq!((r.snapshot_seq, r.snapshot_records, r.commits), (37414, 9281, 826));
        assert_eq!(r.root_matches, 826, "first mismatch {:?}", r.first_mismatch);
        assert_eq!(r.first_mismatch, None);
        assert!(r.final_records_equal);
        assert!(r.segments.0 >= 1 && r.segments.0 <= 4, "{:?}", r.segments);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn reopen_replays_wal_and_keeps_roots() {
        let dir = Path::new("testdata/state-full");
        let d = tmp("reopen");
        let raw = read_gz(&dir.join("state-snapshot-37414.snap.gz")).unwrap();
        let (sseq, mut it) = snapshot_records(&raw).unwrap();
        let mut mem = MemState::new();
        mem.load_snapshot(sseq, &mut it).unwrap();
        let cfg = DiskCfg { mem_limit: 256 << 10, cache_bytes: 1 << 10, max_segs: 3, fsync: false, ..Default::default() };
        let mut disk = DiskState::open(&d, cfg.clone()).unwrap();
        disk.load_snapshot(sseq, &mut snapshot_records(&raw).unwrap().1).unwrap();
        let log = String::from_utf8(read_gz(&dir.join("state-log-commits.jsonl.gz")).unwrap()).unwrap();
        for (i, l) in log.lines().skip(1).enumerate() {
            let (seq, ops) = parse_commit_line(l).unwrap();
            mem.apply_commit(seq, &ops).unwrap();
            disk.apply_commit(seq, &ops).unwrap();
            if i == 300 || i == 825 {
                drop(disk);
                disk = DiskState::open(&d, cfg.clone()).unwrap();
                assert_eq!(disk.seq(), seq);
                assert_eq!(disk.roots().unwrap(), mem.roots().unwrap(), "after reopen at {seq}");
                assert_eq!(disk.roots_uncached().unwrap(), mem.roots().unwrap());
            }
        }
        // point reads agree, including a missing key, and a prefix scan matches
        for key in mem.rec.keys().step_by(97) {
            assert_eq!(disk.get(key).unwrap().as_ref(), mem.rec.get(key));
        }
        assert_eq!(disk.get(b"\xff\xffnope").unwrap(), None);
        let a: Vec<Kv> = mem.scan_prefix(&[0x09, 0x12]).unwrap().map(|r| r.unwrap()).collect();
        let b: Vec<Kv> = disk.scan_prefix(&[0x09, 0x12]).unwrap().map(|r| r.unwrap()).collect();
        assert!(!a.is_empty() && a == b);
        // commit order is enforced
        assert!(disk.apply_commit(1, &[]).is_err());
        // the final state is the one verify_dir recomputed at 37846? only compare leaf counts at the head of the log
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn torn_wal_tail_is_dropped() {
        let d = tmp("torn");
        let cfg = DiskCfg { fsync: false, ..Default::default() };
        let mut s = DiskState::open(&d, cfg.clone()).unwrap();
        s.apply_commit(1, &[(vec![0x09, 1], Some(vec![1, 2]))]).unwrap();
        s.apply_commit(2, &[(vec![0x0c, 1], Some(vec![3]))]).unwrap();
        let want = s.roots().unwrap();
        drop(s);
        let mut w = OpenOptions::new().append(true).open(d.join("wal.log")).unwrap();
        w.write_all(&[0, 0, 0, 40, 1, 2, 3]).unwrap();
        let s = DiskState::open(&d, cfg).unwrap();
        assert_eq!(s.seq(), 2);
        assert_eq!(s.roots().unwrap(), want);
        assert_eq!(s.get(&[0x0c, 1]).unwrap(), Some(vec![3]));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn stream_root_matches_tree_root_on_random_sets() {
        for n in [0usize, 1, 2, 3, 17, 500] {
            let kv: BTreeMap<Vec<u8>, Vec<u8>> = (0..n as u32).map(|i| (i.to_be_bytes().to_vec(), (i * 3).to_be_bytes().to_vec())).collect();
            let mut leaves: Vec<(B32, B32)> = kv.iter().map(|(a, b)| (path_of(a), k(&[b]))).collect();
            leaves.sort();
            let got = stream_root("6529.AppStateRoot.v1", leaves.into_iter().map(Ok)).unwrap();
            assert_eq!(got, crate::state::tree_root("6529.AppStateRoot.v1", &kv), "n={n}");
        }
    }

    /// xorshift64* generator for the property tests.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545F4914F6CDD1D)
        }
        fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }
    }

    /// The cached roots equal `stream_root` over all leaves and the in-memory roots after the snapshot and after every
    /// one of the 826 commits, for several cache budgets (0 = off, tiny = constant eviction, default).
    #[test]
    fn cached_roots_equal_stream_and_memory_on_826_commits() {
        let dir = Path::new("testdata/state-full");
        let raw = read_gz(&dir.join("state-snapshot-37414.snap.gz")).unwrap();
        let log = String::from_utf8(read_gz(&dir.join("state-log-commits.jsonl.gz")).unwrap()).unwrap();
        let budgets = [("off", 0usize), ("tiny", 40 * crate::triecache::ENTRY_COST), ("small", 1 << 14), ("default", 16 << 20)];
        let (sseq, mut it) = snapshot_records(&raw).unwrap();
        let mut mem = MemState::new();
        mem.load_snapshot(sseq, &mut it).unwrap();
        let mut disks: Vec<(DiskState, PathBuf)> = budgets
            .iter()
            .map(|(name, budget)| {
                let d = tmp(&format!("cached-{name}"));
                let cfg = DiskCfg { mem_limit: 128 << 10, cache_bytes: 1 << 12, max_segs: 3, fsync: false, trie_cache_bytes: *budget };
                let mut disk = DiskState::open(&d, cfg).unwrap();
                disk.load_snapshot(sseq, &mut snapshot_records(&raw).unwrap().1).unwrap();
                (disk, d)
            })
            .collect();
        let want = mem.roots().unwrap();
        for ((name, _), (disk, _)) in budgets.iter().zip(&disks) {
            assert_eq!(disk.roots().unwrap(), want, "{name}: snapshot");
        }
        let mut n = 0;
        for l in log.lines().skip(1) {
            let (seq, ops) = parse_commit_line(l).unwrap();
            mem.apply_commit(seq, &ops).unwrap();
            let want = mem.roots().unwrap();
            for (i, ((name, _), (disk, _))) in budgets.iter().zip(disks.iter_mut()).enumerate() {
                disk.apply_commit(seq, &ops).unwrap();
                assert_eq!(disk.roots().unwrap(), want, "{name}: cached roots at {seq}");
                if (i == 0 && n % 4 == 0) || n % 32 == 0 || n == 825 {
                    // the uncached stream is as slow as the old roots(); the in-memory roots above are checked every commit
                    assert_eq!(disk.roots_uncached().unwrap(), want, "{name}: stream roots at {seq}");
                }
            }
            n += 1;
        }
        assert_eq!(n, 826);
        for ((name, budget), (disk, d)) in budgets.iter().zip(&disks) {
            let (entries, bytes, st) = disk.trie_cache_stats();
            assert!(bytes <= *budget, "{name}: {bytes} > {budget}");
            if *budget >= 1 << 14 {
                assert!(st.hits > 0 && entries > 0, "{name}: cache unused {st:?}");
            }
            if *budget == 0 {
                assert_eq!(entries, 0);
            }
            std::fs::remove_dir_all(d).unwrap();
        }
    }

    /// Random insert/update/delete commits (including repeated puts of the same value, deletes of missing keys and keys
    /// in both tries) against the in-memory model and the streamed roots, with reopen in the middle.
    #[test]
    fn random_commits_match_stream_root() {
        for (seed, budget) in [(1u64, 0usize), (2, 20 * crate::triecache::ENTRY_COST), (3, 1 << 13), (4, 16 << 20), (5, 300 * crate::triecache::ENTRY_COST)] {
            let d = tmp(&format!("rand-{seed}"));
            let cfg = DiskCfg { mem_limit: 8 << 10, cache_bytes: 1 << 10, max_segs: 3, fsync: false, trie_cache_bytes: budget };
            let mut rng = Rng(0x9E3779B97F4A7C15 ^ seed);
            let mut mem = MemState::new();
            let mut disk = DiskState::open(&d, cfg.clone()).unwrap();
            let key = |i: u64| -> Vec<u8> { vec![if i % 3 == 0 { 0x0c } else { 0x09 }, 0x12, (i >> 8) as u8, i as u8] };
            let space = 600u64;
            for seq in 1..=120u64 {
                let nops = rng.below(40) as usize;
                let ops: Vec<Op> = (0..nops)
                    .map(|_| {
                        let kk = key(rng.below(space));
                        if rng.below(4) == 0 { (kk, None) } else { (kk, Some(vec![0, 0, 0, 1, rng.below(5) as u8])) }
                    })
                    .collect();
                mem.apply_commit(seq, &ops).unwrap();
                disk.apply_commit(seq, &ops).unwrap();
                if rng.below(3) != 0 {
                    let want = mem.roots().unwrap();
                    assert_eq!(disk.roots().unwrap(), want, "seed {seed} seq {seq}");
                    assert_eq!(disk.roots_uncached().unwrap(), want, "seed {seed} seq {seq} stream");
                }
                if seq % 40 == 0 {
                    // warm cache, then reopen: the new instance starts cold (WAL replay) and must agree
                    disk.roots().unwrap();
                    drop(disk);
                    disk = DiskState::open(&d, cfg.clone()).unwrap();
                    assert_eq!(disk.seq(), seq);
                    assert_eq!(disk.roots().unwrap(), mem.roots().unwrap(), "seed {seed} reopen at {seq}");
                }
            }
            assert_eq!(disk.roots().unwrap(), mem.roots().unwrap());
            std::fs::remove_dir_all(&d).unwrap();
        }
    }

    /// The cache on raw leaf sets, including paths that share long prefixes (chains of one-child nodes), against
    /// `stream_root` and `state::tree_root`-shaped hashing.
    #[test]
    fn cached_root_handles_deep_shared_prefixes() {
        use crate::triecache::{cached_root, LeafIter, TrieCache};
        for budget in [0usize, 5 * crate::triecache::ENTRY_COST, 1 << 20] {
            let mut rng = Rng(77 + budget as u64);
            let mut leaves: BTreeMap<B32, B32> = BTreeMap::new();
            let mut cache = TrieCache::new(budget);
            for round in 0..150 {
                for _ in 0..rng.below(12) {
                    // paths from a few bases that differ only in low bits, plus fully random ones
                    let mut p = [0u8; 32];
                    if rng.below(3) == 0 {
                        for b in &mut p { *b = rng.next() as u8; }
                    } else {
                        p[0] = rng.below(3) as u8 * 0x55;
                        let w = rng.below(2) as usize + 28;
                        p[w] = rng.below(4) as u8;
                        p[31] = rng.below(4) as u8;
                    }
                    cache.invalidate(0, &p);
                    if rng.below(3) == 0 { leaves.remove(&p); } else { leaves.insert(p, [rng.below(3) as u8; 32]); }
                }
                let snapshot: Vec<(B32, B32)> = leaves.iter().map(|(a, b)| (*a, *b)).collect();
                let seek = |start: Option<&B32>| -> LeafIter<'_> {
                    match start {
                        None => Box::new(std::iter::empty()),
                        Some(s) => {
                            let from = snapshot.partition_point(|x| x.0 < *s);
                            Box::new(snapshot[from..].iter().map(|x| Ok(*x)))
                        }
                    }
                };
                let got = cached_root("6529.AppStateRoot.v1", 0, &mut cache, &seek).unwrap();
                let want = stream_root("6529.AppStateRoot.v1", snapshot.iter().map(|x| Ok(*x))).unwrap();
                assert_eq!(got, want, "budget {budget} round {round}");
                assert!(cache.bytes() <= budget);
            }
        }
    }
}
