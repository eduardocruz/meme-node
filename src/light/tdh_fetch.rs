//! The verified TDH day lists (`chain-tdh-lists`) the ledger check needs: the item index, the store and the paced fetch plan (docs/EXECUTOR.md update 15w, docs/FOLLOWER.md 4.7).
//!
//! Why: the executor prices every join, weight leaf and rating scan of a day with that day's wallet list (`tdh-wallet-leaves-own-<day>.json`: `identity_final` per wallet). A table derived from public
//! Ethereum data can differ from the chain's (day 20788: 4 wallets and 1,958 TDH), and the day-20792+ tables are not on the Mac at all. The chain itself serves them: the `TdhDailyApply` item of a
//! block commits the root and count of the day's lists (wallet list at +94 / +126), and a peer answers `chain-tdh-lists` chunks that prove themselves against that root. Nothing is taken on trust:
//!
//! * the item comes from a STORED block body (the body was authenticated against the verified header log when it was stored);
//! * every chunk is checked by `follower::tdh_lists::check_chunk` (entries hashed under the list's leaf tag, the Merkle walk with the exact siblings, `ROOT(rootClass, count, top)` equal to the item's root);
//! * the reassembled list is hashed again as a whole and must equal the root before anything is written to the verified store.
//!
//! The store is `light/tdh/day-<N>/` (`~/.meme-watcher/follower/light/tdh/day-<N>/`): `tdh-wallet-leaves-own-<N>.json` (the format the executor already reads, `matches_chain_wallet_root: true`),
//! `meta.json`, and `parts/wallets-<chunk>.bin` while a day is unfinished (a restart goes on from the chunks already verified). `expand_dirs` puts the verified days FIRST in every table search
//! path, so a fetched, root-checked list wins over a bundled or derived file of the same day.
//!
//! Only the wallet list (kind 1) is fetched: it is the only one the executor reads (weights and the rating cap). The changes, pairs and actors lists (kinds 2 to 4) are checked by the same code
//! (`check_chunk`) but are not requested. The token list is not served by the protocol.
use crate::follower::tdh_lists::{check_chunk, list_root_of, Checked, Entry, ListKind, ListsRequest};
use crate::hash::B32;
use anyhow::{anyhow, bail, ensure, Result};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// The first day the ledger check ever needs from here (day 20788 is the first one whose derived table failed the chain's root).
pub const MIN_DAY: u32 = 20_788;
/// One request at most every this long (a chunk is about 18 KB).
pub const MIN_INTERVAL: Duration = Duration::from_secs(5);
/// A day that failed is tried again after this.
pub const RETRY_AFTER: Duration = Duration::from_secs(15 * 60);
/// Unanswered or failed requests in a row that end an attempt.
pub const MAX_ERRORS: u32 = 3;
/// Blocks looked at per `scan` call (the bodies are read from the local store, nothing is requested).
pub const SCAN_PER_CALL: u64 = 256;
const INDEX_FILE: &str = "index.json";
/// `TdhDailyApply` item length and the offsets of the wallet list's root and count (see `execute::daily_items`, `tdh_commit::daily_apply_header`).
const ITEM_LEN: usize = 286;

/// The root of the verified store.
pub fn store_dir(light: &Path) -> PathBuf {
    light.join("tdh")
}

fn leaves_name(day: u32) -> String {
    format!("tdh-wallet-leaves-own-{day}.json")
}

/// The folders of the verified days under `<d>/tdh/day-*` of every directory in `dirs`, in front of `dirs` themselves: the executor's search (first directory with a file name wins) then
/// prefers a fetched, root-checked list over a bundled or derived one. A day folder counts only when its list file is there (it is written last, atomically).
pub fn expand_dirs(dirs: &[PathBuf]) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = vec![];
    for d in dirs {
        let Ok(rd) = std::fs::read_dir(d.join("tdh")) else { continue };
        let mut days: Vec<(u32, PathBuf)> = rd
            .flatten()
            .filter_map(|e| {
                let day: u32 = e.file_name().to_str()?.strip_prefix("day-")?.parse().ok()?;
                e.path().join(leaves_name(day)).is_file().then(|| (day, e.path()))
            })
            .collect();
        days.sort();
        out.extend(days.into_iter().map(|x| x.1));
    }
    out.extend(dirs.iter().cloned());
    out
}

/// The days that have a verified list in the store under `light`.
pub fn verified_days(light: &Path) -> Vec<u32> {
    let mut v: Vec<u32> = expand_dirs(&[light.to_path_buf()])
        .iter()
        .filter_map(|p| p.file_name()?.to_str()?.strip_prefix("day-")?.parse().ok())
        .collect();
    v.sort();
    v
}

/// One `TdhDailyApply` item as the fetch needs it: the day, the block it is in, and the four lists' roots and counts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DayItem {
    pub day: u32,
    pub height: u64,
    /// `[wallets, changes, pairs, actors]` as `(root, count)`.
    pub lists: [(B32, u32); 4],
    pub identity_count: u32,
    pub total_tdh: u64,
    pub item: Vec<u8>,
}

impl DayItem {
    /// Decode a 286-byte kind-1 item: `u16 kind | u32 day | u64 cycle_ts | rule_id | u64 cutoff_number | cutoff_hash | u64 cutoff_ts | wallet_root | u32 wallet_count | u32 identity_count |
    /// u64 total_tdh | token_root | u32 token_count | changes_root | u32 count | pairs_root | u32 count | actors_root | u32 count` (the layout of the official `TdhDailyApply`; the first 178 bytes
    /// are confirmed on real blocks, the last 108 by the official source and the length of the real items).
    pub fn parse(item: &[u8], height: u64) -> Option<DayItem> {
        if item.len() != ITEM_LEN || item[0..2] != [0, 1] {
            return None;
        }
        let b32 = |a: usize| -> B32 { item[a..a + 32].try_into().unwrap() };
        let u32at = |a: usize| u32::from_be_bytes(item[a..a + 4].try_into().unwrap());
        Some(DayItem {
            day: u32at(2),
            height,
            lists: [(b32(94), u32at(126)), (b32(178), u32at(210)), (b32(214), u32at(246)), (b32(250), u32at(282))],
            identity_count: u32at(130),
            total_tdh: u64::from_be_bytes(item[134..142].try_into().unwrap()),
            item: item.to_vec(),
        })
    }
    pub fn wallets(&self) -> (B32, u32) {
        self.lists[0]
    }
}

/// One entry of `failed` in the status.
#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct TdhFailed {
    pub day: u32,
    pub reason: String,
}

/// What `/api/status` shows as `tdh_tables`.
#[derive(Serialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct TdhReport {
    /// Days whose wallet list is verified against the chain's root and stored.
    pub have: Vec<u32>,
    /// The day being fetched now (None when nothing is).
    pub fetching: Option<u32>,
    /// Chunks of that day verified so far and in all.
    pub chunks_done: u32,
    pub chunks_total: u32,
    /// Days that could not be fetched, with the reason (tried again later).
    pub failed: Vec<TdhFailed>,
    /// Days with a TdhDailyApply item in the stored blocks that still lack a verified list, in the order they are fetched.
    pub wanted: Vec<u32>,
    /// Height up to which the stored blocks were searched for items.
    pub scanned_to: u64,
    /// One line for people (empty when there is nothing to say).
    pub plain: String,
}

/// Write a wallet list as a verified day of the store (`<dir>/day-<N>/`): the list must have the item's count and hash to the item's wallet root (checked here, whatever the source),
/// then the leaves file (the executor's format) and `meta.json` are written, the meta file first and the leaves file last (atomically), so a day counts only when complete.
pub fn write_verified_day(dir: &Path, item: &DayItem, entries: &[Entry], source: &str) -> Result<()> {
    let (root, count) = item.wallets();
    ensure!(entries.len() == count as usize, "{} wallets, the item says {count}", entries.len());
    ensure!(list_root_of(ListKind::Wallets, entries) == root, "the list's root differs from the item's");
    let mut cids: BTreeMap<B32, u64> = BTreeMap::new();
    let mut leaves = Vec::with_capacity(entries.len());
    for e in entries {
        let Entry::Wallet { wallet, cid, identity_final, wallet_final, n_wallets } = e else { bail!("not a wallet entry") };
        cids.insert(*cid, *identity_final);
        let mut l = wallet.to_vec();
        l.extend_from_slice(cid);
        l.extend_from_slice(&identity_final.to_be_bytes());
        l.extend_from_slice(&wallet_final.to_be_bytes());
        l.push(*n_wallets);
        leaves.push(hex::encode(l));
    }
    let (identities, total): (u32, u64) = (cids.len() as u32, cids.values().sum());
    let day_dir = dir.join(format!("day-{}", item.day));
    let doc = serde_json::json!({
        "format": 1, "day": item.day, "list": "wallet leaves", "leaf_bytes": 69,
        "source": source,
        "root_tag": "6529.TdhWalletRoot.v1", "wallet_root": format!("0x{}", hex::encode(root)), "wallet_count": count,
        "matches_chain_wallet_root": true, "leaves": leaves,
    });
    let meta = serde_json::json!({
        "day": item.day, "block_height": item.height, "wallet_root": format!("0x{}", hex::encode(root)), "wallet_count": count,
        "identity_count_item": item.identity_count, "identity_count_list": identities, "total_tdh_item": item.total_tdh, "total_tdh_list": total,
        "totals_agree_with_item": identities == item.identity_count && total == item.total_tdh,
        "lists_key": format!("0x{}", hex::encode(crate::hash::k(&[&item.item]))), "verified": true,
    });
    write_atomic(&day_dir.join("meta.json"), meta.to_string().as_bytes())?;
    write_atomic(&day_dir.join(leaves_name(item.day)), doc.to_string().as_bytes())?;
    let _ = std::fs::remove_dir_all(day_dir.join("parts"));
    Ok(())
}

struct Cur {
    item: DayItem,
    errors: u32,
}

pub struct TdhFetch {
    dir: PathBuf,
    items: BTreeMap<u32, DayItem>,
    scanned_to: u64,
    dirty_since: u64,
    have: BTreeSet<u32>,
    failed: BTreeMap<u32, (String, Instant)>,
    cur: Option<Cur>,
    in_flight: bool,
    last_req: Option<Instant>,
    /// Chunks verified of the current day (index set), read from the part files.
    parts: BTreeSet<u32>,
    log: Vec<String>,
    /// Test hook: no pacing.
    pub no_pace: bool,
}

fn write_atomic(p: &Path, b: &[u8]) -> Result<()> {
    if let Some(d) = p.parent() {
        std::fs::create_dir_all(d)?;
    }
    let tmp = p.with_extension("tmp");
    std::fs::write(&tmp, b)?;
    std::fs::rename(&tmp, p)?;
    Ok(())
}

impl TdhFetch {
    /// Open the store under `light` (`<light>/tdh`): the item index of an earlier run and the days already verified.
    pub fn open(light: &Path) -> TdhFetch {
        let dir = store_dir(light);
        let (mut items, mut scanned_to) = (BTreeMap::new(), 0u64);
        if let Some(v) = std::fs::read_to_string(dir.join(INDEX_FILE)).ok().and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok()) {
            scanned_to = v["scanned_to"].as_u64().unwrap_or(0);
            for it in v["items"].as_array().cloned().unwrap_or_default() {
                let (Some(h), Some(x)) = (it["height"].as_u64(), it["item"].as_str().and_then(|s| hex::decode(s).ok())) else { continue };
                if let Some(d) = DayItem::parse(&x, h) {
                    items.insert(d.day, d);
                }
            }
        }
        let have = verified_days(light).into_iter().collect();
        TdhFetch { dir, items, scanned_to, dirty_since: 0, have, failed: BTreeMap::new(), cur: None, in_flight: false, last_req: None, parts: BTreeSet::new(), log: vec![], no_pace: false }
    }

    /// Test and loopback harness: give the fetch an item as if its block had been scanned.
    #[doc(hidden)]
    pub fn insert_item_for_tests(&mut self, d: DayItem) {
        self.items.insert(d.day, d);
    }

    /// A day's item taken from a block the replay holds (the stored-block scan starts at the oldest kept body and may never see the roll block of a day the replay stops at): the day is then
    /// wanted like any scanned one. False when the item is not a `TdhDailyApply` item or the day is known.
    pub fn add_item(&mut self, item: &[u8], height: u64) -> bool {
        let Some(d) = DayItem::parse(item, height) else { return false };
        if self.items.contains_key(&d.day) {
            return false;
        }
        self.log.push(format!("tdh: the replayed block {height} applies TDH day {} (wallet list: {} wallets)", d.day, d.wallets().1));
        self.items.insert(d.day, d);
        self.save_index();
        true
    }

    pub fn drain_log(&mut self) -> Vec<String> {
        std::mem::take(&mut self.log)
    }

    pub fn have(&self) -> Vec<u32> {
        self.have.iter().copied().collect()
    }

    /// True while a day is being fetched or a request is open.
    pub fn active(&self) -> bool {
        self.cur.is_some() || self.in_flight || self.wanted().iter().any(|d| !self.failed.contains_key(d))
    }

    /// Look at the next stored blocks for `TdhDailyApply` items. `lo..=hi` is the range of heights whose bodies can be read; `body` returns a stored body. Stops at the first body that is not
    /// stored (it may arrive later). Returns the number of blocks looked at.
    pub fn scan(&mut self, lo: u64, hi: u64, mut body: impl FnMut(u64) -> Option<Vec<u8>>) -> u64 {
        let start = self.scanned_to.max(lo.saturating_sub(1)) + 1;
        let end = hi.min(start.saturating_add(SCAN_PER_CALL) - 1);
        let mut n = 0;
        let mut h = start;
        while h <= end {
            let Some(raw) = body(h) else { break };
            if let Ok(b) = crate::body::parse_body(&raw) {
                for (day, it) in crate::execute::daily_items(&b) {
                    if let Some(d) = DayItem::parse(it, h) {
                        if !self.items.contains_key(&day) {
                            self.log.push(format!("tdh: the stored block {h} applies TDH day {day} (wallet list: {} wallets)", d.wallets().1));
                            self.items.insert(day, d);
                            self.dirty_since += 1_000;
                        }
                    }
                }
            }
            self.scanned_to = h;
            self.dirty_since += 1;
            n += 1;
            h += 1;
        }
        if self.dirty_since >= 1_000 || (n > 0 && h > hi) {
            self.save_index();
        }
        n
    }

    fn save_index(&mut self) {
        let items: Vec<serde_json::Value> = self.items.values().map(|d| serde_json::json!({"day": d.day, "height": d.height, "item": hex::encode(&d.item)})).collect();
        let doc = serde_json::json!({"scanned_to": self.scanned_to, "items": items});
        if write_atomic(&self.dir.join(INDEX_FILE), doc.to_string().as_bytes()).is_ok() {
            self.dirty_since = 0;
        }
    }

    /// Days with an item and no verified list, in fetch order: day 20788 first (the first ledger divergence), then 20792 and upward (the next missing weights table), then the rest ascending.
    pub fn wanted(&self) -> Vec<u32> {
        let mut v: Vec<u32> = self.items.keys().copied().filter(|d| *d >= MIN_DAY && !self.have.contains(d)).collect();
        v.sort_by_key(|d| match *d {
            20_788 => (0u8, *d),
            d if d >= 20_792 => (1, d),
            d => (2, d),
        });
        v
    }

    fn part_path(&self, day: u32, chunk: u32) -> PathBuf {
        self.dir.join(format!("day-{day}")).join("parts").join(format!("wallets-{chunk}.bin"))
    }

    fn chunks_of(count: u32) -> u32 {
        count.div_ceil(ListKind::Wallets.chunk() as u32)
    }

    fn load_parts(&mut self, item: &DayItem) {
        self.parts.clear();
        for c in 0..Self::chunks_of(item.wallets().1) {
            if self.part_path(item.day, c).is_file() {
                self.parts.insert(c);
            }
        }
    }

    /// The next request, if one is due: at most one in flight, at most one every `MIN_INTERVAL`, the lowest chunk of the first wanted day not yet verified.
    pub fn next_request(&mut self, now: Instant) -> Option<ListsRequest> {
        if self.in_flight {
            return None;
        }
        if !self.no_pace && self.last_req.is_some_and(|t| now.duration_since(t) < MIN_INTERVAL) {
            return None;
        }
        self.failed.retain(|_, (_, at)| now.duration_since(*at) < RETRY_AFTER);
        if self.cur.is_none() {
            let day = self.wanted().into_iter().find(|d| !self.failed.contains_key(d))?;
            let item = self.items.get(&day)?.clone();
            let (_, count) = item.wallets();
            if count == 0 {
                self.have.insert(day);
                return None;
            }
            self.load_parts(&item);
            self.log.push(format!("tdh: fetching the day-{day} wallet list from a peer to check the ledger ({} chunks, {} already verified)", Self::chunks_of(count), self.parts.len()));
            self.cur = Some(Cur { item, errors: 0 });
        }
        let cur = self.cur.as_ref()?;
        let (root, count) = cur.item.wallets();
        let chunk = (0..Self::chunks_of(count)).find(|c| !self.parts.contains(c))?;
        self.in_flight = true;
        self.last_req = Some(now);
        Some(ListsRequest { day: cur.item.day, kind: ListKind::Wallets, root, chunk })
    }

    fn give_up(&mut self, now: Instant, why: String) {
        if let Some(c) = self.cur.take() {
            self.log.push(format!("tdh: day {} not fetched now: {why}; trying again later", c.item.day));
            self.failed.insert(c.item.day, (why, now));
        }
        self.parts.clear();
    }

    /// The answer (the whole frame, or why there is none) to the request `next_request` gave.
    pub fn deliver(&mut self, req: &ListsRequest, resp: std::result::Result<Vec<u8>, String>, now: Instant) {
        self.in_flight = false;
        let Some(cur) = self.cur.as_mut() else { return };
        if cur.item.day != req.day {
            return;
        }
        let (_, count) = cur.item.wallets();
        let checked = match resp {
            Err(e) => {
                cur.errors += 1;
                if cur.errors >= MAX_ERRORS {
                    self.give_up(now, format!("no answer from the peer ({e})"));
                }
                return;
            }
            Ok(frame) => check_chunk(req, count, &frame),
        };
        match checked {
            Ok(Checked::NotServed) => {
                self.give_up(now, "the peer does not hold the lists of this day".into());
            }
            Ok(Checked::Chunk(entries)) => {
                let mut b = vec![];
                entries.iter().for_each(|e| e.encode_into(&mut b));
                if let Err(e) = write_atomic(&self.part_path(req.day, req.chunk), &b) {
                    self.give_up(now, format!("the chunk could not be saved: {e}"));
                    return;
                }
                self.parts.insert(req.chunk);
                if let Some(c) = self.cur.as_mut() {
                    c.errors = 0;
                }
                if self.parts.len() as u32 == Self::chunks_of(count) {
                    let item = self.cur.as_ref().map(|c| c.item.clone()).expect("cur");
                    match self.finish(&item) {
                        Ok(()) => {
                            self.log.push(format!("tdh: the day-{} wallet list ({} wallets) is verified against the chain's root and stored; the ledger check uses it now", item.day, count));
                            self.have.insert(item.day);
                            self.cur = None;
                            self.parts.clear();
                        }
                        Err(e) => {
                            // a whole list that does not hash to the root although every chunk did: drop the parts, start the day again later
                            let _ = std::fs::remove_dir_all(self.dir.join(format!("day-{}", item.day)).join("parts"));
                            self.give_up(now, format!("the reassembled list did not match the root: {e:#}"));
                        }
                    }
                }
            }
            Err(e) => {
                self.give_up(now, format!("a chunk did not check out: {e:#}"));
            }
        }
    }

    /// All chunks are in: read the parts back, hash the whole list against the item's root once more, write the leaves file (the executor's format) and the meta file last.
    fn finish(&self, item: &DayItem) -> Result<()> {
        let (_, count) = item.wallets();
        let mut entries: Vec<Entry> = Vec::with_capacity(count as usize);
        for c in 0..Self::chunks_of(count) {
            let b = std::fs::read(self.part_path(item.day, c)).map_err(|e| anyhow!("part {c}: {e}"))?;
            ensure!(b.len() % 69 == 0, "part {c} has {} bytes", b.len());
            for l in b.chunks_exact(69) {
                entries.push(Entry::Wallet {
                    wallet: l[..20].try_into()?,
                    cid: l[20..52].try_into()?,
                    identity_final: u64::from_be_bytes(l[52..60].try_into()?),
                    wallet_final: u64::from_be_bytes(l[60..68].try_into()?),
                    n_wallets: l[68],
                });
            }
        }
        write_verified_day(&self.dir, item, &entries, &format!("fetched from a peer over chain-tdh-lists; every chunk and the whole list verified against the wallet_root of the TdhDailyApply item of block {}", item.height))
    }

    pub fn report(&self, now: Instant) -> TdhReport {
        let wanted = self.wanted();
        let failed: Vec<TdhFailed> = self.failed.iter().filter(|(_, (_, at))| now.duration_since(*at) < RETRY_AFTER).map(|(d, (r, _))| TdhFailed { day: *d, reason: r.clone() }).collect();
        let (fetching, total) = match &self.cur {
            Some(c) => (Some(c.item.day), Self::chunks_of(c.item.wallets().1)),
            None => (None, 0),
        };
        let plain = if let Some(d) = fetching {
            format!("Fetching the day-{d} token-holder lists from a peer to check the ledger ({} of {total} parts).", self.parts.len())
        } else if let Some(f) = failed.first() {
            format!("The day-{} token-holder lists could not be fetched from the peer yet ({}); the Watcher tries again later.", f.day, f.reason)
        } else if let Some(d) = wanted.first() {
            format!("The day-{d} token-holder lists will be fetched from a peer to check the ledger.")
        } else {
            String::new()
        };
        TdhReport { have: self.have(), fetching, chunks_done: self.parts.len() as u32, chunks_total: total, failed, wanted, scanned_to: self.scanned_to, plain }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::follower::tdh_lists::ServedList;

    fn wallet(i: u32) -> Entry {
        let mut w = [0u8; 20];
        w[16..].copy_from_slice(&i.to_be_bytes());
        Entry::Wallet { wallet: w, cid: [(i / 2 % 251) as u8 + 1; 32], identity_final: 1000 + (i / 2) as u64, wallet_final: 500 + i as u64, n_wallets: 2 }
    }

    /// A 286-byte kind-1 item for `day` with the given wallet list root and count and filler for the rest.
    pub fn item(day: u32, root: B32, count: u32) -> Vec<u8> {
        let mut it = vec![0u8; ITEM_LEN];
        it[1] = 1;
        it[2..6].copy_from_slice(&day.to_be_bytes());
        it[94..126].copy_from_slice(&root);
        it[126..130].copy_from_slice(&count.to_be_bytes());
        it
    }

    fn raw_body(items: Vec<Vec<u8>>) -> Vec<u8> {
        let mut b = vec![0, 1, 0, 0, 0, 1, 0, 2];
        b.extend((items.len() as u32).to_be_bytes());
        for it in items {
            b.extend((it.len() as u32).to_be_bytes());
            b.extend(it);
        }
        b
    }

    fn tmp(n: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("tdhfetch-{n}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn the_item_layout_is_read_at_the_official_offsets() {
        let mut it = item(20_788, [7; 32], 11_195);
        it[178..210].copy_from_slice(&[8; 32]);
        it[210..214].copy_from_slice(&3u32.to_be_bytes());
        it[282..286].copy_from_slice(&9u32.to_be_bytes());
        let d = DayItem::parse(&it, 46_363).unwrap();
        assert_eq!((d.day, d.height, d.wallets()), (20_788, 46_363, ([7; 32], 11_195)));
        assert_eq!((d.lists[1], d.lists[3].1), (([8; 32], 3), 9));
        assert!(DayItem::parse(&it[..285], 1).is_none());
        let mut k2 = it.clone();
        k2[1] = 2;
        assert!(DayItem::parse(&k2, 1).is_none());
    }

    #[test]
    fn fetch_order_is_20788_then_20792_up_then_the_rest() {
        let light = tmp("order");
        let mut f = TdhFetch::open(&light);
        for d in [20_789u32, 20_795, 20_788, 20_792, 20_790, 20_787] {
            f.items.insert(d, DayItem::parse(&item(d, [1; 32], 5), 100).unwrap());
        }
        assert_eq!(f.wanted(), vec![20_788, 20_792, 20_795, 20_789, 20_790]);
        f.have.insert(20_788);
        assert_eq!(f.wanted()[0], 20_792);
        let _ = std::fs::remove_dir_all(light);
    }

    /// Drive a whole day through a synthetic server: pacing, chunking, resumability, verification, the store and `expand_dirs`.
    #[test]
    fn a_day_is_fetched_verified_stored_and_found_first_by_the_loader() {
        let light = tmp("day");
        let n = 700u32;
        let entries: Vec<Entry> = (0..n).map(wallet).collect();
        let list = ServedList::new(ListKind::Wallets, entries.clone());
        let mut f = TdhFetch::open(&light);
        f.items.insert(20_788, DayItem::parse(&item(20_788, list.root, n), 46_363).unwrap());
        let t0 = Instant::now();
        let first = f.next_request(t0).unwrap();
        assert_eq!((first.day, first.chunk, first.root), (20_788, 0, list.root));
        // one in flight, and the pace
        assert!(f.next_request(t0).is_none());
        f.deliver(&first, Ok(list.answer_frame(&first)), t0);
        assert!(f.next_request(t0 + Duration::from_secs(1)).is_none(), "paced");
        let second = f.next_request(t0 + Duration::from_secs(6)).unwrap();
        assert_eq!(second.chunk, 1);
        // a restart goes on after the verified chunks (chunk 0 only, as chunk 1 was never answered)
        drop(f);
        let mut f = TdhFetch::open(&light);
        f.items.insert(20_788, DayItem::parse(&item(20_788, list.root, n), 46_363).unwrap());
        let r = f.next_request(t0 + Duration::from_secs(20)).unwrap();
        assert_eq!(r.chunk, 1, "chunk 0 is already verified on disk");
        let mut now = t0 + Duration::from_secs(20);
        let mut req = r;
        loop {
            f.deliver(&req, Ok(list.answer_frame(&req)), now);
            now += Duration::from_secs(6);
            match f.next_request(now) {
                Some(r) => req = r,
                None => break,
            }
        }
        assert_eq!(f.have(), vec![20_788]);
        assert!(f.report(now).plain.is_empty() && f.report(now).fetching.is_none());
        // the store: the leaves file in the executor's format, found FIRST by expand_dirs, and equal to what was served
        let dirs = expand_dirs(&[light.clone()]);
        assert_eq!(dirs[0], store_dir(&light).join("day-20788"));
        assert_eq!(dirs.last().unwrap(), &light);
        let (day, m, ver) = crate::day_roll::WalletLeaves::parse_meta(&std::fs::read_to_string(dirs[0].join(leaves_name(20_788))).unwrap()).unwrap();
        assert_eq!((day, m.len(), ver), (20_788, n as usize, Some(true)));
        let Entry::Wallet { wallet, cid, identity_final, wallet_final, n_wallets } = wallet(9) else { unreachable!() };
        let l = &m[&wallet];
        assert_eq!((l.cid, l.identity_final, l.wallet_final, l.n_wallets), (cid, identity_final, wallet_final, n_wallets));
        assert!(!store_dir(&light).join("day-20788").join("parts").exists());
        // and a fresh open sees the day as had
        assert_eq!(TdhFetch::open(&light).have(), vec![20_788]);
        let _ = std::fs::remove_dir_all(light);
    }

    #[test]
    fn a_bad_chunk_not_served_and_silence_fail_the_day_with_a_reason_and_store_nothing() {
        let light = tmp("bad");
        let entries: Vec<Entry> = (0..300).map(wallet).collect();
        let list = ServedList::new(ListKind::Wallets, entries);
        let other = ServedList::new(ListKind::Wallets, (1000..1300).map(wallet).collect());
        let t0 = Instant::now();
        // 1. a chunk of another list (does not hash to the item's root)
        let mut f = TdhFetch::open(&light);
        f.no_pace = true;
        f.items.insert(20_788, DayItem::parse(&item(20_788, list.root, 300), 1).unwrap());
        let r = f.next_request(t0).unwrap();
        let wrong = ListsRequest { root: other.root, ..r.clone() };
        f.deliver(&r, Ok(other.answer_frame(&wrong)), t0);
        let rep = f.report(t0);
        assert_eq!(rep.failed.len(), 1);
        assert!(rep.failed[0].reason.contains("did not check out"), "{:?}", rep.failed);
        assert!(rep.plain.contains("day-20788") && rep.have.is_empty());
        assert!(f.next_request(t0).is_none(), "the failed day waits");
        assert!(!store_dir(&light).join("day-20788").join("parts").join("wallets-0.bin").exists());
        // after the retry time it is asked again
        assert!(f.next_request(t0 + RETRY_AFTER + Duration::from_secs(1)).is_some());
        // 2. NotServed
        let mut f = TdhFetch::open(&light);
        f.no_pace = true;
        f.items.insert(20_788, DayItem::parse(&item(20_788, list.root, 300), 1).unwrap());
        let r = f.next_request(t0).unwrap();
        f.deliver(&r, Ok(crate::follower::frame::encode_frame(&[0], 0x5763).unwrap()), t0);
        assert!(f.report(t0).failed[0].reason.contains("does not hold"));
        // 3. three silences in a row
        let mut f = TdhFetch::open(&light);
        f.no_pace = true;
        f.items.insert(20_788, DayItem::parse(&item(20_788, list.root, 300), 1).unwrap());
        for _ in 0..MAX_ERRORS {
            let r = f.next_request(t0).unwrap();
            f.deliver(&r, Err("timeout".into()), t0);
        }
        assert!(f.report(t0).failed[0].reason.contains("no answer"));
        assert!(f.have().is_empty());
        let _ = std::fs::remove_dir_all(light);
    }

    #[test]
    fn the_scan_finds_items_in_stored_bodies_and_stops_at_a_missing_one() {
        let light = tmp("scan");
        let it = item(20_792, [5; 32], 123);
        // a body (u16 version, u32 sections, per section u16 id, u32 count, items as u32 length + bytes) with the item in section 2
        let body = raw_body(vec![it.clone()]);
        let mut f = TdhFetch::open(&light);
        let n = f.scan(10, 20, |h| if h <= 14 { Some(if h == 12 { body.clone() } else { raw_body(vec![]) }) } else { None });
        assert_eq!(n, 5, "stops at the first body that is not stored (15)");
        assert_eq!(f.scanned_to, 14);
        assert_eq!(f.items[&20_792].height, 12);
        assert_eq!(f.wanted(), vec![20_792]);
        assert_eq!(f.report(Instant::now()).scanned_to, 14);
        // the index is saved and read back
        f.save_index();
        let g = TdhFetch::open(&light);
        assert_eq!((g.scanned_to, g.items[&20_792].height), (14, 12));
        let _ = std::fs::remove_dir_all(light);
    }
}
