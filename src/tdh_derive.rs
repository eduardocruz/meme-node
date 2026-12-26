//! TDH from raw Ethereum logs to the on-chain cycle record (T4; spec `tdh_e2e.py` check/derive without the network fetch,
//! `tools/tdh_derive_days.py`, `tdh_commit.py` `commit_result`).
//!
//! Inputs, all public chain data in the spec archive (`spec/data`): `eth-logs-tdh-20764-20785.jsonl.gz` (420,954 logs of the four TDH
//! contracts through the day-20784 cutoff block), `eth-logs-26502320-26509993.jsonl.gz` (the 154 more logs of day 20785),
//! `eth-headers-20785.json`, `cycles.json` (the 21 certified cycle records). A day's input is the set of logs with `blockNumber` at or
//! below that day's cutoff block; the block timestamps come from the logs' own `blockTimestamp`, the cutoff block is stamped with the
//! cutoff timestamp. The logs are read once, streamed out of gzip line by line, into one vector; each day computes over a prefix of it.
//!
//! Per day the derivation yields `identity_final` for every identity, the wallet root, token root and cycle root, and these are compared
//! with the record: `cycle_root`, `total_tdh`, `history_count` and the wallet/identity/token counts and roots.
//!
//! `claim_max` is now the PROVEN `totalMax` (`eth_offline::verify_floor_file`: Merkle-Patricia storage proofs against stateRoot(B), bound to the
//! signed cutoff hash by the header hash). The search below remains as the fallback when the proofs are absent and as a comparison.
//!
//! The one input that is not in the logs is `claim_max`: the Manifold `totalMax` of the Memes still below the edition floor threshold
//! (the spec fetches it by `eth_call` at the cutoff block). No network here, so it is recovered by [`find_claims`]: the ids whose
//! edition could be raised by a floor are the ids minted fewer than 300 times at the cutoff; for every such id `totalMax` is searched
//! (0 = no claim, else `min(totalMax, 310)`), and a choice is accepted only when the recomputed `token_root` equals the on-chain one,
//! so the on-chain root, not the search, decides.
use crate::hash::*;
use crate::tdh::compute::{compute_input, Input};
use crate::tdh::events::RawLog;
use crate::tdh::registry::registry;
use crate::tdh::{TdhError, TdhResult};
use anyhow::{anyhow, bail, ensure, Context, Result};
use ruint::aliases::U256;
use serde::Deserialize;
use std::collections::{BTreeMap, HashMap};
use std::io::{BufRead, BufReader};
use std::path::Path;

pub const LOGS_MAIN: &str = "eth-logs-tdh-20764-20785.jsonl.gz";
pub const LOGS_20785: &str = "eth-logs-26502320-26509993.jsonl.gz";
pub const HEADERS_20785: &str = "eth-headers-20785.json";
/// Block 37873 carries the TdhDailyApply item of day 20785 (its cycle record is not in `cycles.json`).
pub const DAY_20785_ITEM_HEIGHT: u64 = 37873;
pub const DAY_20785: u64 = 20785;
pub const DAY_20785_CUTOFF: u64 = 26_509_993;

#[derive(Deserialize)]
struct Line {
    address: String,
    topics: Vec<String>,
    data: String,
    #[serde(rename = "blockNumber")]
    block_number: String,
    #[serde(rename = "transactionIndex")]
    transaction_index: String,
    #[serde(rename = "logIndex")]
    log_index: String,
    #[serde(rename = "transactionHash")]
    transaction_hash: String,
    #[serde(rename = "blockTimestamp")]
    block_timestamp: String,
    #[serde(default)]
    removed: bool,
}

fn q(s: &str) -> Result<u64> {
    Ok(u64::from_str_radix(s.trim_start_matches("0x"), 16)?)
}

/// The raw logs in file order, with the block timestamp of each.
#[derive(Default)]
pub struct Logs {
    pub raw: Vec<RawLog>,
    pub ts: Vec<u64>,
}

impl Logs {
    /// Append the logs of one gzip JSON-lines file, streaming (one line in memory at a time).
    pub fn read_gz(&mut self, path: &Path) -> Result<usize> {
        let f = std::fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
        let mut rd = BufReader::with_capacity(1 << 20, flate2::read::MultiGzDecoder::new(f));
        let mut line = String::new();
        let mut n = 0;
        loop {
            line.clear();
            if rd.read_line(&mut line)? == 0 {
                break;
            }
            if line.trim().is_empty() {
                continue;
            }
            let l: Line = serde_json::from_str(&line).with_context(|| format!("{}: bad log line {}", path.display(), n + 1))?;
            self.raw.push(RawLog {
                address: l.address.to_ascii_lowercase(),
                topics: l.topics.iter().map(|t| t.to_ascii_lowercase()).collect(),
                data: hex::decode(l.data.trim_start_matches("0x"))?,
                block_number: q(&l.block_number)?,
                transaction_index: q(&l.transaction_index)?,
                log_index: q(&l.log_index)?,
                transaction_hash: l.transaction_hash.to_ascii_lowercase(),
                removed: l.removed,
            });
            self.ts.push(q(&l.block_timestamp)?);
            n += 1;
        }
        Ok(n)
    }

    /// `(block, logIndex)` must not fall along the vector (the day sets are then prefixes).
    pub fn ordered(&self) -> bool {
        self.raw.windows(2).all(|w| (w[0].block_number, w[0].log_index) < (w[1].block_number, w[1].log_index))
    }

    /// Number of logs with `blockNumber <= b`.
    pub fn upto(&self, b: u64) -> usize {
        self.raw.partition_point(|l| l.block_number <= b)
    }
}

/// What the cycle record (or the day-20785 apply item) says.
#[derive(Clone, Debug)]
pub struct Expect {
    pub day: u64,
    pub cutoff_number: u64,
    pub cutoff_hash: String,
    pub cutoff_timestamp: u64,
    pub rule_id: String,
    pub wallet_root: String,
    pub token_root: String,
    pub wallet_count: u64,
    pub identity_count: u64,
    pub token_count: u64,
    pub total_tdh: u64,
    pub cycle_root: String,
    /// `history_count` of the record (None for day 20785: the apply item does not carry it).
    pub history_count: Option<u64>,
}

impl Expect {
    fn from_header(day: u64, h: &serde_json::Value, cycle_root: &str, history_count: Option<u64>) -> Result<Expect> {
        let s = |f: &str| h[f].as_str().map(|x| x.to_string()).ok_or_else(|| anyhow!("header.{f}"));
        let n = |f: &str| h[f].as_u64().ok_or_else(|| anyhow!("header.{f}"));
        Ok(Expect {
            day,
            cutoff_number: n("cutoff_number")?,
            cutoff_hash: s("cutoff_hash")?,
            cutoff_timestamp: n("cutoff_timestamp")?,
            rule_id: s("tdh_rule_id")?,
            wallet_root: s("wallet_root")?,
            token_root: s("token_root")?,
            wallet_count: n("wallet_count")?,
            identity_count: n("identity_count")?,
            token_count: n("token_count")?,
            total_tdh: n("total_tdh")?,
            cycle_root: cycle_root.to_string(),
            history_count,
        })
    }
}

/// The 21 certified cycles of `cycles.json` (days 20764..20784).
pub fn read_cycles(path: &Path) -> Result<Vec<Expect>> {
    let c: Vec<serde_json::Value> = serde_json::from_str(&std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?)?;
    let mut out = vec![];
    for r in &c {
        let day = r["day"].as_u64().ok_or_else(|| anyhow!("cycle without day"))?;
        out.push(Expect::from_header(day, &r["header"], r["cycle_root"].as_str().unwrap_or(""), r["history_count"].as_u64())?);
    }
    out.sort_by_key(|e| e.day);
    Ok(out)
}

/// Day 20785 from the TdhDailyApply item in block 37873 of `bodies-all` (header fields and cycle root of the item itself).
pub fn read_day_20785(data: &Path) -> Result<Expect> {
    let dir = data.join("bodies-all");
    let mut files: Vec<_> = std::fs::read_dir(&dir)?.filter_map(|e| e.ok()).map(|e| e.path()).filter(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with("bodies-") && n.ends_with(".txt.gz"))).collect();
    files.sort();
    let pat = format!("\"height\": {DAY_20785_ITEM_HEIGHT},");
    let pat2 = format!("\"height\":{DAY_20785_ITEM_HEIGHT},");
    for p in files {
        let f = std::fs::File::open(&p)?;
        for l in BufReader::new(flate2::read::GzDecoder::new(f)).lines() {
            let l = l?;
            if !(l.contains(&pat) || l.contains(&pat2)) {
                continue;
            }
            let j: serde_json::Value = serde_json::from_str(&l)?;
            if j["height"].as_u64() != Some(DAY_20785_ITEM_HEIGHT) {
                continue;
            }
            let body = unhex(j["body"].as_str().unwrap_or(""))?;
            let b = crate::body::parse_body(&body)?;
            for (sid, items) in &b.sections {
                if *sid != 2 {
                    continue;
                }
                for it in items {
                    let Some(h) = crate::tdh_commit::daily_apply_header(it) else { continue };
                    if h["cycle_day"].as_u64() == Some(DAY_20785) {
                        let root = hex0x(&crate::tdh_commit::cycle_root(&h).ok_or_else(|| anyhow!("item header"))?);
                        return Expect::from_header(DAY_20785, &h, &root, None);
                    }
                }
            }
        }
    }
    bail!("no TdhDailyApply item of day {DAY_20785} in block {DAY_20785_ITEM_HEIGHT} of {}", dir.display())
}

/// Hashes of the commitment of one computed day.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Commit {
    pub wallet_root: B32,
    pub token_root: B32,
    pub wallet_count: u64,
    pub identity_count: u64,
    pub token_count: u64,
    pub total_tdh: u64,
}

fn addr20(s: &str) -> Result<[u8; 20]> {
    hex::decode(s.trim_start_matches("0x"))?.try_into().map_err(|_| anyhow!("address length"))
}
fn word20(a: &[u8; 20]) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[12..].copy_from_slice(a);
    w
}

/// `tdh_commit.cid`: K(T("6529.TdhIdentity.v1") || U(0x40) || U(n) || word(w_i)...), wallets strictly ascending.
fn cid(ws: &[[u8; 20]]) -> Result<B32> {
    ensure!(!ws.is_empty() && ws.windows(2).all(|w| w[0] < w[1]), "cid wallets must be non-empty and strictly ascending");
    let mut buf = vec![];
    buf.extend_from_slice(&t("6529.TdhIdentity.v1"));
    buf.extend_from_slice(&u(0x40u64));
    buf.extend_from_slice(&u(ws.len() as u64));
    for w in ws {
        buf.extend_from_slice(&word20(w));
    }
    Ok(k(&[&buf]))
}

/// `tdh_commit.commit_result`: wallet root (ascending by wallet), token root (ascending by cid, contract, token id, value; zero-final tokens skipped).
pub fn commit_result(res: &TdhResult, reg: &crate::tdh::Registry) -> Result<Commit> {
    let contracts: HashMap<&str, [u8; 20]> = [("memes", addr20(&reg.memes)?), ("gradients", addr20(&reg.gradients)?), ("nextgen", addr20(&reg.nextgen)?)].into_iter().collect();
    let (twl, ttl) = (t("6529.TdhWalletLeaf.v1"), t("6529.TdhTokenLeaf.v1"));
    let mut wl: Vec<([u8; 20], B32)> = vec![];
    let mut tl: Vec<(B32, [u8; 20], U256, u128, B32)> = vec![];
    for (key, ident) in &res.identities {
        let ws: Vec<[u8; 20]> = key.split('-').map(addr20).collect::<Result<_>>()?;
        let c = cid(&ws)?;
        for w in &ws {
            let wr = res.wallets.get(&format!("0x{}", hex::encode(w))).ok_or_else(|| anyhow!("identity wallet without a wallet record"))?;
            wl.push((*w, k(&[&twl, &word20(w), &c, &u(ident.final_tdh), &u(wr.final_tdh), &u(ws.len() as u64)])));
        }
        for (tk, tv) in &ident.tokens {
            if tv.final_tdh == 0 {
                continue;
            }
            let (coll, tid) = tk.split_once('#').ok_or_else(|| anyhow!("token key"))?;
            let ca = contracts[coll];
            let id: U256 = U256::from_str_radix(tid, 10).map_err(|e| anyhow!("token id: {e}"))?;
            tl.push((c, ca, id, tv.final_tdh, k(&[&ttl, &c, &word20(&ca), &id.to_be_bytes::<32>(), &u(tv.final_tdh)])));
        }
    }
    wl.sort_by_key(|x| x.0);
    ensure!(wl.windows(2).all(|w| w[0].0 < w[1].0), "wallet leaves must be strictly ascending");
    tl.sort_by(|a, b| (a.0, a.1, a.2, a.3).cmp(&(b.0, b.1, b.2, b.3)));
    let wlh: Vec<B32> = wl.iter().map(|x| x.1).collect();
    let tlh: Vec<B32> = tl.iter().map(|x| x.4).collect();
    Ok(Commit {
        wallet_root: list_root("6529.TdhWalletRoot.v1", &wlh),
        token_root: list_root("6529.TdhTokenRoot.v1", &tlh),
        wallet_count: wl.len() as u64,
        identity_count: res.identities.len() as u64,
        token_count: tl.len() as u64,
        total_tdh: u64::try_from(res.totals.final_tdh).map_err(|_| anyhow!("total_tdh beyond u64"))?,
    })
}

/// `tdh_commit.cycle_root` with the record's own rule id and cutoff hash.
pub fn cycle_root_of(e: &Expect, c: &Commit) -> Result<B32> {
    let h = |s: &str| unhex32(s.trim_start_matches("0x"));
    Ok(crate::tdh_commit::cycle_root_fields(
        e.day,
        &h(&e.rule_id)?,
        e.cutoff_number,
        &h(&e.cutoff_hash)?,
        e.cutoff_timestamp,
        &c.wallet_root,
        c.wallet_count,
        c.identity_count,
        c.total_tdh,
        &c.token_root,
        c.token_count,
    ))
}

/// One derived day.
pub struct Day {
    pub expect: Expect,
    pub history_count: u64,
    pub result: TdhResult,
    pub commit: Commit,
    pub cycle_root: B32,
    /// The `claim_max` that was used (id -> totalMax), empty when the logs alone gave the on-chain roots.
    pub claim: BTreeMap<u64, u32>,
    /// Where `claim` came from: "proven" (storage proofs against stateRoot(B), `eth_offline`), "search" (recovered, accepted by token_root).
    pub claim_source: &'static str,
    /// The claim the search recovers on this day (empty when the logs alone gave the on-chain roots); `None` when the search was not run.
    pub searched: Option<BTreeMap<u64, u32>>,
}

impl Day {
    /// Names of the checks that differ from the record (empty = all equal).
    pub fn mismatches(&self) -> Vec<&'static str> {
        let (e, c) = (&self.expect, &self.commit);
        let mut m = vec![];
        let eq = |a: &B32, s: &str| format!("0x{}", hex::encode(a)) == s;
        if e.history_count.is_some_and(|h| h != self.history_count) {
            m.push("history_count");
        }
        if c.wallet_count != e.wallet_count {
            m.push("wallet_count");
        }
        if c.identity_count != e.identity_count {
            m.push("identity_count");
        }
        if c.token_count != e.token_count {
            m.push("token_count");
        }
        if c.total_tdh != e.total_tdh {
            m.push("total_tdh");
        }
        if !eq(&c.wallet_root, &e.wallet_root) {
            m.push("wallet_root");
        }
        if !eq(&c.token_root, &e.token_root) {
            m.push("token_root");
        }
        if !eq(&self.cycle_root, &e.cycle_root) {
            m.push("cycle_root");
        }
        m
    }
    pub fn ok(&self) -> bool {
        self.mismatches().is_empty()
    }
}

fn tdh_err(e: TdhError) -> anyhow::Error {
    anyhow!("{e}")
}

fn compute_day(logs: &Logs, e: &Expect, claim: &BTreeMap<u64, u32>) -> Result<(usize, TdhResult)> {
    compute_day_with(logs, e, claim, None)
}

/// `compute_day`, optionally under the chain's own wallet groups (`Input::membership`, tdh-v1.5 `Source::Membership`).
pub fn compute_day_with(logs: &Logs, e: &Expect, claim: &BTreeMap<u64, u32>, membership: Option<&[Vec<String>]>) -> Result<(usize, TdhResult)> {
    let n = logs.upto(e.cutoff_number);
    let mut headers: BTreeMap<U256, u64> = BTreeMap::new();
    for i in 0..n {
        headers.insert(U256::from(logs.raw[i].block_number), logs.ts[i]);
    }
    headers.insert(U256::from(e.cutoff_number), e.cutoff_timestamp);
    let inp = Input {
        b: e.cutoff_number,
        t: e.cutoff_timestamp,
        reg: registry(None).map_err(tdh_err)?,
        transfers: vec![],
        events: vec![],
        claim: claim.iter().map(|(i, v)| (U256::from(*i), *v)).collect(),
        headers,
        raw: vec![],
        membership: membership.map(|m| m.to_vec()),
    };
    Ok((n, compute_input(&inp, &logs.raw[..n]).map_err(tdh_err)?))
}

fn commit_day(logs: &Logs, e: &Expect, claim: &BTreeMap<u64, u32>) -> Result<Day> {
    let (n, result) = compute_day(logs, e, claim)?;
    let reg = registry(None).map_err(tdh_err)?;
    let commit = commit_result(&result, &reg)?;
    let cycle_root = cycle_root_of(e, &commit)?;
    Ok(Day { expect: e.clone(), history_count: n as u64, result, commit, cycle_root, claim: claim.clone(), claim_source: "search", searched: None })
}

/// Derive one day. With the logs alone first; when the roots differ, search `claim_max` (see the module doc).
pub fn derive_day(logs: &Logs, e: &Expect) -> Result<Day> {
    let t0 = std::time::Instant::now();
    let d = commit_day(logs, e, &BTreeMap::new())?;
    if std::env::var_os("MEME_TDH_TRACE").is_some() {
        eprintln!("day {} first pass {:.2}s {:?} low-edition memes {:?}", e.day, t0.elapsed().as_secs_f64(), d.mismatches(), d.result.edition.iter().filter(|(_, v)| **v < 300).count());
    }
    if d.ok() {
        return Ok(d);
    }
    // the candidates: Memes whose edition is below the floor threshold at the cutoff and that exist at all
    let reg = registry(None).map_err(tdh_err)?;
    let thr = reg.edition_floor_threshold as u128;
    let cap = reg.edition_floor_cap as u32;
    let memes_below: Vec<u64> = d
        .result
        .edition
        .iter()
        .filter(|(_, ed)| **ed < thr)
        .filter_map(|(i, _)| u64::try_from(*i).ok())
        .collect();
    // newest first: an open mint is the one a claim can still raise
    let mut cands = memes_below;
    cands.sort_by(|a, b| b.cmp(a));
    let mut best = d;
    for id in cands.iter().take(4) {
        let have = best.result.edition.get(&U256::from(*id)).copied().unwrap_or(0) as u32;
        let mut found = None;
        // likely totalMax values first (the cap and the threshold), then every other value, in parallel
        let mut order: Vec<u32> = vec![cap, thr as u32];
        order.extend(((have + 1)..=cap).rev().filter(|v| *v != cap && *v != thr as u32));
        order.retain(|v| *v > have);
        let mut parts: Vec<&[u32]> = vec![&order[..1.min(order.len())]];
        parts.extend(order[1.min(order.len())..].chunks(4));
        for chunk in parts {
            let rs: Vec<Result<Day>> = std::thread::scope(|sc| {
                let hs: Vec<_> = chunk
                    .iter()
                    .map(|tm| {
                        let mut cl = best.claim.clone();
                        cl.insert(*id, *tm);
                        sc.spawn(move || commit_day(logs, e, &cl))
                    })
                    .collect();
                hs.into_iter().map(|h| h.join().unwrap()).collect()
            });
            for r in rs {
                let d2 = r?;
                if d2.ok() {
                    return Ok(d2);
                }
                if d2.mismatches().len() < found.as_ref().map_or(best.mismatches().len(), |f: &Day| f.mismatches().len()) {
                    found = Some(d2);
                }
            }
        }
        if let Some(f) = found {
            best = f;
        }
    }
    Ok(best)
}

/// One day with the proven `totalMax` of its floors (when the proofs verified), plus the search for comparison: the search is the old
/// recovery (`MEME_TDH_NO_SEARCH=1` skips it); without proven floors the search result is the derivation.
pub fn derive_day_with(logs: &Logs, e: &Expect, proven: Option<&BTreeMap<u64, u32>>) -> Result<Day> {
    let Some(claim) = proven else { return derive_day(logs, e) };
    let mut d = commit_day(logs, e, claim)?;
    d.claim_source = "proven";
    if claim.is_empty() {
        // no floor on this day: the proven pass is the search's first pass, the logs alone gave the on-chain roots
        d.searched = d.ok().then(BTreeMap::new);
    }
    if d.searched.is_none() && std::env::var_os("MEME_TDH_NO_SEARCH").is_none() {
        d.searched = Some(derive_day(logs, e)?.claim);
    }
    Ok(d)
}

/// Everything the T4 check and the roster replay need, derived once per archive.
pub struct Derived {
    pub days: Vec<Day>,
    pub log_count: usize,
    /// The boundary headers and the floors verified by storage proof (None when those files are not in the data folder).
    pub bounds: Option<crate::eth_offline::Bounds>,
    pub floors: Option<crate::eth_offline::FloorReport>,
}

/// Read the logs and derive days 20764..20784 and, when the day-20785 item is in the archive, 20785.
pub fn derive_all(data: &Path) -> Result<Derived> {
    let cycles = read_cycles(&data.join("cycles.json"))?;
    let mut logs = Logs::default();
    let n = logs.read_gz(&data.join(LOGS_MAIN))?;
    ensure!(logs.ordered(), "{LOGS_MAIN} is not ordered by (block, logIndex)");
    // floors by storage proof (Merkle-Patricia against stateRoot(B), itself bound to the signed cutoff hash by the header hash); used only when all verify
    let bounds = if data.join(crate::eth_offline::BOUNDARIES).exists() { Some(crate::eth_offline::check_bounds(data, &cycles)?) } else { None };
    let floors = match &bounds {
        Some(b) if b.ok() && data.join(crate::eth_offline::FLOORS_LOW).exists() => Some(crate::eth_offline::verify_floor_file(&data.join(crate::eth_offline::FLOORS_LOW), b)?),
        _ => None,
    };
    let proven = floors.as_ref().filter(|f| f.ok());
    let sel: Vec<&Expect> = cycles.iter().filter(|e| std::env::var("MEME_TDH_FROM").map_or(true, |f| e.day >= f.parse().unwrap_or(0))).collect();
    let mut days = vec![];
    // days are independent computations over prefixes of the one log vector: a few at a time
    let par = std::thread::available_parallelism().map_or(2, |n| n.get()).min(4);
    for chunk in sel.chunks(par) {
        let rs: Vec<Result<Day>> = std::thread::scope(|sc| {
            let hs: Vec<_> = chunk.iter().map(|e| sc.spawn(|| derive_day_with(&logs, e, proven.and_then(|f| f.claim_of(e.day)).as_ref()))).collect();
            hs.into_iter().map(|h| h.join().unwrap()).collect()
        });
        for r in rs {
            days.push(r?);
        }
    }
    let extra = data.join(LOGS_20785);
    if extra.exists() {
        // day 20785: the main file plus the 154 later logs; the cutoff block and timestamp are in eth-headers-20785.json
        let before = logs.raw.len();
        logs.read_gz(&extra)?;
        ensure!(logs.ordered() && logs.raw.len() > before, "{LOGS_20785} does not continue {LOGS_MAIN}");
        let hj: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(data.join(HEADERS_20785))?)?;
        let hh = &hj[DAY_20785_CUTOFF.to_string()];
        let mut e = read_day_20785(data)?;
        ensure!(e.cutoff_number == DAY_20785_CUTOFF, "item cutoff block {} is not {DAY_20785_CUTOFF}", e.cutoff_number);
        ensure!(hh["timestamp"].as_u64() == Some(e.cutoff_timestamp), "eth-headers-20785.json timestamp differs from the item");
        ensure!(hh["hash"].as_str().map(|s| s.to_ascii_lowercase()) == Some(e.cutoff_hash.to_ascii_lowercase()), "eth-headers-20785.json hash differs from the item");
        e.history_count = None;
        days.push(derive_day_with(&logs, &e, proven.and_then(|f| f.claim_of(DAY_20785)).as_ref())?);
    }
    Ok(Derived { days, log_count: n, bounds, floors })
}

impl Derived {
    pub fn day(&self, d: u64) -> Option<&Day> {
        self.days.iter().find(|x| x.expect.day == d)
    }
    /// `{account address: identity_final}` of a day: every wallet of every identity, zero finals left out (as the committed table does).
    pub fn account_weights(&self, d: u64) -> Option<HashMap<String, u64>> {
        let day = self.day(d)?;
        let mut m = HashMap::new();
        for (key, rec) in &day.result.identities {
            let f = rec.final_tdh as u64;
            if f == 0 {
                continue;
            }
            for w in key.split('-') {
                m.insert(w.to_string(), f);
            }
        }
        Some(m)
    }
}

/// Process-wide cache so verify-all's T4 and the roster replay derive once.
pub fn derived_cached(data: &Path) -> Result<std::sync::Arc<Derived>> {
    use std::sync::{Arc, Mutex, OnceLock};
    static CACHE: OnceLock<Mutex<HashMap<std::path::PathBuf, Arc<Derived>>>> = OnceLock::new();
    let key = data.to_path_buf();
    let m = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let mut g = m.lock().unwrap();
    if let Some(d) = g.get(&key) {
        return Ok(d.clone());
    }
    let d = Arc::new(derive_all(data)?);
    g.insert(key, d.clone());
    Ok(d)
}

/// Result of comparing the derivation with the committed account-weight tables.
#[derive(Debug, Default)]
pub struct TableCheck {
    pub days: usize,
    pub accounts: usize,
    pub equal_days: usize,
    pub failures: Vec<String>,
}

/// Cross-check against `tdh-account-weights-20764-20784.json` (+ `tdh-account-weights-20785.json`): the tables hold, per day, the accounts of the
/// replay (those that ever join a candidate list) with their `identity_final`. Every table entry must equal the derived weight, and every
/// account of the union of the tables that has a derived non-zero weight on a day must be in that day's table.
pub fn check_tables(d: &Derived, data: &Path) -> Result<TableCheck> {
    let t: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(data.join("tdh-account-weights-20764-20784.json"))?)?;
    let mut tables: BTreeMap<u64, HashMap<String, u64>> = BTreeMap::new();
    for (day, m) in t.as_object().ok_or_else(|| anyhow!("table is not an object"))? {
        tables.insert(day.parse()?, m.as_object().ok_or_else(|| anyhow!("day map"))?.iter().map(|(a, w)| (a.clone(), w.as_u64().unwrap_or(u64::MAX))).collect());
    }
    let p20785 = data.join("tdh-account-weights-20785.json");
    if p20785.exists() {
        let j: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(p20785)?)?;
        tables.insert(DAY_20785, j["weights"].as_object().ok_or_else(|| anyhow!("20785 weights"))?.iter().map(|(a, w)| (a.clone(), w.as_u64().unwrap_or(u64::MAX))).collect());
    }
    let union: std::collections::HashSet<&String> = tables.values().flat_map(|m| m.keys()).collect();
    let mut r = TableCheck { accounts: union.len(), ..Default::default() };
    for (day, tab) in &tables {
        let Some(w) = d.account_weights(*day) else {
            r.failures.push(format!("day {day}: not derived"));
            continue;
        };
        r.days += 1;
        let mut bad = 0;
        for (a, v) in tab {
            if w.get(a) != Some(v) {
                bad += 1;
                if r.failures.len() < 8 {
                    r.failures.push(format!("day {day}: {a} table {v} derived {:?}", w.get(a)));
                }
            }
        }
        for a in &union {
            if w.contains_key(*a) && !tab.contains_key(*a) {
                bad += 1;
                if r.failures.len() < 8 {
                    r.failures.push(format!("day {day}: {a} derived {:?} but not in the table", w.get(*a)));
                }
            }
        }
        r.equal_days += (bad == 0) as usize;
    }
    Ok(r)
}

/// Proven `totalMax` against the values the search recovers (accepted by `token_root`), per (day, id).
#[derive(Debug, Default)]
pub struct ClaimComparison {
    /// days compared (those with a proven claim and a search result)
    pub days: usize,
    /// (day, id) pairs the search needed (a recovered value)
    pub searched: usize,
    /// of those: the search value equals `min(proven totalMax, cap)`
    pub equal: usize,
    /// of those: the proven totalMax is above the cap (the engine applies `min(totalMax, cap)`, so the search can only find the cap)
    pub proven_above_cap: usize,
    /// proven claims (totalMax > 0) the search did not need (the logs alone gave the on-chain roots)
    pub proven_not_needed: usize,
    pub diffs: Vec<String>,
}

pub fn compare_claims(d: &Derived) -> ClaimComparison {
    let cap = registry(None).map(|r| r.edition_floor_cap as u32).unwrap_or(310);
    let mut c = ClaimComparison::default();
    for day in &d.days {
        let (Some(s), "proven") = (&day.searched, day.claim_source) else { continue };
        c.days += 1;
        for (id, sv) in s {
            c.searched += 1;
            match day.claim.get(id) {
                Some(pv) if (*pv).min(cap) == *sv => {
                    c.equal += 1;
                    c.proven_above_cap += (*pv > cap) as usize;
                }
                other => c.diffs.push(format!("day {} id {id}: searched {sv}, proven {other:?}", day.expect.day)),
            }
        }
        c.proven_not_needed += day.claim.keys().filter(|i| !s.contains_key(i)).count();
    }
    c
}

/// One day under the chain's own wallet groups (the Watcher's derivation, `light::tdh_derive_live`): the Memes below the edition floor threshold at the cutoff are returned by `low_ids` so
/// the caller can read their `totalMax` (`eth_call getClaimForToken` at the cutoff block) and call again with `claim`.
pub fn derive_membership_day(logs: &Logs, e: &Expect, claim: &BTreeMap<u64, u32>, membership: &[Vec<String>]) -> Result<Day> {
    let (n, result) = compute_day_with(logs, e, claim, Some(membership))?;
    let reg = registry(None).map_err(tdh_err)?;
    let commit = commit_result(&result, &reg)?;
    let cycle_root = cycle_root_of(e, &commit)?;
    Ok(Day { expect: e.clone(), history_count: n as u64, result, commit, cycle_root, claim: claim.clone(), claim_source: "eth_call", searched: None })
}

/// Meme ids below the edition floor threshold in a result (the ids whose edition a floor can raise).
pub fn low_ids(result: &TdhResult) -> Vec<u64> {
    let thr = registry(None).map(|r| r.edition_floor_threshold as u128).unwrap_or(300);
    result.edition.iter().filter(|(_, ed)| (**ed as u128) < thr).filter_map(|(i, _)| u64::try_from(*i).ok()).collect()
}

/// The wallet leaves of a derived day in the executor's order: `(wallet, cid, identity_final, wallet_final, n_wallets)`, ascending by wallet.
pub fn wallet_leaves(res: &TdhResult) -> Result<Vec<([u8; 20], B32, u64, u64, u8)>> {
    let mut out = vec![];
    for (key, ident) in &res.identities {
        let ws: Vec<[u8; 20]> = key.split('-').map(addr20).collect::<Result<_>>()?;
        let c = cid(&ws)?;
        for w in &ws {
            let wr = res.wallets.get(&format!("0x{}", hex::encode(w))).ok_or_else(|| anyhow!("identity wallet without a wallet record"))?;
            out.push((*w, c, u64::try_from(ident.final_tdh)?, u64::try_from(wr.final_tdh)?, u8::try_from(ws.len()).unwrap_or(u8::MAX)));
        }
    }
    out.sort_by_key(|x| x.0);
    Ok(out)
}

impl Expect {
    /// What a 286-byte `TdhDailyApply` item says (no cycle record: the cycle root is recomputed from the item's own fields, so it differs only if a field of the derived day does).
    pub fn from_item(item: &[u8]) -> Result<Expect> {
        ensure!(item.len() == 286 && item[0..2] == [0, 1], "not a TdhDailyApply item");
        let be4 = |a: usize| u32::from_be_bytes(item[a..a + 4].try_into().unwrap()) as u64;
        let be8 = |a: usize| u64::from_be_bytes(item[a..a + 8].try_into().unwrap());
        let hx = |a: usize| format!("0x{}", hex::encode(&item[a..a + 32]));
        let mut e = Expect {
            day: be4(2),
            cutoff_number: be8(46),
            cutoff_hash: hx(54),
            cutoff_timestamp: be8(86),
            rule_id: hx(14),
            wallet_root: hx(94),
            token_root: hx(142),
            wallet_count: be4(126),
            identity_count: be4(130),
            token_count: be4(174),
            total_tdh: be8(134),
            cycle_root: String::new(),
            history_count: None,
        };
        let h = |s: &str| unhex32(s.trim_start_matches("0x"));
        let root = crate::tdh_commit::cycle_root_fields(e.day, &h(&e.rule_id)?, e.cutoff_number, &h(&e.cutoff_hash)?, e.cutoff_timestamp, &h(&e.wallet_root)?, e.wallet_count, e.identity_count, e.total_tdh, &h(&e.token_root)?, e.token_count);
        e.cycle_root = format!("0x{}", hex::encode(root));
        Ok(e)
    }
}
