//! The Watcher's own derivation of a TDH day list the ledger replay needs and no peer can serve (docs/EXECUTOR.md update 15z, docs/CLOUD-REPLAY.md "TDH days after the identity switch").
//!
//! A day roll applies the `TdhDailyApply` item of day D and prices the block with D's wallet list. A peer keeps only the latest two days (`chain-tdh-lists`), so an older day (the replay of
//! Dec 4 onward, day 20792 and up) cannot be fetched. The list is a function of public data, and the Watcher rebuilds it itself, exactly as the cloud scripts did:
//!
//! * the groups: from the identity switch (tdh-v1.5, official tdh-core `consolidation.rs` `Source::Membership`, P26 6.6; chain-node `membership.rs`) the TDH takes its wallet groups from the chain,
//!   the `AddressBinding` rows (`0102`) of the state the day's first block runs on, grouped by principal. They are read from the replay's own store when it stops at the day roll
//!   ([`members_from_state`]), never fetched;
//! * the events: the logs of the four TDH contracts and the Manifold `totalMax` of the Memes below the edition floor, from a public archive node over JSON-RPC (`MEME_ETH_RPC`, default
//!   `https://rpc.mevblocker.io`; `eth_getLogs`, `eth_getBlockByNumber`, `eth_call` only), cached under `light/eth/` (the logs of Ethereum are the same for everybody);
//! * the check: the derived list is accepted only when its wallet root, wallet count, identity count, token root, token count, total and cycle root all equal the item of the block body
//!   (which is part of the verified header's state commitment through the replay itself). Nothing that fails is ever written; a verified list goes to the same store as the peer's
//!   (`tdh_fetch::write_verified_day`), where the executor picks it up and the failed block runs again.
//!
//! The work is one background thread per day (a first run reads about 13 million blocks of logs, minutes to a quarter of an hour; later days need only the logs since).
use super::tdh_fetch::{store_dir, write_verified_day, DayItem};
use crate::follower::tdh_lists::Entry;
use crate::statestore::StateStore;
use crate::tdh_derive::{derive_membership_day, low_ids, wallet_leaves, Expect, Logs};
use anyhow::{anyhow, bail, ensure, Context, Result};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// The first block with a log of the TDH contracts (the first line of the archive's log file).
pub const FIRST_LOG_BLOCK: u64 = 13_360_863;
/// Blocks per `eth_getLogs` request.
pub const STEP: u64 = 10_000;
/// Blocks per cached file.
pub const SEGMENT: u64 = 1_000_000;
/// The four TDH contracts (Memes, Gradients, NextGen, delegation): the address-only log filter of the official validator.
pub const CONTRACTS: [&str; 4] = [
    "0x33fd426905f149f8376e227d0c9d3340aad17af1",
    "0x0c58ef43ff3032005e472cb5709f8908acb00205",
    "0x45882f9bc325e14fbb298a1df930c43a874b83ae",
    "0x2202cb9c00487e7e8ef21e6d8e914b32e709f43d",
];
/// The Manifold claim extension (`getClaimForToken` is a read only; it is never a log source).
pub const MANIFOLD_CLAIM: &str = "0x26bbea7803dcac346d5f5f135b57cf2c752a02be";
pub const DEFAULT_RPC: &str = "https://rpc.mevblocker.io";
/// Folder of the Watcher's `light/` folder with the cached Ethereum logs.
pub const ETH_DIR: &str = "eth";

/// What the executor lacked at a day roll: the item of the block body and the chain's own groups at that block.
#[derive(Clone, Debug)]
pub struct Need {
    pub day: u32,
    pub item: Vec<u8>,
    pub height: u64,
    /// Wallet groups by principal of the state the block runs on (lowercase `0x` wallets).
    pub members: Vec<Vec<String>>,
}

/// The `AddressBinding` rows (`0102 | wallet[20]` -> principal in the first 32 bytes) grouped by principal: the groups of `Source::Membership`.
pub fn members_from_state(scan: &dyn Fn(&[u8]) -> Vec<(Vec<u8>, Vec<u8>)>) -> Vec<Vec<String>> {
    let mut by: BTreeMap<Vec<u8>, Vec<String>> = BTreeMap::new();
    for (k, v) in scan(&[0x01, 0x02]) {
        if k.len() == 22 && v.len() >= 32 {
            by.entry(v[..32].to_vec()).or_default().push(format!("0x{}", hex::encode(&k[2..])));
        }
    }
    let mut g: Vec<Vec<String>> = by.into_values().map(|mut w| { w.sort(); w }).collect();
    g.sort();
    g
}

pub fn rpc_url() -> String {
    std::env::var("MEME_ETH_RPC").ok().filter(|s| !s.trim().is_empty()).unwrap_or_else(|| DEFAULT_RPC.to_string())
}

/// The host part of the public Ethereum node the Watcher asks (no path, no credentials: a URL with a user name or a key in it is shown as its host only).
pub fn rpc_host() -> String {
    let u = rpc_url();
    let rest = u.split("://").nth(1).unwrap_or(&u);
    let auth = rest.split('/').next().unwrap_or(rest);
    auth.rsplit('@').next().unwrap_or(auth).to_string()
}

/// Plain words for the screen: what the Watcher asks the public Ethereum node, and what it never sends.
pub fn rpc_plain() -> String {
    format!("It asks a public Ethereum node ({}) only for public chain logs (eth_getLogs, eth_getBlockByNumber, eth_call); no wallet, key or account data of yours is sent.", rpc_host())
}

/// A minimal JSON-RPC client (read-only methods only).
pub struct Rpc {
    agent: ureq::Agent,
    url: String,
}

impl Rpc {
    pub fn new(url: &str) -> Rpc {
        let mut b = ureq::Agent::config_builder().http_status_as_error(false).timeout_global(Some(Duration::from_secs(120)));
        if let Some(p) = std::env::var("HTTPS_PROXY").or_else(|_| std::env::var("https_proxy")).ok().filter(|p| !p.is_empty()) {
            if let Ok(p) = ureq::Proxy::new(&p) {
                b = b.proxy(Some(p));
            }
        }
        Rpc { agent: ureq::Agent::new_with_config(b.build()), url: url.to_string() }
    }

    /// One call, tried again a few times (a public node rate-limits). `Ok(Err(message))` is an answer of the node with an `error` member (a revert), `Err` is a failure to get one.
    pub fn call(&self, method: &str, params: Value) -> Result<std::result::Result<Value, String>> {
        const READ_ONLY: [&str; 3] = ["eth_getLogs", "eth_getBlockByNumber", "eth_call"];
        ensure!(READ_ONLY.contains(&method), "{method} is not a read-only method this client may call");
        let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
        let mut last = String::new();
        for attempt in 0..6u32 {
            if attempt > 0 {
                std::thread::sleep(Duration::from_millis(500 * 2u64.pow(attempt)));
            }
            let raw = serde_json::to_vec(&body)?;
            match self.agent.post(&self.url).header("content-type", "application/json").send(&raw[..]) {
                Ok(mut r) => {
                    let st = r.status().as_u16();
                    match r.body_mut().read_to_string().map_err(|e| e.to_string()).and_then(|t| serde_json::from_str::<Value>(&t).map_err(|e| e.to_string())) {
                        Ok(v) if st == 200 => {
                            if let Some(e) = v.get("error").filter(|e| !e.is_null()) {
                                let msg = e["message"].as_str().unwrap_or("error").to_string();
                                // a revert is an answer; anything else (limits, range) is tried again
                                if msg.contains("revert") || msg.contains("execution") {
                                    return Ok(Err(msg));
                                }
                                last = msg;
                                continue;
                            }
                            return Ok(Ok(v["result"].clone()));
                        }
                        Ok(_) => last = format!("HTTP {st}"),
                        Err(e) => last = format!("HTTP {st}: {e}"),
                    }
                }
                Err(e) => last = e.to_string(),
            }
        }
        bail!("{method}: {last}")
    }

    fn ok(&self, method: &str, params: Value) -> Result<Value> {
        self.call(method, params)?.map_err(|e| anyhow!("{method}: {e}"))
    }
}

fn hexq(s: &Value) -> Result<u64> {
    u64::from_str_radix(s.as_str().ok_or_else(|| anyhow!("not a hex string"))?.trim_start_matches("0x"), 16).map_err(|e| anyhow!("{e}"))
}

/// Cached log files `logs-<a>-<b>.jsonl.gz` of a folder, ascending, and the highest block they cover (`FIRST_LOG_BLOCK - 1` when there are none). A file that does not continue the one before is ignored.
pub fn cached_logs(dir: &Path) -> (Vec<PathBuf>, u64) {
    let mut v: Vec<(u64, u64, PathBuf)> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let n = e.file_name().to_str()?.to_string();
            let r = n.strip_prefix("logs-")?.strip_suffix(".jsonl.gz")?;
            let (a, b) = r.split_once('-')?;
            Some((a.parse().ok()?, b.parse().ok()?, e.path()))
        })
        .collect();
    v.sort();
    let (mut files, mut top) = (vec![], FIRST_LOG_BLOCK - 1);
    for (a, b, p) in v {
        if a == top + 1 && b >= a {
            files.push(p);
            top = b;
        }
    }
    (files, top)
}

/// Fetch and cache the logs up to block `to` (a segment is written only when whole). `say` reports progress.
pub fn sync_logs(dir: &Path, rpc: &Rpc, to: u64, say: &dyn Fn(String)) -> Result<()> {
    std::fs::create_dir_all(dir)?;
    loop {
        let (_, top) = cached_logs(dir);
        if top >= to {
            return Ok(());
        }
        let a = top + 1;
        let b = (a + SEGMENT - 1).min(to);
        let starts: Vec<u64> = (a..=b).step_by(STEP as usize).collect();
        say(format!("tdh: reading the Ethereum logs of blocks {a}..={b} ({} requests)", starts.len()));
        let next = std::sync::atomic::AtomicUsize::new(0);
        let results: Mutex<Vec<(usize, Vec<Value>)>> = Mutex::new(vec![]);
        let err: Mutex<Option<anyhow::Error>> = Mutex::new(None);
        std::thread::scope(|sc| {
            for _ in 0..4 {
                sc.spawn(|| loop {
                    let i = next.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    if i >= starts.len() || err.lock().unwrap().is_some() {
                        return;
                    }
                    let (s, e) = (starts[i], (starts[i] + STEP - 1).min(b));
                    let r = rpc.ok("eth_getLogs", json!([{"address": CONTRACTS, "fromBlock": format!("0x{s:x}"), "toBlock": format!("0x{e:x}")}]));
                    match r {
                        Ok(Value::Array(v)) => results.lock().unwrap().push((i, v)),
                        Ok(_) => *err.lock().unwrap() = Some(anyhow!("eth_getLogs: not a list")),
                        Err(e) => *err.lock().unwrap() = Some(e),
                    }
                });
            }
        });
        if let Some(e) = err.into_inner().unwrap() {
            return Err(e);
        }
        let mut rs = results.into_inner().unwrap();
        rs.sort_by_key(|x| x.0);
        let mut logs: Vec<Value> = rs.into_iter().flat_map(|x| x.1).collect();
        logs.sort_by_key(|l| (hexq(&l["blockNumber"]).unwrap_or(0), hexq(&l["logIndex"]).unwrap_or(0)));
        for l in &logs {
            ensure!(l["removed"].as_bool() != Some(true), "a removed log");
            ensure!(l.get("blockTimestamp").is_some_and(|t| !t.is_null()), "the node gives no blockTimestamp in its logs");
            let n = hexq(&l["blockNumber"])?;
            ensure!(n >= a && n <= b, "a log outside the requested range");
        }
        let name = dir.join(format!("logs-{a}-{b}.jsonl.gz"));
        let tmp = dir.join(format!("logs-{a}-{b}.tmp"));
        {
            use std::io::Write;
            let f = std::fs::File::create(&tmp)?;
            let mut g = flate2::write::GzEncoder::new(f, flate2::Compression::default());
            for l in &logs {
                g.write_all(serde_json::to_string(l)?.as_bytes())?;
                g.write_all(b"\n")?;
            }
            g.finish()?;
        }
        std::fs::rename(&tmp, &name)?;
    }
}

fn claim_total_max(rpc: &Rpc, id: u64, block: u64) -> Result<u32> {
    // keccak256("getClaimForToken(address,uint256)")[..4], then (address memes, uint256 id)
    let sel = hex::encode(&crate::hash::k(&[b"getClaimForToken(address,uint256)"])[..4]);
    let data = format!("0x{sel}{}{}{id:064x}", "0".repeat(24), &CONTRACTS[0][2..]);
    match rpc.call("eth_call", json!([{"to": MANIFOLD_CLAIM, "data": data}, format!("0x{block:x}")]))? {
        // a revert is "no claim" (totalMax 0)
        Err(_) => Ok(0),
        Ok(v) => {
            let s = v.as_str().ok_or_else(|| anyhow!("eth_call result"))?;
            if s.len() < 2 + 64 * 4 {
                return Ok(0);
            }
            let w = &s[2 + 64 * 3..2 + 64 * 4];
            Ok(u32::try_from(u128::from_str_radix(w, 16)?.min(u32::MAX as u128)).unwrap_or(u32::MAX))
        }
    }
}

/// Where the Ethereum side of a derivation comes from: the public node (`Rpc`), or files (the cloud harness, tests).
pub trait Eth {
    /// `(hash, timestamp)` of a block.
    fn header(&self, block: u64) -> Result<(String, u64)>;
    /// Make the cached logs in `dir` cover blocks up to `to`.
    fn sync(&self, dir: &Path, to: u64, say: &dyn Fn(String)) -> Result<()>;
    /// The Manifold `totalMax` of a Meme at a block (0 = no claim).
    fn claim_total_max(&self, id: u64, block: u64) -> Result<u32>;
}

impl Eth for Rpc {
    fn header(&self, block: u64) -> Result<(String, u64)> {
        let hdr = self.ok("eth_getBlockByNumber", json!([format!("0x{block:x}"), false]))?;
        Ok((hdr["hash"].as_str().unwrap_or("").to_ascii_lowercase(), hexq(&hdr["timestamp"])?))
    }
    fn sync(&self, dir: &Path, to: u64, say: &dyn Fn(String)) -> Result<()> {
        sync_logs(dir, self, to, say)
    }
    fn claim_total_max(&self, id: u64, block: u64) -> Result<u32> {
        claim_total_max(self, id, block)
    }
}

/// Derive the day of `need` from the cached and fetched Ethereum data and the chain's own groups, and store it ONLY when every number equals the item's. Returns a line for people.
pub fn derive_day(light: &Path, need: &Need, rpc: &dyn Eth, say: &dyn Fn(String)) -> Result<String> {
    let item = DayItem::parse(&need.item, need.height).ok_or_else(|| anyhow!("not a TdhDailyApply item"))?;
    let e = Expect::from_item(&need.item)?;
    ensure!(u64::from(need.day) == e.day, "the item is of day {}", e.day);
    // the cutoff block must be the one the item names
    let (hash, ts) = rpc.header(e.cutoff_number)?;
    ensure!(ts == e.cutoff_timestamp, "the cutoff block's timestamp differs from the item's");
    ensure!(hash == e.cutoff_hash.to_ascii_lowercase(), "the cutoff block's hash differs from the item's");
    let dir = light.join(ETH_DIR);
    rpc.sync(&dir, e.cutoff_number, say)?;
    let mut logs = Logs::default();
    let (files, _) = cached_logs(&dir);
    for f in files {
        logs.read_gz(&f)?;
    }
    ensure!(logs.ordered(), "the cached logs are not ordered");
    say(format!("tdh: deriving day {} from {} logs and {} wallets of the chain's own identities", need.day, logs.upto(e.cutoff_number), need.members.iter().map(|g| g.len()).sum::<usize>()));
    let first = derive_membership_day(&logs, &e, &BTreeMap::new(), &need.members)?;
    let day = if first.ok() {
        first
    } else {
        // the floors: the Memes below the edition threshold have a Manifold claim whose totalMax can raise their edition (read at the cutoff block)
        let mut claim: BTreeMap<u64, u32> = BTreeMap::new();
        for id in low_ids(&first.result).into_iter().collect::<BTreeSet<u64>>() {
            let tm = rpc.claim_total_max(id, e.cutoff_number)?;
            if tm > 0 {
                claim.insert(id, tm);
            }
        }
        let second = derive_membership_day(&logs, &e, &claim, &need.members)?;
        ensure!(
            second.ok(),
            "the derived day does not equal the item: {:?} (wallets {} against {}, identities {} against {}, total {} against {}, rule {})",
            second.mismatches(),
            second.commit.wallet_count,
            e.wallet_count,
            second.commit.identity_count,
            e.identity_count,
            second.commit.total_tdh,
            e.total_tdh,
            e.rule_id
        );
        second
    };
    let entries: Vec<Entry> = wallet_leaves(&day.result)?.into_iter().map(|(wallet, cid, identity_final, wallet_final, n_wallets)| Entry::Wallet { wallet, cid, identity_final, wallet_final, n_wallets }).collect();
    write_verified_day(&store_dir(light), &item, &entries, &format!("derived by the Watcher from the Ethereum logs of the TDH contracts, the Manifold claims and the chain's own wallet groups (tdh-v1.5 Source::Membership); every number equals the TdhDailyApply item of block {}", item.height))
        .with_context(|| format!("storing day {}", need.day))?;
    Ok(format!("tdh: the day-{} wallet list ({} wallets, {} identities) was derived from public Ethereum data and the chain's own groups; it equals the on-chain item (wallet root, token root, counts, total) and is stored", need.day, day.commit.wallet_count, day.commit.identity_count))
}

/// One background derivation: the thread, and the lines it wants logged.
pub struct Job {
    pub day: u32,
    pub handle: std::thread::JoinHandle<Result<String>>,
    pub lines: Arc<Mutex<Vec<String>>>,
}

pub fn spawn(light: PathBuf, need: Need) -> Job {
    let lines = Arc::new(Mutex::new(vec![]));
    let l2 = lines.clone();
    let day = need.day;
    let handle = std::thread::Builder::new()
        .name(format!("tdh-derive-{day}"))
        .spawn(move || {
            let rpc = Rpc::new(&rpc_url());
            derive_day(&light, &need, &rpc, &|s| l2.lock().unwrap().push(s))
        })
        .expect("thread");
    Job { day, handle, lines }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn groups_by_principal_and_ignores_other_rows() {
        let rows = vec![
            ([&[1u8, 2][..], &[0xaa; 20]].concat(), vec![7u8; 40]),
            ([&[1u8, 2][..], &[0xbb; 20]].concat(), vec![7u8; 40]),
            ([&[1u8, 2][..], &[0xcc; 20]].concat(), vec![8u8; 40]),
            (vec![1, 2, 9], vec![9u8; 40]),
            ([&[1u8, 2][..], &[0xdd; 20]].concat(), vec![1u8; 3]),
        ];
        let g = members_from_state(&|_| rows.clone());
        assert_eq!(g.len(), 2);
        assert!(g.iter().any(|x| x.len() == 2 && x[0] == format!("0x{}", "aa".repeat(20)) && x[1] == format!("0x{}", "bb".repeat(20))));
        assert!(g.iter().any(|x| x.len() == 1 && x[0] == format!("0x{}", "cc".repeat(20))));
    }

    #[test]
    fn cached_logs_need_a_continuous_run_from_the_first_block() {
        let d = std::env::temp_dir().join(format!("tdh-eth-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        for n in [format!("logs-{}-{}.jsonl.gz", FIRST_LOG_BLOCK, FIRST_LOG_BLOCK + 99), format!("logs-{}-{}.jsonl.gz", FIRST_LOG_BLOCK + 100, FIRST_LOG_BLOCK + 199), format!("logs-{}-{}.jsonl.gz", FIRST_LOG_BLOCK + 300, FIRST_LOG_BLOCK + 399)] {
            std::fs::write(d.join(n), b"").unwrap();
        }
        let (f, top) = cached_logs(&d);
        assert_eq!((f.len(), top), (2, FIRST_LOG_BLOCK + 199));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_client_refuses_a_method_that_is_not_a_read() {
        let r = Rpc::new("http://127.0.0.1:9");
        assert!(r.call("eth_sendRawTransaction", json!(["0x"])).is_err());
    }
}
