//! The Watcher's background replay, offline, over the cloud's data (docs/CLOUD-REPLAY.md "Watcher replay offline"): the same code path as `LightNode::replay_run`
//! (`ExecCheck` from the bundled 37,414 seed, `on_block` per stored block, the roster offer from the executor's own state, the retry when a TDH day table arrives), with the
//! Ethereum side of `light::tdh_derive_live` read from the spec data files instead of a public node. Not the `cloud_replay.sh` / `meme-node execute` path.
//!
//! usage: watcher_replay DATA_DIR WORK_DIR TO_HEIGHT
//!   DATA_DIR  = the replay data (bodies, headers, canonical-chain.txt, eth-logs-*, eth-boundaries-*, eth-claim-totalmax-*); none of its tdh-wallet-leaves files is read are read from it
//!   WORK_DIR  = an empty scratch folder (the Watcher's `light/` folder: seed, inputs, store, verified days)
//! env: MEME_IDENTITIES_FILE, MEME_WAVES_FILE (private files, as the cloud script), WATCHER_ETH_ONLY_DERIVED=1 is the default (no other list is given).
use anyhow::{anyhow, bail, Result};
use meme_node::light::exec_check::ExecCheck;
use meme_node::light::tdh_derive_live::{cached_logs, derive_day, Eth, Need, ETH_DIR, FIRST_LOG_BLOCK};
use meme_node::light::{replay_seed, tdh_fetch};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// The Ethereum side from the spec's data files: boundary headers, `getClaimForToken` results and the log files.
struct FileEth {
    /// What the data files lack (the days after the committed range) is asked of the public node, as the Watcher does: `ETH_RPC_ONLINE=0` turns that off.
    rpc: Option<meme_node::light::tdh_derive_live::Rpc>,
    data: PathBuf,
    headers: BTreeMap<u64, (String, u64)>,
    claims: BTreeMap<(u64, u64), u32>,
}

impl FileEth {
    fn open(data: &Path) -> Result<FileEth> {
        let (mut headers, mut claims) = (BTreeMap::new(), BTreeMap::new());
        for e in std::fs::read_dir(data)?.flatten() {
            let n = e.file_name().to_string_lossy().to_string();
            if n.starts_with("eth-boundaries-") && n.ends_with(".json") {
                let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(e.path())?)?;
                for d in v["days"].as_object().into_iter().flatten() {
                    for k in ["B", "B1"] {
                        let h = &d.1[k];
                        if let (Some(num), Some(hash), Some(ts)) = (h["number"].as_str(), h["hash"].as_str(), h["timestamp"].as_str()) {
                            headers.insert(u64::from_str_radix(num.trim_start_matches("0x"), 16)?, (hash.to_ascii_lowercase(), u64::from_str_radix(ts.trim_start_matches("0x"), 16)?));
                        }
                    }
                }
            }
            if n.starts_with("eth-claim-totalmax-") && n.ends_with(".json") {
                let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(e.path())?)?;
                for d in v["days"].as_object().into_iter().flatten() {
                    let b = d.1["block"].as_u64().unwrap_or(0);
                    for (id, t) in d.1["tokens"].as_object().into_iter().flatten() {
                        claims.insert((b, id.parse()?), t["totalMax"].as_u64().unwrap_or(0) as u32);
                    }
                }
            }
        }
        Ok(FileEth { rpc: (std::env::var("ETH_RPC_ONLINE").as_deref() != Ok("0")).then(|| meme_node::light::tdh_derive_live::Rpc::new(&meme_node::light::tdh_derive_live::rpc_url())), data: data.to_path_buf(), headers, claims })
    }
}

impl Eth for FileEth {
    fn header(&self, block: u64) -> Result<(String, u64)> {
        match (self.headers.get(&block), &self.rpc) {
            (Some(h), _) => Ok(h.clone()),
            (None, Some(r)) => r.header(block),
            (None, None) => Err(anyhow!("no boundary header of block {block} in the data folder")),
        }
    }
    fn sync(&self, dir: &Path, to: u64, _say: &dyn Fn(String)) -> Result<()> {
        // the spec's log files under the names the cache uses: the main file ends where the first companion begins
        std::fs::create_dir_all(dir)?;
        let mut files: Vec<(u64, u64, PathBuf)> = vec![];
        for e in std::fs::read_dir(&self.data)?.flatten() {
            let n = e.file_name().to_string_lossy().to_string();
            if let Some(r) = n.strip_prefix("eth-logs-").and_then(|r| r.strip_suffix(".jsonl.gz")) {
                if let Some((a, b)) = r.split_once('-') {
                    if let (Ok(a), Ok(b)) = (a.parse::<u64>(), b.parse::<u64>()) {
                        files.push((a, b, e.path()));
                    }
                }
            }
        }
        files.sort();
        let mut top = FIRST_LOG_BLOCK - 1;
        let main = self.data.join("eth-logs-tdh-20764-20785.jsonl.gz");
        let first = files.first().map(|f| f.0).ok_or_else(|| anyhow!("no eth-logs-<a>-<b> companion files"))?;
        let link = |from: &Path, a: u64, b: u64| -> Result<()> {
            let to = dir.join(format!("logs-{a}-{b}.jsonl.gz"));
            if !to.exists() {
                std::fs::copy(from, &to)?;
            }
            Ok(())
        };
        if cached_logs(dir).1 < first - 1 && !dir.join(format!("logs-{FIRST_LOG_BLOCK}-{}.jsonl.gz", first - 1)).exists() {
            link(&main, FIRST_LOG_BLOCK, first - 1)?;
        }
        top = top.max(first - 1);
        for (a, b, p) in files {
            if a == top + 1 && top < to {
                link(&p, a, b)?;
                top = b;
            }
        }
        if top < to {
            match &self.rpc {
                Some(r) => return r.sync(dir, to, _say),
                None => bail!("the data folder holds Ethereum logs only to block {top}, the day needs {to}"),
            }
        }
        Ok(())
    }
    fn claim_total_max(&self, id: u64, block: u64) -> Result<u32> {
        match (self.claims.get(&(block, id)), &self.rpc) {
            (Some(v), _) => Ok(*v),
            (None, Some(r)) => r.claim_total_max(id, block),
            (None, None) => Ok(0),
        }
    }
}

fn main() -> Result<()> {
    let a: Vec<String> = std::env::args().collect();
    if a.len() < 4 {
        bail!("usage: watcher_replay DATA_DIR WORK_DIR TO_HEIGHT");
    }
    let (data, light, to) = (PathBuf::from(&a[1]), PathBuf::from(&a[2]), a[3].parse::<u64>()?);
    std::fs::create_dir_all(&light)?;
    let seed = replay_seed::install_seed(&light)?;
    let inputs = replay_seed::install_inputs(&light)?;
    let tdh_dirs = vec![light.clone(), light.join("exec"), inputs, PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata/consensus")];
    let work = light.join("replay");
    // RESUME_FROM=<height>: start from a snapshot this harness kept earlier (`<light>/kept/<height>`), as the Watcher does after a restart; default the bundled seed
    let kept = light.join("kept");
    let mut ex = match std::env::var("RESUME_FROM").ok().and_then(|v| v.parse::<u64>().ok()) {
        Some(h) => ExecCheck::open_from_kept_exact(&work, &kept, h, tdh_dirs)?,
        None => ExecCheck::open_from_kept_exact(&work, &seed, replay_seed::HEIGHT, tdh_dirs)?,
    };
    ex.set_kept_dir(Some(kept.clone()));
    let eth = FileEth::open(&data)?;
    let mut applies: Vec<(u64, u32)> = vec![];
    let mut failure_logged = 0usize;
    let mut stop: Option<String> = None;
    let mut pending: Option<Need> = None;
    let t0 = std::time::Instant::now();
    meme_node::execute::for_each_canonical(&data, to, |h, hdr, body| {
        if h <= replay_seed::HEIGHT {
            return Ok(true);
        }
        let header = meme_node::header::parse_header(&hdr)?;
        let root = meme_node::header::block_root(&header);
        if h <= ex.height() {
            return Ok(true);
        }
        if h != ex.height() + 1 {
            stop = Some(format!("block {h} does not follow the executor's height {}", ex.height()));
            return Ok(false);
        }
        if let Ok(b) = meme_node::body::parse_body(&body) {
            for (day, it) in meme_node::execute::daily_items(&b) {
                eprintln!("[watcher_replay] block {h} applies day {day}: rule id {} wallets {} identities {}", hex::encode(&it[14..46]), u32::from_be_bytes(it[126..130].try_into().unwrap()), u32::from_be_bytes(it[130..134].try_into().unwrap()));
                applies.push((h, day));
            }
        }
        // `replay_run`: a block the executor could not run waits; a table that arrived, or a roster its own state can supply, lets it run again
        let mut tries = 0;
        loop {
            ex.on_block(&header, &root, &body);
            if let Some(n) = ex.take_tdh_need() {
                pending = Some(n);
            }
            if !ex.skipping() && ex.halted().is_none() {
                break;
            }
            tries += 1;
            if tries > 3 {
                break;
            }
            let _ = ex.offer_from_state();
            if let Some(n) = pending.take() {
                eprintln!("[watcher_replay] block {h}: the executor needs the TDH list of day {} ({} groups); deriving it", n.day, n.members.len());
                match derive_day(&light, &n, &eth, &|s| eprintln!("[watcher_replay] {s}")) {
                    Ok(line) => eprintln!("[watcher_replay] {line}"),
                    Err(e) => {
                        stop = Some(format!("block {h}: day {} not derived: {e:#}", n.day));
                        return Ok(false);
                    }
                }
            }
            let _ = ex.retry_if_tdh_arrived() || ex.clear_halt_if_data();
            if !ex.take_retry() && ex.halted().is_some() && !ex.clear_halt_if_data() {
                break;
            }
        }
        if ex.failures().len() > failure_logged {
            for f in &ex.failures()[failure_logged..] {
                eprintln!("[watcher_replay] failure at {}: {} {}", f.height, f.kind, f.reason);
            }
            failure_logged = ex.failures().len();
        }
        if ex.skipping() || ex.halted().is_some() {
            stop = Some(format!("stopped at block {h}: {}", ex.halted().unwrap_or("waiting behind a failed block")));
            return Ok(false);
        }
        if let Ok(Some(k)) = ex.keep_snapshot_if_due(&kept) {
            eprintln!("[watcher_replay] kept the state at {k}");
        }
        if h % 5000 == 0 {
            eprintln!("[watcher_replay] block {h} ({:.0}s) runs {:?}", t0.elapsed().as_secs_f64(), ex.matched_runs());
        }
        Ok(true)
    })?;
    println!("executor height {}, matched runs {:?}", ex.height(), ex.matched_runs());
    println!("TdhDailyApply blocks (height, day): {applies:?}");
    println!("verified days stored: {:?}", tdh_fetch::verified_days(&light));
    println!("failures: {}", ex.failures().len());
    println!("{}", stop.unwrap_or_else(|| "reached the end of the data".into()));
    let _ = ETH_DIR;
    Ok(())
}
