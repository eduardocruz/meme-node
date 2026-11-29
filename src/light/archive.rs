//! Reads the archived chain (the spec repo's `spec/data`: `canonical-chain.txt` and `bodies-all/*.txt.gz`) as gossip-form
//! block messages, canonical chain only, in height order. Test and benchmark support (the loopback archive peer, the
//! replay test); the watcher itself never reads it.
use crate::follower::blocks::BlockMessage;
use crate::hash::*;
use anyhow::{anyhow, Result};
use std::collections::HashSet;
use std::io::Read;
use std::path::Path;

/// Call `f(height, raw_block)` for every canonical block in height order. Returns the number of blocks.
pub fn for_each_canonical(data: &Path, f: impl FnMut(u64, Vec<u8>) -> Result<()>) -> Result<u64> {
    for_each_canonical_until(data, u64::MAX, f)
}

/// Like `for_each_canonical` but stops before height `until` (and does not read later files).
pub fn for_each_canonical_until(data: &Path, until: u64, mut f: impl FnMut(u64, Vec<u8>) -> Result<()>) -> Result<u64> {
    let canon: HashSet<B32> = std::fs::read_to_string(data.join("canonical-chain.txt"))?
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .filter_map(|l| unhex32(l.split_whitespace().nth(2)?).ok())
        .collect();
    let mut files: Vec<_> = std::fs::read_dir(data.join("bodies-all"))?.filter_map(|e| e.ok()).map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x == "gz")).collect();
    files.sort_by_key(|p| p.file_name().and_then(|n| n.to_str()).and_then(|n| n.strip_prefix("bodies-")?.split('-').next()?.parse::<u64>().ok()).unwrap_or(0));
    let mut n = 0;
    for p in files {
        if p.file_name().and_then(|n| n.to_str()).and_then(|n| n.strip_prefix("bodies-")?.split('-').next()?.parse::<u64>().ok()).unwrap_or(0) >= until {
            break;
        }
        let mut s = String::new();
        flate2::read::GzDecoder::new(std::fs::File::open(&p)?).read_to_string(&mut s)?;
        let mut rows: Vec<(u64, Vec<u8>)> = Vec::new();
        for l in s.lines().filter(|l| l.starts_with('{')) {
            let j: serde_json::Value = serde_json::from_str(l)?;
            let (Some(hd), Some(bd), Some(bl), Some(h)) = (j["header"].as_str(), j["body"].as_str(), j["body_len"].as_u64(), j["height"].as_u64()) else { continue };
            let root = unhex32(j["root"].as_str().unwrap_or(""))?;
            if !canon.contains(&root) {
                continue;
            }
            let body = unhex(bd)?;
            let raw = BlockMessage::encode(&unhex(hd)?, body.get(..(bl as usize).saturating_sub(2)).ok_or_else(|| anyhow!("short body at {h}"))?);
            rows.push((h, raw));
        }
        rows.sort_by_key(|r| r.0);
        for (h, raw) in rows {
            if h >= until {
                return Ok(n);
            }
            f(h, raw)?;
            n += 1;
        }
    }
    Ok(n)
}
