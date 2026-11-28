//! Input data for verify mode: raw blocks (JSON lines), optional node-API JSON, validator public keys.
//! The block source is a trait so later modes can read `.seg` files or the network instead.
use crate::hash::*;
use anyhow::{Context, Result};
use serde::Deserialize;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use std::path::Path;

/// A block as stored: signed header (from the network id on) and body bytes.
pub struct RawBlock {
    pub height: u64,
    pub slot: u64,
    pub rule: u32,
    pub header: Vec<u8>,
    pub body: Vec<u8>,
}

pub trait BlockSource {
    fn blocks(&self) -> Result<Vec<RawBlock>>;
}

#[derive(Deserialize)]
struct DumpLine {
    height: u64,
    slot: u64,
    #[serde(default)]
    rule: u32,
    header: String,
    body: String,
}

/// Blocks from a `blocks-dump.txt` JSON-lines file (the spec repo's sample format).
pub struct DumpFile(pub std::path::PathBuf);

impl BlockSource for DumpFile {
    fn blocks(&self) -> Result<Vec<RawBlock>> {
        let txt = std::fs::read_to_string(&self.0).with_context(|| format!("reading {}", self.0.display()))?;
        let mut out = Vec::new();
        for l in txt.lines().filter(|l| !l.trim().is_empty()) {
            let d: DumpLine = serde_json::from_str(l)?;
            out.push(RawBlock { height: d.height, slot: d.slot, rule: d.rule, header: unhex(&d.header)?, body: unhex(&d.body)? });
        }
        out.sort_by_key(|b| b.height);
        Ok(out)
    }
}

/// Public local-API JSON (`{route, body}` lines), keyed by route. Optional cross-check data.
pub struct Api(pub HashMap<String, Value>);

impl Api {
    pub fn load(path: &Path) -> Result<Api> {
        let txt = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        let mut m = HashMap::new();
        for l in txt.lines().filter(|l| !l.trim().is_empty()) {
            let v: Value = serde_json::from_str(l)?;
            let route = v["route"].as_str().unwrap_or_default().to_string();
            let body: Value = serde_json::from_str(v["body"].as_str().unwrap_or("null"))?;
            m.insert(route, body);
        }
        Ok(Api(m))
    }
    pub fn block(&self, height: u64) -> Option<&Value> {
        self.0.get(&format!("/api/v1/chain/block/{height}"))
    }
}

/// key_id (0x hex) -> 48-byte BLS public key.
pub fn load_pubkeys(path: &Path) -> Result<BTreeMap<String, Vec<u8>>> {
    let txt = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let mut m = BTreeMap::new();
    for l in txt.lines().filter(|l| !l.trim().is_empty()) {
        let mut it = l.split_whitespace();
        let (Some(id), Some(pk)) = (it.next(), it.next()) else { continue };
        m.insert(id.to_string(), unhex(pk)?);
    }
    Ok(m)
}
