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

/// Blocks read straight from `.seg` files under a chain folder (read-only scan; same recognition rule as the spec's
/// `dump_bodies.py`: network id preceded by `41010001`, plausible rule, a body length that fits). Fork siblings are all
/// returned, deduplicated by block root; the optional range limits heights.
pub struct SegDir {
    pub dir: std::path::PathBuf,
    pub range: Option<(u64, u64)>,
}

fn collect_segs(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) -> Result<()> {
    for e in std::fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))? {
        let p = e?.path();
        if p.is_dir() {
            collect_segs(&p, out)?;
        } else if p.extension().is_some_and(|x| x == "seg") {
            out.push(p);
        }
    }
    Ok(())
}

impl BlockSource for SegDir {
    fn blocks(&self) -> Result<Vec<RawBlock>> {
        let mut files = Vec::new();
        collect_segs(&self.dir, &mut files)?;
        files.sort();
        let net = NETWORK_ID;
        let u = |b: &[u8]| be(b) as u64;
        let mut seen = std::collections::HashSet::new();
        let mut out = Vec::new();
        for f in files {
            let d = std::fs::read(&f).with_context(|| format!("reading {}", f.display()))?;
            let mut i = 4;
            while i + 318 <= d.len() {
                let Some(off) = d[i..].iter().position(|b| *b == net[0]) else { break };
                i += off;
                if i + 318 > d.len() { break }
                if d[i..i + 32] == net && d[i - 4..i] == [0x41, 0x01, 0x00, 0x01] {
                    let (rule, slot, h) = (u(&d[i + 32..i + 36]) as u32, u(&d[i + 36..i + 44]), u(&d[i + 44..i + 52]));
                    let in_range = self.range.is_none_or(|(a, b)| a <= h && h <= b);
                    if (1..=50).contains(&rule) && in_range {
                        let (n, bl) = (u(&d[i + 314..i + 318]) as usize, u(&d[i + 308..i + 312]) as usize);
                        let end = i + 318 + 25 * n + 96;
                        if end + 2 + bl <= d.len() {
                            let header = d[i..end].to_vec();
                            if let Ok(hdr) = crate::header::parse_header(&header) {
                                if seen.insert(crate::header::block_root(&hdr)) {
                                    out.push(RawBlock { height: h, slot, rule, header, body: d[end + 2..end + 2 + bl].to_vec() });
                                }
                            }
                        }
                    }
                }
                i += 1;
            }
        }
        out.sort_by_key(|b| (b.height, b.slot));
        Ok(out)
    }
}
