//! Loader for the Mac header scan (`headers-all.txt` in the spec repo): one line per header,
//! `height slot rule key_id(f6) randao_reveal(f7) file offset`, `#` comment lines.
//! Forks produce several rows for one height; `Fork` picks which one the chain uses until a canonical list exists.
use crate::hash::*;
use anyhow::{bail, Context, Result};
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Clone, Debug)]
pub struct Light {
    pub height: u64,
    pub slot: u64,
    pub rule: u32,
    pub proposer: B32,
    pub reveal: [u8; 96],
}

/// `canonical-forks.txt`: `height slot proposer_key block_root` per forked height. Returns height -> (slot, proposer).
pub fn load_canonical(path: &Path) -> Result<BTreeMap<u64, (u64, B32)>> {
    let txt = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let mut m = BTreeMap::new();
    for l in txt.lines().filter(|l| !l.starts_with('#') && !l.trim().is_empty()) {
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.len() < 3 {
            bail!("bad canonical line: {l}");
        }
        m.insert(f[0].parse()?, (f[1].parse()?, unhex32(f[2])?));
    }
    Ok(m)
}

/// Resolve forks as the spec tool does (tools/verify_proposer.py): walk from the tip back; at each height keep rows
/// whose slot is below the next block's slot, then the highest slot, then the `canonical` proposer on ties.
/// Returns the chain in height order and the number of discarded sibling rows.
pub fn load(path: &Path, canonical: &BTreeMap<u64, (u64, B32)>) -> Result<(Vec<Light>, usize)> {
    let txt = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let mut rows: BTreeMap<u64, Vec<Light>> = BTreeMap::new();
    for l in txt.lines().filter(|l| !l.starts_with('#') && !l.trim().is_empty()) {
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.len() < 5 {
            bail!("bad scan line: {l}");
        }
        let row = Light { height: f[0].parse()?, slot: f[1].parse()?, rule: f[2].parse()?, proposer: unhex32(f[3])?, reveal: unhex(f[4])?.try_into().map_err(|_| anyhow::anyhow!("reveal not 96 bytes"))? };
        rows.entry(row.height).or_default().push(row);
    }
    let total: usize = rows.values().map(|v| v.len()).sum();
    let mut chain: Vec<Light> = Vec::with_capacity(rows.len());
    let mut next_slot: Option<u64> = None;
    for (h, c) in rows.iter().rev() {
        let mut c: Vec<&Light> = c.iter().collect();
        if let Some(ns) = next_slot {
            let below: Vec<&Light> = c.iter().copied().filter(|r| r.slot < ns).collect();
            if !below.is_empty() {
                c = below;
            }
        }
        if c.len() > 1 {
            let m = c.iter().map(|r| r.slot).max().unwrap();
            c.retain(|r| r.slot == m);
        }
        if c.len() > 1 {
            if let Some((_, p)) = canonical.get(h) {
                let pick: Vec<&Light> = c.iter().copied().filter(|r| &r.proposer == p).collect();
                if !pick.is_empty() {
                    c = pick;
                }
            }
        }
        next_slot = Some(c[0].slot);
        chain.push(c[0].clone());
    }
    chain.reverse();
    let dropped = total - chain.len();
    Ok((chain, dropped))
}

/// First slot of cycle day `day` (30 s slots, genesis at unix 1794571200 [derived from API block times]).
pub fn day_first_slot(day: u64) -> u64 {
    (day * 86400).saturating_sub(1_794_571_200) / 30
}
