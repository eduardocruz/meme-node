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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fork {
    First,
    Last,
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

/// Rows at a forked height are resolved with `canonical` (matching slot and proposer) when it lists the height,
/// otherwise by `fork`.
pub fn load(path: &Path, fork: Fork, canonical: &BTreeMap<u64, (u64, B32)>) -> Result<(Vec<Light>, usize)> {
    let txt = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let mut by_h: BTreeMap<u64, Light> = BTreeMap::new();
    let mut dups = 0;
    for l in txt.lines().filter(|l| !l.starts_with('#') && !l.trim().is_empty()) {
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.len() < 5 {
            bail!("bad scan line: {l}");
        }
        let row = Light { height: f[0].parse()?, slot: f[1].parse()?, rule: f[2].parse()?, proposer: unhex32(f[3])?, reveal: unhex(f[4])?.try_into().map_err(|_| anyhow::anyhow!("reveal not 96 bytes"))? };
        if let Some(prev) = by_h.get(&row.height) {
            dups += 1;
            let keep_new = match canonical.get(&row.height) {
                Some((slot, prop)) => (row.slot, row.proposer) == (*slot, *prop) && (prev.slot, prev.proposer) != (*slot, *prop),
                None => fork == Fork::Last,
            };
            if !keep_new {
                continue;
            }
        }
        by_h.insert(row.height, row);
    }
    Ok((by_h.into_values().collect(), dups))
}

/// First slot of cycle day `day` (30 s slots, genesis at unix 1794571200 [derived from API block times]).
pub fn day_first_slot(day: u64) -> u64 {
    (day * 86400).saturating_sub(1_794_571_200) / 30
}
