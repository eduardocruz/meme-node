//! Loader for the Mac header scan (`headers-all.txt` in the spec repo): one line per header,
//! `height slot rule key_id(f6) randao_reveal(f7) file offset`, `#` comment lines.
//! Forks produce several rows for one height; `Fork` picks which one the chain uses until a canonical list exists.
use crate::hash::*;
use anyhow::{bail, Context, Result};
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Clone, Debug)]
pub struct Light {
    /// Order of appearance among the rows with this height in the scan (0 = first).
    pub row: usize,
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

/// Parents format (`headers-all-parents.txt`): `height slot rule key_id parent block_root [state_root] reveal ...`.
/// The canonical chain is the ancestors of the tip (highest height, latest slot), followed by parent links; this needs
/// no fork oracle. Returns the chain in height order and the number of off-chain rows.
pub fn load_parents(path: &Path) -> Result<(Vec<Light>, usize)> {
    let g = load_graph(path)?;
    let dropped = g.by_root.len() - g.chain.len();
    Ok((g.chain, dropped))
}

/// Every header of the parents file (forks included) by block root, plus the canonical chain (tip back to genesis).
pub struct Graph {
    pub by_root: std::collections::HashMap<B32, (Light, B32)>,
    pub chain: Vec<Light>,
    /// Block roots of `chain`, by height.
    pub chain_roots: Vec<B32>,
}

pub fn load_graph(path: &Path) -> Result<Graph> {
    let txt = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let mut by_root: std::collections::HashMap<B32, (Light, B32)> = std::collections::HashMap::new();
    for l in txt.lines().filter(|l| !l.starts_with('#') && !l.trim().is_empty()) {
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.len() < 7 {
            bail!("bad parents line: {l}");
        }
        // reveal is the first 192-hex-char field after the roots (column 7 or 8 depending on the state_root column)
        let reveal_s = f.iter().skip(5).find(|x| x.len() == 192).ok_or_else(|| anyhow::anyhow!("no reveal in line"))?;
        let row = Light { row: 0, height: f[0].parse()?, slot: f[1].parse()?, rule: f[2].parse()?, proposer: unhex32(f[3])?, reveal: unhex(reveal_s)?.try_into().map_err(|_| anyhow::anyhow!("reveal not 96 bytes"))? };
        by_root.insert(unhex32(f[5])?, (row, unhex32(f[4])?));
    }
    let tip = by_root.iter().max_by_key(|(_, (r, _))| (r.height, r.slot)).map(|(k, _)| *k).ok_or_else(|| anyhow::anyhow!("empty scan"))?;
    let mut chain = Vec::new();
    let mut roots = Vec::new();
    let mut k = tip;
    while let Some((row, parent)) = by_root.get(&k) {
        chain.push(row.clone());
        roots.push(k);
        k = *parent;
    }
    chain.reverse();
    roots.reverse();
    for (i, r) in chain.iter().enumerate() {
        if r.height != i as u64 {
            bail!("canonical chain is not contiguous at index {i} (height {})", r.height);
        }
    }
    Ok(Graph { by_root, chain, chain_roots: roots })
}

/// Pick the loader from the file's columns: the parents format has a 64-hex parent in column 5.
pub fn load_auto(path: &Path, canonical: &BTreeMap<u64, (u64, B32)>, oracle: &BTreeMap<u64, usize>) -> Result<(Vec<Light>, usize)> {
    let txt = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let parents = txt.lines().find(|l| !l.starts_with('#') && !l.trim().is_empty()).is_some_and(|l| l.split_whitespace().nth(4).is_some_and(|c| c.len() == 64));
    if parents { load_parents(path) } else { load(path, canonical, oracle) }
}

/// `canonical-forks-oracle.txt`: `height row_index slot` per forked height, chosen by matching the real stored
/// RANDAO mix transitions (epochs 2648 to 5160). Returns height -> row index.
pub fn load_oracle(path: &Path) -> Result<BTreeMap<u64, usize>> {
    let txt = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let mut m = BTreeMap::new();
    for l in txt.lines().filter(|l| !l.starts_with('#') && !l.trim().is_empty()) {
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.len() < 2 {
            bail!("bad oracle line: {l}");
        }
        m.insert(f[0].parse()?, f[1].parse()?);
    }
    Ok(m)
}

/// Resolve forks: the `oracle` row wins where it lists the height; otherwise as the spec tool does (verify_proposer.py): walk from the tip back; at each height keep rows
/// whose slot is below the next block's slot, then the highest slot, then the `canonical` proposer on ties.
/// Returns the chain in height order and the number of discarded sibling rows.
pub fn load(path: &Path, canonical: &BTreeMap<u64, (u64, B32)>, oracle: &BTreeMap<u64, usize>) -> Result<(Vec<Light>, usize)> {
    let txt = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let mut rows: BTreeMap<u64, Vec<Light>> = BTreeMap::new();
    for l in txt.lines().filter(|l| !l.starts_with('#') && !l.trim().is_empty()) {
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.len() < 5 {
            bail!("bad scan line: {l}");
        }
        let row = Light { row: 0, height: f[0].parse()?, slot: f[1].parse()?, rule: f[2].parse()?, proposer: unhex32(f[3])?, reveal: unhex(f[4])?.try_into().map_err(|_| anyhow::anyhow!("reveal not 96 bytes"))? };
        let v = rows.entry(row.height).or_default();
        let mut row = row;
        row.row = v.len();
        v.push(row);
    }
    let total: usize = rows.values().map(|v| v.len()).sum();
    let mut chain: Vec<Light> = Vec::with_capacity(rows.len());
    let mut next_slot: Option<u64> = None;
    for (h, c) in rows.iter().rev() {
        let mut c: Vec<&Light> = c.iter().collect();
        if let Some(r) = oracle.get(h).and_then(|i| c.get(*i).copied()) {
            next_slot = Some(r.slot);
            chain.push(r.clone());
            continue;
        }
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
