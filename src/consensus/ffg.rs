//! Finality tracking over real vote bodies: per target epoch, the weight of distinct committee members whose
//! included votes name the canonical checkpoint (FINALITY.md; the tally semantics are what this measures).
use super::{committee, committees, roster};
use crate::{body::parse_body, data::{BlockSource, DumpFile}, hash::*, header, votes};
use anyhow::{anyhow, Result};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;

/// Canonical (height, slot, root) from a parents-format scan: ancestors of the tip.
pub fn canonical_roots(path: &Path) -> Result<Vec<(u64, u64, B32)>> {
    let txt = std::fs::read_to_string(path)?;
    let mut m: HashMap<B32, (u64, u64, B32)> = HashMap::new();
    for l in txt.lines().filter(|l| !l.starts_with('#') && !l.trim().is_empty()) {
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.len() < 7 { continue }
        m.insert(unhex32(f[5])?, (f[0].parse()?, f[1].parse()?, unhex32(f[4])?));
    }
    let mut k = *m.iter().max_by_key(|(_, v)| (v.0, v.1)).map(|(k, _)| k).ok_or_else(|| anyhow!("empty scan"))?;
    let mut out = Vec::new();
    while let Some((h, s, p)) = m.get(&k) {
        out.push((*h, *s, k));
        k = *p;
    }
    out.reverse();
    Ok(out)
}

#[derive(Serialize, Clone, Debug)]
pub struct EpochTally {
    pub epoch: u64,
    pub votes: usize,
    pub voters: usize,
    /// weight of distinct voters whose vote names the canonical target checkpoint
    pub weight: u64,
    pub total: u64,
    pub ratio: f64,
    pub justified: bool,
    pub wrong_target: usize,
    /// voters as a bit vector over the key_id-sorted roster (bit i of byte i/8 is `1 << (i % 8)`), hex
    pub bitmap: String,
    /// weight counting only votes included in a block of epoch <= target + lag, for lag 0, 1, 2
    pub weight_lag: [u64; 9],
}

pub struct Inputs<'a> {
    pub bodies: &'a [std::path::PathBuf],
    pub canon: &'a [(u64, u64, B32)],
    pub rosters: &'a BTreeMap<u32, Vec<super::Seat>>,
    pub mixes: &'a BTreeMap<u64, B32>,
    /// true: checkpoint of epoch E is the last canonical block with slot <= 8E; false: slot < 8E.
    pub inclusive: bool,
}

fn checkpoint_root(canon: &[(u64, u64, B32)], e: u64, inclusive: bool) -> Option<B32> {
    let first = e * 8;
    let i = canon.partition_point(|(_, s, _)| if inclusive { *s <= first } else { *s < first });
    i.checked_sub(1).map(|i| canon[i].2)
}

pub fn tally(i: &Inputs) -> Result<Vec<EpochTally>> {
    let canon_set: BTreeSet<B32> = i.canon.iter().map(|c| c.2).collect();
    let mut per: BTreeMap<u64, (usize, BTreeMap<B32, u64>, usize)> = BTreeMap::new();
    let mut srcs: BTreeMap<(u64, u64), BTreeSet<B32>> = BTreeMap::new();
    let mut seen_votes: BTreeSet<(u64, u64, B32)> = BTreeSet::new();
    for p in i.bodies {
        for b in (DumpFile(p.clone())).blocks()? {
            let hdr = header::parse_header(&b.header)?;
            if !canon_set.contains(&header::block_root(&hdr)) { continue }
            let body = parse_body(&b.body)?;
            for (sid, items) in &body.sections {
                if *sid != crate::body::SECTION_VOTES { continue }
                for it in items {
                    let v = votes::parse_vote(it)?;
                    let day = super::model::day_of_slot(v.slot) as u32;
                    let Some(ros) = i.rosters.range(..=day).next_back().map(|x| x.1) else { continue };
                    let ids: Vec<B32> = ros.iter().map(|s| s.key_id).collect();
                    let Some(mix) = (v.slot / 8).checked_sub(2).and_then(|e| i.mixes.get(&e)) else { continue };
                    let cm = committees::construct(&ids, v.slot / 8, mix, &NETWORK_ID);
                    let Some(c) = cm.get((v.slot % 8) as usize).and_then(|x| x.first()) else { continue };
                    let e = per.entry(v.tgt_epoch).or_default();
                    e.0 += 1;
                    if Some(v.tgt_root) != checkpoint_root(i.canon, v.tgt_epoch, i.inclusive) { e.2 += 1; continue }
                    for (k, m) in c.iter().zip(&v.seats) {
                        if *m != 0 && seen_votes.insert((v.tgt_epoch, v.slot, *k)) { srcs.entry((v.tgt_epoch, v.src_epoch)).or_default().insert(*k); let inc = b.slot; let x = e.1.entry(*k).or_insert(inc); if inc < *x { *x = inc } }
                    }
                }
            }
        }
    }
    if std::env::var("FFG_SRC").is_ok() {
        let ros = i.rosters.values().next_back().unwrap();
        let w: BTreeMap<B32, u64> = ros.iter().map(|s| (s.key_id, s.weight)).collect();
        for ((t, sr), ks) in &srcs { eprintln!("src {t} {sr} {} {}", ks.len(), ks.iter().map(|k| w.get(k).copied().unwrap_or(0)).sum::<u64>()); }
    }
    let _ = committee::BUNDLED_MIXES;
    let mut out = Vec::new();
    for (e, (n, voters, wrong)) in per {
        let day = super::model::day_of_slot(e * 8) as u32;
        let Some(ros) = i.rosters.range(..=day).next_back().map(|x| x.1) else { continue };
        let w: BTreeMap<B32, u64> = ros.iter().map(|s| (s.key_id, if std::env::var("FFG_ACTIVE").is_ok() && !s.active { 0 } else { s.weight })).collect();
        let total: u64 = ros.iter().map(|s| s.weight).sum();
        let mut sorted: Vec<B32> = ros.iter().map(|s| s.key_id).collect();
        sorted.sort();
        let mut bytes = vec![0u8; sorted.len().div_ceil(8)];
        for k in voters.keys() { if let Ok(ix) = sorted.binary_search(k) { bytes[ix / 8] |= 1 << (ix % 8); } }
        let bm = hex0x(&bytes)[2..].to_string();
        let weight: u64 = voters.keys().map(|k| w.get(k).copied().unwrap_or(0)).sum();
        let lag = |l: u64| -> u64 { voters.iter().filter(|(_, inc)| **inc <= e * 8 + 7 + l).map(|(k, _)| w.get(k).copied().unwrap_or(0)).sum() };
        let weight_lag = [lag(0), lag(1), lag(2), lag(3), lag(4), lag(5), lag(6), lag(7), lag(8)];
        out.push(EpochTally { epoch: e, votes: n, voters: voters.len(), weight, total, ratio: weight as f64 / total as f64, justified: 3 * weight as u128 > 2 * total as u128, wrong_target: wrong, bitmap: bm, weight_lag });
    }
    let _ = roster::parse_ce;
    Ok(out)
}
