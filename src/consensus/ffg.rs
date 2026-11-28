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
    pub active_total: u64,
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
        let wa: BTreeMap<B32, u64> = ros.iter().map(|s| (s.key_id, if s.active { s.weight } else { 0 })).collect();
        let active_total: u64 = wa.values().sum();
        let mut sorted: Vec<B32> = ros.iter().map(|s| s.key_id).collect();
        sorted.sort();
        let mut bytes = vec![0u8; sorted.len().div_ceil(8)];
        for k in voters.keys() { if let Ok(ix) = sorted.binary_search(k) { bytes[ix / 8] |= 1 << (ix % 8); } }
        let bm = hex0x(&bytes)[2..].to_string();
        let weight: u64 = voters.keys().map(|k| w.get(k).copied().unwrap_or(0)).sum();
        let lag = |l: u64| -> u64 { voters.iter().filter(|(_, inc)| **inc <= e * 8 + 7 + l).map(|(k, _)| wa.get(k).copied().unwrap_or(0)).sum() };
        let weight_lag = [lag(0), lag(1), lag(2), lag(3), lag(4), lag(5), lag(6), lag(7), lag(8)];
        out.push(EpochTally { epoch: e, votes: n, voters: voters.len(), weight, total, active_total, ratio: weight as f64 / total as f64, justified: 3 * weight as u128 > 2 * total as u128, wrong_target: wrong, bitmap: bm, weight_lag });
    }
    let _ = roster::parse_ce;
    Ok(out)
}

/// One stored version of the 0c1a Finality record (layout decoded from the state-store copy).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Record {
    pub bits: u8,
    pub prev_justified: (u64, B32),
    pub cur_justified: (u64, B32),
    pub finalized: (u64, B32),
    /// weight tallied for the previous epoch (A) and the running tally of the current epoch (B)
    pub a: u64,
    pub b: u64,
    /// epoch counter Y; the epoch being finished is T = Y + 7
    pub y: u64,
}

/// Parse the value hex (`0c1a0001` + 145 bytes).
pub fn parse_record(hexs: &str) -> Result<Record> {
    let v = unhex(hexs)?;
    if v.len() != 149 || v[..4] != [0x0c, 0x1a, 0, 1] { return Err(anyhow!("not a 0c1a record")) }
    let b = &v[4..];
    let cp = |o: usize| -> Result<(u64, B32)> { Ok((be(&b[o..o + 8]) as u64, b[o + 8..o + 40].try_into()?)) };
    Ok(Record { bits: b[0], prev_justified: cp(1)?, cur_justified: cp(41)?, finalized: cp(81)?, a: be(&b[121..129]) as u64, b: be(&b[129..137]) as u64, y: be(&b[137..145]) as u64 })
}

/// All versions in file order (lines holding a 298-hex-char `0c1a0001...` value).
pub fn load_records(path: &Path) -> Result<Vec<Record>> {
    let txt = std::fs::read_to_string(path)?;
    Ok(txt.lines().filter(|l| !l.starts_with('#')).filter_map(|l| l.split_whitespace().find(|x| x.len() == 298 && x.starts_with("0c1a0001"))).filter_map(|h| parse_record(h).ok()).collect())
}

/// Result of replaying the finality step over the vote tallies and comparing with stored records.
#[derive(Serialize)]
pub struct Replay {
    pub steps: usize,
    pub matched: usize,
    pub mismatches: Vec<String>,
    /// (T, state after the step equals the stored record)
    pub results: Vec<(u64, bool)>,
    pub versions_checked: usize,
    pub versions_consistent: usize,
    /// (T, justified epoch, finalized epoch, bits) after each step
    pub timeline: Vec<(u64, u64, u64, u8)>,
}

/// One finality step at the end of epoch `t`: prev_pass = 3A > 2X, cur_pass = 3B > 2X,
/// bits = (bits << 1) & 0xe, new previous_justified = old current_justified, then the four FFG rules.
pub fn step(old: &Record, t: u64, a: u64, b: u64, x: u64, cp: &dyn Fn(u64) -> B32) -> Record {
    use super::finality::{finalize, Checkpoint, Finality};
    let mut bits = (old.bits << 1) & 0xe;
    let mk = |e: u64, r: B32| Checkpoint { epoch: e, root: r };
    let mut cj = old.cur_justified;
    if 3 * a as u128 > 2 * x as u128 { cj = (t - 1, cp(t - 1)); bits |= 2; }
    if 3 * b as u128 > 2 * x as u128 { cj = (t, cp(t)); bits |= 1; }
    let oldf = Finality { prev_justified: mk(old.prev_justified.0, old.prev_justified.1), cur_justified: mk(old.cur_justified.0, old.cur_justified.1), finalized: mk(old.finalized.0, old.finalized.1), bits: old.bits };
    // the rules read the OLD previous/current justified and the NEW bits
    let (_, fin) = finalize(&oldf, bits, t);
    Record { bits, prev_justified: old.cur_justified, cur_justified: cj, finalized: (fin.epoch, fin.root), a: 0, b: 0, y: t - 6 }
}

pub fn replay(tallies: &[EpochTally], canon: &[(u64, u64, B32)], records: &[Record]) -> Replay {
    let by_t: BTreeMap<u64, &EpochTally> = tallies.iter().map(|t| (t.epoch, t)).collect();
    let cp = |e: u64| checkpoint_root(canon, e, true).unwrap_or([0; 32]);
    // first stored version of each Y group = state after the step that ends epoch Y + 6
    let mut first: BTreeMap<u64, &Record> = BTreeMap::new();
    for r in records { first.entry(r.y).or_insert(r); }
    let mut out = Replay { steps: 0, matched: 0, mismatches: vec![], results: vec![], versions_checked: 0, versions_consistent: 0, timeline: vec![] };
    let Some((&y0, r0)) = first.iter().next() else { return out };
    let mut state = (*r0).clone();
    let mut t = y0 + 7;
    while let (Some(next), Some(tb), Some(ta)) = (first.get(&(t - 6)), by_t.get(&t), by_t.get(&(t - 1))) {
        let x = ta.active_total as u64;
        let new = step(&state, t, ta.weight_lag[8], tb.weight_lag[0], x, &cp);
        out.steps += 1;
        let same = |a: &Record, b: &Record| a.bits == b.bits && a.prev_justified.0 == b.prev_justified.0 && a.cur_justified.0 == b.cur_justified.0 && a.finalized.0 == b.finalized.0;
        out.results.push((t, same(&new, next)));
        if same(&new, next) { out.matched += 1 } else { out.mismatches.push(format!("T={t}: got pj {} cj {} fin {} bits {:04b}; stored pj {} cj {} fin {} bits {:04b}", new.prev_justified.0, new.cur_justified.0, new.finalized.0, new.bits, next.prev_justified.0, next.cur_justified.0, next.finalized.0, next.bits)) }
        out.timeline.push((t, new.cur_justified.0, new.finalized.0, new.bits));
        state = (*next).clone(); // continue from the stored state so one miss does not cascade
        t += 1;
    }
    // A and B stored values against the tallies (B at its last version of each Y, A at the first version of Y)
    let mut lastb: BTreeMap<u64, u64> = BTreeMap::new();
    for r in records { lastb.insert(r.y, r.b); }
    for (y, b) in &lastb {
        if let Some(tb) = by_t.get(&(y + 7)) { out.versions_checked += 1; if tb.weight_lag[0] == *b { out.versions_consistent += 1 } }
    }
    out
}

/// Compact tally fixture: `epoch lag0 lag8 active_total` per line (active weight with inclusion by the end of the epoch
/// and by the end of the next one).
pub fn tallies_to_text(t: &[EpochTally]) -> String {
    let mut s = String::from("# epoch weight_by_end_of_epoch weight_by_end_of_next_epoch active_total (active-key weights of distinct committee voters)\n");
    for x in t { s += &format!("{} {} {} {}\n", x.epoch, x.weight_lag[0], x.weight_lag[8], x.active_total); }
    s
}

pub fn tallies_from_text(txt: &str) -> Vec<EpochTally> {
    txt.lines().filter(|l| !l.starts_with('#') && !l.trim().is_empty()).filter_map(|l| {
        let f: Vec<u64> = l.split_whitespace().filter_map(|x| x.parse().ok()).collect();
        (f.len() == 4).then(|| { let mut w = [0u64; 9]; w[0] = f[1]; w[8] = f[2]; EpochTally { epoch: f[0], votes: 0, voters: 0, weight: 0, total: f[3], active_total: f[3], ratio: 0.0, justified: false, wrong_target: 0, bitmap: String::new(), weight_lag: w } })
    }).collect()
}

pub const BUNDLED_RECORDS: &str = include_str!("../../testdata/consensus/finality-records-all.txt");
pub const BUNDLED_TALLIES: &str = include_str!("../../testdata/consensus/tallies-4822-5211.txt");

/// Replay of the bundled fixtures (no bodies needed).
pub fn replay_bundled() -> Replay {
    let recs: Vec<Record> = BUNDLED_RECORDS.lines().filter(|l| !l.starts_with('#')).filter_map(|l| l.split_whitespace().find(|x| x.len() == 298 && x.starts_with("0c1a0001"))).filter_map(|h| parse_record(h).ok()).collect();
    replay(&tallies_from_text(BUNDLED_TALLIES), &[], &recs)
}
