//! LMD-GHOST with proposer boost (spec/forkchoice.md [BIN]): from the justified root, repeatedly take the viable
//! child with the greatest (subtree weight, block root), root bytes compared big-endian, larger wins.
//! `fork_check` replays that choice at every fork of the real chain from the votes carried in the exported bodies.
use crate::{body::*, data::*, hash::*, header, votes};
use super::{committees, ffg::canonical_roots, Seat};
use anyhow::Result;
use serde::Serialize;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;

/// Head by descent. `children`: block -> children; `weight`: summed latest-vote weight whose head is exactly the block.
pub fn ghost_head(root: B32, children: &HashMap<B32, Vec<B32>>, weight: &HashMap<B32, u128>, viable: &dyn Fn(&B32) -> bool, boost_root: Option<B32>, boost: u128) -> B32 {
    fn sub(b: &B32, ch: &HashMap<B32, Vec<B32>>, w: &HashMap<B32, u128>, br: Option<B32>, bo: u128, memo: &mut HashMap<B32, u128>) -> u128 {
        if let Some(x) = memo.get(b) { return *x }
        let mut s = w.get(b).copied().unwrap_or(0) + if Some(*b) == br { bo } else { 0 };
        for c in ch.get(b).into_iter().flatten() { s += sub(c, ch, w, br, bo, memo) }
        memo.insert(*b, s);
        s
    }
    let mut memo = HashMap::new();
    let mut cur = root;
    loop {
        let best = children.get(&cur).into_iter().flatten().filter(|c| viable(c)).max_by_key(|c| (sub(c, children, weight, boost_root, boost, &mut memo), **c));
        match best { Some(c) => cur = *c, None => return cur }
    }
}

#[derive(Serialize, Default, Debug)]
pub struct ForkReport {
    pub forks: usize,
    /// forks where the chosen child is the canonical one
    pub agree: usize,
    /// forks decided on weight (not a tie of 0 votes on both sides)
    pub decided_by_votes: usize,
    pub agree_decided: usize,
    pub disagree: Vec<String>,
}

/// For every parent with several children in `scan` (a parents-format header scan) whose heights lie in the exported
/// bodies, replay the choice from the votes included in blocks with slot in [fork slot, fork slot + window] (latest
/// message per validator = highest target epoch). `roster`: key_id-sorted active seats; `mixes`: epoch -> RANDAO mix.
pub fn fork_check(scan: &std::path::Path, bodies: &[PathBuf], roster: &[Seat], mixes: &BTreeMap<u64, B32>, window: u64) -> Result<ForkReport> {
    let canon: HashSet<B32> = canonical_roots(scan)?.into_iter().map(|c| c.2).collect();
    // block tree from the scan: root -> (slot, parent)
    let mut info: HashMap<B32, (u64, u64, B32)> = HashMap::new();
    for l in std::fs::read_to_string(scan)?.lines().filter(|l| !l.starts_with('#') && !l.trim().is_empty()) {
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.len() >= 7 { info.insert(unhex32(f[5])?, (f[0].parse()?, f[1].parse()?, unhex32(f[4])?)); }
    }
    let mut kids: HashMap<B32, Vec<B32>> = HashMap::new();
    for (r, (_, _, p)) in &info { kids.entry(*p).or_default().push(*r); }
    let ids: Vec<B32> = roster.iter().map(|s| s.key_id).collect();
    let wmap: HashMap<B32, u128> = roster.iter().map(|s| (s.key_id, if s.active { s.weight as u128 } else { 0 })).collect();
    // all votes of every exported block (canonical or not): (block slot, vote slot, head, target epoch, voters)
    let mut vs: Vec<(u64, u64, B32, u64, Vec<B32>)> = Vec::new();
    let mut have: HashSet<B32> = HashSet::new();
    for p in bodies {
        for b in DumpFile(p.clone()).blocks()? {
            let hdr = header::parse_header(&b.header)?;
            have.insert(header::block_root(&hdr));
            let body = parse_body(&b.body)?;
            for (sid, items) in &body.sections {
                if *sid != SECTION_VOTES { continue }
                for it in items {
                    let v = votes::parse_vote(it)?;
                    let Some(mix) = (v.slot / 8).checked_sub(2).and_then(|e| mixes.get(&e)) else { continue };
                    let cm = committees::construct(&ids, v.slot / 8, mix, &NETWORK_ID);
                    let Some(c) = cm.get((v.slot % 8) as usize).and_then(|x| x.first()) else { continue };
                    let voters: Vec<B32> = c.iter().zip(&v.seats).filter(|(_, m)| **m != 0).map(|(k, _)| *k).collect();
                    vs.push((b.slot, v.slot, v.head, v.tgt_epoch, voters));
                }
            }
        }
    }
    let mut rep = ForkReport::default();
    for (parent, ch) in &kids {
        if ch.len() < 2 || !ch.iter().all(|c| have.contains(c)) || !ch.iter().any(|c| canon.contains(c)) { continue }
        let fork_slot = ch.iter().map(|c| info[c].1).min().unwrap();
        // latest message per voter among votes in blocks with slot in [fork_slot, fork_slot + window]
        let mut latest: HashMap<B32, (u64, u64, B32)> = HashMap::new();
        for (bs, _vs, head, te, voters) in &vs {
            if *bs < fork_slot || *bs > fork_slot + window { continue }
            for k in voters { let e = latest.entry(*k).or_insert((0, 0, *head)); if (*te, *bs) >= (e.0, e.1) { *e = (*te, *bs, *head) } }
        }
        let mut w: HashMap<B32, u128> = HashMap::new();
        for (k, (_, _, head)) in &latest {
            // walk the head up to a child of the fork parent
            let mut cur = *head;
            for _ in 0..64 {
                match info.get(&cur) { Some((_, _, p)) if p == parent => { *w.entry(cur).or_default() += wmap.get(k).copied().unwrap_or(0); break } Some((_, _, p)) => cur = *p, None => break }
            }
        }
        let best = ch.iter().max_by_key(|c| (w.get(*c).copied().unwrap_or(0), **c)).unwrap();
        rep.forks += 1;
        let decided = ch.iter().filter(|c| w.get(*c).copied().unwrap_or(0) > 0).count() > 0;
        let ok = canon.contains(best);
        if ok { rep.agree += 1 } else { rep.disagree.push(format!("parent {} slot {}: chose {} (weights {:?})", hex0x(parent), fork_slot, hex0x(best), ch.iter().map(|c| (canon.contains(c), w.get(c).copied().unwrap_or(0))).collect::<Vec<_>>())) }
        if decided { rep.decided_by_votes += 1; if ok { rep.agree_decided += 1 } }
    }
    Ok(rep)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn b(n: u8) -> B32 { [n; 32] }
    #[test]
    fn tie_break_larger_root_and_boost() {
        let ch = HashMap::from([(b(0), vec![b(1), b(2)])]);
        let w = HashMap::from([(b(1), 5u128), (b(2), 5)]);
        assert_eq!(ghost_head(b(0), &ch, &w, &|_| true, None, 0), b(2));
        let w = HashMap::from([(b(1), 10u128), (b(2), 8)]);
        assert_eq!(ghost_head(b(0), &ch, &w, &|_| true, None, 0), b(1));
        assert_eq!(ghost_head(b(0), &ch, &w, &|_| true, Some(b(2)), 40), b(2));
        assert_eq!(ghost_head(b(0), &ch, &w, &|x| *x != b(1), None, 0), b(2));
    }
    #[test]
    fn subtree_sums_beat_own_votes() {
        let ch = HashMap::from([(b(0), vec![b(1), b(2)]), (b(1), vec![b(3)]), (b(3), vec![b(4)])]);
        let w = HashMap::from([(b(4), 3u128), (b(2), 2)]);
        assert_eq!(ghost_head(b(0), &ch, &w, &|_| true, None, 0), b(4));
    }
}
