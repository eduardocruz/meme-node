//! R5: forward prediction past the last state commit (spec `tools/forward_tail.py`, VERIFIER R5).
//!
//! The real state after commit 38240 is rebuilt by replaying the snapshot and the commit log. From there no real write is used: for
//! every canonical block 38241..=LAST the vote-driven writes of STATE-TRANSITION V1/V2/V4 are predicted from the block bodies alone
//! (RANDAO mix fold, 0c18 checkpoints, 0c19 participation bits, the credit rule, the 0c12 `t_last` touch, the section-4 grant effect on
//! 0c12). The day-20785 roster is built from the state at the 22:00 fix commit (37601), the committees from it and the mix chain.
//! The result is compared with the real records of six families at commit 38438 (`state-snap-38438-families.txt`): 0c12 `t_last` and
//! grants, and the unchanged families 0001 0902 0904 0c16 0c17. Every valid vote aggregate is also BLS-verified against the rebuilt
//! committees (the python tool samples 12).
use crate::body::Body;
use crate::consensus::committees::construct;
use crate::hash::*;
use crate::header::{randao_next_mix, Header};
use crate::state_predict::derive_roster_next;
use crate::votes::{parse_vote, vote_msg};
use anyhow::{anyhow, bail, ensure, Result};
use std::collections::{BTreeMap, HashMap};
use std::path::Path;

const GM: u64 = 1_794_571_200_000;
const DAY: u64 = 86_400_000;

#[derive(Default, Debug, serde::Serialize)]
pub struct Report {
    pub first_height: u64,
    pub last_height: u64,
    pub tail_blocks: usize,
    pub vote_items: u64,
    pub vote_items_valid_target: u64,
    pub credits: u64,
    pub seat_repeats: u64,
    pub seats_burned_invalid_target: u64,
    pub roster_n: usize,
    pub tlast_ok: u64,
    pub tlast_total: u64,
    pub grant_ok: u64,
    pub grant_total: u64,
    pub other_0c12_ok: u64,
    pub other_0c12_total: u64,
    pub unchanged: BTreeMap<String, (u64, u64)>,
    pub bls_ok: u64,
    pub bls_total: u64,
    pub mismatches: Vec<(String, u64, u64)>,
}

impl Report {
    /// (passed, total) over: t_last, grants, 0c12 other fields, every unchanged record, BLS aggregates.
    pub fn counts(&self) -> (u64, u64) {
        let (mut p, mut t) = (self.tlast_ok + self.grant_ok + self.other_0c12_ok + self.bls_ok, self.tlast_total + self.grant_total + self.other_0c12_total + self.bls_total);
        for (a, b) in self.unchanged.values() {
            p += a;
            t += b;
        }
        (p, t)
    }
}

type Rec = BTreeMap<Vec<u8>, Vec<u8>>;

fn apply(rec: &mut Rec, c: &serde_json::Value) -> Result<()> {
    for op in c["ops"].as_array().ok_or_else(|| anyhow!("no ops"))? {
        let key = hex::decode(op[0].as_str().ok_or_else(|| anyhow!("op key"))?)?;
        if op[1] == "put" {
            rec.insert(key, hex::decode(op[2].as_str().ok_or_else(|| anyhow!("op value"))?)?);
        } else {
            rec.remove(&key);
        }
    }
    Ok(())
}

/// `chain`: the canonical chain with heights `first-1 ..= tip` (first-1 supplies the parent root and slot), each with its header, block
/// root and body (None for a header-only row). `dir` holds the state fixtures. `last` = the commit height of the real families file.
pub fn check(chain: &[(u64, &Header, B32, Option<&Body>)], dir: &Path, last: u64, families_file: &Path) -> Result<Report> {
    ensure!(chain.len() >= 2, "no tail chain");
    let lo = chain[0].0 + 1;
    for (i, c) in chain.iter().enumerate() {
        ensure!(c.0 == lo - 1 + i as u64, "canonical chain has a gap at {}", c.0);
        ensure!(i == 0 || c.3.is_some(), "tail block {} has no body", c.0);
    }
    let (mut st, commits) = crate::state::load_snapshot_and_commits(dir)?;
    let mut rep = Report { first_height: lo, last_height: last, ..Default::default() };
    let mut ros: Option<Vec<(B32, [u8; 20])>> = None;
    let mut last_seq = 0;
    for c in &commits {
        apply(&mut st, c)?;
        let seq = c["seq"].as_u64().ok_or_else(|| anyhow!("no seq"))?;
        last_seq = seq;
        if seq == 37601 {
            // roster of day 20785 from the state at the 22:00 fix commit (STATE-TRANSITION V0)
            let (ids, _) = derive_roster_next(&st, &[], 0);
            let mut v = vec![];
            for id in ids {
                let mut kk = vec![0x0c, 0x13];
                kk.extend(id);
                let a: [u8; 20] = st.get(&kk).ok_or_else(|| anyhow!("0c13 record missing"))?[16..36].try_into()?;
                v.push((id, a));
            }
            v.sort();
            // the stored 0c17 record of day 20785 (N at value[68..72]) must agree
            let mut k17 = vec![0x0c, 0x17];
            k17.extend(20785u32.to_be_bytes());
            let n = u32::from_be_bytes(st.get(&k17).ok_or_else(|| anyhow!("no 0c17 for 20785 at commit 37601"))?[68..72].try_into()?) as usize;
            ensure!(n == v.len(), "derived roster has {} keys, stored 0c17 says {n}", v.len());
            ros = Some(v);
        }
    }
    ensure!(last_seq == lo - 1, "commit log ends at {last_seq}, tail starts at {lo}");
    let ros = ros.ok_or_else(|| anyhow!("commit 37601 not in the log"))?;
    rep.roster_n = ros.len();
    let kids: Vec<B32> = ros.iter().map(|x| x.0).collect();
    let idx: HashMap<B32, usize> = kids.iter().enumerate().map(|(i, k)| (*k, i)).collect();
    let pk_of = |kid: &B32| -> Result<Vec<u8>> {
        let mut kk = vec![0x0c, 0x13];
        kk.extend(kid);
        Ok(st.get(&kk).ok_or_else(|| anyhow!("no 0c13"))?[36..84].to_vec())
    };
    let day_of = |slot: u64| (GM + 30000 * slot) / DAY;
    for c in &chain[1..] {
        if c.0 <= last {
            ensure!(day_of(c.1.slot) == 20785, "range leaves day 20785");
        }
    }
    // predicted state: only what the vote path needs
    let epoch_of = |k: &[u8]| be(&k[2..]) as u64;
    let fam = |f: u8| -> Vec<(&Vec<u8>, &Vec<u8>)> { st.iter().filter(|(k, _)| k.len() > 2 && k[0] == 0x0c && k[1] == f).collect() };
    let mut mixes: BTreeMap<u64, B32> = fam(0x11).into_iter().map(|(k, v)| (epoch_of(k), v[4..36].try_into().unwrap())).collect();
    let mut mix: B32 = st.get(&vec![0x0c, 0x10]).ok_or_else(|| anyhow!("no 0c10"))?[4..36].try_into()?;
    let mut cp: BTreeMap<u64, B32> = fam(0x18).into_iter().map(|(k, v)| (epoch_of(k), v[4..36].try_into().unwrap())).collect();
    let mut bm: BTreeMap<u64, Vec<u8>> = fam(0x19).into_iter().map(|(k, v)| (epoch_of(k), v[8..].to_vec())).collect();
    let mut tlast: HashMap<[u8; 20], u64> = HashMap::new();
    for (k, v) in &st {
        if k.len() == 34 && k[..2] == [0x0c, 0x12] {
            tlast.insert(k[14..34].try_into()?, u64::from_be_bytes(v[v.len() - 8..].try_into()?));
        }
    }
    let mut cache: HashMap<u64, Vec<Vec<Vec<B32>>>> = HashMap::new();
    let mut grants: Vec<(u64, u64, Vec<u8>)> = vec![]; // (height, slot, item)
    let mut pslot = chain[0].1.slot;
    let mut proot = chain[0].2;
    let mut bls_in: Vec<(Vec<(Vec<u8>, u16)>, B32, [u8; 96])> = vec![];
    for (h, hd, root, body) in &chain[1..] {
        if *h > last {
            break;
        }
        let (slot, eb) = (hd.slot, hd.slot / 8);
        let body = body.unwrap();
        let secs: BTreeMap<u16, &Vec<Vec<u8>>> = body.sections.iter().map(|(s, v)| (*s, v)).collect();
        for it in secs.get(&4).into_iter().flat_map(|v| v.iter()) {
            grants.push((*h, slot, it.clone()));
        }
        // V1 randao fold, V2 checkpoints / prune
        mix = randao_next_mix(&mix, &hd.randao_reveal);
        mixes.insert(eb, mix);
        if eb != pslot / 8 {
            bm.remove(&eb.wrapping_sub(8));
            cp.remove(&eb.wrapping_sub(8));
        }
        if pslot <= eb * 8 && eb * 8 < slot {
            cp.insert(eb, proot);
        }
        // V4 votes
        for it in secs.get(&3).into_iter().flat_map(|v| v.iter()) {
            let v = parse_vote(it)?;
            let e = v.slot / 8;
            if !cache.contains_key(&e) {
                let m = mixes.get(&(e - 2)).ok_or_else(|| anyhow!("no mix of epoch {}", e - 2))?;
                cache.insert(e, construct(&kids, e, m, &NETWORK_ID));
            }
            let comm = &cache[&e][(v.slot % 8) as usize][0];
            let l: Vec<B32> = if v.part_version & 1 == 1 { comm.clone() } else { vec![] };
            ensure!(l.len() == v.seats.len(), "block {h}: committee {} seats, vote has {}", l.len(), v.seats.len());
            let valid = cp.get(&v.tgt_epoch) == Some(&v.tgt_root);
            rep.vote_items += 1;
            rep.vote_items_valid_target += valid as u64;
            let b = bm.entry(e).or_insert_with(|| vec![0u8; 39]);
            if valid {
                let pks: Result<Vec<(Vec<u8>, u16)>> = l.iter().zip(&v.seats).filter(|(_, m)| **m > 0).map(|(k, m)| Ok((pk_of(k)?, *m))).collect();
                bls_in.push((pks?, vote_msg(&v), v.sig));
            }
            for (j, mult) in v.seats.iter().enumerate() {
                if *mult == 0 {
                    continue;
                }
                let i = idx[&l[j]];
                if b[i / 8] >> (i % 8) & 1 == 1 {
                    rep.seat_repeats += 1;
                    continue;
                }
                b[i / 8] |= 1 << (i % 8);
                if !valid {
                    rep.seats_burned_invalid_target += 1;
                    continue;
                }
                rep.credits += 1;
                let ms = GM + 30000 * v.slot;
                let t = tlast.entry(ros[i].1).or_insert(0);
                if ms > *t {
                    *t = ms;
                }
            }
        }
        pslot = slot;
        proot = *root;
        rep.tail_blocks = (*h - lo + 1) as usize;
    }
    ensure!(rep.tail_blocks as u64 == last - lo + 1, "chain does not reach height {last}");
    // compare with the real records of commit `last`
    let snap: Rec = crate::state::load_records(&std::fs::read_to_string(families_file)?)?;
    ensure!(!snap.is_empty(), "empty families file");
    for (k, v) in &snap {
        let fam = hex::encode(&k[..2]);
        if fam == "0c12" {
            let a: [u8; 20] = k[14..34].try_into()?;
            let g = grants.iter().rev().find(|(_, _, it)| it.len() >= 74 && it[..2] == [0, 2] && it[2..22] == a);
            let o = st.get(k).ok_or_else(|| anyhow!("0c12 record not in the state after {}", lo - 1))?;
            if let Some((_, sl, it)) = g {
                // section-4 grant (kind 2): A := authVersion, day := day of the block, authMs := slot ms; candidateAt, weight, weightDay unchanged
                let ok = v[4..12] == it[22..30]
                    && be(&v[12..16]) as u64 == day_of(*sl)
                    && be(&v[86..94]) as u64 == GM + 30000 * sl
                    && v[70..86] == o[70..86]
                    && v[16..68] == o[16..68]
                    && v[68] as u128 == be(&it[70..74]);
                rep.grant_ok += ok as u64;
                rep.grant_total += 1;
            }
            let real = u64::from_be_bytes(v[v.len() - 8..].try_into()?);
            let pred = tlast.get(&a).copied();
            rep.tlast_total += 1;
            if pred == Some(real) {
                rep.tlast_ok += 1;
            } else {
                rep.mismatches.push((hex::encode(&a[..4]), pred.unwrap_or(0), real));
            }
            if g.is_none() {
                rep.other_0c12_total += 1;
                rep.other_0c12_ok += (o[..o.len() - 8] == v[..v.len() - 8]) as u64;
            }
        } else {
            let e = rep.unchanged.entry(fam).or_default();
            e.1 += 1;
            e.0 += (st.get(k) == Some(v)) as u64;
        }
    }
    for (pks, msg, sig) in &bls_in {
        rep.bls_total += 1;
        rep.bls_ok += crate::bls::verify_weighted(pks, msg, sig) as u64;
    }
    if rep.tlast_total == 0 {
        bail!("no 0c12 record in the families file");
    }
    Ok(rep)
}
