//! State-transition prediction: predict the ops a block's commit contains from its body and the prior state,
//! then compare with the real commit (first slice: the per-block RANDAO and fee-market writes).
use crate::body::parse_body;
use crate::hash::B32;
use anyhow::{anyhow, Result};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::Path;

pub type Rec = BTreeMap<Vec<u8>, Vec<u8>>;

/// Read access to the pre-state of a block: the in-memory map of the replay tools or the on-disk store of the executor.
pub trait View {
    fn get(&self, k: &[u8]) -> Option<Vec<u8>>;
    fn contains_key(&self, k: &[u8]) -> bool {
        self.get(k).is_some()
    }
    /// Live records whose key starts with `pre`, ascending.
    fn scan(&self, pre: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)>;
}

impl View for Rec {
    fn get(&self, k: &[u8]) -> Option<Vec<u8>> {
        BTreeMap::get(self, k).cloned()
    }
    fn contains_key(&self, k: &[u8]) -> bool {
        BTreeMap::contains_key(self, k)
    }
    fn scan(&self, pre: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
        self.range(pre.to_vec()..).take_while(|(k, _)| k.starts_with(pre)).map(|(k, v)| (k.clone(), v.clone())).collect()
    }
}

#[derive(Default, Clone)]
pub struct DayW {
    pub w: BTreeMap<B32, u64>,
    pub act: BTreeMap<B32, u64>,
}

/// roster(D+1) rebuilt from the state at the 22:00 fix commit (STATE-TRANSITION V0, tools/roster_next.py): keys of 0c13 records in
/// state 1 whose account has a 0c15 candidate record with weight > 0; key weight = account weight split by bps (largest remainder,
/// ties to the smaller key id). `active` = not first (account not in the previous roster) and `now_ms - t_last < 86,400,000`, t_last > 0.
pub fn derive_roster_next(rec: &dyn View, prev: &[B32], now_ms: u64) -> (Vec<B32>, DayW) {
    derive_roster_next_l(rec, prev, now_ms, None)
}

/// `derive_roster_next` with the wallet leaves of the applied day (`Meta.tdhCycleCurrent`): an address account with no leaf there weighs 0 (official `Place::NoLeaf`) and is left out,
/// as in `roster_derive::fix_predict`. `None` (no list loaded) keeps the candidate weight.
pub fn derive_roster_next_l(rec: &dyn View, prev: &[B32], now_ms: u64, leaves: Option<&crate::day_roll::WalletLeaves>) -> (Vec<B32>, DayW) {
    let day_leaves = leaves.and_then(|l| rec.get(&vec![0x00, 0x01]).filter(|v| v.len() == 8).and_then(|v| l.day(u32::from_be_bytes(v[4..8].try_into().unwrap()))));
    if std::env::var("EXEC_ROSTER_DBG").is_ok() { eprintln!("[roster] 0001 {:?} leaves {:?} day_leaves {:?}", rec.get(&vec![0x00, 0x01]).map(hex::encode), leaves.map(|l| l.days()), day_leaves.map(|d| d.len())); }
    let mut cand: BTreeMap<Vec<u8>, (u64, u64)> = BTreeMap::new(); // address20 -> (weight, t_last from 0c12)
    for (k, v) in rec.scan(&[0x0c, 0x15]) {
        if k.len() == 6 && v.len() >= 44 {
            let no_leaf = day_leaves.is_some_and(|l| !l.contains_key(<[u8; 20]>::try_from(&v[16..36]).as_ref().unwrap()));
            cand.insert(v[16..36].to_vec(), (if no_leaf { 0 } else { u64::from_be_bytes(v[36..44].try_into().unwrap()) }, 0));
        }
    }
    if let Some(dl) = day_leaves {
        let ents: Vec<(B32, u64, u64)> = rec.scan(&[0x0c, 0x15]).into_iter().filter(|(k, v)| k.len() == 6 && v.len() >= 66).map(|(_, v)| (v[4..36].try_into().unwrap(), u64::from_be_bytes(v[36..44].try_into().unwrap()), u64::from_be_bytes(v[46..54].try_into().unwrap()))).collect();
        let seated = crate::roster_derive::seat_weights(rec, &ents, dl, now_ms);
        for (_, v) in rec.scan(&[0x0c, 0x15]).into_iter().filter(|(k, v)| k.len() == 6 && v.len() >= 66) {
            let a: B32 = v[4..36].try_into().unwrap();
            if let (Some(w), Some(c)) = (seated.get(&a), cand.get_mut(&v[16..36].to_vec())) { c.0 = *w; }
        }
    }
    for (k, v) in rec.scan(&[0x0c, 0x12]) {
        if k.len() == 34 && v.len() == 102 {
            if let Some(c) = cand.get_mut(&k[14..34].to_vec()) {
                c.1 = u64::from_be_bytes(v[94..102].try_into().unwrap());
            }
        }
    }
    let prev_accts: std::collections::BTreeSet<Vec<u8>> = prev.iter().filter_map(|id| { let mut k = vec![0x0c, 0x13]; k.extend(id); rec.get(&k).map(|v| v[16..36].to_vec()) }).collect();
    let mut by: BTreeMap<Vec<u8>, Vec<(B32, u64)>> = BTreeMap::new();
    for (k, v) in rec.scan(&[0x0c, 0x13]) {
        if k.len() == 34 && v.len() == 92 && v[86] == 1 && cand.get(&v[16..36]).map(|c| c.0 > 0).unwrap_or(false) {
            by.entry(v[16..36].to_vec()).or_default().push((k[2..34].try_into().unwrap(), u16::from_be_bytes(v[84..86].try_into().unwrap()) as u64));
        }
    }
    let mut out = DayW::default();
    let mut ids = vec![];
    for (a, ks) in &by {
        let (w, t_last) = cand[a];
        let tot: u64 = ks.iter().map(|x| x.1).sum();
        let mut base: Vec<(u64, u64, B32)> = ks.iter().map(|(id, b)| ((w as u128 * *b as u128 / tot as u128) as u64, (w as u128 * *b as u128 % tot as u128) as u64, *id)).collect();
        let rem = w - base.iter().map(|x| x.0).sum::<u64>();
        let mut order: Vec<usize> = (0..base.len()).collect();
        order.sort_by(|&i, &j| base[j].1.cmp(&base[i].1).then(base[i].2.cmp(&base[j].2)));
        for &i in order.iter().take(rem as usize) {
            base[i].0 += 1;
        }
        let first = !prev_accts.contains(a);
        let active = !first && t_last > 0 && now_ms.saturating_sub(t_last) < 86_400_000;
        for (wi, _, id) in base {
            out.w.insert(id, wi);
            out.act.insert(id, if active { wi } else { 0 });
            ids.push(id);
        }
    }
    ids.sort();
    (ids, out)
}

#[derive(Default, Debug, serde::Serialize)]
pub struct FamilyStat {
    pub predicted: usize,
    pub matched: usize,
    pub missed: usize,
    pub first_miss: Option<u64>,
}

/// Commit-level result: a commit is fully predicted when every real op (put value or delete) is among the predicted ops
/// with the same value, and no predicted op is wrong.
#[derive(Default, Debug, serde::Serialize)]
pub struct Report {
    pub commits: usize,
    pub commits_with_body: usize,
    pub fully_predicted: usize,
    pub real_ops: usize,
    pub real_ops_predicted: usize,
    /// First commits that are not fully predicted (up to 12) with the families of the missed or wrong ops.
    pub first_not_full: Vec<(u64, Vec<String>)>,
    /// Real ops not predicted (or predicted wrongly), by family.
    pub unpredicted_by_family: BTreeMap<String, usize>,
    pub families: BTreeMap<String, FamilyStat>,
}

/// Predicted ops (key, Some(value) = put / None = delete) of one block for the families this slice covers.
pub struct Ctx<'a> {
    pub rosters: &'a BTreeMap<u64, Vec<B32>>,
    /// Key weights of a day (full weight, and weight with inactive keys at zero = what a vote credit adds to 0c1a).
    /// Day 20784 comes from the fixture, day 20785 is derived from the 0c13/0c15 state at the 22:00 fix (`derive_roster_next`).
    pub dw: &'a BTreeMap<u64, DayW>,
    /// Slot of the parent block, when known.
    pub parent_slot: Option<u64>,
    /// TDH account weights of the applied day, derived from public Ethereum data (no commit input).
    pub tdh: Option<&'a crate::predict_sys::TdhTables>,
    /// Commit sequence number (= block height).
    pub seq: Option<u64>,
    /// Rule-6 identity import with its file content taken from the state log of an export (`predict_import`); None = the import is not modelled
    /// (every block before 43511 and any run without that log).
    pub import: Option<&'a crate::predict_import::ImportOracle>,
    /// Rule-7 waves import (kind 2, blocks 46,328..) with its file content taken from the Waves v1 file (`predict_waves`, docs/EXECUTOR.md 15r); None = the import is not modelled
    /// (a run without the file: the caller keeps the named gap "waves import file not available").
    pub waves: Option<&'a crate::predict_waves::WavesPlan>,
    /// Who pays the fee of a principal-bound tx (`tx_exec::FeeCover`).
    pub fee_cover: crate::tx_exec::FeeCover,
    /// model guesses for undecoded steps (`tx_exec::Guess`)
    pub guess: crate::tx_exec::Guess,
    /// TDH wallet leaves of the applied day for the rating scan's `cap::cap` (`day_roll::WalletLeaves`); None = no `tdh-wallet-leaves-<day>.json` loaded
    pub leaves: Option<&'a crate::day_roll::WalletLeaves>,
}

pub fn predict(body: &[u8], prior: &dyn View, cx: &Ctx) -> Result<Vec<(Vec<u8>, Option<Vec<u8>>)>> {
    Ok(predict_tx(body, prior, cx)?.0)
}

/// `predict` plus the tally of the block's section-6 transactions (`tx_exec`), when it has any: bytes and RU used and the results root, which
/// the caller compares with the header (resources, f10). A tx outside what the spec defines is an `tx_exec::Unsupported` error.
pub fn predict_tx(body: &[u8], prior: &dyn View, cx: &Ctx) -> Result<(Vec<(Vec<u8>, Option<Vec<u8>>)>, Option<crate::tx_exec::TxReport>)> {
    let rosters = cx.rosters;
    predict_inner(body, prior, rosters, cx)
}

fn predict_inner(body: &[u8], prior: &dyn View, rosters: &BTreeMap<u64, Vec<B32>>, cx: &Ctx) -> Result<(Vec<(Vec<u8>, Option<Vec<u8>>)>, Option<crate::tx_exec::TxReport>)> {
    let b = parse_body(body)?;
    // the sections rule 1 opened are 1..6; 13 (STORE_ATTACHMENT) and the reserved ids have effects this executor does not code, so a block that carries one is named, never recomputed without it
    if let Some(s) = b.sections.iter().find(|s| !(1..=6).contains(&s.0) && !s.1.is_empty()) {
        return Err(crate::tx_exec::Unsupported(format!("block body section {}{}: not handled yet", s.0, if s.0 == 13 { " (STORE_ATTACHMENT)" } else { "" })).into());
    }
    let ctx = &b.sections.iter().find(|s| s.0 == 1).ok_or_else(|| anyhow!("no section 1"))?.1[0];
    if ctx.len() != 128 {
        return Err(anyhow!("bad section 1"));
    }
    let epoch = u64::from_be_bytes(ctx[16..24].try_into()?);
    let mix: B32 = ctx[96..128].try_into()?;
    let mut out = vec![];
    // 0c11: randao mix of the block's epoch
    let mut k11 = vec![0x0c, 0x11];
    k11.extend(epoch.to_be_bytes());
    let mut v11 = vec![0x0c, 0x11, 0, 1];
    v11.extend(mix);
    out.push((k11, Some(v11)));
    // 0c10: randao state = mix | u64 lastEpoch | u64 oldestEpoch | anchor mix; epochs older than 2520 are pruned
    if let Some(p) = prior.get(&vec![0x0c, 0x10]) {
        let oldest = u64::from_be_bytes(p[44..52].try_into()?);
        let anchor = &p[52..84];
        let new_oldest = if epoch >= oldest + 2520 { epoch - 2519 } else { oldest };
        let mut v = vec![0x0c, 0x10, 0, 1];
        v.extend(mix);
        v.extend(epoch.to_be_bytes());
        v.extend(new_oldest.to_be_bytes());
        v.extend(anchor);
        out.push((vec![0x0c, 0x10], Some(v)));
        for e in oldest..new_oldest {
            let mut k = vec![0x0c, 0x11];
            k.extend(e.to_be_bytes());
            out.push((k, None));
        }
    }
    // 0a05 fee market: tx-less blocks use nothing, so the price decays by floor(price/8) and is floored at the minimum
    // (bytes 1.6e12, RU 1.6e10; PROPOSER/STATE-TRANSITION section 3). Blocks with txs need the target and are not predicted.
    if !b.sections.iter().any(|s| s.0 == crate::body::SECTION_TXS && !s.1.is_empty()) {
        for (kind, min) in [(1u8, 1_600_000_000_000u128), (2u8, 16_000_000_000u128)] {
            let key = vec![0x0a, 0x05, kind];
            if let Some(p) = prior.get(&key) {
                let price = u128::from_be_bytes(p[p.len() - 16..].try_into()?);
                let next = (price - price / 8).max(min);
                let mut v = vec![0x0a, 0x05, 0, 1];
                v.extend(next.to_be_bytes());
                out.push((key, Some(v)));
            }
        }
    }
    let slot = u64::from_be_bytes(ctx[0..8].try_into()?);
    let parent_root: B32 = ctx[32..64].try_into()?;
    let mut fee_total: Option<u128> = None;
    if let Some(ps) = cx.parent_slot {
        let eb = slot / 8;
        // V2: checkpoints. New epoch: delete 0c18[eb-8] and 0c19[eb-8]. First block with parent.slot <= eb*8 < slot: put 0c18[eb].
        if eb != ps / 8 && eb >= 8 {
            for fam in [0x18u8, 0x19] {
                let mut k = vec![0x0c, fam];
                k.extend((eb - 8).to_be_bytes());
                out.push((k, None));
            }
        }
        if ps <= eb * 8 && eb * 8 < slot {
            let mut k = vec![0x0c, 0x18];
            k.extend(eb.to_be_bytes());
            let mut v = vec![0x0c, 0x18, 0, 1];
            v.extend(parent_root);
            out.push((k, Some(v)));
        }
        // V3 / V18: the fee shares 0a06 / 0a07 are written at the block end (`tx_exec::fee_block_end`, after the block's transactions): the
        // new share's totalWeight is the sum of the slot committee's roster weights
        fee_total = slot_amount(slot, prior, &out, cx);
    }
    // 0c19 participation: bit i (LSB first) of the epoch's bitmap = i-th key of the key_id-sorted roster of the vote's day,
    // set when a vote of that epoch's committee seat with multiplicity > 0 is included.
    let mut bm: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
    let mut credited: Vec<(B32, u64, u64)> = vec![]; // (key, vote epoch, vote slot), in order
    let mut credited_slot: Vec<(B32, u64)> = vec![]; // (key, vote slot): the t_last renewals of this block
    let mut credits_ok = true;
    // the source test of a vote (VOTES-APPLY, LAPSE 10): its source checkpoint must be the stored justified checkpoint of its epoch, i.e. the current
    // justified one for a vote of this epoch and the previous justified one for a vote of the epoch before (after this block's epoch step, which
    // runs before the votes). Block 38601 carries the first vote with a right target and a wrong source (src 5314, expected 5315): not credited.
    let just: Option<(u64, Vec<u8>, u64, Vec<u8>)> = prior.get(&vec![0x0c, 0x1a]).filter(|p| p.len() == 149).map(|p| {
        let mut v = p.clone();
        if cx.parent_slot.is_some_and(|ps| slot / 8 != ps / 8) {
            ffg_step(&mut v, &p, slot / 8, prior, &out);
        }
        (u64::from_be_bytes(v[5..13].try_into().unwrap()), v[13..45].to_vec(), u64::from_be_bytes(v[45..53].try_into().unwrap()), v[53..85].to_vec())
    });
    if let Some(votes) = b.sections.iter().find(|s| s.0 == 3) {
        for it in &votes.1 {
            let v = crate::votes::parse_vote(it)?;
            let e = v.slot / 8;
            let day = crate::consensus::model::day_of_slot(v.slot);
            let Some(ids) = rosters.get(&day) else { return Ok((out_without_participation(out), None)) };
            let mut sorted = ids.clone();
            sorted.sort();
            let mut mk = vec![0x0c, 0x11];
            mk.extend(e.saturating_sub(2).to_be_bytes());
            let Some(mixrec) = prior.get(&mk).or_else(|| out_mix(&out, &mk).cloned()) else { return Ok((out_without_participation(out), None)) };
            let mix: B32 = mixrec[4..36].try_into()?;
            let com = crate::consensus::committees::construct(&sorted, e, &mix, &crate::hash::NETWORK_ID);
            let Some(seats) = com.get((v.slot % 8) as usize).and_then(|x| x.first()) else { return Ok((out_without_participation(out), None)) };
            if seats.len() != v.seats.len() {
                return Ok((out_without_participation(out), None));
            }
            let nbytes = (sorted.len() + 7) / 8;
            let entry = bm.entry(e).or_insert_with(|| {
                let mut pk = vec![0x0c, 0x19];
                pk.extend(e.to_be_bytes());
                match prior.get(&pk) {
                    Some(p) if p.len() == 8 + nbytes => p[8..].to_vec(),
                    _ => vec![0; nbytes],
                }
            });
            // a vote is valid iff its target root is the stored checkpoint of its target epoch (V4)
            let mut ck = vec![0x0c, 0x18];
            ck.extend(v.tgt_epoch.to_be_bytes());
            let mut valid = match prior.get(&ck).or_else(|| out_mix(&out, &ck).cloned()) {
                Some(c) => c.len() == 36 && c[4..36] == v.tgt_root,
                None => false,
            };
            if let Some((pj, pj_root, cj, cj_root)) = &just {
                let cur = slot / 8;
                let src_ok = if v.tgt_epoch == cur {
                    v.src_epoch == *cj && v.src_root[..] == cj_root[..]
                } else if v.tgt_epoch + 1 == cur {
                    v.src_epoch == *pj && v.src_root[..] == pj_root[..]
                } else {
                    // official `consensus/votes.rs::apply`: `source` holds only for a vote of the block's epoch or the epoch before; a vote of an older epoch (inside a wider
                    // inclusion window) has `w` 0 and earns nothing (block 112,315)
                    false
                };
                valid &= src_ok;
            }
            for (key, m) in seats.iter().zip(&v.seats) {
                if *m != 0 {
                    if let Ok(i) = sorted.binary_search(key) {
                        let was = entry[i / 8] >> (i % 8) & 1 == 1;
                        entry[i / 8] |= 1 << (i % 8);
                        if valid && !was {
                            credited.push((*key, e, v.slot));
                            credited_slot.push((*key, v.slot));
                        }
                    } else {
                        credits_ok = false;
                    }
                }
            }
        }
    }
    // V4: 0912 per-key stats (credited keys + proposer) and 0c1a accumulated weights
    let day_now = crate::consensus::model::day_of_slot(slot);
    if credits_ok && cx.dw.contains_key(&day_now) {
        let proposer: B32 = ctx[64..96].try_into()?;
        let dwd = &cx.dw[&day_now];
        // order inside a block: proposer first, then credited keys in vote order (V11.4); a credit belongs to the 0912 unit of the day of its vote slot
        // the settlement unit (0912) of a key is credited only while the key is listed (0c13 state 1) after the block's authorization items: a retired
        // key keeps its seat, renewal and FFG weight but earns no unit weight and no proposal count (blocks 38437 and 38651)
        let retired = crate::predict_sys::retired_keys(&b, prior);
        let listed = |k: &B32| {
            let mut ck = vec![0x0c, 0x13];
            ck.extend(k);
            // official `consensus/naming.rs` `Named::namer` (end of block, 7.3): the key is named only if its KeyAuth is NAMED and it is on the roster of the BLOCK's day, so a key that
            // left the roster at the day's roll earns no unit weight for a vote of the day before (block 112,315)
            let on_roster = rosters.get(&day_now).map_or(true, |ids| ids.contains(k));
            on_roster && prior.get(&ck).map_or(true, |r| r.len() != 92 || r[86] == 1) && !retired.contains(k)
        };
        let mut order: Vec<(u64, B32, bool, u128)> = if listed(&proposer) { vec![(day_now, proposer, true, 0)] } else { vec![] };
        for c in credited.iter().filter(|c| listed(&c.0)) {
            let cd = crate::consensus::model::day_of_slot(c.2);
            let w = *cx.dw.get(&cd).map(|d| &d.w).unwrap_or(&dwd.w).get(&c.0).unwrap_or(&0) as u128;
            match order.iter_mut().find(|o| o.0 == cd && o.1 == c.0) {
                Some(o) => o.3 += w,
                None => order.push((cd, c.0, false, w)),
            }
        }
        let k11 = |d: u64| {
            let mut k = vec![0x09, 0x11];
            k.extend((d as u32).to_be_bytes());
            k
        };
        let mut all_ok = true;
        let mut recs = vec![];
        let mut cnt11: BTreeMap<u64, u32> = BTreeMap::new();
        let mut sum11 = 0u128;
        for (d, ..) in &order {
            let c = match prior.get(&k11(*d)) {
                Some(p) if p.len() == 24 => u32::from_be_bytes(p[20..24].try_into()?),
                _ => 0,
            };
            cnt11.entry(*d).or_insert(c);
        }
        cnt11.entry(day_now).or_insert(match prior.get(&k11(day_now)) {
            Some(p) if p.len() == 24 => u32::from_be_bytes(p[20..24].try_into()?),
            _ => 0,
        });
        if let Some(p) = prior.get(&k11(day_now)).filter(|p| p.len() == 24) {
            sum11 = u128::from_be_bytes(p[4..20].try_into()?);
        }
        let mut created: BTreeMap<u64, u32> = BTreeMap::new();
        for (d, k, is_prop, w) in &order {
            let cycle_day = (*d as u32).to_be_bytes();
            let mut rk = vec![0x09, 0x12];
            rk.extend(cycle_day);
            rk.extend(k);
            match prior.get(&rk) {
                Some(p) if p.len() >= 60 => {
                    let mut v = p.clone();
                    let props = u32::from_be_bytes(v[36..40].try_into()?) + *is_prop as u32;
                    let ws = u128::from_be_bytes(v[40..56].try_into()?) + w;
                    v[36..40].copy_from_slice(&props.to_be_bytes());
                    v[40..56].copy_from_slice(&ws.to_be_bytes());
                    recs.push((rk, Some(v)));
                }
                _ => {
                    // creation: 0912 = tag | a32 | u32 proposals | u128 weight | u32 index (= 0911 count before); 0913[day||index] = key; 0911 count += 1
                    let mut ck = vec![0x0c, 0x13];
                    ck.extend(k);
                    match prior.get(&ck) {
                        Some(c) if c.len() == 92 => {
                            let cnt = cnt11.get_mut(d).unwrap();
                            let mut v = vec![0x09, 0x12, 0, 1];
                            v.extend(&c[4..36]);
                            v.extend((*is_prop as u32).to_be_bytes());
                            v.extend(w.to_be_bytes());
                            v.extend(cnt.to_be_bytes());
                            recs.push((rk, Some(v)));
                            let mut k13 = vec![0x09, 0x13];
                            k13.extend(cycle_day);
                            k13.extend(cnt.to_be_bytes());
                            let mut v13 = vec![0x09, 0x13, 0, 1];
                            v13.extend(k);
                            recs.push((k13, Some(v13)));
                            *cnt += 1;
                            *created.entry(*d).or_default() += 1;
                        }
                        _ => all_ok = false,
                    }
                }
            }
        }
        if all_ok {
            out.extend(recs);
            // 0911 = tag | u128 sum of the committee weights of every slot of the day since the previous block | u32 count
            if let Some(ps) = cx.parent_slot {
                // a day's first 0911 counts the slots from the day's first slot (rule 6 / 43511: the day opens with an empty slot 47520, its weight is in the first total)
                let lo = if prior.contains_key(&k11(day_now)) { ps + 1 } else { (ps + 1).max(crate::consensus::scan::day_first_slot(day_now as u64)).min(slot) };
                let mut delta = Some(0u128);
                for sl in lo..=slot {
                    if crate::consensus::model::day_of_slot(sl) != day_now {
                        continue;
                    }
                    delta = match (delta, slot_amount(sl, prior, &out, cx)) {
                        (Some(d), Some(a)) => Some(d + a),
                        _ => None,
                    };
                }
                if let Some(d) = delta {
                    sum11 += d;
                    let mut v = vec![0x09, 0x11, 0, 1];
                    v.extend(sum11.to_be_bytes());
                    v.extend(cnt11[&day_now].to_be_bytes());
                    out.push((k11(day_now), Some(v)));
                }
            }
            // slot processing (official `awards::slot_weight`, `consensus/slot.rs`): a missed slot after the parent that belongs to an EARLIER day adds its committee weight to that day's total
            let mut earlier: BTreeMap<u64, u128> = BTreeMap::new();
            if let Some(ps) = cx.parent_slot {
                for sl in ps + 1..slot {
                    let d = crate::consensus::model::day_of_slot(sl);
                    if d < day_now {
                        match slot_amount(sl, prior, &out, cx) {
                            Some(a) => *earlier.entry(d).or_default() += a,
                            None => return Err(anyhow::anyhow!("a missed slot of day {d} before this block: its committee weight needs that day's roster and weights [roster]")),
                        }
                    }
                }
            }
            earlier.retain(|_, w| *w > 0);
            // creations on other days bump that day's count
            let others: std::collections::BTreeSet<u64> = created.iter().filter(|(d, n)| **d != day_now && **n > 0).map(|(d, _)| *d).chain(earlier.keys().copied()).collect();
            for d in others {
                let p = prior.get(&k11(d)).filter(|p| p.len() == 24);
                if p.is_none() && !earlier.contains_key(&d) {
                    continue;
                }
                let (mut sum, mut count) = p.map_or((0, 0), |p| (u128::from_be_bytes(p[4..20].try_into().unwrap()), u32::from_be_bytes(p[20..24].try_into().unwrap())));
                sum += earlier.get(&d).copied().unwrap_or(0);
                if let Some(c) = cnt11.get(&d) {
                    count = *c;
                }
                let mut v = vec![0x09, 0x11, 0, 1];
                v.extend(sum.to_be_bytes());
                v.extend(count.to_be_bytes());
                out.push((k11(d), Some(v)));
            }
        }
        if let (Some(ps), Some(p)) = (cx.parent_slot, prior.get(&vec![0x0c, 0x1a])) {
            if p.len() == 149 {
                let eb = slot / 8;
                let (mut wa, mut wb) = (u64::from_be_bytes(p[125..133].try_into()?), u64::from_be_bytes(p[133..141].try_into()?));
                if eb != ps / 8 {
                    wa = wb;
                    wb = 0;
                }
                for (k, e, vs) in credited.iter().map(|c| (&c.0, &c.1, c.2)) {
                    let w = *cx.dw.get(&crate::consensus::model::day_of_slot(vs)).map(|d| &d.act).unwrap_or(&dwd.act).get(k).unwrap_or(&0);
                    if *e == eb {
                        wb += w;
                    } else if *e + 1 == eb {
                        wa += w;
                    }
                }
                let mut v = p.clone();
                v[125..133].copy_from_slice(&wa.to_be_bytes());
                v[133..141].copy_from_slice(&wb.to_be_bytes());
                if eb != ps / 8 {
                    ffg_step(&mut v, &p, eb, prior, &out);
                }
                if v != p {
                    out.push((vec![0x0c, 0x1a], Some(v)));
                }
            }
        }
    }
    // V11.6: 0c12 / 0c15 vote touch: an account is touched iff a credited vote's slot start is later than its stored t_last;
    // t_last := slot start ms of the newest credited vote slot of its keys in the block (the paired 0c15[number-1] too).
    {
        let mut newest: BTreeMap<Vec<u8>, u64> = BTreeMap::new();
        for c in &credited {
            let mut ck = vec![0x0c, 0x13];
            ck.extend(c.0);
            if let Some(r) = prior.get(&ck).filter(|r| r.len() == 92) {
                let e = newest.entry(r[4..36].to_vec()).or_default();
                *e = (*e).max(c.2);
            }
        }
        for (a32, vs) in newest {
            let ms = crate::state::GENESIS_MS + vs * crate::state::SLOT_MS;
            let mut k12 = vec![0x0c, 0x12];
            k12.extend(&a32);
            let Some(r12) = prior.get(&k12).filter(|r| r.len() == 102) else { continue };
            if ms <= u64::from_be_bytes(r12[94..102].try_into()?) {
                continue;
            }
            let mut v12 = r12.clone();
            v12[94..102].copy_from_slice(&ms.to_be_bytes());
            // Diagnostic probe (EXEC_CREDIT_REFRESH=1 weight + last day, 2 weight only, 3 last day only; only in the block named by EXEC_SCAN_PACE_H; docs/EXECUTOR.md 14o): the vote touch also
            // refreshes the row to the applied day's weight. Default behaviour is the V11.6 touch (t_last only).
            let mut refreshed_w: Option<[u8; 8]> = None;
            if cx.seq.is_some() && std::env::var("EXEC_SCAN_PACE_H").ok().and_then(|x| x.parse::<u64>().ok()) == cx.seq {
                let mode = std::env::var("EXEC_CREDIT_REFRESH").ok().and_then(|x| x.parse::<u8>().ok()).unwrap_or(0);
                let applied_day = prior.get(&vec![0x00, 0x01]).filter(|v| v.len() == 8).map(|v| crate::predict_sys::u32at(v, 4)).unwrap_or(0);
                if mode != 0 {
                    if let Some(w) = cx.tdh.and_then(|t| t.weight_of(applied_day, &k12)) {
                        if mode == 1 || mode == 2 {
                            v12[74..82].copy_from_slice(&w);
                            refreshed_w = Some(w);
                        }
                        if mode == 1 || mode == 3 {
                            v12[82..86].copy_from_slice(&applied_day.to_be_bytes());
                        }
                    }
                }
            }
            out.push((k12, Some(v12)));
            let number = u32::from_be_bytes(r12[70..74].try_into()?);
            if number > 0 {
                let mut k15 = vec![0x0c, 0x15];
                k15.extend((number - 1).to_be_bytes());
                if let Some(r15) = prior.get(&k15).filter(|r| r.len() == 66) {
                    let mut v15 = r15.clone();
                    v15[54..62].copy_from_slice(&ms.to_be_bytes());
                    if let Some(w) = refreshed_w {
                        v15[36..44].copy_from_slice(&w);
                    }
                    out.push((k15, Some(v15)));
                }
            }
        }
    }
    // V11.2 / LAPSE.md: the 22:00 roster fix (lease pass, lapse queue, 0c16, 0c17) in the first block at or after 22:00 UTC
    if let Some(ps) = cx.parent_slot {
        let start = |sl: u64| crate::state::GENESIS_MS + sl * crate::state::SLOT_MS;
        if let Some((t_ms, day)) = crate::roster_derive::fix_between(start(ps), start(slot)) {
            if let Some(prev) = rosters.get(&(day as u64 - 1)) {
                let mut touches: BTreeMap<B32, u64> = BTreeMap::new();
                for (key, vs) in &credited_slot {
                    let mut kk = vec![0x0c, 0x13];
                    kk.extend(key);
                    if let Some(a) = prior.get(&kk).filter(|v| v.len() >= 36).map(|v| v[4..36].to_vec()) {
                        let e = touches.entry(a.try_into().map_err(|_| anyhow!("account"))?).or_default();
                        *e = (*e).max(start(*vs));
                    }
                }
                let pa = crate::roster_derive::accounts_of_keys(prior, prev);
                let applied_day = prior.get(&vec![0x00, 0x01]).filter(|v| v.len() == 8).map(|v| u32::from_be_bytes(v[4..8].try_into().unwrap()));
                let day_leaves = applied_day.and_then(|d| cx.leaves.and_then(|l| l.day(d)));
                if let Ok(f) = crate::roster_derive::fix_predict(prior, day, t_ms, &pa, &touches, day_leaves) {
                    let fix_slot = (t_ms - crate::state::GENESIS_MS) / crate::state::SLOT_MS;
                    if crate::fork_table::rule_at_slot(fix_slot) >= crate::roster_derive::HANDOVER_RULE {
                        let (hk, hv) = crate::roster_derive::handover(prior, day, fix_slot, &f.ops, &f.entries)?;
                        out.push((hk, Some(hv)));
                    }
                    out.extend(f.ops);
                }
            }
        }
    }
    for (e, bytes) in bm {
        let mut k = vec![0x0c, 0x19];
        k.extend(e.to_be_bytes());
        let mut v = vec![0x0c, 0x19, 0, 1];
        v.extend((bytes.len() as u32).to_be_bytes());
        v.extend(bytes);
        out.push((k, Some(v)));
    }
    let tdh = tdh_items(&b, prior, cx, crate::fork_table::rule_at_slot(slot));
    let retired_for_fees = crate::predict_sys::retired_keys(&b, prior);
    let mut m: crate::predict_sys::Ops = BTreeMap::new();
    for (k, v) in out.into_iter().chain(tdh.iter().cloned()) {
        m.insert(k, v);
    }
    let mut ov = crate::predict_sys::Ov { prior, m };
    let roll_entry_changes = sys_items(&b, &mut ov, cx, slot, &tdh)?;
    let txs = b.sections.iter().find(|s| s.0 == crate::body::SECTION_TXS).map(|s| s.1.as_slice()).unwrap_or(&[]);
    let fee_items: Vec<crate::tx_exec::FeeItem> = credited
        .iter()
        .map(|(key, _, vs)| {
            let mut ck = vec![0x0c, 0x13];
            ck.extend(key);
            let rec = prior.get(&ck).filter(|r| r.len() == 92);
            let account: B32 = rec.as_ref().map(|r| r[4..36].try_into().unwrap()).unwrap_or([0u8; 32]);
            // a key retired after the block's authorization items earns no unit weight, so no fee weight either [INF: never seen with a live share]
            let listed = rec.as_ref().map_or(true, |r| r[86] == 1) && !retired_for_fees.contains(key);
            let weight = cx.dw.get(&crate::consensus::model::day_of_slot(*vs)).map(|d| if listed { *d.w.get(key).unwrap_or(&0) as u128 } else { 0 });
            crate::tx_exec::FeeItem { slot: *vs, key: *key, account, weight }
        })
        .collect();
    let report = if txs.is_empty() {
        None
    } else {
        let height = cx.seq.ok_or_else(|| anyhow!("transactions need the block height"))?;
        Some(crate::tx_exec::execute_txs_opts(txs, &mut ov, height, slot, crate::state::GENESIS_MS + slot * crate::state::SLOT_MS, cx.parent_slot, cx.fee_cover, crate::tx_exec::Guess { ordinal_start: roll_entry_changes, ..cx.guess })?)
    };
    match fee_total {
        Some(total) => crate::tx_exec::fee_block_end(&mut ov, slot, total, &fee_items)?,
        None if report.is_some() => return Err(crate::tx_exec::Unsupported("fee block end: the committee weight of the block's slot is unknown".into()).into()),
        None => {}
    }
    Ok((ov.m.into_iter().collect(), report))
}

/// First slot of rule 6 (day 20787, header rule 6 from height 43511; spec V26.1, [INF]).
pub const RULE6_SLOT: u64 = crate::fork_table::SLOT_R6;

/// The `block_facts` sweep predicts one block many times; its log lines are muted.
fn quiet() -> bool {
    crate::block_facts::QUIET.load(std::sync::atomic::Ordering::Relaxed)
}

fn sys_items(b: &crate::body::Body, ov: &mut crate::predict_sys::Ov, cx: &Ctx, slot: u64, tdh: &[(Vec<u8>, Option<Vec<u8>>)]) -> Result<u32> {
    use crate::predict_sys::*;
    let prior = ov.prior;
    let applied = prior.get(&vec![0x00, 0x01]).filter(|v| v.len() == 8).map(|v| u32at(v, 4)).unwrap_or(0);
    let day = crate::consensus::model::day_of_slot(slot) as u32;
    let k16 = key(0x0c16, &[]);
    let mut f16 = [0u32; 5];
    let old16 = ov.get(&k16);
    if let Some(r) = &old16 {
        for i in 0..5 {
            f16[i] = u32at(r, 4 + 4 * i);
        }
    }
    // rule 7: a grant or a Rejoin writes the account's weight of the APPLIED day. `grants` falls back to the old weight when the day has no table, which is right only
    // before the table exists to be loaded: stop with the exact file instead (day roll, docs/EXECUTOR.md)
    if slot >= crate::day_roll::RULE7_FIRST_SLOT && cx.tdh.is_some_and(|t| !t.has_day(applied)) {
        let has_auth = b.sections.iter().find(|s| s.0 == 4).is_some_and(|s| s.1.iter().any(|it| matches!(crate::auth::parse_item(it), Ok(crate::auth::Item::Grant(_) | crate::auth::Item::Rejoin(_)))));
        if has_auth {
            return Err(crate::tx_exec::Unsupported(format!("day roll [tdh-weights]: a grant / Rejoin of the block writes the weight of applied day {applied}: {}", crate::day_roll::weights_need(applied))).into());
        }
    }
    // the official block runs SYSTEM work (the roster scan included) before the AUTH section's grants: a scan that STARTS in this block takes the candidate count
    // from before the block's grants (46,364: a grant joins the list at index 0x136 and the scan, starting on the 0x136 candidates, handles 0x135)
    let candidates_before_grants = f16[3];
    // rules 12..19 (docs/EXECUTOR.md 16c): a block-end step whose family is present and that is not coded stops by name; rule 12's fence cursor runs first, outside the system budget. With none of
    // these families in the state (every state we hold) nothing is read beyond the guard's scans and nothing is written.
    let rule_here = crate::fork_table::rule_at_slot(slot);
    if rule_here >= 12 {
        crate::block_end::guard_uncoded(ov, rule_here)?;
        if crate::fork_table::SLOT_R12 <= slot && cx.parent_slot.is_none_or(|p| p < crate::fork_table::SLOT_R12) {
            crate::block_end::fence_start(ov)?;
        }
        if !crate::block_end::EpochClock::default().bars_fence_chunk(cx.parent_slot.unwrap_or(0), slot) {
            crate::block_end::fence_step(ov, crate::block_end::FENCE_CHUNK_ENTRIES, crate::block_end::FENCE_CHUNK_WRITES)?;
        }
    }
    // rule 13's and rule 18's openings (slot processing: EthInput from the rule set alone, then EthDeliver from the head), before every system step
    if let Some(p) = crate::block_end::eth::params(rule_here) {
        // with no known parent slot (a run that starts in the middle of the chain) a record already there means the opening ran
        if crate::block_end::eth::opens(crate::fork_table::SLOT_R13, cx.parent_slot, slot) && (cx.parent_slot.is_some() || ov.get(&crate::block_end::eth::input_key()).is_none()) {
            crate::block_end::eth::open(ov, &p);
        }
        if p.lines && crate::block_end::eth::opens(crate::fork_table::SLOT_R18, cx.parent_slot, slot) && (cx.parent_slot.is_some() || crate::block_end::eth::read_deliver(ov)?.is_none()) {
            crate::block_end::eth::open_deliver(ov)?;
        }
    }
    grants(b, ov, cx, slot, applied, &mut f16);
    membership_day(ov, cx.seq.unwrap_or(0), slot, cx.parent_slot);
    ptdh_activate(ov, slot, applied);
    // rule 19: the standing seed (`handlers/standing/seeds.rs::seed_apply`, system step 3: after the switch deletion, before the settle) writes the day's seed, the cursor and the retention of the old groups. The mix is
    // the PARENT's (this block's own 0c10 is formed below from the header). Its RU (2,000 a day filled) is not taken out of the settle's room here.
    if rule_here >= 19 {
        standing_seed(ov, prior, slot, cx.seq.unwrap_or(0))?;
    }
    // under the native rule sets (rule 10 on) the expiry queue runs after the marks' clean-up (`block_end::expiry`), not here
    if rule_here < 10 {
        queue_drain(ov, crate::state::GENESIS_MS + slot * crate::state::SLOT_MS).map_err(anyhow::Error::from)?;
    }
    // the settlement walk runs before the roster scan: the scan's pace takes what the walk left of the block's system budget (V13.2)
    day_roll_cursor(ov, cx.parent_slot, slot);
    registry(ov, day);
    zero_units(ov, tdh);
    // The deferred off-roster call (docs/EXECUTOR.md 15i) is the best-effort walk: it runs on the room the rating, vote and binding steps leave (official `system::run_with_imports`, `walk_with`). The
    // block's own settle must know whether room is left, so the roll and the binding scan run once on a copy of the overlay first (only blocks that could hold the call: `off_call_candidate`).
    let room = crate::predict_settle::off_call_candidate(ov, applied, slot) && {
        let mut dry = crate::predict_sys::Ov { prior: ov.prior, m: ov.m.clone() };
        let (_, bs) = bind_scan(&mut dry, applied, SYSTEM_BUDGET, slot >= RULE6_SLOT);
        let mstep = crate::day_roll::merge_step_run(&mut dry, slot, bs as u64, cx.seq.unwrap_or(0)).unwrap_or(0) as u32;
        let r = crate::day_roll::run(
            &mut dry,
            &crate::day_roll::RollIn { slot, applied, used: bs + mstep, tdh: cx.tdh, leaves: cx.leaves, no_jobs: cx.guess.roll_no_jobs, height: cx.seq.unwrap_or(0) },
        );
        let used = r.as_ref().ok().map(|r| bs as u64 + mstep as u64 + r.spent as u64);
        if std::env::var("EXEC_OFF_TRACE").is_ok() && !quiet() {
            eprintln!("[off-roster] slot {slot}: candidate for the deferred call; bindings {bs}, roll {:?}, system budget {SYSTEM_BUDGET} -> room {}", r.as_ref().map(|r| r.spent).ok(), used.is_some_and(|u| u < SYSTEM_BUDGET as u64));
        }
        used.is_some_and(|u| u < SYSTEM_BUDGET as u64)
    };
    let saved_ops = ov.m.clone();
    let mut sr = crate::predict_settle::settle_room(ov, applied, slot >= RULE6_SLOT, slot, room, false, cx.rosters.get(&crate::consensus::model::day_of_slot(slot)).map(|v| v.as_slice()));
    let mut off_in_finish = false;
    // Rule 7, the block that ENDS the walk (46,377, official answer key): the best-effort walk runs in the same block when the steps before it (settle chunk, bindings, merge step, rating and vote scans)
    // leave room (`used < budget`; its first unit always runs). 49,210 left none and its off-roster step came 8 slots later. The first call recorded the finish; ask the dry run for the room.
    if let (Some((w, o, _, false)), true) = (&sr, crate::predict_settle::finished_here(slot)) {
        if *o == 0 {
            let w = *w;
            let mut dry = crate::predict_sys::Ov { prior: ov.prior, m: ov.m.clone() };
            let (_, bs) = bind_scan(&mut dry, applied, SYSTEM_BUDGET.saturating_sub(w), slot >= RULE6_SLOT);
            let mstep = crate::day_roll::merge_step_run(&mut dry, slot, (w + bs) as u64, cx.seq.unwrap_or(0)).unwrap_or(0) as u32;
            let r = crate::day_roll::run(
                &mut dry,
                &crate::day_roll::RollIn { slot, applied, used: w + bs + mstep, tdh: cx.tdh, leaves: cx.leaves, no_jobs: cx.guess.roll_no_jobs, height: cx.seq.unwrap_or(0) },
            );
            let used = r.as_ref().ok().map(|r| w as u64 + bs as u64 + mstep as u64 + r.spent as u64);
            if std::env::var("EXEC_OFF_TRACE").is_ok() && !quiet() {
                eprintln!("[off-roster] slot {slot}: the walk ends here; settle {w}, bindings {bs}, roll {:?}, budget {SYSTEM_BUDGET} -> room for the off-roster step {}", r.as_ref().map(|r| r.spent).ok(), used.is_some_and(|u| u < SYSTEM_BUDGET as u64));
            }
            if used.is_some_and(|u| u < SYSTEM_BUDGET as u64) {
                ov.m = saved_ops;
                sr = crate::predict_settle::settle_room(ov, applied, slot >= RULE6_SLOT, slot, room, true, cx.rosters.get(&crate::consensus::model::day_of_slot(slot)).map(|v| v.as_slice()));
                off_in_finish = true;
            }
        }
    }
    let (walk_work, off_work, walk_order, off_only) = match sr {
        Some((w, o, ord, only)) => (Some(w), o, ord, only),
        None => (None, 0, vec![], false),
    };
    // A deferred off-roster call (rule 7, 49,218) is the best-effort walk of `system::run_with_imports`: it runs AFTER the rating, grant and vote scans on the room they left (official
    // `off_roster::walk_with`), and there is no settle chunk (no P_BASE) in such a block. So its work is not already spent when the rating scan runs (docs/EXECUTOR.md 15g); it is, for the roster scan and
    // `attest::clean`, which run after it.
    let (walk_before_scan, walk_after_scan) = if off_in_finish { crate::predict_settle::work_split_finishing(walk_work, off_work) } else { crate::predict_settle::work_split(walk_work, off_work, off_only) };
    // bindings::step runs after the settlement walk and takes what the walk left of the block's system budget (V13.3 loop control, V29: without the off-roster step)
    let (b10, bind_spent) = bind_scan(ov, applied, SYSTEM_BUDGET.saturating_sub(if off_only { 0 } else { walk_work.unwrap_or(0) - off_work }), slot >= RULE6_SLOT);
    numbering(ov, cx, &walk_order);
    // the pTDH grant scan (rule 10 on) runs after the binding step and the rating scan; with an empty book it is free steps only (docs/EXECUTOR.md 15l)
    // (the scan itself runs inside `day_roll::run`, between the rating scan and the vote scan: `ptdh_scan::run`)
    // Diagnostic (docs/EXECUTOR.md 14zm; only while `block_facts::SWEEP` names this block, default off): a signed delta is added to the work the roll's rating scan sees as already spent, and the off-roster step can be
    // left the off-roster step of the walk finish out of it (the bindings step already does, V29). `block_facts` sweeps them to say which budget the real chain's scan pace implies.
    let mstep_cost = crate::day_roll::merge_step_run(ov, slot, walk_before_scan.saturating_add(bind_spent) as u64, cx.seq.unwrap_or(0)).map_err(|g| crate::tx_exec::Unsupported(g.to_string()))? as u32;
    let roll_used = {
        // the merge step (rule version 10 on) runs after the bindings and before the rating scan and reads MergeDueQueue first (day_roll::merge_step_cost)
        let mut u = walk_before_scan.saturating_add(bind_spent).saturating_add(mstep_cost) as i64;
        if let Some((h, delta, no_off)) = *crate::block_facts::SWEEP.lock().unwrap() {
            if Some(h) == cx.seq {
                if no_off {
                    u -= off_work as i64;
                }
                u += delta;
            }
        }
        u.clamp(0, u32::MAX as i64) as u32
    };
    // rule 7 daily passes (`day_roll`): rating scan + reduction and the vote scan take what the walk and the binding scan left; the roster scan below takes what they leave
    // (46377: 339,900 left by the walk, the roll spends it and `0c16` moves one candidate). A block without a pending roll spends 0 and writes nothing.
    let roll = crate::day_roll::run(
        ov,
        &crate::day_roll::RollIn { slot, applied, used: roll_used, tdh: cx.tdh, leaves: cx.leaves, no_jobs: cx.guess.roll_no_jobs, height: cx.seq.unwrap_or(0) },
    )
    .map_err(|g| crate::tx_exec::Unsupported(g.to_string()))?;
    let roll_entry_changes = roll.entry_changes;
    for l in roll.log.iter().filter(|_| !quiet()) {
        eprintln!("[day-roll] block {}: {l}", cx.seq.unwrap_or(0));
    }
    if roll.spent > 0 && !quiet() {
        eprintln!("[day-roll] block {}: applied day {applied}, scan steps {}, reduce steps {}, vote steps {}, compute {} (walk + bindings {})", cx.seq.unwrap_or(0), roll.scan_steps, roll.reduce_steps, roll.vote_steps, roll.spent, walk_work.unwrap_or(0).saturating_add(bind_spent));
    }
    // rule 17: the daily champion pass follows the rating scan (`champions::scan`); its unit's live score is the REP total of the champion and its capped TDH on the applied day. It reads nothing without ChampionScan.
    if rule_here >= 17 && ov.get(&key(0x1426, &[])).is_some() {
        let left = (SYSTEM_BUDGET as u64).saturating_sub(roll_used as u64 + roll.spent as u64);
        let rating_finished = ov.get(&key(0x0708, &[])).and_then(|v| crate::day_roll::RatingScan::dec(&v)).map(|r| r.finished_day);
        let leaves = cx.leaves;
        let live = |o: &crate::predict_sys::Ov, c: &[u8; 32]| -> Result<(i128, u128), crate::tx_exec::Unsupported> {
            let rep = o.get(&key(0x0704, &[&[1], c, &[1], &[0xff; 32]])).and_then(|v| crate::exec::rec::Total::dec(&v)).map_or(0, |t| t.sum);
            let wallets = crate::day_roll::bound_wallets(o, c);
            let tdh = leaves.and_then(|l| l.cap(applied, &wallets)).ok_or_else(|| crate::tx_exec::Unsupported(format!("champion pass: the wallet leaves of applied day {applied} are not loaded [wallet-leaves]")))?;
            Ok((rep, tdh))
        };
        let used = crate::block_end::champion_scan(ov, left, crate::state::GENESIS_MS + slot * crate::state::SLOT_MS, applied, rating_finished, &live)?;
        if used > 0 && roll.vote_steps > 0 {
            return Err(crate::tx_exec::Unsupported("champion pass and vote scan in one block: the champion pass draws on the block's budget before the vote scan, whose pace the day roll fixes with its own order (docs/EXECUTOR.md 16c)".into()).into());
        }
    }
    // Diagnostic probe knobs (docs/EXECUTOR.md 14n; no effect unless EXEC_SCAN_PACE_H names this block): EXEC_ROLL_SPENT_DELTA / EXEC_BIND_SPENT_DELTA add a signed number to the day-roll /
    // bindings work the scan pace and the later budgets see, EXEC_WALK_DONE=1 takes the walk's work out of the scan's budget (the walk ended in this block).
    let probe_here = std::env::var("EXEC_SCAN_PACE_H").ok().and_then(|x| x.parse::<u64>().ok()) == cx.seq && cx.seq.is_some();
    let knob = |n: &str| -> i64 { if probe_here { std::env::var(n).ok().and_then(|x| x.parse::<i64>().ok()).unwrap_or(0) } else { 0 } };
    let adj = |v: u32, d: i64| -> u32 { (v as i64 + d).clamp(0, u32::MAX as i64) as u32 };
    let (bind_spent, roll_spent) = (adj(bind_spent, knob("EXEC_BIND_SPENT_DELTA")), adj(roll.spent, knob("EXEC_ROLL_SPENT_DELTA")).saturating_add(mstep_cost));
    let walk_for_scan = if probe_here && std::env::var("EXEC_WALK_DONE").as_deref() == Ok("1") { 0 } else { walk_after_scan };
    let scanned = scan_pass(ov, cx, applied, &mut f16, candidates_before_grants, b10.as_ref(), Some(walk_for_scan + bind_spent + roll_spent));
    if old16.is_some() {
        let mut v = val(0x0c16, &[]);
        for x in f16 {
            v.extend(x.to_be_bytes());
        }
        if old16.as_ref() != Some(&v) {
            ov.put(k16, v);
        }
    }
    let walk = walk_work.is_some();
    if (crate::block_facts::BREAKDOWN.load(std::sync::atomic::Ordering::Relaxed) || std::env::var("EXEC_FACTS").is_ok()) && cx.seq.is_some_and(crate::block_facts::has) {
        eprintln!("[facts-budget] block {}: walk work {} (off-roster {}), bindings {}, roll {} (rating steps {}, vote steps {}, reduce steps {}), roster scan steps {}, roll saw {} already used", cx.seq.unwrap_or(0), walk_work.unwrap_or(0), off_work, bind_spent, roll_spent, roll.scan_steps, roll.vote_steps, roll.reduce_steps, scanned, roll_used);
    }
    // attest::clean is the last system step; its budget is what the walk and the scan left (V20.3)
    let before_clean = walk_after_scan.saturating_add(bind_spent).saturating_add(roll_spent).saturating_add(scanned * SCAN_COST);
    let (clean_used, _) = tdh_clean(ov, day, applied, before_clean);
    // rule 13: the head attestations' clean-up and the marks' clean-up follow `attest::clean` on what it left (each reads nothing without its own record)
    let mut clean_used = clean_used;
    if rule_here >= 13 {
        let now_ms = crate::state::GENESIS_MS + slot * crate::state::SLOT_MS;
        let left = |used: u32| (SYSTEM_BUDGET as u64).saturating_sub(before_clean as u64 + used as u64);
        let head = crate::block_end::eth_head_clean(ov, now_ms, left(clean_used), crate::block_end::HEAD_CLEAN_UNITS_MAX)?;
        clean_used = clean_used.saturating_add(head.work.min(u32::MAX as u64) as u32);
        let marks = crate::block_end::marks_clean(ov, left(clean_used), crate::block_end::SYSTEM_CHUNK_ITEMS as u32)?;
        clean_used = clean_used.saturating_add(marks.work.min(u32::MAX as u64) as u32);
        // the block's ETH_HEAD_ATTEST items (SystemItem kind 4) come after every system step and the TDH_ATTEST items (`system_steps`)
        let items: Vec<crate::block_end::eth::Item> = b
            .sections
            .iter()
            .find(|s| s.0 == 2)
            .into_iter()
            .flat_map(|s| s.1.iter())
            .filter(|it| it.len() >= 2 && u16::from_be_bytes([it[0], it[1]]) == crate::block_end::eth::KIND)
            .map(|it| crate::block_end::eth::decode(it).ok_or_else(|| crate::tx_exec::Unsupported("an ETH_HEAD_ATTEST item that does not decode (codec gap)".into())))
            .collect::<std::result::Result<_, _>>()?;
        if !items.is_empty() {
            let round = day as u64;
            let act = cx.dw.get(&round).map(|d| &d.act);
            let counted = |k: &B32| act.and_then(|a| a.get(k)).copied().unwrap_or(0);
            let roster = cx.rosters.get(&round).map(|ids| {
                let mut ids = ids.clone();
                ids.sort();
                ids
            });
            let rr = roster.as_ref().map(|ids| crate::block_end::eth::RoundRoster { ids, counted: &counted });
            let ecx = crate::block_end::eth::Cx { rule: rule_here, time_ms: crate::state::GENESIS_MS + slot * crate::state::SLOT_MS, roster: rr };
            let leaves = crate::block_end::eth::apply_items(ov, &items, &ecx)?;
            crate::block_end::ETH_LEAVES.lock().unwrap().extend(leaves);
        }
    }
    // V74.5 [BIN]: `items::run_queue` (the daily apply) is the step after `attest::clean`, on what is left; the scans above read the prior day. Whether it takes its first item on a
    // zero budget is open (`RUN_QUEUE_TAKES_FIRST_ON_ZERO_BUDGET`): if not, the apply slips and its writes are dropped from this block.
    if slot >= crate::day_roll::RULE7_FIRST_SLOT && tdh.iter().any(|(k, v)| k.as_slice() == [0x00, 0x01] && v.is_some()) {
        let left = SYSTEM_BUDGET.saturating_sub(before_clean.saturating_add(clean_used));
        let takes = crate::day_roll::RUN_QUEUE_TAKES_FIRST_ON_ZERO_BUDGET && !cx.guess.roll_apply_slips;
        let mut slips = crate::day_roll::apply_slips(takes, left);
        if probe_here {
            match std::env::var("EXEC_APPLY_SLIP").as_deref() { Ok("1") => slips = true, Ok("0") => slips = false, _ => {} }
        }
        if !quiet() { eprintln!("[day-roll] block {}: daily apply (run_queue) with {left} compute left after attest::clean; first item on zero budget: {}{}", cx.seq.unwrap_or(0), if takes { "taken" } else { "refused" }, if slips { "; the apply slips one block" } else { "" }); }
        if slips {
            for (k, _) in tdh {
                if matches!(k.as_slice(), [0x00, 0x01, ..] | [0x0d, 0x03 | 0x08 | 0x09, ..]) && k.len() <= 10 {
                    ov.m.remove(k);
                }
            }
        }
    }
    let mut queue_work = 0u64;
    if rule_here >= 10 {
        // `items::run_queue` of the expiry queue (native: after attest::clean, the clean-ups and the daily apply, on what they left); the day-gate drain and HANDLE_COOLDOWN_END's effect
        let now_ms = crate::state::GENESIS_MS + slot * crate::state::SLOT_MS;
        let left = (SYSTEM_BUDGET as u64).saturating_sub(before_clean as u64 + clean_used as u64);
        queue_work = crate::block_end::expiry::run_at(ov, now_ms, rule_here, cx.seq.unwrap_or(0), crate::block_end::SYSTEM_CHUNK_ITEMS, left).map_err(anyhow::Error::from)?.work;
    }
    if std::env::var("EXEC_PTDH_SCAN").as_deref() != Ok("0") {
        let left = (SYSTEM_BUDGET as u64).saturating_sub(before_clean as u64 + clean_used as u64 + queue_work);
        ptdh_settle_with(ov, left).map_err(anyhow::Error::from)?;
    }
    // the rule-6 identity import runs after the system steps and takes what they left of the block's budget (V31.2)
    if let (Some(oracle), Some(h)) = (cx.import, cx.seq) {
        let left = (SYSTEM_BUDGET as u64).saturating_sub(before_clean as u64 + clean_used as u64);
        let step = crate::predict_import::step(oracle, &|k| ov.get(k), h, crate::state::GENESIS_MS + slot * crate::state::SLOT_MS, left, import_forced_units(oracle, h));
        if step.log_units.is_some_and(|l| l != step.units) {
            eprintln!("[import] block {h}: {} units by the meters, {} in the real call (compute left {left})", step.units, step.log_units.unwrap());
        }
        for (k, v) in step.ops {
            match v {
                Some(v) => ov.put(k, v),
                None => ov.del(k),
            }
        }
    }
    // the rule-7 waves import (kind 2) runs after the identities import has completed, on what the system steps left (the runner's kind order)
    if let (Some(plan), Some(h)) = (cx.waves, cx.seq) {
        if h >= crate::predict_waves::FIRST_CALL {
            let left = (SYSTEM_BUDGET as u64).saturating_sub(before_clean as u64 + clean_used as u64);
            let act = crate::state::GENESIS_MS + crate::fork_table::SLOT_R7 * crate::state::SLOT_MS;
            let step = crate::predict_waves::step(plan, &|k| ov.get(k), h, act, left)?;
            if std::env::var("EXEC_WAVES_DUMP").is_ok_and(|v| v == "1") && (!step.ops.is_empty() || h <= crate::predict_waves::FIRST_CALL + 12) {
                // docs/EXECUTOR.md 15u: numbers only (units, families, counts, compute), never a row or a key's bytes of the file
                let cursor_after = step.ops.iter().find(|(k, _)| k.starts_with(&[0x05, 0x0b])).and_then(|(_, v)| v.as_ref()).filter(|v| v.len() == 68).map(|v| u64::from_be_bytes(v[44..52].try_into().expect("8")));
                eprintln!(
                    "[waves-dump] block {h}: units {}, compute used by the other system steps {}, left {left}, cursor next after {}, done {}, {}",
                    step.units,
                    SYSTEM_BUDGET as u64 - left,
                    cursor_after.map_or("-".to_string(), |n| n.to_string()),
                    step.done,
                    crate::predict_waves::family_counts(&step.ops)
                );
                // the first-block systems that sit beside the import: the queue head and the membership record of the day (numbers)
                let head = ov.get(&key(0x1101, &[&[1]])).filter(|v| v.len() >= 28).map(|v| (u64at(&v, 4), u64at(&v, 12), u64at(&v, 20)));
                eprintln!("[waves-dump] block {h}: queue 1 head {head:?}, 0118 rows {}, 1104 rows {}, 0117 present {}", ov.scan(&[0x01, 0x18]).len(), ov.scan(&[0x11, 0x04]).len(), ov.get(&key(0x0117, &[])).is_some());
            }
            for (k, v) in step.ops {
                match v {
                    Some(v) => ov.put(k, v),
                    None => ov.del(k),
                }
            }
        }
    }
    // rule 13: the handle corrections (import kind 3), after the waves import (`import::handle_fix`)
    if let (true, Some(fx), Some(h)) = (rule_here >= 13, crate::handle_fix_import::loaded(), cx.seq) {
        for (k, v) in crate::handle_fix_import::step(fx, &|k| ov.get(k), h, crate::state::GENESIS_MS + slot * crate::state::SLOT_MS) {
            match v {
                Some(v) => ov.put(k, v),
                None => ov.del(k),
            }
        }
    }
    if let (Some(h), true) = (cx.seq, std::env::var("EXEC_WAVES_DUMP").is_ok_and(|v| v == "1")) {
        waves_dump_block(b, ov, tdh, h, slot);
    }
    // rule 14: the MARKET queue, last of system work, on what every other step left
    if rule_here >= 14 {
        let left = (SYSTEM_BUDGET as u64).saturating_sub(before_clean as u64 + clean_used as u64);
        let market = crate::block_end::market_queue(ov, crate::state::GENESIS_MS + slot * crate::state::SLOT_MS, left)?;
        // rule 19: the legacy AI-payments migration, after the MARKET queue on what it left (`system::run`'s `payment_migration`)
        crate::ai_migration::run(ov, rule_here, crate::state::GENESIS_MS + slot * crate::state::SLOT_MS, left.saturating_sub(market.work), crate::block_end::READ, crate::block_end::SYSTEM_CHUNK_ITEMS)?;
    }
    if !walk {
        unit_header(ov);
    } else {
        unit_header_open(ov);
    }
    Ok(roll_entry_changes)
}

/// `EXEC_WAVES_DUMP=1` (docs/EXECUTOR.md 15v): per block, numbers only, never a row or a key. Blocks printed: `EXEC_DUMP_RANGE=from-to` (default 46,360-46,366, the day-20788 apply at 46,363
/// and its neighbours) and every block whose queue-1 head bucket has ended (an item is due). One line for the queue, one for the block's TDH items (apply day, attestation items, the
/// families the TDH items write, the attest roll sizes, the binding scan's words and whether the official `TdhDay[N-2]` delete gate holds), one for the whole block's families so far.
fn waves_dump_block(b: &crate::body::Body, ov: &crate::predict_sys::Ov, tdh: &[(Vec<u8>, Option<Vec<u8>>)], h: u64, slot: u64) {
    use crate::predict_sys::{key, u32at, u64at};
    let now = crate::state::GENESIS_MS + slot * crate::state::SLOT_MS;
    let (lo, hi) = std::env::var("EXEC_DUMP_RANGE")
        .ok()
        .and_then(|r| r.split_once('-').and_then(|(a, c)| Some((a.trim().replace(',', "").parse::<u64>().ok()?, c.trim().replace(',', "").parse::<u64>().ok()?))))
        .unwrap_or((46_360, 46_366));
    let due = ov.get(&key(0x1101, &[&[1]])).filter(|v| v.len() >= 28).is_some_and(|v| u64at(&v, 20) > 0 && (u64at(&v, 4) + 1) * 86_400_000 <= now);
    if !(lo..=hi).contains(&h) && !due {
        return;
    }
    eprintln!("[waves-dump] block {h}: slot {slot}, time_ms {now}, {}", crate::predict_sys::queue_dump(ov, now));
    let items = b.sections.iter().find(|s| s.0 == 2).map(|s| s.1.as_slice()).unwrap_or(&[]);
    let attests = items.iter().filter(|it| it.len() >= 2 && u16::from_be_bytes([it[0], it[1]]) == 2).count();
    let apply = items.iter().find(|it| it.len() == 286 && u16::from_be_bytes([it[0], it[1]]) == 1).map(|it| u32at(it, 2));
    let applied_before = ov.prior.get(&vec![0x00, 0x01]).filter(|v| v.len() == 8).map(|v| u32at(&v, 4));
    // the binding scan (010d): scanDay u32 at 4, finishedDay u32 at 17 (the official gate for deleting TdhDay[N-2]: max(scanDay, finishedDay) >= N-2)
    let bind = ov.get(&key(0x010d, &[])).filter(|v| v.len() >= 21).map(|v| (u32at(&v, 4), u32at(&v, 17)));
    let gate = match (apply, bind) {
        (Some(n), Some((sd, fd))) => format!("{}", sd.max(fd) + 2 >= n),
        _ => "-".to_string(),
    };
    eprintln!(
        "[waves-dump] block {h}: tdh items {} (attestations {attests}, apply day {apply:?}, applied day before {applied_before:?}), binding scan (scanDay, finishedDay) {bind:?}, N-2 delete gate holds {gate}, tdh ops {}, 0922 rows {}, 0d0c pairs {}",
        items.len(),
        crate::predict_waves::family_counts(tdh),
        ov.scan(&[0x09, 0x22]).len(),
        ov.get(&vec![0x0d, 0x0c]).filter(|v| v.len() >= 8).map_or(0, |v| u32at(&v, 4))
    );
}

/// `EXEC_IMPORT_SPLIT=log`: take the number of units of an import call from the real log instead of the meters (diagnostic).
fn import_forced_units(o: &crate::predict_import::ImportOracle, h: u64) -> Option<usize> {
    if std::env::var("EXEC_IMPORT_SPLIT").is_ok_and(|v| v == "log") { o.log_units.get(&h).copied() } else { None }
}

/// Section-2 TDH items (TDH-ATTEST.md, TDH-DAILY-ITEM.md, STATE-TRANSITION V6): attest signer rule (0922 0923 0924 0d07 0d0a 0d0b),
/// the 0d05/0d06 tally while the day is not passed, and the daily apply (0001, 0d03, 0d08, 0d09 and the day-2 deletes).
/// The clean step after a day roll (deletes of 0d05/0d06/0d07/0d0a/0d0b/0d0c of the old day) is `predict_sys::tdh_clean` (V20.3).
fn tdh_items(b: &crate::body::Body, prior: &dyn View, cx: &Ctx, rule: u32) -> Vec<(Vec<u8>, Option<Vec<u8>>)> {
    let empty = (2u16, vec![]);
    let items = b.sections.iter().find(|s| s.0 == 2).unwrap_or(&empty);
    let mut ov: BTreeMap<Vec<u8>, Option<Vec<u8>>> = BTreeMap::new();
    macro_rules! get {
        ($k:expr) => {
            match ov.get($k) {
                Some(v) => v.clone(),
                None => prior.get($k),
            }
        };
    }
    let be32 = |x: &[u8]| u32::from_be_bytes(x[..4].try_into().unwrap());
    let cnt = |v: &Option<Vec<u8>>| v.as_ref().map(|v| be32(&v[4..8])).unwrap_or(0);
    let mut attest: Vec<(u32, u32, B32, B32, u64)> = vec![];
    let mut daily: Option<&Vec<u8>> = None;
    for it in &items.1 {
        let kind = u16::from_be_bytes([it[0], it[1]]);
        if kind == 1 && it.len() == 286 {
            daily = Some(it);
        }
        if kind != 2 || it.len() < 87 + 96 {
            continue;
        }
        let (a, bb) = (be32(&it[2..6]), be32(&it[6..10]));
        let (c, d): (B32, B32) = (it[10..42].try_into().unwrap(), it[42..74].try_into().unwrap());
        let e = u64::from_be_bytes(it[74..82].try_into().unwrap());
        let f = it[82];
        let blen = be32(&it[83..87]) as usize;
        let Some(bitmap) = it.get(87..87 + blen) else { continue };
        let Some(ids) = cx.rosters.get(&(bb as u64)) else { continue };
        let mut sorted = ids.clone();
        sorted.sort();
        let agree: B32 = if c == [0; 32] { [0; 32] } else { crate::hash::k(&[&crate::hash::t("6529.TdhAgree.v1"), &c, &d, &crate::hash::u(e)]) };
        let mut k22 = vec![0x09, 0x22];
        k22.extend(a.to_be_bytes());
        let mut kab = a.to_be_bytes().to_vec();
        kab.extend(bb.to_be_bytes());
        let mut k0a = vec![0x0d, 0x0a];
        k0a.extend(&kab);
        let (mut n22, mut n0a) = (cnt(&get!(&k22)), cnt(&get!(&k0a)));
        let (o22, o0a) = (n22, n0a);
        if get!(&k0a).is_none() {
            // first appearance of the round: (a, b) is appended to the clean-up list 0d0c (u32 n | n x (u32 a, u32 b))
            let k0c = vec![0x0d, 0x0c];
            let lst = get!(&k0c);
            let (n, pairs) = match &lst {
                Some(l) => (be32(&l[4..8]), l[8..].to_vec()),
                None => (0, vec![]),
            };
            if !pairs.chunks(8).any(|c| c == &kab[..]) {
                let mut v = vec![0x0d, 0x0c, 0, 1];
                v.extend((n + 1).to_be_bytes());
                v.extend(&pairs);
                v.extend(&kab);
                ov.insert(k0c, Some(v));
            }
        }
        for (i, key) in sorted.iter().enumerate() {
            if i / 8 >= bitmap.len() || bitmap[i / 8] >> (i % 8) & 1 == 0 {
                continue;
            }
            if c != [0; 32] {
                let mut k24 = vec![0x09, 0x24];
                k24.extend(a.to_be_bytes());
                k24.extend(key);
                if get!(&k24).is_none() {
                    ov.insert(k24, Some(vec![0x09, 0x24, 0, 1]));
                    let mut k23 = vec![0x09, 0x23];
                    k23.extend(a.to_be_bytes());
                    k23.extend(n22.to_be_bytes());
                    let mut v23 = vec![0x09, 0x23, 0, 1];
                    v23.extend(key);
                    ov.insert(k23, Some(v23));
                    n22 += 1;
                }
            }
            let mut k07 = vec![0x0d, 0x07];
            k07.extend(&kab);
            k07.extend(key);
            let mut v07 = vec![0x0d, 0x07, 0, 1];
            v07.extend(c);
            v07.extend(agree);
            v07.push(f);
            match get!(&k07) {
                None => {
                    ov.insert(k07, Some(v07));
                    let mut k0b = vec![0x0d, 0x0b];
                    k0b.extend(&kab);
                    k0b.extend(n0a.to_be_bytes());
                    let mut v0b = vec![0x0d, 0x0b, 0, 1];
                    v0b.extend(key);
                    ov.insert(k0b, Some(v0b));
                    n0a += 1;
                }
                Some(old) if old.len() == 69 && old[4..36] == [0; 32] && c != [0; 32] => {
                    ov.insert(k07, Some(v07));
                }
                _ => {}
            }
        }
        if n22 != o22 {
            let mut v = vec![0x09, 0x22, 0, 1];
            v.extend(n22.to_be_bytes());
            ov.insert(k22, Some(v));
        }
        if n0a != o0a {
            let mut v = vec![0x0d, 0x0a, 0, 1];
            v.extend(n0a.to_be_bytes());
            ov.insert(k0a, Some(v));
        }
        if c != [0; 32] {
            attest.push((a, bb, c, agree, e));
            let _ = d;
        }
    }
    // tally 0d05[a||b||c] = total | weight(f=1) | weight(f=2) | 0 and 0d06[a||b||agree] = total, over the distinct signer keys of the
    // (a, b, c) group, written while the day is not passed (no 0d08[a||b]) and a == b
    let mut done: Vec<(u32, u32, B32)> = vec![];
    for (a, bb, c, agree, _) in &attest {
        if a != bb || done.contains(&(*a, *bb, *c)) {
            continue;
        }
        done.push((*a, *bb, *c));
        let mut k08 = vec![0x0d, 0x08];
        k08.extend(a.to_be_bytes());
        k08.extend(bb.to_be_bytes());
        if prior.contains_key(&k08) {
            continue;
        }
        let Some(dwd) = cx.dw.get(&(*bb as u64)) else { continue };
        let mut pre = vec![0x0d, 0x07];
        pre.extend(a.to_be_bytes());
        pre.extend(bb.to_be_bytes());
        let mut keys: BTreeMap<Vec<u8>, Vec<u8>> = prior.scan(&pre).into_iter().collect();
        for (k, v) in ov.range(pre.clone()..).take_while(|(k, _)| k.starts_with(&pre)) {
            match v {
                Some(v) => keys.insert(k.clone(), v.clone()),
                None => keys.remove(k),
            };
        }
        let (mut tot, mut w1, mut w2) = (0u64, 0u64, 0u64);
        for (k, v) in &keys {
            if v.len() != 69 || v[4..36] != c[..] {
                continue;
            }
            let key: B32 = k[10..42].try_into().unwrap();
            let w = *dwd.act.get(&key).unwrap_or(&0); // tally counts ACTIVE weight
            tot += w;
            match v[68] {
                1 => w1 += w,
                2 => w2 += w,
                _ => {}
            }
        }
        let mut k05 = vec![0x0d, 0x05];
        k05.extend(a.to_be_bytes());
        k05.extend(bb.to_be_bytes());
        k05.extend(c);
        let mut v05 = vec![0x0d, 0x05, 0, 1];
        for x in [tot, w1, w2, 0] {
            v05.extend(x.to_be_bytes());
        }
        // a candidate without attested weight writes no row (real 49194: the zero rows of c = 410b3ab2.. / agree f75c0159.. do not exist before or after; the real tally rows all have
        // a nonzero total), and an unchanged row is not a write either
        put_tally(&mut ov, prior, k05, v05, tot);
        let mut k06 = vec![0x0d, 0x06];
        k06.extend(a.to_be_bytes());
        k06.extend(bb.to_be_bytes());
        k06.extend(agree);
        let mut v06 = vec![0x0d, 0x06, 0, 1];
        v06.extend(tot.to_be_bytes());
        put_tally(&mut ov, prior, k06, v06, tot);
    }
    // after the apply of day D: the attest roll of day D-1 is dropped (0922[D-1], 0923[D-1||i], 0924[D-1||key]). From rule 13 (`settle_start_bounded`) the walk's start deletes no mark: they stay until the marks'
    // clean-up reaches their day (official `settle::start_with` bounded, `settle::marks::clean`; teacher-forced differential 66,426..66,442: 355 marks deleted by this step in every block, the official ones none).
    if let Some(p01) = prior.get(&vec![0x00, 0x01]).filter(|v| v.len() == 8).filter(|_| rule < 13) {
        let d = be32(&p01[4..8]);
        let mut k22 = vec![0x09, 0x22];
        k22.extend((d - 1).to_be_bytes());
        if let Some(v) = prior.get(&k22) {
            ov.insert(k22, None);
            for i in 0..be32(&v[4..8]) {
                let mut k23 = vec![0x09, 0x23];
                k23.extend((d - 1).to_be_bytes());
                k23.extend(i.to_be_bytes());
                if let Some(v23) = prior.get(&k23) {
                    let mut k24 = vec![0x09, 0x24];
                    k24.extend((d - 1).to_be_bytes());
                    k24.extend(&v23[4..36]);
                    ov.insert(k24, None);
                }
                ov.insert(k23, None);
            }
        }
    }
    // daily apply (kind 1): the last attest of the block names the passing (c, d, e)
    if let Some(it) = daily {
        let day = be32(&it[2..6]);
        let mut k01 = vec![0x00, 0x01];
        let mut v01 = vec![0x00, 0x01, 0, 1];
        v01.extend(day.to_be_bytes());
        k01.truncate(2);
        ov.insert(k01, Some(v01));
        let mut k03 = vec![0x0d, 0x03];
        k03.extend(day.to_be_bytes());
        let mut v03 = vec![0x0d, 0x03, 0, 1];
        v03.extend(&it[6..286]);
        ov.insert(k03, Some(v03));
        for fam in [0x03u8, 0x09] {
            let mut k = vec![0x0d, fam];
            k.extend((day - 2).to_be_bytes());
            ov.insert(k, None);
        }
        // TdhPassed[a||b] (0d08) and TdhHistory[day] (0d09) carry the root that PASSED, which is the root the daily item names
        // (attest::passing / daily::apply: the apply is gated on `passed(day, round, dayRoot)`), not the last attest of the block:
        // block 46,363 has two attests (50 keys on the item's root, then 2 keys on another root) and 0d08 holds the first.
        // A block whose item matches none of its attests (the root passed in an earlier block) falls back to the last attest.
        let want = daily_day_root(&it[2..286]);
        let at = attest.iter().rev().find(|x| x.2 == want).or_else(|| attest.last());
        if let Some((a, bb, c, _, e)) = at {
            let of_c = |x: &&Vec<u8>| x.len() >= 87 && x[0] == 0 && x[1] == 2 && x[10..42] == c[..];
            if let Some(last_d) = items.1.iter().rev().find(of_c).map(|x| x[42..74].to_vec()) {
                let mut k08 = vec![0x0d, 0x08];
                k08.extend(a.to_be_bytes());
                k08.extend(bb.to_be_bytes());
                let mut v08 = vec![0x0d, 0x08, 0, 1];
                v08.extend(c);
                v08.extend(&last_d);
                v08.extend(e.to_be_bytes());
                ov.insert(k08, Some(v08));
                let mut k09 = vec![0x0d, 0x09];
                k09.extend(day.to_be_bytes());
                let mut v09 = vec![0x0d, 0x09, 0, 1];
                v09.extend(&last_d);
                v09.extend(e.to_be_bytes());
                ov.insert(k09, Some(v09));
            }
        }
    }
    ov.into_iter().collect()
}

/// `dayRoot = H("6529.TdhDay.v1", bytes32 keccak256(CE(item)))` of a daily-apply item body (the 284 bytes after the kind; attest.rs `day_root`).
pub fn daily_day_root(body: &[u8]) -> B32 {
    crate::hash::k(&[&crate::hash::t("6529.TdhDay.v1"), &crate::hash::k(&[body])])
}

/// Sum of the weights of the committee seated for `slot` (day roster, mix of epoch-2); None when roster, weights or mix are unknown.
fn slot_amount(slot: u64, prior: &dyn View, out: &[(Vec<u8>, Option<Vec<u8>>)], cx: &Ctx) -> Option<u128> {
    let (c, dwd) = slot_committee(slot, prior, out, cx)?;
    Some(c.iter().map(|k| *dwd.w.get(k).unwrap_or(&0) as u128).sum())
}

/// The first committee seated for `slot` (key per seat) and the key weights of the slot's day.
pub fn slot_committee<'a>(slot: u64, prior: &dyn View, out: &[(Vec<u8>, Option<Vec<u8>>)], cx: &'a Ctx) -> Option<(Vec<B32>, &'a DayW)> {
    let day = crate::consensus::model::day_of_slot(slot);
    let ids = cx.rosters.get(&day)?;
    let dwd = cx.dw.get(&day)?;
    let eb = slot / 8;
    let mut mk = vec![0x0c, 0x11];
    mk.extend(eb.saturating_sub(2).to_be_bytes());
    let m = prior.get(&mk).or_else(|| out_mix(out, &mk).cloned())?;
    let mix: B32 = m[4..36].try_into().ok()?;
    let mut sorted = ids.clone();
    sorted.sort();
    let com = crate::consensus::committees::construct(&sorted, eb, &mix, &crate::hash::NETWORK_ID);
    let c = com.get((slot % 8) as usize).and_then(|x| x.first())?;
    Some((c.clone(), dwd))
}

fn body_slot(body: &[u8]) -> Option<u64> {
    let b = parse_body(body).ok()?;
    let c = &b.sections.iter().find(|s| s.0 == 1)?.1[0];
    Some(u64::from_be_bytes(c[0..8].try_into().ok()?))
}

fn out_without_participation(out: Vec<(Vec<u8>, Option<Vec<u8>>)>) -> Vec<(Vec<u8>, Option<Vec<u8>>)> {
    out
}

fn out_mix<'a>(out: &'a [(Vec<u8>, Option<Vec<u8>>)], k: &[u8]) -> Option<&'a Vec<u8>> {
    out.iter().find(|(kk, _)| kk == k).and_then(|(_, v)| v.as_ref())
}

/// Replay: apply each real commit; before it, predict from the prior state and compare per family.
pub fn run(dir: &Path, bodies: &[std::path::PathBuf], rosters: &BTreeMap<u64, Vec<B32>>, weights: &BTreeMap<B32, u64>, active: &BTreeMap<B32, u64>) -> Result<Report> {
    use std::io::{BufRead, BufReader, Read};
    let mut body_of: BTreeMap<u64, Vec<Vec<u8>>> = BTreeMap::new();
    for p in bodies {
        let f = std::fs::File::open(p)?;
        let rd: Box<dyn Read> = if p.extension().map(|e| e == "gz").unwrap_or(false) { Box::new(flate2::read::GzDecoder::new(f)) } else { Box::new(f) };
        for l in BufReader::new(rd).lines() {
            let l = l?;
            let v: Value = serde_json::from_str(&l)?;
            let h = v["height"].as_u64().unwrap_or(0);
            if h >= 37415 {
                if let Some(x) = v["body"].as_str() {
                    body_of.entry(h).or_default().push(hex::decode(x)?);
                }
            }
        }
    }
    let (mut rec, commits) = crate::state::load_snapshot_and_commits(dir)?;
    let mut stats: BTreeMap<String, FamilyStat> = BTreeMap::new();
    let mut rep = Report::default();
    // the first commit has no parent block in the export: its slot is the tail of the 0a06 fee-share window (R4 of the Python predictor)
    let mut parent_slot: Option<u64> = rec.keys().filter(|k| k.len() == 10 && k[0] == 0x0a && k[1] == 0x06).map(|k| u64::from_be_bytes(k[2..10].try_into().unwrap())).max();
    let tdh = bodies.iter().filter_map(|p| p.parent()?.parent().map(|d| d.join("tdh-account-weights-20785.json"))).chain([std::path::PathBuf::from("testdata/consensus/tdh-account-weights-20785.json")]).find(|p| p.exists()).and_then(|p| crate::predict_sys::TdhWeights::parse(&std::fs::read_to_string(p).ok()?).ok()).map(crate::predict_sys::TdhTables::single);
    let mut rosters_l = rosters.clone();
    let mut dw: BTreeMap<u64, DayW> = BTreeMap::new();
    dw.insert(20784, DayW { w: weights.clone(), act: active.clone() });
    let mut cur_slot: Option<u64> = None;
    for c in commits {
        let seq = c["seq"].as_u64().unwrap();
        rep.commits += 1;
        let actual: BTreeMap<Vec<u8>, Option<Vec<u8>>> = c["ops"]
            .as_array()
            .unwrap()
            .iter()
            .map(|o| {
                let key = hex::decode(o[0].as_str().unwrap()).unwrap();
                let v = if o[1] == "put" { Some(hex::decode(o[2].as_str().unwrap()).unwrap()) } else { None };
                (key, v)
            })
            .collect();
        // pick the candidate body (fork variants) whose prediction matches best
        if let Some(cands) = body_of.get(&seq) {
            let mut best: Option<(usize, Vec<(Vec<u8>, Option<Vec<u8>>)>)> = None;
            let mut best_slot: Option<u64> = None;
            for b in cands {
                if let Ok(p) = predict(b, &rec, &Ctx { rosters: &rosters_l, dw: &dw, parent_slot, tdh: tdh.as_ref(), seq: Some(seq), import: None, waves: None, fee_cover: Default::default(), guess: Default::default(), leaves: None }) {
                    let m = p.iter().filter(|(k, v)| actual.get(k) == Some(v)).count();
                    if best.as_ref().map(|x| m > x.0).unwrap_or(true) {
                        best = Some((m, p));
                        best_slot = body_slot(b);
                    }
                }
            }
            cur_slot = best_slot;
            parent_slot = best_slot.or(parent_slot);
            if let Some((_, p)) = best {
                let pm: BTreeMap<&Vec<u8>, &Option<Vec<u8>>> = p.iter().map(|(k, v)| (k, v)).collect();
                let mut bad: Vec<String> = vec![];
                for (k, v) in &actual {
                    rep.real_ops += 1;
                    if pm.get(k).map(|x| *x == v).unwrap_or(false) {
                        rep.real_ops_predicted += 1;
                    } else {
                        let f = hex::encode(&k[..2.min(k.len())]);
                        *rep.unpredicted_by_family.entry(f.clone()).or_default() += 1;
                        if !bad.contains(&f) { bad.push(f); }
                    }
                }
                for (k, v) in &p {
                    if actual.get(k) != Some(v) { let f = format!("wrong:{}", hex::encode(&k[..2])); if !bad.contains(&f) { bad.push(f); } }
                }
                rep.commits_with_body += 1;
                if bad.is_empty() { rep.fully_predicted += 1; } else if (rep.first_not_full.len() < 12 || std::env::var("PRED_ALL").is_ok()) { rep.first_not_full.push((seq, bad)); }
                if std::env::var("PRED_DEBUG").ok().and_then(|x| x.parse::<u64>().ok()) == Some(seq) {
                    for (k, v) in &p {
                        if actual.get(k) != Some(v) {
                            eprintln!("WRONG {} pred {:?} actual {:?}", hex::encode(k), v.as_ref().map(hex::encode), actual.get(k).map(|x| x.as_ref().map(hex::encode)));
                        }
                    }
                    for (k, v) in &actual {
                        if !pm.contains_key(k) {
                            eprintln!("UNPRED {} {:?}", hex::encode(k), v.as_ref().map(hex::encode));
                        }
                    }
                }
                for (k, v) in p {
                    let fam = hex::encode(&k[..2]);
                    let s = stats.entry(fam).or_default();
                    s.predicted += 1;
                    if actual.get(&k) == Some(&v) {
                        s.matched += 1;
                    } else {
                        s.missed += 1;
                        s.first_miss.get_or_insert(seq);
                    }
                }
            }
        }
        let new_rosters: Vec<u64> = actual.iter().filter(|(k, v)| k.len() == 6 && k[0] == 0x0c && k[1] == 0x17 && v.is_some()).map(|(k, _)| u32::from_be_bytes(k[2..6].try_into().unwrap()) as u64).collect();
        for (k, v) in actual {
            match v {
                Some(v) => {
                    rec.insert(k, v);
                }
                None => {
                    rec.remove(&k);
                }
            }
        }
        // the 22:00 fix creates roster(D+1): rebuild it (keys and weights) from the post-commit 0c13/0c15 state
        for d in new_rosters {
            if let (false, Some(prev), Some(sl)) = (rosters_l.contains_key(&d), rosters_l.get(&(d - 1)), cur_slot) {
                let (ids, w) = derive_roster_next_l(&rec, prev, crate::state::GENESIS_MS + sl * crate::state::SLOT_MS, None);
                rosters_l.insert(d, ids);
                dw.insert(d, w);
            }
        }
    }
    rep.families = stats;
    Ok(rep)
}

/// FFG step at the first block of epoch `e` (FINALITY.md sections 3-4): `v` is the new 0c1a value (A/B already rolled),
/// `p` the old one. Epochs tested: e-2 with the old A and e-1 with the old B.
fn ffg_step(v: &mut [u8], p: &[u8], e: u64, prior: &dyn View, out: &[(Vec<u8>, Option<Vec<u8>>)]) {
    let u = |b: &[u8], a: usize| u64::from_be_bytes(b[a..a + 8].try_into().unwrap());
    let (old_a, old_b) = (u(p, 125), u(p, 133));
    let (old_bits, pj, cj) = (p[4], u(p, 5), u(p, 45));
    let (pj_root, cj_root) = (p[13..45].to_vec(), p[53..85].to_vec());
    let fin_before = (p[85..125].to_vec(), 0u8);
    let _ = fin_before;
    let ck = |ep: u64| -> Option<Vec<u8>> {
        let mut k = vec![0x0c, 0x18];
        k.extend(ep.to_be_bytes());
        prior.get(&k).or_else(|| out.iter().find(|(kk, _)| kk == &k).and_then(|(_, v)| v.clone())).map(|x| x[4..36].to_vec())
    };
    let tally_ok = |ep: u64, t: u64| -> bool {
        let day = crate::consensus::model::day_of_slot(ep * 8) as u32;
        let mut k = vec![0x0c, 0x17];
        k.extend(day.to_be_bytes());
        let Some(r) = prior.get(&k) else { return false };
        let (w, x, f) = (u(&r, 76) as u128, u(&r, 84) as u128, u(&r, 92) as u128);
        let m = std::cmp::max(2 * x, w.saturating_sub(f));
        2 * m < 6 * t as u128
    };
    let mut bits = (old_bits << 1) & 0xe;
    let (mut ncj, mut ncj_root) = (cj, cj_root.clone());
    if e >= 3 && tally_ok(e - 2, old_a) {
        if let Some(r) = ck(e - 2) { ncj = e - 2; ncj_root = r; bits |= 2; }
    }
    if e >= 2 && tally_ok(e - 1, old_b) {
        if let Some(r) = ck(e - 1) { ncj = e - 1; ncj_root = r; bits |= 1; }
    }
    let cur = e - 1;
    let mut fin: Option<(u64, Vec<u8>)> = None;
    if bits & 0xe == 0xe && pj + 3 == cur { fin = Some((pj, pj_root.clone())); }
    if bits & 0x6 == 0x6 && pj + 2 == cur { fin = Some((pj, pj_root.clone())); }
    if bits & 0x7 == 0x7 && cj + 2 == cur { fin = Some((cj, cj_root.clone())); }
    if bits & 0x3 == 0x3 && cj + 1 == cur { fin = Some((cj, cj_root.clone())); }
    v[4] = bits;
    v[5..13].copy_from_slice(&cj.to_be_bytes());
    v[13..45].copy_from_slice(&cj_root);
    v[45..53].copy_from_slice(&ncj.to_be_bytes());
    v[53..85].copy_from_slice(&ncj_root);
    if let Some((fe, fr)) = fin {
        v[85..93].copy_from_slice(&fe.to_be_bytes());
        v[93..125].copy_from_slice(&fr);
    }
    let y = u(p, 141) + 1;
    v[141..149].copy_from_slice(&y.to_be_bytes());
}

/// One tally row (`0d05` / `0d06`) of a candidate: skipped when the candidate's total is zero and the row does not exist yet, or when the row already holds the value.
fn put_tally(ov: &mut BTreeMap<Vec<u8>, Option<Vec<u8>>>, prior: &dyn View, k: Vec<u8>, v: Vec<u8>, total: u64) {
    let cur = match ov.get(&k) {
        Some(o) => o.clone(),
        None => prior.get(&k),
    };
    if cur.as_ref() == Some(&v) || (total == 0 && cur.is_none()) {
        return;
    }
    ov.insert(k, Some(v));
}

#[cfg(test)]
mod tally_tests {
    use super::*;
    /// The 284-byte item of the TdhDailyApply of day 20788 (block 46,363; public chain data) and the root of its 50-key attest, which passed.
    /// The block's second attest (2 keys, root 421f8294..) did not: 0d08 must hold the first (official answer key, 2026-12-23).
    #[test]
    fn the_day_root_of_the_daily_item_is_the_root_the_block_attested_first() {
        let item = hex::decode("00005134000000006b0e0e00e8b260b3ed1fd294ecc40c35eca110a58aea19a60df896a7a0851c6b95805de5000000000194d6d577de84f242c1ccce9281c5107b963b7e0b1892051c9c0aee90afbf7ff68ebd7e000000006b0e0dff294b344aeb05713c51423256bf676118f8dc566a9abcedb68301281eeeafaa5200002bbb000028070000000083a6e2c78c325a2e6d45ccc4cf49ed101a55d6558067e0ad5438525e1440b2c6848ecebb0001fc1ff1cca382993cd7a492122acf37420200f3f59a4dd2a7703bb9d0178ffdc056d4000000089bd96e9365bf39b1ad46fbcc6c8afae9ca609aedaa1a133391983a921eab6449000000004031518f5f82d991d298b304282f5d8fdded79771a2e481ac55d3666676687af00000000").unwrap();
        assert_eq!(item.len(), 284);
        assert_eq!(&daily_day_root(&item)[..4], &[0x22, 0x3f, 0x86, 0xec]);
    }
    struct E;
    impl View for E {
        fn get(&self, _: &[u8]) -> Option<Vec<u8>> { None }
        fn scan(&self, _: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> { vec![] }
    }
    #[test]
    fn a_candidate_with_total_zero_writes_no_tally_row() {
        let mut ov = BTreeMap::new();
        let k = vec![0x0d, 0x05, 0, 0, 0x51, 0x35, 0, 0, 0x51, 0x35, 0x41];
        let mut v = vec![0x0d, 0x05, 0, 1];
        v.extend([0u8; 32]);
        put_tally(&mut ov, &E, k.clone(), v.clone(), 0);
        assert!(ov.is_empty());
        // a nonzero total is written, and a row that exists is updated even to zero
        let mut v2 = v.clone();
        v2[10] = 5;
        put_tally(&mut ov, &E, k.clone(), v2.clone(), 7);
        assert_eq!(ov[&k], Some(v2.clone()));
        put_tally(&mut ov, &E, k.clone(), v, 0);
        assert_ne!(ov[&k], Some(v2));
    }
}


/// `rule19::standing::seed_apply` over the overlay: the cursor `0b16` and the day groups `0b15` (raw records, spec BLOCK-END-RULE19 section 3.5), the parent's RANDAO mix from `0c10`.
fn standing_seed(ov: &mut crate::predict_sys::Ov, prior: &dyn View, slot: u64, height: u64) -> Result<u64, crate::tx_exec::Unsupported> {
    use crate::rule19::standing::{seed_apply, Cursor, Group, SeedErr, Store};
    let day = crate::consensus::model::day_of_slot(slot) as u32;
    let bad = |what: &str| crate::tx_exec::Unsupported(format!("standing seed (rule 19): {what}"));
    let mut st = Store::default();
    if let Some(c) = ov.get(&crate::predict_sys::key(0x0b16, &[])) {
        st.cursor = Some(Cursor::decode(c.get(4..).unwrap_or(&[])).map_err(|_| bad("the seed cursor does not decode"))?);
    }
    let first_group = st.cursor.map_or(day / 32, |c| (c.day / 32).saturating_sub(2));
    for g in first_group..=day / 32 {
        if let Some(b) = ov.get(&crate::predict_sys::key(0x0b15, &[&g.to_be_bytes()])) {
            st.groups.insert(g, Group::decode(b.get(4..).unwrap_or(&[])).map_err(|_| bad("a day-seeds group does not decode"))?);
        }
    }
    let before: Vec<u32> = st.groups.keys().copied().collect();
    let mix: Option<crate::hash::B32> = prior.get(&vec![0x0c, 0x10]).filter(|v| v.len() >= 36).map(|v| v[4..36].try_into().unwrap());
    let used = seed_apply(&mut st, day, height, 2_880, mix.as_ref()).map_err(|e| match e { SeedErr::MissingRandao => bad("no RANDAO state"), SeedErr::Corrupt(w) => bad(w) })?;
    for g in before.iter().filter(|g| !st.groups.contains_key(g)) {
        ov.del(crate::predict_sys::key(0x0b15, &[&g.to_be_bytes()]));
    }
    for (g, grp) in &st.groups {
        let k = crate::predict_sys::key(0x0b15, &[&g.to_be_bytes()]);
        let v = [&[0x0b, 0x15, 0, 1][..], &grp.encode()].concat();
        if ov.get(&k).as_deref() != Some(&v[..]) { ov.put(k, v); }
    }
    if let Some(c) = st.cursor {
        let k = crate::predict_sys::key(0x0b16, &[]);
        let v = [&[0x0b, 0x16, 0, 1][..], &c.encode()].concat();
        if ov.get(&k).as_deref() != Some(&v[..]) { ov.put(k, v); }
    }
    Ok(used)
}
