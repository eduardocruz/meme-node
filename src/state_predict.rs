//! State-transition prediction: predict the ops a block's commit contains from its body and the prior state,
//! then compare with the real commit (first slice: the per-block RANDAO and fee-market writes).
use crate::body::parse_body;
use crate::hash::B32;
use anyhow::{anyhow, Result};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::Path;

pub type Rec = BTreeMap<Vec<u8>, Vec<u8>>;

#[derive(Default, Debug, serde::Serialize)]
pub struct FamilyStat {
    pub predicted: usize,
    pub matched: usize,
    pub missed: usize,
    pub first_miss: Option<u64>,
}

/// Predicted ops (key, Some(value) = put / None = delete) of one block for the families this slice covers.
pub struct Ctx<'a> {
    pub rosters: &'a BTreeMap<u64, Vec<B32>>,
    /// Key weights of day 20784 (live roster); committee weight sums are only known for that day.
    pub weights: &'a BTreeMap<B32, u64>,
    /// Slot of the parent block, when known.
    pub parent_slot: Option<u64>,
}

pub fn predict(body: &[u8], prior: &Rec, cx: &Ctx) -> Result<Vec<(Vec<u8>, Option<Vec<u8>>)>> {
    let rosters = cx.rosters;
    predict_inner(body, prior, rosters, cx)
}

fn predict_inner(body: &[u8], prior: &Rec, rosters: &BTreeMap<u64, Vec<B32>>, cx: &Ctx) -> Result<Vec<(Vec<u8>, Option<Vec<u8>>)>> {
    let b = parse_body(body)?;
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
    if !b.sections.iter().any(|s| s.0 == 6) {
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
        // V3: fee-share windows 0a06 / 0a07 (amount = sum of the slot committee's weights, known for day 20784 only)
        let day = crate::consensus::model::day_of_slot(slot);
        let mut amount: Option<u128> = None;
        if day == 20784 {
            if let Some(ids) = rosters.get(&day) {
                let mut mk = vec![0x0c, 0x11];
                mk.extend(eb.saturating_sub(2).to_be_bytes());
                if let Some(m) = prior.get(&mk).or_else(|| out_mix(&out, &mk)) {
                    let mix: B32 = m[4..36].try_into()?;
                    let mut sorted = ids.clone();
                    sorted.sort();
                    let com = crate::consensus::committees::construct(&sorted, eb, &mix, &crate::hash::NETWORK_ID);
                    if let Some(c) = com.get((slot % 8) as usize).and_then(|x| x.first()) {
                        amount = Some(c.iter().map(|k| *cx.weights.get(k).unwrap_or(&0) as u128).sum());
                    }
                }
            }
        }
        if let Some(amount) = amount {
            let first = eb != ps / 8;
            let min_live = if first { slot_floor(eb) } else { 0 };
            // live entries of the prior state
            let mut live: BTreeMap<u64, Vec<u8>> = prior
                .iter()
                .filter(|(k, _)| k.len() == 10 && k[0] == 0x0a && k[1] == 0x06)
                .map(|(k, v)| (u64::from_be_bytes(k[2..10].try_into().unwrap()), v.clone()))
                .collect();
            if first {
                for sl in live.keys().cloned().collect::<Vec<_>>() {
                    if sl < min_live {
                        live.remove(&sl);
                        let mut k = vec![0x0a, 0x06];
                        k.extend(sl.to_be_bytes());
                        out.push((k, None));
                    }
                }
            }
            if let Some((_, tail)) = live.iter_mut().next_back() {
                let n = tail.len();
                tail[n - 8..].copy_from_slice(&slot.to_be_bytes());
            }
            let mut nv = vec![0x0a, 0x06, 0, 1];
            nv.extend((first as u128).to_be_bytes());
            nv.extend(amount.to_be_bytes());
            nv.extend(0u128.to_be_bytes());
            nv.extend(0u64.to_be_bytes());
            live.insert(slot, nv);
            for (sl, v) in &live {
                let mut k = vec![0x0a, 0x06];
                k.extend(sl.to_be_bytes());
                out.push((k, Some(v.clone())));
            }
            let head = *live.keys().next().unwrap();
            let mut v7 = vec![0x0a, 0x07, 0, 1];
            v7.extend(head.to_be_bytes());
            v7.extend(slot.to_be_bytes());
            v7.extend(0u128.to_be_bytes());
            out.push((vec![0x0a, 0x07], Some(v7)));
        }
    }
    // 0c19 participation: bit i (LSB first) of the epoch's bitmap = i-th key of the key_id-sorted roster of the vote's day,
    // set when a vote of that epoch's committee seat with multiplicity > 0 is included.
    let mut bm: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
    if let Some(votes) = b.sections.iter().find(|s| s.0 == 3) {
        for it in &votes.1 {
            let v = crate::votes::parse_vote(it)?;
            let e = v.slot / 8;
            let day = crate::consensus::model::day_of_slot(v.slot);
            let Some(ids) = rosters.get(&day) else { return Ok(out_without_participation(out)) };
            let mut sorted = ids.clone();
            sorted.sort();
            let mut mk = vec![0x0c, 0x11];
            mk.extend(e.saturating_sub(2).to_be_bytes());
            let Some(mixrec) = prior.get(&mk).or_else(|| out_mix(&out, &mk)) else { return Ok(out_without_participation(out)) };
            let mix: B32 = mixrec[4..36].try_into()?;
            let com = crate::consensus::committees::construct(&sorted, e, &mix, &crate::hash::NETWORK_ID);
            let Some(seats) = com.get((v.slot % 8) as usize).and_then(|x| x.first()) else { return Ok(out_without_participation(out)) };
            if seats.len() != v.seats.len() {
                return Ok(out_without_participation(out));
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
            for (key, m) in seats.iter().zip(&v.seats) {
                if *m != 0 {
                    if let Ok(i) = sorted.binary_search(key) {
                        entry[i / 8] |= 1 << (i % 8);
                    }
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
    Ok(out)
}

fn body_slot(body: &[u8]) -> Option<u64> {
    let b = parse_body(body).ok()?;
    let c = &b.sections.iter().find(|s| s.0 == 1)?.1[0];
    Some(u64::from_be_bytes(c[0..8].try_into().ok()?))
}

fn slot_floor(eb: u64) -> u64 {
    eb.saturating_sub(1) * 8
}

fn out_without_participation(out: Vec<(Vec<u8>, Option<Vec<u8>>)>) -> Vec<(Vec<u8>, Option<Vec<u8>>)> {
    out
}

fn out_mix<'a>(out: &'a [(Vec<u8>, Option<Vec<u8>>)], k: &[u8]) -> Option<&'a Vec<u8>> {
    out.iter().find(|(kk, _)| kk == k).and_then(|(_, v)| v.as_ref())
}

/// Replay: apply each real commit; before it, predict from the prior state and compare per family.
pub fn run(dir: &Path, bodies: &[std::path::PathBuf], rosters: &BTreeMap<u64, Vec<B32>>, weights: &BTreeMap<B32, u64>) -> Result<BTreeMap<String, FamilyStat>> {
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
    let mut parent_slot: Option<u64> = None;
    for c in commits {
        let seq = c["seq"].as_u64().unwrap();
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
                if let Ok(p) = predict(b, &rec, &Ctx { rosters, weights, parent_slot }) {
                    let m = p.iter().filter(|(k, v)| actual.get(k) == Some(v)).count();
                    if best.as_ref().map(|x| m > x.0).unwrap_or(true) {
                        best = Some((m, p));
                        best_slot = body_slot(b);
                    }
                }
            }
            parent_slot = best_slot.or(parent_slot);
            if let Some((_, p)) = best {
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
    }
    Ok(stats)
}
