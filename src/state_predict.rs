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
    /// Same, zero for inactive keys (what a vote credit adds).
    pub active: &'a BTreeMap<B32, u64>,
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
    let mut credited: Vec<(B32, u64)> = vec![]; // (key, vote epoch), in order
    let mut credited_slot: Vec<(B32, u64)> = vec![]; // (key, vote slot): the t_last renewals of this block
    let mut credits_ok = true;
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
            // a vote is valid iff its target root is the stored checkpoint of its target epoch (V4)
            let mut ck = vec![0x0c, 0x18];
            ck.extend(v.tgt_epoch.to_be_bytes());
            let valid = match prior.get(&ck).or_else(|| out_mix(&out, &ck)) {
                Some(c) => c.len() == 36 && c[4..36] == v.tgt_root,
                None => false,
            };
            for (key, m) in seats.iter().zip(&v.seats) {
                if *m != 0 {
                    if let Ok(i) = sorted.binary_search(key) {
                        let was = entry[i / 8] >> (i % 8) & 1 == 1;
                        entry[i / 8] |= 1 << (i % 8);
                        if valid && !was {
                            credited.push((*key, e));
                            credited_slot.push((*key, v.slot));
                        }
                    } else {
                        credits_ok = false;
                    }
                }
            }
        }
    }
    // V4: 0912 per-key stats (credited keys + proposer) and 0c1a accumulated weights, for blocks of day 20784
    let day_now = crate::consensus::model::day_of_slot(slot);
    if credits_ok && day_now == 20784 && !cx.weights.is_empty() {
        let proposer: B32 = ctx[64..96].try_into()?;
        let cycle_day = (day_now as u32).to_be_bytes();
        let mut keys: BTreeMap<B32, (bool, u128)> = BTreeMap::new(); // key -> (is proposer, credited weight)
        for (k, _) in &credited {
            keys.entry(*k).or_default().1 += *cx.weights.get(k).unwrap_or(&0) as u128;
        }
        keys.entry(proposer).or_default().0 = true;
        let mut all_ok = true;
        let mut recs = vec![];
        for (k, (is_prop, w)) in &keys {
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
                _ => all_ok = false,
            }
        }
        if all_ok {
            out.extend(recs);
        }
        if let (Some(ps), Some(p)) = (cx.parent_slot, prior.get(&vec![0x0c, 0x1a])) {
            if p.len() == 149 {
                let eb = slot / 8;
                let (mut wa, mut wb) = (u64::from_be_bytes(p[125..133].try_into()?), u64::from_be_bytes(p[133..141].try_into()?));
                if eb != ps / 8 {
                    wa = wb;
                    wb = 0;
                }
                for (k, e) in &credited {
                    let w = *cx.active.get(k).unwrap_or(&0);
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
                    ffg_step(&mut v, p, eb, prior, &out);
                }
                if &v != p {
                    out.push((vec![0x0c, 0x1a], Some(v)));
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
                    if let Some(a) = prior.get(&kk).and_then(|v| v.get(4..36)) {
                        let e = touches.entry(a.try_into()?).or_default();
                        *e = (*e).max(start(*vs));
                    }
                }
                let pa = crate::roster_derive::accounts_of_keys(prior, prev);
                if let Ok(f) = crate::roster_derive::fix_predict(prior, day, t_ms, &pa, &touches) {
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
pub fn run(dir: &Path, bodies: &[std::path::PathBuf], rosters: &BTreeMap<u64, Vec<B32>>, weights: &BTreeMap<B32, u64>, active: &BTreeMap<B32, u64>) -> Result<BTreeMap<String, FamilyStat>> {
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
                if let Ok(p) = predict(b, &rec, &Ctx { rosters, weights, active, parent_slot }) {
                    let m = p.iter().filter(|(k, v)| actual.get(k) == Some(v)).count();
                    if best.as_ref().map(|x| m > x.0).unwrap_or(true) {
                        best = Some((m, p));
                        best_slot = body_slot(b);
                    }
                }
            }
            parent_slot = best_slot.or(parent_slot);
            if let Some((_, p)) = best {
                if std::env::var("PRED_DEBUG").ok().and_then(|x| x.parse::<u64>().ok()) == Some(seq) {
                    for (k, v) in &p {
                        if actual.get(k) != Some(v) {
                            eprintln!("MISS {} pred {:?} actual {:?}", hex::encode(k), v.as_ref().map(hex::encode), actual.get(k).map(|x| x.as_ref().map(hex::encode)));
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

/// FFG step at the first block of epoch `e` (FINALITY.md sections 3-4): `v` is the new 0c1a value (A/B already rolled),
/// `p` the old one. Epochs tested: e-2 with the old A and e-1 with the old B.
fn ffg_step(v: &mut [u8], p: &[u8], e: u64, prior: &Rec, out: &[(Vec<u8>, Option<Vec<u8>>)]) {
    let u = |b: &[u8], a: usize| u64::from_be_bytes(b[a..a + 8].try_into().unwrap());
    let (old_a, old_b) = (u(p, 125), u(p, 133));
    let (old_bits, pj, cj) = (p[4], u(p, 5), u(p, 45));
    let (pj_root, cj_root) = (p[13..45].to_vec(), p[53..85].to_vec());
    let fin_before = (p[85..125].to_vec(), 0u8);
    let _ = fin_before;
    let ck = |ep: u64| -> Option<Vec<u8>> {
        let mut k = vec![0x0c, 0x18];
        k.extend(ep.to_be_bytes());
        prior.get(&k).cloned().or_else(|| out.iter().find(|(kk, _)| kk == &k).and_then(|(_, v)| v.clone())).map(|x| x[4..36].to_vec())
    };
    let tally_ok = |ep: u64, t: u64| -> bool {
        let day = crate::consensus::model::day_of_slot(ep * 8) as u32;
        let mut k = vec![0x0c, 0x17];
        k.extend(day.to_be_bytes());
        let Some(r) = prior.get(&k) else { return false };
        let (w, x, f) = (u(r, 76) as u128, u(r, 84) as u128, u(r, 92) as u128);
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
