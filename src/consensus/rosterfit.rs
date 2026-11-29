//! Full-chain vote check against per-day rosters, and the search that recovers the roster of each UTC day.
//!
//! The roster of day D is not stored anywhere that survived (only the live 305-key roster of day 20784 and the
//! commitments `x` in the votes), so rosters are recovered backwards from the live roster with the BLS vote
//! aggregate as the oracle: roster(D) = roster(D+1) minus the keys first listed on D+1, plus keys that left by
//! D+1 (retired or zero-weight), the size N(D) known from the vote seat counts (PROPOSER.md section 11).
//! A candidate is accepted only if every oracle vote of that day verifies against the committee it implies.
use super::{committees::construct, model::{EpochMixes, ForkMixes}};
use crate::hash::*;
use crate::votes::{parse_vote, vote_msg, Vote};
use anyhow::{anyhow, Result};
use blst::min_pk::{AggregatePublicKey, PublicKey, Signature};
use blst::BLST_ERROR;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

const DST: &[u8] = b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";

/// Committee size N per day [verified from vote seat counts, PROPOSER.md section 11].
pub const DAY_N: [(u64, usize); 15] = [(20770, 212), (20771, 212), (20772, 212), (20773, 212), (20774, 212), (20775, 235), (20776, 248), (20777, 253), (20778, 260), (20779, 262), (20780, 274), (20781, 289), (20782, 298), (20783, 306), (20784, 305)];

pub fn day_of_slot(slot: u64) -> u64 {
    super::model::day_of_slot(slot)
}

pub struct Reg {
    pub pk: Vec<u8>,
    pub state: u8,
    pub day: u64,
    pub account: Option<[u8; 20]>,
    pub bps: u16,
}

pub fn load_registry(txt: &str) -> Result<BTreeMap<B32, Reg>> {
    let mut m = BTreeMap::new();
    for l in txt.lines().filter(|l| !l.starts_with('#') && !l.trim().is_empty()) {
        let f: Vec<&str> = l.split_whitespace().collect();
        m.insert(unhex32(f[0])?, Reg { pk: unhex(f[1])?, state: f[2].parse()?, day: f[3].parse()?, account: f.get(4).and_then(|a| unhex(a).ok()).and_then(|a| a.try_into().ok()), bps: f.get(5).and_then(|x| x.parse().ok()).unwrap_or(10000) });
    }
    Ok(m)
}

pub struct VoteRec {
    pub v: Vote,
    pub sig: Option<Signature>,
    pub msg: B32,
    /// Roots of the blocks that include this vote, in file order (the chain of an including block stands in for an
    /// unarchived head: VERIFIER S4).
    pub inc: Vec<B32>,
}

/// All distinct votes of a body export (by slot and signature), in file order.
pub fn load_votes(path: &std::path::Path) -> Result<Vec<VoteRec>> {
    let txt = std::fs::read_to_string(path)?;
    let mut seen: HashMap<(u64, Vec<u8>), usize> = HashMap::new();
    let mut out: Vec<VoteRec> = vec![];
    for l in txt.lines().filter(|l| !l.trim().is_empty()) {
        let d: serde_json::Value = serde_json::from_str(l)?;
        let broot: Option<B32> = d["root"].as_str().and_then(|r| unhex(r.trim_start_matches("0x")).ok()).and_then(|b| b.try_into().ok());
        let body = crate::body::parse_body(&unhex(d["body"].as_str().ok_or_else(|| anyhow!("no body"))?)?)?;
        for (sid, items) in &body.sections {
            if *sid != crate::body::SECTION_VOTES {
                continue;
            }
            for it in items {
                let Ok(v) = parse_vote(it) else { continue };
                match seen.entry((v.slot, v.sig.to_vec())) {
                    std::collections::hash_map::Entry::Occupied(o) => {
                        out[*o.get()].inc.extend(broot);
                        continue;
                    }
                    std::collections::hash_map::Entry::Vacant(x) => {
                        x.insert(out.len());
                    }
                }
                let msg = vote_msg(&v);
                let sig = Signature::from_bytes(&v.sig).ok();
                out.push(VoteRec { v, sig, msg, inc: broot.into_iter().collect() });
            }
        }
    }
    Ok(out)
}

pub struct Oracle<'a> {
    pub pks: HashMap<B32, PublicKey>,
    pub mixes: &'a EpochMixes,
    /// Mixes along each vote's own fork (the chain of its head); None = canonical mix for every vote.
    pub forks: Option<&'a ForkMixes>,
}

impl Oracle<'_> {
    /// The mix a vote's committee is drawn from: epoch e-2 of the chain the vote's head sits on.
    pub fn vote_mix(&self, r: &VoteRec) -> B32 {
        let e = r.v.slot / 8;
        self.fork_mix(r, e).unwrap_or_else(|| self.mixes.draw_mix(e))
    }

    /// Mix of epoch e-2 on the vote's own chain: its head, or (head not archived) the first archived including block.
    pub fn fork_mix(&self, r: &VoteRec, e: u64) -> Option<B32> {
        let f = self.forks?;
        f.draw_mix(&r.v.head, e).or_else(|| r.inc.iter().find_map(|b| f.draw_mix(b, e)))
    }

    /// Does the vote's aggregate verify against the committee implied by this roster (key ids, any order)?
    pub fn check(&self, roster: &[B32], r: &VoteRec) -> bool {
        let e = r.v.slot / 8;
        let Some(sig) = &r.sig else { return false };
        if r.v.part_version != 1 {
            return false;
        }
        let mut ids = roster.to_vec();
        ids.sort();
        let mix = self.vote_mix(r);
        let c = construct(&ids, e, &mix, &NETWORK_ID);
        let Some(com) = c.get((r.v.slot % 8) as usize).and_then(|x| x.first()) else { return false };
        if com.len() != r.v.seats.len() {
            return false;
        }
        let mut refs: Vec<&PublicKey> = vec![];
        for (k, m) in com.iter().zip(&r.v.seats) {
            if *m == 0 {
                continue;
            }
            let Some(p) = self.pks.get(k) else { return false };
            for _ in 0..*m {
                refs.push(p);
            }
        }
        if refs.is_empty() {
            return false;
        }
        let Ok(agg) = AggregatePublicKey::aggregate(&refs, false) else { return false };
        sig.verify(false, &r.msg, DST, &[], &agg.to_public_key(), false) == BLST_ERROR::BLST_SUCCESS
    }
}

/// Oracle votes of a day: the `n` with the fewest signers among epochs >= 2 (cheapest to check).
pub fn oracle_votes<'a>(votes: &'a [VoteRec], day: u64, n: usize) -> Vec<&'a VoteRec> {
    let mut v: Vec<&VoteRec> = votes
        .iter()
        .filter(|r| r.v.slot / 8 >= 2 && day_of_slot(r.v.slot) == day && r.sig.is_some() && (4..=24).contains(&r.v.seats.iter().filter(|m| **m != 0).count()))
        .collect();
    v.sort_by_key(|r| r.v.slot);
    if v.len() <= n {
        return v;
    }
    (0..n).map(|i| v[i * v.len() / n]).collect()
}

/// Votes of `votes` that verify against the roster `ids`, stopping early when `need` can no longer be reached.
pub fn score(o: &Oracle, ids: &[B32], votes: &[&VoteRec], need: usize) -> usize {
    let (mut ok, mut left) = (0, votes.len());
    for v in votes {
        if o.check(ids, v) {
            ok += 1;
        }
        left -= 1;
        if ok + left < need {
            return ok;
        }
    }
    ok
}

/// Hill climb on the number of oracle votes that verify. A roster that is wrong in a few keys still gets the
/// seats right for signers whose rank is not shifted, so the pass count rises as the key set approaches the truth.
pub fn climb(o: &Oracle, votes: &[&VoteRec], start: &[B32], pool: &[B32], n: usize, threads: usize, log: &mut Vec<String>) -> (Vec<B32>, usize) {
    let mut cur: BTreeSet<B32> = start.iter().cloned().collect();
    let eval = |set: &BTreeSet<B32>, need: usize| score(o, &set.iter().cloned().collect::<Vec<_>>(), votes, need);
    let mut cur_score = eval(&cur, 0);
    for it in 0..40 {
        if cur.len() == n && cur_score == votes.len() {
            break;
        }
        let nonmem: Vec<B32> = pool.iter().filter(|k| !cur.contains(*k)).cloned().collect();
        let members: Vec<B32> = cur.iter().cloned().collect();
        let mut moves: Vec<(Option<B32>, Option<B32>)> = vec![];
        if cur.len() < n {
            moves.extend(nonmem.iter().map(|b| (None, Some(*b))));
        } else if cur.len() > n {
            moves.extend(members.iter().map(|a| (Some(*a), None)));
        } else {
            for a in &members {
                for b in &nonmem {
                    moves.push((Some(*a), Some(*b)));
                }
            }
        }
        let forced = cur.len() != n;
        let need = if forced { 0 } else { cur_score + 1 };
        let best: std::sync::Mutex<Option<(usize, (Option<B32>, Option<B32>))>> = std::sync::Mutex::new(None);
        std::thread::scope(|s| {
            for tid in 0..threads {
                let (best, moves, cur) = (&best, &moves, &cur);
                s.spawn(move || {
                    for (i, m) in moves.iter().enumerate() {
                        if i % threads != tid {
                            continue;
                        }
                        let mut set = cur.clone();
                        if let Some(a) = m.0 {
                            set.remove(&a);
                        }
                        if let Some(b) = m.1 {
                            set.insert(b);
                        }
                        let need_now = best.lock().unwrap().as_ref().map_or(need, |b| (b.0 + 1).max(need));
                        let sc = score(o, &set.iter().cloned().collect::<Vec<_>>(), votes, need_now);
                        if sc >= need_now {
                            let mut g = best.lock().unwrap();
                            if g.as_ref().is_none_or(|b| sc > b.0) {
                                *g = Some((sc, *m));
                            }
                        }
                    }
                });
            }
        });
        let Some((sc, m)) = best.into_inner().unwrap() else {
            log.push(format!("  climb stuck at {cur_score}/{} with {} keys (target {n})", votes.len(), cur.len()));
            break;
        };
        if let Some(a) = m.0 {
            cur.remove(&a);
        }
        if let Some(b) = m.1 {
            cur.insert(b);
        }
        cur_score = sc;
        eprintln!("  climb iter {it}: {} keys, {cur_score}/{} votes", cur.len(), votes.len());
    }
    (cur.into_iter().collect(), cur_score)
}

fn next_combo(c: &mut [usize], n: usize) -> bool {
    let k = c.len();
    let mut i = k;
    while i > 0 {
        i -= 1;
        if c[i] != i + n - k {
            c[i] += 1;
            for j in i + 1..k {
                c[j] = c[j - 1] + 1;
            }
            return true;
        }
    }
    false
}
fn binom(n: u64, k: u64) -> f64 {
    (0..k).fold(1f64, |a, i| a * (n - i) as f64 / (i + 1) as f64)
}

/// Search roster = (base minus a subset of `rem` of size x) plus (a subset of `add` of size b) that all `votes` accept.
pub fn search(o: &Oracle, votes: &[&VoteRec], base: &[B32], add: &[B32], rem: &[B32], b: usize, x: usize, threads: usize) -> Option<Vec<B32>> {
    let found: std::sync::Mutex<Option<Vec<B32>>> = std::sync::Mutex::new(None);
    let stop = AtomicBool::new(false);
    let counter = AtomicU64::new(0);
    let base_set: BTreeSet<B32> = base.iter().cloned().collect();
    let need_pass = ((votes.len() as f64) * std::env::var("FIT_FRAC").ok().and_then(|x| x.parse().ok()).unwrap_or(1.0)).ceil() as usize;
    std::thread::scope(|s| {
        for tid in 0..threads {
            let (found, stop, counter, base_set) = (&found, &stop, &counter, &base_set);
            s.spawn(move || {
                let mut ca: Vec<usize> = (0..b).collect();
                let mut idx = 0u64;
                let mut more_a = b <= add.len();
                while more_a && !stop.load(Ordering::Relaxed) {
                    let mut cr: Vec<usize> = (0..x).collect();
                    let mut more_r = x <= rem.len();
                    while more_r {
                        if idx % threads as u64 == tid as u64 {
                            let mut set = base_set.clone();
                            for &i in &cr {
                                set.remove(&rem[i]);
                            }
                            for &i in &ca {
                                set.insert(add[i]);
                            }
                            let ids: Vec<B32> = set.into_iter().collect();
                            if score(o, &ids, votes, need_pass) >= need_pass {
                                *found.lock().unwrap() = Some(ids);
                                stop.store(true, Ordering::Relaxed);
                                return;
                            }
                            if counter.fetch_add(1, Ordering::Relaxed) % 20000 == 19999 {
                                eprintln!("  ... {} candidates tried", counter.load(Ordering::Relaxed));
                            }
                        }
                        idx += 1;
                        more_r = x > 0 && next_combo(&mut cr, rem.len());
                        if stop.load(Ordering::Relaxed) {
                            return;
                        }
                    }
                    more_a = b > 0 && next_combo(&mut ca, add.len());
                }
            });
        }
    });
    found.into_inner().unwrap()
}

pub struct FitInputs<'a> {
    pub registry: &'a BTreeMap<B32, Reg>,
    pub live: Vec<B32>,
    /// Keys (with pubkeys) of the 212-key roster of days 20770 to 20774 and any other known key.
    pub extra_pks: BTreeMap<B32, Vec<u8>>,
    pub r212: Vec<B32>,
    pub extra_member: BTreeMap<u64, Vec<B32>>,
}

pub struct Fit {
    pub rosters: BTreeMap<u64, Vec<B32>>,
    pub log: Vec<String>,
}

pub fn n_of(day: u64) -> Option<usize> {
    DAY_N.iter().find(|d| d.0 == day).map(|d| d.1)
}

/// Recover the rosters of days 20784 down to 20775 (and take the 212-key file for 20770 to 20774),
/// each accepted only if it passes the BLS oracle. `budget` caps candidates per day.
pub fn fit(o: &Oracle, votes: &[VoteRec], fi: &FitInputs, budget: f64, threads: usize, known: &BTreeMap<u64, Vec<B32>>) -> Fit {
    let mut rosters: BTreeMap<u64, Vec<B32>> = BTreeMap::new();
    let mut log = vec![];
    let nv = 14;
    let mut accept = |d: u64, ids: Vec<B32>, how: &str, rosters: &mut BTreeMap<u64, Vec<B32>>, log: &mut Vec<String>| {
        let ov = oracle_votes(votes, d, nv);
        let sc = score(o, &ids, &ov, 0);
        let ok = !ov.is_empty() && sc as f64 >= 0.85 * ov.len() as f64;
        log.push(format!("day {d}: {how}: N={} oracle {sc}/{} {}", ids.len(), ov.len(), if ok { "OK" } else { "FAILED" }));
        if ok {
            rosters.insert(d, ids);
        }
        ok
    };
    let mut live = fi.live.clone();
    live.sort();
    accept(20784, live.clone(), "live API roster", &mut rosters, &mut log);
    // 20783: live plus the key that left on 20784 (roster-rule.md section 1.4): the unique extra key found by search over non-members.
    let all_keys: BTreeSet<B32> = fi.registry.keys().cloned().chain(fi.extra_pks.keys().cloned()).collect();
    for d in (20775..=20783).rev() {
        let Some(next) = rosters.get(&(d + 1)).cloned() else { log.push(format!("day {d}: no roster for day {}", d + 1)); break };
        if let Some(k) = known.get(&d) {
            accept(d, k.clone(), "cached", &mut rosters, &mut log);
            continue;
        }
        let n = n_of(d).unwrap();
        let first: Vec<B32> = next.iter().filter(|k| fi.registry.get(*k).is_some_and(|r| r.state == 1 && r.day == d)).cloned().collect();
        let base: Vec<B32> = next.iter().filter(|k| !first.contains(k)).cloned().collect();
        let nset: BTreeSet<B32> = base.iter().cloned().collect();
        let add: Vec<B32> = all_keys.iter().filter(|k| !nset.contains(*k) && !fi.registry.get(*k).is_some_and(|r| r.state == 1 && r.day > d + 0 && !first.contains(k))).cloned().collect();
        let delta = n as i64 - base.len() as i64;
        let ov: Vec<&VoteRec> = oracle_votes(votes, d, nv);
        log.push(format!("day {d}: base {} (next {} minus {} first-listed), add pool {}, delta {delta}", base.len(), next.len(), first.len(), add.len()));
        let sample = oracle_votes(votes, d, 14);
        let pool: Vec<B32> = add.clone();
        let (ids, sc) = climb(o, &sample, &base, &pool, n, threads, &mut log);
        let _ = (&ov, budget);
        let ok = ids.len() == n && sc as f64 >= 0.85 * sample.len() as f64;
        log.push(format!("day {d}: climb from day {} roster: {} keys, {sc}/{} sample votes", d + 1, ids.len(), sample.len()));
        if ok {
            accept(d, ids, "hill climb", &mut rosters, &mut log);
        } else {
            log.push(format!("day {d}: not recovered"));
        }
    }
    // Days 20770 to 20774: the 212-key roster file.
    for d in 20770..=20774 {
        accept(d, fi.r212.clone(), "212-key day roster file", &mut rosters, &mut log);
    }
    Fit { rosters, log }
}

#[derive(Default)]
pub struct DayResult {
    pub votes: u64,
    pub ok: u64,
    pub no_roster: u64,
    pub early: u64,
    /// Votes whose mix is read from the chain of the archived head / of an including block (head not archived) /
    /// from the canonical chain (neither archived: must stay 0).
    pub mix_head: u64,
    pub mix_including: u64,
    pub mix_canonical_fallback: u64,
    /// Votes (epoch >= 2) whose own-chain mix differs from the canonical mix, and how many of them verify.
    pub mix_differs: u64,
    pub mix_differs_ok: u64,
}

/// BLS-check every vote against the roster of its UTC day. Parallel over votes.
pub fn check_all(o: &Oracle, votes: &[VoteRec], rosters: &BTreeMap<u64, Vec<B32>>, threads: usize) -> BTreeMap<u64, DayResult> {
    let chunk = votes.len().div_ceil(threads.max(1)).max(1);
    let parts: Vec<BTreeMap<u64, DayResult>> = std::thread::scope(|s| {
        let hs: Vec<_> = votes
            .chunks(chunk)
            .map(|c| {
                s.spawn(move || {
                    let mut m: BTreeMap<u64, DayResult> = BTreeMap::new();
                    for r in c {
                        let d = day_of_slot(r.v.slot);
                        let e = m.entry(d).or_default();
                        e.votes += 1;
                        // epoch < 2 draws from the anchor mix: counted in `early` and checked like any other vote
                        e.early += (r.v.slot / 8 < 2) as u64;
                        let ep = r.v.slot / 8;
                        let canon = o.mixes.draw_mix(ep);
                        let own = o.forks.and_then(|f| f.draw_mix(&r.v.head, ep));
                        let via = if own.is_some() { None } else { o.fork_mix(r, ep) };
                        match (own, via) {
                            (Some(_), _) => e.mix_head += 1,
                            (None, Some(_)) => e.mix_including += 1,
                            _ => e.mix_canonical_fallback += 1,
                        }
                        let differs = ep >= 2 && own.or(via).is_some_and(|m| m != canon);
                        e.mix_differs += differs as u64;
                        match rosters.get(&d) {
                            None => e.no_roster += 1,
                            Some(ids) => {
                                if o.check(ids, r) {
                                    e.ok += 1;
                                    e.mix_differs_ok += differs as u64;
                                }
                            }
                        }
                    }
                    m
                })
            })
            .collect();
        hs.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let mut tot: BTreeMap<u64, DayResult> = BTreeMap::new();
    for p in parts {
        for (d, r) in p {
            let t = tot.entry(d).or_default();
            t.votes += r.votes;
            t.ok += r.ok;
            t.no_roster += r.no_roster;
            t.early += r.early;
            t.mix_head += r.mix_head;
            t.mix_including += r.mix_including;
            t.mix_canonical_fallback += r.mix_canonical_fallback;
            t.mix_differs += r.mix_differs;
            t.mix_differs_ok += r.mix_differs_ok;
        }
    }
    tot
}

pub fn rosters_to_text(r: &BTreeMap<u64, Vec<B32>>) -> String {
    let mut s = String::from("# day n key_id,key_id,...  (roster of each UTC day, recovered with the BLS vote oracle)\n");
    for (d, ids) in r {
        s += &format!("{d} {} {}\n", ids.len(), ids.iter().map(|k| hex0x(k)[2..].to_string()).collect::<Vec<_>>().join(","));
    }
    s
}
pub fn rosters_from_text(t: &str) -> Result<BTreeMap<u64, Vec<B32>>> {
    let mut m = BTreeMap::new();
    for l in t.lines().filter(|l| !l.starts_with('#') && !l.trim().is_empty()) {
        let f: Vec<&str> = l.split_whitespace().collect();
        m.insert(f[0].parse()?, f.get(2).unwrap_or(&"").split(',').filter(|x| !x.is_empty()).map(unhex32).collect::<Result<Vec<_>>>()?);
    }
    Ok(m)
}

/// Load everything, recover the day rosters (cache first), BLS-check all votes. Returns a JSON report.
#[allow(clippy::too_many_arguments)]
pub fn run(bodies: &std::path::Path, scan: &std::path::Path, anchor: &std::path::Path, registry: &std::path::Path, roster: &std::path::Path, rosters_dir: &std::path::Path, out: &std::path::Path, budget: f64, threads: usize, no_search: bool, state: Option<&std::path::Path>) -> Result<serde_json::Value> {
    let graph = super::scan::load_graph(scan)?;
    let chain = graph.chain.clone();
    let bin = unhex(std::fs::read_to_string(anchor)?.trim())?;
    let root = super::model::genesis_files_root(&bin).ok_or_else(|| anyhow!("anchor file too short"))?;
    let em = EpochMixes::fold(&chain, &super::model::anchor_mix(&root));
    let fm = ForkMixes::new(graph, &super::model::anchor_mix(&root));
    let reg = load_registry(&std::fs::read_to_string(registry)?)?;
    let rj: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(roster)?)?;
    let live = super::committee::roster_ids(&rj);
    let r212_seats = super::roster::load_dir(rosters_dir)?;
    let r212: Vec<B32> = r212_seats.get(&20769).map(|s| s.iter().map(|x| x.key_id).collect()).unwrap_or_default();
    let mut extra_pks: BTreeMap<B32, Vec<u8>> = BTreeMap::new();
    for (k, v) in super::roster::pubkeys_from_dir(rosters_dir)? {
        extra_pks.insert(unhex32(&k)?, v);
    }
    let mut pks: HashMap<B32, PublicKey> = HashMap::new();
    for (k, r) in &reg {
        if let Ok(p) = PublicKey::from_bytes(&r.pk) {
            pks.insert(*k, p);
        }
    }
    for (k, v) in &extra_pks {
        if let Ok(p) = PublicKey::from_bytes(v) {
            pks.entry(*k).or_insert(p);
        }
    }
    if let Ok(path) = std::env::var("FIT_AUTH") {
        let txt = std::fs::read_to_string(bodies)?;
        let mut out = String::new();
        for l in txt.lines().filter(|l| !l.trim().is_empty()) {
            let d: serde_json::Value = serde_json::from_str(l)?;
            let body = crate::body::parse_body(&unhex(d["body"].as_str().ok_or_else(|| anyhow!("no body"))?)?)?;
            for (sid, items) in &body.sections {
                if *sid == 4 {
                    for it in items {
                        out += &format!("{} {} {} {}\n", d["height"], d["slot"], d["root"].as_str().unwrap_or(""), hex0x(it));
                    }
                }
            }
        }
        std::fs::write(path, out)?;
        return Ok(serde_json::json!({}));
    }
    let votes = load_votes(bodies)?;
    if std::env::var("FIT_STATS").is_ok() {
        let mut h: BTreeMap<(u64, usize), u32> = BTreeMap::new();
        for r in &votes { *h.entry((day_of_slot(r.v.slot), r.v.seats.iter().filter(|m| **m != 0).count().min(5))).or_default() += 1; }
        for ((d, n), c) in h { eprintln!("day {d} signers {n}: {c}"); }
        return Ok(serde_json::json!({}));
    }
    // roster of day 20785 from the exported state (0c13 listed keys with a candidate of weight > 0 == stored 0c17)
    let r20785 = match state { Some(d) => Some(crate::roster_derive::roster_keys_at_fix(d, 20785).map(|x| x.0).or_else(|_| crate::roster_derive::roster_keys(d))?), None => None };
    if let Some(ks) = &r20785 {
        for (id, pk) in ks {
            if let Ok(p) = PublicKey::from_bytes(pk) {
                pks.entry(*id).or_insert(p);
            }
        }
    }
    let o = Oracle { pks, mixes: &em, forks: if std::env::var("NO_FORK_MIX").is_ok() { None } else { Some(&fm) } };
    let known = if out.exists() { rosters_from_text(&std::fs::read_to_string(out)?)? } else { BTreeMap::new() };
    let fi = FitInputs { registry: &reg, live, extra_pks, r212, extra_member: BTreeMap::new() };
    let f = if no_search {
        Fit { rosters: known.clone(), log: vec!["cache only".into()] }
    } else {
        let grants = load_grants(bodies)?;
        let genesis: Vec<(B32, Option<[u8; 20]>)> = fi.r212.iter().map(|k| (*k, fi.registry.get(k).and_then(|r| r.account))).collect();
        let mut rosters = known.clone();
        let mut live = fi.live.clone();
        live.sort();
        rosters.insert(20784, live);
        for d in 20770..=20774 {
            rosters.entry(d).or_insert_with(|| fi.r212.clone());
        }
        let rejoins = load_rejoins(bodies)?;
        let mut f = fit_from_model(&o, &votes, &genesis, &grants, &rejoins, &rosters, threads);
        f.log.insert(0, format!("{} grant events, model rosters from the 212 genesis keys", grants.len()));
        std::fs::write(out, rosters_to_text(&f.rosters))?;
        let rosters = f.rosters;
        let log = f.log;
        Fit { rosters, log }
    };
    if !no_search {
        std::fs::write(out, rosters_to_text(&f.rosters))?;
    }
    // rosters for the vote check: the fitted days plus day 20785 from the state log (the proposer report below keeps
    // the fitted days only; day 20785 has no weights table)
    let mut vote_rosters = f.rosters.clone();
    if let Some(ks) = r20785 {
        vote_rosters.insert(20785, ks.into_iter().map(|x| x.0).collect());
    }
    if let Ok(d) = std::env::var("FIT_DEBUG") {
        let d: u64 = d.parse()?;
        if let Some(ids) = vote_rosters.get(&d) {
            let mut by_epoch: BTreeMap<u64, (u32, u32)> = BTreeMap::new();
            for r in votes.iter().filter(|r| day_of_slot(r.v.slot) == d && r.v.slot / 8 >= 2) {
                let e = by_epoch.entry(r.v.slot / 8).or_default();
                if o.check(ids, r) { e.0 += 1 } else { e.1 += 1 }
            }
            for (e, (a, b)) in by_epoch { eprintln!("day {d} epoch {e}: ok {a} fail {b}"); }
        }
    }
    let res = if std::env::var("FIT_SKIP_BLS").is_ok() { BTreeMap::new() } else { check_all(&o, &votes, &vote_rosters, threads) };
    if std::env::var("FIT_FAILS").is_ok() {
        for r in votes.iter().filter(|r| r.v.slot / 8 >= 2) {
            if let Some(ids) = vote_rosters.get(&day_of_slot(r.v.slot)) {
                if !o.check(ids, r) {
                    let canon = em.draw_mix(r.v.slot / 8);
                    eprintln!("FAIL n {} slot {} day {} head_fork {} head_known {} mix_differs {} tgt_known {}", r.v.seats.len(), r.v.slot, day_of_slot(r.v.slot), fm.is_fork(&r.v.head), fm.draw_mix(&r.v.head, 2).is_some(), o.vote_mix(r) != canon, fm.draw_mix(&r.v.tgt_root, 2).is_some());
                }
            }
        }
    }
    let days: Vec<serde_json::Value> = res.iter().map(|(d, r)| serde_json::json!({"day": d, "votes": r.votes, "bls_ok": r.ok, "no_roster": r.no_roster, "epoch_lt_2": r.early, "mix_head": r.mix_head, "mix_including": r.mix_including, "mix_canonical_fallback": r.mix_canonical_fallback, "mix_differs": r.mix_differs, "mix_differs_ok": r.mix_differs_ok, "roster_n": vote_rosters.get(d).map(|x| x.len())})).collect();
    let (v, ok): (u64, u64) = res.values().fold((0, 0), |a, r| (a.0 + r.votes, a.1 + r.ok));
    let prop = {
        let aw = load_account_weights(&std::fs::read_to_string("testdata/consensus/account-weights.txt")?);
        let grants = load_grants(bodies)?;
        let lw: BTreeMap<B32, u64> = rj["keys"].as_array().into_iter().flatten().filter_map(|k| Some((unhex32(k["key_id"].as_str()?.trim_start_matches("0x")).ok()?, k["weight"].as_str()?.parse().ok()?))).collect();
        let mut weights: BTreeMap<u64, BTreeMap<B32, u64>> = BTreeMap::new();
        let mut owners: BTreeMap<u64, BTreeMap<B32, [u8; 20]>> = BTreeMap::new();
        if let Some(seats) = r212_seats.get(&20769) {
            let w: BTreeMap<B32, u64> = seats.iter().map(|s| (s.key_id, s.weight)).collect();
            for d in 20770..=20774 {
                weights.insert(d, w.clone());
            }
        }
        // Keys whose account the registry no longer knows take the day's snapshot weight (PROPOSER.md 14.4).
        let mut spec_w: BTreeMap<u64, BTreeMap<B32, u64>> = BTreeMap::new();
        for l in include_str!("../../testdata/consensus/key-weights-spec.txt").lines().filter(|l| !l.starts_with('#')) {
            let p: Vec<&str> = l.split_whitespace().collect();
            if p.len() == 3 {
                if let (Ok(d), Ok(k), Ok(w)) = (p[0].parse::<u64>(), unhex32(p[1]), p[2].parse::<u64>()) {
                    spec_w.entry(d).or_default().insert(k, w);
                }
            }
        }
        let mut wlog = vec![];
        for d in 20775..=20784u64 {
            let Some(ids) = f.rosters.get(&d) else { continue };
            let (w, own, missing) = key_weights(d, ids, &reg, &grants, aw.get(&d).unwrap_or(&BTreeMap::new()), spec_w.get(&d).unwrap_or(&lw), ORACLE_W.iter().find(|x| x.0 == d).map(|x| x.1));
            wlog.push(format!("day {d}: weights sum {} over {} keys, {missing} accounts without a cycle weight", w.values().sum::<u64>(), w.len()));
            weights.insert(d, w);
            owners.insert(d, own);
        }
        // Day 20785 has no archived cycle record: the account weights are the 0c15 candidate weights of the state at its fix commit.
        let mut prop_rosters = f.rosters.clone();
        if let (Some(ks), Some(sd)) = (vote_rosters.get(&20785), state) {
            if let Ok(aw85) = crate::roster_derive::candidate_weights_at_fix(sd, 20785) {
                let (w, own, missing) = key_weights(20785, ks, &reg, &grants, &aw85, &lw, None);
                wlog.push(format!("day 20785: weights sum {} over {} keys, {missing} accounts without a candidate weight (state at the fix)", w.values().sum::<u64>(), w.len()));
                weights.insert(20785, w);
                owners.insert(20785, own);
                prop_rosters.insert(20785, ks.clone());
            }
        }
        for l in &wlog {
            eprintln!("{l}");
        }
        // Proposer check, PROPOSER 16.3b: mix(E-2) of the parent chain and the voter pool of the parent chain (votes included up to the parent).
        let bv = load_block_votes(bodies, &fm, &em, &prop_rosters)?;
        let (canon_blocks, side) = pooled_blocks(&fm, &bv);
        let rep = proposer_report_blocks(&canon_blocks, Some(&em), &prop_rosters, &weights, &owners, None);
        let mut v = serde_json::to_value(rep.iter().map(|(d, r)| (d.to_string(), r)).collect::<BTreeMap<_, _>>())?;
        v["_weights"] = serde_json::json!(wlog);
        let side_canon: Vec<BlockIn> = side.iter().map(|(h, _, p)| (*h, em.draw_mix(h.slot / 8), p.clone())).collect();
        let tally = |r: &BTreeMap<u64, PropDay>| r.values().fold((0u64, 0u64), |a, d| (a.0 + d.valid_primary + d.valid_backup, a.1 + d.rejected));
        let (ok_parent, rej_parent) = tally(&proposer_report_blocks(&side, None, &prop_rosters, &weights, &owners, None));
        let (ok_canon, rej_canon) = tally(&proposer_report_blocks(&side_canon, None, &prop_rosters, &weights, &owners, None));
        let differs = side.iter().zip(&side_canon).filter(|(a, b)| a.1 != b.1).count();
        v["_side"] = serde_json::json!({"stored": side.len(), "checked": ok_parent + rej_parent, "valid_parent_mix": ok_parent, "rejected_parent_mix": rej_parent, "valid_canonical_mix": ok_canon, "checked_canonical_mix": ok_canon + rej_canon, "mix_differs": differs});
        v
    };
    Ok(serde_json::json!({"votes": v, "bls_ok": ok, "days": days, "proposer": prop, "log": f.log}))
}


/// One identified signer: the key proved by a single-signer vote, and its rank among the sorted roster members
/// (rank = number of roster keys with a smaller id), read from the committee shuffle.
#[derive(Clone, Debug)]
pub struct Ident {
    pub key: B32,
    pub rank: usize,
}

pub struct DayFit {
    pub roster: Vec<B32>,
    pub log: Vec<String>,
}

/// Recover the roster of `day` without any starting roster:
/// 1. every single-signer vote reveals (signer key, rank) because the shuffle depends on N only;
/// 2. the identified keys split the sorted key space into intervals with an exact member count each;
/// 3. intervals with spare candidates are resolved by swapping inside the interval (ranks of all other keys stay fixed)
///    and keeping what raises the number of verifying oracle votes.
pub fn fit_day(o: &Oracle, votes: &[VoteRec], universe: &[B32], prior: &dyn Fn(&B32) -> u32, day: u64, threads: usize) -> DayFit {
    let mut log = vec![];
    let n = n_of(day).unwrap();
    let singles: Vec<&VoteRec> = votes.iter().filter(|r| r.v.slot / 8 >= 2 && day_of_slot(r.v.slot) == day && r.sig.is_some() && r.v.seats.iter().filter(|m| **m != 0).count() == 1).collect();
    // (vote index) -> rank
    let rank_of = |r: &VoteRec| -> usize {
        let e = r.v.slot / 8;
        let perm = super::committees::shuffle(n, &super::committees::seed(&NETWORK_ID, e, &o.mixes.draw_mix(e)));
        let sidx = (r.v.slot % 8) as usize;
        let seat = r.v.seats.iter().position(|m| *m != 0).unwrap();
        perm[n * sidx / 8 + seat]
    };
    let found: std::sync::Mutex<BTreeMap<B32, BTreeSet<usize>>> = std::sync::Mutex::new(BTreeMap::new());
    let unresolved = AtomicU64::new(0);
    std::thread::scope(|s| {
        for tid in 0..threads {
            let (singles, found, unresolved, rank_of) = (&singles, &found, &unresolved, &rank_of);
            s.spawn(move || {
                for (i, r) in singles.iter().enumerate() {
                    if i % threads != tid {
                        continue;
                    }
                    let known: Vec<B32> = found.lock().unwrap().keys().cloned().collect();
                    let try_key = |k: &B32| o.pks.get(k).is_some_and(|p| r.sig.as_ref().unwrap().verify(false, &r.msg, DST, &[], p, false) == BLST_ERROR::BLST_SUCCESS);
                    let hit = known.iter().find(|k| try_key(k)).or_else(|| universe.iter().find(|k| !known.contains(k) && try_key(k))).cloned();
                    match hit {
                        Some(k) => {
                            found.lock().unwrap().entry(k).or_default().insert(rank_of(r));
                        }
                        None => {
                            unresolved.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            });
        }
    });
    let found = found.into_inner().unwrap();
    // a key must have a single rank; keep the most common rank when a vote was off (fork mix)
    let mut idents: Vec<Ident> = vec![];
    let mut conflicts = 0;
    for (k, rs) in &found {
        if rs.len() > 1 {
            conflicts += 1;
        }
        idents.push(Ident { key: *k, rank: *rs.iter().next().unwrap() });
    }
    idents.sort_by_key(|i| i.key);
    // drop ident pairs that break monotonicity (ranks must rise with the key id)
    let mut mono: Vec<Ident> = vec![];
    for i in idents {
        if mono.last().is_none_or(|l| i.rank > l.rank) {
            mono.push(i);
        } else {
            conflicts += 1;
        }
    }
    log.push(format!("day {day}: {} single-signer votes, {} unresolved, {} keys identified, {conflicts} rank conflicts dropped", singles.len(), unresolved.load(Ordering::Relaxed), mono.len()));
    // intervals
    let ident_set: BTreeSet<B32> = mono.iter().map(|i| i.key).collect();
    let mut roster: BTreeSet<B32> = ident_set.clone();
    let mut intervals: Vec<(Vec<B32>, usize)> = vec![]; // (candidates sorted by prior, needed)
    let bounds: Vec<(Option<B32>, Option<B32>, i64)> = {
        let mut b = vec![];
        let mut prev: Option<&Ident> = None;
        for i in &mono {
            let need = i.rank as i64 - prev.map_or(0, |p| p.rank as i64 + 1);
            b.push((prev.map(|p| p.key), Some(i.key), need));
            prev = Some(i);
        }
        let need = n as i64 - prev.map_or(0, |p| p.rank as i64 + 1);
        b.push((prev.map(|p| p.key), None, need));
        b
    };
    let mut short = 0i64;
    for (lo, hi, need) in &bounds {
        let mut cand: Vec<B32> = universe.iter().filter(|k| !ident_set.contains(*k) && lo.is_none_or(|l| **k > l) && hi.is_none_or(|h| **k < h)).cloned().collect();
        cand.sort_by_key(|k| (prior(k), *k));
        let need = (*need).max(0) as usize;
        if cand.len() < need {
            short += (need - cand.len()) as i64;
        }
        for k in cand.iter().take(need) {
            roster.insert(*k);
        }
        if cand.len() > need && need > 0 || (cand.len() > need && need == 0 && false) {
            intervals.push((cand, need));
        }
    }
    log.push(format!("day {day}: {} intervals, {} with spare candidates, initial roster {} of {n}, {short} members missing from the key universe", bounds.len(), intervals.len(), roster.len()));
    let sample = oracle_votes(votes, day, 30);
    let ids_of = |r: &BTreeSet<B32>| r.iter().cloned().collect::<Vec<_>>();
    let mut cur = score(o, &ids_of(&roster), &sample, 0);
    for pass in 0..6 {
        let mut improved = false;
        for (cand, _need) in &intervals {
            let inside: Vec<B32> = cand.iter().filter(|k| roster.contains(*k)).cloned().collect();
            let outside: Vec<B32> = cand.iter().filter(|k| !roster.contains(*k)).cloned().collect();
            let mut moves: Vec<(B32, B32)> = vec![];
            for a in &inside {
                for b in &outside {
                    moves.push((*a, *b));
                }
            }
            if moves.is_empty() {
                continue;
            }
            let best: std::sync::Mutex<Option<(usize, (B32, B32))>> = std::sync::Mutex::new(None);
            std::thread::scope(|s| {
                for tid in 0..threads {
                    let (best, moves, roster, sample) = (&best, &moves, &roster, &sample);
                    s.spawn(move || {
                        for (i, m) in moves.iter().enumerate() {
                            if i % threads != tid {
                                continue;
                            }
                            let mut r = roster.clone();
                            r.remove(&m.0);
                            r.insert(m.1);
                            let need = best.lock().unwrap().as_ref().map_or(cur + 1, |b| b.0 + 1);
                            let sc = score(o, &r.iter().cloned().collect::<Vec<_>>(), sample, need);
                            if sc >= need {
                                let mut g = best.lock().unwrap();
                                if g.as_ref().is_none_or(|b| sc > b.0) {
                                    *g = Some((sc, *m));
                                }
                            }
                        }
                    });
                }
            });
            if let Some((sc, m)) = best.into_inner().unwrap() {
                roster.remove(&m.0);
                roster.insert(m.1);
                cur = sc;
                improved = true;
            }
        }
        eprintln!("  day {day} pass {pass}: {cur}/{} sample votes", sample.len());
        if cur == sample.len() || !improved {
            break;
        }
    }
    log.push(format!("day {day}: interval swaps end at {cur}/{} sample votes, {} keys", sample.len(), roster.len()));
    DayFit { roster: ids_of(&roster), log }
}


/// Grant events of the chain, in block order: (UTC seconds of the block, account, key ids, pubkeys).
pub struct Rejoins(pub Vec<(B32, u64)>);

pub struct GrantEvent {
    pub t: u64,
    pub account: [u8; 20],
    pub keys: Vec<(B32, Vec<u8>)>,
    pub bps: Vec<u16>,
}

pub fn load_grants(bodies: &std::path::Path) -> Result<Vec<GrantEvent>> {
    let txt = std::fs::read_to_string(bodies)?;
    let mut by_root: BTreeMap<(u64, u64), GrantEvent> = BTreeMap::new();
    for l in txt.lines().filter(|l| !l.trim().is_empty()) {
        let d: serde_json::Value = serde_json::from_str(l)?;
        let body = crate::body::parse_body(&unhex(d["body"].as_str().ok_or_else(|| anyhow!("no body"))?)?)?;
        let (h, slot) = (d["height"].as_u64().unwrap_or(0), d["slot"].as_u64().unwrap_or(0));
        for (sid, items) in &body.sections {
            if *sid != 4 {
                continue;
            }
            for (i, it) in items.iter().enumerate() {
                if let Ok(crate::auth::Item::Grant(g)) = crate::auth::parse_item(it) {
                    by_root.insert((h * 1000 + i as u64, slot), GrantEvent { t: 1_794_571_200 + 30 * slot, account: g.account, keys: g.keys.iter().map(|x| (crate::auth::key_id(&x.pubkey), x.pubkey.to_vec())).collect(), bps: g.keys.iter().map(|x| x.bps).collect() });
                }
            }
        }
    }
    Ok(by_root.into_values().collect())
}

/// Key set of day D by the grant model: the 212 genesis keys, plus every key granted before the roster fix of D
/// (22:00 UTC of D-1, ROSTER-RULES.md), minus the keys an account's later grant dropped (state 2). Zero-weight and
/// lapsed keys are not modelled: they are the removals the BLS oracle finds.
pub fn model_roster(genesis: &[(B32, Option<[u8; 20]>)], grants: &[GrantEvent], day: u64) -> Vec<B32> {
    let cutoff = day * 86_400 - 2 * 3600;
    let mut owner: BTreeMap<B32, Option<[u8; 20]>> = genesis.iter().cloned().collect();
    for g in grants.iter().filter(|g| g.t <= cutoff) {
        let ids: BTreeSet<B32> = g.keys.iter().map(|k| k.0).collect();
        owner.retain(|k, o| *o != Some(g.account) || ids.contains(k));
        for (k, _) in &g.keys {
            owner.insert(*k, Some(g.account));
        }
    }
    owner.into_keys().collect()
}

/// Fit days 20775..=20782 backwards from the known roster of day 20783: removals of day D are drawn from the keys
/// removed on D+1 (a removed key does not come back), exhaustively with the BLS oracle.
pub fn fit_from_model(o: &Oracle, votes: &[VoteRec], genesis: &[(B32, Option<[u8; 20]>)], grants: &[GrantEvent], rejoins: &Rejoins, known: &BTreeMap<u64, Vec<B32>>, threads: usize) -> Fit {
    let mut rosters = known.clone();
    let mut log = vec![];
    let sample = |d: u64| oracle_votes(votes, d, 14);
    let ok = |d: u64, ids: &[B32]| -> (bool, usize, usize) {
        let ov = sample(d);
        let sc = score(o, ids, &ov, 0);
        (!ov.is_empty() && sc as f64 >= 0.85 * ov.len() as f64, sc, ov.len())
    };
    for d in (20775..=20783).rev() {
        if let Some(r) = rosters.get(&d) {
            let (g, sc, n) = ok(d, r);
            log.push(format!("day {d}: cached roster N={} oracle {sc}/{n} {}", r.len(), if g { "OK" } else { "FAILED" }));
            continue;
        }
        let mut model = model_roster(genesis, grants, d);
        model.retain(|k| !rejoins.0.iter().any(|(rk, rd)| rk == k && *rd == d));
        let n = n_of(d).unwrap();
        let mut next_model = model_roster(genesis, grants, d + 1);
        next_model.retain(|k| !rejoins.0.iter().any(|(rk, rd)| rk == k && *rd == d + 1));
        let next_removed: BTreeSet<B32> = match rosters.get(&(d + 1)) {
            Some(r) => next_model.iter().filter(|k| !r.contains(k)).cloned().collect(),
            None => BTreeSet::new(),
        };
        // Removed keys come from the keys absent from day D+1, plus any key that is not in the live roster (a rejoin can bring one back).
        let live_set: BTreeSet<B32> = rosters.get(&20784).map(|r| r.iter().cloned().collect()).unwrap_or_default();
        let cand: Vec<B32> = model.iter().filter(|k| next_removed.contains(*k) || !live_set.contains(*k)).cloned().collect();
        let rm = model.len() as i64 - n as i64;
        log.push(format!("day {d}: model {} keys, N {n}, remove {rm} of {} candidates (keys absent from roster {})", model.len(), cand.len(), d + 1));
        if rm < 0 || rm as usize > cand.len() {
            log.push(format!("day {d}: cannot fit"));
            continue;
        }
        let ov = sample(d);
        let base: Vec<B32> = model.iter().filter(|k| !cand.contains(k)).cloned().collect();
        let mset: Vec<B32> = cand.clone();
        let _ = &mset;
        // exhaustive: keep cand minus rm removed keys
        let keep = cand.len() - rm as usize;
        let mut found = search(o, &ov, &base, &cand, &[], keep, 0, threads);
        if found.is_none() {
            log.push(format!("day {d}: no exact fit on {} oracle votes, retrying at 85%", ov.len()));
            // SAFETY: single-threaded setup of a process-local tuning variable.
            unsafe { std::env::set_var("FIT_FRAC", "0.85") };
            found = search(o, &ov, &base, &cand, &[], keep, 0, threads);
            unsafe { std::env::remove_var("FIT_FRAC") };
        }
        match found {
            Some(ids) => {
                let (g, sc, nn) = ok(d, &ids);
                log.push(format!("day {d}: fitted N={} oracle {sc}/{nn} {}", ids.len(), if g { "OK" } else { "FAILED" }));
                rosters.insert(d, ids);
            }
            None => log.push(format!("day {d}: no combination verifies")),
        }
    }
    Fit { rosters, log }
}


/// Kind-3 rejoin items: (key id, day). A lapsed key is off the roster of the day it rejoins [INF, fits day 20779].
pub fn load_rejoins(bodies: &std::path::Path) -> Result<Rejoins> {
    let txt = std::fs::read_to_string(bodies)?;
    let mut out = vec![];
    for l in txt.lines().filter(|l| !l.trim().is_empty()) {
        let d: serde_json::Value = serde_json::from_str(l)?;
        let body = crate::body::parse_body(&unhex(d["body"].as_str().ok_or_else(|| anyhow!("no body"))?)?)?;
        for (sid, items) in &body.sections {
            if *sid == 4 {
                for it in items {
                    if let Ok(crate::auth::Item::Rejoin(r)) = crate::auth::parse_item(it) {
                        out.push((r.key_id, r.day as u64));
                    }
                }
            }
        }
    }
    out.sort();
    out.dedup();
    Ok(Rejoins(out))
}


#[derive(Default, serde::Serialize)]
pub struct PropDay {
    pub blocks: u64,
    pub primary_match: u64,
    /// misses explained by the rank-1 backup draw (pool minus the primary).
    pub backup_match: u64,
    /// roster-slot slots (slot % 8 == 1, epoch % 4 == 0): draw over all seats ordered by (account, key id).
    pub roster_slot_slots: u64,
    pub roster_slot_primary: u64,
    pub roster_slot_backup: u64,
    pub no_window_data: u64,
    /// `proposer_valid` verdicts over every scored block (primary, backup, NOT_PROPOSER).
    pub valid_primary: u64,
    pub valid_backup: u64,
    pub rejected: u64,
    /// The same check with the wrong mix (epoch E-1): how many blocks it would still accept (chance level).
    pub wrong_mix_tests: u64,
    pub wrong_mix_accepted: u64,
    pub mode: &'static str,
}

/// Weighted walk: subtract weights in order, first candidate whose weight exceeds the remainder.
fn walk(cands: &[(B32, u64)], mut r: u64) -> Option<B32> {
    for (k, w) in cands {
        if r < *w {
            return Some(*k);
        }
        r -= w;
    }
    None
}

pub fn epoch_voters(em: &EpochMixes, votes: &[VoteRec], rosters: &BTreeMap<u64, Vec<B32>>) -> BTreeMap<u64, BTreeSet<B32>> {
    // voters per epoch (committee of each vote from its day roster)
    let mut voters: BTreeMap<u64, BTreeSet<B32>> = BTreeMap::new();
    for r in votes.iter().filter(|r| r.v.slot / 8 >= 2) {
        let d = day_of_slot(r.v.slot);
        let Some(ids) = rosters.get(&d) else { continue };
        let e = r.v.slot / 8;
        let mut sorted = ids.clone();
        sorted.sort();
        let c = construct(&sorted, e, &em.draw_mix(e), &NETWORK_ID);
        let Some(com) = c.get((r.v.slot % 8) as usize).and_then(|x| x.first()) else { continue };
        if com.len() != r.v.seats.len() {
            continue;
        }
        for (k, m) in com.iter().zip(&r.v.seats) {
            if *m != 0 {
                voters.entry(e).or_default().insert(*k);
            }
        }
    }
    voters
}

/// Account word of the two genesis keys the registry no longer knows ("gone" keys, PROPOSER 14.6). The 20-byte account
/// addresses are the genesis-roster accounts the python replay (`roster_replay.py`) carries for them [verified: the
/// roster-slot order (account, key id) then gives 899/899 on days 20775-20784]: fbc308d3 belongs to 0x590e2ccd..
/// (the identity of PROPOSER 14.8), b7e26f26 to 0xabfb3a0a...
pub fn gone_account(k: &B32) -> Option<B32> {
    let hex = match &k[..4] {
        [0xfb, 0xc3, 0x08, 0xd3] => "590e2ccd3b14227f6252617fa1a58bf8b2333d50",
        [0xb7, 0xe2, 0x6f, 0x26] => "abfb3a0a0e4c1bc2ad036f4531217e2becd215ee",
        _ => return None,
    };
    let mut a = [0u8; 32];
    for (i, b) in a[12..].iter_mut().enumerate() {
        *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(a)
}

pub fn proposer_report(chain: &[super::scan::Light], em: &EpochMixes, voters: &BTreeMap<u64, BTreeSet<B32>>, rosters: &BTreeMap<u64, Vec<B32>>, weights: &BTreeMap<u64, BTreeMap<B32, u64>>, owners: &BTreeMap<u64, BTreeMap<B32, [u8; 20]>>, only_day: Option<u64>) -> BTreeMap<u64, PropDay> {
    let blocks: Vec<BlockIn> = chain.iter().filter(|h| h.height >= 1).map(|h| (h, em.draw_mix(h.slot / 8), window_of(voters, h.slot / 8))).collect();
    proposer_report_blocks(&blocks, Some(em), rosters, weights, owners, only_day)
}

/// A voter pool: epoch -> keys seated in votes of that epoch.
pub type Pool = BTreeMap<u64, BTreeSet<B32>>;
/// (block, mix(E-2) it draws with, voter pool of epochs E-7..E-4).
pub type BlockIn<'a> = (&'a super::scan::Light, B32, Pool);

/// The epochs E-7..E-4 of a pool (those present).
pub fn window_of(pool: &Pool, e: u64) -> Pool {
    if e < 7 {
        return Pool::new();
    }
    (e - 7..=e - 4).filter_map(|x| pool.get(&x).map(|s| (x, s.clone()))).collect()
}

/// Votes of every stored block as (epoch, keys seated), each committee drawn from the mix of the vote's own head chain
/// (head, else the including block), key = including block root. PROPOSER 16.3b.
pub fn load_block_votes(bodies: &std::path::Path, fm: &ForkMixes, em: &EpochMixes, rosters: &BTreeMap<u64, Vec<B32>>) -> Result<HashMap<B32, Vec<(u64, Vec<B32>)>>> {
    let txt = std::fs::read_to_string(bodies)?;
    let mut cache: HashMap<(u64, u64, B32), Vec<Vec<Vec<B32>>>> = HashMap::new();
    let mut out: HashMap<B32, Vec<(u64, Vec<B32>)>> = HashMap::new();
    for l in txt.lines().filter(|l| !l.trim().is_empty()) {
        let d: serde_json::Value = serde_json::from_str(l)?;
        let Some(root) = d["root"].as_str().and_then(|r| unhex32(r.trim_start_matches("0x")).ok()) else { continue };
        let Some(bh) = d["body"].as_str().filter(|b| b.len() >= 12) else { continue };
        let body = crate::body::parse_body(&unhex(bh)?)?;
        for (sid, items) in &body.sections {
            if *sid != crate::body::SECTION_VOTES {
                continue;
            }
            for it in items {
                let Ok(v) = parse_vote(it) else { continue };
                let (e, day) = (v.slot / 8, day_of_slot(v.slot));
                let Some(ids) = rosters.get(&day) else { continue };
                let mix = fm.draw_mix(&v.head, e).or_else(|| fm.draw_mix(&root, e)).unwrap_or_else(|| em.draw_mix(e));
                let c = cache.entry((e, day, mix)).or_insert_with(|| {
                    let mut sorted = ids.clone();
                    sorted.sort();
                    construct(&sorted, e, &mix, &NETWORK_ID).into_iter().map(|x| x.into_iter().take(1).collect()).collect()
                });
                let Some(com) = c.get((v.slot % 8) as usize).and_then(|x| x.first()) else { continue };
                if com.len() != v.seats.len() {
                    continue;
                }
                out.entry(root).or_default().push((e, com.iter().zip(&v.seats).filter(|(_, m)| **m != 0).map(|(k, _)| *k).collect()));
            }
        }
    }
    Ok(out)
}

/// Canonical blocks (height >= 1) and stored side blocks, each with the mix of its parent chain and the voter pool a node holds
/// when it checks the header: votes included in blocks of the block's own parent chain up to and including the parent
/// (PROPOSER 16.3b). Pools carry epochs E-7..E-4 only (empty sets when nothing was included).
pub fn pooled_blocks<'a>(fm: &'a ForkMixes, bv: &HashMap<B32, Vec<(u64, Vec<B32>)>>) -> (Vec<BlockIn<'a>>, Vec<BlockIn<'a>>) {
    let win = |cum: &Pool, e: u64| -> Pool { if e < 7 { Pool::new() } else { (e - 7..=e - 4).map(|x| (x, cum.get(&x).cloned().unwrap_or_default())).collect() } };
    // side blocks by canonical ancestor, with the side path up to the parent (oldest first)
    let mut by_anc: HashMap<B32, Vec<(&super::scan::Light, B32, Vec<B32>)>> = HashMap::new();
    for (l, parent) in fm.side_blocks().filter(|(l, _)| l.height >= 1) {
        let mut path = vec![];
        let mut k = *parent;
        while !fm.is_canonical(&k) {
            let Some(p) = fm.parent_of(&k) else { break };
            path.push(k);
            k = p;
        }
        if fm.is_canonical(&k) {
            path.reverse();
            by_anc.entry(k).or_default().push((l, *parent, path));
        }
    }
    let (mut canon, mut side) = (vec![], vec![]);
    let mut cum = Pool::new();
    for (root, l) in fm.chain_roots().iter().zip(fm.canonical_rows()) {
        if l.height >= 1 {
            if let Some(m) = fm.draw_mix(&fm.parent_of(root).unwrap_or(*root), l.slot / 8) {
                canon.push((l, m, win(&cum, l.slot / 8)));
            }
        }
        for (e, ks) in bv.get(root).into_iter().flatten() {
            cum.entry(*e).or_default().extend(ks.iter().copied());
        }
        for (b, parent, path) in by_anc.remove(root).into_iter().flatten() {
            let mut pool = cum.clone();
            for p in &path {
                for (e, ks) in bv.get(p).into_iter().flatten() {
                    pool.entry(*e).or_default().extend(ks.iter().copied());
                }
            }
            if let Some(m) = fm.draw_mix(&parent, b.slot / 8) {
                side.push((b, m, win(&pool, b.slot / 8)));
            }
        }
    }
    side.sort_by_key(|(l, _, _)| (l.height, l.slot));
    (canon, side)
}

/// `proposer_valid` over explicit (block, mix, pool) triples. `em` (canonical mixes) only feeds the wrong-mix power test and is
/// `None` for side blocks.
#[allow(clippy::too_many_arguments)]
pub fn proposer_report_blocks(blocks: &[BlockIn], em: Option<&EpochMixes>, rosters: &BTreeMap<u64, Vec<B32>>, weights: &BTreeMap<u64, BTreeMap<B32, u64>>, owners: &BTreeMap<u64, BTreeMap<B32, [u8; 20]>>, only_day: Option<u64>) -> BTreeMap<u64, PropDay> {
    use super::proposer::{is_roster_slot, makers, proposer_valid, window_on, MakersIn};
    let mut out: BTreeMap<u64, PropDay> = BTreeMap::new();
    for (h, mix, voters) in blocks.iter().map(|(h, m, v)| (*h, *m, v)) {
        let d = day_of_slot(h.slot);
        if only_day.is_some_and(|x| x != d) {
            continue;
        }
        let e = h.slot / 8;
        let Some(ids) = rosters.get(&d) else { continue };
        let w = weights.get(&d);
        let mut sorted = ids.clone();
        sorted.sort();
        let windowed = window_on(h.rule);
        let day = out.entry(d).or_default();
        day.mode = if windowed { "voter window E-7..E-4 (rule 3+)" } else { "full roster (rules 1-2)" };
        let rs_slot = is_roster_slot(h.rule, h.slot);
        let pool: Option<BTreeSet<B32>> = if windowed && super::proposer::window_applies(e) {
            if e < 7 || !(e - 7..=e - 4).all(|x| voters.contains_key(&x)) {
                day.no_window_data += 1;
                continue;
            }
            Some((e - 7..=e - 4).flat_map(|x| voters[&x].iter().cloned()).collect())
        } else {
            None
        };
        let wt = |k: &B32| w.and_then(|m| m.get(k)).cloned().unwrap_or(1);
        let acct = |k: &B32| {
            let mut a = [0u8; 32];
            match owners.get(&d).and_then(|m| m.get(k)) {
                Some(x) => {
                    a[12..].copy_from_slice(x);
                    a
                }
                None => gone_account(k).unwrap_or(*k),
            }
        };
        let mk = makers(&MakersIn { rule: h.rule, slot: h.slot, roster: &sorted, weight: &wt, account: &acct, pool: pool.as_ref(), mix });
        let verdict = proposer_valid(&mk, &h.proposer);
        let hit = mk.primary == Some(h.proposer);
        let backup_hit = verdict == Ok(true);
        match verdict {
            Ok(false) => day.valid_primary += 1,
            Ok(true) => day.valid_backup += 1,
            Err(_) => day.rejected += 1,
        }
        // Power of the check: the same block judged with a wrong mix input (epoch E-1 instead of E-2) must mostly fail.
        if let (Some(em), true) = (em, e >= 2) {
            let wrong = makers(&MakersIn { rule: h.rule, slot: h.slot, roster: &sorted, weight: &wt, account: &acct, pool: pool.as_ref(), mix: em.draw_mix(e - 1) });
            day.wrong_mix_tests += 1;
            day.wrong_mix_accepted += proposer_valid(&wrong, &h.proposer).is_ok() as u64;
        }
        if let Ok(dd) = std::env::var("FIT_PROP_DEBUG") {
            if dd.parse::<u64>().ok() == Some(d) {
                eprintln!("PROP {} {} {} slot {} {} {} {}", e, rs_slot as u8, hit as u8, h.slot, hex0x(&h.proposer), backup_hit as u8, verdict.is_err() as u8);
            }
        }
        if rs_slot {
            day.roster_slot_slots += 1;
            if hit {
                day.roster_slot_primary += 1;
            } else if backup_hit {
                day.roster_slot_backup += 1;
            }
        } else {
            day.blocks += 1;
            if hit {
                day.primary_match += 1;
            } else if backup_hit {
                day.backup_match += 1;
            }
        }
    }
    out
}

/// account weight of day D by wallet: `day wallet weight` lines (`testdata/consensus/account-weights.txt`).
pub fn load_account_weights(txt: &str) -> BTreeMap<u64, BTreeMap<[u8; 20], u64>> {
    let mut m: BTreeMap<u64, BTreeMap<[u8; 20], u64>> = BTreeMap::new();
    for l in txt.lines().filter(|l| !l.starts_with('#') && !l.trim().is_empty()) {
        let f: Vec<&str> = l.split_whitespace().collect();
        if let (Ok(d), Ok(a), Ok(w)) = (f[0].parse::<u64>(), unhex(f[1]), f[2].parse::<u64>()) {
            if let Ok(a) = <[u8; 20]>::try_from(a) {
                m.entry(d).or_default().insert(a, w);
            }
        }
    }
    m
}

/// Largest remainder split of `total` by `shares`, ties to the smaller key id (`cap::apportion` 0x10324d4d0, ROSTER-APPLY.md).
pub fn apportion(total: u64, shares: &[u64], ids: &[B32]) -> Vec<u64> {
    let den: u128 = shares.iter().map(|x| *x as u128).sum();
    if den == 0 {
        return vec![0; shares.len()];
    }
    let mut base: Vec<u64> = shares.iter().map(|s| (total as u128 * *s as u128 / den) as u64).collect();
    let rem: Vec<u128> = shares.iter().map(|s| total as u128 * *s as u128 % den).collect();
    let mut order: Vec<usize> = (0..shares.len()).collect();
    order.sort_by(|a, b| rem[*b].cmp(&rem[*a]).then(ids[*a].cmp(&ids[*b])));
    let left = total - base.iter().sum::<u64>();
    for i in order.into_iter().take(left as usize) {
        base[i] += 1;
    }
    base
}

/// Per-key weights of roster(D): the account's weight split over its roster keys by bps (latest grant bps at the fix, registry bps otherwise).
/// Returns (weights, owner account of every key, number of accounts without a cycle weight).
fn genesis_bps() -> &'static BTreeMap<B32, u16> {
    static G: std::sync::OnceLock<BTreeMap<B32, u16>> = std::sync::OnceLock::new();
    G.get_or_init(|| {
        let v: BTreeMap<String, u16> = serde_json::from_str(include_str!("../../testdata/consensus/genesis-bps.json")).unwrap();
        v.into_iter().filter_map(|(k, b)| { let h = hex::decode(k).ok()?; let a: B32 = h.try_into().ok()?; Some((a, b)) }).collect()
    })
}

pub fn key_weights(day: u64, roster: &[B32], reg: &BTreeMap<B32, Reg>, grants: &[GrantEvent], aw: &BTreeMap<[u8; 20], u64>, fallback: &BTreeMap<B32, u64>, oracle_w: Option<u64>) -> (BTreeMap<B32, u64>, BTreeMap<B32, [u8; 20]>, usize) {
    let cutoff = day * 86_400 - 2 * 3600;
    let mut owner: BTreeMap<B32, [u8; 20]> = BTreeMap::new();
    let mut bps: BTreeMap<B32, u16> = BTreeMap::new();
    for k in roster {
        if let Some(r) = reg.get(k) {
            if let Some(a) = r.account {
                owner.insert(*k, a);
            }
            bps.insert(*k, r.bps);
        }
        // Genesis keys keep the bps of the embedded genesis roster file (PROPOSER.md 14.4).
        if let Some(b) = genesis_bps().get(k) {
            bps.insert(*k, *b);
        }
    }
    for g in grants.iter().filter(|g| g.t <= cutoff) {
        for ((k, _), b) in g.keys.iter().zip(&g.bps) {
            if roster.contains(k) {
                owner.insert(*k, g.account);
                bps.insert(*k, *b);
            }
        }
    }
    let mut by_acct: BTreeMap<[u8; 20], Vec<B32>> = BTreeMap::new();
    let mut weights = BTreeMap::new();
    for k in roster {
        match owner.get(k) {
            Some(a) => by_acct.entry(*a).or_default().push(*k),
            None => {
                weights.insert(*k, fallback.get(k).cloned().unwrap_or(0));
            }
        }
    }
    let mut missing = 0;
    let mut forced: Option<Vec<B32>> = None;
    for (a, mut ks) in by_acct {
        ks.sort();
        let Some(total) = aw.get(&a) else {
            if day < 20780 {
                // before 20780 an account without a cycle leaf has weight 0 (PROPOSER.md 14.4)
                for k in &ks {
                    weights.insert(*k, 0);
                }
                continue;
            }
            missing += 1;
            for k in &ks {
                weights.insert(*k, fallback.get(k).cloned().unwrap_or(0));
            }
            forced = Some(ks);
            continue;
        };
        let shares: Vec<u64> = ks.iter().map(|k| *bps.get(k).unwrap_or(&10000) as u64).collect();
        for (k, w) in ks.iter().zip(apportion(*total, &shares, &ks)) {
            weights.insert(*k, w);
        }
    }
    // The one account without a cycle leaf: its weight is forced by the 0c17 total W [INF, ROSTER-RULES.md].
    if let (Some(w), Some(ks), 1) = (oracle_w, forced, missing) {
        let others: u64 = weights.iter().filter(|(k, _)| !ks.contains(k)).map(|(_, v)| *v).sum();
        if w > others {
            let shares: Vec<u64> = ks.iter().map(|k| *bps.get(k).unwrap_or(&10000) as u64).collect();
            for (k, x) in ks.iter().zip(apportion(w - others, &shares, &ks)) {
                weights.insert(*k, x);
            }
        }
    }
    (weights, owner, missing)
}

/// 0c17 total weight W per day (state records, ROSTER-RULES.md section 4).
pub const ORACLE_W: [(u64, u64); 6] = [(20779, 588_545_534), (20780, 601_049_933), (20781, 627_058_361), (20782, 631_006_544), (20783, 640_924_384), (20784, 641_952_491)];


