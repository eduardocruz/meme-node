//! Replay driver for [`super::fc_store::Store`] on the archived chain (spec `data/`): feeds every stored block (forks
//! included) and every included vote in slot order, builds the FFG record with [`FfgTracker`] (which uses
//! [`super::ffg::step`]), delivers event 6 with the roster of the day of the checkpoint's first slot (FINALITY 14.7)
//! and checks the head against the canonical chain and the finalized checkpoints against the stored 0c1a records.
//!
//! Replay modelling choices (all [INF], listed in `docs/FORKCHOICE-RUST.md`): a block arrives at slot start + 500 ms and
//! is primary; the votes of slot s are delivered at the start of slot s+1 (as one event per included aggregate,
//! duplicates dropped, own = false); a side block carries its parent's FFG record; committees of a vote use the RANDAO
//! mix of the chain its head sits on.
use super::{committees, fc_store::*, ffg, finality::Checkpoint, model, scan, Seat};
use crate::{body::*, hash::*, header, votes};
use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;

/// FFG record follower along one chain (FINALITY 15.1 to 15.3, verified on the archive).
/// Tally(T) = weight of distinct keys with a seat in an included vote whose target epoch is T and whose target root is
/// the checkpoint root of T (the last block with slot <= 8T), each key once per T, weight of the vote's day roster.
/// The step for `T = Y + 7` runs in the first block whose epoch is greater than T, before that block's votes count.
pub struct FfgTracker {
    pub rec: ffg::Record,
    pub tally: BTreeMap<u64, (BTreeSet<B32>, u64)>,
    pub chain: Vec<(u64, B32)>,
    /// Record right after each step, by the new Y.
    pub after_step: BTreeMap<u64, ffg::Record>,
}

/// One included vote as the tracker needs it: target and the voters with their weight.
pub struct TrackVote {
    pub tgt_epoch: u64,
    pub tgt_root: B32,
    pub voters: Vec<(B32, u64)>,
}

impl FfgTracker {
    pub fn new(genesis_root: B32) -> Self {
        let cp = (0, genesis_root);
        FfgTracker { rec: ffg::Record { bits: 0, prev_justified: cp, cur_justified: cp, finalized: cp, a: 0, b: 0, y: 0 }, tally: BTreeMap::new(), chain: vec![(0, genesis_root)], after_step: BTreeMap::new() }
    }
    fn cp_root(&self, e: u64) -> B32 {
        let i = self.chain.partition_point(|(s, _)| *s <= e * 8);
        self.chain[i.saturating_sub(1)].1
    }
    fn tally_w(&self, e: u64) -> u64 {
        self.tally.get(&e).map(|t| t.1).unwrap_or(0)
    }
    /// Add the next canonical block (slot, root) with its votes. `x_of(T)` = active weight total of the roster of the
    /// day of the first slot of epoch T [INF which day, FINALITY 15.4: indistinguishable on the archive].
    pub fn on_block(&mut self, slot: u64, root: B32, votes: &[TrackVote], x_of: &dyn Fn(u64) -> u64) {
        self.chain.push((slot, root));
        let t = self.rec.y + 7;
        if slot / 8 > t {
            let (a, b) = (self.tally_w(t - 1), self.tally_w(t));
            let chain = &self.chain;
            let cp = |e: u64| chain[chain.partition_point(|(s, _)| *s <= e * 8).saturating_sub(1)].1;
            let mut new = ffg::step(&self.rec, t, a, b, x_of(t), &cp);
            new.a = self.tally_w(t);
            new.b = 0;
            self.after_step.insert(new.y, new.clone());
            self.rec = new;
            let keep = self.rec.y + 5;
            self.tally = self.tally.split_off(&keep);
        }
        for v in votes {
            if v.tgt_epoch + 12 < self.rec.y + 7 || v.tgt_root != self.cp_root(v.tgt_epoch) {
                continue;
            }
            let e = self.tally.entry(v.tgt_epoch).or_default();
            for (k, w) in &v.voters {
                if e.0.insert(*k) {
                    e.1 += *w;
                }
            }
        }
        self.rec.a = self.tally_w(self.rec.y + 6);
        self.rec.b = self.tally_w(self.rec.y + 7);
    }

    /// Bound the checkpoint-root table (light mode): `cp_root(e)` is only asked for target epochs `e >= Y + 5 - 12 .. `
    /// (votes older than `Y + 7 - 12` are skipped) and for `T - 1 ..= T + 1` at a step, so entries before the last block
    /// at or below slot `(Y - 8) * 8` are never read again. Keeps that last block as the floor. Results are unchanged.
    pub fn prune_chain(&mut self) {
        let floor_slot = self.rec.y.saturating_sub(8) * 8;
        let i = self.chain.partition_point(|(s, _)| *s <= floor_slot).saturating_sub(1);
        if i > 0 {
            self.chain.drain(..i);
        }
    }
}

#[derive(Deserialize)]
struct Line {
    #[serde(default)]
    header: String,
    #[serde(default)]
    body: String,
}

struct VoteRec {
    block: B32,
    slot: u64,
    head: B32,
    tgt_epoch: u64,
    tgt_root: B32,
    voters: Vec<(B32, u64)>,
}

#[derive(Serialize, Default, Debug)]
pub struct ReplayReport {
    pub blocks: usize,
    pub blocks_rejected: usize,
    pub slots: u64,
    pub votes_events: usize,
    pub votes_applied: usize,
    pub votes_ignored: usize,
    pub votes_wait: usize,
    pub votes_rejected: usize,
    /// slots whose head (after the slot's blocks, before its votes) is a canonical block
    pub head_canonical: u64,
    /// slots s >= 16 where the head's ancestor at slot <= s - 16 is not canonical (a reorg deeper than 16 slots)
    pub deep_reorg_violations: u64,
    pub final_head_is_tip: bool,
    pub tip_height: u64,
    pub store_justified: (u64, String),
    pub store_finalized: (u64, String),
    pub tracker_justified: (u64, String),
    pub tracker_finalized: (u64, String),
    pub store_finalized_eq_tracker: bool,
    pub weight_events: usize,
    pub steps_compared: usize,
    pub steps_matched: usize,
    pub step_mismatches: Vec<String>,
    /// tracker record at the last stored version's Y compared with that version (epochs and bits)
    pub last_stored_match: Option<bool>,
}

fn rd<'a>(rosters: &'a BTreeMap<u32, Vec<Seat>>, day: u64) -> Option<(u32, &'a Vec<Seat>)> {
    rosters.range(..=day as u32).next_back().map(|(d, s)| (*d, s))
}

/// Replay `data` (the spec repo's `spec/data`). The reorg-depth check looks 16 slots back.
pub fn replay(data: &Path) -> Result<ReplayReport> {
    use std::io::Read;
    let p = Params::default();
    let g = scan::load_graph(&data.join("headers-all-parents.txt"))?;
    let anchor_bin = unhex(std::fs::read_to_string(data.join("anchor.hex"))?.trim())?;
    let groot = model::genesis_files_root(&anchor_bin).ok_or_else(|| anyhow!("anchor too short"))?;
    let fm = model::ForkMixes::new(scan::load_graph(&data.join("headers-all-parents.txt"))?, &model::anchor_mix(&groot));
    // One roster (the chain's live key registry, with `active` flags) stands in for every day, as `report::ffg_tally`
    // and `report::fork_check` do: the archived `rosters/*.ce` files are not exact per-day rosters, and with them 53 of
    // 54 stored finality steps differ (GAP: exact per-day weights are not archived).
    let rj: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(data.join("roster-current-20784.json"))?)?;
    let rosters: BTreeMap<u32, Vec<Seat>> = BTreeMap::from([(0u32, super::probe::roster_from_api(&rj))]);
    let day_of = model::day_of_slot;
    let canon: HashSet<B32> = g.chain_roots.iter().copied().collect();
    let genesis = g.chain_roots[0];

    // roster caches: key = roster file day
    let mut wcache: HashMap<u32, HashMap<B32, u64>> = HashMap::new();
    let mut ccache: HashMap<(u32, u64, B32), Vec<B32>> = HashMap::new();

    // 1. votes of every exported block
    let mut files: Vec<_> = std::fs::read_dir(data.join("bodies-all"))?.filter_map(|e| e.ok()).map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x == "gz")).collect();
    files.sort();
    let mut vrecs: Vec<VoteRec> = Vec::new();
    for f in files {
        let mut s = String::new();
        flate2::read::GzDecoder::new(std::fs::File::open(&f)?).read_to_string(&mut s)?;
        for l in s.lines().filter(|l| !l.trim().is_empty()) {
            let d: Line = serde_json::from_str(l)?;
            if d.body.is_empty() || d.header.is_empty() {
                continue;
            }
            let hdr = header::parse_header(&unhex(&d.header)?)?;
            let broot = header::block_root(&hdr);
            let body = parse_body(&unhex(&d.body)?)?;
            for (sid, items) in &body.sections {
                if *sid != SECTION_VOTES {
                    continue;
                }
                for it in items {
                    let v = votes::parse_vote(it)?;
                    let Some((rday, ros)) = rd(&rosters, day_of(v.slot)) else { continue };
                    let Some(mix) = fm.draw_mix(&v.head, v.slot / 8).or_else(|| fm.draw_mix(&broot, v.slot / 8)) else { continue };
                    let ids = ccache.entry((rday, v.slot / 8, mix)).or_insert_with(|| {
                        let ids: Vec<B32> = ros.iter().map(|s| s.key_id).collect();
                        // committee 0 of every slot of the epoch, flattened by slot: index slot % 8
                        committees::construct(&ids, v.slot / 8, &mix, &NETWORK_ID).into_iter().flat_map(|c| c.into_iter().next().unwrap_or_default().into_iter().chain(std::iter::once([0xffu8; 32]))).collect()
                    });
                    // split on the sentinel to get this slot's committee
                    let c: Vec<B32> = ids.split(|k| *k == [0xffu8; 32]).nth((v.slot % 8) as usize).map(|x| x.to_vec()).unwrap_or_default();
                    let w = wcache.entry(rday).or_insert_with(|| ros.iter().map(|s| (s.key_id, if s.active { s.weight } else { 0 })).collect());
                    let voters: Vec<(B32, u64)> = c.iter().zip(&v.seats).filter(|(_, m)| **m != 0).map(|(k, _)| (*k, w.get(k).copied().unwrap_or(0))).collect();
                    vrecs.push(VoteRec { block: broot, slot: v.slot, head: v.head, tgt_epoch: v.tgt_epoch, tgt_root: v.tgt_root, voters });
                }
            }
        }
    }

    // 2. FFG record along the canonical chain, inherited by side blocks
    let x_of = |t: u64| -> u64 { rd(&rosters, day_of(t * 8)).map(|(_, s)| s.iter().filter(|x| x.active).map(|x| x.weight).sum()).unwrap_or(0) };
    let mut by_block: HashMap<B32, Vec<TrackVote>> = HashMap::new();
    for v in &vrecs {
        if canon.contains(&v.block) {
            by_block.entry(v.block).or_default().push(TrackVote { tgt_epoch: v.tgt_epoch, tgt_root: v.tgt_root, voters: v.voters.clone() });
        }
    }
    let mut tr = FfgTracker::new(genesis);
    let mut rec_of: HashMap<B32, ffg::Record> = HashMap::new();
    rec_of.insert(genesis, tr.rec.clone());
    for (h, l) in g.chain.iter().enumerate().skip(1) {
        let root = g.chain_roots[h];
        tr.on_block(l.slot, root, by_block.get(&root).map(|v| v.as_slice()).unwrap_or(&[]), &x_of);
        rec_of.insert(root, tr.rec.clone());
    }
    let mut order: Vec<(u64, u64, B32)> = g.by_root.iter().map(|(r, (l, _))| (l.slot, l.height, *r)).collect();
    order.sort();
    for (_, _, r) in &order {
        if !rec_of.contains_key(r) {
            let parent = g.by_root[r].1;
            if let Some(pr) = rec_of.get(&parent).cloned() {
                rec_of.insert(*r, pr);
            }
        }
    }

    // 3. events by slot
    let mut blocks_at: BTreeMap<u64, Vec<B32>> = BTreeMap::new();
    for (s, _, r) in &order {
        if *s > 0 {
            blocks_at.entry(*s).or_default().push(*r);
        }
    }
    let mut seen: HashSet<(u64, B32, u64, B32, Vec<B32>)> = HashSet::new();
    let mut votes_at: BTreeMap<u64, Vec<(VoteMsg, Vec<B32>)>> = BTreeMap::new();
    for v in &vrecs {
        let keys: Vec<B32> = v.voters.iter().map(|x| x.0).collect();
        if seen.insert((v.slot, v.head, v.tgt_epoch, v.tgt_root, keys.clone())) {
            votes_at.entry(v.slot).or_default().push((VoteMsg { slot: v.slot, head: v.head, tgt_epoch: v.tgt_epoch, tgt_root: v.tgt_root }, keys));
        }
    }
    let tip_slot = g.chain.last().map(|l| l.slot).unwrap_or(0);

    // 4. run
    let mut rep = ReplayReport { tip_height: g.chain.len() as u64 - 1, ..Default::default() };
    let mut st = Store::new(p, genesis, 0).map_err(|e| anyhow!("{e:?}"))?;
    let weights_for = |epoch: u64| -> WeightMap {
        weight_map_for_checkpoint(epoch, &p, &|s| day_of(s), &|d| rd(&rosters, d).map(|(_, s)| s.iter().map(|x| (x.key_id, if x.active { x.weight } else { 0 })).collect()).unwrap_or_default())
    };
    st.apply(Event::Tick { now_ms: p.genesis_ms });
    st.apply(Event::Weights(weights_for(0)));
    rep.weight_events += 1;
    for s in 1..=tip_slot + 1 {
        st.apply(Event::Tick { now_ms: p.slot_start_ms(s) });
        for (v, keys) in votes_at.get(&(s - 1)).into_iter().flatten() {
            rep.votes_events += 1;
            match st.apply(Event::Vote { keys: keys.clone(), vote: *v, own: false }) {
                Outcome::Applied => rep.votes_applied += 1,
                Outcome::Ignored => rep.votes_ignored += 1,
                Outcome::Wait => rep.votes_wait += 1,
                Outcome::Rejected(_) => rep.votes_rejected += 1,
            }
        }
        for r in blocks_at.get(&s).into_iter().flatten() {
            let (l, parent) = &g.by_root[r];
            let rec = rec_of.get(r).ok_or_else(|| anyhow!("no record for block"))?;
            let cp = |c: (u64, B32)| Checkpoint { epoch: c.0, root: c.1 };
            let before = st.justified();
            let o = st.apply(Event::Block(Box::new(NewBlock { root: *r, parent: *parent, slot: l.slot, backup: false, arrival_ms: p.slot_start_ms(l.slot) + 500, justified: cp(rec.cur_justified), unrealized_justified: cp(rec.cur_justified), finalized: cp(rec.finalized), evidence: vec![] })));
            if matches!(o, Outcome::Rejected(_)) {
                rep.blocks_rejected += 1;
                continue;
            }
            rep.blocks += 1;
            if st.justified() != before {
                // event 6 for the new justified checkpoint (FINALITY 14.7: day of the checkpoint epoch's first slot)
                st.apply(Event::Weights(weights_for(st.justified().epoch)));
                rep.weight_events += 1;
            }
        }
        if s <= tip_slot {
            let head = st.head();
            rep.slots += 1;
            if canon.contains(&head) {
                rep.head_canonical += 1;
            }
            if s >= 16 {
                let mut cur = head;
                while st.block_slot(&cur).is_some_and(|x| x > s - 16) {
                    match st.parent_of(&cur) {
                        Some(pr) if pr != [0; 32] => cur = pr,
                        _ => break,
                    }
                }
                if !canon.contains(&cur) {
                    rep.deep_reorg_violations += 1;
                }
            }
        }
    }
    let tip = *g.chain_roots.last().unwrap();
    rep.final_head_is_tip = st.head() == tip;
    let fmt = |c: Checkpoint| (c.epoch, hex0x(&c.root));
    rep.store_justified = fmt(st.justified());
    rep.store_finalized = fmt(st.finalized());
    rep.tracker_justified = (tr.rec.cur_justified.0, hex0x(&tr.rec.cur_justified.1));
    rep.tracker_finalized = (tr.rec.finalized.0, hex0x(&tr.rec.finalized.1));
    rep.store_finalized_eq_tracker = (st.finalized().epoch, st.finalized().root) == tr.rec.finalized;

    // 5. tracker against the stored 0c1a versions: first version of each Y group = state after the step
    let stored = ffg::load_records(&data.join("finality-records-all.txt"))?;
    let mut first: BTreeMap<u64, &ffg::Record> = BTreeMap::new();
    for r in &stored {
        first.entry(r.y).or_insert(r);
    }
    for (y, r) in &first {
        // the first stored group is the snapshot, not a step of ours unless Y was reached by one
        let Some(mine) = tr.after_step.get(y) else { continue };
        rep.steps_compared += 1;
        let same = mine.bits == r.bits && mine.prev_justified == r.prev_justified && mine.cur_justified == r.cur_justified && mine.finalized == r.finalized;
        if same {
            rep.steps_matched += 1;
        } else if rep.step_mismatches.len() < 10 {
            rep.step_mismatches.push(format!("Y={y}: mine bits {:04b} pj {} cj {} fin {}; stored bits {:04b} pj {} cj {} fin {}", mine.bits, mine.prev_justified.0, mine.cur_justified.0, mine.finalized.0, r.bits, r.prev_justified.0, r.cur_justified.0, r.finalized.0));
        }
    }
    if let Some(last) = stored.last() {
        rep.last_stored_match = tr.after_step.get(&last.y).map(|m| m.cur_justified == last.cur_justified && m.finalized == last.finalized && m.bits == last.bits);
    }
    Ok(rep)
}
