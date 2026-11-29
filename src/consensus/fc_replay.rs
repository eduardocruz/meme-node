//! Replay driver for [`super::fc_store::Store`] on the archived chain (spec `data/`): feeds every stored block (forks
//! included) and every included vote in slot order, builds the FFG record with [`FfgTracker`] (which uses
//! [`super::ffg::step`]), delivers event 6 with the roster of the day of the checkpoint's first slot (FINALITY 14.7)
//! and checks the head against the canonical chain and the finalized checkpoints against the stored 0c1a records,
//! including the stored tallies A and B (FINALITY 15.8: every credited key weighs its own vote-slot day's roster weight,
//! 0 when inactive, fixed at its first credit for the target epoch; X is the active weight of the roster of the day of
//! epoch T's first slot).
//!
//! The store is driven through [`Core::steps`], one call per slot, in the binary's call order (FINALITY 15.10.6): tick,
//! held votes, window, follow, block round (the slot's blocks, then the votes), event-6 queue. Event 6 follows FINALITY 15.9
//! item 4: the justified checkpoint a call's block round produced is fed to `follow` of the NEXT call and its map reaches
//! the store at the end of that call; until then the store has no weight map and the head is the justified checkpoint itself.
//!
//! Replay modelling choices (all [INF], listed in `docs/FORKCHOICE-RUST.md`): block arrival and backup flag are inputs of the
//! block event (15.10.7) and the archive stores neither, so every block is a primary block stamped slot start + blockSendMs
//! ([`block_stamp`], `duty_timing::modelled_arrival_ms`); the votes of slot s are delivered at the start of slot s+1 (as one
//! event per included aggregate, duplicates dropped, gossip, `from_block = false`); a side block carries its parent's FFG
//! record; committees of a vote use the RANDAO mix of the chain its head sits on; a block's unrealized pair equals its
//! realized pair (not archived).
use super::{committees, duty_timing::{modelled_arrival_ms, Timing}, fc_store::*, ffg, finality::Checkpoint, model, scan, Seat};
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
    /// Record at the end of the block that ran each step (its votes included, as committed), by the new Y.
    pub after_step: BTreeMap<u64, ffg::Record>,
    /// Every record version in write order: pushed in each block where Y, A or B changed or a step ran.
    pub versions: Vec<ffg::Record>,
}

/// One included vote as the tracker needs it: target and the voters with their weight. The weight is the key's weight in
/// the roster of the day of the VOTE'S OWN SLOT, 0 when the key is inactive there (FINALITY 15.8); the tracker keeps the
/// first credit per (target epoch, key), so a later vote of the same key for the epoch changes nothing.
pub struct TrackVote {
    pub tgt_epoch: u64,
    pub tgt_root: B32,
    pub voters: Vec<(B32, u64)>,
}

impl FfgTracker {
    pub fn new(genesis_root: B32) -> Self {
        let cp = (0, genesis_root);
        FfgTracker { rec: ffg::Record { bits: 0, prev_justified: cp, cur_justified: cp, finalized: cp, a: 0, b: 0, y: 0 }, tally: BTreeMap::new(), chain: vec![(0, genesis_root)], after_step: BTreeMap::new(), versions: Vec::new() }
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
        let before = (self.rec.y, self.rec.a, self.rec.b);
        let mut stepped = false;
        let t = self.rec.y + 7;
        if slot / 8 > t {
            stepped = true;
            let (a, b) = (self.tally_w(t - 1), self.tally_w(t));
            let chain = &self.chain;
            let cp = |e: u64| chain[chain.partition_point(|(s, _)| *s <= e * 8).saturating_sub(1)].1;
            let mut new = ffg::step(&self.rec, t, a, b, x_of(t), &cp);
            new.a = self.tally_w(t);
            new.b = 0;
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
        if stepped {
            self.after_step.insert(self.rec.y, self.rec.clone());
        }
        if stepped || (self.rec.y, self.rec.a, self.rec.b) != before {
            self.versions.push(self.rec.clone());
        }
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
    /// roster source used (`live` or `ce`)
    pub roster_source: String,
    /// steps whose first stored version has A and B equal to the tracker's record at the end of the step block (15.8)
    pub steps_ab_compared: usize,
    pub steps_ab_matched: usize,
    pub steps_a_matched: usize,
    pub steps_b_matched: usize,
    /// stored 0c1a versions (distinct, write order) found, in order, among the tracker's record versions
    pub versions_total: usize,
    pub versions_matched: usize,
    /// event 6 deliveries the store refused because its justified epoch had moved on (queue entries gone stale)
    pub weight_events_stale: usize,
    /// parked gossip votes offered again after a slot change (FINALITY 15.10.3)
    pub votes_reoffered: usize,
    /// votes still parked after the last slot
    pub votes_held_at_end: usize,
    /// block-gate refusals recorded by `Core::refuse` (codes 1 to 5; `blocks_rejected` includes them)
    pub refusals: u64,
}

/// The `(arrival_ms, backup)` stamp of a replayed block (FINALITY 15.10.7). The binary stamps gossip blocks with the local
/// receipt time and the proposer's own backup flag; neither is archived, and the backup role cannot be derived without the
/// voter-pool windows and accounts of every slot (proposer.rs `makers`), which the archive does not carry exactly either.
/// So every block is replayed as a primary block that arrives when the primary's duty window closes, slot start + blockSendMs
/// (500 ms): inside the boost window (never refused by a real node), and no backup boost occurs. [INF]
pub fn block_stamp(p: &Params, t: &Timing, slot: u64) -> (u64, bool) {
    (modelled_arrival_ms(p.slot_start_ms(slot), false, false, t), false)
}

/// Where the per-day rosters come from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RosterSource {
    /// `roster-current-20784.json`: the registry roster of chain day 20784 with `active` flags (the exact roster of that
    /// day, FINALITY 15.8). Every archived step T = 5166..5219 lies in day 20784 and so needs nothing else; days
    /// without a roster of their own resolve to it ([`DayRosters::get`]), which is only a stand-in before day 20784.
    Live,
    /// `rosters/*.ce`: the day files of the validator's chain folder, keyed by the cycle day in their header; no `active`
    /// flags (all keys active), so X is the full roster weight. Not exact per-day chain rosters (15.8, GAP).
    Ce,
}

/// Per-day rosters. A day resolves to its own roster, else the latest earlier one, else the earliest later one.
pub struct DayRosters {
    by_day: BTreeMap<u32, Vec<Seat>>,
}

impl DayRosters {
    pub fn new(by_day: BTreeMap<u32, Vec<Seat>>) -> Self {
        DayRosters { by_day }
    }
    pub fn get(&self, day: u64) -> Option<(u32, &Vec<Seat>)> {
        self.by_day.range(..=day as u32).next_back().or_else(|| self.by_day.iter().next()).map(|(d, s)| (*d, s))
    }
    /// Active weight of the roster of `day` (the X operand of a step, 15.8).
    pub fn active_weight(&self, day: u64) -> u64 {
        self.get(day).map(|(_, s)| s.iter().filter(|x| x.active).map(|x| x.weight).sum()).unwrap_or(0)
    }
    /// key -> weight of the roster of `day`, 0 for inactive keys (15.8).
    pub fn weights(&self, day: u64) -> BTreeMap<B32, u64> {
        self.get(day).map(|(_, s)| s.iter().map(|x| (x.key_id, if x.active { x.weight } else { 0 })).collect()).unwrap_or_default()
    }
}

/// Replay `data` (the spec repo's `spec/data`) with the exact day-20784 roster. The reorg-depth check looks 16 slots back.
pub fn replay(data: &Path) -> Result<ReplayReport> {
    replay_with(data, RosterSource::Live)
}

pub fn replay_with(data: &Path, source: RosterSource) -> Result<ReplayReport> {
    use std::io::Read;
    let p = Params::default();
    let g = scan::load_graph(&data.join("headers-all-parents.txt"))?;
    let anchor_bin = unhex(std::fs::read_to_string(data.join("anchor.hex"))?.trim())?;
    let groot = model::genesis_files_root(&anchor_bin).ok_or_else(|| anyhow!("anchor too short"))?;
    let fm = model::ForkMixes::new(scan::load_graph(&data.join("headers-all-parents.txt"))?, &model::anchor_mix(&groot));
    // Per-day rosters (FINALITY 15.8). Only the roster of chain day 20784 is archived exactly (`roster-current-20784.json`,
    // with `active` flags); every archived step lies in that day. Other days resolve through `DayRosters::get`.
    let by_day: BTreeMap<u32, Vec<Seat>> = match source {
        RosterSource::Live => {
            let rj: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(data.join("roster-current-20784.json"))?)?;
            BTreeMap::from([(20784u32, super::probe::roster_from_api(&rj))])
        }
        RosterSource::Ce => super::roster::load_dir(&data.join("rosters"))?,
    };
    let rosters = DayRosters::new(by_day);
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
                    let Some((rday, ros)) = rosters.get(day_of(v.slot)) else { continue };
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
    let x_of = |t: u64| -> u64 { rosters.active_weight(day_of(t * 8)) };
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
    let store = Store::new(p, genesis, 0).map_err(|e| anyhow!("{e:?}"))?;
    let weights_for = |epoch: u64| -> WeightMap { weight_map_for_checkpoint(epoch, &p, &|s| day_of(s), &|d| rosters.weights(d)) };
    let mut core = Core::new(store);
    core.choice.step(Event::Tick { now_ms: p.genesis_ms });
    core.choice.step(Event::Weights(weights_for(0)));
    rep.weight_events += 1;
    // One `Core::steps` call per slot (FINALITY 15.10.6): tick, held votes, window, follow, block round (blocks, then votes),
    // event-6 queue. `follow` carries the justified checkpoint a previous call's block round produced, so the map for it
    // reaches the store at the end of the NEXT call (15.9 item 4).
    let mut follow: Vec<Checkpoint> = Vec::new();
    let timing = Timing::default();
    for s in 1..=tip_slot + 1 {
        let before = core.store().justified();
        let mut inp = StepIn { now_ms: p.slot_start_ms(s), follow: std::mem::take(&mut follow), ..Default::default() };
        for r in blocks_at.get(&s).into_iter().flatten() {
            let (l, parent) = &g.by_root[r];
            let rec = rec_of.get(r).ok_or_else(|| anyhow!("no record for block"))?;
            let cp = |c: (u64, B32)| Checkpoint { epoch: c.0, root: c.1 };
            // arrival and backup flag are inputs of the block event (15.10.7); the archive stores neither, so the replay
            // models every block as a primary block published as early as the duty timing allows
            let (arrival_ms, backup) = block_stamp(&p, &timing, l.slot);
            inp.blocks.push(NewBlock { root: *r, parent: *parent, slot: l.slot, backup, arrival_ms, justified: cp(rec.cur_justified), finalized: cp(rec.finalized), unrealized_justified: cp(rec.cur_justified), unrealized_finalized: cp(rec.finalized), evidence: vec![] });
        }
        for (v, keys) in votes_at.get(&(s - 1)).into_iter().flatten() {
            inp.votes.push(VoteIn { keys: keys.clone(), vote: *v, from_block: false });
        }
        let out = core.steps(inp, &|c: &Checkpoint| weights_for(c.epoch));
        for o in &out.blocks {
            if matches!(o, Outcome::Rejected(_)) {
                rep.blocks_rejected += 1;
            } else {
                rep.blocks += 1;
            }
        }
        for o in &out.votes {
            rep.votes_events += 1;
            match o {
                Outcome::Applied => rep.votes_applied += 1,
                Outcome::Ignored => rep.votes_ignored += 1,
                Outcome::Wait => rep.votes_wait += 1,
                Outcome::Rejected(_) => rep.votes_rejected += 1,
            }
        }
        rep.votes_reoffered += out.reoffered.len();
        for o in &out.weights {
            rep.weight_events += 1;
            if let Outcome::Rejected(_) = o {
                rep.weight_events_stale += 1;
            }
        }
        if core.store().justified() != before {
            follow.push(core.store().justified());
        }
        let st = core.store();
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
    let st = core.store();
    rep.votes_held_at_end = core.choice.held().len();
    rep.refusals = core.refused_total();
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
        // A and B: the first stored group is the snapshot (taken mid-epoch), not the record of a step block, so it is not
        // a tally comparison; every later group's first version is the step block's record (votes included).
        if Some(y) != first.keys().next() {
            let (a_ok, b_ok) = (mine.a == r.a, mine.b == r.b);
            rep.steps_ab_compared += 1;
            rep.steps_a_matched += a_ok as usize;
            rep.steps_b_matched += b_ok as usize;
            rep.steps_ab_matched += (a_ok && b_ok) as usize;
        }
        if same {
            rep.steps_matched += 1;
        } else if rep.step_mismatches.len() < 10 {
            rep.step_mismatches.push(format!("Y={y}: mine bits {:04b} pj {} cj {} fin {}; stored bits {:04b} pj {} cj {} fin {}", mine.bits, mine.prev_justified.0, mine.cur_justified.0, mine.finalized.0, r.bits, r.prev_justified.0, r.cur_justified.0, r.finalized.0));
        }
    }
    // every distinct stored version, in write order, must appear in order among the tracker's versions (A, B, Y and the checkpoints)
    let mut cur = 0usize;
    let mut prev: Option<&ffg::Record> = None;
    for r in &stored {
        if prev == Some(r) {
            continue;
        }
        prev = Some(r);
        rep.versions_total += 1;
        if let Some(i) = tr.versions[cur..].iter().position(|m| m == r) {
            cur += i + 1;
            rep.versions_matched += 1;
        }
    }
    rep.roster_source = match source {
        RosterSource::Live => "live".into(),
        RosterSource::Ce => "ce".into(),
    };
    if let Some(last) = stored.last() {
        rep.last_stored_match = tr.after_step.get(&last.y).map(|m| m.cur_justified == last.cur_justified && m.finalized == last.finalized && m.bits == last.bits);
    }
    Ok(rep)
}
