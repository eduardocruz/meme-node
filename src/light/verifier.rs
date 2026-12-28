//! Streaming block verifier of the Meme Watcher (light mode). One call per new block, in chain order, never any I/O and
//! never any network. Every check ends in `Pass`, `Fail` or `Skip(reason)`; all three are counted per check and a failure
//! or a skip is never silent (it lands in the counters, the bounded failure ring and the returned report).
//!
//! Checks per block: header (network id, height, slot, genesis chain tag), body root, results root (empty blocks;
//! blocks with transactions are a counted skip, they need execution), parent link and section-1 context, rule vs the
//! release schedule, proposal signature and RANDAO reveal, key grants (wallet signature and PoP), proposer draw
//! (primary or rank-1 backup, `proposer_valid`), vote structure (`Votes::apply` rules), vote aggregates (BLS over the
//! committee of the day roster), FFG step (justified/finalized tracker), fork-choice head (LMD-GHOST store), Beside
//! accumulators, and the state root where a verified snapshot plus commit source exists (`state_check`).
//!
//! Hard failures (header, body root, results root, parent, signature, randao) refuse the block: it does not advance
//! the chain. Soft failures (rule, proposer, votes, grants, ffg, fork choice) are counted and logged loudly but the block
//! is kept, because their inputs (per-day rosters and weights) are reference data and may be incomplete.
use super::compat::{self, Compat, RootState};
use super::refdata::RefData;
use super::rosters::RosterFeed;
use super::exec_check::{ExecCheck, ExecOutcome};
use super::state_check::StateCheck;
use crate::beside::{self, ListAcc};
use crate::body::{self, SECTION_TXS, SECTION_VOTES};
use crate::consensus::committees;
use crate::consensus::fc_replay::{FfgTracker, TrackVote};
use crate::consensus::fc_store::*;
use crate::consensus::finality::Checkpoint;
use crate::consensus::model::day_of_slot;
use crate::consensus::proposer::{self, makers, proposer_valid, MakersIn};
use crate::consensus::rosterfit::{gone_account, key_weights, GrantEvent, ORACLE_W};
use crate::follower::blocks::BlockMessage;
use crate::follower::ids::{chain_tag, NetworkTags};
use crate::hash::*;
use crate::replay::RosterEvent;
use crate::{auth, bls, header, votes};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};

pub const CHECKS: [&str; 15] = [
    "header", "body_root", "results_root", "parent", "rule", "proposal_sig", "randao", "grants", "proposer", "votes_struct", "votes_bls", "ffg", "forkchoice", "beside", "state_root",
];
/// Checks whose failure refuses the block.
pub const HARD: [&str; 6] = ["header", "body_root", "results_root", "parent", "proposal_sig", "randao"];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Ck {
    Pass,
    Fail,
    Skip,
}

#[derive(Default, Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Tally {
    pub pass: u64,
    pub fail: u64,
    pub skip: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Failure {
    pub height: u64,
    pub check: String,
    pub why: String,
}

#[derive(Debug, Default)]
pub struct BlockReport {
    pub height: u64,
    pub root: B32,
    /// The block advanced the chain (all hard checks passed).
    pub accepted: bool,
    /// Same root as the current tip or an older stored block: nothing done.
    pub duplicate: bool,
    pub failures: Vec<Failure>,
    pub skips: Vec<(String, String)>,
    /// The block was not processed because its format is newer than this build (no failure, no refusal is counted).
    pub unsupported: Option<String>,
    /// The block was accepted but only partly checked (unknown tx types, sections, rule).
    pub partial: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WinBlock {
    pub height: u64,
    pub slot: u64,
    pub root: B32,
    pub parent: B32,
    pub cj: (u64, B32),
    pub fin: (u64, B32),
}

pub struct Day {
    pub roster: Vec<B32>,
    pub weights: BTreeMap<B32, u64>,
    pub owners: BTreeMap<B32, [u8; 20]>,
    pub total: u64,
    /// The roster was derived by rule from the chain (`rosters.rs`) and confirmed by the voters' roster root; `active` is then the weight of
    /// the keys that count as active (FFG and fork choice). Bundled days use the day-20784 snapshot `RefData::active_w` instead.
    pub derived: bool,
    pub active: BTreeMap<B32, u64>,
}

pub struct Tip {
    pub height: u64,
    pub slot: u64,
    pub root: B32,
}

/// Fork-choice driver: the store plus what is needed to rebuild it at a finalized anchor (memory bound) and after a restart.
pub struct Fc {
    pub store: Store,
    pub window: VecDeque<WinBlock>,
    pub votes: VecDeque<(VoteMsg, Vec<B32>)>,
    pub last_tick_slot: u64,
    pub params: Params,
}

pub struct LightVerifier {
    pub rd: RefData,
    pub tip: Option<Tip>,
    pub genesis_root: B32,
    pub mix: B32,
    /// (epoch, mix after the last block of that epoch), ascending, pruned.
    pub epoch_mixes: Vec<(u64, B32)>,
    pub voters: BTreeMap<u64, BTreeSet<B32>>,
    /// Epochs with at least one vote that could not be checked (no roster for its day): their voter set is incomplete, so a proposer pool
    /// that reads them cannot be trusted and the proposer check is a Skip.
    pub voter_gap: BTreeSet<u64>,
    pub grants: Vec<GrantEvent>,
    /// Public keys learned from verified grants (persisted in the checkpoint).
    pub new_keys: BTreeMap<B32, Vec<u8>>,
    pub days: BTreeMap<u64, Day>,
    comm: BTreeMap<u64, (u64, B32, Vec<Vec<B32>>)>,
    pk_cache: std::collections::HashMap<B32, blst::min_pk::PublicKey>,
    pub ffg: FfgTracker,
    pub fc: Fc,
    pub th: ListAcc,
    pub td: ListAcc,
    pub b32: B32,
    pub state: Option<StateCheck>,
    /// Executor level (opt in, `light::exec_check`): re-derives each accepted block's state root from a trusted pre-state. Separate from every other check.
    pub exec: Option<ExecCheck>,
    /// A vote of the block could not be checked or tracked (no roster for its day): FFG is then a Skip for this block.
    vote_gap: bool,
    /// Day rosters derived from the blocks verified so far (days the bundle does not hold).
    pub feed: RosterFeed,
    pub(super) feed_ver: u64,
    /// The fork-choice weights come from the roster of the justified epoch's day (false: a stale snapshot stands in, the check is a Skip).
    fc_w_known: bool,
    pub counters: BTreeMap<String, Tally>,
    pub failures: VecDeque<Failure>,
    pub total_failures: u64,
    pub hard_refusals: u64,
    pub blocks_verified: u64,
    pub side_blocks: u64,
    pub head_not_tip: u64,
    pub votes_seen: u64,
    seen_votes: BTreeMap<u64, HashSet<B32>>,
    tx_blocks: u64,
    /// Blocks of a rule the verifier's own state check does not model (6..) whose state root the executor re-executed and matched, in this process.
    pub fully_recomputed: u64,
    /// What this build could not understand (docs/LIGHT-MODE.md, newer chain rules).
    pub compat: Compat,
}

const FAIL_RING: usize = 64;
const WINDOW_MAX: usize = 640;

fn cp(c: (u64, B32)) -> Checkpoint {
    Checkpoint { epoch: c.0, root: c.1 }
}

impl Fc {
    fn new(p: Params, genesis: B32) -> Self {
        let mut store = Store::new(p, genesis, 0).expect("genesis root is non-zero");
        store.apply(Event::Tick { now_ms: p.genesis_ms });
        Fc { store, window: VecDeque::new(), votes: VecDeque::new(), last_tick_slot: 0, params: p }
    }
}

impl LightVerifier {
    pub fn new(rd: RefData) -> Self {
        let p = Params::default();
        let rd_a0 = rd.anchor_mix;
        let mut v = LightVerifier {
            mix: rd.anchor_mix,
            rd,
            tip: None,
            genesis_root: [0; 32],
            epoch_mixes: Vec::new(),
            voters: BTreeMap::new(),
            voter_gap: BTreeSet::new(),
            grants: Vec::new(),
            new_keys: BTreeMap::new(),
            days: BTreeMap::new(),
            comm: BTreeMap::new(),
            pk_cache: std::collections::HashMap::new(),
            ffg: FfgTracker::new([1; 32]),
            fc: Fc::new(p, [1; 32]),
            th: ListAcc::default(),
            td: ListAcc::default(),
            b32: [0; 32],
            state: None,
            exec: None,
            vote_gap: false,
            feed: RosterFeed::new(rd_a0).unwrap_or_else(|e| RosterFeed::unavailable(rd_a0, &format!("{e:#}"))),
            feed_ver: 0,
            fc_w_known: true,
            counters: BTreeMap::new(),
            failures: VecDeque::new(),
            total_failures: 0,
            hard_refusals: 0,
            blocks_verified: 0,
            side_blocks: 0,
            head_not_tip: 0,
            votes_seen: 0,
            seen_votes: BTreeMap::new(),
            tx_blocks: 0,
            fully_recomputed: 0,
            compat: Compat::default(),
        };
        for c in CHECKS {
            v.counters.insert(c.to_string(), Tally::default());
        }
        v
    }

    pub fn tip(&self) -> Option<(u64, B32)> {
        self.tip.as_ref().map(|t| (t.height, t.root))
    }

    fn rec(&mut self, rep: &mut BlockReport, check: &'static str, r: Ck, why: impl Into<String>) {
        let t = self.counters.entry(check.to_string()).or_default();
        match r {
            Ck::Pass => t.pass += 1,
            Ck::Fail => {
                t.fail += 1;
                self.total_failures += 1;
                let f = Failure { height: rep.height, check: check.to_string(), why: why.into() };
                if self.failures.len() >= FAIL_RING {
                    self.failures.pop_front();
                }
                self.failures.push_back(f.clone());
                rep.failures.push(f);
            }
            Ck::Skip => {
                t.skip += 1;
                rep.skips.push((check.to_string(), why.into()));
            }
        }
    }

    // ---------------------------------------------------------------- reference derivations

    fn day(&mut self, day: u64) -> Option<&Day> {
        if !self.days.contains_key(&day) {
            let (roster, weights, owners, derived, active) = if let Some(r) = self.rd.day_rosters.get(&day) {
                let roster = r.clone();
                let empty = BTreeMap::new();
                let aw = self.rd.account_weights.get(&day).unwrap_or(&empty);
                let ow = ORACLE_W.iter().find(|x| x.0 == day).map(|x| x.1);
                let (weights, owners) = if day <= 20774 {
                    (self.rd.genesis_w.clone(), BTreeMap::new())
                } else {
                    let fb = self.rd.spec_w.get(&day).unwrap_or(&self.rd.fallback_w);
                    let (w, o, _) = key_weights(day, &roster, &self.rd.registry, &self.grants, aw, fb, ow);
                    (w, o)
                };
                (roster, weights, owners, false, BTreeMap::new())
            } else {
                // not in the bundle (or `rosters.txt`): the roster derived from the chain, once the voters confirmed it
                let r = self.feed.roster(day)?;
                (r.keys.clone(), r.weights.clone(), r.owners.clone(), true, r.active.clone())
            };
            let total = weights.values().sum();
            while self.days.len() >= 4 {
                let first = *self.days.keys().next().unwrap();
                self.days.remove(&first);
            }
            self.days.insert(day, Day { roster, weights, owners, total, derived, active });
        }
        self.days.get(&day)
    }

    /// Decompressed, subgroup-checked public key (cached: validation costs more than the pairing's share per key).
    fn pk(&mut self, id: &B32) -> Option<blst::min_pk::PublicKey> {
        if let Some(p) = self.pk_cache.get(id) {
            return Some(*p);
        }
        let p = blst::min_pk::PublicKey::from_bytes(self.rd.pubkeys.get(id)?).ok()?;
        p.validate().ok()?;
        self.pk_cache.insert(*id, p);
        Some(p)
    }

    fn mix_of(&self, k: u64) -> B32 {
        match self.epoch_mixes.partition_point(|(e, _)| *e <= k) {
            0 => self.rd.anchor_mix,
            i => self.epoch_mixes[i - 1].1,
        }
    }
    fn draw_mix(&self, e: u64) -> B32 {
        if e >= 2 { self.mix_of(e - 2) } else { self.rd.anchor_mix }
    }

    /// Drop the caches built on a derived roster when the feed confirmed or withdrew a day, and re-read the fork-choice weights if they were a stand-in.
    fn sync_feed(&mut self) {
        if self.feed.version() == self.feed_ver {
            return;
        }
        self.feed_ver = self.feed.version();
        self.days.clear();
        self.comm.clear();
        if !self.fc_w_known && self.tip.is_some() {
            let e = self.fc.store.justified().epoch;
            self.install_weights_for(e);
        }
    }

    /// Roster size of a day (bundled, or derived and confirmed).
    fn roster_len(&self, day: u64) -> Option<usize> {
        self.rd.day_rosters.get(&day).map(|r| r.len()).or_else(|| self.feed.roster(day).map(|r| r.keys.len()))
    }

    /// Why a day has no roster (a Skip reason).
    fn no_roster(&self, day: u64) -> String {
        self.feed.why_not(day)
    }

    /// Total weight and per-key weights that count for FFG and fork choice in the epoch's day; the bool says the weights are the day's own
    /// (derived and confirmed) or the bundled snapshot that reproduces the archive, false when neither exists.
    fn epoch_active_weights(&mut self, epoch: u64) -> (BTreeMap<B32, u64>, bool) {
        let day = day_of_slot(epoch * 8);
        if self.rd.day_rosters.contains_key(&day) {
            return (self.rd.active_w.clone(), true);
        }
        match self.day(day) {
            Some(d) if d.derived => (d.active.clone(), true),
            _ => (self.rd.active_w.clone(), false),
        }
    }

    fn committee(&mut self, day: u64, e: u64, slot: u64) -> Option<Vec<B32>> {
        let mix = self.draw_mix(e);
        let ok = matches!(self.comm.get(&e), Some((d, m, _)) if *d == day && *m == mix);
        if !ok {
            let roster = self.day(day)?.roster.clone();
            let c = committees::construct(&roster, e, &mix, &NETWORK_ID);
            let per_slot: Vec<Vec<B32>> = c.into_iter().map(|mut x| if x.is_empty() { vec![] } else { x.swap_remove(0) }).collect();
            self.comm.insert(e, (day, mix, per_slot));
            while self.comm.len() > 6 {
                let first = *self.comm.keys().next().unwrap();
                self.comm.remove(&first);
            }
        }
        self.comm.get(&e).and_then(|c| c.2.get((slot % 8) as usize).cloned())
    }

    // ---------------------------------------------------------------- the block entry point

    /// Verify one block that claims to extend the tip (or be the genesis block when there is no tip).
    pub fn on_block(&mut self, m: &BlockMessage) -> BlockReport {
        let h = &m.header;
        let mut rep = BlockReport { height: h.height, root: m.root, ..Default::default() };
        if let Some(t) = &self.tip {
            if h.height <= t.height {
                rep.duplicate = true;
                return rep;
            }
        }
        self.sync_feed();
        // ---- hard checks (no state is touched until all pass)
        let mut hard: Vec<(&'static str, String)> = Vec::new();
        if h.network != NETWORK_ID {
            hard.push(("header", "wrong network id".into()));
        }
        match &self.tip {
            None => {
                if h.height != 0 || h.parent != [0; 32] {
                    hard.push(("parent", "first block must be the genesis block (height 0, zero parent)".into()));
                } else if chain_tag(&NETWORK_ID, &m.root) != NetworkTags::MAINNET.chain_tag {
                    hard.push(("header", "genesis block root does not give the mainnet chain tag".into()));
                }
            }
            Some(t) => {
                if h.height != t.height + 1 {
                    hard.push(("parent", format!("height {} does not follow tip {}", h.height, t.height)));
                } else if h.parent != t.root {
                    hard.push(("parent", "parent root is not the tip".into()));
                } else if h.slot <= t.slot {
                    hard.push(("parent", "slot does not increase".into()));
                }
            }
        }
        let an = compat::analyze(m);
        if an.unreadable {
            // The body is in a format this build cannot read: nothing in it can be trusted or checked. Stop here, say why.
            let why = an.problem.clone().unwrap_or_default();
            return self.stop_unreadable(rep, h.height, why);
        }
        let mut body_unchecked = false;
        match (&an.problem, &an.root) {
            (Some(e), _) => hard.push(("body_root", e.clone())),
            (None, RootState::Mismatch) => hard.push(("body_root", "body root mismatch".into())),
            (None, RootState::Unknown) => body_unchecked = true,
            (None, RootState::Match) => {}
        }
        let parsed = if an.problem.is_none() { an.body.as_ref() } else { None };
        // A body whose layout is newer than this build understands (rule above `compat::KNOWN_BODY_RULE`): its context section is not read either.
        let layout_newer = an.degraded.is_some();
        // a rule newer than this build may lay out the context or fill the results root differently: the block is then partly verified, not refused (the header is still signed and linked)
        let newer_rule = h.rule > self.max_rule();
        let mut newer_notes: Vec<String> = vec![];
        if let Some(b) = parsed.filter(|_| !layout_newer) {
            if h.height > 0 {
                match b.sections.iter().find(|s| s.0 == 1) {
                    Some((_, it)) if it.len() == 1 && it[0].len() == 128 => {
                        let s1 = &it[0];
                        let ms = 1_794_571_200_000u64 + 30_000 * h.slot;
                        let ok = be(&s1[0..8]) as u64 == h.slot && be(&s1[8..16]) as u64 == ms && be(&s1[16..24]) as u64 == h.slot / 8 && be(&s1[24..28]) as u64 == ms / 86_400_000 && be(&s1[28..32]) as u32 == h.rule && s1[32..64] == h.parent;
                        if !ok {
                            let why = "section 1 context differs from the header".to_string();
                            if newer_rule { newer_notes.push(why) } else { hard.push(("parent", why)) }
                        }
                    }
                    _ => {
                        let why = "section 1 missing or malformed".to_string();
                        if newer_rule { newer_notes.push(why) } else { hard.push(("parent", why)) }
                    }
                }
            }
            let has_txs = b.sections.iter().any(|(sid, it)| *sid == SECTION_TXS && !it.is_empty());
            if !has_txs && h.results_root != EMPTY_RESULTS_ROOT {
                let why = "results root of an empty block".to_string();
                if newer_rule { newer_notes.push(why) } else { hard.push(("results_root", why)) }
            }
        }
        let key = (h.height > 0).then(|| self.rd.pubkeys.get(&h.proposer).cloned()).flatten();
        let mut sig_res = (Ck::Skip, "genesis block has no proposer".to_string());
        let mut rnd_res = sig_res.clone();
        if h.height > 0 {
            match &key {
                // Fail closed: a non-genesis block whose proposer key is not known (bundled list, or learned from the grants of
                // blocks this verifier already accepted) cannot be authenticated, so it is refused, never accepted unchecked.
                None => {
                    sig_res = (Ck::Fail, "proposer key unknown (not in the key list, no verified grant/join of it): signature cannot be checked, block refused".into());
                    rnd_res = (Ck::Skip, "proposer key unknown".into());
                }
                Some(pk) => {
                    sig_res = if bls::verify(pk, &header::proposal_msg(h.slot, &m.root), &h.signature) { (Ck::Pass, String::new()) } else { (Ck::Fail, "proposal signature".into()) };
                    rnd_res = if bls::verify(pk, &header::randao_msg(h.slot), &h.randao_reveal) { (Ck::Pass, String::new()) } else { (Ck::Fail, "randao reveal".into()) };
                }
            }
        }
        if sig_res.0 == Ck::Fail {
            hard.push(("proposal_sig", sig_res.1.clone()));
        }
        if rnd_res.0 == Ck::Fail {
            hard.push(("randao", rnd_res.1.clone()));
        }
        if !hard.is_empty() {
            self.hard_refusals += 1;
            for (c, w) in &hard {
                self.rec(&mut rep, c, Ck::Fail, w.clone());
            }
            if h.rule > self.max_rule() {
                // A header from rules newer than this build can fail its checks for that reason alone: say so next to the refusal.
                self.compat.note(Some(h.height), &format!("block claims rule {} but this build knows rules up to {}: the refusal may be because of newer chain rules", h.rule, self.max_rule()));
            }
            return rep;
        }
        // ---- accepted: the hard checks count as passes
        let body = parsed.expect("body parsed when no hard check failed");
        for c in ["header", "parent"] {
            self.rec(&mut rep, c, Ck::Pass, "");
        }
        // what this build cannot understand in the block: it is accepted on what can be checked and counted as partial
        let mut partial: Vec<String> = an.notes.clone();
        partial.extend(newer_notes.iter().map(|n| format!("rule {} is newer than this build knows: {n}", h.rule)));
        if let Some(d) = &an.degraded {
            partial.push(d.clone());
            self.compat.layout_newer_blocks += 1;
            self.compat.first_layout_newer_height.get_or_insert(h.height);
            self.compat.last_layout_newer_height = Some(h.height);
            // the tx ids of this block cannot be trusted: the tx-history accumulator has a hole from here on
            self.compat.acc_gap_since.get_or_insert(h.height);
        }
        if body_unchecked {
            let why = if partial.is_empty() { "body not understood".to_string() } else { partial.join("; ") };
            self.rec(&mut rep, "body_root", Ck::Skip, format!("{why}: the body root cannot be recomputed, the body is not bound to the signed header"));
        } else {
            self.rec(&mut rep, "body_root", Ck::Pass, "");
        }
        let has_txs = body.sections.iter().any(|(sid, it)| *sid == SECTION_TXS && !it.is_empty());
        if layout_newer {
            self.rec(&mut rep, "results_root", Ck::Skip, "body layout not understood: the results root cannot be checked");
        } else if has_txs {
            self.tx_blocks += 1;
            self.rec(&mut rep, "results_root", Ck::Skip, "block carries transactions: the results root needs execution");
        } else if h.results_root != EMPTY_RESULTS_ROOT {
            self.rec(&mut rep, "results_root", Ck::Skip, "rule newer than this build knows: the results root of a block without transactions cannot be checked");
        } else {
            self.rec(&mut rep, "results_root", Ck::Pass, "");
        }
        if !an.unknown_txs.is_empty() {
            self.compat.unknown_tx_blocks += 1;
            self.compat.unknown_txs += an.unknown_txs.len() as u64;
            for r in &an.unknown_txs {
                let key = compat::tx_type_key(r);
                // check the code and the version first: a pair of the rule-19 registry that is open at this rule is a known op whose per-op work is not modelled
                if crate::tx_types::parse_type_key(&key).is_some_and(|(c, v)| crate::tx_types::registry_op_at_rule(c, v, h.rule).is_some()) {
                    self.compat.work_unknown_txs += 1;
                }
                *self.compat.unknown_tx_types.entry(key).or_default() += 1;
            }
            // the tx history accumulator needs every tx id: it has a hole from here on and the state root cannot be recomputed
            self.compat.acc_gap_since.get_or_insert(h.height);
        }
        self.rec(&mut rep, "proposal_sig", sig_res.0, sig_res.1);
        self.rec(&mut rep, "randao", rnd_res.0, rnd_res.1);
        let want_rule = self.rd.rule_at(h.slot);
        let mut rule_unmodelled = false;
        if h.rule > self.max_rule() {
            let why = format!("rule {} is newer than this build knows (up to {}): the rules of this block cannot be checked", h.rule, self.max_rule());
            self.rec(&mut rep, "rule", Ck::Skip, why.clone());
            partial.push(why);
            self.compat.acc_gap_since.get_or_insert(h.height);
        } else if want_rule == h.rule {
            self.rec(&mut rep, "rule", Ck::Pass, "");
            if h.rule > crate::fork_schedule::MODELLED_RULE {
                // the header rule is checked against the schedule, but the verifier's own state check does not model this rule's state transitions
                // (rule 6: identity import commits), so its state root and tx-history accumulator cannot be followed from here. Whether the block is
                // still fully verified is decided after the executor ran (`exec_step`): only a re-executed state root that matches makes it so.
                rule_unmodelled = true;
                self.compat.acc_gap_since.get_or_insert(h.height);
            }
        } else {
            self.rec(&mut rep, "rule", Ck::Fail, format!("rule {} but the schedule gives {want_rule} at slot {}", h.rule, h.slot));
        }
        let e = h.slot / 8;
        if h.height == 0 {
            self.genesis_root = m.root;
            self.ffg = FfgTracker::new(m.root);
            self.fc = Fc::new(self.fc.params, m.root);
            self.install_weights_for(0);
        }
        self.grants_check(&mut rep, body, h.slot, &mut partial);
        if h.height > 0 {
            self.proposer_check(&mut rep, h, e);
        }
        let (track, fcv) = self.votes_check(&mut rep, body, h.slot, &mut partial);
        // ---- state advance
        if h.height > 0 {
            self.mix = header::randao_next_mix(&self.mix, &h.randao_reveal);
            match self.epoch_mixes.last_mut() {
                Some(l) if l.0 == e => l.1 = self.mix,
                _ => self.epoch_mixes.push((e, self.mix)),
            }
            let keep_from = e.saturating_sub(24);
            let cut = self.epoch_mixes.partition_point(|(x, _)| *x < keep_from).saturating_sub(1);
            if cut > 0 {
                self.epoch_mixes.drain(..cut);
            }
        }
        self.tip = Some(Tip { height: h.height, slot: h.slot, root: m.root });
        self.ffg_step(&mut rep, h, &track);
        self.fc_step(&mut rep, m, &fcv);
        self.beside_step(&mut rep, body, h);
        self.state_step(&mut rep, h);
        let exec_note = self.exec_step(&mut rep, m, &mut partial);
        if rule_unmodelled {
            if let Some(why) = exec_note {
                if !partial.iter().any(|p| p.contains(&why)) {
                    partial.push(format!("rule {} is in the schedule but its state root is not recomputed for this block: {why}", h.rule));
                }
            } else {
                self.fully_recomputed += 1;
            }
        }
        // the accepted block extends the roster replay (it never needs a TDH table now; the roster of a day is built when its table is there)
        match RosterEvent::from_body(h.height, h.slot, m.root, &h.randao_reveal, Some(body)) {
            Ok(ev) => self.feed.on_block(ev),
            Err(e) => self.rec(&mut rep, "grants", Ck::Skip, format!("roster derivation could not read the block: {e:#}")),
        }
        self.sync_feed();
        self.prune(e, h.slot);
        self.blocks_verified += 1;
        rep.accepted = true;
        if !partial.is_empty() {
            partial.dedup();
            self.compat.partially_verified_blocks += 1;
            for r in &partial {
                // an op of the registry that is open at this rule is known by name (its work is not modelled): never an update matter
                let known_op = r.strip_prefix("unknown tx type ").and_then(crate::tx_types::parse_type_key).is_some_and(|(c, v)| crate::tx_types::registry_op_at_rule(c, v, h.rule).is_some());
                let upd = if an.degraded.as_ref() == Some(r) { false } else if r.starts_with("unknown tx type ") { !known_op } else { compat::reason_requires_update(r) };
                self.compat.note_with(Some(h.height), r, upd);
            }
            rep.partial = partial;
        }
        rep
    }

    /// Highest rule of the schedule bundled in this build.
    pub fn max_rule(&self) -> u32 {
        self.rd.sched_acts.len() as u32
    }

    /// A block in a format this build cannot read: verification stops here, with the reason. Nothing is counted as a failure or a
    /// refusal (it is not evidence of tampering), nothing advances, and the same block is simply looked at again after an update.
    fn stop_unreadable(&mut self, mut rep: BlockReport, height: u64, why: String) -> BlockReport {
        self.compat.unreadable_blocks += 1;
        self.compat.note(Some(height), &why);
        self.compat.stop_at(Some(height));
        rep.unsupported = Some(why);
        rep
    }

    fn grants_check(&mut self, rep: &mut BlockReport, b: &body::Body, slot: u64, partial: &mut Vec<String>) {
        let salt = unhex32(auth::REGISTRY_DOMAIN).expect("registry domain");
        for (sid, items) in &b.sections {
            if *sid != 4 {
                continue;
            }
            for it in items {
                match auth::parse_item(it) {
                    Ok(auth::Item::Grant(g)) => {
                        let mut ok = auth::grant_signer(&g).is_ok_and(|a| a == g.account);
                        for gk in &g.keys {
                            let d = k(&[&t("6529.ValidatorKeyPoP.v1"), &salt, &auth::key_id(&gk.pubkey), &[0u8; 12], &g.account]);
                            ok &= bls::verify_pop(&gk.pubkey, &d, &gk.pop);
                        }
                        if ok {
                            for gk in &g.keys {
                                self.rd.pubkeys.insert(auth::key_id(&gk.pubkey), gk.pubkey.to_vec());
                                self.new_keys.insert(auth::key_id(&gk.pubkey), gk.pubkey.to_vec());
                            }
                            self.grants.push(GrantEvent { t: 1_794_571_200 + 30 * slot, account: g.account, keys: g.keys.iter().map(|x| (auth::key_id(&x.pubkey), Vec::new())).collect(), bps: g.keys.iter().map(|x| x.bps).collect() });
                            self.days.clear();
                            self.rec(rep, "grants", Ck::Pass, "");
                        } else {
                            self.rec(rep, "grants", Ck::Fail, "grant wallet signature or key PoP does not verify (grant not applied)");
                        }
                    }
                    Ok(auth::Item::Rejoin(r)) => {
                        let d = k(&[&t("6529.ChainRejoin.v1"), &NETWORK_ID, &r.account, &u(r.day)]);
                        match self.rd.pubkeys.get(&r.key_id) {
                            Some(pk) if bls::verify(pk, &d, &r.sig) => self.rec(rep, "grants", Ck::Pass, ""),
                            Some(_) => self.rec(rep, "grants", Ck::Fail, "rejoin signature does not verify"),
                            None => self.rec(rep, "grants", Ck::Skip, "rejoin for an unknown key"),
                        }
                    }
                    Err(e) => {
                        let kind = if it.len() >= 2 { be(&it[..2]) as u16 } else { 0 };
                        if it.len() >= 2 && !matches!(kind, 2 | 3) {
                            let why = format!("unknown section-4 item kind {kind}");
                            self.rec(rep, "grants", Ck::Skip, why.clone());
                            partial.push(why);
                        } else {
                            self.rec(rep, "grants", Ck::Fail, format!("auth item does not parse: {e}"));
                        }
                    }
                }
            }
        }
    }

    fn proposer_check(&mut self, rep: &mut BlockReport, h: &header::Header, e: u64) {
        let day = day_of_slot(h.slot);
        let windowed = proposer::window_on(h.rule) && proposer::window_applies(e);
        let pool: Option<BTreeSet<B32>> = if windowed {
            if e < 7 || !(e - 7..=e - 4).all(|x| self.voters.contains_key(&x)) {
                self.rec(rep, "proposer", Ck::Skip, "no voter-window data for epochs E-7..E-4 (chain history not seen)");
                return;
            }
            if let Some(g) = (e - 7..=e - 4).find(|x| self.voter_gap.contains(x)) {
                self.rec(rep, "proposer", Ck::Skip, format!("voter pool incomplete: votes of epoch {g} were not checked (no roster for their day)"));
                return;
            }
            Some((e - 7..=e - 4).flat_map(|x| self.voters[&x].iter().cloned()).collect())
        } else {
            None
        };
        let mix = self.draw_mix(e);
        let Some(d) = self.day(day) else {
            let why = self.no_roster(day);
            self.rec(rep, "proposer", Ck::Skip, why);
            return;
        };
        let wt = |k: &B32| d.weights.get(k).cloned().unwrap_or(1);
        let acct = |k: &B32| {
            let mut a = [0u8; 32];
            match d.owners.get(k) {
                Some(x) => {
                    a[12..].copy_from_slice(x);
                    a
                }
                None => gone_account(k).unwrap_or(*k),
            }
        };
        let mk = makers(&MakersIn { rule: h.rule, slot: h.slot, roster: &d.roster, weight: &wt, account: &acct, pool: pool.as_ref(), mix });
        match proposer_valid(&mk, &h.proposer) {
            Ok(_) => self.rec(rep, "proposer", Ck::Pass, ""),
            Err(c) => self.rec(rep, "proposer", Ck::Fail, format!("NOT_PROPOSER 0x{c:x}: proposer is neither the drawn primary nor the backup")),
        }
    }

    fn votes_check(&mut self, rep: &mut BlockReport, b: &body::Body, bslot: u64, partial: &mut Vec<String>) -> (Vec<TrackVote>, Vec<(VoteMsg, Vec<B32>)>) {
        let items: Vec<Vec<u8>> = b.sections.iter().filter(|s| s.0 == SECTION_VOTES).flat_map(|s| s.1.clone()).collect();
        let mut track = Vec::new();
        let mut fcv = Vec::new();
        self.vote_gap = false;
        if items.is_empty() {
            return (track, fcv);
        }
        // The votes of a day name the root of the roster they were cast under: show it to the roster feed first, it confirms (or withdraws)
        // the roster it derived for that day before the votes are checked against it.
        for it in &items {
            if let Ok(v) = votes::parse_vote(it) {
                let d = day_of_slot(v.slot);
                if !self.rd.day_rosters.contains_key(&d) {
                    self.feed.observe_x(d, v.x);
                }
            }
        }
        self.sync_feed();
        let res = {
            let rn = |s: u64| self.roster_len(day_of_slot(s));
            votes::apply_check(&items, bslot, &rn)
        };
        match res {
            Ok(()) => self.rec(rep, "votes_struct", Ck::Pass, ""),
            Err(e) => self.rec(rep, "votes_struct", Ck::Fail, format!("Votes::apply rule 0x{:x} at vote {}", e.code, e.index)),
        }
        for it in &items {
            let Ok(v) = votes::parse_vote(it) else { continue };
            self.votes_seen += 1;
            let (day, e) = (day_of_slot(v.slot), v.slot / 8);
            let Some(com) = self.committee(day, e, v.slot) else {
                let why = self.no_roster(day);
                self.rec(rep, "votes_bls", Ck::Skip, why);
                self.vote_gap = true;
                self.voter_gap.insert(e);
                continue;
            };
            if v.part_version != 1 {
                let why = format!("vote participation version {} (this build reads 1)", v.part_version);
                self.rec(rep, "votes_bls", Ck::Skip, why.clone());
                partial.push(why);
                self.vote_gap = true;
                self.voter_gap.insert(e);
                continue;
            }
            if com.len() != v.seats.len() {
                self.rec(rep, "votes_bls", Ck::Fail, format!("vote slot {}: participation does not fit the committee ({} seats vs {})", v.slot, v.seats.len(), com.len()));
                continue;
            }
            let signers: Vec<(B32, u16)> = com.iter().zip(&v.seats).filter(|(_, m)| **m != 0).map(|(k, m)| (*k, *m)).collect();
            let pks: Vec<(blst::min_pk::PublicKey, u16)> = signers.iter().filter_map(|(k, m)| self.pk(k).map(|p| (p, *m))).collect();
            if pks.len() != signers.len() {
                // An aggregate that cannot be checked is neither a Pass nor tracked: it must not move finality or fork choice.
                // Counted as a Skip, and the block's FFG/proposer-window checks go Skip as for a vote without a roster.
                self.rec(rep, "votes_bls", Ck::Skip, "a voter's public key is not in the key list: vote not verified, not tracked");
                self.vote_gap = true;
                self.voter_gap.insert(e);
                continue;
            } else if verify_weighted_cached(&pks, &votes::vote_msg(&v), &v.sig) {
                self.rec(rep, "votes_bls", Ck::Pass, "");
            } else {
                self.rec(rep, "votes_bls", Ck::Fail, format!("vote slot {} head {}: aggregate does not verify (roster, mix of a fork, or a bad signature)", v.slot, hex::encode(&v.head[..4])));
                continue;
            }
            let dw = self.days.get(&day).filter(|d| d.derived);
            let voters: Vec<(B32, u64)> = signers.iter().map(|(k, _)| (*k, dw.map_or_else(|| self.rd.active_w.get(k).copied(), |d| d.active.get(k).copied()).unwrap_or(0))).collect();
            self.voters.entry(e).or_default().extend(signers.iter().map(|x| x.0));
            track.push(TrackVote { tgt_epoch: v.tgt_epoch, tgt_root: v.tgt_root, voters });
            let digest = votes::vote_digest(it);
            if self.seen_votes.entry(v.slot).or_default().insert(digest) {
                fcv.push((VoteMsg { slot: v.slot, head: v.head, tgt_epoch: v.tgt_epoch, tgt_root: v.tgt_root }, signers.iter().map(|x| x.0).collect()));
            }
        }
        (track, fcv)
    }

    /// Total active weight of the epoch's day and whether it is the day's own.
    fn x_of(&mut self, t: u64) -> (u64, bool) {
        let (w, known) = self.epoch_active_weights(t);
        (w.values().sum(), known)
    }

    fn ffg_step(&mut self, rep: &mut BlockReport, h: &header::Header, track: &[TrackVote]) {
        if h.height == 0 {
            return;
        }
        let before = self.ffg.rec.finalized.0;
        let t = self.ffg.rec.y + 7;
        let (x, x_known) = if h.slot / 8 > t { self.x_of(t) } else { (1, true) };
        let mut xs: BTreeMap<u64, u64> = BTreeMap::new();
        xs.insert(t, x);
        self.ffg.on_block(h.slot, header::block_root(h), track, &|e| xs.get(&e).copied().unwrap_or(x));
        self.ffg.after_step.clear();
        if h.height % 64 == 0 {
            self.ffg.prune_chain();
        }
        let r = &self.ffg.rec;
        if r.finalized.0 < before || r.finalized.0 > r.cur_justified.0 {
            self.rec(rep, "ffg", Ck::Fail, format!("finality invariant broken: finalized epoch {} (was {before}), justified {}", r.finalized.0, r.cur_justified.0));
        } else if x == 0 || !x_known {
            self.rec(rep, "ffg", Ck::Skip, "no roster weights for the epoch being finished");
        } else if self.vote_gap {
            self.rec(rep, "ffg", Ck::Skip, "votes of this block could not be tracked (no roster for their day), the tally is incomplete");
        } else {
            self.rec(rep, "ffg", Ck::Pass, "");
        }
    }

    // ---------------------------------------------------------------- fork choice

    fn weight_map(&mut self, epoch: u64) -> WeightMap {
        let (w, known) = self.epoch_active_weights(epoch);
        self.fc_w_known = known;
        let total = w.values().sum();
        WeightMap { epoch, weights: w, total, slots_per_epoch: 8 }
    }

    fn install_weights_for(&mut self, epoch: u64) {
        let mut wm = self.weight_map(epoch);
        wm.epoch = self.fc.store.justified().epoch;
        self.fc.store.apply(Event::Weights(wm));
    }

    fn fc_step(&mut self, rep: &mut BlockReport, m: &BlockMessage, fcv: &[(VoteMsg, Vec<B32>)]) {
        let h = &m.header;
        if h.height == 0 {
            self.fc.window.push_back(WinBlock { height: 0, slot: 0, root: m.root, parent: [0; 32], cj: (0, m.root), fin: (0, m.root) });
            return;
        }
        let r = self.ffg.rec.clone();
        let wb = WinBlock { height: h.height, slot: h.slot, root: m.root, parent: h.parent, cj: r.cur_justified, fin: r.finalized };
        let res = self.fc_apply_block(&wb);
        self.fc.window.push_back(wb);
        match res {
            Outcome::Rejected(why) => self.rec(rep, "forkchoice", Ck::Fail, format!("fork-choice store rejected the block: {why:?}")),
            _ => {
                let mut waits = 0;
                for (v, keys) in fcv {
                    self.fc.votes.push_back((*v, keys.clone()));
                    match self.fc.store.apply(Event::Vote { keys: keys.clone(), vote: *v, from_block: true }) {
                        Outcome::Rejected(why) => self.rec(rep, "forkchoice", Ck::Fail, format!("vote rejected: {why:?}")),
                        Outcome::Wait => waits += 1,
                        _ => {}
                    }
                }
                if waits > 0 {
                    self.rec(rep, "forkchoice", Ck::Skip, format!("{waits} votes wait (head not yet known)"));
                } else if !self.fc_w_known {
                    self.rec(rep, "forkchoice", Ck::Skip, "no confirmed roster weights for the justified epoch's day (the bundled snapshot stands in)");
                } else {
                    self.rec(rep, "forkchoice", Ck::Pass, "");
                }
            }
        }
        if self.fc.store.head() != m.root {
            self.head_not_tip += 1;
        }
        let cur = h.slot;
        while self.fc.votes.front().is_some_and(|v| v.0.slot + 48 < cur) {
            self.fc.votes.pop_front();
        }
        if self.fc.window.len() > WINDOW_MAX {
            if self.fc_trim() {
                self.rec(rep, "forkchoice", Ck::Skip, "finality is stalled: the fork-choice anchor was moved to a block half a window back (reorgs deeper than that are not representable)");
            }
        }
    }

    /// Shrink the fork-choice window to about half of `WINDOW_MAX`. Anchors at the finalized checkpoint when it is recent
    /// enough; when finality has stalled it anchors at the canonical block `WINDOW_MAX / 2` back instead (returns true).
    fn fc_trim(&mut self) -> bool {
        let (fin, just) = (self.fc.store.finalized(), self.fc.store.justified());
        let n = self.fc.window.len();
        if self.fc.window.iter().position(|w| w.root == fin.root).is_some_and(|i| n - i <= WINDOW_MAX / 2) {
            self.fc_rebuild_at(fin, just);
            return false;
        }
        let mut cur = self.tip.as_ref().map(|t| t.root).unwrap_or([0; 32]);
        let mut back = None;
        for _ in 0..WINDOW_MAX / 2 {
            match self.fc.window.iter().find(|w| w.root == cur) {
                Some(w) => {
                    back = Some(w.slot);
                    cur = w.parent;
                }
                None => break,
            }
        }
        // Anchor at the checkpoint root of an epoch about half a window back (the canonical block with the greatest slot at or
        // below the epoch's first slot, FFG's definition), so that the store's finalized-chain gate walks end at the anchor.
        let Some(back_slot) = back else { return false };
        let e2 = (back_slot / self.fc.params.slots_per_epoch).max(fin.epoch + 1);
        let Some(a) = self.checkpoint_block(e2) else { return false };
        let fin2 = Checkpoint { epoch: e2, root: a.root };
        let just2 = if just.epoch >= e2 && self.fc.window.iter().any(|w| w.root == just.root && w.slot >= a.slot) { just } else { fin2 };
        self.fc_rebuild_at(fin2, just2);
        true
    }

    /// The FFG checkpoint block of `epoch` on the canonical chain held in the window: the block with the greatest slot at or
    /// below the epoch's first slot, found by walking back from the tip.
    fn checkpoint_block(&self, epoch: u64) -> Option<WinBlock> {
        let first = epoch * self.fc.params.slots_per_epoch;
        let mut cur = self.tip.as_ref()?.root;
        loop {
            let w = self.fc.window.iter().find(|w| w.root == cur)?;
            if w.slot <= first {
                return Some(w.clone());
            }
            cur = w.parent;
        }
    }

    fn fc_apply_block(&mut self, wb: &WinBlock) -> Outcome {
        let p = self.fc.params;
        for s in self.fc.last_tick_slot + 1..=wb.slot {
            self.fc.store.apply(Event::Tick { now_ms: p.slot_start_ms(s) });
        }
        self.fc.last_tick_slot = self.fc.last_tick_slot.max(wb.slot);
        let before = self.fc.store.justified();
        let o = self.fc.store.apply(Event::Block(Box::new(NewBlock {
            root: wb.root,
            parent: wb.parent,
            slot: wb.slot,
            backup: false,
            arrival_ms: p.slot_start_ms(wb.slot) + 500,
            justified: cp(wb.cj),
            unrealized_justified: cp(wb.cj),
            finalized: cp(wb.fin),
            unrealized_finalized: cp(wb.fin),
            evidence: vec![],
        })));
        if !matches!(o, Outcome::Rejected(_)) && self.fc.store.justified() != before {
            let e = self.fc.store.justified().epoch;
            self.install_weights_for(e);
        }
        o
    }

    /// Rebuild the store at its finalized checkpoint from the retained window and recent votes. Bounds the store's
    /// memory (it has no pruning of its own) and is the restart path.
    pub fn fc_rebuild(&mut self) {
        let (fin, just) = (self.fc.store.finalized(), self.fc.store.justified());
        self.fc_rebuild_at(fin, just);
    }

    pub fn fc_rebuild_at(&mut self, fin: Checkpoint, just: Checkpoint) {
        // The anchor must be a checkpoint block: at or below the first slot of the finalized epoch it carries, because the store's
        // block gate walks every parent back to that slot, and a base block above it is a walk past the root (every replayed block
        // refused, then every later block with UnknownParent). If the finalized block is not in the window (a restart over a
        // trimmed window) the oldest epoch boundary the window covers is used.
        let spe = self.fc.params.slots_per_epoch;
        let (anchor, fin) = match self.fc.window.iter().find(|w| w.root == fin.root && w.slot <= fin.epoch * spe).cloned() {
            Some(a) => (a, fin),
            None => {
                let Some(front) = self.fc.window.front().cloned() else { return };
                let e = front.slot.div_ceil(spe);
                let Some(a) = self.checkpoint_block(e).filter(|a| a.slot >= front.slot) else { return };
                let c = Checkpoint { epoch: e, root: a.root };
                (a, c)
            }
        };
        let just = if just.epoch >= fin.epoch { just } else { fin };
        let p = self.fc.params;
        let Ok(mut st) = Store::new(p, anchor.root, anchor.slot) else { return };
        let old = std::mem::replace(&mut self.fc.store, st_placeholder());
        drop(old);
        st.apply(Event::Tick { now_ms: p.slot_start_ms(anchor.slot) });
        // the anchor is the finalized and justified checkpoint of its epoch (the engine's restart base block)
        st.update(fin, fin);
        self.fc.store = st;
        self.install_weights_for(fin.epoch);
        let window: Vec<WinBlock> = self.fc.window.iter().filter(|w| w.slot > anchor.slot).cloned().collect();
        self.fc.window.retain(|w| w.slot >= anchor.slot);
        self.fc.last_tick_slot = anchor.slot;
        for w in &window {
            self.fc_apply_block(w);
        }
        let votes: Vec<_> = self.fc.votes.iter().cloned().collect();
        for (v, keys) in votes {
            self.fc.store.apply(Event::Vote { keys, vote: v, from_block: true });
        }
        self.fc.store.update(just, fin);
        if self.fc.store.justified() != just {
            let e = just.epoch;
            self.install_weights_for(e);
        }
        let tip_slot = self.tip.as_ref().map(|t| t.slot).unwrap_or(0);
        let cur = self.fc.votes.back().map(|v| v.0.slot).unwrap_or(tip_slot).max(tip_slot);
        while self.fc.votes.front().is_some_and(|v| v.0.slot + 48 < cur) {
            self.fc.votes.pop_front();
        }
    }

    pub fn head(&self) -> B32 {
        self.fc.store.head()
    }

    /// A gossip block that is not the next block of the chain: verified on its own (header, body root, signatures) and given
    /// to the fork-choice store when its parent is in the window. Never advances the chain state.
    pub fn on_side_block(&mut self, m: &BlockMessage) -> BlockReport {
        let h = &m.header;
        let mut rep = BlockReport { height: h.height, root: m.root, ..Default::default() };
        if self.fc.window.iter().any(|w| w.root == m.root) {
            rep.duplicate = true;
            return rep;
        }
        let mut bad = None;
        let an = compat::analyze(m);
        if an.unreadable {
            let why = an.problem.clone().unwrap_or_default();
            return self.stop_side_unreadable(rep, why);
        }
        if h.network != NETWORK_ID {
            bad = Some(("header", "wrong network id".to_string()));
        } else if an.problem.is_some() || an.root == RootState::Mismatch {
            bad = Some(("body_root", "body root mismatch or body does not parse".to_string()));
        } else if h.height == 0 {
            // a gossip block never is the genesis block
            bad = Some(("header", "side block at height 0".to_string()));
        } else if let Some(pk) = self.rd.pubkeys.get(&h.proposer) {
            if !bls::verify(pk, &header::proposal_msg(h.slot, &m.root), &h.signature) {
                bad = Some(("proposal_sig", "proposal signature".to_string()));
            } else if !bls::verify(pk, &header::randao_msg(h.slot), &h.randao_reveal) {
                bad = Some(("randao", "randao reveal".to_string()));
            }
        } else {
            // fail closed: an unknown proposer key is a refusal (the key may arrive with a join of a block not yet verified; the
            // side block is dropped, not held, and is never given to fork choice unauthenticated)
            bad = Some(("proposal_sig", "proposer key unknown: signature cannot be checked".to_string()));
        }
        if let Some((c, w)) = bad {
            self.hard_refusals += 1;
            self.rec(&mut rep, if c == "header" { "header" } else if c == "body_root" { "body_root" } else if c == "proposal_sig" { "proposal_sig" } else { "randao" }, Ck::Fail, format!("side block: {w}"));
            return rep;
        }
        self.side_blocks += 1;
        let Some(par) = self.fc.window.iter().find(|w| w.root == h.parent).cloned() else {
            self.rec(&mut rep, "forkchoice", Ck::Skip, "side block whose parent is not in the retained window");
            return rep;
        };
        let wb = WinBlock { height: h.height, slot: h.slot, root: m.root, parent: h.parent, cj: par.cj, fin: par.fin };
        match self.fc_apply_block(&wb) {
            Outcome::Rejected(why) => self.rec(&mut rep, "forkchoice", Ck::Fail, format!("side block rejected: {why:?}")),
            _ => {
                self.fc.window.push_back(wb);
                self.rec(&mut rep, "forkchoice", Ck::Pass, "");
            }
        }
        rep.accepted = false;
        rep
    }

    /// Same as `stop_unreadable` for a gossip block that is not the next block: counted, never advances anything.
    fn stop_side_unreadable(&mut self, mut rep: BlockReport, why: String) -> BlockReport {
        self.compat.unreadable_blocks += 1;
        self.compat.note(Some(rep.height), &why);
        rep.unsupported = Some(why);
        rep
    }

    // ---------------------------------------------------------------- beside, state, pruning

    fn beside_step(&mut self, rep: &mut BlockReport, b: &body::Body, h: &header::Header) {
        if h.height == 0 {
            return;
        }
        let sec = |id: u16| b.sections.iter().find(|s| s.0 == id).map(|s| s.1.as_slice()).unwrap_or(&[]);
        let (Some(ctx), txs) = (sec(1).first(), sec(6)) else { return };
        if let Some(from) = self.compat.acc_gap_since {
            self.rec(rep, "beside", Ck::Skip, format!("the transaction history accumulator has a hole since height {from} (transactions of an unknown type): not extended"));
            return;
        }
        match beside::txs_section_root(txs) {
            Ok(r) => {
                self.th.push(beside::history_leaf(h.height, ctx, &r, txs.len() as u64));
                for it in sec(2) {
                    if be(&it[..2.min(it.len())]) == 1 && it.len() == 286 {
                        self.b32 = beside::tdh_cycle_leaf(it);
                        self.td.push(self.b32);
                    }
                }
                self.rec(rep, "beside", Ck::Pass, "");
            }
            Err(e) => self.rec(rep, "beside", Ck::Fail, format!("transaction list root: {e}")),
        }
    }

    fn state_step(&mut self, rep: &mut BlockReport, h: &header::Header) {
        if let Some(from) = self.compat.acc_gap_since {
            self.rec(rep, "state_root", Ck::Skip, format!("not recomputable since height {from}: transactions of an unknown type or a rule newer than this build"));
            return;
        }
        let Some(mut st) = self.state.take() else {
            self.rec(rep, "state_root", Ck::Skip, "no state source configured");
            return;
        };
        let r = st.on_block(h, &self.th, &self.td, self.b32, &self.rd.schedule);
        self.state = Some(st);
        match r {
            Ok(Some(true)) => self.rec(rep, "state_root", Ck::Pass, ""),
            Ok(Some(false)) => self.rec(rep, "state_root", Ck::Fail, "recomputed state root differs from the header"),
            Ok(None) => self.rec(rep, "state_root", Ck::Skip, "no verified state at this height"),
            Err(e) => self.rec(rep, "state_root", Ck::Fail, format!("state check error: {e:#}")),
        }
    }

    /// Executor level: only when an executor store is configured, so a node without one records nothing under `exec_root` (the old behaviour).
    /// A Match is a Pass; a Mismatch is a counted soft failure (the block stays accepted: its header authenticated on the hard checks); every
    /// other outcome is a Skip. Skips because the executor lacks a rule, an op or data also make the block partially verified.
    /// Run the executor on the block. Returns None when the state root was re-executed and matched, else the plain-language reason it was not (used for the
    /// partial-verification note of a block whose rule the verifier's own state check does not model).
    fn exec_step(&mut self, rep: &mut BlockReport, m: &BlockMessage, partial: &mut Vec<String>) -> Option<String> {
        let Some(mut ex) = self.exec.take() else {
            return Some("no state snapshot to start the recomputation from (docs/LIGHT-MODE.md, executor level; the watcher keeps snapshots in kept-snapshots/)".into());
        };
        // day rosters the chain confirmed (exact key sets and weights) for the days a seeded executor lacks
        for (d, r) in self.feed.confirmed() {
            if !ex.has_roster(d as u64) {
                ex.offer_roster(d as u64, r.keys.clone(), crate::state_predict::DayW { w: r.weights.clone(), act: r.active.clone() });
            }
        }
        let was_halted = ex.halted().is_some();
        let was_failed = ex.failures().len();
        let o = ex.on_block(&m.header, &m.root, &m.body);
        let now_halted = ex.halted().map(str::to_string);
        let new_failure = ex.failures().len() > was_failed;
        self.exec = Some(ex);
        match o {
            ExecOutcome::Match => {
                self.rec(rep, "exec_root", Ck::Pass, "");
                None
            }
            ExecOutcome::Mismatch(w) => {
                let why = format!("re-executed state root does not match the header: {w}");
                self.rec(rep, "exec_root", Ck::Fail, why.clone());
                Some(why)
            }
            ExecOutcome::Skip { why, unsupported } => {
                self.rec(rep, "exec_root", Ck::Skip, why.clone());
                // reported once, when the executor stops: every later block repeats the same reason as a plain Skip
                if unsupported && !was_halted && (now_halted.is_some() || new_failure) {
                    partial.push(format!("state root not re-executed from here: {why}"));
                }
                Some(why)
            }
        }
    }

    fn prune(&mut self, e: u64, slot: u64) {
        let from = e.saturating_sub(12);
        self.voters = self.voters.split_off(&from);
        self.voter_gap = self.voter_gap.split_off(&from);
        self.seen_votes = self.seen_votes.split_off(&slot.saturating_sub(48));
    }

    pub fn tx_blocks(&self) -> u64 {
        self.tx_blocks
    }
    pub fn set_tx_blocks(&mut self, n: u64) {
        self.tx_blocks = n;
    }
}

fn st_placeholder() -> Store {
    Store::new(Params::default(), [1; 32], 0).expect("placeholder")
}

const DST: &[u8] = b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";

/// `bls::verify_weighted` over already validated keys: aggregate `sum(mult_i * pk_i)` and one pairing check.
fn verify_weighted_cached(pks: &[(blst::min_pk::PublicKey, u16)], msg: &[u8], sig96: &[u8]) -> bool {
    let mut agg: Option<blst::min_pk::AggregatePublicKey> = None;
    for (pk, mult) in pks {
        for _ in 0..*mult {
            match agg.as_mut() {
                None => agg = Some(blst::min_pk::AggregatePublicKey::from_public_key(pk)),
                Some(a) => {
                    if a.add_public_key(pk, false).is_err() {
                        return false;
                    }
                }
            }
        }
    }
    let Some(a) = agg else { return false };
    let Ok(sig) = blst::min_pk::Signature::from_bytes(sig96) else { return false };
    sig.verify(true, msg, DST, &[], &a.to_public_key(), false) == blst::BLST_ERROR::BLST_SUCCESS
}
