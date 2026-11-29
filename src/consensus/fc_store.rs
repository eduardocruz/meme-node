//! Pure, deterministic fork-choice store (spec FINALITY.md sections 13, 14 incl. 14.5, 14.7, 14.8; DUTIES.md 7.5).
//!
//! No clock, no I/O, no randomness: time enters only through [`Event::Tick`] and the `arrival_ms` of a block.
//! The store mirrors the binary's `forkchoice::Store` as far as the spec decodes it. Tags used below:
//! [BIN] read from the binary, [INF] inferred by the spec (or by this module), [GAP] unknown, listed in
//! `docs/FORKCHOICE-RUST.md` and not guessed.
//!
//! Events (FINALITY 14.8). Implemented: 0 tick, 1 block, 2 vote, 4 window (tag-3 marks), 6 weight map.
//! Never constructed by the 0.27.1 binary, so absent here by design: 3 (tag-2 marks) and 5 (purge). Event 7
//! (start record) is [`Store::new`]. Marks: tag 0 (block-borne evidence) and tag 3 (hold window) exist; tag 2 cannot
//! exist; tag 1 is only produced by `prune_with`, which is not modelled (no pruning, GAP).
//! The guard flag (+0x341) is constant off in 0.27.1 (13.4), so `guard_allows` is always true and absent.
//! `Store+0` tag: `weights.is_none()` is tag 0 (no weight map installed; the head is then the justified checkpoint
//! itself, 14.8), `Some` is tag 1.

use super::finality::Checkpoint;
use crate::hash::B32;
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// Rule values [BIN] (DUTIES 7.2): all rules inherit the genesis TLV and `Rules::v1` defaults.
#[derive(Clone, Copy, Debug)]
pub struct Params {
    pub genesis_ms: u64,
    pub slot_ms: u64,
    pub slots_per_epoch: u64,
    pub vote_deadline_ms: u64,
    pub block_send_ms: u64,
    pub backup_delay_ms: u64,
    pub boost_pct: u128,
    pub boost_window_bps: u128,
}
impl Default for Params {
    fn default() -> Self {
        Params { genesis_ms: 1_794_571_200_000, slot_ms: 30_000, slots_per_epoch: 8, vote_deadline_ms: 17_000, block_send_ms: 500, backup_delay_ms: 15_000, boost_pct: 40, boost_window_bps: 10_000 }
    }
}
impl Params {
    pub fn slot_start_ms(&self, slot: u64) -> u64 {
        self.genesis_ms + self.slot_ms * slot
    }
    pub fn slot_at(&self, ms: u64) -> u64 {
        ms.saturating_sub(self.genesis_ms) / self.slot_ms
    }
}

/// Fork-choice mark (FINALITY 14.1/14.2). Variant order is the BTreeSet order; only the two producible tags exist.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Mark {
    /// tag 0: block-borne equivocation evidence, payload = block root.
    Block(B32),
    /// tag 3: hold-window mark from event 4, payload = the u64 of the hold item (meaning [INF], not interpreted).
    Window(u64),
}

/// A block as the store sees it (BlockInfo, 0xd0 bytes in the binary; only the decoded fields).
#[derive(Clone, Debug)]
pub struct NewBlock {
    pub root: B32,
    pub parent: B32,
    pub slot: u64,
    /// "proposer is the backup maker" (`Applied+0x8f8`, DUTIES 7.4b; [INF] same byte as NewBlock+0x122).
    pub backup: bool,
    /// Local receive time in ms; clamped to the slot start for the boost test.
    pub arrival_ms: u64,
    /// The block's FFG checkpoints. Which of the two BlockInfo words (+0x30, +0x80) is "unrealized" is [INF].
    pub justified: Checkpoint,
    pub unrealized_justified: Checkpoint,
    pub finalized: Checkpoint,
    /// Key lists from `faults::evidence_marks` (14.3.1); each key gets a tag-0 mark with this block's root.
    pub evidence: Vec<Vec<B32>>,
}

/// The vote payload of event 2 (the 0x98-byte record; only the fields admission and weights use).
#[derive(Clone, Copy, Debug)]
pub struct VoteMsg {
    pub slot: u64,
    pub head: B32,
    pub tgt_epoch: u64,
    pub tgt_root: B32,
}

/// Event 6 payload: a weight snapshot for one checkpoint epoch (FINALITY 14.7, 14.8).
#[derive(Clone, Debug)]
pub struct WeightMap {
    /// First word of the 10-word record: the checkpoint epoch the map was built for.
    pub epoch: u64,
    pub weights: BTreeMap<B32, u64>,
    pub total: u64,
    pub slots_per_epoch: u64,
}

#[derive(Clone, Debug)]
pub enum Event {
    /// 0: clock tick.
    Tick { now_ms: u64 },
    /// 1: new block.
    Block(Box<NewBlock>),
    /// 2: vote for a key list. `own`: the node's own vote (may target epoch current-1 only if not own, 13.2).
    Vote { keys: Vec<B32>, vote: VoteMsg, own: bool },
    /// 4: tag-3 marks for a key list.
    Window { keys: Vec<B32>, x: u64 },
    /// 6: weight map for the justified checkpoint.
    Weights(WeightMap),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reject {
    /// code 2 [BIN]: target epoch is neither the current epoch nor (for non-own votes) current-1.
    TargetEpoch,
    /// [BIN, 13.2] head block slot is above the vote slot (numeric code GAP).
    HeadAfterVote,
    /// [BIN, 13.2] target root is not the head's ancestor at the first slot of the target epoch (code GAP).
    TargetNotAncestor,
    /// A block whose parent is not in the tree (the binary parks it; parking is not modelled, GAP).
    UnknownParent,
    /// A block already in the tree.
    Duplicate,
    /// "a roster with 0 slots an epoch" [BIN]
    ZeroSlotsPerEpoch,
    /// Event 6 whose epoch differs from the store's justified epoch: map dropped [BIN 14.8].
    WeightsEpoch,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Applied,
    /// Head unknown or vote from the current/future slot: the caller retries later (codes 1/3 [BIN]).
    Wait,
    /// Equal-slot or older vote for every key: nothing changed (first seen wins).
    Ignored,
    Rejected(Reject),
}

#[derive(Clone, Debug)]
struct Info {
    slot: u64,
    parent: B32,
    backup: bool,
    justified: Checkpoint,
    unrealized: Checkpoint,
}

pub struct Store {
    p: Params,
    clock_ms: u64,
    justified: Checkpoint,
    finalized: Checkpoint,
    blocks: HashMap<B32, Info>,
    children: HashMap<B32, Vec<B32>>,
    /// key -> (vote slot, head): one entry per key, replaced only by a strictly greater slot (13.2).
    latest: BTreeMap<B32, (u64, B32)>,
    marks: BTreeMap<B32, BTreeSet<Mark>>,
    weights: Option<WeightMap>,
    /// (boost root, boost is from a backup block) = Store+0x288 / +0x342.
    boost: Option<(B32, bool)>,
}

fn cp_key(c: &Checkpoint) -> (u64, B32) {
    (c.epoch, c.root)
}

impl Store {
    /// Event 7 / `Store::new`: the anchor block is the justified and finalized checkpoint of epoch 0.
    /// An all-zero root is refused (tag 2 error, 13.4).
    pub fn new(p: Params, anchor_root: B32, anchor_slot: u64) -> Result<Store, Reject> {
        if p.slots_per_epoch == 0 {
            return Err(Reject::ZeroSlotsPerEpoch);
        }
        if anchor_root == [0; 32] {
            return Err(Reject::UnknownParent);
        }
        let cp = Checkpoint { epoch: 0, root: anchor_root };
        let mut blocks = HashMap::new();
        blocks.insert(anchor_root, Info { slot: anchor_slot, parent: [0; 32], backup: false, justified: cp, unrealized: cp });
        Ok(Store { p, clock_ms: p.genesis_ms, justified: cp, finalized: cp, blocks, children: HashMap::new(), latest: BTreeMap::new(), marks: BTreeMap::new(), weights: None, boost: None })
    }

    pub fn justified(&self) -> Checkpoint {
        self.justified
    }
    pub fn finalized(&self) -> Checkpoint {
        self.finalized
    }
    pub fn clock_ms(&self) -> u64 {
        self.clock_ms
    }
    pub fn has_block(&self, r: &B32) -> bool {
        self.blocks.contains_key(r)
    }
    pub fn block_slot(&self, r: &B32) -> Option<u64> {
        self.blocks.get(r).map(|b| b.slot)
    }
    pub fn parent_of(&self, r: &B32) -> Option<B32> {
        self.blocks.get(r).map(|b| b.parent)
    }
    /// `Store+0` tag 1.
    pub fn weights_installed(&self) -> bool {
        self.weights.is_some()
    }
    pub fn boost_root(&self) -> Option<B32> {
        self.boost.map(|b| b.0)
    }
    pub fn marks_of(&self, k: &B32) -> Option<&BTreeSet<Mark>> {
        self.marks.get(k)
    }
    pub fn latest_vote(&self, k: &B32) -> Option<(u64, B32)> {
        self.latest.get(k).copied()
    }
    fn cur_slot(&self) -> u64 {
        self.p.slot_at(self.clock_ms)
    }
    fn cur_epoch(&self) -> u64 {
        self.cur_slot() / self.p.slots_per_epoch
    }

    /// Ancestor of `b` (or `b`) with the greatest slot <= `slot`; None when `b` is unknown or below the anchor.
    /// This is the "checkpoint root" definition of FFG (FINALITY 15.1: last block with slot <= first slot of the epoch).
    pub fn ancestor_at(&self, b: &B32, slot: u64) -> Option<B32> {
        let mut cur = *b;
        loop {
            let i = self.blocks.get(&cur)?;
            if i.slot <= slot {
                return Some(cur);
            }
            if !self.blocks.contains_key(&i.parent) {
                return None;
            }
            cur = i.parent;
        }
    }
    fn descends_from(&self, b: &B32, anc: &B32) -> bool {
        let Some(a) = self.blocks.get(anc) else { return false };
        self.ancestor_at(b, a.slot) == Some(*anc)
    }

    /// The single entry point. Deterministic: the same event sequence always yields the same state.
    pub fn apply(&mut self, ev: Event) -> Outcome {
        match ev {
            Event::Tick { now_ms } => {
                let old = self.cur_slot();
                self.clock_ms = now_ms;
                if self.cur_slot() != old {
                    self.boost = None; // a tick entering a new slot clears +0x288 and +0x342 [BIN]
                }
                self.invalidate_weights();
                Outcome::Applied
            }
            Event::Block(b) => self.add_block(*b),
            Event::Vote { keys, vote, own } => self.vote(&keys, &vote, own),
            Event::Window { keys, x } => {
                self.mark(&keys, Mark::Window(x));
                Outcome::Applied
            }
            Event::Weights(w) => self.install_weights(w),
        }
    }

    fn mark(&mut self, keys: &[B32], m: Mark) {
        for k in keys {
            // add_mark rules (14.2): tag 0 and tag 3 are plain set inserts; tag 1 (absorbing) and tag 2 do not occur.
            self.marks.entry(*k).or_default().insert(m);
        }
    }

    fn invalidate_weights(&mut self) {
        // 14.8: tag 1 and the map's checkpoint epoch differs from the store's checkpoint epoch: drop the map, tag 0.
        if self.weights.as_ref().is_some_and(|w| w.epoch != self.justified.epoch) {
            self.weights = None;
        }
    }

    fn install_weights(&mut self, w: WeightMap) -> Outcome {
        if w.slots_per_epoch == 0 {
            return Outcome::Rejected(Reject::ZeroSlotsPerEpoch);
        }
        if w.epoch != self.justified.epoch {
            return Outcome::Rejected(Reject::WeightsEpoch); // 0x102c25494: the map is dropped
        }
        self.weights = Some(w);
        Outcome::Applied
    }

    fn add_block(&mut self, b: NewBlock) -> Outcome {
        if self.blocks.contains_key(&b.root) {
            return Outcome::Rejected(Reject::Duplicate);
        }
        if !self.blocks.contains_key(&b.parent) {
            return Outcome::Rejected(Reject::UnknownParent);
        }
        self.blocks.insert(b.root, Info { slot: b.slot, parent: b.parent, backup: b.backup, justified: b.justified, unrealized: b.unrealized_justified });
        self.children.entry(b.parent).or_default().push(b.root);
        for keys in &b.evidence {
            self.mark(keys, Mark::Block(b.root));
        }
        self.maybe_boost(&b);
        // [INF] `add` feeds the block's FFG checkpoints to `update` (the caller of `update` is not traced, GAP).
        self.update(b.unrealized_justified, b.finalized);
        self.update(b.justified, b.finalized);
        Outcome::Applied
    }

    /// 13.3: boost only for a block of the current slot arriving within `voteDeadlineMs * bps / 10000` of the slot
    /// start; a backup block also needs elapsed >= backupDelay - blockSend; a backup never replaces a primary's boost,
    /// a primary replaces a backup's. The comparison `<` at the window edge is [INF] (the spec says "within").
    fn maybe_boost(&mut self, b: &NewBlock) {
        if b.slot != self.cur_slot() {
            return;
        }
        let start = self.p.slot_start_ms(b.slot);
        let elapsed = b.arrival_ms.max(start) - start;
        let window = (self.p.vote_deadline_ms as u128 * self.p.boost_window_bps / 10_000) as u64;
        if elapsed >= window {
            return;
        }
        if b.backup && elapsed < self.p.backup_delay_ms.saturating_sub(self.p.block_send_ms) {
            return;
        }
        match self.boost {
            None => self.boost = Some((b.root, b.backup)),
            Some((_, held_backup)) if held_backup && !b.backup => self.boost = Some((b.root, false)),
            _ => {}
        }
    }

    /// `update(justified, finalized)` (13.4): install a newer finalized checkpoint (epoch strictly greater, block
    /// known; the guard is off so it always allows) and, if the justified one no longer descends from it, recompute
    /// it with `best_justified`. Raising the justified checkpoint to a newer candidate is [INF]: the spec does not
    /// say who raises it, only that `best_justified` picks the highest-epoch checkpoint reachable from a candidate.
    pub fn update(&mut self, justified: Checkpoint, finalized: Checkpoint) {
        if finalized.epoch > self.finalized.epoch && self.blocks.contains_key(&finalized.root) {
            self.finalized = finalized;
        }
        if justified.epoch > self.justified.epoch && self.blocks.contains_key(&justified.root) && self.on_finalized_chain(&justified.root) {
            self.justified = self.best_justified(justified);
        }
        if !self.descends_from(&self.justified.root, &self.finalized.root) {
            self.justified = self.best_justified(self.finalized);
        }
        self.invalidate_weights();
    }

    fn on_finalized_chain(&self, r: &B32) -> bool {
        self.finalized.epoch == 0 || self.descends_from(r, &self.finalized.root)
    }

    /// 13.4: out = cand; over every block B descending from cand: out = max(out, B.unrealized) and, if B's slot epoch
    /// is below the current epoch, also max(out, B.realized); max by (epoch, root bytes).
    pub fn best_justified(&self, cand: Checkpoint) -> Checkpoint {
        let mut out = cand;
        let cur = self.cur_epoch();
        let spe = self.p.slots_per_epoch;
        let mut stack = vec![cand.root];
        while let Some(r) = stack.pop() {
            if let Some(i) = self.blocks.get(&r) {
                if cp_key(&i.unrealized) > cp_key(&out) {
                    out = i.unrealized;
                }
                if i.slot / spe < cur && cp_key(&i.justified) > cp_key(&out) {
                    out = i.justified;
                }
            }
            for c in self.children.get(&r).into_iter().flatten() {
                stack.push(*c);
            }
        }
        out
    }

    /// Event 2: admission (13.2) then the latest-vote replace rule.
    fn vote(&mut self, keys: &[B32], v: &VoteMsg, own: bool) -> Outcome {
        let cur = self.cur_epoch();
        if !(v.tgt_epoch == cur || (!own && v.tgt_epoch + 1 == cur)) {
            return Outcome::Rejected(Reject::TargetEpoch);
        }
        let Some(h) = self.blocks.get(&v.head) else { return Outcome::Wait };
        if h.slot > v.slot {
            return Outcome::Rejected(Reject::HeadAfterVote);
        }
        let first = v.tgt_epoch * self.p.slots_per_epoch;
        if self.ancestor_at(&v.head, first) != Some(v.tgt_root) {
            return Outcome::Rejected(Reject::TargetNotAncestor);
        }
        if v.slot >= self.cur_slot() {
            return Outcome::Wait;
        }
        let mut changed = false;
        for k in keys {
            if self.marks.contains_key(k) {
                continue;
            }
            match self.latest.get(k) {
                Some((s, _)) if v.slot <= *s => {} // strict: equal slot ignored, first seen wins
                _ => {
                    self.latest.insert(*k, (v.slot, v.head));
                    changed = true;
                }
            }
        }
        if changed { Outcome::Applied } else { Outcome::Ignored }
    }

    /// `own_weights` (13.1.3): head root -> summed weight; skips marked keys, keys without a weight entry and votes
    /// whose head is not in the tree.
    fn own_weights(&self, w: &WeightMap) -> HashMap<B32, u128> {
        let mut m: HashMap<B32, u128> = HashMap::new();
        for (k, (_, head)) in &self.latest {
            if self.marks.contains_key(k) || !self.blocks.contains_key(head) {
                continue;
            }
            if let Some(x) = w.weights.get(k) {
                *m.entry(*head).or_default() += *x as u128;
            }
        }
        m
    }

    /// 13.3: `(total / slotsPerEpoch) * proposerBoostPct / 100`, 128-bit.
    pub fn boost_amount(&self) -> u128 {
        match &self.weights {
            Some(w) if w.slots_per_epoch > 0 => (w.total as u128 / w.slots_per_epoch as u128) * self.p.boost_pct / 100,
            _ => 0,
        }
    }

    /// Per-leaf viability (13.1.2, Ethereum `filter_block_tree`). For blocks of the current or a later epoch the
    /// "+0x30" checkpoint is used, for older epochs "+0x80"; which of the two is unrealized is [INF].
    fn leaf_viable(&self, r: &B32) -> bool {
        let Some(i) = self.blocks.get(r) else { return false };
        let spe = self.p.slots_per_epoch;
        let bj = if i.slot / spe >= self.cur_epoch() { i.unrealized } else { i.justified };
        let fin_ok = self.finalized.epoch == 0 || self.ancestor_at(r, self.finalized.epoch * spe) == Some(self.finalized.root);
        let just_ok = self.justified.epoch == 0 || bj.epoch == self.justified.epoch || bj.epoch + 2 >= self.cur_epoch();
        fin_ok && just_ok
    }

    /// Head by LMD-GHOST from the justified checkpoint (13.1). With no weight map installed (tag 0) the justified
    /// checkpoint's own root is returned (14.8).
    pub fn head(&self) -> B32 {
        let root = self.justified.root;
        let Some(w) = &self.weights else { return root };
        if !self.blocks.contains_key(&root) {
            return root;
        }
        let own = self.own_weights(w);
        let boost = self.boost_amount();
        // topological order of the subtree below the justified root (parents before children)
        let mut order = vec![root];
        let mut i = 0;
        while i < order.len() {
            let r = order[i];
            i += 1;
            for c in self.children.get(&r).into_iter().flatten() {
                order.push(*c);
            }
        }
        let mut sub: HashMap<B32, u128> = HashMap::with_capacity(order.len());
        let mut viable: HashMap<B32, bool> = HashMap::with_capacity(order.len());
        for r in order.iter().rev() {
            let mut s = own.get(r).copied().unwrap_or(0);
            if self.boost.is_some_and(|b| b.0 == *r) {
                s += boost;
            }
            let kids = self.children.get(r).map(|v| v.as_slice()).unwrap_or(&[]);
            let mut any = false;
            for c in kids {
                s += sub[c];
                any |= viable[c];
            }
            sub.insert(*r, s);
            viable.insert(*r, if kids.is_empty() { self.leaf_viable(r) } else { any });
        }
        let mut cur = root;
        loop {
            // fold keeps the accumulator iff acc.w > cand.w, or equal weight and acc.root > cand.root (13.1.4)
            let best = self.children.get(&cur).into_iter().flatten().filter(|c| viable[*c]).max_by_key(|c| (sub[*c], **c));
            match best {
                Some(c) => cur = *c,
                None => return cur,
            }
        }
    }
}

/// Event-6 map for a checkpoint (FINALITY 14.7): the weights are `roster_of(day_of(epoch_start(epoch)))`, the UTC day
/// of the FIRST SLOT OF THE CHECKPOINT'S EPOCH, not the day of any vote's slot. `roster_of_day` returns that day's
/// key -> weight (inactive keys at weight 0 or absent [INF]); `day_of_slot` maps a slot to the chain day.
/// `total` = sum of the map [INF: the spec says the event carries a total, not how it is computed].
pub fn weight_map_for_checkpoint(epoch: u64, p: &Params, day_of_slot: &dyn Fn(u64) -> u64, roster_of_day: &dyn Fn(u64) -> BTreeMap<B32, u64>) -> WeightMap {
    let day = day_of_slot(epoch * p.slots_per_epoch);
    let weights = roster_of_day(day);
    let total = weights.values().sum();
    WeightMap { epoch, weights, total, slots_per_epoch: p.slots_per_epoch }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn id(n: u8) -> B32 {
        [n; 32]
    }
    fn cp(e: u64, n: u8) -> Checkpoint {
        Checkpoint { epoch: e, root: id(n) }
    }
    fn blk(root: u8, parent: u8, slot: u64) -> NewBlock {
        NewBlock { root: id(root), parent: id(parent), slot, backup: false, arrival_ms: 0, justified: cp(0, 1), unrealized_justified: cp(0, 1), finalized: cp(0, 1), evidence: vec![] }
    }
    fn wm(epoch: u64, keys: &[(u8, u64)]) -> WeightMap {
        let weights: BTreeMap<B32, u64> = keys.iter().map(|(k, w)| (id(*k), *w)).collect();
        let total = weights.values().sum();
        WeightMap { epoch, weights, total, slots_per_epoch: 8 }
    }
    /// anchor id(1) at slot 0, weights installed, clock at slot `s` start.
    fn store_at(s: u64, keys: &[(u8, u64)]) -> Store {
        let p = Params::default();
        let mut st = Store::new(p, id(1), 0).unwrap();
        st.apply(Event::Tick { now_ms: p.slot_start_ms(s) });
        assert_eq!(st.apply(Event::Weights(wm(0, keys))), Outcome::Applied);
        st
    }
    fn vote(slot: u64, head: u8, tgt_epoch: u64) -> VoteMsg {
        VoteMsg { slot, head: id(head), tgt_epoch, tgt_root: id(1) }
    }

    #[test]
    fn tag_zero_head_is_the_checkpoint() {
        let p = Params::default();
        let mut st = Store::new(p, id(1), 0).unwrap();
        st.apply(Event::Block(Box::new(blk(2, 1, 1))));
        assert!(!st.weights_installed());
        assert_eq!(st.head(), id(1));
        st.apply(Event::Weights(wm(0, &[(10, 5)])));
        assert!(st.weights_installed());
        assert_eq!(st.head(), id(2));
    }

    #[test]
    fn weights_for_another_epoch_are_dropped() {
        let mut st = Store::new(Params::default(), id(1), 0).unwrap();
        assert_eq!(st.apply(Event::Weights(wm(3, &[]))), Outcome::Rejected(Reject::WeightsEpoch));
        assert!(!st.weights_installed());
        assert!(Store::new(Params::default(), [0; 32], 0).is_err());
    }

    #[test]
    fn latest_vote_strictly_by_slot_first_seen_wins() {
        let mut st = store_at(5, &[(10, 5), (11, 1)]);
        st.apply(Event::Block(Box::new(blk(2, 1, 1))));
        st.apply(Event::Block(Box::new(blk(3, 1, 1))));
        let k = vec![id(10)];
        assert_eq!(st.apply(Event::Vote { keys: k.clone(), vote: vote(2, 2, 0), own: false }), Outcome::Applied);
        // same slot, other head: ignored
        assert_eq!(st.apply(Event::Vote { keys: k.clone(), vote: vote(2, 3, 0), own: false }), Outcome::Ignored);
        assert_eq!(st.head(), id(2));
        // greater slot moves the weight
        assert_eq!(st.apply(Event::Vote { keys: k.clone(), vote: vote(3, 3, 0), own: false }), Outcome::Applied);
        assert_eq!(st.head(), id(3));
        // older slot ignored
        assert_eq!(st.apply(Event::Vote { keys: k, vote: vote(2, 2, 0), own: false }), Outcome::Ignored);
        assert_eq!(st.head(), id(3));
    }

    #[test]
    fn admission_rules() {
        let mut st = store_at(20, &[(10, 5)]); // current epoch 2
        st.apply(Event::Block(Box::new(blk(2, 1, 3))));
        let k = vec![id(10)];
        // target epoch 0 is current-2: code 2
        assert_eq!(st.apply(Event::Vote { keys: k.clone(), vote: vote(4, 2, 0), own: false }), Outcome::Rejected(Reject::TargetEpoch));
        // unknown head waits
        assert_eq!(st.apply(Event::Vote { keys: k.clone(), vote: vote(19, 9, 2), own: false }), Outcome::Wait);
        // head slot above vote slot
        assert_eq!(st.apply(Event::Vote { keys: k.clone(), vote: VoteMsg { slot: 2, head: id(2), tgt_epoch: 2, tgt_root: id(1) }, own: false }), Outcome::Rejected(Reject::HeadAfterVote));
        // wrong target root
        assert_eq!(st.apply(Event::Vote { keys: k.clone(), vote: VoteMsg { slot: 19, head: id(2), tgt_epoch: 2, tgt_root: id(7) }, own: false }), Outcome::Rejected(Reject::TargetNotAncestor));
        // vote from the current slot waits
        assert_eq!(st.apply(Event::Vote { keys: k.clone(), vote: VoteMsg { slot: 20, head: id(2), tgt_epoch: 2, tgt_root: id(2) }, own: false }), Outcome::Wait);
        // own votes may not use current-1
        let mut st2 = store_at(10, &[(10, 5)]); // epoch 1
        st2.apply(Event::Block(Box::new(blk(2, 1, 3))));
        assert_eq!(st2.apply(Event::Vote { keys: k.clone(), vote: vote(9, 2, 0), own: true }), Outcome::Rejected(Reject::TargetEpoch));
        assert_eq!(st2.apply(Event::Vote { keys: k, vote: vote(9, 2, 0), own: false }), Outcome::Applied);
    }

    #[test]
    fn tie_goes_to_the_greater_root_and_subtrees_sum() {
        let mut st = store_at(5, &[(10, 5), (11, 5), (12, 1)]);
        st.apply(Event::Block(Box::new(blk(2, 1, 1))));
        st.apply(Event::Block(Box::new(blk(9, 1, 1))));
        assert_eq!(st.head(), id(9)); // 0 : 0, greater root
        st.apply(Event::Vote { keys: vec![id(10)], vote: vote(2, 2, 0), own: false });
        assert_eq!(st.head(), id(2));
        st.apply(Event::Vote { keys: vec![id(11)], vote: vote(2, 9, 0), own: false });
        assert_eq!(st.head(), id(9)); // 5 : 5 tie
        // a descendant's weight counts for its ancestor
        st.apply(Event::Block(Box::new(blk(3, 2, 2))));
        st.apply(Event::Vote { keys: vec![id(12)], vote: vote(3, 3, 0), own: false });
        assert_eq!(st.head(), id(3)); // subtree(2) = 5 + 1 beats 5
    }

    #[test]
    fn marked_key_counts_for_nobody_and_total_is_unchanged() {
        let mut st = store_at(5, &[(10, 5), (11, 4)]);
        st.apply(Event::Block(Box::new(blk(2, 1, 1))));
        st.apply(Event::Block(Box::new(blk(3, 1, 1))));
        st.apply(Event::Vote { keys: vec![id(10)], vote: vote(2, 2, 0), own: false });
        st.apply(Event::Vote { keys: vec![id(11)], vote: vote(2, 3, 0), own: false });
        assert_eq!(st.head(), id(2));
        st.apply(Event::Window { keys: vec![id(10)], x: 7 });
        assert_eq!(st.head(), id(3));
        assert!(st.marks_of(&id(10)).is_some());
        // marked keys' later votes are skipped
        assert_eq!(st.apply(Event::Vote { keys: vec![id(10)], vote: vote(3, 2, 0), own: false }), Outcome::Ignored);
        // block-borne evidence marks too
        let mut b = blk(4, 1, 2);
        b.evidence = vec![vec![id(11)]];
        st.apply(Event::Block(Box::new(b)));
        assert_eq!(st.marks_of(&id(11)).unwrap().iter().next(), Some(&Mark::Block(id(4))));
        assert_eq!(st.boost_amount(), (9 / 8) * 40 / 100);
    }

    #[test]
    fn proposer_boost_rules() {
        let p = Params::default();
        // weights: total 8000 -> boost = 8000/8*40/100 = 400
        let mk = || {
            let mut st = Store::new(p, id(1), 0).unwrap();
            st.apply(Event::Tick { now_ms: p.slot_start_ms(5) });
            st.apply(Event::Weights(wm(0, &[(10, 7000), (11, 1000)])));
            st
        };
        let mut st = mk();
        assert_eq!(st.boost_amount(), 400);
        let at = |root, parent, slot, ms: u64, backup| NewBlock { arrival_ms: p.slot_start_ms(slot) + ms, backup, ..blk(root, parent, slot) };
        // two same-slot siblings, the vote tie broken by boost: key 11 (1000) votes for 2, key 10 votes nothing
        st.apply(Event::Block(Box::new(at(2, 1, 5, 500, false))));
        st.apply(Event::Block(Box::new(at(9, 1, 5, 600, false))));
        assert_eq!(st.boost_root(), Some(id(2))); // first primary keeps the boost
        assert_eq!(st.head(), id(2)); // 400 beats 0 although id(9) is the greater root
        // late block (>= 17000 ms) gets none
        let mut st = mk();
        st.apply(Event::Block(Box::new(at(9, 1, 5, 17_000, false))));
        assert_eq!(st.boost_root(), None);
        // backup before 14500 gets none, after it does; a primary replaces a backup's boost, not vice versa
        let mut st = mk();
        st.apply(Event::Block(Box::new(at(2, 1, 5, 14_000, true))));
        assert_eq!(st.boost_root(), None);
        st.apply(Event::Block(Box::new(at(3, 1, 5, 14_500, true))));
        assert_eq!(st.boost_root(), Some(id(3)));
        st.apply(Event::Block(Box::new(at(4, 1, 5, 16_000, false))));
        assert_eq!(st.boost_root(), Some(id(4)));
        st.apply(Event::Block(Box::new(at(5, 1, 5, 16_500, true))));
        assert_eq!(st.boost_root(), Some(id(4)));
        // a block of another slot gets none; a tick into the next slot clears it
        let mut st = mk();
        st.apply(Event::Block(Box::new(at(2, 1, 4, 100, false))));
        assert_eq!(st.boost_root(), None);
        st.apply(Event::Block(Box::new(at(3, 1, 5, 100, false))));
        assert_eq!(st.boost_root(), Some(id(3)));
        st.apply(Event::Tick { now_ms: p.slot_start_ms(6) });
        assert_eq!(st.boost_root(), None);
    }

    #[test]
    fn justified_moves_and_weights_must_follow() {
        let p = Params::default();
        let mut st = Store::new(p, id(1), 0).unwrap();
        st.apply(Event::Tick { now_ms: p.slot_start_ms(30) });
        st.apply(Event::Weights(wm(0, &[(10, 5)])));
        st.apply(Event::Block(Box::new(blk(2, 1, 8))));
        let mut b = blk(3, 2, 17);
        b.justified = cp(1, 2);
        b.unrealized_justified = cp(1, 2);
        st.apply(Event::Block(Box::new(b)));
        assert_eq!(st.justified(), cp(1, 2));
        // the epoch-0 map is now stale: tag 0, head is the checkpoint itself
        assert!(!st.weights_installed());
        assert_eq!(st.head(), id(2));
        assert_eq!(st.apply(Event::Weights(wm(1, &[(10, 5)]))), Outcome::Applied);
        assert_eq!(st.head(), id(3));
        // a finalized checkpoint only moves up
        st.update(cp(1, 2), cp(1, 2));
        assert_eq!(st.finalized(), cp(1, 2));
        st.update(cp(1, 2), cp(0, 1));
        assert_eq!(st.finalized(), cp(1, 2));
    }

    #[test]
    fn viability_drops_stale_justified_leaves() {
        let p = Params::default();
        let mut st = Store::new(p, id(1), 0).unwrap();
        st.apply(Event::Tick { now_ms: p.slot_start_ms(80) }); // epoch 10
        st.apply(Event::Weights(wm(0, &[(10, 5)])));
        // justified epoch is 0 so everything is viable
        st.apply(Event::Block(Box::new(blk(2, 1, 8))));
        st.apply(Event::Block(Box::new(blk(3, 1, 9))));
        assert_eq!(st.head(), id(3));
        // raise the store's justified epoch to 5 through a block on id(2)'s branch; id(3) carries justified epoch 0
        let mut b = blk(4, 2, 40);
        b.justified = cp(5, 2);
        b.unrealized_justified = cp(5, 2);
        st.apply(Event::Block(Box::new(b)));
        assert_eq!(st.justified(), cp(5, 2));
        st.apply(Event::Weights(wm(5, &[(10, 5)])));
        // from the new justified root only its branch is walked
        assert_eq!(st.head(), id(4));
    }

    #[test]
    fn day_boundary_weight_map_uses_the_checkpoint_epoch_day() {
        // FINALITY 14.7: roster_of(day_of(epoch_start(checkpoint.epoch))). 2,880 slots per day, epochs never straddle.
        let p = Params::default();
        let day_of = |slot: u64| (1_794_571_200 + 30 * slot) / 86_400;
        let first_d1 = (20771u64 * 86_400 - 1_794_571_200) / 30; // first slot of day 20771
        assert_eq!(first_d1 % 8, 0);
        let (e_last_d0, e_first_d1) = (first_d1 / 8 - 1, first_d1 / 8);
        assert_eq!(day_of(e_last_d0 * 8), 20770);
        assert_eq!(day_of(e_last_d0 * 8 + 7), 20770);
        assert_eq!(day_of(e_first_d1 * 8), 20771);
        let roster = |d: u64| -> BTreeMap<B32, u64> {
            if d == 20770 { BTreeMap::from([(id(10), 10), (id(11), 1)]) } else { BTreeMap::from([(id(10), 1), (id(11), 10)]) }
        };
        let w0 = weight_map_for_checkpoint(e_last_d0, &p, &day_of, &roster);
        let w1 = weight_map_for_checkpoint(e_first_d1, &p, &day_of, &roster);
        assert_eq!(w0.weights[&id(10)], 10);
        assert_eq!(w1.weights[&id(10)], 1);

        // Same votes, same tree; the head flips only when the justified checkpoint (hence the weight map) moves into
        // day D+1, even though the votes' own slots already lie in day D+1.
        let build = |ep: u64| {
            let mut st = Store::new(p, id(1), 0).unwrap();
            // clock in epoch ep + 1; for ep = last epoch of day D that is the first epoch of day D+1
            let slot_now = (ep + 1) * 8 + 3;
            st.apply(Event::Tick { now_ms: p.slot_start_ms(slot_now) });
            // justified checkpoint at epoch ep (block 2 sits at that epoch's first slot)
            let mut b = blk(2, 1, ep * 8);
            b.justified = Checkpoint { epoch: ep, root: id(2) };
            b.unrealized_justified = b.justified;
            st.apply(Event::Block(Box::new(b)));
            assert_eq!(st.justified().epoch, ep);
            st.apply(Event::Weights(weight_map_for_checkpoint(ep, &p, &day_of, &roster)));
            // two branches above the justified block, still epoch ep
            for (r, s) in [(3u8, ep * 8 + 1), (4, ep * 8 + 2)] {
                st.apply(Event::Block(Box::new(NewBlock { justified: cp_at(ep), unrealized_justified: cp_at(ep), ..blk(r, 2, s) })));
            }
            // votes of slot slot_now - 1, which is inside day D+1 in both runs; target = checkpoint of epoch ep
            let v = |head| VoteMsg { slot: slot_now - 1, head: id(head), tgt_epoch: ep, tgt_root: id(2) };
            assert!(day_of(slot_now - 1) == 20771);
            assert_eq!(st.apply(Event::Vote { keys: vec![id(10)], vote: v(3), own: false }), Outcome::Applied);
            assert_eq!(st.apply(Event::Vote { keys: vec![id(11)], vote: v(4), own: false }), Outcome::Applied);
            st.head()
        };
        fn cp_at(e: u64) -> Checkpoint {
            Checkpoint { epoch: e, root: [2; 32] }
        }
        // checkpoint in day D: key 10 (weight 10) beats key 11 (weight 1) -> head is branch 3
        assert_eq!(build(e_last_d0), id(3));
        // checkpoint in day D+1: weights swap -> head is branch 4
        assert_eq!(build(e_first_d1), id(4));
    }

    #[test]
    fn determinism_same_events_same_head() {
        let run = || {
            let mut st = store_at(5, &[(10, 5), (11, 5), (12, 3)]);
            for (r, par, s) in [(2u8, 1u8, 1u64), (3, 1, 2), (4, 2, 3)] {
                st.apply(Event::Block(Box::new(blk(r, par, s))));
            }
            st.apply(Event::Vote { keys: vec![id(10), id(12)], vote: vote(3, 4, 0), own: false });
            st.apply(Event::Vote { keys: vec![id(11)], vote: vote(3, 3, 0), own: false });
            st.head()
        };
        assert_eq!(run(), run());
        assert_eq!(run(), id(4));
    }
}
