//! Pure, deterministic fork-choice store (spec FINALITY.md sections 13, 14 incl. 14.5, 14.7, 14.8; DUTIES.md 7.5).
//!
//! No clock, no I/O, no randomness: time enters only through [`Event::Tick`] and the `arrival_ms` of a block.
//! The store mirrors the binary's `forkchoice::Store` as far as the spec decodes it. Tags used below:
//! [BIN] read from the binary, [INF] inferred by the spec (or by this module), [GAP] unknown, listed in
//! `docs/FORKCHOICE-RUST.md` and not guessed.
//!
//! Events (FINALITY 14.8). Implemented: 0 tick, 1 block, 2 vote, 4 window (tag-3 marks), 6 weight map, 7 start record
//! ([`Store::install_start`], the gate of FINALITY 15.10.1; [`Store::new`] is the engine's base block).
//! Never constructed by the 0.27.1 binary, so absent here by design: 3 (tag-2 marks) and 5 (purge). Marks: tag 0
//! (block-borne evidence), tag 3 (hold window) and tag 1 (written only by `prune_with`, FINALITY 15.10.5); tag 2 cannot exist.
//! FINALITY 15.10 (pass 6): block gate with refusal codes 1 to 5 ([`Refusal`]), vote result codes `(al, dl)`
//! ([`VoteClass`]), the parking buffer of `Choice::offer` ([`Choice`], cap 1,024, re-offered on a slot change),
//! `prune_with` and the `Core::steps` call order ([`Core`]).
//! The guard flag (+0x341) is constant off in 0.27.1 (13.4), so `guard_allows` is always true and absent.
//! Checkpoints (FINALITY 15.9): only [`Store::update`] writes the justified/finalized checkpoints, both only on a strictly
//! greater epoch; callers are `add` (realized pair always, unrealized pair for a block of an earlier epoch), the epoch
//! tick (the best unrealized pair, once per epoch boundary crossed) and the bootstrap. BlockInfo +0x30 is the REALIZED
//! justified checkpoint, +0x80 the UNREALIZED one.
//! `Store+0` tag: `weights.is_none()` is tag 0 (no weight map installed; the head is then the justified checkpoint
//! itself, 14.8), `Some` is tag 1.

use super::fc_gates::HoldAction;
use super::finality::Checkpoint;
use crate::hash::B32;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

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
    /// tag 1: absorbing; written only by `prune_with` for every tag-1 or tag-3 mark it finds (15.10.5); payload kept.
    Pruned(u64),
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
    /// The block's four FFG checkpoints (FINALITY 15.9 item 2) [BIN]. `justified`/`finalized` are the REALIZED pair of
    /// the block's post-state (NewBlock C1/C2, BlockInfo +0x30/+0x58); `unrealized_justified`/`unrealized_finalized` are
    /// the UNREALIZED pair (what the state would justify/finalize if the epoch ended now; C3/C4, BlockInfo +0x80/+0xa8).
    pub justified: Checkpoint,
    pub finalized: Checkpoint,
    pub unrealized_justified: Checkpoint,
    pub unrealized_finalized: Checkpoint,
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
    /// 2: vote for a key list. `from_block` is the `f` flag of `Store::vote` (FINALITY 15.10.3): the vote was carried by a
    /// block (1) or came from gossip (0). Only a gossip vote is bound to the current epoch or current-1.
    Vote { keys: Vec<B32>, vote: VoteMsg, from_block: bool },
    /// 4: tag-3 marks for a key list.
    Window { keys: Vec<B32>, x: u64 },
    /// 6: weight map for the justified checkpoint.
    Weights(WeightMap),
    /// 7: the 9-word start record; accepted once and only while the tree holds at most one block (15.10.1).
    Start(Box<StartRecord>),
}

/// The start record of event 7 = `Release`, 9 words at `Store+0x60..+0xa8` (FINALITY 15.10.1, 15.10.8 pin 4 [BIN]):
/// words 0..3 the release root (`+0x60`, compared in refusal code 5), word 4 (`+0x80`) one word the gate never reads
/// (not decoded; kept, never used), word 5 the floor slot (`Store+0x88`), words 6..8 a B-tree (root, height, len) at
/// `Store+0x90` that the gate tests the block's `NewBlock+0x30` key against. Those keys are parent keys of pre-release
/// blocks [INF, consistent with the gate]. The value side of the tree is not decoded (known limit), so the tree is a set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StartRecord {
    pub release_root: B32,
    /// Word 4 = `Release+0x20` (`Store+0x80`): an opaque u64, never read by any gate (15.10.8 pin 4); carried through
    /// `Event::Start` and `Store::start_record` unchanged so the record is the full 9 words, never interpreted.
    pub word4: u64,
    pub floor_slot: u64,
    /// Keys (the `NewBlock+0x30` link of a block) accepted below the floor: the B-tree at `Store+0x90`.
    pub pre_floor: BTreeSet<B32>,
}

impl StartRecord {
    /// `Release::checkpoint_at(&self, &mut [u8; 32])` (0x1030f1f80): walks the B-tree at `Store+0x90`; with an empty tree
    /// the argument is returned unchanged (15.10.8 pin 4 [BIN]). [GAP] With a non-empty tree the remap of a key found
    /// in it was not decoded (value side), so the argument is returned unchanged there too and `Store::update`
    /// does not call it (the binary does, 0x102c2d964/972).
    pub fn checkpoint_at(&self, key: B32) -> B32 {
        key
    }
}

/// Block-gate refusal codes of `Store::refuse` (FINALITY 15.10.2), in the order of the checks [BIN].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// 1: tree empty, or the key (the parent link, `NewBlock+0x30`) is not in the tree.
    UnknownParent = 1,
    /// 2: `block.slot <= parent.slot`.
    SlotNotAfterParent = 2,
    /// 3: `block.slot > slot_at(store clock)`.
    FutureSlot = 3,
    /// 4: the block's ancestor at the first slot of the finalized epoch is not the finalized root.
    NotOnFinalized = 4,
    /// 5: start record installed, finalized block slot below the floor, and the block fails the floor test.
    StartRecord = 5,
}
impl Reject {
    /// Text of the binary's Error effect for the three error rejects (0x10427fb3d, 0x10427fb6f, 0x10427fb51); None for refusals and drops.
    pub fn error_text(&self) -> Option<&'static str> {
        match self {
            Reject::ZeroBlockRoot => Some("a block root of zero"),
            Reject::ReleaseAfterBlocks => Some("a release checkpoint after blocks were added"),
            Reject::ZeroSlotsPerEpoch => Some("a roster with 0 slots an epoch"),
            _ => None,
        }
    }
}
impl Refusal {
    pub fn code(self) -> u8 {
        self as u8
    }
}

/// What `Store::refuse` appends (FINALITY 15.10.2): the `Refused{root, code}` effect and, for code 4 only, the block's
/// own finalized checkpoint when it is at least as new as the store's and has another root (a fetch request [INF]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RefusalRecord {
    pub root: B32,
    pub code: Refusal,
    pub fetch: Option<Checkpoint>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reject {
    /// vote result (2, 0) [BIN 15.10.3]: target epoch is neither the current epoch nor current-1, and the vote is gossip.
    TargetEpoch,
    /// (2, 1): the target block's slot is above the vote slot.
    TargetAfterVote,
    /// (2, 2): the target root is not the head's ancestor at the first slot of the target epoch.
    TargetNotAncestor,
    /// block-borne vote result (2, 3): a vote of the current or a later slot is not applied yet and is not parked.
    VoteSlotNotPast,
    /// Block gate refusal, codes 1 to 5; the refusal drops the block (15.10.2).
    Refused(Refusal),
    /// Error effect "a block root of zero" (event 1 with an all-zero key; also an all-zero anchor).
    ZeroBlockRoot,
    /// Error effect "a release checkpoint after blocks were added" (event 7 gate, 15.10.1).
    ReleaseAfterBlocks,
    /// A block already in the tree (after the gate; not a gate code).
    Duplicate,
    /// "a roster with 0 slots an epoch" [BIN]
    ZeroSlotsPerEpoch,
    /// Event 6 whose epoch differs from the store's justified epoch: map dropped [BIN 14.8].
    WeightsEpoch,
    /// The gate's ancestor walk (code 4 or 5) would pass the root of the tree. In the binary this is `unwrap_failed`, a panic
    /// path and not a defined result (15.10.8 pin 6); the port reports it instead of crashing. It is not a refusal code and
    /// is never counted by `Core::refuse`. Unreachable while the invariant of pin 6 holds (see `gate_block`).
    WalkPastRoot,
}

/// `Store::vote` result `(al, dl)` (FINALITY 15.10.3): al 0 applied, 1 block-borne vote of an unknown block, 2 dropped,
/// 3 park (gossip only).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VoteClass {
    pub al: u8,
    pub dl: u8,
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
    /// BlockInfo +0x30 (C1): realized justified checkpoint.
    justified: Checkpoint,
    /// BlockInfo +0x80 (C3): unrealized justified checkpoint.
    unrealized: Checkpoint,
    /// BlockInfo +0xa8 (C4): unrealized finalized checkpoint (needed to re-derive `Store+0x260` after a prune).
    unrealized_finalized: Checkpoint,
}

pub struct Store {
    p: Params,
    clock_ms: u64,
    justified: Checkpoint,
    finalized: Checkpoint,
    /// Anchor checkpoint (`Store+0x1c0`, epoch 0): replaces an all-zero candidate in `update` [BIN].
    anchor: Checkpoint,
    /// Best unrealized justified / finalized pair seen (`Store+0x238` / `+0x260`); raised only by `add`, applied by the
    /// epoch tick (FINALITY 15.9 items 1 and 2). Never read by anything else.
    unreal_justified: Checkpoint,
    unreal_finalized: Checkpoint,
    blocks: HashMap<B32, Info>,
    children: HashMap<B32, Vec<B32>>,
    /// key -> (vote slot, head, target epoch): one entry per key, replaced only by a vote of a strictly greater target
    /// epoch (`cmp rax,[r13]; jbe skip`, 0x102c2d2c9, 15.10.8 pin 1 [BIN]: no slot compare against the stored entry exists).
    latest: BTreeMap<B32, (u64, B32, u64)>,
    marks: BTreeMap<B32, BTreeSet<Mark>>,
    weights: Option<WeightMap>,
    /// (boost root, boost is from a backup block) = Store+0x288 / +0x342.
    boost: Option<(B32, bool)>,
    /// `Store+0x58 == 1` and words `+0x60..+0xa8` (event 7, FINALITY 15.10.1); None = tag 0, no record installed.
    start: Option<StartRecord>,
    /// The last refusal made by the block gate (the effect `Store::refuse` appends); taken by [`Core`].
    last_refusal: Option<RefusalRecord>,
}

/// The keep predicate of `prune_with` (closure 0x102c37160, FINALITY 15.10.8 pin 3 [BIN]):
/// `keep(k) = parent_of[k] != root || k in ancestors`. A block is dropped from the keep set only when it is a direct child
/// of `root` that is not in the ancestor set; every other block passes (what is then unreachable goes in the rebuild).
pub fn prune_keep(parent: &B32, root: &B32, key: &B32, ancestors: &HashSet<B32>) -> bool {
    parent != root || ancestors.contains(key)
}

fn cp_key(c: &Checkpoint) -> (u64, B32) {
    (c.epoch, c.root)
}

impl Store {
    /// `Store::new`: the engine's base block (the restart base block, `Engine::restart::base_block`) is the justified and
    /// finalized checkpoint of epoch 0 and the single block of the tree. An all-zero root is refused ("a block root of
    /// zero"). The start record (event 7) is a separate step: [`Store::install_start`].
    pub fn new(p: Params, anchor_root: B32, anchor_slot: u64) -> Result<Store, Reject> {
        if p.slots_per_epoch == 0 {
            return Err(Reject::ZeroSlotsPerEpoch);
        }
        if anchor_root == [0; 32] {
            return Err(Reject::ZeroBlockRoot);
        }
        let cp = Checkpoint { epoch: 0, root: anchor_root };
        let mut blocks = HashMap::new();
        blocks.insert(anchor_root, Info { slot: anchor_slot, parent: [0; 32], justified: cp, unrealized: cp, unrealized_finalized: cp });
        Ok(Store { p, clock_ms: p.genesis_ms, justified: cp, finalized: cp, anchor: cp, unreal_justified: cp, unreal_finalized: cp, blocks, children: HashMap::new(), latest: BTreeMap::new(), marks: BTreeMap::new(), weights: None, boost: None, start: None, last_refusal: None })
    }

    /// Event 7 arm (0x102c24e7e, FINALITY 15.10.1 [BIN]): the start record is accepted iff none was installed
    /// (`Store+0x58 == 0`) and the tree holds at most one block (`Store+0x2b8 <= 1`). On accept `Store+0x58 := 1` and the
    /// words are kept; otherwise the step emits the Error effect "a release checkpoint after blocks were added" and the
    /// store is unchanged (a second record or a record after two blocks is an error, not a silent ignore).
    pub fn install_start(&mut self, rec: StartRecord) -> Outcome {
        if let Err(e) = super::fc_gates::start_gate(self.start.is_some(), self.blocks.len()) {
            return Outcome::Rejected(e);
        }
        self.start = Some(rec);
        Outcome::Applied
    }
    /// `Store+0x58 == 1`.
    /// The installed start record (`Release` at `Store+0x60`), as installed: `word4` is `Release+0x20`, an opaque u64 that is
    /// carried and returned unchanged, never interpreted.
    pub fn start_record(&self) -> Option<&StartRecord> {
        self.start.as_ref()
    }
    pub fn start_installed(&self) -> bool {
        self.start.is_some()
    }
    /// Take the effect appended by the last block refusal (`Store::refuse`, 15.10.2).
    pub fn take_refusal(&mut self) -> Option<RefusalRecord> {
        self.last_refusal.take()
    }
    pub fn block_count(&self) -> usize {
        self.blocks.len()
    }

    pub fn justified(&self) -> Checkpoint {
        self.justified
    }
    pub fn finalized(&self) -> Checkpoint {
        self.finalized
    }
    /// Best unrealized pair seen (`Store+0x238`, `+0x260`).
    pub fn unrealized(&self) -> (Checkpoint, Checkpoint) {
        (self.unreal_justified, self.unreal_finalized)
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
        self.latest.get(k).map(|(s, h, _)| (*s, *h))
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
    /// The single entry point. Deterministic: the same event sequence always yields the same state.
    pub fn apply(&mut self, ev: Event) -> Outcome {
        match ev {
            Event::Tick { now_ms } => {
                self.tick(now_ms);
                Outcome::Applied
            }
            Event::Block(b) => self.add_block(*b),
            Event::Vote { keys, vote, from_block } => self.offer_vote(&keys, &vote, from_block).0,
            Event::Window { keys, x } => {
                self.mark(&keys, Mark::Window(x));
                Outcome::Applied
            }
            Event::Weights(w) => self.install_weights(w),
            Event::Start(r) => self.install_start(*r),
        }
    }

    /// Tick arm of `forkchoice::step` (0x102c25cf7, FINALITY 15.9 item 1 iii): for EVERY epoch boundary crossed since the
    /// last tick (e = epoch(old now)+1 ..= epoch(new now)) the clock is set to that epoch's first slot start and
    /// `update(unrealized justified, unrealized finalized)` runs (the pull-up of the epoch tick); then the clock takes
    /// `now_ms`. A tick entering a new slot clears the boost (0x102c25c79) [BIN]. A clock that does not advance only
    /// re-sets the clock.
    fn tick(&mut self, now_ms: u64) {
        let old_slot = self.cur_slot();
        let old_epoch = self.cur_epoch();
        if now_ms > self.clock_ms {
            let new_epoch = self.p.slot_at(now_ms) / self.p.slots_per_epoch;
            for e in old_epoch + 1..=new_epoch {
                self.clock_ms = self.p.slot_start_ms(e * self.p.slots_per_epoch);
                let (j, f) = (self.unreal_justified, self.unreal_finalized);
                self.update(j, f);
            }
        }
        self.clock_ms = now_ms;
        if self.cur_slot() != old_slot {
            self.boost = None;
        }
        self.invalidate_weights();
    }

    /// `add_mark` (14.2, 15.10.5): tags 0 and 3 are plain set inserts; a set that holds the tag-1 mark refuses every further
    /// insert; inserting tag 1 replaces the set. Tag 2 cannot occur (14.8).
    fn mark(&mut self, keys: &[B32], m: Mark) {
        for k in keys {
            let set = self.marks.entry(*k).or_default();
            if set.iter().any(|x| matches!(x, Mark::Pruned(_))) {
                continue;
            }
            if matches!(m, Mark::Pruned(_)) {
                set.clear();
            }
            set.insert(m);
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

    /// The block gate of the event-1 arm (0x102c24edf..0x102c26ace, FINALITY 15.10.2 [BIN]): `Store::add` itself never
    /// refuses. The key is the parent link of the block (`NewBlock+0x30`, name [INF]). Order of the checks: zero key
    /// (Error), 1 unknown key, 2 slot not above the key's slot, 3 slot above the store clock's slot, 4 ancestor at the
    /// first slot of the finalized epoch is not the finalized root, 5 the start-record floor.
    ///
    /// **Invariant (15.10.8 pin 6 [BIN/INF]).** The walks of codes 4 and 5 are [`Store::ancestor_at`]; the binary's walk
    /// (`ancestors_at` 0x1030e4050 and the gate's inline loop) ends in `unwrap_failed` when a parent link is missing, so
    /// a walk that would pass the root of the tree is a panic path, not a result. It cannot happen because (a) code 1
    /// refuses a key that is not in the tree before any walk, (b) every tree member's parent is in the tree except the
    /// root's, and after a prune the root is the finalized block, whose slot is at or below the first slot of its epoch,
    /// so the walk to that slot stops at or before the root. Where a walk would still pass the root (a base block above
    /// the first slot of its own finalized epoch) the port returns [`Reject::WalkPastRoot`] and changes nothing.
    pub fn gate_block(&self, b: &NewBlock) -> Result<(), Reject> {
        let parent = self.blocks.get(&b.parent);
        let (fin_slot, floor) = (self.blocks.get(&self.finalized.root).map_or(0, |i| i.slot), self.start.as_ref().map_or(0, |r| r.floor_slot));
        let i = super::fc_gates::BlockGateIn {
            key_zero: b.parent == [0; 32],
            tree_empty: self.blocks.is_empty(),
            key_known: parent.is_some(),
            slot: b.slot,
            key_slot: parent.map_or(0, |p| p.slot),
            now_slot: self.cur_slot(),
            release_installed: self.start.is_some(),
            fin_slot,
            floor,
        };
        super::fc_gates::block_gate(
            &i,
            || self.ancestor_at(&b.parent, self.finalized.epoch * self.p.slots_per_epoch).map(|a| a == self.finalized.root),
            || self.start.as_ref().map_or(false, |r| r.pre_floor.contains(&b.parent)),
            || self.ancestor_at(&b.parent, floor).map(|a| Some(a) == self.start.as_ref().map(|r| r.release_root)),
        )
    }

    fn add_block(&mut self, b: NewBlock) -> Outcome {
        if let Err(e) = self.gate_block(&b) {
            if let Reject::Refused(code) = e {
                // `Store::refuse`: the effect Refused{root, code}; code 4 also carries the block's own finalized pair when it
                // is at least as new as the store's and has another root (15.10.2).
                let fetch = (code == Refusal::NotOnFinalized && b.finalized.epoch >= self.finalized.epoch && b.finalized.root != self.finalized.root).then_some(b.finalized);
                self.last_refusal = Some(RefusalRecord { root: b.root, code, fetch });
            }
            return Outcome::Rejected(e);
        }
        if self.blocks.contains_key(&b.root) {
            return Outcome::Rejected(Reject::Duplicate);
        }
        self.blocks.insert(b.root, Info { slot: b.slot, parent: b.parent, justified: b.justified, unrealized: b.unrealized_justified, unrealized_finalized: b.unrealized_finalized });
        self.children.entry(b.parent).or_default().push(b.root);
        for keys in &b.evidence {
            self.mark(keys, Mark::Block(b.root));
        }
        self.maybe_boost(&b);
        // FINALITY 15.9 items 1 and 2 [BIN]: `Store::add` keeps the best unrealized pair (strictly greater epochs only)...
        if b.unrealized_justified.epoch > self.unreal_justified.epoch {
            self.unreal_justified = b.unrealized_justified;
        }
        if b.unrealized_finalized.epoch > self.unreal_finalized.epoch {
            self.unreal_finalized = b.unrealized_finalized;
        }
        // ...calls `update` with the block's REALIZED pair for every added block (0x102c2bde6)...
        self.update(b.justified, b.finalized);
        // ...and with the UNREALIZED pair only for a block of an earlier epoch (0x102c2c284): the pull-up of past blocks.
        if b.slot / self.p.slots_per_epoch < self.cur_epoch() {
            self.update(b.unrealized_justified, b.unrealized_finalized);
        }
        self.invalidate_weights();
        Outcome::Applied
    }

    /// 13.3 / 15.9 item 3 [BIN]: boost only for a block of the current slot (`block.slot == slot_at(clock)`) whose
    /// `offset = max(arrival, slot start) - slot start` satisfies `offset < floor(voteDeadlineMs * bps / 10000)` in whole
    /// ms (defaults: offsets 0..=16999 get it, 17000 does not); a backup block also needs `offset >= max(backupDelay -
    /// blockSend, 0)` = 14500 (inclusive); a backup never replaces an existing boost, a primary replaces a backup's,
    /// a second primary never replaces the first (first seen wins).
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

    /// `Store::update(justified candidate, finalized candidate)` (FINALITY 15.9 item 1 [BIN]); the only writer of the
    /// justified and finalized checkpoints (votes and `note_two_thirds` never raise them). An all-zero candidate is
    /// replaced by the anchor (epoch 0). (a) The finalized candidate is installed iff its epoch is strictly greater than
    /// the store's and its block is in the tree; if the store's justified root then no longer has the new finalized
    /// root as its ancestor at the first slot of the finalized epoch, the justified checkpoint becomes
    /// `best_justified(finalized)`. (b) The justified candidate is installed (as given, not through `best_justified`)
    /// iff it descends from the store's finalized root, its epoch is strictly greater than the store's and
    /// `guard_allows` (constant true, 13.4).
    pub fn update(&mut self, justified: Checkpoint, finalized: Checkpoint) {
        let (justified, finalized) = (self.non_zero(justified), self.non_zero(finalized));
        if finalized.epoch > self.finalized.epoch && self.blocks.contains_key(&finalized.root) {
            self.finalized = finalized;
            if !self.on_finalized_chain(&self.justified.root) {
                self.justified = self.best_justified(self.finalized);
            }
            self.prune_with(self.finalized.root);
        }
        if justified.epoch > self.justified.epoch && self.blocks.contains_key(&justified.root) && self.on_finalized_chain(&justified.root) {
            self.justified = justified;
        }
        self.invalidate_weights();
    }

    fn non_zero(&self, c: Checkpoint) -> Checkpoint {
        if c.root == [0; 32] { self.anchor } else { c }
    }

    /// `anc` test: `r`'s ancestor at the first slot of the finalized epoch is the finalized root (always true at epoch 0).
    fn on_finalized_chain(&self, r: &B32) -> bool {
        self.finalized.epoch == 0 || self.ancestor_at(r, self.finalized.epoch * self.p.slots_per_epoch) == Some(self.finalized.root)
    }

    /// 13.4 corrected by 15.9 item 2 [BIN]: out = cand; over every block B descending from cand: out = max(out, B.realized
    /// (+0x30)) and, if B's slot epoch is below the current epoch, also max(out, B.unrealized (+0x80)): the pull-up applies
    /// to past-epoch blocks only; max by (epoch, root bytes).
    pub fn best_justified(&self, cand: Checkpoint) -> Checkpoint {
        let mut out = cand;
        let cur = self.cur_epoch();
        let spe = self.p.slots_per_epoch;
        let mut stack = vec![cand.root];
        while let Some(r) = stack.pop() {
            if let Some(i) = self.blocks.get(&r) {
                if cp_key(&i.justified) > cp_key(&out) {
                    out = i.justified;
                }
                if i.slot / spe < cur && cp_key(&i.unrealized) > cp_key(&out) {
                    out = i.unrealized;
                }
            }
            for c in self.children.get(&r).into_iter().flatten() {
                stack.push(*c);
            }
        }
        out
    }

    /// `Store::vote(vote, f, clock) -> (al, dl)` classification (FINALITY 15.10.3 [BIN], the checks in this order); a
    /// zero target root means epoch 0 and the store's justified root. Pure: nothing is stored.
    pub fn classify_vote(&self, v: &VoteMsg, from_block: bool) -> VoteClass {
        let (te, troot) = if v.tgt_root == [0; 32] { (0, self.justified.root) } else { (v.tgt_epoch, v.tgt_root) };
        let (head, target) = (self.blocks.get(&v.head), self.blocks.get(&troot));
        let i = super::fc_gates::VoteIn {
            from_block,
            cur_epoch: self.cur_epoch(),
            target_zero: v.tgt_root == [0; 32],
            target_epoch: v.tgt_epoch,
            head_known: head.is_some(),
            target_known: target.is_some(),
            target_slot: target.map_or(0, |t| t.slot),
            vote_slot: v.slot,
            now_slot: self.cur_slot(),
        };
        super::fc_gates::vote_class(&i, || self.ancestor_at(&v.head, te * self.p.slots_per_epoch) == Some(troot))
    }

    /// Event 2: classify, then (al 0) the per-key rule: a key with any mark, or whose latest message has a target epoch
    /// not below the vote's, is skipped; otherwise its latest message is replaced (`move_own` shifts the weight).
    /// Returns the outcome and the `(al, dl)` pair ([`Choice::offer`] parks al 3).
    pub fn offer_vote(&mut self, keys: &[B32], v: &VoteMsg, from_block: bool) -> (Outcome, VoteClass) {
        let c = self.classify_vote(v, from_block);
        let out = match (c.al, c.dl) {
            (0, _) => {
                let te = if v.tgt_root == [0; 32] { 0 } else { v.tgt_epoch };
                let mut changed = false;
                for k in keys {
                    if self.marks.contains_key(k) {
                        continue;
                    }
                    match self.latest.get(k) {
                        Some((_, _, e)) if *e >= te => {}
                        _ => {
                            self.latest.insert(*k, (v.slot, v.head, te));
                            changed = true;
                        }
                    }
                }
                if changed { Outcome::Applied } else { Outcome::Ignored }
            }
            (1, _) | (3, _) => Outcome::Wait,
            (_, 0) => Outcome::Rejected(Reject::TargetEpoch),
            (_, 1) => Outcome::Rejected(Reject::TargetAfterVote),
            (_, 2) => Outcome::Rejected(Reject::TargetNotAncestor),
            _ => Outcome::Rejected(Reject::VoteSlotNotPast),
        };
        (out, c)
    }

    /// `prune_with(finalized_root)` (0x102c27730, FINALITY 15.10.4, 15.10.5 and 15.10.8 pin 3), run whenever the finalized
    /// checkpoint moves. Keep rule [BIN, predicate closure 0x102c37160]: [`prune_keep`] on every block of the tree, with the
    /// tree's current root and the ancestor path of the finalized root; what the predicate leaves unreachable from the
    /// finalized root is then removed [INF, ExtractIf/Topo rebuild], so the tree ends as the finalized root's subtree.
    /// `Store+0x238/+0x260` are re-derived from the kept blocks and the marks are rebuilt: every tag-1 or tag-3 mark becomes
    /// the absorbing tag-1 mark (payload kept), a tag-0 mark survives only while its block root is kept, the rest is
    /// dropped. Votes stay in the latest-message map. Tag 2 does not exist. **The weight map is never touched** (pin 3: no
    /// store to `Store+0x00` or `+0x40`): only event 6 replaces it, and the clock and block arms invalidate it (14.8).
    pub fn prune_with(&mut self, finalized_root: B32) {
        if !self.blocks.contains_key(&finalized_root) {
            return;
        }
        // The retained root = the root of the tree (the one block whose parent is not in it); the ancestor set = the path
        // from the finalized root up to it. [INF: the argument of `ancestors_at` and the identity of "root" in the closure
        // were read as these; any other reading would drop the finalized root's own children, which 15.10.4 keeps.] A prune
        // to the root itself changes nothing in the tree (the binary only calls it when the finalized root changed).
        let tree_root = self.blocks.iter().filter(|(_, i)| !self.blocks.contains_key(&i.parent)).map(|(r, i)| (i.slot, *r)).min().map(|x| x.1);
        let mut ancestors: HashSet<B32> = HashSet::new();
        let mut cur = finalized_root;
        while let Some(i) = self.blocks.get(&cur) {
            if !ancestors.insert(cur) {
                break;
            }
            cur = i.parent;
        }
        let mut keep: HashSet<B32> = HashSet::new();
        if tree_root == Some(finalized_root) {
            keep.extend(self.blocks.keys().copied());
        } else {
            let root = tree_root.unwrap_or([0; 32]);
            let kept_by_predicate: HashSet<B32> = self.blocks.iter().filter(|(r, i)| prune_keep(&i.parent, &root, r, &ancestors)).map(|(r, _)| *r).collect();
            let mut stack = vec![finalized_root];
            while let Some(r) = stack.pop() {
                if kept_by_predicate.contains(&r) && keep.insert(r) {
                    stack.extend(self.children.get(&r).into_iter().flatten().copied());
                }
            }
        }
        self.blocks.retain(|r, _| keep.contains(r));
        self.children.retain(|r, _| keep.contains(r));
        let mut ordered: Vec<(u64, B32)> = self.blocks.iter().map(|(r, i)| (i.slot, *r)).collect();
        ordered.sort();
        let (mut uj, mut uf) = (self.anchor, self.anchor);
        for (_, r) in &ordered {
            let i = &self.blocks[r];
            if i.unrealized.epoch > uj.epoch {
                uj = i.unrealized;
            }
            if i.unrealized_finalized.epoch > uf.epoch {
                uf = i.unrealized_finalized;
            }
        }
        (self.unreal_justified, self.unreal_finalized) = (uj, uf);
        let old = std::mem::take(&mut self.marks);
        for (k, set) in old {
            let mut out: BTreeSet<Mark> = BTreeSet::new();
            let tag1 = set.iter().find_map(|m| match m {
                Mark::Pruned(x) | Mark::Window(x) => Some(*x),
                _ => None,
            });
            if let Some(x) = tag1 {
                out.insert(Mark::Pruned(x));
            } else {
                out.extend(set.iter().filter(|m| matches!(m, Mark::Block(r) if keep.contains(r))).copied());
            }
            if !out.is_empty() {
                self.marks.insert(k, out);
            }
        }
    }

    /// `own_weights` (13.1.3): head root -> summed weight; skips marked keys, keys without a weight entry and votes
    /// whose head is not in the tree.
    fn own_weights(&self, w: &WeightMap) -> HashMap<B32, u128> {
        let mut m: HashMap<B32, u128> = HashMap::new();
        for (k, (_, head, _)) in &self.latest {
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

    /// Per-leaf viability (13.1.2 corrected by 15.9 item 2, Ethereum `filter_block_tree`) [BIN]. A block of the current or
    /// a later epoch uses BlockInfo +0x30 (the REALIZED justified checkpoint), an older block +0x80 (the UNREALIZED one,
    /// the pull-up); viable iff store justified epoch is 0, or the checkpoint epoch equals it, or checkpoint epoch + 2 >=
    /// current epoch.
    fn leaf_viable(&self, r: &B32) -> bool {
        let Some(i) = self.blocks.get(r) else { return false };
        let spe = self.p.slots_per_epoch;
        let bj = if i.slot / spe >= self.cur_epoch() { i.justified } else { i.unrealized };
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

/// Parking limit of `Choice::offer`: `len < 0x400` appends, at 1,024 the vote is dropped and a saturating counter
/// (`Choice+0x110`) is bumped (FINALITY 15.10.3 [BIN]).
pub use super::fc_gates::HOLD_LIMIT;

/// One parked vote (`Choice+0x368..0x378`, 0xb8-byte entry): the keys, the vote and the `dl` detail byte.
#[derive(Clone, Debug)]
pub struct Held {
    pub keys: Vec<B32>,
    pub vote: VoteMsg,
    pub detail: u8,
}

/// The engine's wrapper of the store (`Choice`, FINALITY 15.10.3): `Choice::offer` keeps only the votes the store parks
/// (`al == 3`: gossip votes of an unknown block, `dl` 0, or of the current/a later slot, `dl` 1), in arrival order, at
/// most [`HOLD_LIMIT`]; every other result (applied, ignored, dropped, block-borne) is not kept.
pub struct Choice {
    pub store: Store,
    held: Vec<Held>,
    dropped: u64,
    /// `Choice+0x3e0`: the store slot seen by the last re-offer.
    slot: u64,
}

impl Choice {
    pub fn new(store: Store) -> Choice {
        let slot = store.cur_slot();
        Choice { store, held: Vec::new(), dropped: 0, slot }
    }
    pub fn held(&self) -> &[Held] {
        &self.held
    }
    /// Votes dropped because the buffer was full (`Choice+0x110`, saturating).
    pub fn dropped(&self) -> u64 {
        self.dropped
    }
    /// Event 2 through `Choice::offer`.
    pub fn offer(&mut self, keys: &[B32], vote: &VoteMsg, from_block: bool) -> (Outcome, VoteClass) {
        let (out, c) = self.store.offer_vote(keys, vote, from_block);
        match super::fc_gates::hold_action(c.al, self.held.len()) {
            HoldAction::Hold => self.held.push(Held { keys: keys.to_vec(), vote: *vote, detail: c.dl }),
            HoldAction::Overflow => self.dropped = self.dropped.saturating_add(1),
            HoldAction::Drop => {}
        }
        (out, c)
    }
    /// Any other event goes straight to the store; a vote goes through [`Choice::offer`] as a gossip vote.
    pub fn step(&mut self, ev: Event) -> Outcome {
        match ev {
            Event::Vote { keys, vote, from_block } => self.offer(&keys, &vote, from_block).0,
            other => self.store.apply(other),
        }
    }
    /// The re-offer of `Core::steps` (FINALITY 15.10.3, 15.10.8 pin 2 [BIN]): when the store's slot differs from
    /// `Choice+0x3e0` the field is updated and the whole held vector is taken. The `Iterator::partition` (0x102b600f0) has
    /// **no predicate**: every held vote goes to the first list and the second list (written back as the held vector) is
    /// always empty. Each vote is offered again through [`Choice::offer`], one by one in arrival order, and `offer` parks
    /// again whatever still returns al 3 (so `Store::vote` does the filtering, and the cap of 1,024 and the overflow
    /// counter apply anew). A vote that now classifies as dropped (e.g. its target epoch is no longer current) leaves.
    pub fn reoffer(&mut self) -> Vec<(Outcome, VoteClass)> {
        let now = self.store.cur_slot();
        if now == self.slot {
            return Vec::new();
        }
        self.slot = now;
        let held = std::mem::take(&mut self.held);
        held.iter().map(|h| self.offer(&h.keys, &h.vote, false)).collect()
    }
}

/// The six calls of `Core::steps`, in call order (FINALITY 15.10.6). The event-6 queue (`Core+0xea0`) is FIFO and de-duplicated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    /// (1) `Choice::step(event 0, now)` and `Choice::take`.
    Tick,
    /// (2) re-offer of the held votes, only when the store's slot changed.
    HeldVotes,
    /// (3) `Choice::window` (events 4) when `ScheduleClock::window_first_day` changed.
    Window,
    /// (4) `Core::follow`: the Finalization results fill the event-6 queue.
    Follow,
    /// (5) the block round `Core::work`: events 1 for the queued blocks, then events 2 for the votes.
    BlockRound,
    /// (6) the event-6 loop: the queue is drained front to back.
    WeightQueue,
}

/// A vote of the block round: carried by a block (`from_block`, the `f` flag) or from the gossip inbox.
#[derive(Clone, Debug)]
pub struct VoteIn {
    pub keys: Vec<B32>,
    pub vote: VoteMsg,
    pub from_block: bool,
}

/// Inputs of one `Core::steps` call.
#[derive(Clone, Debug, Default)]
pub struct StepIn {
    pub now_ms: u64,
    /// Hold items of events 4, present only when the window's first day changed.
    pub window: Vec<(Vec<B32>, u64)>,
    /// Checkpoints of the Finalization results `Core::follow` reads (every checkpoint of the vector).
    pub follow: Vec<Checkpoint>,
    pub blocks: Vec<NewBlock>,
    pub votes: Vec<VoteIn>,
}

/// What a `Core::steps` call did.
#[derive(Clone, Debug, Default)]
pub struct StepOut {
    /// The phases that ran, in order.
    pub phases: Vec<Phase>,
    pub reoffered: Vec<(Outcome, VoteClass)>,
    pub blocks: Vec<Outcome>,
    pub votes: Vec<Outcome>,
    pub weights: Vec<Outcome>,
}

/// Core of the engine as far as fork choice goes (`Core::steps`, FINALITY 15.10.6): one pass runs (1) tick, (2) held
/// votes, (3) window, (4) follow, (5) block round, (6) event-6 queue, in this order. A refusal (`Core::refuse`,
/// 0x102af7960) only records itself: a saturating counter (`Core+0x1288`) and a ring of 16 records, oldest dropped.
pub struct Core {
    pub choice: Choice,
    queue: VecDeque<Checkpoint>,
    refused_total: u64,
    refusals: VecDeque<RefusalRecord>,
}

pub const REFUSAL_RING: usize = 16;

impl Core {
    pub fn new(store: Store) -> Core {
        Core { choice: Choice::new(store), queue: VecDeque::new(), refused_total: 0, refusals: VecDeque::new() }
    }
    pub fn store(&self) -> &Store {
        &self.choice.store
    }
    pub fn queue_len(&self) -> usize {
        self.queue.len()
    }
    pub fn refused_total(&self) -> u64 {
        self.refused_total
    }
    pub fn refusals(&self) -> &VecDeque<RefusalRecord> {
        &self.refusals
    }
    fn refuse(&mut self) {
        if let Some(r) = self.choice.store.take_refusal() {
            self.refused_total = self.refused_total.saturating_add(1);
            if self.refusals.len() == REFUSAL_RING {
                self.refusals.pop_front();
            }
            self.refusals.push_back(r);
        }
    }
    /// `Core::follow` (0x102af4b20, FINALITY 15.10.8 pin 7 [BIN]): the **only** code that fills the event-6 queue
    /// (`Core+0xea0`), from the checkpoints of the Finalization results, FIFO and de-duplicated. A tick (event 0), even one
    /// that moves the justified checkpoint at an epoch boundary, never enqueues anything; `Core::steps` otherwise only
    /// drains the queue (step 6).
    fn follow(&mut self, checkpoints: Vec<Checkpoint>) {
        for c in checkpoints {
            if !self.queue.contains(&c) {
                self.queue.push_back(c);
            }
        }
    }
    /// One `Core::steps` pass. `build` makes the event-6 weight map of a queued checkpoint (14.7).
    pub fn steps(&mut self, inp: StepIn, build: &dyn Fn(&Checkpoint) -> WeightMap) -> StepOut {
        let mut out = StepOut::default();
        // (1) tick
        self.choice.step(Event::Tick { now_ms: inp.now_ms });
        out.phases.push(Phase::Tick);
        // (2) held votes, when the slot changed
        out.reoffered = self.choice.reoffer();
        out.phases.push(Phase::HeldVotes);
        // (3) window
        for (keys, x) in inp.window {
            self.choice.step(Event::Window { keys, x });
        }
        out.phases.push(Phase::Window);
        // (4) follow: the only producer of the event-6 queue
        self.follow(inp.follow);
        out.phases.push(Phase::Follow);
        // (5) block round: events 1, then events 2
        for b in inp.blocks {
            let o = self.choice.step(Event::Block(Box::new(b)));
            self.refuse();
            out.blocks.push(o);
        }
        for v in inp.votes {
            out.votes.push(self.choice.offer(&v.keys, &v.vote, v.from_block).0);
        }
        out.phases.push(Phase::BlockRound);
        // (6) event-6 queue
        while let Some(c) = self.queue.pop_front() {
            out.weights.push(self.choice.step(Event::Weights(build(&c))));
        }
        out.phases.push(Phase::WeightQueue);
        out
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
        NewBlock { root: id(root), parent: id(parent), slot, backup: false, arrival_ms: 0, justified: cp(0, 1), finalized: cp(0, 1), unrealized_justified: cp(0, 1), unrealized_finalized: cp(0, 1), evidence: vec![] }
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
        st.apply(Event::Tick { now_ms: p.slot_start_ms(1) });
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
        assert_eq!(Store::new(Params::default(), [0; 32], 0).err(), Some(Reject::ZeroBlockRoot));
    }

    /// FINALITY 15.10.3 (0,0): per key, the stored message is replaced only by a vote of a strictly greater TARGET EPOCH
    /// (a later slot of the same epoch does not move it; first seen wins within an epoch).
    #[test]
    fn latest_vote_strictly_by_target_epoch_first_seen_wins() {
        let mut st = store_at(20, &[(10, 5), (11, 1)]); // epoch 2
        st.apply(Event::Block(Box::new(blk(2, 1, 1))));
        st.apply(Event::Block(Box::new(blk(3, 1, 1))));
        let k = vec![id(10)];
        let v = |slot, head: u8, e| VoteMsg { slot, head: id(head), tgt_epoch: e, tgt_root: id(head) };
        assert_eq!(st.apply(Event::Vote { keys: k.clone(), vote: v(10, 2, 1), from_block: false }), Outcome::Applied);
        assert_eq!(st.head(), id(2));
        // same epoch, other head, even a later slot: ignored
        assert_eq!(st.apply(Event::Vote { keys: k.clone(), vote: v(12, 3, 1), from_block: false }), Outcome::Ignored);
        assert_eq!(st.head(), id(2));
        // greater target epoch moves the weight
        assert_eq!(st.apply(Event::Vote { keys: k.clone(), vote: v(17, 3, 2), from_block: false }), Outcome::Applied);
        assert_eq!(st.head(), id(3));
        assert_eq!(st.latest_vote(&id(10)), Some((17, id(3))));
        // older epoch ignored
        assert_eq!(st.apply(Event::Vote { keys: k, vote: v(18, 2, 1), from_block: false }), Outcome::Ignored);
        assert_eq!(st.head(), id(3));
    }

    /// FINALITY 15.10.3: every `Store::vote` result `(al, dl)`, in the order of the checks.
    #[test]
    fn vote_result_table() {
        let mut st = store_at(20, &[(10, 5)]); // current epoch 2, slot 20
        st.apply(Event::Block(Box::new(blk(2, 1, 3))));
        let k = vec![id(10)];
        let vm = |slot, head: u8, e, root: u8| VoteMsg { slot, head: id(head), tgt_epoch: e, tgt_root: id(root) };
        let c = |st: &Store, m: VoteMsg, f| st.classify_vote(&m, f);
        let r = |al, dl| VoteClass { al, dl };
        // (2,0): target epoch 0 is current-2: gossip is dropped, a block-borne vote passes the epoch test
        assert_eq!(c(&st, vm(4, 2, 0, 1), false), r(2, 0));
        assert_eq!(c(&st, vm(4, 2, 0, 1), true), r(0, 0));
        assert_eq!(st.apply(Event::Vote { keys: k.clone(), vote: vm(4, 2, 0, 1), from_block: false }), Outcome::Rejected(Reject::TargetEpoch));
        // unknown head or unknown target: gossip (3,0) parks, block-borne (1,0)
        assert_eq!(c(&st, vm(19, 9, 2, 1), false), r(3, 0));
        assert_eq!(c(&st, vm(19, 9, 2, 1), true), r(1, 0));
        assert_eq!(c(&st, vm(19, 2, 2, 9), false), r(3, 0));
        assert_eq!(st.apply(Event::Vote { keys: k.clone(), vote: vm(19, 9, 2, 1), from_block: false }), Outcome::Wait);
        // (2,1): the target block's slot (3) is above the vote slot
        assert_eq!(c(&st, vm(2, 2, 2, 2), false), r(2, 1));
        assert_eq!(st.apply(Event::Vote { keys: k.clone(), vote: vm(2, 2, 2, 2), from_block: false }), Outcome::Rejected(Reject::TargetAfterVote));
        // (2,2): the target (anchor) is not the head's ancestor at the first slot of epoch 2
        assert_eq!(c(&st, vm(19, 2, 2, 1), false), r(2, 2));
        assert_eq!(st.apply(Event::Vote { keys: k.clone(), vote: vm(19, 2, 2, 1), from_block: true }), Outcome::Rejected(Reject::TargetNotAncestor));
        // a vote of the current slot: gossip (3,1) parks, block-borne (2,3) is dropped
        assert_eq!(c(&st, vm(20, 2, 2, 2), false), r(3, 1));
        assert_eq!(c(&st, vm(20, 2, 2, 2), true), r(2, 3));
        assert_eq!(st.apply(Event::Vote { keys: k.clone(), vote: vm(20, 2, 2, 2), from_block: true }), Outcome::Rejected(Reject::VoteSlotNotPast));
        assert_eq!(st.apply(Event::Vote { keys: k.clone(), vote: vm(20, 2, 2, 2), from_block: false }), Outcome::Wait);
        // (0,0)
        assert_eq!(c(&st, vm(19, 2, 2, 2), false), r(0, 0));
        // epoch current-1 is fine for gossip
        let mut st2 = store_at(10, &[(10, 5)]); // epoch 1
        st2.apply(Event::Block(Box::new(blk(2, 1, 3))));
        assert_eq!(st2.apply(Event::Vote { keys: k, vote: vote(9, 2, 0), from_block: false }), Outcome::Applied);
        // a zero target root means epoch 0 and the store's justified root
        let z = VoteMsg { slot: 9, head: id(2), tgt_epoch: 7, tgt_root: [0; 32] };
        assert_eq!(st2.classify_vote(&z, false), r(0, 0)); // anchor = justified, ancestor at slot 0
    }

    #[test]
    fn tie_goes_to_the_greater_root_and_subtrees_sum() {
        let mut st = store_at(5, &[(10, 5), (11, 5), (12, 1)]);
        st.apply(Event::Block(Box::new(blk(2, 1, 1))));
        st.apply(Event::Block(Box::new(blk(9, 1, 1))));
        assert_eq!(st.head(), id(9)); // 0 : 0, greater root
        st.apply(Event::Vote { keys: vec![id(10)], vote: vote(2, 2, 0), from_block: false });
        assert_eq!(st.head(), id(2));
        st.apply(Event::Vote { keys: vec![id(11)], vote: vote(2, 9, 0), from_block: false });
        assert_eq!(st.head(), id(9)); // 5 : 5 tie
        // a descendant's weight counts for its ancestor
        st.apply(Event::Block(Box::new(blk(3, 2, 2))));
        st.apply(Event::Vote { keys: vec![id(12)], vote: vote(3, 3, 0), from_block: false });
        assert_eq!(st.head(), id(3)); // subtree(2) = 5 + 1 beats 5
    }

    #[test]
    fn marked_key_counts_for_nobody_and_total_is_unchanged() {
        let mut st = store_at(5, &[(10, 5), (11, 4)]);
        st.apply(Event::Block(Box::new(blk(2, 1, 1))));
        st.apply(Event::Block(Box::new(blk(3, 1, 1))));
        st.apply(Event::Vote { keys: vec![id(10)], vote: vote(2, 2, 0), from_block: false });
        st.apply(Event::Vote { keys: vec![id(11)], vote: vote(2, 3, 0), from_block: false });
        assert_eq!(st.head(), id(2));
        st.apply(Event::Window { keys: vec![id(10)], x: 7 });
        assert_eq!(st.head(), id(3));
        assert!(st.marks_of(&id(10)).is_some());
        // marked keys' later votes are skipped
        assert_eq!(st.apply(Event::Vote { keys: vec![id(10)], vote: vote(3, 2, 0), from_block: false }), Outcome::Ignored);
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
        // window 0..=16999 ms [BIN 15.9 item 3]: 16999 gets the boost, 17000 none; arrival before the slot start is clamped to 0
        let mut st = mk();
        st.apply(Event::Block(Box::new(at(9, 1, 5, 16_999, false))));
        assert_eq!(st.boost_root(), Some(id(9)));
        let mut st = mk();
        st.apply(Event::Block(Box::new(at(9, 1, 5, 17_000, false))));
        assert_eq!(st.boost_root(), None);
        let mut st = mk();
        st.apply(Event::Block(Box::new(NewBlock { arrival_ms: 0, ..blk(9, 1, 5) })));
        assert_eq!(st.boost_root(), Some(id(9)));
        // backup: 14499 none, 14500 yes, 16999 yes, 17000 none (upper edge shared with the primary)
        let mut st = mk();
        st.apply(Event::Block(Box::new(at(2, 1, 5, 14_499, true))));
        assert_eq!(st.boost_root(), None);
        st.apply(Event::Block(Box::new(at(3, 1, 5, 16_999, true))));
        assert_eq!(st.boost_root(), Some(id(3)));
        let mut st = mk();
        st.apply(Event::Block(Box::new(at(2, 1, 5, 17_000, true))));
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
            assert_eq!(st.apply(Event::Vote { keys: vec![id(10)], vote: v(3), from_block: false }), Outcome::Applied);
            assert_eq!(st.apply(Event::Vote { keys: vec![id(11)], vote: v(4), from_block: false }), Outcome::Applied);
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


    /// FINALITY 15.9 item 2: `unrealized_*` of a past-epoch block is applied at once (pull-up, call ii), that of a block
    /// of the current epoch only at the next epoch tick (call iii), through the store's best unrealized pair.
    #[test]
    fn pull_up_past_block_at_add_current_block_at_tick() {
        let p = Params::default();
        // past block: epoch(slot 8) = 1 < current epoch 10; realized stays 0, unrealized is epoch 1
        let mut st = Store::new(p, id(1), 0).unwrap();
        st.apply(Event::Tick { now_ms: p.slot_start_ms(80) });
        let mut b = blk(2, 1, 8);
        b.unrealized_justified = cp(1, 2);
        st.apply(Event::Block(Box::new(b)));
        assert_eq!(st.justified(), cp(1, 2));
        // current-epoch block: the unrealized pair is only remembered ...
        let mut st = Store::new(p, id(1), 0).unwrap();
        st.apply(Event::Tick { now_ms: p.slot_start_ms(20) }); // epoch 2
        st.apply(Event::Block(Box::new(blk(3, 1, 8))));
        let mut b = blk(4, 3, 17); // epoch 2 = current epoch
        b.unrealized_justified = cp(1, 3);
        b.unrealized_finalized = cp(1, 3);
        st.apply(Event::Block(Box::new(b)));
        assert_eq!(st.justified(), cp(0, 1));
        assert_eq!(st.unrealized(), (cp(1, 3), cp(1, 3)));
        // ... a tick inside the epoch changes nothing ...
        st.apply(Event::Tick { now_ms: p.slot_start_ms(23) });
        assert_eq!((st.justified(), st.finalized()), (cp(0, 1), cp(0, 1)));
        // ... and the tick that crosses the boundary applies it
        st.apply(Event::Tick { now_ms: p.slot_start_ms(24) });
        assert_eq!((st.justified(), st.finalized()), (cp(1, 3), cp(1, 3)));
    }

    /// Only a strictly greater epoch replaces the store's checkpoints; the candidate is installed as given (not through
    /// `best_justified`); a candidate that is unknown or not on the finalized chain is refused; all-zero = anchor.
    #[test]
    fn update_is_strict_and_installs_the_candidate() {
        let p = Params::default();
        let mut st = Store::new(p, id(1), 0).unwrap();
        st.apply(Event::Tick { now_ms: p.slot_start_ms(60) }); // epoch 7
        st.apply(Event::Block(Box::new(blk(2, 1, 8))));
        let mut b = blk(3, 2, 16);
        b.justified = cp(2, 3); // a descendant that has a better realized checkpoint
        st.apply(Event::Block(Box::new(b)));
        assert_eq!(st.justified(), cp(2, 3));
        // same epoch, other root: not replaced
        st.update(cp(2, 2), cp(0, 1));
        assert_eq!(st.justified(), cp(2, 3));
        // a lower epoch candidate is ignored; a unknown root is ignored
        st.update(cp(1, 2), cp(0, 1));
        st.update(cp(5, 99), cp(0, 1));
        assert_eq!(st.justified(), cp(2, 3));
        // the candidate is installed as given: cp(4, 4) is block 4's own checkpoint although block 5 below carries (6, 5)
        let mut b4 = blk(4, 3, 24);
        b4.justified = cp(2, 3);
        st.apply(Event::Block(Box::new(b4)));
        let mut b5 = blk(5, 4, 32);
        b5.justified = cp(2, 3);
        st.apply(Event::Block(Box::new(b5)));
        st.update(cp(4, 4), cp(0, 1));
        assert_eq!(st.justified(), cp(4, 4));
        // finalized: strictly greater only, block must be known; the all-zero candidate means (0, anchor) and changes nothing
        st.update(cp(0, 1), cp(1, 2));
        assert_eq!(st.finalized(), cp(1, 2));
        st.update(cp(0, 1), cp(1, 3));
        assert_eq!(st.finalized(), cp(1, 2));
        st.update(Checkpoint { epoch: 0, root: [0; 32] }, Checkpoint { epoch: 0, root: [0; 32] });
        assert_eq!((st.justified(), st.finalized()), (cp(4, 4), cp(1, 2)));
        // the finalized move pruned everything off the finalized root's subtree: a block hanging from the old anchor is
        // refused (code 1, its parent is gone), and a candidate naming a block that is not in the tree is ignored
        let mut side = blk(6, 1, 3);
        side.justified = cp(0, 1);
        assert_eq!(st.apply(Event::Block(Box::new(side))), Outcome::Rejected(Reject::Refused(Refusal::UnknownParent)));
        st.update(cp(6, 6), cp(0, 1));
        assert_eq!(st.justified(), cp(4, 4));
    }

    /// Finalizing past the justified checkpoint's branch recomputes the justified checkpoint with `best_justified`.
    #[test]
    fn finalized_off_the_justified_branch_recomputes_justified() {
        let p = Params::default();
        let mut st = Store::new(p, id(1), 0).unwrap();
        st.apply(Event::Tick { now_ms: p.slot_start_ms(80) }); // epoch 10
        st.apply(Event::Block(Box::new(blk(2, 1, 8))));
        st.apply(Event::Block(Box::new(blk(3, 1, 9))));
        let mut b = blk(4, 3, 17);
        b.justified = cp(2, 3);
        st.apply(Event::Block(Box::new(b)));
        assert_eq!(st.justified(), cp(2, 3));
        // finalize block 2 (epoch 1): block 3 no longer descends from it, so justified := best_justified(finalized)
        st.update(cp(0, 1), cp(1, 2));
        assert_eq!(st.finalized(), cp(1, 2));
        assert_eq!(st.justified(), cp(1, 2));
    }

    /// `best_justified`: a descendant's REALIZED checkpoint always counts, its UNREALIZED one only for a block of a past epoch.
    #[test]
    fn best_justified_realized_always_unrealized_for_past_epochs() {
        let p = Params::default();
        let mut st = Store::new(p, id(1), 0).unwrap();
        st.apply(Event::Tick { now_ms: p.slot_start_ms(20) }); // epoch 2
        st.apply(Event::Block(Box::new(blk(2, 1, 1))));
        let mut past = blk(3, 2, 2); // epoch 0 < 2: unrealized counts
        past.unrealized_justified = cp(1, 2);
        st.apply(Event::Block(Box::new(past)));
        let mut now = blk(4, 2, 17); // epoch 2: only realized counts, unrealized does not
        now.unrealized_justified = cp(2, 4);
        st.apply(Event::Block(Box::new(now)));
        let mut real = blk(5, 2, 18);
        real.justified = cp(1, 5);
        st.apply(Event::Block(Box::new(real)));
        let best = st.best_justified(cp(0, 1));
        assert_eq!(best, cp(1, 5)); // (1, 0x05..) beats (1, 0x02..) by root bytes; (2, 4) from the current epoch is not used
    }

    /// FINALITY 15.9 item 2: viability reads +0x30 (realized) for a block of the current epoch and +0x80 (unrealized) for older ones.
    #[test]
    fn viability_uses_realized_for_current_epoch_and_unrealized_for_older() {
        let p = Params::default();
        // leaves: (root, slot, realized justified epoch, unrealized justified epoch, voting key)
        let head_of = |leaves: &[(u8, u64, u64, u64, Option<u8>)]| {
            let mut st = Store::new(p, id(1), 0).unwrap();
            st.apply(Event::Tick { now_ms: p.slot_start_ms(82) }); // epoch 10
            let mut j = blk(2, 1, 40);
            j.justified = cp(5, 2);
            j.unrealized_justified = cp(5, 2);
            st.apply(Event::Block(Box::new(j)));
            assert_eq!(st.justified(), cp(5, 2));
            let keys: Vec<(u8, u64)> = (10..14).map(|k| (k, 10)).collect();
            assert_eq!(st.apply(Event::Weights(wm(5, &keys))), Outcome::Applied);
            let cpe = |e: u64| if e == 5 { cp(5, 2) } else { cp(0, 1) };
            for (r, slot, rj, uj, _) in leaves {
                let mut b = blk(*r, 2, *slot);
                b.justified = cpe(*rj);
                b.unrealized_justified = cpe(*uj);
                st.apply(Event::Block(Box::new(b)));
            }
            assert_eq!(st.justified(), cp(5, 2));
            for (r, slot, _, _, v) in leaves {
                if let Some(k) = v {
                    let vm = VoteMsg { slot: 81, head: id(*r), tgt_epoch: 10, tgt_root: id(*r) };
                    let _ = slot;
                    assert_eq!(st.apply(Event::Vote { keys: vec![id(*k)], vote: vm, from_block: false }), Outcome::Applied);
                }
            }
            st.head()
        };
        // current-epoch leaf 5 (slot 80): realized 5 is viable. Old leaf 6 (slot 42): realized 5 does not count, unrealized 0 -> not viable although it holds the vote.
        assert_eq!(head_of(&[(5, 80, 5, 0, None), (6, 42, 5, 0, Some(10))]), id(5));
        // current-epoch leaf 5: realized 0 is not viable although unrealized is 5. Old leaf 7 (slot 43): unrealized 5 is viable (pull-up).
        assert_eq!(head_of(&[(5, 80, 0, 5, Some(10)), (7, 43, 0, 5, None)]), id(7));
    }

    #[test]
    fn determinism_same_events_same_head() {
        let run = || {
            let mut st = store_at(5, &[(10, 5), (11, 5), (12, 3)]);
            for (r, par, s) in [(2u8, 1u8, 1u64), (3, 1, 2), (4, 2, 3)] {
                st.apply(Event::Block(Box::new(blk(r, par, s))));
            }
            st.apply(Event::Vote { keys: vec![id(10), id(12)], vote: vote(3, 4, 0), from_block: false });
            st.apply(Event::Vote { keys: vec![id(11)], vote: vote(3, 3, 0), from_block: false });
            st.head()
        };
        assert_eq!(run(), run());
        assert_eq!(run(), id(4));
    }

    // ---- FINALITY 15.10 (pass 6) ----------------------------------------------------------------------------------

    fn tick(st: &mut Store, slot: u64) {
        st.apply(Event::Tick { now_ms: Params::default().slot_start_ms(slot) });
    }
    fn start_rec(release: u8, floor: u64, pre: &[u8]) -> StartRecord {
        StartRecord { release_root: id(release), word4: 0, floor_slot: floor, pre_floor: pre.iter().map(|b| id(*b)).collect() }
    }

    /// 15.10.1: the start record is accepted once, only while the tree holds at most one block; else an Error effect and
    /// no change.
    #[test]
    fn start_record_gate_accepts_once_and_only_on_a_tree_of_at_most_one_block() {
        let p = Params::default();
        let mut st = Store::new(p, id(1), 0).unwrap();
        assert!(!st.start_installed());
        assert_eq!(st.apply(Event::Start(Box::new(start_rec(1, 0, &[])))), Outcome::Applied);
        assert!(st.start_installed());
        // a second record is an error, not a silent ignore; the first one is kept
        assert_eq!(st.apply(Event::Start(Box::new(start_rec(2, 9, &[])))), Outcome::Rejected(Reject::ReleaseAfterBlocks));
        assert_eq!(st.start.as_ref().unwrap().floor_slot, 0);
        // a record after a second block: error, nothing installed
        let mut st = Store::new(p, id(1), 0).unwrap();
        tick(&mut st, 3);
        assert_eq!(st.apply(Event::Block(Box::new(blk(2, 1, 1)))), Outcome::Applied);
        assert_eq!(st.block_count(), 2);
        assert_eq!(st.apply(Event::Start(Box::new(start_rec(1, 0, &[])))), Outcome::Rejected(Reject::ReleaseAfterBlocks));
        assert!(!st.start_installed());
    }

    /// 15.10.2: codes 1 to 3 and the zero-key Error, in the order of the checks; a refusal drops the block and leaves the
    /// tree untouched; `Store::refuse` records Refused{root, code}.
    #[test]
    fn block_gate_codes_one_to_three_and_zero_key() {
        let p = Params::default();
        let mut st = Store::new(p, id(1), 0).unwrap();
        tick(&mut st, 10);
        assert_eq!(st.apply(Event::Block(Box::new(blk(2, 1, 3)))), Outcome::Applied);
        assert_eq!(st.apply(Event::Block(Box::new(blk(3, 2, 5)))), Outcome::Applied);
        let n = st.block_count();
        let try_ = |st: &mut Store, b: NewBlock| (st.apply(Event::Block(Box::new(b))), st.take_refusal());
        // all-zero key: an Error effect, not a refusal
        let mut z = blk(9, 1, 4);
        z.parent = [0; 32];
        assert_eq!(try_(&mut st, z), (Outcome::Rejected(Reject::ZeroBlockRoot), None));
        // 1: key not in the tree (also wins over a future slot)
        let (o, r) = try_(&mut st, blk(9, 7, 4));
        assert_eq!(o, Outcome::Rejected(Reject::Refused(Refusal::UnknownParent)));
        assert_eq!(r, Some(RefusalRecord { root: id(9), code: Refusal::UnknownParent, fetch: None }));
        assert_eq!(try_(&mut st, blk(9, 7, 99)).0, Outcome::Rejected(Reject::Refused(Refusal::UnknownParent)));
        // 2: slot not above the key's slot (equal and below)
        assert_eq!(try_(&mut st, blk(9, 3, 5)).0, Outcome::Rejected(Reject::Refused(Refusal::SlotNotAfterParent)));
        assert_eq!(try_(&mut st, blk(9, 3, 4)).0, Outcome::Rejected(Reject::Refused(Refusal::SlotNotAfterParent)));
        // 3: slot above the store clock's slot (10); slot 10 itself passes
        assert_eq!(try_(&mut st, blk(9, 3, 11)).0, Outcome::Rejected(Reject::Refused(Refusal::FutureSlot)));
        assert_eq!(try_(&mut st, blk(9, 3, 10)).0, Outcome::Applied);
        assert_eq!(st.block_count(), n + 1); // only the accepted block entered the tree
        assert_eq!(Refusal::UnknownParent.code(), 1);
        assert_eq!([Refusal::SlotNotAfterParent, Refusal::FutureSlot, Refusal::NotOnFinalized, Refusal::StartRecord].map(Refusal::code), [2, 3, 4, 5]);
    }

    /// 15.10.2 code 4: the block's ancestor at the first slot of the finalized epoch must be the finalized root; the
    /// refusal carries the block's own finalized pair only when that pair is at least as new and has another root.
    #[test]
    fn block_gate_code_four_and_the_fetch_effect() {
        let p = Params::default();
        let mut st = Store::new(p, id(1), 0).unwrap();
        tick(&mut st, 20);
        st.apply(Event::Block(Box::new(blk(2, 1, 8))));
        st.apply(Event::Block(Box::new(blk(3, 1, 9))));
        st.finalized = cp(1, 2); // set directly: `update` would prune block 3 and the anchor away
        let mut b = blk(4, 3, 10);
        b.finalized = cp(1, 7);
        assert_eq!(st.apply(Event::Block(Box::new(b))), Outcome::Rejected(Reject::Refused(Refusal::NotOnFinalized)));
        assert_eq!(st.take_refusal(), Some(RefusalRecord { root: id(4), code: Refusal::NotOnFinalized, fetch: Some(cp(1, 7)) }));
        // an older finalized epoch of its own, or the same root: no fetch request
        let mut b = blk(5, 3, 10);
        b.finalized = cp(0, 1);
        st.apply(Event::Block(Box::new(b)));
        assert_eq!(st.take_refusal().unwrap().fetch, None);
        let mut b = blk(6, 1, 10); // a child of the old anchor is off the finalized chain too
        b.finalized = cp(1, 2);
        st.apply(Event::Block(Box::new(b)));
        assert_eq!(st.take_refusal(), Some(RefusalRecord { root: id(6), code: Refusal::NotOnFinalized, fetch: None }));
        // a block on the finalized chain passes
        assert_eq!(st.apply(Event::Block(Box::new(blk(7, 2, 10)))), Outcome::Applied);
        assert!(st.take_refusal().is_none());
    }

    /// 15.10.2 code 5: with a start record and a finalized block below the floor, a block below the floor needs its key in
    /// the pre-floor map, a block at or above it needs the release root as its ancestor at the floor; a finalized block at
    /// or above the floor (or floor 0) switches the test off.
    #[test]
    fn block_gate_code_five_start_record_floor() {
        let p = Params::default();
        let new = |anchor_slot: u64, floor: u64| {
            let mut st = Store::new(p, id(1), anchor_slot).unwrap();
            // a base block above slot 0 is the finalized block of its own epoch (pin 6: the gate's walk must not pass the root)
            st.finalized = cp(anchor_slot / p.slots_per_epoch, 1);
            st.justified = st.finalized;
            assert_eq!(st.apply(Event::Start(Box::new(start_rec(2, floor, &[1])))), Outcome::Applied);
            tick(&mut st, 40);
            st
        };
        let five = Outcome::Rejected(Reject::Refused(Refusal::StartRecord));
        let add = |st: &mut Store, r: u8, par: u8, slot: u64| st.apply(Event::Block(Box::new(blk(r, par, slot))));
        let mut st = new(0, 10); // the finalized block (the anchor, slot 0) is below the floor 10: the gate is on
        assert_eq!(add(&mut st, 2, 1, 8), Outcome::Applied); // below the floor, key 1 is in the map
        assert_eq!(add(&mut st, 5, 1, 9), Outcome::Applied);
        assert_eq!(add(&mut st, 6, 2, 9), five); // below the floor, key 2 is not in the map
        assert_eq!(add(&mut st, 7, 2, 12), Outcome::Applied); // above: the ancestor at slot 10 is block 2 = release root
        assert_eq!(add(&mut st, 8, 5, 12), five); // the ancestor at the floor is block 5, not the release root
        assert_eq!(add(&mut st, 9, 7, 13), Outcome::Applied); // a descendant keeps the ancestor
        assert_eq!(add(&mut st, 10, 2, 10), Outcome::Applied); // slot == floor: the key itself (block 2) is compared
        assert_eq!(add(&mut st, 11, 5, 10), five); // slot == floor, the key (block 5) is not the release root
        assert_eq!(st.take_refusal().unwrap().code, Refusal::StartRecord);
        // a finalized block at or above the floor (the base block at slot 16): no code 5
        let mut st = new(16, 10);
        st.start.as_mut().unwrap().pre_floor.clear();
        assert_eq!(add(&mut st, 6, 1, 17), Outcome::Applied);
        // floor 0 is never above the finalized slot
        let mut st = new(0, 0);
        st.start.as_mut().unwrap().pre_floor.clear();
        assert_eq!(add(&mut st, 6, 1, 9), Outcome::Applied);
        // floor above the finalized slot: on again, key 1 in the map passes, without it code 5
        let mut st = new(16, 30);
        assert_eq!(add(&mut st, 6, 1, 17), Outcome::Applied);
        let mut st = new(16, 30);
        st.start.as_mut().unwrap().pre_floor.clear();
        assert_eq!(add(&mut st, 6, 1, 17), five);
    }

    /// 15.10.3: only gossip votes with result al 3 are parked, in arrival order, at most 1,024; the 1,025th and later are
    /// dropped and counted; applied, ignored, dropped and block-borne results are never kept.
    #[test]
    fn choice_parks_only_al3_and_caps_at_1024() {
        let mut st = store_at(20, &[(10, 5)]);
        st.apply(Event::Block(Box::new(blk(2, 1, 3))));
        let mut ch = Choice::new(st);
        let k = vec![id(10)];
        let vm = |slot, head: u8, e, root: u8| VoteMsg { slot, head: id(head), tgt_epoch: e, tgt_root: id(root) };
        // applied (0,0), ignored, dropped (2,0)/(2,1)/(2,2) and block-borne (1,0)/(2,3): nothing is kept
        assert_eq!(ch.offer(&k, &vm(19, 2, 2, 2), false).0, Outcome::Applied);
        assert_eq!(ch.offer(&k, &vm(19, 2, 2, 2), false).0, Outcome::Ignored);
        assert_eq!(ch.offer(&k, &vm(4, 2, 0, 1), false).1, VoteClass { al: 2, dl: 0 });
        assert_eq!(ch.offer(&k, &vm(2, 2, 2, 2), false).1, VoteClass { al: 2, dl: 1 });
        assert_eq!(ch.offer(&k, &vm(19, 2, 2, 1), false).1, VoteClass { al: 2, dl: 2 });
        assert_eq!(ch.offer(&k, &vm(19, 9, 2, 1), true).1, VoteClass { al: 1, dl: 0 });
        assert_eq!(ch.offer(&k, &vm(20, 2, 2, 2), true).1, VoteClass { al: 2, dl: 3 });
        assert!(ch.held().is_empty());
        // gossip: unknown head (3,0) and a vote of the current slot (3,1) are kept in arrival order
        assert_eq!(ch.offer(&k, &vm(19, 9, 2, 1), false).1, VoteClass { al: 3, dl: 0 });
        assert_eq!(ch.offer(&k, &vm(20, 2, 2, 2), false).1, VoteClass { al: 3, dl: 1 });
        assert_eq!(ch.held().iter().map(|h| h.detail).collect::<Vec<_>>(), vec![0, 1]);
        // fill to the cap: exactly 0x400 are kept, the rest bump the counter
        for i in 0..1100u64 {
            ch.offer(&[id(11)], &vm(19 - (i % 3), 9, 2, 1), false);
        }
        assert_eq!(ch.held().len(), HOLD_LIMIT);
        assert_eq!(HOLD_LIMIT, 1024);
        assert_eq!(ch.dropped(), 2 + 1100 - 1024);
    }

    /// 15.10.3 / 15.10.8 pin 2: when the slot changes EVERY held vote is offered again, one by one in arrival order (the
    /// partition has no predicate); `offer` re-parks those that still return al 3, in the same order, and only the slot
    /// change triggers it.
    #[test]
    fn held_votes_are_reoffered_when_the_slot_changes() {
        let mut st = store_at(20, &[(10, 5), (11, 5), (12, 5)]);
        st.apply(Event::Block(Box::new(blk(2, 1, 3))));
        let mut ch = Choice::new(st);
        let vm = |slot, head: u8, root: u8| VoteMsg { slot, head: id(head), tgt_epoch: 2, tgt_root: id(root) };
        ch.offer(&[id(10)], &vm(19, 9, 9), false); // head and target unknown: dl 0
        ch.offer(&[id(11)], &vm(20, 2, 2), false); // current slot: dl 1
        ch.offer(&[id(12)], &vm(19, 8, 8), false); // dl 0, stays unknown
        assert_eq!(ch.held().iter().map(|h| h.detail).collect::<Vec<_>>(), vec![0, 1, 0]);
        // no slot change: nothing happens
        assert!(ch.reoffer().is_empty());
        assert_eq!(ch.held().len(), 3);
        // slot 21: all three are offered, in arrival order; the slot-20 vote applies, the other two park again in order
        tick(&mut ch.store, 21);
        let re = ch.reoffer();
        assert_eq!(re.iter().map(|x| (x.0, x.1.al)).collect::<Vec<_>>(), vec![(Outcome::Wait, 3), (Outcome::Applied, 0), (Outcome::Wait, 3)]);
        assert_eq!(ch.held().iter().map(|h| h.vote.head).collect::<Vec<_>>(), vec![id(9), id(8)]);
        assert_eq!(ch.store.latest_vote(&id(11)), Some((20, id(2))));
        // block 9 arrives: at the next slot change the vote applies and block 8's vote parks again
        assert_eq!(ch.step(Event::Block(Box::new(blk(9, 2, 4)))), Outcome::Applied);
        assert_eq!(ch.reoffer().len(), 0); // same slot: nothing yet
        tick(&mut ch.store, 22);
        let re = ch.reoffer();
        assert_eq!(re.iter().map(|x| x.0).collect::<Vec<_>>(), vec![Outcome::Applied, Outcome::Wait]);
        assert_eq!(ch.held().iter().map(|h| h.vote.head).collect::<Vec<_>>(), vec![id(8)]);
    }

    /// 15.10.8 pin 2: nothing filters a held vote but `Store::vote`: a vote that now classifies as dropped leaves, the
    /// cap of 1,024 applies to the re-parked list anew, and a vote of a slot that is still not past stays parked.
    #[test]
    fn reoffer_has_no_predicate_store_vote_decides() {
        let mut st = store_at(20, &[(10, 5)]);
        st.apply(Event::Block(Box::new(blk(2, 1, 3))));
        let mut ch = Choice::new(st);
        let unknown = VoteMsg { slot: 19, head: id(9), tgt_epoch: 2, tgt_root: id(9) };
        ch.offer(&[id(10)], &unknown, false);
        assert_eq!(ch.held().len(), 1);
        // two epochs later its target epoch is neither current nor previous: result (2, 0), the vote is gone
        tick(&mut ch.store, 33);
        assert_eq!(ch.reoffer().iter().map(|x| x.1).collect::<Vec<_>>(), vec![VoteClass { al: 2, dl: 0 }]);
        assert!(ch.held().is_empty());
        // a full buffer is re-offered whole and re-parks whole, in order; nothing is dropped by the re-offer itself
        let mut ch = Choice::new(store_at(20, &[(10, 5)]));
        for i in 0..HOLD_LIMIT as u64 {
            ch.offer(&[id(10)], &VoteMsg { slot: 19 - (i % 2), head: id(9), tgt_epoch: 2, tgt_root: id(9) }, false);
        }
        let before: Vec<_> = ch.held().iter().map(|h| h.vote.slot).collect();
        tick(&mut ch.store, 21);
        assert_eq!(ch.reoffer().len(), HOLD_LIMIT);
        assert_eq!(ch.held().iter().map(|h| h.vote.slot).collect::<Vec<_>>(), before);
        assert_eq!(ch.dropped(), 0);
    }

    /// 15.10.4 / 15.10.5: `prune_with` runs when the finalized checkpoint moves: it keeps the finalized root's subtree,
    /// turns every tag-1 or tag-3 mark into the absorbing tag-1 mark, keeps tag-0 marks of kept block roots and drops
    /// those of dropped ones; a tag-1 set refuses further inserts; votes survive.
    #[test]
    fn prune_with_converts_marks_to_tag_one() {
        let p = Params::default();
        let mut st = Store::new(p, id(1), 0).unwrap();
        tick(&mut st, 20);
        st.apply(Event::Weights(wm(0, &[(10, 5), (11, 5), (12, 5), (13, 1), (14, 5)])));
        st.apply(Event::Block(Box::new(blk(2, 1, 8))));
        let mut b3 = blk(3, 1, 9);
        b3.evidence = vec![vec![id(11), id(13)]]; // tag 0 with the root of a block that will be dropped
        st.apply(Event::Block(Box::new(b3)));
        let mut b4 = blk(4, 2, 10);
        b4.evidence = vec![vec![id(12)]]; // tag 0 with the root of a kept block
        st.apply(Event::Block(Box::new(b4)));
        st.apply(Event::Window { keys: vec![id(10), id(13)], x: 7 }); // tag 3
        assert_eq!(st.marks_of(&id(10)).unwrap().iter().copied().collect::<Vec<_>>(), vec![Mark::Window(7)]);
        assert_eq!(st.marks_of(&id(13)).unwrap().len(), 2); // Block(3) and Window(7)
        let v = VoteMsg { slot: 19, head: id(4), tgt_epoch: 1, tgt_root: id(2) };
        assert_eq!(st.apply(Event::Vote { keys: vec![id(14)], vote: v, from_block: false }), Outcome::Applied);
        assert_eq!(st.head(), id(4));
        // finalize block 2: the finalized move calls `prune_with`
        st.update(cp(0, 1), cp(1, 2));
        assert!(st.has_block(&id(2)) && st.has_block(&id(4)));
        assert!(!st.has_block(&id(3)) && !st.has_block(&id(1)));
        assert_eq!(st.marks_of(&id(10)).unwrap().iter().copied().collect::<Vec<_>>(), vec![Mark::Pruned(7)]); // tag 3 -> tag 1
        assert_eq!(st.marks_of(&id(13)).unwrap().iter().copied().collect::<Vec<_>>(), vec![Mark::Pruned(7)]); // tag 3 wins over tag 0
        assert_eq!(st.marks_of(&id(11)), None); // tag 0 of a dropped block root goes with it
        assert_eq!(st.marks_of(&id(12)).unwrap().iter().copied().collect::<Vec<_>>(), vec![Mark::Block(id(4))]); // kept
        // the justified checkpoint followed the finalized move, the old map is stale (tag 0), the vote survived the prune
        assert_eq!(st.justified(), cp(1, 2));
        assert!(!st.weights_installed());
        assert_eq!(st.head(), id(2));
        assert_eq!(st.latest_vote(&id(14)), Some((19, id(4))));
        st.apply(Event::Weights(wm(1, &[(10, 5), (11, 5), (12, 5), (13, 1), (14, 5)])));
        assert_eq!(st.head(), id(4));
        // tag 1 is absorbing: later inserts are refused; a tag-0 set still takes inserts
        st.apply(Event::Window { keys: vec![id(10)], x: 9 });
        assert_eq!(st.marks_of(&id(10)).unwrap().len(), 1);
        st.apply(Event::Window { keys: vec![id(12)], x: 9 });
        assert_eq!(st.marks_of(&id(12)).unwrap().len(), 2);
        // a second prune turns the remaining tag 3 into tag 1 as well (the tag-0 mark goes with it)
        st.prune_with(id(2));
        assert_eq!(st.marks_of(&id(12)).unwrap().iter().copied().collect::<Vec<_>>(), vec![Mark::Pruned(9)]);
        // pruning an unknown root changes nothing
        let n = st.block_count();
        st.prune_with(id(77));
        assert_eq!(st.block_count(), n);
    }

    /// 15.10.4: after a prune the unrealized pair is re-derived from the kept blocks only.
    #[test]
    fn prune_with_rederives_the_unrealized_pair() {
        let p = Params::default();
        let mut st = Store::new(p, id(1), 0).unwrap();
        tick(&mut st, 20); // epoch 2: blocks of slots 16..=18 are current-epoch blocks, their unrealized pair is only remembered
        st.apply(Event::Block(Box::new(blk(2, 1, 16))));
        let mut side = blk(3, 1, 17);
        side.unrealized_justified = cp(1, 3);
        side.unrealized_finalized = cp(1, 3);
        st.apply(Event::Block(Box::new(side)));
        let mut kept = blk(4, 2, 18);
        kept.unrealized_justified = cp(1, 2);
        st.apply(Event::Block(Box::new(kept)));
        assert_eq!(st.unrealized(), (cp(1, 3), cp(1, 3)));
        st.update(cp(0, 1), cp(1, 2)); // prune: block 3 goes
        assert_eq!(st.unrealized(), (cp(1, 2), cp(0, 1)));
    }

    fn core_at(slot: u64) -> Core {
        let mut st = Store::new(Params::default(), id(1), 0).unwrap();
        tick(&mut st, slot);
        Core::new(st)
    }
    fn build(c: &Checkpoint) -> WeightMap {
        wm(c.epoch, &[(10, 5), (11, 5)])
    }
    fn at(slot: u64) -> u64 {
        Params::default().slot_start_ms(slot)
    }

    /// 15.10.6: the six calls of `Core::steps`, in order, and what each order implies.
    #[test]
    fn core_steps_call_order() {
        // (1) tick first: a block of the slot the tick enters is not from the future
        let mut core = core_at(0);
        let out = core.steps(StepIn { now_ms: at(3), blocks: vec![blk(2, 1, 3)], ..Default::default() }, &build);
        assert_eq!(out.blocks, vec![Outcome::Applied]);
        assert_eq!(out.phases, vec![Phase::Tick, Phase::HeldVotes, Phase::Window, Phase::Follow, Phase::BlockRound, Phase::WeightQueue]);
        // (6) event 6 after the block round: the queued map is for epoch 1, which only this call's block makes justified
        let mut core = core_at(0);
        let mut b3 = blk(3, 2, 17);
        b3.justified = cp(1, 2);
        b3.unrealized_justified = cp(1, 2);
        let out = core.steps(StepIn { now_ms: at(17), follow: vec![cp(1, 2)], blocks: vec![blk(2, 1, 8), b3], ..Default::default() }, &build);
        assert_eq!(out.weights, vec![Outcome::Applied]);
        assert!(core.store().weights_installed());
        assert_eq!(core.store().head(), id(3));
        assert_eq!(core.queue_len(), 0);
        // the same follow entry without that block is refused and not retried
        let mut core = core_at(0);
        assert_eq!(core.steps(StepIn { now_ms: at(17), follow: vec![cp(1, 2)], ..Default::default() }, &build).weights, vec![Outcome::Rejected(Reject::WeightsEpoch)]);
        assert_eq!(core.queue_len(), 0);
        // (4) follow: FIFO and de-duplicated
        let mut core = core_at(0);
        let out = core.steps(StepIn { now_ms: at(1), follow: vec![cp(0, 1), cp(1, 2), cp(0, 1)], ..Default::default() }, &build);
        assert_eq!(out.weights, vec![Outcome::Applied, Outcome::Rejected(Reject::WeightsEpoch)]);
    }

    /// 15.10.6 (2) before (5): the held votes are re-offered before this call's block round, so a block that arrives in the
    /// same call serves the vote only at the next call; (3) before (5): a mark set by the window applies to the votes of
    /// the same call.
    #[test]
    fn core_steps_held_votes_and_window_come_before_the_block_round() {
        let mut core = core_at(20);
        core.choice.step(Event::Weights(wm(0, &[(10, 5), (11, 5)])));
        core.choice.step(Event::Block(Box::new(blk(2, 1, 3))));
        let vote = |slot, head: u8| VoteIn { keys: vec![id(10)], vote: VoteMsg { slot, head: id(head), tgt_epoch: 2, tgt_root: id(head) }, from_block: false };
        // call at slot 20: the gossip vote names block 9, unknown: parked
        let out = core.steps(StepIn { now_ms: at(20), votes: vec![vote(19, 9)], ..Default::default() }, &build);
        assert_eq!(out.votes, vec![Outcome::Wait]);
        assert_eq!(core.choice.held().len(), 1);
        // call at slot 21 brings block 9: the re-offer ran before the block round, so the vote is parked again
        let out = core.steps(StepIn { now_ms: at(21), blocks: vec![blk(9, 2, 4)], ..Default::default() }, &build);
        assert_eq!(out.reoffered.iter().map(|x| x.0).collect::<Vec<_>>(), vec![Outcome::Wait]); // offered again (no predicate), parked again
        assert_eq!(core.choice.held().len(), 1);
        // call at slot 22: now it is ready
        let out = core.steps(StepIn { now_ms: at(22), ..Default::default() }, &build);
        assert_eq!(out.reoffered.iter().map(|x| x.0).collect::<Vec<_>>(), vec![Outcome::Applied]);
        assert!(core.choice.held().is_empty());
        // window: key 11 is marked by this call's window item before the block round's vote of key 11 is offered
        let carried = VoteIn { keys: vec![id(11)], vote: VoteMsg { slot: 22, head: id(9), tgt_epoch: 2, tgt_root: id(9) }, from_block: true };
        let out = core.steps(StepIn { now_ms: at(23), window: vec![(vec![id(11)], 3)], votes: vec![carried], ..Default::default() }, &build);
        assert_eq!(out.votes, vec![Outcome::Ignored]);
        assert!(core.store().marks_of(&id(11)).is_some());
    }

    /// `Core::refuse`: a saturating counter and a ring of 16 records, the oldest dropped.
    #[test]
    fn core_records_refusals_in_a_ring_of_sixteen() {
        let mut core = core_at(5);
        let blocks: Vec<NewBlock> = (0..20u8).map(|i| blk(100 + i, 77, 3)).collect(); // unknown parent: code 1
        let out = core.steps(StepIn { now_ms: at(5), blocks, ..Default::default() }, &build);
        assert!(out.blocks.iter().all(|o| *o == Outcome::Rejected(Reject::Refused(Refusal::UnknownParent))));
        assert_eq!(core.refused_total(), 20);
        assert_eq!(core.refusals().len(), REFUSAL_RING);
        assert_eq!(core.refusals().front().unwrap().root, id(104));
        assert_eq!(core.refusals().back().unwrap().root, id(119));
        // an accepted block records nothing
        let out = core.steps(StepIn { now_ms: at(5), blocks: vec![blk(2, 1, 4)], ..Default::default() }, &build);
        assert_eq!(out.blocks, vec![Outcome::Applied]);
        assert_eq!(core.refused_total(), 20);
    }

    // ---- FINALITY 15.10.8 (pass 7, spec PR 80) -------------------------------------------------------------------------

    /// Pin 3: the keep predicate, on the four prune_keep vectors of the spec (`prune_keep.json`, constructed inputs; R root,
    /// B and C children of R, D child of B, E child of C).
    #[test]
    fn prune_keep_predicate_spec_vectors() {
        let (r, b, c, d, e) = (id(0xaa), id(0xbb), id(0xcc), id(0xdd), id(0xee));
        let tree = [(b, r), (c, r), (d, b), (e, c)];
        let keep = |root: B32, anc: &[B32]| -> Vec<B32> {
            let anc: HashSet<B32> = anc.iter().copied().collect();
            let mut v: Vec<B32> = tree.iter().filter(|(k, par)| prune_keep(par, &root, k, &anc)).map(|(k, _)| *k).collect();
            v.sort();
            v
        };
        assert_eq!(keep(r, &[b]), vec![b, d, e]); // child on the ancestor path kept, sibling child dropped, grandchildren kept
        assert_eq!(keep(r, &[]), vec![d, e]); // both children of the root dropped, grandchildren kept
        assert_eq!(keep(r, &[b, c]), vec![b, c, d, e]);
        assert_eq!(keep(id(0), &[]), vec![b, c, d, e]); // the root is nobody's parent: everything kept
    }

    /// Pin 3: `prune_with` drops the old root and the other branch of the root's children, keeps the finalized root's whole
    /// subtree (forks included), and never touches the weight map (here a map for an epoch other than the justified one
    /// survives the call; only the clock and block arms invalidate it, 14.8).
    #[test]
    fn prune_with_keeps_the_subtree_and_never_touches_the_weight_map() {
        let p = Params::default();
        let mut st = Store::new(p, id(1), 0).unwrap();
        tick(&mut st, 20);
        st.apply(Event::Weights(wm(0, &[(10, 5)])));
        // 1 -> 2 -> 4 -> 5, 4 -> 6 (a fork inside the kept subtree), 1 -> 3 -> 7 (the other branch of the root's children)
        for (r, par, sl) in [(2, 1, 8), (3, 1, 9), (4, 2, 10), (5, 4, 11), (6, 4, 12), (7, 3, 13)] {
            assert_eq!(st.apply(Event::Block(Box::new(blk(r, par, sl)))), Outcome::Applied);
        }
        assert!(st.weights_installed());
        st.justified = cp(1, 4); // map epoch 0 != justified epoch 1: a stale map that only a clock/block arm may drop
        st.prune_with(id(4));
        for r in [4, 5, 6] {
            assert!(st.has_block(&id(r)));
        }
        for r in [1, 2, 3, 7] {
            assert!(!st.has_block(&id(r)));
        }
        assert!(st.weights_installed(), "prune_with must not drop the weight map");
        // pruning to the tree's own root changes nothing
        st.prune_with(id(4));
        assert_eq!(st.block_count(), 3);
        assert!(st.weights_installed());
        // the next clock arm does drop the stale map
        tick(&mut st, 21);
        assert!(!st.weights_installed());
    }

    /// Pin 4: the start record is the full 9 words (word 4 carried, never read) and `Release::checkpoint_at` returns its
    /// argument when the tree is empty (the non-empty remap is a GAP and is modelled as the identity too).
    #[test]
    fn start_record_word4_is_never_read_and_checkpoint_at_is_identity_on_an_empty_tree() {
        let p = Params::default();
        // every gate result is the same for any word 4
        for w in [0u64, 7, u64::MAX] {
            let mut st = Store::new(p, id(1), 0).unwrap();
            let mut rec = start_rec(2, 10, &[1]);
            rec.word4 = w;
            assert_eq!(st.apply(Event::Start(Box::new(rec))), Outcome::Applied);
            tick(&mut st, 40);
            assert_eq!(st.apply(Event::Block(Box::new(blk(2, 1, 8)))), Outcome::Applied);
            assert_eq!(st.apply(Event::Block(Box::new(blk(6, 2, 9)))), Outcome::Rejected(Reject::Refused(Refusal::StartRecord)));
        }
        let empty = StartRecord { release_root: id(2), word4: 0, floor_slot: 10, pre_floor: BTreeSet::new() };
        assert_eq!(empty.checkpoint_at(id(9)), id(9));
        assert_eq!(start_rec(2, 10, &[1]).checkpoint_at(id(1)), id(1));
    }

    /// `Release+0x20` is an opaque u64: it survives install, ticks, blocks and a prune bit for bit.
    #[test]
    fn release_word_0x20_round_trips_untouched() {
        for w in [0u64, 1, 0x0123_4567_89ab_cdef, u64::MAX] {
            let mut st = Store::new(Params::default(), id(1), 0).unwrap();
            let mut rec = start_rec(2, 10, &[1]);
            rec.word4 = w;
            let want = rec.clone();
            assert_eq!(st.apply(Event::Start(Box::new(rec))), Outcome::Applied);
            assert_eq!(st.start_record(), Some(&want));
            tick(&mut st, 40);
            st.apply(Event::Block(Box::new(blk(2, 1, 8))));
            assert_eq!(st.start_record().map(|r| r.word4), Some(w));
        }
    }

    /// Pin 6: code 1 catches an unknown key before any ancestor walk, so a walk past the root is never reached through
    /// it; after a prune the tree root is the finalized block and every accepted parent reaches it; a base block above the
    /// first slot of its own finalized epoch (the binary's `unwrap_failed` path) is reported as `WalkPastRoot`, changes
    /// nothing and is not a refusal.
    #[test]
    fn gate_walk_never_passes_the_root_after_a_prune() {
        let p = Params::default();
        let mut st = Store::new(p, id(1), 0).unwrap();
        tick(&mut st, 20);
        for (r, par, sl) in [(2, 1, 8), (3, 2, 9), (4, 2, 10)] {
            st.apply(Event::Block(Box::new(blk(r, par, sl))));
        }
        st.update(cp(0, 1), cp(1, 2)); // finalize block 2 (slot 8 = first slot of epoch 1): the tree root is now block 2
        assert!(!st.has_block(&id(1)) && st.has_block(&id(2)));
        let first = st.finalized().epoch * p.slots_per_epoch;
        for r in [2, 3, 4] {
            assert_eq!(st.ancestor_at(&id(r), first), Some(id(2)), "block {r} reaches the root");
        }
        // an unknown key (also the pruned old root) is code 1, never a walk
        for k in [1u8, 77] {
            assert_eq!(st.apply(Event::Block(Box::new(blk(9, k, 12)))), Outcome::Rejected(Reject::Refused(Refusal::UnknownParent)));
            assert_eq!(st.take_refusal().unwrap().code, Refusal::UnknownParent);
        }
        assert_eq!(st.apply(Event::Block(Box::new(blk(9, 4, 12)))), Outcome::Applied);
        // a base block at slot 20 whose finalized epoch is 0 (first slot 0 < 20): the walk would pass the root
        let mut st = Store::new(p, id(1), 20).unwrap();
        tick(&mut st, 30);
        let n = st.block_count();
        assert_eq!(st.apply(Event::Block(Box::new(blk(2, 1, 21)))), Outcome::Rejected(Reject::WalkPastRoot));
        assert_eq!(st.block_count(), n);
        assert!(st.take_refusal().is_none());
    }

    /// Pin 7: only `Core::follow` (the Finalization checkpoints of the call) fills the event-6 queue; a tick, even one
    /// that moves the justified checkpoint at an epoch boundary, enqueues nothing and no map is built for it.
    #[test]
    fn ticks_never_fill_the_event_6_queue() {
        let mut core = core_at(0);
        let mut b = blk(2, 1, 8);
        b.unrealized_justified = cp(1, 2); // remembered at add (current-epoch block), applied by the epoch tick
        let out = core.steps(StepIn { now_ms: at(8), blocks: vec![b], ..Default::default() }, &build);
        assert_eq!(out.blocks, vec![Outcome::Applied]);
        assert_eq!(core.store().justified(), cp(0, 1));
        // tick into epoch 2: the justified checkpoint moves to epoch 1 by the tick alone
        let out = core.steps(StepIn { now_ms: at(16), ..Default::default() }, &build);
        assert_eq!(core.store().justified(), cp(1, 2));
        assert!(out.weights.is_empty());
        assert_eq!(core.queue_len(), 0);
        assert!(!core.store().weights_installed()); // the head stays the justified checkpoint until a Finalization result arrives
        assert_eq!(core.store().head(), id(2));
        // only follow fills it, and the same call drains it
        let out = core.steps(StepIn { now_ms: at(16), follow: vec![cp(1, 2)], ..Default::default() }, &build);
        assert_eq!(out.weights, vec![Outcome::Applied]);
        assert!(core.store().weights_installed());
    }
}
