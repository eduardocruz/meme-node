//! The proposer model proven on blocks 1 to 3018 (spec PROPOSER.md section 0, [verified]):
//! R = NETWORK_ID; anchor mix = K(T("6529.ChainRandaoAnchor.v1") || NETWORK_ID || genesisFilesRoot), folded from
//! height 1 (not the genesis block); mix of epoch k = running mix after the last block with slot/8 <= k;
//! the draw for slot s with E = s/8 uses the mix of epoch E-2 (the anchor mix when E < 2); candidates are the whole
//! day roster sorted by key_id (the day-20769 roster file for cycle days 20770 and 20771). Later days are open
//! (voter-window candidate filter or a different roster rule).
use super::scan::Light;
use super::{proposer, randao, Seat};
use crate::hash::*;
use crate::header::randao_next_mix;
use serde::Serialize;
use std::collections::BTreeMap;

/// genesisFilesRoot: bytes 74..106 of anchor.bin (anchor.hex in the spec repo).
pub fn genesis_files_root(anchor_bin: &[u8]) -> Option<B32> {
    anchor_bin.get(74..106)?.try_into().ok()
}

pub fn anchor_mix(root: &B32) -> B32 {
    randao::anchor_mix(&NETWORK_ID, root)
}

/// Cycle day of a slot (30 s slots, genesis at unix 1794571200, derived from API block times).
pub fn day_of_slot(slot: u64) -> u64 {
    (1_794_571_200 + 30 * slot) / 86_400
}

#[derive(Serialize, Clone)]
pub struct Outcome {
    pub height: u64,
    pub slot: u64,
    pub day: u64,
    pub ok: bool,
}

/// RANDAO mix by epoch: `mix_of(k)` = running mix after the last block with slot/8 <= k (carried over empty
/// epochs), or the anchor mix before any block [verified: reproduces the stored randao_mix on 2505/2513 epochs
/// with the oracle fork choice, 2513/2513 per the spec notes]. Folded from height 1.
pub struct EpochMixes {
    anchor: B32,
    /// (epoch, mix after the last block of that epoch), ascending by epoch.
    by_epoch: Vec<(u64, B32)>,
}

impl EpochMixes {
    pub fn fold(chain: &[Light], anchor: &B32) -> Self {
        let mut mix = *anchor;
        let mut by_epoch: Vec<(u64, B32)> = Vec::new();
        for h in chain.iter().filter(|h| h.height >= 1) {
            mix = randao_next_mix(&mix, &h.reveal);
            let e = h.slot / 8;
            match by_epoch.last_mut() {
                Some(l) if l.0 == e => l.1 = mix,
                _ => by_epoch.push((e, mix)),
            }
        }
        EpochMixes { anchor: *anchor, by_epoch }
    }
    pub fn mix_of(&self, k: u64) -> B32 {
        match self.by_epoch.partition_point(|(e, _)| *e <= k) {
            0 => self.anchor,
            i => self.by_epoch[i - 1].1,
        }
    }
    /// Mix a draw for epoch `e` reads: epoch e-2, or the anchor mix when e < 2.
    pub fn draw_mix(&self, e: u64) -> B32 {
        if e >= 2 { self.mix_of(e - 2) } else { self.anchor }
    }
    pub fn last_epoch(&self) -> Option<u64> {
        self.by_epoch.last().map(|x| x.0)
    }
}

/// RANDAO mixes along any fork, not only the canonical chain: a vote's committee is drawn from the mix of the chain
/// its head sits on, so the reveals are folded along that head's parent links (VERIFIER S4/C2, "fork mixes").
pub struct ForkMixes {
    g: super::scan::Graph,
    canon: std::collections::HashMap<B32, usize>,
    /// Mix after each canonical block, by height (index 0 = the anchor, the genesis block adds no reveal).
    after: Vec<B32>,
}

impl ForkMixes {
    pub fn new(g: super::scan::Graph, anchor: &B32) -> Self {
        let mut after = Vec::with_capacity(g.chain.len());
        let mut mix = *anchor;
        for h in &g.chain {
            if h.height >= 1 {
                mix = randao_next_mix(&mix, &h.reveal);
            }
            after.push(mix);
        }
        let canon = g.chain_roots.iter().enumerate().map(|(i, r)| (*r, i)).collect();
        ForkMixes { g, canon, after }
    }
    /// Every stored block off the canonical chain with its parent root.
    pub fn side_blocks(&self) -> impl Iterator<Item = (&Light, &B32)> {
        self.g.by_root.iter().filter(|(r, _)| !self.canon.contains_key(*r)).map(|(_, (l, p))| (l, p))
    }
    pub fn chain_roots(&self) -> &[B32] {
        &self.g.chain_roots
    }
    pub fn canonical_rows(&self) -> &[Light] {
        &self.g.chain
    }
    pub fn is_canonical(&self, root: &B32) -> bool {
        self.canon.contains_key(root)
    }
    pub fn parent_of(&self, root: &B32) -> Option<B32> {
        self.g.by_root.get(root).map(|x| x.1)
    }
    pub fn canonical_len(&self) -> usize {
        self.after.len()
    }
    /// True when `head` is a known block that is not on the canonical chain.
    pub fn is_fork(&self, head: &B32) -> bool {
        self.g.by_root.contains_key(head) && !self.canon.contains_key(head)
    }
    /// The mix a draw for epoch `e` reads on the chain ending at block `head` (VERIFIER S4/C2, PROPOSER 16.3a, FINALITY 15.11):
    /// walk back from `head` to the LAST block of that chain with slot/8 <= e-2 and take the running mix after it (the anchor
    /// mix when e < 2 or no block qualifies). A canonical head more than two epochs old therefore reads the mix after the head
    /// itself, not after later canonical blocks. A side branch folds its own blocks onto the canonical mix after the fork point.
    /// None when `head` is not an archived block.
    pub fn draw_mix(&self, head: &B32, e: u64) -> Option<B32> {
        let anchor = self.after[0];
        // path from head back to the fork point (first canonical ancestor); fork blocks newest first
        let mut fork: Vec<&Light> = Vec::new();
        let mut k = *head;
        let fp = loop {
            if let Some(i) = self.canon.get(&k) {
                break *i;
            }
            let (row, parent) = self.g.by_root.get(&k)?;
            fork.push(row);
            k = *parent;
        };
        if e < 2 {
            return Some(anchor);
        }
        let ke = e - 2;
        // the last qualifying block on the path = the first one met walking back from the head
        if let Some(j) = fork.iter().position(|h| h.slot / 8 <= ke) {
            // fork blocks oldest first up to and including it, folded onto the canonical mix after the fork point
            let mut mix = self.after[fp];
            for h in fork[j..].iter().rev() {
                mix = randao_next_mix(&mix, &h.reveal);
            }
            return Some(mix);
        }
        match self.g.chain[..=fp].iter().rposition(|h| h.slot / 8 <= ke) {
            Some(i) => Some(self.after[i]),
            None => Some(anchor),
        }
    }
}

/// Predict the proposer of every block after the genesis block. `pick` chooses the roster for a block from its
/// cycle day; blocks without a roster are skipped.
pub fn predict_with<'a>(chain: &[Light], anchor: &B32, pick: &dyn Fn(u64) -> Option<&'a Vec<Seat>>) -> Vec<Outcome> {
    let mixes = EpochMixes::fold(chain, anchor);
    let mut out = Vec::new();
    for h in chain.iter().filter(|h| h.height >= 1) {
        let day = day_of_slot(h.slot);
        if let Some(ros) = pick(day) {
            let ok = proposer::primary(ros, &NETWORK_ID, h.slot, &mixes.draw_mix(h.slot / 8)).is_some_and(|i| ros[i].key_id == h.proposer);
            out.push(Outcome { height: h.height, slot: h.slot, day, ok });
        }
    }
    out
}

/// Rules 1 and 2 (blocks 1 to 9541) use the day-20769 roster file for the whole range [verified, 9541 of 9541].
/// Rule 3 (block 9542 on) changes something the draw depends on (roster in force, candidate filter or a rule
/// parameter): open (spec PROPOSER.md section 0).
pub const PROVEN_MAX_RULE: u32 = 2;
pub const PROVEN_ROSTER_DAY: u32 = 20769;

fn predict_filtered(chain: &[Light], anchor: &B32, rosters: &BTreeMap<u32, Vec<Seat>>, proven: bool) -> Vec<Outcome> {
    let ros = rosters.get(&PROVEN_ROSTER_DAY);
    let mixes = EpochMixes::fold(chain, anchor);
    let mut out = Vec::new();
    for h in chain.iter().filter(|h| h.height >= 1 && (h.rule <= PROVEN_MAX_RULE) == proven) {
        if let Some(ros) = ros {
            let ok = proposer::primary(ros, &NETWORK_ID, h.slot, &mixes.draw_mix(h.slot / 8)).is_some_and(|i| ros[i].key_id == h.proposer);
            out.push(Outcome { height: h.height, slot: h.slot, day: h.rule as u64, ok });
        }
    }
    out
}

/// Score rule-1 and rule-2 blocks with the day-20769 roster. `Outcome.day` carries the rule version here.
pub fn predict(chain: &[Light], anchor: &B32, rosters: &BTreeMap<u32, Vec<Seat>>) -> Vec<Outcome> {
    predict_filtered(chain, anchor, rosters, true)
}

/// Same rule on the open blocks (rule 3 on), for contrast: expected to miss.
pub fn predict_open(chain: &[Light], anchor: &B32, rosters: &BTreeMap<u32, Vec<Seat>>) -> Vec<Outcome> {
    predict_filtered(chain, anchor, rosters, false)
}

#[derive(Serialize)]
pub struct Summary {
    pub scored: usize,
    pub matched: usize,
    /// Blocks matched in a row from the first scored block.
    pub leading_run: usize,
    pub first_miss_height: Option<u64>,
    pub by_day: Vec<(u64, usize, usize)>,
}

pub fn summarize(o: &[Outcome]) -> Summary {
    let leading_run = o.iter().take_while(|x| x.ok).count();
    let mut by: BTreeMap<u64, (usize, usize)> = BTreeMap::new();
    for x in o {
        let e = by.entry(x.day).or_default();
        e.0 += x.ok as usize;
        e.1 += 1;
    }
    Summary {
        scored: o.len(),
        matched: o.iter().filter(|x| x.ok).count(),
        leading_run,
        first_miss_height: o.get(leading_run).map(|x| x.height),
        by_day: by.into_iter().map(|(d, (m, n))| (d, m, n)).collect(),
    }
}

#[cfg(test)]
mod fork_mix_tests {
    use super::*;
    use crate::consensus::scan::Graph;

    fn light(height: u64, slot: u64, tag: u8) -> Light {
        Light { row: 0, height, slot, rule: 5, proposer: [0; 32], reveal: [tag; 96] }
    }

    /// Canonical 0-1-2-3 (slots 0, 8, 16, 24 = epochs 0..3); a fork block at height 2 (slot 17, epoch 2) off block 1.
    #[test]
    fn mix_follows_the_chain_of_the_head() {
        let (r0, r1, r2, r3, rf) = ([0u8; 32], [1u8; 32], [2u8; 32], [3u8; 32], [9u8; 32]);
        let chain = vec![light(0, 0, 0), light(1, 8, 1), light(2, 16, 2), light(3, 24, 3)];
        let fork = light(2, 17, 9);
        let mut by_root = std::collections::HashMap::new();
        for (l, r, p) in [(&chain[0], r0, [0u8; 32]), (&chain[1], r1, r0), (&chain[2], r2, r1), (&chain[3], r3, r2), (&fork, rf, r1)] {
            by_root.insert(r, (l.clone(), p));
        }
        let anchor = [7u8; 32];
        let fm = ForkMixes::new(Graph { by_root, chain: chain.clone(), chain_roots: vec![r0, r1, r2, r3] }, &anchor);
        let em = EpochMixes::fold(&chain, &anchor);
        // canonical heads agree with the canonical fold for every epoch
        for e in 0..8 {
            assert_eq!(fm.draw_mix(&r3, e), Some(em.draw_mix(e)), "epoch {e}");
        }
        assert!(fm.is_fork(&rf) && !fm.is_fork(&r3));
        // a draw for epoch 4 reads epoch 2: canonical = after block 2, fork = after the fork block
        let m1 = randao_next_mix(&anchor, &chain[1].reveal);
        assert_eq!(fm.draw_mix(&r3, 4), Some(randao_next_mix(&m1, &chain[2].reveal)));
        assert_eq!(fm.draw_mix(&rf, 4), Some(randao_next_mix(&m1, &fork.reveal)));
        // epoch 3 reads epoch 1 (before the fork point): same on both chains
        assert_eq!(fm.draw_mix(&rf, 3), fm.draw_mix(&r3, 3));
        // unknown head
        assert_eq!(fm.draw_mix(&[5u8; 32], 4), None);
    }

    /// A canonical head more than two epochs old reads the mix after ITSELF, not after later canonical blocks
    /// (PROPOSER 16.3a); a fork block older than E-2 does not count either way.
    #[test]
    fn old_canonical_head_reads_the_mix_after_itself() {
        let (r0, r1, r2, r3) = ([0u8; 32], [1u8; 32], [2u8; 32], [3u8; 32]);
        let chain = vec![light(0, 0, 0), light(1, 8, 1), light(2, 16, 2), light(3, 24, 3)];
        let mut by_root = std::collections::HashMap::new();
        for (l, r, p) in [(&chain[0], r0, [0u8; 32]), (&chain[1], r1, r0), (&chain[2], r2, r1), (&chain[3], r3, r2)] {
            by_root.insert(r, (l.clone(), p));
        }
        let anchor = [7u8; 32];
        let fm = ForkMixes::new(Graph { by_root, chain: chain.clone(), chain_roots: vec![r0, r1, r2, r3] }, &anchor);
        let m1 = randao_next_mix(&anchor, &chain[1].reveal);
        // head = block 1 (epoch 1), vote epoch 6 reads epoch 4: the mix after block 1; the canonical fold would give the mix after block 3
        assert_eq!(fm.draw_mix(&r1, 6), Some(m1));
        let em = EpochMixes::fold(&chain, &anchor);
        assert_ne!(em.draw_mix(6), m1);
        // head = genesis: the anchor mix
        assert_eq!(fm.draw_mix(&r0, 6), Some(anchor));
        // epoch < 2 reads the anchor whatever the head
        assert_eq!(fm.draw_mix(&r3, 1), Some(anchor));
    }
}
