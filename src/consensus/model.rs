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
