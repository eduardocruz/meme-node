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
use std::collections::{BTreeMap, HashMap};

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

/// Predict the proposer of every block after the genesis block. `pick` chooses the roster for a block from its
/// cycle day; blocks without a roster are skipped.
pub fn predict_with<'a>(chain: &[Light], anchor: &B32, pick: &dyn Fn(u64) -> Option<&'a Vec<Seat>>) -> Vec<Outcome> {
    let mut out = Vec::new();
    let (mut mix, mut by_ep, mut last): (B32, HashMap<u64, B32>, Option<u64>) = (*anchor, HashMap::new(), None);
    for h in chain.iter().filter(|h| h.height >= 1) {
        let e = h.slot / 8;
        if let Some(l) = last.filter(|l| *l != e) {
            for k in l..e {
                by_ep.insert(k, mix);
            }
        }
        let m = if e >= 2 { by_ep.get(&(e - 2)).copied().unwrap_or(*anchor) } else { *anchor };
        let day = day_of_slot(h.slot);
        if let Some(ros) = pick(day) {
            let ok = proposer::primary(ros, &NETWORK_ID, h.slot, &m).is_some_and(|i| ros[i].key_id == h.proposer);
            out.push(Outcome { height: h.height, slot: h.slot, day, ok });
        }
        mix = randao_next_mix(&mix, &h.reveal);
        last = Some(e);
    }
    out
}

/// Days where the roster rule is proven: cycle days 20770 and 20771 both use the roster file of day 20769 [verified,
/// 3018 of 3018 blocks]. Later days do not match any single stored roster file (open, PROPOSER.md section 0).
pub const PROVEN_DAYS: [u64; 2] = [20770, 20771];
pub const PROVEN_ROSTER_DAY: u32 = 20769;

pub fn predict(chain: &[Light], anchor: &B32, rosters: &BTreeMap<u32, Vec<Seat>>) -> Vec<Outcome> {
    predict_with(chain, anchor, &|day| PROVEN_DAYS.contains(&day).then(|| rosters.get(&PROVEN_ROSTER_DAY)).flatten())
}

/// Naive rule for the open days: roster of the previous cycle day. Expected to miss; shown for contrast.
pub fn predict_prev_day(chain: &[Light], anchor: &B32, rosters: &BTreeMap<u32, Vec<Seat>>) -> Vec<Outcome> {
    predict_with(chain, anchor, &|day| (!PROVEN_DAYS.contains(&day)).then(|| rosters.get(&((day - 1) as u32))).flatten())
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
