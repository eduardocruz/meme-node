//! Hypothesis probe: try to predict each header's proposer under candidate values of the unknown inputs.
//! With the 26 sample blocks the RANDAO mix chain isn't contiguous from the anchor, so expect chance-level
//! matches; with the Mac's full header scan, a hypothesis matching every block settles R, M and the walk
//! at once (PROPOSER.md section 4).
use super::{proposer, randao, Seat};
use crate::hash::*;
use super::scan::Light;
use crate::header::Header;

#[derive(serde::Serialize, Clone)]
pub struct Hypothesis {
    pub name: String,
    pub matches: usize,
    pub total: usize,
}

pub fn roster_from_api(v: &serde_json::Value) -> Vec<Seat> {
    v["keys"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|k| Some(Seat { key_id: unhex32(k["key_id"].as_str()?).ok()?, weight: k["weight"].as_str()?.parse().ok()?, active: k["active"].as_bool()? }))
                .collect()
        })
        .unwrap_or_default()
}

pub fn light_of(h: &Header) -> Light {
    Light { row: 0, height: h.height, slot: h.slot, rule: h.rule, proposer: h.proposer, reveal: h.randao_reveal }
}

/// Anchor candidates for the RANDAO fold: trivial words, plus anchor_mix over pairs of `extra` words
/// (for example the 32-byte words of anchor.bin).
pub fn anchor_candidates(extra: &[(String, B32)]) -> Vec<(String, B32)> {
    let mut v = vec![("zero".to_string(), [0u8; 32]), ("network".into(), NETWORK_ID), ("genesis".into(), GENESIS)];
    v.extend(extra.iter().cloned());
    for (an, a) in extra {
        for (bn, b) in extra {
            if an != bn {
                v.push((format!("anchor_mix({an},{bn})"), randao::anchor_mix(a, b)));
            }
        }
    }
    v
}

/// `chain` is the header chain in height order from the anchor. Only slots >= `from_slot` are scored
/// (the roster passed in is one day's roster). Mixes are folded over the whole chain.
pub fn probe(chain: &[Light], roster: &[Seat], from_slot: u64, anchors: &[(String, B32)]) -> Vec<Hypothesis> {
    let rs = [("R=genesis", GENESIS), ("R=network", NETWORK_ID)];
    let mut out = Vec::new();
    for (an, a) in anchors {
        // mix after each header, and the mix before it
        let mut before = Vec::with_capacity(chain.len());
        let mut after = Vec::with_capacity(chain.len());
        let mut m = *a;
        for h in chain {
            before.push(m);
            m = crate::header::randao_next_mix(&m, &h.reveal);
            after.push(m);
        }
        // mix at the start of each epoch (before the first header whose slot is in it)
        let mut epoch_start = Vec::with_capacity(chain.len());
        let (mut cur_epoch, mut cur) = (u64::MAX, *a);
        for (i, h) in chain.iter().enumerate() {
            if h.slot / 8 != cur_epoch {
                cur_epoch = h.slot / 8;
                cur = before[i];
            }
            epoch_start.push(cur);
        }
        for (rn, r) in rs {
            for (mn, ms) in [("M=mix after parent", &before), ("M=mix after this block", &after), ("M=epoch-start mix", &epoch_start)] {
                let (mut matches, mut total) = (0, 0);
                for (i, h) in chain.iter().enumerate().filter(|(_, h)| h.slot >= from_slot) {
                    let m = ms[i];
                    total += 1;
                    if proposer::primary(roster, &r, h.slot, &m).is_some_and(|s| roster[s].key_id == h.proposer) {
                        matches += 1;
                    }
                }
                out.push(Hypothesis { name: format!("anchor={an} {rn} {mn}"), matches, total });
            }
        }
    }
    out
}
