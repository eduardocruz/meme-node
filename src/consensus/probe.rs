//! Hypothesis probe: try to predict each header's proposer under candidate values of the unknown inputs.
//! With the 26 sample blocks the RANDAO mix chain isn't contiguous from the anchor, so expect chance-level
//! matches; with the Mac's full header scan, a hypothesis matching every block settles R, M and the walk
//! at once (PROPOSER.md section 4).
use super::{proposer, randao, Seat};
use crate::hash::*;
use crate::header::Header;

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

/// `headers` must be consecutive and sorted by height. Anchor candidates: zero and the NETWORK_ID/GENESIS words.
pub fn probe(headers: &[Header], roster: &[Seat]) -> Vec<Hypothesis> {
    let anchors = [("zero", [0u8; 32]), ("network", NETWORK_ID), ("genesis", GENESIS)];
    let rs = [("R=genesis", GENESIS), ("R=network", NETWORK_ID)];
    let mut out = Vec::new();
    for (an, a) in anchors {
        let mixes = randao::fold(&a, headers);
        for (rn, r) in rs {
            for (mn, mode) in [("M=mix before block", 0usize), ("M=mix after block", 1)] {
                let mut matches = 0;
                for (i, h) in headers.iter().enumerate() {
                    let m = match mode {
                        0 => if i == 0 { a } else { mixes[i - 1] },
                        _ => mixes[i],
                    };
                    if proposer::primary(roster, &r, h.slot, &m).is_some_and(|s| roster[s].key_id == h.proposer) {
                        matches += 1;
                    }
                }
                out.push(Hypothesis { name: format!("anchor={an} {rn} {mn}"), matches, total: headers.len() });
            }
        }
    }
    out
}
