//! Committee membership of voters, checked against the local API and RANDAO mixes (committee-trace.md).
use super::committees::construct;
use crate::data::Api;
use crate::hash::*;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// Mix table: epoch -> mix after the last block of that epoch (`epoch hex` per line).
pub fn load_mixes(p: &Path) -> anyhow::Result<BTreeMap<u64, B32>> {
    parse_mixes(&std::fs::read_to_string(p)?)
}

/// Mixes for epochs 4870 to 4895 (day 20784 votes), folded from the canonical chain and equal to the stored ones.
pub const BUNDLED_MIXES: &str = include_str!("../../testdata/consensus/mixes-4870-4895.txt");

pub fn parse_mixes(txt: &str) -> anyhow::Result<BTreeMap<u64, B32>> {
    let mut m = BTreeMap::new();
    for l in txt.lines().filter(|l| !l.starts_with('#') && !l.trim().is_empty()) {
        let mut it = l.split_whitespace();
        let (e, h) = (it.next().unwrap_or(""), it.next().unwrap_or(""));
        m.insert(e.parse()?, unhex(h)?.try_into().map_err(|_| anyhow::anyhow!("bad mix"))?);
    }
    Ok(m)
}

/// Roster key_ids from a `/chain/roster` body.
pub fn roster_ids(rj: &Value) -> Vec<B32> {
    let mut v: Vec<B32> = rj["keys"].as_array().into_iter().flatten().filter_map(|k| k["key_id"].as_str()).filter_map(|s| unhex(s.trim_start_matches("0x")).ok()?.try_into().ok()).collect();
    v.sort();
    v
}

/// Voters seen on each vote slot across all block pages of the API dump.
pub fn voters_by_slot(api: &Api) -> BTreeMap<u64, BTreeSet<B32>> {
    let mut m: BTreeMap<u64, BTreeSet<B32>> = BTreeMap::new();
    for (route, page) in &api.0 {
        if !route.starts_with("/api/v1/chain/block/") {
            continue;
        }
        for v in page["votes"].as_array().into_iter().flatten() {
            if let (Some(s), Some(k)) = (v["slot"].as_u64(), v["key_id"].as_str().and_then(|k| unhex(k.trim_start_matches("0x")).ok()).and_then(|b| B32::try_from(b).ok())) {
                m.entry(s).or_default().insert(k);
            }
        }
    }
    m
}

/// The committee of `slot` (C = 1), when the mix of epoch-2 is in the table.
pub fn committee_of(roster: &[B32], mixes: &BTreeMap<u64, B32>, slot: u64) -> Option<Vec<B32>> {
    let e = slot / 8;
    let mix = mixes.get(&e.checked_sub(2)?)?;
    construct(roster, e, mix, &NETWORK_ID).get((slot % 8) as usize)?.first().cloned()
}

/// (slot, voters, in_committee, committee size) for every voted slot whose mix is known.
pub fn membership(roster: &[B32], mixes: &BTreeMap<u64, B32>, voters: &BTreeMap<u64, BTreeSet<B32>>) -> Vec<(u64, usize, bool, usize)> {
    voters
        .iter()
        .filter_map(|(slot, vs)| {
            let c = committee_of(roster, mixes, *slot)?;
            let cs: BTreeSet<B32> = c.iter().cloned().collect();
            Some((*slot, vs.len(), vs.is_subset(&cs), c.len()))
        })
        .collect()
}
