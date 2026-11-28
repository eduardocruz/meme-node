//! Cross-check of the roster rule (ROSTER-APPLY.md section 3): roster(D+1) = keys of 0c13 records in state 1
//! (listed) whose account is in the candidate list 0c15 with weight > 0. Compared with the stored 0c17 record.
use crate::state::load_records;
use anyhow::{anyhow, Result};
use std::collections::BTreeMap;
use std::path::Path;

pub struct Derived { pub day: u32, pub keys: usize, pub accounts: usize, pub w: u64, pub stored: Option<(u32, u32, u64)>, pub zero_weight_candidates: usize }

pub fn derive(dir: &Path) -> Result<Vec<Derived>> {
    let m = load_records(&std::fs::read_to_string(dir.join("state-live.txt"))?)?;
    let mut cand: BTreeMap<Vec<u8>, u64> = BTreeMap::new();
    for (k, v) in &m {
        if k.len() == 6 && k[0] == 0x0c && k[1] == 0x15 && v.len() >= 4 + 40 {
            cand.insert(v[4..36].to_vec(), u64::from_be_bytes(v[36..44].try_into()?));
        }
    }
    let mut keys = 0usize; let mut accts = std::collections::BTreeSet::new(); let mut w = 0u64;
    for (k, v) in &m {
        if k.len() == 34 && k[0] == 0x0c && k[1] == 0x13 && v.len() >= 4 + 32 + 48 + 3 {
            let state = v[4 + 32 + 48 + 2];
            if state != 1 { continue; }
            if let Some(&cw) = cand.get(&v[4..36]) { if cw > 0 { keys += 1; accts.insert(v[4..36].to_vec()); } }
        }
    }
    for a in &accts { w += cand[a]; }
    let zero = cand.values().filter(|x| **x == 0).count();
    let mut out = vec![];
    // stored roster records: pick every 0c17 day and report the one for the day after the last applied TDH day
    for (k, v) in &m {
        if k.len() == 6 && k[0] == 0x0c && k[1] == 0x17 && v.len() >= 4 + 64 + 24 {
            let day = u32::from_be_bytes(k[2..6].try_into()?);
            let n = u32::from_be_bytes(v[68..72].try_into()?);
            let a = u32::from_be_bytes(v[72..76].try_into()?);
            let sw = u64::from_be_bytes(v[76..84].try_into()?);
            out.push(Derived { day, keys, accounts: accts.len(), w, stored: Some((n, a, sw)), zero_weight_candidates: zero });
        }
    }
    Ok(out)
}
