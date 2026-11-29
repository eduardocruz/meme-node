//! Day roster files (`.ce`, from the validator's chain/ folder) [verified layout, spec PROPOSER.md section 0]:
//! 44-byte header (magic 0x5307, u16 version, u32 cycle day at offset 4, u32 key count at offset 40), then
//! count entries of 152 bytes: key_id 32, BLS pubkey 48, 32 bytes, weight u64 at +112, 32 bytes. Sorted by key_id.
use super::Seat;
use crate::hash::*;
use anyhow::{bail, Result};
use std::collections::BTreeMap;
use std::path::Path;

pub fn parse_ce(b: &[u8]) -> Result<(u32, Vec<Seat>)> {
    if b.len() < 44 || b[0..2] != [0x53, 0x07] {
        bail!("not a roster .ce file");
    }
    let day = be(&b[4..8]) as u32;
    let n = be(&b[40..44]) as usize;
    if b.len() < 44 + 152 * n {
        bail!("roster truncated");
    }
    let mut seats: Vec<Seat> = (0..n)
        .map(|i| {
            let e = &b[44 + 152 * i..44 + 152 * (i + 1)];
            Seat { key_id: e[..32].try_into().unwrap(), weight: be(&e[112..120]) as u64, active: true }
        })
        .collect();
    seats.sort_by_key(|s| s.key_id);
    Ok((day, seats))
}

/// Key id and 48-byte public key of every record of a roster `.ce` file (record = 152 bytes: key id 0..32, public key 32..80). The caller
/// must check `header::key_id(pk) == id` before trusting a pair.
pub fn ce_pubkeys(b: &[u8]) -> Result<Vec<([u8; 32], Vec<u8>)>> {
    if b.len() < 44 || b[0..2] != [0x53, 0x07] {
        bail!("not a roster .ce file");
    }
    let n = be(&b[40..44]) as usize;
    if b.len() < 44 + 152 * n {
        bail!("roster truncated");
    }
    Ok((0..n).map(|i| &b[44 + 152 * i..44 + 152 * (i + 1)]).map(|e| (e[..32].try_into().unwrap(), e[32..80].to_vec())).collect())
}

/// Load every `*.ce` in `dir`, keyed by the cycle day in the file header. If several files share a day, the one
/// with the most keys wins (a day's roster can be re-recorded as keys enroll).
pub fn load_dir(dir: &Path) -> Result<BTreeMap<u32, Vec<Seat>>> {
    let mut m: BTreeMap<u32, Vec<Seat>> = BTreeMap::new();
    for e in std::fs::read_dir(dir)? {
        let p = e?.path();
        if p.extension().is_some_and(|x| x == "ce") {
            if let Ok((day, seats)) = parse_ce(&std::fs::read(&p)?) {
                if m.get(&day).is_none_or(|old| old.len() < seats.len()) {
                    m.insert(day, seats);
                }
            }
        }
    }
    Ok(m)
}

/// key_id (0x hex) -> BLS pubkey from every `.ce` file in `dir`, to cover keys of earlier days.
pub fn pubkeys_from_dir(dir: &Path) -> Result<BTreeMap<String, Vec<u8>>> {
    let mut m = BTreeMap::new();
    for e in std::fs::read_dir(dir)? {
        let p = e?.path();
        if p.extension().is_some_and(|x| x == "ce") {
            let b = std::fs::read(&p)?;
            if b.len() < 44 || b[0..2] != [0x53, 0x07] {
                continue;
            }
            let n = be(&b[40..44]) as usize;
            for i in 0..n.min((b.len() - 44) / 152) {
                let e = &b[44 + 152 * i..44 + 152 * (i + 1)];
                m.insert(hex0x(&e[..32]), e[32..80].to_vec());
            }
        }
    }
    Ok(m)
}
