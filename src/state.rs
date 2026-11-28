//! State root recomputation (spec `state-root-verify.md` update 5): the two state tries, the TxHistory /
//! TdhCycleAcc accumulators, the rule-schedule root and the 18-word `StateCommitment`.
use crate::hash::{k, list_root, t, u, B32, NETWORK_ID};
use anyhow::{anyhow, bail, Result};
use std::collections::BTreeMap;
use std::path::Path;

pub const GENESIS_MS: u64 = 20771 * 86_400_000 - 43_200_000;
pub const SLOT_MS: u64 = 30_000;
const ZERO: B32 = [0; 32];

fn bit(p: &B32, i: usize) -> bool {
    (p[i >> 3] >> (7 - (i & 7))) & 1 == 1
}

/// Hash of the sub-trie holding `items` (sorted by path, distinct, sharing the first `depth` bits).
fn node_hash(items: &[(B32, B32)], depth: usize) -> B32 {
    match items.len() {
        0 => ZERO,
        1 => k(&[&t("6529.StateLeaf.v1"), &items[0].0, &items[0].1]),
        _ => {
            let split = items.partition_point(|x| !bit(&x.0, depth));
            let l = node_hash(&items[..split], depth + 1);
            let r = node_hash(&items[split..], depth + 1);
            k(&[&t("6529.StateNode.v1"), &l, &r])
        }
    }
}

/// Tagged root of one state trie over `kv` (key -> value including its 4-byte prefix).
pub fn tree_root(tag: &str, kv: &BTreeMap<Vec<u8>, Vec<u8>>) -> (B32, usize) {
    let mut items: Vec<(B32, B32)> = kv.iter().map(|(key, v)| (k(&[&t("6529.StatePath.v1"), key]), k(&[v]))).collect();
    items.sort();
    items.dedup_by(|a, b| a.0 == b.0);
    let n = items.len();
    (k(&[&t(tag), &u(n as u64), &node_hash(&items, 0)]), n)
}

/// Both trie roots of a full store: keys starting 0x0c go to the registration trie, the rest to the app trie.
pub fn roots(rec: &BTreeMap<Vec<u8>, Vec<u8>>) -> ((B32, usize), (B32, usize)) {
    let (t2, t1): (BTreeMap<_, _>, BTreeMap<_, _>) = rec.iter().map(|(a, b)| (a.clone(), b.clone())).partition(|(key, _)| key[0] == 0x0c);
    (tree_root("6529.AppStateRoot.v1", &t1), tree_root("6529.RegistrationRoot.v1", &t2))
}

/// ListAcc wire: u64 count | u32 n | n x bytes32 (n = popcount(count)).
pub fn listacc_decode(b: &[u8]) -> Result<(u64, Vec<B32>)> {
    if b.len() < 12 {
        bail!("short ListAcc");
    }
    let count = u64::from_be_bytes(b[..8].try_into()?);
    let n = u32::from_be_bytes(b[8..12].try_into()?) as usize;
    if b.len() != 12 + 32 * n || n != count.count_ones() as usize {
        bail!("bad ListAcc");
    }
    Ok((count, (0..n).map(|i| b[12 + 32 * i..44 + 32 * i].try_into().unwrap()).collect()))
}

/// `ListAcc::root`: K(T(tag) | U(count) | peaks bagged right to left); empty top = 32 zero bytes.
pub fn listacc_root(tag: &str, count: u64, peaks: &[B32]) -> B32 {
    let top = match peaks.split_last() {
        None => ZERO,
        Some((last, rest)) => rest.iter().rev().fold(*last, |acc, p| k(&[&t("6529.MerkleNode.v1"), p, &acc])),
    };
    k(&[&t(tag), &u(count), &top])
}

pub struct SchedEntry {
    pub version: u32,
    pub params: Vec<(u16, Vec<u8>)>,
    pub a: u64,
    pub b: u64,
    pub word: B32,
}

/// The embedded 1472-byte release schedule (kind 0x4111 ver 1).
pub fn parse_schedule(d: &[u8]) -> Result<Vec<SchedEntry>> {
    if d.len() < 8 || d[..4] != [0x41, 0x11, 0, 1] {
        bail!("not a schedule file");
    }
    let cnt = u32::from_be_bytes(d[4..8].try_into()?);
    let mut o = 8;
    let mut out = vec![];
    for _ in 0..cnt {
        let version = u32::from_be_bytes(d[o..o + 4].try_into()?);
        let n = u32::from_be_bytes(d[o + 4..o + 8].try_into()?);
        o += 8;
        let mut params = vec![];
        for _ in 0..n {
            let id = u16::from_be_bytes(d[o..o + 2].try_into()?);
            let l = u32::from_be_bytes(d[o + 2..o + 6].try_into()?) as usize;
            o += 6;
            params.push((id, d[o..o + l].to_vec()));
            o += l;
        }
        let a = u64::from_be_bytes(d[o..o + 8].try_into()?);
        let b = u64::from_be_bytes(d[o + 8..o + 16].try_into()?);
        let word: B32 = d[o + 16..o + 48].try_into()?;
        o += 48;
        out.push(SchedEntry { version, params, a, b, word });
    }
    if o != d.len() {
        bail!("schedule trailing bytes");
    }
    Ok(out)
}

fn entry_leaf(e: &SchedEntry) -> B32 {
    let mut enc = vec![0x41, 0x10, 0, 1];
    enc.extend((e.params.len() as u32).to_be_bytes());
    for (id, v) in &e.params {
        enc.extend(id.to_be_bytes());
        enc.extend((v.len() as u32).to_be_bytes());
        enc.extend(v);
    }
    let ph = k(&[&t("6529.RuleParams.v1"), &k(&[&enc])]);
    k(&[&t("6529.RuleSchedule.v2"), &u(e.version), &ph, &u(e.a), &u(e.b), &e.word])
}

/// `RuleScheduleRoot` over the entries activated at `slot`.
pub fn schedule_root(ents: &[SchedEntry], slot: u64) -> B32 {
    let leaves: Vec<B32> = ents.iter().filter(|e| e.a <= slot).map(entry_leaf).collect();
    list_root("6529.RuleScheduleRoot.v2", &leaves)
}

pub struct Words {
    pub r: B32,
    pub tree1: B32,
    pub tree2: B32,
    pub b80: B32,
    pub tdh: B32,
    pub roster_d: B32,
    pub roster_d1: B32,
    pub txh: B32,
    pub sched: B32,
    pub height: u64,
    pub slot_start_ms: u64,
    pub epoch: u64,
    pub next_day_slot: u64,
    pub rule: u32,
}

/// `StateCommitment::hash`: 18 words of 32 bytes.
pub fn commitment(w: &Words) -> B32 {
    k(&[
        &t("6529.State.v2"), &w.r, &u(w.rule), &u(w.height), &u(w.slot_start_ms), &u(w.epoch),
        &w.tree1, &w.tree2, &ZERO, &w.b80, &w.tdh, &ZERO, &w.roster_d, &w.roster_d1,
        &u(w.next_day_slot), &ZERO, &w.txh, &w.sched,
    ])
}

pub struct StateRootReport {
    pub height: u64,
    pub slot: u64,
    pub tree1_leaves: usize,
    pub tree2_leaves: usize,
    pub computed: B32,
    pub header: B32,
    pub ok: bool,
}

pub fn load_records(text: &str) -> Result<BTreeMap<Vec<u8>, Vec<u8>>> {
    let mut m = BTreeMap::new();
    for l in text.lines().filter(|l| !l.starts_with('#') && !l.trim().is_empty()) {
        let mut p = l.split_whitespace();
        let (key, v) = (p.next().ok_or_else(|| anyhow!("bad record"))?, p.next().ok_or_else(|| anyhow!("bad record"))?);
        m.insert(hex::decode(key)?, hex::decode(v)?);
    }
    Ok(m)
}

/// Recompute the state root of the block the export was taken after (spec update 5): `dir` holds
/// `state-live.txt`, `beside-37846.txt` (the Beside after block height+1), `header-37846.hex`, `schedule-v1-v5.bin`.
pub fn verify_dir(dir: &Path) -> Result<StateRootReport> {
    let rec = load_records(&std::fs::read_to_string(dir.join("state-live.txt"))?)?;
    let hb = hex::decode(std::fs::read_to_string(dir.join("header-37846.hex"))?.trim())?;
    let rule = u32::from_be_bytes(hb[32..36].try_into()?);
    let slot = u64::from_be_bytes(hb[36..44].try_into()?);
    let height = u64::from_be_bytes(hb[44..52].try_into()?);
    let header: B32 = hb[212..244].try_into()?;
    let ((t1, n1), (t2, n2)) = roots(&rec);
    let beside = std::fs::read_to_string(dir.join("beside-37846.txt"))?;
    let blob_hex = beside.lines().find_map(|l| l.strip_prefix("blob_hex ")).ok_or_else(|| anyhow!("no blob_hex"))?;
    let blob = hex::decode(blob_hex.trim())?;
    let o = 127;
    let l1 = u32::from_be_bytes(blob[o..o + 4].try_into()?) as usize;
    let a1 = &blob[o + 4..o + 4 + l1];
    let o2 = o + 4 + l1;
    let l2 = u32::from_be_bytes(blob[o2..o2 + 4].try_into()?) as usize;
    let a2 = &blob[o2 + 4..o2 + 4 + l2];
    let b32: B32 = blob[o2 + 4 + l2..].try_into().map_err(|_| anyhow!("bad Beside bytes32"))?;
    // The exported blob is the Beside after block height+1: TxHistory count height+1 is odd, so drop its last peak.
    let (cnt, peaks) = listacc_decode(a1)?;
    if cnt != height + 1 || cnt % 2 == 0 {
        bail!("unexpected TxHistory count {cnt}");
    }
    let txh = listacc_root("6529.TxHistory.v2", cnt - 1, &peaks[..peaks.len() - 1]);
    let (c2, p2) = listacc_decode(a2)?;
    let tdh = listacc_root("6529.TdhCycleAcc.v1", c2, &p2);
    let sched = schedule_root(&parse_schedule(&std::fs::read(dir.join("schedule-v1-v5.bin"))?)?, slot);
    let slot_start_ms = GENESIS_MS + SLOT_MS * slot;
    let day = (slot_start_ms / 86_400_000) as u32;
    let roster = |d: u32| {
        let mut key = vec![0x0c, 0x17];
        key.extend(d.to_be_bytes());
        rec.get(&key).map(|v| -> B32 { v[4..36].try_into().unwrap() })
    };
    // roster(D) is required; roster(D+1) is optional (absent => zero word and zero next-day slot).
    let rd = roster(day).ok_or_else(|| anyhow!("no roster record for day {day}"))?;
    let (rd1, next) = match roster(day + 1) {
        Some(r) => (r, (((day as u64 + 1) * 86_400_000) - GENESIS_MS) / SLOT_MS),
        None => (ZERO, 0),
    };
    let w = Words { r: NETWORK_ID, tree1: t1, tree2: t2, b80: b32, tdh, roster_d: rd, roster_d1: rd1, txh, sched, height, slot_start_ms, epoch: slot / 8, next_day_slot: next, rule };
    let computed = commitment(&w);
    Ok(StateRootReport { height, slot, tree1_leaves: n1, tree2_leaves: n2, computed, header, ok: computed == header })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn state_root_37846() {
        let r = verify_dir(Path::new("testdata/state-full")).unwrap();
        assert!(r.ok, "computed {} header {}", hex::encode(r.computed), hex::encode(r.header));
        assert_eq!((r.tree1_leaves, r.tree2_leaves), (4649, 4431));
    }
}
