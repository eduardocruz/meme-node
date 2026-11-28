//! R2: the Beside accumulators (TxHistory.v2, TdhCycleAcc.v1, b32) recomputed from block bodies alone (spec BESIDE.md,
//! `tools/beside_check.py`). Starts from the empty genesis Beside and compares with every exported Beside.
use crate::body::Body;
use crate::hash::*;
use crate::state::listacc_decode;
use anyhow::{anyhow, Result};
use std::collections::HashMap;
use std::path::Path;

/// A Merkle-mountain-range frontier (`ListAcc`): peaks big to small, count = leaves pushed.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct ListAcc {
    pub count: u64,
    pub peaks: Vec<B32>,
}

impl ListAcc {
    /// `chain_tx::hash::ListAcc::try_push`.
    pub fn push(&mut self, leaf: B32) {
        let node_tag = t("6529.MerkleNode.v1");
        let mut node = leaf;
        let mut c = self.count;
        while c & 1 == 1 {
            let p = self.peaks.pop().expect("peak");
            node = k(&[&node_tag, &p, &node]);
            c >>= 1;
        }
        self.peaks.push(node);
        self.count += 1;
    }
}

/// `BodyRoots::txs_root`: list root over the tx leaves of section 6 (the empty-list root without section 6).
pub fn txs_section_root(txs: &[Vec<u8>]) -> Result<B32> {
    let tag = t("6529.TxLeaf.v1");
    let mut lv = Vec::new();
    for tx in txs {
        lv.push(k(&[&tag, &crate::tx::tx_id(tx)?, &k(&[&tx[crate::tx::sigs_start(tx)?..]])]));
    }
    Ok(list_root("6529.BodySection.v1", &lv))
}

/// `chain_exec::end::history_leaf` [verified 835/835 pushes]; `ctx` is the 128-byte section-1 item.
pub fn history_leaf(height: u64, ctx: &[u8], txs_root: &B32, n_txs: u64) -> B32 {
    k(&[&t("6529.TxHistoryLeaf.v2"), &u(height), &u(be(&ctx[8..16])), &k(&[ctx]), txs_root, &u(n_txs)])
}

/// `TdhDailyApply::daily_cycle_root` over a kind-1 section-2 item (286 bytes).
pub fn tdh_cycle_leaf(b: &[u8]) -> B32 {
    k(&[
        &t("6529.TdhCycleRoot.v1"),
        &crate::tdh_commit::domain(),
        &u(be(&b[2..6])),
        &u(be(&b[6..14])),
        &b[14..46],
        &u(be(&b[46..54])),
        &b[54..86],
        &u(be(&b[86..94])),
        &b[94..126],
        &u(be(&b[126..130])),
        &u(be(&b[130..134])),
        &u(be(&b[134..142])),
        &b[142..174],
        &u(be(&b[174..178])),
    ])
}

#[derive(Default, Debug)]
pub struct BesideReport {
    pub blocks: u64,
    pub tx_pushes: u64,
    pub cycle_pushes: u64,
    pub exported: u64,
    pub tx_match: u64,
    pub tdh_match: u64,
    pub b32_match: u64,
    pub all_match: u64,
    pub first_diff: Option<u64>,
}

type Exported = (u64, ListAcc, ListAcc, B32);

/// root of the block the record belongs to -> records (height, TxHistory, TdhCycleAcc, b32). The export entry named height
/// h carries the record of block h+1; its payload is kind | root | parent | slot | height | day | len ListAcc | len ListAcc | b32.
fn exported(path: &Path) -> Result<HashMap<B32, Vec<Exported>>> {
    use std::io::Read;
    let mut s = String::new();
    flate2::read::GzDecoder::new(std::fs::File::open(path)?).read_to_string(&mut s)?;
    let mut out: HashMap<B32, Vec<Exported>> = HashMap::new();
    for l in s.lines().filter(|l| !l.trim().is_empty()) {
        let e: serde_json::Value = serde_json::from_str(l)?;
        let (Some(bh), Some(rt)) = (e["beside_hex"].as_str(), e["root"].as_str()) else { continue };
        let (b, par) = (unhex(bh)?, unhex(rt)?);
        let Some(i) = b.windows(par.len()).position(|w| w == par.as_slice()) else { continue };
        if i < 33 || b[i - 33] != 1 {
            continue;
        }
        let p = &b[i - 33..];
        if p.len() < 89 {
            continue;
        }
        let root: B32 = p[1..33].try_into()?;
        let h = be(&p[73..81]) as u64;
        let l1 = be(&p[85..89]) as usize;
        if p.len() < 89 + l1 + 4 {
            continue;
        }
        let a1 = &p[89..89 + l1];
        let mut o = 89 + l1;
        let l2 = be(&p[o..o + 4]) as usize;
        if p.len() < o + 4 + l2 + 32 {
            continue;
        }
        let a2 = &p[o + 4..o + 4 + l2];
        o += 4 + l2;
        let (Ok((c1, p1)), Ok((c2, p2))) = (listacc_decode(a1), listacc_decode(a2)) else { continue };
        out.entry(root).or_default().push((h, ListAcc { count: c1, peaks: p1 }, ListAcc { count: c2, peaks: p2 }, p[o..o + 32].try_into()?));
    }
    Ok(out)
}

/// `chain`: canonical blocks 1..tip in order as (height, block root, body).
pub fn check(chain: &[(u64, B32, &Body)], export: &Path) -> Result<BesideReport> {
    let exp = exported(export)?;
    let (mut th, mut td, mut b32) = (ListAcc::default(), ListAcc::default(), [0u8; 32]);
    let mut r = BesideReport::default();
    for (h, root, body) in chain {
        let sec = |id: u16| body.sections.iter().find(|s| s.0 == id).map(|s| s.1.as_slice()).unwrap_or(&[]);
        let ctx = sec(1).first().ok_or_else(|| anyhow!("block {h}: no section 1"))?;
        let txs = sec(6);
        th.push(history_leaf(*h, ctx, &txs_section_root(txs)?, txs.len() as u64));
        r.tx_pushes += 1;
        for it in sec(2) {
            if be(&it[..2]) == 1 && it.len() == 286 {
                b32 = tdh_cycle_leaf(it);
                td.push(b32);
                r.cycle_pushes += 1;
            }
        }
        r.blocks += 1;
        for e in exp.get(root).into_iter().flatten().filter(|e| e.0 == *h) {
            r.exported += 1;
            let ok = (e.1 == th, e.2 == td, e.3 == b32);
            r.tx_match += ok.0 as u64;
            r.tdh_match += ok.1 as u64;
            r.b32_match += ok.2 as u64;
            if ok.0 && ok.1 && ok.2 {
                r.all_match += 1;
            } else if r.first_diff.is_none() {
                r.first_diff = Some(*h);
            }
        }
    }
    Ok(r)
}
