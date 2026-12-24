//! Fee / RU / outcome model of NON-TRANSFER transactions and the results-root leaf (spec FEE-MARKET 5, tools/nontransfer_results.py).
//!
//! Evidence: [BIN] (0.27.1 disassembly) and [INF]; no non-transfer op is in the chain archive, so nothing here is checked on chain data. The
//! pieces shared with transfers (sigWork, 0x901 base work, `Fee::charge`, 50 RU per new state byte, the envelope records) are [verified].
//!
//! The functions are the production ones: `charge` is called by `tx_exec::execute_txs`, `base_op_work` is `exec::base_op_work` (the handler
//! dispatch uses it), `sig_work` is the tx envelope work. What is a model here is only `handler_variants`: the new-state bytes of a handler
//! depend on pre-state flags (counter exists, queue head exists, ...) that a block alone does not show, so every combination is enumerated
//! and `solve` searches for the one that reproduces the header's RU sum and results root.
use crate::exec::Body;
use crate::hash::*;
use crate::opschema::{self, Val};
use crate::tx::{self, Signature};
use anyhow::{bail, Result};

pub const SIG_SECP256K1: u64 = 90_000;
pub const SIG_OTHER: u64 = 20_000;
/// Meter state price: RU per byte of new state (Rules+0x3a8).
pub const STATE_RU_PER_BYTE: u64 = 50;
/// Result code of `Meter::add` / envelope over maxWork.
pub const WORK_EXHAUSTED: u16 = 0x1009;

/// Base opWork of an op at a rule version (None = no handler at that rule; admission refuses it). One table, shared with the executor.
pub fn base_op_work(op: u16, rule: u32) -> Option<u64> {
    crate::exec::base_op_work(op, rule)
}

/// `work::signatures_work` 0x103348cf0: roles 0, 2, 4 and (0.3.30) 5; key type 1 = 90000, 2 = 20000, anything else has no sigWork (reject).
/// Role 5 is IDENTITY_MERGE's MERGE_SOURCE entry: the public validator's `chain_tx::work::signatures_work` (commit bd0c606) lists it beside role 0, the co-signers (2), the joiner (4) and the sponsor, "each a
/// secp256k1 signature's as a co-signer's" (P61, rule version 10). Before 0.3.30 it was left out [INF], and the 90,000 RU of the consent signature were hidden in the fitted base work of 0x113.
pub fn sig_work(sigs: &[Signature]) -> Result<u64> {
    // the official `work::signatures_work` (re-expressed in `envelope`): roles 0, 1 (sponsor), 2, 4, 5, 6 (NEW_SIGNER) and 8, each at its key type's price (docs/TX-ENVELOPE.md)
    match crate::envelope::signatures_work(sigs) {
        Some(w) => Ok(w),
        None => bail!("signature key type without a sigWork"),
    }
}

/// `Fee::charge` 0x10335be00 [BIN]: the fee and the computation word of a charged tx, or None when the block would be invalid / internal error
/// (ru 0 or above maxWork, maxFee below the base fee). With code 0x1009 the RU charged is maxWork whatever the meter says.
/// fee = size * p1 + ru * p2 + min((maxFee - base) / ru, tipPerRU) * ru.
pub fn charge(size: u64, ru: u64, p1: u128, p2: u128, max_fee: u128, tip_per_ru: u128, max_work: u64, code: u16) -> Option<(u128, u64)> {
    let ru = if code == WORK_EXHAUSTED { max_work } else { ru };
    if ru == 0 || ru > max_work {
        return None;
    }
    let base = (size as u128).checked_mul(p1)?.checked_add((ru as u128).checked_mul(p2)?)?;
    if max_fee < base {
        return None;
    }
    let tip = ((max_fee - base) / ru as u128).min(tip_per_ru).checked_mul(ru as u128)?;
    Some((base.checked_add(tip)?, ru))
}

/// Size of a state record: 64 + key + value (value includes its 4-byte tag/version header). `record_size` 0x103348940.
pub fn rec(klen: u64, vlen: u64) -> u64 {
    64 + klen + vlen
}
pub const NONCE_REC: u64 = 64 + 70 + 12; // 146
pub const PROVE_REC: u64 = 64 + 22 + 4; // 90
pub const NUM_ASSIGN: u64 = 302; // numbers::assign: 0004 + 0005 (151 + 151)
pub const NUM_COUNTER_NEW: u64 = 111; // 0003 counter [INF]
pub const Q_HEAD: u64 = 95;
pub const Q_BUCKET: u64 = 87;
pub fn q_item(n: u64) -> u64 {
    133 + n
}

/// New state bytes of the envelope: the 0202 nonce record (new iff the tx nonce is 0 [INF]) and the 0904 prove marker of a bare secp256k1 wallet
/// (principal 0, key class 1) that has none.
pub fn envelope_bytes(nonce: u64, key_type: u8, principal_zero: bool, prove_marker_present: bool) -> u64 {
    let mut n = if nonce == 0 { NONCE_REC } else { 0 };
    if key_type == 1 && principal_zero && !prove_marker_present {
        n += PROVE_REC;
    }
    n
}

/// Failure codes (code, detail) of each op's handler, in handler order [BIN]; none seen on chain.
pub fn fail_codes(op: u16) -> &'static [(u16, u32)] {
    match op {
        0x101 => &[(0x210a, 0), (0x2101, 0), (0x210e, 0), (0x2102, 0), (0x2105, 0x10000), (0x2106, 0), (0x2107, 0), (0x2103, 0x20000), (0x2104, 0x20000)],
        0x102 => &[(0x1005, 0), (0x1001, 0x10000), (0x100c, 0x20000), (0x1008, 0x10000)],
        0x201 => &[(0x2202, 0x10000), (0x2201, 0x30000)],
        0x301 => &[(0x100e, 0xa0000), (0x2204, 0x20000), (0x2101, 0x20000), (0x2301, 0), (0x2302, 0)],
        0x303 => &[(0x1002, 0x10000), (0x1004, 0x10000), (0x1001, 0x20000), (0x2304, 0x10000), (0x1008, 0x20000)],
        _ => &[],
    }
}

fn vlen(v: &Val) -> u64 {
    match v {
        Val::Str(s) => s.len() as u64,
        Val::Bytes(b) | Val::BytesN(b) => b.len() as u64,
        Val::Arr(a) => a.len() as u64,
        _ => 0,
    }
}
fn nw(x: bool) -> &'static str {
    if x { "new" } else { "old" }
}

/// One way the handler can come out: (label naming the unknown state flags, new state bytes, extra Meter::add work).
pub type Variant = (String, u64, u64);

/// Handler new bytes and extra work per op, success path. Unknown pre-state flags are enumerated; an empty list = op not modelled.
pub fn handler_variants(op: u16, body: &Val, rule: u32) -> Vec<Variant> {
    let b = Body(body);
    let mut out = vec![];
    match op {
        0x901 => {
            // BalanceTransfer with optional fields, same handler as the verified transfer: a recipient without a balance record costs 453 bytes
            for new in [false, true] {
                out.push((format!("recipient {}", if new { "new" } else { "known" }), if new { 453 } else { 0 }, 0));
            }
        }
        0x101 => {
            if b.opt("legacyId").is_some() {
                return out; // needs tdh::cluster_of and the 0108 reservation: state
            }
            let h = vlen(b.f("handle"));
            let c = vlen(b.f("profileDocCid"));
            // Which path rule 5 takes is CONTESTED (OPS-HANDLERS-1xx 4 / 9f / 9i: native_membership closed as false for rules 1-5): both are
            // enumerated for rules < 6; rule 6 is native for certain.
            let paths: &[&str] = if rule < 6 { &["legacy", "native"] } else { &["native"] };
            for path in paths {
                let mut base = (158 + h) + 160 + 122 + 123 + NUM_ASSIGN + (NUM_ASSIGN + NUM_COUNTER_NEW) + if h > 0 { 119 + h } else { 0 };
                if c > 0 || *path == "legacy" {
                    base += 118 + c;
                }
                let bws: &[u64] = if *path == "legacy" { &[1500, 3000] } else { &[0] };
                for c1 in [0u64, 1] {
                    for lg in [0u64, 1] {
                        for bw in bws {
                            let mut lab = format!("{path} path, kind-1 counter {}, 0117 log {}", nw(c1 == 1), if lg == 1 { "first" } else { "exists" });
                            if *path == "legacy" {
                                lab += &format!(", bind work {bw}");
                            }
                            out.push((lab, base + if c1 == 1 { NUM_COUNTER_NEW } else { 0 } + if lg == 1 { 114 } else { 0 }, *bw));
                        }
                    }
                }
            }
        }
        0x102 => {
            // profile replace rewrites 0104; growth = new docCid length - old, only if positive (old length is state)
            let n = vlen(b.f("docCid"));
            for old in 0..=64u64 {
                out.push((format!("old docCid {old} bytes"), n.saturating_sub(old), 0));
            }
        }
        0x201 => {
            // NONCE_SKIP rewrites the 0202 next of (key, lane); a lane without a record costs 146
            for new in [false, true] {
                out.push((format!("target lane record {}", if new { "new" } else { "exists" }), if new { NONCE_REC } else { 0 }, 0));
            }
        }
        0x301 => {
            if b.u("granteeKind") != 1 {
                return out; // grant to a principal: status 0xb, not executable
            }
            let cap = rec(34, 114 + 2 * vlen(b.f("ops")) + 34 * vlen(b.f("scopes")) + 65 * vlen(b.f("budgets")));
            let sk = rec(66, 60 + vlen(b.f("granteePublicKey")));
            for m in 0..16u32 {
                let (c6, c7, qh, qb) = (m & 8 != 0, m & 4 != 0, m & 2 != 0, m & 1 != 0);
                out.push((
                    format!("counter6 {}, counter7 {}, queue head {}, bucket {}", nw(c6), nw(c7), nw(qh), nw(qb)),
                    cap + sk + 2 * NUM_ASSIGN + if c6 { NUM_COUNTER_NEW } else { 0 } + if c7 { NUM_COUNTER_NEW } else { 0 } + q_item(0) + if qh { Q_HEAD } else { 0 } + if qb { Q_BUCKET } else { 0 },
                    0,
                ));
            }
        }
        0x303 => {
            // revoke: three rewrites in place, one new queue item (revocation event)
            for m in 0..4u32 {
                let (qh, qb) = (m & 2 != 0, m & 1 != 0);
                out.push((format!("queue head {}, bucket {}", nw(qh), nw(qb)), q_item(64) + if qh { Q_HEAD } else { 0 } + if qb { Q_BUCKET } else { 0 }, 0));
            }
        }
        _ => {}
    }
    out
}

/// Parts of the RU of one outcome.
#[derive(Debug, Clone, PartialEq)]
pub struct Parts {
    pub sig: u64,
    pub op: u64,
    pub env_bytes: u64,
    pub handler_bytes: u64,
}

/// One outcome the model allows for a signed tx.
#[derive(Debug, Clone)]
pub struct Cand {
    pub code: u16,
    pub detail: u32,
    pub ru: u64,
    pub fee: u128,
    pub label: String,
    pub parts: Parts,
}

/// All outcomes the model allows for one signed tx, with the unknown state flags enumerated. Empty when the op is not modelled.
/// `policy_len` = length of the principal's 0109 value (12 RU per byte of opWork when the tx principal is non-zero).
pub fn candidates(tx_bytes: &[u8], rule: u32, p1: u128, p2: u128, policy_len: u64) -> Result<Vec<Cand>> {
    let x = tx::parse_tx(tx_bytes)?;
    let d = opschema::decode_tx(tx_bytes)?;
    let e = &x.env;
    let Some(mut ow) = base_op_work(d.op_type, rule) else { return Ok(vec![]) };
    let sw = sig_work(&x.signatures)?;
    let size = tx_bytes.len() as u64;
    let principal_zero = e.principal == [0u8; 32];
    if !principal_zero {
        ow += 12 * policy_len;
    }
    let bare = e.key_type == 1 && principal_zero;
    let mut out: Vec<Cand> = vec![];
    let ch = |ru: u64, code: u16| charge(size, ru, p1, p2, e.max_fee, e.tip_per_ru, e.max_work, code);
    let proves: &[bool] = if bare { &[false, true] } else { &[true] };
    for &prove in proves {
        let eb = envelope_bytes(e.nonce, e.key_type, principal_zero, prove);
        let lab = if bare { format!("prove marker {}", if prove { "present" } else { "absent" }) } else { "principal-bound".to_string() };
        for (vl, hb, extra) in handler_variants(d.op_type, &d.body, rule) {
            let ru = sw + ow + extra + STATE_RU_PER_BYTE * (eb + hb);
            if let Some((fee, ru)) = ch(ru, 0) {
                out.push(Cand { code: 0, detail: 0, ru, fee, label: format!("ok: {lab}; {vl}"), parts: Parts { sig: sw, op: ow + extra, env_bytes: eb, handler_bytes: hb } });
            }
        }
        // user failure: handler state writes are dropped, envelope writes stay; RU = sigWork + opWork + 50 * envelope bytes
        let ru_f = sw + ow + STATE_RU_PER_BYTE * eb;
        for &(code, detail) in fail_codes(d.op_type) {
            if let Some((fee, ru)) = ch(ru_f, code) {
                out.push(Cand { code, detail, ru, fee, label: format!("fail 0x{code:04x}: {lab}"), parts: Parts { sig: sw, op: ow, env_bytes: eb, handler_bytes: 0 } });
            }
        }
        if let Some((fee, ru)) = ch(0, WORK_EXHAUSTED) {
            out.push(Cand { code: WORK_EXHAUSTED, detail: 0, ru, fee, label: "fail 0x1009 WORK_EXHAUSTED (RU = maxWork)".into(), parts: Parts { sig: sw, op: ow, env_bytes: eb, handler_bytes: 0 } });
        }
    }
    // equal (code, detail, ru, fee) outcomes are one candidate: the first label wins
    let mut seen = std::collections::BTreeSet::new();
    out.retain(|o| seen.insert((o.code, o.detail, o.ru, o.fee)));
    Ok(out)
}

/// Results-root leaf of one outcome.
pub fn leaf(tx_id: &B32, o: &Cand) -> B32 {
    k(&[&t("6529.TxResult.v1"), tx_id, &u(o.code as u128), &u(o.detail as u128), &u(o.fee), &u(o.ru as u128)])
}

/// The candidate of `tx` whose label starts with `label`; exactly one must match.
pub fn pick(tx_bytes: &[u8], rule: u32, p1: u128, p2: u128, label: &str) -> Result<Cand> {
    let mut m: Vec<Cand> = candidates(tx_bytes, rule, p1, p2, 0)?.into_iter().filter(|o| o.label.starts_with(label)).collect();
    if m.len() != 1 {
        bail!("{} candidates for {label:?}", m.len());
    }
    Ok(m.remove(0))
}

pub fn tx_id_of(tx_bytes: &[u8]) -> Result<B32> {
    Ok(opschema::decode_tx(tx_bytes)?.tx_id)
}

/// The fixed-offset 342-byte BalanceTransfer: the [verified] RU set of the transfers (code 0), rules 1-5.
fn transfer_candidates(tx_bytes: &[u8], p1: u128, p2: u128) -> Result<Vec<Cand>> {
    let x = tx::parse_tx(tx_bytes)?;
    let rus: [u64; 3] = if x.env.nonce == 0 { [152_600, 175_250, 157_100] } else { [145_300, 167_950, 157_100] };
    Ok(rus.iter().map(|&ru| Cand { code: 0, detail: 0, ru, fee: tx_bytes.len() as u128 * p1 + ru as u128 * p2, label: format!("transfer ru {ru}"), parts: Parts { sig: 0, op: 0, env_bytes: 0, handler_bytes: 0 } }).collect())
}

#[derive(Debug, PartialEq, Eq)]
pub enum SolveStatus {
    Ok,
    NeedState,
    Unmodelled,
}
pub struct Solved {
    pub status: SolveStatus,
    pub picks: Vec<Cand>,
    pub nodes: usize,
}

/// Search the candidate outcomes of every tx for one whose RU sum is `used_ru` and whose results root is `target_root`.
pub fn solve(txs: &[Vec<u8>], rule: u32, p1: u128, p2: u128, used_ru: u64, target_root: &B32, node_cap: usize) -> Result<Solved> {
    let mut ids = vec![];
    let mut cl: Vec<Vec<Cand>> = vec![];
    for t in txs {
        let x = tx::parse_tx(t)?;
        let is_transfer = x.op_type == 0x901 && t.len() == 342 && matches!(x.op, tx::Op::Transfer(_));
        if is_transfer && (1..=5).contains(&rule) {
            cl.push(transfer_candidates(t, p1, p2)?);
            ids.push(tx::tx_id(t)?);
        } else {
            let c = candidates(t, rule, p1, p2, 0)?;
            if c.is_empty() {
                return Ok(Solved { status: SolveStatus::Unmodelled, picks: vec![], nodes: 0 });
            }
            ids.push(tx_id_of(t)?);
            cl.push(c);
        }
    }
    let n = cl.len();
    let (mut slo, mut shi) = (vec![0u64; n + 1], vec![0u64; n + 1]);
    for i in (0..n).rev() {
        slo[i] = slo[i + 1] + cl[i].iter().map(|o| o.ru).min().unwrap();
        shi[i] = shi[i + 1] + cl[i].iter().map(|o| o.ru).max().unwrap();
    }
    struct S<'a> {
        cl: &'a [Vec<Cand>],
        ids: &'a [B32],
        slo: &'a [u64],
        shi: &'a [u64],
        target: &'a B32,
        nodes: usize,
        cap: usize,
        found: Option<Vec<usize>>,
    }
    fn go(s: &mut S, i: usize, left: i128, acc: &mut Vec<usize>) {
        if s.found.is_some() || s.nodes > s.cap {
            return;
        }
        s.nodes += 1;
        if i == s.cl.len() {
            if left == 0 {
                let res: Vec<_> = acc.iter().enumerate().map(|(j, &c)| { let o = &s.cl[j][c]; (s.ids[j], o.code as u128, o.detail as u128, o.fee, o.ru as u128) }).collect();
                if &crate::body::results_root(&res) == s.target {
                    s.found = Some(acc.clone());
                }
            }
            return;
        }
        if left < s.slo[i] as i128 || left > s.shi[i] as i128 {
            return;
        }
        for c in 0..s.cl[i].len() {
            acc.push(c);
            go(s, i + 1, left - s.cl[i][c].ru as i128, acc);
            acc.pop();
        }
    }
    let mut s = S { cl: &cl, ids: &ids, slo: &slo, shi: &shi, target: target_root, nodes: 0, cap: node_cap, found: None };
    go(&mut s, 0, used_ru as i128, &mut vec![]);
    let nodes = s.nodes;
    Ok(match s.found {
        Some(f) => Solved { status: SolveStatus::Ok, picks: f.iter().enumerate().map(|(j, &c)| cl[j][c].clone()).collect(), nodes },
        None => Solved { status: SolveStatus::NeedState, picks: vec![], nodes },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    const P1: u128 = 1_600_000_000_000;
    const P2: u128 = 16_000_000_000;
    #[test]
    fn charge_cases() {
        // the verified transfer fee: 342 bytes, 145,300 RU, no tip
        assert_eq!(charge(342, 145_300, P1, P2, 10u128.pow(30), 0, 185_300, 0), Some((342 * P1 + 145_300 * P2, 145_300)));
        assert_eq!(charge(342, 5, 1, 1, 10u128.pow(30), 0, 185_300, WORK_EXHAUSTED), Some((342 + 185_300, 185_300)));
        assert_eq!(charge(342, 0, 1, 1, 10u128.pow(30), 0, 185_300, 0), None);
        assert_eq!(charge(342, 185_301, 1, 1, 10u128.pow(30), 0, 185_300, 0), None);
        assert_eq!(charge(10, 10, 1, 1, 100, 3, 50, 0), Some((20 + 30, 10))); // tip = min((100-20)/10, 3) * 10
        assert_eq!(charge(10, 10, 1, 1, 19, 3, 50, 0), None); // maxFee below base
    }
    #[test]
    fn transfer_ru_set_from_shared_parts() {
        // sigWork + 0x901 base + 50 x (envelope + recipient bytes) reproduces the verified RU values
        let ru = |nonce, new_rec: bool, unproven: bool| SIG_SECP256K1 + base_op_work(0x901, 5).unwrap() + STATE_RU_PER_BYTE * (envelope_bytes(nonce, 1, true, !unproven) + if new_rec { 453 } else { 0 });
        assert_eq!(ru(1, false, false), 145_300);
        assert_eq!(ru(0, false, false), 152_600);
        assert_eq!(ru(0, true, false), 175_250);
        assert_eq!(ru(1, true, false), 167_950);
        assert_eq!(ru(0, false, true), 157_100); // nonce 0 and no 0904 marker
    }
    #[test]
    fn base_work_rule_split() {
        assert_eq!(base_op_work(0x101, 5), Some(27_300));
        assert_eq!(base_op_work(0x101, 6), Some(61_300));
        assert_eq!(base_op_work(0x10f, 5), None);
        assert_eq!(base_op_work(0x104, 6), None);
    }
}
