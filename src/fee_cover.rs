//! Fee cover of validator 0.29.0 (rule 7): who pays the fee of a tx, what is reserved, which checks reject it, what `fees::pay` credits and refunds
//! (STATE-TRANSITION V52; port of the spec's `tools/fee_cover.py`, checked by the 67 vectors of `fee_cover.json`).
//!
//! [BIN] `fees::cover` 0x102bc86d0, `FeeRules::fee` 0x1034d5620, `anchor_tip` 0x10333efd0, `take_reserve` 0x10333f5a0, `Fee::charge` 0x1034d5070, `pay` 0x103341800.
//! Call order in `execute_charged`: `nonce::check`, `cover`, `check`, envelope writes, `take_reserve` (into the envelope overlay), the handler, `pay`.
//! A cover error (fault) comes before any charge, so it is an admission reject (block invalid) [INF].
use crate::hash::B32;

pub const U128: u128 = u128::MAX;
pub const MS_DAY: u64 = 86_400_000;
pub const FEE_UNCOVERED: u16 = 0x305;
pub const FEE_ALLOWANCE_SPENT: u16 = 0x214;
pub const DETAIL_ANCHOR_TIP: u32 = 0x10f0000;

/// `Op::code` table 0x104e3fd28: tag -> op id.
pub const TAG_CODE: [u16; 51] = [
    0x101, 0x102, 0x103, 0x104, 0x201, 0x301, 0x302, 0x303, 0x701, 0x901, 0x105, 0x106, 0x10a, 0x10b, 0x108, 0x109, 0x10c, 0x902, 0x903, 0x904, 0x905, 0x10d, 0x10e, 0x10f, 0x110, 0x120, 0x121, 0x401, 0x402,
    0x403, 0x404, 0x501, 0x502, 0x503, 0x504, 0x601, 0x602, 0x603, 0x604, 0x605, 0x606, 0x607, 0x608, 0x609, 0x60a, 0x610, 0x611, 0x801, 0x802, 0x803, 0x804,
];
/// The fee class only depends on whether the op is one of the five the official `fees::payer_of` / `cover` single out (IDENTITY_CREATE, PENDING_CLAIM, AWARD_CLAIM, IDENTITY_KEEP, IDENTITY_LEAVE; chain-exec
/// `fees.rs`, validator 0.31.18). Every other op of every rule (the 0.29.0 table's 46 others and everything rules 10..19 added) pays as `Payer::Principal` / `AddressAccount` whatever its code, so the tag is total:
/// an op beyond the table gets the neutral stand-in. (Until 0.3.43 an op beyond the 51-entry table returned `None` and `tx_exec` substituted the same tag.)
pub fn tag_of(op: u16) -> Option<u8> {
    Some(TAG_CODE.iter().position(|c| *c == op).map_or(T_RULE10_OTHER, |i| i as u8))
}
/// [INF] Stand-in tag of the rule-10 ops IDENTITY_MERGE 0x113 / IDENTITY_MERGE_STEP 0x114: the 0.29.0 `Op::code` table (51 tags) predates them and the 0.31.1 table is not read. `cover` only
/// distinguishes the tags 0x00, 0x12, 0x14, 0x15 and 0x16 (`payer_class`, `keep_cap`), so any other value gives the same fee cover; 0xff cannot collide with a table position.
pub const T_RULE10_OTHER: u8 = 0xff;
pub const T_CREATE: u8 = 0x00;
pub const T_PENDING_CLAIM: u8 = 0x12;
pub const T_AWARD_CLAIM: u8 = 0x14;
pub const T_KEEP: u8 = 0x15;
pub const T_LEAVE: u8 = 0x16;

/// The fields of the signed tx that `cover` reads (SignedTx offsets of V52.1).
#[derive(Clone, Debug)]
pub struct CoverTx {
    pub tag: u8,
    pub principal: B32,
    pub key_id: B32,
    pub auth_ref: B32,
    pub key_type: u8,
    pub max_fee: u128,
    pub tip: u128,
    pub size: u128,
    pub max_work: u64,
    /// claimed pending ids (tag 0x12 only)
    pub items: Vec<B32>,
    /// AWARD_CLAIM's body `amount` (tag 0x14 only; 0 = all of the claimable): the payer's funds are the claimed amount (official `payer_of`, `Payer::ClaimedAmount`), not the claimable
    pub claim_amount: u128,
}

/// The state `cover` reads.
pub trait CoverView {
    /// `0901` balance of (holder kind, holder word) in the native asset; absent = 0.
    fn bal(&self, kind: u8, holder: &B32) -> u128;
    /// `0101` principal: (kind byte, anchor wallet).
    fn principal(&self, id: &B32) -> Option<(u8, [u8; 20])>;
    /// `0301 capability(authRef)`: (limit, spent) of the first budget of kind 4 in the native asset.
    fn fee_budget(&self, auth_ref: &B32) -> Option<(u128, u128)>;
    /// award delivery balance of a word
    fn delivery(&self, word: &B32) -> u128;
}

pub fn addr_word(a: &[u8; 20]) -> B32 {
    let mut w = [0u8; 32];
    w[12..].copy_from_slice(a);
    w
}
/// `chain_tx::hash::word_address`: an address word has 12 zero bytes in front, anything else is an internal error (0x0a).
pub fn word_addr(w: &B32) -> Result<[u8; 20], String> {
    if w[..12] != [0u8; 12] {
        return Err("not an address word (internal error 0x0a)".into());
    }
    Ok(w[12..].try_into().unwrap())
}

/// 0 = list payer (PENDING_CLAIM), 3 = delivery payer (AWARD_CLAIM), 4 = principal funds (kind 1), 1 = kind 2 of keyId for IDENTITY_CREATE, 2 = kind 2 of keyId (or of the anchor).
pub fn payer_class(tag: u8, principal_nonzero: bool) -> u8 {
    if tag == T_AWARD_CLAIM {
        3
    } else if tag == T_PENDING_CLAIM {
        0
    } else if principal_nonzero {
        4
    } else if tag == T_CREATE {
        1
    } else {
        2
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct FeeCalc {
    pub flag: bool,
    pub overflow: bool,
    pub base_max: u128,
    pub reserve: u128,
    pub capped_base: Option<u128>,
}

/// `FeeRules::fee` 0x1034d5620: R = min(maxFee, size x p1 + maxWork x p2 + tipPerRU x maxWork), maxFee when that overflows, 0 when the charge flag is 0.
/// `keep_cap` (tags 0x15/0x16 only, second call): flag = `A + p2 x cap` fits and `funds >= A + p2 x cap`.
#[allow(clippy::too_many_arguments)]
pub fn fee_calc(p1: u128, p2: u128, max_fee: u128, tip_per_ru: u128, size: u128, max_work: u64, funds: u128, keep_cap: Option<u64>) -> FeeCalc {
    let a = p1.checked_mul(size);
    let b = p2.checked_mul(max_work as u128);
    let base = a.zip(b).and_then(|(a, b)| a.checked_add(b));
    let base_max = base.unwrap_or(U128);
    let mut capped = None;
    let flag = match keep_cap {
        None => true,
        Some(cap) => {
            let c = a.zip(p2.checked_mul(cap as u128)).and_then(|(a, c)| a.checked_add(c));
            capped = Some(c.unwrap_or(U128));
            matches!(c, Some(c) if funds >= c)
        }
    };
    let total_max = base.and_then(|bm| tip_per_ru.checked_mul(max_work as u128).and_then(|t| bm.checked_add(t)));
    let reserve = if flag { total_max.map_or(max_fee, |t| max_fee.min(t)) } else { 0 };
    FeeCalc { flag, overflow: base.is_none(), base_max, reserve, capped_base: capped }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Charge {
    pub base: u128,
    pub tip_per_ru: u128,
    pub tip_total: u128,
    pub fee: u128,
    pub refund: u128,
    pub ru: u64,
}
#[derive(Clone, Debug, PartialEq)]
pub enum ChargeErr {
    Internal,
    Reject8,
}
/// `Fee::charge` 0x1034d5070 on a `FeeCalc`. With code 0x1009 the RU is maxWork. With the flag 0 everything is 0 and the RU is kept.
#[allow(clippy::too_many_arguments)]
pub fn charge(fc: &FeeCalc, p1: u128, p2: u128, max_fee: u128, tip_per_ru: u128, size: u128, max_work: u64, ru: u64, code: u16) -> Result<Charge, ChargeErr> {
    let ru = if code == 0x1009 { max_work } else { ru };
    if ru == 0 || ru > max_work {
        return Err(ChargeErr::Internal);
    }
    if !fc.flag {
        return Ok(Charge { base: 0, tip_per_ru: 0, tip_total: 0, fee: 0, refund: 0, ru });
    }
    let base = p1.checked_mul(size).zip(p2.checked_mul(ru as u128)).and_then(|(a, b)| a.checked_add(b)).ok_or(ChargeErr::Reject8)?;
    if max_fee < base {
        return Err(ChargeErr::Reject8);
    }
    let t = ((max_fee - base) / ru as u128).min(tip_per_ru);
    let tip_total = t * ru as u128;
    let fee = base + tip_total;
    if fc.reserve < fee {
        return Err(ChargeErr::Reject8);
    }
    Ok(Charge { base, tip_per_ru: t, tip_total, fee, refund: fc.reserve - fee, ru })
}

#[derive(Clone, Debug, PartialEq)]
pub struct Fault {
    /// 2, 3, 4 (`Fee::coverage_faults`) or "anchor_tip"
    pub kind: String,
    pub code: u16,
    pub detail: u32,
}
#[derive(Clone, Debug)]
pub struct Cover {
    pub ok: bool,
    pub class: u8,
    pub anchor: Option<[u8; 20]>,
    pub funds: u128,
    pub fee: FeeCalc,
    pub gate: bool,
    pub gate_left: u128,
    pub fault: Option<Fault>,
}

/// `fees::cover` (V52.2-V52.5). `waves` = `Rules::waves()` (true at rule 7). `keep_cap` is only used by tags 0x15/0x16.
pub fn cover(tx: &CoverTx, prices: (u128, u128), view: &dyn CoverView, waves: bool, keep_cap: u64) -> Result<Cover, String> {
    let (p1, p2) = prices;
    let p = tx.principal != [0u8; 32];
    let mut cls = payer_class(tx.tag, p);
    let mut funds = match cls {
        3 => {
            let claimable = view.delivery(if p { &tx.principal } else { &tx.key_id });
            if tx.claim_amount == 0 { claimable } else { tx.claim_amount.min(claimable) }
        }
        0 => tx.items.iter().fold(0u128, |a, i| a.saturating_add(view.bal(0xf, i))),
        4 => view.bal(1, &tx.principal),
        _ => view.bal(2, &tx.key_id),
    };
    let mut anchor = None;
    let cap = if matches!(tx.tag, T_KEEP | T_LEAVE) { Some(keep_cap) } else { None };
    let delegated = tx.key_type == 2 || tx.auth_ref != [0u8; 32];
    if cls == 4 && waves {
        let pre = fee_calc(p1, p2, tx.max_fee, tx.tip, tx.size, tx.max_work, funds, None);
        if funds < pre.reserve && p && !matches!(tx.tag, T_PENDING_CLAIM | T_AWARD_CLAIM) {
            if let Some((kind, anc)) = view.principal(&tx.principal) {
                if kind == 1 {
                    let a = if delegated { anc } else { word_addr(&tx.key_id)? };
                    anchor = Some(a);
                    cls = 2;
                    funds = view.bal(2, &addr_word(&a));
                }
            }
        }
    }
    let fc = fee_calc(p1, p2, tx.max_fee, tx.tip, tx.size, tx.max_work, funds, cap);
    let gate = delegated;
    let left = if gate { view.fee_budget(&tx.auth_ref).map_or(0, |(l, s)| l.saturating_sub(s)) } else { 0 };
    let mut out = Cover { ok: true, class: cls, anchor, funds, fee: fc.clone(), gate, gate_left: left, fault: None };
    if fc.flag && anchor.is_some() {
        let bad = if tx.key_type == 2 { tx.tip != 0 } else { tx.auth_ref != [0u8; 32] && tx.tip != 0 };
        if bad {
            out.ok = false;
            out.fault = Some(Fault { kind: "anchor_tip".into(), code: FEE_UNCOVERED, detail: DETAIL_ANCHOR_TIP });
            return Ok(out);
        }
    }
    if fc.flag {
        let fault = if fc.overflow || tx.max_fee < fc.base_max {
            Some(("2", 0x10d0000))
        } else if funds < fc.reserve {
            Some(("3", 0))
        } else if gate && left < fc.reserve {
            Some(("4", 0x1050000))
        } else {
            None
        };
        if let Some((k, d)) = fault {
            out.ok = false;
            out.fault = Some(Fault { kind: k.into(), code: FEE_UNCOVERED, detail: d });
        }
    }
    Ok(out)
}

/// `fees::check` 0x102bc8450. `rec` = (day, spent) of the `0130` record of the principal word.
pub fn spend_check(rec: Option<(u64, u128)>, now_ms: u64, limit: u128, flag: bool) -> Option<(String, u32)> {
    if !flag {
        return None;
    }
    if now_ms >> 42 > 0x14996 {
        return Some(("internal".into(), 0));
    }
    let day = now_ms / MS_DAY;
    let spent = match rec {
        Some((d, s)) if d == day => s,
        _ => 0,
    };
    if spent < limit {
        None
    } else {
        Some((FEE_ALLOWANCE_SPENT.to_string(), 0))
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Debit {
    /// 0901 balance of (kind, holder)
    Bal(u8, B32, u128),
    Delivery(B32, u128),
}
/// `take_reserve` 0x10333f5a0.
pub fn reserve_debit(cov: &Cover, tx: &CoverTx) -> Option<Debit> {
    if !cov.fee.flag {
        return None;
    }
    let r = cov.fee.reserve;
    match cov.class {
        4 => Some(Debit::Bal(1, tx.principal, r)),
        1 | 2 => Some(Debit::Bal(2, cov.anchor.map_or(tx.key_id, |a| addr_word(&a)), r)),
        3 => (r != 0).then(|| Debit::Delivery(if tx.principal != [0u8; 32] { tx.principal } else { tx.key_id }, r)),
        _ => None,
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum RefundTo {
    Bal(u8, B32),
    Class(u8),
}
#[derive(Clone, Debug, PartialEq)]
pub enum Effect {
    /// FEE_POOL kind 0xb + `0a07.unassigned`
    PoolAdd(u128),
    Tip(u128),
    Refund(RefundTo, u128),
    FeeSpend(B32, u128),
    CapabilitySpent(B32, u128),
}
/// `pay` 0x103341800 after `Fee::charge`, in the code's order.
pub fn pay_effects(cov: &Cover, tx: &CoverTx, ch: &Charge, spend_tracking: bool) -> Vec<Effect> {
    if !cov.fee.flag {
        return vec![];
    }
    let mut out = vec![Effect::PoolAdd(ch.base), Effect::Tip(ch.tip_total)];
    if ch.refund != 0 {
        out.push(Effect::Refund(
            match cov.class {
                4 => RefundTo::Bal(1, tx.principal),
                1 | 2 => RefundTo::Bal(2, cov.anchor.map_or(tx.key_id, |a| addr_word(&a))),
                c => RefundTo::Class(c),
            },
            ch.refund,
        ));
    }
    if tx.principal != [0u8; 32] && spend_tracking && ch.fee != 0 {
        out.push(Effect::FeeSpend(tx.principal, ch.fee));
    }
    if (tx.key_type == 2 || tx.auth_ref != [0u8; 32]) && ch.fee != 0 {
        out.push(Effect::CapabilitySpent(tx.auth_ref, ch.fee));
    }
    out
}

#[cfg(test)]
mod rule10_tag_tests {
    use super::*;
    #[test]
    fn the_rule10_merge_ops_have_a_neutral_tag() {
        assert_eq!(tag_of(0x113), Some(T_RULE10_OTHER));
        assert_eq!(tag_of(0x114), Some(T_RULE10_OTHER));
        assert!(!TAG_CODE.iter().enumerate().any(|(i, _)| i as u8 == T_RULE10_OTHER));
        assert_eq!(payer_class(T_RULE10_OTHER, true), 4);
        assert_eq!(payer_class(T_RULE10_OTHER, false), 2);
    }
}
