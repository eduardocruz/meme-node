//! Fee modes 1 and 2 (P61 1.34 "Fee sponsors", rule 11+; mode 2's no-rules refusal from rule 12). Re-expressed from the public validator 0.31.18 (Apache-2.0):
//! `chain-exec/src/fees/sponsor.rs` (`resolve`, `cover`, `settle`, `work`), `chain-exec/src/typed/sponsor.rs` (the two records) and `chain-tx/src/work/sponsor.rs` (`sponsor_work`, `rules_read`).
//! Pure functions over a read closure; `tx_exec` applies the money moves. NOT verified against a real block: no sponsored transaction is on the chain the Mac saw (every real tx is fee mode 3),
//! so the records' byte layout is read from the official typed records and the module is checked against the official arithmetic only (docs/TX-ENVELOPE.md).
use crate::envelope::{Reject, FEE_UNCOVERED, SPONSOR_CAP, SPONSOR_INVALID, SPONSOR_NOT_ELIGIBLE, TIP_NEEDS_MONEY};
use crate::hash::B32;

/// Header field 12, `sponsorRef`, which 0x0306, 0x0307 and 0x0308 name.
pub const SPONSOR_REF_FIELD: u32 = 12;
/// A cycle day, 86,400,000 ms.
pub const DAY_MS: u64 = 86_400_000;
const FLAG_COVERS_FAILURES: u8 = 1;
const FLAG_ALLOWS_TIPS: u8 = 4;
/// Beneficiary kinds (`sponsor::member`).
const MEMBER_PRINCIPAL: u8 = 1;
const MEMBER_ADDRESS: u8 = 2;

/// `SponsorAllowance[allowanceId]` (0x0A01).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Allowance {
    pub sponsor: [u8; 20],
    pub asset_id: B32,
    pub beneficiaries: Vec<(u8, B32)>,
    pub ops: Vec<u16>,
    pub per_action_cap: u128,
    pub per_beneficiary_cap: u128,
    pub total_cap: u128,
    pub per_beneficiary_day_cap: u128,
    pub per_beneficiary_day_fail_cap: u128,
    pub flags: u8,
    pub expires_at: u64,
}
/// `SponsorUse[(allowanceId, slot)]` (0x0A02).
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Use {
    pub spent: u128,
    pub day: u32,
    pub day_spent: u128,
    pub day_failures: u8,
    pub day_fail_spent: u128,
}

struct R<'a>(&'a [u8]);
impl R<'_> {
    fn take(&mut self, n: usize) -> Option<&[u8]> {
        (self.0.len() >= n).then(|| {
            let (a, b) = self.0.split_at(n);
            self.0 = b;
            a
        })
    }
    fn u8(&mut self) -> Option<u8> { self.take(1).map(|b| b[0]) }
    fn u16(&mut self) -> Option<u16> { self.take(2).map(|b| u16::from_be_bytes(b.try_into().unwrap())) }
    fn u32(&mut self) -> Option<u32> { self.take(4).map(|b| u32::from_be_bytes(b.try_into().unwrap())) }
    fn u64(&mut self) -> Option<u64> { self.take(8).map(|b| u64::from_be_bytes(b.try_into().unwrap())) }
    fn u128(&mut self) -> Option<u128> { self.take(16).map(|b| u128::from_be_bytes(b.try_into().unwrap())) }
}

impl Allowance {
    /// The record's value (`typed::sponsor::SponsorAllowance`): the header `0a01 0001`, sponsor, asset, the beneficiaries (u32 count, then kind and word), the ops (u32 count, u16 each), the five caps, flags, expiry.
    pub fn enc(&self) -> Vec<u8> {
        let mut o = vec![0x0a, 0x01, 0x00, 0x01];
        o.extend_from_slice(&self.sponsor);
        o.extend_from_slice(&self.asset_id);
        o.extend_from_slice(&(self.beneficiaries.len() as u32).to_be_bytes());
        for (k, v) in &self.beneficiaries {
            o.push(*k);
            o.extend_from_slice(v);
        }
        o.extend_from_slice(&(self.ops.len() as u32).to_be_bytes());
        for c in &self.ops {
            o.extend_from_slice(&c.to_be_bytes());
        }
        for x in [self.per_action_cap, self.per_beneficiary_cap, self.total_cap, self.per_beneficiary_day_cap, self.per_beneficiary_day_fail_cap] {
            o.extend_from_slice(&x.to_be_bytes());
        }
        o.push(self.flags);
        o.extend_from_slice(&self.expires_at.to_be_bytes());
        o
    }
    pub fn dec(v: &[u8]) -> Option<Allowance> {
        let mut r = R(v);
        if r.u16()? != 0x0a01 {
            return None;
        }
        r.u16()?;
        let sponsor: [u8; 20] = r.take(20)?.try_into().ok()?;
        let asset_id: B32 = r.take(32)?.try_into().ok()?;
        let n = r.u32()? as usize;
        let mut beneficiaries = Vec::new();
        for _ in 0..n.min(64) {
            let k = r.u8()?;
            beneficiaries.push((k, r.take(32)?.try_into().ok()?));
        }
        let m = r.u32()? as usize;
        let mut ops = Vec::new();
        for _ in 0..m.min(1024) {
            ops.push(r.u16()?);
        }
        let a = Allowance {
            sponsor,
            asset_id,
            beneficiaries,
            ops,
            per_action_cap: r.u128()?,
            per_beneficiary_cap: r.u128()?,
            total_cap: r.u128()?,
            per_beneficiary_day_cap: r.u128()?,
            per_beneficiary_day_fail_cap: r.u128()?,
            flags: r.u8()?,
            expires_at: r.u64()?,
        };
        r.0.is_empty().then_some(a)
    }
}
impl Use {
    pub fn dec(v: &[u8]) -> Option<Use> {
        let mut r = R(v);
        if r.u16()? != 0x0a02 {
            return None;
        }
        r.u16()?;
        let u = Use { spent: r.u128()?, day: r.u32()?, day_spent: r.u128()?, day_failures: r.u8()?, day_fail_spent: r.u128()? };
        r.0.is_empty().then_some(u)
    }
    pub fn enc(&self) -> Vec<u8> {
        let mut o = vec![0x0a, 0x02, 0x00, 0x01];
        o.extend_from_slice(&self.spent.to_be_bytes());
        o.extend_from_slice(&self.day.to_be_bytes());
        o.extend_from_slice(&self.day_spent.to_be_bytes());
        o.push(self.day_failures);
        o.extend_from_slice(&self.day_fail_spent.to_be_bytes());
        o
    }
    /// `day_counts`: (daySpent, dayFailures, dayFailSpent) on cycle day `today`, zeros for a record of another day.
    pub fn day_counts(&self, today: u32) -> (u128, u8, u128) {
        if self.day == today { (self.day_spent, self.day_failures, self.day_fail_spent) } else { (0, 0, 0) }
    }
}

fn rule(code: u16) -> Reject {
    Reject::header(code, SPONSOR_REF_FIELD)
}
pub fn day_of(now_ms: u64) -> u32 {
    (now_ms / DAY_MS) as u32
}

/// `sponsor::work`: sponsorWork charged first to a sponsored transaction's opWork (3 reads in mode 1, 2 in mode 2; from rule 12 mode 2 adds the absent read of the sponsor's AccountPolicy).
/// `read` and `absent` are the rule set's prices (3,700 and 2,400 at the shipped table).
pub fn sponsor_work(fee_mode: u8, mode2_no_rules: bool, read: u64, absent: u64) -> u64 {
    match fee_mode {
        1 => 3 * read,
        2 => 2 * read + if mode2_no_rules { absent } else { 0 },
        _ => 0,
    }
}

/// The slot whose beneficiary the transaction is (`slot_of`): the first member, in list order, that is its principal, or its entry 0's wallet word (not for a session key).
pub fn slot_of(al: &Allowance, principal: &B32, key_id: &B32, session: bool) -> Option<u8> {
    al.beneficiaries
        .iter()
        .position(|(k, v)| match *k {
            MEMBER_PRINCIPAL => *principal != [0; 32] && v == principal,
            MEMBER_ADDRESS => !session && v == key_id,
            _ => false,
        })
        .map(|j| j as u8)
}

/// What `resolve` found for fee mode 1.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mode1 {
    pub al: Allowance,
    pub slot: u8,
    pub day: u32,
    pub pays_failure: bool,
    pub used: Use,
}

/// Step 9 part 2 for fee mode 1 (`sponsor::mode1`) and part 3 (a tip under an allowance is the allowance's money). `reserve` is the transaction's reserve at balance 0, `currency` the rules' asset.
#[allow(clippy::too_many_arguments)]
pub fn resolve_mode1(
    get: &dyn Fn(&[u8]) -> Option<Vec<u8>>, id: &B32, op: u16, principal: &B32, key_id: &B32, session: bool, tip_per_ru: u128, now_ms: u64, currency: &B32, fail_strikes: u8, reserve: u128,
) -> Result<Mode1, Reject> {
    let Some(raw) = get(&crate::exec::rec::key(0x0a01, &[id])) else { return Err(rule(SPONSOR_INVALID)) };
    let al = Allowance::dec(&raw).ok_or(rule(SPONSOR_INVALID))?;
    if now_ms >= al.expires_at || al.asset_id != *currency {
        return Err(rule(SPONSOR_INVALID));
    }
    let slot = slot_of(&al, principal, key_id, session).ok_or(rule(SPONSOR_NOT_ELIGIBLE))?;
    let used = get(&crate::exec::rec::key(0x0a02, &[id, &[slot]])).and_then(|v| Use::dec(&v)).unwrap_or_default();
    let day = day_of(now_ms);
    let (_, failures, fail_spent) = used.day_counts(day);
    if !al.ops.contains(&op) || failures >= fail_strikes {
        return Err(rule(SPONSOR_NOT_ELIGIBLE));
    }
    let pays_failure = al.flags & FLAG_COVERS_FAILURES != 0 && fail_spent.checked_add(reserve).is_some_and(|x| x <= al.per_beneficiary_day_fail_cap);
    if tip_per_ru > 0 && !(al.flags & FLAG_ALLOWS_TIPS != 0 && pays_failure) {
        return Err(Reject::header(TIP_NEEDS_MONEY, 15));
    }
    Ok(Mode1 { al, slot, day, pays_failure, used })
}

/// Step 9 part 6 for fee mode 1 (`sponsor::cover`, the allowance's side): the caps against `reserve`, the allowance's held balance `held` (holder kind 5 at its id).
pub fn cover_mode1(m: &Mode1, reserve: u128, held: u128) -> Result<(), Reject> {
    let (day_spent, _, _) = m.used.day_counts(m.day);
    let over = |cap: u128, spent: u128| cap != 0 && spent.checked_add(reserve).is_none_or(|x| x > cap);
    if reserve > m.al.per_action_cap || reserve > held || over(m.al.per_beneficiary_cap, m.used.spent) || over(m.al.per_beneficiary_day_cap, day_spent) {
        return Err(rule(SPONSOR_CAP));
    }
    Ok(())
}

/// Step 9 part 6 for fee mode 2: the sponsor's address balance must hold the reserve.
pub fn cover_mode2(held: u128, reserve: u128) -> Result<(), Reject> {
    if held < reserve {
        return Err(rule(FEE_UNCOVERED));
    }
    Ok(())
}

/// Step 9 part 2 for fee mode 2 (`resolve`): from the rule set that refuses a sponsor with rules, any 0109 record at the sponsor's address word gives 0x0306 naming field 12.
pub fn resolve_mode2(mode2_no_rules: bool, sponsor_has_policy: bool) -> Result<(), Reject> {
    if mode2_no_rules && sponsor_has_policy {
        return Err(rule(SPONSOR_INVALID));
    }
    Ok(())
}

/// `settle` for mode 1: the slot's SponsorUse after a charge of `charge`; `ok` is whether the handler succeeded. A failure the allowance does not pay (a second payer exists) changes nothing here.
pub fn settle_use(m: &Mode1, charge: u128, ok: bool) -> Use {
    let mut u = m.used.clone();
    if u.day != m.day {
        u = Use { day: m.day, day_spent: 0, day_failures: 0, day_fail_spent: 0, ..u };
    }
    u.spent += charge;
    u.day_spent += charge;
    if !ok {
        u.day_fail_spent += charge;
        u.day_failures = u.day_failures.saturating_add(1);
    }
    u
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exec::rec::key;

    fn al_bytes(a: &Allowance) -> Vec<u8> {
        let mut o = vec![0x0a, 0x01, 0, 1];
        o.extend_from_slice(&a.sponsor);
        o.extend_from_slice(&a.asset_id);
        o.extend_from_slice(&(a.beneficiaries.len() as u32).to_be_bytes());
        for (k, v) in &a.beneficiaries {
            o.push(*k);
            o.extend_from_slice(v);
        }
        o.extend_from_slice(&(a.ops.len() as u32).to_be_bytes());
        for op in &a.ops {
            o.extend_from_slice(&op.to_be_bytes());
        }
        for x in [a.per_action_cap, a.per_beneficiary_cap, a.total_cap, a.per_beneficiary_day_cap, a.per_beneficiary_day_fail_cap] {
            o.extend_from_slice(&x.to_be_bytes());
        }
        o.push(a.flags);
        o.extend_from_slice(&a.expires_at.to_be_bytes());
        o
    }
    fn sample() -> Allowance {
        let mut who = [0u8; 32];
        who[12..].copy_from_slice(&[7u8; 20]);
        Allowance { sponsor: [9; 20], asset_id: [1; 32], beneficiaries: vec![(MEMBER_PRINCIPAL, [5; 32]), (MEMBER_ADDRESS, who)], ops: vec![0x701, 0x201], per_action_cap: 1000, per_beneficiary_cap: 5000, total_cap: 9000, per_beneficiary_day_cap: 2000, per_beneficiary_day_fail_cap: 500, flags: 1, expires_at: 10 * DAY_MS }
    }

    #[test]
    fn records_round_trip_and_reject_trailing_bytes() {
        let a = sample();
        assert_eq!(Allowance::dec(&al_bytes(&a)), Some(a.clone()));
        let mut bad = al_bytes(&a);
        bad.push(0);
        assert_eq!(Allowance::dec(&bad), None);
        let u = Use { spent: 5, day: 3, day_spent: 2, day_failures: 1, day_fail_spent: 1 };
        assert_eq!(u.enc().len(), 57);
        assert_eq!(Use::dec(&u.enc()), Some(u));
    }

    #[test]
    fn sponsor_work_is_the_documented_one() {
        assert_eq!(sponsor_work(1, true, 3700, 2400), 11_100);
        assert_eq!(sponsor_work(2, false, 3700, 2400), 7_400);
        assert_eq!(sponsor_work(2, true, 3700, 2400), 9_800);
        assert_eq!(sponsor_work(3, true, 3700, 2400), 0);
    }

    #[test]
    fn mode1_resolve_cover_settle() {
        let a = sample();
        let id = [0xaa; 32];
        let store: std::collections::BTreeMap<Vec<u8>, Vec<u8>> = [(key(0x0a01, &[&id]), al_bytes(&a))].into_iter().collect();
        let get = |k: &[u8]| store.get(k).cloned();
        let go = |op: u16, principal: B32, now: u64, tip: u128, asset: B32| resolve_mode1(&get, &id, op, &principal, &[0; 32], false, tip, now, &asset, 3, 100);
        // the principal beneficiary is slot 0; the op must be listed; expired / wrong currency is 0x0306; not a beneficiary 0x0308
        let m = go(0x701, [5; 32], DAY_MS, 0, [1; 32]).unwrap();
        assert_eq!((m.slot, m.day, m.pays_failure), (0, 1, true));
        assert_eq!(go(0x999, [5; 32], DAY_MS, 0, [1; 32]).unwrap_err().code, SPONSOR_NOT_ELIGIBLE);
        assert_eq!(go(0x701, [6; 32], DAY_MS, 0, [1; 32]).unwrap_err().code, SPONSOR_NOT_ELIGIBLE);
        assert_eq!(go(0x701, [5; 32], 10 * DAY_MS, 0, [1; 32]).unwrap_err().code, SPONSOR_INVALID);
        assert_eq!(go(0x701, [5; 32], DAY_MS, 0, [2; 32]).unwrap_err().code, SPONSOR_INVALID);
        // a tip needs ALLOWS_TIPS (flag 4) and a failure-paying allowance: flags 1 has no tips
        assert_eq!(go(0x701, [5; 32], DAY_MS, 1, [1; 32]).unwrap_err().code, TIP_NEEDS_MONEY);
        // no record at the id
        let none = |_: &[u8]| None;
        assert_eq!(resolve_mode1(&none, &id, 0x701, &[5; 32], &[0; 32], false, 0, DAY_MS, &[1; 32], 3, 0).unwrap_err().code, SPONSOR_INVALID);
        // caps: reserve 100 against per-action 1000, held 100, day cap 2000
        assert_eq!(cover_mode1(&m, 100, 100), Ok(()));
        assert_eq!(cover_mode1(&m, 100, 99).unwrap_err().code, SPONSOR_CAP);
        assert_eq!(cover_mode1(&m, 1001, 5000).unwrap_err().code, SPONSOR_CAP);
        // settle: success adds to spent and the day; failure adds a strike and the failed spend; a new day starts the counts again
        let ok = settle_use(&m, 40, true);
        assert_eq!((ok.spent, ok.day_spent, ok.day_failures, ok.day_fail_spent, ok.day), (40, 40, 0, 0, 1));
        let bad = settle_use(&Mode1 { used: ok.clone(), ..m.clone() }, 10, false);
        assert_eq!((bad.spent, bad.day_spent, bad.day_failures, bad.day_fail_spent), (50, 50, 1, 10));
        let next = settle_use(&Mode1 { used: bad, day: 2, ..m }, 5, true);
        assert_eq!((next.spent, next.day_spent, next.day_failures, next.day), (55, 5, 0, 2));
    }

    #[test]
    fn mode2_checks() {
        assert_eq!(resolve_mode2(true, true).unwrap_err(), Reject::header(SPONSOR_INVALID, 12));
        assert_eq!(resolve_mode2(false, true), Ok(()));
        assert_eq!(resolve_mode2(true, false), Ok(()));
        assert_eq!(cover_mode2(10, 11).unwrap_err(), Reject::header(FEE_UNCOVERED, 12));
        assert_eq!(cover_mode2(11, 11), Ok(()));
    }
}
