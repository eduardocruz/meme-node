//! Queue item kinds since the 0.27.1 list (spec BLOCK-END-RULE19 section 3 table) and the effects the spec pins down exactly.
//!
//! Pure functions only: nothing here touches a store. Effects whose write set the spec leaves open (hashlock refund, standing seat purge, AI items,
//! allowance end, policy due, escrow, sponsor, receipt, proposal) are listed in the table with their cost where known and run as `Unsupported`.
use super::queues::QueueId;
use crate::hash::B32;

/// How an item's cost (RU) is known.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cost {
    Fixed(u64),
    /// 21,700 + 3,700 per term (POLICY_DUE).
    PerTerm { base: u64, per_term: u64 },
    /// 5,000 + 3,000 x n for n in 1..=16 (STANDING PURGE).
    PurgeSeats,
    /// OUTBOX_END: CHECK 20,500, END 28,900, rule-19 plain 5,000, chosen by the item's data.
    Outbox,
    /// "by op" / `ai_payments::item_cost` / two cases by class: the number is not in the spec (BLOCK-END-RULE19 section 6).
    NotInSpec,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ItemKind {
    pub code: u16,
    pub name: &'static str,
    pub queue: QueueId,
    /// First rule that queues it (the spec's "Since" column; see `QueueId` notes for 18/19).
    pub since: u32,
    pub cost: Cost,
}

macro_rules! k {
    ($c:expr, $n:expr, $q:ident, $s:expr, $cost:expr) => {
        ItemKind { code: $c, name: $n, queue: QueueId::$q, since: $s, cost: $cost }
    };
}

/// The new or changed kinds of rules 11..19 (spec table, in its order). Kinds older than this table keep their description in OPS-HANDLERS.
pub const KINDS: &[ItemKind] = &[
    k!(0x0F41, "HOLD_END", Expiry, 17, Cost::Fixed(8_700)),
    k!(0x0F44, "APPROVAL_PROVEN_END", Expiry, 18, Cost::Fixed(8_700)),
    k!(0x0F45, "CONTROL_DUE", Expiry, 11, Cost::Fixed(376_600)),
    k!(0x0F47, "POLICY_DUE", Expiry, 19, Cost::PerTerm { base: 21_700, per_term: 3_700 }),
    k!(0x0F78, "OUTBOX_END", Expiry, 18, Cost::Outbox),
    k!(0x0F79, "DELIVERY_JOB_END", Expiry, 18, Cost::NotInSpec),
    k!(0x0F43, "HASHLOCK_END", Expiry, 19, Cost::NotInSpec),
    k!(0x0F46, "ALLOWANCE_END", Expiry, 19, Cost::NotInSpec),
    k!(0x0F48, "STANDING_CLOSE", Expiry, 19, Cost::Fixed(5_000)),
    k!(0x0F49, "STANDING_PURGE", Expiry, 19, Cost::PurgeSeats),
    k!(0x0F3A, "AI_RELEASE", Expiry, 19, Cost::NotInSpec),
    k!(0x0F3B, "AI_DECIDE_DEPOSIT", AiDeciding, 19, Cost::NotInSpec),
    // 0x0F38 is queue 1 up to rule 18 (legacy 23,500) and queue 16 at rule 19; the table keeps the rule-19 queue and `AI_CHANNEL_SETTLE_LEGACY_COST`.
    k!(0x0F38, "AI_CHANNEL_SETTLE", AiReclaim, 19, Cost::NotInSpec),
    k!(0x0F50, "CHAMPION_ANCHOR_EXPIRE", AiReclaim, 19, Cost::Fixed(8_700)),
    k!(0x0F53, "TICKET_EXPIRY", AiReclaim, 19, Cost::NotInSpec),
    k!(0x0F34, "SPONSOR_END", Expiry, 11, Cost::Fixed(53_100)),
    k!(0x0F40, "ESCROW_END", Expiry, 11, Cost::NotInSpec), // 23,500 or 323,200 by class: which class costs which is not in the spec
    k!(0x0F3D, "PROPOSAL_END", Expiry, 10, Cost::Fixed(27_200)),
    k!(0x0F86, "RECEIPT_END", Expiry, 12, Cost::Fixed(44_300)),
    k!(0x0F87, "ORDER_END", Market, 14, Cost::Fixed(20_300)),
];

/// Legacy cost of AI_CHANNEL_SETTLE in queue 1 (rules 15..18).
pub const AI_CHANNEL_SETTLE_LEGACY_COST: u64 = 23_500;

/// Kinds that exist only in a private rehearsal build (`Rules::private_full_19()` is false in a release build): unreachable in rule 19, and an item of
/// such a kind at a queue head stops the node (`ExecError::Unsupported`).
pub const PRIVATE_ONLY: [u16; 8] = [0x0F23, 0x0F39, 0x0F88, 0x0F89, 0x0F8B, 0x0F8C, 0x0F8D, 0x0F8E];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    Known(&'static ItemKind),
    /// Private rehearsal only: unreachable, stop if met.
    PrivateOnly,
    /// 0x0F79: no run branch exists in the source (spec 3, "dead-end"); unreachable while `outboxValueRegister` is 0.
    DeadEnd,
    /// Not in this table: older kinds (OPS-HANDLERS) or unknown.
    Other,
}

pub fn classify(code: u16) -> Class {
    if PRIVATE_ONLY.contains(&code) {
        return Class::PrivateOnly;
    }
    if code == 0x0F79 {
        return Class::DeadEnd;
    }
    KINDS.iter().find(|k| k.code == code).map_or(Class::Other, Class::Known)
}

pub fn kind(code: u16) -> Option<&'static ItemKind> {
    KINDS.iter().find(|k| k.code == code)
}

/// RU of an item, from its kind and data; `None` where the spec does not give the number.
pub fn cost(code: u16, data: &[u8]) -> Option<u64> {
    let k = kind(code)?;
    match k.cost {
        Cost::Fixed(n) => Some(n),
        Cost::PerTerm { base, per_term } => Some(base + per_term * data.first().map_or(0, |n| *n as u64)),
        Cost::PurgeSeats => purge_n(data).map(|n| 5_000 + 3_000 * n as u64),
        Cost::Outbox => match outbox_data(data)? {
            OutboxData::Check { .. } => Some(20_500),
            OutboxData::End => Some(28_900),
            OutboxData::Plain => Some(5_000),
        },
        Cost::NotInSpec => None,
    }
}

// ---- HOLD_END (0x0F41, rule 17) ----

/// One entry of `HeldPayments[W]` (0x0135): holdId, end (ms), and the fields the spec does not list ("...").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hold {
    pub hold_id: B32,
    pub end_ms: u64,
    pub rest: Vec<u8>,
}

/// `HeldPayments[W]`: stamp + up to 4 holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Held {
    pub stamp: B32,
    pub holds: Vec<Hold>,
}

pub const MAX_HOLDS: usize = 4;

/// Item data of HOLD_END: holdId (32 bytes) + endMs (u64 big-endian). The objectRef is the wallet's address word.
pub fn hold_end_data(hold_id: &B32, end_ms: u64) -> Vec<u8> {
    [&hold_id[..], &end_ms.to_be_bytes()].concat()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HoldEnd {
    /// The hold was removed; the record is deleted too when none is left (`record` is `None` after the call).
    Removed { record_deleted: bool },
    /// No hold with both holdId and endMs matching (already used or cancelled): nothing changes.
    NoMatch,
    /// A match exists but `endMs > now`: not removed.
    NotDue,
    /// No record.
    NoRecord,
}

pub fn hold_end(record: &mut Option<Held>, data: &[u8], now_ms: u64) -> Result<HoldEnd, String> {
    if data.len() != 40 {
        return Err(format!("HOLD_END data of {} bytes, expected 40", data.len()));
    }
    let hold_id: B32 = data[..32].try_into().unwrap();
    let end_ms = u64::from_be_bytes(data[32..].try_into().unwrap());
    let Some(h) = record.as_mut() else { return Ok(HoldEnd::NoRecord) };
    let Some(i) = h.holds.iter().position(|x| x.hold_id == hold_id && x.end_ms == end_ms) else { return Ok(HoldEnd::NoMatch) };
    if end_ms > now_ms {
        return Ok(HoldEnd::NotDue);
    }
    h.holds.remove(i);
    let gone = h.holds.is_empty();
    if gone {
        *record = None;
    }
    Ok(HoldEnd::Removed { record_deleted: gone })
}

// ---- OUTBOX_END (0x0F78, rule 18/19) ----

/// Outbox entry kinds (spec 3.1).
pub mod outbox_kind {
    pub const CALL: u16 = 1;
    pub const VOID: u16 = 2;
    pub const MINT: u16 = 3;
    pub const WITHDRAW: u16 = 4;
    pub const LIMIT_LOWER: u16 = 6;
    /// Kind 8 is named in the settle rule S2 ("not kind 3, 4 or 8"); its name is not in the spec.
    pub const KIND_8: u16 = 8;
    /// "The plain three" from rule 19.
    pub fn is_plain_three(k: u16) -> bool {
        matches!(k, CALL | VOID | LIMIT_LOWER)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutboxData {
    /// data = [1, tries]
    Check { tries: u8 },
    /// data = [2]
    End,
    /// data = [0]
    Plain,
}

pub fn outbox_data(d: &[u8]) -> Option<OutboxData> {
    match d {
        [1, tries] => Some(OutboxData::Check { tries: *tries }),
        [2] => Some(OutboxData::End),
        [0] => Some(OutboxData::Plain),
        _ => None,
    }
}

pub fn outbox_data_bytes(d: OutboxData) -> Vec<u8> {
    match d {
        OutboxData::Check { tries } => vec![1, tries],
        OutboxData::End => vec![2],
        OutboxData::Plain => vec![0],
    }
}

/// The item an append queues: (data, dueTime ms), or `None`.
/// * kinds other than the plain three, `outboxEndTries` (key 0x0f48, value 1) above 0: a CHECK, due `expiresAt x 1000 + 3,600,000`;
/// * rule 19 (version 19 or 20), kind CALL/VOID/LIMIT_LOWER, and the rule runs 0x010c/2 or 0x0d03/1 or 0x0d04/1 (`runs_network_ops`): a plain item due `expiresAt x 1000`.
pub fn outbox_item_on_append(kind: u16, rule: u32, runs_network_ops: bool, outbox_end_tries: u64, expires_at_s: u64) -> Option<(Vec<u8>, u64)> {
    if outbox_kind::is_plain_three(kind) {
        if matches!(rule, 19 | 20) && runs_network_ops {
            return Some((outbox_data_bytes(OutboxData::Plain), expires_at_s * 1000));
        }
        return None;
    }
    if outbox_end_tries > 0 {
        let tries = outbox_end_tries.min(255) as u8;
        return Some((outbox_data_bytes(OutboxData::Check { tries }), expires_at_s * 1000 + 3_600_000));
    }
    None
}

/// What the CHECK reads: the entry, and its register line.
#[derive(Debug, Clone, Copy)]
pub struct CheckInput {
    pub entry_present: bool,
    pub code_changed: bool,
    /// The register's delivered point timestamp, if any.
    pub delivered_ts: Option<u64>,
    pub expires_at: u64,
    pub tries: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckStep {
    /// Case 1 or 2 or 5: nothing more (case 5: the entry waits for a paid settle).
    Done,
    /// Case 3: queue END (data [2]) with this item's due time.
    QueueEnd { data: Vec<u8>, due_ms: u64 },
    /// Case 4: queue CHECK again due now with tries - 1.
    QueueCheck { data: Vec<u8>, due_ms: u64 },
}

pub fn outbox_check(i: CheckInput, item_due_ms: u64, now_ms: u64) -> CheckStep {
    if !i.entry_present || i.code_changed {
        return CheckStep::Done;
    }
    if i.delivered_ts.is_some_and(|t| t >= i.expires_at) {
        return CheckStep::QueueEnd { data: outbox_data_bytes(OutboxData::End), due_ms: item_due_ms };
    }
    if i.tries > 1 {
        return CheckStep::QueueCheck { data: outbox_data_bytes(OutboxData::Check { tries: i.tries - 1 }), due_ms: now_ms };
    }
    CheckStep::Done
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Settle {
    /// S1..S4: the entry stays.
    Pending(u8),
    /// S5: the entry ends EXPIRED through its hook and the entry record is removed.
    Expired,
}

pub struct SettleInput {
    pub entry_present: bool,
    pub kind: u16,
    pub has_hook: bool,
    pub code_changed: bool,
    /// The delivered point is before the deadline.
    pub delivered_before_deadline: bool,
}

pub fn outbox_settle(i: &SettleInput) -> Settle {
    if !i.entry_present {
        return Settle::Pending(1);
    }
    if !matches!(i.kind, outbox_kind::MINT | outbox_kind::WITHDRAW | outbox_kind::KIND_8) || !i.has_hook {
        return Settle::Pending(2);
    }
    if i.code_changed {
        return Settle::Pending(3);
    }
    if i.delivered_before_deadline {
        return Settle::Pending(4);
    }
    Settle::Expired
}

/// The plain item removes the entry when it still exists, the kind is CALL, VOID or LIMIT_LOWER and the item's due time equals `expiresAt x 1000`.
pub fn outbox_plain_removes(entry_present: bool, kind: u16, item_due_ms: u64, expires_at_s: u64) -> bool {
    entry_present && outbox_kind::is_plain_three(kind) && item_due_ms == expires_at_s * 1000
}

// ---- Standing payments (0x0F48 CLOSE, 0x0F49 PURGE; rule 19) ----

/// PURGE data: one byte n in 1..=16 (seats purged in this run).
pub fn purge_n(d: &[u8]) -> Option<u8> {
    match d {
        [n] if (1..=16).contains(n) => Some(*n),
        _ => None,
    }
}

/// Split `seats` into PURGE items of at most 16 seats each (the spec: "deletes its seats 16 at a time"; how many items are queued up front is not stated).
pub fn purge_chunks(seats: u32) -> Vec<u8> {
    let mut v = vec![];
    let mut left = seats;
    while left > 0 {
        let n = left.min(16);
        v.push(n as u8);
        left -= n;
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_has_the_spec_kinds_and_costs() {
        assert_eq!(cost(0x0F41, &[]), Some(8_700));
        assert_eq!(cost(0x0F44, &[]), Some(8_700));
        assert_eq!(cost(0x0F45, &[]), Some(376_600));
        assert_eq!(cost(0x0F48, &[]), Some(5_000));
        assert_eq!(cost(0x0F49, &[4]), Some(5_000 + 12_000));
        assert_eq!(cost(0x0F49, &[16]), Some(5_000 + 48_000));
        assert_eq!(cost(0x0F49, &[0]), None);
        assert_eq!(cost(0x0F49, &[17]), None);
        assert_eq!(cost(0x0F78, &[1, 1]), Some(20_500));
        assert_eq!(cost(0x0F78, &[2]), Some(28_900));
        assert_eq!(cost(0x0F78, &[0]), Some(5_000));
        assert_eq!(cost(0x0F78, &[9]), None);
        assert_eq!(cost(0x0F50, &[]), Some(8_700));
        assert_eq!(cost(0x0F34, &[]), Some(53_100));
        assert_eq!(cost(0x0F3D, &[]), Some(27_200));
        assert_eq!(cost(0x0F86, &[]), Some(44_300));
        assert_eq!(cost(0x0F87, &[]), Some(20_300));
        assert_eq!(cost(0x0F43, &[]), None); // HASHLOCK_END: "by op"
        assert_eq!(kind(0x0F87).unwrap().queue, QueueId::Market);
        assert_eq!(kind(0x0F3B).unwrap().queue, QueueId::AiDeciding);
        assert_eq!(kind(0x0F53).unwrap().queue, QueueId::AiReclaim);
        assert_eq!(kind(0x0F50).unwrap().queue, QueueId::AiReclaim);
        // every code is unique
        let mut seen = std::collections::BTreeSet::new();
        assert!(KINDS.iter().all(|k| seen.insert(k.code)));
    }

    #[test]
    fn policy_due_cost_per_term() {
        assert_eq!(cost(0x0F47, &[0]), Some(21_700));
        assert_eq!(cost(0x0F47, &[3]), Some(21_700 + 3 * 3_700));
    }

    #[test]
    fn classes() {
        assert_eq!(classify(0x0F23), Class::PrivateOnly);
        assert_eq!(classify(0x0F39), Class::PrivateOnly);
        for c in [0x0F88, 0x0F89, 0x0F8B, 0x0F8C, 0x0F8D, 0x0F8E] {
            assert_eq!(classify(c), Class::PrivateOnly);
        }
        assert_eq!(classify(0x0F8A), Class::Other);
        assert_eq!(classify(0x0F79), Class::DeadEnd);
        assert!(matches!(classify(0x0F41), Class::Known(k) if k.name == "HOLD_END"));
        assert_eq!(classify(0x0F31), Class::Other); // CAPABILITY_GRANT expiry: older kind, handled by exec::grant
    }

    fn held(ids: &[(u8, u64)]) -> Held {
        Held { stamp: [9; 32], holds: ids.iter().map(|(i, e)| Hold { hold_id: [*i; 32], end_ms: *e, rest: vec![] }).collect() }
    }

    #[test]
    fn hold_end_removes_only_a_matching_due_hold() {
        let mut r = Some(held(&[(1, 100), (2, 200)]));
        // wrong end: stale item cannot remove a newer hold with the same id
        assert_eq!(hold_end(&mut r, &hold_end_data(&[1; 32], 150), 1_000).unwrap(), HoldEnd::NoMatch);
        // not yet due
        assert_eq!(hold_end(&mut r, &hold_end_data(&[2; 32], 200), 199).unwrap(), HoldEnd::NotDue);
        assert_eq!(r.as_ref().unwrap().holds.len(), 2);
        assert_eq!(hold_end(&mut r, &hold_end_data(&[1; 32], 100), 100).unwrap(), HoldEnd::Removed { record_deleted: false });
        assert_eq!(r.as_ref().unwrap().holds.len(), 1);
        assert_eq!(hold_end(&mut r, &hold_end_data(&[2; 32], 200), 5_000).unwrap(), HoldEnd::Removed { record_deleted: true });
        assert!(r.is_none());
        assert_eq!(hold_end(&mut r, &hold_end_data(&[2; 32], 200), 5_000).unwrap(), HoldEnd::NoRecord);
        assert!(hold_end(&mut r, &[0; 39], 0).is_err());
    }

    #[test]
    fn outbox_item_on_append_rules() {
        // a bridge lock (kind 3) with tries 1: CHECK one hour after the deadline
        assert_eq!(outbox_item_on_append(outbox_kind::MINT, 18, false, 1, 1_000), Some((vec![1, 1], 1_000_000 + 3_600_000)));
        assert_eq!(outbox_item_on_append(outbox_kind::MINT, 18, false, 0, 1_000), None);
        // plain three: nothing at rule 18, plain item at rule 19 (and 20) when the rule runs the network ops
        assert_eq!(outbox_item_on_append(outbox_kind::CALL, 18, true, 1, 1_000), None);
        assert_eq!(outbox_item_on_append(outbox_kind::CALL, 19, true, 1, 1_000), Some((vec![0], 1_000_000)));
        assert_eq!(outbox_item_on_append(outbox_kind::LIMIT_LOWER, 20, true, 1, 1_000), Some((vec![0], 1_000_000)));
        assert_eq!(outbox_item_on_append(outbox_kind::VOID, 19, false, 1, 1_000), None);
    }

    #[test]
    fn outbox_check_cases() {
        let base = CheckInput { entry_present: true, code_changed: false, delivered_ts: None, expires_at: 500, tries: 3 };
        // 1 entry absent, 2 codeChanged
        assert_eq!(outbox_check(CheckInput { entry_present: false, ..base }, 10, 20), CheckStep::Done);
        assert_eq!(outbox_check(CheckInput { code_changed: true, ..base }, 10, 20), CheckStep::Done);
        // 3 delivered point reached the deadline: END with this item's due time
        assert_eq!(outbox_check(CheckInput { delivered_ts: Some(500), ..base }, 10, 20), CheckStep::QueueEnd { data: vec![2], due_ms: 10 });
        // 4 tries left above 1
        assert_eq!(outbox_check(base, 10, 20), CheckStep::QueueCheck { data: vec![1, 2], due_ms: 20 });
        // 5 last try: done
        assert_eq!(outbox_check(CheckInput { tries: 1, ..base }, 10, 20), CheckStep::Done);
        assert_eq!(outbox_check(CheckInput { delivered_ts: Some(499), tries: 1, ..base }, 10, 20), CheckStep::Done);
    }

    #[test]
    fn outbox_settle_cases() {
        let ok = SettleInput { entry_present: true, kind: outbox_kind::MINT, has_hook: true, code_changed: false, delivered_before_deadline: false };
        assert_eq!(outbox_settle(&ok), Settle::Expired);
        assert_eq!(outbox_settle(&SettleInput { entry_present: false, ..ok }), Settle::Pending(1));
        assert_eq!(outbox_settle(&SettleInput { kind: outbox_kind::CALL, ..ok }), Settle::Pending(2));
        assert_eq!(outbox_settle(&SettleInput { has_hook: false, ..ok }), Settle::Pending(2));
        assert_eq!(outbox_settle(&SettleInput { code_changed: true, ..ok }), Settle::Pending(3));
        assert_eq!(outbox_settle(&SettleInput { delivered_before_deadline: true, ..ok }), Settle::Pending(4));
    }

    #[test]
    fn outbox_plain_item() {
        assert!(outbox_plain_removes(true, outbox_kind::CALL, 5_000, 5));
        assert!(!outbox_plain_removes(true, outbox_kind::CALL, 5_001, 5));
        assert!(!outbox_plain_removes(false, outbox_kind::CALL, 5_000, 5));
        assert!(!outbox_plain_removes(true, outbox_kind::MINT, 5_000, 5));
    }

    #[test]
    fn purge_chunks_sixteen_at_a_time() {
        assert_eq!(purge_chunks(0), Vec::<u8>::new());
        assert_eq!(purge_chunks(16), vec![16]);
        assert_eq!(purge_chunks(40), vec![16, 16, 8]);
        assert_eq!(purge_chunks(64).len(), 4); // standingMaxSeats = 64
    }
}
