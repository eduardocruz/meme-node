//! The official per-op base work (opWork) for every rule version, as a table (`data/official-op-work.json`).
//!
//! Source: `chain_tx::work::base_op_work_in` of the public 6529 Validator 0.31.18 (https://github.com/6529-Collections/6529-validator, commit bd0c606; rule 20 from PR #34 head 83ea6f4,
//! Apache-2.0, Copyright 6529 Collections), evaluated for each of the 20 schedule entries and every (op code, opVersion) the entry's rule set accepts,
//! by `tools/official-harness/src/bin/workdump.rs` (it only calls that function; no state, no keys). The numbers are facts of the chain's rules; the
//! JSON holds no code. The table is the reference `tests/official_work.rs` compares `exec::base_op_work` with, and the price of an op that has no handler
//! here yet (a skipped transaction's RU, a block page's "work" column).
//!
//! `null` in the table is an op the rule set accepts whose opWork depends on the transaction (the three AI channel ops of rules 15..19, and a few of rule 19).
use std::collections::BTreeMap;
use std::sync::OnceLock;

type Table = BTreeMap<u32, BTreeMap<(u16, u16), Option<u64>>>;

fn table() -> &'static Table {
    static T: OnceLock<Table> = OnceLock::new();
    T.get_or_init(|| {
        let v: serde_json::Value = serde_json::from_str(include_str!("../../data/official-op-work.json")).expect("official-op-work.json");
        let mut t = Table::new();
        for (rule, ops) in v.as_object().expect("object") {
            let m = t.entry(rule.parse().expect("rule")).or_default();
            for (k, w) in ops.as_object().expect("ops") {
                let (op, ver) = k.split_once(':').expect("op:ver");
                m.insert((u16::from_str_radix(op.trim_start_matches("0x"), 16).expect("op"), ver.parse().expect("ver")), w.as_u64());
            }
        }
        t
    })
}

/// The official opWork of (op, opVersion) under rule version `rule`: `None` = the rule set does not accept the op at that version,
/// `Some(None)` = accepted, but its work depends on the transaction.
pub fn op_work(rule: u32, op: u16, ver: u16) -> Option<Option<u64>> {
    table().get(&rule)?.get(&(op, ver)).copied()
}

/// Every (op, opVersion, work) a rule version accepts, in op order.
pub fn rule_ops(rule: u32) -> Vec<(u16, u16, Option<u64>)> {
    table().get(&rule).map(|m| m.iter().map(|(&(o, v), &w)| (o, v, w)).collect()).unwrap_or_default()
}

/// The ops a rule version opens or reprices relative to the one before it, `(op, ver, old, new)` (old `None` = new op): the per-rule delta list of docs/TX-WORK.md.
pub fn delta(rule: u32) -> Vec<(u16, u16, Option<Option<u64>>, Option<u64>)> {
    let (cur, prev) = (table().get(&rule), table().get(&rule.wrapping_sub(1)));
    let (Some(cur), prev) = (cur, prev) else { return vec![] };
    cur.iter().filter_map(|(&(o, v), &w)| match prev.and_then(|p| p.get(&(o, v))) { Some(&pw) if pw == w => None, pw => Some((o, v, pw.copied(), w)) }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn the_table_has_twenty_rule_sets_and_the_known_anchors() {
        assert_eq!(table().len(), 20);
        assert_eq!(op_work(1, 0x901, 1), Some(Some(55_300)));
        assert_eq!(op_work(10, 0x113, 1), Some(Some(95_000)));
        assert_eq!(op_work(10, 0x131, 1), Some(Some(41_000)));
        assert_eq!(op_work(9, 0x113, 1), None);
        assert_eq!(op_work(18, 0x303, 1), Some(Some(50_100)));
        assert_eq!(op_work(11, 0x903, 1), Some(Some(27_300)));
        assert!(delta(18).iter().any(|d| d.0 == 0x303));
    }
}
