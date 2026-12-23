//! Commitment slots 11 (`ethInputRoot`) and 15 (`outboxRoot`) of `StateCommitment` (spec BLOCK-END-RULE19 section 5).
//!
//! `StateCommitment` = H("6529.State.v2", 17 fields). Slots in the spec's numbering (1-based): 1 network id, 2 rule, 3 height, 4 slot start ms, 5 epoch,
//! 6 tree1, 7 tree2, 8 tdhAccountingRoot (always zero), 9 tdhExportHash, 10 tdhExportAcc, **11 ethInputRoot**, 12 rosterRoot, 13 nextRosterRoot, 14 nextRosterHeight,
//! **15 outboxRoot**, 16 txHistoryAcc, 17 ruleScheduleRoot. `state::commitment` hard-codes slots 11 and 15 as zero (true up to rule 12, and up to rule 17 for slot 15).
//! With zeros here, [`commitment19`] equals `state::commitment`; nothing in `execute` calls it.
use crate::hash::{B32, k, list_root, t, u};
use crate::state::Words;

pub const OUTBOX_ROOT_TAG: &str = "6529.OutboxRoot.v2";
pub const SLOT_ETH_INPUT_ROOT: usize = 11;
pub const SLOT_OUTBOX_ROOT: usize = 15;
const ZERO: B32 = [0; 32];

/// `outboxRoot`: 32 zero bytes while no entry has ever been appended; from rule 18 ROOT("6529.OutboxRoot.v2", [entryId of index 0 .. count-1]) as a ListAcc
/// (uint64 n, bytes32 top, MerkleNode.v1 pairs). The list never shrinks: it is over every entry ever appended, whether or not the entry record was removed.
pub fn outbox_root(entry_ids: &[B32]) -> B32 {
    if entry_ids.is_empty() { ZERO } else { list_root(OUTBOX_ROOT_TAG, entry_ids) }
}

/// The same root from a running accumulator (what the block that appends an entry maintains).
pub fn outbox_root_acc(acc: &crate::beside::ListAcc) -> B32 {
    if acc.count == 0 { ZERO } else { crate::state::listacc_root(OUTBOX_ROOT_TAG, acc.count, &acc.peaks) }
}

/// The 17 field words in slot order (slot 1 first).
pub fn fields19(w: &Words, eth_input_root: &B32, outbox_root: &B32) -> [B32; 17] {
    [
        w.r, u(w.rule), u(w.height), u(w.slot_start_ms), u(w.epoch), w.tree1, w.tree2, ZERO, w.b80, w.tdh, *eth_input_root, w.roster_d, w.roster_d1, u(w.next_day_slot), *outbox_root, w.txh, w.sched,
    ]
}

/// `StateCommitment::hash` with the two inputs that rules 13 and 18 start to fill. `eth_input_root` = `eth::head::input_root` (its derivation is not in the spec).
pub fn commitment19(w: &Words, eth_input_root: &B32, outbox_root: &B32) -> B32 {
    let f = fields19(w, eth_input_root, outbox_root);
    let tag = t("6529.State.v2");
    let mut parts: Vec<&[u8]> = vec![&tag];
    for x in &f {
        parts.push(x);
    }
    k(&parts)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words() -> Words {
        Words {
            r: [1; 32], tree1: [2; 32], tree2: [3; 32], b80: [4; 32], tdh: [5; 32], roster_d: [6; 32], roster_d1: [7; 32], txh: [8; 32], sched: [9; 32],
            height: 66_796, slot_start_ms: 123_456, epoch: 8_870, next_day_slot: 73_440, rule: 13,
        }
    }

    #[test]
    fn zeros_reduce_to_the_existing_commitment() {
        let w = words();
        assert_eq!(commitment19(&w, &ZERO, &ZERO), crate::state::commitment(&w));
    }

    #[test]
    fn slots_11_and_15_are_the_new_inputs() {
        let w = words();
        let base = commitment19(&w, &ZERO, &ZERO);
        let eth = commitment19(&w, &[0xaa; 32], &ZERO);
        let out = commitment19(&w, &ZERO, &[0xbb; 32]);
        assert!(base != eth && base != out && eth != out);
        let f = fields19(&w, &[0xaa; 32], &[0xbb; 32]);
        assert_eq!(f[SLOT_ETH_INPUT_ROOT - 1], [0xaa; 32]);
        assert_eq!(f[SLOT_OUTBOX_ROOT - 1], [0xbb; 32]);
        assert_eq!(f[9 - 1], w.b80); // slot 9 tdhExportHash
        assert_eq!(f[10 - 1], w.tdh); // slot 10 tdhExportAcc
        assert_eq!(f[16 - 1], w.txh);
        assert_eq!(f[17 - 1], w.sched);
        assert_eq!(f[8 - 1], ZERO);
    }

    #[test]
    fn outbox_root_is_zero_until_the_first_entry_then_a_list_root() {
        assert_eq!(outbox_root(&[]), ZERO);
        let ids = [[1u8; 32], [2; 32], [3; 32]];
        assert_eq!(outbox_root(&ids), list_root("6529.OutboxRoot.v2", &ids));
        assert_ne!(outbox_root(&ids), ZERO);
        // order matters, and the list only grows
        assert_ne!(outbox_root(&ids[..2]), outbox_root(&ids));
        assert_ne!(outbox_root(&[ids[1], ids[0]]), outbox_root(&ids[..2]));
    }

    #[test]
    fn the_accumulator_form_equals_the_list_form() {
        let mut acc = crate::beside::ListAcc::default();
        assert_eq!(outbox_root_acc(&acc), ZERO);
        let mut ids = vec![];
        for i in 0..11u8 {
            ids.push([i + 1; 32]);
            acc.push([i + 1; 32]);
            assert_eq!(outbox_root_acc(&acc), outbox_root(&ids), "after {} entries", ids.len());
        }
    }
}
