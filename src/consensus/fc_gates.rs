//! The fork-choice store's gate predicates as pure functions of flat inputs (FINALITY 15.10, [BIN]).
//!
//! `fc_store::Store` computes the flat inputs from its block tree and clock and calls these functions, so the conformance vectors
//! (`store_gates.json`: fc.start_gate, fc.block_gate, fc.vote_class, fc.hold) test the code the store runs, not a copy.
//! The ancestor walks are passed as closures: they run only when the earlier checks pass (a walk that passes the root of the tree is
//! `unwrap_failed` in the binary, so the store must not run it for a block that an earlier check refuses). `None` from a walk = it passed the root.
use super::fc_store::{Refusal, Reject, VoteClass};

/// `Choice::offer` keeps at most this many parked votes.
pub const HOLD_LIMIT: usize = 0x400;

/// Event 7 gate (0x102c24e7e, 15.10.1): the start record is accepted once, and only while the block tree holds at most one block.
pub fn start_gate(installed: bool, tree_len: usize) -> Result<(), Reject> {
    if installed || tree_len > 1 {
        return Err(Reject::ReleaseAfterBlocks);
    }
    Ok(())
}

/// Flat scalar inputs of the event-1 gate (before `Store::add`, which never refuses).
#[derive(Clone, Copy, Debug)]
pub struct BlockGateIn {
    pub key_zero: bool,
    pub tree_empty: bool,
    pub key_known: bool,
    pub slot: u64,
    /// slot of the key's block (0 when the key is not in the tree)
    pub key_slot: u64,
    /// slot of the store clock
    pub now_slot: u64,
    pub release_installed: bool,
    /// slot of the finalized block
    pub fin_slot: u64,
    /// floor slot of the start record
    pub floor: u64,
}

/// Order of the checks as in 0x102c24edf..0x102c26ace: zero key (Error), 1 empty tree or unknown key, 2 slot not above the key's, 3 slot above the
/// clock, 4 ancestor at the first slot of the finalized epoch is not the finalized root, 5 the start-record floor.
/// `anc_at_fin_eq_fin_root`: Some(ancestor == finalized root). `slot_in_pre_map`: the key is in the start record's pre-floor map.
/// `anc_eq_release_root`: Some(ancestor at the floor slot == release root).
pub fn block_gate(
    i: &BlockGateIn,
    anc_at_fin_eq_fin_root: impl FnOnce() -> Option<bool>,
    slot_in_pre_map: impl FnOnce() -> bool,
    anc_eq_release_root: impl FnOnce() -> Option<bool>,
) -> Result<(), Reject> {
    let refuse = |c| Err(Reject::Refused(c));
    if i.key_zero {
        return Err(Reject::ZeroBlockRoot);
    }
    if i.tree_empty || !i.key_known {
        return refuse(Refusal::UnknownParent);
    }
    if i.slot <= i.key_slot {
        return refuse(Refusal::SlotNotAfterParent);
    }
    if i.slot > i.now_slot {
        return refuse(Refusal::FutureSlot);
    }
    match anc_at_fin_eq_fin_root() {
        None => return Err(Reject::WalkPastRoot),
        Some(false) => return refuse(Refusal::NotOnFinalized),
        Some(true) => {}
    }
    if i.release_installed && i.fin_slot < i.floor {
        let ok = if i.slot < i.floor {
            slot_in_pre_map()
        } else {
            match anc_eq_release_root() {
                None => return Err(Reject::WalkPastRoot),
                Some(x) => x,
            }
        };
        if !ok {
            return refuse(Refusal::StartRecord);
        }
    }
    Ok(())
}

/// Flat scalar inputs of `Store::vote`.
#[derive(Clone, Copy, Debug)]
pub struct VoteIn {
    /// the vote came from a block
    pub from_block: bool,
    pub cur_epoch: u64,
    pub target_zero: bool,
    pub target_epoch: u64,
    pub head_known: bool,
    pub target_known: bool,
    /// slot of the target block (0 when unknown)
    pub target_slot: u64,
    pub vote_slot: u64,
    pub now_slot: u64,
}

/// `Store::vote(vote, f, clock) -> (al, dl)` (15.10.3), the checks in this order. al 0 applied, 1 block-borne vote of an unknown block, 2 dropped,
/// 3 park. A zero target root counts as epoch 0. `head_under_target` is only asked after the slot check.
pub fn vote_class(i: &VoteIn, head_under_target: impl FnOnce() -> bool) -> VoteClass {
    let te = if i.target_zero { 0 } else { i.target_epoch };
    if !(te == i.cur_epoch || i.from_block || te + 1 == i.cur_epoch) {
        return VoteClass { al: 2, dl: 0 };
    }
    if !i.head_known || !i.target_known {
        return VoteClass { al: if i.from_block { 1 } else { 3 }, dl: 0 };
    }
    if i.target_slot > i.vote_slot {
        return VoteClass { al: 2, dl: 1 };
    }
    if !head_under_target() {
        return VoteClass { al: 2, dl: 2 };
    }
    if i.vote_slot >= i.now_slot {
        return if i.from_block { VoteClass { al: 2, dl: 3 } } else { VoteClass { al: 3, dl: 1 } };
    }
    VoteClass { al: 0, dl: 0 }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HoldAction {
    /// not a park result: not kept
    Drop,
    Hold,
    /// park result with the buffer full: dropped, the saturating counter is bumped
    Overflow,
}

/// `Choice::offer`: only al == 3 results are kept, at most [`HOLD_LIMIT`]; the rest bump the drop counter.
pub fn hold_action(al: u8, held: usize) -> HoldAction {
    if al != 3 {
        HoldAction::Drop
    } else if held < HOLD_LIMIT {
        HoldAction::Hold
    } else {
        HoldAction::Overflow
    }
}
