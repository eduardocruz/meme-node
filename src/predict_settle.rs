//! Settlement walk (settlement_check.py, SETTLEMENT.md): amounts, vesting, balances, 0910 cursor, key retire and account removal.
//! Everything is derived from the pre-state: the work limit L and the step charges (`settle::walk_limit`, `settle::step_cost`, SETTLEMENT.md section 17),
//! which keys retire and which accounts leave the walk index ([INF], three observations: a key retires when its 0c13 record is state 2 (removed
//! from the account's grant) or its account left the candidate list (0c12 number 0); an account is removed when its key-0 step finds no bucket left).
use crate::exec::rec::W;
use crate::hash::B32;
use crate::predict_sys::*;
use crate::settle as S;
use std::collections::BTreeMap;

/// Unattributed work of the off-roster call (V35.3 X: 1,301..2,300 at 43557, 0..2,400 at 37886; the roots accept 1,301..=2,300 on all three calls), see docs/EXECUTOR.md.
const OFF_X: u32 = 2_200;

/// `offRosterSettleDays` (0x090A): 7 in every schedule entry (official chain-tx `schedule.rs` / `rules.rs`; `top_up` gives the walk `ceil(count / 7)` more accounts at each walk finish).
const OFF_ROSTER_SETTLE_DAYS: u32 = 7;
/// Slot of the last walk-finish block this process predicted (rule 7 and above). The trigger is NOT derived from the state: right after a seed (47,660, 49,505, 53,366, 55,058) nothing has run and an off-roster
/// account is behind `finishedDay` in many blocks, which made every first block after a re-anchor fail. Without a finish seen in this run the deferred step never runs.
static FINISH_SLOT: std::sync::Mutex<Option<u64>> = std::sync::Mutex::new(None);
fn finish_slot_is(slot: u64) -> bool {
    *FINISH_SLOT.lock().unwrap() == Some(slot)
}
/// Slot of the last deferred off-roster call this process predicted (docs/EXECUTOR.md 15i). Together with `FINISH_SLOT` it says whether the call of a finish was already made.
static CALL_SLOT: std::sync::Mutex<Option<u64>> = std::sync::Mutex::new(None);

/// Is `slot` inside the window of the deferred call of the last observed finish (any later slot: the call waits for room), and has no call been made for that finish in an earlier block?
/// (The same block predicted again, as the facts sweep does, is not "an earlier block".)
fn in_call_window(slot: u64) -> bool {
    // official `off_roster::walk_with`: the walk runs in any block with an account to take (`left` > 0, set by the finish's `top_up`) and room; there is no slot limit after a finish (54,963: the finish was at
    // 54,955 and every block to 54,963 had no room, the call came at 54,964). With no finish seen in this run (a seed) the state's `left` and the pending test decide.
    let Some(f) = *FINISH_SLOT.lock().unwrap() else { return true };
    // a finish's `top_up` gives the walk `left` = ceil(count / 7) accounts, and each call takes one: the window stays open while the state's `left` and the pending test (`off_roster_pending`) say an account is
    // due, so a second call of the same finish (block 69,331: the finish at slot 73,494 left 2, the first call at 73,511, the second at 73,516) is a candidate too
    slot > f
}


/// Could the deferred off-roster call run in this block if the system steps before it leave room? True for an idle walk, nothing older to settle, an account pending, a finish observed in this run
/// and the block inside the call window but not at its last slot (that one runs the call whatever the room, the old rule). `state_predict::sys_items` then asks the roll whether room is left.
pub fn off_call_candidate(ov: &Ov, applied: u32, slot: u64) -> bool {
    if std::env::var("EXEC_OFF_TRACE").is_ok() {
        let p = ov.prior.get(&key(0x0910, &[])).map(|p| (u32at(&p, 16), u32at(&p, 4)));
        eprintln!("[off-roster] slot {slot}: candidate test: window {} finish {:?} idle/finished {:?} older-0911 {:?} pending {:?}", in_call_window(slot), *FINISH_SLOT.lock().unwrap(), p, ov.prior.scan(&[0x09, 0x11]).first().map(|(k, _)| u32at(k, 2)), p.map(|p| off_roster_pending(ov.prior, p.1)));
    }
    if slot < crate::fork_table::SLOT_R7 || !in_call_window(slot) {
        return false;
    }
    let prior = ov.prior;
    let Some(pre10) = prior.get(&key(0x0910, &[])) else { return false };
    if u32at(&pre10, 16) != 0 {
        return false;
    }
    if prior.scan(&[0x09, 0x11]).first().is_some_and(|(k, _)| u32at(k, 2) < applied) {
        return false;
    }
    off_roster_pending(prior, u32at(&pre10, 4))
}

/// Is the next off-roster account's key-0 record behind the finished day (`finished` = 0910 finishedDay)? Same position and wrap rule as the step itself.
fn off_roster_pending(prior: &dyn crate::state_predict::View, finished: u32) -> bool {
    let Some(f) = prior.get(&key(0x091f, &[])) else { return false };
    let (n_off, pos, left) = (u32at(&f, 4), u32at(&f, 8), u32at(&f, 12));
    // `OffRosterWalk::may_take` (official chain-econ daily/off_roster.rs): the walk takes an account only with `left` > 0. The finishing block's `top_up` (settle.rs `_finish`) is what sets it.
    if n_off == 0 || left == 0 {
        return false;
    }
    // `may_take` also wants `next` inside the list: a call (not the finish's own step) never wraps `next`, only the finish's `top_up` does (block 83,674: (count 16, next 16, left 1) and no call)
    if pos >= n_off {
        return false;
    }
    let Some(a) = prior.get(&key(0x091d, &[&pos.to_be_bytes()])).map(|v| v[4..36].to_vec()) else { return false };
    prior.get(&key(0x0916, &[&a, &[0u8; 32]])).is_some_and(|r| u32at(&r, 12) < finished)
}

const ASSET: &str = "805b35235135136ad5839eac3681ad25542413fad4eb1b6d19e9f491d047872e";

fn bal_key(kind: u8, owner: &[u8]) -> Vec<u8> {
    let mut k = vec![0x09, 0x01, kind];
    k.extend(owner);
    k.extend(hex::decode(ASSET).unwrap());
    k
}
pub fn bucket_id(acct: &[u8], kid: &[u8]) -> Vec<u8> {
    if kid == [0u8; 32] {
        acct.to_vec()
    } else {
        crate::hash::k(&[&crate::hash::t("6529.KeyBucket.v1"), acct, kid]).to_vec()
    }
}
fn amt(v: &Option<Vec<u8>>) -> u128 {
    v.as_ref().map(|x| u128::from_be_bytes(x[4..20].try_into().unwrap())).unwrap_or(0)
}
fn merge_entries(a: &[S::Entry], b: &[S::Entry]) -> Vec<S::Entry> {
    let mut m: BTreeMap<u32, (u128, u128)> = BTreeMap::new();
    for &(d, x, y) in a.iter().chain(b) {
        let e = m.entry(d).or_default();
        e.0 += x;
        e.1 += y;
    }
    m.into_iter().map(|(d, (x, y))| (d, x, y)).collect()
}

#[derive(Clone, Copy, PartialEq)]
enum St {
    Key(u32),
    K0,
}

/// The settle list's positions while accounts leave it (`SettleCursor::unlist`, chain-econ `daily.rs`, Apache-2.0; `awards::unlist` moves the accounts it names). `ends` are the walk's, the previous
/// day's and the day's range ends (`RANGES` order, the 0910 fields at 16, 20 and 24), `accounts` the list's length (0910 at 12). `pos` holds only the places that changed: place -> the account's
/// index in the list the walk started from. A leaver's place is filled from the inside out: the ranges are taken by their ends from the smallest (ties in `RANGES` order); inside a range the place gets
/// the range's last account (`end - 1`), whose end falls by one, and the place it leaves goes on to the next range out; a place past them all gets the list's last account. Up to four accounts move.
#[derive(Clone, Debug, Default)]
pub(crate) struct ListSim {
    pub(crate) pos: BTreeMap<u32, u32>,
    pub(crate) ends: [u32; 3],
    pub(crate) accounts: u32,
}

impl ListSim {
    pub(crate) fn new(ends: [u32; 3], accounts: u32) -> ListSim {
        ListSim { pos: BTreeMap::new(), ends, accounts }
    }
    /// The index (in the starting list) of the account now at place `p`.
    pub(crate) fn at(&self, p: u32) -> u32 {
        self.pos.get(&p).copied().unwrap_or(p)
    }
    /// The account at place `index` leaves. Returns the moves `(from, to)` in order.
    pub(crate) fn unlist(&mut self, index: u32) -> Vec<(u32, u32)> {
        let last = self.accounts - 1;
        let mut order = [0usize, 1, 2];
        order.sort_by_key(|r| self.ends[*r]);
        let (mut i, mut moves) = (index, Vec::new());
        for r in order {
            let end = self.ends[r];
            if i < end {
                if i != end - 1 {
                    moves.push((end - 1, i));
                }
                i = end - 1;
                self.ends[r] = i;
            }
        }
        if i != last {
            moves.push((last, i));
        }
        for (from, to) in &moves {
            let a = self.at(*from);
            self.pos.insert(*to, a);
        }
        self.pos.remove(&last);
        self.accounts = last;
        moves
    }
}

/// Returns the work the walk spent when the block executes settlement work (None otherwise), and how much of it is the off-roster step (STATE-TRANSITION V29: not part of
/// the budget `bindings::step` sees).
/// `OffRosterWalk` (count, next, left) after a block, in the official order: every leaver pushes (`count + 1`), the walk's finish runs `top_up` (`next >= count` wraps to 0, `left` =
/// min(count, left + ceil(count / offRosterSettleDays))), and the best-effort units take `next` forward and `left` down by one each (`off_start` = where the first unit started).
pub(crate) fn walk_after(prior: (u32, u32, u32), leavers: u32, finished: bool, off_start: u32, off_done: u32) -> (u32, u32, u32) {
    let (c0, n0, l0) = prior;
    let count = c0 + leavers;
    let mut next = if off_done > 0 { off_start } else { n0 };
    let mut left = l0;
    if finished && count > 0 {
        if next >= count {
            next = 0;
        }
        left = count.min(left.saturating_add(count.div_ceil(OFF_ROSTER_SETTLE_DAYS)));
    }
    (count, next + off_done, left.saturating_sub(off_done))
}

/// Which part of a block's walk work the system steps see (docs/EXECUTOR.md 15g, official `system::run_with_imports`): `(already spent when the rating scan runs, spent when the roster scan and `attest::clean` run)`.
/// A deferred off-roster call (`off_only`, rule 7, block 49,218) is the best-effort walk, which runs after the rating, grant and vote scans on the room they left and has no settle chunk (no `P_BASE`): the
/// rating scan sees nothing of it, the steps after it see its work only. Any other walk block is the settle chunk, before the scans: everything is seen by both.
pub fn work_split(walk_work: Option<u32>, off_work: u32, off_only: bool) -> (u32, u32) {
    let w = walk_work.unwrap_or(0);
    if off_only { (0, off_work) } else { (w, w) }
}

/// Rule 7 and above, the off-roster step inside the block that ENDS the walk (46,377, official answer key): the best-effort walk runs after the rating, grant and vote scans, so the rating scan sees the
/// settle chunk only (`w - off_work`) and the steps after the walk see both.
pub fn work_split_finishing(walk_work: Option<u32>, off_work: u32) -> (u32, u32) {
    let w = walk_work.unwrap_or(0);
    (w.saturating_sub(off_work), w)
}

/// Whether the walk of a rule-7 block ended in this block and deferred its off-roster step (`settle_room` records the slot).
pub fn finished_here(slot: u64) -> bool {
    finish_slot_is(slot)
}

pub fn settle(ov: &mut Ov, applied: u32, rule6: bool, slot: u64) -> Option<(u32, u32, Vec<Vec<u8>>, bool)> {
    settle_room(ov, applied, rule6, slot, false, false, None)
}

/// `room`: the rating, vote and binding steps of this block left system budget over (`state_predict::sys_items` asks the roll). The official best-effort walk runs on exactly that room
/// (`off_roster::walk_with`: `used < min(share, room)`, its first unit too), so the deferred call is made in the first block after the finish that has room. There is no latest slot: a day roll's scan
/// can leave no room for several blocks (54,955 finish, 54,964 call).
pub fn settle_room(ov: &mut Ov, applied: u32, _rule6: bool, slot: u64, room: bool, off_in_finish: bool, roster: Option<&[B32]>) -> Option<(u32, u32, Vec<Vec<u8>>, bool)> {
    let prior = ov.prior;
    let k10 = key(0x0910, &[]);
    let pre10 = prior.get(&k10)?;
    let pre_idle = u32at(&pre10, 16) == 0;
    // the day being settled: the active one, or the oldest 0911 day older than the applied TDH day
    // Rule 7 and above (block 49,210 / 49,218, docs/EXECUTOR.md 14zn [INF]): the off-roster step is NOT part of the block in which the walk ends; the chain runs it in a later idle call, in the
    // 49,210 / 49,218 case 8 slots later (same slot % 8). `defer` = that rule; `off_only` = this block is such a call (idle walk, nothing older to settle, the next off-roster account's key-0 record is behind the
    // finished day, and a walk finish was predicted in this run earlier (any number of slots: the call waits for room, 54,955 -> 54,964)). Before rule 7 the step stays inside the finishing block (37,886, 40,721, 43,557).
    // `off_in_finish`: the walk ends in this block and the steps before the best-effort walk left room, so the official walk takes its first off-roster account in the same block (46,377); the caller
    // finds that out from a first call (`finished_here`) and a dry run of the system steps, then calls again with the flag
    let defer = slot >= crate::fork_table::SLOT_R7 && !off_in_finish;
    let mut off_only = false;
    let d_t: u32 = if !pre_idle {
        u32at(&pre10, 8)
    } else {
        match prior.scan(&[0x09, 0x11]).first().map(|(k, _)| u32at(k, 2)) {
            Some(d) if d < applied => d,
            _ if defer && room && in_call_window(slot) && off_roster_pending(prior, u32at(&pre10, 4)) => {
                off_only = true;
                *CALL_SLOT.lock().unwrap() = Some(slot);
                u32at(&pre10, 4)
            }
            _ => return None,
        }
    };
    let unit_k = |kid: &[u8]| key(0x0912, &[&d_t.to_be_bytes(), kid]);
    let w_day: u128 = prior.get(&key(0x0911, &[&d_t.to_be_bytes()])).map(|v| u128::from_be_bytes(v[4..20].try_into().unwrap())).unwrap_or(0);
    let asset_k = {
        let mut k = vec![0x09, 0x02];
        k.extend(hex::decode(ASSET).unwrap());
        k
    };
    let rd = |o: usize| u128::from_be_bytes(pre10[o..o + 16].try_into().unwrap());
    let rule_of = |o: usize| -> Option<(u128, B32)> {
        let piv: B32 = pre10[o + 48..o + 80].try_into().unwrap();
        if piv == [0u8; 32] { None } else { Some((rd(o + 32), piv)) }
    };
    // rule version 13 (`settle::marks::MarkRead::weights`, `awards::attested`): in a walk that kept its marks, a key whose day has no mark `KeyAttest[(day, key)]` counts (0, 0) as its KeyDay's weights, in the start's splits and in its unit
    let rule13_walk = !off_only && crate::fork_table::rule_at_slot(slot) >= 13 && (pre_idle || prior.get(&key(0x0928, &[])).is_some());
    let unmarked = |kid: &[u8]| rule13_walk && prior.get(&key(0x0924, &[&d_t.to_be_bytes(), kid])).is_none();
    let (pp, dp, rp, pv, wd, rv);
    if off_only {
        (pp, dp, rp, pv, wd, rv) = (0, 0, None, 0, 0, None);
    } else if pre_idle {
        let units: Vec<(B32, u128, u128)> = ov
            .scan(&key(0x0912, &[&d_t.to_be_bytes()]))
            .iter()
            .filter(|(k, _)| prior.contains_key(k))
            .map(|(k, v)| if unmarked(&k[6..38]) { (k[6..38].try_into().unwrap(), 0u128, 0u128) } else { (k[6..38].try_into().unwrap(), u128::from_be_bytes(v[40..56].try_into().unwrap()), u32at(v, 36) as u128) })
            .collect();
        let issued = u128::from_be_bytes(prior.get(&asset_k).unwrap()[22..38].try_into().unwrap());
        let i = S::issuance(d_t as u64 - S::ISSUANCE_START_DAY, issued);
        let (ppool, vpool) = S::split_pool(i);
        pp = ppool;
        pv = vpool;
        dp = 2880u128;
        wd = w_day;
        rv = S::make_split(pv, wd, &units.iter().map(|u| (u.0, u.1)).collect::<Vec<_>>());
        rp = S::make_split(pp, dp, &units.iter().map(|u| (u.0, u.2)).collect::<Vec<_>>());
    } else {
        pp = rd(43);
        dp = rd(59);
        rp = rule_of(43);
        pv = rd(123);
        wd = rd(139);
        rv = rule_of(123);
    }
    let idx2a: BTreeMap<u32, Vec<u8>> = prior.scan(&[0x09, 0x15]).into_iter().map(|(k, v)| (u32at(&k, 2), v[4..36].to_vec())).collect();
    let tot = u32at(&pre10, 12);
    // STATE-TRANSITION V22.2: `SettleCursor::begin` sets n_a = n_b := n_c (the account count of the last day roll); 0c17 is not read; from_day, n_c and total stay
    let nacc = if pre_idle { u32at(&pre10, 24) } else { 0 };
    let start = if pre_idle { (0u32, 0u32) } else { (u32at(&pre10, 28), u32at(&pre10, 32)) };
    let limit = S::walk_limit(prior);
    let day32 = d_t;
    // rule version 13 (`settle::step` -> `chunks_with`, `marks::block_read` / `MarkRead`): while the walk runs the block's first unit pays one more read, MarkClean's (3,700 when it exists or this block's start opens it, the absent
    // read 2,400 when the walk started before rule 13), and in a walk that kept its marks each key bucket's unit reads the key's mark on every covered day it settles (3,700). The start under rule 13 opens MarkClean at the walk's
    // first day when it is absent (`marks::open`) and deletes no mark.
    let rule13 = !off_only && crate::fork_table::rule_at_slot(slot) >= 13;
    let mark_clean_k = key(0x0928, &[]);
    let marks_kept = rule13 && (pre_idle || prior.get(&mark_clean_k).is_some());
    let block_read: u32 = if !rule13 { 0 } else if marks_kept { crate::block_end::READ as u32 } else { crate::block_end::ABSENT as u32 };
    if rule13 && pre_idle && prior.get(&mark_clean_k).is_none() {
        ov.put(mark_clean_k.clone(), W::rec(0x0928).u32(d_t).u32(0).done());
    }
    // key buckets of `a` (0917 entries) that retire: a state-2 key, or any key of an account that left the candidate list (0c12 number 0)
    let buckets_of = |a: &[u8]| -> Vec<Vec<u8>> { prior.scan(&key(0x0917, &[a])).into_iter().map(|(_, v)| v[4..36].to_vec()).collect() };
    // official `consensus::naming::Named::namer` (the settle's `Names`): a key is named by its KeyAuth's account only while it is NAMED and the roster of the BLOCK's day carries it; a key bucket whose key
    // no account names folds into its account's own bucket (`daily::fold_into`, the unit's `names.names(a, k)`). Block 63,561: the key of an address account that left the day-20794 roster (it is on 20792,
    // not on 20793 / 20794) folds, the account is left with its own bucket only (`OwnUnit::Leave`) and joins the off-roster list. Only the plain case is modelled: the KeyAuth's account is `a` itself.
    let off_the_roster = |a: &[u8], kid: &[u8]| -> bool {
        let Some(r) = roster else { return false };
        match prior.get(&key(0x0c13, &[kid])) {
            Some(k) => k.len() > 86 && k[86] == 1 && k[4..36] == *a && !r.iter().any(|x| x[..] == *kid),
            None => false,
        }
    };
    let retires = |a: &[u8], kid: &[u8]| -> bool {
        // V25.2 / V34.3 (block 40711; the spec says the binary tests `0916.b >= D`, the account-level form of this test): a key whose `0c13` is state 2 and that holds no `0912` unit of the
        // day retires (its account stays a candidate: 43546); a state-2 key with a unit of the day is settled like any other key (its share x is issued, nothing is merged).
        // The second arm is the keys of an account that left the candidate list (0c12 number 0; 37876, 37881). 0902.issued at 41570 shows the share is paid (1,022.79 tokens of the key 67155742.. of account af096605..)
        kid != [0u8; 32]
            && prior.get(&unit_k(kid)).is_none()
            && (prior.get(&key(0x0c13, &[kid])).map(|r| r.len() > 86 && r[86] == 2).unwrap_or(false)
                || prior.get(&key(0x0c12, &[a])).map(|r| r.len() == 102 && u32at(&r, 70) == 0).unwrap_or(false)
                || off_the_roster(a, kid))
    };
    let acct_retires = |a: &[u8]| buckets_of(a).iter().any(|kid| retires(a, kid));
    // every bucket retires (or none is left): the account is removed when its key-0 step runs
    let acct_empties = |a: &[u8]| buckets_of(a).iter().all(|kid| retires(a, kid));
    struct Plan {
        executed: Vec<(Vec<u8>, St)>,
        got: Option<(u32, u32)>,
        off_done: u32,
        off_start: u32,
        work: u32,
        off_work: u32,
        nact: u32,
        costs: Vec<String>,
        sim: ListSim,
    }
    let plan = |gone: &[Vec<u8>]| -> Plan {
        // the settle list while its leavers go (official `SettleCursor::unlist`: the ranges are kept, so the place of a leaver is refilled from the inside out and the walk takes the account that lands there)
        let mut sim = ListSim::new(if pre_idle { [nacc; 3] } else { [u32at(&pre10, 16), u32at(&pre10, 20), u32at(&pre10, 24)] }, tot);
        if off_only {
            sim.ends[0] = 0;
        }
        let nact = sim.ends[0];
        let mut order: Vec<(u32, bool, u32)> = vec![];
        let mut i = start.0;
        while i < sim.ends[0] && idx2a.contains_key(&sim.at(i)) {
            let mut rep = false;
            loop {
                let o = sim.at(i);
                order.push((o, rep, i));
                if !gone.contains(&idx2a[&o]) {
                    break;
                }
                sim.unlist(i);
                if i >= sim.ends[0] {
                    break;
                }
                rep = true;
            }
            i += 1;
        }
        let (mut work, mut n) = (S::P_BASE + block_read, 0u32);
        let mut work_before_last = 0u32;
        let mut last: Option<(u32, Option<u32>)> = None;
        // where the walk resumes after a fully executed account: the next account in the walk. A replacement (the last active account, walked again where a leaver stood) resumes after the LEAVER's index,
        // not after its own (block 69,301: the official cursor idx 186 after the replacement of the leaver at 185, not nact)
        let mut resume_at = 0u32;
        let mut leaver_idx = 0u32;
        let mut executed: Vec<(Vec<u8>, St)> = vec![];
        let mut costs: Vec<String> = vec![];
        let mut got: Option<(u32, u32)> = None;
        'walk: for (orig, rep, idx) in &order {
            if !*rep { leaver_idx = *idx; }
            let a = idx2a[orig].clone();
            let nk = prior.get(&key(0x0914, &[&a])).map(|v| u32at(&v, 8)).unwrap_or(1);
            let mut steps: Vec<(St, u32)> = vec![];
            for nn in (1..nk).rev() {
                let kid: Vec<u8> = prior.get(&key(0x0917, &[&a, &nn.to_be_bytes()])).map(|e| e[4..36].to_vec()).unwrap_or(vec![0; 32]);
                let mut c = S::step_cost(prior, &a, &kid, day32, nk);
                // official `settle::chunks_with` + `daily::key_unit` (rule 11 block 57816, answer key): a key whose unit has no `0912` of the day but which the account's authorization still names (`into` None, no fold) does not fold: it
                // settles its days (`settled` 22,700 + the run's 5,700, + the payout 14,800 when the release or kind-4 balance is non-zero), the 43,200 of any other settled key bucket. Only a retiring key is the 41,000 fold.
                if c == S::P_CLASS0 + S::P_FOLD && !retires(&a, &kid) {
                    c = S::P_UNIT_DAY + S::P_RANGE + if S::pay_nonzero(prior, &a, &kid, day32) { S::P_PAY } else { 0 };
                }
                if marks_kept && S::mark_read_applies(prior, &a, &kid, day32) {
                    c += crate::block_end::READ as u32;
                }
                // a retiring key is a class-0 key without a unit: the fold, 41,000 (`step_cost`), whether or not the swap-remove moves another key (V33 item 3: no 7,400 atom is on the path)
                steps.push((St::Key(nn), c));
            }
            let mut c0 = S::step_cost(prior, &a, &[0u8; 32], day32, nk);
            // key-0 step of an account whose buckets retire in this walk and which keeps other keys (state >= 2 after the retires): an ordinary settle that releases the merged entries
            // (V33 item 4), so its pay_out is charged when the merged release is not zero (V33.1 `k0pay`); the pre-state `step_cost` does not see the merge
            if nk >= 2 && c0 == S::P_UNIT_DAY + S::P_RANGE && acct_retires(&a) && !acct_empties(&a) {
                let mut m: Vec<S::Entry> = prior.get(&key(0x0920, &[&a, &[0u8; 32]])).and_then(|v| S::parse_entries(&v)).unwrap_or_default();
                for kid in buckets_of(&a).iter().filter(|kid| retires(&a, kid)) {
                    m = merge_entries(&m, &prior.get(&key(0x0920, &[&a, kid])).and_then(|v| S::parse_entries(&v)).unwrap_or_default());
                }
                if S::vest_range(&m, d_t as u64, d_t as u64).0 > 0 {
                    c0 += S::P_PAY;
                }
            }
            // V34.1: an account left with no key bucket runs its key-0 step in state 1: the no-op (7,400, no release, no 0920 put; archive: 37876, 37881, 37886). Its own step is then
            // 14,800 + 7,400 = 22,200 (the spec's REMOVAL_EXTRA; the earlier 28,400 priced a settle_bucket that does not run)
            if acct_retires(&a) && acct_empties(&a) {
                c0 = S::P_NOOP;
            }
            steps.push((St::K0, c0));
            // the resumed account continues at step `flag` of its step list (the flag is the number of steps still to run in the account, not a bit: the archive's (86, 1) = K0 left, rule 6's (86, 2) at 43547; the spec's V32.2 reading "steps already executed" gives 2 for the archive's block 37877, whose root says 1)
            let full = steps.len() as u32;
            let off = if *idx == start.0 && start.1 >= 1 && !*rep { full.saturating_sub(start.1) } else { 0 };
            if off > 0 {
                steps = steps.split_off(off as usize);
            }
            let single = steps.len() == 1;
            for (j, (st, cost)) in steps.iter().enumerate() {
                if n > 0 && work >= limit {
                    let (li, lf) = last.unwrap();
                    got = Some(match lf { Some(f) => (li, f), None => (resume_at, 0) });
                    break 'walk;
                }
                work_before_last = work;
                let acct_part = if j == 0 || single { S::P_ACCT } else { 0 };
                work += acct_part;
                work += cost;
                costs.push(format!("idx {} {} acct {} step {} work_after {}", idx, match st { St::Key(n) => format!("key{}", n), St::K0 => "k0".into() }, acct_part, cost, work));
                n += 1;
                let done = off + j as u32 + 1;
                last = Some((*idx, if done < full { Some(full - done) } else { None }));
                resume_at = if *rep { leaver_idx + 1 } else { *idx + 1 };
                executed.push((a.clone(), *st));
            }
        }
        // the day's walk is over: the off-roster list (091d, removed accounts) is walked from position 091f.b with the same budget, key-0 step only
        let mut off_done = 0u32;
        let mut off_wrap = false;
        let mut off_start = 0u32;
        let work_walk = work;
        if got.is_none() && defer && !off_only {
            *FINISH_SLOT.lock().unwrap() = Some(slot);
        }
        if got.is_none() && (!defer || off_only) {
            if let Some(f) = prior.get(&key(0x091f, &[])) {
                let (n_off, mut pos) = (u32at(&f, 4), u32at(&f, 8));
                // `off_roster::top_up` (V29.3 / V33 item 7, [BIN + data], not rule-6 specific): `next >= count` wraps to 0 before the step (block 43557: (6, 6, 0) -> slot 0 -> (6, 1, 0)).
                if n_off > 0 && pos >= n_off && !off_only {
                    pos = 0;
                    off_wrap = true;
                }
                off_start = pos;
                // off-roster walk (091d from 091f.b), key-0 step only, charged like a key-0 step; SETTLEMENT.md section 17 lists it as not exercised beyond one observation (37886: one account), hence the cap of one
                while pos < n_off && off_done < 1 {
                    if n > 0 && work >= limit {
                        break;
                    }
                    let Some(a) = prior.get(&key(0x091d, &[&pos.to_be_bytes()])).map(|v| v[4..36].to_vec()) else { break };
                    // a removed account has no 0914 record; `Walk::walk` charges its step as 14,800 + 3,700 (first account of the call) + 22,700 (receiver == account) + `run_days` of the key-0 span + `pay_out`
                    // (STATE-TRANSITION V35.2: 61,700 at 37886 (1 day, direct pay), 63,200 at 43557 (6 days, +1,500 once for the multi-day leftover)); the receiver class is not read (self assumed, V35.4 b)
                    let (step, c, rd, pay) = S::offroster_step(prior, &a, day32, off_done == 0, true);
                    work += step;
                    // X: the work V35.3 leaves over the 63,200 step at 43557 (1,301..2,300; 0..2,400 at 37886), charged per off-roster call [INF, not attributed: no per-block step can carry it, because
                    // the blocks with the walk idle and the scan at 100 candidates (43558, 43559, 37887, 37888) fix their pre-scan work at 0; docs/EXECUTOR.md "Off-roster step (V35)"]
                    let x = OFF_X;
                    work += x;
                    costs.push(format!("off-roster pos {} wrap {} c {} span {} acct 14800 + first-call 3700 + class 22700 + run_days {} + pay {} = step {} + X {} work_after {}", pos, off_wrap, c, day32.saturating_sub(c), rd, pay, step, x, work));
                    n += 1;
                    executed.push((a, St::K0));
                    pos += 1;
                    off_done += 1;
                }
            }
        }
        if std::env::var("SETTLE_DEBUG").is_ok() && got.is_some() { eprintln!("  work_before_last_step {} work_after {} limit {}", work_before_last, work, limit); }
        Plan { executed, got, off_done, off_start, work, off_work: work - work_walk, nact, costs, sim }
    };
    // removed accounts: those whose key-0 step runs with no bucket left (an account already off the index has no 0914 record). The removal changes the
    // walk order (the replacement account follows), so iterate to a fixpoint.
    let mut gone: Vec<Vec<u8>> = vec![];
    let mut pl = plan(&gone);
    for _ in 0..4 {
        let mut g: Vec<Vec<u8>> = vec![];
        for (a, st) in &pl.executed {
            if *st == St::K0 && !g.contains(a) && prior.contains_key(&key(0x0914, &[a])) && acct_empties(a) {
                g.push(a.clone());
            }
        }
        if g == gone {
            break;
        }
        gone = g;
        pl = plan(&gone);
    }
    let Plan { executed, got, off_done, off_start, work: walk_work, off_work, nact, costs, sim } = pl;
    if std::env::var("SETTLE_COSTS").is_ok() {
        eprintln!("SETTLE day {} base {} limit {} got {:?} total {} off {}", d_t, S::P_BASE, limit, got, walk_work, off_work);
        for c in &costs {
            eprintln!("  {}", c);
        }
    }
    let n_gone = gone.len() as u32;
    if std::env::var("SETTLE_DEBUG").is_ok() {
        eprintln!("settle day {} start {:?} nact {} got {:?} gone {} work {} off {}", d_t, start, nact, got, gone.len(), walk_work, off_done);
        for (a, st) in &executed {
            eprintln!("  step {} {}", hex::encode(&a[28..]), match st { St::Key(n) => format!("key{}", n), St::K0 => "k0".into() });
        }
    }
    // ---- per step
    let mut bal2: BTreeMap<Vec<u8>, u128> = BTreeMap::new();
    let mut bal3: BTreeMap<Vec<u8>, i128> = BTreeMap::new();
    let mut moved4: BTreeMap<Vec<u8>, u128> = BTreeMap::new();
    let mut tomb: Vec<Vec<u8>> = vec![];
    let mut sum_x = 0u128;
    let mut skipped: Vec<(Vec<u8>, Vec<u8>)> = vec![];
    for (a, st) in &executed {
        let kid: Vec<u8> = match st {
            St::Key(nn) => prior.get(&key(0x0917, &[a, &nn.to_be_bytes()])).map(|e| e[4..36].to_vec()).unwrap_or(vec![0; 32]),
            St::K0 => vec![0; 32],
        };
        let k16 = key(0x0916, &[a, &kid]);
        let k20 = key(0x0920, &[a, &kid]);
        let owner = bucket_id(a, &kid);
        if retires(a, &kid) {
            // key retire: 0916/0920/0917 deleted, entries merged into the account's key-0 record, kind-3 bucket merged into key 0
            let z20 = key(0x0920, &[a, &[0u8; 32]]);
            let old = prior.get(&k20).and_then(|v| S::parse_entries(&v)).unwrap_or_default();
            // the key-0 record as the earlier retires of this walk left it (an account can retire several keys in one block: 89,400, three of five)
            let z = ov.get(&z20).and_then(|v| S::parse_entries(&v)).unwrap_or_default();
            let merged = merge_entries(&old, &z);
            // nothing to merge into an absent key-0 record: no write (block 43549, a key with an empty 0920)
            if !merged.is_empty() || prior.get(&z20).is_some() {
                ov.put(z20, S::encode_entries(&merged));
            }
            ov.del(k20);
            ov.del(k16);
            let pre17 = key(0x0917, &[a]);
            if let Some((k17, _)) = ov.scan(&pre17).into_iter().find(|(_, v)| v[4..36] == kid[..]) {
                // swap-remove [V32.1 / block 43546, data]: the last key takes the freed slot (`0917[acct|slot]` := last entry, `0917[acct|last]` deleted, the moved key's `0916.n`
                // := slot). A retire of the last slot only deletes it (all blocks before 43546).
                let live = ov.scan(&pre17);
                let (last_k, last_v) = live.last().unwrap().clone();
                if last_k != k17 {
                    ov.put(k17.clone(), last_v.clone());
                    ov.del(last_k);
                    let mk16 = key(0x0916, &[a, &last_v[4..36]]);
                    if let Some(mut m) = ov.get(&mk16) {
                        m[4..8].copy_from_slice(&k17[k17.len() - 4..]);
                        ov.put(mk16, m);
                    }
                } else {
                    ov.del(k17);
                }
            }
            if !gone.contains(a) {
                let k14 = key(0x0914, &[a]);
                let mut v = ov.get(&k14).unwrap_or_else(|| prior.get(&k14).unwrap().clone());
                let c = u32at(&v, 8);
                v[8..12].copy_from_slice(&(c - 1).to_be_bytes());
                ov.put(k14, v);
            }
            let kb = bal_key(3, &owner);
            if let Some(v) = prior.get(&kb) {
                let add = amt(&Some(v.clone())) as i128;
                *bal3.entry(a.clone()).or_default() += add;
                ov.del(kb);
            }
            // `settle::fold_balances`: the fold moves the bucket's FeeAccrual (kind 4) to the own bucket too (block 63,569: the own bucket's payout carried a folded key's fees); a step 2 / 3 incident's forfeit of U is not modelled
            let kb4 = bal_key(4, &owner);
            if let Some(v) = prior.get(&kb4) {
                let add = amt(&Some(v.clone()));
                if add != 0 {
                    *moved4.entry(a.clone()).or_default() += add;
                }
                ov.del(kb4);
            }
            continue;
        }
        let pre16 = prior.get(&k16);
        // `OwnUnit::Leave` of an account whose own bucket HAS a record (`daily/off_roster.rs` `own_unit`, `leave_record`: "`None` when it has one, which stays"; block 75,370): after its last key folded into
        // the own bucket (`buckets == 1`) the own bucket's unit is not settled in the walk. The record stays (cycle unchanged), nothing is released or credited (no kind-2), the merged entries are kept as the fold
        // left them and the balances stay in the own bucket's kind 3 / kind 4 for the best-effort walk (`close_account`: it goes to the off-roster list).
        if pre16.is_some() && kid == [0u8; 32] && gone.contains(a) {
            if let Some(m) = moved4.get(a).copied().filter(|m| *m != 0) {
                let k4 = bal_key(4, &owner);
                ov.put(k4.clone(), val(0x0901, &[&(amt(&prior.get(&k4)) + m).to_be_bytes()]));
            }
            continue;
        }
        if pre16.is_none() && kid == [0u8; 32] {
            if !acct_retires(a) && !gone.contains(a) {
                continue;
            }
            // key 0 of an account that had a bucket retire in this walk: its 0920 holds the merged entries. [V33 item 4, BIN + data, not rule-6 specific] A key-0 step of an account that
            // keeps other keys is the ordinary settle and releases them (43546); the key-0 step of an account left with no key bucket (state 1, `gone`: the 7,400 no-op) pays nothing and writes the
            // `(0, 0, D-1)` record (the three removals of the archive, 37876 / 37881: each has a non-zero merged release that the real chain does not pay)
            let (rel, es) = ov.get(&k20).and_then(|v| S::parse_entries(&v)).map(|e| S::vest_range(&e, d_t as u64, d_t as u64)).unwrap_or((0, vec![]));
            if !gone.contains(a) {
                let w2 = amt(&prior.get(&bal_key(4, &owner))) + moved4.get(a).copied().unwrap_or(0);
                ov.put(k16, val(0x0916, &[&0u64.to_be_bytes(), &d_t.to_be_bytes(), &0u128.to_be_bytes(), &rel.to_be_bytes(), &w2.to_be_bytes(), &[0u8; 32]]));
                if !es.is_empty() {
                    ov.put(k20, S::encode_entries(&es));
                } else if prior.get(&k20).is_some() {
                    ov.del(k20.clone());
                } else {
                    ov.m.remove(&k20); // merged and released in one step: absent before and after, no op (block 43549)
                }
                *bal2.entry(a.clone()).or_default() += rel + w2;
                *bal3.entry(owner.clone()).or_default() -= rel as i128;
                tomb.push(bal_key(4, &owner));
                continue;
            }
            ov.put(k16, val(0x0916, &[&0u64.to_be_bytes(), &(d_t - 1).to_be_bytes(), &[0u8; 80]]));
            // the leaver keeps its own bucket unsettled (`OwnUnit::Leave`): folded fees stay in its FeeAccrual for the best-effort walk
            if let Some(m) = moved4.get(a).copied().filter(|m| *m != 0) {
                let k4 = bal_key(4, &owner);
                ov.put(k4.clone(), val(0x0901, &[&(amt(&prior.get(&k4)) + m).to_be_bytes()]));
            }
            continue;
        }
        if pre16.as_ref().map(|p| u32at(p, 12) >= d_t).unwrap_or(false) {
            skipped.push((a.clone(), kid.clone()));
            continue; // registered after the day closed (c = D): nothing to settle for D, the step is only charged
        }
        let unit = prior.get(&unit_k(&kid));
        let x = match &unit {
            Some(u) => {
                let (props, ws) = if unmarked(&kid) { (0u128, 0u128) } else { (u32at(u, 36) as u128, u128::from_be_bytes(u[40..56].try_into().unwrap())) };
                let kb: B32 = kid.clone().try_into().unwrap();
                S::share(rv, pv, wd, &kb, ws) + S::share(rp, pp, dp, &kb, props)
            }
            None => 0,
        };
        let frm = pre16.as_ref().map(|p| u32at(p, 12) as u64 + 1).unwrap_or(d_t as u64);
        let old = ov.get(&k20).and_then(|v| S::parse_entries(&v)).unwrap_or_default();
        let (rel, es) = S::vest_range(&old, frm, d_t as u64);
        let es = S::add_entry(&es, d_t, x).unwrap_or(es);
        let nxt = ov.get(&key(0x0912, &[&(d_t + 1).to_be_bytes(), &kid])).is_some();
        let (ha, hb) = match &pre16 {
            Some(p) => (u32at(p, 4), u32at(p, 8).max(if nxt { d_t + 1 } else { 0 })),
            None => (1, 1),
        };
        let w2 = amt(&prior.get(&bal_key(4, &owner))) + if kid == [0u8; 32] { moved4.get(a).copied().unwrap_or(0) } else { 0 };
        if std::env::var("SETTLE_DEBUG2").is_ok() && d_t == 20785 {
            eprintln!("STEP {} {} x {} rel {} w2 {} unit {} nxt {} old_n {} new_n {} frm {} pre16 {}", hex::encode(&a[28..]), hex::encode(&kid[..4]), x, rel, w2, unit.is_some(), nxt, old.len(), es.len(), frm, pre16.is_some());
        }
        ov.put(k16, val(0x0916, &[&ha.to_be_bytes(), &hb.to_be_bytes(), &d_t.to_be_bytes(), &x.to_be_bytes(), &rel.to_be_bytes(), &w2.to_be_bytes(), &[0u8; 32]]));
        // 0920 is written when the new entry list is not empty or the record existed (V33 item 4: the archive's 37886 key-0 put holds one entry; 43549 has neither); the archive never has an
        // empty list without a record, so the data cannot say whether rule 5 differs
        if !es.is_empty() || prior.get(&k20).is_some() {
            ov.put(k20, S::encode_entries(&es));
        }
        *bal2.entry(a.clone()).or_default() += rel + w2;
        *bal3.entry(owner.clone()).or_default() += x as i128 - rel as i128;
        sum_x += x;
        if let Some(u) = unit {
            ov.del(unit_k(&kid));
            ov.del(key(0x0913, &[&d_t.to_be_bytes(), &u[56..60]]));
        }
        tomb.push(bal_key(4, &owner));
    }
    for (a, d) in &bal2 {
        let kb = bal_key(2, a);
        let pre = amt(&prior.get(&kb));
        if *d != 0 || prior.contains_key(&kb) {
            ov.put(kb, val(0x0901, &[&(pre + d).to_be_bytes()]));
        }
    }
    for (o, d) in &bal3 {
        let kb = bal_key(3, o);
        let pre = amt(&prior.get(&kb)) as i128;
        if pre + *d < 0 && !crate::block_facts::QUIET.load(std::sync::atomic::Ordering::Relaxed) {
            // never seen on a verified block: a kind-3 balance that the release would take below 0 wraps in the u128 below (docs/EXECUTOR.md 14zm); numbers only
            eprintln!("[settle] day {d_t}: a kind-3 balance holds {pre} and the step moves {d}: the row would wrap (row {})", if prior.contains_key(&kb) { "exists" } else { "is absent" });
        }
        if *d != 0 {
            ov.put(kb, val(0x0901, &[&((pre + d) as u128).to_be_bytes()]));
        }
    }
    for t in tomb {
        ov.del(t);
    }
    // key buckets: the kind-3 record of a bucket without a balance is tombstoned when its step runs (the kind-4 record is paid out above)
    for (a, st) in &executed {
        if let St::Key(nn) = st {
            if let Some(e) = prior.get(&key(0x0917, &[a, &nn.to_be_bytes()])).filter(|e| !retires(a, &e[4..36]) && !skipped.iter().any(|r| &r.0 == a && r.1[..] == e[4..36])) {
                let k = bal_key(3, &bucket_id(a, &e[4..36]));
                if !matches!(ov.m.get(&k), Some(Some(_))) {
                    ov.del(k);
                }
            }
        }
    }
    // an account whose key-0 step ran is finished: its kind-3 and kind-4 records of the account word are tombstoned (removed accounts keep kind 4)
    for (a, st) in &executed {
        if *st != St::K0 {
            continue;
        }
        for kind in [3u8, 4] {
            if gone.contains(a) {
                continue;
            }
            let k = bal_key(kind, a);
            if !matches!(ov.m.get(&k), Some(Some(_))) {
                ov.del(k);
            }
        }
    }
    ov.del({
        let mut k = vec![0x09, 0x01, 0x0b];
        k.extend(hex::decode("dfd4d37e5023f5bca966a2047ec0b502a20b5b9444165e310543a9d58e36f48b").unwrap());
        k.extend(hex::decode(ASSET).unwrap());
        k
    });
    if !executed.is_empty() {
        let mut v = prior.get(&asset_k).unwrap().clone();
        let iss = u128::from_be_bytes(v[22..38].try_into().unwrap()) + sum_x;
        v[22..38].copy_from_slice(&iss.to_be_bytes());
        ov.put(asset_k, v);
    }
    // ---- account removal (swap-remove in the active region, then in the whole index; off-roster list 091d/091e/091f)
    let n_off0 = prior.get(&key(0x091f, &[])).map_or(0, |f| u32at(&f, 4));
    // the walk of the day ended in this block (no account left to walk, not an off-roster-only call): the block runs `_finish`'s `top_up`
    let finished_here = got.is_none() && !off_only;
    // the settle list after its leavers went (`ListSim`, official `SettleCursor::unlist` / `awards::unlist`): every place that changed holds the account that moved there, the places from the new length up
    // are removed, and each moved account's `0914` index follows
    for (p, o) in &sim.pos {
        if *p == *o {
            continue;
        }
        let moved = &idx2a[o];
        let mut v = prior.get(&key(0x0914, &[moved])).unwrap().clone();
        v[4..8].copy_from_slice(&p.to_be_bytes());
        ov.put(key(0x0914, &[moved]), v);
        ov.put(key(0x0915, &[&p.to_be_bytes()]), val(0x0915, &[moved]));
    }
    for p in sim.accounts..tot {
        ov.del(key(0x0915, &[&p.to_be_bytes()]));
    }
    for (gi, a) in gone.iter().enumerate() {
        ov.del(key(0x0914, &[a]));
        let n_off = n_off0 + gi as u32;
        ov.put(key(0x091d, &[&n_off.to_be_bytes()]), val(0x091d, &[a]));
        ov.put(key(0x091e, &[a]), val(0x091e, &[&(n_off + 1).to_be_bytes()]));
    }
    // ---- OffRosterWalk (091f) = (count, next, left), once per block, in the order the official chain applies it: every leaver pushes (count + 1, `settle.rs` unit close), the walk's finish runs `top_up`
    // (`_finish`, settle.rs:2194, in the finishing block itself and in every rule: it is NOT part of the deferred idle call), and a best-effort unit takes `next` forward and `left` down by one.
    // `top_up` (chain-econ daily/off_roster.rs:216): count != 0: `next >= count` wraps to 0, `left` = min(count, left + ceil(count / offRosterSettleDays)), the rule value being 7 in every entry.
    // Before this (<= 0.3.11) the finishing block of rule >= 7 wrote no 091f at all (the unit was deferred and `left` was never touched): block 49,210 (docs/EXECUTOR.md 15d).
    {
        let k1f = key(0x091f, &[]);
        // An absent record reads as all zero (CHAIN-SPEC 4.1: a record whose value fields are all zero is never stored; `typed::put` deletes it): an empty list with nothing left has no 091f row, and the
        // first leaver or the first top_up creates it. 0.3.12 / 0.3.13 skipped the whole section when the row was absent (`if let Some(f)`), so a leaver of the walk's last account, or a finish with an empty row,
        // wrote no 091f.
        let f = prior.get(&k1f);
        let (c0, n0, l0) = f.as_ref().map_or((0, 0, 0), |f| (u32at(f, 4), u32at(f, 8), u32at(f, 12)));
        let (count, next, left) = walk_after((c0, n0, l0), gone.len() as u32, finished_here, off_start, off_done);
        if std::env::var("EXEC_OFF_TRACE").is_ok() {
            eprintln!("[off-roster] slot {slot}: 091f prior {} -> (count {count}, next {next}, left {left}); finished_here {finished_here} off_only {off_only} leavers {} off_done {off_done}", match &f { Some(_) => format!("({c0}, {n0}, {l0})"), None => "absent".into() }, gone.len());
        }
        if count == 0 && next == 0 && left == 0 {
            if f.is_some() {
                ov.del(k1f);
            }
        } else {
            let nf = val(0x091f, &[&count.to_be_bytes(), &next.to_be_bytes(), &left.to_be_bytes()]);
            if f.as_ref() != Some(&nf) {
                ov.put(k1f, nf);
            }
        }
    }
    // ---- 0910 (an off-roster-only call leaves the idle record and 0911 alone)
    if !off_only {
    let rec80 = |nn: u128, d: u128, rule: Option<(u128, B32)>| -> Vec<u8> {
        let mut v = nn.to_be_bytes().to_vec();
        v.extend(d.to_be_bytes());
        v.extend(rule.map(|r| r.0).unwrap_or(d).to_be_bytes());
        v.extend(rule.map(|r| r.1).unwrap_or([0; 32]));
        v
    };
    let mut new = ov.get(&k10).unwrap_or(pre10.clone()); // includes registrations of the same block (total count)
    if pre_idle {
        new[8..12].copy_from_slice(&d_t.to_be_bytes());
        for o in [16usize, 20, 24] {
            new[o..o + 4].copy_from_slice(&nacc.to_be_bytes());
        }
        new[43..123].copy_from_slice(&rec80(pp, dp, rp));
        new[123..203].copy_from_slice(&rec80(pv, wd, rv));
        new[203..283].copy_from_slice(&rec80(0, dp, None));
        new[283..363].copy_from_slice(&rec80(0, wd, None));
    }
    let t12 = u32at(&new, 12) - n_gone;
    new[12..16].copy_from_slice(&t12.to_be_bytes());
    for (o, e) in [16usize, 20, 24].into_iter().zip(sim.ends) {
        new[o..o + 4].copy_from_slice(&e.to_be_bytes());
    }
    match got {
        None => {
            new[4..8].copy_from_slice(&d_t.to_be_bytes());
            new[8..12].copy_from_slice(&0u32.to_be_bytes());
            new[16..20].copy_from_slice(&0u32.to_be_bytes());
            for b in new[28..363].iter_mut() {
                *b = 0;
            }
            ov.del(key(0x0911, &[&d_t.to_be_bytes()]));
        }
        Some((gi, gf)) => {
            new[28..32].copy_from_slice(&gi.to_be_bytes());
            new[32..36].copy_from_slice(&gf.to_be_bytes());
            new[36..38].copy_from_slice(&(if gf != 0 { 1024u16 } else { 0 }).to_be_bytes());
            new[38..42].copy_from_slice(&16384u32.to_be_bytes());
        }
    }
    ov.put(k10, new);
    }
    let mut order: Vec<Vec<u8>> = vec![];
    for (a, _) in &executed {
        if !order.contains(a) {
            order.push(a.clone());
        }
    }
    Some((walk_work, off_work, order, off_only))
}

#[cfg(test)]
mod defer_tests {
    use super::*;
    struct M(BTreeMap<Vec<u8>, Vec<u8>>);
    impl crate::state_predict::View for M {
        fn get(&self, k: &[u8]) -> Option<Vec<u8>> {
            self.0.get(k).cloned()
        }
        fn scan(&self, pre: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
            self.0.range(pre.to_vec()..).take_while(|(k, _)| k.starts_with(pre)).map(|(k, v)| (k.clone(), v.clone())).collect()
        }
    }
    /// 49,210 / 49,218 (docs/EXECUTOR.md 14zn): from rule 7 the off-roster step of a finished day runs in a later idle call (exactly 8 slots after an observed finish), not in the block where the walk ends and not in other idle blocks.
    #[test]
    fn the_off_roster_step_runs_in_a_deferred_idle_call_from_rule_7() {
        let acct = [9u8; 32];
        let mut m = BTreeMap::new();
        let mut v910 = vec![0x09, 0x10, 0, 1];
        v910.resize(363, 0);
        v910[4..8].copy_from_slice(&20788u32.to_be_bytes()); // finishedDay; walk idle
        v910[12..16].copy_from_slice(&317u32.to_be_bytes());
        m.insert(key(0x0910, &[]), v910);
        m.insert(key(0x091f, &[]), val(0x091f, &[&1u32.to_be_bytes(), &0u32.to_be_bytes(), &1u32.to_be_bytes()])); // left 1: the finishing block's top_up
        m.insert(key(0x091d, &[&0u32.to_be_bytes()]), val(0x091d, &[&acct]));
        m.insert(key(0x0916, &[&acct, &[0u8; 32]]), val(0x0916, &[&0u32.to_be_bytes(), &0u32.to_be_bytes(), &20787u32.to_be_bytes(), &[0u8; 80]]));
        let mut v902 = vec![0x09, 0x02, 0, 1];
        v902.resize(70, 0);
        m.insert(key(0x0902, &[&hex::decode(ASSET).unwrap()]), v902);
        let slot_ok = crate::fork_table::SLOT_R8 + 51; // % 8 == 3
        assert_eq!(slot_ok % 8, 3);
        let run = |slot: u64| {
            let view = M(m.clone());
            let mut ov = Ov { prior: &view, m: Default::default() };
            let r = settle(&mut ov, 20789, true, slot);
            (r, ov.m)
        };
        // `left` 0 (the walk's top_up has not run or its account was taken): nothing to take, whatever the slot
        {
            let mut m0 = m.clone();
            m0.insert(key(0x091f, &[]), val(0x091f, &[&1u32.to_be_bytes(), &0u32.to_be_bytes(), &0u32.to_be_bytes()]));
            *FINISH_SLOT.lock().unwrap() = Some(slot_ok - 8);
            let view = M(m0);
            let mut ov = Ov { prior: &view, m: Default::default() };
            assert!(settle(&mut ov, 20789, true, slot_ok).is_none(), "left 0: may_take is false");
            *FINISH_SLOT.lock().unwrap() = None;
        }
        // a seed's first blocks: the state's `left` > 0 and a pending account decide (54,964 after a seed at 54,962), but only when the block has room
        assert!(run(slot_ok).0.is_none(), "no room: the step does not run");
        *FINISH_SLOT.lock().unwrap() = Some(slot_ok - 8);
        assert!(run(slot_ok).0.is_none(), "no room at +8 either (54,963: the day roll's scan used the whole budget, the call came at +9)");
        let run_room = |slot: u64, room: bool| {
            let view = M(m.clone());
            let mut ov = Ov { prior: &view, m: Default::default() };
            let r = settle_room(&mut ov, 20789, true, slot, room, false, None);
            (r, ov.m)
        };
        let (r, w) = run_room(slot_ok + 1, true);
        let (_, off, order, off_only) = r.expect("the deferred call runs");
        assert!(off_only, "the deferred call is flagged: its work runs after the rating scan");
        assert!(off > 0 && order.len() == 1, "{off} {order:?}");
        let put = w.get(&key(0x0916, &[&acct, &[0u8; 32]])).and_then(|v| v.clone()).expect("0916 put");
        assert_eq!((u32at(&put, 4), u32at(&put, 8), u32at(&put, 12)), (0, 0, 20788));
        assert!(!w.contains_key(&key(0x0910, &[])), "the idle 0910 is not rewritten");
        let f = w.get(&key(0x091f, &[])).and_then(|v| v.clone()).expect("091f put");
        assert_eq!((u32at(&f, 4), u32at(&f, 8), u32at(&f, 12)), (1, 1, 0), "next + 1, left - 1");
        assert!(run(slot_ok + 1).0.is_none() && run(slot_ok - 1).0.is_none(), "blocks with no room do nothing");
        assert!(run_room(crate::fork_table::SLOT_R6 + 3, true).0.is_none(), "before rule 7 the step belongs to the finishing block");
        // 15i (52,086): the official best-effort walk runs on the room the other steps left, so the call is made in the first block after the finish that has room (inside the 8-slot window), not only at +8
        {
            let finish = slot_ok - 8;
            *FINISH_SLOT.lock().unwrap() = Some(finish);
            *CALL_SLOT.lock().unwrap() = None;
            let early = finish + 5;
            {
                let view = M(m.clone());
                let ov = Ov { prior: &view, m: Default::default() };
                assert!(off_call_candidate(&ov, 20789, early), "a pending account inside the window is a candidate");
                assert!(off_call_candidate(&ov, 20789, finish + 8) && off_call_candidate(&ov, 20789, finish + 9), "no latest slot: +8 and +9 are candidates too");
                assert!(!off_call_candidate(&ov, 20789, finish), "not in the finishing block itself");
            }
            assert!(run_room(early, false).0.is_none(), "no room: the call waits");
            let (r, w) = run_room(early, true);
            let (_, off, order, off_only) = r.expect("room left: the call runs before +8");
            assert!(off_only && off > 0 && order.len() == 1);
            assert!(w.contains_key(&key(0x0916, &[&acct, &[0u8; 32]])), "the 0916 put is written at the early slot");
            assert_eq!(*CALL_SLOT.lock().unwrap(), Some(early));
            // the window follows the state's `left` and the pending test (block 69,331: a finish that left 2 has a second call in a later block); this view still holds `left`, so a later block is a candidate
            {
                let view = M(m.clone());
                let ov = Ov { prior: &view, m: Default::default() };
                assert!(off_call_candidate(&ov, 20789, early + 1), "`left` still allows an account");
                assert!(off_call_candidate(&ov, 20789, early), "the same block again (facts sweep)");
            }
            *CALL_SLOT.lock().unwrap() = None;
            *FINISH_SLOT.lock().unwrap() = Some(slot_ok - 8);
        }
        // once the account's record is at the finished day nothing is pending
        let mut m2 = m.clone();
        m2.insert(key(0x0916, &[&acct, &[0u8; 32]]), val(0x0916, &[&0u32.to_be_bytes(), &0u32.to_be_bytes(), &20788u32.to_be_bytes(), &[0u8; 80]]));
        let view = M(m2);
        let mut ov = Ov { prior: &view, m: Default::default() };
        *FINISH_SLOT.lock().unwrap() = Some(slot_ok);
        assert!(settle(&mut ov, 20789, true, slot_ok + 8).is_none());
    }

    /// 49,218 (docs/EXECUTOR.md 15g): the deferred off-roster call (P_BASE 18,500 + step 63,200 + X 2,200 in the model) runs after the rating scan, so the scan sees none of it.
    #[test]
    fn a_deferred_off_roster_call_is_not_work_the_rating_scan_sees() {
        let (p_base, step, x) = (18_500u32, 63_200u32, OFF_X);
        assert_eq!(work_split(Some(p_base + step + x), step + x, true), (0, step + x));
        // the finishing block (and any settle chunk) is before the scans: seen by both, off-roster step included before rule 7
        assert_eq!(work_split(Some(185_100), 65_400, false), (185_100, 185_100));
        assert_eq!(work_split(None, 0, false), (0, 0));
    }

    /// Official `_finish` (settle.rs:2194): the block in which the walk ends runs `OffRosterWalk::top_up` (wrap `next >= count` to 0, `left` = min(count, left + ceil(count / 7))), also when the
    /// best-effort unit itself is deferred (rule >= 7). 0.3.11 wrote no 091f there: block 49,210 (docs/EXECUTOR.md 15d).
    #[test]
    fn the_finishing_block_tops_up_the_off_roster_walk_even_when_its_unit_is_deferred() {
        let mut v910 = vec![0x09, 0x10, 0, 1];
        v910.resize(363, 0);
        v910[4..8].copy_from_slice(&20787u32.to_be_bytes());
        v910[8..12].copy_from_slice(&20788u32.to_be_bytes()); // active day
        v910[12..16].copy_from_slice(&317u32.to_be_bytes());
        v910[16..20].copy_from_slice(&1u32.to_be_bytes()); // not idle: the walk is under way and has nothing left to take
        let mut v902 = vec![0x09, 0x02, 0, 1];
        v902.resize(70, 0);
        let slot = crate::fork_table::SLOT_R8 + 51;
        let run = |count: u32, next: u32, left: u32| {
            let mut m = BTreeMap::new();
            m.insert(key(0x0910, &[]), v910.clone());
            m.insert(key(0x0902, &[&hex::decode(ASSET).unwrap()]), v902.clone());
            m.insert(key(0x091f, &[]), val(0x091f, &[&count.to_be_bytes(), &next.to_be_bytes(), &left.to_be_bytes()]));
            let view = M(m);
            let mut ov = Ov { prior: &view, m: Default::default() };
            let r = settle(&mut ov, 20789, true, slot);
            assert!(r.is_some(), "the walk ends in this block");
            // an unchanged row is not written: it reads as the prior one
            let f = ov.m.get(&key(0x091f, &[])).cloned().unwrap_or_else(|| Some(val(0x091f, &[&count.to_be_bytes(), &next.to_be_bytes(), &left.to_be_bytes()]))).expect("091f is not deleted");
            (u32at(&f, 4), u32at(&f, 8), u32at(&f, 12))
        };
        assert_eq!(run(1, 1, 0), (1, 0, 1), "next was at the end: wraps to 0; one account");
        assert_eq!(run(9, 3, 0), (9, 3, 2), "ceil(9 / 7) = 2 more accounts");
        assert_eq!(run(3, 1, 3), (3, 1, 3), "left never past the list's length");
    }

    /// An absent 091f row reads as all zero (CHAIN-SPEC 4.1); the first leaver or the first top_up of a non-empty list creates it, an empty list with nothing left writes nothing.
    #[test]
    fn the_off_roster_walk_row_follows_the_official_order() {
        assert_eq!(walk_after((0, 0, 0), 0, true, 0, 0), (0, 0, 0), "empty list: top_up does nothing");
        assert_eq!(walk_after((0, 0, 0), 1, true, 0, 0), (1, 0, 1), "the last account of the walk leaves: push, then top_up gives one");
        assert_eq!(walk_after((0, 0, 0), 1, false, 0, 0), (1, 0, 0), "a leaver in a block that does not finish: push only");
        assert_eq!(walk_after((6, 6, 0), 0, true, 0, 0), (6, 0, 1), "block 43,557 pass: wraps to 0 before the step");
        assert_eq!(walk_after((6, 6, 0), 0, true, 0, 1), (6, 1, 0), "...and the unit that follows takes next + 1, left - 1");
        assert_eq!(walk_after((3, 1, 3), 0, true, 0, 0), (3, 1, 3), "left never past the list's length: no change");
    }

    /// 49,210 without a 091f row in the pre-state: a finishing block with no leaver must not invent one.
    #[test]
    fn a_finishing_block_with_an_absent_walk_row_writes_none() {
        let mut v910 = vec![0x09, 0x10, 0, 1];
        v910.resize(363, 0);
        v910[4..8].copy_from_slice(&20787u32.to_be_bytes());
        v910[8..12].copy_from_slice(&20788u32.to_be_bytes());
        v910[12..16].copy_from_slice(&317u32.to_be_bytes());
        v910[16..20].copy_from_slice(&1u32.to_be_bytes());
        let mut v902 = vec![0x09, 0x02, 0, 1];
        v902.resize(70, 0);
        let mut m = BTreeMap::new();
        m.insert(key(0x0910, &[]), v910);
        m.insert(key(0x0902, &[&hex::decode(ASSET).unwrap()]), v902);
        let view = M(m);
        let mut ov = Ov { prior: &view, m: Default::default() };
        assert!(settle(&mut ov, 20789, true, crate::fork_table::SLOT_R8 + 51).is_some());
        assert!(!ov.m.contains_key(&key(0x091f, &[])));
    }
}
