//! Cross-check of the roster rule (ROSTER-APPLY.md section 3): roster(D+1) = keys of 0c13 records in state 1
//! (listed) whose account is in the candidate list 0c15 with weight > 0. Compared with the stored 0c17 record.
//!
//! Second part (LAPSE.md sections 2-4, 11-13; STATE-TRANSITION V11.2): the 22:00 fix. Lease pass (`now >= max(t_first,t_last)+leaseMs`),
//! the lapse queue 0c22/0c23 and its sweep (swap-remove of the lapsed candidates), 0c16, the 0c17 prune, and roster(D+1) with the per-key
//! `first`/`active` flags, hashed into the 0c17 record. See `fix_predict`.
use crate::hash::{k, t, u, B32};
use crate::state::load_records;
use crate::state_predict::View;
use anyhow::{anyhow, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

pub struct Derived { pub day: u32, pub keys: usize, pub accounts: usize, pub w: u64, pub stored: Option<(u32, u32, u64)>, pub zero_weight_candidates: usize }

pub fn derive(dir: &Path) -> Result<Vec<Derived>> {
    let m = load_records(&std::fs::read_to_string(dir.join("state-live.txt"))?)?;
    let mut cand: BTreeMap<Vec<u8>, u64> = BTreeMap::new();
    for (k, v) in &m {
        if k.len() == 6 && k[0] == 0x0c && k[1] == 0x15 && v.len() >= 4 + 40 {
            cand.insert(v[4..36].to_vec(), u64::from_be_bytes(v[36..44].try_into()?));
        }
    }
    let mut keys = 0usize; let mut accts = std::collections::BTreeSet::new(); let mut w = 0u64;
    for (k, v) in &m {
        if k.len() == 34 && k[0] == 0x0c && k[1] == 0x13 && v.len() >= 4 + 32 + 48 + 3 {
            let state = v[4 + 32 + 48 + 2];
            if state != 1 { continue; }
            if let Some(&cw) = cand.get(&v[4..36]) { if cw > 0 { keys += 1; accts.insert(v[4..36].to_vec()); } }
        }
    }
    for a in &accts { w += cand[a]; }
    let zero = cand.values().filter(|x| **x == 0).count();
    let mut out = vec![];
    // stored roster records: pick every 0c17 day and report the one for the day after the last applied TDH day
    for (k, v) in &m {
        if k.len() == 6 && k[0] == 0x0c && k[1] == 0x17 && v.len() >= 4 + 64 + 24 {
            let day = u32::from_be_bytes(k[2..6].try_into()?);
            let n = u32::from_be_bytes(v[68..72].try_into()?);
            let a = u32::from_be_bytes(v[72..76].try_into()?);
            let sw = u64::from_be_bytes(v[76..84].try_into()?);
            out.push(Derived { day, keys, accounts: accts.len(), w, stored: Some((n, a, sw)), zero_weight_candidates: zero });
        }
    }
    Ok(out)
}

/// Roster keys (key id, BLS public key) of a state map: the `0c13` records in state 1 (listed) whose account is in the
/// `0c15` candidate list with weight > 0 (ROSTER-APPLY 3, roster-rule.md section 7). The key id is the record key's last
/// 32 bytes and is checked against the stored public key.
pub fn roster_keys_of(m: &BTreeMap<Vec<u8>, Vec<u8>>) -> Result<Vec<(B32, Vec<u8>)>> {
    let mut cand: BTreeMap<Vec<u8>, u64> = BTreeMap::new();
    for (k, v) in m {
        if k.len() == 6 && k[0] == 0x0c && k[1] == 0x15 && v.len() >= 4 + 40 {
            cand.insert(v[4..36].to_vec(), u64::from_be_bytes(v[36..44].try_into()?));
        }
    }
    let mut out = vec![];
    for (k, v) in m {
        if k.len() == 34 && k[0] == 0x0c && k[1] == 0x13 && v.len() >= 4 + 32 + 48 + 3 && v[4 + 32 + 48 + 2] == 1 && cand.get(&v[4..36]).is_some_and(|w| *w > 0) {
            let id: B32 = k[2..34].try_into()?;
            let pk = v[36..84].to_vec();
            if crate::header::key_id(&pk) != id {
                return Err(anyhow!("0c13 key id does not match its public key"));
            }
            out.push((id, pk));
        }
    }
    out.sort();
    Ok(out)
}

/// roster(`day`) as it stood when the 22:00 fix wrote its `0c17` record: replay the snapshot (commit 37414) and the
/// logged commits up to and including the one that puts `0c17 || BE32(day)`, then apply `roster_keys_of`. The exported
/// live state is later than the fix; an account that rotated its key after the fix (day 20785: 07647128 retired,
/// 1e60f945 listed, same account and weight) leaves n, accounts and W unchanged but swaps one key, so the live state
/// is not enough. Returns the keys and the commit seq of the fix.
pub fn roster_keys_at_fix(dir: &Path, day: u32) -> Result<(Vec<(B32, Vec<u8>)>, u64)> {
    let (rec, seq) = state_at_fix(dir, day)?;
    Ok((roster_keys_of(&rec)?, seq))
}

/// Account weight of each `0c15` candidate (20-byte wallet) in the state at the fix commit of `day`: the weight the roster of
/// `day` splits over the account's keys (used where no cycle record is archived, day 20785).
pub fn candidate_weights_at_fix(dir: &Path, day: u32) -> Result<BTreeMap<[u8; 20], u64>> {
    let (rec, _) = state_at_fix(dir, day)?;
    let mut out = BTreeMap::new();
    for (k, v) in &rec {
        if k.len() == 6 && k[0] == 0x0c && k[1] == 0x15 && v.len() >= 4 + 40 {
            out.insert(v[16..36].try_into()?, u64::from_be_bytes(v[36..44].try_into()?));
        }
    }
    Ok(out)
}

/// The record map right after the commit that puts `0c17 || BE32(day)`, and that commit's seq.
pub fn state_at_fix(dir: &Path, day: u32) -> Result<(BTreeMap<Vec<u8>, Vec<u8>>, u64)> {
    let (mut rec, commits) = crate::state::load_snapshot_and_commits(dir)?;
    let mut want_key = vec![0x0c, 0x17];
    want_key.extend_from_slice(&day.to_be_bytes());
    for c in &commits {
        let mut hit = false;
        for op in c["ops"].as_array().into_iter().flatten() {
            let key = hex::decode(op[0].as_str().unwrap_or(""))?;
            match op[1].as_str() {
                Some("put") => {
                    hit |= key == want_key;
                    rec.insert(key, hex::decode(op[2].as_str().unwrap_or(""))?);
                }
                Some("del") => {
                    rec.remove(&key);
                }
                _ => {}
            }
        }
        if hit {
            return Ok((rec, c["seq"].as_u64().unwrap_or(0)));
        }
    }
    Err(anyhow!("no commit puts 0c17 for day {day}"))
}

/// The same from the exported live state (`state-live.txt`, later than the fix).
pub fn roster_keys(dir: &Path) -> Result<Vec<(B32, Vec<u8>)>> {
    roster_keys_of(&load_records(&std::fs::read_to_string(dir.join("state-live.txt"))?)?)
}

/// leaseMs and activeWindowMs of the chain's rules (Rules +0x188 / +0x180, genesis values; no later rule version changes them in the data).
pub const LEASE_MS: u64 = 604_800_000;
pub const ACTIVE_WINDOW_MS: u64 = 86_400_000;
/// Roster records retained: 0c17 of days D+1-6 .. D+1.
pub const RETAIN_DAYS: u32 = 6;
/// rosterFixMs: 22:00 UTC.
pub const FIX_OFFSET_MS: u64 = 79_200_000;
/// Candidates per `0c23` lapse-bit group.
pub const LAPSE_GROUP: u32 = 32_000;

/// `lease_ended(t_first, t_last, now, leaseMs)` 0x103333180: `now >= max(t_first, t_last) + leaseMs` (128-bit, no wrap).
pub fn lease_ended(t_first: u64, t_last: u64, now: u64, lease_ms: u64) -> bool {
    now as u128 >= t_first.max(t_last) as u128 + lease_ms as u128
}

/// `active = t_last != 0 && !first && t_last + activeWindowMs >= fixSlotStart` (LAPSE.md section 4).
pub fn is_active(t_last: u64, first: bool, fix_ms: u64) -> bool {
    t_last != 0 && !first && t_last as u128 + ACTIVE_WINDOW_MS as u128 >= fix_ms as u128
}

/// The fix instant `T` (ms) that lies in `(parent_start_ms, block_start_ms]` and the roster day it builds, if the block is a fix block
/// (the first block whose slot start is at or after 22:00 UTC of a day; roster-rule.md 6.8).
pub fn fix_between(parent_start_ms: u64, block_start_ms: u64) -> Option<(u64, u32)> {
    if block_start_ms < FIX_OFFSET_MS { return None; }
    let day = (block_start_ms - FIX_OFFSET_MS) / 86_400_000;
    let tt = day * 86_400_000 + FIX_OFFSET_MS;
    if tt > parent_start_ms && tt <= block_start_ms { Some((tt, day as u32 + 1)) } else { None }
}

/// `cap::apportion` (LAPSE.md section 13): floor(total*w_i/W) plus one to the largest remainders, ties to the smaller index.
pub fn apportion(total: u64, w: &[u64]) -> Vec<u64> {
    let sum: u128 = w.iter().map(|x| *x as u128).sum();
    if sum == 0 { return vec![0; w.len()]; }
    let fl: Vec<u128> = w.iter().map(|x| total as u128 * *x as u128 / sum).collect();
    let rem: Vec<u128> = w.iter().map(|x| total as u128 * *x as u128 % sum).collect();
    let left = total as u128 - fl.iter().sum::<u128>();
    let mut idx: Vec<usize> = (0..w.len()).collect();
    idx.sort_by(|a, b| rem[*b].cmp(&rem[*a]).then(a.cmp(b)));
    let mut out: Vec<u64> = fl.iter().map(|x| *x as u64).collect();
    for i in idx.into_iter().take(left as usize) { out[i] += 1; }
    out
}

/// One roster entry (0x80 bytes in memory; the hashed fields).
#[derive(Clone, Debug)]
pub struct Entry { pub key_id: B32, pub account: B32, pub weight: u64, pub first: bool, pub active: bool }

fn leaf(e: &Entry) -> (B32, u128) {
    (k(&[&t("6529.ChainRosterLeaf.v1"), &e.key_id, &e.account, &u(e.weight), &u(e.first as u8), &u(e.active as u8)]), e.weight as u128)
}

/// `sum_top` 0x1032591d0: Merkle-sum tree, odd last node moves up unchanged, empty = (zero, 0).
pub fn sum_top(mut lv: Vec<(B32, u128)>) -> (B32, u128) {
    if lv.is_empty() { return ([0; 32], 0); }
    while lv.len() > 1 {
        let mut nx = vec![];
        for c in lv.chunks(2) {
            if c.len() == 2 {
                nx.push((k(&[&t("6529.MerkleSumNode.v1"), &c[0].0, &u(c[0].1), &c[1].0, &u(c[1].1)]), c[0].1 + c[1].1));
            } else { nx.push(c[0]); }
        }
        lv = nx;
    }
    lv[0]
}

/// The 0c17 value (and rosterRoot) of a day roster; entries sorted by key id.
pub fn roster_record(day: u32, es: &[Entry]) -> (Vec<u8>, B32, (u32, u32, u64, u64, u64)) {
    let (top, w) = sum_top(es.iter().map(leaf).collect());
    let accts = es.iter().map(|e| e.account).collect::<BTreeSet<_>>().len() as u32;
    let x: u64 = es.iter().filter(|e| e.active).map(|e| e.weight).sum();
    let f: u64 = es.iter().filter(|e| e.first).map(|e| e.weight).sum();
    let n = es.len() as u32;
    let root = k(&[&t("6529.ChainRosterRoot.v1"), &u(day), &u(n), &top, &u(w), &u(x as u128), &u(f as u128)]);
    let mut v = vec![0x0c, 0x17, 0, 1];
    v.extend(root); v.extend(top); v.extend(n.to_be_bytes()); v.extend(accts.to_be_bytes());
    v.extend((w as u64).to_be_bytes()); v.extend(x.to_be_bytes()); v.extend(f.to_be_bytes()); v.push(0);
    (v, root, (n, accts, w as u64, x, f))
}

pub struct FixResult {
    pub ops: Vec<(Vec<u8>, Option<Vec<u8>>)>,
    /// Ordinals marked as lapsed at `T` (ascending), before the sweep.
    pub lapsed: Vec<u32>,
    /// (N, accounts, W, X, F) of the new roster record.
    pub counts: (u32, u32, u64, u64, u64),
    pub entries: Vec<Entry>,
}

/// Rule 20's `RosterHandover` (0x0c29 || u32 day), written with every roster fix, also one processed for a slot without a block (official `consensus/handover.rs`, pull request 34 commit 83ea6f4).
/// `fix_slot` is the slot of the fix, `ops` the fix's writes, `entries` its roster in root order; the rule and the schedule root are those of the fix slot.
pub fn handover(rec: &dyn View, day: u32, fix_slot: u64, ops: &[(Vec<u8>, Option<Vec<u8>>)], entries: &[Entry]) -> Result<(Vec<u8>, Vec<u8>)> {
    let k17 = |d: u32| [&[0x0c, 0x17][..], &d.to_be_bytes()].concat();
    let next = ops.iter().find(|(kk, _)| *kk == k17(day)).and_then(|(_, v)| v.clone()).filter(|v| v.len() == 101).ok_or_else(|| anyhow!("handover: no successor roster record"))?;
    let prior = day.checked_sub(1).and_then(|d| rec.get(&k17(d))).filter(|v| v.len() == 101).ok_or_else(|| anyhow!("handover: absent prior roster"))?;
    let start_ms = crate::state::GENESIS_MS + fix_slot * crate::state::SLOT_MS;
    let left = (u64::from(day) * 86_400_000).checked_sub(start_ms).filter(|x| *x > 0 && *x % crate::state::SLOT_MS == 0).ok_or_else(|| anyhow!("handover: invalid clock"))?;
    let (mut members, mut weights) = (vec![], vec![]);
    for e in entries {
        let mut kk = vec![0x0c, 0x13];
        kk.extend(e.key_id);
        let key = rec.get(&kk).filter(|v| v.len() >= 84).ok_or_else(|| anyhow!("handover: roster key without a record"))?;
        members.extend_from_slice(&key[36..84]);
        members.extend_from_slice(&e.account);
        weights.extend_from_slice(&e.weight.to_be_bytes());
        weights.push(u8::from(e.first) | (u8::from(e.active) << 1));
    }
    let schedule = crate::state::parse_schedule(crate::fork_table::SCHEDULE_V20)?;
    let rule = crate::fork_table::rule_at_slot(fix_slot);
    let mut v = vec![0x0c, 0x29, 0, 2];
    v.extend_from_slice(&prior[4..36]);
    v.extend((fix_slot + left / crate::state::SLOT_MS).to_be_bytes());
    v.extend(day.to_be_bytes());
    v.extend_from_slice(&next[4..36]);
    v.extend(crate::state::schedule_root(&schedule, fix_slot));
    v.extend(rule.to_be_bytes());
    v.extend(1u16.to_be_bytes()); // suite: BLS
    v.extend_from_slice(&next[68..72]); // count
    v.extend_from_slice(&next[76..101]); // W, X, F, flags
    v.extend(crate::hash::k(&[&members]));
    v.extend(crate::hash::k(&[&weights]));
    let mut kk = vec![0x0c, 0x29];
    kk.extend(day.to_be_bytes());
    Ok((kk, v))
}

/// First rule that writes the roster handover record.
pub const HANDOVER_RULE: u32 = 20;

/// Predict the writes of the 22:00 fix of roster day `day` at instant `t_ms` from the state before the block:
/// lapse mark (0c22/0c23), the sweep that removes the lapsed candidates by swap-remove (0c15, 0c12.number), 0c16, the 0c17 prune and the new roster.
/// `prev_accounts` = accounts that have a key in roster(day-1); `touches` = t_last raised by the votes of the same block (account32 -> ms).
/// 8.1 step 3 (`consensus::roster::seats_with`, rule < 12) for the address accounts of `ents` (account, candidate weight, authorizedMs; weight 0 = not admitted): an address account with no leaf in the wallet
/// list of the applied day weighs 0 (`Place::NoLeaf`); of the accounts whose leaf is of a cluster of at most 16 wallets, one seat a cid goes to the greatest AuthSource (refBlockNumber, authVersion; absent
/// 2^64-1, 0, from rule version 2), then the greatest authorizedMs, then the smaller account, with weight min(weight, identityTDH), the others weigh 0. A leaf of a larger cluster (`Alone`) and an identity
/// account are not in the result (their weight stands). Teacher-forced differential, roster 20,793 at 60,403.
pub fn seat_weights(rec: &dyn View, ents: &[(B32, u64, u64)], dl: &BTreeMap<[u8; 20], crate::day_roll::Leaf>, t_ms: u64) -> BTreeMap<B32, u64> {
    use crate::exec::rec::{Binding, Principal};
    // rule version 12, the identity validator seat (official `consensus::roster::cid_seats_named`, `cid_verdict`, `seat_identity`; docs/EXECUTOR.md): each cid's admitted accounts are judged with the identity their wallet is bound to
    let slot = t_ms.saturating_sub(crate::state::GENESIS_MS) / crate::state::SLOT_MS;
    let named_rule = crate::fork_table::rule_at_slot(slot) >= 12;
    let meta_day = rec.get(&vec![0x00, 0x01]).filter(|v| v.len() >= 8).map(|v| u32::from_be_bytes(v[4..8].try_into().unwrap())).unwrap_or(0);
    let identity_of = |a: &B32| -> SeatId {
        let Some(addr) = crate::exec::rec::word_addr(a) else { return SeatId::default() };
        let mut bk = vec![0x01, 0x02];
        bk.extend(addr);
        let Some(b) = rec.get(&bk).and_then(|v| Binding::dec(&v)) else { return SeatId::default() };
        let mut pk = vec![0x01, 0x09];
        pk.extend(b.principal);
        let fresh = b.bound_cycle >= meta_day;
        if rec.get(&pk).is_none() { return SeatId { bound: Some(b.principal), policy: false, named: None, fresh, single: false }; }
        let mut sk = vec![0x01, 0x34];
        sk.extend(b.principal);
        let named: Option<B32> = rec.get(&sk).filter(|v| v.len() >= 36).map(|v| v[4..36].try_into().unwrap());
        let mut qk = vec![0x01, 0x01];
        qk.extend(b.principal);
        let single = named.is_none() && rec.get(&qk).and_then(|v| Principal::dec(&v)).is_some_and(|p| p.wallets == 1);
        SeatId { bound: Some(b.principal), policy: true, named, fresh, single }
    };
    let mut out: BTreeMap<B32, u64> = BTreeMap::new();
    let mut by_cid: BTreeMap<B32, Vec<((u64, u64, u64, std::cmp::Reverse<B32>), B32, u64)>> = BTreeMap::new();
    for (a, w, auth) in ents {
        if *w == 0 { continue; }
        let Some(addr) = crate::exec::rec::word_addr(a) else { continue };
        let Some(l) = dl.get(&addr) else { out.insert(*a, 0); continue };
        if l.n_wallets > 16 { if named_rule { out.insert(*a, 0); } continue; }
        let mut ak = vec![0x0c, 0x24];
        ak.extend(a);
        let (r, ver) = rec.get(&ak).filter(|x| x.len() >= 21).map(|x| (u64::from_be_bytes(x[5..13].try_into().unwrap()), u64::from_be_bytes(x[13..21].try_into().unwrap()))).unwrap_or((u64::MAX, 0));
        by_cid.entry(l.cid).or_default().push(((r, ver, *auth, std::cmp::Reverse(*a)), *a, l.identity_final.min(*w)));
    }
    for (cid, mut xs) in by_cid {
        if named_rule {
            let ids: Vec<(B32, SeatId)> = xs.iter().map(|x| (x.1, identity_of(&x.1))).collect();
            let (named, order) = cid_verdict(&cid, &ids);
            if let Some(seat) = named {
                for (_, a, w) in &xs { out.insert(*a, if Some(*a) == seat { *w } else { 0 }); }
                continue;
            }
            for (_, a, _) in xs.iter().filter(|x| !order.contains(&x.1)) { out.insert(*a, 0); }
            xs.retain(|x| order.contains(&x.1));
        }
        let win = xs.iter().max_by(|x, y| x.0.cmp(&y.0)).map(|x| x.1);
        for (_, a, w) in xs { out.insert(a, if Some(a) == win { w } else { 0 }); }
    }
    out
}

/// An admitted address account's identity as the rule-12 fix reads it (`consensus::roster::SeatIdentity`; the wallet fence is not read: no wallet record is modelled as fenced).
#[derive(Clone, Copy, Debug, Default)]
struct SeatId { bound: Option<B32>, policy: bool, named: Option<B32>, fresh: bool, single: bool }

/// Official `cid_verdict` (rule 12): `(Some(seat) | None for a policy cid, the accounts left for rule 2's order)`. `named` is `Some(Some(a))` when a policy's cid seats account `a`, `Some(None)` when it seats none.
fn cid_verdict(cid: &B32, xs: &[(B32, SeatId)]) -> (Option<Option<B32>>, Vec<B32>) {
    let lone = |a: &B32| crate::exec::rec::word_addr(a).and_then(|w| crate::exec::ids::tdh_cid(&[w])) == Some(*cid);
    let eff: Vec<SeatId> = xs.iter().map(|(a, i)| if i.fresh && !lone(a) { SeatId::default() } else { *i }).collect();
    let bound: BTreeSet<B32> = eff.iter().filter_map(|i| i.bound).collect();
    let policy = eff.iter().any(|i| i.policy);
    let named = if policy && bound.len() == 1 {
        eff.iter().find_map(|i| i.named).or_else(|| {
            let p = *bound.iter().next()?;
            let mut el = xs.iter().filter(|(_, raw)| raw.single && raw.bound == Some(p) && !raw.fresh);
            let one = el.next()?;
            el.next().is_none().then_some(one.0)
        })
    } else { None };
    if policy {
        let why_none = |a: &B32, raw: &SeatId| -> bool {
            let blocked = (!lone(a) && raw.bound.is_none()) || (!lone(a) && raw.fresh) || bound.len() > 1 || named.is_none() || named != Some(*a);
            !blocked
        };
        let seat = named.filter(|n| xs.iter().any(|(a, raw)| a == n && why_none(a, raw)));
        return (Some(seat), vec![]);
    }
    let order = xs.iter().zip(&eff).filter(|((a, _), i)| i.bound.is_some() || lone(a)).map(|((a, _), _)| *a).collect();
    (None, order)
}

pub fn fix_predict(rec: &dyn View, day: u32, t_ms: u64, prev_accounts: &BTreeSet<B32>, touches: &BTreeMap<B32, u64>, leaves: Option<&BTreeMap<[u8; 20], crate::day_roll::Leaf>>) -> Result<FixResult> {
    let ckey = |o: u32| { let mut kk = vec![0x0c, 0x15]; kk.extend(o.to_be_bytes()); kk };
    let mut list: Vec<Vec<u8>> = vec![];
    for o in 0u32.. {
        match rec.get(&ckey(o)) { Some(v) => list.push(v), None => break }
    }
    let n_cand = list.len();
    if rec.scan(&[0x0c, 0x15]).iter().filter(|(kk, _)| kk.len() == 6).count() != n_cand { return Err(anyhow!("a candidate list with a gap")); }
    let acct = |v: &[u8]| -> B32 { v[4..36].try_into().unwrap() };
    let t_first = |v: &[u8]| u64::from_be_bytes(v[46..54].try_into().unwrap());
    let t_last = |v: &[u8]| u64::from_be_bytes(v[54..62].try_into().unwrap());
    let eff_last = |v: &[u8]| t_last(v).max(touches.get(&acct(v)).copied().unwrap_or(0));
    // lapse::mark: ordinals whose lease ended at T
    let lapsed: Vec<u32> = (0..n_cand as u32).filter(|o| lease_ended(t_first(&list[*o as usize]), eff_last(&list[*o as usize]), t_ms, LEASE_MS)).collect();
    let mut ops: BTreeMap<Vec<u8>, Option<Vec<u8>>> = BTreeMap::new();
    let orig = list.clone();
    let mut a12: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    let k12 = |a: &B32| { let mut kk = vec![0x0c, 0x12]; kk.extend(a); kk };
    let set_number = |a12: &mut BTreeMap<Vec<u8>, Vec<u8>>, a: &B32, num: u32| -> Result<()> {
        let kk = k12(a);
        let mut v = a12.get(&kk).cloned().or_else(|| rec.get(&kk)).ok_or_else(|| anyhow!("candidate without 0c12"))?;
        v[70..74].copy_from_slice(&num.to_be_bytes());
        a12.insert(kk, v);
        Ok(())
    };
    // lapse::sweep: highest ordinal first, candidate_remove = swap-remove
    for &o in lapsed.iter().rev() {
        let o = o as usize;
        let removed = acct(&list[o]);
        set_number(&mut a12, &removed, 0)?;
        let last = list.len() - 1;
        if o != last {
            list[o] = list[last].clone();
            set_number(&mut a12, &acct(&list[o]), o as u32 + 1)?;
        }
        list.pop();
    }
    for (kk, v) in a12 { if rec.get(&kk).as_ref() != Some(&v) { ops.insert(kk, Some(v)); } }
    for o in 0..n_cand {
        if o >= list.len() { ops.insert(ckey(o as u32), None); }
        else if list[o] != orig[o] { ops.insert(ckey(o as u32), Some(list[o].clone())); }
    }
    // lapse queue: the fix writes 0c22/0c23 and the sweep drains them in the same block (budget is far above 4 candidates)
    if !lapsed.is_empty() {
        ops.insert(vec![0x0c, 0x22], None);
        for g in lapsed.iter().map(|o| o / LAPSE_GROUP).collect::<BTreeSet<_>>() {
            let mut kk = vec![0x0c, 0x23]; kk.extend(g.to_be_bytes());
            ops.insert(kk, None);
        }
    }
    // 0c16 scan record and 0c17 prune
    let scan = rec.get(&vec![0x0c, 0x16]).ok_or_else(|| anyhow!("no 0c16"))?;
    let f = |i: usize| u32::from_be_bytes(scan[4 + 4 * i..8 + 4 * i].try_into().unwrap());
    let new_oldest = day.saturating_sub(RETAIN_DAYS);
    let mut v16 = vec![0x0c, 0x16, 0, 1];
    for x in [f(0), f(1), f(2), list.len() as u32, new_oldest.max(f(4))] { v16.extend(x.to_be_bytes()); }
    if v16 != scan { ops.insert(vec![0x0c, 0x16], Some(v16)); }
    for d in f(4)..new_oldest {
        let mut kk = vec![0x0c, 0x17]; kk.extend(d.to_be_bytes());
        ops.insert(kk, None);
    }
    // roster(day): listed keys of surviving candidates with weight > 0
    let mut cand: BTreeMap<B32, (u64, u64)> = list.iter().map(|v| (acct(v), (u64::from_be_bytes(v[36..44].try_into().unwrap()), eff_last(v)))).collect();
    if let Some(dl) = leaves {
        let ents: Vec<(B32, u64, u64)> = list.iter().map(|v| (acct(v), u64::from_be_bytes(v[36..44].try_into().unwrap()), u64::from_be_bytes(v[46..54].try_into().unwrap()))).collect();
        for (a, w) in seat_weights(rec, &ents, dl, t_ms) { if let Some(c) = cand.get_mut(&a) { c.0 = w; } }
    }
    let mut by: BTreeMap<B32, Vec<(B32, u16)>> = BTreeMap::new();
    for (kk, v) in rec.scan(&[0x0c, 0x13]) {
        if kk.len() == 34 && v.len() > 86 && v[86] == 1 {
            let a: B32 = v[4..36].try_into()?;
            // 8.1 step 3 (`consensus::roster::leaf_place`): an address account with no leaf in the wallet list of the applied day (`Meta.tdhCycleCurrent`) has weight 0 (`Place::NoLeaf`), whatever its candidate row
            // still holds, and is not listed (teacher-forced differential 60,403 / 63,280 / 66,152). Without the day's list the candidate weight stands.
            if cand.get(&a).map(|c| c.0 > 0).unwrap_or(false) {
                by.entry(a).or_default().push((kk[2..34].try_into()?, u16::from_be_bytes(v[84..86].try_into()?)));
            }
        }
    }
    let mut es = vec![];
    for (a, mut ks) in by {
        ks.sort();
        let (w, tl) = cand[&a];
        let ws = apportion(w, &ks.iter().map(|x| x.1 as u64).collect::<Vec<_>>());
        let first = !prev_accounts.contains(&a);
        let active = is_active(tl, first, t_ms);
        for ((kid, _), wi) in ks.iter().zip(ws) { es.push(Entry { key_id: *kid, account: a, weight: wi, first, active }); }
    }
    es.sort_by(|a, b| a.key_id.cmp(&b.key_id));
    let (v17, _root, counts) = roster_record(day, &es);
    let mut k17 = vec![0x0c, 0x17]; k17.extend(day.to_be_bytes());
    ops.insert(k17, Some(v17));
    Ok(FixResult { ops: ops.into_iter().collect(), lapsed, counts, entries: es })
}

/// Replay the export and check the fix rule on every commit: the commit that holds the 22:00 fix (found from the real 0c17 put) must equal
/// `fix_predict` op for op (state before the block, no vote information), and no other commit may write 0c17, 0c22, 0c23 or delete a 0c15.
/// Also checks, for every day with a BLS-fitted roster and a stored 0c17 record, that N and the account count agree with the key lists.
pub fn fix_report(dir: &Path, rosters: &BTreeMap<u64, Vec<B32>>) -> Result<serde_json::Value> {
    let (mut rec, commits) = crate::state::load_snapshot_and_commits(dir)?;
    let (mut fix_commits, mut fix_ops, mut fix_ops_ok, mut other_with_fix_family) = (0usize, 0usize, 0usize, 0usize);
    let mut fix_family_actual = 0usize; let mut fix_family_missed = 0usize;
    let mut detail = vec![];
    let n_commits = commits.len();
    for c in commits {
        let seq = c["seq"].as_u64().ok_or_else(|| anyhow!("no seq"))?;
        let ops: BTreeMap<Vec<u8>, Option<Vec<u8>>> = c["ops"].as_array().ok_or_else(|| anyhow!("no ops"))?.iter().map(|o| -> Result<_> {
            Ok((hex::decode(o[0].as_str().unwrap())?, if o[1] == "put" { Some(hex::decode(o[2].as_str().unwrap())?) } else { None }))
        }).collect::<Result<_>>()?;
        let is_fix_fam = |kk: &[u8], v: &Option<Vec<u8>>| kk[0] == 0x0c && (matches!(kk[1], 0x17 | 0x22 | 0x23) || (kk[1] == 0x15 && v.is_none()));
        let has_fix = ops.iter().any(|(kk, v)| is_fix_fam(kk, v));
        if let Some((kk, _)) = ops.iter().find(|(kk, v)| kk.len() == 6 && kk[0] == 0x0c && kk[1] == 0x17 && v.is_some()) {
            let day = u32::from_be_bytes(kk[2..6].try_into()?);
            let t_ms = (day as u64 - 1) * 86_400_000 + FIX_OFFSET_MS;
            let prev = rosters.get(&(day as u64 - 1)).ok_or_else(|| anyhow!("no roster of day {}", day - 1))?;
            let pa = accounts_of_keys(&rec, prev);
            let f = fix_predict(&rec, day, t_ms, &pa, &BTreeMap::new(), None)?;
            fix_commits += 1;
            for (kk2, v2) in &f.ops {
                fix_ops += 1;
                if ops.get(kk2) == Some(v2) { fix_ops_ok += 1; }
            }
            let pred: BTreeSet<&Vec<u8>> = f.ops.iter().map(|x| &x.0).collect();
            for (kk2, v2) in &ops {
                if is_fix_fam(kk2, v2) || (kk2[0] == 0x0c && kk2[1] == 0x16) {
                    fix_family_actual += 1;
                    if !pred.contains(kk2) { fix_family_missed += 1; }
                }
            }
            detail.push(serde_json::json!({"commit": seq, "roster_day": day, "lapsed_ordinals": f.lapsed, "N_accounts_W_X_F": [f.counts.0, f.counts.1, f.counts.2, f.counts.3, f.counts.4]}));
        } else if has_fix {
            other_with_fix_family += 1;
        }
        for (kk, v) in ops { match v { Some(v) => { rec.insert(kk, v); } None => { rec.remove(&kk); } } }
    }
    // days with a stored record and a fitted key list: N and accounts from the key lists and the 0c13 account of each key
    let mut days = vec![];
    for (kk, v) in &rec {
        if kk.len() == 6 && kk[0] == 0x0c && kk[1] == 0x17 && v.len() >= 4 + 64 + 24 {
            let day = u32::from_be_bytes(kk[2..6].try_into()?);
            let (n, a) = (u32::from_be_bytes(v[68..72].try_into()?), u32::from_be_bytes(v[72..76].try_into()?));
            if let Some(ks) = rosters.get(&(day as u64)) {
                let acc = accounts_of_keys(&rec, ks);
                days.push(serde_json::json!({"day": day, "stored_N": n, "keys_N": ks.len(), "stored_accounts": a, "key_accounts": acc.len(), "match": n as usize == ks.len() && a as usize == acc.len()}));
            }
        }
    }
    Ok(serde_json::json!({
        "commits": n_commits, "fix_commits": fix_commits, "fix_ops_predicted": fix_ops, "fix_ops_matched": fix_ops_ok,
        "fix_family_ops_in_fix_commit": fix_family_actual, "fix_family_ops_not_predicted": fix_family_missed,
        "other_commits_with_fix_family_writes": other_with_fix_family, "fix_detail": detail, "stored_roster_days": days,
    }))
}

/// Accounts that own a key of `keys` (0c13 key id -> account), for the `first` flag of the next roster.
pub fn accounts_of_keys(rec: &dyn View, keys: &[B32]) -> BTreeSet<B32> {
    keys.iter().filter_map(|kid| {
        let mut kk = vec![0x0c, 0x13]; kk.extend(kid);
        rec.get(&kk).and_then(|v| v.get(4..36).map(|a| a.try_into().unwrap()))
    }).collect()
}

/// Key ids of the roster a state yields: 0c13 records with `state == 1` whose account is a 0c15 candidate with
/// weight > 0 (ROSTER-APPLY section 3: re-derived exactly, equals the stored 0c17).
pub fn keys_of_records(m: &BTreeMap<Vec<u8>, Vec<u8>>) -> Result<Vec<[u8; 32]>> {
    let mut cand: BTreeMap<Vec<u8>, u64> = BTreeMap::new();
    for (k, v) in m {
        if k.len() == 6 && k[0] == 0x0c && k[1] == 0x15 && v.len() >= 4 + 40 {
            cand.insert(v[4..36].to_vec(), u64::from_be_bytes(v[36..44].try_into()?));
        }
    }
    let mut out: Vec<[u8; 32]> = Vec::new();
    for (k, v) in m {
        if k.len() == 34 && k[0] == 0x0c && k[1] == 0x13 && v.len() >= 4 + 32 + 48 + 3 && v[4 + 32 + 48 + 2] == 1 && cand.get(&v[4..36]).is_some_and(|w| *w > 0) {
            out.push(k[2..34].try_into()?);
        }
    }
    out.sort();
    Ok(out)
}

/// The roster of `day` as it stood when its 0c17 record was written (the 22:00 fix commit): the snapshot plus every
/// commit up to and including the one that puts `0c17 day`, then `keys_of_records`. Also returns the key count stored
/// in that 0c17 record, so the caller can check the list against it.
pub fn roster_at_fix(dir: &Path, day: u32) -> Result<(Vec<[u8; 32]>, Option<u32>)> {
    let (mut rec, commits) = crate::state::load_snapshot_and_commits(dir)?;
    let want = [&[0x0cu8, 0x17][..], &day.to_be_bytes()[..]].concat();
    for c in commits {
        let mut hit = false;
        for o in c["ops"].as_array().ok_or_else(|| anyhow!("no ops"))? {
            let kk = hex::decode(o[0].as_str().ok_or_else(|| anyhow!("bad op"))?)?;
            if o[1] == "put" {
                rec.insert(kk.clone(), hex::decode(o[2].as_str().ok_or_else(|| anyhow!("bad op"))?)?);
            } else {
                rec.remove(&kk);
            }
            hit |= kk == want && o[1] == "put";
        }
        if hit {
            let n = rec.get(&want).filter(|v| v.len() >= 72).map(|v| u32::from_be_bytes(v[68..72].try_into().unwrap()));
            return Ok((keys_of_records(&rec)?, n));
        }
    }
    Err(anyhow!("no commit puts 0c17 of day {day}"))
}
