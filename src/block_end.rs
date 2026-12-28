//! Block-end and system steps of rules 12..19, re-expressed from the official executor (6529-validator v0.31.18, Apache-2.0; no official file is copied) over the
//! executor's overlay `Ov` (docs/EXECUTOR.md 16c).
//!
//! What is here, and the official file each part follows:
//!
//! * `queue` (`chain-state/src/queue.rs`): the keyed queue (`1101` head, `1104` bucket count, `1102` item) with the official `add`, `next_due`, `take` and `run`, for the queues
//!   EXPIRY 1, AI_DECIDING 2 (hour buckets), MARKET 4 and AI_RECLAIM 16. This closes the two open questions of `rule19::queues` (how `seq` is assigned, how the head moves when a bucket empties).
//! * `fence_step` (`consensus/entries.rs`, rule 12): the fence cursor `FenceScan` (0c27) over the candidate list, one chunk a block, outside the system budget; `bars_fence_chunk`
//!   (`consensus/slot.rs`) says in which blocks it does not run.
//! * `marks_clean` (`settle/marks.rs`, rule 13) and `eth_head_clean` (`eth/head.rs`, rule 13): the two clean-ups after `attest::clean`.
//! * `market_queue` (`items::run_market_queue`, rule 14): queue 4 last of system work; the ORDER_END handler is the market's op handler, which another change owns, so an item that is due stops with a
//!   named `Unsupported` (nothing is skipped silently).
//! * `halt_clock` (`halt_clock.rs`, rule 19): the AI live clock record 0x1243 (`Clock::read`, `live`, `append`) and `decide`.
//!
//! Every step reads nothing, writes nothing and spends nothing while its own family is absent (as the official steps do), so a state with none of the later families gives the same blocks as before. No
//! block with one of these families exists in any state we hold (our bodies end at rule 10 / 11), so nothing here is "verified against the chain": the tests are the official code's own cases, re-expressed,
//! and the cloud replay shows that the absent case changes nothing.
pub mod eth;
use crate::exec::rec::{Rd, W};
use crate::predict_sys::{key, Ov};
use crate::tx_exec::Unsupported;

fn gap<T>(what: impl Into<String>) -> Result<T, Unsupported> {
    Err(Unsupported(what.into()))
}

/// The rule set's read, absent-read and write prices at rule 13 on (`Rules::prices()`: `read()`, `absent()`, `commit()`; 3,700, 2,400 and 6,900 in the table every rule from 5 on uses).
pub const READ: u64 = 3_700;
pub const ABSENT: u64 = 2_400;
pub const WRITE: u64 = 6_900;
/// `systemChunkItems` (rule key 0x0802).
pub const SYSTEM_CHUNK_ITEMS: u64 = 1_024;

// ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- the queue
/// `chain-state/src/queue.rs`, over the overlay. A queue record that would hold all zeros is absent (4.1's zero-value rule), as `write` does in the official store.
pub mod queue {
    use super::*;

    pub const EXPIRY: u8 = 1;
    pub const AI_DECIDING: u8 = 2;
    pub const MARKET: u8 = 4;
    /// Champion lifts; from rule 20 its freeze notices are keyed by minute and run as a system step (not coded).
    pub const CHAMPION: u8 = 3;
    pub const AI_RECLAIM: u8 = 16;
    pub const BUCKET_MS: u64 = 86_400_000;
    pub const ORDER_END: u16 = 0x0F87;

    /// `queue::bucket_ms`: AI_DECIDING has hour buckets, every other queue day buckets.
    pub fn bucket_ms(q: u8) -> u64 {
        if q == AI_DECIDING { 3_600_000 } else { BUCKET_MS }
    }

    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct Head {
        pub bucket: u64,
        pub seq: u64,
        pub pending: u64,
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Item {
        pub kind: u16,
        pub due_time: u64,
        pub object_ref: [u8; 32],
        pub data: Vec<u8>,
    }

    fn hk(q: u8) -> Vec<u8> { key(0x1101, &[&[q]]) }
    fn bk(q: u8, b: u64) -> Vec<u8> { key(0x1104, &[&[q], &b.to_be_bytes()]) }
    fn ik(q: u8, b: u64, s: u64) -> Vec<u8> { key(0x1102, &[&[q], &b.to_be_bytes(), &s.to_be_bytes()]) }

    pub fn head(ov: &Ov, q: u8) -> Result<Head, Unsupported> {
        let Some(v) = ov.get(&hk(q)) else { return Ok(Head::default()) };
        let mut r = Rd::val(&v).ok_or_else(|| Unsupported("queue head not decodable".into()))?;
        match (r.u64(), r.u64(), r.u64()) {
            (Some(bucket), Some(seq), Some(pending)) => Ok(Head { bucket, seq, pending }),
            _ => gap("queue head not decodable"),
        }
    }

    fn set_head(ov: &mut Ov, q: u8, h: Head) {
        if h == Head::default() {
            ov.del(hk(q));
        } else {
            ov.put(hk(q), W::rec(0x1101).u64(h.bucket).u64(h.seq).u64(h.pending).done());
        }
    }

    pub fn bucket_count(ov: &Ov, q: u8, b: u64) -> Result<u64, Unsupported> {
        match ov.get(&bk(q, b)) {
            None => Ok(0),
            Some(v) => Rd::val(&v).and_then(|mut r| r.u64()).ok_or_else(|| Unsupported("queue bucket not decodable".into())),
        }
    }

    fn set_bucket_count(ov: &mut Ov, q: u8, b: u64, n: u64) {
        if n == 0 {
            ov.del(bk(q, b));
        } else {
            ov.put(bk(q, b), W::rec(0x1104).u64(n).done());
        }
    }

    /// `queue::item`: a missing item below the bucket's count is a broken invariant (the official `AccessError::Invariant`).
    pub fn item(ov: &Ov, q: u8, b: u64, s: u64) -> Result<Item, Unsupported> {
        let v = ov.get(&ik(q, b, s)).ok_or_else(|| Unsupported("a queue item below its bucket's count is missing (official invariant)".into()))?;
        let mut r = Rd::val(&v).ok_or_else(|| Unsupported("queue item not decodable".into()))?;
        match (r.u16(), r.u64(), r.b32(), r.bytes()) {
            (Some(kind), Some(due_time), Some(object_ref), Some(data)) => Ok(Item { kind, due_time, object_ref, data }),
            _ => gap("queue item not decodable"),
        }
    }

    /// `queue::add` at the block time `now`; returns (bucket, seq). With nothing pending the head first moves to the bucket of `now`, `headSeq` 0; the item's bucket is `max(due / bucketMs, headBucket)`,
    /// its seq the bucket's count.
    pub fn add(ov: &mut Ov, q: u8, now: u64, it: &Item) -> Result<(u64, u64), Unsupported> {
        let mut h = head(ov, q)?;
        if h.pending == 0 {
            h = Head { bucket: now / bucket_ms(q), seq: 0, pending: 0 };
        }
        let bucket = (it.due_time / bucket_ms(q)).max(h.bucket);
        let seq = bucket_count(ov, q, bucket)?;
        set_bucket_count(ov, q, bucket, seq.checked_add(1).ok_or_else(|| Unsupported("a bucket's count past 2^64".into()))?);
        ov.put(ik(q, bucket, seq), W::rec(0x1102).u16(it.kind).u64(it.due_time).raw(&it.object_ref).bytes(&it.data).done());
        h.pending = h.pending.checked_add(1).ok_or_else(|| Unsupported("a queue's pending past 2^64".into()))?;
        set_head(ov, q, h);
        Ok((bucket, seq))
    }

    /// `queue::next_due`: the item at the head once the head bucket has ended, moving the head past finished or empty buckets (their count records go) on the way.
    pub fn next_due(ov: &mut Ov, q: u8, now: u64) -> Result<Option<(u64, u64, Item)>, Unsupported> {
        let mut h = head(ov, q)?;
        let mut moved = false;
        while h.pending > 0 && (h.bucket + 1).saturating_mul(bucket_ms(q)) <= now {
            if h.seq < bucket_count(ov, q, h.bucket)? {
                if moved {
                    set_head(ov, q, h);
                }
                return Ok(Some((h.bucket, h.seq, item(ov, q, h.bucket, h.seq)?)));
            }
            set_bucket_count(ov, q, h.bucket, 0);
            h = Head { bucket: h.bucket + 1, seq: 0, ..h };
            moved = true;
        }
        if moved {
            set_head(ov, q, h);
        }
        Ok(None)
    }

    /// `queue::take`: the head moves past the item and `pending` falls by one; at zero the head bucket's record goes and the head is absent.
    pub fn take(ov: &mut Ov, q: u8, bucket: u64, seq: u64) -> Result<(), Unsupported> {
        let mut h = head(ov, q)?;
        if (h.bucket, h.seq) != (bucket, seq) || h.pending == 0 {
            return gap("not the item at the queue's head (official invariant)");
        }
        if seq >= bucket_count(ov, q, bucket)? {
            return gap("no item at the queue's head: its bucket ends before it (official invariant)");
        }
        ov.del(ik(q, bucket, seq));
        h.seq += 1;
        h.pending -= 1;
        if h.pending == 0 {
            set_bucket_count(ov, q, h.bucket, 0);
            h = Head::default();
        }
        set_head(ov, q, h);
        Ok(())
    }

    /// `queue::run`: at most `max_items` items and `work_budget` of work, each costing `cost(item)`; the first always runs; each item is handed to `run_item` and then taken off the queue.
    /// Returns the (bucket, seq) of the items run.
    pub fn run(
        ov: &mut Ov,
        q: u8,
        now: u64,
        max_items: u64,
        work_budget: u64,
        cost: &dyn Fn(&Item) -> Result<u64, Unsupported>,
        run_item: &mut dyn FnMut(&mut Ov, Item) -> Result<(), Unsupported>,
    ) -> Result<Vec<(u64, u64)>, Unsupported> {
        let mut ran = Vec::new();
        let mut work = 0u64;
        while (ran.len() as u64) < max_items {
            let Some((b, s, it)) = next_due(ov, q, now)? else { break };
            let c = cost(&it)?;
            if !ran.is_empty() && work.saturating_add(c) > work_budget {
                break;
            }
            work = work.saturating_add(c);
            run_item(ov, it)?;
            take(ov, q, b, s)?;
            ran.push((b, s));
        }
        Ok(ran)
    }
}

// ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------- the expiry queue (native)
/// `items::run_queue` of the EXPIRY queue under the native rule sets (rule 10 on: after the marks' clean-up, before the grant settle), for the one item kind modelled, **HANDLE_COOLDOWN_END** (0x0F32):
/// `items::end_cooldown` deletes `Handle[handle]` when it is RESERVED with `reservedUntil` equal to the item's `dueTime` (and, before the identity extras, holder zero; from them whatever its holder), and with
/// the extras the holder's `HandleTakeBack` when it names the handle (E7, E15). Its cost is `ItemCosts::cost`: 8,700 RU (`V6_HANDLE_COOLDOWN_END`, every rule from 6) and, with the extras, one present read
/// more (3,700) for the take-back, whatever the record. An item of another kind that is due is a named stop (the rest are not modelled in this queue run; GRANT_END and NAMESPACE_CLEANUP are below).
/// Differential: `tests/official_synth_book.rs` against `items::run_item_with` and `chain_state::queue::run` on made-up state; the prices equal the official table at every schedule entry.
pub mod expiry {
    use super::*;
    pub const HANDLE_COOLDOWN_END: u16 = 0x0F32;
    /// `HANDLE_COOLDOWN_END`'s item work from rule 6 (`prices::ItemPrices::handle_cooldown_end`: `V6_HANDLE_COOLDOWN_END`).
    pub const COOLDOWN_WORK: u64 = 8_700;
    /// The identity extras (`Rules::identity_extras`) are on from rule 10.
    pub fn extras(rule: u32) -> bool { rule >= 10 }

    fn handle_key(h: &str) -> Result<Vec<u8>, Unsupported> {
        if h.len() > 15 { return gap("a cooldown item's handle over 15 bytes (an invariant of the official code)"); }
        Ok(key(0x0105, &[&(h.len() as u32).to_be_bytes(), h.as_bytes()]))
    }
    /// `ItemCosts::cost` for the kinds modelled.
    pub fn item_cost(it: &queue::Item, rule: u32) -> Result<u64, Unsupported> {
        match it.kind {
            HANDLE_COOLDOWN_END => Ok(COOLDOWN_WORK + if extras(rule) { READ } else { 0 }),
            // OCCURRENCE, a poll's close (`ItemCosts::poll_close`, 14,800 at the schedule's prices) and CONTROL_DUE (`control::due_work`, 376,600)
            OCCURRENCE => Ok(POLL_CLOSE_WORK),
            CONTROL_DUE => Ok(crate::exec::control::DUE_WORK),
            NAMESPACE_CLEANUP => Ok(NAMESPACE_CLEANUP_WORK),
            // official `items::ItemCosts::cost`: the same item price, and one read more for the key's device record under messaging devices (rule 18 on)
            GRANT_END => Ok(NAMESPACE_CLEANUP_WORK + if devices(rule) { READ } else { 0 }),
            // official `items::ItemCosts` under held transfers (`work::held_expire`: 7 reads, 2 absent reads, 5,000 of compute)
            PENDING_EXPIRE if rule >= 11 => Ok(7 * READ + 2 * ABSENT + 5_000),
            // official `work::sponsor::SPONSOR_END`, flat
            SPONSOR_END => Ok(crate::exec::sponsor::SPONSOR_END_WORK),
            // official `work::nft::receipt_end`; from rule 20 (actions) `DATED_RECEIPT_END` more
            RECEIPT_END => Ok(RECEIPT_END_WORK + if rule >= 20 { 3_200 } else { 0 }),
            k => gap(format!("expiry queue: item kind {k:#06x} is due and its effect is not modelled here (items::run_item_at)")),
        }
    }
    pub const OCCURRENCE: u16 = 0x0F37;
    /// RECEIPT_END (0x0F86): `objectRef` the receipt, `data` empty.
    pub const RECEIPT_END: u16 = 0x0F86;
    /// 9 present reads and 11,000 of compute.
    pub const RECEIPT_END_WORK: u64 = 44_300;
    /// PENDING_EXPIRE (0x0F3C): `objectRef` the pending credit, `data` empty.
    pub const PENDING_EXPIRE: u16 = 0x0F3C;
    /// SPONSOR_END (0x0F34): `objectRef` the fee allowance, `data` empty.
    pub const SPONSOR_END: u16 = crate::exec::sponsor::SPONSOR_END;
    /// GRANT_END (0x0F31): `objectRef` the grant, `data` empty.
    pub const GRANT_END: u16 = 0x0F31;
    /// `Rules::devices` (MLS_DEVICE_SET is in the op set from rule 18).
    pub fn devices(rule: u32) -> bool { rule >= 18 }
    /// NAMESPACE_CLEANUP (0x0F33): `objectRef` the grant, `data` the principal then the keyId (`items::clean_namespaces`).
    pub const NAMESPACE_CLEANUP: u16 = 0x0F33;
    /// Rule 6's GRANT_END / NAMESPACE_CLEANUP item price (P61 1.14: 19 reads and 5,000 of compute; unchanged under messaging devices).
    pub const NAMESPACE_CLEANUP_WORK: u64 = 75_300;
    pub const CONTROL_DUE: u16 = crate::exec::control::CONTROL_DUE;
    /// `ItemCosts::poll_close`.
    pub const POLL_CLOSE_WORK: u64 = 14_800;

    /// `items::clean_namespaces`: if `SessionKey[p, key]` is still REVOKED under this grant, each lane in its `lanesUsed` raises the principal's `nonceFloor` to the lane's next (its Nonce record, else the floor) when higher
    /// and deletes the Nonce record, then the SessionKey goes. The principal is written only when its floor moved. An absent SessionKey reads as the zero record (never REVOKED), so the item does nothing.
    pub fn clean_namespaces(ov: &mut Ov, it: &queue::Item) -> Result<(), Unsupported> {
        use crate::exec::rec::{Principal, SessionKey};
        if it.data.len() != 64 { return Err(Unsupported("a cleanup item's data is not a principal and a key (an invariant of the official code)".into())); }
        let (p, kid): ([u8; 32], [u8; 32]) = (it.data[..32].try_into().unwrap(), it.data[32..].try_into().unwrap());
        let skk = key(0x0201, &[&p, &kid]);
        let Some(sv) = ov.get(&skk) else { return Ok(()) };
        let k = SessionKey::dec(&sv).ok_or_else(|| Unsupported("SessionKey (0201) does not decode".into()))?;
        if k.status != 2 || k.grant_id != it.object_ref { return Ok(()); }
        let pk = key(0x0101, &[&p]);
        let pv = ov.get(&pk).ok_or_else(|| Unsupported("Principal (0101) of a cleanup item is absent".into()))?;
        let mut pr = Principal::dec(&pv).ok_or_else(|| Unsupported("Principal (0101) does not decode".into()))?;
        let floor = pr.nonce_floor;
        fold_lanes(ov, &p, &kid, k.lanes_used, &mut pr)?;
        if pr.nonce_floor != floor { ov.put(pk, pr.enc()); }
        ov.del(skk);
        Ok(())
    }

    /// `items::end_grant`: a grant whose `expiresAt` is at or before the run is deleted; its SessionKey too if that record still names this grant, after its lanes are folded into the principal's `nonceFloor`
    /// (and, under devices, the key's MlsDevice record 0205); an ACTIVE grant's counts fall (`grants`, and `sessionKeys` for an ACTIVE key). Re-expression of the public validator's
    /// `chain-exec/src/items.rs` (https://github.com/6529-Collections/6529-validator, Apache-2.0, Copyright 6529 Collections).
    pub fn end_grant(ov: &mut Ov, it: &queue::Item, now: u64, rule: u32) -> Result<(), Unsupported> {
        use crate::exec::rec::{Capability, Principal, SessionKey};
        let gk = key(0x0301, &[&it.object_ref]);
        let Some(gv) = ov.get(&gk) else { return Ok(()) };
        let g = Capability::dec(&gv).ok_or_else(|| Unsupported("Capability (0301) does not decode".into()))?;
        if g.expires_at > now { return Ok(()); }
        let pk = key(0x0101, &[&g.grantor]);
        let pv = ov.get(&pk).ok_or_else(|| Unsupported("Principal (0101) of an ending grant is absent".into()))?;
        let mut pr = Principal::dec(&pv).ok_or_else(|| Unsupported("Principal (0101) does not decode".into()))?;
        // Capability status 2 = ACTIVE, SessionKey status 1 = ACTIVE
        let live = g.status == 2;
        if live { pr.grants = pr.grants.checked_sub(1).ok_or_else(|| Unsupported("a grantor's grants below zero (official invariant)".into()))?; }
        let floor = pr.nonce_floor;
        let skk = key(0x0201, &[&g.grantor, &g.grantee]);
        if let Some(sv) = ov.get(&skk) {
            let k = SessionKey::dec(&sv).ok_or_else(|| Unsupported("SessionKey (0201) does not decode".into()))?;
            if k.grant_id == it.object_ref {
                if live && k.status == 1 { pr.session_keys = pr.session_keys.checked_sub(1).ok_or_else(|| Unsupported("a principal's session keys below zero (official invariant)".into()))?; }
                fold_lanes(ov, &g.grantor, &g.grantee, k.lanes_used, &mut pr)?;
                ov.del(skk);
                if devices(rule) {
                    let dk = key(0x0205, &[&g.grantor, &g.grantee]);
                    if ov.get(&dk).is_some() { ov.del(dk); }
                }
            }
        }
        if live || pr.nonce_floor != floor { ov.put(pk, pr.enc()); }
        ov.del(gk);
        Ok(())
    }

    /// `items::fold_lanes`: for each lane in `lanesUsed`, `nonceFloor` rises to that lane's next if higher, and the Nonce record goes.
    fn fold_lanes(ov: &mut Ov, p: &[u8; 32], kid: &[u8; 32], lanes_used: u16, pr: &mut crate::exec::rec::Principal) -> Result<(), Unsupported> {
        for lane in (0u32..16).filter(|l| lanes_used & (1 << l) != 0) {
            let nk = key(0x0202, &[p, kid, &lane.to_be_bytes()]);
            let next = match ov.get(&nk) {
                Some(v) => Rd::val(&v).and_then(|mut r| r.u64()).ok_or_else(|| Unsupported("Nonce (0202) does not decode".into()))?,
                None => pr.nonce_floor,
            };
            pr.nonce_floor = pr.nonce_floor.max(next);
            if ov.get(&nk).is_some() { ov.del(nk); }
        }
        Ok(())
    }

    /// `decisions::polls::close` (P61 1.16): if Poll[q] is OPEN with `closeTime` equal to the item's data, the wave's open count falls, the poll is CLOSED and its Result (occurrence 0, DECIDED, the outcome hash,
    /// settledHeight the block's height) is written at (q, closeTime).
    pub fn poll_close(ov: &mut Ov, it: &queue::Item, height: u64) -> Result<(), Unsupported> {
        use crate::exec::polls::{Poll, POLL_CLOSED, POLL_OPEN};
        let q = it.object_ref;
        let Some(pv) = ov.get(&key(0x060b, &[&q])) else { return Ok(()) };
        let at = u64::from_be_bytes(it.data.as_slice().try_into().map_err(|_| Unsupported("an OCCURRENCE item's data is not 8 bytes (official invariant)".into()))?);
        let mut poll = Poll::dec(&pv).ok_or_else(|| Unsupported("Poll (060b) does not decode".into()))?;
        if poll.status != POLL_OPEN || poll.close != at { return Ok(()); }
        let ck = key(0x0613, &[&poll.wave]);
        let open = ov.get(&ck).and_then(|v| Rd::val(&v).and_then(|mut r| r.u16())).ok_or_else(|| Unsupported("PollCount (0613) of an open poll's wave does not decode".into()))?;
        let open = open.checked_sub(1).ok_or_else(|| Unsupported("an open poll its wave does not count (official invariant)".into()))?;
        // `PollCount` is deleted at 0 (`typed/waves.rs`: every record's all-zero form is a deletion)
        if open == 0 { ov.del(ck); } else { ov.put(ck, crate::exec::polls::count_value(open)); }
        poll.status = POLL_CLOSED;
        let outcome = crate::predict_waves::poll_outcome(&q, &poll.options_hash, poll.voters, &poll.tallies);
        ov.put(key(0x060b, &[&q]), poll.enc());
        let r = crate::exec::result::ResultRecord { occurrence: 0, status: crate::exec::result::RESULT_DECIDED, pause_id: 0, winners: vec![], outcome_hash: outcome, settled_height: height, stage: crate::exec::result::STAGE_FINAL, next: 0, origin: crate::exec::result::ORIGIN_NATIVE };
        ov.put(crate::exec::result::result_key(&q, at), r.enc());
        Ok(())
    }

    /// Runs the exec handler `f` over the keys it reads, taken from the overlay, and writes back what it changed (`exec::control::due`, a system item).
    pub fn with_exec(ov: &mut Ov, rule: u32, now: u64, height: u64, keys: Vec<Vec<u8>>, prefixes: Vec<Vec<u8>>, f: &dyn Fn(&mut crate::exec::Exec) -> Result<(), crate::exec::Res>) -> Result<(), Unsupported> {
        let mut st = std::collections::BTreeMap::new();
        for k in keys { if let Some(v) = ov.get(&k) { st.insert(k, v); } }
        for pre in prefixes { for (k, v) in ov.scan(&pre) { st.insert(k, v); } }
        let mut ctx = crate::exec::Ctx::new(crate::exec::Rules::chain(rule));
        ctx.now_ms = now;
        ctx.height = height;
        let mut ex = crate::exec::Exec::new(st, ctx, 0);
        f(&mut ex).map_err(|e| Unsupported(format!("queue item: {e:?}")))?;
        let touched: std::collections::BTreeSet<Vec<u8>> = ex.writes.iter().map(|w| w.key.clone()).collect();
        for k in touched {
            match ex.st.get(&k) { Some(v) => ov.put(k, v.clone()), None => ov.del(k) }
        }
        Ok(())
    }

    /// CONTROL_DUE (`control::due`): the change's identity, its wallets and the rows the effects touch are read from the overlay.
    pub fn control_due(ov: &mut Ov, it: &queue::Item, now: u64, rule: u32, height: u64) -> Result<(), Unsupported> {
        use crate::exec::rec::{addr_word, key as ekey};
        let id = it.object_ref;
        let Some(cv) = ov.get(&crate::exec::control::change_key(&id)) else { return Ok(()) };
        let c = crate::exec::control::Change::dec(&cv).ok_or_else(|| Unsupported("ControlChange (011d) does not decode".into()))?;
        let p = c.principal;
        let mut keys = vec![crate::exec::control::change_key(&id), crate::exec::control::pending_key(&p), ekey(0x0001, &[]), ekey(0x0101, &[&p]), ekey(0x0109, &[&p]), ekey(0x0102, &[&c.proposer]), ekey(0x0102, &[&c.wallet]),
            ekey(0x0114, &[&c.wallet]), ekey(0x0117, &[]), ekey(0x0003, &[&[5], &p]), ekey(0x0918, &[&p]), ekey(0x0c12, &[&p]), ekey(0x0c12, &[&addr_word(&c.wallet)]), ekey(0x0816, &[&[0], &addr_word(&c.wallet)]),
            ekey(0x0816, &[&[1], &p]), ekey(0x0134, &[&p]), ekey(0x0109, &[&addr_word(&c.wallet)]), ekey(0x0109, &[&addr_word(&c.proposer)])];
        for a in &c.cosigners { keys.push(ekey(0x0109, &[&addr_word(a)])); }
        if let Some(l) = ov.get(&crate::exec::control::pending_key(&p)).and_then(|v| crate::exec::control::Pending::dec(&v)) {
            for x in l.changes.iter().chain(l.lapsed.iter()) { keys.push(crate::exec::control::change_key(x)); }
        }
        // the wallets' bindings and kind-5 numbers (`lowest_bound`, `unlist`, the anchor's move), the BoundAt slots
        let mut prefixes = vec![ekey(0x0103, &[&p]), ekey(0x010a, &[&p])];
        for (k, _) in ov.scan(&ekey(0x0103, &[&p])) {
            let a: [u8; 20] = k[k.len() - 20..].try_into().map_err(|_| Unsupported("0103 key".into()))?;
            keys.push(ekey(0x0102, &[&a]));
            keys.push(ekey(0x0005, &[&[5], &p, &addr_word(&a)]));
        }
        prefixes.push(vec![0x11, 0x04, 1]);
        keys.push(vec![0x11, 0x01, 1]);
        let item_id = it.object_ref;
        let due_time = it.due_time;
        with_exec(ov, rule, now, height, keys, prefixes, &move |ex| crate::exec::control::due(ex, &item_id, due_time))
    }

    /// PENDING_EXPIRE (`exec::money::pending_expire`) over the rows it reads.
    pub fn pending_expire(ov: &mut Ov, it: &queue::Item, now: u64, rule: u32, height: u64) -> Result<(), Unsupported> {
        use crate::exec::rec::{addr_word, key as ekey};
        let id = it.object_ref;
        let Some(v) = ov.get(&ekey(0x0905, &[&id])) else { return Ok(()) };
        let p = crate::exec::rec::PendingRec::dec(&v).ok_or_else(|| Unsupported("Pending (0905) does not decode".into()))?;
        let asset = crate::exec::Rules::chain(rule).asset;
        let own = ekey(0x0901, &[&[0xf], &id, &asset]);
        if ov.scan(&ekey(0x0901, &[&[0xf], &id])).iter().any(|(k, _)| *k != own) {
            return gap("PENDING_EXPIRE of a pending credit that holds a retired asset (switch::delete_retired)");
        }
        let zero = [0u8; 32];
        let keys = vec![ekey(0x0905, &[&id]), own, ekey(0x0906, &[&[1], &p.sender]), ekey(0x0906, &[&[2], &addr_word(&p.recipient)]), ekey(0x0901, &[&[2], &p.sender, &asset]), ekey(0x0003, &[&[3], &zero]), ekey(0x0005, &[&[3], &zero, &p.sender])];
        with_exec(ov, rule, now, height, keys, vec![], &move |ex| crate::exec::money::pending_expire(ex, &id))
    }

    /// RECEIPT_END (`exec::nft::receipt_end`) over the rows it reads.
    pub fn receipt_end(ov: &mut Ov, it: &queue::Item, now: u64, rule: u32, height: u64) -> Result<(), Unsupported> {
        let id = it.object_ref;
        let keys = crate::exec::nft::receipt_end_keys(&id, &|k| ov.get(k));
        with_exec(ov, rule, now, height, keys, vec![], &move |ex| crate::exec::nft::receipt_end(ex, &id, now))
    }

    /// SPONSOR_END (`exec::sponsor::end`, as FEE_SPONSOR_REVOKE ends one) over the rows it reads.
    pub fn sponsor_end(ov: &mut Ov, it: &queue::Item, now: u64, rule: u32, height: u64) -> Result<(), Unsupported> {
        use crate::exec::rec::{addr_word, key as ekey};
        let id = it.object_ref;
        let Some(v) = ov.get(&ekey(0x0a01, &[&id])) else { return Ok(()) };
        let al = crate::sponsor_fee::Allowance::dec(&v).ok_or_else(|| Unsupported("SponsorAllowance (0a01) does not decode".into()))?;
        let asset = crate::exec::Rules::chain(rule).asset;
        let (zero, sw) = ([0u8; 32], addr_word(&al.sponsor));
        let mut keys = vec![ekey(0x0a01, &[&id]), ekey(0x0901, &[&[crate::exec::sponsor::ESCROW], &id, &al.asset_id]), ekey(0x0901, &[&[2], &sw, &asset]), ekey(0x0003, &[&[3], &zero]), ekey(0x0005, &[&[3], &zero, &sw])];
        for slot in 0..al.beneficiaries.len() { keys.push(ekey(0x0a02, &[&id, &[slot as u8]])); }
        with_exec(ov, rule, now, height, keys, vec![], &move |ex| crate::exec::sponsor::end(ex, &id))
    }

    /// `items::run_item_with` (`end_cooldown`, the poll close and CONTROL_DUE) at block time `now`; an item that is not yet due does nothing.
    pub fn run_item(ov: &mut Ov, it: &queue::Item, now: u64, rule: u32) -> Result<(), Unsupported> { run_item_at(ov, it, now, rule, 0) }
    /// `run_item` at block `height` (the poll's Result and a control change's numbers record it).
    pub fn run_item_at(ov: &mut Ov, it: &queue::Item, now: u64, rule: u32, height: u64) -> Result<(), Unsupported> {
        if it.due_time > now { return Ok(()); }
        if it.kind == OCCURRENCE { return poll_close(ov, it, height); }
        if it.kind == CONTROL_DUE { return control_due(ov, it, now, rule, height); }
        if it.kind == NAMESPACE_CLEANUP { return clean_namespaces(ov, it); }
        if it.kind == PENDING_EXPIRE && rule >= 11 { return pending_expire(ov, it, now, rule, height); }
        if it.kind == SPONSOR_END { return sponsor_end(ov, it, now, rule, height); }
        if it.kind == GRANT_END { return end_grant(ov, it, now, rule); }
        if it.kind == RECEIPT_END && rule >= 12 { return receipt_end(ov, it, now, rule, height); }
        if it.kind != HANDLE_COOLDOWN_END { return item_cost(it, rule).map(|_| ()); }
        let handle = std::str::from_utf8(&it.data).map_err(|_| Unsupported("a cooldown item's data is not a handle (an invariant of the official code)".into()))?;
        let hk = handle_key(handle)?;
        // Handle (0105): principalId, status, since, reservedUntil; absent reads all zero
        let (principal, status, until) = match ov.get(&hk) {
            None => ([0u8; 32], 0u8, 0u64),
            Some(v) => {
                let mut r = Rd::val(&v).ok_or_else(|| Unsupported("Handle (0105) does not decode".into()))?;
                match (r.b32(), r.u8(), r.u64(), r.u64()) {
                    (Some(p), Some(st), Some(_since), Some(u)) => (p, st, u),
                    _ => return gap("Handle (0105) does not decode"),
                }
            }
        };
        let holder_ok = extras(rule) || principal == [0u8; 32];
        if status == 2 && holder_ok && until == it.due_time {
            ov.del(hk);
            if extras(rule) && principal != [0u8; 32] {
                let tk = key(0x0133, &[&principal]);
                if let Some(v) = ov.get(&tk) {
                    let named = Rd::val(&v).and_then(|mut r| r.bytes()).ok_or_else(|| Unsupported("HandleTakeBack (0133) does not decode".into()))?;
                    if named == handle.as_bytes() { ov.del(tk); }
                }
            }
        }
        Ok(())
    }
    /// `items::run_queue` over the EXPIRY queue: at most `max_items` items within `work_budget`.
    pub fn run(ov: &mut Ov, now_ms: u64, rule: u32, max_items: u64, work_budget: u64) -> Result<super::QueueRun, Unsupported> { run_at(ov, now_ms, rule, 0, max_items, work_budget) }
    /// `run` at block `height`.
    pub fn run_at(ov: &mut Ov, now_ms: u64, rule: u32, height: u64, max_items: u64, work_budget: u64) -> Result<super::QueueRun, Unsupported> {
        let mut work = 0u64;
        let ran = queue::run(ov, queue::EXPIRY, now_ms, max_items, work_budget, &|it| item_cost(it, rule), &mut |ov, it| {
            work = work.saturating_add(item_cost(&it, rule)?);
            run_item_at(ov, &it, now_ms, rule, height)
        })?;
        Ok(super::QueueRun { ran, work })
    }
}

/// What a queue step did: the items run and the work they drew (`items::QueueRun`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct QueueRun {
    pub ran: Vec<(u64, u64)>,
    pub work: u64,
}

/// From rule 14, the MARKET queue (`items::run_market_queue`): last of system work, from what every step before it left, at most `systemChunkItems` items; ORDER_END costs 20,300 RU
/// (`rule19::items`, spec BLOCK-END-RULE19 section 3). An item that is due runs the market's ORDER_END handler, which is an op handler (not in this change): it stops with a named
/// `Unsupported`, so a block that holds one is never produced wrongly. With no item due (the usual case, an empty queue) it reads and writes nothing; `next_due` also moves a head
/// past finished buckets, exactly as the official step does.
pub fn market_queue(ov: &mut Ov, now_ms: u64, left: u64) -> Result<QueueRun, Unsupported> {
    let mut work = 0u64;
    let ran = queue::run(
        ov,
        queue::MARKET,
        now_ms,
        SYSTEM_CHUNK_ITEMS,
        left,
        &|it| match it.kind {
            queue::ORDER_END => Ok(20_300),
            k => gap(format!("MARKET queue: item kind {k:#06x} is not an ORDER_END (official `run_item_at` has no branch for it either)")),
        },
        &mut |_, it| {
            work += 20_300;
            gap(format!("MARKET queue: ORDER_END of order {} is due: releasing what the order locks is the market's op handler (not coded here)", hex::encode(&it.object_ref[..4])))
        },
    )?;
    Ok(QueueRun { ran, work })
}

// ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------- rule 12: fences
/// `FENCE_CHUNK_ENTRIES` (`consensus/entries.rs`) and `FENCE_CHUNK_WRITES` (`chain-tx/src/validator_seat.rs`).
pub const FENCE_CHUNK_ENTRIES: u32 = 5_500;
pub const FENCE_CHUNK_WRITES: u32 = 170;
const FLAG_ADDRESS: u8 = 1;
const FLAG_FENCED: u8 = 4;
const MEMBER_WALLET: u8 = 1;

/// A wallet's fence (`wallet::Fence`): whether its own key is out of its rules, and when that turns (`fenceFlipMs`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Fence {
    pub fenced: bool,
    pub flip_ms: u64,
}

/// `wallet::fence_of` over the wallet's `AccountPolicy[ADDRESS W]` (0109) record: none present is the default (not fenced, no flip). A record is read as its policy's member list: W is
/// fenced unless its own address word is a WALLET member (`fences`). A waiting change (`pending`, read as in the official `WalletRecord::from_fields`) whose policy turns the fence sets `flip_ms` to its time (the one real v2
/// row, docs/EXECUTOR.md 15y, has none; the layout of a present change is [INF] from the official source).
pub fn wallet_fence(ov: &Ov, w: &[u8; 20]) -> Result<Fence, Unsupported> {
    let word = crate::exec::rec::addr_word(w);
    let Some(v) = ov.get(&key(0x0109, &[&word])) else { return Ok(Fence::default()) };
    if v.len() < 4 || v[2..4] != [0, 2] {
        return gap("fence_of: the wallet's 0109 record is not at schemaVersion 2 (official `decode` stops the block)");
    }
    let mut r = Rd::val(&v).ok_or_else(|| Unsupported("fence_of: record not decodable".into()))?;
    let pol = crate::exec::rec::Policy::get(&mut r).ok_or_else(|| Unsupported("fence_of: policy not decodable".into()))?;
    let (Some(_daily), Some(_delay), Some(_solo), Some(pending)) = (r.u128(), r.u16(), r.u8(), r.u8()) else { return gap("fence_of: record tail not decodable") };
    let fences = |p: &crate::exec::rec::Policy| !matches!(p.members.iter().position(|m| m.1 == word).map(|i| p.members[i].0), Some(MEMBER_WALLET));
    let fenced = fences(&pol);
    // A waiting change (`WalletRecord::from_fields`): an optional is its kind byte (0 = none, nothing after it: the real 244-byte row), else kind 1 (WEAKENING) or 2 (RECOVERY), bit 7 (0x80, by a contract
    // wallet), then the change's policy in the same layout as the policy in force (members, nodes, daily limit u128, delay u16, solo u8), then `appliesAtMs` u64 [INF: official source; no real row holds one]. The
    // flip is the change's time when it is not flagged and its policy's fence differs (`wallet::fence`).
    let mut flip_ms = 0;
    if pending != 0 {
        if !matches!(pending & 0x7f, 1 | 2) {
            return gap("fence_of: a wallet record with a pending change of a kind that does not decode (official `kind_decodes`)");
        }
        let npol = crate::exec::rec::Policy::get(&mut r).ok_or_else(|| Unsupported("fence_of: the pending policy is not decodable".into()))?;
        let (Some(_), Some(_), Some(_), Some(at)) = (r.u128(), r.u16(), r.u8(), r.u64()) else { return gap("fence_of: the pending change's tail is not decodable") };
        if pending & 0x80 == 0 && fences(&npol) != fenced {
            flip_ms = at;
        }
    }
    Ok(Fence { fenced, flip_ms })
}

/// `CandidateAt` (0c15) entry at index `i`: header, account 32, weight 8, keys 1, flags 1, authorizedMs 8, lastVoteMs 8, excludedUntilDay 4, and at version 2 `fenceFlipMs` 8 (written only when not 0).
struct Candidate {
    raw: Vec<u8>,
}
impl Candidate {
    fn of(v: Vec<u8>) -> Option<Candidate> {
        let ok = (v.len() == 66 && v[2..4] == [0, 1]) || (v.len() == 74 && v[2..4] == [0, 2]);
        ok.then_some(Candidate { raw: v })
    }
    fn account(&self) -> [u8; 32] { self.raw[4..36].try_into().unwrap() }
    fn flags(&self) -> u8 { self.raw[45] }
    fn fence(&self) -> Fence {
        Fence { fenced: self.flags() & FLAG_FENCED != 0, flip_ms: if self.raw.len() == 74 { u64::from_be_bytes(self.raw[66..74].try_into().unwrap()) } else { 0 } }
    }
    fn set_fence(&mut self, f: Fence) {
        self.raw[45] = (self.raw[45] & !FLAG_FENCED) | if f.fenced { FLAG_FENCED } else { 0 };
        self.raw.truncate(66);
        if f.flip_ms != 0 {
            self.raw[2..4].copy_from_slice(&[0, 2]);
            self.raw.extend_from_slice(&f.flip_ms.to_be_bytes());
        } else {
            self.raw[2..4].copy_from_slice(&[0, 1]);
        }
    }
}

/// `entries::fence_start` (rule 12's activation, in slot processing, `activate_fences`): the fence's cursor over the candidate list at its end (RosterScan's `candidates`): one write, none for an empty list.
/// Returns the records written.
pub fn fence_start(ov: &mut Ov) -> Result<u64, Unsupported> {
    let n = ov.get(&key(0x0c16, &[])).filter(|v| v.len() >= 24).map(|v| crate::predict_sys::u32at(&v, 16)).ok_or_else(|| Unsupported("fence_start with no RosterScan".into()))?;
    if n == 0 {
        return Ok(0);
    }
    ov.put(key(0x0c27, &[]), W::rec(0x0c27).u32(n).done());
    Ok(1)
}

/// `entries::fence_step`: one block's chunk of the fence pass. From the cursor (0c27 `FenceScan.next`), or the list's length (RosterScan 0c16 `candidates`) when that is smaller, down: each entry read and, for
/// an address account, its wallet's record read; the entry is written when its fence is not what the record says. It stops after `entries` entries, or at the first entry that needs a write once `writes`
/// writes are spent, which it leaves below the cursor; the cursor goes at 0. Returns (records read, records written), the cursor's and RosterScan's included. With no cursor: (0, 0).
pub fn fence_step(ov: &mut Ov, entries: u32, writes: u32) -> Result<(u64, u64), Unsupported> {
    let fk = key(0x0c27, &[]);
    let Some(cv) = ov.get(&fk) else { return Ok((0, 0)) };
    let cursor = Rd::val(&cv).and_then(|mut r| r.u32()).ok_or_else(|| Unsupported("FenceScan not decodable".into()))?;
    let candidates = ov.get(&key(0x0c16, &[])).filter(|v| v.len() >= 24).map(|v| crate::predict_sys::u32at(&v, 16)).ok_or_else(|| Unsupported("FenceScan present with no RosterScan".into()))?;
    let next = cursor.min(candidates);
    let (mut read, mut written, mut stamped) = (2u64, 0u64, 0u32);
    let mut at = next;
    while at > 0 && next - at < entries {
        let i = at - 1;
        let k = key(0x0c15, &[&i.to_be_bytes()]);
        let mut e = ov.get(&k).and_then(Candidate::of).ok_or_else(|| Unsupported("a candidate list with a gap (official invariant)".into()))?;
        read += 1;
        if e.flags() & FLAG_ADDRESS != 0 {
            read += 1;
            let acct = e.account();
            let f = wallet_fence(ov, acct[12..].try_into().unwrap())?;
            if e.fence() != f {
                if stamped == writes {
                    break;
                }
                e.set_fence(f);
                ov.put(k, e.raw);
                written += 1;
                stamped += 1;
            }
        }
        at = i;
    }
    if at == 0 {
        ov.del(fk);
    } else {
        ov.put(fk, W::rec(0x0c27).u32(at).done());
    }
    Ok((read, written + 1))
}

/// Constants slot processing reads for `bars_fence_chunk` (the rule values in force; 8 slots an epoch, `rosterFixMs` 22:00 UTC, as `roster_derive::FIX_OFFSET_MS`).
#[derive(Clone, Copy, Debug)]
pub struct EpochClock {
    pub genesis_ms: u64,
    pub slot_ms: u64,
    pub slots_per_epoch: u64,
    pub roster_fix_ms: u64,
}
impl Default for EpochClock {
    fn default() -> Self {
        EpochClock { genesis_ms: crate::state::GENESIS_MS, slot_ms: crate::state::SLOT_MS, slots_per_epoch: 8, roster_fix_ms: crate::roster_derive::FIX_OFFSET_MS }
    }
}
impl EpochClock {
    fn start_ms(&self, slot: u64) -> u64 { self.genesis_ms + slot * self.slot_ms }
    fn epoch(&self, slot: u64) -> u64 { slot / self.slots_per_epoch }
    /// `slot::fix_day`: whether the epoch starting at slot `first` fixes a roster (the first epoch of a day that starts at or after `rosterFixMs` into the day).
    fn fixes(&self, first: u64) -> bool {
        const DAY_MS: u64 = 86_400_000;
        let t = self.start_ms(first);
        let fix = t - t % DAY_MS + self.roster_fix_ms;
        let epoch_ms = self.slot_ms * self.slots_per_epoch;
        t.saturating_sub(epoch_ms) < fix && fix <= t
    }
    /// `slot::runs_fix`: an epoch's first slot after `parent` up to `slot` fixes a roster.
    pub fn runs_fix(&self, parent: u64, slot: u64) -> bool {
        (parent..=slot).any(|x| x > parent && (x == 0 || self.epoch(x - 1) != self.epoch(x)) && self.fixes(x))
    }
    /// `slot::bars_fence_chunk`: the block's slot processing runs a roster fix, or its slot lies in the epoch before a fix's epoch.
    pub fn bars_fence_chunk(&self, parent: u64, slot: u64) -> bool {
        self.runs_fix(parent, slot) || self.runs_fix(slot, slot + self.slots_per_epoch.max(1))
    }
}

// --------------------------------------------------------------------------------------------------------------------------------------------------------------------- rule 13: clean-ups
/// What a clean-up did in a block (`marks::Cleaned`, `head::Cleaned` condensed).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Cleaned {
    pub work: u64,
    pub units: u32,
    pub records: u32,
}

/// `settle::marks::clean` (rule 13, `settleStartBounded`): while `MarkClean.day` (0928) is at most SettleCursor's `finishedDay` (0910), a unit deletes that day's mark at index `AttestDay[day].keys - 1 - i`,
/// its KeyAttestAt (0923) and the KeyAttest (0924) it names, and adds 1 to `i`; the unit that deletes a day's last mark deletes its AttestDay (0922) too and moves MarkClean to (day + 1, 0); a day with no
/// AttestDay takes a unit that reads it and moves on. The first unit always runs; later ones while fewer than `max_units` have run and the work so far and the next unit fit `room`. MarkClean is written once, at
/// the end. With no MarkClean, or none of its days settled, it runs no unit and writes nothing. Prices: mark 2 x (read + write), the block's first read 2 x read, a unit's AttestDay read, the day's last delete.
pub fn marks_clean(ov: &mut Ov, room: u64, max_units: u32) -> Result<Cleaned, Unsupported> {
    let mut out = Cleaned::default();
    let mk = key(0x0928, &[]);
    let Some(mv) = ov.get(&mk) else { return Ok(out) };
    let (mut day, mut i) = match Rd::val(&mv).map(|mut r| (r.u32(), r.u32())) {
        Some((Some(d), Some(i))) => (d, i),
        _ => return gap("MarkClean not decodable"),
    };
    let finished = match ov.get(&key(0x0910, &[])) {
        Some(v) => Rd::val(&v).and_then(|mut r| r.u32()).ok_or_else(|| Unsupported("SettleCursor not decodable".into()))?,
        None => return gap("MarkClean with no SettleCursor (official invariant)"),
    };
    if day > finished {
        return Ok(out);
    }
    let mark = 2 * (READ + WRITE);
    let unit = |keys: u32, i: u32, reads_day: bool| -> (u64, u32) {
        if keys == 0 {
            return (ABSENT, 0);
        }
        let last = i.checked_add(1) == Some(keys);
        let mut ru = mark;
        if reads_day {
            ru += READ;
        }
        if last {
            ru += WRITE;
        }
        (ru, if last { 3 } else { 2 })
    };
    out.work = 2 * READ;
    out.records = 1;
    let mut day_keys: Option<u32> = None;
    while day <= finished {
        let keys_n = match day_keys {
            Some(n) => n,
            None => {
                let n = match ov.get(&key(0x0922, &[&day.to_be_bytes()])) {
                    Some(v) => Rd::val(&v).and_then(|mut r| r.u32()).ok_or_else(|| Unsupported("AttestDay not decodable".into()))?,
                    None => 0,
                };
                day_keys = Some(n);
                n
            }
        };
        let (ru, written) = unit(keys_n, i, i == 0 || out.units == 0);
        if out.units > 0 && (out.work.checked_add(ru).is_none_or(|w| w > room) || out.units >= max_units) {
            break;
        }
        if keys_n == 0 {
            if i != 0 {
                return gap("MarkClean part-way through a day with no AttestDay (official invariant)");
            }
            day += 1;
            day_keys = None;
        } else {
            if i >= keys_n {
                return gap("MarkClean past its day's marks (official invariant)");
            }
            let index = keys_n - 1 - i;
            let at = key(0x0923, &[&day.to_be_bytes(), &index.to_be_bytes()]);
            let kid = ov.get(&at).and_then(|v| v.get(4..36).map(|b| b.to_vec())).ok_or_else(|| Unsupported("a mark list with a gap (official invariant)".into()))?;
            let ka = key(0x0924, &[&day.to_be_bytes(), &kid]);
            if ov.get(&ka).is_none() {
                return gap("a listed mark with no KeyAttest (official invariant)");
            }
            ov.del(at);
            ov.del(ka);
            if index == 0 {
                ov.del(key(0x0922, &[&day.to_be_bytes()]));
                day += 1;
                i = 0;
                day_keys = None;
            } else {
                i += 1;
            }
        }
        out.work += ru;
        out.units += 1;
        out.records += written;
    }
    ov.put(mk, W::rec(0x0928).u32(day).u32(i).done());
    Ok(out)
}

/// The head clean-up's most units in one block (`CLEAN_UNITS_MAX`).
pub const HEAD_CLEAN_UNITS_MAX: u32 = 16;

/// `eth::head::clean` (rule 13): EthClean (0e10) lists (number u64, round u32) pairs; a pair is dead when its number is at or below the committed head's (EthInput 0e05 `head.number`) or its round (a day) ended
/// (`round < time / 86,400,000`). The first dead pair, in list order, is cleaned a root at a time from its index's end (EthRootAt 0e0f and the EthTally 0e0d it names), then its end (EthRound 0e0e, and the pair
/// off the list); then the next dead pair. A unit runs when it is the step's first in the block, or while fewer than `max_units` have run and the work so far plus a unit and the stop write fits `budget`
/// (the room is checked before a pair's EthRound is read). The first unit also pays the step's reads (2 x read). EthRound's `roots` is counted down in memory and written once, when the step stops with a pair
/// part cleaned. With no EthClean it reads nothing; with no dead pair it reads EthClean and EthInput and writes nothing.
pub fn eth_head_clean(ov: &mut Ov, time_ms: u64, budget: u64, max_units: u32) -> Result<Cleaned, Unsupported> {
    const UNIT: u64 = 2 * (READ + WRITE);
    let mut out = Cleaned::default();
    let ck = key(0x0e10, &[]);
    let Some(cv) = ov.get(&ck) else { return Ok(out) };
    let head = ov.get(&key(0x0e05, &[&[0]])).filter(|v| v.len() >= 20).map(|v| crate::predict_sys::u64at(&v, 12)).ok_or_else(|| Unsupported("EthClean with no EthInput (official: `get` of an absent record)".into()))?;
    let day = (time_ms / 86_400_000).min(u32::MAX as u64) as u32;
    let mut pairs: Vec<(u64, u32)> = {
        let mut r = Rd::val(&cv).ok_or_else(|| Unsupported("EthClean not decodable".into()))?;
        let n = r.u32().ok_or_else(|| Unsupported("EthClean not decodable".into()))?;
        (0..n).map(|_| Some((r.u64()?, r.u32()?))).collect::<Option<_>>().ok_or_else(|| Unsupported("EthClean not decodable".into()))?
    };
    let mut changed = false;
    let room = |out: &Cleaned| out.units == 0 || (out.units < max_units && out.work.saturating_add(UNIT).saturating_add(WRITE) <= budget);
    'pairs: while let Some(at) = pairs.iter().position(|p| p.0 <= head || p.1 < day) {
        if !room(&out) {
            break;
        }
        let (number, round) = pairs[at];
        let rk = key(0x0e0e, &[&number.to_be_bytes(), &round.to_be_bytes()]);
        let mut rv = ov.get(&rk).ok_or_else(|| Unsupported("EthClean names a pair with no EthRound (official: `get` of an absent record)".into()))?;
        let mut roots = Rd::val(&rv).and_then(|mut r| r.u32()).ok_or_else(|| Unsupported("EthRound not decodable".into()))?;
        let mut touched = false;
        loop {
            if !room(&out) {
                if touched {
                    rv[4..8].copy_from_slice(&roots.to_be_bytes());
                    ov.put(rk, rv);
                    out.work += WRITE;
                }
                break 'pairs;
            }
            let first = out.units == 0;
            out.units += 1;
            out.work += UNIT;
            if first {
                out.work += 2 * READ;
            }
            if roots == 0 {
                ov.del(rk);
                pairs.remove(at);
                changed = true;
                break;
            }
            let i = roots - 1;
            let ak = key(0x0e0f, &[&number.to_be_bytes(), &round.to_be_bytes(), &i.to_be_bytes()]);
            let root = ov.get(&ak).and_then(|v| v.get(4..36).map(|b| b.to_vec())).ok_or_else(|| Unsupported("EthRootAt missing (official: `get` of an absent record)".into()))?;
            ov.del(key(0x0e0d, &[&number.to_be_bytes(), &round.to_be_bytes(), &root]));
            ov.del(ak);
            roots = i;
            touched = true;
        }
    }
    if changed {
        if pairs.is_empty() {
            ov.del(ck);
        } else {
            let mut w = W::rec(0x0e10).u32(pairs.len() as u32);
            for (n, r) in &pairs {
                w = w.u64(*n).u32(*r);
            }
            ov.put(ck, w.done());
        }
    }
    Ok(out)
}

// -------------------------------------------------------------------------------------------------------------------------------------------------------------- rule 19: the AI live clock
/// `halt_clock::Clock` (record 0x1243, "synthetic ordinary rehearsal only": it exists only where the rule set is `joint_19`): the halted time so far and the gaps (end, width), newest last.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Clock {
    pub halted: u64,
    pub gaps: Vec<(u64, u64)>,
}
const KEEP: u64 = 31 * 86_400_000;
fn bad<T>() -> Result<T, Unsupported> {
    gap("inconsistent AI live clock (official `BAD` invariant)")
}
impl Clock {
    /// `Clock::read`: an absent record is the zero clock; the checks of the official reader (halted not past `now`, gaps ordered and inside it).
    pub fn read(ov: &Ov, now: u64) -> Result<Clock, Unsupported> {
        let Some(v) = ov.get(&key(0x1243, &[])) else { return Ok(Clock::default()) };
        let mut r = Rd::val(&v).ok_or_else(|| Unsupported("HaltClock not decodable".into()))?;
        let halted = r.u64().ok_or_else(|| Unsupported("HaltClock not decodable".into()))?;
        let n = r.u32().ok_or_else(|| Unsupported("HaltClock not decodable".into()))?;
        let mut clock = Clock { halted, gaps: vec![] };
        if clock.halted > now || (clock.halted == 0) != (n == 0) {
            return bad();
        }
        let (mut last, mut sum) = (0u64, 0u64);
        for _ in 0..n {
            let (Some(end), Some(width)) = (r.u64(), r.u64()) else { return gap("HaltClock not decodable") };
            if width == 0 || end > now || end.checked_sub(width).is_none_or(|s| s <= last) {
                return bad();
            }
            last = end;
            sum = sum.checked_add(width).ok_or_else(|| Unsupported("HaltClock overflow".into()))?;
            clock.gaps.push((end, width));
        }
        if sum > clock.halted {
            return bad();
        }
        if let Some((end, len)) = clock.gaps.first() {
            if clock.halted - sum > end - len {
                return bad();
            }
        }
        Ok(clock)
    }
    /// `Clock::live`: `at` minus the halted time before it (a gap partly after `at` counts only its part before `at`).
    pub fn live(&self, at: u64) -> Result<u64, Unsupported> {
        let mut h = self.halted;
        for &(end, len) in &self.gaps {
            h = match h.checked_sub(end.saturating_sub(at).min(len)) {
                Some(x) => x,
                None => return bad(),
            };
        }
        match at.checked_sub(h) {
            Some(x) => Ok(x),
            None => bad(),
        }
    }
    fn append(&mut self, at: u64, len: u64) -> Result<(), Unsupported> {
        if len == 0 || self.gaps.last().is_some_and(|g| at.saturating_sub(len) <= g.0) {
            return bad();
        }
        self.halted = match self.halted.checked_add(len) {
            Some(x) => x,
            None => return bad(),
        };
        self.gaps.push((at, len));
        let Some(live) = at.checked_sub(self.halted) else { return bad() };
        loop {
            let Some(age) = live.checked_sub(self.live(self.gaps[0].0)?) else { return bad() };
            if age < KEEP {
                break;
            }
            self.gaps.remove(0);
        }
        if self.gaps.len() > 32 {
            let first = self.gaps.remove(0);
            self.gaps[0].1 = match self.gaps[0].1.checked_add(first.1) {
                Some(x) => x,
                None => return bad(),
            };
        }
        Ok(())
    }
    fn save(&self, ov: &mut Ov) {
        let mut w = W::rec(0x1243).u64(self.halted).u32(self.gaps.len() as u32);
        for (e, l) in &self.gaps {
            w = w.u64(*e).u64(*l);
        }
        ov.put(key(0x1243, &[]), w.done());
    }
}

/// `halt_clock::decide` (after MERGE_WORK, before the scans), only where the rule set is `joint_19` (`joint`): when the block's start is `gap_min_ms` or more after the end of its parent's slot, the gap is
/// appended to the clock. `parent_start_next_ms` is the start of slot `parent_slot + 1`, `time_ms` the block's slot start. A block whose parent's rule set was not joint_19 appends nothing.
pub fn halt_decide(ov: &mut Ov, joint: bool, parent_joint: bool, parent_start_next_ms: u64, time_ms: u64, gap_min_ms: u64) -> Result<(), Unsupported> {
    if !joint {
        return Ok(());
    }
    if !parent_joint {
        return Ok(());
    }
    let Some(g) = time_ms.checked_sub(parent_start_next_ms) else { return bad() };
    if g >= gap_min_ms {
        let mut clock = Clock::read(ov, parent_start_next_ms)?;
        clock.append(time_ms, g)?;
        clock.save(ov);
    }
    Ok(())
}

// ------------------------------------------------------------------------------------------------------------------------------------------------------------- rule 17: the champion pass
/// `chain_tx::work::champions::PASS_UNIT`: a champion's unit in the daily pass, 13,100 RU (its ChampionAt entry, the Champion and the REP total present, cap(c) and 1,000 of compute).
pub const PASS_UNIT: u64 = 13_100;
/// `chain_tx::champions::UNFREEZE_WAIT_MS`.
pub const UNFREEZE_WAIT_MS: u64 = 7 * 86_400_000;

/// `Freeze::step` (`chain-tx/src/champions.rs`): the freeze after the rule runs at `t_ms` on a score that is `negative` or not. 1. below 0 and not frozen at `t_ms`: frozen since `t_ms` (at least 1), no clear
/// time; 2. below 0 and frozen: the clear time goes back to 0; 3. 0 or above, frozen, no clear time: it clears at `t_ms` + 7 days; else unchanged. Frozen at `t`: `frozenSinceMs` not 0 and (`clearAtMs` 0 or `t` before it).
pub fn freeze_step(frozen_since_ms: u64, clear_at_ms: u64, negative: bool, t_ms: u64) -> (u64, u64) {
    let frozen = frozen_since_ms != 0 && (clear_at_ms == 0 || t_ms < clear_at_ms);
    match (negative, frozen) {
        (true, false) => (t_ms.max(1), 0),
        (true, true) => (frozen_since_ms, 0),
        (false, true) if clear_at_ms == 0 => (frozen_since_ms, t_ms.saturating_add(UNFREEZE_WAIT_MS)),
        _ => (frozen_since_ms, clear_at_ms),
    }
}

/// `chain_tx::champions::score_negative`: REP + TDH below 0 (a TDH past i128 can not make it negative).
pub fn score_negative(rep: i128, tdh: u128) -> bool {
    match i128::try_from(tdh) {
        Ok(t) => rep.saturating_add(t) < 0,
        Err(_) => false,
    }
}

const CHAMPION_LEN: usize = 121;
const FROZEN_AT: usize = 105;
const CLEAR_AT: usize = 113;

/// `champions::run_rule`: champion `c`'s freeze at `t_ms` on its live score (`live` = REP total and capped TDH on the current TDH day, `levels::inputs_now`); writes the Champion (0x1401: founder 32, charterHash 32,
/// dailyOutCap 16, outDay 4, outToday 16, paused 1, frozenSinceMs 8, clearAtMs 8) only when the freeze moves. Nothing for an id with no Champion.
pub fn champion_run_rule(ov: &mut Ov, c: &[u8; 32], t_ms: u64, live: &dyn Fn(&Ov, &[u8; 32]) -> Result<(i128, u128), Unsupported>) -> Result<bool, Unsupported> {
    let k = key(0x1401, &[c]);
    let Some(mut v) = ov.get(&k) else { return Ok(false) };
    if v.len() != CHAMPION_LEN {
        return gap("Champion record not decodable");
    }
    let (rep, tdh) = live(ov, c)?;
    let (fs, ca) = (u64::from_be_bytes(v[FROZEN_AT..FROZEN_AT + 8].try_into().unwrap()), u64::from_be_bytes(v[CLEAR_AT..CLEAR_AT + 8].try_into().unwrap()));
    let (nfs, nca) = freeze_step(fs, ca, score_negative(rep, tdh), t_ms);
    if (nfs, nca) == (fs, ca) {
        return Ok(false);
    }
    v[FROZEN_AT..FROZEN_AT + 8].copy_from_slice(&nfs.to_be_bytes());
    v[CLEAR_AT..CLEAR_AT + 8].copy_from_slice(&nca.to_be_bytes());
    ov.put(k, v);
    Ok(true)
}

/// `champions::scan`, the daily champion pass (system work after the rating scan, rule 17) within `budget` at the block time `t_ms`. `applied` is `Meta.tdhCycleCurrent`, `rating_finished` the RatingScan's
/// `finishedDay` (`None` when the record is absent: 5.6 starts its scan only while the record exists, so no scan to wait for). With no pass under way (`scanDay` 0), the pass of day D starts at no cost once D is past
/// `finishedDay` and the rating scan has finished D: `scanDay` D, `next` the count. Each unit takes the champion at `ChampionAt[next - 1]` (0x1425) and runs the freeze rule; at `next` 0 the pass ends (`finishedDay` D,
/// `scanDay` 0). The first unit always runs. ChampionScan (0x1426: count, scanDay, next, finishedDay, 4 x u32) is written once, when it changed. Nothing before the first champion makes ChampionScan: an absent record
/// reads nothing and costs nothing. Returns its work.
pub fn champion_scan(
    ov: &mut Ov,
    budget: u64,
    t_ms: u64,
    applied: u32,
    rating_finished: Option<u32>,
    live: &dyn Fn(&Ov, &[u8; 32]) -> Result<(i128, u128), Unsupported>,
) -> Result<u64, Unsupported> {
    let k = key(0x1426, &[]);
    let Some(v) = ov.get(&k) else { return Ok(0) };
    let mut r = Rd::val(&v).ok_or_else(|| Unsupported("ChampionScan not decodable".into()))?;
    let (Some(count), Some(mut scan_day), Some(mut next), Some(mut finished)) = (r.u32(), r.u32(), r.u32(), r.u32()) else { return gap("ChampionScan not decodable") };
    let before = (count, scan_day, next, finished);
    if scan_day == 0 {
        let rated = rating_finished.is_none_or(|f| f >= applied);
        if applied > finished && rated {
            scan_day = applied;
            next = count;
        }
    }
    let mut used = 0u64;
    while scan_day != 0 && next > 0 && (used == 0 || used.saturating_add(PASS_UNIT) <= budget) {
        let at = ov.get(&key(0x1425, &[&(next - 1).to_be_bytes()])).and_then(|v| v.get(4..36).map(|b| <[u8; 32]>::try_from(b).unwrap())).ok_or_else(|| Unsupported("a ChampionAt below count is missing (official invariant)".into()))?;
        next -= 1;
        champion_run_rule(ov, &at, t_ms, live)?;
        if next == 0 {
            finished = scan_day;
            scan_day = 0;
        }
        used = used.saturating_add(PASS_UNIT);
    }
    if (count, scan_day, next, finished) != before {
        ov.put(k, W::rec(0x1426).u32(count).u32(scan_day).u32(next).u32(finished).done());
    }
    Ok(used)
}

// -------------------------------------------------------------------------------------------------------------------------------------------------- commitment slots and what is not coded yet
/// `eth::head::input_root` (rule 13, commitment slot 11): `H("6529.EthInput.v2", headLeaf, uint64 seq, ethItemAcc, uint64 eventTotal)`, `headLeaf = H("6529.EthHead.v1", number, hash, stateRoot, receiptsRoot,
/// timestamp)` (numbers as 32-byte words); zero while EthInput is absent. `item_acc` is `ethItemAcc`'s root, the ROOT of the item leaf of every committed head: a list kept beside the state, which a state
/// snapshot does not hold, so a caller without it must stop (`guard_uncoded`), not pass a guess. Formula from `chain-tx/src/eth_input.rs`; no real EthInput exists in any state we hold, so it is not compared with a header.
pub fn eth_input_root(input: Option<&[u8]>, item_acc: &[u8; 32]) -> Result<[u8; 32], Unsupported> {
    use crate::hash::{k as kk, t as tt, u as uu};
    let Some(v) = input else { return Ok([0; 32]) };
    if v.len() != 4 + 8 + 112 + 8 + 8 {
        return gap("EthInput not decodable");
    }
    let seq = u64::from_be_bytes(v[4..12].try_into().unwrap());
    let h = &v[12..124];
    let number = u64::from_be_bytes(h[..8].try_into().unwrap());
    let timestamp = u64::from_be_bytes(h[104..112].try_into().unwrap());
    let head_leaf = kk(&[&tt("6529.EthHead.v1"), &uu(number), &h[8..40], &h[40..72], &h[72..104], &uu(timestamp)]);
    let total = u64::from_be_bytes(v[124..132].try_into().unwrap());
    Ok(kk(&[&tt("6529.EthInput.v2"), &head_leaf, &uu(seq), item_acc, &uu(total)]))
}

/// What a block of rule `rule` holds that this executor does not code yet, by the families that exist: a block-end step whose own family is present stops with the step's name, so nothing is skipped
/// silently and no root is committed with a slot left at zero. Each row is (first rule, family, step). Families are those of `data/rule19-state-families.json`.
///
/// OutboxState (0f03) and BridgeState (1605) are NOT rows: the outbox's list is carried beside the state (`outbox_root`), and what an entry or the bridge schedules is a queue item (OUTBOX_END, hashlock ends)
/// in the EXPIRY queue, whose run (`expiry::run_item`) stops with a named gap on any due item of a kind it does not model. So these families stop a block only when an item is due, not by being present.
pub const UNCODED: &[(u32, u16, &str)] = &[
    (19, 0x0b10, "StandingPay: the standing seed (step 3) and the payments queue (standing close / purge) are not run"),
    (19, 0x1217, "PaymentRetireHead: `ai_payments::legacy` (payment migration, step 21) is not run"),
    (19, 0x1801, "Pool: pool clearing (stage 5b) and the pools queue are not run"),
    (19, 0x1803, "Swap: pool clearing (stage 5b) is not run"),
];

/// `UNCODED` against the overlay, plus the AI queues: queue 2 (`halt_clock::deadlines`) and queue 16 (`halt_clock::reclaim`) with items pending, and `HaltClock` itself (0x1243), whose gaps `decide` appends only
/// under `joint_19`, a rule flag the executor does not know. The first hit is returned as `Unsupported`.
pub fn guard_uncoded(ov: &Ov, rule: u32) -> Result<(), Unsupported> {
    // teacher-forced differential (src/teacher.rs): EXEC_TEACHER_SKIP_UNCODED=1 lets the block run past a guarded step, listing the steps it did not run in `SKIPPED_UNCODED`, so the
    // rest of the block is still compared with the official write set (the skipped step's rows then show as `only-official`). Never set by a normal run.
    let skip = std::env::var_os("EXEC_TEACHER_SKIP_UNCODED").is_some();
    let note = |s: String| SKIPPED_UNCODED.lock().unwrap().push(s);
    // the commitment words, not a block-end step: ethInputRoot (slot 11) needs `ethItemAcc`, a list kept beside the state. A caller that carries it (`execute`: `set_beside_carried`) goes on; a
    // caller that does not (the light checker, a bare `predict_tx`) stops here, as no root may be committed with a slot left at zero. A teacher-forced run (EXEC_TEACHER) compares write sets, never roots.
    if rule >= 13 && ov.get(&eth::input_key()).is_some() && !beside_carried() && std::env::var_os("EXEC_TEACHER").is_none() {
        return gap("rule 13 block-end: EthInput: ethInputRoot (commitment slot 11) needs ethItemAcc, a list kept beside the state, which this caller does not carry (`execute` does; the Ethereum input's rows themselves are run: block_end::eth) [family 0x0e05 is present]");
    }
    for (first, fam, what) in UNCODED {
        if rule >= *first && !ov.scan(&fam.to_be_bytes()).is_empty() {
            if skip {
                note(format!("rule {first} {}", what.split(':').next().unwrap_or(what)));
                continue;
            }
            return gap(format!("rule {first} block-end: {what} [family {fam:#06x} is present]"));
        }
    }
    // rule 20: freeze notices (official `handlers/champion_governance/notices.rs`) move an old queue-3 head aside and run due items; with queue 3 empty they write nothing
    if rule >= 20 && queue::head(ov, queue::CHAMPION)?.pending > 0 {
        return gap("rule 20 block-end: queue 3 (champion freeze notices) has items pending; the notice step is not coded");
    }
    if rule >= 19 {
        if ov.get(&key(0x1243, &[])).is_some() {
            if skip {
                note("rule 19 HaltClock".into());
            } else {
                return gap("rule 19 block-end: HaltClock is present: `halt_clock::decide` runs only under `joint_19`, which is not modelled");
            }
        }
        for q in [queue::AI_DECIDING, queue::AI_RECLAIM] {
            if queue::head(ov, q)?.pending > 0 {
                if skip {
                    note(format!("rule 19 queue {q} pending"));
                    continue;
                }
                return gap(format!("rule 19 block-end: queue {q} (AI deciding / reclaim: `halt_clock::deadlines`, `reclaim`) has items pending; their handlers (`ai_payments`, `ai_channels`) are op handlers"));
            }
        }
    }
    Ok(())
}

/// `ethItemAcc`'s leaves of the blocks predicted since the last drain (`execute` pushes them onto its list kept beside the state).
pub static ETH_LEAVES: std::sync::Mutex<Vec<[u8; 32]>> = std::sync::Mutex::new(Vec::new());

/// Set by a caller that keeps `ethItemAcc` and the outbox's list beside the state and forms slots 11 and 15 from them (`execute`): `guard_uncoded` then lets rule 13's EthInput through.
static BESIDE_CARRIED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
pub fn set_beside_carried(on: bool) {
    BESIDE_CARRIED.store(on, std::sync::atomic::Ordering::Relaxed);
}
pub fn beside_carried() -> bool {
    BESIDE_CARRIED.load(std::sync::atomic::Ordering::Relaxed)
}

/// The class tags of the two lists kept beside the state (`chain_tx::eth_input::ITEM_ACC_CLASS`, `chain_tx::outbox::ROOT_CLASS`).
pub const ETH_ITEM_ACC_CLASS: &str = "6529.EthItemAcc.v1";
pub const OUTBOX_ROOT_CLASS: &str = "6529.OutboxRoot.v2";

/// `ethItemAcc`'s root (`ListAcc::root` of the item frontier): an empty list is `H(tag, 0, 32 zero bytes)`.
pub fn eth_item_acc_root(acc: &crate::beside::ListAcc) -> [u8; 32] {
    crate::state::listacc_root(ETH_ITEM_ACC_CLASS, acc.count, &acc.peaks)
}

/// `outbox::catch_up` + `outbox::root_of` (commitment slot 15, rule 18 on): the outbox's list takes each entry's `entryId` (OutboxEntry 0f01, field 13: bytes 215..247 of the value, after the 4-byte schema)
/// from its own length up to `OutboxState.count` (0f03, a u64 after the schema), in index order; the root is 32 zero bytes while the list is empty. An entry that is gone below the count is the official
/// invariant `an entry appended in this block is gone`. Before rule 18 nothing is read and the slot is zero.
pub fn outbox_root(get: &dyn Fn(&[u8]) -> Option<Vec<u8>>, rule: u32, acc: &mut crate::beside::ListAcc) -> Result<[u8; 32], Unsupported> {
    if rule < 18 {
        return Ok([0; 32]);
    }
    let n = match get(&key(0x0f03, &[])) {
        None => 0,
        Some(v) if v.len() >= 12 => u64::from_be_bytes(v[4..12].try_into().unwrap()),
        Some(_) => return gap("OutboxState not decodable"),
    };
    while acc.count < n {
        let v = get(&key(0x0f01, &[&acc.count.to_be_bytes()])).ok_or_else(|| Unsupported("an outbox entry appended in this block is gone (official invariant)".into()))?;
        let id: [u8; 32] = v.get(215..247).and_then(|b| b.try_into().ok()).ok_or_else(|| Unsupported("OutboxEntry not decodable".into()))?;
        acc.push(id);
    }
    Ok(if acc.count == 0 { [0; 32] } else { crate::state::listacc_root(OUTBOX_ROOT_CLASS, acc.count, &acc.peaks) })
}

/// Slots 11 and 15 of the commitment after a block: (`ethInputRoot`, `outboxRoot`) from the state after it and the two lists beside it.
pub fn commitment_slots(get: &dyn Fn(&[u8]) -> Option<Vec<u8>>, rule: u32, eth_items: &crate::beside::ListAcc, outbox: &mut crate::beside::ListAcc) -> Result<([u8; 32], [u8; 32]), Unsupported> {
    let eth = if rule >= 13 { eth_input_root(get(&eth::input_key()).as_deref(), &eth_item_acc_root(eth_items))? } else { [0; 32] };
    Ok((eth, outbox_root(get, rule, outbox)?))
}

/// Steps `guard_uncoded` ran past under EXEC_TEACHER_SKIP_UNCODED (drained per block by `execute`).
pub static SKIPPED_UNCODED: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

#[cfg(test)]
mod tests;
