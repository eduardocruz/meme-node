//! Model of the on-chain work queue (state families 1101 Queue, 1102 QueueItem, 1104 QueueBucket) and the staged-evidence bookkeeping
//! (0c1d, 0c1e, 0c1f, 0c20): port of spec `workqueue.py` ([BIN] from `chain_state::queue::{add,run,..}`, `chain_exec::items::run_item`,
//! `consensus::staged::{append,expire,..}`; never observed on chain). Also `claim_credits` (`chain_econ::delivery::claim_credits`
//! 0x102b4cd00, spec `tools/claim_credits.py`) and the `opt bytesN` state encoding. Doc: STATE-FAMILIES-DECODED.md, OPS-HANDLERS-4xx-9xx 14.
use std::collections::BTreeMap;

pub const DAY_MS: u64 = 86_400_000;
/// `Prices::of(rules)` +0xe8, +0xf0, +0xf8: 20,000 / 5,000 / 5,000 for rules 1..5 (this is the table `cost` uses).
const PRICE_E8: u64 = 20_000;
const PRICE_F0: u64 = 5_000;
const PRICE_F8: u64 = 5_000;
/// Rule 6+ (spec V92): 75,300 / 8,700 / 5,000; the poll-close item 0xf37 costs 14,800.
const PRICE6_E8: u64 = 75_300;
const PRICE6_F0: u64 = 8_700;
const PRICE6_F8: u64 = 5_000;
pub const STAGED_TTL: u64 = 1024;
pub const STAGED_PER_BLOCK: usize = 48;

/// UTC day number of a time in ms (the binary computes `(ms >> 10) / 84375`).
pub fn bucket_of(ms: u64) -> u64 { (ms >> 10) / 84375 }

/// Work charged by `queue::run` per item.
pub fn cost(kind: u16, data: &[u8]) -> u64 {
    match kind {
        0xf31 | 0xf33 => PRICE_E8,
        0xf32 => PRICE_F0,
        0xf3e => data.first().map_or(5000, |n| 5000 + 3000 * *n as u64),
        0xf3f => 165_000,
        _ => PRICE_F8,
    }
}

/// `cost` at a rule version: the rule-6+ table (75,300 / 8,700 / 5,000, 0xf37 = 14,800) from rule 6, the old one below.
pub fn cost_at(rule: u32, kind: u16, data: &[u8]) -> u64 {
    if rule < 6 { return cost(kind, data); }
    match kind {
        0xf31 | 0xf33 => PRICE6_E8,
        0xf32 => PRICE6_F0,
        0xf37 => 14_800,
        0xf3e | 0xf3f => cost(kind, data),
        _ => PRICE6_F8,
    }
}

#[derive(Clone, Debug)]
pub struct Item { pub kind: u16, pub due: u64, pub data: Vec<u8> }

/// One queue (queueId 1 is the only one used). `head` = (headBucket, headSeq, pending).
#[derive(Default)]
pub struct Queue { /// rule version whose price table `run` uses (0 / 1..5 = the old table)
    pub rule: u32, pub head: (u64, u64, u64), count: BTreeMap<u64, u64>, items: BTreeMap<u64, Vec<Item>> }
impl Queue {
    pub fn new() -> Queue { Queue::default() }
    /// `queue::add`: an empty queue restarts at today's bucket; a past due time lands in the head bucket. Returns (bucket, seq).
    pub fn add(&mut self, now_ms: u64, kind: u16, due_ms: u64, data: &[u8]) -> (u64, u64) {
        let (mut hb, mut hs, pend) = self.head;
        if pend == 0 { hb = bucket_of(now_ms); hs = 0; }
        let b = hb.max(bucket_of(due_ms));
        let c = self.count.entry(b).or_insert(0);
        let seq = *c;
        *c += 1;
        self.items.entry(b).or_default().push(Item { kind, due: due_ms, data: data.to_vec() });
        self.head = (hb, hs, pend + 1);
        (b, seq)
    }
    /// `queue::run`: a bucket is touched only once its whole UTC day has ended; the first item of a call is always taken, later ones only
    /// while the summed cost <= work_left. Returns ([(bucket, seq, kind)], spent).
    pub fn run(&mut self, now_ms: u64, max_items: usize, work_left: u64) -> (Vec<(u64, u64, u16)>, u64) {
        let (mut done, mut spent) = (vec![], 0u64);
        while done.len() < max_items {
            let (hb, hs, mut pend) = self.head;
            if pend == 0 { break; }
            if (hb + 1) * DAY_MS > now_ms { break; }
            if hs >= self.count.get(&hb).copied().unwrap_or(0) {
                self.count.insert(hb, 0);
                self.items.remove(&hb);
                let mut c = hb + 2;
                loop {
                    if c * DAY_MS > now_ms { self.head = (c - 1, 0, pend); break; }
                    if self.count.get(&(c - 1)).copied().unwrap_or(0) != 0 { self.head = (c - 1, 0, pend); break; }
                    self.count.insert(c - 1, 0);
                    c += 1;
                }
                if self.head.0 * DAY_MS + DAY_MS > now_ms { break; }
                continue;
            }
            let it = self.items[&hb][hs as usize].clone();
            let c = cost_at(self.rule, it.kind, &it.data);
            if !done.is_empty() && spent + c > work_left { break; }
            spent += c;
            done.push((hb, hs, it.kind));
            pend -= 1;
            if pend == 0 {
                self.count.insert(hb, 0);
                self.items.remove(&hb);
                self.head = (0, 0, 0);
            } else {
                self.head = (hb, hs + 1, pend);
            }
        }
        (done, spent)
    }
}

/// `staged::foreign_key` / `staged::part`: the record is visible only while max(now - slot, 0) < 1024.
pub fn staged_visible(now_slot: u64, put_slot: u64) -> bool { now_slot.saturating_sub(put_slot) < STAGED_TTL }

/// `staged::expire`: entries[seq] = (what, id, slot); `rec_slot[(what, id)]` = the slot stored in the 0c1d / 0c1e record. Returns
/// ([(seq, what, id, record deleted)], new oldest). The record is deleted only when its stored slot equals the staged slot.
pub fn staged_expire(entries: &BTreeMap<u64, (u8, [u8; 32], u64)>, oldest: u64, next: u64, now_slot: u64, rec_slot: &BTreeMap<(u8, [u8; 32]), u64>) -> Result<(Vec<(u64, u8, [u8; 32], bool)>, u64), &'static str> {
    let (mut removed, mut i, mut n) = (vec![], oldest, 0usize);
    while i < next && n < STAGED_PER_BLOCK {
        let (what, id, slot) = *entries.get(&i).ok_or("missing staged entry")?;
        if now_slot.saturating_sub(slot) < STAGED_TTL { break; }
        if what != 1 && what != 2 { return Err("unknown staged kind"); }
        removed.push((i, what, id, rec_slot.get(&(what, id)) == Some(&slot)));
        i += 1;
        n += 1;
    }
    Ok((removed, i))
}

// ------------------------------------------------------------------ claim_credits
#[derive(Debug, PartialEq)]
pub enum ClaimErr { Internal(u16), Panic(&'static str) }

fn split_by_bps(amount: u128, recs: &[(u16, u16)]) -> Result<Vec<u128>, ClaimErr> {
    if recs.iter().map(|r| r.1 as u32).sum::<u32>() != 10_000 { return Err(ClaimErr::Internal(0x16)); }
    let mul = |b: u16| amount.checked_mul(b as u128).ok_or(ClaimErr::Panic("u128 overflow"));
    let mut fl: Vec<u128> = recs.iter().map(|r| mul(r.1).map(|x| x / 10_000)).collect::<Result<_, _>>()?;
    let left = amount - fl.iter().sum::<u128>();
    let mut order: Vec<usize> = (0..recs.len()).collect();
    let rem: Vec<u128> = recs.iter().map(|r| mul(r.1).map(|x| x % 10_000)).collect::<Result<_, _>>()?;
    order.sort_by(|a, b| rem[*b].cmp(&rem[*a]).then(a.cmp(b)));
    for i in order.into_iter().take(left as usize) { fl[i] += 1; }
    Ok(fl)
}

/// `claim_credits(amount, recipients, left, limit, minimum, route_of)`: recipients are (kind, bps); kind 1 = principal (expanded one level
/// through `route_of(index)`), anything else is an address leg.
pub fn claim_credits(amount: u128, recs: &[(u16, u16)], mut left: u16, limit: u16, minimum: u128, route_of: &dyn Fn(usize) -> Option<Vec<(u16, u16)>>) -> Result<u32, ClaimErr> {
    if amount == 0 || recs.is_empty() { return Ok(0); }
    let legs = split_by_bps(amount, recs)?;
    let mut total: u32 = 0;
    for (i, (a, (kind, _))) in legs.iter().zip(recs).enumerate() {
        if minimum >= *a { continue; }
        let c: u32 = if *kind != 1 { 1 } else {
            match route_of(i).filter(|n| !n.is_empty()) {
                Some(nested) => {
                    let n = split_by_bps(*a, &nested)?.iter().filter(|x| **x > minimum).count() as u32;
                    if n != 0 && left as u32 >= n { n } else { 1 }
                }
                None => 1,
            }
        };
        total = total.checked_add(c).ok_or(ClaimErr::Panic("u32"))?;
        if (left as u32) < c { return Err(ClaimErr::Panic("u16 left")); }
        left -= c as u16;
        if total > limit as u32 { break; }
    }
    Ok(total)
}

/// `Registry::encode` of an `opt bytesN` (type code 9): the inner value, all-zero = a single 00 byte, else 01 || inner.
pub fn opt_bytes_encode(v: &[u8]) -> Vec<u8> {
    if v.iter().all(|b| *b == 0) { vec![0] } else { let mut o = vec![1]; o.extend_from_slice(v); o }
}
