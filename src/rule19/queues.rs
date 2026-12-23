//! The four end-of-block queues of rules 14..19 and the run loop (spec BLOCK-END-RULE19 section 3).
//!
//! Pinned by the spec: queue ids, bucket sizes, the bucket of an item, the "head bucket is over" test, the per-run item caps, the first-item-always-runs
//! rule and the budget stop. **Not pinned (open questions, `docs/EXECUTOR.md`)**: how `seq` is assigned, and how `headBucket`/`headSeq` move when a bucket
//! empties. The in-memory store below makes a documented choice for both so the run loop can be tested; it is not claimed to equal the chain's store.
use crate::hash::B32;
use std::collections::BTreeMap;

/// Queue ids (family 0x1101 key).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum QueueId {
    /// Wall time; most item kinds.
    Expiry = 1,
    /// AI deciding: live time, hourly buckets (rule 19).
    AiDeciding = 2,
    /// Market ORDER_END (rule 14).
    Market = 4,
    /// AI reclaim: live time (rule 19).
    AiReclaim = 16,
}

/// Which clock a queue reads: wall block time, or live time = block time minus the halted gaps of 0x1243 HaltClock (`Clock::live`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Clock {
    Wall,
    Live,
}

pub const ALL: [QueueId; 4] = [QueueId::Expiry, QueueId::AiDeciding, QueueId::Market, QueueId::AiReclaim];

/// `systemChunkItems` (rule key 0x0802), unchanged since rule 1.
pub const SYSTEM_CHUNK_ITEMS: u64 = 1_024;
/// `reclaimItemsMax` of rule 19 (queue 16).
pub const RECLAIM_ITEMS_MAX: u64 = 41;
pub const DAY_MS: u64 = 86_400_000;
pub const HOUR_MS: u64 = 3_600_000;

impl QueueId {
    pub fn from_u8(n: u8) -> Option<Self> {
        ALL.into_iter().find(|q| *q as u8 == n)
    }
    pub fn bucket_ms(self) -> u64 {
        if self == QueueId::AiDeciding { HOUR_MS } else { DAY_MS }
    }
    pub fn clock(self) -> Clock {
        match self {
            QueueId::AiDeciding | QueueId::AiReclaim => Clock::Live,
            _ => Clock::Wall,
        }
    }
    /// Item cap of one run: `systemChunkItems` for queues 1 and 4, `reclaimItemsMax` for queue 16.
    /// Queue 2 is run by `halt_clock::deadlines` under a RU room only (600,000 RU); the spec gives no item cap: `None` (open question).
    pub fn max_items(self, system_chunk_items: u64, reclaim_items_max: u64) -> Option<u64> {
        match self {
            QueueId::Expiry | QueueId::Market => Some(system_chunk_items),
            QueueId::AiReclaim => Some(reclaim_items_max),
            QueueId::AiDeciding => None,
        }
    }
}

/// An item's bucket: `max(floor(dueTime / bucketMs), headBucket)`.
pub fn bucket_of(q: QueueId, due_time: u64, head_bucket: u64) -> u64 {
    (due_time / q.bucket_ms()).max(head_bucket)
}

/// A run takes the head item only when `(headBucket + 1) x bucketMs <= time` (the bucket is over).
pub fn bucket_over(q: QueueId, head_bucket: u64, time: u64) -> bool {
    (head_bucket + 1).saturating_mul(q.bucket_ms()) <= time
}

/// Family 0x1102 value: kind u16, dueTime u64, objectRef bytes32, data up to 64 bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    pub kind: u16,
    pub due_time: u64,
    pub object_ref: B32,
    pub data: Vec<u8>,
}

pub const MAX_DATA: usize = 64;

/// Why a run stopped with an error (never a guess: the caller turns it into an `unsupported:` stop).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stop {
    Unsupported(String),
    Corrupt(String),
}

/// A queue's storage. The key of an item is (bucket, seq).
pub trait QueueStore {
    fn head_bucket(&self) -> u64;
    /// The first item in (bucket, seq) order.
    fn head(&self) -> Option<((u64, u64), Item)>;
    fn push(&mut self, q: QueueId, item: Item) -> Result<(u64, u64), Stop>;
    fn remove(&mut self, key: (u64, u64));
    fn pending(&self) -> u64;
}

/// What the run loop asks of an item handler.
pub trait ItemRunner {
    /// The RU an item draws, known before it runs (the loop stops before an item that would pass the budget).
    fn cost(&self, q: QueueId, item: &Item) -> Result<u64, Stop>;
    /// Run the item; it may push items into `store`.
    fn run(&mut self, q: QueueId, item: &Item, store: &mut dyn QueueStore) -> Result<(), Stop>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RunReport {
    pub ran: u64,
    pub used: u64,
}

/// One queue run. `time` is the queue's clock (wall or live). At most `max_items`; the first item always runs; the run ends before an item whose cost would
/// pass `budget`. The item runs, then is deleted [spec 3]. The head's own bucket is tested (the spec writes `headBucket`; they agree while the head
/// item sits in the head bucket, see the store note above).
pub fn run_queue(store: &mut dyn QueueStore, q: QueueId, time: u64, max_items: Option<u64>, budget: u64, runner: &mut dyn ItemRunner) -> Result<RunReport, Stop> {
    let mut rep = RunReport::default();
    loop {
        if max_items.is_some_and(|m| rep.ran >= m) {
            break;
        }
        let Some((key, item)) = store.head() else { break };
        if !bucket_over(q, key.0, time) {
            break;
        }
        let cost = runner.cost(q, &item)?;
        if rep.ran > 0 && rep.used.saturating_add(cost) > budget {
            break;
        }
        runner.run(q, &item, store)?;
        store.remove(key);
        rep.ran += 1;
        rep.used = rep.used.saturating_add(cost);
    }
    Ok(rep)
}

/// In-memory queue for tests and offline planning. Documented choices (both open questions in the spec): `seq` is one counter per queue, and `head_bucket`
/// only moves up, to the bucket of the item taken last.
#[derive(Debug, Clone, Default)]
pub struct MemQueue {
    pub head_bucket: u64,
    next_seq: u64,
    items: BTreeMap<(u64, u64), Item>,
    /// 0x1104 QueueBucket counts.
    pub bucket_counts: BTreeMap<u64, u64>,
}

impl MemQueue {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn len(&self) -> usize {
        self.items.len()
    }
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
    pub fn items(&self) -> impl Iterator<Item = (&(u64, u64), &Item)> {
        self.items.iter()
    }
}

impl QueueStore for MemQueue {
    fn head_bucket(&self) -> u64 {
        self.head_bucket
    }
    fn head(&self) -> Option<((u64, u64), Item)> {
        self.items.iter().next().map(|(k, v)| (*k, v.clone()))
    }
    fn push(&mut self, q: QueueId, item: Item) -> Result<(u64, u64), Stop> {
        if item.data.len() > MAX_DATA {
            return Err(Stop::Corrupt(format!("queue item data of {} bytes (max {MAX_DATA})", item.data.len())));
        }
        let bucket = bucket_of(q, item.due_time, self.head_bucket);
        let key = (bucket, self.next_seq);
        self.next_seq += 1;
        *self.bucket_counts.entry(bucket).or_default() += 1;
        self.items.insert(key, item);
        Ok(key)
    }
    fn remove(&mut self, key: (u64, u64)) {
        if self.items.remove(&key).is_some() {
            if let Some(c) = self.bucket_counts.get_mut(&key.0) {
                *c -= 1;
                if *c == 0 {
                    self.bucket_counts.remove(&key.0);
                }
            }
            self.head_bucket = self.head_bucket.max(key.0);
        }
    }
    fn pending(&self) -> u64 {
        self.items.len() as u64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(kind: u16, due: u64) -> Item {
        Item { kind, due_time: due, object_ref: [0; 32], data: vec![] }
    }

    struct Fixed {
        cost: u64,
        log: Vec<u16>,
        push_on: Option<(u16, Item)>,
    }
    impl ItemRunner for Fixed {
        fn cost(&self, _: QueueId, _: &Item) -> Result<u64, Stop> {
            Ok(self.cost)
        }
        fn run(&mut self, q: QueueId, it: &Item, store: &mut dyn QueueStore) -> Result<(), Stop> {
            self.log.push(it.kind);
            if let Some((k, n)) = self.push_on.clone().filter(|(k, _)| *k == it.kind) {
                let _ = k;
                store.push(q, n)?;
                self.push_on = None;
            }
            Ok(())
        }
    }

    #[test]
    fn queue_ids_and_buckets() {
        assert_eq!(QueueId::from_u8(1), Some(QueueId::Expiry));
        assert_eq!(QueueId::from_u8(2), Some(QueueId::AiDeciding));
        assert_eq!(QueueId::from_u8(4), Some(QueueId::Market));
        assert_eq!(QueueId::from_u8(16), Some(QueueId::AiReclaim));
        assert_eq!(QueueId::from_u8(3), None);
        assert_eq!(QueueId::Expiry.bucket_ms(), 86_400_000);
        assert_eq!(QueueId::AiDeciding.bucket_ms(), 3_600_000);
        assert_eq!(QueueId::Market.bucket_ms(), 86_400_000);
        assert_eq!(QueueId::AiReclaim.bucket_ms(), 86_400_000);
        assert_eq!(QueueId::AiDeciding.clock(), Clock::Live);
        assert_eq!(QueueId::AiReclaim.clock(), Clock::Live);
        assert_eq!(QueueId::Expiry.clock(), Clock::Wall);
        assert_eq!(QueueId::Expiry.max_items(1024, 41), Some(1024));
        assert_eq!(QueueId::Market.max_items(1024, 41), Some(1024));
        assert_eq!(QueueId::AiReclaim.max_items(1024, 41), Some(41));
        assert_eq!(QueueId::AiDeciding.max_items(1024, 41), None);
    }

    #[test]
    fn bucket_of_an_item_and_the_over_test() {
        assert_eq!(bucket_of(QueueId::Expiry, 3 * DAY_MS + 5, 0), 3);
        assert_eq!(bucket_of(QueueId::AiDeciding, 3 * HOUR_MS + 5, 0), 3);
        // a past due time lands in the head bucket
        assert_eq!(bucket_of(QueueId::Expiry, DAY_MS, 7), 7);
        // bucket 3 is over at the start of bucket 4, not before
        assert!(!bucket_over(QueueId::Expiry, 3, 4 * DAY_MS - 1));
        assert!(bucket_over(QueueId::Expiry, 3, 4 * DAY_MS));
        assert!(bucket_over(QueueId::AiDeciding, 3, 4 * HOUR_MS));
    }

    #[test]
    fn run_takes_over_buckets_in_order_and_deletes() {
        let mut q = MemQueue::new();
        q.push(QueueId::Expiry, item(0x0F41, 2 * DAY_MS)).unwrap();
        q.push(QueueId::Expiry, item(0x0F43, DAY_MS)).unwrap();
        q.push(QueueId::Expiry, item(0x0F48, 2 * DAY_MS + 1)).unwrap();
        let mut r = Fixed { cost: 10, log: vec![], push_on: None };
        // time inside day 3: buckets 1 and 2 are over
        let rep = run_queue(&mut q, QueueId::Expiry, 3 * DAY_MS, Some(1024), 1_000, &mut r).unwrap();
        assert_eq!(r.log, vec![0x0F43, 0x0F41, 0x0F48]);
        assert_eq!(rep, RunReport { ran: 3, used: 30 });
        assert!(q.is_empty() && q.bucket_counts.is_empty());
    }

    #[test]
    fn run_stops_at_a_bucket_not_yet_over() {
        let mut q = MemQueue::new();
        q.push(QueueId::Expiry, item(1, DAY_MS)).unwrap();
        let mut r = Fixed { cost: 1, log: vec![], push_on: None };
        let rep = run_queue(&mut q, QueueId::Expiry, 2 * DAY_MS - 1, None, 100, &mut r).unwrap();
        assert_eq!(rep.ran, 0);
        assert_eq!(q.len(), 1);
    }

    #[test]
    fn first_item_always_runs_then_the_budget_stops() {
        let mut q = MemQueue::new();
        for k in 0..5 {
            q.push(QueueId::Expiry, item(k, 0)).unwrap();
        }
        let mut r = Fixed { cost: 100, log: vec![], push_on: None };
        // budget 0: only the first item
        let rep = run_queue(&mut q, QueueId::Expiry, DAY_MS, Some(1024), 0, &mut r).unwrap();
        assert_eq!(rep, RunReport { ran: 1, used: 100 });
        // budget 250: two more fit (200), a third would make 300
        let rep = run_queue(&mut q, QueueId::Expiry, DAY_MS, Some(1024), 250, &mut r).unwrap();
        assert_eq!(rep, RunReport { ran: 2, used: 200 });
        assert_eq!(q.len(), 2);
    }

    #[test]
    fn item_cap_per_run() {
        let mut q = MemQueue::new();
        for k in 0..100 {
            q.push(QueueId::AiReclaim, item(k, 0)).unwrap();
        }
        let mut r = Fixed { cost: 1, log: vec![], push_on: None };
        let cap = QueueId::AiReclaim.max_items(SYSTEM_CHUNK_ITEMS, RECLAIM_ITEMS_MAX);
        let rep = run_queue(&mut q, QueueId::AiReclaim, DAY_MS, cap, u64::MAX, &mut r).unwrap();
        assert_eq!(rep.ran, 41);
        assert_eq!(q.len(), 59);
    }

    #[test]
    fn an_item_that_adds_an_item_lands_in_the_head_bucket_or_its_own() {
        let mut q = MemQueue::new();
        q.push(QueueId::Expiry, item(1, DAY_MS)).unwrap();
        // item 1 adds an item due in the past: it lands in the head bucket and runs in the same call
        let mut r = Fixed { cost: 1, log: vec![], push_on: Some((1, item(2, 0))) };
        run_queue(&mut q, QueueId::Expiry, 5 * DAY_MS, None, 100, &mut r).unwrap();
        assert_eq!(r.log, vec![1, 2]);
    }

    #[test]
    fn oversized_data_is_refused() {
        let mut q = MemQueue::new();
        let mut it = item(1, 0);
        it.data = vec![0; 65];
        assert!(matches!(q.push(QueueId::Expiry, it), Err(Stop::Corrupt(_))));
    }
}
