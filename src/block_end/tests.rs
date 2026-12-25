//! Tests of `block_end`: the official code's own cases, re-expressed over the overlay (queue, marks' clean-up, head clean-up, halt clock), and hand-built cases for the fence step (the official
//! `fence_pass` tests are run on a full state we do not hold). Nothing here is a real-block match.
use super::*;
use crate::predict_sys::{key, val};
use crate::state_predict::View;
use std::collections::BTreeMap;

struct Empty;
impl View for Empty {
    fn get(&self, _: &[u8]) -> Option<Vec<u8>> { None }
    fn scan(&self, _: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> { vec![] }
}
static EMPTY: Empty = Empty;
fn ov() -> Ov<'static> { Ov { prior: &EMPTY, m: BTreeMap::new() } }
fn live_rows(o: &Ov) -> usize { o.m.values().filter(|v| v.is_some()).count() }

const B: u64 = queue::BUCKET_MS;
fn it(kind: u16, due: u64) -> queue::Item { queue::Item { kind, due_time: due, object_ref: [kind as u8; 32], data: vec![1, 2, 3] } }

// ---- queue (chain-state/src/queue.rs tests) ----
#[test]
fn add_takes_the_head_bucket_when_nothing_is_pending_and_seq_is_the_buckets_count() {
    let mut o = ov();
    // nothing pending: the head moves to the bucket of `now` (day 0) first; the item is due in day 3
    assert_eq!(queue::add(&mut o, 1, 0, &it(0x0F31, 3 * B)).unwrap(), (3, 0));
    assert_eq!(queue::head(&o, 1).unwrap(), queue::Head { bucket: 0, seq: 0, pending: 1 });
    // an item due before the head's bucket lands in the head's bucket; seq is that bucket's count
    assert_eq!(queue::add(&mut o, 1, 5 * B, &it(0x0F32, 1)).unwrap(), (0, 0));
    assert_eq!(queue::add(&mut o, 1, 5 * B, &it(0x0F33, 2)).unwrap(), (0, 1));
    assert_eq!(queue::head(&o, 1).unwrap().pending, 3);
    assert_eq!(queue::bucket_count(&o, 1, 0).unwrap(), 2);
}

#[test]
fn the_queue_rows_equal_the_ones_the_merge_unit_writes() {
    // `merge_ratings::queue_add_expiry` writes 1101 / 1104 / 1102 rows (replay-verified at 54,964); the engine writes the same bytes.
    let mut o = ov();
    let now = 20_791 * B + 1_000;
    queue::add(&mut o, 1, now, &queue::Item { kind: 0x0f32, due_time: now + 2_592_000_000, object_ref: [0; 32], data: b"alice".to_vec() }).unwrap();
    let day = now / B;
    let b = (now + 2_592_000_000) / B;
    assert_eq!(o.get(&key(0x1104, &[&[1], &b.to_be_bytes()])).unwrap(), W::rec(0x1104).u64(1).done());
    assert_eq!(o.get(&key(0x1101, &[&[1]])).unwrap(), W::rec(0x1101).u64(day).u64(0).u64(1).done());
    assert_eq!(o.get(&key(0x1102, &[&[1], &b.to_be_bytes(), &0u64.to_be_bytes()])).unwrap(), W::rec(0x1102).u16(0x0f32).u64(now + 2_592_000_000).raw(&[0u8; 32]).bytes(b"alice").done());
}

#[test]
fn take_refuses_a_head_past_its_bucket() {
    let mut o = ov();
    assert_eq!(queue::add(&mut o, 1, 0, &it(0x0F31, 3 * B)).unwrap(), (3, 0));
    assert_eq!(queue::head(&o, 1).unwrap(), queue::Head { bucket: 0, seq: 0, pending: 1 });
    assert!(queue::take(&mut o, 1, 0, 0).is_err());
    assert_eq!(queue::head(&o, 1).unwrap(), queue::Head { bucket: 0, seq: 0, pending: 1 }, "nothing changed");
    assert_eq!(queue::next_due(&mut o, 1, 4 * B).unwrap().map(|(b, s, _)| (b, s)), Some((3, 0)));
    queue::take(&mut o, 1, 3, 0).unwrap();
    assert_eq!(queue::head(&o, 1).unwrap(), queue::Head::default());
    assert_eq!(live_rows(&o), 0, "an empty queue leaves no row");
}

#[test]
fn a_missing_item_is_an_invariant_not_a_zero_item() {
    let mut o = ov();
    queue::add(&mut o, 1, 0, &it(0x0F31, 5)).unwrap();
    o.del(key(0x1102, &[&[1], &0u64.to_be_bytes(), &0u64.to_be_bytes()]));
    assert!(queue::item(&o, 1, 0, 0).is_err());
    assert!(queue::next_due(&mut o, 1, B).is_err());
}

#[test]
fn the_work_budget_ends_a_run_after_the_head_moved_past_empty_buckets() {
    let mut o = ov();
    queue::add(&mut o, 1, 0, &it(0x0F31, 1)).unwrap();
    queue::add(&mut o, 1, 0, &it(0x0F32, 3 * B)).unwrap();
    let now = 10 * B;
    let ran = queue::run(&mut o, 1, now, 8, 6, &|_| Ok(5), &mut |_, _| Ok(())).unwrap();
    assert_eq!(ran, vec![(0, 0)]);
    assert_eq!(queue::head(&o, 1).unwrap(), queue::Head { bucket: 3, seq: 0, pending: 1 });
    assert!(o.get(&key(0x1104, &[&[1], &0u64.to_be_bytes()])).is_none(), "day 0's count is gone");
    let ran = queue::run(&mut o, 1, now, 8, 6, &|_| Ok(5), &mut |_, i| { assert_eq!(i.kind, 0x0F32); Ok(()) }).unwrap();
    assert_eq!(ran, vec![(3, 0)]);
    assert_eq!(queue::head(&o, 1).unwrap(), queue::Head::default());
}

#[test]
fn run_limits() {
    let new = || {
        let mut o = ov();
        for (k, due) in [(0x0F31u16, 1u64), (0x0F32, 2), (0x0F33, 3)] {
            queue::add(&mut o, 1, 0, &it(k, due)).unwrap();
        }
        o
    };
    let cost = |i: &queue::Item| Ok(if i.kind == 0x0F31 { 5 } else { 1 });
    let go = |o: &mut Ov, items, work| queue::run(o, 1, B, items, work, &cost, &mut |_, _| Ok(())).unwrap();
    let mut o = new();
    assert_eq!(go(&mut o, 8, 2), vec![(0, 0)], "the first item runs even over the work budget");
    let mut o = new();
    assert_eq!(go(&mut o, 8, 6), vec![(0, 0), (0, 1)]);
    let mut o = new();
    assert_eq!(go(&mut o, 3, 100), vec![(0, 0), (0, 1), (0, 2)]);
    assert_eq!(queue::head(&o, 1).unwrap(), queue::Head::default());
    let mut o = new();
    assert_eq!(go(&mut o, 2, 100), vec![(0, 0), (0, 1)]);
    assert_eq!(queue::head(&o, 1).unwrap(), queue::Head { bucket: 0, seq: 2, pending: 1 });
    let mut o = new();
    assert_eq!(queue::run(&mut o, 1, B - 1, 8, 100, &cost, &mut |_, _| Ok(())).unwrap(), vec![]);
}

#[test]
fn an_item_queued_by_the_running_item_lands_in_the_head_bucket() {
    // CHAIN-SPEC 4.4: the item runs, then is taken; `pending` is still 1 when it adds, so the new item takes its own bucket 3 and runs in the same block.
    let mut o = ov();
    queue::add(&mut o, 1, 0, &it(0x0F31, 2 * B)).unwrap();
    let now = 9 * B + 5;
    let mut seen = vec![];
    let ran = queue::run(&mut o, 1, now, 8, 100, &|_| Ok(1), &mut |o, i| {
        seen.push(i.kind);
        if i.kind == 0x0F31 {
            queue::add(o, 1, now, &it(0x0F32, 3 * B)).unwrap();
        }
        Ok(())
    })
    .unwrap();
    assert_eq!(seen, vec![0x0F31, 0x0F32]);
    assert_eq!(ran.len(), 2);
    assert_eq!(queue::head(&o, 1).unwrap(), queue::Head::default());
}

#[test]
fn the_deciding_queue_has_hour_buckets_and_the_others_day_buckets() {
    assert_eq!(queue::bucket_ms(queue::AI_DECIDING), 3_600_000);
    for q in [queue::EXPIRY, queue::MARKET, queue::AI_RECLAIM] {
        assert_eq!(queue::bucket_ms(q), B);
    }
    let mut o = ov();
    assert_eq!(queue::add(&mut o, 2, 7_200_000, &it(0x0F3B, 10_800_000 + 5)).unwrap(), (3, 0));
    assert_eq!(queue::head(&o, 2).unwrap().bucket, 2);
}

// ---- market queue ----
#[test]
fn an_empty_market_queue_reads_and_writes_nothing() {
    let mut o = ov();
    let r = market_queue(&mut o, 9 * B, 100).unwrap();
    assert_eq!((r.ran.len(), r.work, live_rows(&o)), (0, 0, 0));
}

#[test]
fn a_market_queue_that_is_not_due_yet_waits_and_a_due_order_end_stops_with_a_named_gap() {
    let mut o = ov();
    queue::add(&mut o, queue::MARKET, 5 * B, &queue::Item { kind: queue::ORDER_END, due_time: 5 * B + 10, object_ref: [7; 32], data: vec![] }).unwrap();
    // the head bucket (5) has not ended inside day 5
    assert_eq!(market_queue(&mut o, 5 * B + 100, 1_000_000).unwrap(), QueueRun::default());
    let e = market_queue(&mut o, 6 * B, 1_000_000).unwrap_err();
    assert!(e.0.contains("ORDER_END") && e.0.contains("market's op handler"), "{e}");
    // an item of another kind in queue 4 is a named gap too (the official `run_item_at` would run it as an expiry item; nothing is guessed)
    let mut o = ov();
    queue::add(&mut o, queue::MARKET, 5 * B, &it(0x0F31, 5 * B)).unwrap();
    assert!(market_queue(&mut o, 6 * B, 1_000_000).unwrap_err().0.contains("not an ORDER_END"));
}

// ---- marks' clean-up ----
fn day_marks(o: &mut Ov, day: u32, n: u32) {
    o.put(key(0x0922, &[&day.to_be_bytes()]), val(0x0922, &[&n.to_be_bytes()]));
    for i in 0..n {
        let kid = [(day as u8) ^ (i as u8 + 1); 32];
        o.put(key(0x0923, &[&day.to_be_bytes(), &i.to_be_bytes()]), val(0x0923, &[&kid]));
        o.put(key(0x0924, &[&day.to_be_bytes(), &kid]), val(0x0924, &[]));
    }
}
fn cursor(o: &mut Ov, finished: u32) {
    let mut v = val(0x0910, &[&finished.to_be_bytes()]);
    v.extend_from_slice(&[0u8; 40]);
    o.put(key(0x0910, &[]), v);
}
fn mark_clean(day: u32, i: u32) -> Vec<u8> { val(0x0928, &[&day.to_be_bytes(), &i.to_be_bytes()]) }

#[test]
fn without_mark_clean_the_marks_clean_up_does_nothing_and_with_none_settled_it_writes_nothing() {
    let mut o = ov();
    assert_eq!(marks_clean(&mut o, 1_000_000, 1_024).unwrap(), Cleaned::default());
    o.put(key(0x0928, &[]), mark_clean(20_790, 0));
    cursor(&mut o, 20_789);
    let before = o.m.clone();
    assert_eq!(marks_clean(&mut o, 1_000_000, 1_024).unwrap(), Cleaned::default());
    assert_eq!(o.m, before);
    // MarkClean with no SettleCursor is the official invariant
    let mut o = ov();
    o.put(key(0x0928, &[]), mark_clean(20_790, 0));
    assert!(marks_clean(&mut o, 1_000_000, 1_024).is_err());
}

#[test]
fn a_settled_day_loses_its_marks_from_the_end_a_unit_at_a_time_and_the_last_unit_takes_the_day_record() {
    let mut o = ov();
    cursor(&mut o, 20_790);
    day_marks(&mut o, 20_790, 3);
    o.put(key(0x0928, &[]), mark_clean(20_790, 0));
    // room for the first unit only (the first unit always runs): mark 21,200 + AttestDay read 3,700 + block read 7,400
    let r = marks_clean(&mut o, 0, 1_024).unwrap();
    assert_eq!((r.units, r.work, r.records), (1, 7_400 + 21_200 + 3_700, 3));
    assert_eq!(o.get(&key(0x0928, &[])).unwrap(), mark_clean(20_790, 1));
    assert!(o.get(&key(0x0923, &[&20_790u32.to_be_bytes(), &2u32.to_be_bytes()])).is_none());
    assert!(o.get(&key(0x0923, &[&20_790u32.to_be_bytes(), &1u32.to_be_bytes()])).is_some());
    // a block with room and a unit cap of 8: the other two marks go, the last one with the AttestDay; MarkClean moves to the next day
    let r = marks_clean(&mut o, 10_000_000, 8).unwrap();
    assert_eq!(r.units, 2);
    assert_eq!(r.work, 7_400 + (21_200 + 3_700) + (21_200 + 6_900));
    assert!(o.get(&key(0x0922, &[&20_790u32.to_be_bytes()])).is_none());
    assert_eq!(o.get(&key(0x0928, &[])).unwrap(), mark_clean(20_791, 0));
    assert!(o.scan(&[0x09, 0x23]).is_empty() && o.scan(&[0x09, 0x24]).is_empty());
}

#[test]
fn a_day_with_no_attest_day_takes_one_absent_read_unit_and_the_unit_cap_stops_the_step() {
    let mut o = ov();
    cursor(&mut o, 20_793);
    o.put(key(0x0928, &[]), mark_clean(20_790, 0));
    day_marks(&mut o, 20_792, 2);
    // days 20,790 and 20,791 have no marks: one unit each (2,400); the cap of 2 units leaves 20,792 for the next block
    let r = marks_clean(&mut o, 10_000_000, 2).unwrap();
    assert_eq!((r.units, r.work, r.records), (2, 7_400 + 2 * ABSENT, 1));
    assert_eq!(o.get(&key(0x0928, &[])).unwrap(), mark_clean(20_792, 0));
    // an unbroken invariant: a mark with its KeyAttest gone stops the block
    o.del(o.scan(&[0x09, 0x24])[0].0.clone());
    assert!(marks_clean(&mut o, 10_000_000, 8).is_err());
}

// ---- Ethereum head clean-up ----
fn eth_input(head: u64) -> Vec<u8> { W::rec(0x0e05).u64(1).u64(head).raw(&[0u8; 104]).u64(0).u64(1).done() }
fn eth_pair(o: &mut Ov, number: u64, round: u32, roots: u32) {
    o.put(key(0x0e0e, &[&number.to_be_bytes(), &round.to_be_bytes()]), W::rec(0x0e0e).u32(roots).bytes(&[0xff, 0x01]).done());
    for i in 0..roots {
        let root = [i as u8 + 1; 32];
        o.put(key(0x0e0f, &[&number.to_be_bytes(), &round.to_be_bytes(), &i.to_be_bytes()]), W::rec(0x0e0f).raw(&root).done());
        o.put(key(0x0e0d, &[&number.to_be_bytes(), &round.to_be_bytes(), &root]), W::rec(0x0e0d).u32(1).u64(5).u64(0).u64(0).done());
    }
}
fn eth_clean(o: &mut Ov, pairs: &[(u64, u32)]) {
    let mut w = W::rec(0x0e10).u32(pairs.len() as u32);
    for (n, r) in pairs {
        w = w.u64(*n).u32(*r);
    }
    o.put(key(0x0e10, &[]), w.done());
}
const DAY_MS: u64 = 86_400_000;

#[test]
fn the_head_clean_up_reads_nothing_without_eth_clean_and_writes_nothing_without_a_dead_pair() {
    let mut o = ov();
    assert_eq!(eth_head_clean(&mut o, 9 * DAY_MS, 1_000_000, 16).unwrap(), Cleaned::default());
    o.put(key(0x0e05, &[&[0]]), eth_input(100));
    eth_clean(&mut o, &[(101, 9)]);
    eth_pair(&mut o, 101, 9, 2);
    let before = o.m.clone();
    assert_eq!(eth_head_clean(&mut o, 9 * DAY_MS + 5, 1_000_000, 16).unwrap(), Cleaned::default());
    assert_eq!(o.m, before);
}

#[test]
fn a_dead_pair_goes_a_root_at_a_time_and_then_its_end() {
    let mut o = ov();
    o.put(key(0x0e05, &[&[0]]), eth_input(100));
    // (100, 9): number at the head (dead); (101, 8): its round ended (day 9 now); (102, 9): alive
    eth_clean(&mut o, &[(100, 9), (101, 8), (102, 9)]);
    eth_pair(&mut o, 100, 9, 2);
    eth_pair(&mut o, 101, 8, 1);
    eth_pair(&mut o, 102, 9, 1);
    let now = 9 * DAY_MS + 1;
    let r = eth_head_clean(&mut o, now, 10_000_000, 16).unwrap();
    // pair 1: 2 roots + its end = 3 units; pair 2: 1 root + end = 2 units; the first unit also pays 2 reads
    assert_eq!(r.units, 5);
    assert_eq!(r.work, 5 * 21_200 + 7_400);
    assert_eq!(o.scan(&[0x0e, 0x0d]).len(), 1, "only the live pair keeps its tally");
    assert_eq!(o.scan(&[0x0e, 0x0e]).len(), 1);
    assert_eq!(o.get(&key(0x0e10, &[])).unwrap(), W::rec(0x0e10).u32(1).u64(102).u32(9).done());
}

#[test]
fn the_head_clean_up_stops_at_the_unit_cap_with_one_stop_write_and_resumes_from_the_index_end() {
    let mut o = ov();
    o.put(key(0x0e05, &[&[0]]), eth_input(100));
    eth_clean(&mut o, &[(50, 9)]);
    eth_pair(&mut o, 50, 9, 5);
    let r = eth_head_clean(&mut o, 9 * DAY_MS, 10_000_000, 3).unwrap();
    assert_eq!(r.units, 3);
    assert_eq!(r.work, 3 * 21_200 + 7_400 + 6_900, "the stop write is one write price");
    let round = o.get(&key(0x0e0e, &[&50u64.to_be_bytes(), &9u32.to_be_bytes()])).unwrap();
    assert_eq!(&round[4..8], &2u32.to_be_bytes(), "roots counted down in memory, written once; the signed bytes are kept");
    assert!(o.get(&key(0x0e0f, &[&50u64.to_be_bytes(), &9u32.to_be_bytes(), &2u32.to_be_bytes()])).is_none());
    assert!(o.get(&key(0x0e0f, &[&50u64.to_be_bytes(), &9u32.to_be_bytes(), &1u32.to_be_bytes()])).is_some());
    // the next block finishes it: 2 roots + the end; the list record goes with its last pair
    let r = eth_head_clean(&mut o, 9 * DAY_MS, 10_000_000, 16).unwrap();
    assert_eq!(r.units, 3);
    assert!(o.get(&key(0x0e10, &[])).is_none() && o.scan(&[0x0e, 0x0d]).is_empty());
}

#[test]
fn the_head_clean_up_first_unit_always_runs_and_a_small_budget_ends_it_before_the_second() {
    let mut o = ov();
    o.put(key(0x0e05, &[&[0]]), eth_input(100));
    eth_clean(&mut o, &[(50, 9)]);
    eth_pair(&mut o, 50, 9, 3);
    let r = eth_head_clean(&mut o, 9 * DAY_MS, 0, 16).unwrap();
    assert_eq!(r.units, 1);
    assert_eq!(r.work, 21_200 + 7_400 + 6_900);
}

// ---- fence step ----
fn addr_account(b: u8) -> [u8; 32] {
    let mut a = [0u8; 32];
    a[12..].copy_from_slice(&[b; 20]);
    a
}
fn candidate(o: &mut Ov, i: u32, account: [u8; 32], flags: u8) {
    let mut v = val(0x0c15, &[&account, &7u64.to_be_bytes(), &[1u8], &[flags], &1u64.to_be_bytes(), &2u64.to_be_bytes(), &3u32.to_be_bytes()]);
    assert_eq!(v.len(), 66);
    v[2..4].copy_from_slice(&[0, 1]);
    o.put(key(0x0c15, &[&i.to_be_bytes()]), v);
}
fn roster_scan(o: &mut Ov, candidates: u32) {
    o.put(key(0x0c16, &[]), val(0x0c16, &[&0u32.to_be_bytes(), &0u32.to_be_bytes(), &20_790u32.to_be_bytes(), &candidates.to_be_bytes(), &20_780u32.to_be_bytes()]));
}
/// A schemaVersion 2 wallet record whose policy has the given members (kind, address word), no nodes, no pending change.
fn wallet_record(o: &mut Ov, w: u8, members: &[(u8, [u8; 32])]) {
    let pol = crate::exec::rec::Policy { version: 2, members: members.to_vec(), nodes: vec![] };
    let mut v = pol.put(W(vec![0x01, 0x09, 0x00, 0x02])).u128(0).u16(7).u8(255).u8(0).u64(0).done();
    v.extend_from_slice(&[0u8; 13]);
    o.put(key(0x0109, &[&addr_account(w)]), v);
}
fn flags_of(o: &Ov, i: u32) -> u8 { o.get(&key(0x0c15, &[&i.to_be_bytes()])).unwrap()[45] }

#[test]
fn without_a_cursor_the_fence_step_reads_nothing() {
    let mut o = ov();
    assert_eq!(fence_step(&mut o, 10, 10).unwrap(), (0, 0));
    assert_eq!(live_rows(&o), 0);
}

#[test]
fn the_fence_pass_walks_down_from_the_cursor_stamps_fenced_wallets_and_ends_with_the_cursor_gone() {
    let mut o = ov();
    roster_scan(&mut o, 4);
    // 0: an identity (flags 0); 1: an address account with no wallet record (not fenced); 2: an address account whose own key is no WALLET member (fenced); 3: its own key a WALLET member (not fenced)
    candidate(&mut o, 0, [9; 32], 0);
    candidate(&mut o, 1, addr_account(1), FLAG_ADDRESS);
    candidate(&mut o, 2, addr_account(2), FLAG_ADDRESS);
    candidate(&mut o, 3, addr_account(3), FLAG_ADDRESS);
    wallet_record(&mut o, 2, &[(MEMBER_WALLET, addr_account(8)), (MEMBER_WALLET, addr_account(9))]);
    wallet_record(&mut o, 3, &[(MEMBER_WALLET, addr_account(3)), (MEMBER_WALLET, addr_account(9))]);
    o.put(key(0x0c27, &[]), W::rec(0x0c27).u32(4).done());
    let (read, written) = fence_step(&mut o, u32::MAX, u32::MAX).unwrap();
    // records read: cursor + RosterScan, 4 entries, 3 wallet records; written: 1 entry + the cursor's removal
    assert_eq!((read, written), (2 + 4 + 3, 1 + 1));
    assert_eq!(flags_of(&o, 2), FLAG_ADDRESS | FLAG_FENCED);
    assert_eq!((flags_of(&o, 0), flags_of(&o, 1), flags_of(&o, 3)), (0, FLAG_ADDRESS, FLAG_ADDRESS));
    assert!(o.get(&key(0x0c27, &[])).is_none(), "the cursor goes at 0");
}

#[test]
fn the_fence_step_stops_after_its_entries_and_leaves_an_entry_it_could_not_stamp_below_the_cursor() {
    let mut o = ov();
    roster_scan(&mut o, 5);
    for i in 0..5u32 {
        candidate(&mut o, i, addr_account(i as u8 + 1), FLAG_ADDRESS);
        wallet_record(&mut o, i as u8 + 1, &[(MEMBER_WALLET, addr_account(8))]); // fenced: every entry needs a write
    }
    o.put(key(0x0c27, &[]), W::rec(0x0c27).u32(5).done());
    // two writes a block: entries 4 and 3 are stamped, entry 2 needs a third write: the cursor stays above it (at 3)
    let (_, written) = fence_step(&mut o, 100, 2).unwrap();
    assert_eq!(written, 3);
    assert_eq!(flags_of(&o, 4) & FLAG_FENCED, FLAG_FENCED);
    assert_eq!(flags_of(&o, 3) & FLAG_FENCED, FLAG_FENCED);
    assert_eq!(flags_of(&o, 2) & FLAG_FENCED, 0);
    assert_eq!(o.get(&key(0x0c27, &[])).unwrap(), W::rec(0x0c27).u32(3).done());
    // an entry cap: one entry a block
    let (read, _) = fence_step(&mut o, 1, 100).unwrap();
    assert_eq!(read, 2 + 1 + 1);
    assert_eq!(o.get(&key(0x0c27, &[])).unwrap(), W::rec(0x0c27).u32(2).done());
    // the list shrank under the cursor (a removal): the pass reads from the list's length, never past it
    roster_scan(&mut o, 1);
    fence_step(&mut o, 100, 100).unwrap();
    assert!(o.get(&key(0x0c27, &[])).is_none());
    assert_eq!(flags_of(&o, 0) & FLAG_FENCED, FLAG_FENCED);
}

#[test]
fn a_wallet_record_with_a_pending_change_or_an_old_schema_is_a_named_gap_not_a_guess() {
    let mut o = ov();
    let w = [4u8; 20];
    let mut v = W::rec(0x0109).u8(1).u32(0).u32(0).done();
    v[2..4].copy_from_slice(&[0, 1]);
    o.put(key(0x0109, &[&addr_account(4)]), v);
    assert!(wallet_fence(&o, &w).unwrap_err().0.contains("schemaVersion 2"));
    let pol = crate::exec::rec::Policy { version: 2, members: vec![(MEMBER_WALLET, addr_account(4))], nodes: vec![] };
    // a pending change of a kind that does not decode is a named gap
    let v = pol.put(W(vec![0x01, 0x09, 0x00, 0x02])).u128(0).u16(7).u8(255).u8(3).u64(0).done();
    o.put(key(0x0109, &[&addr_account(4)]), v);
    assert!(wallet_fence(&o, &w).unwrap_err().0.contains("does not decode"));
    // a WEAKENING change (kind 1) that takes the wallet's own member away turns the fence at its time; flagged (bit 7) it does not; one that keeps the fence does not either
    let npol = |keep: bool| crate::exec::rec::Policy { version: 2, members: if keep { vec![(MEMBER_WALLET, addr_account(4))] } else { vec![] }, nodes: vec![] };
    let rec = |kind: u8, n: &crate::exec::rec::Policy| n.put(pol.put(W(vec![0x01, 0x09, 0x00, 0x02])).u128(0).u16(7).u8(255).u8(kind)).u128(0).u16(7).u8(255).u64(9_000).done();
    o.put(key(0x0109, &[&addr_account(4)]), rec(1, &npol(false)));
    assert_eq!(wallet_fence(&o, &w).unwrap(), Fence { fenced: false, flip_ms: 9_000 });
    o.put(key(0x0109, &[&addr_account(4)]), rec(0x81, &npol(false)));
    assert_eq!(wallet_fence(&o, &w).unwrap(), Fence { fenced: false, flip_ms: 0 });
    o.put(key(0x0109, &[&addr_account(4)]), rec(2, &npol(true)));
    assert_eq!(wallet_fence(&o, &w).unwrap(), Fence { fenced: false, flip_ms: 0 });
    assert_eq!(wallet_fence(&ov(), &w).unwrap(), Fence::default());
}

#[test]
fn a_candidate_entry_with_a_flip_is_written_at_version_2_and_back_at_version_1_without_one() {
    let mut c = Candidate::of({
        let mut o = ov();
        candidate(&mut o, 0, addr_account(1), FLAG_ADDRESS);
        o.get(&key(0x0c15, &[&0u32.to_be_bytes()])).unwrap()
    })
    .unwrap();
    c.set_fence(Fence { fenced: true, flip_ms: 77 });
    assert_eq!((c.raw.len(), &c.raw[2..4], c.fence()), (74, &[0u8, 2][..], Fence { fenced: true, flip_ms: 77 }));
    c.set_fence(Fence { fenced: false, flip_ms: 0 });
    assert_eq!((c.raw.len(), &c.raw[2..4], c.fence()), (66, &[0u8, 1][..], Fence::default()));
}

#[test]
fn the_fence_chunk_is_barred_in_a_fix_block_and_in_the_epoch_before_it() {
    let c = EpochClock::default();
    // the fix of day D runs at the first epoch of day D - 1 that starts at or after 22:00 (8 slots of 30 s = 4 minutes an epoch)
    let day_start_slot = |d: u64| (d * 86_400_000 - c.genesis_ms) / c.slot_ms;
    let fix_slot = (c.genesis_ms..).step_by(1).next().map(|_| ()).map_or(0, |_| {
        let s0 = day_start_slot(20_790) + 22 * 120; // 22:00 is slot 2,640 into the day: an epoch start
        s0
    });
    assert!(c.fixes(fix_slot), "the epoch that starts at 22:00 fixes");
    assert!(!c.fixes(fix_slot - 8) && !c.fixes(fix_slot + 8));
    // the block of the fix slot (parent just before), the block that skips over it, and the epoch before
    assert!(c.bars_fence_chunk(fix_slot - 1, fix_slot));
    assert!(c.bars_fence_chunk(fix_slot - 3, fix_slot + 3));
    assert!(c.bars_fence_chunk(fix_slot - 9, fix_slot - 8), "the epoch before a fix's epoch");
    assert!(!c.bars_fence_chunk(fix_slot + 8, fix_slot + 9));
    assert!(!c.bars_fence_chunk(fix_slot - 20, fix_slot - 19));
}

// ---- AI live clock ----
fn clock_with(o: &mut Ov, halted: u64, gaps: &[(u64, u64)]) {
    let mut c = Clock { halted, gaps: gaps.to_vec() };
    if gaps.is_empty() {
        c.halted = 0;
        o.del(key(0x1243, &[]));
    } else {
        c.save(o);
    }
}

#[test]
fn the_live_clock_subtracts_the_halted_time_before_a_moment_and_a_gap_counts_only_its_part_before_it() {
    let c = Clock { halted: 300, gaps: vec![(1_000, 100), (2_000, 200)] };
    assert_eq!(c.live(5_000).unwrap(), 4_700);
    assert_eq!(c.live(2_000).unwrap(), 1_700);
    assert_eq!(c.live(1_950).unwrap(), 1_950 - (300 - 50)); // 50 of the second gap lies after the moment
    assert_eq!(c.live(900).unwrap(), 900);
    assert_eq!(Clock::default().live(77).unwrap(), 77);
}

#[test]
fn decide_appends_a_gap_of_gap_min_or_more_and_only_when_both_slots_are_joint_19() {
    let mut o = ov();
    // the parent's slot 100 ends at 1,000,000; the block starts 600,000 later: gap 600,000 >= gapMin 300,000
    halt_decide(&mut o, true, true, 1_000_000, 1_600_000, 300_000).unwrap();
    let c = Clock::read(&o, 1_600_000).unwrap();
    assert_eq!((c.halted, c.gaps.clone()), (600_000, vec![(1_600_000, 600_000)]));
    assert_eq!(c.live(1_600_000).unwrap(), 1_000_000);
    // under gapMin: nothing; not joint_19: nothing; parent not joint_19: nothing
    let before = o.m.clone();
    halt_decide(&mut o, true, true, 2_000_000, 2_100_000, 300_000).unwrap();
    halt_decide(&mut o, false, true, 2_000_000, 9_000_000, 300_000).unwrap();
    halt_decide(&mut o, true, false, 2_000_000, 9_000_000, 300_000).unwrap();
    assert_eq!(o.m, before);
    // a second gap is appended after the first, the halted total adds up
    halt_decide(&mut o, true, true, 2_000_000, 2_500_000, 300_000).unwrap();
    let c = Clock::read(&o, 2_500_000).unwrap();
    assert_eq!((c.halted, c.gaps), (1_100_000, vec![(1_600_000, 600_000), (2_500_000, 500_000)]));
}

#[test]
fn the_clock_reader_refuses_what_the_official_one_refuses() {
    let mut o = ov();
    clock_with(&mut o, 100, &[(50, 100)]); // end - width underflows
    assert!(Clock::read(&o, 1_000).is_err());
    clock_with(&mut o, 100, &[(500, 100)]);
    assert!(Clock::read(&o, 400).is_err(), "a gap past now");
    assert!(Clock::read(&o, 1_000).is_ok());
    clock_with(&mut o, 90, &[(500, 100)]);
    assert!(Clock::read(&o, 1_000).is_err(), "gaps add to more than the total halted");
    // an old gap is dropped from the list once it is 31 live days behind (its time stays in `halted`)
    let mut c = Clock { halted: 0, gaps: vec![] };
    c.append(1_000, 500).unwrap();
    let late = 1_000 + 40 * DAY_MS;
    c.append(late, 600).unwrap();
    assert_eq!(c.gaps, vec![(late, 600)]);
    assert_eq!(c.halted, 1_100);
    assert!(c.append(late, 600).is_err(), "a gap that starts at or before the last one's end");
}

// ---- champion pass ----
fn champion(o: &mut Ov, i: u32, c: [u8; 32], frozen: u64, clear: u64) {
    o.put(key(0x1425, &[&i.to_be_bytes()]), val(0x1425, &[&c]));
    let mut v = val(0x1401, &[&[1u8; 32], &[2u8; 32], &1_000u128.to_be_bytes(), &0u32.to_be_bytes(), &0u128.to_be_bytes(), &[0u8], &frozen.to_be_bytes(), &clear.to_be_bytes()]);
    assert_eq!(v.len(), CHAMPION_LEN);
    v[2..4].copy_from_slice(&[0, 1]);
    o.put(key(0x1401, &[&c]), v);
}
fn champ_scan(o: &mut Ov, count: u32, scan_day: u32, next: u32, finished: u32) {
    o.put(key(0x1426, &[]), val(0x1426, &[&count.to_be_bytes(), &scan_day.to_be_bytes(), &next.to_be_bytes(), &finished.to_be_bytes()]));
}
fn freeze_of(o: &Ov, c: [u8; 32]) -> (u64, u64) {
    let v = o.get(&key(0x1401, &[&c])).unwrap();
    (u64::from_be_bytes(v[FROZEN_AT..FROZEN_AT + 8].try_into().unwrap()), u64::from_be_bytes(v[CLEAR_AT..CLEAR_AT + 8].try_into().unwrap()))
}

#[test]
fn the_freeze_rule_is_the_three_cases_of_chain_tx() {
    let t = 1_000_000;
    assert_eq!(freeze_step(0, 0, true, t), (t, 0), "rule 1: below 0 and not frozen");
    assert_eq!(freeze_step(5, 0, true, t), (5, 0), "rule 2: below 0 and frozen, no clear time yet");
    assert_eq!(freeze_step(5, t + 9, true, t), (5, 0), "rule 2: the clear time goes back to 0");
    assert_eq!(freeze_step(5, 0, false, t), (5, t + UNFREEZE_WAIT_MS), "rule 3");
    assert_eq!(freeze_step(5, t - 1, true, t), (t, 0), "past its clear time it is not frozen: a new freeze starts");
    assert_eq!(freeze_step(5, t - 1, false, t), (5, t - 1), "unfrozen and not negative: stays");
    assert_eq!(freeze_step(0, 0, true, 0), (1, 0), "a block time of 0 would read as no freeze, so the start is at least 1");
    assert!(!score_negative(0, 0) && score_negative(-1, 0) && !score_negative(-1, 1) && !score_negative(i128::MIN, u128::MAX) && score_negative(i128::MIN, 0));
}

#[test]
fn the_champion_pass_starts_when_the_day_is_past_finished_and_rated_and_walks_champion_at_down() {
    let live = |_: &Ov, c: &[u8; 32]| Ok(if c[0] == 2 { (-5, 0) } else { (10, 0) });
    let mut o = ov();
    champ_scan(&mut o, 3, 0, 0, 20_789);
    for i in 0..3u32 {
        champion(&mut o, i, [i as u8; 32], 0, 0);
    }
    // the rating scan has not finished day 20,790: the pass does not start, and nothing is spent or written
    let before = o.m.clone();
    assert_eq!(champion_scan(&mut o, 1_000_000, 777, 20_790, Some(20_789), &live).unwrap(), 0);
    assert_eq!(o.m, before);
    // finished: the pass starts at no cost; a budget for two units (the first always runs): ChampionAt[2], then [1]
    let used = champion_scan(&mut o, 2 * PASS_UNIT, 777, 20_790, Some(20_790), &live).unwrap();
    assert_eq!(used, 2 * PASS_UNIT);
    assert_eq!(freeze_of(&o, [2; 32]), (777, 0), "champion 2's score is negative: frozen since the block's time");
    assert_eq!(freeze_of(&o, [1; 32]), (0, 0));
    assert_eq!(o.get(&key(0x1426, &[])).unwrap(), val(0x1426, &[&3u32.to_be_bytes(), &20_790u32.to_be_bytes(), &1u32.to_be_bytes(), &20_789u32.to_be_bytes()]));
    // the next block: the last champion; the pass ends: finishedDay 20,790, scanDay 0
    let used = champion_scan(&mut o, 0, 800, 20_790, Some(20_790), &live).unwrap();
    assert_eq!(used, PASS_UNIT, "the first unit always runs");
    assert_eq!(o.get(&key(0x1426, &[])).unwrap(), val(0x1426, &[&3u32.to_be_bytes(), &0u32.to_be_bytes(), &0u32.to_be_bytes(), &20_790u32.to_be_bytes()]));
    // no second pass on the same day
    assert_eq!(champion_scan(&mut o, 1_000_000, 900, 20_790, Some(20_790), &live).unwrap(), 0);
}

#[test]
fn a_frozen_champion_whose_score_comes_back_clears_a_week_later_and_no_rating_scan_means_no_wait() {
    let mut o = ov();
    champ_scan(&mut o, 1, 0, 0, 0);
    champion(&mut o, 0, [7; 32], 50, 0);
    let ok = |_: &Ov, _: &[u8; 32]| Ok((3, 0));
    assert_eq!(champion_scan(&mut o, 0, 1_000, 20_790, None, &ok).unwrap(), PASS_UNIT);
    assert_eq!(freeze_of(&o, [7; 32]), (50, 1_000 + UNFREEZE_WAIT_MS));
    // a live score that cannot be read stops the block (no guess)
    let mut o = ov();
    champ_scan(&mut o, 1, 0, 0, 0);
    champion(&mut o, 0, [7; 32], 0, 0);
    let no = |_: &Ov, _: &[u8; 32]| Err(Unsupported("no leaves".into()));
    assert!(champion_scan(&mut o, 0, 1_000, 20_790, None, &no).is_err());
    // a ChampionAt below the count that is missing is the official invariant
    let mut o = ov();
    champ_scan(&mut o, 2, 0, 0, 0);
    champion(&mut o, 0, [7; 32], 0, 0);
    assert!(champion_scan(&mut o, 0, 1_000, 20_790, None, &ok).is_err());
}

#[test]
fn without_champion_scan_the_pass_reads_nothing() {
    let mut o = ov();
    assert_eq!(champion_scan(&mut o, 5, 1, 2, None, &|_, _| Ok((0, 0))).unwrap(), 0);
    assert_eq!(live_rows(&o), 0);
}

// ---- fence start, the commitment slot, the guard ----
#[test]
fn fence_start_writes_the_cursor_at_the_lists_end_and_nothing_for_an_empty_list() {
    let mut o = ov();
    roster_scan(&mut o, 0);
    assert_eq!(fence_start(&mut o).unwrap(), 0);
    assert!(o.get(&key(0x0c27, &[])).is_none());
    roster_scan(&mut o, 308_484);
    assert_eq!(fence_start(&mut o).unwrap(), 1);
    assert_eq!(o.get(&key(0x0c27, &[])).unwrap(), W::rec(0x0c27).u32(308_484).done());
    assert!(fence_start(&mut ov()).is_err(), "no RosterScan");
}

#[test]
fn eth_input_root_is_zero_without_the_record_and_hashes_the_five_parts_in_the_official_order() {
    let acc = [9u8; 32];
    assert_eq!(eth_input_root(None, &acc).unwrap(), [0; 32]);
    let v = W::rec(0x0e05).u64(3).u64(100).raw(&[1u8; 32]).raw(&[2u8; 32]).raw(&[3u8; 32]).u64(1_700_000_000).u64(42).u64(1).done();
    let r = eth_input_root(Some(&v), &acc).unwrap();
    use crate::hash::{k, t, u};
    let head_leaf = k(&[&t("6529.EthHead.v1"), &u(100u64), &[1u8; 32], &[2u8; 32], &[3u8; 32], &u(1_700_000_000u64)]);
    assert_eq!(r, k(&[&t("6529.EthInput.v2"), &head_leaf, &u(3u64), &acc, &u(42u64)]));
    assert_ne!(r, eth_input_root(Some(&v), &[8u8; 32]).unwrap());
    assert!(eth_input_root(Some(&v[..50]), &acc).is_err());
}

#[test]
fn the_guard_names_the_step_whose_family_is_present_and_is_quiet_before_the_rule_that_adds_it() {
    let mut o = ov();
    assert!(guard_uncoded(&o, 19).is_ok());
    o.put(key(0x1805, &[&0u32.to_be_bytes()]), vec![0; 8]);
    assert!(guard_uncoded(&o, 19).is_ok(), "SwapListAt alone is not a guarded family; the pool or a swap is");
    o.put(key(0x1803, &[&[1u8; 32], &[2u8; 32]]), vec![0; 8]);
    assert!(guard_uncoded(&o, 19).unwrap_err().0.contains("pool clearing"));
    assert!(guard_uncoded(&o, 18).is_ok(), "before rule 19 the swap family is no block-end work");
    let mut o = ov();
    o.put(key(0x0e05, &[&[0]]), vec![0; 8]);
    assert!(guard_uncoded(&o, 12).is_ok());
    assert!(guard_uncoded(&o, 13).unwrap_err().0.contains("ethInputRoot"), "the rows are coded (block_end::eth); the commitment slot's list is not");
    // a caller that carries ethItemAcc beside the state (`execute`) goes on; the flag is process-wide, so it is set and cleared inside this one test
    set_beside_carried(true);
    assert!(guard_uncoded(&o, 13).is_ok());
    set_beside_carried(false);
    // the outbox's list is carried, and its items are EXPIRY-queue items that stop when due: OutboxState alone is no stop
    let mut o = ov();
    o.put(key(0x0f03, &[]), vec![0; 12]);
    o.put(key(0x1605, &[]), vec![0; 12]);
    assert!(guard_uncoded(&o, 18).is_ok());
    // the AI queues with items pending (queue 2 and 16) and the live clock record
    let mut o = ov();
    queue::add(&mut o, queue::AI_RECLAIM, 0, &it(0x0F38, 5)).unwrap();
    assert!(guard_uncoded(&o, 19).unwrap_err().0.contains("queue 16"));
    assert!(guard_uncoded(&o, 18).is_ok());
    let mut o = ov();
    clock_with(&mut o, 100, &[(500, 100)]);
    assert!(guard_uncoded(&o, 19).unwrap_err().0.contains("joint_19"));
}

// ---- Ethereum input: the openings, ETH_HEAD_ATTEST items, a head's commit, rule 18's delivery (`eth::head` / `eth::lines`) ----
mod eth_input {
    use super::*;
    use crate::block_end::eth::*;

    const TS: u64 = 1_796_700_000;
    const NOW: u64 = TS * 1_000 + 1_000_000;

    fn ids() -> Vec<[u8; 32]> { (1u8..=4).map(|i| [i; 32]).collect() }
    fn roster_rec(o: &mut Ov, round: u32, w: u64, x: u64, f: u64) {
        let mut v = vec![0x0c, 0x17, 0, 1];
        v.extend([0u8; 64]);
        v.extend(4u32.to_be_bytes());
        v.extend(4u32.to_be_bytes());
        v.extend(w.to_be_bytes());
        v.extend(x.to_be_bytes());
        v.extend(f.to_be_bytes());
        v.push(0);
        o.put(key(0x0c17, &[&round.to_be_bytes()]), v);
    }
    fn item(number: u64, bits: u8) -> Item {
        Item { head: Head { number, hash: [number as u8; 32], state_root: [2; 32], receipts_root: [3; 32], timestamp: TS }, events_root: no_events(), round: (NOW / DAY_MS) as u32, source_class: 1, signers: vec![bits] }
    }
    fn run(o: &mut Ov, rule: u32, items: &[Item], now: u64) -> Result<Vec<[u8; 32]>, Unsupported> {
        let ids = ids();
        let counted = |_: &[u8; 32]| 10u64;
        apply_items(o, items, &Cx { rule, time_ms: now, roster: Some(RoundRoster { ids: &ids, counted: &counted }) })
    }

    #[test]
    fn the_opening_writes_the_start_head_and_the_delivery_opening_copies_it() {
        let mut o = ov();
        let p = params(13).unwrap();
        assert!(opens(70_560, Some(70_000), 70_560) && opens(70_560, None, 71_000) && !opens(70_560, Some(70_560), 70_561) && !opens(70_560, Some(70_000), 70_559));
        open(&mut o, &p);
        let i = read_input(&o).unwrap().unwrap();
        assert_eq!((i.seq, i.head.number, i.head.timestamp, i.event_total, i.oldest_head), (0, 26_574_595, 1_796_601_431, 0, 0));
        assert_eq!(i.head.hash[0], 0xd1);
        assert!(open_deliver(&mut ov()).is_err(), "no EthInput");
        open_deliver(&mut o).unwrap();
        let d = read_deliver(&o).unwrap().unwrap();
        assert_eq!((d.expect, d.delivered, d.done_number, d.done_timestamp, d.ending, d.root), (no_events(), 0, 26_574_595, 1_796_601_431, 0, no_events()));
        assert_eq!(params(12), None);
        assert_eq!((params(17).unwrap().window, params(18).unwrap().window, params(17).unwrap().lines, params(18).unwrap().lines), (8, 1, false, true));
    }

    #[test]
    fn an_item_under_the_bar_counts_and_one_over_it_commits_the_head() {
        let round = (NOW / DAY_MS) as u32;
        let mut o = ov();
        open(&mut o, &params(13).unwrap());
        roster_rec(&mut o, round, 40, 0, 0);
        // bits 0 and 1: 20 of 40 is not over 2/3 of max(X, 3/4 x 40) = 30 -> 2/3 x 30 = 20 (strictly more is needed)
        let leaves = run(&mut o, 13, &[item(26_574_624, 0b0011)], NOW).unwrap();
        assert!(leaves.is_empty());
        let root = item(26_574_624, 0).attest_root();
        let tally = o.get(&key(0x0e0d, &[&26_574_624u64.to_be_bytes(), &round.to_be_bytes(), &root])).unwrap();
        assert_eq!(tally, W::rec(0x0e0d).u32(2).u64(20).u64(20).u64(0).done());
        assert_eq!(o.get(&key(0x0e0e, &[&26_574_624u64.to_be_bytes(), &round.to_be_bytes()])).unwrap(), W::rec(0x0e0e).u32(1).bytes(&[0b0011]).done());
        assert_eq!(o.get(&key(0x0e0f, &[&26_574_624u64.to_be_bytes(), &round.to_be_bytes(), &0u32.to_be_bytes()])).unwrap(), W::rec(0x0e0f).raw(&root).done());
        assert_eq!(o.get(&key(0x0e10, &[])).unwrap(), W::rec(0x0e10).u32(1).u64(26_574_624).u32(round).done());
        assert_eq!(read_input(&o).unwrap().unwrap().seq, 0);
        // a third key: 30 > 20 passes the bar -> the head commits: EthHeader, EthInput.seq 1, oldest head, one leaf
        let leaves = run(&mut o, 13, &[item(26_574_624, 0b0111)], NOW).unwrap();
        let i = read_input(&o).unwrap().unwrap();
        assert_eq!((i.seq, i.head.number, i.oldest_head), (1, 26_574_624, 26_574_624));
        assert_eq!(leaves, vec![item_leaf(1, &i.head, &no_events(), 0)]);
        let hdr = o.get(&key(0x0e01, &[&[0], &26_574_624u64.to_be_bytes()])).unwrap();
        assert_eq!((hdr.len(), hdr[4 + 96 + 8], u64::from_be_bytes(hdr[hdr.len() - 8..].try_into().unwrap())), (4 + 96 + 8 + 1 + 8 + 8, 1, 0));
        // the tally rose by one key only (the other two had signed): 3 keys, 30
        assert_eq!(o.get(&key(0x0e0d, &[&26_574_624u64.to_be_bytes(), &round.to_be_bytes(), &root])).unwrap(), W::rec(0x0e0d).u32(3).u64(30).u64(30).u64(0).done());
        // the same head again: it is the committed head now, so check 2's rule 3 refuses it (the chain would not have accepted the block)
        assert!(run(&mut o, 13, &[item(26_574_624, 0b0111)], NOW).unwrap_err().0.contains("head rule 3"));
        // the same keys on a head still open: nothing new
        let mut o3 = ov();
        open(&mut o3, &params(13).unwrap());
        roster_rec(&mut o3, round, 40, 0, 0);
        run(&mut o3, 13, &[item(26_574_656, 0b0001)], NOW).unwrap();
        assert!(run(&mut o3, 13, &[item(26_574_656, 0b0001)], NOW).unwrap_err().0.contains("no key new"));
        // the committed head is the rule head now: the next head must be above it, in the window, and later
        let mut later = item(26_574_656, 0b1111);
        later.head.timestamp = TS + 12;
        run(&mut o, 13, &[later], NOW).unwrap();
        let i2 = read_input(&o).unwrap().unwrap();
        assert_eq!((i2.seq, i2.head.number, i2.oldest_head), (2, 26_574_656, 26_574_624), "the link from the head before; the oldest is kept (too young)");
        let first = o.get(&key(0x0e01, &[&[0], &26_574_624u64.to_be_bytes()])).unwrap();
        assert_eq!(u64::from_be_bytes(first[first.len() - 8..].try_into().unwrap()), 26_574_656);
    }

    #[test]
    fn the_seven_head_rules_the_round_the_bitlist_and_the_class_refuse_by_name() {
        let round = (NOW / DAY_MS) as u32;
        let mk = || { let mut o = ov(); open(&mut o, &params(13).unwrap()); roster_rec(&mut o, round, 40, 0, 0); o };
        let bad = |it: Item, what: &str| { let e = run(&mut mk(), 13, &[it], NOW).unwrap_err().0; assert!(e.contains(what), "{e}"); };
        bad(Item { source_class: 3, ..item(26_574_624, 1) }, "source class");
        bad(item(26_574_625, 1), "head rule 2");
        bad(item(26_574_592, 1), "head rule 3");
        bad(item(26_574_880, 1), "head rule 3");
        bad(Item { head: Head { timestamp: TS + 5_000_000, ..item(26_574_624, 1).head }, ..item(26_574_624, 1) }, "head rule 5");
        bad(Item { head: Head { timestamp: TS + 1_000, ..item(26_574_624, 1).head }, ..item(26_574_624, 1) }, "head rule 6");
        bad(Item { events_root: [7; 32], ..item(26_574_624, 1) }, "head rule 7");
        bad(Item { round: round + 1, ..item(26_574_624, 1) }, "round");
        bad(item(26_574_624, 0), "no signer");
        bad(item(26_574_624, 0b1_0000), "signers bitlist");
        let mut o = ov();
        open(&mut o, &params(13).unwrap());
        assert!(run(&mut o, 13, &[item(26_574_624, 1)], NOW).unwrap_err().0.contains("no Roster(round)"));
        // a third item of two allowed
        assert!(run(&mut mk(), 13, &[item(26_574_624, 1), item(26_574_624, 2), item(26_574_624, 4)], NOW).unwrap_err().0.contains("more items"));
        // rule 18 keeps rule 7 off: events not NO_EVENTS pass check 7 there
        let mut o = mk();
        open_deliver(&mut o).unwrap();
        run(&mut o, 18, &[Item { events_root: [7; 32], ..item(26_574_624, 1) }], NOW).unwrap();
        let root = Item { events_root: [7; 32], ..item(26_574_624, 1) }.attest_root();
        assert!(o.get(&key(0x0e0d, &[&26_574_624u64.to_be_bytes(), &round.to_be_bytes(), &root])).is_some());
    }

    #[test]
    fn a_dead_pair_is_cleaned_by_the_next_block_and_a_new_pair_needs_room() {
        let round = (NOW / DAY_MS) as u32;
        let mut o = ov();
        open(&mut o, &params(13).unwrap());
        roster_rec(&mut o, round, 40, 0, 0);
        let pairs: Vec<(u64, u32)> = (0..64).map(|i| (26_575_000 + i, round)).collect();
        eth_clean(&mut o, &pairs);
        assert!(run(&mut o, 13, &[item(26_574_624, 1)], NOW).unwrap_err().0.contains("EthClean is full"));
    }

    #[test]
    fn rule_18_delivers_at_once_for_no_events_and_names_what_it_does_not_model() {
        let round = (NOW / DAY_MS) as u32;
        let mut o = ov();
        open(&mut o, &params(18).unwrap());
        open_deliver(&mut o).unwrap();
        roster_rec(&mut o, round, 40, 0, 0);
        let leaves = run(&mut o, 18, &[item(26_574_624, 0b0111)], NOW).unwrap();
        let i = read_input(&o).unwrap().unwrap();
        assert_eq!(leaves, vec![item_leaf(1, &i.head, &no_events(), 0)]);
        let d = read_deliver(&o).unwrap().unwrap();
        assert_eq!((d.expect, d.delivered, d.done_number, d.done_timestamp, d.ending, d.root), (no_events(), 0, 26_574_624, TS, 0, no_events()));
        // a head with events waits for ETH_EVENTS items (not modelled)
        let mut o2 = ov();
        open(&mut o2, &params(18).unwrap());
        open_deliver(&mut o2).unwrap();
        roster_rec(&mut o2, round, 40, 0, 0);
        let e = run(&mut o2, 18, &[Item { events_root: [7; 32], ..item(26_574_624, 0b0111) }], NOW).unwrap_err().0;
        assert!(e.contains("with events"), "{e}");
        // while its events wait, the next head is refused by rule 8
        let mut d = read_deliver(&o).unwrap().unwrap();
        d.expect = [5; 32];
        o.put(key(0x0e11, &[]), W::rec(0x0e11).raw(&d.expect).u32(0).u64(d.done_number).u64(d.done_timestamp).u32(0).raw(&d.root).done());
        let mut later = item(26_574_656, 0b1111);
        later.head.timestamp = TS + 12;
        assert!(run(&mut o, 18, &[later], NOW).unwrap_err().0.contains("rule 8"));
    }

    #[test]
    fn the_constants_are_the_official_schedule_values() {
        let j: serde_json::Value = serde_json::from_str(include_str!("../../data/official-eth-params.json")).unwrap();
        for r in j["rules"].as_array().unwrap() {
            let rule = r["rule"].as_u64().unwrap() as u32;
            let p = params(rule);
            assert_eq!(p.is_some(), r["eth_input"].as_bool().unwrap(), "rule {rule}");
            let Some(p) = p else { continue };
            assert_eq!((p.start_number, p.start_timestamp, hex::encode(p.start_hash)), (r["start_number"].as_u64().unwrap(), r["start_ts"].as_u64().unwrap(), r["start_hash"].as_str().unwrap().to_string()), "rule {rule}");
            assert_eq!((p.min_age_ms, p.known_until, p.header_keep_ms, p.frozen as u64, p.grid, p.window, p.items_max as u64), (r["min_age_ms"].as_u64().unwrap(), r["known_until"].as_u64().unwrap(), r["header_keep_ms"].as_u64().unwrap(), r["frozen"].as_u64().unwrap(), r["grid"].as_u64().unwrap(), r["window"].as_u64().unwrap(), r["items_max"].as_u64().unwrap()), "rule {rule}");
            assert_eq!((p.fin_num, p.fin_den, p.floor_num, p.floor_den, p.lines), (r["fin_num"].as_u64().unwrap() as u128, r["fin_den"].as_u64().unwrap() as u128, r["floor_num"].as_u64().unwrap() as u128, r["floor_den"].as_u64().unwrap() as u128, r["eth_lines"].as_bool().unwrap()), "rule {rule}");
        }
    }
}

#[test]
fn commitment_slots_follow_the_official_lists_beside_the_state() {
    use crate::beside::ListAcc;
    use crate::hash::{k, t, u};
    let mut eth = ListAcc::default();
    let mut ob = ListAcc::default();
    let mut o = ov();
    let get = |o: &Ov, k: &[u8]| o.get(k);
    // before rule 13 and with no records: both zero
    assert_eq!(commitment_slots(&|k| get(&o, k), 12, &eth, &mut ob).unwrap(), ([0; 32], [0; 32]));
    assert_eq!(commitment_slots(&|k| get(&o, k), 18, &eth, &mut ob).unwrap(), ([0; 32], [0; 32]), "no EthInput, no entry");
    // the empty item list's root is H(tag, 0, 32 zero bytes)
    assert_eq!(eth_item_acc_root(&eth), k(&[&t(ETH_ITEM_ACC_CLASS), &u(0u64), &[0u8; 32]]));
    // an EthInput with one head leaf in the list
    let v = W::rec(0x0e05).u64(3).u64(100).raw(&[1u8; 32]).raw(&[2u8; 32]).raw(&[3u8; 32]).u64(1_700_000_000).u64(42).u64(1).done();
    o.put(eth::input_key(), v.clone());
    eth.push([7u8; 32]);
    let (e, b) = commitment_slots(&|k| get(&o, k), 13, &eth, &mut ob).unwrap();
    assert_eq!(e, eth_input_root(Some(&v), &eth_item_acc_root(&eth)).unwrap());
    assert_ne!(e, [0; 32]);
    assert_eq!(b, [0; 32], "rule 13: the outbox slot is zero");
    // rule 18: two entries (OutboxState count 2, entryId at bytes 215..247) are caught up in index order, once
    o.put(key(0x0f03, &[]), W::rec(0x0f03).u64(2).done());
    for (i, id) in [[0xa1u8; 32], [0xa2u8; 32]].iter().enumerate() {
        let mut val = vec![0u8; 257];
        val[215..247].copy_from_slice(id);
        o.put(key(0x0f01, &[&(i as u64).to_be_bytes()]), val);
    }
    let (_, b) = commitment_slots(&|k| get(&o, k), 18, &eth, &mut ob).unwrap();
    assert_eq!(b, crate::rule19::commit::outbox_root(&[[0xa1; 32], [0xa2; 32]]));
    assert_eq!(ob.count, 2);
    // an entry record that is gone below the count is the official invariant
    let mut ob2 = ListAcc::default();
    o.put(key(0x0f03, &[]), W::rec(0x0f03).u64(3).done());
    assert!(commitment_slots(&|k| get(&o, k), 18, &eth, &mut ob2).is_err());
}

#[test]
fn a_poll_close_deletes_the_waves_count_at_zero_and_keeps_it_above() {
    // `decisions::polls::close` (official): the wave's PollCount falls by one and, as every typed record, is deleted at 0
    use crate::exec::polls::{count_value, Poll, POLL_CLOSED, POLL_OPEN};
    let (q, wave, at) = ([7u8; 32], [8u8; 32], 5_000u64);
    let poll = Poll { wave, options_hash: [1; 32], n: 2, max_choices: 1, close: at, snapshot_day: 3, tdh_root: [2; 32], min_tdh: 0, only_posters: false, status: POLL_OPEN, voters: 0, tallies: vec![0, 0], last: 0 };
    let item = queue::Item { kind: expiry::OCCURRENCE, due_time: at, object_ref: q, data: at.to_be_bytes().to_vec() };
    for (before, after) in [(1u16, None), (2, Some(1u16))] {
        let mut o = ov();
        o.put(key(0x060b, &[&q]), poll.enc());
        o.put(key(0x0613, &[&wave]), count_value(before));
        expiry::poll_close(&mut o, &item, 99).unwrap();
        assert_eq!(o.get(&key(0x0613, &[&wave])), after.map(count_value), "count {before}");
        assert_eq!(Poll::dec(&o.get(&key(0x060b, &[&q])).unwrap()).unwrap().status, POLL_CLOSED);
    }
}
