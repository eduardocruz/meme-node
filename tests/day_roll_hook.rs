//! The day-roll hook through the executor's block predictor (`state_predict::predict_tx`): a synthetic block of day 20789 on a hand-built pre-state.
//! Unit tests of the passes themselves are in `src/day_roll.rs`; this checks the wiring (system step order, the named stops reach the caller as `unsupported:`).
use meme_node::exec::rec::{Principal, RaterBudget, W};
use meme_node::predict_sys::{key, TdhTables, TdhWeights};
use meme_node::state_predict::{predict_tx, Ctx, View};
use meme_node::tx_exec::Guess;
use std::collections::BTreeMap;

#[derive(Default)]
struct Mem(BTreeMap<Vec<u8>, Vec<u8>>);
impl View for Mem {
    fn get(&self, k: &[u8]) -> Option<Vec<u8>> {
        self.0.get(k).cloned()
    }
    fn scan(&self, pre: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
        self.0.range(pre.to_vec()..).take_while(|(k, _)| k.starts_with(pre)).map(|(k, v)| (k.clone(), v.clone())).collect()
    }
}
fn body(slot: u64, section4: Vec<Vec<u8>>) -> Vec<u8> {
    let mut ctx = vec![0u8; 128];
    ctx[..8].copy_from_slice(&slot.to_be_bytes());
    ctx[16..24].copy_from_slice(&(slot / 8).to_be_bytes());
    let mut secs: Vec<(u16, Vec<Vec<u8>>)> = vec![(1, vec![ctx])];
    if !section4.is_empty() {
        secs.push((4, section4));
    }
    let mut b = 1u16.to_be_bytes().to_vec();
    b.extend((secs.len() as u32).to_be_bytes());
    for (id, items) in secs {
        b.extend(id.to_be_bytes());
        b.extend((items.len() as u32).to_be_bytes());
        for it in items {
            b.extend((it.len() as u32).to_be_bytes());
            b.extend(it);
        }
    }
    b
}
fn tables(day: u32) -> TdhTables {
    TdhTables::single(TdhWeights::parse(&format!("{{\"day\": {day}, \"total_tdh\": 1, \"weights\": {{\"0x{}\": 5}}}}", "11".repeat(20))).unwrap())
}
/// applied day 20789, 0708 not started (finished 20788), one rater with one rating, 010d idle, the waves import complete
fn prior() -> Mem {
    let mut m = Mem::default();
    let rater = [1u8; 32];
    // 0001 is `tag | u32 | u32`: the applied day is the word at value offset 4 (`sys_items`: u32at(v, 4))
    let mut v = vec![0, 1, 0, 1];
    v.extend(20789u32.to_be_bytes());
    m.0.insert(key(0x0001, &[]), v);
    m.0.insert(key(0x0708, &[]), W::rec(0x0708).u32(1).u32(0).u32(0).u8(0).u32(0).u32(20788).done());
    m.0.insert(key(0x050b, &[]), [vec![0x05, 0x0b, 0, 1], vec![0; 32], 5u64.to_be_bytes().to_vec(), 5u64.to_be_bytes().to_vec(), 1u64.to_be_bytes().to_vec(), 46338u64.to_be_bytes().to_vec()].concat());
    let mut d = vec![0x01, 0x0d, 0, 1];
    d.extend(0u32.to_be_bytes());
    d.push(0);
    d.extend(0u64.to_be_bytes());
    d.extend(20789u32.to_be_bytes());
    d.extend(vec![0u8; 72]);
    m.0.insert(key(0x010d, &[]), d);
    let mut p = Principal::new(1, 1, [0; 20], "");
    p.wallets = 1;
    m.0.insert(key(0x0101, &[&rater]), p.enc());
    m.0.insert(key(0x0707, &[&[1], &0u32.to_be_bytes()]), W::rec(0x0707).raw(&rater).done());
    m.0.insert(key(0x0703, &[&rater, &[1]]), RaterBudget { spent: 10, count: 1, rater_index: 0 }.enc());
    m
}
fn cx<'a>(rosters: &'a BTreeMap<u64, Vec<[u8; 32]>>, dw: &'a BTreeMap<u64, meme_node::state_predict::DayW>, t: Option<&'a TdhTables>, guess: Guess) -> Ctx<'a> {
    Ctx { rosters, dw, parent_slot: None, tdh: t, seq: Some(49_180), import: None, waves: None, fee_cover: Default::default(), guess, leaves: None }
}
fn err_text(r: anyhow::Result<impl std::fmt::Debug>) -> String {
    format!("{:#}", r.unwrap_err())
}

#[test]
fn rating_scan_of_day_20789_stops_with_the_leaves_file_name() {
    let (m, ros, dw, t) = (prior(), BTreeMap::new(), BTreeMap::new(), tables(20789));
    let e = err_text(predict_tx(&body(53_301, vec![]), &m, &cx(&ros, &dw, Some(&t), Guess::default())));
    assert!(e.contains("unsupported: day roll [wallet-leaves]") && e.contains("tdh-wallet-leaves-20789.json"), "{e}");
}

#[test]
fn missing_weights_of_the_applied_day_name_the_table_file() {
    let (m, ros, dw, t) = (prior(), BTreeMap::new(), BTreeMap::new(), tables(20788));
    let e = err_text(predict_tx(&body(53_301, vec![]), &m, &cx(&ros, &dw, Some(&t), Guess::default())));
    assert!(e.contains("day roll [tdh-weights]") && e.contains("tdh-account-weights-all-20789.json"), "{e}");
}

#[test]
fn a_rejoin_without_the_applied_days_table_stops_instead_of_keeping_the_old_weight() {
    let (ros, dw, t) = (BTreeMap::new(), BTreeMap::new(), tables(20788));
    let mut rejoin = vec![0u8, 3];
    rejoin.extend([9u8; 32]); // account
    rejoin.extend([8u8; 32]); // key id
    rejoin.extend(20789u32.to_be_bytes());
    rejoin.extend([0u8; 96]);
    // 0708 finished == applied so only the grant / Rejoin guard can fire
    let mut m2 = prior();
    m2.0.insert(key(0x0708, &[]), W::rec(0x0708).u32(1).u32(0).u32(0).u8(0).u32(0).u32(20789).done());
    let e = err_text(predict_tx(&body(53_301, vec![rejoin]), &m2, &cx(&ros, &dw, Some(&t), Guess::default())));
    assert!(e.contains("a grant / Rejoin of the block writes the weight of applied day 20789") && e.contains("tdh-account-weights-all-20789.json"), "{e}");
}

#[test]
fn no_jobs_guess_runs_the_scan_start_and_a_block_before_rule_7_is_untouched() {
    let (m, ros, dw, t) = (prior(), BTreeMap::new(), BTreeMap::new(), tables(20789));
    let g = Guess { roll_no_jobs: true, ..Default::default() };
    let (ops, _) = predict_tx(&body(53_301, vec![]), &m, &cx(&ros, &dw, Some(&t), g)).unwrap();
    let w = ops.iter().find(|(k, _)| k == &key(0x0708, &[])).and_then(|(_, v)| v.clone()).expect("0708 written");
    // the one rater was scanned (first step always taken), the scan went on through matters 2 and 3 and ended in the same block (budget free)
    assert_eq!(&w[..], &W::rec(0x0708).u32(1).u32(0).u32(0).u8(0).u32(0).u32(20789).done()[..]);
    // slot 47,600 is rule 6: nothing of the roll runs, with or without tables
    let (ops, _) = predict_tx(&body(47_600, vec![]), &m, &cx(&ros, &dw, None, Guess::default())).unwrap();
    assert!(!ops.iter().any(|(k, _)| k == &key(0x0708, &[])));
}
