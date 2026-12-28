//! The expiry queue's PENDING_EXPIRE and SPONSOR_END items on made-up state.
use meme_node::block_end::{expiry, queue};
use meme_node::exec::rec::{addr_word, key, PendingCount, PendingRec, W};
use meme_node::exec::Rules;
use meme_node::predict_sys::Ov;
use meme_node::state_predict::View;
use std::collections::BTreeMap;

struct Mem(BTreeMap<Vec<u8>, Vec<u8>>);
impl View for Mem {
    fn get(&self, k: &[u8]) -> Option<Vec<u8>> { self.0.get(k).cloned() }
    fn scan(&self, p: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> { self.0.range(p.to_vec()..).take_while(|(k, _)| k.starts_with(p)).map(|(a, b)| (a.clone(), b.clone())).collect() }
}

#[test]
fn an_expired_pending_credit_goes_back_to_the_senders_address() {
    let (id, sender, recipient) = ([1u8; 32], addr_word(&[7u8; 20]), [9u8; 20]);
    let asset = Rules::chain(19).asset;
    let pending_balance = key(0x0901, &[&[0xf], &id, &asset]);
    let amount = W::rec(0x0901).raw(&500u128.to_be_bytes()).done();
    let mut m = BTreeMap::new();
    m.insert(key(0x0905, &[&id]), PendingRec { recipient, sender, expires_ms: 1_000 }.enc());
    m.insert(key(0x0906, &[&[1], &sender]), PendingCount { open: 1, next_seq: 1 }.enc());
    m.insert(key(0x0906, &[&[2], &addr_word(&recipient)]), PendingCount { open: 1, next_seq: 0 }.enc());
    m.insert(pending_balance.clone(), amount.clone());
    let mem = Mem(m);
    let mut ov = Ov { prior: &mem, m: Default::default() };
    let it = queue::Item { kind: expiry::PENDING_EXPIRE, due_time: 1_000, object_ref: id, data: vec![] };
    assert_eq!(expiry::item_cost(&it, 19).unwrap(), 35_700);
    expiry::run_item_at(&mut ov, &it, 1_000, 19, 5).unwrap();
    assert_eq!(ov.get(&key(0x0905, &[&id])), None);
    assert_eq!(ov.get(&pending_balance), None);
    assert_eq!(ov.get(&key(0x0901, &[&[2], &sender, &asset])), Some(amount));
    // the recipient's all-zero count is deleted, the sender's keeps its next number
    assert_eq!(ov.get(&key(0x0906, &[&[2], &addr_word(&recipient)])), None);
    assert_eq!(ov.get(&key(0x0906, &[&[1], &sender])), Some(PendingCount { open: 0, next_seq: 1 }.enc()));
}

#[test]
fn a_sponsor_end_of_an_allowance_already_gone_does_nothing() {
    let mem = Mem(BTreeMap::new());
    let mut ov = Ov { prior: &mem, m: Default::default() };
    let it = queue::Item { kind: expiry::SPONSOR_END, due_time: 1, object_ref: [3; 32], data: vec![] };
    assert_eq!(expiry::item_cost(&it, 19).unwrap(), 53_100);
    expiry::run_item_at(&mut ov, &it, 1, 19, 5).unwrap();
    assert!(ov.m.is_empty());
}
