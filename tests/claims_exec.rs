//! PENDING_CLAIM (0x903, rule 11 held-transfers shape), AWARD_DELIVERY_SET (0x904) and AWARD_CLAIM (0x905) as re-expressed from the official `handlers::pending`, `money::claim_each` and
//! `handlers::award` (validator 0.31.18). These are scenario tests written from the official source and its own unit tests (`pending.rs` tests, `delivery.rs` tests); they are MODELLED
//! results ("matches the source's reading"), not "verified on a real block": no chain block carries these ops.
use meme_node::exec::rec::*;
use meme_node::exec::run::apply;
use meme_node::exec::check::Hdr;
use meme_node::exec::*;
use meme_node::opschema::Val;
use meme_node::hash::B32;
use std::collections::BTreeMap;

type Store = BTreeMap<Vec<u8>, Vec<u8>>;
fn put(s: &mut Store, k: Vec<u8>, v: Vec<u8>) { s.insert(k, v); }
const A: Addr = [0x55; 20];
const SENDER: B32 = [0x77; 32];

fn world(r: &Rules, amounts: &[u128]) -> (Store, Vec<B32>) {
    let mut s = Store::new();
    let mut ids = vec![];
    for (i, x) in amounts.iter().enumerate() {
        let id = [0x30 + i as u8; 32];
        put(&mut s, key(0x0905, &[&id]), PendingRec { recipient: A, sender: SENDER, expires_ms: 9_000_000_000_000 }.enc());
        put(&mut s, key(0x0901, &[&[0xf], &id, &r.asset]), u128_val(0x0901, *x));
        ids.push(id);
    }
    put(&mut s, key(0x0906, &[&[1], &SENDER]), PendingCount { open: amounts.len() as u32, next_seq: 5 }.enc());
    put(&mut s, key(0x0906, &[&[2], &addr_word(&A)]), PendingCount { open: amounts.len() as u32, next_seq: 0 }.enc());
    put(&mut s, key(0x0003, &[&[3], &[0u8; 32]]), u64_val(0x0003, 7));
    (s, ids)
}
fn claim_body(ids: &[B32]) -> Val { Val::Struct(vec![("pendingIds".into(), Val::Arr(ids.iter().map(|i| Val::BytesN(i.to_vec())).collect()))]) }
fn hdr0() -> Hdr { Hdr { principal: Z32, key_id: Z32, auth_ref: None, not_before: 0 } }
fn bal(s: &Store, kind: u8, h: &B32, asset: &B32) -> Option<u128> { s.get(&key(0x0901, &[&[kind], h, asset])).and_then(|v| rd_u128(v)) }

#[test]
fn rule11_claim_meters_27300_plus_23200_an_item_and_credits_the_address_net_of_the_reservation() {
    let r = Rules::chain(11);
    let (s, ids) = world(&r, &[2_000, 3_000]);
    let mut c = Ctx::new(r.clone());
    c.actor = A;
    c.hooks.claim_reserve = 700;
    let (o, st) = apply(&s, c, &hdr0(), 0x903, &claim_body(&ids));
    assert_eq!(o.status, Status::Ok, "{o:?}");
    assert_eq!(o.work, 27_300 + 2 * 23_200);
    assert_eq!(o.claim_held, 700);
    let st = st.unwrap();
    assert_eq!(bal(&st, 2, &addr_word(&A), &r.asset), Some(5_000 - 700));
    // the items, their balances and the recipient's count are gone (an all-zero record is deleted), the sender's count keeps its nextSeq
    assert!(!st.keys().any(|k| k[..2] == [0x09, 0x05]));
    assert!(bal(&st, 0xf, &ids[0], &r.asset).is_none() && bal(&st, 0xf, &ids[1], &r.asset).is_none());
    assert!(!st.contains_key(&key(0x0906, &[&[2], &addr_word(&A)])));
    assert_eq!(PendingCount::dec(&st[&key(0x0906, &[&[1], &SENDER])]).unwrap(), PendingCount { open: 0, next_seq: 5 });
    // the claimant's ADDRESS number (7) and its marker
    assert_eq!(number_of_for_test(&st, &addr_word(&A)), Some(7));
    assert!(st.contains_key(&key(0x0904, &[&A])));
}

fn number_of_for_test(s: &Store, w: &B32) -> Option<u64> { s.get(&key(0x0005, &[&[3], &[0u8; 32], w])).and_then(|v| rd_u64(v)) }

#[test]
fn a_bound_address_is_still_credited_at_rule_11_and_a_reservation_that_takes_everything_leaves_no_balance_row() {
    let r = Rules::chain(11);
    let (mut s, ids) = world(&r, &[1_000]);
    put(&mut s, key(0x0102, &[&A]), Binding { principal: [9; 32], via: 1, cid: Z32, bound_cycle: 0, index: 0 }.enc());
    let mut c = Ctx::new(r.clone());
    c.actor = A;
    c.hooks.claim_reserve = 5_000; // more than the total: held back is min(reserve, total)
    let (o, st) = apply(&s, c, &hdr0(), 0x903, &claim_body(&ids));
    assert_eq!(o.status, Status::Ok, "{o:?}");
    assert_eq!(o.claim_held, 1_000);
    let st = st.unwrap();
    assert!(bal(&st, 1, &[9; 32], &r.asset).is_none(), "held transfers never credit an identity");
    assert!(bal(&st, 2, &addr_word(&A), &r.asset).is_none(), "nothing left to credit: no row");
    assert_eq!(number_of_for_test(&st, &addr_word(&A)), Some(7), "the ADDRESS number is assigned even then (draft A 1.6, 1.10)");
}

#[test]
fn an_item_that_is_absent_empty_expired_or_another_addresss_fails_2903_at_its_position() {
    let r = Rules::chain(11);
    let (s, ids) = world(&r, &[10, 20]);
    let mut c = Ctx::new(r.clone());
    c.actor = A;
    // second id absent
    let body = claim_body(&[ids[0], [0xee; 32]]);
    assert_eq!(apply(&s, c.clone(), &hdr0(), 0x903, &body).0.status, Status::Fail(0x2903, 0x10002));
    // another address
    let mut other = c.clone();
    other.actor = [0x66; 20];
    assert_eq!(apply(&s, other, &hdr0(), 0x903, &claim_body(&ids)).0.status, Status::Fail(0x2903, 0x10001));
    // expired (at its expiry, not a millisecond before)
    let mut late = c.clone();
    late.now_ms = 9_000_000_000_000;
    assert_eq!(apply(&s, late, &hdr0(), 0x903, &claim_body(&ids)).0.status, Status::Fail(0x2903, 0x10001));
    // an item that holds nothing in the currency is none to claim
    let mut s2 = s.clone();
    s2.remove(&key(0x0901, &[&[0xf], &ids[0], &r.asset]));
    assert_eq!(apply(&s2, c, &hdr0(), 0x903, &claim_body(&ids)).0.status, Status::Fail(0x2903, 0x10001));
}

#[test]
fn award_delivery_set_writes_claim_mode_and_deletes_it_for_auto() {
    let r = Rules::chain(11);
    let mut c = Ctx::new(r.clone());
    c.key_id = addr_word(&A);
    c.actor = A;
    let body = |m: u128| Val::Struct(vec![("mode".into(), Val::Uint(m))]);
    let acct = addr_word(&A);
    let (o, st) = apply(&Store::new(), c.clone(), &hdr0(), 0x904, &body(2));
    assert_eq!(o.status, Status::Ok);
    let st = st.unwrap();
    assert_eq!(st[&key(0x0919, &[&acct])], W::rec(0x0919).u8(2).done());
    // back to AUTO with no claimable: the record goes, no list, base work only
    let (o, st2) = apply(&st, c.clone(), &hdr0(), 0x904, &body(1));
    assert_eq!(o.status, Status::Ok);
    assert_eq!(o.work, 26_200);
    assert!(!st2.unwrap().contains_key(&key(0x0919, &[&acct])));
    // AUTO with a claimable lists the account (1,000 RU more); the list itself is a named Gap while the account is not listed
    let mut st3 = st.clone();
    put(&mut st3, key(0x0901, &[&[27], &acct, &r.asset]), u128_val(0x0901, 5));
    assert!(matches!(apply(&st3, c.clone(), &hdr0(), 0x904, &body(1)).0.status, Status::Gap(_)));
    // already listed: only the work
    put(&mut st3, key(0x0914, &[&acct]), vec![0x09, 0x14, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1]);
    let (o, st4) = apply(&st3, c, &hdr0(), 0x904, &body(1));
    assert_eq!(o.status, Status::Ok);
    assert_eq!(o.work, 26_200 + 1_000);
    assert!(!st4.unwrap().contains_key(&key(0x0919, &[&acct])));
}

#[test]
fn award_claim_of_an_address_account_pays_amount_less_the_reservation_to_its_address() {
    let r = Rules::chain(11);
    let acct = addr_word(&A);
    let mut s = Store::new();
    // the reservation (300) has already left the claimable (1,000 -> 700), as `fees::take_reserve` does before the handler
    put(&mut s, key(0x0901, &[&[27], &acct, &r.asset]), u128_val(0x0901, 700));
    put(&mut s, key(0x0003, &[&[3], &[0u8; 32]]), u64_val(0x0003, 4));
    let body = |a: u128| Val::Struct(vec![("amount".into(), Val::Uint(a)), ("maxCredits".into(), Val::Uint(1))]);
    let mut c = Ctx::new(r.clone());
    c.key_id = acct;
    c.actor = A;
    c.hooks.claim_reserve = 300;
    // amount 600: rest = 600 - 300 = 300 to the address, claimable 700 - 300 = 400
    let (o, st) = apply(&s, c.clone(), &hdr0(), 0x905, &body(600));
    assert_eq!(o.status, Status::Ok, "{o:?}");
    assert_eq!(o.work, 22_500 + 11_100);
    let st = st.unwrap();
    assert_eq!(bal(&st, 2, &acct, &r.asset), Some(300));
    assert_eq!(bal(&st, 27, &acct, &r.asset), Some(400));
    assert_eq!(number_of_for_test(&st, &acct), Some(4));
    // amount 0 claims all that is left (700): the claimable row goes
    let (_, st) = apply(&s, c.clone(), &hdr0(), 0x905, &body(0));
    let st = st.unwrap();
    assert_eq!(bal(&st, 2, &acct, &r.asset), Some(700));
    assert!(bal(&st, 27, &acct, &r.asset).is_none());
    // above the claimable plus the reservation: 0x1007 (step 9 refuses it; tx_exec turns that into an invalid tx)
    assert_eq!(apply(&s, c, &hdr0(), 0x905, &body(1_001)).0.status, Status::Fail(0x1007, 0x10000));
}

#[test]
fn every_op_beyond_the_0_29_0_table_takes_the_neutral_fee_tag() {
    use meme_node::fee_cover::*;
    for op in [0x113u16, 0x124, 0x130, 0x1401, 0x0b01, 0x1530] {
        assert_eq!(tag_of(op), Some(T_RULE10_OTHER), "{op:x}");
        assert_eq!(payer_class(tag_of(op).unwrap(), true), 4);
    }
    assert_eq!(tag_of(0x903), Some(T_PENDING_CLAIM));
    assert_eq!(tag_of(0x905), Some(T_AWARD_CLAIM));
    assert_eq!(payer_class(T_PENDING_CLAIM, false), 0);
    assert_eq!(payer_class(T_AWARD_CLAIM, true), 3);
}
