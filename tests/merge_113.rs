//! IDENTITY_MERGE (0x113) of block 54,963 (rule 10; public chain data, testdata/tx-54963.hex). The wire is decoded by the embedded op schema (`from` bytes32, `keepHandle` u8, `maxUnits` u16);
//! the role-5 consent recovers over the txId digest; the handler produces the row changes of the run-32 snapshot diff (lengths and fields) on a synthetic pre-state. [INF]
use meme_node::exec::rec::*;
use meme_node::exec::run::apply;
use meme_node::exec::*;
use meme_node::opschema::Val;
use meme_node::hash::unhex;
use std::collections::BTreeMap;

#[test]
fn the_real_merge_tx_decodes_and_its_consent_recovers() {
    let tx = unhex(std::fs::read_to_string("testdata/tx-54963.hex").unwrap().trim()).unwrap();
    let x = meme_node::tx::parse_tx(&tx).unwrap();
    assert_eq!((x.op_type, x.op_version, tx.len(), x.env.rule_version, x.env.max_work), (0x113, 1, 370, 10, 4_077_500));
    assert_eq!(x.signatures.iter().map(|s| (s.role, s.key_type, s.sig.len())).collect::<Vec<_>>(), vec![(0, 1, 65), (5, 1, 65)]);
    let d = meme_node::opschema::decode_tx(&tx).unwrap();
    let b = Body(&d.body);
    assert_eq!((b.u("keepHandle"), b.u("maxUnits")), (0, 48));
    assert_eq!(meme_node::tx::recover_signer(&x.signatures[0].sig, &d.tx_id).unwrap(), format!("0x{}", hex::encode(&x.env.key_id[12..])));
    assert_eq!(meme_node::tx::recover_signer(&x.signatures[1].sig, &d.tx_id).unwrap(), "0xce08b02b4f7288c69131dab5b97364df42938cf7");
}

#[test]
fn the_merge_handler_makes_the_run32_row_changes() {
    let (p2, p3) = ([2u8; 32], [3u8; 32]);
    let (a6, a5): (Addr, Addr) = ([6u8; 20], [5u8; 20]);
    let mut st: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    let mut pr2 = Principal::new(1, 100, a6, "sevenxx");
    pr2.wallets = 1;
    let mut pr3 = Principal::new(1, 200, a5, "");
    pr3.wallets = 1;
    st.insert(key(0x0101, &[&p2]), pr2.enc());
    st.insert(key(0x0101, &[&p3]), pr3.enc());
    assert_eq!((pr3.enc().len(), pr2.enc().len()), (60, 67));
    st.insert(key(0x0102, &[&a6]), Binding { principal: p2, via: 7, cid: Z32, bound_cycle: 0, index: 0 }.enc());
    st.insert(key(0x0102, &[&a5]), Binding { principal: p3, via: 7, cid: Z32, bound_cycle: 0, index: 0 }.enc());
    st.insert(key(0x0103, &[&p2, &a6]), empty_val(0x0103));
    st.insert(key(0x0103, &[&p3, &a5]), empty_val(0x0103));
    st.insert(key(0x010a, &[&p2, &[0]]), W::rec(0x010a).raw(&a6).done());
    st.insert(key(0x010a, &[&p3, &[0]]), W::rec(0x010a).raw(&a5).done());
    st.insert(key(0x0003, &[&[5], &p2]), u64_val(0x0003, 2));
    st.insert(key(0x0117, &[]), Log { head: [9; 32], changes: 22_690, wallets: 22_690 }.enc());
    st.insert(key(0x0001, &[]), W::rec(0x0001).u32(0x5137).done());
    let mut ctx = Ctx::new(Rules::chain(10));
    ctx.principal = p2;
    ctx.actor_tag = 1;
    ctx.actor = a6;
    // the reserve is held from entry 0's address account: base fee for RU 1,000 (unitFee 25,000,000), balance 10^12
    let (cur, fee_ru) = (ctx.rules.asset, 1_000u128);
    ctx.hooks.merge_ru_fee = Some(fee_ru);
    ctx.hooks.merge_currency = cur;
    st.insert(key(0x0901, &[&[2], &addr_word(&a6), &cur]), u128_val(0x0901, 1_000_000_000_000));
    let tx = unhex(std::fs::read_to_string("testdata/tx-54963.hex").unwrap().trim()).unwrap();
    let d = meme_node::opschema::decode_tx(&tx).unwrap();
    // the body of the real tx names another source: swap in the synthetic one
    let body = match d.body.clone() {
        Val::Struct(mut f) => { for (n, v) in f.iter_mut() { if n == "from" { *v = Val::BytesN(p3.to_vec()); } } Val::Struct(f) }
        v => v,
    };
    let hdr = meme_node::exec::check::Hdr { principal: p2, key_id: Z32, auth_ref: None, not_before: 0 };
    let (out, store) = apply(&st, ctx, &hdr, 0x113, &body);
    assert_eq!(format!("{:?}", out.status), "Ok", "{:?}", out.notes);
    let store = store.unwrap();
    let (unit_fee, units, ran) = (fee_ru * 25_000, 73u128, 48u128);
    // the inclusion writes of the OFFICIAL handler: q MERGING (3) with mergedInto, p's mergedFrom holds q (the aliases unit ran), MergeWork[p] (198-byte value) at stage 7, `next` 43, no queue place, the reserve
    // (kind 5 under mergeId) keeps (U - 48) unitFee, the payer lost (U - 48) unitFee, and NO 011c row exists until the rating scan meets the merge
    let r3 = store.get(&key(0x0101, &[&p3])).unwrap();
    let r2 = store.get(&key(0x0101, &[&p2])).unwrap();
    assert_eq!((r3.len(), r2.len(), Principal::dec(r3).unwrap().status), (92, 99, 3));
    assert_eq!(store.get(&key(0x0102, &[&a5])).unwrap(), &Binding { principal: p2, via: 5, cid: Z32, bound_cycle: 0x5137, index: 1 }.enc());
    assert!(store.get(&key(0x0103, &[&p3, &a5])).is_none() && store.get(&key(0x0103, &[&p2, &a5])).is_some());
    assert!(store.get(&key(0x010a, &[&p3, &[0]])).is_none() && store.get(&key(0x010a, &[&p2, &[1]])).is_some());
    let l = Log::dec(store.get(&key(0x0117, &[])).unwrap()).unwrap();
    assert_eq!((l.changes, l.wallets), (22_692, 22_690));
    assert!(store.get(&key(0x011c, &[])).is_none(), "no queue row at inclusion");
    let mw = store.get(&key(0x0113, &[&p2])).unwrap();
    assert_eq!(mw.len(), 198);
    let mw = meme_node::exec::h1xx::MergeWork::dec(mw).unwrap();
    let id = meme_node::exec::member::object_id(&[7; 32], 0, 0x113);
    assert_eq!((mw.from, mw.into, mw.day, mw.stage, mw.matter, mw.next, mw.due_place, mw.merge_id, mw.unit_fee, mw.units_paid, mw.payer, mw.asset), (p3, p2, 0x5137, 7, 0, 43, 0, id, unit_fee, (units - ran) as u64, a6, cur));
    assert_eq!(Principal::dec(store.get(&key(0x0101, &[&p2])).unwrap()).unwrap().merged_from, vec![p3]);
    let held = |k: u8, h: &[u8; 32]| store.get(&key(0x0901, &[&[k], h, &cur])).and_then(|v| rd_u128(v)).unwrap_or(0);
    assert_eq!(held(5, &id), (units - ran) * unit_fee);
    assert_eq!(held(2, &addr_word(&a6)), 1_000_000_000_000 - (units - ran) * unit_fee);
    eprintln!("work {} growth {} ru {} writes {}", out.work, out.growth, out.ru, out.writes.len());
    // RU of the real block: 527,400 = sigWork 90,000 + op work + 50 x growth; the envelope's new 0202 record (nonce 0, 146 bytes) and the consent wallet's 0904 marker (90 bytes) are written by tx_exec
    assert_eq!(out.ru + 90_000 + 50 * (146 + 90), 527_400, "work {} growth {}", out.work, out.growth);
}

/// docs/EXECUTOR.md 15q: the source gave two REP ratings (one of them of a target p already rated). U = n_p + 2 n_q + 1 + 72 counts them; the transaction runs 48 units: leftover, routes, the two moves
/// (22,000 each), p's REP walk (three reads of 3,000: p holds two ratings after the moves, and the matter's first unit), the empty NIC and wave reads, the aliases unit, then statement slots.
#[test]
fn the_merge_tx_walks_the_ratings_of_the_source() {
    let (p2, p3, t1, t2) = ([2u8; 32], [3u8; 32], [0x71u8; 32], [0x72u8; 32]);
    let (a6, a5): (Addr, Addr) = ([6u8; 20], [5u8; 20]);
    let cat = [0xcau8; 32];
    let mut st: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    let mut pr2 = Principal::new(1, 100, a6, "sevenxx");
    pr2.wallets = 1;
    let mut pr3 = Principal::new(1, 200, a5, "");
    pr3.wallets = 1;
    st.insert(key(0x0101, &[&p2]), pr2.enc());
    st.insert(key(0x0101, &[&p3]), pr3.enc());
    st.insert(key(0x0102, &[&a6]), Binding { principal: p2, via: 7, cid: Z32, bound_cycle: 0, index: 0 }.enc());
    st.insert(key(0x0102, &[&a5]), Binding { principal: p3, via: 7, cid: Z32, bound_cycle: 0, index: 0 }.enc());
    st.insert(key(0x0103, &[&p2, &a6]), empty_val(0x0103));
    st.insert(key(0x0103, &[&p3, &a5]), empty_val(0x0103));
    st.insert(key(0x010a, &[&p2, &[0]]), W::rec(0x010a).raw(&a6).done());
    st.insert(key(0x010a, &[&p3, &[0]]), W::rec(0x010a).raw(&a5).done());
    st.insert(key(0x0003, &[&[5], &p2]), u64_val(0x0003, 2));
    st.insert(key(0x0117, &[]), Log { head: [9; 32], changes: 22_690, wallets: 22_690 }.enc());
    st.insert(key(0x0001, &[]), W::rec(0x0001).u32(0x5137).done());
    // the ratings: q (p3) rated t1 (+500) and t2 (-300); p (p2) rated t1 (+100); the REP raters are p3 (index 0) and p2 (index 1)
    let rt = |rater: &[u8; 32], i: u32, target: &[u8; 32], v: i64, up: u64, st: &mut BTreeMap<Vec<u8>, Vec<u8>>| {
        st.insert(key(0x0706, &[rater, &[1], &i.to_be_bytes()]), W::rec(0x0706).u8(1).raw(target).raw(&cat).done());
        st.insert(key(0x0701, &[rater, &[1], &[1], target, &cat]), Rating { value: v, updated: up, via_grant: None, index: i }.enc());
        st.insert(key(0x0702, &[&[1], target, &[1], &cat, rater]), empty_val(0x0702));
    };
    rt(&p3, 0, &t1, 500, 11, &mut st);
    rt(&p3, 1, &t2, -300, 12, &mut st);
    rt(&p2, 0, &t1, 100, 20, &mut st);
    st.insert(key(0x0703, &[&p3, &[1]]), RaterBudget { spent: 800, count: 2, rater_index: 0 }.enc());
    st.insert(key(0x0703, &[&p2, &[1]]), RaterBudget { spent: 100, count: 1, rater_index: 1 }.enc());
    st.insert(key(0x0707, &[&[1], &0u32.to_be_bytes()]), W::rec(0x0707).raw(&p3).done());
    st.insert(key(0x0707, &[&[1], &1u32.to_be_bytes()]), W::rec(0x0707).raw(&p2).done());
    st.insert(key(0x0708, &[]), meme_node::day_roll::RatingScan { raters1: 2, raters2: 0, scan_day: 0, matter: 0, next: 0, finished_day: 0x5136 }.enc());
    for (t, sum, n) in [(&t1, 600i128, 2u64), (&t2, -300, 1)] {
        for c in [cat, [0xffu8; 32]] { st.insert(key(0x0704, &[&[1], t, &[1], &c]), Total { sum, raters: n }.enc()); }
    }
    let mut ctx = Ctx::new(Rules::chain(10));
    ctx.principal = p2;
    ctx.actor_tag = 1;
    ctx.actor = a6;
    let (cur, fee_ru) = (ctx.rules.asset, 1_000u128);
    ctx.hooks.merge_ru_fee = Some(fee_ru);
    ctx.hooks.merge_currency = cur;
    st.insert(key(0x0901, &[&[2], &addr_word(&a6), &cur]), u128_val(0x0901, 1_000_000_000_000));
    let tx = unhex(std::fs::read_to_string("testdata/tx-54963.hex").unwrap().trim()).unwrap();
    let d = meme_node::opschema::decode_tx(&tx).unwrap();
    let body = match d.body.clone() {
        Val::Struct(mut f) => { for (n, v) in f.iter_mut() { if n == "from" { *v = Val::BytesN(p3.to_vec()); } } Val::Struct(f) }
        v => v,
    };
    let hdr = meme_node::exec::check::Hdr { principal: p2, key_id: Z32, auth_ref: None, not_before: 0 };
    let (out, store) = apply(&st, ctx, &hdr, 0x113, &body);
    assert_eq!(format!("{:?}", out.status), "Ok", "{:?}", out.notes);
    let store = store.unwrap();
    let mw = meme_node::exec::h1xx::MergeWork::dec(store.get(&key(0x0113, &[&p2])).unwrap()).unwrap();
    // U = 1 + 2 x 2 + 1 + 72 = 78; the units: 1 + 1 + 2 + 2 + 1 + 1 + 1 = 9, then 39 statement slots (1..=39): next 40
    assert_eq!((mw.stage, mw.matter, mw.next, mw.units_paid), (7, 0, 40, 78 - 48));
    // q's list is empty and q left the REP rater list (p2 took index 0 by the swap); p holds t1 (600) and t2 (-300) with q's updatedHeight for t2
    assert!(store.get(&key(0x0703, &[&p3, &[1]])).is_none());
    let b = RaterBudget::dec(store.get(&key(0x0703, &[&p2, &[1]])).unwrap()).unwrap();
    assert_eq!((b.count, b.spent, b.rater_index), (2, 900, 0));
    let r1 = Rating::dec(store.get(&key(0x0701, &[&p2, &[1], &[1], &t1, &cat])).unwrap()).unwrap();
    let r2 = Rating::dec(store.get(&key(0x0701, &[&p2, &[1], &[1], &t2, &cat])).unwrap()).unwrap();
    assert_eq!((r1.value, r1.updated, r1.index, r2.value, r2.updated, r2.index), (600, 20, 0, -300, 12, 1));
    assert!(store.get(&key(0x0701, &[&p3, &[1], &[1], &t1, &cat])).is_none() && store.get(&key(0x0702, &[&[1], &t1, &[1], &cat, &p3])).is_none());
    let t = Total::dec(store.get(&key(0x0704, &[&[1], &t1, &[1], &cat])).unwrap()).unwrap();
    assert_eq!((t.sum, t.raters), (600, 1));
    let sc = meme_node::day_roll::RatingScan::dec(store.get(&key(0x0708, &[])).unwrap()).unwrap();
    assert_eq!(sc.raters1, 1);
    assert_eq!(Rd::val(store.get(&key(0x0707, &[&[1], &0u32.to_be_bytes()])).unwrap()).unwrap().b32().unwrap(), p2);
    assert!(store.get(&key(0x0707, &[&[1], &1u32.to_be_bytes()])).is_none());
}
