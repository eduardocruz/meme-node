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
    let r3 = store.get(&key(0x0101, &[&p3])).unwrap();
    let r2 = store.get(&key(0x0101, &[&p2])).unwrap();
    assert_eq!((r3.len(), r2.len()), (92, 99));
    assert_eq!(store.get(&key(0x0102, &[&a5])).unwrap(), &Binding { principal: p2, via: 5, cid: Z32, bound_cycle: 0x5137, index: 1 }.enc());
    assert!(store.get(&key(0x0103, &[&p3, &a5])).is_none() && store.get(&key(0x0103, &[&p2, &a5])).is_some());
    assert!(store.get(&key(0x010a, &[&p3, &[0]])).is_none() && store.get(&key(0x010a, &[&p2, &[1]])).is_some());
    let l = Log::dec(store.get(&key(0x0117, &[])).unwrap()).unwrap();
    assert_eq!((l.changes, l.wallets), (22_692, 22_690));
    // RU of the real block: 527,400 = sigWork 90,000 + op work + 50 x growth (+ the envelope's 0202 growth)
    assert_eq!(store.get(&key(0x011c, &[])).unwrap().len(), 20);
    // growth 771 + 86 (011c) bytes x 50, op work 387,250 [INF fit], sigWork 90,000 (role 0), the envelope's new 0202 record (nonce 0) 146 bytes x 50: 527,400
    assert_eq!(out.ru + 90_000 + 50 * 146, 527_400, "work {} growth {}", out.work, out.growth);
}
