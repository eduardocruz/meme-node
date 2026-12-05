//! The real PROFILE_STATEMENT_SET (0x131) of block 57,137 (rule 10; public chain data): it decodes with the added schema entry, signs over its tx id with the envelope's key, and
//! the executor writes the 0106 statement row (`exec::statements`): base work 41,000 + 50 x 173 new bytes (RU 139,650 = 90,000 + 41,000 + 8,650).
use meme_node::hash::unhex;
use meme_node::tx::{parse_tx, recover_signer, tx_id};

#[test]
fn the_real_profile_statement_decodes_and_costs_a_constant() {
    let tx = unhex(std::fs::read_to_string("testdata/tx-57137-profile-statement.hex").unwrap().trim()).unwrap();
    let x = parse_tx(&tx).unwrap();
    assert_eq!((x.op_type, x.op_version, tx.len()), (0x131, 1, 299));
    let id = tx_id(&tx).unwrap();
    assert_eq!(recover_signer(&x.signatures[0].sig, &id).unwrap(), format!("0x{}", hex::encode(&x.env.key_id[12..])));
    let d = meme_node::opschema::decode_tx(&tx).unwrap();
    let s = format!("{:?}", d.body);
    assert!(s.contains("slot") && s.contains("contentHash"), "{s}");
    assert_eq!(meme_node::exec::base_op_work(0x131, 10), Some(41_000));
    assert_eq!(90_000 + 41_000 + 50 * 173, 139_650);
    assert_eq!(meme_node::fee_cover::tag_of(0x131), Some(meme_node::fee_cover::T_RULE10_OTHER));
}

/// The real tx of 57,137 executed by the handler over an empty pre-state: one new 0106 row (key 66 bytes, value 43), RU exactly the header's 139,650.
#[test]
fn the_real_statement_set_writes_one_row_and_costs_the_header_ru() {
    use meme_node::exec::{check::Hdr, run::apply, Ctx, Rules, Status};
    let tx = unhex(std::fs::read_to_string("testdata/tx-57137-profile-statement.hex").unwrap().trim()).unwrap();
    let x = parse_tx(&tx).unwrap();
    let d = meme_node::opschema::decode_tx(&tx).unwrap();
    let mut ctx = Ctx::new(Rules::chain(10));
    ctx.principal = x.env.principal;
    ctx.actor_tag = 1;
    let hdr = Hdr { principal: x.env.principal, key_id: x.env.key_id, auth_ref: x.env.auth_ref, not_before: x.env.not_before };
    let (o, ns) = apply(&Default::default(), ctx, &hdr, 0x131, &d.body);
    assert_eq!(o.status, Status::Ok, "{:?}", o.notes);
    let ns = ns.unwrap();
    assert_eq!(ns.len(), 1);
    let (k, v) = ns.iter().next().unwrap();
    assert_eq!((k.len(), v.len(), &k[..2]), (66, 43, &[1u8, 6][..]));
    assert_eq!(90_000 + o.ru, 139_650);
    assert_eq!(v[42], 1, "an own-wallet statement has status 1");
}

/// The same tx through `tx_exec` (the principal-bound family: signer bound to the principal, nonce 4 stored, fees funded): the family is accepted, the tx writes
/// one 0106 row, and its RU is the header's 139,650 exactly.
#[test]
fn the_real_statement_set_runs_through_the_principal_bound_family() {
    use meme_node::exec::rec::{Binding, Principal};
    use meme_node::predict_sys::{key, val, Ov};
    use meme_node::state_predict::View;
    use meme_node::tx::tx_sender;
    use meme_node::tx_exec::{execute_txs_with, fee_pool, native_asset, FeeCover};
    use std::collections::BTreeMap;
    struct M(BTreeMap<Vec<u8>, Vec<u8>>);
    impl View for M {
        fn get(&self, k: &[u8]) -> Option<Vec<u8>> { self.0.get(k).cloned() }
        fn scan(&self, pre: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> { self.0.iter().filter(|(k, _)| k.starts_with(pre)).map(|(k, v)| (k.clone(), v.clone())).collect() }
    }
    let word = |a: &[u8]| { let mut w = [0u8; 32]; w[12..].copy_from_slice(a); w };
    let tx = unhex(std::fs::read_to_string("testdata/tx-57137-profile-statement.hex").unwrap().trim()).unwrap();
    let x = parse_tx(&tx).unwrap();
    let signer: [u8; 20] = hex::decode(tx_sender(&tx).unwrap().trim_start_matches("0x")).unwrap().try_into().unwrap();
    let native = native_asset();
    let mut m = BTreeMap::new();
    m.insert(key(0x0a05, &[&[1]]), val(0x0a05, &[&1_600_000_000_000u128.to_be_bytes()]));
    m.insert(key(0x0a05, &[&[2]]), val(0x0a05, &[&16_000_000_000u128.to_be_bytes()]));
    m.insert(key(0x0a07, &[]), val(0x0a07, &[&1u64.to_be_bytes(), &61277u64.to_be_bytes(), &0u128.to_be_bytes()]));
    m.insert(key(0x0901, &[&[0x0b], &fee_pool(), &native]), val(0x0901, &[&2u128.to_be_bytes()]));
    m.insert(key(0x0904, &[&signer]), val(0x0904, &[]));
    m.insert(key(0x0901, &[&[2], &word(&signer), &native]), val(0x0901, &[&10_000_000_000_000_000_000_000u128.to_be_bytes()]));
    let mut p = Principal::new(1, 1000, signer, "");
    p.wallets = 1;
    m.insert(key(0x0101, &[&x.env.principal]), p.enc());
    m.insert(key(0x0102, &[&signer]), Binding { principal: x.env.principal, via: 1, cid: [0u8; 32], bound_cycle: 0, index: 0 }.enc());
    m.insert(key(0x0202, &[&x.env.principal, &x.env.key_id, &x.env.nonce_lane.to_be_bytes()]), val(0x0202, &[&x.env.nonce.to_be_bytes()]));
    let m = M(m);
    let mut ov = Ov { prior: &m, m: BTreeMap::new() };
    let rep = execute_txs_with(&[tx.clone()], &mut ov, 57137, 61277, x.env.not_before + 1_000, Some(61276), FeeCover::ByRule).unwrap();
    let (_, code, detail, _, ru) = rep.results[0];
    assert_eq!((code, detail, ru), (0, 0, 139_650));
    let rows: Vec<_> = ov.m.iter().filter(|(k, _)| k[..2] == [1, 6]).collect();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].1.as_ref().unwrap().len(), 43);
    let nonce = ov.m[&key(0x0202, &[&x.env.principal, &x.env.key_id, &x.env.nonce_lane.to_be_bytes()])].clone().unwrap();
    assert_eq!(nonce, val(0x0202, &[&(x.env.nonce + 1).to_be_bytes()]));
}
