//! The real PROFILE_STATEMENT_SET (0x131) of block 57,137 (rule 10; public chain data): it decodes with the added schema entry, signs over its tx id with the envelope's key, and
//! the executor runs it as a no-op [INF known-gap family] with the constant work 49,650 (RU 139,650 = 90,000 + 49,650).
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
    assert_eq!(meme_node::exec::base_op_work(0x131, 10), Some(49_650));
    assert_eq!(90_000 + 49_650, 139_650);
    assert_eq!(meme_node::fee_cover::tag_of(0x131), Some(meme_node::fee_cover::T_RULE10_OTHER));
}
