//! The real IDENTITY_JOIN of block 54,447 (rule 9; public chain data, testdata/tx-54447-join.hex): its signature list is (role 0, role 4), both 65 bytes, the role-0 key is the
//! envelope's key id, and the role-4 signature over the same txId digest recovers the body's `wallet` (the [INF] consent message of OP-VECTORS holds on the real tx).
use meme_node::hash::unhex;
use meme_node::tx::{parse_tx, recover_signer, tx_id};

#[test]
fn the_real_join_consent_is_signed_over_the_tx_id_by_the_joining_wallet() {
    let tx = unhex(std::fs::read_to_string("testdata/tx-54447-join.hex").unwrap().trim()).unwrap();
    let x = parse_tx(&tx).unwrap();
    assert_eq!((x.op_type, x.op_version, tx.len()), (0x10f, 1, 355));
    assert_eq!(x.signatures.iter().map(|s| (s.role, s.key_type, s.sig.len())).collect::<Vec<_>>(), vec![(0, 1, 65), (4, 1, 65)]);
    let id = tx_id(&tx).unwrap();
    let signer = recover_signer(&x.signatures[0].sig, &id).unwrap();
    let consent = recover_signer(&x.signatures[1].sig, &id).unwrap();
    assert_eq!(signer, format!("0x{}", hex::encode(&x.env.key_id[12..])));
    let d = meme_node::opschema::decode_tx(&tx).unwrap();
    let wallet = match &d.body { meme_node::opschema::Val::Struct(f) => f.iter().find(|(n, _)| n == "wallet").map(|(_, v)| format!("{v:?}")).unwrap(), _ => panic!() };
    assert_ne!(signer, consent, "two different wallets");
    assert!(wallet.to_lowercase().contains(&consent[2..]) || wallet.contains(&consent[2..].to_uppercase()) || { let h: Vec<u8> = unhex(&consent[2..]).unwrap(); wallet.contains(&format!("{h:?}")) }, "wallet {wallet} consent {consent}");
}
