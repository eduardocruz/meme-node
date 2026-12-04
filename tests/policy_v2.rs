//! POLICY_SET v2 of block 54,114 (rule 9; public chain data): the real tx body encodes to the real 244-byte 0109 row of snapshot 55,057 (run 32), and the bare-wallet handler writes it.
use meme_node::exec::policy::{enc_v2, policy_of};
use meme_node::exec::rec::*;
use meme_node::exec::*;
use meme_node::hash::unhex;

#[test]
fn the_real_v2_tx_encodes_to_the_real_0109_row() {
    let tx = unhex(std::fs::read_to_string("testdata/tx-54114.hex").unwrap().trim()).unwrap();
    let x = meme_node::tx::parse_tx(&tx).unwrap();
    assert_eq!((x.op_type, x.op_version, tx.len()), (0x105, 2, 585));
    assert_eq!(x.signatures.iter().map(|s| (s.role, s.sig.len())).collect::<Vec<_>>(), vec![(0, 65), (6, 64)]);
    let d = meme_node::opschema::decode_tx(&tx).unwrap();
    let b = Body(&d.body);
    assert!(meme_node::exec::policy::is_v2(&b));
    let row = unhex(std::fs::read_to_string("testdata/row-0109-v2-55057.hex").unwrap().trim()).unwrap();
    assert_eq!(row.len(), 244);
    assert_eq!(enc_v2(&policy_of(&b), b.u("dailyLimit"), b.u("recoveryDelayDays") as u16, b.u("soloStop") as u8, 0), row);
    // Op::check accepts the v2 body (the v2 Policy::check is not decoded)
    let hdr = meme_node::exec::check::Hdr { principal: Z32, key_id: x.env.key_id, auth_ref: None, not_before: 0 };
    assert!(meme_node::exec::check::check_op(&hdr, 0x105, &b, &Rules::chain(9)).is_ok());
}
