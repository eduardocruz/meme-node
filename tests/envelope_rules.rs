//! Named scenarios of the envelope (docs/TX-ENVELOPE.md): key types 3 and 24 behind the shut approvals gate, fee modes by rule, co-signing from rule 17, the MIXED_REQUEST header, the rule
//! definitions read from the official schedule. Answers equal the official code's (`official_envelope.rs` compares the whole grid); these pin the cases the docs name.
use meme_node::envelope::*;
use meme_node::rule_defs::rule_def;
use meme_node::tx::Signature;

fn word(a: u8) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[12..].copy_from_slice(&[a; 20]);
    w
}
fn hdr(rule: u32, kt: u8, fee_mode: u8, sponsor: bool) -> Hdr {
    Hdr {
        rule_version: rule,
        principal: [0; 32],
        key_type: kt,
        key_id: word(0x11),
        auth_ref: [0; 32],
        nonce_lane: 0,
        nonce: 1,
        not_before: 0,
        expires_at: 1000,
        eth_ref_number: 0,
        eth_ref_hash: [0; 32],
        fee_mode,
        sponsor_ref: if sponsor { word(0x22) } else { [0; 32] },
        max_fee: 1_000_000,
        max_work: 1_000_000,
        tip_per_ru: 0,
    }
}
fn sig(role: u8, kt: u8) -> Signature {
    Signature { role, key_type: kt, sig: vec![0; if kt == 1 { 65 } else { 64 }], proof: if kt == 5 { vec![2; 33] } else { vec![] } }
}
const TRANSFER: u16 = 0x901;

#[test]
fn key_types_3_and_24_are_refused_0204_at_every_rule_of_the_shipped_schedule() {
    for r in 1..=19u32 {
        let d = rule_def(r).unwrap();
        assert!(!d.gate_open, "rule {r}: the approvals gate is shut in the shipped schedule");
        for kt in [3u8, 24] {
            match check_header(&hdr(r, kt, 3, false), TRANSFER, 1, d) {
                Err(Outcome::Reject(x)) => assert_eq!(x.code, KEY_TYPE_NOT_ALLOWED, "rule {r} keyType {kt}"),
                other => panic!("rule {r} keyType {kt}: {other:?}"),
            }
        }
    }
    // rule 18 lists 3 and 4, rule 19 adds 24 (definition), which only a schedule entry that sets approvalsContract opens
    assert!(rule_def(18).unwrap().key_types.contains(&3) && !rule_def(18).unwrap().key_types.contains(&24));
    assert!(rule_def(19).unwrap().key_types.contains(&24));
    assert!(!rule_def(17).unwrap().key_types.contains(&3));
}

#[test]
fn fee_modes_by_rule() {
    // rules 1..10 admit mode 3 only (0x0309 naming header field 11); rule 11 opens 1 and 2
    for r in 1..=10u32 {
        let d = rule_def(r).unwrap();
        assert_eq!(d.fee_modes, vec![3], "rule {r}");
        let e = check_header(&hdr(r, 1, 2, true), TRANSFER, 1, d).unwrap_err();
        assert!(matches!(e, Outcome::Reject(x) if x.code == FEE_MODE_NOT_ALLOWED), "rule {r}: {e:?}");
    }
    for r in 11..=19u32 {
        let d = rule_def(r).unwrap();
        assert_eq!(d.fee_modes, vec![1, 2, 3], "rule {r}");
        assert_eq!(check_header(&hdr(r, 1, 2, true), TRANSFER, 1, d), Ok(()), "rule {r} mode 2 with a sponsor");
        assert_eq!(check_header(&hdr(r, 1, 1, true), TRANSFER, 1, d), Ok(()), "rule {r} mode 1 with an allowance");
    }
    // a sponsored mode needs the reference, and mode 3 must not name one
    let d = rule_def(12).unwrap();
    assert!(check_header(&hdr(12, 1, 2, false), TRANSFER, 1, d).is_err());
    assert!(check_header(&hdr(12, 1, 3, true), TRANSFER, 1, d).is_err());
}

#[test]
fn definition_flags_open_at_the_rules_the_official_schedule_names() {
    let open = |f: fn(&meme_node::rule_defs::RuleDef) -> bool| (1..=19u32).find(|r| f(rule_def(*r).unwrap()));
    assert_eq!(open(|d| d.fail_closed), Some(11));
    assert_eq!(open(|d| d.merge_key_once), Some(11));
    assert_eq!(open(|d| d.control_rule), Some(11));
    assert_eq!(open(|d| d.ptdh_classes), Some(12));
    assert_eq!(open(|d| d.mode2_no_rules), Some(12));
    assert_eq!(open(|d| d.vote_take_back), Some(12));
    assert_eq!(open(|d| d.delay_cap), Some(12));
    assert_eq!(open(|d| d.helpers_never_count), Some(13));
    assert_eq!(open(|d| d.handle_fixes), Some(13));
    assert_eq!(open(|d| d.heirs), Some(14));
    assert_eq!(open(|d| d.proposal_actions), Some(15));
    assert_eq!(open(|d| d.payment_holds), Some(17));
    assert_eq!(open(|d| d.wallet_cosign), Some(17));
    assert_eq!(open(|d| d.escrow_read_strict), Some(18));
    assert_eq!(open(|d| d.eth_approvals), Some(18));
    assert_eq!(open(|d| d.champion_keys), Some(19));
    assert_eq!(open(|d| d.wallet_delegates), Some(19));
    // work bound and cosigner limit
    assert_eq!(rule_def(17).unwrap().max_tx_work, 6_000_000);
    assert_eq!(rule_def(18).unwrap().max_tx_work, 6_150_000);
    assert_eq!([1u32, 5, 6, 8, 9, 19].map(|r| rule_def(r).unwrap().max_cosigners), [15, 15, 0, 0, 15, 15]);
}

#[test]
fn wallet_cosigner_entries_need_rule_17() {
    // [entry 0, a role-8 WALLET_COSIGNER]: refused before rule 17's walletCosign, admitted by the list check from it (official `check_signature_list`)
    let sigs = vec![sig(0, 1), sig(8, 1)];
    let h = |r| hdr(r, 1, 3, false);
    let before = check_signature_list(&h(16), TRANSFER, 1, &sigs, None, rule_def(16).unwrap());
    assert!(before.is_err(), "rule 16: {before:?}");
    // a plain transfer is not on rule 17's co-sign op lists, so the list is still refused (0x010F naming entry 2), by the rule's own check and not as a gap; the lists that are admitted are
    // compared with the official code in `official_envelope.rs`
    let after = check_signature_list(&h(17), TRANSFER, 1, &sigs, None, rule_def(17).unwrap());
    assert!(matches!(after, Err(Outcome::Reject(x)) if x.code == SIGNATURE_LIST), "rule 17: {after:?}");
    assert!(!rule_def(16).unwrap().wallet_cosign && rule_def(17).unwrap().wallet_cosign && rule_def(17).unwrap().wallet_cosign_open);
}

#[test]
fn sig_work_per_key_type_and_role() {
    assert_eq!([1u8, 2, 4, 5, 6, 3, 24].map(|k| sig_work(k).unwrap()), [90_000, 20_000, 20_000, 135_000, 135_000, 10_700, 97_400]);
    assert_eq!(sig_work(7), None);
    // roles 0, 1, 2, 4, 5, 6 and 8 are charged: block 54,114's POLICY_SET v2 = 90,000 + 135,000
    assert_eq!(signatures_work(&[sig(0, 1), sig(6, 5)]), Some(225_000));
    assert_eq!(signatures_work(&[sig(0, 1), sig(1, 1)]), Some(180_000));
    assert_eq!(signatures_work(&[sig(0, 1), sig(2, 1), sig(8, 1)]), Some(270_000));
}

#[test]
fn mixed_request_header_needs_key_type_1_fee_mode_3_and_no_sponsor() {
    let mut h = hdr(18, 1, 3, false);
    h.principal = word(0x33);
    assert_eq!(mixed_request_header(&h, 1), Ok(()));
    assert_eq!(mixed_request_header(&h, 2).unwrap_err().code, KEY_TYPE_NOT_ALLOWED);
    let mut m2 = h.clone();
    m2.fee_mode = 2;
    assert_eq!(mixed_request_header(&m2, 1).unwrap_err(), Reject::header(FEE_MODE_NOT_ALLOWED, 11));
    let mut sp = h.clone();
    sp.sponsor_ref = word(0x22);
    assert_eq!(mixed_request_header(&sp, 1).unwrap_err(), Reject::header(HEADER_RULE, 12));
    let mut zero = h;
    zero.principal = [0; 32];
    assert!(mixed_request_header(&zero, 1).is_err());
}
