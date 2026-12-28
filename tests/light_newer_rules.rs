//! Newer chain rules (docs/LIGHT-MODE.md): synthetic, validly signed blocks with things this build does not understand.
//! No archive needed. The verifier must neither panic nor call such a block fully verified, and must say why.
use meme_node::body;
use meme_node::follower::blocks::BlockMessage;
use meme_node::hash::*;
use meme_node::header;
use meme_node::light::compat;
use meme_node::light::refdata::RefData;
use meme_node::light::verifier::{BlockReport, LightVerifier, Tip};
use meme_node::light::{LightNode, NodeCfg};

const DST: &[u8] = b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";
const TIP_H: u64 = 100;
const TIP_SLOT: u64 = 5000;
const TIP_ROOT: B32 = [9; 32];

struct Chain {
    sk: blst::min_pk::SecretKey,
    pk: Vec<u8>,
}

impl Chain {
    fn new() -> Self {
        let sk = blst::min_pk::SecretKey::key_gen(&[7u8; 32], &[]).unwrap();
        let pk = sk.sk_to_pk().to_bytes().to_vec();
        Chain { sk, pk }
    }
    fn verifier(&self) -> LightVerifier {
        let mut v = LightVerifier::new(RefData::bundled().unwrap());
        v.tip = Some(Tip { height: TIP_H, slot: TIP_SLOT, root: TIP_ROOT });
        v.rd.pubkeys.insert(header::key_id(&self.pk), self.pk.clone());
        v
    }
}

fn section(sid: u16, items: &[Vec<u8>]) -> Vec<u8> {
    let mut o = sid.to_be_bytes().to_vec();
    o.extend((items.len() as u32).to_be_bytes());
    for it in items {
        o.extend((it.len() as u32).to_be_bytes());
        o.extend(it);
    }
    o
}

fn ctx(slot: u64, rule: u32, parent: &B32) -> Vec<u8> {
    let ms = 1_794_571_200_000u64 + 30_000 * slot;
    let mut c = Vec::new();
    c.extend(slot.to_be_bytes());
    c.extend(ms.to_be_bytes());
    c.extend((slot / 8).to_be_bytes());
    c.extend(((ms / 86_400_000) as u32).to_be_bytes());
    c.extend(rule.to_be_bytes());
    c.extend(parent);
    c.resize(128, 0);
    c
}

/// A transaction of an op type this build has no EIP-712 types for (0x0a01 v1), well formed otherwise.
fn unknown_tx(op: u16) -> Vec<u8> {
    let mut t = vec![0x40, 0x01, 0x00, 0x01];
    t.extend(NETWORK_ID);
    t.extend(1u32.to_be_bytes()); // rule version
    t.extend([1u8; 32]); // principal
    t.push(1); // key type
    t.extend([2u8; 32]); // key id
    t.push(0); // auth ref absent
    t.extend(0u32.to_be_bytes()); // lane
    t.extend(1u64.to_be_bytes()); // nonce
    t.extend(0u64.to_be_bytes());
    t.extend(u64::MAX.to_be_bytes());
    t.push(0); // eth ref absent
    t.push(0); // fee mode
    t.push(0); // sponsor absent
    t.extend(0u128.to_be_bytes());
    t.extend(0u64.to_be_bytes());
    t.extend(0u128.to_be_bytes());
    t.extend(op.to_be_bytes());
    t.extend(1u16.to_be_bytes());
    t.extend([0xAA; 40]); // op body in a layout this build does not know
    t.extend(1u32.to_be_bytes()); // one signature
    t.push(1);
    t.push(1);
    t.extend(65u32.to_be_bytes());
    t.extend([3u8; 65]);
    t.extend(0u32.to_be_bytes()); // empty proof
    t
}

fn body_bytes(version: u16, sections: &[Vec<u8>]) -> Vec<u8> {
    let mut b = version.to_be_bytes().to_vec();
    b.extend((sections.len() as u32).to_be_bytes());
    for s in sections {
        b.extend(s);
    }
    b
}

/// Build a block signed by the test key. `body_root`: None computes the real root (only possible with understood content).
fn block(c: &Chain, parent: &B32, height: u64, rule: u32, body: Vec<u8>, body_root: Option<B32>, empty_results: bool) -> (BlockMessage, Vec<u8>) {
    block_at(c, parent, height, TIP_SLOT + (height - TIP_H), rule, body, body_root, empty_results)
}

#[allow(clippy::too_many_arguments)]
fn block_at(c: &Chain, parent: &B32, height: u64, slot: u64, rule: u32, body: Vec<u8>, body_root: Option<B32>, empty_results: bool) -> (BlockMessage, Vec<u8>) {
    let root_of_body = body_root.unwrap_or_else(|| {
        let b = body::parse_body(&body).unwrap();
        body::body_root(&b.sections).unwrap()
    });
    let mut h = Vec::new();
    h.extend(NETWORK_ID);
    h.extend(rule.to_be_bytes());
    h.extend(slot.to_be_bytes());
    h.extend(height.to_be_bytes());
    h.extend(parent);
    h.extend(header::key_id(&c.pk));
    h.extend(c.sk.sign(&header::randao_msg(slot), DST, &[]).to_bytes()); // randao reveal
    h.extend([0u8; 32]); // state root
    h.extend(root_of_body);
    h.extend(if empty_results { EMPTY_RESULTS_ROOT } else { [5u8; 32] });
    h.extend(((body.len() + 2) as u32).to_be_bytes());
    h.extend(0u16.to_be_bytes()); // f12
    h.extend(0u32.to_be_bytes()); // no resources
    h.extend([0u8; 96]);
    let root = header::block_root(&header::parse_header(&h).unwrap());
    let n = h.len();
    h[n - 96..].copy_from_slice(&c.sk.sign(&header::proposal_msg(slot, &root), DST, &[]).to_bytes());
    let raw = BlockMessage::encode(&h, &body);
    (BlockMessage::parse(&raw).unwrap(), raw)
}

fn plain_body(slot: u64, rule: u32, parent: &B32, extra: Vec<Vec<u8>>) -> Vec<u8> {
    let mut secs = vec![section(1, &[ctx(slot, rule, parent)])];
    secs.extend(extra);
    body_bytes(1, &secs)
}

fn rule_now(v: &LightVerifier) -> u32 {
    v.rd.rule_at(TIP_SLOT + 1)
}

/// Failures other than the two a synthetic chain always has (the test key is in no roster; fork choice has no parent block).
fn real_failures(rep: &BlockReport) -> Vec<String> {
    rep.failures.iter().filter(|f| !matches!(f.check.as_str(), "proposer" | "forkchoice")).map(|f| format!("{}: {}", f.check, f.why)).collect()
}

fn skips(rep: &BlockReport, check: &str) -> usize {
    rep.skips.iter().filter(|s| s.0 == check).count()
}

#[test]
fn control_block_with_understood_content_is_fully_verified() {
    let c = Chain::new();
    let mut v = c.verifier();
    let rule = rule_now(&v);
    let (m, _) = block(&c, &TIP_ROOT, TIP_H + 1, rule, plain_body(TIP_SLOT + 1, rule, &TIP_ROOT, vec![]), None, true);
    let rep = v.on_block(&m);
    assert!(rep.accepted, "{rep:?}");
    assert!(rep.partial.is_empty() && rep.unsupported.is_none());
    assert_eq!(v.compat, Default::default());
    assert_eq!(skips(&rep, "body_root"), 0);
}

#[test]
fn unknown_tx_type_is_partially_verified_and_flagged() {
    let c = Chain::new();
    let mut v = c.verifier();
    let rule = rule_now(&v);
    let txs = section(6, &[unknown_tx(0x0a01), unknown_tx(0x0a01), unknown_tx(0x0b02)]);
    // the header's body root cannot be reproduced by this build, so any value stands in for the chain's
    let (m, _) = block(&c, &TIP_ROOT, TIP_H + 1, rule, plain_body(TIP_SLOT + 1, rule, &TIP_ROOT, vec![txs]), Some([0x77; 32]), false);
    let rep = v.on_block(&m);
    assert!(rep.accepted, "partially understood blocks advance the chain: {rep:?}");
    assert_eq!(v.hard_refusals, 0);
    assert!(real_failures(&rep).is_empty(), "{:?}", rep.failures);
    assert_eq!(v.tip().unwrap().0, TIP_H + 1);
    // not claimed verified: body root and results root are skips with the reason, the block is counted as partial
    assert_eq!(skips(&rep, "body_root"), 1);
    assert!(rep.skips.iter().any(|s| s.0 == "body_root" && s.1.contains("unknown tx type 0x0a01 v1")));
    assert_eq!(skips(&rep, "results_root"), 1);
    assert!(rep.partial.iter().any(|p| p.contains("0x0b02")));
    assert!(v.compat.needs_update);
    assert_eq!((v.compat.partially_verified_blocks, v.compat.unknown_tx_blocks, v.compat.unknown_txs), (1, 1, 3));
    assert_eq!(v.compat.unknown_tx_types.get("0x0a01 v1"), Some(&2));
    assert_eq!(v.compat.unknown_tx_types.get("0x0b02 v1"), Some(&1));
    assert_eq!(v.compat.first_unsupported_height, Some(TIP_H + 1));
    assert!(v.compat.first_unsupported_reason.as_deref().unwrap().contains("unknown tx type"));
    assert_eq!(v.compat.acc_gap_since, Some(TIP_H + 1));
    assert_eq!(v.compat.stopped_at, None);

    // the next, fully understood block still extends the chain, but the accumulators and the state root stay unverifiable
    let rule = rule_now(&v);
    let (m2, _) = block(&c, &m.root, TIP_H + 2, rule, plain_body(TIP_SLOT + 2, rule, &m.root, vec![]), None, true);
    let rep2 = v.on_block(&m2);
    assert!(rep2.accepted, "{rep2:?}");
    assert!(rep2.partial.is_empty());
    assert_eq!(skips(&rep2, "beside"), 1);
    assert_eq!(skips(&rep2, "state_root"), 1);
    assert!(real_failures(&rep2).is_empty(), "{:?}", rep2.failures);
    assert_eq!(v.compat.first_unsupported_height, Some(TIP_H + 1), "the first one stays");
}

#[test]
fn unknown_envelope_and_unreadable_tx_do_not_panic() {
    let c = Chain::new();
    for bad in [vec![0x40, 0x01, 0x00, 0x02, 9, 9, 9], vec![1, 2, 3], vec![], unknown_tx(0x0901)[..300].to_vec()] {
        let mut v = c.verifier();
        let rule = rule_now(&v);
        let (m, _) = block(&c, &TIP_ROOT, TIP_H + 1, rule, plain_body(TIP_SLOT + 1, rule, &TIP_ROOT, vec![section(6, &[bad])]), Some([1; 32]), false);
        let rep = v.on_block(&m);
        assert!(rep.accepted && v.hard_refusals == 0, "{rep:?}");
        assert!(v.compat.needs_update && v.compat.unknown_tx_blocks == 1);
    }
}

#[test]
fn unknown_section_and_item_kinds_are_partial_not_refused() {
    let c = Chain::new();
    let mut v = c.verifier();
    let rule = rule_now(&v);
    let extra = vec![section(9, &[vec![1, 2, 3]]), section(4, &[vec![0, 7, 1, 2, 3, 4]])];
    let (m, _) = block(&c, &TIP_ROOT, TIP_H + 1, rule, plain_body(TIP_SLOT + 1, rule, &TIP_ROOT, extra), Some([0x42; 32]), true);
    let rep = v.on_block(&m);
    assert!(rep.accepted, "{rep:?}");
    assert!(real_failures(&rep).is_empty(), "{:?}", rep.failures);
    assert!(rep.partial.iter().any(|p| p.contains("unknown body section 9")));
    assert!(rep.partial.iter().any(|p| p.contains("unknown section-4 item kind 7")));
    assert_eq!(skips(&rep, "body_root"), 1);
    assert!(v.compat.needs_update);
    assert_eq!(v.compat.unknown_tx_blocks, 0);
}

#[test]
fn tampered_body_of_an_understood_block_is_still_a_hard_refusal() {
    let c = Chain::new();
    let mut v = c.verifier();
    let rule = rule_now(&v);
    let (m, _) = block(&c, &TIP_ROOT, TIP_H + 1, rule, plain_body(TIP_SLOT + 1, rule, &TIP_ROOT, vec![]), Some([0x11; 32]), true);
    let rep = v.on_block(&m);
    assert!(!rep.accepted && rep.unsupported.is_none());
    assert!(rep.failures.iter().any(|f| f.check == "body_root"));
    assert_eq!(v.hard_refusals, 1);
    assert!(!v.compat.needs_update, "tampering is not 'newer rules'");
}

#[test]
fn unknown_body_version_stops_with_a_reason_and_no_failure() {
    let c = Chain::new();
    let mut v = c.verifier();
    let rule = rule_now(&v);
    let body = body_bytes(2, &[section(1, &[ctx(TIP_SLOT + 1, rule, &TIP_ROOT)])]);
    let (m, _) = block(&c, &TIP_ROOT, TIP_H + 1, rule, body, Some([0x55; 32]), true);
    let rep = v.on_block(&m);
    assert!(!rep.accepted && rep.failures.is_empty());
    assert!(rep.unsupported.as_deref().unwrap().contains("body version 2"));
    assert_eq!((v.hard_refusals, v.total_failures), (0, 0));
    assert_eq!(v.tip().unwrap().0, TIP_H, "the chain does not advance");
    assert_eq!(v.compat.stopped_at, Some(TIP_H + 1));
    assert!(v.compat.needs_update);
    // a side block in an unreadable body is not processed either, and never reaches fork choice
    let rep = v.on_side_block(&m);
    assert!(rep.unsupported.is_some() && !rep.accepted);
}

#[test]
fn rule_newer_than_the_schedule_is_flagged() {
    let c = Chain::new();
    let mut v = c.verifier();
    let newer = v.max_rule() + 1;
    let (m, _) = block(&c, &TIP_ROOT, TIP_H + 1, newer, plain_body(TIP_SLOT + 1, newer, &TIP_ROOT, vec![]), None, true);
    let rep = v.on_block(&m);
    assert!(rep.accepted, "{rep:?}");
    assert_eq!(skips(&rep, "rule"), 1);
    assert!(rep.partial.iter().any(|p| p.contains("newer than this build")));
    assert!(v.compat.needs_update);
    assert_eq!(v.compat.acc_gap_since, Some(TIP_H + 1));
    assert!(rep.failures.iter().all(|f| f.check != "rule"));
}

/// A live v28 block: header rule 6 at slot 47521 (first rule-6 header on the chain, height 43511). The rule check passes against the
/// observed schedule (rule 6 from slot 47520); the state transitions of rule 6 are not modelled, so the block is only partly verified
/// and the state root is off from there. Never a `rule` failure.
#[test]
fn rule_6_block_passes_the_rule_check_and_is_partial() {
    let c = Chain::new();
    let mut v = c.verifier();
    assert_eq!(v.max_rule(), 19);
    assert_eq!(v.rd.rule_at(47_519), 5);
    assert_eq!(v.rd.rule_at(47_520), 6);
    let (tip_h, tip_slot) = (43_510u64, 47_519u64);
    v.tip = Some(Tip { height: tip_h, slot: tip_slot, root: TIP_ROOT });
    let slot = 47_521;
    let (m, _) = block_at(&c, &TIP_ROOT, tip_h + 1, slot, 6, plain_body(slot, 6, &TIP_ROOT, vec![]), None, true);
    let rep = v.on_block(&m);
    assert!(rep.accepted, "{rep:?}");
    assert_eq!(skips(&rep, "rule"), 0);
    assert!(rep.failures.iter().all(|f| f.check != "rule"), "{:?}", rep.failures);
    assert!(rep.partial.iter().any(|p| p.contains("rule 6") && p.contains("not recomputed")), "{:?}", rep.partial);
    assert_eq!(v.compat.acc_gap_since, Some(tip_h + 1));
    assert!(v.compat.needs_update);
}

/// A rule-5 header at a rule-6 slot is a real mismatch and still fails; the schedule is not just widened.
#[test]
fn rule_5_header_at_a_rule_6_slot_fails_the_rule_check() {
    let c = Chain::new();
    let mut v = c.verifier();
    let (tip_h, tip_slot) = (43_510u64, 47_519u64);
    v.tip = Some(Tip { height: tip_h, slot: tip_slot, root: TIP_ROOT });
    let slot = 47_521;
    let (m, _) = block_at(&c, &TIP_ROOT, tip_h + 1, slot, 5, plain_body(slot, 5, &TIP_ROOT, vec![]), None, true);
    let rep = v.on_block(&m);
    assert!(rep.failures.iter().any(|f| f.check == "rule"), "{:?}", rep.failures);
}

/// Rule 8 (validator 0.30.0, first header at height 49159, slot 53280 = first slot of day 20789): in the schedule now, so the rule check passes
/// (a rule-7 header at 53279, a rule-8 header at 53280); its state transitions are not modelled, so the block is partly verified like rule 6 and 7
/// (state root not recomputed). Never a `rule` failure, and no longer "newer than this build".
#[test]
fn rule_8_block_passes_the_rule_check_and_is_partial() {
    let c = Chain::new();
    let mut v = c.verifier();
    assert_eq!((v.rd.rule_at(53_279), v.rd.rule_at(53_280)), (7, 8));
    let (tip_h, tip_slot) = (49_158u64, 53_279u64);
    v.tip = Some(Tip { height: tip_h, slot: tip_slot, root: TIP_ROOT });
    let slot = 53_280;
    let (m, _) = block_at(&c, &TIP_ROOT, tip_h + 1, slot, 8, plain_body(slot, 8, &TIP_ROOT, vec![]), None, true);
    let rep = v.on_block(&m);
    assert!(rep.accepted, "{rep:?}");
    assert_eq!(skips(&rep, "rule"), 0);
    assert!(rep.failures.iter().all(|f| f.check != "rule"), "{:?}", rep.failures);
    assert!(rep.partial.iter().any(|p| p.contains("rule 8") && p.contains("not recomputed")), "{:?}", rep.partial);
    assert!(!rep.partial.iter().any(|p| p.contains("newer than this build")), "{:?}", rep.partial);
}

/// A rule-7 header at a rule-8 slot (or the reverse) is a real mismatch and fails the rule check.
#[test]
fn rule_7_header_at_a_rule_8_slot_fails_the_rule_check() {
    let c = Chain::new();
    let mut v = c.verifier();
    let (tip_h, tip_slot) = (49_158u64, 53_279u64);
    v.tip = Some(Tip { height: tip_h, slot: tip_slot, root: TIP_ROOT });
    let slot = 53_280;
    let (m, _) = block_at(&c, &TIP_ROOT, tip_h + 1, slot, 7, plain_body(slot, 7, &TIP_ROOT, vec![]), None, true);
    let rep = v.on_block(&m);
    assert!(rep.failures.iter().any(|f| f.check == "rule"), "{:?}", rep.failures);
}

/// Rule 9 (official 0.31.0, slot 56160 = first slot of day 20790): in the schedule, so the rule check passes at 56160 and a rule-8 header there fails.
#[test]
fn rule_9_block_passes_the_rule_check_and_is_partial() {
    let c = Chain::new();
    let mut v = c.verifier();
    assert_eq!((v.rd.rule_at(56_159), v.rd.rule_at(56_160)), (8, 9));
    let (tip_h, tip_slot) = (51_000u64, 56_159u64);
    v.tip = Some(Tip { height: tip_h, slot: tip_slot, root: TIP_ROOT });
    let (m, _) = block_at(&c, &TIP_ROOT, tip_h + 1, 56_160, 9, plain_body(56_160, 9, &TIP_ROOT, vec![]), None, true);
    let rep = v.on_block(&m);
    assert!(rep.accepted, "{rep:?}");
    assert_eq!(skips(&rep, "rule"), 0);
    assert!(rep.failures.iter().all(|f| f.check != "rule"), "{:?}", rep.failures);
    assert!(rep.partial.iter().any(|p| p.contains("rule 9") && p.contains("not recomputed")), "{:?}", rep.partial);
    let mut v2 = c.verifier();
    v2.tip = Some(Tip { height: tip_h, slot: tip_slot, root: TIP_ROOT });
    let (m8, _) = block_at(&c, &TIP_ROOT, tip_h + 1, 56_160, 8, plain_body(56_160, 8, &TIP_ROOT, vec![]), None, true);
    assert!(v2.on_block(&m8).failures.iter().any(|f| f.check == "rule"));
}

/// Rules 12 to 19 are in the table (slots 67,680 .. 110,880): the rule check passes at and after each activation slot, the block is only partly verified
/// (state root not recomputed: the new end-of-block queues are not modelled), and never a `rule` or `state_root` failure. A header that claims the
/// next rule one slot too early is a plain `rule` failure. Rule 20 is "newer than this build" (Skip, partial).
#[test]
fn rules_12_to_19_pass_the_rule_check_and_are_partial() {
    let c = Chain::new();
    for (rule, slot) in [(12u32, 67_680u64), (13, 70_560), (14, 73_440), (15, 76_320), (16, 79_200), (17, 93_600), (18, 99_360), (19, 110_880)] {
        let mut v = c.verifier();
        assert_eq!((v.rd.rule_at(slot - 1), v.rd.rule_at(slot)), (rule - 1, rule));
        let (tip_h, tip_slot) = (60_000u64, slot - 1);
        v.tip = Some(Tip { height: tip_h, slot: tip_slot, root: TIP_ROOT });
        let (m, _) = block_at(&c, &TIP_ROOT, tip_h + 1, slot, rule, plain_body(slot, rule, &TIP_ROOT, vec![]), None, true);
        let rep = v.on_block(&m);
        assert!(rep.accepted, "rule {rule}: {rep:?}");
        assert_eq!(skips(&rep, "rule"), 0, "rule {rule}");
        assert!(rep.failures.iter().all(|f| f.check != "rule" && f.check != "state_root" && f.check != "exec_root"), "rule {rule}: {:?}", rep.failures);
        assert!(rep.partial.iter().any(|p| p.contains(&format!("rule {rule}")) && p.contains("not recomputed")), "rule {rule}: {:?}", rep.partial);
        assert_eq!(v.compat.acc_gap_since, Some(tip_h + 1));
        assert!(v.compat.needs_update);
        // the same block one slot earlier is still the previous rule: the claim is refused by the rule check
        let mut early = c.verifier();
        early.tip = Some(Tip { height: tip_h, slot: tip_slot - 1, root: TIP_ROOT });
        let (m2, _) = block_at(&c, &TIP_ROOT, tip_h + 1, slot - 1, rule, plain_body(slot - 1, rule, &TIP_ROOT, vec![]), None, true);
        assert!(early.on_block(&m2).failures.iter().any(|f| f.check == "rule"), "rule {rule} one slot early");
    }
}

/// Under rule 19 a transaction of a registry op (0x1504 POOL_SWAP v1, 0x0a01 FEE_SPONSOR_SET v1) is skipped and counted as "work unknown"; a code that is not in the
/// registry (0xfff0) is counted as unknown only. Before the op's first rule (0x1504 under rule 18) it is unknown too. None of them is a failure.
#[test]
fn registry_ops_are_skipped_and_counted_as_work_unknown_not_failed() {
    let c = Chain::new();
    for (rule, slot, want_work) in [(19u32, 110_880u64, 2u64), (18, 99_360, 1)] {
        let mut v = c.verifier();
        let (tip_h, tip_slot) = (60_000u64, slot - 1);
        v.tip = Some(Tip { height: tip_h, slot: tip_slot, root: TIP_ROOT });
        let txs = section(6, &[unknown_tx(0x1504), unknown_tx(0x0a01), unknown_tx(0xfff0)]);
        let (m, _) = block_at(&c, &TIP_ROOT, tip_h + 1, slot, rule, plain_body(slot, rule, &TIP_ROOT, vec![txs]), Some([0x77; 32]), false);
        let rep = v.on_block(&m);
        assert!(rep.accepted, "rule {rule}: {rep:?}");
        assert_eq!(v.hard_refusals, 0);
        assert!(real_failures(&rep).is_empty(), "rule {rule}: {:?}", rep.failures);
        assert_eq!((v.compat.unknown_txs, v.compat.work_unknown_txs), (3, want_work), "rule {rule}");
        assert_eq!(v.compat.unknown_tx_types.get("0xfff0 v1"), Some(&1));
        assert!(rep.failures.iter().all(|f| f.check != "state_root" && f.check != "exec_root"));
    }
}

/// Rule 20 does not exist in the table: "newer than this build" (Skip, partial), never a failure.
#[test]
fn rule_20_stays_newer_than_the_schedule() {
    let c = Chain::new();
    let mut v = c.verifier();
    let (tip_h, tip_slot) = (60_000u64, 119_999u64);
    v.tip = Some(Tip { height: tip_h, slot: tip_slot, root: TIP_ROOT });
    let slot = 120_001;
    let (m, _) = block_at(&c, &TIP_ROOT, tip_h + 1, slot, 20, plain_body(slot, 20, &TIP_ROOT, vec![]), None, true);
    let rep = v.on_block(&m);
    assert!(rep.accepted, "{rep:?}");
    assert_eq!(skips(&rep, "rule"), 1);
    assert!(rep.partial.iter().any(|p| p.contains("newer than this build")));
    assert!(rep.failures.iter().all(|f| f.check != "rule"));
}

/// Rule 7 (validator 0.29.0, first header at height 46328, slot 50400 = first slot of day 20788): in the observed schedule, so the rule check
/// passes; its state transitions are not modelled, so the block is only partly verified like a rule-6 block. Never a `rule` failure.
#[test]
fn rule_7_block_passes_the_rule_check_and_is_partial() {
    let c = Chain::new();
    let mut v = c.verifier();
    assert_eq!((v.rd.rule_at(50_399), v.rd.rule_at(50_400)), (6, 7));
    let (tip_h, tip_slot) = (46_327u64, 50_399u64);
    v.tip = Some(Tip { height: tip_h, slot: tip_slot, root: TIP_ROOT });
    let slot = 50_400;
    let (m, _) = block_at(&c, &TIP_ROOT, tip_h + 1, slot, 7, plain_body(slot, 7, &TIP_ROOT, vec![]), None, true);
    let rep = v.on_block(&m);
    assert!(rep.accepted, "{rep:?}");
    assert_eq!(skips(&rep, "rule"), 0);
    assert!(rep.failures.iter().all(|f| f.check != "rule"), "{:?}", rep.failures);
    assert!(rep.partial.iter().any(|p| p.contains("rule 7") && p.contains("not recomputed")), "{:?}", rep.partial);
}

#[test]
fn bad_signature_under_a_newer_rule_is_refused_and_explained() {
    let c = Chain::new();
    let mut v = c.verifier();
    let newer = v.max_rule() + 1;
    let (m, raw) = block(&c, &TIP_ROOT, TIP_H + 1, newer, plain_body(TIP_SLOT + 1, newer, &TIP_ROOT, vec![]), None, true);
    let mut bad = raw.clone();
    let n = bad.len();
    // flip a bit of the proposal signature (it sits before the body, so locate it from the header size)
    let sig_end = 8 + m.header.size;
    bad[sig_end - 1] ^= 1;
    assert_ne!(bad, raw);
    let _ = n;
    let rep = v.on_block(&BlockMessage::parse(&bad).unwrap());
    assert!(!rep.accepted);
    assert!(rep.failures.iter().any(|f| f.check == "proposal_sig"));
    assert!(v.compat.needs_update && v.compat.first_unsupported_reason.as_deref().unwrap().contains("rules"));
}

#[test]
fn record_versions_unknown_to_this_build_are_classified() {
    let c = Chain::new();
    let v = c.verifier();
    let rule = rule_now(&v);
    let (_, raw) = block(&c, &TIP_ROOT, TIP_H + 1, rule, plain_body(TIP_SLOT + 1, rule, &TIP_ROOT, vec![]), None, true);
    assert_eq!(compat::unsupported_raw(&raw), None);
    let mut r2 = raw.clone();
    r2[3] = 2;
    assert!(compat::unsupported_raw(&r2).unwrap().contains("block record version 0x0002"));
    assert!(BlockMessage::parse(&r2).is_err());
    let mut r3 = raw.clone();
    r3[7] = 5;
    assert!(compat::unsupported_raw(&r3).unwrap().contains("signed header record version 0x0005"));
    let mut r4 = raw.clone();
    let at = 8 + header::parse_header(&raw[8..]).unwrap().size;
    r4[at + 1] = 9;
    assert!(compat::unsupported_raw(&r4).unwrap().contains("body record tag"));
    // truncations and noise never panic
    for n in 0..raw.len().min(400) {
        let _ = compat::unsupported_raw(&raw[..n]);
        let _ = BlockMessage::parse(&raw[..n]);
    }
}

#[test]
fn node_reports_partial_verification_and_never_panics() {
    let c = Chain::new();
    let dir = std::env::temp_dir().join(format!("meme-light-newer-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut node = LightNode::open(&dir, NodeCfg::default()).unwrap();
    node.v.tip = Some(Tip { height: TIP_H, slot: TIP_SLOT, root: TIP_ROOT });
    node.v.rd.pubkeys.insert(header::key_id(&c.pk), c.pk.clone());
    let rule = node.v.rd.rule_at(TIP_SLOT + 1);
    let st = node.status();
    assert!(!st.needs_update && st.unsupported.is_none());
    let txs = section(6, &[unknown_tx(0x0c01)]);
    let (m, raw) = block(&c, &TIP_ROOT, TIP_H + 1, rule, plain_body(TIP_SLOT + 1, rule, &TIP_ROOT, vec![txs]), Some([3; 32]), false);
    let rep = node.on_chain_block(&m, &raw);
    assert!(rep.accepted);
    let st = node.status();
    assert!(st.needs_update);
    assert!(st.unsupported.as_deref().unwrap().contains("partially verified"), "{:?}", st.unsupported);
    let j: serde_json::Value = serde_json::from_str(&node.write_status()).unwrap();
    assert_eq!(j["needs_update"], true);
    assert_eq!(j["compat"]["unknown_tx_blocks"], 1);
    assert_eq!(j["compat"]["first_unsupported_height"], TIP_H + 1);
    assert!(node.drain_log().iter().any(|l| l.contains("PARTIALLY verified")));
    // a checkpoint keeps the accumulator hole across a restart
    node.checkpoint().unwrap();
    drop(node);
    let node = LightNode::open(&dir, NodeCfg::default()).unwrap();
    assert_eq!(node.compat().acc_gap_since, Some(TIP_H + 1));
    // an unreadable record in a by-range answer stops verification with a reason
    let mut node = node;
    node.note_unsupported_format(Some(TIP_H + 2), "block record version 0x0002 (this build reads 0x0001)", true);
    let st = node.status();
    assert_eq!(st.compat.stopped_at, Some(TIP_H + 2));
    assert!(st.unsupported.unwrap().contains("verification stopped at height"));
    // gossip is not authenticated: one or two messages in an unknown format do not flip the state, three do
    let dir2 = std::env::temp_dir().join(format!("meme-light-newer2-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir2);
    std::fs::create_dir_all(&dir2).unwrap();
    let mut n2 = LightNode::open(&dir2, NodeCfg::default()).unwrap();
    for i in 1..=3 {
        n2.note_unsupported_format(None, "block record version 0x0003 (this build reads 0x0001)", false);
        assert_eq!(n2.status().needs_update, i == 3);
    }
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&dir2);
}

// ---- body layout newer than understood (0.3.14): rules above compat::KNOWN_BODY_RULE degrade instead of stopping the stream

fn at_rule(c: &Chain, rule: u32, slot: u64) -> LightVerifier {
    let mut v = c.verifier();
    assert_eq!((v.rd.rule_at(slot - 1), v.rd.rule_at(slot)), (rule - 1, rule), "test slot is the first slot of rule {rule}");
    v.tip = Some(Tip { height: 60_000, slot: slot - 1, root: TIP_ROOT });
    v
}

#[test]
fn rule_16_body_root_that_cannot_be_reproduced_is_accepted_as_layout_newer() {
    let c = Chain::new();
    let (rule, slot) = (16u32, 79_200u64);
    let mut v = at_rule(&c, rule, slot);
    let (m, _) = block_at(&c, &TIP_ROOT, 60_001, slot, rule, plain_body(slot, rule, &TIP_ROOT, vec![]), Some([0x11; 32]), true);
    let rep = v.on_block(&m);
    assert!(rep.accepted, "{rep:?}");
    assert_eq!(v.hard_refusals, 0);
    assert_eq!(skips(&rep, "body_root"), 1);
    assert!(rep.partial.iter().any(|p| p.contains("body not understood for rule 16")), "{:?}", rep.partial);
    assert_eq!((v.compat.layout_newer_blocks, v.compat.first_layout_newer_height, v.compat.last_layout_newer_height), (1, Some(60_001), Some(60_001)));
    assert_eq!(v.compat.acc_gap_since, Some(60_001));
    assert!(v.compat.partially_verified_blocks >= 1 && v.compat.needs_update);
    // the layout alone is no reason to ask for an update
    assert!(!v.compat.update_required, "{:?}", v.compat);
    assert_eq!(v.compat.headline().unwrap(), "Block 60001's layout is newer than this version understands; checked its header, signature and block maker only.");
    assert_eq!(v.tip.as_ref().unwrap().height, 60_001);
}

#[test]
fn rule_16_body_that_does_not_parse_is_accepted_as_layout_newer() {
    let c = Chain::new();
    let (rule, slot) = (16u32, 79_200u64);
    let mut v = at_rule(&c, rule, slot);
    let mut body = plain_body(slot, rule, &TIP_ROOT, vec![]);
    body.extend([1, 2, 3]); // trailing bytes: a layout this build does not know
    let (m, raw) = block_at(&c, &TIP_ROOT, 60_001, slot, rule, body, Some([0x22; 32]), false);
    assert!(m.body_acceptable());
    assert_eq!(BlockMessage::parse(&raw).unwrap().root, m.root, "the bytes are kept as they came");
    let rep = v.on_block(&m);
    assert!(rep.accepted, "{rep:?}");
    assert_eq!(v.compat.layout_newer_blocks, 1);
    assert!(!v.compat.update_required);
    // a body cut short, too
    let mut v2 = at_rule(&c, rule, slot);
    let mut cut = plain_body(slot, rule, &TIP_ROOT, vec![]);
    cut.truncate(cut.len() - 20);
    let (m2, _) = block_at(&c, &TIP_ROOT, 60_001, slot, rule, cut, Some([0x33; 32]), true);
    assert!(v2.on_block(&m2).accepted);
}

#[test]
fn rule_16_still_enforces_every_check_that_does_not_need_the_body() {
    let c = Chain::new();
    let (rule, slot) = (16u32, 79_200u64);
    // header signature
    let mut v = at_rule(&c, rule, slot);
    let (mut m, _) = block_at(&c, &TIP_ROOT, 60_001, slot, rule, plain_body(slot, rule, &TIP_ROOT, vec![]), Some([0x11; 32]), true);
    m.header.signature[5] ^= 1;
    let rep = v.on_block(&m);
    assert!(!rep.accepted && rep.failures.iter().any(|f| f.check == "proposal_sig"), "{rep:?}");
    // randao
    let mut v = at_rule(&c, rule, slot);
    let (mut m, _) = block_at(&c, &TIP_ROOT, 60_001, slot, rule, plain_body(slot, rule, &TIP_ROOT, vec![]), Some([0x11; 32]), true);
    m.header.randao_reveal[3] ^= 1;
    assert!(!v.on_block(&m).accepted);
    // parent
    let mut v = at_rule(&c, rule, slot);
    let (m, _) = block_at(&c, &[7; 32], 60_001, slot, rule, plain_body(slot, rule, &[7; 32], vec![]), Some([0x11; 32]), true);
    let rep = v.on_block(&m);
    assert!(!rep.accepted && rep.failures.iter().any(|f| f.check == "parent"), "{rep:?}");
    // rule against the schedule: a rule-16 claim one slot early
    let mut early = c.verifier();
    early.tip = Some(Tip { height: 60_000, slot: slot - 2, root: TIP_ROOT });
    let (m, _) = block_at(&c, &TIP_ROOT, 60_001, slot - 1, rule, plain_body(slot - 1, rule, &TIP_ROOT, vec![]), Some([0x11; 32]), true);
    assert!(early.on_block(&m).failures.iter().any(|f| f.check == "rule"));
    // unknown proposer
    let mut v = at_rule(&c, rule, slot);
    v.rd.pubkeys.clear();
    let (m, _) = block_at(&c, &TIP_ROOT, 60_001, slot, rule, plain_body(slot, rule, &TIP_ROOT, vec![]), Some([0x11; 32]), true);
    assert!(!v.on_block(&m).accepted);
}

#[test]
fn rule_11_and_below_stay_fail_closed_on_a_body_root_mismatch() {
    let c = Chain::new();
    // slot 67679 is the last slot of rule 11
    let slot = 67_679u64;
    let mut v = c.verifier();
    v.tip = Some(Tip { height: 60_000, slot: slot - 1, root: TIP_ROOT });
    assert_eq!(v.rd.rule_at(slot), 11);
    let (m, _) = block_at(&c, &TIP_ROOT, 60_001, slot, 11, plain_body(slot, 11, &TIP_ROOT, vec![]), Some([0x11; 32]), true);
    assert!(!m.body_acceptable());
    let rep = v.on_block(&m);
    assert!(!rep.accepted && rep.failures.iter().any(|f| f.check == "body_root"), "{rep:?}");
    assert_eq!((v.hard_refusals, v.compat.layout_newer_blocks), (1, 0));
    // and an unparsable body under rule 11
    let mut v = c.verifier();
    v.tip = Some(Tip { height: 60_000, slot: slot - 1, root: TIP_ROOT });
    let mut body = plain_body(slot, 11, &TIP_ROOT, vec![]);
    body.push(9);
    let (m, _) = block_at(&c, &TIP_ROOT, 60_001, slot, 11, body, Some([0x11; 32]), true);
    assert!(!v.on_block(&m).accepted);
}

#[test]
fn rule_16_with_an_unreadable_body_version_still_stops() {
    let c = Chain::new();
    let (rule, slot) = (16u32, 79_200u64);
    let mut v = at_rule(&c, rule, slot);
    let (m, _) = block_at(&c, &TIP_ROOT, 60_001, slot, rule, body_bytes(2, &[section(1, &[ctx(slot, rule, &TIP_ROOT)])]), Some([0x11; 32]), true);
    let rep = v.on_block(&m);
    assert!(!rep.accepted && rep.unsupported.is_some());
    assert!(v.compat.update_required && v.compat.stopped_at == Some(60_001));
}

// ---- the real block 81,503 (rule 16, the first block with a WAVE_POLICY_REPLACE): public chain data, refused by 0.3.13

fn real_block(file: &str) -> BlockMessage {
    let raw = unhex(std::fs::read_to_string(file).unwrap().trim().trim_start_matches("0x")).unwrap();
    BlockMessage::parse(&raw).unwrap()
}

/// Two bugs of 0.3.13 made the body root of this block differ from the header's: the EIP-712 type of `DecisionConfig` lacked the four fields rule 7 added
/// (`ballots`, `threshold`, `holdMs`, `maxWinners`; official `chain-tx` schema.rs, "P61 1.16 (rule version 7)"), and an absent optional struct hashed as 32 zero
/// bytes where EIP-712 sees the zero value of the inner type (official `Registry::enc_data`, `Opt(inner)` is transparent), the `decision` field here.
#[test]
fn real_block_81503_wave_policy_replace_recomputes_its_body_root() {
    let m = real_block("testdata/block-81503-wave-policy-replace.hex");
    assert_eq!((m.header.height, m.header.rule), (81_503, 16));
    assert!(m.body_root_matches().unwrap(), "body root of block 81503");
    let a = compat::analyze_strict(&m);
    assert!(a.root == compat::RootState::Match && a.degraded.is_none() && a.unknown_txs.is_empty(), "{:?} {:?}", a.problem, a.notes);
    // the EIP-712 type hash the official registry pins for WAVE_POLICY_REPLACE (data/rule19-op-bodies.json, typeHash)
    let ts = meme_node::opschema::type_string(0x502, 1).unwrap();
    assert_eq!(hex0x(&k(&[ts.as_bytes()])), "0x9087afade9bcc3ff534a9fcae12f53de7929a2852cc33541fa777fcf6b043a2a");
}

#[test]
fn real_block_81502_still_recomputes() {
    assert!(real_block("testdata/block-81502.hex").body_root_matches().unwrap());
}

/// Rule Set 20 shapes this version cannot know (a longer context section, a new body section, unknown transaction types, a results root on a block without transactions):
/// the blocks are followed one after another as partly verified, never refused.
#[test]
fn blocks_of_the_next_rule_with_new_shapes_are_followed() {
    let c = Chain::new();
    let mut v = c.verifier();
    let next = v.max_rule() + 1;
    let mut parent = TIP_ROOT;
    for (i, height) in (TIP_H + 1..=TIP_H + 4).enumerate() {
        let slot = TIP_SLOT + (height - TIP_H);
        let mut long = ctx(slot, next, &parent);
        long.extend([7u8; 32]);
        let (body, empty) = match i {
            0 => (body_bytes(1, &[section(1, &[long])]), true),
            1 => (plain_body(slot, next, &parent, vec![section(13, &[vec![1, 2, 3]])]), true),
            2 => (plain_body(slot, next, &parent, vec![section(6, &[unknown_tx(0x1422), unknown_tx(0x1880)])]), false),
            _ => (plain_body(slot, next, &parent, vec![]), false),
        };
        let (m, _) = block(&c, &parent, height, next, body, Some([4; 32]), empty);
        let rep = v.on_block(&m);
        assert!(rep.accepted, "block {i}: {rep:?}");
        assert!(real_failures(&rep).is_empty(), "block {i}: {:?}", real_failures(&rep));
        assert!(!rep.partial.is_empty(), "block {i}");
        parent = m.root;
    }
    assert_eq!(v.compat.partially_verified_blocks, 4);
    assert!(v.compat.update_required && v.compat.stopped_at.is_none());
}
