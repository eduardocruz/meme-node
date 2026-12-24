//! Executor path of 0x301 CAPABILITY_GRANT (STATE-TRANSITION V48): the 7 archived rule-6 grants (45006, 45125, 45158, 45304, 45914, 45995, 46125,
//! spec vectors `grant_enroll.json`, public chain data) are executed by `tx_exec::execute_txs_with` over a pre-state built from the vector's flags; RU, fee,
//! txId and the results-root leaf must equal the spec's, the write set must have the families of the census, and the fee-cover switch moves the debit.
use meme_node::exec::rec::{Binding, Principal};
use meme_node::hash::{k, t, u, B32};
use meme_node::predict_sys::{key, val, Ov};
use meme_node::state_predict::View;
use meme_node::tx::{parse_tx, tx_sender};
use meme_node::tx_exec::{describe_fee_keys, execute_txs_with, fee_pool, native_asset, FeeCover, InvalidTx, Unsupported};
use std::collections::BTreeMap;

struct M(BTreeMap<Vec<u8>, Vec<u8>>);
impl View for M {
    fn get(&self, k: &[u8]) -> Option<Vec<u8>> {
        self.0.get(k).cloned()
    }
    fn scan(&self, pre: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
        self.0.iter().filter(|(k, _)| k.starts_with(pre)).map(|(k, v)| (k.clone(), v.clone())).collect()
    }
}

const BAL: u128 = 10_000_000_000_000_000_000_000;
fn z() -> B32 {
    [0u8; 32]
}
fn word(a: &[u8]) -> B32 {
    let mut w = z();
    w[12..].copy_from_slice(a);
    w
}
fn bal_of(m: &BTreeMap<Vec<u8>, Option<Vec<u8>>>, pre: &M, k: &[u8]) -> u128 {
    let v = match m.get(k) {
        Some(v) => v.clone(),
        None => pre.0.get(k).cloned(),
    };
    u128::from_be_bytes(v.unwrap()[4..20].try_into().unwrap())
}

struct Case {
    tx: Vec<u8>,
    signer: [u8; 20],
    principal: B32,
    now_ms: u64,
    exp: u64,
}

fn case(tx_hex: &str) -> Case {
    let tx = hex::decode(tx_hex).unwrap();
    let x = parse_tx(&tx).unwrap();
    let signer: [u8; 20] = hex::decode(tx_sender(&tx).unwrap().trim_start_matches("0x")).unwrap().try_into().unwrap();
    let d = meme_node::opschema::decode_tx(&tx).unwrap();
    let exp = match &d.body {
        meme_node::opschema::Val::Struct(f) => match &f.iter().find(|(n, _)| n == "expiresAt").unwrap().1 {
            meme_node::opschema::Val::Uint(v) => *v as u64,
            v => panic!("{v:?}"),
        },
        _ => panic!(),
    };
    Case { tx, signer, principal: x.env.principal, now_ms: x.env.not_before + 1_000, exp }
}

/// Pre-state of a grant tx from the flags of the vector label. `anchor` = the principal's anchor wallet (the template: the signer).
fn pre_state(c: &Case, nonce: u64, counters_old: bool, queue_old: bool, anchor: [u8; 20]) -> M {
    let native = native_asset();
    let mut m = BTreeMap::new();
    m.insert(key(0x0a05, &[&[1]]), val(0x0a05, &[&1_600_000_000_000u128.to_be_bytes()]));
    m.insert(key(0x0a05, &[&[2]]), val(0x0a05, &[&16_000_000_000u128.to_be_bytes()]));
    m.insert(key(0x0a07, &[]), val(0x0a07, &[&1u64.to_be_bytes(), &43548u64.to_be_bytes(), &0u128.to_be_bytes()]));
    m.insert(key(0x0901, &[&[0x0b], &fee_pool(), &native]), val(0x0901, &[&2u128.to_be_bytes()]));
    m.insert(key(0x0904, &[&c.signer]), val(0x0904, &[]));
    for a in [c.signer, anchor] {
        m.insert(key(0x0901, &[&[2], &word(&a), &native]), val(0x0901, &[&BAL.to_be_bytes()]));
    }
    // rule 6 and above: the principal's kind-1 funds pay a principal-bound tx (`FeeCover::V52`; the real chain 37,415..=46,327 only matches with it)
    m.insert(key(0x0901, &[&[1], &c.principal, &native]), val(0x0901, &[&BAL.to_be_bytes()]));
    let mut p = Principal::new(1, 1000, anchor, "");
    p.wallets = 1;
    m.insert(key(0x0101, &[&c.principal]), p.enc());
    m.insert(key(0x0102, &[&c.signer]), Binding { principal: c.principal, via: 1, cid: z(), bound_cycle: 0, index: 0 }.enc());
    if nonce > 0 {
        let x = parse_tx(&c.tx).unwrap();
        m.insert(key(0x0202, &[&c.principal, &x.env.key_id, &x.env.nonce_lane.to_be_bytes()]), val(0x0202, &[&nonce.to_be_bytes()]));
    }
    if counters_old {
        for kind in [6u8, 7] {
            m.insert(key(0x0003, &[&[kind], &c.principal]), val(0x0003, &[&5u64.to_be_bytes()]));
        }
    }
    if queue_old {
        let day = c.exp / 86_400_000;
        m.insert(vec![0x11, 0x01, 1], val(0x1101, &[&day.to_be_bytes(), &0u64.to_be_bytes(), &4u64.to_be_bytes()]));
        let mut kb = vec![0x11, 0x04, 1];
        kb.extend(day.to_be_bytes());
        m.insert(kb, val(0x1104, &[&4u64.to_be_bytes()]));
    }
    M(m)
}

fn run<'a>(m: &'a M, c: &Case, fc: FeeCover) -> (anyhow::Result<meme_node::tx_exec::TxReport>, Ov<'a>) {
    let mut ov = Ov { prior: m, m: BTreeMap::new() };
    let r = execute_txs_with(&[c.tx.clone()], &mut ov, 45006, 43548, c.now_ms, Some(43547), fc);
    (r, ov)
}

fn vectors() -> Vec<serde_json::Value> {
    let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string("testdata/grant-vectors/grant_enroll.json").unwrap()).unwrap();
    v["vectors"].as_array().unwrap().iter().filter(|x| x["kind"] == "nt.outcome").cloned().collect()
}

fn families(ov: &Ov) -> BTreeMap<String, usize> {
    let mut f = BTreeMap::new();
    for k in ov.m.keys() {
        *f.entry(hex::encode(&k[..2])).or_default() += 1;
    }
    f
}

#[test]
fn the_seven_archived_grants_reproduce_ru_fee_txid_and_leaf() {
    let vs = vectors();
    assert_eq!(vs.len(), 7);
    for v in vs {
        let (i, e) = (&v["input"], &v["expected"]);
        let label = i["label"].as_str().unwrap();
        let c = case(i["tx"].as_str().unwrap());
        let nonce = parse_tx(&c.tx).unwrap().env.nonce;
        let (counters_old, queue_old) = (label.contains("counter6 old"), label.contains("queue head old"));
        let m = pre_state(&c, nonce, counters_old, queue_old, c.signer);
        let (r, ov) = run(&m, &c, FeeCover::ByRule);
        let rep = r.unwrap_or_else(|er| panic!("{}: {er}", v["name"]));
        let (id, code, detail, fee, ru) = rep.results[0];
        assert_eq!(hex::encode(id), e["tx_id"].as_str().unwrap(), "{}", v["name"]);
        assert_eq!((code, detail), (0, 0));
        assert_eq!(ru, e["ru"].as_u64().unwrap() as u128, "RU of {}", v["name"]);
        assert_eq!(fee.to_string(), e["fee"].as_str().unwrap(), "fee of {}", v["name"]);
        assert_eq!((rep.used_bytes, rep.used_ru), (512, ru as u64));
        let leaf = k(&[&t("6529.TxResult.v1"), &id, &u(code), &u(detail), &u(fee), &u(ru)]);
        assert_eq!(hex::encode(leaf), e["leaf"].as_str().unwrap(), "leaf of {}", v["name"]);
        // the census of the commit (V48.3): 0003:2 0004:2 0005:2 0101 0201 0202 0301 0901:2 1101 1102 1104, 0a07 from the fee
        let f = families(&ov);
        let get = |n: &str| f.get(n).copied().unwrap_or(0);
        assert_eq!((get("0003"), get("0004"), get("0005"), get("0101"), get("0201"), get("0301")), (2, 2, 2, 1, 1, 1), "{}", v["name"]);
        assert_eq!((get("0202"), get("0901"), get("1101"), get("1102"), get("1104")), (1, 2, 1, 1, 1), "{}", v["name"]);
        assert_eq!(get("0904"), 0, "a principal-bound tx writes no 0904 marker");
        // the principal's kind-1 funds pay (rule 6, V52): principal balance - fee, the signer's kind-2 row is not touched, pool + fee
        let pk = key(0x0901, &[&[1], &c.principal, &native_asset()]);
        assert_eq!(bal_of(&ov.m, &m, &pk), BAL - fee);
        assert!(!ov.m.contains_key(&key(0x0901, &[&[2], &word(&c.signer), &native_asset()])));
        // the principal counts the new key and the new grant
        let p = Principal::dec(ov.m[&key(0x0101, &[&c.principal])].as_ref().unwrap()).unwrap();
        assert_eq!((p.session_keys, p.grants), (1, 1));
    }
}

/// 45006: both counters new, queue head and bucket new: the model's per-record sizes of V48.4 (handler 1,774 bytes, envelope 146).
#[test]
fn first_grant_writes_the_documented_records() {
    let vs = vectors();
    let c = case(vs[0]["input"]["tx"].as_str().unwrap());
    let m = pre_state(&c, 0, false, false, c.signer);
    let (r, ov) = run(&m, &c, FeeCover::ByRule);
    r.unwrap();
    // 1101 head of an empty queue: (day(now), 0, pending 1); 1104 bucket of day(expiresAt) count 1; the item at seq 0 is {0x0f31, expiresAt, grantId}
    let day_now = c.now_ms / 86_400_000;
    let head = ov.m[&vec![0x11, 0x01, 1]].clone().unwrap();
    assert_eq!(head, val(0x1101, &[&day_now.to_be_bytes(), &0u64.to_be_bytes(), &1u64.to_be_bytes()]));
    let b = (c.exp / 86_400_000).max(day_now);
    let mut kb = vec![0x11, 0x04, 1];
    kb.extend(b.to_be_bytes());
    assert_eq!(ov.m[&kb].clone().unwrap(), val(0x1104, &[&1u64.to_be_bytes()]));
    let mut ki = vec![0x11, 0x02, 1];
    ki.extend(b.to_be_bytes());
    ki.extend(0u64.to_be_bytes());
    let item = ov.m[&ki].clone().unwrap();
    assert_eq!(item.len(), 4 + 2 + 8 + 32 + 4);
    assert_eq!(item[4..6], [0x0f, 0x31]);
    assert_eq!(u64::from_be_bytes(item[6..14].try_into().unwrap()), c.exp);
    // 0003 counters of kinds 6 and 7 are now 2 (first number 1)
    for kind in [6u8, 7] {
        assert_eq!(ov.m[&key(0x0003, &[&[kind], &c.principal])].clone().unwrap(), val(0x0003, &[&2u64.to_be_bytes()]));
    }
    assert_eq!(ov.m[&key(0x0202, &[&c.principal, &parse_tx(&c.tx).unwrap().env.key_id, &0u32.to_be_bytes()])].clone().unwrap(), val(0x0202, &[&1u64.to_be_bytes()]));
}

/// The fee-cover switch (V48.6): with the anchor wallet different from the signer, `Anchor` debits the anchor, `Signer` the signer, the RU does not change.
#[test]
fn fee_cover_switch_moves_the_debit_and_the_report_names_the_wallet() {
    let vs = vectors();
    let c = case(vs[0]["input"]["tx"].as_str().unwrap());
    let anchor = [0xabu8; 20];
    let m = pre_state(&c, 0, false, false, anchor);
    let native = native_asset();
    let (sk, ak) = (key(0x0901, &[&[2], &word(&c.signer), &native]), key(0x0901, &[&[2], &word(&anchor), &native]));
    let (r1, ov1) = run(&m, &c, FeeCover::Signer);
    let (r2, ov2) = run(&m, &c, FeeCover::Anchor);
    let (a, b) = (r1.unwrap(), r2.unwrap());
    assert_eq!(a.results, b.results);
    let fee = a.fee_total;
    assert_eq!(bal_of(&ov1.m, &m, &sk), BAL - fee);
    assert_eq!(bal_of(&ov1.m, &m, &ak), BAL);
    assert_eq!(bal_of(&ov2.m, &m, &sk), BAL);
    assert_eq!(bal_of(&ov2.m, &m, &ak), BAL - fee);
    // by rule: rules below 6 have no principal-bound tx (signer), rule 6 and above -> the principal's kind-1 funds (V52)
    assert_eq!(FeeCover::ByRule.resolve(5), FeeCover::Signer);
    assert_eq!(FeeCover::ByRule.resolve(6), FeeCover::V52);
    assert_eq!(FeeCover::ByRule.resolve(7), FeeCover::V52);
    assert_eq!(FeeCover::Signer.resolve(7), FeeCover::Signer);
    let (r3, ov3) = run(&m, &c, FeeCover::ByRule);
    let pk = key(0x0901, &[&[1], &c.principal, &native]);
    assert_eq!(bal_of(&ov3.m, &m, &pk), BAL - r3.unwrap().fee_total);
    // divergence report: real commit = the signer model, predicted = the anchor model: both 0901 keys differ and are named, addresses redacted to 4 bytes
    let pred: Vec<(Vec<u8>, Option<Vec<u8>>)> = ov2.m.clone().into_iter().collect();
    let real: BTreeMap<Vec<u8>, Option<Vec<u8>>> = ov1.m.clone();
    let hints = b.fee_hints;
    let lines = describe_fee_keys(&pred, &real, &hints);
    let txt = lines.join("\n");
    assert_eq!(lines.len(), 2, "{txt}");
    assert!(txt.contains(&format!("kind 2 (single payer 0x13 / V48.6) holder {}.. equals the signer", hex::encode(&c.signer[..4]))), "{txt}");
    assert!(txt.contains(&format!("holder {}.. equals the anchor + charged payer", hex::encode(&anchor[..4]))), "{txt}");
    assert!(!txt.contains(&hex::encode(&c.signer[..5])) && !txt.contains(&hex::encode(anchor)), "full address leaked: {txt}");
}

#[test]
fn refusals_stay_unsupported_or_invalid() {
    let vs = vectors();
    let c = case(vs[0]["input"]["tx"].as_str().unwrap());
    // a session-key signer (keyType 2) is a named gap
    let mut tx = c.tx.clone();
    tx[72] = 2;
    let m = pre_state(&c, 0, false, false, c.signer);
    let mut ov = Ov { prior: &m, m: BTreeMap::new() };
    let e = execute_txs_with(&[tx], &mut ov, 45006, 43548, c.now_ms, Some(43547), FeeCover::ByRule).unwrap_err();
    // since 0.3.40 the official envelope admission runs first: keyType 2 with no authRef is refused there (an invalid tx), not stopped as a gap
    assert!(e.downcast_ref::<Unsupported>().map_or_else(|| e.to_string().contains("envelope is refused"), |u| u.0.contains("session key")), "{e}");
    // a signer wallet that is not bound to the principal
    let mut m2 = pre_state(&c, 0, false, false, c.signer);
    m2.0.remove(&key(0x0102, &[&c.signer]));
    let e = run(&m2, &c, FeeCover::ByRule).0.unwrap_err();
    assert!(e.downcast_ref::<Unsupported>().unwrap().0.contains("not bound"), "{e}");
    // wrong nonce
    let m3 = pre_state(&c, 5, false, false, c.signer);
    assert!(run(&m3, &c, FeeCover::ByRule).0.unwrap_err().downcast_ref::<Unsupported>().unwrap().0.contains("nonce"));
    // not valid yet
    let mut c4 = case(vs[0]["input"]["tx"].as_str().unwrap());
    c4.now_ms = parse_tx(&c4.tx).unwrap().env.not_before - 1;
    let m4 = pre_state(&c4, 0, false, false, c4.signer);
    assert!(run(&m4, &c4, FeeCover::ByRule).0.unwrap_err().downcast_ref::<InvalidTx>().is_some());
    // key already enrolled: the handler fails 0x2204 before it meters or writes anything: a failed tx. The first failure leaf on chain (49286, 0x2120) shows the shape: the leaf carries
    // (code, detail), the nonce stays bumped, the fee is paid, the RU is sigWork + opWork only.
    let mut m5 = pre_state(&c, 0, false, false, c.signer);
    let d = meme_node::opschema::decode_tx(&c.tx).unwrap();
    let grantee = match &d.body {
        meme_node::opschema::Val::Struct(f) => match &f.iter().find(|(n, _)| n == "grantee").unwrap().1 {
            meme_node::opschema::Val::BytesN(b) => b.clone(),
            v => panic!("{v:?}"),
        },
        _ => panic!(),
    };
    let sk = meme_node::exec::rec::SessionKey { key_type: 2, public_key: grantee.clone(), grant_id: z(), status: 1, added_height: 1, revoked_height: 0, lanes_used: 0 };
    m5.0.insert(key(0x0201, &[&c.principal, &grantee]), sk.enc());
    let rep = run(&m5, &c, FeeCover::ByRule).0.unwrap();
    assert_eq!((rep.results[0].1, rep.results[0].2), (0x2204, 0x20000));
    assert_eq!(rep.used_ru, 90_000 + 57_000 + 146 * 50, "sigWork + opWork + the new nonce record (nonce 0): no handler growth is charged for a failed tx");
}

#[test]
fn rule7_work_table_keeps_the_rule6_values() {
    for (op, w) in [(0x301u16, 57_000u64), (0x101, 61_300), (0x102, 37_300), (0x303, 46_400), (0x701, 71_600), (0x901, 55_300)] {
        assert_eq!(meme_node::exec::base_op_work(op, 7), Some(w));
    }
}

/// V51.2 waves mode: the signer pays only with kind-1 funds >= the fee; else the anchor's kind-2 balance is debited.
#[test]
fn waves_mode_covers_a_short_signer_from_the_anchor() {
    let vs = vectors();
    let c = case(vs[0]["input"]["tx"].as_str().unwrap());
    let anchor = [0xabu8; 20];
    let native = native_asset();
    let (sk, ak) = (key(0x0901, &[&[2], &word(&c.signer), &native]), key(0x0901, &[&[2], &word(&anchor), &native]));
    let mut m = pre_state(&c, 0, false, false, anchor);
    let (r, ov) = run(&m, &c, FeeCover::Waves);
    let fee = r.unwrap().fee_total;
    assert_eq!((bal_of(&ov.m, &m, &sk), bal_of(&ov.m, &m, &ak)), (BAL, BAL - fee));
    m.0.insert(key(0x0901, &[&[1], &word(&c.signer), &native]), val(0x0901, &[&BAL.to_be_bytes()]));
    let (r, ov) = run(&m, &c, FeeCover::Waves);
    let fee = r.unwrap().fee_total;
    assert_eq!((bal_of(&ov.m, &m, &sk), bal_of(&ov.m, &m, &ak)), (BAL - fee, BAL));
}
