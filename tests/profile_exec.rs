//! PROFILE_REPLACE (0x102) at block 47396, the first one at rule 7 (spec OPS-HANDLERS-1xx 5, STATE-TRANSITION V36.5 / V50.2; public chain data, the tx is
//! the real section-6 item of height 47396, slot 51486). The tx: principal e3b9e55e.., secp256k1 wallet b4d00daa.., nonce 0, `expectedVersion` 0, a 36-byte
//! `docCid`, maxWork 289,100. Header resources: tx bytes 304 at 1.6e12, RU 142,300 at 1.6e10. Results root 5a0f893c.. = one leaf (code 0, detail 0, fee
//! 2,763,200,000,000,000, RU 142,300), recomputed with the spec's tools.
//! RU = 90,000 + 37,300 + 50 x (146 new `0202` + 154 new `0104`): the principal has no `0104` (native IDENTITY_CREATE with an empty profileDocCid writes none),
//! so a stored version of 0 is what `expectedVersion` 0 matches [INF], and the replace creates the row (version 1, updatedHeight = height [INF]).
use meme_node::exec::check::Hdr;
use meme_node::exec::rec::{key as ekey, Binding, Principal, Profile};
use meme_node::exec::run::apply;
use meme_node::exec::{Ctx, Rules, Status};
use meme_node::exec::rec::Z32;
use meme_node::hash::{k, t, u, B32};
use meme_node::opschema::Val;
use meme_node::predict_sys::{key, val, Ov};
use meme_node::state_predict::View;
use meme_node::tx::{parse_tx, tx_sender};
use meme_node::tx_exec::{execute_txs_with, fee_pool, native_asset, FeeCover, Unsupported};
use std::collections::BTreeMap;

/// Public chain data: body section 6 of height 47396.
const TX_47396: &str = "40010001f2da16732d8b1807cf341522824d9942be9c3d21def66ac1ee79610191c7dedf00000007e3b9e55e1fdad0c4883bd36063a274a3323807e083a2d7d3eb7154b82a23eebd01000000000000000000000000b4d00daa8b068a594d32c8abff671817fba38e3800000000000000000000000000000001a230d588fb000001a2310d61db00030000000000000000000028dd021034e000000000000004694c00000000000000000000000000000000010200010000000000000024015512205886787b50829d528f546828d7286eed20f17bd8e7d45cbea5b806abe87a618700000001000100000041f7985c81457905a4b6699b6175894bf814786d19160c34a45ae7b9fbb6aa056930df711d58d08015cb07fecc2c8f0f20b90a0551f88556391172219ae6ea4b5c1c00000000";
const HEIGHT: u64 = 47396;
const SLOT: u64 = 51486;
const TX_ID: &str = "78aa2ddb1401c2a0fc8fd536b4a266c63416950f28173bf327abf954ceb81912";
const FEE: u128 = 2_763_200_000_000_000;
const BAL: u128 = 10_000_000_000_000_000_000_000;

struct M(BTreeMap<Vec<u8>, Vec<u8>>);
impl View for M {
    fn get(&self, k: &[u8]) -> Option<Vec<u8>> { self.0.get(k).cloned() }
    fn scan(&self, pre: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> { self.0.iter().filter(|(k, _)| k.starts_with(pre)).map(|(k, v)| (k.clone(), v.clone())).collect() }
}
fn word(a: &[u8]) -> B32 { let mut w = [0u8; 32]; w[12..].copy_from_slice(a); w }
fn bal_of(m: &BTreeMap<Vec<u8>, Option<Vec<u8>>>, pre: &M, k: &[u8]) -> u128 {
    let v = match m.get(k) { Some(v) => v.clone(), None => pre.0.get(k).cloned() };
    u128::from_be_bytes(v.unwrap()[4..20].try_into().unwrap())
}

struct Case { tx: Vec<u8>, signer: [u8; 20], principal: B32, now_ms: u64 }
fn case() -> Case {
    let tx = hex::decode(TX_47396).unwrap();
    let x = parse_tx(&tx).unwrap();
    let signer: [u8; 20] = hex::decode(tx_sender(&tx).unwrap().trim_start_matches("0x")).unwrap().try_into().unwrap();
    Case { signer, principal: x.env.principal, now_ms: x.env.not_before + 1_000, tx }
}

/// Pre-state: the fee market of the block (1.6e12 / 1.6e10), the principal with its one wallet (the signer, also the anchor), no `0104`, nonce 0.
fn pre(c: &Case, profile: Option<Profile>) -> M {
    let native = native_asset();
    let mut m = BTreeMap::new();
    m.insert(key(0x0a05, &[&[1]]), val(0x0a05, &[&1_600_000_000_000u128.to_be_bytes()]));
    m.insert(key(0x0a05, &[&[2]]), val(0x0a05, &[&16_000_000_000u128.to_be_bytes()]));
    m.insert(key(0x0a07, &[]), val(0x0a07, &[&1u64.to_be_bytes(), &43548u64.to_be_bytes(), &0u128.to_be_bytes()]));
    m.insert(key(0x0901, &[&[0x0b], &fee_pool(), &native]), val(0x0901, &[&2u128.to_be_bytes()]));
    m.insert(key(0x0901, &[&[2], &word(&c.signer), &native]), val(0x0901, &[&BAL.to_be_bytes()]));
    m.insert(key(0x0904, &[&c.signer]), val(0x0904, &[]));
    let mut p = Principal::new(1, 1000, c.signer, "");
    p.wallets = 1;
    m.insert(key(0x0101, &[&c.principal]), p.enc());
    m.insert(key(0x0102, &[&c.signer]), Binding { principal: c.principal, via: 1, cid: [0; 32], bound_cycle: 0, index: 0 }.enc());
    if let Some(pr) = profile { m.insert(key(0x0104, &[&c.principal]), pr.enc()); }
    M(m)
}
fn run<'a>(m: &'a M, c: &Case, fc: FeeCover) -> (anyhow::Result<meme_node::tx_exec::TxReport>, Ov<'a>) {
    let mut ov = Ov { prior: m, m: BTreeMap::new() };
    let r = execute_txs_with(&[c.tx.clone()], &mut ov, HEIGHT, SLOT, c.now_ms, Some(SLOT - 1), fc);
    (r, ov)
}
fn cid() -> Vec<u8> { hex::decode("015512205886787b50829d528f546828d7286eed20f17bd8e7d45cbea5b806abe87a6187").unwrap() }

/// The real tx: RU 142,300 (the header's resource 2), 304 tx bytes (resource 1), fee, txId and the results leaf, so the one-leaf results root of the header.
#[test]
fn block_47396_ru_fee_txid_and_results_leaf() {
    let c = case();
    assert_eq!(c.tx.len(), 304);
    let m = pre(&c, None);
    let (r, ov) = run(&m, &c, FeeCover::ByRule);
    let rep = r.unwrap();
    let (id, code, detail, fee, ru) = rep.results[0];
    assert_eq!(hex::encode(id), TX_ID);
    assert_eq!((code, detail, ru, fee), (0, 0, 142_300, FEE));
    assert_eq!((rep.used_bytes, rep.used_ru), (304, 142_300));
    assert_eq!(142_300, 90_000 + 37_300 + 50 * (146 + 154));
    assert_eq!(fee, 304 * 1_600_000_000_000 + 142_300 * 16_000_000_000);
    let leaf = k(&[&t("6529.TxResult.v1"), &id, &u(code), &u(detail), &u(fee), &u(ru)]);
    assert_eq!(hex::encode(leaf), "4ddbcafdce94621a92926486c8b28bce57dcb32c1a33eacecfad6748f8bcd44a");
    // the header's results root of the one-tx block: K(T("6529.TxResults.v1") || U(1) || leaf)
    let root = k(&[&t("6529.TxResults.v1"), &u(1u64), &leaf]);
    assert_eq!(hex::encode(root), "5a0f893c1963c4cf779dd22e18116d54bb6308d25ef41dd37b391b8d66166f01");
    // payer: the signer (also the anchor) is debited the fee
    let sk = key(0x0901, &[&[2], &word(&c.signer), &native_asset()]);
    assert_eq!(bal_of(&ov.m, &m, &sk), BAL - fee);
}

/// The write set of the tx: `0104` (new, 154 bytes), `0202` = 1 (new, 146), the two `0901` of the fee, the fee-share records; nothing else of the identity families.
#[test]
fn block_47396_write_set_shape() {
    let c = case();
    let m = pre(&c, None);
    let (r, ov) = run(&m, &c, FeeCover::ByRule);
    r.unwrap();
    let mut f: BTreeMap<String, usize> = BTreeMap::new();
    for k in ov.m.keys() { *f.entry(hex::encode(&k[..2])).or_default() += 1; }
    for fam in ["0104", "0202", "0901"] { assert!(f.contains_key(fam), "{fam} missing in {f:?}"); }
    assert_eq!((f["0104"], f["0202"], f["0901"]), (1, 1, 2), "{f:?}");
    for fam in ["0003", "0004", "0005", "0101", "0105", "0201", "0301", "0904", "1101", "1102", "1104"] { assert!(!f.contains_key(fam), "{fam} must not be written: {f:?}"); }
    // 0104 || principal: value = 4-byte header, version u32 1, docCid (u32 len 36 + bytes), updatedHeight u64 = 47396 [INF]; record 64 + 34 + 56 = 154
    let k0104 = key(0x0104, &[&c.principal]);
    let v = ov.m[&k0104].clone().unwrap();
    assert_eq!(k0104.len(), 34);
    assert_eq!(v.len(), 56);
    assert_eq!(64 + k0104.len() + v.len(), 154);
    let pr = Profile::dec(&v).unwrap();
    assert_eq!((pr.version, pr.doc, pr.updated), (1, cid(), HEIGHT));
    assert_eq!(&v[..4], &[0x01, 0x04, 0x00, 0x01]);
    assert_eq!(ov.m[&key(0x0202, &[&c.principal, &parse_tx(&c.tx).unwrap().env.key_id, &0u32.to_be_bytes()])].clone().unwrap(), val(0x0202, &[&1u64.to_be_bytes()]));
}

/// The envelope without the prefetched `0104` row would be silently empty: the mini store must hold the key the handler reads (the `want` list).
#[test]
fn a_stored_profile_is_read_through_the_prefetch_path() {
    let c = case();
    // version 0 stored with the same cid -> NO_CHANGE (0x100c): a failed tx that metered and wrote nothing, so a failure leaf (code, detail), nonce kept, fee paid, RU = sig + opWork + the new nonce record
    // (the shape of the first failure on chain, 49286)
    let m = pre(&c, Some(Profile { version: 0, doc: cid(), updated: 5 }));
    let (r, _) = run(&m, &c, FeeCover::ByRule);
    let rep = r.unwrap();
    assert_eq!((rep.results[0].1, rep.results[0].2, rep.results[0].4), (0x100c, 0x20000, 90_000 + 37_300 + 50 * 146));
    // version 1 stored: STALE_VERSION (the tx says 0)
    let m = pre(&c, Some(Profile { version: 1, doc: vec![1; 36], updated: 5 }));
    let (r, _) = run(&m, &c, FeeCover::ByRule);
    let rep = r.unwrap();
    assert_eq!((rep.results[0].1, rep.results[0].2), (0x1001, 0x10000));
    // version 0 stored with another cid of the same length: a rewrite, growth 0, RU = 90,000 + 37,300 + 50 x 146, version 1
    let m = pre(&c, Some(Profile { version: 0, doc: vec![1; 36], updated: 5 }));
    let (r, ov) = run(&m, &c, FeeCover::ByRule);
    let rep = r.unwrap();
    assert_eq!(rep.results[0].4, 90_000 + 37_300 + 50 * 146);
    assert_eq!(Profile::dec(ov.m[&key(0x0104, &[&c.principal])].as_ref().unwrap()).unwrap().version, 1);
}

fn body(ev: u128, doc: &[u8]) -> Val { Val::Struct(vec![("expectedVersion".into(), Val::Uint(ev)), ("docCid".into(), Val::Bytes(doc.to_vec()))]) }
fn hdl(ex: &BTreeMap<Vec<u8>, Vec<u8>>, actor_tag: u8, scopes: Vec<(u16, B32)>, b: &Val) -> (meme_node::exec::Outcome, Option<BTreeMap<Vec<u8>, Vec<u8>>>) {
    let me: B32 = [1; 32];
    let mut c = Ctx::new(Rules::chain(7));
    c.principal = me;
    c.actor_tag = actor_tag;
    c.height = HEIGHT;
    c.sig_work = 90_000;
    c.grant_scopes = scopes;
    apply(ex, c, &Hdr { principal: me, key_id: Z32, auth_ref: None, not_before: 0 }, 0x102, b)
}

#[test]
fn handler_outcomes_and_growth() {
    let me: B32 = [1; 32];
    let mut s = BTreeMap::new();
    s.insert(ekey(0x0101, &[&me]), Principal::new(1, 1, [1; 20], "").enc());
    // absent row: version 0 matches, creates version 1, growth 154 (the record's 64 + key 34 + value 20 + 36)
    let (o, n) = hdl(&s, 1, vec![], &body(0, &cid()));
    assert_eq!(o.status, Status::Ok, "{o:?}");
    assert_eq!(o.ru, 37_300 + 50 * 154); // sigWork is added by the envelope
    assert_eq!(o.writes.iter().map(|w| w.tag).collect::<Vec<_>>(), vec![0x0104]);
    let n = n.unwrap();
    let p = Profile::dec(&n[&ekey(0x0104, &[&me])]).unwrap();
    assert_eq!((p.version, p.updated), (1, HEIGHT));
    // absent row, expectedVersion 1: STALE_VERSION 0x1001 detail 0x10000
    assert_eq!(hdl(&s, 1, vec![], &body(1, &cid())).0.status, Status::Fail(0x1001, 0x10000));
    // stored row: version compare, NO_CHANGE 0x100c (detail 0x20000), an equal-length cid grows nothing
    let mut other = cid();
    other[35] ^= 1;
    let (o, n) = hdl(&n, 1, vec![], &body(1, &other));
    assert_eq!(o.status, Status::Ok);
    assert_eq!(o.ru, 37_300);
    assert_eq!(Profile::dec(&n.unwrap()[&ekey(0x0104, &[&me])]).unwrap().version, 2);
    let mut s2 = s.clone();
    s2.insert(ekey(0x0104, &[&me]), Profile { version: 1, doc: cid(), updated: 1 }.enc());
    assert_eq!(hdl(&s2, 1, vec![], &body(1, &cid())).0.status, Status::Fail(0x100c, 0x20000));
    // a grant with scopes needs {0x101, principal}: 0x1005
    assert_eq!(hdl(&s, 3, vec![(0x601, me)], &body(0, &cid())).0.status, Status::Fail(0x1005, 0));
    assert_eq!(hdl(&s, 3, vec![(0x101, me)], &body(0, &cid())).0.status, Status::Ok);
}

/// Spec V77 cross-check: failure RU, overflow, admission rejects, shrinking rewrite, the refund of 47396.
#[test]
fn v77_failures_admission_and_refund() {
    let me: B32 = [1; 32];
    let mut s = BTreeMap::new();
    s.insert(ekey(0x0101, &[&me]), Principal::new(1, 1, [1; 20], "").enc());
    // failure RU of the header = sigWork + opWork (+ 50 x 146 for nonce 0): 134,600 / 127,300
    let o = hdl(&s, 1, vec![], &body(1, &cid())).0;
    assert_eq!(o.status, Status::Fail(0x1001, 0x10000));
    assert_eq!(90_000 + o.ru + 50 * 146, 134_600);
    assert_eq!(90_000 + o.ru, 127_300);
    // version overflow: stored u32::MAX, expected u32::MAX -> 0x1008 / 0x10000
    let mut s2 = s.clone();
    s2.insert(ekey(0x0104, &[&me]), Profile { version: u32::MAX, doc: vec![1; 36], updated: 1 }.enc());
    assert_eq!(hdl(&s2, 1, vec![], &body(u32::MAX as u128, &cid())).0.status, Status::Fail(0x1008, 0x10000));
    // a shorter docCid rewrites with growth max(0, c_new - c_old) = 0 (37 -> 36 bytes)
    let mut other = vec![0x01, 0x55, 0x12, 0x20];
    other.extend([9u8; 32]);
    let mut s3 = s.clone();
    let mut old = vec![0x01, 0xd5, 0x01, 0x12, 0x20];
    old.extend([8u8; 32]);
    s3.insert(ekey(0x0104, &[&me]), Profile { version: 1, doc: old, updated: 1 }.enc());
    let (o, _) = hdl(&s3, 1, vec![], &body(1, &other));
    assert_eq!((o.status, o.ru), (Status::Ok, 37_300));
    // admission: empty docCid with expectedVersion 0, and a docCid that is not a CID, never reach the handler
    assert!(matches!(hdl(&s, 1, vec![], &body(0, &[])).0.status, Status::CheckReject(..)));
    assert!(matches!(hdl(&s, 1, vec![], &body(0, &[7; 36])).0.status, Status::CheckReject(..)));
    assert_eq!(hdl(&s, 1, vec![], &body(0, &[])).0.writes.len(), 0);
    // refund of 47396 = (maxWork x p2 + bytes x p1) - fee
    assert_eq!(289_100u128 * 16_000_000_000 + 304 * 1_600_000_000_000 - FEE, 2_348_800_000_000_000);
}
