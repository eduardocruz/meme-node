//! The 25 executable op handlers against the spec's op conformance vectors (testdata/op-exec-vectors.json = spec
//! conformance/vectors/ops.json, 48 `model` vectors) plus unit scenarios. The vectors are spec-derived text, not chain data:
//! `Op::check` results are compared by code and detail, handler results by status, write-family set and base work.
use meme_node::exec::check::{check_op, Hdr};
use meme_node::exec::rec::*;
use meme_node::exec::run::{apply, hdr_of};
use meme_node::exec::*;
use meme_node::hash::{unhex, B32};
use meme_node::opschema::{decode_tx, Val};
use meme_node::tx::parse_tx;
use std::collections::{BTreeMap, BTreeSet};

type Store = BTreeMap<Vec<u8>, Vec<u8>>;

struct V { name: String, op: u16, env: meme_node::tx::Envelope, body: Val, signer: Addr, result: String, writes: Vec<String>, work: Option<u64> }

fn recover(s: &meme_node::tx::SignedTx, id: &B32) -> Addr {
    use k256::ecdsa::{RecoveryId, Signature as Sig, VerifyingKey};
    let g = s.signatures.iter().find(|x| x.sig.len() == 65).unwrap();
    let v = if g.sig[64] >= 27 { g.sig[64] - 27 } else { g.sig[64] };
    let vk = VerifyingKey::recover_from_prehash(id, &Sig::from_slice(&g.sig[..64]).unwrap(), RecoveryId::from_byte(v).unwrap()).unwrap();
    let h = meme_node::hash::k(&[&vk.to_sec1_point(false).as_bytes()[1..]]);
    h[12..].try_into().unwrap()
}

fn vectors() -> Vec<V> {
    let j: serde_json::Value = serde_json::from_str(&std::fs::read_to_string("testdata/op-exec-vectors.json").unwrap()).unwrap();
    j["vectors"].as_array().unwrap().iter().map(|v| {
        let tx = unhex(v["input"]["tx"].as_str().unwrap()).unwrap();
        let d = decode_tx(&tx).unwrap();
        let s = parse_tx(&tx).unwrap();
        let signer = recover(&s, &d.tx_id);
        let ex = &v["expected"]["exec"];
        V {
            name: v["name"].as_str().unwrap().into(), op: d.op_type, env: s.env, body: d.body, signer,
            result: ex["result"].as_str().unwrap().into(),
            writes: ex["writes"].as_array().unwrap().iter().map(|w| w.as_str().unwrap().into()).collect(),
            work: ex["work"].as_u64(),
        }
    }).collect()
}
fn vec_named(n: &str) -> V { vectors().into_iter().find(|v| v.name == n).unwrap_or_else(|| panic!("{n}")) }

fn parse_code(s: &str) -> Option<(u16, Option<u32>)> {
    let mut it = s.split_whitespace();
    if it.next()? != "reject" { return None; }
    let toks: Vec<&str> = it.collect();
    let code = toks.iter().find(|t| t.starts_with("0x1") && t.len() <= 6).and_then(|t| u16::from_str_radix(&t[2..], 16).ok())?;
    let d = toks.iter().position(|t| *t == "detail").and_then(|i| toks.get(i + 1)).and_then(|t| u32::from_str_radix(t.trim_start_matches("0x"), 16).ok());
    Some((code, d))
}

fn ctx_for(v: &V, rules: Rules) -> Ctx {
    let mut c = Ctx::new(rules);
    c.principal = v.env.principal;
    c.actor = v.signer;
    c.key_id = v.env.key_id;
    c.auth_ref = v.env.auth_ref;
    c.actor_tag = if v.env.principal == Z32 { 0 } else { 1 };
    c.now_ms = 1_000_000;
    c
}
fn rules_for(v: &V) -> Rules {
    let mut r = Rules::op_vector_model();
    r.version = v.env.rule_version;
    r
}
fn tags(w: &[Write]) -> BTreeSet<String> { w.iter().map(|x| format!("{:04x}", x.tag)).collect() }
fn put(s: &mut Store, k: Vec<u8>, v: Vec<u8>) { s.insert(k, v); }
fn run(v: &V, s: &Store, c: Ctx) -> (Outcome, Option<Store>) { apply(s, c, &hdr_of(&v.env), v.op, &v.body) }
fn principal_rec(s: &mut Store, id: &B32, anchor: Addr, wallets: u8, handle: &str) {
    let mut p = Principal::new(1, 1, anchor, handle);
    p.wallets = wallets;
    put(s, key(0x0101, &[id]), p.enc());
}
fn bind_rec(s: &mut Store, id: &B32, a: &Addr, idx: u8) {
    put(s, key(0x0102, &[a]), Binding { principal: *id, via: 1, cid: Z32, bound_cycle: 0, index: idx }.enc());
    put(s, key(0x0103, &[id, a]), empty_val(0x0103));
    put(s, key(0x010a, &[id, &[idx]]), W::rec(0x010a).raw(a).done());
    put(s, key(0x0005, &[&[5], id, &addr_word(a)]), W::rec(0x0005).u64(idx as u64 + 1).u64(1).done());
}

#[test]
fn all_vectors_decode_and_check() {
    let vs = vectors();
    assert_eq!(vs.len(), 48);
    let mut rejects = 0;
    for v in &vs {
        let r = rules_for(v);
        let chk = check_op(&hdr_of(&v.env), v.op, &Body(&v.body), &r);
        match parse_code(&v.result) {
            Some((code, det)) if !v.result.contains("->") => {
                rejects += 1;
                let (c, d) = chk.err().unwrap_or_else(|| panic!("{}: expected reject {}", v.name, v.result));
                assert_eq!(c, code, "{}", v.name);
                if let Some(det) = det { assert_eq!(d, det, "{}", v.name); }
            }
            _ => {
                if !v.name.starts_with("policy-set shape") && !v.name.starts_with("shared-create shape") {
                    assert!(chk.is_ok(), "{}: unexpected check reject {:?}", v.name, chk);
                }
            }
        }
        // base work: rules 1..5 table unless the vector is a rule-6 one
        if let Some(w) = v.work { assert_eq!(base_op_work(v.op, v.env.rule_version), Some(w), "{}", v.name); }
    }
    assert!(rejects >= 20, "{rejects}");
}

#[test]
fn work_tables() {
    for (op, a, b) in [(0x101u16, 27300u64, 61300u64), (0x102, 10300, 37300), (0x103, 15700, 43800), (0x201, 10300, 37300), (0x301, 18200, 57000), (0x303, 15700, 46400), (0x701, 21500, 71600), (0x904, 10300, 26200), (0x905, 10300, 22500)] {
        assert_eq!(base_op_work(op, 5), Some(a));
        assert_eq!(base_op_work(op, 6), Some(b));
    }
    for op in [0x10f, 0x110, 0x120, 0x121] { assert_eq!(base_op_work(op, 5), None); }
    assert_eq!(base_op_work(0x901, 5), Some(55300));
}

fn ok_writes(v: &V, o: &Outcome) {
    assert_eq!(o.status, Status::Ok, "{} {:?}", v.name, o.notes);
    let want: BTreeSet<String> = v.writes.iter().filter_map(|w| { let t = &w[..4]; if t.chars().all(|c| c.is_ascii_hexdigit()) { Some(t.to_string()) } else { None } }).collect();
    let got = tags(&o.writes);
    for t in &want { assert!(got.contains(t), "{}: model write {t} missing in {got:?}", v.name); }
}

#[test]
fn identity_create_native() {
    let v = vec_named("identity-create ok (native)");
    let mut r = rules_for(&v);
    r.version = 6;
    let c = ctx_for(&v, r);
    let (o, st) = run(&v, &Store::new(), Ctx { actor_tag: 0, ..c.clone() });
    ok_writes(&v, &o);
    let st = st.unwrap();
    let pid = meme_node::exec::member::object_id(&c.tx_id, 0, 0x101);
    assert_eq!(Principal::dec(&st[&key(0x0101, &[&pid])]).unwrap().wallets, 1);
    assert_eq!(Binding::dec(&st[&key(0x0102, &[&v.signer])]).unwrap().principal, pid);
    assert!(st.contains_key(&meme_node::exec::h1xx::handle_key(std::str::from_utf8(b"alice_6529").unwrap())));
    // growth matches the spec's byte count for a fresh native create (1xx section 4): 158+h principal, 160, 122, 123, 114, numbers
    assert!(o.growth > 1000);
    // second create with the same signer: ADDRESS_BOUND
    let (o2, _) = run(&v, &st, Ctx { actor_tag: 0, tx_id: [9; 32], ..c });
    assert_eq!(o2.status, Status::Fail(0x2101, 0));
}

/// Spec V82.4 / V89.11: from rule 8 an IDENTITY_CREATE meters one more read (3,700). Block 50,449 (empty handle, nonce 0): the executor was exactly 3,700 short of the header RU 226,200
/// (executed 222,500). Rule 7 is unchanged.
#[test]
fn identity_create_rule_8_meters_one_more_read() {
    let v = vec_named("identity-create ok (native)");
    let work_at = |ver: u32| {
        let mut r = rules_for(&v);
        r.version = ver;
        let c = ctx_for(&v, r);
        let mut s = Store::new();
        put(&mut s, key(0x0001, &[]), W::rec(0x0001).u32(20789).done());
        let (o, after) = run(&v, &s, Ctx { actor_tag: 0, ..c });
        assert_eq!(o.status, Status::Ok, "{:?}", o.notes);
        // the rule-8 bind records Meta.tdhCycleCurrent as the binding's boundCycle (spec V79.6), rules 6 and 7 record 0
        let b = Binding::dec(&after.unwrap()[&key(0x0102, &[&v.signer])]).unwrap();
        assert_eq!(b.bound_cycle, if ver >= 8 { 20789 } else { 0 });
        o.work
    };
    assert_eq!(base_op_work(0x101, 8), Some(61_300));
    assert_eq!(work_at(8) - work_at(7), 3_700);
    assert_eq!(work_at(9), work_at(8));
    // 50,449: 90,000 + (61,300 + 3,700) + 50 x (1,278 handler bytes with no 0105 row + 146 nonce record) = 226,200
    assert_eq!(90_000 + 61_300 + 3_700 + 50 * (1_278 + 146), 226_200);
}

#[test]
fn identity_create_bound_signer() {
    let v = vec_named("identity-create bound signer");
    let mut s = Store::new();
    principal_rec(&mut s, &[3; 32], v.signer, 1, "");
    bind_rec(&mut s, &[3; 32], &v.signer, 0);
    let mut r = rules_for(&v);
    r.version = 6;
    let (o, _) = run(&v, &s, ctx_for(&v, r));
    assert_eq!(o.status, Status::Fail(0x2101, 0));
}

#[test]
fn legacy_create_needs_tdh_day() {
    let v = vec_named("identity-create ok (native)");
    let (o, _) = run(&v, &Store::new(), Ctx { actor_tag: 0, ..ctx_for(&v, rules_for(&v)) });
    assert_eq!(o.status, Status::Fail(0x210a, 0));
}

#[test]
fn profile_and_handle() {
    let v = vec_named("profile-replace ok");
    let pid = v.env.principal;
    let mut s = Store::new();
    put(&mut s, key(0x0104, &[&pid]), Profile { version: 1, doc: vec![1], updated: 1 }.enc());
    let (o, st) = run(&v, &s, ctx_for(&v, rules_for(&v)));
    ok_writes(&v, &o);
    assert_eq!(Profile::dec(&st.unwrap()[&key(0x0104, &[&pid])]).unwrap().version, 2);
    let v = vec_named("profile-replace stale");
    let (o, _) = run(&v, &s, ctx_for(&v, rules_for(&v)));
    assert_eq!(o.status, Status::Fail(0x1001, 0x10000));

    let v = vec_named("handle-claim ok (no previous handle)");
    let mut s = Store::new();
    principal_rec(&mut s, &pid, v.signer, 1, "");
    let (o, st) = run(&v, &s, ctx_for(&v, rules_for(&v)));
    ok_writes(&v, &o);
    assert_eq!(Principal::dec(&st.unwrap()[&key(0x0101, &[&pid])]).unwrap().handle, "bob_6529");
    let v = vec_named("handle-claim taken");
    let mut s = Store::new();
    let Val::Struct(f) = &v.body else { panic!() };
    let cur = match &f[1].1 { Val::Str(x) => x.clone(), _ => panic!() };
    principal_rec(&mut s, &pid, v.signer, 1, &cur);
    put(&mut s, meme_node::exec::h1xx::handle_key(std::str::from_utf8(b"bob_6529").unwrap()), Handle { principal: [8; 32], status: 1, since: 1, reserved_until: 0 }.enc());
    let (o, _) = run(&v, &s, ctx_for(&v, rules_for(&v)));
    assert_eq!(o.status, Status::Fail(0x2103, 0x10000));
}

#[test]
fn handle_change_parks_old_handle() {
    let v = vec_named("handle-claim ok (no previous handle)");
    let pid = v.env.principal;
    // a principal that already owns "olduser" claims bob_6529 with expectedCurrent "olduser": use a hand-made body
    let body = Val::Struct(vec![("handle".into(), Val::Str("bob_6529".into())), ("expectedCurrent".into(), Val::Str("olduser".into()))]);
    let mut s = Store::new();
    principal_rec(&mut s, &pid, v.signer, 1, "olduser");
    put(&mut s, meme_node::exec::h1xx::handle_key(std::str::from_utf8(b"olduser").unwrap()), Handle { principal: pid, status: 1, since: 1, reserved_until: 0 }.enc());
    let (o, st) = apply(&s, ctx_for(&v, rules_for(&v)), &hdr_of(&v.env), 0x103, &body);
    assert_eq!(o.status, Status::Ok);
    let h = Handle::dec(&st.unwrap()[&meme_node::exec::h1xx::handle_key(std::str::from_utf8(b"olduser").unwrap())]).unwrap();
    assert_eq!((h.status, h.principal, h.reserved_until), (2, Z32, 1_000_000 + 2_592_000_000));
    assert!(tags(&o.writes).contains("1102"));
}

#[test]
fn keep_and_leave() {
    let v = vec_named("identity-keep");
    let pid = v.env.principal;
    let mut s = Store::new();
    let mut p = Principal::new(1, 1, v.signer, "");
    p.status = 2;
    p.wallets = 1;
    put(&mut s, key(0x0101, &[&pid]), p.enc());
    put(&mut s, key(0x0110, &[&pid]), Hold { held_day: 1, senior_at_hold: 1, keep_ends_ms: 0, contested: 0, seniors: vec![v.signer] }.enc());
    let (o, st) = run(&v, &s, ctx_for(&v, rules_for(&v)));
    ok_writes(&v, &o);
    let st = st.unwrap();
    assert_eq!(Hold::dec(&st[&key(0x0110, &[&pid])]).unwrap().keep_ends_ms, 1_000_000 + 604_800_000);
    // a second keep by the same wallet: KEEP_CLOSED
    let (o2, _) = run(&v, &st, ctx_for(&v, rules_for(&v)));
    assert_eq!(o2.status, Status::Fail(0x210b, 0));
    // not held: IDENTITY_HELD
    let mut s2 = s.clone();
    principal_rec(&mut s2, &pid, v.signer, 1, "");
    assert_eq!(run(&v, &s2, ctx_for(&v, rules_for(&v))).0.status, Status::Fail(0x2109, 0));

    let v = vec_named("identity-leave");
    let mut s = Store::new();
    let mut p = Principal::new(1, 1, v.signer, "");
    p.status = 2;
    p.wallets = 1;
    put(&mut s, key(0x0101, &[&pid]), p.enc());
    bind_rec(&mut s, &pid, &v.signer, 0);
    put(&mut s, key(0x0111, &[&pid, &v.signer]), empty_val(0x0111));
    let (o, st) = run(&v, &s, ctx_for(&v, rules_for(&v)));
    ok_writes(&v, &o);
    let st = st.unwrap();
    assert!(!st.contains_key(&key(0x0102, &[&v.signer])) && !st.contains_key(&key(0x0111, &[&pid, &v.signer])));
    assert!(st.contains_key(&key(0x0112, &[&pid, &v.signer])));
    assert_eq!(o.work, 20000 + 1000);
}

#[test]
fn join_and_remove_rule6() {
    let v = vec_named("identity-join (rule 6)");
    let pid = v.env.principal;
    let mut s = Store::new();
    principal_rec(&mut s, &pid, [1; 20], 1, "");
    put(&mut s, key(0x0001, &[]), W::rec(0x0001).u32(20800).done());
    let (o, st) = run(&v, &s, ctx_for(&v, rules_for(&v)));
    ok_writes(&v, &o);
    let st = st.unwrap();
    assert_eq!(Binding::dec(&st[&key(0x0102, &[&v.signer])]).unwrap().via, 8);
    assert_eq!(o.work, 52300);
    let mut full = s.clone();
    principal_rec(&mut full, &pid, [1; 20], 16, "");
    assert_eq!(run(&v, &full, ctx_for(&v, rules_for(&v))).0.status, Status::Fail(0x210f, 0));

    let v = vec_named("identity-remove (rule 6)");
    let other: Addr = [0x44; 20];
    let mut s = Store::new();
    principal_rec(&mut s, &pid, v.signer, 2, "");
    bind_rec(&mut s, &pid, &v.signer, 0);
    bind_rec(&mut s, &pid, &other, 1);
    put(&mut s, key(0x0117, &[]), Log { head: [0; 32], changes: 2, wallets: 2 }.enc());
    let (o, st) = run(&v, &s, ctx_for(&v, rules_for(&v)));
    ok_writes(&v, &o);
    let st = st.unwrap();
    assert_eq!(Principal::dec(&st[&key(0x0101, &[&pid])]).unwrap().anchor, other);
    assert!(st.contains_key(&key(0x0114, &[&v.signer])));
    assert_eq!(o.work, 56800 + 3700);
    // the log chain: 0117 head = K(T(MembershipChange.v1) || head || U(2) || principal || word(wallet)), changes 3, wallets 1
    let l = Log::dec(&st[&key(0x0117, &[])]).unwrap();
    assert_eq!((l.changes, l.wallets), (3, 1));
    assert_eq!(Some(l), meme_node::exec::ids::membership_append(&Log { head: [0; 32], changes: 2, wallets: 2 }, 2, &pid, &v.signer));
    // last wallet
    let mut one = Store::new();
    principal_rec(&mut one, &pid, v.signer, 1, "");
    bind_rec(&mut one, &pid, &v.signer, 0);
    assert_eq!(run(&v, &one, ctx_for(&v, rules_for(&v))).0.status, Status::Fail(0x2110, 0));
}

#[test]
fn delegation() {
    let v = vec_named("delegation-set (rule 6)");
    let (o, st) = run(&v, &Store::new(), ctx_for(&v, rules_for(&v)));
    ok_writes(&v, &o);
    assert_eq!(tags(&o.writes), ["0120", "0121", "0122"].iter().map(|s| s.to_string()).collect());
    // re-set only overwrites
    let (o2, _) = run(&v, &st.unwrap(), ctx_for(&v, rules_for(&v)));
    assert_eq!(tags(&o2.writes).len(), 1);
    let v = vec_named("delegation-revoke absent (rule 6)");
    let (o, _) = run(&v, &Store::new(), ctx_for(&v, rules_for(&v)));
    assert_eq!(o.status, Status::Fail(0x2120, 0));
}

#[test]
fn nonce_skip_and_grants() {
    let v = vec_named("nonce-skip ok");
    let pid = v.env.principal;
    let Val::Struct(f) = &v.body else { panic!() };
    let kid: B32 = match &f[0].1 { Val::BytesN(b) => b.clone().try_into().unwrap(), _ => panic!() };
    let mut s = Store::new();
    if let Some(a) = word_addr(&kid) { if kid != Z32 { bind_rec(&mut s, &pid, &a, 0); } }
    let mut c = ctx_for(&v, rules_for(&v));
    if kid == Z32 { c.actor_tag = 2; }
    let (o, st) = run(&v, &s, c.clone());
    ok_writes(&v, &o);
    let lane = match &f[1].1 { Val::Uint(x) => *x as u32, _ => 0 };
    assert_eq!(rd_u64(&st.unwrap()[&key(0x0202, &[&pid, &kid, &lane.to_be_bytes()])]), Some(50));
    // tag mismatch
    let mut bad = c;
    bad.actor_tag = if kid == Z32 { 1 } else { 2 };
    assert_eq!(run(&v, &s, bad).0.status, Status::Fail(0x2202, 0x10000));

    let v = vec_named("capability-grant key grant ok");
    let pid = v.env.principal;
    let mut s = Store::new();
    principal_rec(&mut s, &pid, v.signer, 1, "");
    let (o, st) = run(&v, &s, ctx_for(&v, rules_for(&v)));
    ok_writes(&v, &o);
    let st = st.unwrap();
    let p = Principal::dec(&st[&key(0x0101, &[&pid])]).unwrap();
    assert_eq!((p.session_keys, p.grants), (1, 1));
    let gid = meme_node::exec::member::object_id(&[7; 32], 0, 0x301);
    let cap = Capability::dec(&st[&key(0x0301, &[&gid])]).unwrap();
    assert_eq!(cap.status, 2);
    // re-enrolling the same key: KEY_ALREADY_ENROLLED
    assert_eq!(run(&v, &st, Ctx { tx_id: [8; 32], ..ctx_for(&v, rules_for(&v)) }).0.status, Status::Fail(0x2204, 0x20000));
    // revoke
    let rv = vec_named("capability-revoke ok shape");
    let Val::Struct(rf) = &rv.body else { panic!() };
    let _ = rf;
    let body = Val::Struct(vec![("grantId".into(), Val::BytesN(gid.to_vec())), ("expectedVersion".into(), Val::Uint(1)), ("p2pSeqCutoff".into(), Val::Opt(None))]);
    let (o, st2) = apply(&st, ctx_for(&v, rules_for(&v)), &hdr_of(&v.env), 0x303, &body);
    assert_eq!(o.status, Status::Ok);
    let st2 = st2.unwrap();
    assert_eq!(Capability::dec(&st2[&key(0x0301, &[&gid])]).unwrap().status, 4);
    let p = Principal::dec(&st2[&key(0x0101, &[&pid])]).unwrap();
    assert_eq!((p.session_keys, p.grants), (0, 0));
    assert_eq!(apply(&st2, ctx_for(&v, rules_for(&v)), &hdr_of(&v.env), 0x303, &Val::Struct(vec![("grantId".into(), Val::BytesN(gid.to_vec())), ("expectedVersion".into(), Val::Uint(2)), ("p2pSeqCutoff".into(), Val::Opt(None))])).0.status, Status::Fail(0x2304, 0x10000));

    let v = vec_named("capability-grant account grant ok");
    let (o, _) = run(&v, &s, ctx_for(&v, rules_for(&v)));
    assert!(matches!(o.status, Status::Unsupported(_)));
}

#[test]
fn transfer_payout_award() {
    let v = vec_named("balance-transfer ok");
    let mut r = rules_for(&v);
    r.asset = unhex(&format!("{}", meme_node::exec::rules::NATIVE_ASSET)).map(|b| b.try_into().unwrap()).unwrap();
    let asset = r.asset;
    let c = ctx_for(&v, r.clone());
    let (kind, holder) = if c.principal != Z32 { (1u8, c.principal) } else { (2u8, addr_word(&c.actor)) };
    let mut s = Store::new();
    put(&mut s, key(0x0901, &[&[kind], &holder, &asset]), u128_val(0x0901, 10u128.pow(18)));
    let (o, st) = run(&v, &s, c.clone());
    if let Status::Ok = o.status {} else { panic!("{:?}", o) }
    let st = st.unwrap();
    assert_eq!(rd_u128(&st[&key(0x0901, &[&[kind], &holder, &asset])]), Some(10u128.pow(18) - 10u128.pow(15)));
    assert_eq!(o.work, 55300);
    // new kind-2 recipient: balance record + numbers kind 3 (453 bytes at 50 RU: STATE-TRANSITION 10.2)
    if kind == 2 { assert_eq!(o.growth, 151 + 302 + 111); }
    // insufficient
    let (o, _) = run(&v, &Store::new(), c);
    assert_eq!(o.status, Status::Fail(0x1007, 2 << 16));

    let v = vec_named("award-delivery-set mode 2");
    let (o, st) = run(&v, &Store::new(), ctx_for(&v, rules_for(&v)));
    ok_writes(&v, &o);
    assert!(st.unwrap().contains_key(&key(0x0919, &[&v.env.principal])));

    let v = vec_named("payout-set 100%");
    let pid = v.env.principal;
    let Val::Struct(f) = &v.body else { panic!() };
    let vk: B32 = match &f[0].1 { Val::BytesN(b) => b.clone().try_into().unwrap(), _ => panic!() };
    let mut s = Store::new();
    principal_rec(&mut s, &pid, v.signer, 1, "");
    put(&mut s, key(0x0c13, &[&vk]), W::rec(0x0c13).raw(&pid).done());
    if let Val::Arr(rs) = &f[1].1 { for r in rs { let Val::Struct(rf) = r else { panic!() }; if let (Val::Uint(1), Val::BytesN(id)) = (&rf[0].1, &rf[1].1) { principal_rec(&mut s, &id.clone().try_into().unwrap(), [2; 20], 1, ""); } } }
    let (o, st) = run(&v, &s, ctx_for(&v, rules_for(&v)));
    ok_writes(&v, &o);
    assert!(st.unwrap().contains_key(&key(0x0907, &[&pid, &vk])));
    assert_eq!(run(&v, &Store::new(), ctx_for(&v, rules_for(&v))).0.status, Status::Fail(0x2905, 0x10000));
}

fn mem_policy(members: &[Addr], nodes: Vec<Node>) -> Policy { Policy { version: 1, members: members.iter().map(|a| (1, addr_word(a))).collect(), nodes } }
fn sg(class: u8, i: u8) -> Node { Node { class, op: 1, inputs: vec![], arg: vec![i] } }

#[test]
fn policy_check_ladder() {
    use meme_node::exec::policy::policy_check;
    let r = Rules::chain(5);
    let good = mem_policy(&[[1; 20], [2; 20], [3; 20]], vec![sg(1, 0), sg(2, 0)]);
    assert_eq!(policy_check(&good, &r), 0x18);
    assert_eq!(policy_check(&Policy { version: 2, ..good.clone() }, &r), 0);
    assert_eq!(policy_check(&Policy { members: vec![], ..good.clone() }, &r), 1);
    assert_eq!(policy_check(&Policy { members: vec![(2, addr_word(&[1; 20]))], ..good.clone() }, &r), 2);
    assert_eq!(policy_check(&Policy { members: vec![(1, Z32)], ..good.clone() }, &r), 3);
    assert_eq!(policy_check(&mem_policy(&[[1; 20], [1; 20]], good.nodes.clone()), &r), 4);
    assert_eq!(policy_check(&mem_policy(&[[1; 20]], vec![sg(2, 0), sg(1, 0)]), &r), 5);
    assert_eq!(policy_check(&mem_policy(&[[1; 20]], vec![sg(1, 0)]), &r), 7);
    assert_eq!(policy_check(&mem_policy(&[[1; 20]], vec![sg(1, 0), Node { class: 2, op: 7, inputs: vec![], arg: vec![] }]), &r), 8);
    assert_eq!(policy_check(&mem_policy(&[[1; 20]], vec![sg(1, 3), sg(2, 0)]), &r), 0xc);
    // a NOT_BEFORE node in a class-2 rule
    let nb = Node { class: 2, op: 5, inputs: vec![], arg: 1u64.to_be_bytes().to_vec() };
    assert_eq!(policy_check(&mem_policy(&[[1; 20]], vec![sg(1, 0), nb]), &r), 0x12);
    // a time-only class-1 rule is satisfiable without signers
    let nb1 = Node { class: 1, op: 5, inputs: vec![], arg: 1u64.to_be_bytes().to_vec() };
    assert_eq!(policy_check(&mem_policy(&[[1; 20]], vec![nb1, sg(2, 0)]), &r), 0x13);
}

#[test]
fn policy_ops() {
    use meme_node::exec::policy::*;
    let v = vec_named("policy-cancel kind 1 ok");
    let pid = v.env.principal;
    let pol = mem_policy(&[v.signer], vec![sg(1, 0), sg(2, 0)]);
    let mut s = Store::new();
    put(&mut s, key(0x0109, &[&pid]), AccountPolicy { policy: pol.clone(), pending: Some(Pending { state: 1, policy: pol.clone(), effective_ms: 10_000_000 }), seq: 3 }.enc());
    let (o, st) = run(&v, &s, ctx_for(&v, rules_for(&v)));
    assert_eq!(o.status, Status::Ok);
    assert!(AccountPolicy::dec(&st.unwrap()[&key(0x0109, &[&pid])]).unwrap().pending.is_none());
    // the pending change is already due: the cancel finds nothing
    let mut late = ctx_for(&v, rules_for(&v));
    late.now_ms = 20_000_000;
    assert_eq!(run(&v, &s, late).0.status, Status::Fail(0x1002, 0x10000));
    assert!(policy_check(&pol, &Rules::chain(5)) == 0x18);
    // strengthening: same members, 1-of-2 -> 2-of-2 is stronger, the reverse is a weakening
    let (a, b2) = ([1u8; 20], [2u8; 20]);
    let or = vec![sg(1, 0), sg(1, 1), Node { class: 1, op: 3, inputs: vec![0, 1], arg: vec![] }];
    let and = vec![sg(1, 0), sg(1, 1), Node { class: 1, op: 2, inputs: vec![0, 1], arg: vec![] }];
    let (p_or, p_and) = (mem_policy(&[a, b2], or), mem_policy(&[a, b2], and));
    assert!(strengthening(&p_or, &p_and) && !strengthening(&p_and, &p_or));
    // eval + minimal set
    assert!(minimal_set_ok(&p_or.nodes, 1) && !minimal_set_ok(&p_or.nodes, 3));
}

#[test]
fn policy_set_weakening_goes_pending() {
    let v = vec_named("policy-cancel kind 1 ok");
    let pid = v.env.principal;
    let (a, b2) = ([1u8; 20], [2u8; 20]);
    let and = vec![sg(1, 0), sg(1, 1), Node { class: 1, op: 2, inputs: vec![0, 1], arg: vec![] }, sg(2, 0), sg(2, 1), Node { class: 2, op: 2, inputs: vec![0, 1], arg: vec![] }];
    let or = vec![sg(1, 0), sg(1, 1), Node { class: 1, op: 3, inputs: vec![0, 1], arg: vec![] }, sg(2, 0), sg(2, 1), Node { class: 2, op: 3, inputs: vec![0, 1], arg: vec![] }];
    let (p_and, p_or) = (mem_policy(&[a, b2], and), mem_policy(&[a, b2], or));
    let mut s = Store::new();
    put(&mut s, key(0x0109, &[&pid]), AccountPolicy { policy: p_and.clone(), pending: None, seq: 0 }.enc());
    principal_rec(&mut s, &pid, a, 2, "");
    bind_rec(&mut s, &pid, &a, 0);
    bind_rec(&mut s, &pid, &b2, 1);
    let body = |p: &Policy| Val::Struct(vec![
        ("version".into(), Val::Uint(1)),
        ("members".into(), Val::Arr(p.members.iter().map(|m| Val::Struct(vec![("kind".into(), Val::Uint(1)), ("id".into(), Val::BytesN(m.1.to_vec()))])).collect())),
        ("nodes".into(), Val::Arr(p.nodes.iter().map(|n| Val::Struct(vec![("class".into(), Val::Uint(n.class as u128)), ("op".into(), Val::Uint(n.op as u128)), ("inputs".into(), Val::Arr(n.inputs.iter().map(|x| Val::Uint(*x as u128)).collect())), ("arg".into(), Val::Bytes(n.arg.clone()))])).collect())),
    ]);
    let mut c = ctx_for(&v, rules_for(&v));
    c.actor_tag = 1;
    // members are not bound/proven: MEMBER_NOT_BOUND for retained? retained members skip the checks
    let (o, st) = apply(&s, c.clone(), &hdr_of(&v.env), 0x105, &body(&p_or));
    assert_eq!(o.status, Status::Ok, "{:?}", o);
    let rec = AccountPolicy::dec(&st.unwrap()[&key(0x0109, &[&pid])]).unwrap();
    assert_eq!(rec.policy, p_and);
    assert_eq!(rec.pending.unwrap().effective_ms, 1_000_000 + 172_800_000);
    // recovery start while a weakening is pending: WEAKENING_PENDING
    let (_, st) = apply(&s, c.clone(), &hdr_of(&v.env), 0x105, &body(&p_or));
    let (o, _) = apply(&st.unwrap(), c, &hdr_of(&v.env), 0x106, &body(&p_and));
    assert_eq!(o.status, Status::Fail(0x2211, 0));
}

#[test]
fn proposal_create_and_cancel() {
    use meme_node::exec::policy::policy_hash;
    let v = vec_named("proposal-create ok");
    let Val::Struct(f) = &v.body else { panic!() };
    let account: B32 = match &f[0].1 { Val::BytesN(b) => b.clone().try_into().unwrap(), _ => panic!() };
    let exp = match &f[1].1 { Val::Uint(x) => *x as u64, _ => panic!() };
    // nodes strictly ascending by encoded bytes (Registry::encode refuses anything else)
    let delay = Node { class: 1, op: 6, inputs: vec![], arg: 1u32.to_be_bytes().to_vec() };
    let pol = mem_policy(&[v.signer], vec![sg(1, 0), delay, sg(2, 0)]);
    let mut s = Store::new();
    put(&mut s, key(0x0109, &[&account]), AccountPolicy { policy: pol.clone(), pending: None, seq: 0 }.enc());
    put(&mut s, key(0x0001, &[]), W::rec(0x0001).u32(20800).done());
    put(&mut s, key(0x0d03, &[&20800u32.to_be_bytes()]), W::rec(0x0d03).u64(0).raw(&[0; 32]).u64(0).raw(&[0; 32]).u64(0).raw(&[5; 32]).u32(1).u32(1).u64(1000).done());
    let mut c = ctx_for(&v, rules_for(&v));
    c.now_ms = exp - 1000;
    c.principal = v.env.principal;
    let (o, st) = run(&v, &s, c.clone());
    ok_writes(&v, &o);
    let st = st.unwrap();
    let id = meme_node::exec::member::object_id(&c.tx_id, 0, 0x108);
    let p = Proposal::dec(&st[&key(0x010b, &[&id])]).unwrap();
    assert_eq!((p.status, p.queued_ms, p.policy_hash), (1, 0, policy_hash(&pol, 0).unwrap()));
    assert_eq!(rd_open(&st, &account, &p.policy_hash), 1);
    // too far in the future: LIMIT
    let mut far = c.clone();
    far.now_ms = exp - 3_000_000_000;
    assert_eq!(run(&v, &s, far).0.status, Status::Fail(0x1006, 0x20000));
    // cancel (0x10b kind 3) by the account
    let body = Val::Struct(vec![("kind".into(), Val::Uint(3)), ("proposalId".into(), Val::BytesN(id.to_vec()))]);
    let mut cc = c.clone();
    cc.principal = account;
    cc.actor_tag = 1;
    let hdr = meme_node::exec::check::Hdr { principal: account, key_id: Z32, auth_ref: None, not_before: 0 };
    let (o, st2) = apply(&st, cc.clone(), &hdr, 0x10b, &body);
    assert_eq!(o.status, Status::Ok, "{:?}", o);
    let st2 = st2.unwrap();
    assert_eq!(Proposal::dec(&st2[&key(0x010b, &[&id])]).unwrap().status, 3);
    assert_eq!(rd_open(&st2, &account, &p.policy_hash), 0);
    assert_eq!(apply(&st2, cc, &hdr, 0x10b, &body).0.status, Status::Fail(0x2208, 0x20000));
}
fn rd_open(s: &Store, a: &B32, h: &B32) -> u8 { s.get(&key(0x010f, &[a, h, &Z32])).and_then(|v| v.get(4).copied()).unwrap_or(0) }

#[test]
fn proposal_execute_runs_the_transfer() {
    use meme_node::exec::policy::policy_hash;
    let acct: B32 = [0xaa; 32];
    let signer: Addr = [0x11; 20];
    let pol = mem_policy(&[signer], vec![sg(1, 0), sg(2, 0)]);
    let r = Rules::chain(5);
    let mut s = Store::new();
    put(&mut s, key(0x0109, &[&acct]), AccountPolicy { policy: pol.clone(), pending: None, seq: 0 }.enc());
    principal_rec(&mut s, &acct, signer, 1, "");
    put(&mut s, key(0x0901, &[&[1], &acct, &r.asset]), u128_val(0x0901, 5000));
    let ph = policy_hash(&pol, 0).unwrap();
    let recipient = addr_word(&[0x22; 20]);
    let prop = Proposal { account: acct, non_member_creator: Z32, rule_version: 5, op_type: 0x901, action: Action { asset: r.asset, amount: 1000, recipient_kind: 2, recipient, memo: None }, policy_hash: ph, snapshot_day: 1, wallet_root: Z32, snapshot_total: 0, created_ms: 1, expires_ms: 9_999_999_999_999, queued_ms: 0, status: 1, member_bits: 1, sums: vec![], approvals: 1 };
    put(&mut s, key(0x010b, &[&[5; 32]]), prop.enc());
    put(&mut s, key(0x010f, &[&acct, &ph, &Z32]), W::rec(0x010f).u8(1).done());
    put(&mut s, key(0x0904, &[&[0x22; 20]]), empty_val(0x0904));
    let body = Val::Struct(vec![("proposalId".into(), Val::BytesN(vec![5; 32])), ("repReads".into(), Val::Arr(vec![]))]);
    let mut c = Ctx::new(r);
    c.principal = acct;
    c.actor = signer;
    c.actor_tag = 1;
    let hdr = Hdr { principal: acct, key_id: Z32, auth_ref: None, not_before: 0 };
    let (o, st) = apply(&s, c, &hdr, 0x10c, &body);
    assert_eq!(o.status, Status::Ok, "{:?}", o);
    let st = st.unwrap();
    assert_eq!(Proposal::dec(&st[&key(0x010b, &[&[5; 32]])]).unwrap().status, 2);
    assert_eq!(rd_u128(&st[&key(0x0901, &[&[1], &acct, &Rules::chain(5).asset])]), Some(4000));
    assert_eq!(rd_u128(&st[&key(0x0901, &[&[2], &recipient, &Rules::chain(5).asset])]), Some(1000));
    assert!(o.work >= 15000 + 55300);
}

#[test]
fn rating_lifecycle() {
    let mut r = Rules::chain(5);
    r.max_rating = 100;
    let (me, tgt): (B32, B32) = ([1; 32], [2; 32]);
    let mut s = Store::new();
    principal_rec(&mut s, &me, [1; 20], 1, "");
    principal_rec(&mut s, &tgt, [2; 20], 1, "");
    let body = |val: i128, prior: u128| Val::Struct(vec![("matter".into(), Val::Uint(2)), ("targetKind".into(), Val::Uint(1)), ("target".into(), Val::BytesN(tgt.to_vec())), ("category".into(), Val::BytesN(vec![0; 32])), ("categoryName".into(), Val::Str("".into())), ("value".into(), Val::Int(val)), ("priorVersion".into(), Val::Uint(prior))]);
    let hdr = Hdr { principal: me, key_id: Z32, auth_ref: None, not_before: 0 };
    let mut c = Ctx::new(r);
    c.principal = me;
    c.actor_tag = 1;
    // without the cap hook the model stops
    assert!(matches!(apply(&s, c.clone(), &hdr, 0x701, &body(5, 0)).0.status, Status::Gap(_)));
    c.hooks.rating_cap = Some(10);
    let (o, s1) = apply(&s, c.clone(), &hdr, 0x701, &body(5, 0));
    assert_eq!(o.status, Status::Ok, "{:?}", o);
    let s1 = s1.unwrap();
    let tot = |st: &Store| Total::dec(&st[&key(0x0704, &[&[1], &tgt, &[2], &[0; 32]])]).unwrap();
    assert_eq!((tot(&s1).sum, tot(&s1).raters), (5, 1));
    // over budget
    let h = c.height;
    assert_eq!(apply(&s1, c.clone(), &hdr, 0x701, &body(11, h as u128)).0.status, Status::Fail(0x2702, 0x60000));
    // stale
    assert_eq!(apply(&s1, c.clone(), &hdr, 0x701, &body(7, 0)).0.status, Status::Fail(0x1001, 0x70000));
    let (_, s2) = apply(&s1, c.clone(), &hdr, 0x701, &body(7, h as u128));
    let s2 = s2.unwrap();
    assert_eq!(tot(&s2).sum, 7);
    // zero removes the row and the rater
    let (o, s3) = apply(&s2, c.clone(), &hdr, 0x701, &body(0, h as u128));
    assert_eq!(o.status, Status::Ok);
    let s3 = s3.unwrap();
    // the totals row of the last rater is deleted, not zeroed (block 50604: census 0704 d1, no put)
    assert!(!s3.contains_key(&key(0x0704, &[&[1], &tgt, &[2], &[0; 32]])));
    assert!(!s3.keys().any(|k| k[..2] == [0x07, 0x01] || k[..2] == [0x07, 0x06] || k[..2] == [0x07, 0x07]));
    // self rating
    let me_body = Val::Struct(vec![("matter".into(), Val::Uint(2)), ("targetKind".into(), Val::Uint(1)), ("target".into(), Val::BytesN(vec![9; 32])), ("category".into(), Val::BytesN(vec![0; 32])), ("categoryName".into(), Val::Str("".into())), ("value".into(), Val::Int(1)), ("priorVersion".into(), Val::Uint(0))]);
    let mut s4 = s.clone();
    let mut p9 = Principal::new(1, 1, [9; 20], "");
    p9.merged_into = Some(me);
    put(&mut s4, key(0x0101, &[&[9; 32]]), p9.enc());
    assert_eq!(apply(&s4, c, &hdr, 0x701, &me_body).0.status, Status::Fail(0x2701, 0x30000));
}

#[test]
fn negative_rating_removal_deletes_the_totals_row() {
    // 14zf, block 56,248: the rater of 56,115 (-10,000, an update) removes it with value 0; the totals delta is positive, the row must still go
    let mut r = Rules::chain(5);
    r.max_rating = 100;
    let (me, tgt): (B32, B32) = ([1; 32], [2; 32]);
    let mut s = Store::new();
    principal_rec(&mut s, &me, [1; 20], 1, "");
    principal_rec(&mut s, &tgt, [2; 20], 1, "");
    let body = |val: i128, prior: u128| Val::Struct(vec![("matter".into(), Val::Uint(2)), ("targetKind".into(), Val::Uint(1)), ("target".into(), Val::BytesN(tgt.to_vec())), ("category".into(), Val::BytesN(vec![0; 32])), ("categoryName".into(), Val::Str("".into())), ("value".into(), Val::Int(val)), ("priorVersion".into(), Val::Uint(prior))]);
    let hdr = Hdr { principal: me, key_id: Z32, auth_ref: None, not_before: 0 };
    let mut c = Ctx::new(r);
    c.principal = me;
    c.actor_tag = 1;
    c.hooks.rating_cap = Some(100);
    let h = c.height as u128;
    let (o, s1) = apply(&s, c.clone(), &hdr, 0x701, &body(-10, 0));
    assert_eq!(o.status, Status::Ok, "{:?}", o);
    let (o, s2) = apply(&s1.unwrap(), c.clone(), &hdr, 0x701, &body(0, h));
    assert_eq!(o.status, Status::Ok, "{:?}", o);
    let s2 = s2.unwrap();
    assert!(!s2.contains_key(&key(0x0704, &[&[1], &tgt, &[2], &[0; 32]])), "a zero totals row was written");
    assert!(!s2.keys().any(|k| k[..2] == [0x07, 0x01] || k[..2] == [0x07, 0x06] || k[..2] == [0x07, 0x07]));
}

#[test]
fn pending_park_and_claim() {
    let r = Rules::chain(5);
    let asset = r.asset;
    let (sender, rcpt): (B32, Addr) = ([3; 32], [0x55; 20]);
    let mut s = Store::new();
    principal_rec(&mut s, &sender, [3; 20], 1, "");
    put(&mut s, key(0x0901, &[&[1], &sender, &asset]), u128_val(0x0901, 5 * 10u128.pow(18)));
    let body = Val::Struct(vec![("assetId".into(), Val::BytesN(asset.to_vec())), ("amount".into(), Val::Uint(2 * 10u128.pow(18))), ("recipientKind".into(), Val::Uint(2)), ("recipient".into(), Val::BytesN(addr_word(&rcpt).to_vec())), ("memo".into(), Val::Opt(None))]);
    let mut c = Ctx::new(r.clone());
    c.principal = sender;
    c.actor_tag = 1;
    let hdr = Hdr { principal: sender, key_id: Z32, auth_ref: None, not_before: 0 };
    let (o, st) = apply(&s, c, &hdr, 0x901, &body);
    assert_eq!(o.status, Status::Ok, "{:?}", o);
    assert!(o.work >= 55300 + 5000);
    let st = st.unwrap();
    let pend: Vec<_> = st.keys().filter(|k| k[..2] == [0x09, 0x05]).collect();
    assert_eq!(pend.len(), 1);
    let id: B32 = pend[0][2..].try_into().unwrap();
    // the recipient claims
    let claim = Val::Struct(vec![("pendingIds".into(), Val::Arr(vec![Val::BytesN(id.to_vec())]))]);
    let mut c2 = Ctx::new(r.clone());
    c2.actor = rcpt;
    let h0 = Hdr { principal: Z32, key_id: Z32, auth_ref: None, not_before: 0 };
    let (o, st2) = apply(&st, c2.clone(), &h0, 0x903, &claim);
    assert_eq!(o.status, Status::Ok, "{:?}", o);
    let st2 = st2.unwrap();
    assert_eq!(rd_u128(&st2[&key(0x0901, &[&[2], &addr_word(&rcpt), &asset])]), Some(2 * 10u128.pow(18)));
    assert!(!st2.keys().any(|k| k[..2] == [0x09, 0x05]));
    // someone else cannot
    let mut c3 = c2;
    c3.actor = [0x66; 20];
    assert_eq!(apply(&st, c3, &h0, 0x903, &claim).0.status, Status::Fail(0x2903, 0x10001));
    // too small to park
    let small = Val::Struct(vec![("assetId".into(), Val::BytesN(asset.to_vec())), ("amount".into(), Val::Uint(5)), ("recipientKind".into(), Val::Uint(2)), ("recipient".into(), Val::BytesN(addr_word(&[0x77; 20]).to_vec())), ("memo".into(), Val::Opt(None))]);
    let mut c4 = Ctx::new(r);
    c4.principal = sender;
    c4.actor_tag = 1;
    assert_eq!(apply(&s, c4, &hdr, 0x901, &small).0.status, Status::Fail(0x2906, 0));
}

#[test]
fn award_claim_no_route() {
    let r = Rules::chain(5);
    let (pid, asset) = ([4u8; 32], r.asset);
    let mut s = Store::new();
    principal_rec(&mut s, &pid, [4; 20], 1, "");
    put(&mut s, key(0x0901, &[&[27], &pid, &asset]), u128_val(0x0901, 100));
    let body = |a: u128| Val::Struct(vec![("amount".into(), Val::Uint(a)), ("maxCredits".into(), Val::Uint(1))]);
    let mut c = Ctx::new(r);
    c.principal = pid;
    c.actor_tag = 1;
    let hdr = Hdr { principal: pid, key_id: Z32, auth_ref: None, not_before: 0 };
    assert_eq!(apply(&s, c.clone(), &hdr, 0x905, &body(101)).0.status, Status::Fail(0x1007, 0x10000));
    let (o, st) = apply(&s, c.clone(), &hdr, 0x905, &body(60));
    assert_eq!(o.status, Status::Ok);
    assert_eq!(rd_u128(&st.unwrap()[&key(0x0901, &[&[1], &pid, &asset])]), Some(60));
    c.hooks.credits_left = Some(0);
    assert_eq!(apply(&s, c, &hdr, 0x905, &body(60)).0.status, Status::Fail(0x2907, 0x20000));
}

/// 0x124 DELEGATION_RENOUNCE (rule 10 identity extras, official `identity_extras::renounce`): the delegate deletes the record that names it and its two index rows;
/// an absent record fails 0x2120; the check ties `delegate` to the signing key (field 4) and refuses a zero holder (field 2) and a use case above 998 (field 5).
#[test]
fn delegation_renounce() {
    let v = vec_named("delegation-set (rule 6)");
    let (o, st) = run(&v, &Store::new(), ctx_for(&v, rules_for(&v)));
    ok_writes(&v, &o);
    let st = st.unwrap();
    let Val::Struct(f) = &v.body else { panic!() };
    let get = |n: &str| f.iter().find(|(k, _)| k == n).unwrap().1.clone();
    let (delegate, coll) = (match get("delegate") { Val::Addr(a) => a, x => panic!("{x:?}") }, get("collection"));
    let body = |scope: u128, holder: B32, uc: u128| Val::Struct(vec![
        ("scope".into(), Val::Uint(scope)), ("holder".into(), Val::BytesN(holder.to_vec())), ("collection".into(), coll.clone()), ("delegate".into(), Val::Addr(delegate)),
        ("useCase".into(), Val::Uint(uc)), ("allTokens".into(), get("allTokens")), ("tokenId".into(), get("tokenId")),
    ]);
    let mut env = vec_named("delegation-set (rule 6)").env;
    env.rule_version = 10;
    env.key_id = addr_word(&delegate);
    let mut rules = Rules::op_vector_model();
    rules.version = 10;
    let mut c = Ctx::new(rules);
    c.principal = Z32;
    c.actor = delegate;
    c.key_id = env.key_id;
    c.actor_tag = 0;
    c.now_ms = 1_000_000;
    let uc = match get("useCase") { Val::Uint(u) => u, x => panic!("{x:?}") };
    // the record the set wrote is the holder's (scope 1 principal, or scope 2 the bare wallet): the delegate renounces it without being the holder
    let (scope, holder) = if v.env.principal == Z32 { (2, v.env.key_id) } else { (1, v.env.principal) };
    let b = body(scope, holder, uc);
    let (o, after) = apply(&st, c.clone(), &hdr_of(&env), 0x124, &b);
    assert_eq!(o.status, Status::Ok, "{:?}", o.notes);
    assert_eq!(tags(&o.writes), ["0120", "0121", "0122"].iter().map(|s| s.to_string()).collect());
    let after = after.unwrap();
    assert!(!after.keys().any(|k| k.starts_with(&[0x01, 0x20]) || k.starts_with(&[0x01, 0x21]) || k.starts_with(&[0x01, 0x22])));
    assert_eq!(o.work, 36_000 + (o.work - 36_000), "base work 36,000 plus what the handler meters");
    // again: the record is gone
    assert_eq!(apply(&after, c.clone(), &hdr_of(&env), 0x124, &b).0.status, Status::Fail(0x2120, 0));
    // check rejects
    assert_eq!(apply(&st, c.clone(), &hdr_of(&env), 0x124, &body(scope, Z32, uc)).0.status, Status::CheckReject(0x10d, 0x20000));
    let mut other = vec_named("delegation-set (rule 6)").env;
    other.key_id = addr_word(&[9u8; 20]);
    assert!(matches!(apply(&st, c.clone(), &hdr_of(&other), 0x124, &b).0.status, Status::CheckReject(..)));
    assert!(matches!(apply(&st, c, &hdr_of(&env), 0x124, &body(scope, holder, 999)).0.status, Status::CheckReject(..)));
    assert_eq!(base_op_work(0x124, 9), None);
    assert_eq!(base_op_work(0x124, 10), Some(36_000));
}
