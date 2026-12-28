//! Rule 10's identity extras (0x130 HANDLE_RELEASE, 0x112 IDENTITY_EXIT, 0x122 / 0x123 the manager ops), the rule-9+ shape of 0x110 IDENTITY_REMOVE, the take-back of HANDLE_CLAIM and the
//! DELEGATION_SET term rule, against the official 0.31.18 handlers they re-express (`chain-exec/src/handlers/identity_extras.rs`, `membership.rs`, `handle.rs`). Unit scenarios on hand-built
//! stores: nothing here is chain data, and none of these ops is on chain in the replayed range (37,414..55,539), so none is "verified".
use meme_node::exec::check::{check_op, Hdr};
use meme_node::exec::extras::{ABSENT, READ};
use meme_node::exec::h1xx::{deleg_keys, handle_key};
use meme_node::exec::rec::*;
use meme_node::exec::run::apply;
use meme_node::exec::*;
use meme_node::hash::B32;
use meme_node::opschema::Val;
use std::collections::BTreeMap;

type Store = BTreeMap<Vec<u8>, Vec<u8>>;
const P: B32 = [0x51; 32];
const Q: B32 = [0x52; 32];
const W1: Addr = [0x01; 20];
const W2: Addr = [0x02; 20];
const W3: Addr = [0x03; 20];
const M: Addr = [0x0a; 20];
const COLL: Addr = [0xc0; 20];
const NOW: u64 = 1_900_000_000_000;

fn st(fields: Vec<(&str, Val)>) -> Val { Val::Struct(fields.into_iter().map(|(n, v)| (n.to_string(), v)).collect()) }
fn u(x: u128) -> Val { Val::Uint(x) }
fn b32(x: B32) -> Val { Val::BytesN(x.to_vec()) }
fn put(s: &mut Store, k: Vec<u8>, v: Vec<u8>) { s.insert(k, v); }

/// Identity P (wallets W1 anchor, W2), handle `alice_1`, bound at BoundAt 0 and 1.
fn world() -> Store {
    let mut s = Store::new();
    let mut p = Principal::new(1, 1, W1, "alice_1");
    p.wallets = 2;
    put(&mut s, key(0x0101, &[&P]), p.enc());
    for (i, w) in [W1, W2].iter().enumerate() {
        put(&mut s, key(0x0102, &[w]), Binding { principal: P, via: 1, cid: Z32, bound_cycle: 0, index: i as u8 }.enc());
        put(&mut s, key(0x0103, &[&P, w]), empty_val(0x0103));
        put(&mut s, key(0x010a, &[&P, &[i as u8]]), W::rec(0x010a).raw(w).done());
        put(&mut s, key(0x0005, &[&[5], &P, &addr_word(w)]), W::rec(0x0005).u64(i as u64 + 1).u64(1).done());
    }
    put(&mut s, key(0x0117, &[]), Log { head: [3; 32], changes: 2, wallets: 2 }.enc());
    put(&mut s, handle_key("alice_1"), Handle { principal: P, status: 1, since: 1, reserved_until: 0 }.enc());
    s
}
fn ctx(rule: u32, principal: B32, actor: Addr) -> Ctx {
    let mut c = Ctx::new(Rules::chain(rule));
    c.principal = principal;
    c.actor = actor;
    c.key_id = addr_word(&actor);
    c.actor_tag = if principal == Z32 { 0 } else { 1 };
    c.now_ms = NOW;
    c
}
fn hdr(c: &Ctx) -> Hdr { Hdr { principal: c.principal, key_id: c.key_id, auth_ref: None, not_before: 0 } }
fn run(s: &Store, c: Ctx, op: u16, body: &Val) -> (Outcome, Option<Store>) { apply(s, c.clone(), &hdr(&c), op, body) }
fn release_body(h: &str) -> Val { st(vec![("expectedCurrent", Val::Str(h.into()))]) }
fn claim_body(h: &str, cur: &str) -> Val { st(vec![("handle", Val::Str(h.into())), ("expectedCurrent", Val::Str(cur.into()))]) }

#[test]
fn handle_release_reserves_the_name_for_its_identity_and_queues_the_cooldown_end() {
    let s = world();
    let c = ctx(10, P, W1);
    let (o, after) = run(&s, c.clone(), 0x130, &release_body("alice_1"));
    assert_eq!(o.status, Status::Ok, "{:?}", o.notes);
    let after = after.unwrap();
    let until = NOW + c.rules.handle_cooldown_ms;
    // E7: the old name is RESERVED for the releasing identity until the cooldown ends; E15: it is the name P may take back
    assert_eq!(Handle::dec(&after[&handle_key("alice_1")]).unwrap(), Handle { principal: P, status: 2, since: NOW, reserved_until: until });
    assert_eq!(Rd::val(&after[&key(0x0133, &[&P])]).unwrap().bytes().unwrap(), b"alice_1");
    assert_eq!(Principal::dec(&after[&key(0x0101, &[&P])]).unwrap().handle, "");
    // the HANDLE_COOLDOWN_END item (0x0f32, object zero, data the handle) is in queue 1
    assert!(after.iter().any(|(k, v)| k.starts_with(&[0x11, 0x02, 1]) && v[4..6] == [0x0f, 0x32] && v.ends_with(b"alice_1")));
    // base work 56,200 (the official table row) and nothing metered on top
    assert_eq!(o.work, 56_200);
    assert_eq!(base_op_work(0x130, 10), Some(56_200));
    assert_eq!(base_op_work(0x130, 9), None);
    // a second release: the identity has no handle any more (0x1001, field 1)
    assert_eq!(run(&after, c.clone(), 0x130, &release_body("alice_1")).0.status, Status::Fail(0x1001, 0x10000));
    // step 6: expectedCurrent must be a handle (0x10b, field 1)
    assert_eq!(run(&s, c.clone(), 0x130, &release_body("")).0.status, Status::CheckReject(0x10b, 0x10000));
    assert_eq!(run(&s, c, 0x130, &release_body("AB")).0.status, Status::CheckReject(0x10b, 0x10000));
}

#[test]
fn a_released_name_is_taken_back_by_its_identity_and_refused_to_others() {
    let s = world();
    let c = ctx(10, P, W1);
    let after = run(&s, c.clone(), 0x130, &release_body("alice_1")).1.unwrap();
    // another identity: the name is RESERVED past now (0x2104, field 1)
    let mut q = after.clone();
    let mut qp = Principal::new(1, 1, W3, "");
    qp.wallets = 1;
    put(&mut q, key(0x0101, &[&Q]), qp.enc());
    let cq = ctx(10, Q, W3);
    assert_eq!(run(&q, cq, 0x103, &claim_body("alice_1", "")).0.status, Status::Fail(0x2104, 0x10000));
    // P takes it back: passes check 2 although reserved, writes no HandleClaimAt (0x0132), skips the limits meter, uses up HandleTakeBack
    let (o, back) = run(&after, c.clone(), 0x103, &claim_body("alice_1", ""));
    assert_eq!(o.status, Status::Ok, "{:?}", o.notes);
    let back = back.unwrap();
    assert_eq!(Handle::dec(&back[&handle_key("alice_1")]).unwrap(), Handle { principal: P, status: 1, since: NOW, reserved_until: 0 });
    assert!(!back.contains_key(&key(0x0133, &[&P])));
    assert!(!back.contains_key(&key(0x0132, &[&P])), "a take-back writes no HandleClaimAt");
    assert_eq!(o.work, base_op_work(0x103, 10).unwrap(), "a take-back meters none of rule 8's claim reads");
    // below rule 10 nothing is a take-back
    assert_eq!(run(&after, ctx(9, P, W1), 0x103, &claim_body("alice_1", "")).0.status, Status::Fail(0x2104, 0x10000));
}

#[test]
fn a_rename_holds_the_old_name_for_its_identity_from_rule_10() {
    let s = world();
    let (o, after) = run(&s, ctx(10, P, W1), 0x103, &claim_body("alice_2", "alice_1"));
    assert_eq!(o.status, Status::Ok, "{:?}", o.notes);
    let after = after.unwrap();
    let old = Handle::dec(&after[&handle_key("alice_1")]).unwrap();
    assert_eq!((old.principal, old.status), (P, 2), "E7: held for p");
    assert_eq!(Rd::val(&after[&key(0x0133, &[&P])]).unwrap().bytes().unwrap(), b"alice_1", "E15: its one name to take back");
    // rule 9: the old name goes to the public cooldown (holder zero), no take-back record
    let (o9, a9) = run(&s, ctx(9, P, W1), 0x103, &claim_body("alice_2", "alice_1"));
    assert_eq!(o9.status, Status::Ok);
    let a9 = a9.unwrap();
    assert_eq!(Handle::dec(&a9[&handle_key("alice_1")]).unwrap().principal, Z32);
    assert!(!a9.contains_key(&key(0x0133, &[&P])));
    // E15: while the take-back record is live a second give-up goes to the public cooldown and the record stays
    // (the last claim time is taken out: a second claim within 30 days is refused by rule 8's wait, a named gap)
    let mut waited = after.clone();
    waited.remove(&key(0x0132, &[&P]));
    let after2 = run(&waited, ctx(10, P, W1), 0x103, &claim_body("alice_3", "alice_2")).1.unwrap();
    assert_eq!(Handle::dec(&after2[&handle_key("alice_2")]).unwrap().principal, Z32);
    assert_eq!(Rd::val(&after2[&key(0x0133, &[&P])]).unwrap().bytes().unwrap(), b"alice_1");
}

fn delegation(expiry: u64, source: u8) -> Vec<u8> { W::rec(0x0120).u64(expiry).u8(source).u64(5).u64(0).u32(0).raw(&M).done() }
/// P appoints M (scope 1, collection COLL, use case 998, all tokens) until `expiry`.
fn managed(expiry: u64, source: u8) -> Store {
    let mut s = world();
    let (k0, k1, k2) = deleg_keys(1, &P, &COLL, &M, 998, 1, &Z32);
    put(&mut s, k0, delegation(expiry, source));
    put(&mut s, k1, empty_val(0x0121));
    put(&mut s, k2, empty_val(0x0122));
    s
}
fn mgr_body(uc: u128, expiry: Option<u128>) -> Val {
    let mut f = vec![("scope", u(1)), ("holder", b32(P)), ("collection", Val::Addr(COLL)), ("delegate", Val::Addr([0xd0; 20])), ("useCase", u(uc)), ("allTokens", u(1)), ("tokenId", b32(Z32))];
    if let Some(e) = expiry { f.push(("expiry", u(e))); }
    st(f)
}

#[test]
fn a_manager_sets_and_revokes_within_its_appointment() {
    let now_s = (NOW / 1000) as u128;
    let s = managed((now_s + 100_000) as u64, 2);
    let c = ctx(10, Z32, M);
    let (o, after) = run(&s, c.clone(), 0x122, &mgr_body(5, Some(now_s + 50_000)));
    assert_eq!(o.status, Status::Ok, "{:?}", o.notes);
    let after = after.unwrap();
    let (k0, k1, k2) = deleg_keys(1, &P, &COLL, &[0xd0; 20], 5, 1, &Z32);
    let rec = Rd::val(&after[&k0]).unwrap();
    let mut r = rec;
    assert_eq!((r.u64().unwrap(), r.u8().unwrap(), r.u64().unwrap()), ((now_s + 50_000) as u64, 2, c.height), "source 2 SET, setHeight the block's");
    assert!(after.contains_key(&k1) && after.contains_key(&k2));
    assert_eq!(base_op_work(0x122, 10), Some(47_100 + 2 * 5_600));
    assert_eq!(o.work, 58_300);
    // the term may not outlast the appointment (0x2123, field 8), nor be 0 or in the past
    for e in [now_s + 100_001, 0, now_s - 1, now_s + 366 * 86_400 + 1] {
        assert_eq!(run(&s, c.clone(), 0x122, &mgr_body(5, Some(e))).0.status, Status::Fail(0x2123, 0x80000), "expiry {e}");
    }
    // step 6: a manager never writes use case 1, 17, 997 or 998 (0x10a, field 5)
    for uc in [1u128, 17, 997, 998, 0] {
        assert_eq!(run(&s, c.clone(), 0x122, &mgr_body(uc, Some(now_s + 1))).0.status, Status::CheckReject(0x10a, 0x50000), "use case {uc}");
    }
    // revoke: the record and its two index rows go; an absent record is 0x2120
    let (o, gone) = run(&after, c.clone(), 0x123, &mgr_body(5, None));
    assert_eq!(o.status, Status::Ok, "{:?}", o.notes);
    let gone = gone.unwrap();
    assert!(!gone.contains_key(&k0) && !gone.contains_key(&k1) && !gone.contains_key(&k2));
    assert_eq!(run(&gone, c.clone(), 0x123, &mgr_body(5, None)).0.status, Status::Fail(0x2120, 0));
    // a manager clears any imported record but a 997 or a 998
    assert_eq!(run(&s, c, 0x123, &mgr_body(998, None)).0.status, Status::CheckReject(0x10a, 0x50000));
}

#[test]
fn the_manager_test_refuses_the_unappointed_the_imported_the_expired_and_the_protected() {
    let now_s = NOW / 1000;
    let live = (now_s + 100_000) as u64;
    let body = mgr_body(5, Some(now_s as u128 + 10));
    let c = ctx(10, Z32, M);
    // no appointment, an IMPORTED one (source 1 never appoints), an expired one, one longer than 366 days: 0x2122, field 2
    for s in [world(), managed(live, 1), managed((now_s - 1) as u64, 2), managed(0, 2), managed((now_s + 366 * 86_400 + 1) as u64, 2)] {
        assert_eq!(run(&s, c.clone(), 0x122, &body).0.status, Status::Fail(0x2122, 0x20000));
    }
    // a protected holder: any AccountPolicy at the identity (in force or pending), existence only
    let mut s = managed(live, 2);
    put(&mut s, key(0x0109, &[&P]), vec![0x01, 0x09, 0, 1]);
    assert_eq!(run(&s, c.clone(), 0x122, &body).0.status, Status::Fail(0x2122, 0x20000));
    // the appointment for every collection (0x8888..) serves a collection with none of its own
    let mut s = world();
    let (k0, _, _) = deleg_keys(1, &P, &[0x88; 20], &M, 998, 1, &Z32);
    put(&mut s, k0, delegation(live, 2));
    assert_eq!(run(&s, c.clone(), 0x122, &body).0.status, Status::Ok);
    // scope 1 needs an ACTIVE PERSON: a held identity (status 2) has no manager
    let mut s = managed(live, 2);
    let mut p = Principal::dec(&s[&key(0x0101, &[&P])]).unwrap();
    p.status = 2;
    put(&mut s, key(0x0101, &[&P]), p.enc());
    assert_eq!(run(&s, c, 0x122, &body).0.status, Status::Fail(0x2122, 0x20000));
}

#[test]
fn delegation_set_needs_a_term_from_rule_10_and_a_bound_delegate_for_the_primary_address() {
    let now_s = (NOW / 1000) as u128;
    let body = |uc: u128, expiry: u128, delegate: Addr| st(vec![("collection", Val::Addr(COLL)), ("delegate", Val::Addr(delegate)), ("useCase", u(uc)), ("allTokens", u(1)), ("tokenId", b32(Z32)), ("expiry", u(expiry))]);
    let s = world();
    let c = ctx(10, P, W1);
    // a term for every use case but 997: 0x2123, field 6
    assert_eq!(run(&s, c.clone(), 0x120, &body(5, 0, [0xd0; 20])).0.status, Status::Fail(0x2123, 0x60000));
    assert_eq!(run(&s, c.clone(), 0x120, &body(5, now_s + 366 * 86_400 + 1, [0xd0; 20])).0.status, Status::Fail(0x2123, 0x60000));
    assert_eq!(run(&s, c.clone(), 0x120, &body(5, now_s + 5, [0xd0; 20])).0.status, Status::Ok);
    // rule 9: no term rule
    assert_eq!(run(&s, ctx(9, P, W1), 0x120, &body(5, 0, [0xd0; 20])).0.status, Status::Ok);
    // 997 needs a delegate bound to the holder identity: one read of its AddressBinding (present 3,700, absent 2,400), else 0x2124 field 2
    let (o, _) = run(&s, c.clone(), 0x120, &body(997, 0, W2));
    assert_eq!(o.status, Status::Ok, "{:?}", o.notes);
    assert_eq!(o.work, base_op_work(0x120, 10).unwrap() + READ);
    let (o, _) = run(&s, c, 0x120, &body(997, 0, [0xee; 20]));
    assert_eq!(o.status, Status::Fail(0x2124, 0x20000));
    assert_eq!(o.work, base_op_work(0x120, 10).unwrap() + ABSENT);
}

#[test]
fn identity_exit_unbinds_the_signing_wallet_and_moves_the_anchor() {
    let s = world();
    let c = ctx(10, Z32, W1);
    let body = st(vec![("from", b32(P))]);
    let (o, after) = run(&s, c.clone(), 0x112, &body);
    assert_eq!(o.status, Status::Ok, "{:?}", o.notes);
    let after = after.unwrap();
    assert!(!after.contains_key(&key(0x0102, &[&W1])) && !after.contains_key(&key(0x0103, &[&P, &W1])));
    assert_eq!(LeftAt::dec(&after[&key(0x0114, &[&W1])]).unwrap(), LeftAt { left_ms: NOW, from: P });
    let p = Principal::dec(&after[&key(0x0101, &[&P])]).unwrap();
    assert_eq!((p.wallets, p.anchor), (1, W2), "the anchor was W1: it moves to the lowest bound wallet");
    // W2 is now BoundAt 0 (the swap)
    assert_eq!(Binding::dec(&after[&key(0x0102, &[&W2])]).unwrap().index, 0);
    // official opWork 50,700 + AccountPolicy absent (rule 9+) + the pTDH summary absent (rule 10) + the validator seat (rule 12 only) + one read per wallet left for the anchor's move
    assert_eq!(base_op_work(0x112, 10), Some(50_700));
    assert_eq!(o.work, 50_700 + ABSENT + ABSENT + READ);
    // rule 12 adds the validator seat's one read
    let (o12, _) = run(&s, ctx(12, Z32, W1), 0x112, &body);
    assert_eq!(o12.status, Status::Ok);
    assert_eq!(o12.work, 50_700 + ABSENT + ABSENT + READ + READ);
    // a wallet that is not the anchor: no anchor read
    let (o2, _) = run(&s, ctx(10, Z32, W2), 0x112, &body);
    assert_eq!(o2.work, 50_700 + ABSENT + ABSENT);
    // step 6: from non-zero
    assert_eq!(run(&s, c, 0x112, &st(vec![("from", b32(Z32))])).0.status, Status::CheckReject(0x10d, 0x10000));
}

#[test]
fn identity_exit_refusals_in_order() {
    let s = world();
    let body = st(vec![("from", b32(P))]);
    // 1. the wallet is not bound to `from` (0x2111, field 1)
    assert_eq!(run(&s, ctx(10, Z32, W3), 0x112, &body).0.status, Status::Fail(0x2111, 0x10000));
    assert_eq!(run(&s, ctx(10, Z32, W1), 0x112, &st(vec![("from", b32(Q))])).0.status, Status::Fail(0x2111, 0x10000));
    // 2. the identity's last wallet (0x2110)
    let mut one = world();
    let mut p = Principal::dec(&one[&key(0x0101, &[&P])]).unwrap();
    p.wallets = 1;
    put(&mut one, key(0x0101, &[&P]), p.enc());
    assert_eq!(run(&one, ctx(10, Z32, W1), 0x112, &body).0.status, Status::Fail(0x2110, 0));
    // 3. a wallet that the policy in force names leaves only by the leaving rule: 0x2212, detail 0; a wallet it does not name leaves alone
    let mut pol = world();
    let policy = Policy { version: 1, members: vec![(1, addr_word(&W1)), (1, addr_word(&W3))], nodes: vec![Node { class: 1, op: 1, inputs: vec![], arg: vec![] }] };
    put(&mut pol, key(0x0109, &[&P]), AccountPolicy { policy, pending: None, seq: 0 }.enc());
    assert_eq!(run(&pol, ctx(10, Z32, W1), 0x112, &body).0.status, Status::Fail(0x2212, 0));
    let (o, _) = run(&pol, ctx(10, Z32, W2), 0x112, &body);
    assert_eq!(o.status, Status::Ok, "{:?}", o.notes);
    // the policy read is charged at 12 RU a byte, not the absent price
    let len = pol[&key(0x0109, &[&P])].len() as u64;
    assert_eq!(o.work, 50_700 + 12 * len + ABSENT);
    // rule 8: the identity-extras ops are not opened
    assert_eq!(base_op_work(0x112, 9), None);
}

#[test]
fn identity_exit_stops_where_the_state_needed_is_not_decoded() {
    let body = st(vec![("from", b32(P))]);
    // an identity's PtdhHolder summary: the receiving-mask upkeep
    let mut s = world();
    put(&mut s, key(0x0816, &[&[1], &P]), vec![0x08, 0x16, 0, 1]);
    assert!(matches!(run(&s, ctx(10, Z32, W2), 0x112, &body).0.status, Status::Gap(_)));
    // a ValidatorSeat of the identity (rule 12)
    let mut s = world();
    put(&mut s, key(0x0134, &[&P]), vec![0x01, 0x34, 0, 1]);
    assert!(matches!(run(&s, ctx(12, Z32, W2), 0x112, &body).0.status, Status::Gap(_)));
    // a policy in force that names the wallet that would leave by IDENTITY_REMOVE
    let mut s = world();
    let policy = Policy { version: 1, members: vec![(1, addr_word(&W1)), (1, addr_word(&W2))], nodes: vec![Node { class: 1, op: 1, inputs: vec![], arg: vec![] }] };
    put(&mut s, key(0x0109, &[&P]), AccountPolicy { policy, pending: None, seq: 0 }.enc());
    assert!(matches!(run(&s, ctx(10, P, W1), 0x110, &st(vec![("wallet", Val::Addr(W2))])).0.status, Status::Gap(_)));
}

#[test]
fn identity_remove_from_rule_9_charges_the_policy_read_and_checks_who_signs() {
    let s = world();
    let rm = |w: Addr| st(vec![("wallet", Val::Addr(w))]);
    // rule 8: the rule-6 handler, no policy read
    let (o8, _) = run(&s, ctx(8, P, W1), 0x110, &rm(W1));
    assert_eq!(o8.status, Status::Ok, "{:?}", o8.notes);
    // rule 9: the AccountPolicy read (absent) first
    let (o9, a9) = run(&s, ctx(9, P, W1), 0x110, &rm(W1));
    assert_eq!(o9.status, Status::Ok, "{:?}", o9.notes);
    assert_eq!(o9.work, o8.work + ABSENT);
    let a9 = a9.unwrap();
    assert!(!a9.contains_key(&key(0x0102, &[&W1])));
    assert_eq!(Principal::dec(&a9[&key(0x0101, &[&P])]).unwrap().anchor, W2);
    // rule 10 adds the pTDH summary read
    let (o10, _) = run(&s, ctx(10, P, W1), 0x110, &rm(W1));
    assert_eq!(o10.work, o9.work + ABSENT);
    // check 1: a wallet removes itself; another wallet only under a policy (rule 9, 10) -- no policy: 0x2112 field 1
    assert_eq!(run(&s, ctx(10, P, W2), 0x110, &rm(W1)).0.status, Status::Fail(0x2112, 0x10000));
    // rule 11 (the identity control rule, no policy): a removal of another wallet is a control change, a self-removal reads ControlPending
    // (0.3.59: the official control-change path is wired, `exec::control`; this fixture holds no Meta record, so the standing read is a State error, not a Gap)
    assert!(matches!(run(&s, ctx(11, P, W2), 0x110, &rm(W1)).0.status, Status::State(_)));
    let (o11, _) = run(&s, ctx(11, P, W1), 0x110, &rm(W1));
    assert_eq!(o11.status, Status::Ok, "{:?}", o11.notes);
    assert_eq!(o11.work, o10.work); // a wallet's own removal reads nothing more (block 65,683)
    // check 3: the last wallet
    let mut one = world();
    let mut p = Principal::dec(&one[&key(0x0101, &[&P])]).unwrap();
    p.wallets = 1;
    put(&mut one, key(0x0101, &[&P]), p.enc());
    assert_eq!(run(&one, ctx(10, P, W1), 0x110, &rm(W1)).0.status, Status::Fail(0x2110, 0));
}

#[test]
fn nonce_skip_reads_the_floor_and_sets_the_session_keys_lane_bit() {
    let mut s = world();
    let mut p = Principal::dec(&s[&key(0x0101, &[&P])]).unwrap();
    p.nonce_floor = 7;
    put(&mut s, key(0x0101, &[&P]), p.enc());
    let kid = [0x5f; 32];
    put(&mut s, key(0x0201, &[&P, &kid]), SessionKey { key_type: 2, public_key: vec![9; 32], grant_id: [1; 32], status: 1, added_height: 1, revoked_height: 0, lanes_used: 0b1 }.enc());
    let body = |new_next: u128| st(vec![("keyId", b32(kid)), ("lane", u(9)), ("newNext", u(new_next))]);
    let c = ctx(10, P, W1);
    // no Nonce record: next is the floor 7, so a skip to 7 is out of range and to 8 is in
    assert_eq!(run(&s, c.clone(), 0x201, &body(7)).0.status, Status::Fail(0x2201, 0x30000));
    let (o, after) = run(&s, c.clone(), 0x201, &body(8));
    assert_eq!(o.status, Status::Ok, "{:?}", o.notes);
    let after = after.unwrap();
    assert_eq!(rd_u64(&after[&key(0x0202, &[&P, &kid, &9u32.to_be_bytes()])]), Some(8));
    // `lanesUsed` is a bitmask: lane 9 added to lane 0
    assert_eq!(SessionKey::dec(&after[&key(0x0201, &[&P, &kid])]).unwrap().lanes_used, 0b1 | (1 << 9));
    assert_eq!(run(&s, c.clone(), 0x201, &body(7 + (1 << 20) + 1)).0.status, Status::Fail(0x2201, 0x30000));
    // an inactive key: 0x2202
    let mut rev = s.clone();
    let mut k = SessionKey::dec(&rev[&key(0x0201, &[&P, &kid])]).unwrap();
    k.status = 2;
    put(&mut rev, key(0x0201, &[&P, &kid]), k.enc());
    assert_eq!(run(&rev, c, 0x201, &body(8)).0.status, Status::Fail(0x2202, 0x10000));
}

#[test]
fn capability_revoke_ends_the_keys_mls_device_from_rule_18() {
    let mut s = world();
    let (gid, kid) = ([0x77; 32], [0x5f; 32]);
    { let mut p = Principal::dec(&s[&key(0x0101, &[&P])]).unwrap(); p.grants = 1; p.session_keys = 1; put(&mut s, key(0x0101, &[&P]), p.enc()); }
    let cap = Capability { version: 1, grantor: P, grantee_kind: 1, grantee: kid, ops: vec![0x102], flags: 0, scopes: vec![], budgets: vec![], not_before: 1, expires_at: u64::MAX, accept_mode: 1, status: 2, predecessor: None, created_height: 1 };
    put(&mut s, key(0x0301, &[&gid]), cap.enc());
    put(&mut s, key(0x0201, &[&P, &kid]), SessionKey { key_type: 2, public_key: vec![9; 32], grant_id: gid, status: 1, added_height: 1, revoked_height: 0, lanes_used: 0 }.enc());
    put(&mut s, key(0x0205, &[&P, &kid]), vec![0x02, 0x05, 0, 1]);
    let body = st(vec![("grantId", b32(gid)), ("expectedVersion", u(1)), ("p2pSeqCutoff", Val::Opt(None))]);
    let (o17, a17) = run(&s, ctx(17, P, W1), 0x303, &body);
    assert_eq!(o17.status, Status::Ok, "{:?}", o17.notes);
    assert!(a17.unwrap().contains_key(&key(0x0205, &[&P, &kid])), "no devices before rule 18");
    let (o18, a18) = run(&s, ctx(18, P, W1), 0x303, &body);
    assert_eq!(o18.status, Status::Ok, "{:?}", o18.notes);
    let a18 = a18.unwrap();
    assert!(!a18.contains_key(&key(0x0205, &[&P, &kid])));
    assert_eq!(SessionKey::dec(&a18[&key(0x0201, &[&P, &kid])]).unwrap().status, 2);
    assert_eq!(base_op_work(0x303, 18), Some(50_100));
}

#[test]
fn step_6_checks_of_the_extras_follow_the_official_order() {
    let h = Hdr { principal: Z32, key_id: addr_word(&M), auth_ref: None, not_before: 0 };
    let r = Rules::chain(10);
    let set = |scope: u128, holder: B32, coll: Addr, del: Addr, uc: u128, all: u128, tok: B32| st(vec![("scope", u(scope)), ("holder", b32(holder)), ("collection", Val::Addr(coll)), ("delegate", Val::Addr(del)), ("useCase", u(uc)), ("allTokens", u(all)), ("tokenId", b32(tok)), ("expiry", u(1))]);
    let c = |b: &Val| check_op(&h, 0x122, &Body(b), &r);
    assert_eq!(c(&set(3, P, COLL, W1, 5, 0, Z32)), Err((0x10a, 0x10000)));
    assert_eq!(c(&set(1, Z32, COLL, W1, 5, 0, Z32)), Err((0x10d, 0x20000)));
    assert_eq!(c(&set(2, P, COLL, W1, 5, 0, Z32)), Err((0x10d, 0x20000)), "scope 2 needs an address word");
    assert_eq!(c(&set(1, P, [0; 20], W1, 5, 0, Z32)), Err((0x10d, 0x30000)));
    assert_eq!(c(&set(1, P, COLL, [0; 20], 5, 0, Z32)), Err((0x10d, 0x40000)));
    assert_eq!(c(&set(1, P, COLL, W1, 17, 0, Z32)), Err((0x10a, 0x50000)));
    assert_eq!(c(&set(1, P, COLL, W1, 5, 2, Z32)), Err((0x10a, 0x60000)));
    assert_eq!(c(&set(1, P, COLL, W1, 5, 1, [1; 32])), Err((0x10d, 0x70000)));
    assert_eq!(c(&set(1, P, COLL, W1, 5, 1, Z32)), Ok(()));
    // the revoke clears 1..=996; the renounce 1..=998 and ties `delegate` to the key
    assert_eq!(check_op(&h, 0x123, &Body(&set(1, P, COLL, W1, 997, 0, Z32)), &r), Err((0x10a, 0x50000)));
    assert_eq!(check_op(&h, 0x123, &Body(&set(1, P, COLL, W1, 1, 0, Z32)), &r), Ok(()));
    assert_eq!(check_op(&h, 0x124, &Body(&set(1, P, COLL, W1, 5, 0, Z32)), &r), Err((0x10d, 0x40000)));
    assert_eq!(check_op(&h, 0x124, &Body(&set(1, P, COLL, M, 999, 0, Z32)), &r), Err((0x10a, 0x50000)), "BAD_ENUM, not FIELD_RULE");
    assert_eq!(check_op(&h, 0x124, &Body(&set(1, P, COLL, M, 998, 0, Z32)), &r), Ok(()));
}
