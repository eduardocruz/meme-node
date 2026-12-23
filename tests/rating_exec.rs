//! RATING_SET (0x701) header RU against the spec's `rating_identity_ru.json` (STATE-TRANSITION V55/V56, 20 `ri.rating_ru` vectors).
//! RU = sigWork + handler work (opWork + 12*len(0109) + 3,700 per bound wallet) + 50 * (envelope bytes + handler new bytes).
//! Each vector's flags are turned into a pre-state (seed ratings, totals, scan record) and the handler is run on it.
use meme_node::exec::check::Hdr;
use meme_node::exec::rec::*;
use meme_node::exec::run::apply;
use meme_node::exec::*;
use meme_node::hash::B32;
use meme_node::opschema::Val;
use std::collections::BTreeMap;

type Store = BTreeMap<Vec<u8>, Vec<u8>>;
const C0: B32 = [7; 32];
const T1: B32 = [2; 32];
const T2: B32 = [3; 32];
const ME: B32 = [1; 32];

fn body(matter: u64, target: &B32, cat: &B32, name: &str, val: i128, prior: u128) -> Val { body_k(1, matter, target, cat, name, val, prior) }
fn body_k(tk: u128, matter: u64, target: &B32, cat: &B32, name: &str, val: i128, prior: u128) -> Val {
    Val::Struct(vec![("matter".into(), Val::Uint(matter as u128)), ("targetKind".into(), Val::Uint(tk)), ("target".into(), Val::BytesN(target.to_vec())), ("category".into(), Val::BytesN(cat.to_vec())),
        ("categoryName".into(), Val::Str(name.into())), ("value".into(), Val::Int(val)), ("priorVersion".into(), Val::Uint(prior))])
}
fn ctx(height: u64, sig: u64) -> Ctx {
    let mut r = Rules::chain(7);
    r.max_rating = 1000;
    let mut c = Ctx::new(r);
    c.principal = ME;
    c.actor_tag = 1;
    c.height = height;
    c.sig_work = sig;
    c.hooks.rating_cap = Some(1 << 40);
    c
}
fn hdr() -> Hdr { Hdr { principal: ME, key_id: Z32, auth_ref: None, not_before: 0 } }
fn run(s: &Store, c: Ctx, b: &Val) -> (Outcome, Store) {
    let (o, n) = apply(s, c, &hdr(), 0x701, b);
    assert_eq!(o.status, Status::Ok, "{:?}", o);
    (o, n.unwrap())
}
fn cat_rec(s: &mut Store, c: &B32) { s.insert(key(0x0705, &[c]), W::rec(0x0705).bytes(b"cat").u64(1).done()); }
fn drop_prefix(s: &mut Store, tag: u16) { let p = key(tag, &[]); s.retain(|k, _| !k.starts_with(&p)); }

fn ru_of(i: &serde_json::Value) -> u64 {
    let c1: B32 = meme_node::exec::check::category_id("abcde");
    let g = |k: &str| i.get(k).and_then(|x| x.as_u64()).unwrap_or(0);
    let f = |k: &str, d: bool| i.get(k).and_then(|x| x.as_bool()).unwrap_or(d);
    let (nonce, kt, matter, prior, n) = (g("nonce"), g("key_type"), g("matter"), g("prior_version"), g("wallets"));
    let totals_new = g("totals_new") as usize;
    let wave = f("wave", false);
    let tk: u128 = if wave { 2 } else { 1 };
    let rater = i.get("rater").and_then(|x| x.as_str()).unwrap_or("listed");
    let (cat_new, scan_new, policy_len) = (f("cat_new", false), f("scan_new", false), g("policy_len") as usize);
    let mut s = Store::new();
    for (id, a, w) in [(ME, 1u8, n as u8), (T1, 2, 1), (T2, 3, 1)] {
        let mut p = Principal::new(1, 1, [a; 20], "");
        p.wallets = w;
        s.insert(key(0x0101, &[&id]), p.enc());
    }
    if wave {
        // the rated wave: a public read group (zero id) is a member test without reads; the prefix is the inline 3 x 3,700
        let z = meme_node::exec::r7::GRef { id: Z32, ver: 0 };
        let w = meme_node::exec::r7::Wave { version: 1, controller: Some(T1), wave_type: 1, status: 1, read: z.clone(), post: z.clone(), admin: z, policy_version: 1, policy_hash: Z32, cid: vec![], decision_count: 0, origin: 1 };
        s.insert(key(0x0501, &[&T2]), w.enc());
        s.insert(key(0x0501, &[&T1]), w.enc());
    }
    if policy_len > 0 { s.insert(key(0x0109, &[&ME]), vec![0; policy_len]); }
    let cat = if matter == 1 { if cat_new { c1 } else { C0 } } else { Z32 };
    let name = if cat_new { "abcde" } else { "" };
    if matter == 1 { cat_rec(&mut s, &C0); if !cat_new { cat_rec(&mut s, &c1); } }
    let seed_cat = if matter == 1 { C0 } else { Z32 };
    // the rater's listing state
    if prior != 0 {
        s = run(&s, ctx(prior, 90_000), &body_k(tk, matter, &T2, &cat, name, 5, 0)).1;
    } else {
        match rater {
            "listed" | "first" | "first_no_budget" => {
                s = run(&s, ctx(400, 90_000), &body_k(tk, matter, &T1, &seed_cat, "", 4, 0)).1;
                if rater != "listed" {
                    s = run(&s, ctx(401, 90_000), &body_k(tk, matter, &T1, &seed_cat, "", 0, 400)).1;
                    // The official `ratings::lists::remove` deletes the RaterBudget of a rater left with no rating (answer key, block 46,391), so removing leaves no 0703. The vector's
                    // "first in the matter with 0703 present" (evidence: model) prices a record that is there, so it is put back, empty, as the pre-0.3.35 handler left it.
                    s.insert(key(0x0703, &[&ME, &[if wave { 3 } else { matter as u8 }]]), RaterBudget { spent: 0, count: 0, rater_index: 0 }.enc());
                }
                if rater == "first_no_budget" { drop_prefix(&mut s, 0x0703); }
                if scan_new { drop_prefix(&mut s, 0x0708); }
            }
            r => panic!("rater {r}"),
        }
        // totals of the rated target: `totals_new` of its keys are fresh
        let keys: Vec<B32> = if matter == 1 { vec![[0xff; 32], cat] } else { vec![cat] };
        let n_keys = if matter == 1 { 2 } else { 1 };
        for c in keys.iter().take(n_keys - totals_new) { s.insert(key(0x0704, &[&[tk as u8], &T2, &[if wave { 3 } else { matter as u8 }], c]), Total::default().enc()); }
    }
    let final_val = if prior != 0 { 6 } else { 5 };
    let (o, _) = run(&s, ctx(1000, [0, 90_000, 20_000][kt as usize]), &body_k(tk, matter, &T2, &cat, name, final_val, prior as u128));
    let bare = f("bare_wallet", false) && !f("marker_present", true);
    let env = if nonce == 0 { 146 } else { 0 } + if bare { 90 } else { 0 };
    ctx(0, [0, 90_000, 20_000][kt as usize]).sig_work + o.work + 50 * (o.growth + env)
}

#[test]
fn rating_ru_vectors() {
    let j: serde_json::Value = serde_json::from_str(&std::fs::read_to_string("testdata/rating_identity_ru.json").unwrap()).unwrap();
    let (mut ran, mut skipped) = (0, 0);
    for v in j["vectors"].as_array().unwrap() {
        if v["kind"] != "ri.rating_ru" { continue; }
        let i = &v["input"];
        if i.get("via_grant").and_then(|x| x.as_bool()).unwrap_or(false) { skipped += 1; continue; }
        assert_eq!(ru_of(i), v["expected"]["ru"].as_u64().unwrap(), "{}", v["name"]);
        ran += 1;
    }
    assert_eq!((ran, skipped), (19, 1));
}

