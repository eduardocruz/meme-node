//! HANDLE_CLAIM (0x103) header RU against the spec's `rule7_ru.json` (STATE-TRANSITION V58.2, block 46946: 148,150) and the write set
//! of `handle::claim` (OPS-HANDLERS-1xx 6; the `0105` key is length-prefixed, STATE-FAMILIES-A 0105).
//! RU = sigWork + 43,800 + 50 x (146 envelope `0202` of nonce 0 + 0105 (123 + h) + the `0101` growth h - h_old [+ the cooldown queue item]).
use meme_node::exec::check::Hdr;
use meme_node::exec::h1xx::handle_key;
use meme_node::exec::rec::*;
use meme_node::exec::run::apply;
use meme_node::exec::*;
use meme_node::hash::B32;
use meme_node::opschema::Val;
use std::collections::BTreeMap;

type Store = BTreeMap<Vec<u8>, Vec<u8>>;
const ME: B32 = [1; 32];
const SIG: [u64; 3] = [0, 90_000, 20_000];

fn body(h: &str, cur: &str) -> Val { Val::Struct(vec![("handle".into(), Val::Str(h.into())), ("expectedCurrent".into(), Val::Str(cur.into()))]) }
fn pre(cur: &str) -> Store {
    let mut s = Store::new();
    s.insert(key(0x0101, &[&ME]), Principal::new(1, 1, [1; 20], cur).enc());
    if !cur.is_empty() { s.insert(handle_key(cur), Handle { principal: ME, status: 1, since: 1, reserved_until: 0 }.enc()); }
    s
}
fn run(s: &Store, key_type: usize, b: &Val) -> (Outcome, Store) {
    let mut c = Ctx::new(Rules::chain(7));
    c.principal = ME;
    c.actor_tag = if key_type == 2 { 3 } else { 1 };
    c.height = 46946;
    c.now_ms = 1_800_000_000_000;
    c.sig_work = SIG[key_type];
    let (o, n) = apply(s, c, &Hdr { principal: ME, key_id: Z32, auth_ref: None, not_before: 0 }, 0x103, b);
    assert_eq!(o.status, Status::Ok, "{o:?}");
    (o, n.unwrap())
}
/// header RU = handler RU (sigWork + opWork + 50 x handler growth) + 50 x the 146-byte `0202` of a nonce-0 tx
fn header_ru(o: &Outcome, key_type: usize, nonce: u64) -> u64 { SIG[key_type] + o.ru + if nonce == 0 { 50 * 146 } else { 0 } }

#[test]
fn vectors_without_an_old_handle_match_v58() {
    let j: serde_json::Value = serde_json::from_str(&std::fs::read_to_string("testdata/rule7_ru.json").unwrap()).unwrap();
    let mut n = 0;
    for v in j["vectors"].as_array().unwrap() {
        if v["kind"] != "r7.handle_ru" || v["input"].get("old_len").is_some() { continue; }
        let (nonce, kt, h) = (v["input"]["nonce"].as_u64().unwrap(), v["input"].get("key_type").and_then(|x| x.as_u64()).unwrap_or(1) as usize, v["input"]["handle_len"].as_u64().unwrap() as usize);
        let hd = "a".repeat(h);
        let (o, st) = run(&pre(""), kt, &body(&hd, ""));
        assert_eq!(header_ru(&o, kt, nonce), v["expected"]["ru"].as_u64().unwrap(), "{}", v["name"]);
        assert_eq!(Principal::dec(&st[&key(0x0101, &[&ME])]).unwrap().handle, hd);
        n += 1;
    }
    assert_eq!(n, 1, "the 46946 vector");
}

#[test]
fn block_46946_write_set() {
    let (o, st) = run(&pre(""), 1, &body("abcdefghi", ""));
    assert_eq!(header_ru(&o, 1, 0), 148_150);
    let tags: Vec<u16> = o.writes.iter().map(|w| w.tag).collect();
    assert_eq!(tags, vec![0x0105, 0x0101]);
    let h = Handle::dec(&st[&handle_key("abcdefghi")]).unwrap();
    assert_eq!((h.principal, h.status, h.reserved_until), (ME, 1, 0));
    assert_eq!(handle_key("abcdefghi").len() + 64 + st[&handle_key("abcdefghi")].len(), 123 + 9);
}

#[test]
fn replacing_a_handle_parks_the_old_one_and_queues_its_release() {
    let (o, st) = run(&pre("oldname"), 1, &body("newname1", "oldname"));
    let old = Handle::dec(&st[&handle_key("oldname")]).unwrap();
    assert_eq!((old.status, old.principal, old.reserved_until), (2, Z32, 1_800_000_000_000 + 2_592_000_000));
    assert!(o.writes.iter().any(|w| w.tag == 0x1102) && o.writes.iter().any(|w| w.tag == 0x1101) && o.writes.iter().any(|w| w.tag == 0x1104));
    // 0105 new (123 + 8) + principal handle growth 1 + queue item 1102 (133 + 7) + 1104 + 1101 (first queue use) ... exact sizes come from the record layouts
    // V59.3: 0105 new 131 + 0101 growth 1 + queue item 133 + 7 + head 95 + bucket 87 (the queue is new)
    assert_eq!(o.growth, 131 + 1 + 140 + 95 + 87);
}

#[test]
fn refusals() {
    // taken by another principal
    let mut s = pre("");
    s.insert(handle_key("abcdefghi"), Handle { principal: [9; 32], status: 1, since: 1, reserved_until: 0 }.enc());
    let mut c = Ctx::new(Rules::chain(7));
    c.principal = ME;
    c.actor_tag = 1;
    let (o, _) = apply(&s, c.clone(), &Hdr { principal: ME, key_id: Z32, auth_ref: None, not_before: 0 }, 0x103, &body("abcdefghi", ""));
    assert_eq!(o.status, Status::Fail(0x2103, 0x10000));
    // stale expectedCurrent
    let (o, _) = apply(&pre("zzz_old"), c, &Hdr { principal: ME, key_id: Z32, auth_ref: None, not_before: 0 }, 0x103, &body("abcdefghi", ""));
    assert_eq!(o.status, Status::Fail(0x1001, 0x20000));
}
