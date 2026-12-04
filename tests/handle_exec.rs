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

// ---- rule 8 (STATE-TRANSITION V86): RU = 90,000 + 43,800 + 3,700 x (2N + 3) + 50 x new bytes; the three rule-8 claims on chain, as synthetic states ----
const NOW8: u64 = 1_796_206_500_000;
fn run8(s: &Store, b: &Val) -> (Outcome, Store) {
    let mut c = Ctx::new(Rules::chain(8));
    c.principal = ME;
    c.actor_tag = 1;
    c.height = 50384;
    c.now_ms = NOW8;
    c.sig_work = SIG[1];
    let (o, n) = apply(s, c, &Hdr { principal: ME, key_id: Z32, auth_ref: None, not_before: 0 }, 0x103, b);
    assert_eq!(o.status, Status::Ok, "{o:?}");
    (o, n.unwrap())
}
/// a rule-8 pre-state: `wallets` bound wallets, the current handle (its 0105 row present unless `old_row` is false), the queue of the rename exists (head + the bucket of the due day)
fn pre8(cur: &str, wallets: u8, old_row: bool) -> Store {
    let mut s = Store::new();
    let mut p = Principal::new(1, 1, [1; 20], cur);
    p.wallets = wallets;
    s.insert(key(0x0101, &[&ME]), p.enc());
    if !cur.is_empty() && old_row { s.insert(handle_key(cur), Handle { principal: ME, status: 1, since: 1, reserved_until: 0 }.enc()); }
    let due = NOW8 + 2_592_000_000;
    s.insert(key(0x1101, &[&[1]]), W::rec(0x1101).u64(NOW8 / 86_400_000).u64(0).u64(5).done());
    s.insert(key(0x1104, &[&[1], &(due / 86_400_000).to_be_bytes()]), W::rec(0x1104).u64(3).done());
    s
}
/// header RU of a nonce-0 tx: the envelope `0202` (146) and, for a signer's first tx, the 90-byte `0904` marker are charged outside the handler
fn header_ru8(o: &Outcome, marker: bool) -> u64 { SIG[1] + o.ru + 50 * (146 + if marker { 90 } else { 0 }) }

/// 50384 (observed, Mac run 24): 3 wallets, rename 12 -> 11 bytes (0101 72 -> 71), new row fresh, old row present, marker present: 535 bytes, 9 reads, header RU 193,850.
#[test]
fn rule8_claim_50384() {
    let (o, st) = run8(&pre8("oldhandle123", 3, true), &body("newhandle12", "oldhandle123"));
    assert_eq!(header_ru8(&o, false), 193_850);
    assert_eq!(o.work, 43_800 + 3_700 * 9);
    // 0105 new 134 + 1102 145 + 0132 110 (the old row is rewritten in place, the shrinking 0101 is not credited, 1101 / 1104 exist)
    assert_eq!(o.growth, 134 + 145 + 110);
    let c = &st[&key(0x0132, &[&ME])];
    assert_eq!((c.len(), hex::encode(c)), (12, format!("01320001{:016x}", NOW8)));
    assert_eq!(key(0x0132, &[&ME]).len(), 34);
    let old = Handle::dec(&st[&handle_key("oldhandle123")]).unwrap();
    assert_eq!((old.status, old.principal, old.reserved_until), (2, Z32, NOW8 + 2_592_000_000));
}

/// 51632 (Mac run 24, observed pre-state): 1 wallet, the new 10-byte handle ABSENT (fresh row), the old 7-byte handle PRESENT (status 1), the 1102 item of the old handle absent
/// (its bucket exists), marker present, nonce 0, 0101 67 -> 70: 532 bytes (146 + 133 + 140 + 110 + 3), 5 reads, header RU 178,900.
#[test]
fn rule8_claim_51632() {
    let (o, st) = run8(&pre8("oldhand", 1, true), &body("newhandle1", "oldhand"));
    assert_eq!(header_ru8(&o, false), 178_900);
    assert_eq!(o.growth, 133 + 140 + 110 + 3);
    assert_eq!(st[&key(0x0101, &[&ME])].len() - pre8("oldhand", 1, true)[&key(0x0101, &[&ME])].len(), 3);
}

/// 51969 (observed): 1 wallet, a first claim of a 5-byte handle (0101 60 -> 65) by a signer without the 0904 marker (90 more bytes): 479 bytes, 5 reads, 176,250.
#[test]
fn rule8_claim_51969() {
    let (o, _) = run8(&pre8("", 1, false), &body("fiver", ""));
    assert_eq!(header_ru8(&o, true), 176_250);
    assert_eq!(o.growth, 128 + 110 + 5);
}

/// rule 7 keeps the old model: no 0132, no reads.
#[test]
fn rule7_claim_is_unchanged() {
    let (o, st) = run(&pre(""), 1, &body("abcdefghi", ""));
    assert!(!st.contains_key(&key(0x0132, &[&ME])));
    assert_eq!(o.work, 43_800);
}
