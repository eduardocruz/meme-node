// SPDX-License-Identifier: Apache-2.0
//! Runs the OFFICIAL pTDH grant bookkeeping (`ptdh::book`, `ptdh::end`, `ptdh::mask`) on MADE-UP state and dumps, per scenario, the base records, the sequence of operations, the official result of each and the
//! official write set (JSON, hex, no real chain data). `tests/official_synth_book.rs` of meme-node loads the dump (`data/official-synth-book.json`) and runs `ptdh_book` on the same base and the same operations:
//! "matches answer key (synthetic)". This is NOT a real block (docs/OFFICIAL-ANSWER-KEY.md, "Synthetic differential").
//! Links the official crates (Apache-2.0, https://github.com/6529-Collections/6529-validator, v0.31.18, commit bd0c606) as path dependencies; nothing of them is copied.
use chain_exec::ptdh::{book, end as pend, holder, key, scope as sc, status};
use chain_exec::typed::{self, AddressBinding, Meta, PtdhGrant, PtdhGrantAt, PtdhGrantorAt, PtdhNarrowAt, PtdhOut, PtdhReduce, PtdhScan, PtdhScope, VoteScan, LentCut, LentCutAt};
use chain_state::keys;
use chain_state::records;
use chain_state::state::StateWrite;
use chain_state::{Overlay, State};
use chain_tx::hash::{address_word, B32};
use chain_tx::ptdh_ops::GrantScope;
use serde_json::{json, Value};

fn hexed(d: &chain_state::state::Diff) -> Value {
    Value::Array(d.iter().map(|(k, v)| json!([hex::encode(k), v.as_ref().map(hex::encode)])).collect())
}
fn gid(n: u8) -> B32 { [0xa0 + n; 32] }
fn ident(n: u8) -> B32 { [0x10 + n; 32] }
fn wallet(n: u8) -> [u8; 20] { [0x20 + n; 20] }
fn wave(n: u8) -> B32 { [0x70 + n; 32] }
fn dec(n: u8) -> B32 { [0x80 + n; 32] }
/// every decision belongs to wave 1
const DEC_WAVE: u8 = 1;
const M: u32 = 10;

fn scope_of(flags: u8, cats: &[u8], rep_waves: &[u8], waves: &[u8], decs: &[u8]) -> GrantScope {
    GrantScope {
        flags,
        categories: cats.iter().map(|n| [*n; 32]).collect(),
        rep_waves: rep_waves.iter().map(|n| wave(*n)).collect(),
        waves: waves.iter().map(|n| wave(*n)).collect(),
        decisions: decs.iter().map(|n| dec(*n)).collect(),
    }
}

/// The state PTDH_GRANT's effects leave (the official `ptdh::testkit` does the same): PENDING with a SETTLE entry for a decision family, else ACTIVE; a LAPSE entry for an end day.
fn grant(s: &mut dyn StateWrite, id: B32, grantor: &B32, grantee: (u8, B32), c: &GrantScope, amount: u64, end_day: u32) {
    let scope_id = c.scope_id();
    let sk = keys::ptdh_scope(&scope_id);
    let mut scope = typed::get::<PtdhScope, _>(&*s, &sk).unwrap();
    scope.refs += 1;
    scope.scope = c.clone();
    typed::put(s, &sk, &scope).unwrap();
    let fam = c.families();
    let mut h = book::holder(&*s, holder::PRINCIPAL, grantor).unwrap();
    if h.grants_out == 0 {
        let mut ps = typed::get::<PtdhScan, _>(&*s, &keys::ptdh_scan()).unwrap();
        typed::put(s, &keys::ptdh_grantor_at(ps.grantors), &PtdhGrantorAt { grantor: *grantor }).unwrap();
        h.grantor_at = ps.grantors;
        ps.grantors += 1;
        typed::put(s, &keys::ptdh_scan(), &ps).unwrap();
    }
    let list_index = h.grants_out;
    typed::put(s, &keys::ptdh_grant_at(grantor, list_index), &PtdhGrantAt { grant_id: id }).unwrap();
    h.grants_out += 1;
    if fam.rep { h.out_rep += amount; }
    if fam.nic { h.out_nic += amount; }
    if fam.wave_rep { h.out_wave_rep += amount; }
    chain_exec::ptdh::put_holder(s, holder::PRINCIPAL, grantor, &h).unwrap();
    for (kind, k) in c.vote_keys() {
        let mut h = book::holder(&*s, holder::PRINCIPAL, grantor).unwrap();
        match kind {
            key::UNLIMITED => h.out_u += amount,
            key::ALL_DECISIONS => h.out_a += amount,
            _ => {
                let ok = keys::ptdh_out(grantor, kind, &k);
                let mut o = typed::get::<PtdhOut, _>(&*s, &ok).unwrap();
                if !records::exists(&*s, &ok).unwrap() {
                    o.narrow_index = h.narrow_keys;
                    o.wave_id = if kind == key::DECISION { wave(DEC_WAVE) } else { [0; 32] };
                    typed::put(s, &keys::ptdh_narrow_at(grantor, h.narrow_keys), &PtdhNarrowAt { kind, id: k }).unwrap();
                    h.narrow_keys += 1;
                }
                o.amount += amount;
                o.grants += 1;
                typed::put(s, &ok, &o).unwrap();
                h.dec_peak = h.dec_peak.max(o.amount);
            }
        }
        chain_exec::ptdh::put_holder(s, holder::PRINCIPAL, grantor, &h).unwrap();
    }
    let votes = fam.decisions;
    let mut g = PtdhGrant { grantor: *grantor, grantee_kind: grantee.0, grantee: grantee.1, scope_id, amount, end_day, status: if votes { status::PENDING } else { status::ACTIVE }, list_index, ..PtdhGrant::default() };
    if votes {
        g.settle_day = book::settle_day(&*s, M).unwrap();
        book::append(s, chain_exec::ptdh::list::SETTLE, g.settle_day, &id).unwrap();
    }
    if end_day != 0 {
        book::append(s, chain_exec::ptdh::list::LAPSE, end_day, &id).unwrap();
    }
    typed::put(s, &keys::ptdh_grant(&id), &g).unwrap();
    records::write(s, &keys::ptdh_by_grantee(grantee.0, &grantee.1, &id), vec![]).unwrap();
}

/// Day M applied, the vote scan having finished `fin` (and `scanning` a day under way), PtdhScan present with no grantor.
fn world0(s: &mut dyn StateWrite, fin: u32, scanning: Option<u32>) {
    typed::put(s, &keys::meta(), &Meta { tdh_cycle_current: M }).unwrap();
    let vs = VoteScan { finished_day: fin, scanning: u8::from(scanning.is_some()), scan_day: scanning.unwrap_or(0), voters: 3, scan_next: 1 };
    typed::put(s, &keys::vote_scan(), &vs).unwrap();
    typed::put(s, &keys::ptdh_scan(), &PtdhScan { finished_day: M, lapse_day: M, settle_cursor: M, lent_next: u32::MAX, group_tail: u32::MAX, ..PtdhScan::default() }).unwrap();
}
fn bind(s: &mut dyn StateWrite, w: [u8; 20], p: B32, index: u8) {
    typed::put(s, &keys::address_binding(&w), &AddressBinding { principal_id: p, via: 1, cid: [0; 32], bound_cycle: 1, index }).unwrap();
}
fn activate_all(s: &mut dyn StateWrite, ids: &[u8]) {
    for n in ids {
        book::activate(s, &gid(*n)).unwrap();
    }
}

type Build<'a> = &'a dyn Fn(&mut dyn StateWrite);

fn status_name<T: std::fmt::Debug>(r: Result<T, chain_exec::error::ExecError>) -> Value {
    match r { Ok(v) => json!(format!("{v:?}")), Err(_) => json!("error") }
}

/// One operation of a scenario, as JSON (`op`, ...), run on the overlay; the result is JSON.
fn run_op(ov: &mut Overlay<'_, State>, op: &Value) -> Value {
    let n = |k: &str| op[k].as_u64().unwrap_or(0);
    match op["op"].as_str().unwrap() {
        "end" => status_name(book::end(ov, &gid(n("id") as u8), n("m") as u32)),
        "cut" => match book::cut(ov, &gid(n("id") as u8), n("cut"), n("day") as u32, n("m") as u32) {
            Ok(None) => json!("None"),
            Ok(Some(e)) => json!(format!("Some({e:?})")),
            Err(_) => json!("error"),
        },
        "end_votes" => status_name(book::end_votes(ov, &gid(n("id") as u8), n("m") as u32)),
        "activate" => status_name(book::activate(ov, &gid(n("id") as u8))),
        "release" => status_name(book::release(ov, &gid(n("id") as u8))),
        "revoke" => match pend::end_as_revoke(ov, &gid(n("id") as u8)) {
            Ok(r) => json!(format!("{:?} k={} rq={}", r.ended, r.narrow_keys, r.release_queued)),
            Err(_) => json!("error"),
        },
        "grant_at" => match pend::end_grant_at(ov, &ident(n("g") as u8), n("i") as u32) {
            Ok(pend::Step::Ended(r)) => json!(format!("Ended({:?} k={} rq={})", r.ended, r.narrow_keys, r.release_queued)),
            Ok(s) => json!(format!("{s:?}")),
            Err(_) => json!("error"),
        },
        "in_keys_changed" => {
            let kind = n("kind") as u8;
            let id = if kind == holder::ADDRESS { address_word(&wallet(n("w") as u8)) } else { ident(n("w") as u8) };
            status_name(chain_exec::ptdh::mask::in_keys_changed(ov, kind, &id, op["nonzero"].as_bool().unwrap()))
        }
        o => panic!("op {o}"),
    }
}

fn scenario(name: &str, build: Build, ops: Vec<Value>) -> Value {
    let mut s = State::new();
    build(&mut s);
    let empty = State::new();
    let mut dump = Overlay::new(&empty);
    build(&mut dump);
    let mut ov = Overlay::new(&s);
    let results: Vec<Value> = ops.iter().map(|o| run_op(&mut ov, o)).collect();
    json!({ "name": name, "base": hexed(dump.diff()), "ops": ops, "results": results, "writes": hexed(ov.diff()) })
}

fn main() {
    let mut out = Vec::new();
    let op = |o: &str, id: u64, m: u64| json!({ "op": o, "id": id, "m": m });
    let wave_scope = || scope_of(0, &[], &[], &[1], &[]);
    let dec_scope = || scope_of(0, &[], &[], &[], &[1, 2]);
    // (1) revoke / end: PENDING deleted, ACTIVE with a wave scope held with a SETTLE entry, a ratings-only grant deleted; vote scan states for D
    for (label, fin, scanning) in [("no vote scan started", 9u32, None), ("vote scan finished the day", M, None), ("vote scan under way", 9, Some(M))] {
        let b = move |s: &mut dyn StateWrite| {
            world0(s, fin, scanning);
            let (g, c) = (ident(1), wave_scope());
            grant(s, gid(2), &g, (holder::PRINCIPAL, ident(3)), &c, 50, 0);
            grant(s, gid(1), &g, (holder::PRINCIPAL, ident(2)), &c, 100, 0);
            grant(s, gid(3), &g, (holder::PRINCIPAL, ident(4)), &scope_of(sc::REP | sc::NIC, &[], &[], &[], &[]), 10, 0);
            activate_all(s, &[2]);
        };
        out.push(scenario(&format!("end {label}"), &b, vec![op("end", 1, M as u64), op("end", 2, M as u64), op("end", 3, 0), op("end", 2, M as u64), op("end", 9, M as u64)]));
        out.push(scenario(&format!("revoke {label}"), &b, vec![op("revoke", 1, 0), op("revoke", 2, 0), op("revoke", 3, 0), op("revoke", 2, 0)]));
    }
    // (1b) a vote scan finishes the day after the grant was made: ending an ACTIVE grant raises its settle day and queues a release
    let b = |s: &mut dyn StateWrite| {
        world0(s, 9, None);
        let g = ident(1);
        grant(s, gid(1), &g, (holder::PRINCIPAL, ident(2)), &wave_scope(), 100, 0);
        grant(s, gid(2), &g, (holder::PRINCIPAL, ident(3)), &dec_scope(), 100, 0);
        activate_all(s, &[1, 2]);
        typed::put(s, &keys::vote_scan(), &VoteScan { finished_day: M, voters: 3, ..VoteScan::default() }).unwrap();
    };
    out.push(scenario("revoke queues a release", &b, vec![op("revoke", 1, 0), op("revoke", 2, 0)]));
    out.push(scenario("cut queues a release", &b, vec![json!({"op":"cut","id":1,"cut":10,"day":M,"m":M}), json!({"op":"cut","id":2,"cut":10,"day":M,"m":M}), op("end_votes", 1, M as u64)]));
    // (2) unlimited and all-decisions scopes, with budget families; end ACTIVE and PENDING
    let b = |s: &mut dyn StateWrite| {
        world0(s, 9, None);
        let g = ident(1);
        grant(s, gid(1), &g, (holder::PRINCIPAL, ident(2)), &scope_of(sc::UNLIMITED, &[], &[], &[], &[]), 300, 0);
        grant(s, gid(2), &g, (holder::PRINCIPAL, ident(3)), &scope_of(sc::DECISIONS, &[], &[], &[], &[]), 70, 0);
        grant(s, gid(3), &g, (holder::PRINCIPAL, ident(4)), &scope_of(sc::DECISIONS | sc::WAVE_REP, &[], &[], &[], &[]), 20, 0);
        activate_all(s, &[1, 2]);
        // a grant with used ratings
        let mut gr = typed::get::<PtdhGrant, _>(&*s, &keys::ptdh_grant(&gid(1))).unwrap();
        gr.used_rep = 40;
        gr.used_nic = 5;
        typed::put(s, &keys::ptdh_grant(&gid(1)), &gr).unwrap();
        let mut h = book::holder(&*s, holder::PRINCIPAL, &g).unwrap();
        h.used_rep = 40;
        h.used_nic = 5;
        chain_exec::ptdh::put_holder(s, holder::PRINCIPAL, &g, &h).unwrap();
    };
    out.push(scenario("end unlimited / all decisions / used", &b, vec![op("end", 1, M as u64), op("end", 2, M as u64), op("end", 3, 0)]));
    // (3) cut: ACTIVE partial, ACTIVE to zero, PENDING partial, to zero; a decision scope
    let b = |s: &mut dyn StateWrite| {
        world0(s, 9, None);
        let g = ident(1);
        grant(s, gid(1), &g, (holder::PRINCIPAL, ident(2)), &dec_scope(), 100, 0);
        grant(s, gid(2), &g, (holder::PRINCIPAL, ident(3)), &scope_of(sc::NIC | sc::WAVE_REP, &[], &[], &[1], &[]), 60, 0);
        grant(s, gid(3), &g, (holder::PRINCIPAL, ident(4)), &wave_scope(), 30, 0);
        activate_all(s, &[1, 2]);
    };
    let cutop = |id: u64, cut: u64| json!({ "op": "cut", "id": id, "cut": cut, "day": M, "m": M });
    out.push(scenario("cut active / pending", &b, vec![cutop(1, 25), cutop(2, 10), cutop(3, 10), cutop(1, 75), cutop(2, 50), cutop(3, 20), cutop(1, 1), cutop(2, 0)]));
    // (4) the lent-vote cut: a grant with a budget and decisions, without budget, ratings-only, ENDED
    let b = |s: &mut dyn StateWrite| {
        world0(s, 9, None);
        let g = ident(1);
        grant(s, gid(1), &g, (holder::PRINCIPAL, ident(2)), &scope_of(sc::NIC, &[], &[], &[1], &[]), 40, 0);
        grant(s, gid(2), &g, (holder::PRINCIPAL, ident(3)), &wave_scope(), 20, 0);
        grant(s, gid(3), &g, (holder::PRINCIPAL, ident(4)), &scope_of(sc::REP, &[], &[], &[], &[]), 5, 0);
        grant(s, gid(4), &g, (holder::PRINCIPAL, ident(5)), &scope_of(sc::NIC, &[], &[], &[], &[1]), 15, 0);
        grant(s, gid(5), &g, (holder::PRINCIPAL, ident(6)), &wave_scope(), 8, 0);
        activate_all(s, &[1, 2, 4]);
        book::end(s, &gid(2), M).unwrap_or(book::Ended::Deleted);
    };
    out.push(scenario("end_votes", &b, vec![op("end_votes", 1, M as u64), op("end_votes", 2, M as u64), op("end_votes", 3, M as u64), op("end_votes", 4, M as u64), op("end_votes", 5, M as u64), op("end_votes", 1, M as u64)]));
    // (5) the settle: activation of PENDING, release of held, release of an ENDED grant
    let b = |s: &mut dyn StateWrite| {
        world0(s, 9, None);
        let g = ident(1);
        grant(s, gid(1), &g, (holder::PRINCIPAL, ident(2)), &dec_scope(), 100, 0);
        grant(s, gid(2), &g, (holder::PRINCIPAL, ident(3)), &wave_scope(), 50, 0);
        grant(s, gid(3), &g, (holder::ADDRESS, address_word(&wallet(1))), &scope_of(sc::UNLIMITED, &[], &[], &[], &[]), 9, 0);
        bind(s, wallet(1), ident(7), 3);
        activate_all(s, &[1]);
        book::cut(s, &gid(1), 30, M, M).unwrap();
        book::end(s, &gid(2), M).unwrap();
    };
    out.push(scenario("activate / release", &b, vec![op("release", 1, 0), op("release", 2, 0), op("release", 1, 0), op("activate", 3, 0), op("activate", 3, 0), op("revoke", 3, 0), op("release", 3, 0)]));
    // (6) a wallet grantee bound to an identity: the receiving mask follows the In records
    let b = |s: &mut dyn StateWrite| {
        world0(s, 9, None);
        let g = ident(1);
        let w = (holder::ADDRESS, address_word(&wallet(1)));
        grant(s, gid(1), &g, w, &wave_scope(), 10, 0);
        grant(s, gid(2), &g, w, &dec_scope(), 20, 0);
        grant(s, gid(3), &g, (holder::ADDRESS, address_word(&wallet(2))), &scope_of(sc::UNLIMITED, &[], &[], &[], &[]), 5, 0);
        bind(s, wallet(1), ident(7), 2);
        bind(s, wallet(2), ident(7), 0);
    };
    out.push(scenario("wallet grantee mask", &b, vec![op("activate", 1, 0), op("activate", 2, 0), op("activate", 3, 0), op("revoke", 2, 0), op("revoke", 1, 0), op("revoke", 3, 0), json!({"op":"in_keys_changed","kind":1,"w":7,"nonzero":true}), json!({"op":"in_keys_changed","kind":2,"w":9,"nonzero":true})]));
    // (7) deletion by swap: grantsOut list, the grantor list, the narrow list, the cursors of PtdhReduce, PtdhScan and the lent-cut queue
    let b = |s: &mut dyn StateWrite| {
        world0(s, 9, None);
        let (g1, g2) = (ident(1), ident(2));
        grant(s, gid(1), &g1, (holder::PRINCIPAL, ident(5)), &wave_scope(), 10, 0);
        grant(s, gid(2), &g1, (holder::PRINCIPAL, ident(5)), &scope_of(0, &[], &[], &[2], &[1]), 20, 0);
        grant(s, gid(3), &g1, (holder::PRINCIPAL, ident(6)), &scope_of(sc::NIC, &[], &[], &[], &[]), 30, 0);
        grant(s, gid(4), &g2, (holder::PRINCIPAL, ident(5)), &scope_of(sc::REP, &[], &[], &[], &[]), 40, 0);
        grant(s, gid(5), &ident(3), (holder::PRINCIPAL, ident(5)), &scope_of(sc::REP, &[], &[], &[], &[]), 41, 0);
        let mut sc_ = typed::get::<PtdhScan, _>(&*s, &keys::ptdh_scan()).unwrap_or_default();
        sc_.next = 3;
        sc_.lent_next = 3;
        typed::put(s, &keys::ptdh_scan(), &sc_).unwrap();
        typed::put(s, &keys::ptdh_reduce(), &PtdhReduce { grantor: g1, day: M, next: 3, ..PtdhReduce::default() }).unwrap();
        typed::put(s, &keys::lent_cut(), &LentCut { head: 0, tail: 1 }).unwrap();
        typed::put(s, &keys::lent_cut_at(0), &LentCutAt { p: g1, day: M }).unwrap();
    };
    out.push(scenario("delete by swap, cursors", &b, vec![op("end", 1, M as u64), op("end", 4, M as u64), op("end", 5, 0), op("end", 3, 0), op("end", 2, M as u64)]));
    // (7b) the lent-cut head names another grantor: its cursor is left alone
    let b2 = |s: &mut dyn StateWrite| {
        b(s);
        typed::put(s, &keys::lent_cut_at(0), &LentCutAt { p: ident(2), day: M }).unwrap();
    };
    out.push(scenario("delete, lent cut of another grantor", &b2, vec![op("end", 3, 0), op("end", 1, 0)]));
    // (8) the merge's walk down a grantor's PtdhGrantAt
    let b = |s: &mut dyn StateWrite| {
        world0(s, 9, None);
        let g = ident(1);
        grant(s, gid(1), &g, (holder::PRINCIPAL, ident(2)), &wave_scope(), 100, 0);
        grant(s, gid(2), &g, (holder::PRINCIPAL, ident(3)), &scope_of(sc::NIC, &[], &[], &[], &[]), 10, 0);
        grant(s, gid(3), &g, (holder::PRINCIPAL, ident(4)), &wave_scope(), 30, 0);
        grant(s, gid(4), &ident(2), (holder::PRINCIPAL, ident(1)), &scope_of(sc::NIC, &[], &[], &[], &[]), 5, 0);
        activate_all(s, &[1, 3]);
        book::end(s, &gid(3), M).unwrap();
    };
    let at = |g: u64, i: u64| json!({ "op": "grant_at", "g": g, "i": i });
    out.push(scenario("walk down grantsOut", &b, vec![at(1, 3), at(1, 2), at(1, 1), at(1, 0), at(1, 0), at(2, 0), at(9, 0)]));
    // (8b) exactly the merge's walk: units at index c - 1 down from grantsOut (identity 1 gave 4 grants, one of them ENDED already)
    let b = |s: &mut dyn StateWrite| {
        world0(s, 9, None);
        let g = ident(1);
        grant(s, gid(1), &g, (holder::PRINCIPAL, ident(2)), &wave_scope(), 100, 0);
        grant(s, gid(2), &g, (holder::PRINCIPAL, ident(3)), &scope_of(sc::NIC, &[], &[], &[], &[]), 10, 0);
        grant(s, gid(3), &g, (holder::PRINCIPAL, ident(4)), &wave_scope(), 30, 0);
        grant(s, gid(4), &g, (holder::ADDRESS, address_word(&wallet(1))), &scope_of(sc::UNLIMITED, &[], &[], &[], &[]), 7, 0);
        bind(s, wallet(1), ident(7), 1);
        activate_all(s, &[1, 3, 4]);
        book::end(s, &gid(3), M).unwrap();
    };
    out.push(scenario("merge walk", &b, vec![at(1, 3), at(1, 2), at(1, 1), at(1, 0)]));
    // (9) two grants of one scope: refs
    let b = |s: &mut dyn StateWrite| {
        world0(s, 9, None);
        let g = ident(1);
        grant(s, gid(1), &g, (holder::PRINCIPAL, ident(2)), &wave_scope(), 100, 0);
        grant(s, gid(2), &g, (holder::PRINCIPAL, ident(3)), &wave_scope(), 100, 12);
        activate_all(s, &[1, 2]);
    };
    out.push(scenario("shared scope refs", &b, vec![op("end", 1, M as u64), op("end", 2, M as u64), op("release", 2, 0), op("release", 1, 0)]));
    // (10) invariants the official code stops on
    let b = |s: &mut dyn StateWrite| {
        world0(s, 9, None);
        grant(s, gid(1), &ident(1), (holder::PRINCIPAL, ident(2)), &wave_scope(), 100, 0);
    };
    out.push(scenario("invariants", &b, vec![op("release", 1, 0), op("activate", 1, 0), op("activate", 1, 0), op("cut", 1, 0), json!({"op":"cut","id":1,"cut":0,"day":1,"m":1}), json!({"op":"cut","id":1,"cut":999,"day":1,"m":1}), op("end", 1, M as u64), op("end", 1, M as u64)]));
    // the P65 unit's price, weight and rooms per rule set (`chain_tx::merges`): the schedule file is the release's, public
    let mut p65 = Vec::new();
    if let Some(path) = std::env::args().nth(1) {
        use chain_tx::schedule::{decode_schedule_file, Schedule};
        let net: [u8; 32] = hex::decode("f2da16732d8b1807cf341522824d9942be9c3d21def66ac1ee79610191c7dedf").unwrap().try_into().unwrap();
        let s = Schedule::new(decode_schedule_file(&std::fs::read(path).unwrap()).expect("schedule file"), net);
        for i in 0..s.entries().len() {
            let rules = s.rules(i).expect("rules");
            if rules.ptdh() {
                p65.push(json!({ "rule": s.entries()[i].rule_version, "unit": chain_tx::merges::p65_unit(rules.prices()), "weight": chain_tx::merges::p65_weight(rules.prices()), "room": chain_tx::merges::p65_room(rules), "step_room": chain_tx::merges::p65_step_room(rules), "holder_read": chain_tx::merges::ptdh_holder_read(rules.prices()) }));
            }
        }
    }
    println!("{}", serde_json::to_string_pretty(&json!({ "source": "official 6529-validator v0.31.18 (commit bd0c606), made-up state, no chain data", "scenarios": out, "p65": p65 })).unwrap());
}
