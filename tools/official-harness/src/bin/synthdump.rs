// SPDX-License-Identifier: Apache-2.0
//! Runs official block-end pieces on MADE-UP state and dumps, per scenario, the base records, the official result and the official writes (JSON, hex, no real chain data).
//! `meme-node`'s tests (`tests/official_synth.rs`) load the dump (`data/official-synth.json`) and run our code on the same base: "matches answer key (synthetic)". This is NOT a real block:
//! it proves our re-expression equals the official function on the cases below, nothing about what the chain does (docs/OFFICIAL-ANSWER-KEY.md, "Synthetic differential").
//! Links the official crates (Apache-2.0, https://github.com/6529-Collections/6529-validator, v0.31.18, commit bd0c606) as path dependencies; nothing of them is copied.
//!
//! Scenarios (pTDH row, P65): `scan_cut` in each matter, with a live grant, a dead grant, no grant, and a cut that empties the summary; `credit` of a voter holding a PtdhHolder with Out / In terms,
//! a receiving mask and several `need`s; `room_reads`; `ProxyPrices`.
use chain_exec::ptdh::credit::{credit, room_reads, Contest, Free, Own};
use chain_exec::ptdh::{holder, key as vkey, own, status};
use chain_exec::typed::{self, PtdhGrant, PtdhHolder, PtdhIn, PtdhOut};
use chain_state::keys;
use chain_state::state::StateWrite;
use chain_state::{Overlay, State};
use chain_tx::hash::{address_word, B32, ZERO32};
use serde_json::{json, Value};

const G: B32 = [0x91; 32];
const GRANT: B32 = [0x92; 32];
const P: B32 = [0x41; 32];
const WAVE: B32 = [0x77; 32];
const DEC: B32 = [0x78; 32];
const W0: [u8; 20] = [0x55; 20];

fn hexed(d: &chain_state::state::Diff) -> Value {
    Value::Array(d.iter().map(|(k, v)| json!([hex::encode(k), v.as_ref().map(hex::encode)])).collect())
}

/// A scenario's base: built twice (into a plain State to run on, into an overlay over an empty State to dump).
fn scenario(name: &str, build: &dyn Fn(&mut dyn StateWrite), run: &dyn Fn(&mut Overlay<'_, State>) -> Value) -> Value {
    let mut s = State::new();
    build(&mut s);
    let empty = State::new();
    let mut dump = Overlay::new(&empty);
    build(&mut dump);
    let mut ov = Overlay::new(&s);
    let result = run(&mut ov);
    json!({ "name": name, "base": hexed(dump.diff()), "result": result, "writes": hexed(ov.diff()) })
}

fn world(used: [u64; 3], gstatus: u8, grantor: B32, grants_out: u32) -> impl Fn(&mut dyn StateWrite) {
    move |s: &mut dyn StateWrite| {
        let gr = PtdhGrant { grantor, amount: 500, used_rep: used[0], used_nic: used[1], used_wave_rep: used[2], status: gstatus, ..PtdhGrant::default() };
        typed::put(s, &keys::ptdh_grant(&GRANT), &gr).unwrap();
        let h = PtdhHolder { grants_out, used_rep: used[0], used_nic: used[1], used_wave_rep: used[2], ..PtdhHolder::default() };
        typed::put(s, &keys::ptdh_holder(holder::PRINCIPAL, &G), &h).unwrap();
    }
}

fn credit_world(s: &mut dyn StateWrite) {
    let h = PtdhHolder { out_u: 100, held_a: 20, in_u: 5, narrow_keys: 1, in_keys: 2, receiving_mask: 1, ..PtdhHolder::default() };
    typed::put(s, &keys::ptdh_holder(holder::PRINCIPAL, &P), &h).unwrap();
    typed::put(s, &keys::ptdh_out(&P, vkey::DECISION, &DEC), &PtdhOut { amount: 30, held: 10, grants: 1, ..PtdhOut::default() }).unwrap();
    typed::put(s, &keys::ptdh_in(holder::PRINCIPAL, &P, vkey::WAVE, &WAVE), &PtdhIn { amount: 7, grants: 1 }).unwrap();
    let wh = PtdhHolder { in_u: 11, in_keys: 2, ..PtdhHolder::default() };
    typed::put(s, &keys::ptdh_holder(holder::ADDRESS, &address_word(&W0)), &wh).unwrap();
    typed::put(s, &keys::ptdh_in(holder::ADDRESS, &address_word(&W0), vkey::DECISION, &DEC), &PtdhIn { amount: 3, grants: 1 }).unwrap();
}

fn main() {
    let mut out = Vec::new();
    for m in [1u8, 2, 3] {
        let mut used = [0u64; 3];
        used[m as usize - 1] = 400;
        out.push(scenario(&format!("scan_cut matter {m} live grant"), &world(used, status::ACTIVE, G, 1), &|ov| json!(own::scan_cut(ov, &G, m, &GRANT, 150).unwrap())));
        out.push(scenario(&format!("scan_cut matter {m} cut all"), &world(used, status::PENDING, G, 0), &|ov| json!(own::scan_cut(ov, &G, m, &GRANT, 400).unwrap())));
        out.push(scenario(&format!("scan_cut matter {m} ended grant"), &world(used, status::ENDED, G, 1), &|ov| json!(own::scan_cut(ov, &G, m, &GRANT, 150).unwrap())));
        out.push(scenario(&format!("scan_cut matter {m} other grantor"), &world(used, status::ACTIVE, [0x33; 32], 1), &|ov| json!(own::scan_cut(ov, &G, m, &GRANT, 150).unwrap())));
        out.push(scenario(&format!("scan_cut matter {m} session key"), &world(used, status::ACTIVE, G, 1), &|ov| json!(own::scan_cut(ov, &G, m, &[0x6a; 32], 150).unwrap())));
        out.push(scenario(&format!("scan_cut matter {m} wallet rating"), &world(used, status::ACTIVE, G, 1), &|ov| json!(own::scan_cut(ov, &G, m, &ZERO32, 150).unwrap())));
    }
    // the vote scan's credit: T 1,000 and 100, wallets [W0], the scan's `need` (held spend, or the whole credit for a walk)
    for (t, need) in [(1_000u128, 800u128), (1_000, 845), (1_000, 846), (1_000, u128::MAX), (100, 1), (100, u128::MAX), (0, u128::MAX)] {
        out.push(scenario(&format!("credit t {t} need {need}"), &credit_world, &|ov| {
            let c = Contest { wave: WAVE, decision: DEC };
            let r = credit(&mut Free, &*ov, &P, &[W0], &c, Own { t, factor: 10_000 }, need).map_err(|_| ()).unwrap();
            json!({ "t": t.to_string(), "need": need.to_string(), "credit": r.to_string() })
        }));
    }
    out.push(scenario("credit no summary", &|_| {}, &|ov| {
        let c = Contest { wave: WAVE, decision: DEC };
        let r = credit(&mut Free, &*ov, &P, &[W0], &c, Own { t: 777, factor: 10_000 }, u128::MAX).map_err(|_| ()).unwrap();
        json!({ "t": "777", "need": u128::MAX.to_string(), "credit": r.to_string() })
    }));
    out.push(scenario("room_reads holder", &credit_world, &|ov| json!(room_reads(&*ov, &P).unwrap())));
    out.push(scenario("room_reads none", &|_| {}, &|ov| json!(room_reads(&*ov, &P).unwrap())));
    println!("{}", serde_json::to_string_pretty(&json!({ "source": "official 6529-validator v0.31.18 (commit bd0c606), made-up state, no chain data", "scenarios": out })).unwrap());
}
