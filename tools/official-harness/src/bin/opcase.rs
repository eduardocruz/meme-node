// SPDX-License-Identifier: Apache-2.0
//! Differential cases for the op handlers: for each made-up case (a small synthetic state, a signed transaction of one op, a rule version of the release schedule), runs the OFFICIAL admission
//! (steps 1 to 8, `chain_exec::tx::admit_signed_at`) and handler (`chain_exec::tx::execute_signed`, step 10) and prints one JSON line with the signed bytes, the starting rows, the answer (rejected at step 6
//! with its code and detail, or executed with the result code and detail), the meter's opWork and the handler's new state bytes, and the rows the handler changed. `tests/official_cases.rs` replays every line
//! through `meme_node::exec::run::apply` and compares. No node, no network, no key of anyone: the signers are test wallets seeded from fixed strings.
//! Links the official crates (Apache-2.0, https://github.com/6529-Collections/6529-validator, v0.31.18, commit bd0c606) as path dependencies.
//!
//! usage: opcase <schedule-v1-v19.bin>   (JSON lines on stdout; fold them into data/official-op-cases.json.gz)
use chain_exec::money;
use chain_exec::tdh::HeldLists;
use chain_exec::typed::{self, AddressBinding, BoundAt, IdentityImport, Principal, WavesImport};
use chain_exec::{tx, Block, EntryOrdinal, Env, Fail, Params, TxOutcome};
use chain_state::keys::{self, HolderKind};
use chain_state::state::StateScan;
use chain_state::State;
use chain_tx::envelope::SignedTx;
use chain_tx::hash::{address_word, B32, ZERO32};
use chain_tx::header::TxHeader;
use chain_tx::ops::Op;
use chain_tx::rules::Rules;
use chain_tx::schedule::{decode_schedule_file, Schedule};
use chain_tx::sig::Native;
use chain_tx::testing::Wallet;
use serde_json::{json, Value};
use std::collections::BTreeMap;

const T0: u64 = 1_800_000_000_000;
const ONE: u128 = 1_000_000_000_000_000_000;
const P: B32 = [0x7a; 32];

pub fn w(seed: &str) -> Wallet {
    Wallet::from_seed(format!("opcase {seed}").as_bytes())
}

/// The starting world every case builds on: both imports done; identity P with wallets `w1`, `w2` bound; `RICH` in the currency on the sponsor, w1, w2, w3.
fn world(rules: &Rules) -> State {
    let mut s = State::new();
    let cur = Params::new(rules.clone()).currency_asset;
    typed::put(&mut s, &keys::identity_import(), &IdentityImport { file_hash: [1; 32], count: 3, next: 3, start_ms: 0, done_height: 2 }).unwrap();
    typed::put(&mut s, &keys::waves_import(), &WavesImport { file_hash: [2; 32], count: 4, next: 4, start_ms: 0, done_height: 3 }).unwrap();
    let pr = Principal { kind: 1, status: 1, anchor: w("w1").address(), wallets: 2, ..Principal::default() };
    typed::put(&mut s, &keys::principal(&P), &pr).unwrap();
    for (i, x) in [w("w1"), w("w2")].iter().enumerate() {
        typed::put(&mut s, &keys::address_binding(&x.address()), &AddressBinding { principal_id: P, via: 7, index: i as u8, ..Default::default() }).unwrap();
        typed::put(&mut s, &keys::bound_at(&P, i as u8), &BoundAt { address: x.address() }).unwrap();
    }
    for x in [w("sponsor"), w("w1"), w("w2"), w("w3")] {
        money::credit_unbound(&mut s, &x.address(), &cur, 100 * ONE, 1).unwrap();
    }
    s
}

pub struct Case {
    pub name: String,
    pub rule: u32,
    pub state: State,
    pub signer: Wallet,
    pub principal: B32,
    pub op: Op,
    pub at: u64,
}

fn hx(b: &[u8]) -> String {
    hex::encode(b)
}

fn rows(s: &State) -> BTreeMap<Vec<u8>, Vec<u8>> {
    s.entries().unwrap().into_iter().collect()
}

fn signed_bytes(c: &Case, rules: &Rules) -> Vec<u8> {
    let h = TxHeader {
        rule_version: c.rule,
        principal: c.principal,
        key_type: 1,
        key_id: c.signer.key_id(),
        nonce: chain_exec::nonce::expected(&c.state, &c.principal, &c.signer.key_id(), 0).unwrap(),
        not_before: c.at - 1_000,
        expires_at: c.at + 60_000,
        fee_mode: 3,
        max_fee: 10 * ONE,
        max_work: 2_000_000,
        ..TxHeader::default()
    };
    let mut tx = SignedTx { network_id: rules.network_id, header: h, op_type: c.op.code(), op_version: 1, body: c.op.to_value(), signatures: vec![] };
    let id = tx.tx_id().unwrap();
    tx.signatures = vec![c.signer.entry(&id)];
    tx.encode().unwrap()
}

/// Runs one case; returns the JSON line and the state after (for a case that builds on it).
pub fn run(c: &Case, rules: &Rules) -> (Value, State) {
    let raw = signed_bytes(c, rules);
    let block = Block { height: 9, time_ms: c.at };
    let before = rows(&c.state);
    let cur = Params::new(rules.clone()).currency_asset;
    let mut case = json!({
        "name": c.name, "rule": c.rule, "op": c.op.code(), "tx": hx(&raw), "height": block.height, "now_ms": block.time_ms, "currency": hx(&cur), "network": hx(&rules.network_id),
        "state": before.iter().map(|(k, v)| json!([hx(k), hx(v)])).collect::<Vec<_>>(),
    });
    let mut after_state = c.state.copy_full();
    match tx::admit_signed_at(&c.state, &raw, rules, &block, &Native) {
        Err(Fail::Rule(r)) => {
            case["answer"] = json!({"kind": "reject", "code": r.code, "detail": r.detail});
        }
        Err(Fail::Stop(e)) => panic!("{}: stopped at admission: {e:?}", c.name),
        Ok((a, signers)) => {
            let params = Params::new(rules.clone());
            let tdh = HeldLists::new();
            let env = Env { block, params: &params, tdh: &tdh, entry_ordinal: &EntryOrdinal::new() };
            match tx::execute_signed(&c.state, &env, &a, &signers.cosigners).unwrap() {
                TxOutcome::Inadmissible(r) => {
                    case["answer"] = json!({"kind": "inadmissible", "code": r.code, "detail": r.detail});
                }
                TxOutcome::Executed(e) => {
                    after_state.apply(&e.diff).unwrap();
                    let after = rows(&after_state);
                    let mut changed = vec![];
                    for (k, v) in &after {
                        if before.get(k) != Some(v) {
                            changed.push(json!([hx(k), hx(v)]));
                        }
                    }
                    for k in before.keys() {
                        if !after.contains_key(k) {
                            changed.push(json!([hx(k), Value::Null]));
                        }
                    }
                    case["answer"] = json!({"kind": "executed", "code": e.code, "detail": e.detail, "op_work": e.op_work, "handler_bytes": e.handler_bytes, "envelope_bytes": e.envelope_bytes, "ru_used": e.ru_used, "changed": changed});
                }
            }
        }
    }
    if std::env::var("OPCASE_DEBUG").is_ok() { eprintln!("{}: {}", c.name, case["answer"]); }
    (case, after_state)
}

fn main() {
    let p = std::env::args().nth(1).expect("usage: opcase <schedule-v1-v19.bin>");
    let net: [u8; 32] = hex::decode("f2da16732d8b1807cf341522824d9942be9c3d21def66ac1ee79610191c7dedf").unwrap().try_into().unwrap();
    let sched = Schedule::new(decode_schedule_file(&std::fs::read(p).unwrap()).expect("schedule file"), net);
    let rules_of = |rv: u32| -> Rules {
        let i = sched.entries().iter().position(|e| e.rule_version == rv).expect("rule version in the schedule");
        sched.rules(i).expect("rules").clone()
    };
    let mut out: Vec<Value> = vec![];
    for (rv, mk) in [(11u32, cases_sponsor as fn(u32, &Rules) -> Vec<Value>), (19, cases_sponsor)] {
        let r = rules_of(rv);
        out.extend(mk(rv, &r));
    }
    for c in out {
        println!("{c}");
    }
}

// ------------------------------------------------------------------------------------------------ 0xA01 / 0xA02 fee sponsors (rule 11+)
use chain_tx::sponsor::{flags, member, FeeSponsorRevoke, FeeSponsorSet};
use chain_tx::wave_ops::Member;

fn allowance(extra_principal: bool) -> FeeSponsorSet {
    let mut ben = vec![Member { kind: member::ADDRESS, value: w("beneficiary").key_id() }];
    if extra_principal {
        ben.push(Member { kind: member::PRINCIPAL, value: P });
    }
    // members ascend by (kind, value) in the CE; PRINCIPAL (1) sorts first
    ben.sort_by(|a, b| (a.kind, a.value).cmp(&(b.kind, b.value)));
    FeeSponsorSet {
        beneficiaries: ben,
        ops: vec![chain_tx::ops::code::BALANCE_TRANSFER],
        per_action_cap: ONE,
        per_beneficiary_cap: 0,
        total_cap: 10 * ONE,
        per_beneficiary_day_cap: 0,
        per_beneficiary_day_fail_cap: 2 * ONE,
        flags: flags::COVERS_FAILURES,
        expires_at: T0 + 30 * 86_400_000,
    }
}

fn cases_sponsor(rv: u32, rules: &Rules) -> Vec<Value> {
    let mut v = vec![];
    let mk = |name: &str, state: State, signer: Wallet, op: Op| Case { name: format!("{name} (rule {rv})"), rule: rv, state, signer, principal: ZERO32, op, at: T0 + 1_000 };
    let set = |b: FeeSponsorSet| Op::FeeSponsorSet(Box::new(b));
    // set: the plain one, with a principal beneficiary, an absent principal, a short balance, an expired end, a wallet bound to an identity signing
    let (j, after_set) = run(&mk("fee-sponsor-set", world(rules), w("sponsor"), set(allowance(false))), rules);
    v.push(j);
    v.push(run(&mk("fee-sponsor-set principal beneficiary", world(rules), w("sponsor"), set(allowance(true))), rules).0);
    let mut absent = allowance(true);
    absent.beneficiaries.iter_mut().for_each(|m| if m.kind == member::PRINCIPAL { m.value = [0x99; 32] });
    v.push(run(&mk("fee-sponsor-set absent principal", world(rules), w("sponsor"), set(absent)), rules).0);
    let mut short = allowance(false);
    short.total_cap = 101 * ONE;
    v.push(run(&mk("fee-sponsor-set short balance", world(rules), w("sponsor"), set(short)), rules).0);
    let mut expired = allowance(false);
    expired.expires_at = T0 + 500;
    v.push(run(&mk("fee-sponsor-set expired at execution", world(rules), w("sponsor"), set(expired)), rules).0);
    v.push(run(&mk("fee-sponsor-set by a wallet of an identity", world(rules), w("w1"), set(allowance(false))), rules).0);
    let mut exact = allowance(false);
    exact.total_cap = 100 * ONE;
    exact.per_action_cap = 100 * ONE;
    v.push(run(&mk("fee-sponsor-set whole balance", world(rules), w("sponsor"), set(exact)), rules).0);
    // step 6 refusals
    let bad: Vec<(&str, Box<dyn Fn(&mut FeeSponsorSet)>)> = vec![
        ("no beneficiary", Box::new(|b| b.beneficiaries.clear())),
        ("zero beneficiary", Box::new(|b| b.beneficiaries[0].value = ZERO32)),
        ("own address beneficiary", Box::new(|b| b.beneficiaries[0].value = w("sponsor").key_id())),
        ("no ops", Box::new(|b| b.ops.clear())),
        ("unlisted op", Box::new(|b| b.ops = vec![chain_tx::ops::code::FEE_SPONSOR_SET])),
        ("zero action cap", Box::new(|b| b.per_action_cap = 0)),
        ("zero total cap", Box::new(|b| b.total_cap = 0)),
        ("fail cap without the flag", Box::new(|b| b.flags = 0)),
        ("flag without the fail cap", Box::new(|b| b.per_beneficiary_day_fail_cap = 0)),
        ("tips without a day cap", Box::new(|b| { b.flags = 5; })),
        ("no end after the start", Box::new(|b| b.expires_at = T0)),
        ("end past maxSponsorMs", Box::new(|b| b.expires_at = T0 + 400 * 86_400_000)),
    ];
    for (n, f) in bad {
        let mut b = allowance(false);
        f(&mut b);
        v.push(run(&mk(&format!("fee-sponsor-set refused: {n}"), world(rules), w("sponsor"), set(b)), rules).0);
    }
    // revoke: right after the set (whole balance back), by another wallet, an unknown id, after a partial use, with nothing held
    let id = {
        let rows = after_set.range(&keys::family::SPONSOR_ALLOWANCE.to_be_bytes(), None, usize::MAX).unwrap();
        let k = &rows.last().expect("an allowance").0;
        <B32>::try_from(&k[2..34]).unwrap()
    };
    let revoke = |id: B32| Op::FeeSponsorRevoke(FeeSponsorRevoke { allowance_id: id });
    v.push(run(&mk("fee-sponsor-revoke", after_set.copy_full(), w("sponsor"), revoke(id)), rules).0);
    v.push(run(&mk("fee-sponsor-revoke by another wallet", after_set.copy_full(), w("w3"), revoke(id)), rules).0);
    v.push(run(&mk("fee-sponsor-revoke unknown allowance", after_set.copy_full(), w("sponsor"), revoke([0x42; 32])), rules).0);
    v.push(run(&mk("fee-sponsor-revoke zero id", after_set.copy_full(), w("sponsor"), revoke(ZERO32)), rules).0);
    // partly used: the escrow holds 4 of 10, two SponsorUse slots exist
    let mut used = after_set.copy_full();
    let cur = Params::new(rules.clone()).currency_asset;
    {
        let k = keys::balance(HolderKind::Escrow, &id, &cur);
        typed::put(&mut used, &k, &typed::Balance { amount: 4 * ONE }).unwrap();
        let u = typed::SponsorUse { spent: 6 * ONE, day: 20_000, day_spent: ONE, day_failures: 1, day_fail_spent: ONE };
        typed::put(&mut used, &keys::sponsor_use(&id, 0), &u).unwrap();
    }
    v.push(run(&mk("fee-sponsor-revoke partly used", used.copy_full(), w("sponsor"), revoke(id)), rules).0);
    let mut spent = used.copy_full();
    {
        let k = keys::balance(HolderKind::Escrow, &id, &cur);
        typed::put(&mut spent, &k, &typed::Balance { amount: 0 }).unwrap();
    }
    v.push(run(&mk("fee-sponsor-revoke nothing held", spent, w("sponsor"), revoke(id)), rules).0);
    v
}
