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
use chain_state::state::{StateScan, StateWrite};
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

thread_local! {
    /// The TDH day lists the official handler reads (`Env.tdh`); empty except in the pTDH cases.
    static TDH: std::cell::RefCell<HeldLists> = std::cell::RefCell::new(HeldLists::new());
}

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
        // a prize's ESCROW_CREATE adds its ESCROW_END items' share of the system budget (2,646,700 at retries 7), more than the common 2,000,000
        max_work: if matches!(&c.op, Op::EscrowCreate(o) if o.template == template::DECISION_PRIZE) || matches!(&c.op, Op::NftMint(_) | Op::PtdhGrant(_)) { 5_000_000 } else { 2_000_000 },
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
            let tdh = TDH.with(|t| t.borrow().clone());
            if c.op.code() == 0x801 {
                case["cap"] = json!(chain_exec::ratings::cap::cap(&c.state, &tdh, &c.principal).unwrap().to_string());
            }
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
    if std::env::args().nth(2).as_deref() == Some("rules") {
        // the rule values the per-op checks and handlers read, by schedule entry
        for (i, e) in sched.entries().iter().enumerate() {
            let r = sched.rules(i).unwrap();
            println!("{}", json!({"rule": e.rule_version, "max_decisions_per_wave": r.max_decisions_per_wave, "max_entries_per_author": r.max_entries_per_author, "min_gap_ms": r.min_gap_ms, "max_gap_ms": r.max_gap_ms,
                "max_time_lock_ms": r.max_time_lock_ms, "max_live_pauses": r.max_live_pauses, "max_active_entries": r.max_active_entries, "max_vote_abs": r.max_vote_abs, "asset_create_fee": r.asset_create_fee.to_string()}));
        }
        return;
    }
    let mut out: Vec<Value> = vec![];
    let mut list: Vec<(u32, fn(u32, &Rules) -> Vec<Value>)> = vec![(11u32, cases_sponsor as fn(u32, &Rules) -> Vec<Value>), (19, cases_sponsor), (11, cases_decision), (19, cases_decision), (11, cases_escrow), (18, cases_escrow), (19, cases_escrow), (12, cases_asset), (19, cases_asset), (11, cases_ai), (12, cases_ai), (19, cases_ai), (12, cases_nft), (14, cases_nft), (18, cases_nft), (12, cases_units), (14, cases_units), (18, cases_units), (12, cases_models), (19, cases_models), (17, cases_ptdh), (19, cases_ptdh), (14, cases_market), (16, cases_market), (18, cases_market), (19, cases_nft), (19, cases_units), (19, cases_market), (17, cases_ptdh_end), (19, cases_ptdh_end)];
    if std::env::args().nth(2).as_deref() == Some("rule20") {
        // every case family again, under rule 20
        let mut seen: Vec<usize> = vec![];
        list.retain_mut(|(rv, mk)| { let k = *mk as usize; let new = !seen.contains(&k); seen.push(k); *rv = 20; new });
    }
    for (rv, mk) in list {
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

// ------------------------------------------------------------------------------------------------ 0x610 / 0x603 / 0x611 decision lifecycle (rule 7+)
use chain_exec::decisions::{phase, status, NATIVE};
use chain_exec::typed::{Decision, RoleGrant, Wave};
use chain_tx::wave_ops::{wave, DecisionArchive, DecisionConfig, DecisionCreate, DecisionOpen, GroupRef};

const WV: B32 = [0x33; 32];
const OTHER: B32 = [0x55; 32];

fn config() -> DecisionConfig {
    DecisionConfig {
        kind: 1, credit_source: 1, credit_scope: 1, credit_mode: 1, min_vote: -1_000, max_vote: 1_000, first_result: T0 + 7 * 86_400_000, gaps: vec![86_400_000], rolling: true,
        winners_per_result: 1, max_entries_per_author: 3, ballots: 1, ..DecisionConfig::default()
    }
}

fn dworld(rules: &Rules, controller: B32, wstatus: u8, decisions: u32) -> State {
    let mut s = world(rules);
    let w = Wave { version: 1, controller, wave_type: 1, status: wstatus, decisions, ..Wave::default() };
    typed::put(&mut s, &keys::wave(&WV), &w).unwrap();
    s
}

fn put_decision(s: &mut State, id: &B32, st: u8, edit: impl Fn(&mut Decision)) {
    let mut d = Decision { wave_id: WV, config_version: 1, status: st, origin: NATIVE, config: config(), next_result_time: config().first_result, phase: phase::OPEN, ..Decision::default() };
    edit(&mut d);
    typed::put(s, &keys::decision(id), &d).unwrap();
}

fn cases_decision(rv: u32, rules: &Rules) -> Vec<Value> {
    let mut v = vec![];
    let mk = |name: &str, state: State, signer: Wallet, op: Op| Case { name: format!("{name} (rule {rv})"), rule: rv, state, signer, principal: P, op, at: T0 + 1_000 };
    let create = |f: &dyn Fn(&mut DecisionCreate)| {
        let mut o = DecisionCreate { wave_id: WV, expected_version: 1, submit_group: GroupRef::default(), vote_group: GroupRef::default(), metadata_cid: vec![], decision: Box::new(config()) };
        f(&mut o);
        Op::DecisionCreate(Box::new(o))
    };
    let w1 = || w("w1");
    // create
    v.push(run(&mk("decision-create by the controller", dworld(rules, P, wave::OPEN, 0), w1(), create(&|_| {})), rules).0);
    v.push(run(&mk("decision-create with a cid", dworld(rules, P, wave::OPEN, 2), w1(), create(&|o| o.metadata_cid = vec![0x12, 0x20, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33])), rules).0);
    v.push(run(&mk("decision-create approve kind", dworld(rules, P, wave::OPEN, 0), w1(), create(&|o| { o.decision.kind = 2; o.decision.first_result = 0; o.decision.gaps = vec![]; o.decision.rolling = false; o.decision.threshold = 3; o.decision.max_winners = 2; })), rules).0);
    v.push(run(&mk("decision-create manager by role grant", {
        let mut s = dworld(rules, OTHER, wave::OPEN, 0);
        typed::put(&mut s, &keys::role_grant(&WV, 1, &P), &RoleGrant { version: 1, granted_by: OTHER, expires_at: 0 }).unwrap();
        s
    }, w1(), create(&|_| {})), rules).0);
    v.push(run(&mk("decision-create manager by expiring role grant", {
        let mut s = dworld(rules, OTHER, wave::OPEN, 0);
        typed::put(&mut s, &keys::role_grant(&WV, 1, &P), &RoleGrant { version: 1, granted_by: OTHER, expires_at: T0 + 10_000 }).unwrap();
        s
    }, w1(), create(&|_| {})), rules).0);
    v.push(run(&mk("decision-create expired role grant", {
        let mut s = dworld(rules, OTHER, wave::OPEN, 0);
        typed::put(&mut s, &keys::role_grant(&WV, 1, &P), &RoleGrant { version: 1, granted_by: OTHER, expires_at: T0 + 10 }).unwrap();
        s
    }, w1(), create(&|_| {})), rules).0);
    v.push(run(&mk("decision-create not a manager", dworld(rules, OTHER, wave::OPEN, 0), w1(), create(&|_| {})), rules).0);
    v.push(run(&mk("decision-create unknown wave", world(rules), w1(), create(&|_| {})), rules).0);
    v.push(run(&mk("decision-create wave closed", dworld(rules, P, wave::OPEN + 1, 0), w1(), create(&|_| {})), rules).0);
    v.push(run(&mk("decision-create stale version", dworld(rules, P, wave::OPEN, 0), w1(), create(&|o| o.expected_version = 2)), rules).0);
    v.push(run(&mk("decision-create decision limit", dworld(rules, P, wave::OPEN, 64), w1(), create(&|_| {})), rules).0);
    v.push(run(&mk("decision-create absent submit group", dworld(rules, P, wave::OPEN, 0), w1(), create(&|o| o.submit_group = GroupRef { group_id: [0x77; 32], version: 0 })), rules).0);
    v.push(run(&mk("decision-create absent vote group version", dworld(rules, P, wave::OPEN, 0), w1(), create(&|o| o.vote_group = GroupRef { group_id: [0x77; 32], version: 2 })), rules).0);
    v.push(run(&mk("decision-create REP credit without category", dworld(rules, P, wave::OPEN, 0), w1(), create(&|o| { o.decision.credit_source = 4; o.decision.credit_param = [0x88; 32]; })), rules).0);
    v.push(run(&mk("decision-create absent creditor", dworld(rules, P, wave::OPEN, 0), w1(), create(&|o| { o.decision.credit_source = 4; o.decision.credit_param = [0x88; 32]; o.decision.creditor = [0x99; 32]; })), rules).0);
    // create step 6
    let bad: Vec<(&str, Box<dyn Fn(&mut DecisionCreate)>)> = vec![
        ("zero wave", Box::new(|o| o.wave_id = ZERO32)),
        ("zero version", Box::new(|o| o.expected_version = 0)),
        ("kind", Box::new(|o| o.decision.kind = 3)),
        ("credit source", Box::new(|o| o.decision.credit_source = 2)),
        ("TDH with a param", Box::new(|o| o.decision.credit_param = [1; 32])),
        ("TDH with a creditor", Box::new(|o| o.decision.creditor = [1; 32])),
        ("scope", Box::new(|o| o.decision.credit_scope = 3)),
        ("mode", Box::new(|o| o.decision.credit_mode = 2)),
        ("min vote positive", Box::new(|o| o.decision.min_vote = 1)),
        ("max vote zero", Box::new(|o| o.decision.max_vote = 0)),
        ("participation end before start", Box::new(|o| { o.decision.participation_start = 10; o.decision.participation_end = 5; })),
        ("voting end before start", Box::new(|o| { o.decision.voting_start = 10; o.decision.voting_end = 5; })),
        ("gaps without first result", Box::new(|o| o.decision.first_result = 0)),
        ("gap too short", Box::new(|o| o.decision.gaps = vec![1_000])),
        ("rolling without gaps", Box::new(|o| o.decision.gaps = vec![])),
        ("schedule end before first", Box::new(|o| o.decision.schedule_end = o.decision.first_result)),
        ("time lock too long", Box::new(|o| o.decision.time_lock = 3_000_000_000)),
        ("winners zero", Box::new(|o| o.decision.winners_per_result = 0)),
        ("winners 17", Box::new(|o| o.decision.winners_per_result = 17)),
        ("entries per author zero", Box::new(|o| o.decision.max_entries_per_author = 0)),
        ("ballots", Box::new(|o| o.decision.ballots = 2)),
        ("threshold on rank", Box::new(|o| o.decision.threshold = 1)),
        ("hold ms", Box::new(|o| o.decision.hold_ms = 1)),
        ("max winners on rank", Box::new(|o| o.decision.max_winners = 1)),
        ("approve without threshold", Box::new(|o| { o.decision.kind = 2; o.decision.first_result = 0; o.decision.gaps = vec![]; o.decision.rolling = false; })),
        ("cid not a cid", Box::new(|o| o.metadata_cid = vec![1, 2, 3])),
    ];
    for (n, f) in bad {
        v.push(run(&mk(&format!("decision-create refused: {n}"), dworld(rules, P, wave::OPEN, 0), w1(), create(&*f)), rules).0);
    }
    // open
    let did: B32 = [0xd1; 32];
    let open = |id: B32, ver: u32| Op::DecisionOpen(DecisionOpen { decision_id: id, expected_config_version: ver, work_credit_au: 0, work_fund_tokens: 0 });
    let with = |st: u8, edit: &dyn Fn(&mut Decision), controller: B32, wstatus: u8| {
        let mut s = dworld(rules, controller, wstatus, 1);
        put_decision(&mut s, &did, st, edit);
        s
    };
    v.push(run(&mk("decision-open", with(1, &|_| {}, P, wave::OPEN), w1(), open(did, 1)), rules).0);
    v.push(run(&mk("decision-open unscheduled", with(1, &|d| { d.config.first_result = 0; d.config.gaps = vec![]; d.config.rolling = false; d.next_result_time = 0; }, P, wave::OPEN), w1(), open(did, 1)), rules).0);
    v.push(run(&mk("decision-open unknown", with(1, &|_| {}, P, wave::OPEN), w1(), open([0x42; 32], 1)), rules).0);
    v.push(run(&mk("decision-open wave closed", with(1, &|_| {}, P, wave::OPEN + 1), w1(), open(did, 1)), rules).0);
    v.push(run(&mk("decision-open not a manager", with(1, &|_| {}, OTHER, wave::OPEN), w1(), open(did, 1)), rules).0);
    v.push(run(&mk("decision-open stale", with(1, &|_| {}, P, wave::OPEN), w1(), open(did, 2)), rules).0);
    v.push(run(&mk("decision-open published", with(2, &|_| {}, P, wave::OPEN), w1(), open(did, 1)), rules).0);
    v.push(run(&mk("decision-open first result passed", with(1, &|d| d.config.first_result = T0 + 500, P, wave::OPEN), w1(), open(did, 1)), rules).0);
    v.push(run(&mk("decision-open refused: credit AU", with(1, &|_| {}, P, wave::OPEN), w1(), Op::DecisionOpen(DecisionOpen { decision_id: did, expected_config_version: 1, work_credit_au: 1, work_fund_tokens: 0 })), rules).0);
    // archive
    let archive = |id: B32, ver: u32, disp: u8| Op::DecisionArchive(DecisionArchive { decision_id: id, expected_config_version: ver, disposition: disp });
    v.push(run(&mk("decision-archive draft", with(1, &|_| {}, P, wave::OPEN), w1(), archive(did, 1, 1)), rules).0);
    v.push(run(&mk("decision-archive published, not due", with(2, &|_| {}, P, wave::OPEN), w1(), archive(did, 1, 1)), rules).0);
    v.push(run(&mk("decision-archive published and due", with(2, &|d| d.next_result_time = T0 + 100, P, wave::OPEN), w1(), archive(did, 1, 1)), rules).0);
    v.push(run(&mk("decision-archive ended", with(3, &|_| {}, P, wave::OPEN), w1(), archive(did, 1, 1)), rules).0);
    v.push(run(&mk("decision-archive already archived", with(4, &|_| {}, P, wave::OPEN), w1(), archive(did, 1, 1)), rules).0);
    v.push(run(&mk("decision-archive designated", with(1, &|d| d.designation = 1, P, wave::OPEN), w1(), archive(did, 1, 1)), rules).0);
    v.push(run(&mk("decision-archive wave closed still archives", with(1, &|_| {}, P, wave::OPEN + 1), w1(), archive(did, 1, 1)), rules).0);
    v.push(run(&mk("decision-archive published by a granted manager", {
        let mut s = with(2, &|_| {}, OTHER, wave::OPEN);
        typed::put(&mut s, &keys::role_grant(&WV, 1, &P), &RoleGrant { version: 1, granted_by: OTHER, expires_at: 0 }).unwrap();
        s
    }, w1(), archive(did, 1, 1)), rules).0);
    v.push(run(&mk("decision-archive draft by a granted manager", {
        let mut s = with(1, &|_| {}, OTHER, wave::OPEN);
        typed::put(&mut s, &keys::role_grant(&WV, 1, &P), &RoleGrant { version: 1, granted_by: OTHER, expires_at: 0 }).unwrap();
        s
    }, w1(), archive(did, 1, 1)), rules).0);
    v.push(run(&mk("decision-archive not a manager", with(1, &|_| {}, OTHER, wave::OPEN), w1(), archive(did, 1, 1)), rules).0);
    v.push(run(&mk("decision-archive stale", with(1, &|_| {}, P, wave::OPEN), w1(), archive(did, 3, 1)), rules).0);
    v.push(run(&mk("decision-archive unknown", with(1, &|_| {}, P, wave::OPEN), w1(), archive([0x42; 32], 1, 1)), rules).0);
    v.push(run(&mk("decision-archive refused: disposition", with(1, &|_| {}, P, wave::OPEN), w1(), archive(did, 1, 2)), rules).0);
    v
}

// ------------------------------------------------------------------------------------------------ 0xB01..0xB05 escrow (rule 11+)
use chain_tx::escrow::{controller, status as est, template, EscrowCancel, EscrowCreate, EscrowFund, EscrowPayout, EscrowRefund, EscrowRelease};

const DAY: u64 = 86_400_000;
const DEC: B32 = [0xd2; 32];
const ENT1: B32 = [0xe1; 32];
const ENT2: B32 = [0xe2; 32];

fn controlled(controller_kind: u8, ctl: B32, target: u128, initial: u128) -> EscrowCreate {
    EscrowCreate {
        template: template::CONTROLLED, asset_id: [0; 32], target, initial_amount: initial, controller_kind, controller: ctl, deadline: T0 + 30 * DAY,
        payouts: vec![EscrowPayout { rank: 0, payee: w("w2").address(), amount: target / 3 }, EscrowPayout { rank: 0, payee: w("w3").address(), amount: target - target / 3 }],
        ..EscrowCreate::default()
    }
}
fn prize(initial: u128) -> EscrowCreate {
    EscrowCreate {
        template: template::DECISION_PRIZE, asset_id: [0; 32], target: 10 * ONE, initial_amount: initial, controller_kind: controller::NONE, controller: ZERO32, decision_id: DEC, result_time: T0 + 10 * DAY,
        deadline: T0 + 30 * DAY, payouts: vec![EscrowPayout { rank: 1, payee: [0; 20], amount: 6 * ONE }, EscrowPayout { rank: 2, payee: [0; 20], amount: 3 * ONE }, EscrowPayout { rank: 3, payee: [0; 20], amount: ONE }],
        ..EscrowCreate::default()
    }
}

fn cases_escrow(rv: u32, rules: &Rules) -> Vec<Value> {
    use chain_exec::typed::{Decision, Entry, ResultRecord, Winner};
    let mut v = vec![];
    let cur = Params::new(rules.clone()).currency_asset;
    let mk = |name: &str, state: State, signer: Wallet, principal: B32, op: Op, at: u64| Case { name: format!("{name} (rule {rv})"), rule: rv, state, signer, principal, op, at };
    let fix = |mut o: EscrowCreate| { o.asset_id = cur; o };
    let cr = |o: EscrowCreate| Op::EscrowCreate(Box::new(o));
    let sp = || w("sponsor");
    let at0 = T0 + 1_000;
    // a decision the prizes name: PUBLISHED RANK with a result time
    let with_decision = |mut s: State, st: u8, next: u64| {
        let d = Decision { wave_id: WV, config_version: 1, status: st, origin: chain_exec::decisions::NATIVE, config: config(), next_result_time: next, phase: chain_exec::decisions::phase::OPEN, ..Decision::default() };
        typed::put(&mut s, &keys::decision(&DEC), &d).unwrap();
        s
    };
    // create
    let (j, after_part) = run(&mk("escrow-create partly funded", world(rules), sp(), ZERO32, cr(fix(controlled(controller::ADDRESS, w("w1").key_id(), 30 * ONE, 10 * ONE))), at0), rules);
    v.push(j);
    let (j, after_full) = run(&mk("escrow-create fully funded", world(rules), sp(), ZERO32, cr(fix(controlled(controller::ADDRESS, w("w1").key_id(), 30 * ONE, 30 * ONE))), at0), rules);
    v.push(j);
    v.push(run(&mk("escrow-create empty", world(rules), sp(), ZERO32, cr(fix(controlled(controller::ADDRESS, w("w1").key_id(), 30 * ONE, 0))), at0), rules).0);
    v.push(run(&mk("escrow-create principal controller", world(rules), sp(), ZERO32, cr(fix(controlled(controller::PRINCIPAL, P, 30 * ONE, 10 * ONE))), at0), rules).0);
    v.push(run(&mk("escrow-create absent principal controller", world(rules), sp(), ZERO32, cr(fix(controlled(controller::PRINCIPAL, [0x99; 32], 30 * ONE, 10 * ONE))), at0), rules).0);
    v.push(run(&mk("escrow-create held principal controller", { let mut s = world(rules); let mut p = typed::get::<Principal, _>(&s, &keys::principal(&P)).unwrap(); p.status = 2; typed::put(&mut s, &keys::principal(&P), &p).unwrap(); s }, sp(), ZERO32, cr(fix(controlled(controller::PRINCIPAL, P, 30 * ONE, 10 * ONE))), at0), rules).0);
    v.push(run(&mk("escrow-create by a wallet of an identity", world(rules), w("w1"), P, cr(fix(controlled(controller::ADDRESS, w("w2").key_id(), 30 * ONE, 10 * ONE))), at0), rules).0);
    v.push(run(&mk("escrow-create refundTo another", world(rules), sp(), ZERO32, cr({ let mut o = fix(controlled(controller::ADDRESS, w("w1").key_id(), 30 * ONE, 10 * ONE)); o.refund_to = w("w3").address(); o }), at0), rules).0);
    v.push(run(&mk("escrow-create short balance", world(rules), sp(), ZERO32, cr(fix(controlled(controller::ADDRESS, w("w1").key_id(), 300 * ONE, 101 * ONE))), at0), rules).0);
    v.push(run(&mk("escrow-create deadline passed at execution", world(rules), sp(), ZERO32, cr({ let mut o = fix(controlled(controller::ADDRESS, w("w1").key_id(), 30 * ONE, 10 * ONE)); o.deadline = at0 - 500; o }), at0), rules).0);
    // create, prize
    v.push(run(&mk("escrow-create prize", with_decision(world(rules), 2, T0 + 5 * DAY), sp(), ZERO32, cr(fix(prize(4 * ONE))), at0), rules).0);
    v.push(run(&mk("escrow-create prize fully funded", with_decision(world(rules), 2, T0 + 5 * DAY), sp(), ZERO32, cr(fix(prize(10 * ONE))), at0), rules).0);
    v.push(run(&mk("escrow-create prize absent decision", world(rules), sp(), ZERO32, cr(fix(prize(4 * ONE))), at0), rules).0);
    v.push(run(&mk("escrow-create prize draft decision", with_decision(world(rules), 1, T0 + 5 * DAY), sp(), ZERO32, cr(fix(prize(4 * ONE))), at0), rules).0);
    v.push(run(&mk("escrow-create prize next result after the prize time", with_decision(world(rules), 2, T0 + 11 * DAY), sp(), ZERO32, cr(fix(prize(4 * ONE))), at0), rules).0);
    // create step 6
    let bad: Vec<(&str, Box<dyn Fn(&mut EscrowCreate)>)> = vec![
        ("template", Box::new(|o| o.template = 3)),
        ("asset", Box::new(|o| o.asset_id = [0x55; 32])),
        ("zero target", Box::new(|o| { o.target = 0; o.initial_amount = 0; })),
        ("initial above target", Box::new(|o| o.initial_amount = o.target + 1)),
        ("controller kind", Box::new(|o| o.controller_kind = 0)),
        ("zero controller", Box::new(|o| o.controller = ZERO32)),
        ("address controller not a word", Box::new(|o| o.controller = [0x11; 32])),
        ("decision on a controlled escrow", Box::new(|o| o.decision_id = [1; 32])),
        ("result time on a controlled escrow", Box::new(|o| o.result_time = 5)),
        ("deadline not after the start", Box::new(|o| o.deadline = T0 - 5_000)),
        ("deadline past maxEscrowMs", Box::new(|o| o.deadline = T0 + 400 * DAY)),
        ("refundTo the signer", Box::new(|o| o.refund_to = w("sponsor").address())),
        ("no payouts", Box::new(|o| o.payouts.clear())),
        ("zero amount payout", Box::new(|o| o.payouts[0].amount = 0)),
        ("rank on a payee", Box::new(|o| o.payouts[0].rank = 1)),
        ("zero payee", Box::new(|o| o.payouts[0].payee = [0; 20])),
        ("payees not ascending", Box::new(|o| o.payouts.reverse())),
        ("payouts do not sum to the target", Box::new(|o| o.payouts[0].amount += 1)),
    ];
    for (n, f) in bad {
        let mut o = fix(controlled(controller::ADDRESS, w("w1").key_id(), 30 * ONE, 10 * ONE));
        f(&mut o);
        v.push(run(&mk(&format!("escrow-create refused: {n}"), world(rules), sp(), ZERO32, cr(o), at0), rules).0);
    }
    let badp: Vec<(&str, Box<dyn Fn(&mut EscrowCreate)>)> = vec![
        ("prize with a controller kind", Box::new(|o| o.controller_kind = 1)),
        ("prize with a controller", Box::new(|o| o.controller = [1; 32])),
        ("prize without a decision", Box::new(|o| o.decision_id = ZERO32)),
        ("prize without a result time", Box::new(|o| o.result_time = 0)),
        ("prize deadline inside the settle margin", Box::new(|o| o.deadline = o.result_time + 3 * DAY)),
        ("prize payee set", Box::new(|o| o.payouts[0].payee = [1; 20])),
        ("prize rank zero", Box::new(|o| o.payouts[0].rank = 0)),
        ("prize ranks not ascending", Box::new(|o| o.payouts.reverse())),
        ("prize rank 17", Box::new(|o| o.payouts[2].rank = 17)),
    ];
    for (n, f) in badp {
        let mut o = fix(prize(4 * ONE));
        f(&mut o);
        v.push(run(&mk(&format!("escrow-create refused: {n}"), with_decision(world(rules), 2, T0 + 5 * DAY), sp(), ZERO32, cr(o), at0), rules).0);
    }
    let id_of = |s: &State| -> B32 {
        let rows = s.range(&keys::family::ESCROW.to_be_bytes(), None, usize::MAX).unwrap();
        <B32>::try_from(&rows.last().expect("an escrow").0[2..34]).unwrap()
    };
    let (idp, idf) = (id_of(&after_part), id_of(&after_full));
    // fund
    let fund = |id: B32, amount: u128| Op::EscrowFund(EscrowFund { escrow_id: id, amount });
    v.push(run(&mk("escrow-fund", after_part.copy_full(), sp(), ZERO32, fund(idp, 5 * ONE), at0 + 5), rules).0);
    v.push(run(&mk("escrow-fund to the target", after_part.copy_full(), sp(), ZERO32, fund(idp, 20 * ONE), at0 + 5), rules).0);
    v.push(run(&mk("escrow-fund over the target", after_part.copy_full(), sp(), ZERO32, fund(idp, 21 * ONE), at0 + 5), rules).0);
    v.push(run(&mk("escrow-fund by another wallet", after_part.copy_full(), w("w3"), ZERO32, fund(idp, ONE), at0 + 5), rules).0);
    v.push(run(&mk("escrow-fund unknown", after_part.copy_full(), sp(), ZERO32, fund([0x42; 32], ONE), at0 + 5), rules).0);
    v.push(run(&mk("escrow-fund an active escrow", after_full.copy_full(), sp(), ZERO32, fund(idf, ONE), at0 + 5), rules).0);
    v.push(run(&mk("escrow-fund past the deadline", after_part.copy_full(), sp(), ZERO32, fund(idp, ONE), T0 + 31 * DAY), rules).0);
    v.push(run(&mk("escrow-fund refused: zero id", after_part.copy_full(), sp(), ZERO32, fund(ZERO32, ONE), at0 + 5), rules).0);
    v.push(run(&mk("escrow-fund refused: zero amount", after_part.copy_full(), sp(), ZERO32, fund(idp, 0), at0 + 5), rules).0);
    v.push(run(&mk("escrow-fund short balance", { let mut s = after_part.copy_full(); let k = keys::balance(HolderKind::Address, &address_word(&w("sponsor").address()), &cur); typed::put(&mut s, &k, &typed::Balance { amount: ONE }).unwrap(); s }, sp(), ZERO32, fund(idp, 5 * ONE), at0 + 5), rules).0);
    v.push(run(&mk("escrow-fund a retired asset", { let mut s = after_part.copy_full(); let mut e = typed::get::<typed::Escrow, _>(&s, &keys::escrow(&idp)).unwrap(); e.asset_id = [0x66; 32]; typed::put(&mut s, &keys::escrow(&idp), &e).unwrap(); s }, sp(), ZERO32, fund(idp, ONE), at0 + 5), rules).0);
    // release
    let release = |id: B32| Op::EscrowRelease(EscrowRelease { escrow_id: id });
    let (j, after_release) = run(&mk("escrow-release by the controller", after_full.copy_full(), w("w1"), ZERO32, release(idf), at0 + 5), rules);
    v.push(j);
    v.push(run(&mk("escrow-release by a wallet of the principal controller", {
        let (_, s) = run(&mk("x", world(rules), sp(), ZERO32, cr(fix(controlled(controller::PRINCIPAL, P, 30 * ONE, 30 * ONE))), at0), rules);
        s
    }, w("w1"), P, release(id_of(&run(&mk("x", world(rules), sp(), ZERO32, cr(fix(controlled(controller::PRINCIPAL, P, 30 * ONE, 30 * ONE))), at0), rules).1)), at0 + 5), rules).0);
    v.push(run(&mk("escrow-release by another wallet", after_full.copy_full(), w("w3"), ZERO32, release(idf), at0 + 5), rules).0);
    v.push(run(&mk("escrow-release not funded", after_part.copy_full(), w("w1"), ZERO32, release(idp), at0 + 5), rules).0);
    v.push(run(&mk("escrow-release past the deadline", after_full.copy_full(), w("w1"), ZERO32, release(idf), T0 + 31 * DAY), rules).0);
    v.push(run(&mk("escrow-release again", after_release.copy_full(), w("w1"), ZERO32, release(idf), at0 + 9), rules).0);
    v.push(run(&mk("escrow-release unknown", after_full.copy_full(), w("w1"), ZERO32, release([0x42; 32]), at0 + 5), rules).0);
    v.push(run(&mk("escrow-release refused: zero id", after_full.copy_full(), w("w1"), ZERO32, release(ZERO32), at0 + 5), rules).0);
    // refund
    let refund = |id: B32| Op::EscrowRefund(EscrowRefund { escrow_id: id });
    v.push(run(&mk("escrow-refund after the deadline", after_part.copy_full(), w("w3"), ZERO32, refund(idp), T0 + 31 * DAY), rules).0);
    v.push(run(&mk("escrow-refund active after the deadline", after_full.copy_full(), w("w3"), ZERO32, refund(idf), T0 + 31 * DAY), rules).0);
    v.push(run(&mk("escrow-refund before the deadline", after_part.copy_full(), w("w3"), ZERO32, refund(idp), at0 + 5), rules).0);
    v.push(run(&mk("escrow-refund to another address", {
        let (_, s) = run(&mk("x", world(rules), sp(), ZERO32, cr({ let mut o = fix(controlled(controller::ADDRESS, w("w1").key_id(), 30 * ONE, 10 * ONE)); o.refund_to = w("w3").address(); o }), at0), rules);
        s
    }, w("w2"), ZERO32, refund(id_of(&run(&mk("x", world(rules), sp(), ZERO32, cr({ let mut o = fix(controlled(controller::ADDRESS, w("w1").key_id(), 30 * ONE, 10 * ONE)); o.refund_to = w("w3").address(); o }), at0), rules).1)), T0 + 31 * DAY), rules).0);
    v.push(run(&mk("escrow-refund after a release", after_release.copy_full(), w("w3"), ZERO32, refund(idf), T0 + 31 * DAY), rules).0);
    v.push(run(&mk("escrow-refund empty escrow", {
        let (_, s) = run(&mk("x", world(rules), sp(), ZERO32, cr(fix(controlled(controller::ADDRESS, w("w1").key_id(), 30 * ONE, 0))), at0), rules);
        s
    }, w("w3"), ZERO32, refund(id_of(&run(&mk("x", world(rules), sp(), ZERO32, cr(fix(controlled(controller::ADDRESS, w("w1").key_id(), 30 * ONE, 0))), at0), rules).1)), T0 + 31 * DAY), rules).0);
    // cancel
    let cancel = |id: B32| Op::EscrowCancel(EscrowCancel { escrow_id: id });
    v.push(run(&mk("escrow-cancel by the funder while funding", after_part.copy_full(), sp(), ZERO32, cancel(idp), at0 + 5), rules).0);
    v.push(run(&mk("escrow-cancel by the controller while funding", after_part.copy_full(), w("w1"), ZERO32, cancel(idp), at0 + 5), rules).0);
    v.push(run(&mk("escrow-cancel by the controller while active", after_full.copy_full(), w("w1"), ZERO32, cancel(idf), at0 + 5), rules).0);
    v.push(run(&mk("escrow-cancel by the funder while active", after_full.copy_full(), sp(), ZERO32, cancel(idf), at0 + 5), rules).0);
    v.push(run(&mk("escrow-cancel past the deadline", after_part.copy_full(), sp(), ZERO32, cancel(idp), T0 + 31 * DAY), rules).0);
    v.push(run(&mk("escrow-cancel after a release", after_release.copy_full(), w("w1"), ZERO32, cancel(idf), at0 + 9), rules).0);
    // prizes: the decision, its result at resultTime, two entries with authors, one of them an identity with an anchor wallet
    let rt = T0 + 10 * DAY;
    let (_, prize_part) = run(&mk("x", with_decision(world(rules), 2, T0 + 5 * DAY), sp(), ZERO32, cr(fix(prize(4 * ONE))), at0), rules);
    let (_, prize_full) = run(&mk("x", with_decision(world(rules), 2, T0 + 5 * DAY), sp(), ZERO32, cr(fix(prize(10 * ONE))), at0), rules);
    let (pidp, pidf) = (id_of(&prize_part), id_of(&prize_full));
    let decided = |mut s: State, winners: Vec<Winner>| {
        let r = ResultRecord { occurrence: 1, status: 2, winners, settled_height: 5, stage: 3, origin: 1, ..ResultRecord::default() };
        typed::put(&mut s, &keys::result(&DEC, rt), &r).unwrap();
        typed::put(&mut s, &keys::entry(&ENT1), &Entry { author: P, ..Entry::default() }).unwrap();
        typed::put(&mut s, &keys::entry(&ENT2), &Entry { author: [0x98; 32], ..Entry::default() }).unwrap();
        s
    };
    let win = |e: B32, rank: u8| Winner { entry_id: e, rank, ..Winner::default() };
    v.push(run(&mk("escrow-release prize decided", decided(prize_full.copy_full(), vec![win(ENT1, 1), win(ENT2, 2)]), w("w3"), ZERO32, release(pidf), at0 + 5), rules).0);
    v.push(run(&mk("escrow-release prize tied rank", decided(prize_full.copy_full(), vec![win(ENT1, 1), win(ENT1, 1), win(ENT2, 1), win(ENT1, 2)]), w("w3"), ZERO32, release(pidf), at0 + 5), rules).0);
    v.push(run(&mk("escrow-release prize absent entry", {
        let mut s = decided(prize_full.copy_full(), vec![win(ENT1, 1), win([0xe9; 32], 2)]);
        s.delete(&keys::entry(&ENT2)).ok();
        s
    }, w("w3"), ZERO32, release(pidf), at0 + 5), rules).0);
    v.push(run(&mk("escrow-release prize not decided", with_decision(prize_full.copy_full(), 2, T0 + 5 * DAY), w("w3"), ZERO32, release(pidf), at0 + 5), rules).0);
    v.push(run(&mk("escrow-release prize result skipped", {
        let mut s = prize_full.copy_full();
        let r = ResultRecord { occurrence: 1, status: 1, settled_height: 5, stage: 3, origin: 1, ..ResultRecord::default() };
        typed::put(&mut s, &keys::result(&DEC, rt), &r).unwrap();
        s
    }, w("w3"), ZERO32, release(pidf), at0 + 5), rules).0);
    v.push(run(&mk("escrow-release prize partly funded", decided(prize_part.copy_full(), vec![win(ENT1, 1)]), w("w3"), ZERO32, release(pidp), at0 + 5), rules).0);
    // prize refunds: result skipped (due at once), still open (not due before the deadline), decision gone (never), after the deadline
    v.push(run(&mk("escrow-refund prize result skipped", {
        let mut s = prize_part.copy_full();
        let r = ResultRecord { occurrence: 1, status: 1, settled_height: 5, stage: 3, origin: 1, ..ResultRecord::default() };
        typed::put(&mut s, &keys::result(&DEC, rt), &r).unwrap();
        s
    }, w("w3"), ZERO32, refund(pidp), at0 + 5), rules).0);
    v.push(run(&mk("escrow-refund prize still open", prize_part.copy_full(), w("w3"), ZERO32, refund(pidp), at0 + 5), rules).0);
    v.push(run(&mk("escrow-refund prize open after the deadline", prize_part.copy_full(), w("w3"), ZERO32, refund(pidp), T0 + 31 * DAY), rules).0);
    v.push(run(&mk("escrow-refund prize decision gone", { let mut s = prize_part.copy_full(); s.delete(&keys::decision(&DEC)).ok(); s }, w("w3"), ZERO32, refund(pidp), at0 + 5), rules).0);
    v.push(run(&mk("escrow-refund prize active and decided", decided(prize_full.copy_full(), vec![win(ENT1, 1)]), w("w3"), ZERO32, refund(pidf), T0 + 31 * DAY), rules).0);
    v.push(run(&mk("escrow-cancel prize while funding", prize_part.copy_full(), sp(), ZERO32, cancel(pidp), at0 + 5), rules).0);
    v.push(run(&mk("escrow-cancel prize while active", prize_full.copy_full(), sp(), ZERO32, cancel(pidf), at0 + 5), rules).0);
    v
}

// ------------------------------------------------------------------------------------------------ 0x1401 ASSET_CREATE (rule 12+)
use chain_tx::asset_ops::{supply, AssetCreate};

fn cases_asset(rv: u32, rules: &Rules) -> Vec<Value> {
    let mut v = vec![];
    let mk = |name: &str, state: State, signer: Wallet, principal: B32, op: Op| Case { name: format!("{name} (rule {rv})"), rule: rv, state, signer, principal, op, at: T0 + 1_000 };
    let base = || AssetCreate { symbol: "MEME".into(), decimals: 18, cap: 1_000 * ONE, supply_mode: supply::CAPPED, initial_supply: 100 * ONE, metadata_cid: vec![] };
    let cr = |o: AssetCreate| Op::AssetCreate(o);
    let w1 = || w("w1");
    v.push(run(&mk("asset-create capped", world(rules), w1(), P, cr(base())), rules).0);
    v.push(run(&mk("asset-create capped no initial supply", world(rules), w1(), P, cr(AssetCreate { initial_supply: 0, ..base() })), rules).0);
    v.push(run(&mk("asset-create fixed", world(rules), w1(), P, cr(AssetCreate { supply_mode: supply::FIXED, initial_supply: 1_000 * ONE, ..base() })), rules).0);
    v.push(run(&mk("asset-create second wallet", world(rules), w("w2"), P, cr(AssetCreate { symbol: "X9".into(), decimals: 0, ..base() })), rules).0);
    let mut cid = vec![0x01, 0x55, 0x12, 0x20];
    cid.extend([7u8; 32]);
    v.push(run(&mk("asset-create with a cid", world(rules), w1(), P, cr(AssetCreate { metadata_cid: cid, ..base() })), rules).0);
    let bad: Vec<(&str, Box<dyn Fn(&mut AssetCreate)>)> = vec![
        ("empty symbol", Box::new(|o| o.symbol = String::new())),
        ("lower case symbol", Box::new(|o| o.symbol = "Meme".into())),
        ("symbol with 6529", Box::new(|o| o.symbol = "A6529".into())),
        ("symbol LP", Box::new(|o| o.symbol = "LP".into())),
        ("decimals 19", Box::new(|o| o.decimals = 19)),
        ("zero cap", Box::new(|o| { o.cap = 0; o.initial_supply = 0; })),
        ("cap past maxAmount", Box::new(|o| o.cap = 22 * 10u128.pow(27))),
        ("supply mode", Box::new(|o| o.supply_mode = 3)),
        ("fixed with less than the cap", Box::new(|o| o.supply_mode = supply::FIXED)),
        ("capped above the cap", Box::new(|o| o.initial_supply = o.cap + 1)),
        ("not a cid", Box::new(|o| o.metadata_cid = vec![1, 2, 3])),
    ];
    for (n, f) in bad {
        let mut o = base();
        f(&mut o);
        v.push(run(&mk(&format!("asset-create refused: {n}"), world(rules), w1(), P, cr(o)), rules).0);
    }
    v
}

// ------------------------------------------------------------------------------------------------ 0x1004 / 0x1005 / 0x1009 the AI row (rule 10+)
use chain_tx::ai_ops::{self as ao, ProviderRegister, ProviderUpdate, ServingGrant, ServingGrantOwn, ServingGrantPost};
use chain_tx::testing::SessionKey;

fn skey(k: u8) -> SessionKey {
    SessionKey::from_seed(&[0x5e, k])
}
fn onion(b: u8) -> Vec<u8> {
    let mut c = vec![0xbd, 0x03];
    c.extend([b; 34]);
    c.push(3);
    c.extend([0x11, 0xb1]);
    c
}

fn cases_ai(rv: u32, rules: &Rules) -> Vec<Value> {
    let mut v = vec![];
    let mk = |name: &str, state: State, signer: Wallet, op: Op| Case { name: format!("{name} (rule {rv})"), rule: rv, state, signer, principal: ZERO32, op, at: T0 + 1_000 };
    let reg = || ProviderRegister { offers: 3, classes: 1, doc_cid: vec![], doc_hash: [0; 32], contact: vec![onion(7)] };
    let w3 = || w("w3");
    let cid = {
        let mut c = vec![0x01, 0x55, 0x12, 0x20];
        c.extend([9u8; 32]);
        c
    };
    // register
    let (j, regd) = run(&mk("provider-register", world(rules), w3(), Op::ProviderRegister(reg())), rules);
    v.push(j);
    v.push(run(&mk("provider-register with a document and three contacts", world(rules), w3(), Op::ProviderRegister(ProviderRegister { offers: 2, classes: 0, doc_cid: cid.clone(), doc_hash: [9; 32], contact: vec![onion(1), onion(2), vec![4, 192, 0, 2, 10, 6, 0x11, 0xb1]] })), rules).0);
    v.push(run(&mk("provider-register by a wallet of an identity", world(rules), w("w1"), Op::ProviderRegister(reg())), rules).0);
    v.push(run(&mk("provider-register again", regd.copy_full(), w3(), Op::ProviderRegister(reg())), rules).0);
    let bad: Vec<(&str, Box<dyn Fn(&mut ProviderRegister)>)> = vec![
        ("no offers", Box::new(|o| o.offers = 0)),
        ("offers bit 5", Box::new(|o| o.offers = 0x21)),
        ("classes without inference", Box::new(|o| { o.offers = 2; o.classes = 1; })),
        ("inference without classes", Box::new(|o| o.classes = 0)),
        ("classes bit 4", Box::new(|o| o.classes = 0x11)),
        ("not a cid", Box::new(|o| { o.doc_cid = vec![1, 2, 3]; })),
        ("hash without a document", Box::new(|o| o.doc_hash = [1; 32])),
        ("document without a hash", Box::new(|o| o.doc_cid = vec![0x01, 0x55, 0x12, 0x20].into_iter().chain([9u8; 32]).collect())),
        ("no contact", Box::new(|o| o.contact.clear())),
        ("not a contact", Box::new(|o| o.contact = vec![vec![0xcc]])),
        ("contact port 0", Box::new(|o| { let mut c = onion(7); let n = c.len(); c[n - 2..].copy_from_slice(&[0, 0]); o.contact = vec![c]; })),
        ("contact twice", Box::new(|o| o.contact = vec![onion(7), onion(7)])),
    ];
    for (n, f) in bad {
        let mut o = reg();
        f(&mut o);
        v.push(run(&mk(&format!("provider-register refused: {n}"), world(rules), w3(), Op::ProviderRegister(o)), rules).0);
    }
    // update
    let upd = |ver: u32, pause: u8| ProviderUpdate { expected_version: ver, offers: 3, classes: 1, doc_cid: vec![], doc_hash: [0; 32], pause, contact: vec![onion(7)] };
    let up = |o: ProviderUpdate| Op::ProviderUpdate(o);
    v.push(run(&mk("provider-update no record", world(rules), w3(), up(upd(1, 1))), rules).0);
    v.push(run(&mk("provider-update stale version", regd.copy_full(), w3(), up(upd(2, 1))), rules).0);
    v.push(run(&mk("provider-update resume while active", regd.copy_full(), w3(), up(upd(1, 2))), rules).0);
    v.push(run(&mk("provider-update nothing changes", regd.copy_full(), w3(), up(upd(1, 0))), rules).0);
    let (j, paused) = run(&mk("provider-update pause", regd.copy_full(), w3(), up(upd(1, 1))), rules);
    v.push(j);
    v.push(run(&mk("provider-update pause while paused", paused.copy_full(), w3(), up(upd(2, 1))), rules).0);
    let mut moved = upd(2, 2);
    moved.contact.push(vec![4, 192, 0, 2, 10, 6, 0x11, 0xb1]);
    v.push(run(&mk("provider-update resume with a contact", paused.copy_full(), w3(), up(moved)), rules).0);
    let mut field = upd(1, 0);
    field.offers = 2;
    field.classes = 0;
    v.push(run(&mk("provider-update a field alone", regd.copy_full(), w3(), up(field)), rules).0);
    let mut top = regd.copy_full();
    {
        let mut p = typed::get::<typed::Provider, _>(&top, &keys::provider(&w3().key_id())).unwrap();
        p.version = u32::MAX;
        typed::put(&mut top, &keys::provider(&w3().key_id()), &p).unwrap();
    }
    v.push(run(&mk("provider-update version at the top", top, w3(), up(upd(u32::MAX, 1))), rules).0);
    let ubad: Vec<(&str, Box<dyn Fn(&mut ProviderUpdate)>)> = vec![
        ("zero version", Box::new(|o| o.expected_version = 0)),
        ("no offers", Box::new(|o| o.offers = 0)),
        ("classes", Box::new(|o| o.classes = 0)),
        ("not a cid", Box::new(|o| o.doc_cid = vec![1, 2, 3])),
        ("hash", Box::new(|o| o.doc_hash = [1; 32])),
        ("pause 3", Box::new(|o| o.pause = 3)),
        ("no contact", Box::new(|o| o.contact.clear())),
        ("contact twice", Box::new(|o| o.contact = vec![onion(7), onion(7)])),
    ];
    for (n, f) in ubad {
        let mut o = upd(1, 1);
        f(&mut o);
        v.push(run(&mk(&format!("provider-update refused: {n}"), regd.copy_full(), w3(), up(o)), rules).0);
    }
    // grant, own form
    let account = w3().address();
    let open = T0 + 1_000 + 3_600_000;
    // `pr`: one (key, signing key) pair for each proof, in the order of the grant's new keys
    let grant = |ver: u64, ks: &[u8], pr: &[(u8, u8)], post_before: u64| {
        let proof = |(k, by): &(u8, u8)| skey(*by).sign(&ao::pop_digest(&rules.network_id, &skey(*k).public_key(), &account)).to_vec();
        ServingGrant::Own(ServingGrantOwn {
            account, auth_version: ver, keys: ks.iter().map(|k| skey(*k).public_key()).collect(), key_proofs: pr.iter().map(proof).collect(), key_count: ks.len() as u8, post_before, post_before_seconds: ao::secs(post_before),
        })
    };
    let g = |o: ServingGrant| Op::ServingGrant(o);
    let (j, g1) = run(&mk("serving-grant seats two keys", regd.copy_full(), w3(), g(grant(1, &[1, 2], &[(1, 1), (2, 2)], open))), rules);
    v.push(j);
    let (j, g2) = run(&mk("serving-grant leaves the first out", g1.copy_full(), w3(), g(grant(2, &[2], &[], open))), rules);
    v.push(j);
    v.push(run(&mk("serving-grant seats the retired key again", g2.copy_full(), w3(), g(grant(3, &[1, 2], &[(1, 1)], open))), rules).0);
    v.push(run(&mk("serving-grant reorders the kept keys", g1.copy_full(), w3(), g(grant(2, &[2, 1], &[], open))), rules).0);
    v.push(run(&mk("serving-grant leaves every key out", g1.copy_full(), w3(), g(grant(2, &[], &[], open))), rules).0);
    v.push(run(&mk("serving-grant adds a third key", g1.copy_full(), w3(), g(grant(2, &[1, 2, 3], &[(3, 3)], open))), rules).0);
    v.push(run(&mk("serving-grant postBefore at the block time", regd.copy_full(), w3(), g(grant(1, &[1], &[(1, 1)], T0 + 1_000))), rules).0);
    v.push(run(&mk("serving-grant postBefore past 7 days", regd.copy_full(), w3(), g(grant(1, &[1], &[(1, 1)], T0 + 1_000 + 7 * 86_400_000 + 1))), rules).0);
    v.push(run(&mk("serving-grant postBefore exactly 7 days", regd.copy_full(), w3(), g(grant(1, &[1], &[(1, 1)], T0 + 1_000 + 7 * 86_400_000))), rules).0);
    v.push(run(&mk("serving-grant no provider record", world(rules), w3(), g(grant(1, &[1], &[(1, 1)], open))), rules).0);
    v.push(run(&mk("serving-grant version ahead", regd.copy_full(), w3(), g(grant(2, &[1], &[(1, 1)], open))), rules).0);
    v.push(run(&mk("serving-grant version behind", g1.copy_full(), w3(), g(grant(1, &[1], &[(1, 1)], open))), rules).0);
    v.push(run(&mk("serving-grant another provider's key", {
        let mut s = regd.copy_full();
        typed::put(&mut s, &keys::serving_key_owner(&skey(9).public_key()), &typed::ServingKeyOwner { provider: [7; 32], key_index: 0 }).unwrap();
        s
    }, w3(), g(grant(1, &[1, 9], &[(1, 1), (9, 9)], open))), rules).0);
    v.push(run(&mk("serving-grant a new key without its proof", regd.copy_full(), w3(), g(grant(1, &[1, 2], &[(1, 1)], open))), rules).0);
    v.push(run(&mk("serving-grant a proof by another key", regd.copy_full(), w3(), g(grant(1, &[1, 2], &[(1, 1), (2, 3)], open))), rules).0);
    v.push(run(&mk("serving-grant no key index left", {
        let mut s = regd.copy_full();
        let mut p = typed::get::<typed::Provider, _>(&s, &keys::provider(&w3().key_id())).unwrap();
        p.next_key_index = 65_535;
        typed::put(&mut s, &keys::provider(&w3().key_id()), &p).unwrap();
        s
    }, w3(), g(grant(1, &[1], &[(1, 1)], open))), rules).0);
    v.push(run(&mk("serving-grant posted by another wallet is refused", regd.copy_full(), w("sponsor"), g(grant(1, &[1], &[(1, 1)], open))), rules).0);
    let gbad: Vec<(&str, Box<dyn Fn(&mut ServingGrantOwn)>)> = vec![
        ("zero account", Box::new(|o| o.account = [0; 20])),
        ("zero version", Box::new(|o| o.auth_version = 0)),
        ("duplicate key", Box::new(|o| { let k = o.keys[0]; o.keys.push(k); o.key_count = 2; })),
        ("a small order key", Box::new(|o| { let mut z = [0u8; 32]; z[0] = 1; o.keys[0] = z; })),
        ("more proofs than keys", Box::new(|o| o.key_proofs.push(vec![0; 64]))),
        ("a short proof", Box::new(|o| o.key_proofs[0] = vec![0; 63])),
        ("key count", Box::new(|o| o.key_count = 2)),
        ("postBeforeSeconds", Box::new(|o| o.post_before_seconds += 1)),
    ];
    for (n, f) in gbad {
        let mut o = match grant(1, &[1], &[(1, 1)], open) { ServingGrant::Own(o) => o, _ => unreachable!() };
        f(&mut o);
        v.push(run(&mk(&format!("serving-grant refused: {n}"), regd.copy_full(), w3(), g(ServingGrant::Own(o))), rules).0);
    }
    // grant, signed form: step 6 only (the anchor's epoch clock and RandaoMix are the chain's, not this harness's)
    let post = |f: &dyn Fn(&mut ServingGrantPost)| {
        let mut o = ServingGrantPost { account, auth_version: 1, keys: vec![skey(1).public_key()], key_proofs: vec![vec![0; 64]], key_count: 1, post_before: open, anchor_epoch: 1, anchor_mix: [3; 32], signature: vec![0; 65] };
        o.signature[0] = 1;
        o.signature[32] = 1;
        o.signature[64] = 27;
        f(&mut o);
        Op::ServingGrant(ServingGrant::Post(o))
    };
    v.push(run(&mk("serving-grant signed form: no signature", regd.copy_full(), w("sponsor"), post(&|o| o.signature = vec![])), rules).0);
    v.push(run(&mk("serving-grant signed form: v 29", regd.copy_full(), w("sponsor"), post(&|o| o.signature[64] = 29)), rules).0);
    v.push(run(&mk("serving-grant signed form: high s", regd.copy_full(), w("sponsor"), post(&|o| o.signature[32..64].fill(0xff))), rules).0);
    v.push(run(&mk("serving-grant signed form: zero r", regd.copy_full(), w("sponsor"), post(&|o| o.signature[..32].fill(0))), rules).0);
    v.push(run(&mk("serving-grant signed form: postBefore at the block time", regd.copy_full(), w("sponsor"), post(&|o| o.post_before = T0 + 1_000)), rules).0);
    v.push(run(&mk("serving-grant signed form: postBefore past 7 days", regd.copy_full(), w("sponsor"), post(&|o| o.post_before = T0 + 1_000 + 7 * 86_400_000 + 1)), rules).0);
    v
}


// ------------------------------------------------------------------------------------------------ 0x1405 / 0x1407 / 0x1411 / 0x1410 the 6529 NFT draft ops (rules 12..18)
use chain_tx::nft_ops::{Bans, ClassAdd, CollectionCreate, CreatorAccept, PowerTerm, ResaleTerms, Rights, Share, WorkCreate};

const Q: B32 = [0x7b; 32];
const SHARED_ID: B32 = [0x7c; 32];

/// `world` plus identity Q (a person), a SHARED account and a wallet `w4` that has signed (Receivable written) to take a split.
fn nworld(rules: &Rules) -> State {
    let mut s = world(rules);
    typed::put(&mut s, &keys::principal(&Q), &Principal { kind: 1, status: 1, anchor: w("w3").address(), wallets: 1, ..Principal::default() }).unwrap();
    typed::put(&mut s, &keys::address_binding(&w("w3").address()), &AddressBinding { principal_id: Q, via: 7, index: 0, ..Default::default() }).unwrap();
    typed::put(&mut s, &keys::bound_at(&Q, 0), &BoundAt { address: w("w3").address() }).unwrap();
    chain_exec::money::credit_unbound(&mut s, &w("w3").address(), &Params::new(rules.clone()).currency_asset, 100 * ONE, 1).ok();
    typed::put(&mut s, &keys::principal(&SHARED_ID), &Principal { kind: 2, status: 1, anchor: w("w3").address(), wallets: 0, ..Principal::default() }).unwrap();
    for x in [w("w1"), w("w2"), w("w4")] {
        s.set(&keys::receivable(&x.address()), chain_state::records::encode_value(keys::family::RECEIVABLE, vec![]).unwrap()).unwrap();
    }
    s
}
fn first_id(s: &State, family: u16) -> B32 {
    let pre = family.to_be_bytes();
    for (k, _) in rows(s) {
        if k.len() == 34 && k[..2] == pre { return k[2..].try_into().unwrap(); }
    }
    panic!("no row of family {family:#x}");
}
fn work_body(coll: B32) -> WorkCreate {
    WorkCreate {
        collection_id: coll, has_controller: 0, creators: vec![P], content_root: [0x31; 32], manifest_hash: [0x32; 32], content_cid: vec![], storage_grade: 1, mutability: 1, conservation_tier: if coll == ZERO32 { 3 } else { 0 }, floor: 0,
        rights: Rights { basis: 1, licensor: [0; 32], from_ms: 0, to_ms: 0, instrument: [0; 32], grants: 0, widen_mask: 0 },
        powers: vec![PowerTerm { power: 1, holder: 1, rule: 1 }, PowerTerm { power: 2, holder: 1, rule: 1 }],
        delay_days: 7, primary_split: vec![Share { recipient_kind: 2, recipient: address_word(&w("w4").address()), bps: 10_000 }], resale_split: vec![Share { recipient_kind: 2, recipient: address_word(&w("w4").address()), bps: 10_000 }],
        no_export: 0, re_edition_of: ZERO32,
    }
}
fn class_body(work: B32) -> ClassAdd {
    ClassAdd {
        work_id: work, role: 7, variation: 1, supply_rule: 1, cap: 100, start_ms: 0, end_ms: 0, decision_id: [0; 32], units_per_award: 0, numbering: 1, binding: 1, sale_handler: 0, price: 0, gift_rule: 1, gift_fee: 0, sale_floor: 0,
        resale: ResaleTerms { base: 1, rate_bps: 500, price_rate_bps: 0, min_per_sale: 0, max_per_sale: 0, term_end_ms: 0 }, per_mint_max: 0,
    }
}
fn cases_nft(rv: u32, rules: &Rules) -> Vec<Value> {
    let mut v = vec![];
    let day = 86_400_000u64;
    let mk = |name: &str, state: State, signer: Wallet, principal: B32, op: Op, at: u64| Case { name: format!("{name} (rule {rv})"), rule: rv, state, signer, principal, op, at };
    let t = T0 + 1_000;
    let w1 = || w("w1");
    let w2 = || w("w2");
    let cc = |o: CollectionCreate| Op::CollectionCreate(o);
    let base_cc = || CollectionCreate { conservation_tier: 3, delay_days: 5, bans: Bans(vec![]), metadata_cid: vec![] };
    let mut cid = vec![0x01, 0x55, 0x12, 0x20];
    cid.extend([7u8; 32]);
    // collections
    let (j, with_coll) = run(&mk("collection-create", nworld(rules), w1(), P, cc(base_cc()), t), rules);
    v.push(j);
    let coll = first_id(&with_coll, 0x1702);
    v.push(run(&mk("collection-create with bans and a cid", nworld(rules), w2(), P, cc(CollectionCreate { bans: Bans(vec![2, 5, 13]), metadata_cid: cid.clone(), ..base_cc() }), t), rules).0);
    let bad_cc: Vec<(&str, Box<dyn Fn(&mut CollectionCreate)>)> = vec![
        ("tier 1", Box::new(|o| o.conservation_tier = 1)),
        ("tier 2", Box::new(|o| o.conservation_tier = 2)),
        ("delay 31", Box::new(|o| o.delay_days = 31)),
        ("ban 0", Box::new(|o| o.bans = Bans(vec![0]))),
        ("ban 14", Box::new(|o| o.bans = Bans(vec![14]))),
        ("ban MINT", Box::new(|o| o.bans = Bans(vec![1]))),
        ("ban ADD_WORK", Box::new(|o| o.bans = Bans(vec![2, 3]))),
        ("not a cid", Box::new(|o| o.metadata_cid = vec![1, 2, 3])),
    ];
    for (n, f) in bad_cc {
        let mut o = base_cc();
        f(&mut o);
        v.push(run(&mk(&format!("collection-create refused: {n}"), nworld(rules), w1(), P, cc(o), t), rules).0);
    }
    // works
    let wc = |o: WorkCreate| Op::WorkCreate(Box::new(o));
    let (j, with_work) = run(&mk("work-create standalone", nworld(rules), w1(), P, wc(work_body(ZERO32)), t), rules);
    v.push(j);
    let work = first_id(&with_work, 0x1703);
    let (j, with_cwork) = run(&mk("work-create in a collection", with_coll.copy_full(), w1(), P, wc(work_body(coll)), t), rules);
    v.push(j);
    let cwork = first_id(&with_cwork, 0x1703);
    let mut two = work_body(ZERO32);
    two.creators = vec![P, Q];
    let (j, with_two) = run(&mk("work-create two creators", nworld(rules), w1(), P, wc(two), t), rules);
    v.push(j);
    let two_id = first_id(&with_two, 0x1703);
    let mut ctl = work_body(ZERO32);
    ctl.has_controller = 1;
    ctl.creators = vec![Q, SHARED_ID];
    ctl.powers = vec![PowerTerm { power: 1, holder: 2, rule: 0 }, PowerTerm { power: 2, holder: 1, rule: 1 }];
    ctl.re_edition_of = ZERO32;
    v.push(run(&mk("work-create with a controller, creators Q and a shared account", nworld(rules), w1(), P, wc(ctl), t), rules).0);
    let mut re = work_body(ZERO32);
    re.re_edition_of = work;
    // re-edition of an open work comes below (after the acceptance)
    let mut cidw = work_body(ZERO32);
    cidw.content_cid = cid.clone();
    cidw.floor = 0;
    v.push(run(&mk("work-create with a content cid", nworld(rules), w1(), P, wc(cidw), t), rules).0);
    // handler refusals
    let mut o = work_body(ZERO32);
    o.collection_id = [0x55; 32];
    o.conservation_tier = 0;
    v.push(run(&mk("work-create refused: unknown collection", nworld(rules), w1(), P, wc(o), t), rules).0);
    v.push(run(&mk("work-create refused: not the collection's controller", with_coll.copy_full(), w("w3"), Q, wc(work_body(coll)), t), rules).0);
    let (_, banned) = run(&mk("collection with a ban of ADD_CLASS", nworld(rules), w1(), P, cc(CollectionCreate { bans: Bans(vec![2]), ..base_cc() }), t), rules);
    let bcoll = first_id(&banned, 0x1702);
    v.push(run(&mk("work-create refused: a listed power is banned", banned.copy_full(), w1(), P, wc(work_body(bcoll)), t), rules).0);
    let mut o = work_body(ZERO32);
    o.creators = vec![Q];
    v.push(run(&mk("work-create refused: not the controller nor the first creator", nworld(rules), w1(), P, wc(o), t), rules).0);
    let mut o = work_body(ZERO32);
    o.creators = vec![P, [0x66; 32]];
    v.push(run(&mk("work-create refused: creator does not exist", nworld(rules), w1(), P, wc(o), t), rules).0);
    let mut o = work_body(ZERO32);
    o.primary_split[0].recipient = address_word(&w("w5").address());
    v.push(run(&mk("work-create refused: split address never signed", nworld(rules), w1(), P, wc(o), t), rules).0);
    let mut o = work_body(ZERO32);
    o.re_edition_of = [0x77; 32];
    v.push(run(&mk("work-create refused: unknown re-edition", nworld(rules), w1(), P, wc(o), t), rules).0);
    v.push(run(&mk("work-create refused: re-edition of a draft", with_work.copy_full(), w1(), P, wc(re), t), rules).0);
    let bad_wc: Vec<(&str, Box<dyn Fn(&mut WorkCreate)>)> = vec![
        ("has controller 2", Box::new(|o| o.has_controller = 2)),
        ("no creators", Box::new(|o| o.creators = vec![])),
        ("zero creator", Box::new(|o| o.creators = vec![P, ZERO32])),
        ("duplicate creator", Box::new(|o| o.creators = vec![P, P])),
        ("zero content root", Box::new(|o| o.content_root = ZERO32)),
        ("zero manifest", Box::new(|o| o.manifest_hash = ZERO32)),
        ("not a cid", Box::new(|o| o.content_cid = vec![1, 2, 3])),
        ("storage grade 3", Box::new(|o| o.storage_grade = 3)),
        ("mutability 2", Box::new(|o| o.mutability = 2)),
        ("mutability 3 without EDIT", Box::new(|o| o.mutability = 3)),
        ("tier 4", Box::new(|o| o.conservation_tier = 4)),
        ("tier 1 standalone", Box::new(|o| o.conservation_tier = 1)),
        ("tier 0 standalone", Box::new(|o| o.conservation_tier = 0)),
        ("storage waiver", Box::new(|o| o.floor = 1 << 15)),
        ("floor unknown bit", Box::new(|o| o.floor = 1 << 4)),
        ("floor item both", Box::new(|o| o.floor = 0b11)),
        ("rights basis 0", Box::new(|o| o.rights.basis = 0)),
        ("rights basis 7", Box::new(|o| o.rights.basis = 7)),
        ("rights window", Box::new(|o| { o.rights.from_ms = 10; o.rights.to_ms = 10; })),
        ("rights widen without LICENSE", Box::new(|o| o.rights.widen_mask = 1)),
        ("power 0", Box::new(|o| o.powers.insert(0, PowerTerm { power: 0, holder: 1, rule: 1 }))),
        ("power ADD_WORK", Box::new(|o| o.powers.push(PowerTerm { power: 3, holder: 1, rule: 1 }))),
        ("power not open", Box::new(|o| o.powers.push(PowerTerm { power: 6, holder: 1, rule: 1 }))),
        ("power EDIT", Box::new(|o| o.powers.push(PowerTerm { power: 4, holder: 1, rule: 1 }))),
        ("power holder 3", Box::new(|o| o.powers.push(PowerTerm { power: 5, holder: 3, rule: 0 }))),
        ("creator power with rule NONE", Box::new(|o| o.powers.push(PowerTerm { power: 5, holder: 1, rule: 0 }))),
        ("controller power without a controller", Box::new(|o| o.powers.push(PowerTerm { power: 5, holder: 2, rule: 0 }))),
        ("no MINT power", Box::new(|o| o.powers = vec![PowerTerm { power: 2, holder: 1, rule: 1 }])),
        ("delay 31", Box::new(|o| o.delay_days = 31)),
        ("no primary split", Box::new(|o| o.primary_split = vec![])),
        ("split kind 1", Box::new(|o| o.primary_split[0].recipient_kind = 1)),
        ("split zero bps", Box::new(|o| o.primary_split[0].bps = 0)),
        ("split sum", Box::new(|o| o.resale_split[0].bps = 9_999)),
        ("split not an address word", Box::new(|o| o.resale_split[0].recipient = [0x44; 32])),
        ("no export 2", Box::new(|o| o.no_export = 2)),
    ];
    for (n, f) in bad_wc {
        let mut o = work_body(ZERO32);
        f(&mut o);
        v.push(run(&mk(&format!("work-create refused: {n}"), nworld(rules), w1(), P, wc(o), t), rules).0);
    }
    // classes
    let ca = |o: ClassAdd| Op::ClassAdd(Box::new(o));
    let (j, with_class) = run(&mk("class-add to a draft", with_work.copy_full(), w1(), P, ca(class_body(work)), t), rules);
    v.push(j);
    let mut orig = class_body(work);
    orig.role = 1;
    orig.cap = 1;
    orig.numbering = 2;
    let (j, with_orig) = run(&mk("class-add an ORIGINAL", with_work.copy_full(), w1(), P, ca(orig.clone()), t), rules);
    v.push(j);
    v.push(run(&mk("class-add refused: a second ORIGINAL", with_orig.copy_full(), w1(), P, ca(orig.clone()), t), rules).0);
    let mut nr = class_body(work);
    nr.resale = ResaleTerms { base: 0, rate_bps: 0, price_rate_bps: 0, min_per_sale: 0, max_per_sale: 0, term_end_ms: 0 };
    nr.numbering = 2;
    nr.per_mint_max = 0;
    v.push(run(&mk("class-add numbered, no resale terms", with_work.copy_full(), w1(), P, ca(nr), t), rules).0);
    v.push(run(&mk("class-add to a draft in a collection", with_cwork.copy_full(), w1(), P, ca(class_body(cwork)), t), rules).0);
    v.push(run(&mk("class-add refused: unknown work", with_work.copy_full(), w1(), P, ca(class_body([0x88; 32])), t), rules).0);
    v.push(run(&mk("class-add refused: not the maker of the draft", with_work.copy_full(), w("w3"), Q, ca(class_body(work)), t), rules).0);
    v.push(run(&mk("class-add refused: the draft has expired", with_work.copy_full(), w1(), P, ca(class_body(work)), t + 31 * day), rules).0);
    // sixteen classes, then a seventeenth
    let mut full = with_work.copy_full();
    for _ in 0..16 {
        let (_, s2) = run(&mk("class-add (filling)", full.copy_full(), w1(), P, ca(class_body(work)), t), rules);
        full = s2;
    }
    v.push(run(&mk("class-add refused: the class limit", full, w1(), P, ca(class_body(work)), t), rules).0);
    let bad_ca: Vec<(&str, Box<dyn Fn(&mut ClassAdd)>)> = vec![
        ("zero work", Box::new(|o| o.work_id = ZERO32)),
        ("role 0", Box::new(|o| o.role = 0)),
        ("role 9", Box::new(|o| o.role = 9)),
        ("variation 3", Box::new(|o| o.variation = 3)),
        ("supply WINDOW", Box::new(|o| o.supply_rule = 2)),
        ("supply 5", Box::new(|o| o.supply_rule = 5)),
        ("cap past 2^63", Box::new(|o| o.cap = 1 << 63)),
        ("cap zero", Box::new(|o| o.cap = 0)),
        ("window on FIXED", Box::new(|o| { o.start_ms = 5; o.end_ms = 9; })),
        ("window end only", Box::new(|o| o.end_ms = 9)),
        ("window too long", Box::new(|o| { o.start_ms = 1; o.end_ms = 1 + 400 * 86_400_000; })),
        ("decision id on FIXED", Box::new(|o| o.decision_id = [1; 32])),
        ("units per award", Box::new(|o| o.units_per_award = 1)),
        ("numbering 3", Box::new(|o| o.numbering = 3)),
        ("binding IDENTITY", Box::new(|o| o.binding = 2)),
        ("sale handler", Box::new(|o| o.sale_handler = 1)),
        ("price", Box::new(|o| o.price = 5)),
        ("gift rule 2", Box::new(|o| o.gift_rule = 2)),
        ("gift fee", Box::new(|o| o.gift_fee = 1)),
        ("sale floor", Box::new(|o| o.sale_floor = 1)),
        ("resale base 3", Box::new(|o| o.resale.base = 3)),
        ("resale rate too high", Box::new(|o| o.resale.rate_bps = 10_001)),
        ("resale none with a rate", Box::new(|o| { o.resale.base = 0; })),
        ("resale PRICE with a price rate", Box::new(|o| o.resale.price_rate_bps = 1)),
        ("resale GAIN without a rate", Box::new(|o| { o.resale.base = 2; o.resale.rate_bps = 0; })),
        ("resale min above max", Box::new(|o| { o.resale.min_per_sale = 9; o.resale.max_per_sale = 3; })),
        ("per mint max", Box::new(|o| o.per_mint_max = 3)),
        ("ORIGINAL with cap 2", Box::new(|o| { o.role = 1; o.cap = 2; o.numbering = 2; })),
        ("ORIGINAL pooled", Box::new(|o| { o.role = 1; o.cap = 1; })),
        ("OPEN role on FIXED", Box::new(|o| o.role = 8)),
        ("units per award numbered over 16", Box::new(|o| { o.numbering = 2; o.units_per_award = 17; })),
    ];
    for (n, f) in bad_ca {
        let mut o = class_body(work);
        f(&mut o);
        v.push(run(&mk(&format!("class-add refused: {n}"), with_work.copy_full(), w1(), P, ca(o), t), rules).0);
    }
    // accepts
    let acc = |w: B32, cls: u8, floor: u16, accept: u8| Op::CreatorAccept(CreatorAccept { work_id: w, manifest_hash: [0x32; 32], class_count: cls, floor, accept });
    let fl = 1u16 << 4 | 1 << 8;
    let (j, opened) = run(&mk("creator-accept opens a standalone work", with_class.copy_full(), w1(), P, acc(work, 1, fl, 1), t), rules);
    v.push(j);
    v.push(run(&mk("creator-accept opens a work in a collection", { let (_, s) = run(&mk("class-add", with_cwork.copy_full(), w1(), P, ca(class_body(cwork)), t), rules); s }, w1(), P, acc(cwork, 1, fl, 1), t), rules).0);
    // two creators: the first accepts, then the second opens it
    let (_, two_class) = run(&mk("class-add (two creators)", with_two.copy_full(), w1(), P, ca(class_body(two_id)), t), rules);
    let (j, half) = run(&mk("creator-accept first of two creators", two_class.copy_full(), w1(), P, acc(two_id, 1, fl, 1), t), rules);
    v.push(j);
    v.push(run(&mk("creator-accept refused: again", half.copy_full(), w1(), P, acc(two_id, 1, fl, 1), t), rules).0);
    v.push(run(&mk("creator-accept second creator opens", half.copy_full(), w("w3"), Q, acc(two_id, 1, fl, 1), t + 1_000), rules).0);
    // refusals
    v.push(run(&mk("creator-accept refused: unknown work", with_class.copy_full(), w1(), P, acc([0x99; 32], 1, fl, 1), t), rules).0);
    v.push(run(&mk("creator-accept refused: the work is open", opened.copy_full(), w1(), P, acc(work, 1, fl, 1), t), rules).0);
    v.push(run(&mk("creator-accept refused: not a creator", with_class.copy_full(), w("w3"), Q, acc(work, 1, fl, 1), t), rules).0);
    v.push(run(&mk("creator-accept refused: the draft has expired", with_class.copy_full(), w1(), P, acc(work, 1, fl, 1), t + 31 * day), rules).0);
    v.push(run(&mk("creator-accept refused: stale manifest", with_class.copy_full(), w1(), P, Op::CreatorAccept(CreatorAccept { work_id: work, manifest_hash: [0x33; 32], class_count: 1, floor: fl, accept: 1 }), t), rules).0);
    v.push(run(&mk("creator-accept refused: stale class count", with_class.copy_full(), w1(), P, acc(work, 2, fl, 1), t), rules).0);
    v.push(run(&mk("creator-accept refused: stale floor", with_class.copy_full(), w1(), P, acc(work, 1, fl | 1, 1), t), rules).0);
    // refuse
    v.push(run(&mk("creator-accept: the creator refuses a draft with a class", with_class.copy_full(), w1(), P, acc(work, 1, fl, 0), t), rules).0);
    v.push(run(&mk("creator-accept: the creator refuses a draft with no class", with_work.copy_full(), w1(), P, acc(work, 1, fl, 0), t), rules).0);
    v.push(run(&mk("creator-accept refusal refused: a stranger before the end", with_class.copy_full(), w("w3"), Q, acc(work, 1, fl, 0), t), rules).0);
    v.push(run(&mk("creator-accept: a stranger refuses an expired draft", with_class.copy_full(), w("w3"), Q, acc(work, 1, fl, 0), t + 31 * day), rules).0);
    v.push(run(&mk("creator-accept: the maker (not a creator) refuses", with_two.copy_full(), w1(), P, acc(two_id, 1, fl, 0), t), rules).0);
    // a collection whose controller is not the work's maker: collection by P, work by Q is refused at create; a re-edition of an open work
    let mut re2 = work_body(ZERO32);
    re2.re_edition_of = work;
    v.push(run(&mk("work-create a re-edition of an open work", opened.copy_full(), w1(), P, wc(re2.clone()), t + 5), rules).0);
    re2.content_root = [0x40; 32];
    v.push(run(&mk("work-create refused: re-edition of other content", opened.copy_full(), w1(), P, wc(re2), t + 5), rules).0);
    v
}


// ------------------------------------------------------------------------------------------------ 0x1408 / 0x1409 / 0x140a / 0x1413 the 6529 NFT unit ops (rules 12..18)
use chain_tx::nft_ops::{MintEntry, NftBurn, NftMint, NftTransfer, ReceiptAccept};

/// `nworld` plus funds for `w4`, `w5` and `w6` (a credit writes no Receivable: `w5` and `w6` have never signed, `w4` has).
fn uworld(rules: &Rules) -> State {
    let mut s = nworld(rules);
    let cur = Params::new(rules.clone()).currency_asset;
    for x in [w("w4"), w("w5"), w("w6")] { money::credit_unbound(&mut s, &x.address(), &cur, 100 * ONE, 1).unwrap(); }
    s
}
fn entry(who: &str, q: u64) -> MintEntry { MintEntry { recipient_kind: 2, recipient: address_word(&w(who).address()), quantity: q } }
fn mint_body(work: B32, class: u8, mints: Vec<MintEntry>) -> NftMint { NftMint { work_id: work, class_index: class, mints, pay: 0, result_time: 0, award_index: 0 } }
fn cases_units(rv: u32, rules: &Rules) -> Vec<Value> {
    let mut v = vec![];
    let day = 86_400_000u64;
    let mk = |name: &str, state: State, signer: Wallet, principal: B32, op: Op, at: u64| Case { name: format!("{name} (rule {rv})"), rule: rv, state, signer, principal, op, at };
    let t = T0 + 1_000;
    let (w1, w2) = (|| w("w1"), || w("w2"));
    let fl = 1u16 << 4 | 1 << 8;
    let wc = |o: WorkCreate| Op::WorkCreate(Box::new(o));
    let ca = |o: ClassAdd| Op::ClassAdd(Box::new(o));
    let acc = |wk: B32, cls: u8| Op::CreatorAccept(CreatorAccept { work_id: wk, manifest_hash: [0x32; 32], class_count: cls, floor: fl, accept: 1 });
    let mint = |o: NftMint| Op::NftMint(o);
    let xfer = |wk: B32, ci: u8, serial: u64, q: u64, to: &str| Op::NftTransfer(NftTransfer { work_id: wk, class_index: ci, serial, quantity: q, recipient_kind: 2, recipient: address_word(&w(to).address()), as_receipt: 0, fee: 0 });
    let burn = |wk: B32, ci: u8, serial: u64, q: u64| Op::NftBurn(NftBurn { work_id: wk, class_index: ci, serial, quantity: q });
    // an open work with a pooled class 1, a numbered class 2 and an ORIGINAL class 3 (state `base`), standalone and in a collection
    let build = |coll: B32, creators: Vec<B32>, base_state: State| -> (State, B32) {
        let mut wb = work_body(coll);
        wb.creators = creators;
        let (_, s1) = run(&mk("units: work", base_state, w1(), P, wc(wb), t), rules);
        let wk = first_id(&s1, 0x1703);
        let mut s = s1;
        let mut c2 = class_body(wk);
        c2.numbering = 2;
        let mut c3 = class_body(wk);
        c3.role = 1; c3.cap = 1; c3.numbering = 2;
        for c in [class_body(wk), c2, c3] { s = run(&mk("units: class", s, w1(), P, ca(c), t), rules).1; }
        let s = run(&mk("units: accept", s, w1(), P, acc(wk, 3), t), rules).1;
        (s, wk)
    };
    let (base, wk) = build(ZERO32, vec![P], uworld(rules));
    let (_, with_coll) = run(&mk("units: collection", uworld(rules), w1(), P, Op::CollectionCreate(CollectionCreate { conservation_tier: 3, delay_days: 5, bans: Bans(vec![]), metadata_cid: vec![] }), t), rules);
    let coll = first_id(&with_coll, 0x1702);
    let (cbase, cwk) = build(coll, vec![P], with_coll.copy_full());
    let t2 = t + 1_000;
    // ---- mints
    let (j, m_pool) = run(&mk("mint pooled to a wallet that has signed", base.copy_full(), w1(), P, mint(mint_body(wk, 1, vec![entry("w4", 5)])), t2), rules);
    v.push(j);
    let (j, m_pool_r) = run(&mk("mint pooled to a wallet that never signed (a receipt)", base.copy_full(), w1(), P, mint(mint_body(wk, 1, vec![entry("w5", 5)])), t2), rules);
    v.push(j);
    v.push(run(&mk("mint pooled to the creator's own wallet (primary mark)", base.copy_full(), w1(), P, mint(mint_body(wk, 1, vec![entry("w2", 3)])), t2), rules).0);
    v.push(run(&mk("mint pooled to two entries, one signed one not", base.copy_full(), w1(), P, mint(mint_body(wk, 1, vec![entry("w4", 2), entry("w5", 3)])), t2), rules).0);
    v.push(run(&mk("mint pooled twice to one new wallet in one tx", base.copy_full(), w1(), P, mint(mint_body(wk, 1, vec![entry("w5", 2), entry("w5", 3)])), t2), rules).0);
    v.push(run(&mk("mint pooled to a signed wallet that already holds", m_pool.copy_full(), w1(), P, mint(mint_body(wk, 1, vec![entry("w4", 4)])), t2 + 5_000), rules).0);
    v.push(run(&mk("mint pooled in a collection", cbase.copy_full(), w1(), P, mint(mint_body(cwk, 1, vec![entry("w4", 5), entry("w5", 1)])), t2), rules).0);
    let (j, m_num) = run(&mk("mint numbered to a wallet that has signed", base.copy_full(), w1(), P, mint(mint_body(wk, 2, vec![entry("w4", 3)])), t2), rules);
    v.push(j);
    let (j, m_num_r) = run(&mk("mint numbered by receipt", base.copy_full(), w1(), P, mint(mint_body(wk, 2, vec![entry("w5", 2), entry("w4", 1)])), t2), rules);
    v.push(j);
    v.push(run(&mk("mint numbered to the creator's wallet", base.copy_full(), w1(), P, mint(mint_body(wk, 2, vec![entry("w2", 2)])), t2), rules).0);
    v.push(run(&mk("mint numbered in a collection", cbase.copy_full(), w1(), P, mint(mint_body(cwk, 2, vec![entry("w4", 2), entry("w6", 1)])), t2), rules).0);
    let (j, m_orig) = run(&mk("mint the ORIGINAL (first mint seals)", base.copy_full(), w1(), P, mint(mint_body(wk, 3, vec![entry("w4", 1)])), t2), rules);
    v.push(j);
    v.push(run(&mk("mint the ORIGINAL by receipt", base.copy_full(), w1(), P, mint(mint_body(wk, 3, vec![entry("w5", 1)])), t2), rules).0);
    v.push(run(&mk("mint refused: the ORIGINAL again (cap 1)", m_orig.copy_full(), w1(), P, mint(mint_body(wk, 3, vec![entry("w4", 1)])), t2 + 5_000), rules).0);
    // a re-edition of the sealed content: a second work with the same content root has its first ORIGINAL mint refused by the seal
    let mut again = work_body(ZERO32);
    again.creators = vec![P];
    let (_, s_again) = run(&mk("units: second work, same content", m_orig.copy_full(), w1(), P, wc(again), t2 + 1_000), rules);
    let wk2 = { let mut ids = vec![]; for (k, _) in rows(&s_again) { if k.len() == 34 && k[..2] == 0x1703u16.to_be_bytes() { ids.push(<B32>::try_from(&k[2..]).unwrap()); } } ids.into_iter().find(|i| *i != wk).unwrap() };
    let mut o2 = class_body(wk2);
    o2.role = 1; o2.cap = 1; o2.numbering = 2;
    let (_, s_again) = run(&mk("units: its class", s_again, w1(), P, ca(o2), t2 + 1_000), rules);
    let (_, s_again) = run(&mk("units: its accept", s_again, w1(), P, acc(wk2, 1), t2 + 1_000), rules);
    v.push(run(&mk("mint refused: the content's ORIGINAL is sealed already", s_again, w1(), P, mint(mint_body(wk2, 1, vec![entry("w4", 1)])), t2 + 2_000), rules).0);
    // refusals
    v.push(run(&mk("mint refused: unknown work", base.copy_full(), w1(), P, mint(mint_body([0x91; 32], 1, vec![entry("w4", 1)])), t2), rules).0);
    v.push(run(&mk("mint refused: unknown class", base.copy_full(), w1(), P, mint(mint_body(wk, 9, vec![entry("w4", 1)])), t2), rules).0);
    let (_, draft_world) = run(&mk("units: a draft", uworld(rules), w1(), P, wc(work_body(ZERO32)), t), rules);
    let dwk = first_id(&draft_world, 0x1703);
    v.push(run(&mk("mint refused: the work is a draft", draft_world.copy_full(), w1(), P, mint(mint_body(dwk, 1, vec![entry("w4", 1)])), t2), rules).0);
    v.push(run(&mk("mint refused: not the creator holding MINT", base.copy_full(), w("w3"), Q, mint(mint_body(wk, 1, vec![entry("w4", 1)])), t2), rules).0);
    let mut o = mint_body(wk, 1, vec![entry("w4", 1)]);
    o.pay = 5;
    v.push(run(&mk("mint refused: pay not 0", base.copy_full(), w1(), P, mint(o), t2), rules).0);
    let mut o = mint_body(wk, 1, vec![entry("w4", 1)]);
    o.result_time = 5;
    v.push(run(&mk("mint refused: an award named on a FIXED class", base.copy_full(), w1(), P, mint(o), t2), rules).0);
    v.push(run(&mk("mint refused: over the cap", base.copy_full(), w1(), P, mint(mint_body(wk, 1, vec![entry("w4", 60), entry("w5", 41)])), t2), rules).0);
    v.push(run(&mk("mint at the cap", base.copy_full(), w1(), P, mint(mint_body(wk, 1, vec![entry("w4", 60), entry("w5", 40)])), t2), rules).0);
    v.push(run(&mk("mint refused: numbered over 16 units", base.copy_full(), w1(), P, mint(mint_body(wk, 2, vec![entry("w4", 9), entry("w5", 8)])), t2), rules).0);
    v.push(run(&mk("mint numbered 16 units to one signed wallet", base.copy_full(), w1(), P, mint(mint_body(wk, 2, vec![entry("w4", 16)])), t2), rules).0);
    let bad_mint: Vec<(&str, Box<dyn Fn(&mut NftMint)>)> = vec![
        ("zero work", Box::new(|o| o.work_id = ZERO32)),
        ("class 0", Box::new(|o| o.class_index = 0)),
        ("no entries", Box::new(|o| o.mints = vec![])),
        ("recipient kind 1", Box::new(|o| o.mints[0].recipient_kind = 1)),
        ("zero recipient", Box::new(|o| o.mints[0].recipient = ZERO32)),
        ("not an address word", Box::new(|o| o.mints[0].recipient = [0x44; 32])),
        ("quantity 0", Box::new(|o| o.mints[0].quantity = 0)),
        ("quantity 2^63", Box::new(|o| o.mints[0].quantity = 1 << 63)),
        ("pay over the maximum", Box::new(|o| o.pay = u128::MAX)),
    ];
    for (n, f) in bad_mint {
        let mut o = mint_body(wk, 1, vec![entry("w4", 1)]);
        f(&mut o);
        v.push(run(&mk(&format!("mint refused: {n}"), base.copy_full(), w1(), P, mint(o), t2), rules).0);
    }
    // ---- transfers (from w4, which holds pooled 5 / numbered serials 1..3 after the mints above)
    let both = {
        let (_, a) = run(&mk("units: pooled", base.copy_full(), w1(), P, mint(mint_body(wk, 1, vec![entry("w4", 5), entry("w2", 2)])), t2), rules);
        run(&mk("units: numbered", a, w1(), P, mint(mint_body(wk, 2, vec![entry("w4", 3)])), t2), rules).1
    };
    let t3 = t2 + 10_000;
    v.push(run(&mk("transfer pooled to a wallet that has signed", both.copy_full(), w("w4"), ZERO32, xfer(wk, 1, 0, 2, "w1"), t3), rules).0);
    v.push(run(&mk("transfer pooled to a wallet that never signed (a receipt)", both.copy_full(), w("w4"), ZERO32, xfer(wk, 1, 0, 2, "w5"), t3), rules).0);
    v.push(run(&mk("transfer all pooled units", both.copy_full(), w("w4"), ZERO32, xfer(wk, 1, 0, 5, "w1"), t3), rules).0);
    v.push(run(&mk("transfer pooled from the creator's wallet (primary units leave)", both.copy_full(), w2(), ZERO32, xfer(wk, 1, 0, 2, "w4"), t3), rules).0);
    v.push(run(&mk("transfer pooled to a creator's wallet", both.copy_full(), w("w4"), ZERO32, xfer(wk, 1, 0, 2, "w2"), t3), rules).0);
    v.push(run(&mk("transfer numbered to a wallet that has signed", both.copy_full(), w("w4"), ZERO32, xfer(wk, 2, 2, 1, "w1"), t3), rules).0);
    v.push(run(&mk("transfer numbered by receipt", both.copy_full(), w("w4"), ZERO32, xfer(wk, 2, 2, 1, "w5"), t3), rules).0);
    v.push(run(&mk("transfer refused: to oneself", both.copy_full(), w("w4"), ZERO32, xfer(wk, 1, 0, 2, "w4"), t3), rules).0);
    v.push(run(&mk("transfer refused: more than held", both.copy_full(), w("w4"), ZERO32, xfer(wk, 1, 0, 6, "w1"), t3), rules).0);
    v.push(run(&mk("transfer refused: nothing held", both.copy_full(), w("w6"), ZERO32, xfer(wk, 1, 0, 1, "w1"), t3), rules).0);
    v.push(run(&mk("transfer refused: a serial of a pooled class", both.copy_full(), w("w4"), ZERO32, xfer(wk, 1, 1, 1, "w1"), t3), rules).0);
    v.push(run(&mk("transfer refused: no serial for a numbered class", both.copy_full(), w("w4"), ZERO32, xfer(wk, 2, 0, 1, "w1"), t3), rules).0);
    v.push(run(&mk("transfer refused: unknown serial", both.copy_full(), w("w4"), ZERO32, xfer(wk, 2, 9, 1, "w1"), t3), rules).0);
    v.push(run(&mk("transfer refused: a serial the signer does not hold", both.copy_full(), w("w2"), ZERO32, xfer(wk, 2, 1, 1, "w1"), t3), rules).0);
    v.push(run(&mk("transfer refused: unknown work", both.copy_full(), w("w4"), ZERO32, xfer([0x92; 32], 1, 0, 1, "w1"), t3), rules).0);
    v.push(run(&mk("transfer refused: unknown class", both.copy_full(), w("w4"), ZERO32, xfer(wk, 7, 0, 1, "w1"), t3), rules).0);
    let mut o = NftTransfer { work_id: wk, class_index: 1, serial: 0, quantity: 1, recipient_kind: 2, recipient: address_word(&w("w1").address()), as_receipt: 0, fee: 1 };
    v.push(run(&mk("transfer refused: a fee on a FREE gift rule", both.copy_full(), w("w4"), ZERO32, Op::NftTransfer(o.clone()), t3), rules).0);
    let bad_x: Vec<(&str, Box<dyn Fn(&mut NftTransfer)>)> = vec![
        ("zero work", Box::new(|o| o.work_id = ZERO32)),
        ("class 0", Box::new(|o| o.class_index = 0)),
        ("quantity 0", Box::new(|o| o.quantity = 0)),
        ("quantity 2^63", Box::new(|o| o.quantity = 1 << 63)),
        ("a serial with quantity 2", Box::new(|o| { o.serial = 1; o.quantity = 2; })),
        ("recipient kind 1", Box::new(|o| o.recipient_kind = 1)),
        ("zero recipient", Box::new(|o| o.recipient = ZERO32)),
        ("not an address word", Box::new(|o| o.recipient = [0x44; 32])),
        ("as receipt", Box::new(|o| o.as_receipt = 1)),
        ("fee over the maximum", Box::new(|o| o.fee = u128::MAX)),
    ];
    o.fee = 0;
    for (n, f) in bad_x {
        let mut x = o.clone();
        f(&mut x);
        v.push(run(&mk(&format!("transfer refused: {n}"), both.copy_full(), w("w4"), ZERO32, Op::NftTransfer(x), t3), rules).0);
    }
    // ---- burns
    v.push(run(&mk("burn pooled", both.copy_full(), w("w4"), ZERO32, burn(wk, 1, 0, 2), t3), rules).0);
    v.push(run(&mk("burn all pooled", both.copy_full(), w("w4"), ZERO32, burn(wk, 1, 0, 5), t3), rules).0);
    v.push(run(&mk("burn pooled from the creator's wallet (primary units)", both.copy_full(), w2(), ZERO32, burn(wk, 1, 0, 2), t3), rules).0);
    v.push(run(&mk("burn numbered", both.copy_full(), w("w4"), ZERO32, burn(wk, 2, 3, 1), t3), rules).0);
    v.push(run(&mk("burn refused: more than held", both.copy_full(), w("w4"), ZERO32, burn(wk, 1, 0, 6), t3), rules).0);
    v.push(run(&mk("burn refused: nothing held", both.copy_full(), w("w6"), ZERO32, burn(wk, 1, 0, 1), t3), rules).0);
    v.push(run(&mk("burn refused: another wallet's serial", both.copy_full(), w2(), ZERO32, burn(wk, 2, 1, 1), t3), rules).0);
    v.push(run(&mk("burn refused: unknown serial", both.copy_full(), w("w4"), ZERO32, burn(wk, 2, 8, 1), t3), rules).0);
    v.push(run(&mk("burn refused: a serial of a pooled class", both.copy_full(), w("w4"), ZERO32, burn(wk, 1, 1, 1), t3), rules).0);
    v.push(run(&mk("burn refused: unknown class", both.copy_full(), w("w4"), ZERO32, burn(wk, 5, 0, 1), t3), rules).0);
    v.push(run(&mk("burn refused: zero work", both.copy_full(), w("w4"), ZERO32, burn(ZERO32, 1, 0, 1), t3), rules).0);
    v.push(run(&mk("burn refused: quantity 0", both.copy_full(), w("w4"), ZERO32, burn(wk, 1, 0, 0), t3), rules).0);
    // ---- receipts: the accept of what the mints and transfers above opened
    let rid = |s: &State| first_id(s, 0x1713);
    let r_pool = rid(&m_pool_r);
    v.push(run(&mk("receipt-accept a pooled mint receipt", m_pool_r.copy_full(), w("w5"), ZERO32, Op::ReceiptAccept(ReceiptAccept { receipt_id: r_pool, fee: 0 }), t3), rules).0);
    let r_num = rid(&m_num_r);
    v.push(run(&mk("receipt-accept a numbered mint receipt", m_num_r.copy_full(), w("w5"), ZERO32, Op::ReceiptAccept(ReceiptAccept { receipt_id: r_num, fee: 0 }), t3), rules).0);
    v.push(run(&mk("receipt-accept refused: another wallet", m_pool_r.copy_full(), w("w6"), ZERO32, Op::ReceiptAccept(ReceiptAccept { receipt_id: r_pool, fee: 0 }), t3), rules).0);
    v.push(run(&mk("receipt-accept refused: expired", m_pool_r.copy_full(), w("w5"), ZERO32, Op::ReceiptAccept(ReceiptAccept { receipt_id: r_pool, fee: 0 }), t2 + 31 * day), rules).0);
    v.push(run(&mk("receipt-accept refused: unknown receipt", m_pool_r.copy_full(), w("w5"), ZERO32, Op::ReceiptAccept(ReceiptAccept { receipt_id: [0x93; 32], fee: 0 }), t3), rules).0);
    v.push(run(&mk("receipt-accept refused: a fee", m_pool_r.copy_full(), w("w5"), ZERO32, Op::ReceiptAccept(ReceiptAccept { receipt_id: r_pool, fee: 1 }), t3), rules).0);
    v.push(run(&mk("receipt-accept refused: zero id", m_pool_r.copy_full(), w("w5"), ZERO32, Op::ReceiptAccept(ReceiptAccept { receipt_id: ZERO32, fee: 0 }), t3), rules).0);
    // a transfer receipt, pooled and numbered, then taken
    let (_, x_pool) = run(&mk("units: transfer by receipt", both.copy_full(), w("w4"), ZERO32, xfer(wk, 1, 0, 2, "w5"), t3), rules);
    v.push(run(&mk("receipt-accept a pooled transfer receipt", x_pool.copy_full(), w("w5"), ZERO32, Op::ReceiptAccept(ReceiptAccept { receipt_id: rid(&x_pool), fee: 0 }), t3 + 1_000), rules).0);
    let (_, x_num) = run(&mk("units: numbered transfer by receipt", both.copy_full(), w("w4"), ZERO32, xfer(wk, 2, 2, 1, "w5"), t3), rules);
    v.push(run(&mk("receipt-accept a numbered transfer receipt", x_num.copy_full(), w("w5"), ZERO32, Op::ReceiptAccept(ReceiptAccept { receipt_id: rid(&x_num), fee: 0 }), t3 + 1_000), rules).0);
    // receipts that fill a recipient's bound: 64 numbered units to one never-signed wallet in 4 mints, then a 65th
    let mut full = base.copy_full();
    let mut cl = class_body(wk);
    cl.numbering = 2;
    let _ = &mut cl;
    let mut cur = full.copy_full();
    for i in 0..4u64 { cur = run(&mk("units: fill receipts", cur, w1(), P, mint(mint_body(wk, 2, vec![entry("w5", 16)])), t2 + i), rules).1; }
    full = cur;
    v.push(run(&mk("mint refused: the recipient's receipt bound (65th)", full.copy_full(), w1(), P, mint(mint_body(wk, 2, vec![entry("w5", 1)])), t2 + 9), rules).0);
    let _ = (m_num, m_orig, m_pool);
    v
}

// ------------------------------------------------------------------------------------------------ 0x1001 / 0x1002 the model list (rule 12+)
use chain_tx::ai_models::{ModelRegister, ModelWithdraw};

fn model_body(root: u8) -> ModelRegister {
    let mut manifest = vec![0x01, 0x55, 0x12, 0x20];
    manifest.extend([6u8; 32]);
    ModelRegister {
        kind: 1, inputs: 1, outputs: 1, files_cid: [&[0x01u8, 0x70, 0x12, 0x20][..], &[5u8; 32]].concat(), cid_profile: 2, files_root: [root; 32], total_bytes: 1_000, license_id: 1, license_class: 1, conditions: 1, engines: 1,
        manifest_cid: manifest, manifest_sha256: [6; 32], base_model_id: ZERO32, relation: 0, audit_ref: vec![],
    }
}
fn cases_models(rv: u32, rules: &Rules) -> Vec<Value> {
    let mut v = vec![];
    let mk = |name: &str, state: State, signer: Wallet, op: Op| Case { name: format!("{name} (rule {rv})"), rule: rv, state, signer, principal: ZERO32, op, at: T0 + 1_000 };
    let w3 = || w("w3");
    let reg = |o: ModelRegister| Op::ModelRegister(Box::new(o));
    let (j, regd) = run(&mk("model-register", world(rules), w3(), reg(model_body(9))), rules);
    v.push(j);
    let id = first_id(&regd, 0x1201);
    v.push(run(&mk("model-register by another wallet", regd.copy_full(), w("w1"), reg(model_body(9))), rules).0);
    v.push(run(&mk("model-register again (already listed)", regd.copy_full(), w3(), reg(model_body(9))), rules).0);
    v.push(run(&mk("model-register a second model", regd.copy_full(), w3(), reg(model_body(8))), rules).0);
    let mut based = model_body(7);
    based.base_model_id = id;
    based.relation = 1;
    v.push(run(&mk("model-register with a base", regd.copy_full(), w3(), reg(based.clone())), rules).0);
    v.push(run(&mk("model-register refused: unknown base", world(rules), w3(), reg(based.clone())), rules).0);
    // upstream entry: no files, engines bit 7, class CLOSED
    let mut up = model_body(0);
    up.files_cid = vec![];
    up.cid_profile = 0;
    up.files_root = ZERO32;
    up.total_bytes = 0;
    up.engines = 1 << 7;
    up.license_class = 4;
    up.license_id = 0;
    v.push(run(&mk("model-register an upstream entry", world(rules), w3(), reg(up)), rules).0);
    let mut img = model_body(3);
    img.kind = 2;
    img.inputs = 0;
    img.outputs = 0;
    img.engines = 0;
    v.push(run(&mk("model-register an agent image", world(rules), w3(), reg(img)), rules).0);
    let bad: Vec<(&str, Box<dyn Fn(&mut ModelRegister)>)> = vec![
        ("kind 0", Box::new(|o| o.kind = 0)),
        ("kind 3", Box::new(|o| o.kind = 3)),
        ("inputs bit 4", Box::new(|o| o.inputs = 0x11)),
        ("inputs zero for a model", Box::new(|o| o.inputs = 0)),
        ("outputs bit 10", Box::new(|o| o.outputs = 0x401)),
        ("outputs zero for a model", Box::new(|o| o.outputs = 0)),
        ("files cid not a cid", Box::new(|o| o.files_cid = vec![1, 2, 3])),
        ("no files and not upstream", Box::new(|o| { o.files_cid = vec![]; o.cid_profile = 0; o.files_root = ZERO32; o.total_bytes = 0; })),
        ("cid profile 3", Box::new(|o| o.cid_profile = 3)),
        ("cid profile zero with files", Box::new(|o| o.cid_profile = 0)),
        ("files root zero", Box::new(|o| o.files_root = ZERO32)),
        ("total bytes zero", Box::new(|o| o.total_bytes = 0)),
        ("license 6", Box::new(|o| o.license_id = 6)),
        ("license class 0", Box::new(|o| o.license_class = 0)),
        ("license class 5", Box::new(|o| o.license_class = 5)),
        ("class CLOSED without upstream", Box::new(|o| o.license_class = 4)),
        ("conditions bit 15", Box::new(|o| o.conditions = 0x8000)),
        ("conditions bit 1 for a permissive license", Box::new(|o| o.conditions = 2)),
        ("engines bit 9", Box::new(|o| o.engines = 0x200)),
        ("engines zero for a model", Box::new(|o| o.engines = 0)),
        ("manifest not a cid", Box::new(|o| o.manifest_cid = vec![1, 2, 3])),
        ("manifest not raw", Box::new(|o| o.manifest_cid[1] = 0x70)),
        ("manifest sha mismatch", Box::new(|o| o.manifest_sha256 = [7; 32])),
        ("relation 6", Box::new(|o| o.relation = 6)),
        ("relation without a base", Box::new(|o| o.relation = 1)),
        ("base without a relation", Box::new(|o| o.base_model_id = [1; 32])),
    ];
    for (n, f) in bad {
        let mut o = model_body(9);
        f(&mut o);
        v.push(run(&mk(&format!("model-register refused: {n}"), world(rules), w3(), reg(o)), rules).0);
    }
    let wd = |m: B32| Op::ModelWithdraw(ModelWithdraw { model_id: m });
    let (j, gone) = run(&mk("model-withdraw", regd.copy_full(), w3(), wd(id)), rules);
    v.push(j);
    v.push(run(&mk("model-withdraw refused: unknown", regd.copy_full(), w3(), wd([0x12; 32])), rules).0);
    v.push(run(&mk("model-withdraw refused: not the registrant", regd.copy_full(), w("w1"), wd(id)), rules).0);
    v.push(run(&mk("model-withdraw refused: withdrawn already", gone.copy_full(), w3(), wd(id)), rules).0);
    v.push(run(&mk("model-withdraw refused: zero id", regd.copy_full(), w3(), wd(ZERO32)), rules).0);
    v.push(run(&mk("model-register after a withdrawal (listed again, same number)", gone.copy_full(), w("w1"), reg(model_body(9))), rules).0);
    let mut based2 = model_body(7);
    based2.base_model_id = id;
    based2.relation = 1;
    v.push(run(&mk("model-register refused: base withdrawn", gone.copy_full(), w3(), reg(based2)), rules).0);
    v
}


// ------------------------------------------------------------------------------------------------ 0x801 PTDH_GRANT (rule 17+)
use chain_exec::ptdh::scan as pscan;
use chain_exec::tdh::{Lists, TdhLeaf};
use chain_exec::typed::{Category, Meta, PtdhOut, PtdhReduce, VoteScan};
use chain_tx::hash::keccak256;
use chain_tx::ptdh_ops::{GrantScope, PtdhGrant, PtdhGrantee};

/// Day lists give P's wallets 1,000 and 500 TDH (cap(P) = 1,500).
const PDAY: u32 = 100;
const QP: B32 = [0x7b; 32];
fn cat(n: u8) -> B32 { [0xc0 + n; 32] }
fn wv(n: u8) -> B32 { [0x50 + n; 32] }
fn dcn(n: u8) -> B32 { [0xd0 + n; 32] }
/// P with two wallets and TDH on day `PDAY`, the pTDH row active, a principal QP (grantee), categories, waves 1 and 2 OPEN, decisions 1 and 2 of wave 1, decision 3 of wave 2.
fn pworld(rules: &Rules) -> State {
    let mut s = world(rules);
    let mut held = HeldLists::new();
    let leaf = |x: &Wallet, tdh: u64| TdhLeaf { wallet: x.address(), cid: keccak256(&x.address()), identity_tdh: tdh, wallet_tdh: tdh, wallet_count: 1 };
    let mut leaves = vec![leaf(&w("w1"), 1_000), leaf(&w("w2"), 500)];
    leaves.sort_by_key(|l| l.wallet);
    let d = held.insert_lists(PDAY, Lists { leaves, ..Lists::default() }).unwrap();
    typed::put(&mut s, &keys::tdh_day(PDAY), &d.tdh_day()).unwrap();
    typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: PDAY }).unwrap();
    TDH.with(|t| *t.borrow_mut() = held);
    pscan::activate_row(&mut s).unwrap();
    typed::put(&mut s, &keys::principal(&QP), &Principal { kind: 1, status: 1, anchor: w("w3").address(), wallets: 0, ..Principal::default() }).unwrap();
    for n in [1u8, 2] { typed::put(&mut s, &keys::category(&cat(n)), &Category { name: format!("c{n}"), created_height: 1 }).unwrap(); }
    for n in [1u8, 2] { typed::put(&mut s, &keys::wave(&wv(n)), &Wave { status: chain_tx::wave_ops::wave::OPEN, ..Wave::default() }).unwrap(); }
    for (d, wave) in [(1u8, 1u8), (2, 1), (3, 2)] {
        let mut dc = Decision { wave_id: wv(wave), status: 2, ..Decision::default() };
        dc.config.credit_source = 1;
        typed::put(&mut s, &keys::decision(&dcn(d)), &dc).unwrap();
    }
    s
}
fn pscope(flags: u8, cats: &[u8], rep_waves: &[u8], waves: &[u8], decs: &[u8]) -> GrantScope {
    GrantScope { flags, categories: cats.iter().map(|n| cat(*n)).collect(), rep_waves: rep_waves.iter().map(|n| wv(*n)).collect(), waves: waves.iter().map(|n| wv(*n)).collect(), decisions: decs.iter().map(|n| dcn(*n)).collect() }
}
fn pgrant(sc: GrantScope, end: u32, gs: Vec<(u8, B32)>, am: Vec<u64>) -> Op {
    Op::PtdhGrant(Box::new(PtdhGrant { scope: sc, end_day: end, grantees: gs.into_iter().map(|(kind, id)| PtdhGrantee { kind, id }).collect(), amounts: am }))
}
fn cases_ptdh(rv: u32, rules: &Rules) -> Vec<Value> {
    use chain_tx::ptdh_ops::scope::{DECISIONS, NIC, REP, UNLIMITED, WAVE_REP};
    let mut v = vec![];
    let mk = |name: &str, state: State, op: Op| Case { name: format!("ptdh-grant {name} (rule {rv})"), rule: rv, state, signer: w("w1"), principal: P, op, at: T0 + 1_000 };
    let end = PDAY + 10;
    let q = || (1u8, QP);
    let a3 = || (2u8, address_word(&w("w3").address()));
    let a4 = || (2u8, address_word(&w("w4").address()));
    let ok: Vec<(&str, GrantScope, Vec<(u8, B32)>, Vec<u64>)> = vec![
        ("REP flag, a principal", pscope(REP, &[], &[], &[], &[]), vec![q()], vec![100]),
        ("REP, NIC and wave REP flags", pscope(REP | NIC | WAVE_REP, &[], &[], &[], &[]), vec![q()], vec![100]),
        ("two categories", pscope(0, &[1, 2], &[], &[], &[]), vec![q()], vec![250]),
        ("a rep wave", pscope(0, &[], &[1], &[], &[]), vec![q()], vec![250]),
        ("UNLIMITED, a wallet", pscope(UNLIMITED, &[], &[], &[], &[]), vec![a3()], vec![400]),
        ("UNLIMITED, two grantees, one amount", pscope(UNLIMITED, &[], &[], &[], &[]), vec![q(), a3()], vec![100]),
        ("UNLIMITED, two grantees, an amount each", pscope(UNLIMITED, &[], &[], &[], &[]), vec![q(), a3()], vec![100, 200]),
        ("ALL_DECISIONS", pscope(DECISIONS, &[], &[], &[], &[]), vec![q()], vec![300]),
        ("a wave", pscope(0, &[], &[], &[1], &[]), vec![q()], vec![300]),
        ("two waves", pscope(0, &[], &[], &[1, 2], &[]), vec![a3()], vec![300]),
        ("a decision", pscope(0, &[], &[], &[], &[1]), vec![q()], vec![300]),
        ("a wave and a decision of another wave", pscope(0, &[], &[], &[2], &[1]), vec![q()], vec![300]),
        ("a category and a wave", pscope(0, &[1], &[], &[1], &[]), vec![q()], vec![300]),
        ("every list", pscope(0, &[1], &[1], &[2], &[1, 2]), vec![q(), a3(), a4()], vec![10, 20, 30]),
        ("the whole cap", pscope(UNLIMITED, &[], &[], &[], &[]), vec![q()], vec![1_500]),
    ];
    for (n, sc, gs, am) in &ok {
        v.push(run(&mk(n, pworld(rules), pgrant(sc.clone(), end, gs.clone(), am.clone())), rules).0);
        // the same with the vote scan under way / finished on the day: D = M + 1
        v.push(run(&mk(&format!("{n}, vote scan finished"), { let mut s = pworld(rules); typed::put(&mut s, &keys::vote_scan(), &VoteScan { finished_day: PDAY, ..VoteScan::default() }).unwrap(); s }, pgrant(sc.clone(), end + 5, gs.clone(), am.clone())), rules).0);
    }
    // a second and third grant by the same grantor: the narrow walk reads what the first left
    let (j, s1) = run(&mk("first of three: a wave", pworld(rules), pgrant(pscope(0, &[], &[], &[1], &[]), end, vec![q()], vec![200])), rules);
    v.push(j);
    let (j, s2) = run(&mk("second of three: a decision of the same wave", s1.copy_full(), pgrant(pscope(0, &[], &[], &[], &[1]), end, vec![q()], vec![100])), rules);
    v.push(j);
    v.push(run(&mk("third of three: the same wave again", s2.copy_full(), pgrant(pscope(0, &[], &[], &[1], &[]), end + 3, vec![a3()], vec![100])), rules).0);
    v.push(run(&mk("third of three: UNLIMITED beside the narrow keys", s2.copy_full(), pgrant(pscope(UNLIMITED, &[], &[], &[], &[]), end, vec![a3()], vec![100])), rules).0);
    v.push(run(&mk("third of three: a decision of wave 2", s2.copy_full(), pgrant(pscope(0, &[], &[], &[], &[3]), end, vec![a3()], vec![100])), rules).0);
    v.push(run(&mk("third of three: REP beside the first", s2.copy_full(), pgrant(pscope(REP, &[], &[], &[], &[]), end, vec![q()], vec![100])), rules).0);
    // refusals of the handler
    let base = || pgrant(pscope(REP, &[], &[], &[], &[]), end, vec![q()], vec![100]);
    v.push(run(&mk("refused: end day N + 1", pworld(rules), pgrant(pscope(REP, &[], &[], &[], &[]), PDAY + 1, vec![q()], vec![100])), rules).0);
    v.push(run(&mk("end day N + 2", pworld(rules), pgrant(pscope(REP, &[], &[], &[], &[]), PDAY + 2, vec![q()], vec![100])), rules).0);
    v.push(run(&mk("refused: end day zero", pworld(rules), pgrant(pscope(REP, &[], &[], &[], &[]), 0, vec![q()], vec![100])), rules).0);
    v.push(run(&mk("end day N + 366", pworld(rules), pgrant(pscope(REP, &[], &[], &[], &[]), PDAY + 366, vec![q()], vec![100])), rules).0);
    v.push(run(&mk("refused: end day N + 367", pworld(rules), pgrant(pscope(REP, &[], &[], &[], &[]), PDAY + 367, vec![q()], vec![100])), rules).0);
    v.push(run(&mk("refused: unknown category", pworld(rules), pgrant(pscope(0, &[3], &[], &[], &[]), end, vec![q()], vec![100])), rules).0);
    v.push(run(&mk("refused: unknown rep wave", pworld(rules), pgrant(pscope(0, &[], &[3], &[], &[]), end, vec![q()], vec![100])), rules).0);
    v.push(run(&mk("refused: unknown wave", pworld(rules), pgrant(pscope(0, &[], &[], &[3], &[]), end, vec![q()], vec![100])), rules).0);
    v.push(run(&mk("refused: closed wave", { let mut s = pworld(rules); typed::put(&mut s, &keys::wave(&wv(2)), &Wave { status: chain_tx::wave_ops::wave::CLOSED, ..Wave::default() }).unwrap(); s }, pgrant(pscope(0, &[], &[], &[2], &[]), end, vec![q()], vec![100])), rules).0);
    v.push(run(&mk("refused: unknown decision", pworld(rules), pgrant(pscope(0, &[], &[], &[], &[5]), end, vec![q()], vec![100])), rules).0);
    v.push(run(&mk("refused: ended decision", { let mut s = pworld(rules); let mut d = Decision { wave_id: wv(1), status: 3, ..Decision::default() }; d.config.credit_source = 1; typed::put(&mut s, &keys::decision(&dcn(1)), &d).unwrap(); s }, pgrant(pscope(0, &[], &[], &[], &[1]), end, vec![q()], vec![100])), rules).0);
    v.push(run(&mk("refused: decision of another credit source", { let mut s = pworld(rules); let mut d = Decision { wave_id: wv(1), status: 2, ..Decision::default() }; d.config.credit_source = 2; typed::put(&mut s, &keys::decision(&dcn(1)), &d).unwrap(); s }, pgrant(pscope(0, &[], &[], &[], &[1]), end, vec![q()], vec![100])), rules).0);
    v.push(run(&mk("refused: a decision of a listed wave", pworld(rules), pgrant(pscope(0, &[], &[], &[1], &[1]), end, vec![q()], vec![100])), rules).0);
    v.push(run(&mk("refused: grant to oneself", pworld(rules), pgrant(pscope(REP, &[], &[], &[], &[]), end, vec![(1, P)], vec![100])), rules).0);
    v.push(run(&mk("refused: grant to one's own wallet", pworld(rules), pgrant(pscope(REP, &[], &[], &[], &[]), end, vec![(2, address_word(&w("w2").address()))], vec![100])), rules).0);
    v.push(run(&mk("refused: absent principal grantee", pworld(rules), pgrant(pscope(REP, &[], &[], &[], &[]), end, vec![(1, [0x44; 32])], vec![100])), rules).0);
    v.push(run(&mk("refused: held principal grantee is fine", { let mut s = pworld(rules); typed::put(&mut s, &keys::principal(&QP), &Principal { kind: 1, status: 2, ..Principal::default() }).unwrap(); s }, base()), rules).0);
    v.push(run(&mk("refused: merged principal grantee", { let mut s = pworld(rules); typed::put(&mut s, &keys::principal(&QP), &Principal { kind: 1, status: 4, ..Principal::default() }).unwrap(); s }, base()), rules).0);
    v.push(run(&mk("refused: shared account grantee", { let mut s = pworld(rules); typed::put(&mut s, &keys::principal(&QP), &Principal { kind: 2, status: 1, ..Principal::default() }).unwrap(); s }, base()), rules).0);
    v.push(run(&mk("refused: reduction under way for the grantor", { let mut s = pworld(rules); typed::put(&mut s, &keys::ptdh_reduce(), &PtdhReduce { grantor: P, ..PtdhReduce::default() }).unwrap(); s }, base()), rules).0);
    v.push(run(&mk("a reduction under way for another grantor", { let mut s = pworld(rules); typed::put(&mut s, &keys::ptdh_reduce(), &PtdhReduce { grantor: QP, ..PtdhReduce::default() }).unwrap(); s }, base()), rules).0);
    v.push(run(&mk("refused: too many grants", { let mut s = pworld(rules); let mut h = chain_exec::typed::PtdhHolder::default(); h.grants_out = 4_090; typed::put(&mut s, &keys::ptdh_holder(1, &P), &h).unwrap(); s }, pgrant(pscope(REP, &[], &[], &[], &[]), end, vec![q(), a3(), a4(), (2, address_word(&w("w5").address())), (2, address_word(&w("w6").address())), (2, address_word(&w("w7").address()))], vec![1])), rules).0);
    v.push(run(&mk("refused: too many narrow keys", { let mut s = pworld(rules); let mut h = chain_exec::typed::PtdhHolder::default(); h.grants_out = 5; h.narrow_keys = 64; typed::put(&mut s, &keys::ptdh_holder(1, &P), &h).unwrap(); s }, pgrant(pscope(0, &[], &[], &[1], &[]), end, vec![q()], vec![1])), rules).0);
    v.push(run(&mk("refused: REP over the cap", pworld(rules), pgrant(pscope(REP, &[], &[], &[], &[]), end, vec![q()], vec![1_501])), rules).0);
    v.push(run(&mk("REP at the cap", pworld(rules), pgrant(pscope(REP, &[], &[], &[], &[]), end, vec![q()], vec![1_500])), rules).0);
    v.push(run(&mk("refused: NIC over the cap", pworld(rules), pgrant(pscope(NIC, &[], &[], &[], &[]), end, vec![q()], vec![1_501])), rules).0);
    v.push(run(&mk("refused: wave REP over the cap", pworld(rules), pgrant(pscope(WAVE_REP, &[], &[], &[], &[]), end, vec![q()], vec![1_501])), rules).0);
    v.push(run(&mk("refused: REP over the cap with REP given already", { let mut s = pworld(rules); typed::put(&mut s, &keys::rater_budget(&P, 1), &chain_exec::typed::RaterBudget { spent: 1_450, ..Default::default() }).unwrap(); s }, base()), rules).0);
    v.push(run(&mk("REP with REP given by oneself counted in used", { let mut s = pworld(rules); typed::put(&mut s, &keys::rater_budget(&P, 1), &chain_exec::typed::RaterBudget { spent: 1_450, ..Default::default() }).unwrap(); let mut h = chain_exec::typed::PtdhHolder::default(); h.used_rep = 1_450; h.grants_out = 0; typed::put(&mut s, &keys::ptdh_holder(1, &P), &h).unwrap(); s }, base()), rules).0);
    v.push(run(&mk("refused: UNLIMITED over the cap", pworld(rules), pgrant(pscope(UNLIMITED, &[], &[], &[], &[]), end, vec![q()], vec![1_501])), rules).0);
    v.push(run(&mk("refused: a wave over the cap", pworld(rules), pgrant(pscope(0, &[], &[], &[1], &[]), end, vec![q()], vec![1_501])), rules).0);
    v.push(run(&mk("refused: a decision over the cap", pworld(rules), pgrant(pscope(0, &[], &[], &[], &[1]), end, vec![q()], vec![1_501])), rules).0);
    v.push(run(&mk("refused: the second wave over the cap", s1.copy_full(), pgrant(pscope(0, &[], &[], &[2], &[]), end, vec![q()], vec![1_400])), rules).0);
    v.push(run(&mk("refused: a decision beside its wave's key over the cap", s1.copy_full(), pgrant(pscope(0, &[], &[], &[], &[1]), end, vec![q()], vec![1_400])), rules).0);
    // step-6 refusals
    let st6: Vec<(&str, Op)> = vec![
        ("reserved flag bit", pgrant(pscope(0x20 | REP, &[], &[], &[], &[]), end, vec![q()], vec![100])),
        ("UNLIMITED with REP", pgrant(pscope(UNLIMITED | REP, &[], &[], &[], &[]), end, vec![q()], vec![100])),
        ("UNLIMITED with a list", pgrant(pscope(UNLIMITED, &[1], &[], &[], &[]), end, vec![q()], vec![100])),
        ("REP with a category", pgrant(pscope(REP, &[1], &[], &[], &[]), end, vec![q()], vec![100])),
        ("WAVE_REP with a rep wave", pgrant(pscope(WAVE_REP, &[], &[1], &[], &[]), end, vec![q()], vec![100])),
        ("DECISIONS with a wave", pgrant(pscope(DECISIONS, &[], &[], &[1], &[]), end, vec![q()], vec![100])),
        ("empty scope", pgrant(pscope(0, &[], &[], &[], &[]), end, vec![q()], vec![100])),
        ("a zero id", Op::PtdhGrant(Box::new(PtdhGrant { scope: GrantScope { flags: 0, categories: vec![ZERO32], ..Default::default() }, end_day: end, grantees: vec![PtdhGrantee { kind: 1, id: QP }], amounts: vec![100] }))),
        ("category ALL", Op::PtdhGrant(Box::new(PtdhGrant { scope: GrantScope { flags: 0, categories: vec![[0xff; 32]], ..Default::default() }, end_day: end, grantees: vec![PtdhGrantee { kind: 1, id: QP }], amounts: vec![100] }))),
        ("ids not ascending", Op::PtdhGrant(Box::new(PtdhGrant { scope: GrantScope { flags: 0, waves: vec![wv(2), wv(1)], ..Default::default() }, end_day: end, grantees: vec![PtdhGrantee { kind: 1, id: QP }], amounts: vec![100] }))),
        ("no grantee", pgrant(pscope(REP, &[], &[], &[], &[]), end, vec![], vec![100])),
        ("grantee kind 3", pgrant(pscope(REP, &[], &[], &[], &[]), end, vec![(3, QP)], vec![100])),
        ("grantee id zero", pgrant(pscope(REP, &[], &[], &[], &[]), end, vec![(1, ZERO32)], vec![100])),
        ("an address grantee that is no address word", pgrant(pscope(REP, &[], &[], &[], &[]), end, vec![(2, QP)], vec![100])),
        ("a repeated grantee", pgrant(pscope(REP, &[], &[], &[], &[]), end, vec![q(), a3(), q()], vec![100])),
        ("amounts one too few", pgrant(pscope(REP, &[], &[], &[], &[]), end, vec![q(), a3(), a4()], vec![1, 2])),
        ("no amount", pgrant(pscope(REP, &[], &[], &[], &[]), end, vec![q()], vec![])),
        ("an amount of zero", pgrant(pscope(REP, &[], &[], &[], &[]), end, vec![q(), a3()], vec![5, 0])),
    ];
    for (n, op) in st6 {
        v.push(run(&mk(&format!("refused at step 6: {n}"), pworld(rules), op), rules).0);
    }
    let _ = PtdhOut::default();
    v
}


// ------------------------------------------------------------------------------------------------ 0x140C ORDER_CREATE (rule 14 market, rules 14..18 here)
use chain_tx::market_ops::{Fee, OrderCreate};

fn cases_market(rv: u32, rules: &Rules) -> Vec<Value> {
    let mut v = vec![];
    let t = T0 + 1_000;
    let mk = |name: &str, state: State, signer: Wallet, op: Op, at: u64| Case { name: format!("order-create {name} (rule {rv})"), rule: rv, state, signer, principal: ZERO32, op, at };
    let m1 = |name: &str, state: State, signer: Wallet, principal: B32, op: Op, at: u64| Case { name: format!("market setup {name} (rule {rv})"), rule: rv, state, signer, principal, op, at };
    let day = 86_400_000u64;
    // a work (pooled class 1, numbered class 2) accepted and minted: w4 holds 5 pooled and numbered 1..3
    let mut wb = work_body(ZERO32);
    wb.creators = vec![P];
    let (_, s1) = run(&m1("work", uworld(rules), w("w1"), P, Op::WorkCreate(Box::new(wb)), t), rules);
    let wk = first_id(&s1, 0x1703);
    let mut c2 = class_body(wk);
    c2.numbering = 2;
    let mut s = s1;
    for c in [class_body(wk), c2] { s = run(&m1("class", s, w("w1"), P, Op::ClassAdd(Box::new(c)), t), rules).1; }
    let draft = s.copy_full();
    let fl = 1u16 << 4 | 1 << 8;
    let s = run(&m1("accept", s, w("w1"), P, Op::CreatorAccept(CreatorAccept { work_id: wk, manifest_hash: [0x32; 32], class_count: 2, floor: fl, accept: 1 }), t), rules).1;
    let s = run(&m1("mint pooled", s, w("w1"), P, Op::NftMint(mint_body(wk, 1, vec![entry("w4", 5), entry("w2", 2)])), t + 1_000), rules).1;
    let base = run(&m1("mint numbered", s, w("w1"), P, Op::NftMint(mint_body(wk, 2, vec![entry("w4", 3)])), t + 1_000), rules).1;
    let at = t + 10_000;
    let cur = Params::new(rules.clone()).currency_asset;
    let wbind = |s: &State, wk: &B32| -> B32 { chain_exec::handlers::market::work_bind(wk, &typed::get::<chain_exec::typed::Work, _>(s, &keys::work(wk)).unwrap()) };
    let ubind = |s: &State, wk: &B32, ci: u8, serial: u64| -> B32 {
        let u = typed::get::<chain_exec::typed::Unit, _>(s, &keys::unit(wk, ci, serial)).unwrap();
        chain_exec::handlers::market::unit_bind(&wbind(s, wk), ci, serial, &u)
    };
    let body = |class: u8, serial: u64, q: u64, bind: B32| OrderCreate {
        side: 1, work_id: wk, class_index: class, serial, quantity: q, unit_price: 5 * ONE / 100, end_unit_price: 5 * ONE / 100, pay_asset: cur, start_ms: 0, expires_ms: at + 10 * day, taker: ZERO32,
        maker_fee: Fee::default(), bind, min_keep: 0,
    };
    let pb = wbind(&base, &wk);
    let nb = |serial: u64| ubind(&base, &wk, 2, serial);
    let oc = |o: OrderCreate| Op::OrderCreate(Box::new(o));
    let w4 = || w("w4");
    // executed
    let (j, one) = run(&mk("pooled, part", base.copy_full(), w4(), oc(body(1, 0, 2, pb)), at), rules);
    v.push(j);
    v.push(run(&mk("pooled, all five", base.copy_full(), w4(), oc(body(1, 0, 5, pb)), at), rules).0);
    v.push(run(&mk("pooled, the creator's primary units", base.copy_full(), w("w2"), oc(body(1, 0, 2, pb)), at), rules).0);
    let (j, num) = run(&mk("numbered unit", base.copy_full(), w4(), oc(body(2, 2, 1, nb(2))), at), rules);
    v.push(j);
    v.push(run(&mk("a second pooled order of the same maker", one.copy_full(), w4(), oc(body(1, 0, 3, pb)), at + 1_000), rules).0);
    v.push(run(&mk("a second order, another day's expiry bucket", one.copy_full(), w4(), { let mut o = body(1, 0, 1, pb); o.expires_ms = at + 40 * day; oc(o) }, at + 1_000), rules).0);
    v.push(run(&mk("a numbered order after a pooled one", one.copy_full(), w4(), oc(body(2, 1, 1, nb(1))), at + 1_000), rules).0);
    v.push(run(&mk("a pooled order after a numbered one", num.copy_full(), w4(), oc(body(1, 0, 4, pb)), at + 1_000), rules).0);
    v.push(run(&mk("a price falling to half", base.copy_full(), w4(), { let mut o = body(1, 0, 2, pb); o.end_unit_price = o.unit_price / 2; oc(o) }, at), rules).0);
    v.push(run(&mk("a start in the future", base.copy_full(), w4(), { let mut o = body(1, 0, 2, pb); o.start_ms = at + day; oc(o) }, at), rules).0);
    v.push(run(&mk("a start in the past", base.copy_full(), w4(), { let mut o = body(1, 0, 2, pb); o.start_ms = at - 5_000; oc(o) }, at), rules).0);
    v.push(run(&mk("a private order to another wallet", base.copy_full(), w4(), { let mut o = body(1, 0, 2, pb); o.taker = address_word(&w("w5").address()); oc(o) }, at), rules).0);
    v.push(run(&mk("the longest term", base.copy_full(), w4(), { let mut o = body(1, 0, 2, pb); o.expires_ms = at + 365 * day; oc(o) }, at), rules).0);
    // refused at execution
    v.push(run(&mk("refused: more pooled units than held", base.copy_full(), w4(), oc(body(1, 0, 6, pb)), at), rules).0);
    v.push(run(&mk("refused: more than the free units", one.copy_full(), w4(), oc(body(1, 0, 4, pb)), at + 1_000), rules).0);
    v.push(run(&mk("refused: nothing held", base.copy_full(), w("w6"), oc(body(1, 0, 1, pb)), at), rules).0);
    v.push(run(&mk("refused: unknown work", base.copy_full(), w4(), { let mut o = body(1, 0, 1, pb); o.work_id = [0x93; 32]; oc(o) }, at), rules).0);
    v.push(run(&mk("refused: unknown class", base.copy_full(), w4(), oc(body(9, 0, 1, pb)), at), rules).0);
    v.push(run(&mk("refused: the work is a draft", draft.copy_full(), w4(), oc(body(1, 0, 1, pb)), at), rules).0);
    v.push(run(&mk("refused: another currency", base.copy_full(), w4(), { let mut o = body(1, 0, 1, pb); o.pay_asset = [0x66; 32]; oc(o) }, at), rules).0);
    v.push(run(&mk("refused: expired at execution", base.copy_full(), w4(), { let mut o = body(1, 0, 1, pb); o.expires_ms = at; oc(o) }, at), rules).0);
    v.push(run(&mk("refused: term beyond a year", base.copy_full(), w4(), { let mut o = body(1, 0, 1, pb); o.expires_ms = at + 365 * day + 1; oc(o) }, at), rules).0);
    v.push(run(&mk("refused: a serial of a pooled class", base.copy_full(), w4(), oc(body(1, 1, 1, pb)), at), rules).0);
    v.push(run(&mk("refused: no serial for a numbered class", base.copy_full(), w4(), oc(body(2, 0, 1, pb)), at), rules).0);
    v.push(run(&mk("refused: unknown serial", base.copy_full(), w4(), oc(body(2, 9, 1, pb)), at), rules).0);
    v.push(run(&mk("refused: a serial the signer does not hold", base.copy_full(), w("w2"), oc(body(2, 1, 1, nb(1))), at), rules).0);
    v.push(run(&mk("refused: a stale bind (pooled)", base.copy_full(), w4(), oc(body(1, 0, 1, [0x11; 32])), at), rules).0);
    v.push(run(&mk("refused: a stale bind (numbered)", base.copy_full(), w4(), oc(body(2, 1, 1, pb)), at), rules).0);
    v.push(run(&mk("refused: the unit is listed already", num.copy_full(), w4(), oc(body(2, 2, 1, nb(2))), at + 1_000), rules).0);
    v.push(run(&mk("refused: the taker is the maker", base.copy_full(), w4(), { let mut o = body(1, 0, 1, pb); o.taker = address_word(&w("w4").address()); oc(o) }, at), rules).0);
    // step 6
    let bad: Vec<(&str, Box<dyn Fn(&mut OrderCreate)>)> = vec![
        ("side BUY", Box::new(|o| o.side = 2)),
        ("side 3", Box::new(|o| o.side = 3)),
        ("side 0", Box::new(|o| o.side = 0)),
        ("zero work", Box::new(|o| o.work_id = ZERO32)),
        ("class 0", Box::new(|o| o.class_index = 0)),
        ("quantity 0", Box::new(|o| o.quantity = 0)),
        ("quantity 2^63", Box::new(|o| o.quantity = 1 << 63)),
        ("a serial with quantity 2", Box::new(|o| { o.serial = 1; o.quantity = 2; })),
        ("price 0", Box::new(|o| o.unit_price = 0)),
        ("price over the maximum", Box::new(|o| o.unit_price = u128::MAX)),
        ("end price 0", Box::new(|o| o.end_unit_price = 0)),
        ("end price above the price", Box::new(|o| o.end_unit_price = o.unit_price + 1)),
        ("total over the maximum", Box::new(|o| { o.unit_price = 21_000_000_000_000_000_000_000_000_000 / 2; o.end_unit_price = o.unit_price; o.quantity = 3; })),
        ("zero pay asset", Box::new(|o| o.pay_asset = ZERO32)),
        ("start not below expiry", Box::new(|o| o.start_ms = o.expires_ms)),
        ("taker not an address word", Box::new(|o| o.taker = [0x44; 32])),
        ("a fee recipient", Box::new(|o| o.maker_fee = Fee { recipient: [0x55; 32], bps: 100, flat: 0 })),
        ("a fee with no recipient", Box::new(|o| o.maker_fee = Fee { recipient: ZERO32, bps: 100, flat: 0 })),
        ("a fee over 10,000 bps", Box::new(|o| o.maker_fee = Fee { recipient: [0x55; 32], bps: 10_001, flat: 0 })),
        ("zero bind", Box::new(|o| o.bind = ZERO32)),
        ("minKeep above the price", Box::new(|o| o.min_keep = o.unit_price + 1)),
        ("minKeep", Box::new(|o| o.min_keep = 1)),
    ];
    for (n, f) in bad {
        let mut o = body(1, 0, 1, pb);
        f(&mut o);
        v.push(run(&mk(&format!("refused: {n}"), base.copy_full(), w4(), oc(o), at), rules).0);
    }
    v
}


// ------------------------------------------------------------------------------------------------ 0x802 PTDH_REVOKE and 0x803 PTDH_END_SET (rules 17 and 19)
use chain_tx::ptdh_ops::{PtdhEndSet, PtdhRevoke};

fn grant_ids(s: &State) -> Vec<B32> {
    let pre = 0x0811u16.to_be_bytes();
    rows(s).keys().filter(|k| k.len() == 34 && k[..2] == pre).map(|k| <B32>::try_from(&k[2..]).unwrap()).collect()
}
fn cases_ptdh_end(rv: u32, rules: &Rules) -> Vec<Value> {
    use chain_tx::ptdh_ops::scope::{NIC, REP, UNLIMITED};
    let mut v = vec![];
    let t = T0 + 1_000;
    let end = PDAY + 10;
    let cur = Params::new(rules.clone()).currency_asset;
    let mk = |name: &str, state: State, signer: Wallet, principal: B32, op: Op| Case { name: format!("ptdh-end {name} (rule {rv})"), rule: rv, state, signer, principal, op, at: t + 5_000 };
    let q = || (1u8, QP);
    let a3 = || (2u8, address_word(&w("w3").address()));
    let a4 = || (2u8, address_word(&w("w4").address()));
    // QP gets two bound wallets, w3 and w4 (w4 is also an ADDRESS grantee)
    let with_qp = |mut s: State| -> State {
        typed::put(&mut s, &keys::principal(&QP), &Principal { kind: 1, status: 1, anchor: w("w3").address(), wallets: 2, ..Principal::default() }).unwrap();
        for (i, x) in [w("w3"), w("w4")].iter().enumerate() {
            typed::put(&mut s, &keys::address_binding(&x.address()), &AddressBinding { principal_id: QP, via: 7, index: i as u8, ..Default::default() }).unwrap();
            typed::put(&mut s, &keys::bound_at(&QP, i as u8), &BoundAt { address: x.address() }).unwrap();
        }
        money::credit_unbound(&mut s, &w("w4").address(), &cur, 100 * ONE, 1).unwrap();
        s
    };
    let grant = |s: State, sc: GrantScope, e: u32, gs: Vec<(u8, B32)>, am: Vec<u64>, n: &str| -> State { run(&Case { name: format!("ptdh-end setup {n} (rule {rv})"), rule: rv, state: s, signer: w("w1"), principal: P, op: pgrant(sc, e, gs, am), at: t }, rules).1 };
    let base = with_qp(pworld(rules));
    let s_rep = grant(base.copy_full(), pscope(REP, &[], &[], &[], &[]), end, vec![q()], vec![100], "rep");
    let s_wave = grant(base.copy_full(), pscope(0, &[], &[], &[1], &[]), end, vec![q()], vec![100], "wave");
    let s_dec = grant(base.copy_full(), pscope(0, &[], &[], &[], &[1]), end, vec![q()], vec![100], "decision");
    let s_unl = grant(base.copy_full(), pscope(UNLIMITED, &[], &[], &[], &[]), end, vec![a3(), a4()], vec![100, 50], "unlimited, two wallets");
    let s_two = grant(s_wave.copy_full(), pscope(0, &[], &[], &[], &[1]), end + 2, vec![q()], vec![50], "wave then decision");
    let s_three = grant(s_two.copy_full(), pscope(NIC, &[], &[], &[], &[]), end + 3, vec![q()], vec![20], "nic");
    let s_fin = { let mut s = base.copy_full(); typed::put(&mut s, &keys::vote_scan(), &VoteScan { finished_day: PDAY, ..VoteScan::default() }).unwrap(); grant(s, pscope(0, &[], &[], &[], &[1]), end, vec![q()], vec![100], "decision, vote scan finished") };
    let id1 = |s: &State| grant_ids(s)[0];
    let ids = |s: &State| grant_ids(s);
    let rev = |ids: Vec<B32>| Op::PtdhRevoke(PtdhRevoke { grant_ids: ids });
    let ends = |id: B32, d: u32| Op::PtdhEndSet(PtdhEndSet { grant_id: id, end_day: d });
    let (w1, w3, w4, w2) = (|| w("w1"), || w("w3"), || w("w4"), || w("w2"));
    // ---- revoke, executed
    for (n, s) in [("a REP grant", &s_rep), ("a wave grant", &s_wave), ("a decision grant", &s_dec), ("a decision grant, vote scan finished (D = M + 1)", &s_fin)] {
        v.push(run(&mk(&format!("revoke {n} by the grantor"), s.copy_full(), w1(), P, rev(vec![id1(s)])), rules).0);
    }
    v.push(run(&mk("revoke a wave grant by the grantee principal", s_wave.copy_full(), w3(), QP, rev(vec![id1(&s_wave)])), rules).0);
    v.push(run(&mk("revoke a REP grant by a bound wallet other than the anchor", s_rep.copy_full(), w4(), QP, rev(vec![id1(&s_rep)])), rules).0);
    v.push(run(&mk("revoke a wallet grantee's grant as that wallet, principal zero", s_unl.copy_full(), w3(), ZERO32, rev(vec![ids(&s_unl)[0]])), rules).0);
    v.push(run(&mk("revoke a wallet grantee's grant as a wallet bound to an identity", s_unl.copy_full(), w4(), QP, rev(vec![ids(&s_unl)[1]])), rules).0);
    v.push(run(&mk("revoke both grants of one grant op", s_unl.copy_full(), w1(), P, rev(ids(&s_unl))), rules).0);
    v.push(run(&mk("revoke two grants of the grantor", s_two.copy_full(), w1(), P, rev(ids(&s_two))), rules).0);
    v.push(run(&mk("revoke the three grants of the grantor", s_three.copy_full(), w1(), P, rev(ids(&s_three))), rules).0);
    v.push(run(&mk("revoke the middle grant of three", s_three.copy_full(), w1(), P, rev(vec![ids(&s_three)[1]])), rules).0);
    v.push(run(&mk("revoke the first grant of three", s_three.copy_full(), w1(), P, rev(vec![ids(&s_three)[0]])), rules).0);
    // ---- revoke, refused
    v.push(run(&mk("revoke refused: an unknown grant", s_rep.copy_full(), w1(), P, rev(vec![[0x77; 32]])), rules).0);
    v.push(run(&mk("revoke refused: the second id is unknown", s_two.copy_full(), w1(), P, { let mut i = ids(&s_two); i.truncate(1); i.push([0xf7; 32]); rev(i) }), rules).0);
    v.push(run(&mk("revoke refused: not a party (the grantee of another grant)", s_unl.copy_full(), w3(), QP, rev(vec![ids(&s_unl)[0]])), rules).0);
    v.push(run(&mk("revoke refused: a wallet that is not the grantee", s_unl.copy_full(), w2(), ZERO32, rev(vec![ids(&s_unl)[0]])), rules).0);
    v.push(run(&mk("revoke refused: a pre-identity wallet against a principal grantee", s_rep.copy_full(), w3(), ZERO32, rev(vec![id1(&s_rep)])), rules).0);
    v.push(run(&mk("revoke refused: the grant is ended", { let s = run(&mk("end it", s_dec.copy_full(), w1(), P, rev(vec![id1(&s_dec)])), rules).1; s }, w1(), P, rev(vec![id1(&s_dec)])), rules).0);
    v.push(run(&mk("revoke refused: the grant is ended (ACTIVE decision grant held)", { let s = run(&mk("end it", s_fin.copy_full(), w1(), P, rev(vec![id1(&s_fin)])), rules).1; s }, w1(), P, rev(vec![id1(&s_fin)])), rules).0);
    for (n, ids_) in [("no ids", vec![]), ("a zero id", vec![ZERO32]), ("a repeated id", vec![[3; 32], [3; 32]]), ("ids not ascending", vec![[4; 32], [3; 32]])] {
        v.push(run(&mk(&format!("revoke refused at step 6: {n}"), s_rep.copy_full(), w1(), P, rev(ids_)), rules).0);
    }
    // ---- end set
    let (g_rep, g_dec, g_wave) = (id1(&s_rep), id1(&s_dec), id1(&s_wave));
    for (n, s, g, d) in [("shorten a REP grant", &s_rep, g_rep, end - 3), ("shorten a decision grant", &s_dec, g_dec, end - 3), ("shorten a wave grant", &s_wave, g_wave, end - 5), ("lengthen a REP grant", &s_rep, g_rep, end + 7), ("lengthen a decision grant", &s_dec, g_dec, end + 7), ("move a decision grant's day to N + 1", &s_dec, g_dec, PDAY + 1), ("move to N + 366", &s_rep, g_rep, PDAY + 366)] {
        v.push(run(&mk(&format!("end-set {n}"), s.copy_full(), w1(), P, ends(g, d)), rules).0);
    }
    v.push(run(&mk("end-set the same day (nothing written)", s_rep.copy_full(), w1(), P, ends(g_rep, end)), rules).0);
    v.push(run(&mk("end-set shorten a decision grant, vote scan finished", s_fin.copy_full(), w1(), P, ends(id1(&s_fin), end - 2)), rules).0);
    v.push(run(&mk("end-set shorten by the grantee principal", s_rep.copy_full(), w3(), QP, ends(g_rep, end - 4)), rules).0);
    v.push(run(&mk("end-set shorten by a wallet grantee as itself", s_unl.copy_full(), w3(), ZERO32, ends(ids(&s_unl)[0], end - 4)), rules).0);
    v.push(run(&mk("end-set shorten by a bound wallet of a wallet grantee's identity", s_unl.copy_full(), w4(), QP, ends(ids(&s_unl)[1], end - 4)), rules).0);
    v.push(run(&mk("end-set to a day that already has entries", s_two.copy_full(), w1(), P, ends(ids(&s_two)[0], end + 2)), rules).0);
    v.push(run(&mk("end-set refused: an unknown grant", s_rep.copy_full(), w1(), P, ends([0x78; 32], end)), rules).0);
    v.push(run(&mk("end-set refused: not a party", s_unl.copy_full(), w3(), QP, ends(ids(&s_unl)[0], end - 4)), rules).0);
    v.push(run(&mk("end-set refused: the grantee lengthens", s_rep.copy_full(), w3(), QP, ends(g_rep, end + 4)), rules).0);
    v.push(run(&mk("end-set refused: a wallet grantee lengthens", s_unl.copy_full(), w3(), ZERO32, ends(ids(&s_unl)[0], end + 4)), rules).0);
    v.push(run(&mk("end-set refused: day N", s_rep.copy_full(), w1(), P, ends(g_rep, PDAY)), rules).0);
    v.push(run(&mk("end-set refused: day zero", s_rep.copy_full(), w1(), P, ends(g_rep, 0)), rules).0);
    v.push(run(&mk("end-set refused: day N + 367", s_rep.copy_full(), w1(), P, ends(g_rep, PDAY + 367)), rules).0);
    v.push(run(&mk("end-set refused: the grant's day has come", { let mut s = s_rep.copy_full(); typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: end }).unwrap(); s }, w1(), P, ends(g_rep, end + 20)), rules).0);
    v.push(run(&mk("end-set refused: ended grant", { let s = run(&mk("end it", s_fin.copy_full(), w1(), P, rev(vec![id1(&s_fin)])), rules).1; s }, w1(), P, ends(id1(&s_fin), end - 2)), rules).0);
    v.push(run(&mk("end-set refused at step 6: a zero grant id", s_rep.copy_full(), w1(), P, ends(ZERO32, end)), rules).0);
    v
}
