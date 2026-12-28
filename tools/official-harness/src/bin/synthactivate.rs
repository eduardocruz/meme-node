// SPDX-License-Identifier: Apache-2.0
//! Simulated rule-set activation: from a real kept state (snapshot + the executor's resume and beside-lists files) the OFFICIAL code builds EMPTY blocks at chosen slots across
//! the activation slot (133,920), and writes each block's bytes and root. `meme-node` runs the same blocks from the same seed (`examples/synth_check.rs`) and must reach the same
//! state roots: "matches the answer key (synthetic)", never "verified on real blocks". Signature and reveal checks are off (`AcceptAll`), TDH day lists past the last real one
//! repeat it. Links the official crates (Apache-2.0, https://github.com/6529-Collections/6529-validator, PR #34 head 83ea6f4) as path dependencies.
#![allow(dead_code)]
#[path = "../main.rs"]
mod h;

use std::collections::BTreeMap;
use std::io::Write;
use std::path::PathBuf;

use chain_block::frame::{slot_step, Inputs, Parent};
use chain_block::propose::{assemble, Contents};
use chain_exec::consensus::auth::{verify_genesis_grants, GenesisPin};
use chain_exec::consensus::RosterEntry;
use chain_tx::hash::{keccak256, ListAcc, B32};
use chain_tx::sig::Native;

fn h32(s: &str) -> B32 {
    hex::decode(s.trim_start_matches("0x")).unwrap().try_into().unwrap()
}

/// args: <seed dir: state.snap.gz, exec-resume.json, exec-beside-lists.json> <schedule-v1-v20.bin> <genesis dir> <tdh dir> <from slot> <to slot> <step> <extra slots, comma list> <out.jsonl>
fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let seed = PathBuf::from(&a[0]);
    let (commit, recs) = h::load_snapshot(&seed.join("state.snap.gz"));
    let mut st = h::state_of(&recs);
    let sched = h::load_schedule(&PathBuf::from(&a[1]));
    // SYNTH_TXS=<slot,slot,...>: at each listed slot a set of signed transactions of seeded test wallets goes into the block (one per block, on the following slots).
    // SYNTH_PATCH_OUT=<kept dir>: the seed with the test wallets funded and the candidate rows moved on is written there for the other side.
    let tx_slots: Vec<u64> = std::env::var("SYNTH_TXS").unwrap_or_default().split(',').filter(|x| !x.is_empty()).map(|x| x.parse().unwrap()).collect();
    if let Ok(out) = std::env::var("SYNTH_PATCH_OUT") {
        patch_seed(&mut st, &sched, tx_slots.len(), commit, &PathBuf::from(out));
    }
    let r: serde_json::Value = serde_json::from_slice(&std::fs::read(seed.join("exec-resume.json")).unwrap()).unwrap();
    let j: serde_json::Value = serde_json::from_slice(&std::fs::read(seed.join("exec-beside-lists.json")).unwrap()).unwrap();
    let acc = |v: &serde_json::Value, class: &'static str| {
        let peaks: Vec<B32> = v["peaks"].as_array().unwrap().iter().map(|p| h32(p.as_str().unwrap())).collect();
        ListAcc::from_frontier(class, v["count"].as_u64().unwrap(), peaks).expect("frontier")
    };
    let mut beside = chain_block::frame::Beside::new();
    beside.history = acc(&r["th"], chain_exec::end::HISTORY_CLASS);
    beside.tdh_export = acc(&r["td"], chain_exec::daily::CYCLE_ACC);
    beside.tdh_export_hash = h32(r["b32"].as_str().unwrap());
    beside.eth_items = acc(&j["eth_items"], chain_tx::eth_input::ITEM_ACC_CLASS);
    beside.outbox = acc(&j["outbox"], chain_tx::outbox::ROOT_CLASS);
    let parent_slot0 = r["parent_slot"].as_u64().unwrap();
    let c = beside.finalized_commitment(&st, &sched, parent_slot0, commit).expect("commitment");
    // SYNTH_PATCHED=1: a seed whose candidate rows were moved on purpose (no votes exist in a synthetic chain, so every lease would lapse at once)
    assert!(std::env::var("SYNTH_PATCHED").is_ok() || c.hash() == h32(r["state_root"].as_str().unwrap()), "the seed does not reproduce its header's state_root");
    eprintln!("seed {commit}: reproduces its header state_root");

    let gen = PathBuf::from(&a[2]);
    let roster_f = std::fs::read(gen.join("roster")).unwrap();
    let sched_f = chain_tx::schedule::encode_schedule_file(&sched.entries()[..1]).unwrap();
    let pin = std::fs::read_to_string(gen.join("genesis.hashes")).unwrap();
    let pin = h32(pin.lines().find_map(|l| l.strip_prefix("genesisFilesRoot ")).unwrap().trim());
    let start = verify_genesis_grants(&[("roster", &roster_f[..]), ("schedule", &sched_f[..])], &h::net_id(), &chain_tx::consensus::registry_domain(), GenesisPin::FilesRoot(pin)).expect("start check");
    let _ = keccak256(&[]);

    let mut tdh = h::TdhStore::default();
    let mut lists: Vec<PathBuf> = std::fs::read_dir(&a[3]).unwrap().map(|e| e.unwrap().path()).filter(|p| p.file_name().unwrap().to_string_lossy().starts_with("tdh-wallet-leaves-own-")).collect();
    lists.sort();
    for p in &lists {
        tdh.add_real(p);
    }
    tdh.dummy = true;

    let mut held = h::Held::default();
    let acct = |k: &B32| -> Option<B32> {
        let mut rk = vec![0x0c, 0x13];
        rk.extend(k);
        recs.get(&rk).map(|r| r[4..36].try_into().unwrap())
    };
    for (day, ids) in r["rosters"].as_object().unwrap() {
        let day: u64 = day.parse().unwrap();
        let ids: Vec<B32> = ids.as_array().unwrap().iter().map(|x| h32(x.as_str().unwrap())).collect();
        let Ok(rec) = chain_exec::typed::get::<chain_exec::typed::Roster, _>(&st, &chain_state::keys::roster(day as u32)) else { continue };
        let dw = &r["dw"][day.to_string()];
        if dw.is_null() {
            continue;
        }
        let map = |f: &str| -> BTreeMap<B32, u64> { dw[f].as_array().unwrap().iter().map(|x| (h32(x[0].as_str().unwrap()), x[1].as_u64().unwrap())).collect() };
        let (w, act) = (map("w"), map("act"));
        let prev: std::collections::BTreeSet<B32> = r["rosters"][(day - 1).to_string()].as_array().map(|a| a.iter().filter_map(|x| acct(&h32(x.as_str().unwrap()))).collect()).unwrap_or_default();
        let mut entries = vec![];
        for k in &ids {
            let mut rk = vec![0x0c, 0x13];
            rk.extend(k);
            let Some(rr) = recs.get(&rk) else { break };
            let account = acct(k).unwrap();
            let first = !prev.contains(&account);
            entries.push(RosterEntry { key_id: *k, pubkey: rr[36..84].try_into().unwrap(), account, weight: w[k], first, active: !first && act.get(k).copied().unwrap_or(0) > 0 });
        }
        entries.sort_by(|a, b| a.key_id.cmp(&b.key_id));
        match chain_exec::consensus::roster::verify_list(day as u32, &rec, &entries) {
            Ok(_) => {
                held.0.insert((day as u32, rec.roster_root), entries);
                eprintln!("roster of day {day} rebuilt and verified");
            }
            Err(e) => eprintln!("roster of day {day}: {e:?}"),
        }
    }

    let (from, to, step): (u64, u64, u64) = (a[4].parse().unwrap(), a[5].parse().unwrap(), a[6].parse().unwrap());
    let mut slots: std::collections::BTreeSet<u64> = (from..=to).step_by(step as usize).collect();
    slots.extend(a[7].split(',').filter(|x| !x.is_empty()).map(|x| x.parse::<u64>().unwrap()));
    let (bls, secp) = (h::AcceptAll, Native);
    let (mut parent_root, mut parent_slot, mut parent_height) = (h32(r["block_root"].as_str().unwrap()), parent_slot0, commit);
    let mut out = std::fs::File::create(&a[8]).unwrap();
    for slot in slots.into_iter().filter(|s| *s > parent_slot0) {
        let mut txs: Vec<Vec<u8>> = vec![];
        for (set, at) in tx_slots.iter().enumerate() {
            if slot >= *at && slot < at + TXS_PER_SET {
                txs.push(synth_tx(&st, &sched, slot, set, (slot - at) as usize));
            }
        }
        let inputs = Inputs { sched: &sched, tdh: &tdh, rosters: &held, bls: &bls, secp: &secp, start: &start };
        let parent = Parent::new(&st, parent_root, parent_slot, parent_height, &beside);
        let stepped = match slot_step(&parent, slot, &inputs) {
            Ok(s) => s,
            Err(e) => {
                println!("slot {slot}: STOP at slot step {e:?}");
                break;
            }
        };
        let unsigned = match assemble(&parent, stepped, [0; 96], &Contents { txs: txs.clone(), ..Contents::default() }, &inputs) {
            Ok(Ok(u)) => u,
            Ok(Err(e)) => {
                println!("slot {slot}: invalid {e:?}");
                break;
            }
            Err(e) => {
                println!("slot {slot}: STOP {e:?}");
                break;
            }
        };
        let root = unsigned.root();
        let (block, applied) = unsigned.seal([0; 96]);
        let h = block.header.height;
        if !txs.is_empty() {
            println!("h {h} slot {slot} rule {} TX op {} results {}", block.header.rule_version, tx_op(&txs[0]), tx_results(&applied, &txs[0]));
        }
        let diff = applied.prepared.diff().clone();
        // the write set only when asked (SYNTH_WRITES=1, or SYNTH_WRITES=<height>): a mismatching block is compared key by key
        let want = std::env::var("SYNTH_WRITES").is_ok_and(|v| v == "1" || v == h.to_string());
        let writes: Vec<serde_json::Value> = diff.iter().filter(|_| want).map(|(k, v)| serde_json::json!([hex::encode(k), v.as_ref().map(hex::encode)])).collect();
        writeln!(out, "{}", serde_json::json!({"height": h, "slot": slot, "rule": block.header.rule_version, "root": hex::encode(root), "state_root": hex::encode(block.header.state_commitment), "block": hex::encode(block.encode()), "writes": writes})).unwrap();
        let mut fam: BTreeMap<String, usize> = BTreeMap::new();
        for k in diff.keys() {
            *fam.entry(hex::encode(&k[..2])).or_default() += 1;
        }
        if h % 2000 == 0 || !applied.fixes.is_empty() || (133_919..=133_922).contains(&slot)
        || (136_559..=136_562).contains(&slot) { println!("h {h} slot {slot} rule {} writes {} {:?} fixes {:?}", block.header.rule_version, diff.len(), fam, applied.fixes.iter().map(|f| f.day).collect::<Vec<_>>()); }
        held.0.retain(|(d, _), _| !applied.fixes.iter().any(|f| f.dropped.contains(d)));
        for f in &applied.fixes {
            held.0.insert((f.day, f.record.roster_root), f.entries.clone());
        }
        st.commit(applied.prepared).expect("commit");
        beside = applied.beside;
        parent_root = root;
        parent_slot = slot;
        parent_height = h;
    }
}

const TXS_PER_SET: u64 = 32;
thread_local! { static IDS: std::cell::RefCell<BTreeMap<(usize, usize), B32>> = std::cell::RefCell::new(BTreeMap::new()); }
const ONE: u128 = 1_000_000_000_000_000_000;

fn wallet(set: usize, n: usize) -> chain_tx::testing::Wallet {
    chain_tx::testing::Wallet::from_seed(format!("synth {set} {n}").as_bytes())
}

fn patch_seed(st: &mut chain_state::State, sched: &chain_tx::schedule::Schedule, sets: usize, commit: u64, out: &std::path::Path) {
    use chain_state::state::{StateScan, StateWrite};
    let cur = chain_exec::Params::new(sched.rules_at(117_678).unwrap().clone()).currency_asset;
    for set in 0..sets {
        for n in 0..4 {
            chain_exec::money::credit_unbound(st, &wallet(set, n).address(), &cur, 100 * ONE, commit).unwrap();
        }
    }
    let rows: Vec<(Vec<u8>, Vec<u8>)> = st.entries().unwrap().into_iter().collect();
    for (k, v) in rows.iter().filter(|(k, v)| k.starts_with(&[0x0c, 0x15]) && v.len() >= 62) {
        let mut v = v.clone();
        // SYNTH_CAND_MS: a later last-vote time for a run of more than a few days
        let at: u64 = std::env::var("SYNTH_CAND_MS").ok().and_then(|x| x.parse().ok()).unwrap_or(1_798_600_000_000);
        v[54..62].copy_from_slice(&at.to_be_bytes());
        st.set(k, v).unwrap();
    }
    let rows: Vec<(Vec<u8>, Vec<u8>)> = st.entries().unwrap().into_iter().collect();
    let mut b = b"6529STATE1".to_vec();
    b.extend(commit.to_be_bytes());
    b.extend((rows.len() as u64).to_be_bytes());
    for (k, v) in &rows {
        for x in [k, v] {
            b.extend((x.len() as u32).to_be_bytes());
            b.extend(x.iter());
        }
    }
    use sha2::Digest;
    let t = sha2::Sha256::digest(&b[10..]);
    b.extend(t);
    std::fs::create_dir_all(out).unwrap();
    let mut z = flate2::write::GzEncoder::new(std::fs::File::create(out.join("state.snap.gz")).unwrap(), flate2::Compression::fast());
    z.write_all(&b).unwrap();
    z.finish().unwrap();
}

fn tx_op(raw: &[u8]) -> String {
    format!("{:04x}", chain_tx::envelope::SignedTx::decode(raw).map(|t| t.op_type).unwrap_or(0))
}

fn tx_results(applied: &chain_block::frame::Applied, _raw: &[u8]) -> String {
    format!("{:?}", applied.results)
}

/// The `n`-th transaction of a set: transfer, identity, then ops of that identity.
fn synth_tx(st: &chain_state::State, sched: &chain_tx::schedule::Schedule, slot: u64, set: usize, n: usize) -> Vec<u8> {
    use chain_tx::ops::Op;
    let rules = sched.rules_at(slot).unwrap();
    let now = sched.slot_start_ms(slot).unwrap();
    let a = wallet(set, 0);
    let b = wallet(set, 1);
    let principal_of = |w: &chain_tx::testing::Wallet| chain_exec::typed::get::<chain_exec::typed::AddressBinding, _>(st, &chain_state::keys::address_binding(&w.address())).map(|x| x.principal_id).unwrap_or([0; 32]);
    let cur = chain_exec::Params::new(rules.clone()).currency_asset;
    let word = |x: [u8; 20]| chain_tx::hash::address_word(&x);
    let transfer = |to: B32, amount: u128| {
        Op::BalanceTransfer(chain_tx::ops::BalanceTransfer { asset_id: cur, amount, recipient_kind: 2, recipient: to, memo: [0; 32] })
    };
    let identity = |w: &chain_tx::testing::Wallet, tag: u8| {
        let legacy_id = [0u8; 16];
        let _ = tag;
        Op::IdentityCreate(chain_tx::ops::IdentityCreate { legacy_id, handle: String::new(), profile_doc_cid: vec![] })
    };
    let deleg = Op::DelegationSet(chain_tx::ops::DelegationSet { collection: [3; 20], delegate: [4; 20], use_case: 1, all_tokens: 1, token_id: [0; 32], expiry: now + 86_400_000 * 30 });
    let (signer, principal, op) = match n {
        0 => (a, [0; 32], transfer(word([0x5a + set as u8; 20]), 3 * ONE)),
        1 => (b, [0; 32], identity(&wallet(set, 1), 1)),
        2 => { let p = principal_of(&b); (b, p, transfer(word([0x6a + set as u8; 20]), ONE)) }
        3 => { let p = principal_of(&b); (b, p, deleg) }
        4 => { let p = principal_of(&b); { let kid = b.key_id(); (b, p, Op::NonceSkip(chain_tx::ops::NonceSkip { key_id: kid, lane: 1, new_next: 3 })) } }
        5 => { let p = principal_of(&b); (b, p, transfer(word(wallet(set, 2).address()), ONE)) }
        6 => (wallet(set, 2), [0; 32], identity(&wallet(set, 2), 2)),
        7 => (wallet(set, 3), [0; 32], transfer(word(wallet(set, 1).address()), ONE)),
        _ => nft_tx(st, set, n, b, principal_of(&wallet(set, 1)), rules),
    };
    let h = chain_tx::header::TxHeader {
        rule_version: rules.version,
        principal,
        key_type: 1,
        key_id: signer.key_id(),
        nonce: chain_exec::nonce::expected(st, &principal, &signer.key_id(), 0).unwrap(),
        not_before: now - 1_000,
        expires_at: now + 600_000,
        fee_mode: 3,
        max_fee: 10 * ONE,
        max_work: 5_000_000,
        ..Default::default()
    };
    let mut tx = chain_tx::envelope::SignedTx { network_id: rules.network_id, header: h, op_type: op.code(), op_version: 1, body: op.to_value(), signatures: vec![] };
    let id = tx.tx_id().unwrap();
    IDS.with(|m| m.borrow_mut().insert((set, n), id));
    tx.signatures = vec![signer.entry(&id)];
    tx.encode().unwrap()
}

/// NFT ops of the set's first identity: a collection, a standalone work, a pooled and a numbered class, the acceptance, mints (to a wallet that has signed and to one that has not),
/// a transfer and a burn by the holding wallet, and a second draft that its creator refuses.
fn nft_tx(st: &chain_state::State, set: usize, n: usize, b: chain_tx::testing::Wallet, p: B32, rules: &chain_tx::Rules) -> (chain_tx::testing::Wallet, B32, chain_tx::ops::Op) {
    use chain_tx::nft_ops::*;
    use chain_tx::ops::Op;
    let id_of = |k: usize, family: u16| IDS.with(|m| chain_tx::ids::object_id(&m.borrow()[&(set, k)], 0, family));
    let word = |x: [u8; 20]| chain_tx::hash::address_word(&x);
    let pay = word(wallet(set, 3).address());
    let cur = chain_exec::Params::new(rules.clone()).currency_asset;
    let transfer = |to: B32, amount: u128| Op::BalanceTransfer(chain_tx::ops::BalanceTransfer { asset_id: cur, amount, recipient_kind: 2, recipient: to, memo: [0; 32] });
    let work = |coll: B32| {
        Op::WorkCreate(Box::new(WorkCreate {
            collection_id: coll, has_controller: 0, creators: vec![p], content_root: [0x31 + set as u8; 32], manifest_hash: [0x32; 32], content_cid: vec![], storage_grade: 1, mutability: 1, conservation_tier: if coll == [0; 32] { 3 } else { 0 }, floor: 0,
            rights: Rights { basis: 1, licensor: [0; 32], from_ms: 0, to_ms: 0, instrument: [0; 32], grants: 0, widen_mask: 0 },
            powers: vec![PowerTerm { power: 1, holder: 1, rule: 1 }, PowerTerm { power: 2, holder: 1, rule: 1 }],
            delay_days: 7, primary_split: vec![Share { recipient_kind: 2, recipient: pay, bps: 10_000 }], resale_split: vec![Share { recipient_kind: 2, recipient: pay, bps: 10_000 }],
            no_export: 0, re_edition_of: [0; 32],
        }))
    };
    let class = |wk: B32, numbering: u8| {
        Op::ClassAdd(Box::new(ClassAdd {
            work_id: wk, role: 7, variation: 1, supply_rule: 1, cap: 100, start_ms: 0, end_ms: 0, decision_id: [0; 32], units_per_award: 0, numbering, binding: 1, sale_handler: 0, price: 0, gift_rule: 1, gift_fee: 0, sale_floor: 0,
            resale: ResaleTerms { base: 1, rate_bps: 500, price_rate_bps: 0, min_per_sale: 0, max_per_sale: 0, term_end_ms: 0 }, per_mint_max: 0,
        }))
    };
    let accept = |wk: B32, count: u8, yes: u8| Op::CreatorAccept(CreatorAccept { work_id: wk, manifest_hash: [0x32; 32], class_count: count, floor: 1 << 4 | 1 << 8, accept: yes });
    let mint = |wk: B32, ci: u8, to: usize, q: u64| Op::NftMint(NftMint { work_id: wk, class_index: ci, mints: vec![MintEntry { recipient_kind: 2, recipient: word(wallet(set, to).address()), quantity: q }], pay: 0, result_time: 0, award_index: 0 });
    let w9 = || id_of(9, 0x1703);
    match n {
        8 => (b, p, Op::CollectionCreate(CollectionCreate { conservation_tier: 3, delay_days: 5, bans: Bans(vec![]), metadata_cid: vec![] })),
        9 => (b, p, work([0; 32])),
        10 => (b, p, class(w9(), 1)),
        11 => (b, p, class(w9(), 2)),
        12 => (b, p, accept(w9(), 2, 1)),
        13 => (b, p, mint(w9(), 1, 3, 5)),
        14 => (b, p, mint(w9(), 2, 3, 2)),
        15 => (b, p, mint(w9(), 1, 5, 3)),
        16 => (wallet(set, 3), [0; 32], Op::NftTransfer(NftTransfer { work_id: w9(), class_index: 1, serial: 0, quantity: 2, recipient_kind: 2, recipient: word(wallet(set, 2).address()), as_receipt: 0, fee: 0 })),
        17 => (wallet(set, 3), [0; 32], Op::NftTransfer(NftTransfer { work_id: w9(), class_index: 2, serial: 1, quantity: 1, recipient_kind: 2, recipient: word(wallet(set, 6).address()), as_receipt: 0, fee: 0 })),
        18 => (wallet(set, 3), [0; 32], Op::NftBurn(NftBurn { work_id: w9(), class_index: 1, serial: 0, quantity: 1 })),
        19 => (wallet(set, 2), [0; 32], Op::NftBurn(NftBurn { work_id: w9(), class_index: 2, serial: 2, quantity: 1 })),
        20 => (b, p, work(id_of(8, 0x1702))),
        21 => (b, p, class(id_of(20, 0x1703), 1)),
        22 => (b, p, accept(id_of(20, 0x1703), 1, 0)),
        23 => (b, p, mint(w9(), 2, 2, 1)),
        // a bare wallet's refused transfers: far above the balance, above it only once the fee is reserved, and to itself
        24 => (wallet(set, 3), [0; 32], transfer(word([0x7b + set as u8; 20]), 1_000 * ONE)),
        25 => {
            let w = wallet(set, 3);
            let held = chain_exec::money::balance(st, chain_state::keys::HolderKind::Address, &word(w.address()), &cur).unwrap();
            (w, [0; 32], transfer(word([0x7c + set as u8; 20]), held - 1))
        }
        26 => (wallet(set, 3), [0; 32], transfer(word(wallet(set, 3).address()), ONE)),
        // a draft of three classes, refused by its creator
        27 => (b, p, work([0; 32])),
        28 => (b, p, class(id_of(27, 0x1703), 1)),
        29 => (b, p, class(id_of(27, 0x1703), 2)),
        30 => (b, p, class(id_of(27, 0x1703), 1)),
        _ => (b, p, accept(id_of(27, 0x1703), 3, 0)),
    }
}
