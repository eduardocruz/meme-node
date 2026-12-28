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
        let inputs = Inputs { sched: &sched, tdh: &tdh, rosters: &held, bls: &bls, secp: &secp, start: &start };
        let parent = Parent::new(&st, parent_root, parent_slot, parent_height, &beside);
        let stepped = match slot_step(&parent, slot, &inputs) {
            Ok(s) => s,
            Err(e) => {
                println!("slot {slot}: STOP at slot step {e:?}");
                break;
            }
        };
        let unsigned = match assemble(&parent, stepped, [0; 96], &Contents::default(), &inputs) {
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
