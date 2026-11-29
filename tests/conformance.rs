use meme_node::{data, verify};
use std::path::Path;

fn run(blocks: &str, bls: bool) -> meme_node::report::Report {
    let api = data::Api::load(Path::new("testdata/node-json.txt")).unwrap();
    let pk = data::load_pubkeys(Path::new("testdata/validator-pubkeys.txt")).unwrap();
    verify::verify(&data::DumpFile(blocks.into()), Some(&api), &pk, &verify::Options { bls, ..Default::default() }).unwrap()
}

#[test]
fn sample_blocks_all_pass() {
    let r = run("testdata/blocks-dump.txt", true);
    assert_eq!(r.failed(), 0);
    assert!(r.passed() >= 300);
}

#[test]
fn tampered_block_is_detected() {
    // Flip one byte of the first block's body and make sure verify reports failures.
    let txt = std::fs::read_to_string("testdata/blocks-dump.txt").unwrap();
    let mut v: serde_json::Value = serde_json::from_str(txt.lines().next().unwrap()).unwrap();
    let mut body = v["body"].as_str().unwrap().to_string();
    let mid = body.len() / 2;
    let c = if &body[mid..mid + 1] == "0" { "1" } else { "0" };
    body.replace_range(mid..mid + 1, c);
    v["body"] = body.into();
    let first = v.to_string();
    let dir = std::env::temp_dir().join("meme-node-tamper.txt");
    std::fs::write(&dir, first).unwrap();
    let r = run(dir.to_str().unwrap(), false);
    assert!(r.failed() > 0);
}

#[test]
fn tdh_rule_id_matches_real_cycle_files() {
    // cycle-20780..20784.json on mainnet all carry tdh_rule_id 0x772d61ed...18ab3f (spec repo, PR #7).
    use meme_node::tdh::registry::{registry, rule_id};
    let r = registry(None).unwrap();
    assert_eq!(hex::encode(rule_id(&r, "tdh-v1.4")), "772d61ed465c80ed3a801927d81183895e4d1f37b069bb9ceaef959a7418ab3f");
}

#[test]
fn proposer_model_reproduces_rules_1_and_2() {
    // Independent re-derivation of spec PROPOSER.md section 0: R = network id, anchor mix from anchor.bin, mix of
    // epoch E-2, day-20769 roster. Canonical chain = ancestors of the tip via parent links. Must predict the
    // proposer of all 9541 blocks of rules 1 and 2; the next block (rule 3) is the open break.
    use meme_node::consensus::{model, roster, scan};
    use std::path::Path;
    if !Path::new("testdata/consensus/headers-parents-9542.txt").exists() {
        eprintln!("testdata/consensus/headers-parents-9542.txt not present (header scan lives in the spec repo, see docs/CHAIN-DATA.md): skipped");
        return;
    }
    let (chain, _) = scan::load_parents(Path::new("testdata/consensus/headers-parents-9542.txt")).unwrap();
    assert_eq!(chain.len(), 9543);
    let bin = meme_node::hash::unhex(std::fs::read_to_string("testdata/consensus/anchor.hex").unwrap().trim()).unwrap();
    let anchor = model::anchor_mix(&model::genesis_files_root(&bin).unwrap());
    let rosters = roster::load_dir(Path::new("testdata/consensus/rosters")).unwrap();
    let s = model::summarize(&model::predict(&chain, &anchor, &rosters));
    assert_eq!((s.matched, s.scored), (9541, 9541));
}

#[test]
fn seg_scan_recovers_sample_blocks() {
    use meme_node::data::{BlockSource, DumpFile, SegDir};
    let blocks = DumpFile("testdata/blocks-dump.txt".into()).blocks().unwrap();
    let dir = std::env::temp_dir().join(format!("meme-seg-{}", std::process::id()));
    std::fs::create_dir_all(dir.join("sub")).unwrap();
    let mut f = vec![0u8; 4];
    for b in &blocks {
        f.extend([0x41, 0x01, 0x00, 0x01]);
        f.extend(&b.header);
        f.extend([0x41, 0x02]);
        f.extend(&b.body);
        f.extend([0, 1, 2]);
    }
    std::fs::write(dir.join("sub/0.seg"), f).unwrap();
    let got = SegDir { dir: dir.clone(), range: None }.blocks().unwrap();
    std::fs::remove_dir_all(&dir).ok();
    assert_eq!(got.len(), blocks.len());
    assert!(got.iter().zip(&blocks).all(|(a, b)| a.header == b.header && a.body == b.body));
}

#[test]
fn finality_step_replays_stored_records() {
    let r = meme_node::consensus::ffg::replay_bundled();
    assert!(r.steps >= 40 && r.matched == r.steps, "{:?}", r.mismatches);
}
