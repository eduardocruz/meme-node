//! Runs the blocks of `tools/official-harness/src/bin/synthactivate.rs` (official code, empty blocks across a rule switch) through the Watcher's executor from the same kept
//! seed, and compares every state root: "matches the answer key (synthetic)". args: <work dir> <kept dir> <tdh dir> <blocks.jsonl>
use meme_node::follower::blocks::BlockMessage;
use meme_node::light::exec_check::{ExecCheck, ExecOutcome};

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let mut ex = ExecCheck::open_from_kept(a[0].as_ref(), a[1].as_ref(), u64::MAX, vec![a[2].clone().into()]).expect("open");
    let (mut n, mut ok) = (0u64, 0u64);
    for l in std::fs::read_to_string(&a[3]).unwrap().lines() {
        let j: serde_json::Value = serde_json::from_str(l).unwrap();
        let m = BlockMessage::parse(&hex::decode(j["block"].as_str().unwrap()).unwrap()).expect("parse");
        assert_eq!(hex::encode(m.root), j["root"].as_str().unwrap(), "block root");
        n += 1;
        match ex.on_block(&m.header, &m.root, &m.body) {
            ExecOutcome::Match => ok += 1,
            o => {
                println!("h {} slot {} rule {}: {o:?}", m.header.height, j["slot"], j["rule"]);
                break;
            }
        }
    }
    println!("state_root matched {ok}/{n}");
}
