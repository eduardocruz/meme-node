//! A restart keeps the catch-up progress: the verified tip (height, slot, root) is in `light/checkpoint.json`, which `LightNode::checkpoint` writes every
//! 256 accepted blocks, every 30 s by the live follower, and when the follower stops. A start finds it and carries on from there instead of from genesis;
//! a checkpoint that cannot be read stops the start with a message and is never silently replaced by a start from genesis.
use meme_node::light::verifier::Tip;
use meme_node::light::{LightNode, NodeCfg};
use std::path::PathBuf;

fn tmp(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("meme-restart-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn a_restart_resumes_from_the_saved_tip_and_a_second_restart_does_too() {
    let dir = tmp("resume");
    let mut node = LightNode::open(&dir, NodeCfg::default()).unwrap();
    assert!(node.tip().is_none(), "a first start has no tip");
    node.v.tip = Some(Tip { height: 59_576, slot: 63_727, root: [7; 32] });
    node.checkpoint().unwrap();
    drop(node);
    for round in 0..2 {
        let mut node = LightNode::open(&dir, NodeCfg::default()).unwrap();
        assert_eq!(node.tip(), Some((59_576, [7; 32])), "round {round}: the tip is the saved one, not genesis");
        assert_eq!(node.tip_slot(), Some(63_727));
        assert_eq!(node.heights().verified, Some(59_576));
        assert!(node.drain_log().iter().any(|l| l.contains("resumed from checkpoint at height 59576")), "the log says it resumed");
        node.checkpoint().unwrap(); // a restart that saves again keeps the same progress
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn an_unreadable_checkpoint_stops_the_start_instead_of_resetting_to_genesis() {
    let dir = tmp("corrupt");
    let mut node = LightNode::open(&dir, NodeCfg::default()).unwrap();
    node.v.tip = Some(Tip { height: 100, slot: 120, root: [1; 32] });
    node.checkpoint().unwrap();
    drop(node);
    std::fs::write(dir.join("light/checkpoint.json"), b"{ not json").unwrap();
    let err = LightNode::open(&dir, NodeCfg::default()).err().expect("must not start from genesis silently");
    assert!(format!("{err:#}").contains("checkpoint.json"), "{err:#}");
    assert!(dir.join("light/checkpoint.json").exists(), "the file is left for the operator");
    let _ = std::fs::remove_dir_all(&dir);
}
