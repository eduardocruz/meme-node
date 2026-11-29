//! Replays the archived chain (39,200 canonical blocks) through the Meme Watcher node with no network, then restarts it
//! from the checkpoint. Runs with `MEME_DATA=<spec>/spec/data` (skips without it).
use meme_node::follower::blocks::BlockMessage;
use meme_node::light::{archive, LightNode, NodeCfg};
use std::path::PathBuf;

fn data() -> Option<PathBuf> {
    std::env::var("MEME_DATA").ok().map(PathBuf::from).filter(|p| p.join("canonical-chain.txt").exists())
}

fn tmp(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("meme-light-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    p
}

#[test]
fn replay_archive_and_resume() {
    let Some(d) = data() else {
        eprintln!("MEME_DATA not set: skipped");
        return;
    };
    let limit: u64 = std::env::var("MEME_LIGHT_LIMIT").ok().and_then(|x| x.parse().ok()).unwrap_or(u64::MAX);
    let dir = tmp("replay");
    let state = std::env::var("MEME_STATE").ok().map(PathBuf::from);
    let cfg = NodeCfg { state_dir: state, ..Default::default() };
    let mut node = LightNode::open(&dir, cfg.clone()).unwrap();
    let t0 = std::time::Instant::now();
    let mut n = 0u64;
    let mut hard = 0;
    archive::for_each_canonical(&d, |h, raw| {
        if h >= limit {
            return Ok(());
        }
        let m = BlockMessage::parse(&raw)?;
        let rep = node.on_chain_block(&m, &raw);
        if !rep.accepted {
            hard += 1;
            eprintln!("REFUSED {h}: {:?}", rep.failures);
        }
        n += 1;
        Ok(())
    })
    .unwrap();
    node.checkpoint().unwrap();
    let secs = t0.elapsed().as_secs_f64();
    for l in node.drain_log().iter().take(30) {
        eprintln!("{l}");
    }
    eprintln!("{}", node.write_status());
    eprintln!("replayed {n} blocks in {secs:.1}s = {:.0} blocks/s", n as f64 / secs);
    assert_eq!(hard, 0, "no block of the canonical archive may be refused");
    let s = node.status();
    assert_eq!(s.hard_refusals, 0);

    // the three heights of /api/status
    let hs = node.heights();
    assert_eq!(hs.verified, node.tip().map(|t| t.0));
    let (v, f, h) = (hs.verified.unwrap(), hs.finalized.expect("finalized height"), hs.head.unwrap());
    assert!(f <= v && v <= h, "finalized {f} <= verified {v} <= head {h}");
    assert!(f > 0 || limit < 200, "something was finalized");
    eprintln!("heights: verified {v} finalized {f} head {h}");
    // restart from the checkpoint: same tip, same finality
    let tip = node.tip();
    drop(node);
    let node2 = LightNode::open(&dir, cfg).unwrap();
    assert_eq!(node2.tip(), tip);
    let s2 = node2.status();
    assert_eq!(s2.finalized_epoch, s.finalized_epoch);
    assert_eq!(s2.justified_epoch, s.justified_epoch);
    assert_eq!(s2.head, s.head);
    assert_eq!(s2.checks, s.checks);
    assert_eq!(node2.heights().finalized, Some(f));
    assert_eq!(node2.heights().verified, Some(v));
}

#[test]
fn tampered_blocks_are_refused_loudly_and_the_chain_continues() {
    let Some(d) = data() else {
        eprintln!("MEME_DATA not set: skipped");
        return;
    };
    let mut chain = Vec::new();
    archive::for_each_canonical_until(&d, 40, |_, raw| {
        chain.push(raw);
        Ok(())
    })
    .unwrap();
    let dir = tmp("tamper");
    let mut node = LightNode::open(&dir, NodeCfg::default()).unwrap();
    for raw in &chain[..20] {
        assert!(node.on_chain_block(&BlockMessage::parse(raw).unwrap(), raw).accepted);
    }
    // body bit flip: body root mismatch
    let mut bad_body = chain[20].clone();
    let n = bad_body.len() - 1;
    bad_body[n] ^= 1;
    let rep = node.on_chain_block(&BlockMessage::parse(&bad_body).unwrap(), &bad_body);
    assert!(!rep.accepted && rep.failures.iter().any(|f| f.check == "body_root"), "{rep:?}");
    // signature bit flip: refused by the proposal signature check
    let mut sig = BlockMessage::parse(&chain[20]).unwrap();
    sig.header.signature[7] ^= 1;
    let rep = node.v.on_block(&sig);
    assert!(!rep.accepted && rep.failures.iter().any(|f| f.check == "proposal_sig"), "{rep:?}");
    // a block that skips ahead is refused as a parent failure
    let rep = node.on_chain_block(&BlockMessage::parse(&chain[22]).unwrap(), &chain[22]);
    assert!(!rep.accepted && rep.failures.iter().any(|f| f.check == "parent"));
    assert_eq!(node.status().hard_refusals, 3);
    assert!(node.status().verify_failures >= 3);
    assert!(node.drain_log().iter().any(|l| l.contains("FAIL block 20")));
    // the genuine block 20 and the rest still go through; a repeat is a duplicate, not a failure
    for raw in &chain[20..40] {
        assert!(node.on_chain_block(&BlockMessage::parse(raw).unwrap(), raw).accepted);
    }
    let rep = node.on_chain_block(&BlockMessage::parse(&chain[39]).unwrap(), &chain[39]);
    assert!(rep.duplicate && !rep.accepted);
    assert_eq!(node.tip().unwrap().0, 39);
    // a chain that does not start at the mainnet genesis is refused
    let dir2 = tmp("notgenesis");
    let mut other = LightNode::open(&dir2, NodeCfg::default()).unwrap();
    let rep = other.on_chain_block(&BlockMessage::parse(&chain[5]).unwrap(), &chain[5]);
    assert!(!rep.accepted && other.tip().is_none());
}
