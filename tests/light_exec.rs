//! Executor-verified level of the light node (docs/LIGHT-MODE.md): synthetic cases that need no archive, and `MEME_DATA`-gated runs on the real chain.
//!
//! The rule under test is fail closed: the executor level can add a `Pass` only when the re-derived state root equals the header's, and no outcome of
//! it (mismatch, skip, halt, missing data, restart) ever turns into a verified claim or changes what the verifier accepts.
use meme_node::beside::ListAcc;
use meme_node::body;
use meme_node::diskstate::{DiskCfg, DiskState};
use meme_node::execute::{canonical_blocks, run, Opts, Resume, RESUME_FILE};
use meme_node::follower::blocks::BlockMessage;
use meme_node::hash::*;
use meme_node::header::{self, block_root, parse_header};
use meme_node::light::exec_check::{ExecCheck, ExecOutcome, DIVERGED_FILE};
use meme_node::light::refdata::RefData;
use meme_node::light::verifier::{LightVerifier, Tip};
use meme_node::light::{LightNode, NodeCfg};
use meme_node::state_predict::DayW;
use meme_node::statestore::StateStore;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

const DST: &[u8] = b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";
const TIP_H: u64 = 100;
const TIP_SLOT: u64 = 5000;
const TIP_ROOT: B32 = [9; 32];

fn tmp(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("meme-light-exec-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// A seed directory like `meme-node execute --save-resume` leaves: an (empty) store at `height` and the resume record. An empty store is enough for
/// every case that must NOT execute; it cannot produce a Match, which is the point.
fn seed(dir: &Path, height: u64, root: B32) {
    let mut ds = DiskState::open(dir, DiskCfg { fsync: false, ..DiskCfg::default() }).unwrap();
    ds.apply_commit(height, &[]).unwrap();
    ds.checkpoint().unwrap();
    drop(ds);
    Resume { height, block_root: root, state_root: [0; 32], th: ListAcc::default(), td: ListAcc::default(), b32: [0; 32], rosters: BTreeMap::new(), dw: BTreeMap::new(), parent_slot: Some(TIP_SLOT) }.save(dir).unwrap();
}

struct Chain {
    sk: blst::min_pk::SecretKey,
    pk: Vec<u8>,
}

impl Chain {
    fn new() -> Self {
        let sk = blst::min_pk::SecretKey::key_gen(&[7u8; 32], &[]).unwrap();
        let pk = sk.sk_to_pk().to_bytes().to_vec();
        Chain { sk, pk }
    }
}

fn section(sid: u16, items: &[Vec<u8>]) -> Vec<u8> {
    let mut o = sid.to_be_bytes().to_vec();
    o.extend((items.len() as u32).to_be_bytes());
    for it in items {
        o.extend((it.len() as u32).to_be_bytes());
        o.extend(it);
    }
    o
}

fn ctx(slot: u64, rule: u32, parent: &B32) -> Vec<u8> {
    let ms = 1_794_571_200_000u64 + 30_000 * slot;
    let mut c = Vec::new();
    c.extend(slot.to_be_bytes());
    c.extend(ms.to_be_bytes());
    c.extend((slot / 8).to_be_bytes());
    c.extend(((ms / 86_400_000) as u32).to_be_bytes());
    c.extend(rule.to_be_bytes());
    c.extend(parent);
    c.resize(128, 0);
    c
}

fn plain_body(slot: u64, rule: u32, parent: &B32) -> Vec<u8> {
    let mut b = 1u16.to_be_bytes().to_vec();
    b.extend(1u32.to_be_bytes());
    b.extend(section(1, &[ctx(slot, rule, parent)]));
    b
}

/// A validly signed empty block (the test key is in the verifier's key map).
fn block_raw(c: &Chain, parent: &B32, height: u64, slot: u64, rule: u32) -> (BlockMessage, Vec<u8>) {
    let body = plain_body(slot, rule, parent);
    let root_of_body = body::body_root(&body::parse_body(&body).unwrap().sections).unwrap();
    let mut h = Vec::new();
    h.extend(NETWORK_ID);
    h.extend(rule.to_be_bytes());
    h.extend(slot.to_be_bytes());
    h.extend(height.to_be_bytes());
    h.extend(parent);
    h.extend(header::key_id(&c.pk));
    h.extend(c.sk.sign(&header::randao_msg(slot), DST, &[]).to_bytes());
    h.extend([0u8; 32]); // state root: a value no executor of this empty store reproduces
    h.extend(root_of_body);
    h.extend(EMPTY_RESULTS_ROOT);
    h.extend(((body.len() + 2) as u32).to_be_bytes());
    h.extend(0u16.to_be_bytes());
    h.extend(0u32.to_be_bytes());
    h.extend([0u8; 96]);
    let root = header::block_root(&header::parse_header(&h).unwrap());
    let n = h.len();
    h[n - 96..].copy_from_slice(&c.sk.sign(&header::proposal_msg(slot, &root), DST, &[]).to_bytes());
    let raw = BlockMessage::encode(&h, &body);
    (BlockMessage::parse(&raw).unwrap(), raw)
}

fn block(c: &Chain, parent: &B32, height: u64, slot: u64, rule: u32) -> BlockMessage {
    block_raw(c, parent, height, slot, rule).0
}

fn node_with_exec(c: &Chain, tag: &str, tip: (u64, u64)) -> (LightNode, PathBuf, PathBuf) {
    let (dir, sd) = (tmp(tag), tmp(&format!("{tag}-seed")));
    seed(&sd, tip.0, TIP_ROOT);
    let mut node = LightNode::open(&dir, NodeCfg { exec_dir: Some(sd.clone()), ..Default::default() }).unwrap();
    node.v.tip = Some(Tip { height: tip.0, slot: tip.1, root: TIP_ROOT });
    node.v.rd.pubkeys.insert(header::key_id(&c.pk), c.pk.clone());
    (node, dir, sd)
}

#[test]
fn off_by_default_nothing_is_recorded() {
    let c = Chain::new();
    let dir = tmp("off");
    let mut node = LightNode::open(&dir, NodeCfg::default()).unwrap();
    node.v.tip = Some(Tip { height: TIP_H, slot: TIP_SLOT, root: TIP_ROOT });
    node.v.rd.pubkeys.insert(header::key_id(&c.pk), c.pk.clone());
    let rule = node.v.rd.rule_at(TIP_SLOT + 1);
    let (m, raw) = block_raw(&c, &TIP_ROOT, TIP_H + 1, TIP_SLOT + 1, rule);
    let rep = node.on_chain_block(&m, &raw);
    assert!(rep.accepted, "{rep:?}");
    assert!(rep.skips.iter().all(|s| s.0 != "exec_root") && rep.failures.iter().all(|f| f.check != "exec_root"));
    assert!(!node.v.counters.contains_key("exec_root"));
    let j: serde_json::Value = serde_json::from_str(&node.write_status()).unwrap();
    assert!(j.get("exec").is_none(), "the executor block is absent unless the level is on");
    assert!(!dir.join("light/exec").exists());
    let _ = std::fs::remove_dir_all(&dir);
}

/// With the level on and a pre-state that cannot execute the block: the verifier's verdict is unchanged (accepted, same failures), the executor check is a
/// Skip or Fail but never a Pass, nothing is marked re-executed, the state says so, and a restart keeps saying so.
#[test]
fn executor_failure_never_becomes_verified_and_never_changes_the_verifier() {
    let c = Chain::new();
    let (mut node, dir, sd) = node_with_exec(&c, "fail-closed", (TIP_H, TIP_SLOT));
    assert!(node.drain_log().iter().any(|l| l.contains("executor level on") && l.contains("NOT a check of signatures")));
    let rule = node.v.rd.rule_at(TIP_SLOT + 1);
    let (m, raw) = block_raw(&c, &TIP_ROOT, TIP_H + 1, TIP_SLOT + 1, rule);
    let rep = node.on_chain_block(&m, &raw);
    assert!(rep.accepted, "the executor level never refuses a block: {rep:?}");
    let t = node.v.counters.get("exec_root").cloned().unwrap_or_default();
    assert_eq!(t.pass, 0, "{t:?}");
    assert_eq!(t.skip + t.fail, 1);
    let ex = node.v.exec.as_ref().unwrap().status();
    assert_eq!((ex.reexecuted_height, ex.matched), (None, 0));
    assert!(ex.halted.is_some() || ex.mismatched > 0 || !ex.failures.is_empty(), "{ex:?}");
    assert_ne!(ex.state, "tracking");
    // the next block is not compared either, and says why
    let (m2, raw2) = block_raw(&c, &m.root, TIP_H + 2, TIP_SLOT + 2, rule);
    let rep2 = node.on_chain_block(&m2, &raw2);
    assert!(rep2.accepted);
    assert_eq!(node.v.counters["exec_root"].pass, 0);
    let j: serde_json::Value = serde_json::from_str(&node.write_status()).unwrap();
    assert_eq!(j["exec"]["level"], "state_root_reexecuted");
    assert!(j["exec"]["reexecuted_height"].is_null());
    assert_eq!(j["verified_height"], TIP_H + 2, "the verifier's own height is unaffected");
    // restart: the work copy, not the seed, is what is opened; the verdict stays "not re-executed"
    node.checkpoint().unwrap();
    drop(node);
    // (a block that moved the store without a comparison leaves a marker: the level then stays off, with the reason in the log)
    let mut node = LightNode::open(&dir, NodeCfg { exec_dir: Some(sd.clone()), ..Default::default() }).unwrap();
    match node.v.exec.as_ref() {
        Some(e) => assert_eq!(e.status().reexecuted_height, None),
        None => assert!(node.drain_log().iter().any(|l| l.contains("executor level OFF"))),
    }
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&sd);
}

/// A rule above the executor's (21; rules 6..20 are modelled, 11..19 as rule 10 plus the official schedule entries) and the rule-6 identity import: the executor lacks them, so the block is partly verified (reported once, at the stop), never a Pass.
#[test]
fn rules_the_executor_lacks_make_the_block_partial() {
    let c = Chain::new();
    for (tag, tip_h, slot, rule, want) in [("rule21", 43_900u64, 47_600u64, 21u32, "header rule 21"), ("import", 43_510, 47_521, 6, "identity import")] {
        let (dir, sd) = (tmp(tag), tmp(&format!("{tag}-seed")));
        seed(&sd, tip_h, TIP_ROOT);
        let mut v = LightVerifier::new(RefData::bundled().unwrap());
        v.tip = Some(Tip { height: tip_h, slot: slot - 2, root: TIP_ROOT });
        v.rd.pubkeys.insert(header::key_id(&c.pk), c.pk.clone());
        v.exec = Some(ExecCheck::open(&dir, Some(&sd), vec![dir.clone()]).unwrap());
        let m = block(&c, &TIP_ROOT, tip_h + 1, slot, rule);
        let rep = v.on_block(&m);
        assert!(rep.accepted, "{tag}: {rep:?}");
        assert!(rep.skips.iter().any(|s| s.0 == "exec_root" && s.1.contains(want)), "{tag}: {:?}", rep.skips);
        assert!(rep.partial.iter().any(|p| p.contains("state root not re-executed from here") && p.contains(want)), "{tag}: {:?}", rep.partial);
        assert!(v.compat.needs_update, "{tag}");
        assert_eq!(v.counters["exec_root"].pass, 0);
        // the following block repeats the reason as a plain skip and is not counted partial a second time
        let m2 = block(&c, &m.root, tip_h + 2, slot + 1, rule);
        let rep2 = v.on_block(&m2);
        assert!(rep2.skips.iter().any(|s| s.0 == "exec_root" && s.1.contains("ledger check skipped")), "{tag}: {:?}", rep2.skips);
        assert!(!rep2.partial.iter().any(|p| p.contains("state root not re-executed")));
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&sd);
    }
}

#[test]
fn gap_wrong_parent_and_old_blocks_are_handled_without_a_pass() {
    let c = Chain::new();
    let go = |tag: &str| {
        let (dir, sd) = (tmp(tag), tmp(&format!("{tag}-seed")));
        seed(&sd, TIP_H, TIP_ROOT);
        (ExecCheck::open(&dir, Some(&sd), vec![]).unwrap(), dir, sd)
    };
    // at or below the pre-state: skipped, the executor stays usable
    let (mut e, d1, s1) = go("old");
    let old = block(&c, &[1; 32], TIP_H, TIP_SLOT, 5);
    assert!(matches!(e.on_block(&old.header, &old.root, &old.body), ExecOutcome::Skip { unsupported: false, .. }));
    assert!(e.halted().is_none());
    // a gap halts it for good, with the way out in the reason
    let (mut e, d2, s2) = go("gap");
    let far = block(&c, &TIP_ROOT, TIP_H + 3, TIP_SLOT + 3, 5);
    match e.on_block(&far.header, &far.root, &far.body) {
        ExecOutcome::Skip { why, .. } => assert!(why.contains("gap") && why.contains("--save-resume"), "{why}"),
        o => panic!("{o:?}"),
    }
    assert!(e.halted().is_some());
    // a block that does not build on the pre-state's block: the store is not on this chain
    let (mut e, d3, s3) = go("fork");
    let other = block(&c, &[1; 32], TIP_H + 1, TIP_SLOT + 1, 5);
    match e.on_block(&other.header, &other.root, &other.body) {
        ExecOutcome::Skip { why, .. } => assert!(why.contains("not on this chain"), "{why}"),
        o => panic!("{o:?}"),
    }
    // a block that builds on it but that the (empty) store cannot execute: never a Match, never a panic
    let (mut e, d4, s4) = go("empty");
    let next = block(&c, &TIP_ROOT, TIP_H + 1, TIP_SLOT + 1, 5);
    assert_ne!(e.on_block(&next.header, &next.root, &next.body), ExecOutcome::Match);
    assert_eq!(e.status().matched, 0);
    for d in [d1, s1, d2, s2, d3, s3, d4, s4] {
        let _ = std::fs::remove_dir_all(d);
    }
}

#[test]
fn a_bad_or_diverged_store_is_refused_not_trusted() {
    // the store and the resume record disagree (an interrupted write)
    let (dir, sd) = (tmp("seq"), tmp("seq-seed"));
    seed(&sd, TIP_H, TIP_ROOT);
    let mut r = Resume::load(&sd).unwrap();
    r.height = TIP_H + 1;
    r.save(&sd).unwrap();
    let e = ExecCheck::open(&dir, Some(&sd), vec![]).err().expect("must refuse").to_string();
    assert!(e.contains("seq") && e.contains("interrupted"), "{e}");
    // no seed at all
    assert!(ExecCheck::open(&tmp("noseed"), None, vec![]).is_err());
    // a seed without a resume record
    let nores = tmp("nores");
    assert!(ExecCheck::open(&tmp("nores-work"), Some(&nores), vec![]).is_err());
    // the diverged marker keeps a store that stopped matching from being used again
    let (dir2, sd2) = (tmp("div"), tmp("div-seed"));
    seed(&sd2, TIP_H, TIP_ROOT);
    drop(ExecCheck::open(&dir2, Some(&sd2), vec![]).unwrap());
    std::fs::write(dir2.join(DIVERGED_FILE), &format!("height 101 state root: executed .. header ..\nversion {}\n", meme_node::light::exec_check::BUILD_VERSION)).unwrap();
    let e = ExecCheck::open(&dir2, Some(&sd2), vec![]).err().expect("must refuse").to_string();
    assert!(e.contains("stopped matching"), "{e}");
    // and the LightNode turns that into "executor level OFF" in its log instead of failing to start
    let (nd, nsd) = (tmp("div-node"), tmp("div-node-seed"));
    seed(&nsd, TIP_H, TIP_ROOT);
    drop(LightNode::open(&nd, NodeCfg { exec_dir: Some(nsd.clone()), ..Default::default() }).unwrap());
    std::fs::write(nd.join("light/exec").join(DIVERGED_FILE), format!("height 101\nversion {}\n", meme_node::light::exec_check::BUILD_VERSION)).unwrap();
    let mut node = LightNode::open(&nd, NodeCfg { exec_dir: Some(nsd.clone()), ..Default::default() }).unwrap();
    assert!(node.v.exec.is_none());
    assert!(node.drain_log().iter().any(|l| l.contains("executor level OFF") && l.contains("stopped matching")));
    let _ = std::fs::remove_dir_all(nd);
    let _ = std::fs::remove_dir_all(nsd);
    for d in [dir, sd, dir2, sd2] {
        let _ = std::fs::remove_dir_all(d);
    }
    let _ = std::fs::remove_dir_all(std::env::temp_dir().join("meme-light-exec-div-node"));
}

#[test]
fn resume_record_round_trips() {
    let mut th = ListAcc::default();
    th.push([1; 32]);
    th.push([2; 32]);
    th.push([3; 32]);
    let mut w = DayW::default();
    w.w.insert([4; 32], 10);
    w.act.insert([4; 32], 0);
    let r = Resume { height: 43875, block_root: [5; 32], state_root: [6; 32], th: th.clone(), td: ListAcc::default(), b32: [7; 32], rosters: BTreeMap::from([(20790u64, vec![[4u8; 32], [8; 32]])]), dw: BTreeMap::from([(20790u64, w)]), parent_slot: Some(47_000) };
    let back = Resume::from_json(&r.to_json()).unwrap();
    assert_eq!((back.height, back.block_root, back.state_root, back.b32, back.parent_slot), (43875, [5; 32], [6; 32], [7; 32], Some(47_000)));
    assert_eq!((back.th.count, back.th.peaks.clone()), (th.count, th.peaks.clone()));
    assert_eq!(back.rosters, r.rosters);
    assert_eq!(back.dw[&20790].w[&[4; 32]], 10);
    assert!(Resume::from_json(&serde_json::json!({"version": 2})).is_err());
    let d = tmp("resume-file");
    r.save(&d).unwrap();
    assert!(d.join(RESUME_FILE).exists() && Resume::load(&d).is_ok());
    let _ = std::fs::remove_dir_all(&d);
}

// ------------------------------------------------------------------------------------------------ MEME_DATA

fn feed(e: &mut ExecCheck, blocks: &BTreeMap<u64, (Vec<u8>, Vec<u8>)>, range: std::ops::RangeInclusive<u64>) -> Vec<(u64, ExecOutcome)> {
    let mut out = vec![];
    for h in range {
        let Some((hb, body)) = blocks.get(&h) else { break };
        let hdr = parse_header(hb).unwrap();
        let o = e.on_block(&hdr, &block_root(&hdr), body);
        let stop = o != ExecOutcome::Match;
        out.push((h, o));
        if stop {
            break;
        }
    }
    out
}

fn exec_opts(data: &Path, state_dir: PathBuf, to: u64) -> Opts {
    Opts { data: data.to_path_buf(), sf: None, state_dir, from: 37414, to, report: None, trace: None, verbose: false, no_borrowed: true, save_resume: true, snapshot: None, fee_cover: Default::default(), guess: Default::default() }
}

/// Archive blocks through the light executor, from a state `meme-node execute --save-resume` left: every root matches, a restart in the middle
/// continues from its own copy, and a header whose state root is changed is a Mismatch that halts the executor and blocks reuse of the store.
#[test]
fn archive_blocks_match_through_the_light_executor_across_a_restart() {
    let Some(data) = std::env::var("MEME_DATA").ok().map(PathBuf::from) else {
        eprintln!("MEME_DATA not set: skipping the archive run");
        return;
    };
    let pre = if data.join("bodies-all/bodies-39200-42391.txt.gz").exists() { 40_000 } else { 38_500 };
    let (seed_dir, work) = (tmp("arch-seed"), tmp("arch-work"));
    let _ = std::fs::remove_dir_all(&seed_dir); // `execute` wants a new directory
    let r = run(&exec_opts(&data, seed_dir.clone(), pre)).expect("execute");
    assert!(r.first_divergence.is_none(), "{:?}", r.first_divergence);
    assert!(seed_dir.join(RESUME_FILE).exists());
    let blocks = canonical_blocks(&data, pre + 1, pre + 80).expect("blocks");
    let tdh = vec![data.clone()];
    let mut e = ExecCheck::open(&work, Some(&seed_dir), tdh.clone()).unwrap();
    assert_eq!(e.height(), pre);
    let first = feed(&mut e, &blocks, pre + 1..=pre + 40);
    assert!(first.iter().all(|x| x.1 == ExecOutcome::Match) && first.len() == 40, "{first:?}");
    assert_eq!(e.status().reexecuted_height, Some(pre + 40));
    drop(e);
    // restart: no seed is needed any more, the work directory carries on
    let mut e = ExecCheck::open(&work, None, tdh.clone()).unwrap();
    assert_eq!(e.height(), pre + 40);
    let second = feed(&mut e, &blocks, pre + 41..=pre + 79);
    assert!(second.iter().all(|x| x.1 == ExecOutcome::Match) && second.len() == 39, "{second:?}");
    // a header with another state root: executed, different, halted, marker written, store not reusable, nothing after it is compared
    let (hb, body) = &blocks[&(pre + 80)];
    let mut hdr = parse_header(hb).unwrap();
    hdr.state_root[0] ^= 1;
    match e.on_block(&hdr, &block_root(&hdr), body) {
        ExecOutcome::Mismatch(w) => assert!(w.contains("state root"), "{w}"),
        o => panic!("{o:?}"),
    }
    let s = e.status();
    assert_eq!((s.state, s.mismatched, s.reexecuted_height), ("mismatch", 1, Some(pre + 79)));
    assert!(work.join(DIVERGED_FILE).exists());
    assert!(matches!(e.on_block(&hdr, &block_root(&hdr), body), ExecOutcome::Skip { .. }));
    assert!(ExecCheck::open(&work, None, tdh).is_err());
    for d in [seed_dir, work] {
        let _ = std::fs::remove_dir_all(d);
    }
}

/// The replay mode for blocks beyond 43875 (run-6 data): when the data folder holds canonical blocks past 43875, execute up to 43875 and carry on into
/// them through the light executor. It reports where the executor stops (a named reason) and asserts the one thing that must hold: no Mismatch.
/// Without such data it says so and passes (this is the test to run when a fresh export lands).
#[test]
fn blocks_beyond_43875_when_the_data_has_them() {
    let Some(data) = std::env::var("MEME_DATA").ok().map(PathBuf::from) else {
        eprintln!("MEME_DATA not set: skipping");
        return;
    };
    let Ok(blocks) = canonical_blocks(&data, 43_876, 43_876 + 2_000) else {
        eprintln!("no canonical blocks readable past 43875: skipping");
        return;
    };
    if !blocks.contains_key(&43_876) {
        eprintln!("the data folder ends at or before 43875: nothing to replay (ingest the run-6 export, docs/EXPORT-MAC.md)");
        return;
    }
    let (seed_dir, work) = (tmp("beyond-seed"), tmp("beyond-work"));
    let _ = std::fs::remove_dir_all(&seed_dir);
    let r = run(&exec_opts(&data, seed_dir.clone(), 43_875)).expect("execute");
    assert!(r.first_divergence.is_none(), "{:?}", r.first_divergence);
    let mut e = ExecCheck::open(&work, Some(&seed_dir), vec![data.clone()]).unwrap();
    let mut n = 0;
    for h in 43_876..=43_876 + 2_000 {
        let Some((hb, body)) = blocks.get(&h) else { break };
        let hdr = parse_header(hb).unwrap();
        match e.on_block(&hdr, &block_root(&hdr), body) {
            ExecOutcome::Match => n += 1,
            ExecOutcome::Mismatch(w) => panic!("block {h}: re-executed root differs from the header: {w}"),
            ExecOutcome::Skip { why, .. } => {
                eprintln!("beyond 43875: {n} block(s) matched, executor stops at {h}: {why}");
                break;
            }
        }
    }
    eprintln!("beyond 43875: {n} block(s) re-executed and equal to their headers");
    for d in [seed_dir, work] {
        let _ = std::fs::remove_dir_all(d);
    }
}

/// A failure with a kept snapshot above it re-anchors from the periodic check alone: no new block arrives (the follower may be stalled on a fork, or all the
/// blocks may already be local).
#[test]
fn a_failure_with_a_kept_snapshot_above_it_re_anchors_without_a_new_block() {
    let c = Chain::new();
    let (dir, sd, kept) = (tmp("tick"), tmp("tick-seed"), tmp("tick-kept"));
    seed(&sd, TIP_H, TIP_ROOT);
    let mut node = LightNode::open(&dir, NodeCfg { exec_dir: Some(sd.clone()), kept_dir: Some(kept.clone()), ..Default::default() }).unwrap();
    node.v.tip = Some(Tip { height: TIP_H, slot: TIP_SLOT, root: TIP_ROOT });
    node.v.rd.pubkeys.insert(header::key_id(&c.pk), c.pk.clone());
    let rule = node.v.rd.rule_at(TIP_SLOT + 1);
    let (m1, r1) = block_raw(&c, &TIP_ROOT, TIP_H + 1, TIP_SLOT + 1, rule);
    assert!(node.on_chain_block(&m1, &r1).accepted);
    let (m2, r2) = block_raw(&c, &m1.root, TIP_H + 2, TIP_SLOT + 2, rule);
    assert!(node.on_chain_block(&m2, &r2).accepted);
    assert!(node.v.exec.as_ref().unwrap().skipping(), "the first block could not be matched: waiting behind it");
    assert!(!node.exec_tick(), "no snapshot above the failure yet: nothing to do");
    // a kept snapshot of the chain's own state at the tip (102) appears; nothing else happens
    let (sd2, wk) = (tmp("tick-seed2"), tmp("tick-keeper"));
    seed(&sd2, TIP_H + 2, m2.root);
    ExecCheck::open(&wk.join("exec"), Some(&sd2), vec![]).unwrap().keep_snapshot(&kept).unwrap();
    assert!(node.exec_tick(), "re-anchored with no new block");
    let ex = node.v.exec.as_ref().unwrap();
    assert!(!ex.skipping());
    assert_eq!(ex.height(), TIP_H + 2);
    assert_eq!(ex.status().failures[0].anchor_height, Some(TIP_H + 2));
    assert!(node.drain_log().iter().any(|l| l.contains("re-anchored on the kept snapshot at height 102")));
    for d in [dir, sd, kept, sd2, wk] {
        let _ = std::fs::remove_dir_all(d);
    }
}
