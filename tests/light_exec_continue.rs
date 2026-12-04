//! A state-root mismatch never stops the executor level (docs/EXECUTOR.md, update 14q): the block is recorded, the blocks behind it are skipped, and the executor re-anchors on the
//! next kept snapshot above it and matches again. Synthetic chain (empty store with the roster records the commitment needs).
use meme_node::beside::ListAcc;
use meme_node::body;
use meme_node::diskstate::{DiskCfg, DiskState};
use meme_node::execute::Resume;
use meme_node::follower::blocks::BlockMessage;
use meme_node::hash::*;
use meme_node::header;
use meme_node::light::exec_check::{ExecCheck, ExecOutcome};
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
    // the commitment needs the roster record of the block's day (and the next day's); a tiny store with just those is enough for an empty block
    let day = ((1_794_571_200_000u64 + 30_000 * TIP_SLOT) / 86_400_000) as u32;
    let rec = |d: u32| ([&[0x0c, 0x17][..], &d.to_be_bytes()].concat(), Some(vec![0x0c, 0x17, 0, 1].into_iter().chain([d as u8; 32]).chain([0u8; 65]).collect::<Vec<u8>>()));
    ds.apply_commit(height, &[rec(day), rec(day + 1)]).unwrap();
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
fn block_raw(c: &Chain, parent: &B32, height: u64, slot: u64, rule: u32, state_root: B32) -> (BlockMessage, Vec<u8>) {
    block_raw_body(c, plain_body(slot, rule, parent), parent, height, slot, rule, state_root)
}

fn block_raw_body(c: &Chain, body: Vec<u8>, parent: &B32, height: u64, slot: u64, rule: u32, state_root: B32) -> (BlockMessage, Vec<u8>) {
    let root_of_body = body::body_root(&body::parse_body(&body).unwrap().sections).unwrap();
    let mut h = Vec::new();
    h.extend(NETWORK_ID);
    h.extend(rule.to_be_bytes());
    h.extend(slot.to_be_bytes());
    h.extend(height.to_be_bytes());
    h.extend(parent);
    h.extend(header::key_id(&c.pk));
    h.extend(c.sk.sign(&header::randao_msg(slot), DST, &[]).to_bytes());
    h.extend(state_root);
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

fn block(c: &Chain, parent: &B32, height: u64, slot: u64, rule: u32, state_root: B32) -> BlockMessage {
    block_raw(c, parent, height, slot, rule, state_root).0
}

/// The state root the executor computes for `b` on the store of `seed_dir` (read from the mismatch message of a block with a wrong root).
fn executed_root(seed_dir: &Path, b: &BlockMessage, tag: &str) -> B32 {
    let root = tmp(&format!("probe-work-{tag}"));
    let work = root.join("exec");
    let mut e = ExecCheck::open(&work, Some(seed_dir), vec![]).unwrap();
    let why = match e.on_block(&b.header, &b.root, &b.body) {
        ExecOutcome::Mismatch(w) => w,
        o => panic!("{o:?}"),
    };
    let hex = why.split("executed ").nth(1).unwrap().split(' ').next().unwrap().to_string();
    let _ = std::fs::remove_dir_all(&root);
    unhex32(&hex).unwrap()
}

#[test]
fn a_mismatch_is_recorded_skipped_and_the_executor_re_anchors_on_a_kept_snapshot() {
    let c = Chain::new();
    let rule = 5;
    let z = [0u8; 32];
    // the chain: 101 (executes to a different root than the header's), 102, 103 (the kept snapshot's block), 104 (matches on the snapshot)
    let b1 = block(&c, &TIP_ROOT, TIP_H + 1, TIP_SLOT + 1, rule, z);
    let b2 = block(&c, &b1.root, TIP_H + 2, TIP_SLOT + 2, rule, z);
    let b3 = block(&c, &b2.root, TIP_H + 3, TIP_SLOT + 3, rule, z);
    let (sd1, sd3, dir, kept) = (tmp("c-seed1"), tmp("c-seed3"), tmp("c-work"), tmp("c-kept"));
    seed(&sd1, TIP_H, TIP_ROOT);
    seed(&sd3, TIP_H + 3, b3.root);
    let b4_probe = block(&c, &b3.root, TIP_H + 4, TIP_SLOT + 4, rule, z);
    let b4 = block(&c, &b3.root, TIP_H + 4, TIP_SLOT + 4, rule, executed_root(&sd3, &b4_probe, "a"));
    // a kept snapshot of the chain's own state at 103
    {
        let wk = tmp("c-keeper");
        let mut k = ExecCheck::open(&wk.join("exec"), Some(&sd3), vec![]).unwrap();
        k.keep_snapshot(&kept).unwrap();
        let _ = std::fs::remove_dir_all(&wk);
    }
    let mut e = ExecCheck::open(&dir.join("exec"), Some(&sd1), vec![]).unwrap();
    // 1. the mismatch: recorded, not halting
    assert!(matches!(e.on_block(&b1.header, &b1.root, &b1.body), ExecOutcome::Mismatch(_)));
    assert!(e.halted().is_none(), "a mismatch never halts the executor");
    assert!(e.skipping());
    let st = e.status();
    assert_eq!((st.state, st.mismatched, st.failures.len()), ("mismatch", 1, 1));
    let f = &st.failures[0];
    assert_eq!((f.height, f.kind.as_str(), f.anchor_height), (101, "state_root_mismatch", None));
    assert!(f.predicted_root.is_some() && f.header_root.as_deref() == Some(&hex::encode(z)[..]));
    let saved: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(dir.join("exec-failures.json")).unwrap()).unwrap();
    assert_eq!(saved["failures"][0]["height"], 101);
    // 2. no snapshot above it yet: the next block is skipped (purple), still not halted
    assert!(matches!(e.on_block(&b2.header, &b2.root, &b2.body), ExecOutcome::Skip { unsupported: true, .. }));
    assert!(e.halted().is_none() && e.skipping());
    // 3. the snapshot appears: the block of its height re-anchors it (it is not executed), the failure records the anchor
    e.set_kept_dir(Some(kept.clone()));
    assert!(matches!(e.on_block(&b3.header, &b3.root, &b3.body), ExecOutcome::Skip { .. }));
    assert!(!e.skipping());
    assert_eq!(e.status().failures[0].anchor_height, Some(103));
    assert_eq!(e.height(), 103);
    // 4. the block after the anchor is checked from the snapshot and matches (it can turn green)
    assert_eq!(e.on_block(&b4.header, &b4.root, &b4.body), ExecOutcome::Match);
    let st = e.status();
    assert_eq!((st.state, st.reexecuted_height, st.matched_ranges.clone()), ("tracking", Some(104), vec![[104, 104]]));
    // the failure stays on the list, with its anchor, for the page
    assert_eq!(st.failures.len(), 1);
    for d in [sd1, sd3, dir, kept] {
        let _ = std::fs::remove_dir_all(d);
    }
}

#[test]
fn a_snapshot_that_appears_late_re_anchors_below_the_current_block() {
    let c = Chain::new();
    let rule = 5;
    let z = [0u8; 32];
    let b1 = block(&c, &TIP_ROOT, TIP_H + 1, TIP_SLOT + 1, rule, z);
    let b2 = block(&c, &b1.root, TIP_H + 2, TIP_SLOT + 2, rule, z);
    let b3 = block(&c, &b2.root, TIP_H + 3, TIP_SLOT + 3, rule, z);
    let (sd1, sd3, dir, kept) = (tmp("l-seed1"), tmp("l-seed3"), tmp("l-work"), tmp("l-kept"));
    seed(&sd1, TIP_H, TIP_ROOT);
    seed(&sd3, TIP_H + 3, b3.root);
    let b4p = block(&c, &b3.root, TIP_H + 4, TIP_SLOT + 4, rule, z);
    let b4 = block(&c, &b3.root, TIP_H + 4, TIP_SLOT + 4, rule, executed_root(&sd3, &b4p, "b"));
    let b5p = block(&c, &b4.root, TIP_H + 5, TIP_SLOT + 5, rule, z);
    let mut e = ExecCheck::open(&dir.join("exec"), Some(&sd1), vec![]).unwrap();
    e.set_kept_dir(Some(kept.clone()));
    assert!(matches!(e.on_block(&b1.header, &b1.root, &b1.body), ExecOutcome::Mismatch(_)));
    assert!(matches!(e.on_block(&b2.header, &b2.root, &b2.body), ExecOutcome::Skip { unsupported: true, .. }));
    {
        let wk = tmp("l-keeper");
        ExecCheck::open(&wk.join("exec"), Some(&sd3), vec![]).unwrap().keep_snapshot(&kept).unwrap();
        let _ = std::fs::remove_dir_all(&wk);
    }
    // block 104 arrives while the snapshot (103) is already there: the executor re-anchors below it and asks for the catch-up (104 itself is then fed again)
    match e.on_block(&b4.header, &b4.root, &b4.body) {
        ExecOutcome::Skip { why, unsupported: false } => assert!(why.contains("re-anchored") && why.contains("103"), "{why}"),
        o => panic!("{o:?}"),
    }
    assert!(e.take_reanchored() && !e.take_reanchored());
    assert_eq!(e.on_block(&b4.header, &b4.root, &b4.body), ExecOutcome::Match);
    let _ = b5p;
    assert_eq!(e.status().matched_ranges, vec![[104, 104]]);
    for d in [sd1, sd3, dir, kept] {
        let _ = std::fs::remove_dir_all(d);
    }
}


/// A block with a vote of a day whose roster the executor does not hold (a snapshot seeded with `seed-kept` carries only the days of the data folder): it is
/// recorded as an unsupported block that names the missing roster (purple), not as a state-root mismatch from a prediction that silently left the votes out;
/// once the roster is offered (the verifier's confirmed roster feed) the executor goes on to predict the block.
#[test]
fn a_vote_of_a_day_without_a_roster_is_a_named_gap_until_the_roster_is_offered() {
    use meme_node::state_predict::DayW;
    let c = Chain::new();
    let rule = 5;
    let slot = TIP_SLOT + 1;
    let day = ((1_794_571_200_000u64 + 30_000 * slot) / 86_400_000) as u64;
    let mut vote = Vec::new();
    vote.extend(slot.saturating_sub(1).to_be_bytes());
    vote.extend([1u8; 32]);
    vote.extend(0u64.to_be_bytes());
    vote.extend([0u8; 32]);
    vote.extend(((slot - 1) / 8).to_be_bytes());
    vote.extend([2u8; 32]);
    vote.extend([3u8; 32]);
    vote.extend(1u16.to_be_bytes());
    vote.extend(1u32.to_be_bytes());
    vote.extend(0u16.to_be_bytes());
    vote.extend([0u8; 96]);
    let mut body = 1u16.to_be_bytes().to_vec();
    body.extend(2u32.to_be_bytes());
    body.extend(section(1, &[ctx(slot, rule, &TIP_ROOT)]));
    body.extend(section(3, &[vote]));
    let (m, _) = block_raw_body(&c, body, &TIP_ROOT, TIP_H + 1, slot, rule, [0u8; 32]);
    let (sd, dir) = (tmp("v-seed"), tmp("v-work"));
    seed(&sd, TIP_H, TIP_ROOT);
    let mut e = ExecCheck::open(&dir.join("exec"), Some(&sd), vec![]).unwrap();
    assert!(!e.has_roster(day));
    assert!(matches!(e.on_block(&m.header, &m.root, &m.body), ExecOutcome::Skip { unsupported: true, .. }));
    let f = &e.status().failures[0];
    assert_eq!((f.height, f.kind.as_str()), (101, "unsupported"));
    assert!(f.reason.contains(&format!("roster of day {day}")), "{}", f.reason);
    assert!(f.plain.contains("roster"), "{}", f.plain);
    // the failure waits for exactly that roster; when it arrives the failure is withdrawn and the block is to be executed again (no snapshot above it needed)
    assert_eq!(e.wanted_roster_day(), Some(day));
    assert!(e.offer_roster(day, vec![[7u8; 32]], DayW::default()));
    assert!(!e.skipping() && e.status().failures.is_empty() && e.take_retry() && !e.take_retry());
    // offered a roster: the block is no longer refused for that reason
    let (sd2, dir2) = (tmp("v-seed2"), tmp("v-work2"));
    seed(&sd2, TIP_H, TIP_ROOT);
    let mut e2 = ExecCheck::open(&dir2.join("exec"), Some(&sd2), vec![]).unwrap();
    assert!(e2.offer_roster(day, vec![[7u8; 32]], DayW::default()));
    assert!(!e2.offer_roster(day, vec![[8u8; 32]], DayW::default()), "a roster it holds is never replaced");
    let o = e2.on_block(&m.header, &m.root, &m.body);
    let why = e2.status().failures.first().map(|f| f.reason.clone()).unwrap_or_default();
    assert!(!why.contains("roster of day"), "{o:?} {why}");
    // the optional validator folder (either layout; only lists/roster): a file whose root is a vote field x of that day is taken, a file nobody's vote names is not
    let chain = tmp("v-chain");
    std::fs::create_dir_all(chain.join("abc/lists/roster")).unwrap();
    let mut ce = vec![0x53, 0x07, 0, 1];
    ce.extend(((day + 2) as u32).to_be_bytes());
    ce.extend([0x55u8; 32]);
    ce.extend(1u32.to_be_bytes());
    let mut rec = vec![0u8; 152];
    rec[..32].copy_from_slice(&[7u8; 32]);
    rec[112..120].copy_from_slice(&5u64.to_be_bytes());
    ce.extend(rec);
    ce.extend([0u8; 32]);
    std::fs::write(chain.join("abc/lists/roster/f"), &ce).unwrap();
    let (sd3, dir3) = (tmp("v-seed3"), tmp("v-work3"));
    seed(&sd3, TIP_H, TIP_ROOT);
    let mut e3 = ExecCheck::open(&dir3.join("exec"), Some(&sd3), vec![]).unwrap();
    let wrong: std::collections::BTreeMap<u64, std::collections::BTreeSet<[u8; 32]>> = [(day + 2, [[0x66u8; 32]].into_iter().collect())].into();
    let notes = e3.offer_from_chain_folder(&chain, &wrong).unwrap();
    assert!(!e3.has_roster(day + 2), "{notes:?}");
    assert!(notes.iter().any(|n| n.contains("not the vote field x") || n.contains("not used")), "{notes:?}");
    let right: std::collections::BTreeMap<u64, std::collections::BTreeSet<[u8; 32]>> = [(day + 2, [[0x55u8; 32]].into_iter().collect())].into();
    let notes = e3.offer_from_chain_folder(&chain, &right).unwrap();
    assert!(e3.has_roster(day + 2), "{notes:?}");
    assert!(notes.iter().any(|n| n.contains(&format!("day {}: candidate", day + 2))), "{notes:?}");
    for d in [sd, dir, sd2, dir2, sd3, dir3, chain] {
        let _ = std::fs::remove_dir_all(d);
    }
}
