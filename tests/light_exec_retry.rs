//! A state-root mismatch never stops the executor level (docs/EXECUTOR.md, update 14q): the block is recorded, the blocks behind it are skipped, and the executor re-anchors on the
//! next kept snapshot above it and matches again. Synthetic chain (empty store with the roster records the commitment needs).
use meme_node::beside::ListAcc;
use meme_node::body;
use meme_node::diskstate::{DiskCfg, DiskState};
use meme_node::execute::Resume;
use meme_node::follower::blocks::BlockMessage;
use meme_node::hash::*;
use meme_node::header;
use meme_node::light::exec_check::{ExecCheck, ExecOutcome, BUILD_VERSION};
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

fn aside_dirs(work_parent: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(work_parent).unwrap().flatten().map(|e| e.path()).filter(|p| p.file_name().unwrap().to_string_lossy().starts_with("exec-aside-")).collect();
    v.sort();
    v
}

/// The store applied block 101 (wrong root) and left a divergence mark: a mark of THIS version is final (the executor stays off, nothing moves);
/// a mark from an older version (or one without a version) moves the bad store aside (renamed), restarts from the newest kept snapshot below the block and
/// the failure entry is only marked resolved once the block matches.
#[test]
fn a_divergence_mark_of_an_older_version_is_retried_and_one_of_this_version_stays_off() {
    let c = Chain::new();
    let (rule, z) = (5, [0u8; 32]);
    let b1_bad = block(&c, &TIP_ROOT, TIP_H + 1, TIP_SLOT + 1, rule, z);
    let (sd, parent, kept) = (tmp("r-seed"), tmp("r-parent"), tmp("r-kept"));
    seed(&sd, TIP_H, TIP_ROOT);
    // the block as the fixed build sees it: the header carries the root the (fixed) executor computes
    let good_root = executed_root(&sd, &b1_bad, "r");
    let b1 = block(&c, &TIP_ROOT, TIP_H + 1, TIP_SLOT + 1, rule, good_root);
    let work = parent.join("exec");
    // the kept snapshot just below the block, then the run that diverges
    ExecCheck::open(&parent.join("keeper"), Some(&sd), vec![]).unwrap().keep_snapshot(&kept).unwrap();
    {
        let mut e = ExecCheck::open(&work, Some(&sd), vec![]).unwrap();
        assert!(matches!(e.on_block(&b1_bad.header, &b1_bad.root, &b1_bad.body), ExecOutcome::Mismatch(_)));
    }
    let mark = std::fs::read_to_string(work.join("exec-diverged.json")).unwrap();
    assert!(mark.starts_with("height 101 ") && mark.contains(&format!("\nversion {}\n", BUILD_VERSION)), "{mark}");
    // same version: stays off, nothing is moved
    let err = ExecCheck::open_from_kept(&work, &kept, 200, vec![]).err().expect("same-version mark must refuse").to_string();
    assert!(err.contains("stopped matching"), "{err}");
    assert!(ExecCheck::open(&work, Some(&sd), vec![]).is_err());
    assert!(work.join("exec-diverged.json").exists() && aside_dirs(&parent).is_empty());
    // an older version wrote it (no version line, as 0.3.72 did)
    std::fs::write(work.join("exec-diverged.json"), mark.lines().next().unwrap().to_string() + "\n").unwrap();
    let fpath = parent.join("exec-failures.json");
    let mut fj: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&fpath).unwrap()).unwrap();
    fj["failures"][0]["version"] = "0.3.72".into();
    std::fs::write(&fpath, fj.to_string()).unwrap();
    let mut e = ExecCheck::open_from_kept(&work, &kept, 200, vec![]).unwrap();
    assert_eq!(e.height(), TIP_H, "restarts from the kept snapshot below the failed block");
    assert!(e.take_retired_note().unwrap().contains("101"));
    assert!(!work.join("exec-diverged.json").exists());
    let asides = aside_dirs(&parent);
    assert_eq!(asides.len(), 1);
    let names: Vec<String> = std::fs::read_dir(&asides[0]).unwrap().flatten().map(|f| f.file_name().to_string_lossy().into_owned()).collect();
    assert!(names.iter().any(|n| n.starts_with("exec-diverged-") && n.ends_with(".json")) && names.iter().any(|n| n == "META"), "{names:?}");
    // the old failure is kept, still open
    let f = &e.status().failures;
    assert_eq!((f.len(), f[0].height, f[0].resolved_at), (1, 101, None));
    // the fixed build matches the block: the old entry is marked resolved, never removed
    assert_eq!(e.on_block(&b1.header, &b1.root, &b1.body), ExecOutcome::Match);
    let own = e.matched_runs();
    assert!(e.mark_reverified(&own));
    let f = &e.status().failures;
    assert_eq!((f.len(), f[0].resolved_at.is_some()), (1, true));
    drop(e);
    // the seed-directory path retries too
    std::fs::write(work.join("exec-diverged.json"), "height 101 state root: old\n").unwrap();
    let e2 = ExecCheck::open(&work, Some(&sd), vec![]).unwrap();
    assert_eq!(e2.height(), TIP_H);
    assert_eq!(aside_dirs(&parent).len(), 2);
    for d in [sd, parent, kept] {
        let _ = std::fs::remove_dir_all(d);
    }
}
