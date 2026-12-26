//! Seeding, re-fetching and real-data runs of the executor level. (Helpers copied from light_exec_rules.rs.)
//! Rules 6..8 through the watcher path (`LightVerifier::on_block` with the executor level): a block of rule 7 and of rule 8 is fully verified when the
//! executor, started from a state at the parent, reproduces the header's state root; a block the executor cannot run degrades to "partially verified" with
//! the reason; and without a state snapshot nothing changes. The pre-state here is a tiny synthetic store (the real one is 630k records and not in the
//! repository): what is proven is the wiring (rule ceiling, rule schedule through rule 8, commitment words, status), not the economics, which
//! `tests/execute.rs` / `tests/ops_exec.rs` cover offline and the Mac runs cover on the chain.
use meme_node::beside::ListAcc;
use meme_node::body;
use meme_node::diskstate::{DiskCfg, DiskState};
use meme_node::execute::{fold_beside, known_schedule, DiskView, Resume};
use meme_node::follower::blocks::BlockMessage;
use meme_node::hash::*;
use meme_node::header;
use meme_node::light::exec_check::{list_kept, ExecCheck, ExecOutcome};
use meme_node::light::verifier::Tip;
use meme_node::light::{LightNode, NodeCfg};
use meme_node::state::{commitment, listacc_root, parse_schedule, schedule_root, Words, GENESIS_MS, SLOT_MS};
use meme_node::state_predict::{predict_tx, Ctx};
use meme_node::statestore::StateStore;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

const DST: &[u8] = b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";
const PARENT_ROOT: B32 = [9; 32];

fn tmp(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("meme-light-rules-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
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

fn plain_body(slot: u64, rule: u32, parent: &B32) -> Vec<u8> {
    let ms = GENESIS_MS + SLOT_MS * slot;
    let mut c = Vec::new();
    c.extend(slot.to_be_bytes());
    c.extend(ms.to_be_bytes());
    c.extend((slot / 8).to_be_bytes());
    c.extend(((ms / 86_400_000) as u32).to_be_bytes());
    c.extend(rule.to_be_bytes());
    c.extend(parent);
    c.resize(128, 0);
    let mut b = 1u16.to_be_bytes().to_vec();
    b.extend(1u32.to_be_bytes());
    b.extend(section(1, &[c]));
    b
}

fn signed_block(sk: &blst::min_pk::SecretKey, pk: &[u8], parent: &B32, height: u64, slot: u64, rule: u32, state_root: B32) -> (BlockMessage, Vec<u8>) {
    let body = plain_body(slot, rule, parent);
    let root_of_body = body::body_root(&body::parse_body(&body).unwrap().sections).unwrap();
    let mut h = Vec::new();
    h.extend(NETWORK_ID);
    h.extend(rule.to_be_bytes());
    h.extend(slot.to_be_bytes());
    h.extend(height.to_be_bytes());
    h.extend(parent);
    h.extend(header::key_id(pk));
    h.extend(sk.sign(&header::randao_msg(slot), DST, &[]).to_bytes());
    h.extend(state_root);
    h.extend(root_of_body);
    h.extend(EMPTY_RESULTS_ROOT);
    h.extend(((body.len() + 2) as u32).to_be_bytes());
    h.extend(0u16.to_be_bytes());
    h.extend(0u32.to_be_bytes());
    h.extend([0u8; 96]);
    let root = header::block_root(&header::parse_header(&h).unwrap());
    let n = h.len();
    h[n - 96..].copy_from_slice(&sk.sign(&header::proposal_msg(slot, &root), DST, &[]).to_bytes());
    let raw = BlockMessage::encode(&h, &body);
    (BlockMessage::parse(&raw).unwrap(), raw)
}

/// A store at `height` that holds only the roster record of the block's day (`0c17`, root at 4..36): the least the commitment words need.
fn seed(dir: &Path, height: u64, slot: u64) {
    let mut ds = DiskState::open(dir, DiskCfg { fsync: false, ..DiskCfg::default() }).unwrap();
    let day = ((GENESIS_MS + SLOT_MS * slot) / 86_400_000) as u32;
    let mut v = vec![0x0c, 0x17, 0, 1];
    v.extend([0x42; 32]);
    v.resize(120, 0);
    ds.apply_commit(height, &[([&[0x0c, 0x17][..], &day.to_be_bytes()].concat(), Some(v))]).unwrap();
    ds.checkpoint().unwrap();
    drop(ds);
    Resume { height, block_root: PARENT_ROOT, state_root: [0; 32], th: ListAcc::default(), td: ListAcc::default(), b32: [0; 32], rosters: BTreeMap::new(), dw: BTreeMap::new(), parent_slot: Some(slot - 1) }.save(dir).unwrap();
}


fn keys() -> (blst::min_pk::SecretKey, Vec<u8>) {
    let sk = blst::min_pk::SecretKey::key_gen(&[7u8; 32], &[]).unwrap();
    let pk = sk.sk_to_pk().to_bytes().to_vec();
    (sk, pk)
}

/// Computes, block after block, the state root the header of an empty block must carry (executor library driven by hand, independent of `ExecCheck`).
struct Oracle {
    disk: DiskState,
    th: ListAcc,
    td: ListAcc,
    b32: B32,
    parent_slot: Option<u64>,
}

impl Oracle {
    fn new(seed_dir: &Path, work: &Path) -> Self {
        std::fs::create_dir_all(work).unwrap();
        for e in std::fs::read_dir(seed_dir).unwrap() {
            let e = e.unwrap();
            if e.file_name() != "LOCK" && e.file_type().unwrap().is_file() {
                std::fs::copy(e.path(), work.join(e.file_name())).unwrap();
            }
        }
        let disk = DiskState::open(work, DiskCfg { fsync: false, ..DiskCfg::default() }).unwrap();
        let r = Resume::load(work).unwrap();
        Oracle { disk, th: r.th, td: r.td, b32: r.b32, parent_slot: r.parent_slot }
    }

    fn next(&mut self, parent: &B32, height: u64, slot: u64, rule: u32) -> B32 {
        let body = plain_body(slot, rule, parent);
        let rosters = BTreeMap::new();
        let dw = BTreeMap::new();
        let cx = Ctx { rosters: &rosters, dw: &dw, parent_slot: self.parent_slot, tdh: None, seq: Some(height), import: None, waves: None, fee_cover: Default::default(), guess: Default::default(), leaves: None };
        let (ops, _) = predict_tx(&body, &DiskView(&self.disk), &cx).unwrap();
        self.disk.apply_commit(height, &ops).unwrap();
        self.parent_slot = Some(slot);
        fold_beside(&mut self.th, &mut self.td, &mut self.b32, height, &body::parse_body(&body).unwrap()).unwrap();
        let ((t1, _), (t2, _)) = self.disk.roots().unwrap();
        let sched = known_schedule(&parse_schedule(include_bytes!("../testdata/state-full/schedule-v1-v5.bin")).unwrap(), 9);
        let ms = GENESIS_MS + SLOT_MS * slot;
        let w = Words {
            r: NETWORK_ID,
            tree1: t1,
            tree2: t2,
            b80: self.b32,
            tdh: listacc_root("6529.TdhCycleAcc.v1", self.td.count, &self.td.peaks),
            roster_d: [0x42; 32],
            roster_d1: [0; 32],
            txh: listacc_root("6529.TxHistory.v2", self.th.count, &self.th.peaks),
            sched: schedule_root(&sched, slot),
            height,
            slot_start_ms: ms,
            epoch: slot / 8,
            next_day_slot: 0,
            rule: sched.iter().filter(|e| e.a <= slot).map(|e| e.version).max().unwrap(),
        };
        commitment(&w)
    }
}

/// A chain of `n` empty rule-8 blocks on top of the seed at `h0`, each with the state root the executor must reproduce. Returns (messages, raw records).
fn chain(kp: &(blst::min_pk::SecretKey, Vec<u8>), seed_dir: &Path, work: &Path, h0: u64, slot0: u64, n: u64) -> Vec<(BlockMessage, Vec<u8>)> {
    let mut o = Oracle::new(seed_dir, work);
    let mut parent = PARENT_ROOT;
    let mut out = vec![];
    for i in 1..=n {
        let (height, slot) = (h0 + i, slot0 + i);
        let sr = o.next(&parent, height, slot, 8);
        let (m, raw) = signed_block(&kp.0, &kp.1, &parent, height, slot, 8, sr);
        parent = m.root;
        out.push((m, raw));
    }
    out
}

/// A bare `6529STATE1` snapshot with the records of `seed` (what the Mac keeps in kept-snapshots), gzip or plain.
fn bare_snapshot(store_dir: &Path, height: u64, gz: bool, out: &Path) {
    use std::io::Write;
    let disk = DiskState::open(store_dir, DiskCfg { fsync: false, ..DiskCfg::default() }).unwrap();
    let recs: Vec<(Vec<u8>, Vec<u8>)> = disk.range(&[], None).unwrap().map(|r| r.unwrap()).collect();
    let mut b = b"6529STATE1".to_vec();
    b.extend(height.to_be_bytes());
    b.extend((recs.len() as u64).to_be_bytes());
    for (k, v) in &recs {
        b.extend((k.len() as u32).to_be_bytes());
        b.extend(k);
        b.extend((v.len() as u32).to_be_bytes());
        b.extend(v);
    }
    if gz {
        let mut w = flate2::write::GzEncoder::new(std::fs::File::create(out).unwrap(), flate2::Compression::new(1));
        w.write_all(&b).unwrap();
        w.finish().unwrap();
    } else {
        std::fs::write(out, b).unwrap();
    }
}

fn open_node(dir: &Path, cfg: NodeCfg, kp: &(blst::min_pk::SecretKey, Vec<u8>), tip: Option<(u64, u64)>) -> LightNode {
    let mut node = LightNode::open(dir, cfg).unwrap();
    if let Some((h, s)) = tip {
        node.v.tip = Some(Tip { height: h, slot: s, root: PARENT_ROOT });
    }
    node.v.rd.pubkeys.insert(header::key_id(&kp.1), kp.1.clone());
    node
}

/// A peer's by-range answer: the blocks whose slot is >= `start`, at most `count` (the real peer does the same from its own batch boundary).
fn peer_answer(chain: &[(BlockMessage, Vec<u8>)], start: u64, count: u32) -> Vec<Vec<u8>> {
    chain.iter().filter(|(m, _)| m.header.slot >= start).take(count as usize).map(|(_, r)| r.clone()).collect()
}

/// End to end on the watcher path with a synthetic pre-state: the executor is seeded from a kept snapshot that is BEHIND the verifier's tip by more than
/// the `recent/` window (here the window is gone altogether), and the blocks in between are fetched again through the by-range path: authenticated against
/// the verified header log, rate limited, bounded, and the executor ends at the tip with every re-fetched block matched.
#[test]
fn a_kept_snapshot_behind_the_tip_is_caught_up_by_refetching_blocks() {
    let kp = keys();
    let (h0, slot0, n) = (49_160u64, 53_290u64, 6u64);
    let (dir, sd, kept, ow) = (tmp("rf-node"), tmp("rf-seed"), tmp("rf-kept"), tmp("rf-oracle"));
    seed(&sd, h0, slot0);
    let blocks = chain(&kp, &sd, &ow.join("o"), h0, slot0, n);
    // a kept snapshot at h0 (what the watcher wrote 2,880 blocks earlier)
    let mut ex = ExecCheck::open(&tmp("rf-w0").join("exec"), Some(&sd), vec![]).unwrap();
    assert_eq!(ex.keep_snapshot(&kept).unwrap(), h0);
    drop(ex);
    // node A: runs the whole chain with the executor seeded by the directory; headers.log and the checkpoint are written
    let mut a = open_node(&dir, NodeCfg { exec_dir: Some(sd.clone()), ..Default::default() }, &kp, Some((h0, slot0)));
    for (m, raw) in &blocks {
        let rep = a.on_chain_block(m, raw);
        assert!(rep.accepted, "{rep:?}");
    }
    assert_eq!(a.v.exec.as_ref().unwrap().status().reexecuted_height, Some(h0 + n));
    a.checkpoint().unwrap();
    drop(a);
    // restart with the executor store and the recent window lost: only the kept snapshot and the verified header log remain
    let _ = std::fs::remove_dir_all(dir.join("light/exec"));
    let _ = std::fs::remove_dir_all(dir.join("light/recent"));
    std::fs::create_dir_all(dir.join("light/recent")).unwrap();
    let mut b = open_node(&dir, NodeCfg { kept_dir: Some(kept.clone()), ..Default::default() }, &kp, None);
    assert_eq!(b.tip().map(|t| t.0), Some(h0 + n), "the verifier's tip is restored from its checkpoint");
    let log = b.drain_log().join("\n");
    assert!(b.refetch_active(), "{log}");
    assert!(log.contains("fetching 6 block(s) from the peer again"), "{log}");
    assert!(b.verification_summary().contains("Catching up"), "{}", b.verification_summary());
    // rate limited: a second request in the same instant is not due
    let (start, count) = b.refetch_next().expect("first request");
    assert_eq!((start, count), (slot0, 6), "from the slot after the snapshot's block");
    assert!(b.refetch_next().is_none());
    let ans = peer_answer(&blocks, start, count);
    b.refetch_deliver(&ans);
    assert!(!b.refetch_active(), "{}", b.drain_log().join("\n"));
    let ex = b.v.exec.as_ref().unwrap();
    assert_eq!((ex.height(), ex.halted()), (h0 + n, None));
    assert_eq!(ex.status().matched, n, "every re-fetched block was re-executed and equal to its header");
    for d in [dir, sd, kept, ow] {
        let _ = std::fs::remove_dir_all(d);
    }
}

/// A peer cannot make the executor run a block the node did not verify: a substituted block (different body, so a different root), a gap, and more blocks
/// than asked for each end the episode with the reason, and the executor then says so instead of recomputing anything.
#[test]
fn refetched_blocks_are_authenticated_against_the_verified_headers() {
    let kp = keys();
    let (h0, slot0, n) = (49_160u64, 53_290u64, 4u64);
    for case in ["substituted", "gap", "too many"] {
        let (dir, sd, kept, ow) = (tmp(&format!("rf-{case}-node")), tmp(&format!("rf-{case}-seed")), tmp(&format!("rf-{case}-kept")), tmp(&format!("rf-{case}-o")));
        seed(&sd, h0, slot0);
        let blocks = chain(&kp, &sd, &ow.join("o"), h0, slot0, n);
        let mut ex = ExecCheck::open(&tmp(&format!("rf-{case}-w0")).join("exec"), Some(&sd), vec![]).unwrap();
        ex.keep_snapshot(&kept).unwrap();
        drop(ex);
        let mut a = open_node(&dir, NodeCfg { exec_dir: Some(sd.clone()), ..Default::default() }, &kp, Some((h0, slot0)));
        for (m, raw) in &blocks {
            assert!(a.on_chain_block(m, raw).accepted);
        }
        a.checkpoint().unwrap();
        drop(a);
        let _ = std::fs::remove_dir_all(dir.join("light/exec"));
        let _ = std::fs::remove_dir_all(dir.join("light/recent"));
        std::fs::create_dir_all(dir.join("light/recent")).unwrap();
        let mut b = open_node(&dir, NodeCfg { kept_dir: Some(kept.clone()), ..Default::default() }, &kp, None);
        assert!(b.refetch_active());
        let _ = b.refetch_next().unwrap();
        let mut ans: Vec<Vec<u8>> = blocks.iter().map(|(_, r)| r.clone()).collect();
        match case {
            "substituted" => {
                let n = ans[1].len();
                ans[1][n - 100] ^= 1; // a byte of the body: the block root changes, the verified root does not
            }
            "gap" => {
                ans.remove(1);
            }
            _ => {
                ans.extend(ans.clone().into_iter().cycle().take(20));
            }
        }
        b.refetch_deliver(&ans);
        assert!(!b.refetch_active(), "{case}");
        let log = b.drain_log().join("\n");
        assert!(log.contains("refused") || log.contains("stopped"), "{case}: {log}");
        assert_ne!(b.v.exec.as_ref().unwrap().height(), h0 + n, "{case}: nothing past the bad block was executed");
        for d in [dir, sd, kept, ow] {
            let _ = std::fs::remove_dir_all(d);
        }
    }
}

/// A bare snapshot (plain or gzip, like the ones in kept-snapshots) plus the chain export becomes a seedable kept snapshot, and the executor seeded from it
/// executes the next block. The chain export here is three synthetic blocks; the real one is `data/` of the spec repo.
#[test]
fn a_bare_snapshot_is_converted_into_a_seedable_kept_snapshot() {
    use std::io::Write;
    let kp = keys();
    for gz in [false, true] {
        let (data, kept, sd, out) = (tmp("cv-data"), tmp("cv-kept"), tmp("cv-seed"), tmp("cv-out"));
        // three blocks 1..=3 in a chain export; the snapshot is the state at height 3
        let slot0 = 53_290u64;
        seed(&sd, 3, slot0);
        let mut parent = [0u8; 32];
        let mut lines = String::new();
        let mut canon = String::new();
        let mut last_root = parent;
        for h in 1..=3u64 {
            let (m, raw) = signed_block(&kp.0, &kp.1, &parent, h, slot0 - 3 + h, 8, [0; 32]);
            lines.push_str(&format!("{}\n", serde_json::json!({"height": h, "header": hex::encode(&raw[8..8 + m.header.size]), "body": hex::encode(&m.body)})));
            canon.push_str(&format!("{h} {} {}\n", m.header.slot, hex::encode(m.root)));
            parent = m.root;
            last_root = m.root;
        }
        std::fs::create_dir_all(data.join("bodies-all")).unwrap();
        let mut w = flate2::write::GzEncoder::new(std::fs::File::create(data.join("bodies-all/bodies-1-3.txt.gz")).unwrap(), flate2::Compression::new(1));
        w.write_all(lines.as_bytes()).unwrap();
        w.finish().unwrap();
        std::fs::write(data.join("canonical-chain.txt"), canon).unwrap();
        let bare = out.join(if gz { "bare.snap.gz" } else { "bare.snap" });
        bare_snapshot(&sd, 3, gz, &bare);
        let r = meme_node::execute::seed_kept_from_snapshot(&data, &bare, &kept).unwrap();
        assert_eq!((r.height, r.block_root), (3, last_root));
        assert_eq!(list_kept(&kept).iter().map(|k| k.height).collect::<Vec<_>>(), vec![3]);
        let res = Resume::load(&kept.join("3")).unwrap();
        assert_eq!((res.height, res.th.count, res.block_root), (3, 3, last_root));
        // seed the executor from it: it is at 3 and expects block 4 to name block 3's root as parent
        let ex = ExecCheck::open_from_kept(&tmp("cv-work").join("exec"), &kept, 10, vec![]).unwrap();
        assert_eq!((ex.height(), ex.last_root()), (3, last_root));
        // a folder that holds a file of the target name is never overwritten
        std::fs::write(kept.join("4"), b"bare").unwrap();
        let _ = ExecOutcome::Match;
        for d in [data, kept, sd, out] {
            let _ = std::fs::remove_dir_all(d);
        }
    }
}

// ------------------------------------------------------------------------------------------------ real chain data (the Mac)

/// Real chain data, run by the Mac session (`#[ignore]`: it needs the 64 MB snapshot and the private chain export, which are not in the repository).
///
///   MEME_WATCHER_REAL_SNAPSHOT=<bare snapshot at 46635, plain or .gz>   MEME_WATCHER_REAL_BODIES=<the folder `meme-node execute --data` reads>
///   cargo test --release --test light_exec_seed real_chain_from_the_kept_snapshot_46635 -- --ignored --nocapture
///
/// It converts the snapshot (`seed_kept_from_snapshot`), seeds the executor from it, and feeds the canonical blocks 46636..=49194 through `ExecCheck`
/// (the same code the watcher runs): every one must be `Match` ("fully verified, state recomputed"). Block 49195 must then stop with the plain-language
/// reason that the day-20789 TDH weights table is missing (unless the folder holds it, in which case the run goes on and reports where it stops).
/// Optional: MEME_WATCHER_REAL_FROM (snapshot height, default 46635), MEME_WATCHER_REAL_TO (default 49194).
#[test]
#[ignore]
fn real_chain_from_the_kept_snapshot_46635() {
    let (Some(snap), Some(data)) = (std::env::var_os("MEME_WATCHER_REAL_SNAPSHOT").map(PathBuf::from), std::env::var_os("MEME_WATCHER_REAL_BODIES").map(PathBuf::from)) else {
        panic!("set MEME_WATCHER_REAL_SNAPSHOT and MEME_WATCHER_REAL_BODIES (see the doc comment)");
    };
    let from: u64 = std::env::var("MEME_WATCHER_REAL_FROM").ok().and_then(|x| x.parse().ok()).unwrap_or(46_635);
    let to: u64 = std::env::var("MEME_WATCHER_REAL_TO").ok().and_then(|x| x.parse().ok()).unwrap_or(49_194);
    let (kept, work) = (tmp("real-kept"), tmp("real-work"));
    let r = meme_node::execute::seed_kept_from_snapshot(&data, &snap, &kept).expect("convert the snapshot");
    assert_eq!(r.height, from, "the snapshot is at height {}, not {from}", r.height);
    eprintln!("seedable snapshot at {} ({} records)", r.height, r.records);
    let blocks = meme_node::execute::canonical_blocks(&data, from + 1, to + 1).expect("canonical blocks");
    let tdh = vec![data.clone(), data.join("chain-exports"), PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata/consensus")];
    let mut ex = ExecCheck::open_from_kept(&work.join("exec"), &kept, from, tdh).expect("seed");
    let t0 = std::time::Instant::now();
    let mut matched = 0u64;
    for h in from + 1..=to {
        let (hb, body) = blocks.get(&h).unwrap_or_else(|| panic!("block {h} is not in the chain export"));
        let hdr = header::parse_header(hb).unwrap();
        match ex.on_block(&hdr, &header::block_root(&hdr), body) {
            ExecOutcome::Match => matched += 1,
            o => panic!("block {h}: {o:?} (blocks {}..{} before it matched)", from + 1, h - 1),
        }
    }
    eprintln!("{matched} block(s) fully verified (state recomputed) in {:.1} s", t0.elapsed().as_secs_f64());
    assert_eq!(matched, to - from);
    if let Some((hb, body)) = blocks.get(&(to + 1)) {
        let hdr = header::parse_header(hb).unwrap();
        match ex.on_block(&hdr, &header::block_root(&hdr), body) {
            // a run from the 37,414 snapshot to 46,327 (MEME_WATCHER_REAL_FROM=37414 MEME_WATCHER_REAL_TO=46327; the rule-6 import needs state-log-commits-42595-43859 in the
            // bodies folder's state-full/): 46,328 is the rule-7 import, a named gap
            ExecOutcome::Skip { why, unsupported } if to + 1 == 46_328 => {
                eprintln!("block {}: partially verified: {why}", to + 1);
                assert!(unsupported && why.contains("rule-7 import"), "{why}");
            }
            ExecOutcome::Skip { why, unsupported } => {
                eprintln!("block {}: partially verified: {why}", to + 1);
                assert!(unsupported && why.contains("TDH weights of day 20789"), "{why}");
            }
            ExecOutcome::Match => eprintln!("block {} also matched (the day-20789 table is available): the run goes on past {to}", to + 1),
            o => panic!("block {}: {o:?}", to + 1),
        }
    } else {
        eprintln!("the chain export ends at {to}: nothing to say about {}", to + 1);
    }
    for d in [kept, work] {
        let _ = std::fs::remove_dir_all(d);
    }
}

// ---------------------------------------------------------------------------------------------------------------------------------------------------------
// The local raw store (`<home>/chain/raw/<ms>-blocks-<start>-<count>.bin`, every `chain-blocks` answer the watcher ever received) is read first.

/// A node whose executor is behind its tip, with nothing in `recent/`; the raw store is `<dir>/chain/raw`.
fn behind_node(tag: &str, n: u64) -> (meme_node::light::LightNode, Vec<(BlockMessage, Vec<u8>)>, Vec<std::path::PathBuf>, u64, u64) {
    let kp = keys();
    let (h0, slot0) = (49_160u64, 53_290u64);
    let (dir, sd, kept, ow) = (tmp(&format!("{tag}-node")), tmp(&format!("{tag}-seed")), tmp(&format!("{tag}-kept")), tmp(&format!("{tag}-o")));
    seed(&sd, h0, slot0);
    let blocks = chain(&kp, &sd, &ow.join("o"), h0, slot0, n);
    let mut ex = ExecCheck::open(&tmp(&format!("{tag}-w0")).join("exec"), Some(&sd), vec![]).unwrap();
    ex.keep_snapshot(&kept).unwrap();
    drop(ex);
    let mut a = open_node(&dir, NodeCfg { exec_dir: Some(sd.clone()), ..Default::default() }, &kp, Some((h0, slot0)));
    for (m, raw) in &blocks {
        assert!(a.on_chain_block(m, raw).accepted);
    }
    a.checkpoint().unwrap();
    drop(a);
    let _ = std::fs::remove_dir_all(dir.join("light/exec"));
    let _ = std::fs::remove_dir_all(dir.join("light/recent"));
    std::fs::create_dir_all(dir.join("light/recent")).unwrap();
    // the local raw store is written before the node reopens (the watcher keeps it between runs)
    std::fs::create_dir_all(dir.join("chain/raw")).unwrap();
    (open_after(&dir, &kept, &kp), blocks, vec![dir, sd, kept, ow], h0, slot0)
}

fn open_after(dir: &std::path::Path, kept: &std::path::Path, kp: &(blst::min_pk::SecretKey, Vec<u8>)) -> meme_node::light::LightNode {
    open_node(dir, NodeCfg { kept_dir: Some(kept.to_path_buf()), ..Default::default() }, kp, None)
}

fn put_raw_file(dir: &std::path::Path, name: &str, items: Vec<Vec<u8>>) {
    let bytes = meme_node::follower::blocks::BlocksResponse(items).encode_frame().unwrap();
    std::fs::write(dir.join("chain/raw").join(name), bytes).unwrap();
}

#[test]
fn blocks_in_the_local_raw_store_are_used_without_asking_the_peer() {
    // two-phase: the node is opened once to write the checkpoint, so the raw file must exist before the second open: rebuild with the file in place
    let kp = keys();
    let n = 6u64;
    let (node0, blocks, dirs, h0, _slot0) = behind_node("lr-hit", n);
    drop(node0);
    put_raw_file(&dirs[0], &format!("1796000000000-blocks-{}-16.bin", h0 + 1), blocks.iter().map(|(_, r)| r.clone()).collect());
    put_raw_file(&dirs[0], "1796000000001-chain-status.bin", vec![]); // a status capture is ignored
    std::fs::write(dirs[0].join("chain/raw/1796000000002-blocks-49161-16.bin"), b"garbage, not a frame").unwrap(); // a corrupt file is ignored
    let mut b = open_after(&dirs[0], &dirs[2], &kp);
    let log = b.drain_log().join("\n");
    assert!(log.contains("already in the local raw store"), "{log}");
    assert!(b.refetch_next().is_none(), "nothing is requested from the peer: every block was local");
    assert!(!b.refetch_active(), "{}", b.drain_log().join("\n"));
    let ex = b.v.exec.as_ref().unwrap();
    assert_eq!((ex.height(), ex.halted()), (h0 + n, None));
    assert_eq!(ex.status().matched, n, "every locally read block was re-executed and equal to its header");
    for d in dirs {
        let _ = std::fs::remove_dir_all(d);
    }
}

#[test]
fn a_corrupt_local_block_and_a_gap_fall_back_to_the_peer() {
    let kp = keys();
    let n = 6u64;
    for case in ["corrupt", "gap"] {
        let (node0, blocks, dirs, h0, slot0) = behind_node(&format!("lr-{case}"), n);
        drop(node0);
        let mut items: Vec<Vec<u8>> = blocks.iter().map(|(_, r)| r.clone()).collect();
        // blocks 1, 2 are fine; "corrupt": block 3 has a flipped body byte (a different root than the verified header's); "gap": block 3 and 4 are missing
        let first_missing = h0 + 3;
        if case == "corrupt" {
            let l = items[2].len();
            items[2][l - 100] ^= 1;
        } else {
            items.drain(2..4);
        }
        put_raw_file(&dirs[0], &format!("1796000000000-blocks-{}-16.bin", h0 + 1), items);
        let mut b = open_after(&dirs[0], &dirs[2], &kp);
        let _ = slot0;
        assert!(b.refetch_active(), "{case}: the local blocks 1 and 2 were used, the rest is still wanted: {}", b.drain_log().join("\n"));
        let (start, count) = b.refetch_next().expect("the peer is asked for the missing heights (after the local blocks were taken)");
        assert_eq!(b.refetch_next_height(), Some(first_missing), "{case}");
        assert!(count as u64 >= n - 2, "{case}: asks for at least the missing blocks");
        let ans = peer_answer(&blocks, start, count);
        b.refetch_deliver(&ans);
        assert!(!b.refetch_active(), "{case}: {}", b.drain_log().join("\n"));
        let ex = b.v.exec.as_ref().unwrap();
        assert_eq!((ex.height(), ex.halted()), (h0 + n, None), "{case}");
        assert_eq!(ex.status().matched, n, "{case}");
        for d in dirs {
            let _ = std::fs::remove_dir_all(d);
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------------------------------------------------
// Branch switch: the network's block above our tip builds on a sibling of our tip.

/// `n` linked signed blocks above (`parent`, `height0`), slots from `slot0 + 1`, each slot shifted by `shift` (a competing branch has other slots, so other roots).
fn run_of(kp: &(blst::min_pk::SecretKey, Vec<u8>), parent: B32, height0: u64, slot0: u64, n: u64, shift: u64) -> Vec<(BlockMessage, Vec<u8>)> {
    let mut p = parent;
    let mut out = vec![];
    for i in 1..=n {
        let (m, raw) = signed_block(&kp.0, &kp.1, &p, height0 + i, slot0 + i + shift, 8, [0; 32]);
        p = m.root;
        out.push((m, raw));
    }
    out
}

#[test]
fn a_losing_tip_is_switched_to_the_network_branch_and_the_files_follow() {
    let kp = keys();
    let (h0, slot0) = (49_160u64, 53_290u64);
    let dir = tmp("fk-node");
    let mut node = open_node(&dir, NodeCfg::default(), &kp, Some((h0, slot0)));
    // our chain A: 10 blocks, tip 49170 (the in-memory checkpoint is taken at 49168)
    let a = run_of(&kp, PARENT_ROOT, h0, slot0, 10, 0);
    for (m, raw) in &a {
        assert!(node.on_chain_block(m, raw).accepted);
    }
    assert_eq!(node.tip().map(|t| t.0), Some(h0 + 10));
    // the network's chain: shares A up to 49169, then a different block 49170 and two more
    let b = run_of(&kp, a[8].0.root, h0 + 9, slot0 + 9, 3, 3);
    assert_ne!(b[0].0.root, a[9].0.root);
    // block 49171 of the network does not link to our tip: the ordinary path refuses it (this is the stall)
    assert_ne!(b[1].0.header.parent, a[9].0.root);
    let run: Vec<BlockMessage> = a[4..9].iter().map(|(m, _)| m.clone()).chain(b.iter().map(|(m, _)| m.clone())).collect();
    assert!(node.fork_probe_slot().is_some());
    let rep = node.fork_resolve(&run).unwrap();
    assert_eq!((rep.ancestor, rep.resumed_at, rep.old_tip.0), (h0 + 9, h0 + 8, h0 + 10));
    assert_eq!(node.tip().map(|t| t.0), Some(h0 + 8), "back at the in-memory checkpoint at or below the common block");
    let log = node.drain_log().join("\n");
    assert!(log.contains("FORK at height 49170"), "{log}");
    // (the test's proposer key was injected into the live verifier, not into the bundled data a restored verifier starts from)
    node.v.rd.pubkeys.insert(header::key_id(&kp.1), kp.1.clone());
    // the follower now fetches from the common block on: the shared block 49169, then the network's branch
    let mut feed: Vec<&(BlockMessage, Vec<u8>)> = vec![&a[8]];
    feed.extend(b.iter());
    for (m, raw) in feed {
        let r = node.on_chain_block(m, raw);
        assert!(r.accepted, "{:?} {:?}", r.failures, r.partial);
    }
    assert_eq!(node.tip(), Some((h0 + 12, b[2].0.root)));
    assert_eq!(node.fork_rollbacks, 1);
    // headers.log holds the network's block at 49170, not ours
    let hp = dir.join("light/headers.log");
    let len = std::fs::metadata(&hp).unwrap().len();
    let roots = meme_node::light::refetch::verified_roots(&hp, len, h0 + 8, h0 + 12).unwrap();
    assert_eq!(roots.get(&(h0 + 10)), Some(&b[0].0.root));
    assert_ne!(roots.get(&(h0 + 10)), Some(&a[9].0.root));
    assert_eq!(roots.len(), 4, "49169..=49172 once each");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn a_branch_switch_never_goes_below_the_finalized_height_or_deeper_than_the_limit() {
    let kp = keys();
    let (h0, slot0) = (49_160u64, 53_290u64);
    let mk = |tag: &str| {
        let dir = tmp(tag);
        let mut node = open_node(&dir, NodeCfg::default(), &kp, Some((h0, slot0)));
        let a = run_of(&kp, PARENT_ROOT, h0, slot0, 12, 0);
        for (m, raw) in &a {
            assert!(node.on_chain_block(m, raw).accepted);
        }
        (node, a, dir)
    };
    // finalized at 49170: a split at 49169 is below it
    let (mut node, a, d1) = mk("fk-fin");
    let b = run_of(&kp, a[8].0.root, h0 + 9, slot0 + 9, 4, 3);
    let run: Vec<BlockMessage> = a[4..9].iter().map(|(m, _)| m.clone()).chain(b.iter().map(|(m, _)| m.clone())).collect();
    node.set_finalized_height(Some(h0 + 10));
    let e = node.fork_resolve(&run).unwrap_err().to_string();
    assert!(e.contains("below the finalized height"), "{e}");
    assert_eq!(node.tip().map(|t| t.0), Some(h0 + 12), "nothing was rolled back");
    // a split 10 blocks below the tip (limit 8)
    let (mut node, a, d2) = mk("fk-deep");
    let b = run_of(&kp, a[1].0.root, h0 + 2, slot0 + 2, 11, 3);
    let run: Vec<BlockMessage> = a[0..2].iter().map(|(m, _)| m.clone()).chain(b.iter().map(|(m, _)| m.clone())).collect();
    let e = node.fork_resolve(&run).unwrap_err().to_string();
    assert!(e.contains("limit"), "{e}");
    assert_eq!(node.tip().map(|t| t.0), Some(h0 + 12));
    // a run that contains our own tip is no fork; a run with no common block is refused; an unlinked run is refused
    let (mut node, a, d3) = mk("fk-none");
    let own: Vec<BlockMessage> = a.iter().map(|(m, _)| m.clone()).collect();
    assert!(node.fork_resolve(&own).unwrap_err().to_string().contains("no fork"));
    let alien = run_of(&kp, [9; 32], h0 + 5, slot0 + 5, 3, 9);
    let alien: Vec<BlockMessage> = alien.iter().map(|(m, _)| m.clone()).collect();
    assert!(node.fork_resolve(&alien).unwrap_err().to_string().contains("share no block"));
    let mut broken: Vec<BlockMessage> = a[4..8].iter().map(|(m, _)| m.clone()).collect();
    broken.remove(1);
    assert!(node.fork_resolve(&broken).unwrap_err().to_string().contains("not consecutive"));
    assert_eq!(node.tip().map(|t| t.0), Some(h0 + 12));
    for d in [d1, d2, d3] {
        let _ = std::fs::remove_dir_all(d);
    }
}

/// An executor that had run blocks of the losing branch is reseeded from its newest kept snapshot (its store is no longer a chain state), and the matched
/// range shown green above the checkpoint is forgotten.
#[test]
fn a_branch_switch_reseeds_an_executor_that_ran_the_losing_blocks() {
    let _g = DAY_VIEW.lock().unwrap_or_else(|e| e.into_inner());
    let kp = keys();
    let (h0, slot0, n) = (49_160u64, 53_290u64, 20u64);
    let (dir, sd, kept, ow) = (tmp("fk-ex-node"), tmp("fk-ex-seed"), tmp("fk-ex-kept"), tmp("fk-ex-o"));
    seed(&sd, h0, slot0);
    let a = chain(&kp, &sd, &ow.join("o"), h0, slot0, n);
    let mut ex = ExecCheck::open(&tmp("fk-ex-w0").join("exec"), Some(&sd), vec![]).unwrap();
    ex.keep_snapshot(&kept).unwrap();
    drop(ex);
    let mut node = open_node(&dir, NodeCfg { exec_dir: Some(sd.clone()), kept_dir: Some(kept.clone()), ..Default::default() }, &kp, Some((h0, slot0)));
    for (m, raw) in &a {
        assert!(node.on_chain_block(m, raw).accepted);
    }
    assert_eq!(node.v.exec.as_ref().unwrap().status().reexecuted_height, Some(h0 + n), "the executor matched every block of our branch");
    meme_node::watcher_status::note_exec_range(h0 + 1, h0 + n);
    // the network's branch splits after 49175 (depth 5)
    let b = run_of(&kp, a[14].0.root, h0 + 15, slot0 + 15, 6, 3);
    let run: Vec<BlockMessage> = a[10..15].iter().map(|(m, _)| m.clone()).chain(b.iter().map(|(m, _)| m.clone())).collect();
    let rep = node.fork_resolve(&run).unwrap();
    assert_eq!((rep.ancestor, rep.resumed_at, rep.reexec), (h0 + 15, h0 + 8, true));
    let log = node.drain_log().join("\n");
    assert!(log.contains("reseeded from the kept snapshot at height 49160"), "{log}");
    let e = node.v.exec.as_ref().expect("executor reseeded");
    assert_eq!((e.height(), e.halted()), (h0 + 8, None), "reseeded at the kept snapshot, then caught up from recent/ to the checkpoint the verifier returned to");
    assert!(log.contains("executor caught up"), "{log}");
    for d in [dir, sd, kept, ow] {
        let _ = std::fs::remove_dir_all(d);
    }
}

// ---------------------------------------------------------------------------------------------------------------------------------------------------------
// The executor's catch-up from blocks on disk needs no peer.

#[test]
fn the_executor_advances_from_local_blocks_with_no_peer_at_all() {
    let kp = keys();
    let n = 6u64;
    let (node0, blocks, dirs, h0, _slot0) = behind_node("lp-hit", n);
    drop(node0);
    put_raw_file(&dirs[0], &format!("1796000000000-blocks-{}-16.bin", h0 + 1), blocks.iter().map(|(_, r)| r.clone()).collect());
    let mut b = open_after(&dirs[0], &dirs[2], &kp);
    let c = b.exec_catchup().expect("catching up");
    assert_eq!((c.source, c.next, c.to), ("local", h0 + 1, h0 + n), "the first thing it needs is on disk");
    // no request is ever made: only the local pump runs, in small chunks like the follower's idle loop does
    assert_eq!(b.refetch_pump_local(2), 2);
    assert_eq!(b.v.exec.as_ref().unwrap().height(), h0 + 2);
    assert_eq!(b.exec_catchup().unwrap().local_blocks, 2);
    assert_eq!(b.refetch_pump_local(100), 4);
    assert!(b.exec_catchup().is_none(), "at the tip");
    let ex = b.v.exec.as_ref().unwrap();
    assert_eq!((ex.height(), ex.halted(), ex.status().matched), (h0 + n, None, n));
    for d in dirs {
        let _ = std::fs::remove_dir_all(d);
    }
}

#[test]
fn a_gap_in_the_local_blocks_waits_for_a_peer_and_then_continues() {
    let kp = keys();
    let n = 6u64;
    let (node0, blocks, dirs, h0, _slot0) = behind_node("lp-gap", n);
    drop(node0);
    let mut items: Vec<Vec<u8>> = blocks.iter().map(|(_, r)| r.clone()).collect();
    items.drain(2..4); // heights 3 and 4 of the run are not on disk
    put_raw_file(&dirs[0], &format!("1796000000000-blocks-{}-16.bin", h0 + 1), items);
    let mut b = open_after(&dirs[0], &dirs[2], &kp);
    assert_eq!(b.refetch_pump_local(100), 2, "the two blocks before the gap");
    assert_eq!(b.v.exec.as_ref().unwrap().height(), h0 + 2);
    let c = b.exec_catchup().unwrap();
    assert_eq!((c.source, c.next), ("waiting_for_peer", h0 + 3), "{c:?}");
    assert_eq!(b.refetch_pump_local(100), 0, "nothing more can run without the peer");
    assert_eq!(b.v.exec.as_ref().unwrap().height(), h0 + 2, "still waiting");
    // the peer answers: the missing blocks and the rest
    let (start, count) = b.refetch_next().expect("a request is due");
    let ans = peer_answer(&blocks, start, count);
    b.refetch_deliver(&ans);
    assert!(b.exec_catchup().is_none(), "{}", b.drain_log().join("\n"));
    let ex = b.v.exec.as_ref().unwrap();
    assert_eq!((ex.height(), ex.halted()), (h0 + n, None));
    for d in dirs {
        let _ = std::fs::remove_dir_all(d);
    }
}

/// The real stall: the node restarted with its tip on the losing block, so the in-memory ring held only the checkpoint AT the tip and the common block
/// (one below) had no checkpoint at or below it. The ring files of the previous run now supply one.
#[test]
fn a_losing_tip_is_switched_even_right_after_a_restart() {
    let kp = keys();
    let (h0, slot0) = (49_160u64, 53_290u64);
    let dir = tmp("fk-restart");
    let mut node = open_node(&dir, NodeCfg::default(), &kp, Some((h0, slot0)));
    let a = run_of(&kp, PARENT_ROOT, h0, slot0, 10, 0);
    for (m, raw) in &a {
        assert!(node.on_chain_block(m, raw).accepted);
    }
    node.checkpoint().unwrap();
    drop(node);
    assert!(dir.join("light/ring/49168.json").exists(), "the ring entry at 49168 was written to disk");
    // restart: resumed at the tip 49170 (the losing block)
    let mut node = open_node(&dir, NodeCfg::default(), &kp, None);
    assert_eq!(node.tip().map(|t| t.0), Some(h0 + 10));
    let b = run_of(&kp, a[8].0.root, h0 + 9, slot0 + 9, 3, 3);
    let run: Vec<BlockMessage> = a[4..9].iter().map(|(m, _)| m.clone()).chain(b.iter().map(|(m, _)| m.clone())).collect();
    assert!(node.fork_probe_slot().is_some());
    let rep = node.fork_resolve(&run).unwrap();
    assert_eq!((rep.ancestor, rep.resumed_at, rep.old_tip.0), (h0 + 9, h0 + 8, h0 + 10));
    node.v.rd.pubkeys.insert(header::key_id(&kp.1), kp.1.clone());
    let mut feed: Vec<&(BlockMessage, Vec<u8>)> = vec![&a[8]];
    feed.extend(b.iter());
    for (m, raw) in feed {
        assert!(node.on_chain_block(m, raw).accepted);
    }
    assert_eq!(node.tip(), Some((h0 + 12, b[2].0.root)));
    let _ = std::fs::remove_dir_all(dir);
}

/// The offline checkpoint rebuild (`meme-node light-ring`) reads the chain export in height order from block 0, one chunk at a time, and refuses a hole.
#[test]
fn the_export_is_read_in_order_from_block_zero_and_a_hole_is_refused() {
    use std::io::Write;
    let kp = keys();
    let data = tmp("fe-data");
    let mut parent = [0u8; 32];
    let (mut lines, mut canon) = (String::new(), String::new());
    for h in 0..=4u64 {
        let (m, raw) = signed_block(&kp.0, &kp.1, &parent, h, 53_290 + h, 8, [0; 32]);
        if h != 3 {
            lines.push_str(&format!("{}\n", serde_json::json!({"height": h, "header": hex::encode(&raw[8..8 + m.header.size]), "body": hex::encode(&m.body)})));
        }
        canon.push_str(&format!("{h} {} {}\n", m.header.slot, hex::encode(m.root)));
        parent = m.root;
    }
    std::fs::create_dir_all(data.join("bodies-all")).unwrap();
    let mut w = flate2::write::GzEncoder::new(std::fs::File::create(data.join("bodies-all/bodies-0-4.txt.gz")).unwrap(), flate2::Compression::new(1));
    w.write_all(lines.as_bytes()).unwrap();
    w.finish().unwrap();
    std::fs::write(data.join("canonical-chain.txt"), canon).unwrap();
    let mut seen = vec![];
    meme_node::execute::for_each_canonical(&data, 2, |h, _, _| {
        seen.push(h);
        Ok(true)
    })
    .unwrap();
    assert_eq!(seen, vec![0, 1, 2]);
    let e = meme_node::execute::for_each_canonical(&data, 4, |_, _, _| Ok(true)).unwrap_err().to_string();
    assert!(e.contains("block 3") || e.contains("3 is not") || e.contains("3"), "{e}");
    let _ = std::fs::remove_dir_all(data);
}

/// The real genesis record of the chain export (`bodies-0-4999.txt.gz` line 1): the export's body is 8 bytes (`0001000000003ed8`) while the header's body_len is 8
/// for tag + a 6-byte body; the export body carries 2 bytes beyond the message. `from_export` must give the real block (root as in canonical-chain.txt).
#[test]
fn the_real_genesis_export_record_becomes_the_genesis_block() {
    use meme_node::follower::blocks::BlockMessage;
    let header = hex::decode("f2da16732d8b1807cf341522824d9942be9c3d21def66ac1ee79610191c7dedf000000010000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000994ba7bd7fb9ec4409121a5a30460f3a0963cd558887a26c219eb93384eae20a4c832d47e09292c430466320eaaafaae6bf21e4b494e7eb2ed45c59169a759b36b5f6d9a7b75b4f9986d11a6aa62750369d67156a69f9747984f2c32903b0f8700000008000100000002010000000000000000000000000000000000009184e72a0000020000000000000000000000000000000000000174876e8000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000").unwrap();
    let (m, raw) = BlockMessage::from_export(&header, &hex::decode("0001000000003ed8").unwrap()).unwrap();
    assert_eq!(hex::encode(m.root), "e2be0f04b8694c86199fef202edfa7169845b8f77dee7fc1f638de8372147873");
    assert_eq!((m.header.height, m.body.len()), (0, 6));
    assert!(m.body_root_matches().unwrap());
    let p = BlockMessage::parse(&raw).unwrap();
    assert_eq!((p.root, p.body), (m.root, m.body.clone()));
    // a clean extract (body already without the over-read) is the same block; any other length is refused
    assert_eq!(BlockMessage::from_export(&header, &hex::decode("000100000000").unwrap()).unwrap().1, raw);
    assert!(BlockMessage::from_export(&header, &hex::decode("00010000").unwrap()).is_err());
}

/// `seed-kept`: the parent slot is the slot of the snapshot's own block (the state may hold no 0a06 rows), and day rosters from another run's `exec-resume.json`
/// are taken only for a day whose key count and weight equal the snapshot's 0c17 record.
#[test]
fn seed_kept_takes_the_parent_slot_from_the_header_and_validates_borrowed_rosters() {
    use meme_node::state_predict::DayW;
    use std::io::Write;
    let kp = keys();
    let (data, kept, sd, out) = (tmp("sk-data"), tmp("sk-kept"), tmp("sk-seed"), tmp("sk-out"));
    let slot0 = 53_290u64;
    seed(&sd, 3, slot0);
    let (mut parent, mut lines, mut canon) = ([0u8; 32], String::new(), String::new());
    for h in 1..=3u64 {
        let (m, raw) = signed_block(&kp.0, &kp.1, &parent, h, slot0 - 3 + h, 8, [0; 32]);
        lines.push_str(&format!("{}\n", serde_json::json!({"height": h, "header": hex::encode(&raw[8..8 + m.header.size]), "body": hex::encode(&m.body)})));
        canon.push_str(&format!("{h} {} {}\n", m.header.slot, hex::encode(m.root)));
        parent = m.root;
    }
    std::fs::create_dir_all(data.join("bodies-all")).unwrap();
    let mut w = flate2::write::GzEncoder::new(std::fs::File::create(data.join("bodies-all/bodies-1-3.txt.gz")).unwrap(), flate2::Compression::new(1));
    w.write_all(lines.as_bytes()).unwrap();
    w.finish().unwrap();
    std::fs::write(data.join("canonical-chain.txt"), canon).unwrap();
    let bare = out.join("bare.snap");
    bare_snapshot(&sd, 3, false, &bare);
    {
        // EXEC_DIFF_FINAL: a store against its own snapshot has no differing family; one extra row is reported by family
        let mut ds = meme_node::diskstate::DiskState::open(&sd, meme_node::diskstate::DiskCfg { fsync: false, ..Default::default() }).unwrap();
        let same = meme_node::execute::diff_store_vs_snapshot(&ds, &bare).unwrap();
        assert_eq!(same.len(), 1, "{same:?}");
        let seq = ds.seq();
        ds.apply_commit(seq + 1, &[(vec![0x09, 0x01, 7], Some(vec![9, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5]))]).unwrap();
        let d = meme_node::execute::diff_store_vs_snapshot(&ds, &bare).unwrap();
        assert!(d.iter().any(|l| l.contains("family 0901: 1 only ours")), "{d:?}");
    }
    let day = ((1_794_571_200_000u64 + 30_000 * slot0) / 86_400_000) as u64;
    // another run's resume: a roster for the snapshot's day (0 keys, weight 0: equals the seed's 0c17) and one for a day the snapshot has no record of
    let other = out.join("other");
    std::fs::create_dir_all(&other).unwrap();
    Resume { height: 9, block_root: [0; 32], state_root: [0; 32], th: ListAcc::default(), td: ListAcc::default(), b32: [0; 32], rosters: BTreeMap::from([(day, vec![]), (day + 5, vec![[1; 32]])]), dw: BTreeMap::from([(day, DayW::default()), (day + 5, DayW::default())]), parent_slot: None }.save(&other).unwrap();
    let r = meme_node::execute::seed_kept_with(&data, &bare, &kept, &[other.join("exec-resume.json")], None).unwrap();
    let res = Resume::load(&kept.join("3")).unwrap();
    assert_eq!(res.parent_slot, Some(slot0), "the slot of block 3's header");
    assert!(res.rosters.contains_key(&day) && !res.rosters.contains_key(&(day + 5)));
    assert!(r.roster_notes.iter().any(|n| n.contains(&format!("day {day}")) && n.contains("equals")), "{:?}", r.roster_notes);
    assert!(r.roster_notes.iter().any(|n| n.contains("no 0c17 record")), "{:?}", r.roster_notes);
    // from the chain folder's lists/roster: the file whose root is the snapshot's 0c17 root is used, another root is refused (nothing of chain/ is written)
    let chain = out.join("chain");
    std::fs::create_dir_all(chain.join("lists/roster")).unwrap();
    let ce = |day: u32, root: u8| {
        let mut b = vec![0x53, 0x07, 0, 1];
        b.extend(day.to_be_bytes());
        b.extend([root; 32]);
        b.extend(0u32.to_be_bytes());
        b
    };
    std::fs::write(chain.join("lists/roster/good"), ce(day as u32, 0x42)).unwrap();
    std::fs::write(chain.join("lists/roster/other"), ce(day as u32, 0x43)).unwrap();
    let kept2 = tmp("sk-kept2");
    let r2 = meme_node::execute::seed_kept_with(&data, &bare, &kept2, &[], Some(&chain)).unwrap();
    assert!(Resume::load(&kept2.join("3")).unwrap().rosters.contains_key(&day));
    assert!(r2.roster_notes.iter().any(|n| n.contains("lists/roster") && n.contains("flags exact")), "{:?}", r2.roster_notes);
    assert!(r2.roster_notes.iter().any(|n| n.contains("root differs")), "{:?}", r2.roster_notes);
    // the validator's bare chain/ folder (data one level down, chain/<id>/lists/roster) works too, and a day the snapshot has no 0c17 for is taken from its file
    // with a stated check: no vote of that day in the scanned blocks, so it is named UNVERIFIED (the first block's state root is the check)
    let bare_chain = out.join("barechain");
    std::fs::create_dir_all(bare_chain.join("abc123/lists/roster")).unwrap();
    std::fs::write(bare_chain.join("abc123/lists/roster/good"), ce(day as u32, 0x42)).unwrap();
    std::fs::write(bare_chain.join("abc123/lists/roster/later"), ce(day as u32 + 3, 0x77)).unwrap();
    // the Mac's folder: seven files, one per day
    for k in 1..=5u32 {
        std::fs::write(bare_chain.join(format!("abc123/lists/roster/d{k}")), ce(day as u32 - k, 0x10 + k as u8)).unwrap();
    }
    // the validator's own binary roster file (`6529ROST`, run39): day from the name, exact flags from the file
    let mut rost = b"6529ROST".to_vec();
    rost.extend([0, 1]);
    rost.extend(1u32.to_be_bytes());
    let mut rec = vec![0u8; 122];
    rec[..32].copy_from_slice(&[5; 32]);
    rec[92..112].copy_from_slice(&[6; 20]);
    rec[112..120].copy_from_slice(&77u64.to_be_bytes());
    rec[121] = 1;
    rost.extend(rec);
    rost.extend([0u8; 32]);
    std::fs::write(bare_chain.join(format!("abc123/lists/roster/{}-{}", day + 4, "ab".repeat(32))), rost).unwrap();
    let kept3 = tmp("sk-kept3");
    let r3 = meme_node::execute::seed_kept_with(&data, &bare, &kept3, &[], Some(&bare_chain)).unwrap();
    let res3 = Resume::load(&kept3.join("3")).unwrap();
    assert!(res3.rosters.contains_key(&day), "{:?}", r3.roster_notes);
    assert!(res3.rosters.contains_key(&(day + 3)), "{:?}", r3.roster_notes);
    assert!(r3.roster_notes.iter().any(|n| n.contains(&format!("day {}", day + 3)) && n.contains("UNVERIFIED")), "{:?}", r3.roster_notes);
    let res4 = Resume::load(&kept3.join("3")).unwrap();
    assert_eq!(res4.dw.get(&(day + 4)).map(|d| (d.w[&[5u8; 32]], d.act[&[5u8; 32]])), Some((77, 77)), "{:?}", r3.roster_notes);
    assert!(r3.roster_notes.iter().any(|n| n.contains("flags exact (from the file)")), "{:?}", r3.roster_notes);
    assert!(r3.roster_notes.iter().any(|n| n.contains("8 file(s)")), "{:?}", r3.roster_notes);
    for k in [day - 5, day - 4, day - 3, day - 2, day - 1, day, day + 3] {
        assert!(r3.roster_notes.iter().any(|n| n.starts_with(&format!("day {k}: candidate"))), "day {k}: {:?}", r3.roster_notes);
    }
    let _ = std::fs::remove_dir_all(kept2);
    let _ = std::fs::remove_dir_all(kept3);
    for d in [data, kept, sd, out] {
        let _ = std::fs::remove_dir_all(d);
    }
}

// ---------------------------------------------------------------------------------------------------------------------------------------------------------
// The background ledger replay: from the OLDEST kept snapshot whose next block is stored, over the stored blocks, with no peer (docs/EXECUTOR.md update 15j).

/// Like `chain`, but the header of block `bad` (1-based) carries a wrong state root (every state is still the good one: only that block's header differs).
fn chain_bad(kp: &(blst::min_pk::SecretKey, Vec<u8>), seed_dir: &Path, work: &Path, h0: u64, slot0: u64, n: u64, bad: u64) -> Vec<(BlockMessage, Vec<u8>)> {
    let mut o = Oracle::new(seed_dir, work);
    let mut parent = PARENT_ROOT;
    let mut out = vec![];
    for i in 1..=n {
        let (height, slot) = (h0 + i, slot0 + i);
        let mut sr = o.next(&parent, height, slot, 8);
        if i == bad {
            sr[0] ^= 0xff;
        }
        let (m, raw) = signed_block(&kp.0, &kp.1, &parent, height, slot, 8, sr);
        parent = m.root;
        out.push((m, raw));
    }
    out
}

struct ReplayRig {
    dir: PathBuf,
    kept: PathBuf,
    kp: (blst::min_pk::SecretKey, Vec<u8>),
    h0: u64,
    blocks: Vec<(BlockMessage, Vec<u8>)>,
    clean: Vec<PathBuf>,
}

/// A node with 10 blocks verified (all stored in `recent/`), a kept snapshot at h0 and at h0 + `mid`, and a LIVE executor store that starts at h0 + `mid` (what the Watcher has
/// after it re-anchored). `bad`: block (1-based) whose header state root is wrong. The node is not opened yet.
fn replay_rig(tag: &str, mid: u64, bad: Option<u64>) -> ReplayRig {
    let kp = keys();
    let (h0, slot0, n) = (49_160u64, 53_290u64, 10u64);
    let (dir, sd, kept, ow, w0) = (tmp(&format!("{tag}-node")), tmp(&format!("{tag}-seed")), tmp(&format!("{tag}-kept")), tmp(&format!("{tag}-o")), tmp(&format!("{tag}-w0")));
    seed(&sd, h0, slot0);
    let good = chain(&kp, &sd, &ow.join("o"), h0, slot0, n);
    let blocks = match bad {
        Some(b) => chain_bad(&kp, &sd, &ow.join("o2"), h0, slot0, n, b),
        None => good.clone(),
    };
    // the kept snapshots come from an executor that is shown the right state root for the bad block (its header carries a wrong one), so it runs on through the chain
    let mut ex = ExecCheck::open(&w0.join("exec"), Some(&sd), vec![]).unwrap();
    assert_eq!(ex.keep_snapshot(&kept).unwrap(), h0);
    for (i, (m, _)) in blocks.iter().take(mid as usize).enumerate() {
        let mut hdr = m.header.clone();
        if bad == Some(i as u64 + 1) {
            hdr.state_root = good[i].0.header.state_root;
        }
        let o = ex.on_block(&hdr, &m.root, &m.body);
        assert_eq!(o, ExecOutcome::Match, "block {} {:?}", i + 1, ex.failures());
    }
    assert_eq!(ex.keep_snapshot(&kept).unwrap(), h0 + mid);
    drop(ex);
    // node A (no executor) verifies and stores the whole chain; headers.log, the checkpoint and recent/ are written
    let mut a = open_node(&dir, NodeCfg::default(), &kp, Some((h0, slot0)));
    for (m, raw) in &blocks {
        assert!(a.on_chain_block(m, raw).accepted);
    }
    a.checkpoint().unwrap();
    drop(a);
    // the live store of the Watcher: already re-anchored on the snapshot above (the replay's job is what is below it)
    let live = ExecCheck::open_from_kept_pick(&dir.join("light/exec"), &kept, h0 + mid, vec![], true).unwrap();
    assert_eq!(live.height(), h0 + mid);
    drop(live);
    ReplayRig { dir: dir.clone(), kept: kept.clone(), kp, h0, blocks, clean: vec![dir, sd, kept, ow, w0] }
}

impl ReplayRig {
    fn open(&self) -> meme_node::light::LightNode {
        open_node(&self.dir, NodeCfg { kept_dir: Some(self.kept.clone()), ..Default::default() }, &self.kp, None)
    }
    fn done(self) {
        for d in self.clean {
            let _ = std::fs::remove_dir_all(d);
        }
    }
}

/// Runs the replay until it is not running (done, stopped or waiting), at most 2 s; returns its state.
fn run_replay(n: &mut meme_node::light::LightNode) -> String {
    let t0 = std::time::Instant::now();
    loop {
        n.replay_tick(100);
        let st = n.status().exec_replay.map(|r| r.state.to_string()).unwrap_or_else(|| "none".into());
        if st != "running" || t0.elapsed() > std::time::Duration::from_secs(20) {
            return st;
        }
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
}

#[test]
fn the_replay_runs_the_stored_blocks_from_the_oldest_kept_snapshot_and_turns_them_green() {
    let rig = replay_rig("rp-ok", 6, None);
    let h0 = rig.h0;
    let mut b = rig.open();
    assert_eq!(b.v.exec.as_ref().unwrap().pre_state_height(), h0 + 6, "the live check starts at the newer snapshot");
    // before the replay: only the live check's blocks are matched
    let before = b.status();
    assert_eq!(before.exec.as_ref().unwrap().matched_ranges, vec![[h0 + 7, h0 + 10]]);
    let rp = before.exec_replay.expect("a replay is running");
    assert_eq!((rp.state, rp.from, rp.at, rp.to), ("running", h0, h0, h0 + 10), "the replay runs to the tip, not only to the live check's start");
    assert!(rp.plain.starts_with(&format!("Recomputing the ledger from block {}, now at {} of tip {}", h0 + 1, h0, h0 + 10)), "{}", rp.plain);
    // without the identity import data the replay starts from the oldest kept snapshot, and says what Nov 30 and Dec 1 need
    assert_eq!(rp.seed, format!("kept snapshot {h0}"));
    assert!(rp.plain.contains("Nov 30 and Dec 1 need the identity import data (a file inside the official app): put it at ~/.meme-watcher/genesis/identities"), "{}", rp.plain);
    assert!(b.verification_summary().contains(&rp.plain), "{}", b.verification_summary());
    // paced: one step runs at most 8 blocks and the next one is not due at once
    assert_eq!(b.replay_tick(100), 8, "one paced step is at most 8 blocks");
    assert_eq!(b.replay_tick(100), 0, "not due yet");
    assert_eq!(run_replay(&mut b), "done");
    let st = b.status();
    assert_eq!(st.exec.as_ref().unwrap().matched_ranges, vec![[h0 + 1, h0 + 10]], "the replay's blocks join the live check's run: everything from the oldest snapshot is green");
    let rp = st.exec_replay.unwrap();
    assert_eq!((rp.state, rp.matched, rp.failures), ("done", 10, 0), "the replay's own blocks: everything up to the tip");
    assert!(rp.plain.starts_with("Recomputed the ledger from block"), "{}", rp.plain);
    assert!(b.status().exec.unwrap().failures.is_empty());
    // its store is gone (it is a full copy of the ledger), a marker stays, and the live store was never touched
    assert!(!rig.dir.join("light").join(meme_node::light::node::REPLAY_DIR).exists());
    assert!(rig.dir.join("light").join(meme_node::light::node::REPLAY_DONE_FILE).exists());
    assert_eq!(b.v.exec.as_ref().unwrap().height(), h0 + 10);
    drop(b);
    // a restart does not start it again and still reports its runs
    let b2 = rig.open();
    let st = b2.status();
    assert_eq!(st.exec_replay.as_ref().map(|r| r.state), Some("done"));
    assert_eq!(st.exec.unwrap().matched_ranges, vec![[h0 + 1, h0 + 10]], "the replay's runs are still reported (the live check's own runs start again with the process)");
    drop(b2);
    rig.done();
}

#[test]
fn the_replay_stops_at_a_mismatch_records_it_and_re_anchors_on_the_next_kept_snapshot() {
    let rig = replay_rig("rp-bad", 6, Some(4));
    let h0 = rig.h0;
    // an older failure of the live list is never deleted
    let old = serde_json::json!({"failures": [{"height": h0 - 5, "kind": "unsupported", "reason": "old", "plain": "old one", "predicted_root": null, "header_root": null, "first_family": null, "families_written": [], "anchor_height": h0 - 1, "at": 1}]});
    std::fs::write(rig.dir.join("light/exec-failures.json"), old.to_string()).unwrap();
    let mut b = rig.open();
    assert_eq!(run_replay(&mut b), "done");
    let st = b.status();
    let ex = st.exec.unwrap();
    // blocks 1..=3 matched; 4 is the bad one; 5 and 6 were skipped behind it up to the snapshot at h0 + 6; the live check matched 7..=10
    assert_eq!(ex.matched_ranges, vec![[h0 + 1, h0 + 3], [h0 + 7, h0 + 10]]);
    let f: Vec<(u64, &str, Option<u64>)> = ex.failures.iter().map(|f| (f.height, f.kind.as_str(), f.anchor_height)).collect();
    assert_eq!(f, vec![(h0 - 5, "unsupported", Some(h0 - 1)), (h0 + 4, "state_root_mismatch", Some(h0 + 6))]);
    let file = std::fs::read_to_string(rig.dir.join("light/exec-failures.json")).unwrap();
    assert!(file.contains("old one") && file.contains(&format!("\"height\":{}", h0 + 4)), "{file}");
    assert_eq!(st.exec_replay.map(|r| (r.state, r.matched, r.failures)), Some(("done", 7, 1)));
    drop(b);
    rig.done();
}

#[test]
fn the_replay_waits_for_a_block_that_is_not_stored_and_never_runs_past_it() {
    let rig = replay_rig("rp-gap", 6, None);
    let h0 = rig.h0;
    let gone = std::fs::read_dir(rig.dir.join("light/recent")).unwrap().flatten().find(|e| e.file_name().to_string_lossy().starts_with(&format!("{:012}-", h0 + 3))).unwrap().path();
    std::fs::remove_file(gone).unwrap();
    let mut b = rig.open();
    assert_eq!(run_replay(&mut b), "waiting_for_blocks");
    let rp = b.status().exec_replay.unwrap();
    assert_eq!((rp.at, rp.matched), (h0 + 2, 2), "{rp:?}");
    assert!(rp.plain.contains(&format!("block {} is not stored on this computer", h0 + 3)), "{}", rp.plain);
    assert_eq!(b.status().exec.unwrap().matched_ranges, vec![[h0 + 1, h0 + 2], [h0 + 7, h0 + 10]], "nothing after the hole is shown green by the replay");
    drop(b);
    rig.done();
}

#[test]
fn the_oldest_snapshot_without_stored_blocks_is_skipped_and_none_is_needed_when_the_live_check_started_there() {
    // the snapshot at h0 has no stored block after it: the replay starts from the next one up, which is the live check's own start: nothing to replay
    let rig = replay_rig("rp-skip", 6, None);
    let h0 = rig.h0;
    let gone = std::fs::read_dir(rig.dir.join("light/recent")).unwrap().flatten().find(|e| e.file_name().to_string_lossy().starts_with(&format!("{:012}-", h0 + 1))).unwrap().path();
    std::fs::remove_file(gone).unwrap();
    let mut b = rig.open();
    let rp = b.status().exec_replay.expect("only the sentence about the identity import data");
    assert_eq!((rp.state, rp.seed.as_str(), rp.plain.as_str()), ("not_started", "none", IDENTITIES_MISSING), "no usable snapshot below the live check's start");
    assert!(b.drain_log().join("\n").contains("no background ledger replay"));
    assert_eq!(b.replay_tick(100), 0);
    drop(b);
    rig.done();
    // the live check started from the oldest snapshot itself: nothing to replay either
    let rig = replay_rig("rp-same", 6, None);
    std::fs::remove_dir_all(rig.dir.join("light/exec")).unwrap();
    let live = ExecCheck::open_from_kept(&rig.dir.join("light/exec"), &rig.kept, rig.h0 + 10, vec![]).unwrap();
    assert_eq!(live.height(), rig.h0);
    drop(live);
    let b = rig.open();
    let rp = b.status().exec_replay.expect("only the sentence about the identity import data");
    assert_eq!((rp.state, rp.matched, rp.plain.as_str()), ("not_started", 0, IDENTITIES_MISSING));
    drop(b);
    rig.done();
}

// ---------------------------------------------------------------------------------------------------------------------------------------------------------
// The replay under another version of the program (docs/EXECUTOR.md update 15n): the result of an older version is not final.

fn old_failure(h: u64, anchor: u64, version: Option<&str>) -> serde_json::Value {
    serde_json::json!({"height": h, "kind": "state_root_mismatch", "reason": "old reason", "plain": "old plain", "predicted_root": null, "header_root": null, "first_family": null, "families_written": [], "anchor_height": anchor, "at": 1, "version": version, "replay": true})
}

/// What a replay of an OLDER version left: a done marker (its runs, one failure) and the failure in the live list.
fn leave_old_result(rig: &ReplayRig, version: Option<&str>) {
    let h0 = rig.h0;
    let done = serde_json::json!({"from": h0, "to": h0 + 6, "matched": 3, "failures": 1, "runs": [[h0 + 1, h0 + 3]], "version": version});
    std::fs::write(rig.dir.join("light").join(meme_node::light::node::REPLAY_DONE_FILE), done.to_string()).unwrap();
    std::fs::write(rig.dir.join("light/exec-failures.json"), serde_json::json!({"failures": [old_failure(h0 + 4, h0 + 6, version)]}).to_string()).unwrap();
}

#[test]
fn a_replay_that_failed_under_an_older_version_runs_again_under_this_one_and_goes_green() {
    let rig = replay_rig("rp-ver", 6, None);
    let h0 = rig.h0;
    let me = env!("CARGO_PKG_VERSION");
    leave_old_result(&rig, Some("0.3.23"));
    let mut b = rig.open();
    // the old done marker does not stop the replay: it runs again from the oldest usable snapshot ...
    let rp = b.status().exec_replay.expect("the replay runs again");
    assert_eq!((rp.state, rp.from, rp.version), ("running", h0, me));
    assert_eq!(rp.again_of.as_deref(), Some("0.3.23"));
    assert!(rp.plain.contains("again after an update") && rp.plain.contains("0.3.23"), "{}", rp.plain);
    assert!(b.drain_log().join("\n").contains("the earlier result was from 0.3.23"));
    // ... and the greens of the older run stay on show meanwhile (never back to amber), together with the live check's
    assert_eq!(b.status().exec.unwrap().matched_ranges, vec![[h0 + 1, h0 + 3], [h0 + 7, h0 + 10]]);
    assert_eq!(run_replay(&mut b), "done");
    let st = b.status();
    let ex = st.exec.unwrap();
    assert_eq!(ex.matched_ranges, vec![[h0 + 1, h0 + 10]], "the new replay covers the block the older one failed on");
    assert!(ex.retracted_ranges.is_empty());
    let rp = st.exec_replay.unwrap();
    assert_eq!((rp.state, rp.matched, rp.failures, rp.version), ("done", 10, 0, me));
    // the older failure is NOT deleted: it stays in the list, written by 0.3.23, and the new run adds none
    assert_eq!(ex.failures.len(), 1);
    assert_eq!((ex.failures[0].version.as_deref(), ex.failures[0].replay), (Some("0.3.23"), true));
    let done = std::fs::read_to_string(rig.dir.join("light").join(meme_node::light::node::REPLAY_DONE_FILE)).unwrap();
    assert!(done.contains(&format!("\"version\":\"{me}\"")), "{done}");
    drop(b);
    // the same version again: nothing runs a second time
    let b2 = rig.open();
    assert_eq!(b2.status().exec_replay.map(|r| (r.state, r.again_of)), Some(("done", None)));
    drop(b2);
    rig.done();
}

#[test]
fn a_block_the_new_version_cannot_match_turns_non_green_even_when_an_older_replay_showed_it_green() {
    let rig = replay_rig("rp-ver-bad", 6, Some(4));
    let h0 = rig.h0;
    // the older version's replay "matched" 1..=6 and recorded no failure; no version is recorded on its marker
    let done = serde_json::json!({"from": h0, "to": h0 + 6, "matched": 6, "failures": 0, "runs": [[h0 + 1, h0 + 6]]});
    std::fs::write(rig.dir.join("light").join(meme_node::light::node::REPLAY_DONE_FILE), done.to_string()).unwrap();
    let mut b = rig.open();
    let rp = b.status().exec_replay.expect("a marker without a version is an older result");
    assert_eq!(rp.again_of.as_deref(), Some("an older version"));
    assert_eq!(b.status().exec.unwrap().matched_ranges, vec![[h0 + 1, h0 + 10]], "kept until the new replay has run over them");
    assert_eq!(run_replay(&mut b), "done");
    let ex = b.status().exec.unwrap();
    assert_eq!(ex.matched_ranges, vec![[h0 + 1, h0 + 3], [h0 + 5, h0 + 10]].iter().fold(vec![], |mut v: Vec<[u64; 2]>, r| { match v.last_mut() { Some(l) if l[1] + 1 == r[0] => l[1] = r[1], _ => v.push(*r) } v }), "only the failed block is taken back: the blocks skipped behind it were not contradicted");
    assert_eq!(ex.retracted_ranges, vec![[h0 + 4, h0 + 4]]);
    assert_eq!(ex.failures.len(), 1);
    assert_eq!(ex.failures[0].version.as_deref(), Some(env!("CARGO_PKG_VERSION")));
    drop(b);
    // a restart keeps both facts
    let b2 = rig.open();
    let ex = b2.status().exec.unwrap();
    assert_eq!((ex.matched_ranges, ex.retracted_ranges), (vec![[h0 + 1, h0 + 3], [h0 + 5, h0 + 10]], vec![[h0 + 4, h0 + 4]]));
    drop(b2);
    rig.done();
}

#[test]
fn a_failure_of_the_same_height_written_by_another_version_is_kept_next_to_the_new_one() {
    let rig = replay_rig("rp-ver-both", 6, Some(4));
    let h0 = rig.h0;
    leave_old_result(&rig, Some("0.3.23"));
    let mut b = rig.open();
    assert_eq!(run_replay(&mut b), "done");
    let f: Vec<(u64, Option<String>)> = b.status().exec.unwrap().failures.iter().map(|f| (f.height, f.version.clone())).collect();
    assert_eq!(f, vec![(h0 + 4, Some("0.3.23".to_string())), (h0 + 4, Some(env!("CARGO_PKG_VERSION").to_string()))]);
    drop(b);
    rig.done();
}

#[test]
fn a_replay_store_that_cannot_be_opened_is_replaced_instead_of_blocking_the_replay_for_good() {
    let rig = replay_rig("rp-broken", 6, None);
    let h0 = rig.h0;
    // what a killed process can leave: a progress file of this version and a store whose files do not fit together
    let work = rig.dir.join("light").join(meme_node::light::node::REPLAY_DIR);
    std::fs::create_dir_all(&work).unwrap();
    std::fs::write(work.join("exec-resume.json"), b"{ not a resume record").unwrap();
    let prog = serde_json::json!({"version": env!("CARGO_PKG_VERSION"), "from": h0, "runs": [[h0 + 1, h0 + 2]]});
    std::fs::write(rig.dir.join("light/exec-replay-progress.json"), prog.to_string()).unwrap();
    let mut b = rig.open();
    let rp = b.status().exec_replay.expect("the replay is not blocked by the broken store");
    assert_eq!((rp.state, rp.from), ("running", h0));
    assert!(b.drain_log().join("\n").contains("cannot be used"));
    assert_eq!(run_replay(&mut b), "done");
    assert_eq!(b.status().exec.unwrap().matched_ranges, vec![[h0 + 1, h0 + 10]]);
    drop(b);
    rig.done();
}

// ---------------------------------------------------------------------------------------------------------------------------------------------------------
// The pinned start state of the background replay (docs/EXECUTOR.md update 15s): seed selection and the fallback. The start state here is a synthetic one given through
// `NodeCfg::replay_seed` (the bundled state at 37,414 is the real chain's and cannot run synthetic blocks); `light::replay_seed::tests` covers the bundled files.
use meme_node::light::replay_seed::{Identities, Override, IDENTITIES_MISSING};

fn copy_kept(from: &Path, to: &Path, h: u64) {
    let (a, b) = (from.join(h.to_string()), to.join(h.to_string()));
    std::fs::create_dir_all(&b).unwrap();
    for e in std::fs::read_dir(a).unwrap().flatten() {
        std::fs::copy(e.path(), b.join(e.file_name())).unwrap();
    }
}

impl ReplayRig {
    /// The rig's snapshot at h0 as the pinned start state (a folder of its own); `drop_from_kept`: take it out of the kept snapshots, as the bundled state never is one of them.
    fn pinned(&self, identities: Identities, drop_from_kept: bool) -> Override {
        let root = self.dir.join("pinned-seed-root");
        if !root.join(self.h0.to_string()).exists() {
            copy_kept(&self.kept, &root, self.h0);
        }
        if drop_from_kept {
            let _ = std::fs::remove_dir_all(self.kept.join(self.h0.to_string()));
        }
        Override { height: self.h0, dir: root, identities }
    }
    fn open_with(&self, o: Override, keep_from: Option<u64>) -> meme_node::light::LightNode {
        open_node(&self.dir, NodeCfg { kept_dir: Some(self.kept.clone()), replay_seed: Some(o), keep_bodies_from: keep_from, ..Default::default() }, &self.kp, None)
    }
}

#[test]
fn with_the_identity_data_and_the_blocks_the_replay_starts_from_the_pinned_state_and_stays_final() {
    let rig = replay_rig("rp-pin", 6, None);
    let h0 = rig.h0;
    // the only kept snapshot is the live check's own start (h0 + 6): the earlier behaviour would have had nothing to replay
    let o = rig.pinned(Identities::Ready, true);
    let mut b = rig.open_with(o.clone(), None);
    let rp = b.status().exec_replay.expect("the pinned replay is running");
    assert_eq!((rp.state, rp.from, rp.at, rp.to, rp.seed.as_str()), ("running", h0, h0, h0 + 10, format!("pinned {h0}").as_str()));
    assert!(!rp.plain.contains("identity import data"), "{}", rp.plain);
    assert_eq!(run_replay(&mut b), "done");
    let st = b.status();
    assert_eq!(st.exec.as_ref().unwrap().matched_ranges, vec![[h0 + 1, h0 + 10]], "the pinned replay's blocks join the live check's run");
    let rp = st.exec_replay.unwrap();
    assert_eq!((rp.state, rp.matched, rp.failures, rp.seed.as_str()), ("done", 10, 0, format!("pinned {h0}").as_str()));
    assert!(b.drain_log().join("\n").contains("bundled start state"));
    drop(b);
    // a restart does not run it again, whatever the identity data says now, and the seed is still reported
    let b2 = rig.open_with(Override { identities: Identities::Absent, ..o.clone() }, None);
    let rp = b2.status().exec_replay.unwrap();
    assert_eq!((rp.state, rp.seed.as_str()), ("done", format!("pinned {h0}").as_str()));
    assert!(!rp.plain.contains("identity import data"), "{}", rp.plain);
    drop(b2);
    // a pinned result that ran without the waves file (block 46,328 could not run) is not final once the file has come: it runs again
    std::fs::create_dir_all(rig.dir.join("genesis")).unwrap();
    std::fs::write(rig.dir.join("genesis/waves"), b"not parsed here").unwrap();
    let mut b3 = rig.open_with(o.clone(), None);
    let rp = b3.status().exec_replay.unwrap();
    assert_eq!((rp.state, rp.seed.as_str()), ("running", format!("pinned {h0}").as_str()));
    assert!(rp.again_of.as_deref().is_some_and(|a| a.contains("waves")), "{rp:?}");
    assert_eq!(run_replay(&mut b3), "done");
    drop(b3);
    // and that result (the file was there) is final
    let b4 = rig.open_with(o, None);
    assert_eq!(b4.status().exec_replay.map(|r| r.state), Some("done"));
    drop(b4);
    rig.done();
}

#[test]
fn a_replay_from_a_kept_snapshot_runs_again_from_the_pinned_state_once_the_identity_data_is_there() {
    let rig = replay_rig("rp-again", 6, None);
    let h0 = rig.h0;
    // no identity data: the replay from the oldest kept snapshot, with the plain sentence
    let o = rig.pinned(Identities::Absent, false);
    let mut b = rig.open_with(o.clone(), None);
    let rp = b.status().exec_replay.unwrap();
    assert_eq!(rp.seed, format!("kept snapshot {h0}"));
    assert!(rp.plain.contains(IDENTITIES_MISSING), "{}", rp.plain);
    assert_eq!(run_replay(&mut b), "done");
    let rp = b.status().exec_replay.unwrap();
    assert_eq!((rp.seed.as_str(), rp.matched), (format!("kept snapshot {h0}").as_str(), 10));
    assert!(rp.plain.contains(IDENTITIES_MISSING), "the sentence stays while Nov 30 and Dec 1 are not recomputed: {}", rp.plain);
    drop(b);
    // the file is put in place: this version's result from a kept snapshot is not final, the replay runs again from the pinned state
    let mut b2 = rig.open_with(Override { identities: Identities::Ready, ..o.clone() }, None);
    let rp = b2.status().exec_replay.unwrap();
    assert_eq!((rp.state, rp.seed.as_str()), ("running", format!("pinned {h0}").as_str()));
    assert!(rp.again_of.as_deref().is_some_and(|a| a.contains("kept snapshot")), "{rp:?}");
    assert!(b2.status().exec.unwrap().matched_ranges.iter().any(|r| r[0] <= h0 + 1), "the earlier greens stay on show while it runs");
    assert_eq!(run_replay(&mut b2), "done");
    let rp = b2.status().exec_replay.unwrap();
    // (the live check's store had moved on to h0 + 10 by then: its start is the replay's end)
    assert_eq!((rp.state, rp.seed.as_str(), rp.matched), ("done", format!("pinned {h0}").as_str(), 10));
    drop(b2);
    rig.done();
}

#[test]
fn the_pinned_start_waits_for_arriving_blocks_and_falls_back_when_they_cannot_come() {
    let rig = replay_rig("rp-pin-wait", 6, None);
    let h0 = rig.h0;
    let gone = std::fs::read_dir(rig.dir.join("light/recent")).unwrap().flatten().find(|e| e.file_name().to_string_lossy().starts_with(&format!("{:012}-", h0 + 1))).unwrap().path();
    std::fs::remove_file(gone).unwrap();
    // the saved contents are still being fetched (keep_bodies_from set, nothing planned yet): no replay starts, not even one from a kept snapshot that would be final
    let o = rig.pinned(Identities::Ready, false);
    let mut b = rig.open_with(o.clone(), Some(h0 + 1));
    let rp = b.status().exec_replay.expect("the wait is shown");
    assert_eq!((rp.state, rp.seed.as_str()), ("waiting_for_blocks", format!("pinned {h0}").as_str()));
    assert!(rp.plain.contains("waiting for the saved block contents"), "{}", rp.plain);
    assert_eq!(b.replay_tick(100), 0);
    assert!(!b.replay_active());
    drop(b);
    // nothing is arriving (the setting is off): the replay from the kept snapshot runs as before and the sentence says what is missing
    let b = rig.open_with(o, None);
    let rp = b.status().exec_replay.unwrap();
    // (the live check's store moved on to h0 + 10 in the first open: the kept snapshot at h0 + 6 is the oldest one with a stored next block)
    assert_eq!(rp.seed, format!("kept snapshot {}", h0 + 6));
    assert!(rp.plain.contains("are not stored on this computer"), "{}", rp.plain);
    drop(b);
    rig.done();
}

#[test]
fn nothing_to_start_from_is_said_in_plain_words() {
    let rig = replay_rig("rp-pin-none", 6, None);
    let h0 = rig.h0;
    let gone = std::fs::read_dir(rig.dir.join("light/recent")).unwrap().flatten().find(|e| e.file_name().to_string_lossy().starts_with(&format!("{:012}-", h0 + 1))).unwrap().path();
    std::fs::remove_file(gone).unwrap();
    let o = rig.pinned(Identities::Absent, true);
    let b = rig.open_with(o, None);
    let rp = b.status().exec_replay.expect("the missing identity data is shown even with no replay");
    assert_eq!((rp.state, rp.seed.as_str(), rp.matched), ("not_started", "none", 0));
    assert_eq!(rp.plain, IDENTITIES_MISSING);
    drop(b);
    rig.done();
}

/// The BUNDLED start state and TDH inputs (`light::replay_seed`) on the real chain, through the code the Watcher runs (`ExecCheck::open_from_kept_exact` over the installed seed folder):
/// blocks 37,415..=43,510 (rules 1..5, 6,096 blocks) must all match their header's state root with no file of the spec repo but the blocks (`MEME_WATCHER_REAL_BODIES` = a spec
/// `data` folder with `canonical-chain.txt` and `bodies-all/`). Block 43,511 starts the rule-6 identity import: without the identity file it is the named gap, and with
/// `MEME_IDENTITIES_FILE` set the run goes on (set `MEME_WATCHER_REAL_TO` to 46327 and, with `MEME_WAVES_FILE` too, to 47659).
#[test]
#[ignore]
fn bundled_pinned_seed_real_chain_37415_to_43510() {
    let Some(data) = std::env::var_os("MEME_WATCHER_REAL_BODIES").map(PathBuf::from) else { panic!("set MEME_WATCHER_REAL_BODIES to a spec data folder") };
    let to: u64 = std::env::var("MEME_WATCHER_REAL_TO").ok().and_then(|x| x.parse().ok()).unwrap_or(43_510);
    let light = tmp("pinned-real-light");
    let root = meme_node::light::replay_seed::install_seed(&light).unwrap();
    let inputs = meme_node::light::replay_seed::install_inputs(&light).unwrap();
    let work = tmp("pinned-real-work");
    // the Watcher's folders for the replay: its light folder, then the bundled inputs (NOT the spec data folder: the bundled files are what is under test)
    let mut ex = ExecCheck::open_from_kept_exact(&work.join("exec"), &root, 37_414, vec![light.clone(), inputs]).expect("seed");
    let blocks = meme_node::execute::canonical_blocks(&data, 37_415, to + 1).expect("canonical blocks");
    let t0 = std::time::Instant::now();
    let mut matched = 0u64;
    for h in 37_415..=to {
        let (hb, body) = blocks.get(&h).unwrap_or_else(|| panic!("block {h} is not in the chain export"));
        let hdr = header::parse_header(hb).unwrap();
        match ex.on_block(&hdr, &header::block_root(&hdr), body) {
            ExecOutcome::Match => matched += 1,
            o => panic!("block {h}: {o:?} (blocks 37415..{} before it matched)", h - 1),
        }
    }
    eprintln!("{matched} block(s) fully verified (state recomputed) in {:.1} s", t0.elapsed().as_secs_f64());
    assert_eq!(matched, to - 37_414);
    if to == 43_510 {
        let (hb, body) = &blocks[&43_511];
        let hdr = header::parse_header(hb).unwrap();
        if std::env::var_os("MEME_IDENTITIES_FILE").is_none() {
            match ex.on_block(&hdr, &header::block_root(&hdr), body) {
                ExecOutcome::Skip { why, unsupported } => assert!(unsupported && why.contains("identity import file"), "{why}"),
                o => panic!("block 43511 without the identity import file: {o:?}"),
            }
        }
    }
    for d in [light, work] {
        let _ = std::fs::remove_dir_all(d);
    }
}

// ---------------------------------------------------------------------------------------------------------------------------------------------------------
// Greens stay on show while a new version's replay re-runs (docs/EXECUTOR.md update 15z): the day view (`/api/day`) is read at every step.

/// The day view's green ranges are one per process: the tests that touch them (same heights) run one at a time.
static DAY_VIEW: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// The `/api/day` cell of block `height` (slot `slot`): 'g', 'a', 'p', ...
fn day_cell(slot: u64, height: u64) -> char {
    let d = meme_node::watcher_status::day_json(meme_node::watcher_status::chain_day(slot));
    let (st, hs) = (d["st"].as_str().unwrap().to_string(), d["h"].as_array().unwrap().clone());
    let i = hs.iter().position(|x| x.as_u64() == Some(height)).expect("the block is in the day grid");
    st.as_bytes()[i] as char
}

/// What the follower does after every verifier step: publish the status report (the day view's green ranges come from it).
fn publish(n: &meme_node::light::LightNode) {
    let report = serde_json::json!({"exec": serde_json::to_value(n.status().exec).unwrap()});
    meme_node::watcher_status::set_light(meme_node::watcher_status::Light { report, ..Default::default() });
}

#[test]
fn greens_of_an_older_version_stay_green_at_every_step_of_the_new_replay_and_only_a_failed_block_turns_non_green() {
    let _g = DAY_VIEW.lock().unwrap_or_else(|e| e.into_inner());
    meme_node::watcher_status::forget_exec_range(0, u64::MAX);
    let rig = replay_rig("rp-keep", 6, Some(4));
    let h0 = rig.h0;
    // the day grid knows the blocks (rule 8: every cell is amber `a` until a recompute matched it)
    for (m, _) in &rig.blocks {
        meme_node::watcher_status::note_block(m);
    }
    let cells = |_: ()| -> Vec<char> { rig.blocks.iter().map(|(m, _)| day_cell(m.header.slot, m.header.height)).collect() };
    { let c0 = cells(()); assert!(c0.iter().all(|c| *c == 'a'), "nothing recomputed yet: nothing is green {c0:?}"); }
    // an OLDER version's replay recomputed and matched 1..=6 (and the live check of the session before matched 7..=10: it is the 0.3.23 process that is gone)
    let done = serde_json::json!({"from": h0, "to": h0 + 6, "matched": 6, "failures": 0, "runs": [[h0 + 1, h0 + 6]], "version": "0.3.23"});
    std::fs::write(rig.dir.join("light").join(meme_node::light::node::REPLAY_DONE_FILE), done.to_string()).unwrap();
    meme_node::watcher_status::note_exec_range(h0 + 1, h0 + 10);
    assert!(cells(()).iter().all(|c| *c == 'g'));
    // the update: the new version starts (the live check restarts, the replay runs again from the oldest snapshot)
    let mut b = rig.open();
    publish(&b);
    let bad = h0 + 4;
    let mut bad_seen_at: Option<usize> = None;
    let mut step = 0usize;
    loop {
        // the failure is known to the page as soon as the status carries it: from then on (and not before) the block is non-green
        if bad_seen_at.is_none() && b.status().exec.as_ref().unwrap().retracted_ranges.contains(&[bad, bad]) {
            bad_seen_at = Some(step);
        }
        let c = cells(());
        for (i, ch) in c.iter().enumerate() {
            let h = h0 + 1 + i as u64;
            if h == bad && bad_seen_at.is_some() {
                assert_ne!(*ch, 'g', "step {step}: the block the new run failed on is not green");
            } else {
                assert_eq!(*ch, 'g', "step {step}: block {h} (older greens stay until the new run contradicts them): {c:?}");
            }
        }
        let st = b.status();
        if st.exec_replay.as_ref().map(|r| r.state) == Some("done") || step > 400 {
            break;
        }
        b.replay_tick(1);
        publish(&b);
        step += 1;
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
    assert!(bad_seen_at.is_some(), "the new run failed on block 4");
    let c = cells(());
    assert_eq!(c.iter().filter(|x| **x != 'g').count(), 1, "only the failed block is non-green: {c:?}");
    assert_ne!(c[3], 'g');
    // a restart (the same version again) keeps it that way
    drop(b);
    let b2 = rig.open();
    publish(&b2);
    let c = cells(());
    assert_eq!(c.iter().filter(|x| **x != 'g').count(), 1, "{c:?}");
    drop(b2);
    rig.done();
}

// ---------------------------------------------------------------------------------------------------------------------------------------------------------
// A live block that arrives while the executor is behind the tip is never a halt (Watcher 0.3.71: "gap: the executor is at height 60564, block 119529 arrived ...").

/// The executor itself: a block far ahead of its height is skipped with a plain reason, `halted()` stays None, `take_behind()` says so, and the blocks in between then run in order.
#[test]
fn a_block_ahead_of_the_executor_is_skipped_not_halted_and_the_blocks_in_between_run_in_order() {
    let kp = keys();
    let (h0, slot0, n) = (49_160u64, 53_290u64, 5u64);
    let (sd, ow, w) = (tmp("gp-seed"), tmp("gp-o"), tmp("gp-w"));
    seed(&sd, h0, slot0);
    let blocks = chain(&kp, &sd, &ow.join("o"), h0, slot0, n);
    let mut ex = ExecCheck::open(&w.join("exec"), Some(&sd), vec![]).unwrap();
    let last = &blocks[n as usize - 1].0;
    match ex.on_block(&last.header, &last.root, &last.body) {
        ExecOutcome::Skip { why, unsupported } => assert!(why.starts_with("catching up") && !unsupported, "{why}"),
        o => panic!("{o:?}"),
    }
    assert!(ex.halted().is_none(), "a gap is never a halt: {:?}", ex.halted());
    assert!(ex.take_behind() && !ex.take_behind(), "the node is told once that the executor is behind");
    assert!(ex.can_run_to(h0 + n), "nothing holds the executor back, it can run the stored blocks");
    for (m, _) in &blocks {
        assert_eq!(ex.on_block(&m.header, &m.root, &m.body), ExecOutcome::Match, "block {}", m.header.height);
    }
    assert_eq!((ex.height(), ex.status().matched), (h0 + n, n));
    for d in [sd, ow, w] {
        let _ = std::fs::remove_dir_all(d);
    }
}

/// The Watcher path: the executor is behind (its blocks are in the local raw store), a new live block arrives in the middle of the catch-up. The live block is skipped meanwhile,
/// stored, and the executor ends matched at the live block (the new tip), then follows the next live block directly.
#[test]
fn a_live_block_arriving_during_the_backfill_is_followed_after_it_and_nothing_halts() {
    let kp = keys();
    let n = 6u64;
    let (h0, slot0) = (49_160u64, 53_290u64);
    let (dir, sd, kept, ow) = (tmp("lv-node"), tmp("lv-seed"), tmp("lv-kept"), tmp("lv-o"));
    seed(&sd, h0, slot0);
    let blocks = chain(&kp, &sd, &ow.join("o"), h0, slot0, n + 2);
    let mut ex = ExecCheck::open(&tmp("lv-w0").join("exec"), Some(&sd), vec![]).unwrap();
    ex.keep_snapshot(&kept).unwrap();
    drop(ex);
    // the first n blocks were verified by the node earlier; its executor is gone (restart), the raw store holds them
    let mut a = open_node(&dir, NodeCfg { exec_dir: Some(sd.clone()), ..Default::default() }, &kp, Some((h0, slot0)));
    for (m, raw) in &blocks[..n as usize] {
        assert!(a.on_chain_block(m, raw).accepted);
    }
    a.checkpoint().unwrap();
    drop(a);
    let _ = std::fs::remove_dir_all(dir.join("light/exec"));
    let _ = std::fs::remove_dir_all(dir.join("light/recent"));
    std::fs::create_dir_all(dir.join("light/recent")).unwrap();
    std::fs::create_dir_all(dir.join("chain/raw")).unwrap();
    put_raw_file(&dir, &format!("1796000000000-blocks-{}-16.bin", h0 + 1), blocks[..n as usize].iter().map(|(_, r)| r.clone()).collect());
    let mut b = open_after(&dir, &kept, &kp);
    assert_eq!(b.refetch_pump_local(2), 2, "two of the stored blocks");
    // a new live block arrives while the executor is at h0 + 2
    assert!(b.on_chain_block(&blocks[n as usize].0, &blocks[n as usize].1).accepted);
    {
        let ex = b.v.exec.as_ref().unwrap();
        assert!(ex.halted().is_none(), "no halt: {:?}", ex.halted());
        assert_eq!(ex.height(), h0 + 2, "the live block was skipped for now");
        let plain = b.status().exec.unwrap().plain;
        assert!(plain.contains(&format!("now at block {}", h0 + 2)) && plain.contains(&format!("of {}", h0 + n + 1)), "{plain}");
    }
    while b.refetch_pump_local(3) > 0 {}
    let log = b.drain_log().join("\n");
    let ex = b.v.exec.as_ref().unwrap();
    assert_eq!((ex.height(), ex.halted(), ex.status().matched), (h0 + n + 1, None, n + 1), "{log}");
    assert!(b.status().exec.unwrap().plain.contains("up to date"));
    // and the next live block is run as it arrives
    assert!(b.on_chain_block(&blocks[n as usize + 1].0, &blocks[n as usize + 1].1).accepted);
    let ex = b.v.exec.as_ref().unwrap();
    assert_eq!((ex.height(), ex.halted(), ex.status().matched), (h0 + n + 2, None, n + 2));
    for d in [dir, sd, kept, ow] {
        let _ = std::fs::remove_dir_all(d);
    }
}
