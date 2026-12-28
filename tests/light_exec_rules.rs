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
use meme_node::light::exec_check::{list_kept, pick_kept, ExecCheck, Kept};
use meme_node::light::refdata::RefData;
use meme_node::light::verifier::{LightVerifier, Tip};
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

fn signed_block(sk: &blst::min_pk::SecretKey, pk: &[u8], parent: &B32, height: u64, slot: u64, rule: u32, state_root: B32) -> BlockMessage {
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
    BlockMessage::parse(&BlockMessage::encode(&h, &body)).unwrap()
}

/// A store at `height` that holds only the roster record of the block's day (`0c17`, root at 4..36): the least the commitment words need.
fn seed(dir: &Path, height: u64, slot: u64) {
    seed_days(dir, height, slot, &[slot]);
}

/// `seed` with a roster record for the day of each of `slots`.
fn seed_days(dir: &Path, height: u64, slot: u64, slots: &[u64]) {
    let mut ds = DiskState::open(dir, DiskCfg { fsync: false, ..DiskCfg::default() }).unwrap();
    let mut v = vec![0x0c, 0x17, 0, 1];
    v.extend([0x42; 32]);
    v.resize(120, 0);
    let ops: Vec<_> = slots.iter().map(|s| ([&[0x0c, 0x17][..], &(((GENESIS_MS + SLOT_MS * s) / 86_400_000) as u32).to_be_bytes()].concat(), Some(v.clone()))).collect();
    ds.apply_commit(height, &ops).unwrap();
    ds.checkpoint().unwrap();
    drop(ds);
    Resume { height, block_root: PARENT_ROOT, state_root: [0; 32], th: ListAcc::default(), td: ListAcc::default(), b32: [0; 32], rosters: BTreeMap::new(), dw: BTreeMap::new(), parent_slot: Some(slot - 1) }.save(dir).unwrap();
}

/// What the header's state root must be for the one-block extension of the seed: the executor library run by hand (predict, apply, fold the Beside
/// accumulators, assemble the commitment words with the schedule of `known_schedule`), independent of `ExecCheck`.
fn expected_root(seed_dir: &Path, work: &Path, height: u64, slot: u64, rule: u32) -> B32 {
    let body = plain_body(slot, rule, &PARENT_ROOT);
    let copy = work.join("expected");
    std::fs::create_dir_all(&copy).unwrap();
    for e in std::fs::read_dir(seed_dir).unwrap() {
        let e = e.unwrap();
        if e.file_name() != "LOCK" && e.file_type().unwrap().is_file() {
            std::fs::copy(e.path(), copy.join(e.file_name())).unwrap();
        }
    }
    let mut disk = DiskState::open(&copy, DiskCfg { fsync: false, ..DiskCfg::default() }).unwrap();
    let r = Resume::load(&copy).unwrap();
    let cx = Ctx { rosters: &r.rosters, dw: &r.dw, parent_slot: r.parent_slot, tdh: None, seq: Some(height), import: None, waves: None, fee_cover: Default::default(), guess: Default::default(), leaves: None };
    let (ops, _) = predict_tx(&body, &DiskView(&disk), &cx).unwrap();
    disk.apply_commit(height, &ops).unwrap();
    let (mut th, mut td, mut b32) = (r.th, r.td, r.b32);
    fold_beside(&mut th, &mut td, &mut b32, height, &body::parse_body(&body).unwrap()).unwrap();
    let ((t1, _), (t2, _)) = disk.roots().unwrap();
    let sched = known_schedule(&parse_schedule(include_bytes!("../testdata/state-full/schedule-v1-v5.bin")).unwrap(), 9);
    let ms = GENESIS_MS + SLOT_MS * slot;
    let day = (ms / 86_400_000) as u32;
    let w = Words {
        r: NETWORK_ID,
        tree1: t1,
        tree2: t2,
        b80: b32,
        tdh: listacc_root("6529.TdhCycleAcc.v1", td.count, &td.peaks),
        roster_d: [0x42; 32],
        roster_d1: [0; 32],
        txh: listacc_root("6529.TxHistory.v2", th.count, &th.peaks),
        sched: schedule_root(&sched, slot),
        height,
        slot_start_ms: ms,
        epoch: slot / 8,
        next_day_slot: 0,
        rule: sched.iter().filter(|e| e.a <= slot).map(|e| e.version).max().unwrap(),
    };
    let _ = day;
    commitment(&w)
}

fn verifier(sk_pk: &(blst::min_pk::SecretKey, Vec<u8>), tip: (u64, u64), exec: Option<ExecCheck>) -> LightVerifier {
    let mut v = LightVerifier::new(RefData::bundled().unwrap());
    v.tip = Some(Tip { height: tip.0, slot: tip.1, root: PARENT_ROOT });
    v.rd.pubkeys.insert(header::key_id(&sk_pk.1), sk_pk.1.clone());
    v.exec = exec;
    v
}

fn keys() -> (blst::min_pk::SecretKey, Vec<u8>) {
    let sk = blst::min_pk::SecretKey::key_gen(&[7u8; 32], &[]).unwrap();
    let pk = sk.sk_to_pk().to_bytes().to_vec();
    (sk, pk)
}

/// Rules 7, 8 and 9 (first rule-7 slot 50400, height 46328 is the first block; here the second slot of the day) and rule 8 (slot 53280 itself, height 49159, the first
/// rule-8 block): the executor reproduces the header root through the rule-6/7/8 schedule, so the block is fully verified: `exec_root` passes, no
/// "not recomputed" note, no `needs_update`.
#[test]
fn rule_7_and_rule_8_blocks_are_fully_verified_when_the_state_root_is_recomputed() {
    let kp = keys();
    for (tag, height, slot, rule) in [("r7", 46_400u64, 50_401u64, 7u32), ("r8", 49_159, 53_281, 8), ("r8first", 49_159, 53_280, 8), ("r9", 51_000, 56_161, 9), ("r9first", 51_000, 56_160, 9)] {
        let (work, sd) = (tmp(&format!("{tag}-work")), tmp(&format!("{tag}-seed")));
        seed(&sd, height - 1, slot);
        let want = expected_root(&sd, &work, height, slot, rule);
        let ex = ExecCheck::open(&work.join("exec"), Some(&sd), vec![]).unwrap();
        let mut v = verifier(&kp, (height - 1, slot - 1), Some(ex));
        let m = signed_block(&kp.0, &kp.1, &PARENT_ROOT, height, slot, rule, want);
        let rep = v.on_block(&m);
        assert!(rep.accepted, "{tag}: {rep:?}");
        assert!(rep.failures.iter().all(|f| f.check != "rule" && f.check != "exec_root"), "{tag}: {:?}", rep.failures);
        assert_eq!(v.counters["exec_root"].pass, 1, "{tag}: {:?}", rep.skips);
        assert!(!rep.partial.iter().any(|p| p.contains("not recomputed") || p.contains("newer than this build")), "{tag}: {:?}", rep.partial);
        assert_eq!(v.fully_recomputed, 1, "{tag}");
        assert_eq!(v.compat.partially_verified_blocks, 0, "{tag}");
        assert!(!v.compat.needs_update, "{tag}");
        assert_eq!(v.exec.as_ref().unwrap().status().reexecuted_height, Some(height));
        // a wrong header root (the rule-7 schedule where rule 8 is in force, i.e. the stale root) is a failure, never a pass
        let (work2, sd2) = (tmp(&format!("{tag}-work2")), tmp(&format!("{tag}-seed2")));
        seed(&sd2, height - 1, slot);
        let ex2 = ExecCheck::open(&work2.join("exec"), Some(&sd2), vec![]).unwrap();
        let mut v2 = verifier(&kp, (height - 1, slot - 1), Some(ex2));
        let bad = signed_block(&kp.0, &kp.1, &PARENT_ROOT, height, slot, rule, [1; 32]);
        let rep2 = v2.on_block(&bad);
        assert!(rep2.failures.iter().any(|f| f.check == "exec_root"), "{tag}: {rep2:?}");
        assert_eq!(v2.counters["exec_root"].pass, 0);
        for d in [work, sd, work2, sd2] {
            let _ = std::fs::remove_dir_all(d);
        }
    }
}

/// Rule 8 without a state snapshot: the same level as before (header and rule checked, state not recomputed), partial with the reason, `needs_update`.
#[test]
fn rule_8_without_a_snapshot_stays_partial_with_the_reason() {
    let kp = keys();
    let mut v = verifier(&kp, (49_158, 53_279), None);
    let m = signed_block(&kp.0, &kp.1, &PARENT_ROOT, 49_159, 53_280, 8, [3; 32]);
    let rep = v.on_block(&m);
    assert!(rep.accepted, "{rep:?}");
    assert!(rep.partial.iter().any(|p| p.contains("rule 8") && p.contains("not recomputed") && p.contains("no state snapshot")), "{:?}", rep.partial);
    assert_eq!((v.fully_recomputed, v.compat.partially_verified_blocks, v.compat.needs_update), (0, 1, true));
}

/// A block before the snapshot height, and a block the executor reports as unsupported (rule 12; rule 11 is modelled as rule 10), are partial with a precise reason and never a pass; the
/// executor stays unusable for the later blocks, and says so.
#[test]
fn blocks_before_the_snapshot_and_unsupported_blocks_degrade_with_a_reason() {
    let kp = keys();
    // snapshot at 49200; the verifier sees a rule-8 block at 49159 (below it)
    let (work, sd) = (tmp("below-work"), tmp("below-seed"));
    seed(&sd, 49_200, 53_300);
    let ex = ExecCheck::open(&work.join("exec"), Some(&sd), vec![]).unwrap();
    let mut v = verifier(&kp, (49_158, 53_279), Some(ex));
    let m = signed_block(&kp.0, &kp.1, &PARENT_ROOT, 49_159, 53_280, 8, [3; 32]);
    let rep = v.on_block(&m);
    assert!(rep.accepted && rep.partial.iter().any(|p| p.contains("below the executor's pre-state") || p.contains("at or below")), "{:?}", rep.partial);
    assert_eq!(v.counters["exec_root"].pass, 0);
    // a rule the executor does not know
    let (work2, sd2) = (tmp("r9-work"), tmp("r9-seed"));
    seed(&sd2, 49_158, 53_281);
    let ex2 = ExecCheck::open(&work2.join("exec"), Some(&sd2), vec![]).unwrap();
    let mut v2 = verifier(&kp, (49_158, 53_279), Some(ex2));
    let m9 = signed_block(&kp.0, &kp.1, &PARENT_ROOT, 49_159, 53_281, 21, [3; 32]);
    let rep9 = v2.on_block(&m9);
    assert!(rep9.accepted, "{rep9:?}");
    assert!(rep9.partial.iter().any(|p| p.contains("header rule 21")), "{:?}", rep9.partial);
    assert_eq!(v2.counters["exec_root"].pass, 0);
    assert_eq!(v2.fully_recomputed, 0);
    for d in [work, sd, work2, sd2] {
        let _ = std::fs::remove_dir_all(d);
    }
}

/// Which snapshot the watcher starts from, how it is kept and pruned, and that a restart from a kept snapshot executes the next block.
#[test]
fn kept_snapshots_are_picked_pruned_and_seed_the_executor() {
    let kp = keys();
    let kept = tmp("kept");
    // pure choice: the lowest height at or below the tip; none below the lowest
    let l: Vec<Kept> = [100u64, 3000, 5900].iter().map(|h| Kept { height: *h, dir: kept.join(h.to_string()), pinned: false }).collect();
    assert_eq!(pick_kept(&l, 6000).map(|k| k.height), Some(100));
    assert_eq!(pick_kept(&l, 5899).map(|k| k.height), Some(100));
    assert_eq!(pick_kept(&l, 99), None);
    // write a kept snapshot from a running executor, then seed a fresh work dir from it and execute the next block
    let (slot, height) = (53_285u64, 49_159u64);
    let (work, sd) = (tmp("kept-work"), tmp("kept-seed"));
    seed(&sd, height - 1, slot);
    let want = expected_root(&sd, &work, height, slot, 8);
    let mut ex = ExecCheck::open(&work.join("exec"), Some(&sd), vec![]).unwrap();
    assert_eq!(ex.keep_snapshot(&kept).unwrap(), height - 1);
    assert_eq!(list_kept(&kept).iter().map(|k| k.height).collect::<Vec<_>>(), vec![height - 1]);
    drop(ex);
    let work2 = tmp("kept-work2");
    assert!(ExecCheck::open_from_kept(&work2.join("exec"), &kept, 100, vec![]).is_err(), "no snapshot at or below 100: stays off");
    let work3 = tmp("kept-work3");
    let ex3 = ExecCheck::open_from_kept(&work3.join("exec"), &kept, height + 5, vec![]).unwrap();
    assert_eq!(ex3.height(), height - 1);
    let mut v = verifier(&kp, (height - 1, slot - 1), Some(ex3));
    let m = signed_block(&kp.0, &kp.1, &PARENT_ROOT, height, slot, 8, want);
    let rep = v.on_block(&m);
    assert!(rep.accepted, "{rep:?}");
    assert_eq!(v.counters["exec_root"].pass, 1, "{:?}", rep.skips);
    assert_eq!(v.fully_recomputed, 1);
    // pruning: only 6 are kept
    for h in 1..=8u64 {
        let d = kept.join((h * 10).to_string());
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("state.snap.gz"), b"x").unwrap();
        std::fs::write(d.join("exec-resume.json"), b"{}").unwrap();
    }
    let mut ex4 = ExecCheck::open(&tmp("kept-work4").join("exec"), Some(&sd), vec![]).unwrap();
    ex4.keep_snapshot(&kept).unwrap();
    assert_eq!(list_kept(&kept).len(), 6);
    assert!(list_kept(&kept).iter().any(|k| k.height == height - 1), "the newest is kept");
    for d in [kept, work, sd, work2, work3] {
        let _ = std::fs::remove_dir_all(d);
    }
}

/// The schedule the executor and the watcher share ends in the real rule-8 entry and changes the schedule root exactly at slot 53280.
#[test]
fn the_shared_schedule_has_the_real_rule_8_entry() {
    let s = known_schedule(&parse_schedule(include_bytes!("../testdata/state-full/schedule-v1-v5.bin")).unwrap(), 9);
    assert_eq!(s.iter().map(|e| e.version).collect::<Vec<_>>(), vec![1, 2, 3, 4, 5, 6, 7, 8, 9]);
    assert_eq!((s[7].a, s[7].b), (53_280, 1_796_169_600_000));
    assert_eq!(s[8].a, 56_160);
    assert_eq!(schedule_root(&s, 53_279), schedule_root(&s[..7], 53_279));
    assert_ne!(schedule_root(&s, 53_280), schedule_root(&s[..7], 53_280));
    assert_eq!(schedule_root(&s, 56_159), schedule_root(&s[..8], 56_159));
    assert_ne!(schedule_root(&s, 56_160), schedule_root(&s[..8], 56_160));
}

/// A kept directory with a `PINNED` marker is never evicted, does not count toward the cap of 6, and is still the oldest seed.
#[test]
fn a_pinned_kept_snapshot_survives_pruning_and_stays_the_oldest_seed() {
    use meme_node::light::exec_check::{prune_kept, KEEP_MAX, PINNED_MARKER};
    let kept = tmp("pinned-kept");
    let _ = std::fs::remove_dir_all(&kept);
    for h in 1..=9u64 {
        let d = kept.join((h * 10).to_string());
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("state.snap.gz"), b"x").unwrap();
        std::fs::write(d.join("exec-resume.json"), b"{}").unwrap();
    }
    std::fs::write(kept.join("10").join(PINNED_MARKER), b"").unwrap();
    prune_kept(&list_kept(&kept));
    let hs: Vec<u64> = list_kept(&kept).iter().map(|k| k.height).collect();
    assert_eq!(hs, vec![10, 40, 50, 60, 70, 80, 90], "the pinned one plus {KEEP_MAX} unpinned: 20 and 30 are evicted");
    assert!(list_kept(&kept)[0].pinned && !list_kept(&kept)[1].pinned);
    assert_eq!(pick_kept(&list_kept(&kept), 1000).unwrap().height, 10, "the oldest kept dir is the seed, pinned included");
    let _ = std::fs::remove_dir_all(kept);
}

/// An executor seeded from a PINNED kept snapshot knows it (and still knows after a restart): the refetch gap limit does not apply to it; an unpinned seed does not get that.
#[test]
fn a_store_seeded_from_a_pinned_snapshot_is_flagged_and_stays_flagged() {
    use meme_node::light::exec_check::PINNED_MARKER;
    let kept = tmp("pinseed-kept");
    let _ = std::fs::remove_dir_all(&kept);
    let (sd, w0) = (tmp("pinseed-seed"), tmp("pinseed-w0"));
    seed(&sd, 10, 53_285);
    let mut ex = ExecCheck::open(&w0.join("exec"), Some(&sd), vec![]).unwrap();
    assert!(!ex.seeded_pinned());
    assert_eq!(ex.keep_snapshot(&kept).unwrap(), 10);
    let w = tmp("pinseed-plain").join("exec");
    assert!(!ExecCheck::open_from_kept(&w, &kept, 1000, vec![]).unwrap().seeded_pinned(), "an unpinned seed gets no exemption");
    std::fs::write(kept.join("10").join(PINNED_MARKER), b"").unwrap();
    let w = tmp("pinseed-pinned").join("exec");
    assert!(ExecCheck::open_from_kept(&w, &kept, 1000, vec![]).unwrap().seeded_pinned());
    assert!(ExecCheck::open_from_kept(&w, &kept, 1000, vec![]).unwrap().seeded_pinned(), "a restart over the same store keeps the flag");
    let _ = std::fs::remove_dir_all(kept);
}

/// Three kept snapshots: the first seed is the lowest one (so the whole run from it is checked), and after a failure the re-anchor goes to the next one up.
/// The snapshots have no `.log` files: nothing here needs them.
#[test]
fn the_first_seed_is_the_oldest_kept_snapshot_and_a_re_anchor_goes_one_up() {
    use meme_node::light::exec_check::DIVERGED_FILE;
    let kept = tmp("three-kept");
    for h in [10u64, 20, 30] {
        let (sd, w) = (tmp(&format!("three-seed-{h}")), tmp(&format!("three-work-{h}")));
        seed(&sd, h, 53_285);
        let mut ex = ExecCheck::open(&w.join("exec"), Some(&sd), vec![]).unwrap();
        assert_eq!(ex.keep_snapshot(&kept).unwrap(), h);
        let _ = std::fs::remove_dir_all(sd);
        let _ = std::fs::remove_dir_all(w);
    }
    assert_eq!(list_kept(&kept).iter().map(|k| k.height).collect::<Vec<_>>(), vec![10, 20, 30]);
    let w = tmp("three-first");
    let ex = ExecCheck::open_from_kept(&w.join("exec"), &kept, 1000, vec![]).unwrap();
    assert_eq!(ex.height(), 10, "the first seed is the lowest kept snapshot, not the newest");
    drop(ex);
    // a store that stopped matching at 10 restarts from the next one up (20); one that stopped at 20 from 30; at 30 there is none
    for (failed, want) in [(10u64, Some(20u64)), (15, Some(20)), (20, Some(30))] {
        let w = tmp(&format!("three-re-{failed}")).join("exec");
        std::fs::create_dir_all(&w).unwrap();
        std::fs::write(w.join(DIVERGED_FILE), format!("height {failed} test\nversion {}\n", env!("CARGO_PKG_VERSION"))).unwrap();
        let ex = ExecCheck::open_from_kept(&w, &kept, 1000, vec![]).unwrap();
        assert_eq!(Some(ex.height()), want, "failed at {failed}");
    }
    let w = tmp("three-re-30").join("exec");
    std::fs::create_dir_all(&w).unwrap();
    std::fs::write(w.join(DIVERGED_FILE), format!("height 30 test\nversion {}\n", env!("CARGO_PKG_VERSION"))).unwrap();
    assert!(ExecCheck::open_from_kept(&w, &kept, 1000, vec![]).is_err());
    let _ = std::fs::remove_dir_all(kept);
}

/// Rule Set 20 survival: the first block of a rule this version does not know pins a snapshot below it, stops the ledger check without a divergence mark or a mismatch, and the
/// follower goes on; the same version does not retry; another version's failure entry is retried from the intact store.
#[test]
fn a_new_rule_pins_the_state_below_it_and_a_newer_version_resumes() {
    use meme_node::light::exec_check::{failures_path, load_failures, prune_kept, DIVERGED_FILE, FIRST_PINNED_RULE};
    let kp = keys();
    // the last rule-19 block is at slot 133,919; rule 20 starts at 133,920
    let (height, slot) = (125_000u64, 133_920u64);
    let (work, sd, kept) = (tmp("rs20-work"), tmp("rs20-seed"), tmp("rs20-kept"));
    seed_days(&sd, height - 1, slot, &[slot, 56_161]);
    let mut ex = ExecCheck::open(&work.join("exec"), Some(&sd), vec![]).unwrap();
    ex.set_kept_dir(Some(kept.clone()));
    let mut v = verifier(&kp, (height - 1, slot - 1), Some(ex));
    let m = signed_block(&kp.0, &kp.1, &PARENT_ROOT, height, slot, FIRST_PINNED_RULE + 1, [3; 32]);
    let rep = v.on_block(&m);
    assert!(rep.accepted, "{rep:?}");
    assert!(rep.failures.iter().all(|f| f.check != "exec_root" && f.check != "parent" && f.check != "results_root"), "{:?}", rep.failures);
    assert!(rep.partial.iter().any(|p| p.contains("header rule 21")), "{:?}", rep.partial);
    assert!(v.compat.update_required);
    let ex = v.exec.as_ref().unwrap();
    assert_eq!((ex.height(), ex.waits_for_newer_version(), ex.status().state, ex.status().mismatched), (height - 1, Some(height), "halted", 0));
    assert!(!work.join("exec").join(DIVERGED_FILE).exists(), "nothing was applied: no divergence mark");
    // the state below the activation is pinned and survives pruning however many newer snapshots come
    let l = list_kept(&kept);
    assert_eq!(l.iter().map(|k| (k.height, k.pinned)).collect::<Vec<_>>(), vec![(height - 1, true)]);
    for h in 1..=8u64 {
        let d = kept.join((height + h * 10).to_string());
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("state.snap.gz"), b"x").unwrap();
        std::fs::write(d.join("exec-resume.json"), b"{}").unwrap();
    }
    prune_kept(&list_kept(&kept));
    assert!(list_kept(&kept).iter().any(|k| k.height == height - 1 && k.pinned));
    // the following blocks are accepted too
    let m2 = signed_block(&kp.0, &kp.1, &m.root, height + 1, slot + 1, FIRST_PINNED_RULE + 1, [3; 32]);
    assert!(v.on_block(&m2).accepted);
    drop(v);
    // the same version restarting stays where it is, without trying again
    let ex = ExecCheck::open(&work.join("exec"), Some(&sd), vec![]).unwrap();
    assert_eq!((ex.height(), ex.waits_for_newer_version()), (height - 1, Some(height)));
    drop(ex);
    // another version (here: the entry says an older one) runs the block again; a rule-19 block stands in for "now supported"
    let fp = failures_path(&work.join("exec"));
    let t = std::fs::read_to_string(&fp).unwrap().replace(env!("CARGO_PKG_VERSION"), "0.0.1");
    std::fs::write(&fp, t).unwrap();
    // the stand-in block is a rule-9 one (the synthetic store cannot carry a rule-19 block): move the store's last slot before it
    let mut r = Resume::load(&work.join("exec")).unwrap();
    r.parent_slot = Some(56_160);
    r.save(&work.join("exec")).unwrap();
    r.save(&sd).unwrap();
    let mut ex = ExecCheck::open(&work.join("exec"), Some(&sd), vec![]).unwrap();
    assert!(!ex.skipping() && ex.take_retry());
    assert!(ex.take_retired_note().is_some_and(|n| n.contains(&height.to_string())));
    let work_x = tmp("rs20-expected");
    let want = expected_root(&sd, &work_x, height, 56_161, 9);
    let mut v = verifier(&kp, (height - 1, 56_160), Some(ex));
    let ok = signed_block(&kp.0, &kp.1, &PARENT_ROOT, height, 56_161, 9, want);
    let rep = v.on_block(&ok);
    assert_eq!(v.counters["exec_root"].pass, 1, "{:?} {:?}", rep.skips, rep.failures);
    let ex = v.exec.as_mut().unwrap();
    let runs = ex.matched_runs();
    ex.mark_reverified(&runs);
    let f = load_failures(&fp);
    assert_eq!(f.len(), 1, "the entry is kept");
    assert!(f[0].resolved_at.is_some());
    for d in [work, sd, kept, work_x] {
        let _ = std::fs::remove_dir_all(d);
    }
}
