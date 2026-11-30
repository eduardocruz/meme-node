//! Replays the archived chain (heights 0..=39199, 39,200 canonical blocks) through the Meme Watcher node with no network, then restarts it
//! from the checkpoint. Runs with `MEME_DATA=<spec>/spec/data` (skips without it).
use meme_node::follower::blocks::BlockMessage;
use meme_node::light::{archive, LightNode, NodeCfg};
use std::path::PathBuf;

/// Last height of the original archive. `MEME_DATA` may also hold the later Mac chain export (heights 39200 and up, no
/// stored 0c1a/roster records for them); the archive tests are pinned to `0..=ARCHIVE_TIP` so their exact counts hold either way,
/// and `extended_export_is_replayed_without_panics` covers the later range.
const ARCHIVE_TIP: u64 = 39_199;
const ARCHIVE_BLOCKS: u64 = ARCHIVE_TIP + 1;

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
    archive::for_each_canonical_until(&d, limit.min(ARCHIVE_BLOCKS), |h, raw| {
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
    // the fork-choice check must not fail on the archive: it covers the window trims (every 320 blocks past 640) and the restart rebuild
    let fc = &s.checks["forkchoice"];
    assert_eq!(fc.fail, 0, "forkchoice failures on the archive: {:?}", s.last_failures);
    assert_eq!(s.verify_failures, 0, "{:?}", s.last_failures);
    if limit >= ARCHIVE_BLOCKS {
        assert_eq!(n, ARCHIVE_BLOCKS, "the whole archive is replayed");
        assert_eq!(s.blocks_verified, ARCHIVE_BLOCKS);
        assert!(fc.pass > 39_000, "forkchoice mostly passes, not skips: {fc:?}");
        // every non-genesis proposer signature and RANDAO reveal is a real Pass (the two genesis keys come from the roster records)
        let (ps, rr) = (&s.checks["proposal_sig"], &s.checks["randao"]);
        eprintln!("proposal_sig {ps:?} randao {rr:?}");
        assert_eq!((ps.pass, ps.skip, ps.fail), (39_199, 1, 0), "proposal_sig: all but the genesis block are Passes");
        assert_eq!((rr.pass, rr.skip, rr.fail), (39_199, 1, 0), "randao: all but the genesis block are Passes");
    }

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

/// The Mac chain export (heights `39200..`) on top of the archive, when `MEME_DATA` holds it (`bodies-all/bodies-39200-*.txt.gz`; skipped
/// otherwise). There are no stored 0c1a or roster records for these heights, so only the safe invariants are asserted: the replay does not
/// panic, the archive part is still all Pass, no block is refused for any reason other than a documented one (the checks that need a
/// roster the bundle does not hold are Skips, not Fails), and the per-check counts of the new range are printed.
#[test]
fn extended_export_is_replayed_without_panics() {
    let Some(d) = data() else {
        eprintln!("MEME_DATA not set: skipped");
        return;
    };
    let tip: u64 = std::fs::read_to_string(d.join("canonical-chain.txt")).unwrap().lines().filter(|l| !l.starts_with('#')).filter_map(|l| l.split_whitespace().next()?.parse().ok()).max().unwrap_or(0);
    if tip <= ARCHIVE_TIP {
        eprintln!("no export beyond {ARCHIVE_TIP} (tip {tip}): skipped");
        return;
    }
    let dir = tmp("extended");
    let mut node = LightNode::open(&dir, NodeCfg::default()).unwrap();
    let (mut n, mut refused) = (0u64, Vec::new());
    let mut at_archive_tip = None;
    archive::for_each_canonical(&d, |h, raw| {
        if h == ARCHIVE_BLOCKS {
            at_archive_tip = Some(node.status().checks);
        }
        let rep = node.on_chain_block(&BlockMessage::parse(&raw)?, &raw);
        if !rep.accepted {
            refused.push((h, rep.failures.iter().map(|f| f.check.to_string()).collect::<Vec<_>>()));
        }
        n += 1;
        Ok(())
    })
    .unwrap();
    // run 2 of the export (blocks up to 43316) is not in canonical-chain.txt: the chain is extended by the parent walk over the chunks (data::canonical_heights)
    assert!(n > tip, "every canonical block of the data folder is replayed");
    let tip = n - 1;
    let before = at_archive_tip.expect("archive part replayed first");
    let s = node.status();
    eprintln!("extended range {ARCHIVE_BLOCKS}..={tip}: {} blocks, refused {}: {:?}", tip - ARCHIVE_TIP, refused.len(), &refused[..refused.len().min(10)]);
    for (k, t) in &s.checks {
        let b = before.get(k).cloned().unwrap_or_default();
        eprintln!("  {k}: pass {} skip {} fail {}", t.pass - b.pass, t.skip - b.skip, t.fail - b.fail);
    }
    assert!(refused.iter().all(|(h, _)| *h > ARCHIVE_TIP), "no refusal inside the archive range: {refused:?}");
    // Rule 6 (from block 43511, Mac export runs 4 and 5): the blocks are accepted, none refused or failed, each is counted as partially
    // verified (its state transitions, the IdentityImport, are not modelled), and verification never stops on them.
    let c = &s.compat;
    eprintln!(
        "compat: partial {} needs_update {} unreadable {} stopped_at {:?} first {:?} {:?} acc_gap_since {:?}",
        c.partially_verified_blocks, c.needs_update, c.unreadable_blocks, c.stopped_at, c.first_unsupported_height, c.first_unsupported_reason, c.acc_gap_since
    );
    if tip >= 43_511 {
        assert!(refused.is_empty(), "no block of the export may be refused: {refused:?}");
        assert_eq!(s.verify_failures, 0, "{:?}", s.last_failures);
        assert_eq!(c.unreadable_blocks, 0);
        assert!(c.stopped_at.is_none(), "verification must not stop on rule 6");
        assert_eq!(c.first_unsupported_height, Some(43_511), "rule 6 starts at 43511");
        assert_eq!(c.partially_verified_blocks, tip - 43_511 + 1, "every canonical rule-6 block is counted partial");
        assert!(c.needs_update, "rule 6 sets needs_update");
    }
    let (ps, rr) = (&s.checks["proposal_sig"], &s.checks["randao"]);
    let b = |k: &str| before.get(k).cloned().unwrap_or_default();
    assert_eq!(ps.fail - b("proposal_sig").fail, 0, "proposal_sig on the export: {ps:?}");
    assert_eq!((rr.pass - b("randao").pass) + (rr.skip - b("randao").skip) + (rr.fail - b("randao").fail), tip - ARCHIVE_TIP);
}

/// The fork-choice window is trimmed and rebuilt at the finalized anchor once it passes 640 blocks; the rebuilt store must keep
/// admitting blocks (the store's gate refuses a base block above the first slot of its finalized epoch). Fast: 1,500 blocks.
#[test]
fn forkchoice_survives_window_trims_and_a_restart() {
    let Some(d) = data() else {
        eprintln!("MEME_DATA not set: skipped");
        return;
    };
    let dir = tmp("fctrim");
    let mut node = LightNode::open(&dir, NodeCfg::default()).unwrap();
    let mut chain = Vec::new();
    archive::for_each_canonical_until(&d, 1500, |_, raw| {
        chain.push(raw);
        Ok(())
    })
    .unwrap();
    for raw in &chain[..1200] {
        assert!(node.on_chain_block(&BlockMessage::parse(raw).unwrap(), raw).accepted);
    }
    node.checkpoint().unwrap();
    drop(node);
    let mut node = LightNode::open(&dir, NodeCfg::default()).unwrap();
    for raw in &chain[1200..] {
        assert!(node.on_chain_block(&BlockMessage::parse(raw).unwrap(), raw).accepted);
    }
    let s = node.status();
    let fc = &s.checks["forkchoice"];
    assert_eq!(fc.fail, 0, "{:?}", s.last_failures);
    assert!(fc.pass > 1_000, "{fc:?}");
    assert_eq!(s.verify_failures, 0, "{:?}", s.last_failures);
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

use meme_node::light::refdata::RefData;
use meme_node::light::rosters::{bundled_tables, RosterFeed, SUPPLY_FILE};
use meme_node::light::verifier::LightVerifier;

/// Feed the whole archive to a verifier whose bundle has no roster for the days 20775 and later, so every vote, proposer and FFG check of
/// those days (the later 10 of the archive's 16 days) must run on rosters the verifier derived from the blocks it verified. Each derived
/// roster is compared, key for key, with the bundled one recovered by the BLS vote oracle, as soon as the voters confirm it.
fn run_derived(v: &mut LightVerifier, d: &std::path::Path, bundled: &std::collections::BTreeMap<u64, Vec<[u8; 32]>>, mut hook: impl FnMut(&mut LightVerifier, u64)) -> Vec<u32> {
    let mut confirmed = vec![];
    archive::for_each_canonical_until(d, ARCHIVE_BLOCKS, |h, raw| {
        let m = BlockMessage::parse(&raw)?;
        let rep = v.on_block(&m);
        assert!(rep.accepted, "block {h} refused: {:?}", rep.failures);
        hook(v, h);
        for day in v.feed.take_confirmed() {
            let r = v.feed.roster(day as u64).expect("confirmed roster");
            if let Some(b) = bundled.get(&(day as u64)) {
                assert_eq!(&r.keys, b, "derived roster of day {day} differs from the bundled roster");
            }
            confirmed.push(day);
        }
        Ok(())
    })
    .unwrap();
    confirmed
}

fn derived_verifier() -> (LightVerifier, std::collections::BTreeMap<u64, Vec<[u8; 32]>>) {
    let mut rd = RefData::bundled().unwrap();
    let bundled = rd.day_rosters.clone();
    rd.day_rosters.retain(|day, _| *day < 20775);
    (LightVerifier::new(rd), bundled)
}

#[test]
fn derived_rosters_stand_in_for_the_bundle_on_later_days() {
    let Some(d) = data() else {
        eprintln!("MEME_DATA not set: skipped");
        return;
    };
    let (mut v, bundled) = derived_verifier();
    let confirmed = run_derived(&mut v, &d, &bundled, |_, _| {});
    eprintln!("confirmed derived days: {confirmed:?}");
    for day in 20775..=20785u32 {
        assert!(confirmed.contains(&day), "day {day} was never confirmed: {confirmed:?}");
    }
    let c = |k: &str| v.counters[k].clone();
    for k in ["votes_bls", "proposer", "ffg", "votes_struct"] {
        eprintln!("{k}: {:?}", c(k));
        assert_eq!(c(k).fail, 0, "{k} failed on a derived roster");
    }
    // the days after 20784 have no bundled roster in the real bundle either: with derivation they are checked, not skipped
    assert!(c("votes_bls").pass > 0 && c("proposer").pass > 0);
    let st = v.feed.status();
    assert_eq!(st.state, "active");
    assert!(st.mismatch_days.is_empty(), "{st:?}");
}

#[test]
fn a_missing_tdh_table_queues_blocks_and_the_supply_file_unblocks_them() {
    let Some(d) = data() else {
        eprintln!("MEME_DATA not set: skipped");
        return;
    };
    let (mut v, bundled) = derived_verifier();
    let mut tables = bundled_tables().unwrap();
    let dropped = tables.remove(&20783).expect("bundled table of 20783");
    v.feed = RosterFeed::with_tables(v.rd.anchor_mix, tables).unwrap();
    let dir = tmp("supply");
    let (mut blocked_at, mut queued_max, mut skips_while_blocked) = (None::<u64>, 0usize, 0u64);
    let mut wrote = false;
    let confirmed = run_derived(&mut v, &d, &bundled, |v, h| {
        if blocked_at.is_none() && v.feed.is_blocked() {
            blocked_at = Some(h);
            let st = v.feed.status();
            assert_eq!(st.waiting_for_tdh_day, Some(20783), "{st:?}");
            skips_while_blocked = v.counters["proposer"].skip;
        }
        if let Some(b) = blocked_at {
            queued_max = queued_max.max(v.feed.status().queued_blocks);
            // 400 blocks later the operator drops the table into the data dir; the watcher picks it up by itself
            if !wrote && h >= b + 400 {
                assert!(v.feed.is_blocked(), "still waiting");
                assert!(v.counters["proposer"].skip > skips_while_blocked, "the proposer check must be a Skip while the roster is unknown, not a Pass");
                let text: String = dropped.iter().map(|(a, w)| format!("20783 {a} {w}\n")).collect();
                std::fs::write(dir.join(SUPPLY_FILE), text).unwrap();
                wrote = true;
                assert!(v.feed.poll_supply(&dir));
                assert!(!v.feed.is_blocked(), "the queue drains once the table is there");
                assert_eq!(v.feed.status().queued_blocks, 0);
            }
        }
    });
    assert!(wrote && blocked_at.is_some() && queued_max >= 300, "blocked at {blocked_at:?}, queue peak {queued_max}");
    eprintln!("blocked at height {blocked_at:?}, queue peak {queued_max}, confirmed {confirmed:?}");
    // the rosters built from the queue equal the bundled ones (checked in run_derived) and the later days are confirmed too
    assert!(confirmed.contains(&20785), "{confirmed:?}");
    assert!(v.feed.status().mismatch_days.is_empty());
    assert_eq!(v.counters["votes_bls"].fail, 0);
    assert_eq!(v.counters["proposer"].fail, 0);
}
