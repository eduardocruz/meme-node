//! Fail-closed behaviour of the light verifier: unknown proposer keys, keys learned from verified grants, unknown voter keys.
//! Runs with `MEME_DATA=<spec>/spec/data` (skips without it).
use meme_node::follower::blocks::BlockMessage;
use meme_node::light::archive;
use meme_node::light::refdata::RefData;
use meme_node::light::verifier::LightVerifier;
use std::path::PathBuf;

fn data() -> Option<PathBuf> {
    std::env::var("MEME_DATA").ok().map(PathBuf::from).filter(|p| p.join("canonical-chain.txt").exists())
}

fn blocks_until(d: &std::path::Path, n: u64) -> Vec<Vec<u8>> {
    let mut chain = Vec::new();
    archive::for_each_canonical_until(d, n, |_, raw| {
        chain.push(raw);
        Ok(())
    })
    .unwrap();
    chain
}

/// The two genesis keys missing from `validator-pubkeys.txt` come from the roster `.ce` records, and only because their key id recomputes
/// from the public key (`K(T("6529.KeyId.v1") || U(4) || K(pk))`). Needs no archive.
#[test]
fn genesis_keys_from_roster_records_are_bound_to_their_key_id() {
    let rd = RefData::bundled().unwrap();
    let hex = |s: &str| -> [u8; 32] { meme_node::hash::unhex32(s).unwrap() };
    for (id, pk) in [
        ("b7e26f26cc8dca6bd3b9824fc4e3ba4c279065bbc32ff8061501af11a6756684", "b5e072eb0add00f5cbc7611eb4f24ac946375edb7479bf73049eebc0b72f8063b0302477195ca547249d12895c1f27ef"),
        ("fbc308d3f8c15ad787abfc8ee62da486d1d72b5bda61d01313908fe52efdd384", "ae11b19d37dd25acb6c7107ed098b2c9a5fe4d48044b4647ec9c8290c43d7c0aec63052d17d47914c9f8c24d11483f31"),
    ] {
        let got = rd.pubkeys.get(&hex(id)).expect("key from the roster record");
        assert_eq!(::hex::encode(got), pk);
        assert_eq!(meme_node::header::key_id(got), hex(id), "key id binding");
    }
    // a record whose pubkey does not hash to its key id is never admitted
    let mut ce = include_bytes!("../testdata/consensus/rosters/day-20769.ce").to_vec();
    ce[44 + 40] ^= 1;
    let recs = meme_node::consensus::roster::ce_pubkeys(&ce).unwrap();
    assert!(recs.iter().filter(|(id, pk)| meme_node::header::key_id(pk) != *id).count() == 1);
    // every record of the bundled roster binds (nothing silently dropped)
    let good = meme_node::consensus::roster::ce_pubkeys(include_bytes!("../testdata/consensus/rosters/day-20769.ce")).unwrap();
    assert!(good.iter().all(|(id, pk)| meme_node::header::key_id(pk) == *id && rd.pubkeys.get(id) == Some(pk)));
}

fn without(keys: &[[u8; 32]]) -> RefData {
    let mut rd = RefData::bundled().unwrap();
    for k in keys {
        rd.pubkeys.remove(k);
    }
    rd
}

#[test]
fn unknown_proposer_is_refused_in_verify_and_on_side_block() {
    let Some(d) = data() else {
        eprintln!("MEME_DATA not set: skipped");
        return;
    };
    let chain = blocks_until(&d, 40);
    let mut v = LightVerifier::new(RefData::bundled().unwrap());
    for raw in &chain[..20] {
        assert!(v.on_block(&BlockMessage::parse(raw).unwrap()).accepted);
    }
    let m = BlockMessage::parse(&chain[20]).unwrap();
    let key = v.rd.pubkeys.remove(&m.header.proposer).expect("block 20's proposer is in the bundled key list");
    // fail closed: no key, no acceptance (a Skip here would let anyone forge the block)
    let rep = v.on_side_block(&m);
    assert!(!rep.accepted && rep.failures.iter().any(|f| f.check == "proposal_sig"), "{rep:?}");
    assert!(v.fc.window.iter().all(|w| w.root != m.root), "an unauthenticated side block never reaches fork choice");
    let rep = v.on_block(&m);
    assert!(!rep.accepted && rep.failures.iter().any(|f| f.check == "proposal_sig"), "{rep:?}");
    assert_eq!(v.tip().unwrap().0, 19);
    assert_eq!(v.hard_refusals, 2);
    // with the key back the very same block is accepted
    v.rd.pubkeys.insert(m.header.proposer, key);
    assert!(v.on_block(&m).accepted);
}

/// Keys granted on chain (and not proposing before their grant) are removed from the bundled list; the verifier must learn them from the verified
/// grants (kept as `new_keys`, persisted in the checkpoint), accept the blocks those keys then propose, and refuse a tampered signature.
#[test]
fn proposer_learned_from_a_verified_grant_is_accepted_and_its_signature_is_checked() {
    let Some(d) = data() else {
        eprintln!("MEME_DATA not set: skipped");
        return;
    };
    let chain = blocks_until(&d, 20_000);
    // Pass 1 (bundled list): find the first block proposed by a key that the chain grants (new_keys) and that proposed nothing before its grant.
    let mut full = LightVerifier::new(RefData::bundled().unwrap());
    let mut proposed: std::collections::BTreeSet<[u8; 32]> = Default::default();
    let mut granted: std::collections::BTreeSet<[u8; 32]> = Default::default();
    let mut hit = None;
    for (i, raw) in chain.iter().enumerate() {
        let m = BlockMessage::parse(raw).unwrap();
        if granted.contains(&m.header.proposer) {
            hit = Some(i);
            break;
        }
        proposed.insert(m.header.proposer);
        let before: std::collections::BTreeSet<_> = full.new_keys.keys().cloned().collect();
        assert!(full.on_block(&m).accepted);
        granted.extend(full.new_keys.keys().filter(|k| !before.contains(*k) && !proposed.contains(*k)));
    }
    let i = hit.expect("a key granted on chain proposes a later block");
    eprintln!("first block of a grant-learned key: {i}, {} such keys granted before it", granted.len());
    // Pass 2: those keys are removed from the bundled list; the verifier learns them from the verified grants and accepts block i
    let mut v = LightVerifier::new(without(&granted.iter().cloned().collect::<Vec<_>>()));
    for raw in &chain[..i] {
        assert!(v.on_block(&BlockMessage::parse(raw).unwrap()).accepted);
    }
    assert!(granted.iter().all(|k| v.new_keys.contains_key(k)), "the keys were learned from the verified grants");
    // a flipped signature on that block is refused (checked with the learned key); the genuine block is accepted
    let mut bad = BlockMessage::parse(&chain[i]).unwrap();
    bad.header.signature[5] ^= 1;
    let rep = v.on_block(&bad);
    assert!(!rep.accepted && rep.failures.iter().any(|f| f.check == "proposal_sig"), "{rep:?}");
    assert!(v.on_block(&BlockMessage::parse(&chain[i]).unwrap()).accepted);
    // a verifier that has not seen the grant (no learned key): the gossip copy is refused
    let mut fresh = LightVerifier::new(without(&granted.iter().cloned().collect::<Vec<_>>()));
    let rep = fresh.on_side_block(&BlockMessage::parse(&chain[i]).unwrap());
    assert!(rep.failures.iter().any(|f| f.check == "proposal_sig"), "{rep:?}");
}

/// Voters whose keys are not known: the aggregate is a counted Skip, never a Pass, and does not feed finality or fork choice.
#[test]
fn votes_with_unknown_voter_keys_are_skipped_not_passed_or_tracked() {
    let Some(d) = data() else {
        eprintln!("MEME_DATA not set: skipped");
        return;
    };
    let chain = blocks_until(&d, 600);
    let mut full = LightVerifier::new(RefData::bundled().unwrap());
    for raw in &chain {
        assert!(full.on_block(&BlockMessage::parse(raw).unwrap()).accepted);
    }
    let proposers: std::collections::BTreeSet<_> = chain.iter().map(|r| BlockMessage::parse(r).unwrap().header.proposer).collect();
    // drop every second key that proposed nothing in the range: proposals stay checkable, some aggregates lose a signer key
    let rd = RefData::bundled().unwrap();
    let drop: Vec<[u8; 32]> = rd.pubkeys.keys().filter(|k| !proposers.contains(*k)).step_by(2).cloned().collect();
    let mut v = LightVerifier::new(without(&drop));
    for raw in &chain {
        assert!(v.on_block(&BlockMessage::parse(raw).unwrap()).accepted);
    }
    let (a, b) = (full.counters["votes_bls"].clone(), v.counters["votes_bls"].clone());
    assert_eq!(b.fail, 0);
    assert!(a.pass > 0 && b.skip > a.skip && b.pass < a.pass, "full {a:?} stripped {b:?}");
    assert_eq!(a.pass + a.skip, b.pass + b.skip, "every vote is still counted, in exactly one bucket");
    assert!(v.votes_seen == full.votes_seen);
}
