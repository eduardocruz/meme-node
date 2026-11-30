//! The light verifier learns validator keys from section-4 grants, but only from grants of blocks it has accepted and whose wallet signature and
//! per-key PoP verify (fail-closed). Synthetic, validly signed blocks; no archive needed.
use meme_node::auth;
use meme_node::body;
use meme_node::follower::blocks::BlockMessage;
use meme_node::hash::*;
use meme_node::header;
use meme_node::light::refdata::RefData;
use meme_node::light::verifier::{LightVerifier, Tip};

const DST: &[u8] = b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";
const POP_DST: &[u8] = b"BLS_POP_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";
const TIP_H: u64 = 100;
const TIP_SLOT: u64 = 5000;
const TIP_ROOT: B32 = [9; 32];

struct Key {
    sk: blst::min_pk::SecretKey,
    pk: Vec<u8>,
}

impl Key {
    fn new(seed: u8) -> Self {
        let sk = blst::min_pk::SecretKey::key_gen(&[seed; 32], &[]).unwrap();
        let pk = sk.sk_to_pk().to_bytes().to_vec();
        Key { sk, pk }
    }
}

fn verifier(known: &Key) -> LightVerifier {
    let mut v = LightVerifier::new(RefData::bundled().unwrap());
    v.tip = Some(Tip { height: TIP_H, slot: TIP_SLOT, root: TIP_ROOT });
    v.rd.pubkeys.insert(header::key_id(&known.pk), known.pk.clone());
    v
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

/// A block proposed by `proposer`; `tamper` flips a bit of the proposal signature.
fn block(proposer: &Key, parent: &B32, height: u64, rule: u32, items4: Vec<Vec<u8>>, tamper: bool) -> BlockMessage {
    let slot = TIP_SLOT + (height - TIP_H);
    let mut secs = vec![section(1, &[ctx(slot, rule, parent)])];
    if !items4.is_empty() {
        secs.push(section(4, &items4));
    }
    let mut body = 1u16.to_be_bytes().to_vec();
    body.extend((secs.len() as u32).to_be_bytes());
    for s in &secs {
        body.extend(s);
    }
    let root_of_body = body::body_root(&body::parse_body(&body).unwrap().sections).unwrap();
    let mut h = Vec::new();
    h.extend(NETWORK_ID);
    h.extend(rule.to_be_bytes());
    h.extend(slot.to_be_bytes());
    h.extend(height.to_be_bytes());
    h.extend(parent);
    h.extend(header::key_id(&proposer.pk));
    h.extend(proposer.sk.sign(&header::randao_msg(slot), DST, &[]).to_bytes());
    h.extend([0u8; 32]);
    h.extend(root_of_body);
    h.extend(EMPTY_RESULTS_ROOT);
    h.extend(((body.len() + 2) as u32).to_be_bytes());
    h.extend(0u16.to_be_bytes());
    h.extend(0u32.to_be_bytes());
    h.extend([0u8; 96]);
    let root = header::block_root(&header::parse_header(&h).unwrap());
    let n = h.len();
    h[n - 96..].copy_from_slice(&proposer.sk.sign(&header::proposal_msg(slot, &root), DST, &[]).to_bytes());
    if tamper {
        h[n - 1] ^= 1;
    }
    BlockMessage::parse(&BlockMessage::encode(&h, &body)).unwrap()
}

/// A section-4 grant of `granted` by a fresh wallet; `bad_pop` / `bad_sig` corrupt the per-key PoP / the wallet signature.
fn grant(granted: &Key, bad_pop: bool, bad_sig: bool) -> Vec<u8> {
    use k256::ecdsa::SigningKey;
    let wallet = SigningKey::from_slice(&[0x42; 32]).unwrap();
    let account: [u8; 20] = k(&[&wallet.verifying_key().to_sec1_point(false).as_bytes()[1..]])[12..].try_into().unwrap();
    let salt = unhex32(auth::REGISTRY_DOMAIN).unwrap();
    let d = k(&[&t("6529.ValidatorKeyPoP.v1"), &salt, &header::key_id(&granted.pk), &[0u8; 12], &account]);
    let mut pop = granted.sk.sign(&d, POP_DST, &[]).to_bytes();
    if bad_pop {
        pop[5] ^= 1;
    }
    let mut g = auth::Grant { account, version: 1, ref_number: 7, ref_hash: [3; 32], keys: vec![auth::GrantKey { pubkey: granted.pk.clone().try_into().unwrap(), bps: 10_000, pop }], sig: [0; 65] };
    let (sig, rid) = wallet.sign_prehash_recoverable(&auth::grant_digest(&g).unwrap());
    g.sig[..64].copy_from_slice(&sig.to_bytes());
    g.sig[64] = rid.to_byte() + 27;
    if bad_sig {
        g.sig[3] ^= 1;
    }
    let mut it = 2u16.to_be_bytes().to_vec();
    it.extend(g.account);
    it.extend(g.version.to_be_bytes());
    it.extend(g.ref_number.to_be_bytes());
    it.extend(g.ref_hash);
    it.extend(1u32.to_be_bytes());
    for x in &g.keys {
        it.extend(x.pubkey);
        it.extend(x.bps.to_be_bytes());
        it.extend(x.pop);
    }
    it.extend(g.sig);
    assert_eq!(auth::parse_item(&it).map(|_| ()).is_ok(), true);
    it
}

#[test]
fn verified_grant_teaches_the_key_and_the_key_then_proposes() {
    let (a, b) = (Key::new(7), Key::new(8));
    let idb = header::key_id(&b.pk);
    let mut v = verifier(&a);
    let rule = v.rd.rule_at(TIP_SLOT + 1);
    // b is unknown: its block is refused (fail closed)
    let mut cold = verifier(&a);
    let early = block(&b, &TIP_ROOT, TIP_H + 1, rule, vec![], false);
    assert!(!cold.on_block(&early).accepted);
    assert!(!cold.rd.pubkeys.contains_key(&idb));
    // a's block carries the grant of b: accepted, key learned (and kept for the checkpoint)
    let m1 = block(&a, &TIP_ROOT, TIP_H + 1, rule, vec![grant(&b, false, false)], false);
    let rep = v.on_block(&m1);
    assert!(rep.accepted, "{rep:?}");
    assert_eq!(v.rd.pubkeys.get(&idb), Some(&b.pk));
    assert_eq!(v.new_keys.get(&idb), Some(&b.pk));
    // b's block is now authenticated against the learned key, and a tampered one is not
    let m2 = block(&b, &m1.root, TIP_H + 2, rule, vec![], false);
    assert!(v.on_block(&m2).accepted);
    let mut v2 = verifier(&a);
    v2.on_block(&m1);
    let bad = block(&b, &m1.root, TIP_H + 2, rule, vec![], true);
    assert!(!v2.on_block(&bad).accepted);
}

#[test]
fn unverified_grants_teach_nothing() {
    let (a, b) = (Key::new(7), Key::new(8));
    let idb = header::key_id(&b.pk);
    let rule = verifier(&a).rd.rule_at(TIP_SLOT + 1);
    // bad PoP, bad wallet signature: the grant is not applied and the key is not learned
    for (bad_pop, bad_sig) in [(true, false), (false, true)] {
        let mut v = verifier(&a);
        let m = block(&a, &TIP_ROOT, TIP_H + 1, rule, vec![grant(&b, bad_pop, bad_sig)], false);
        let rep = v.on_block(&m);
        assert!(rep.failures.iter().any(|f| f.check == "grants"), "{rep:?}");
        assert!(!v.rd.pubkeys.contains_key(&idb) && !v.new_keys.contains_key(&idb), "pop {bad_pop} sig {bad_sig}");
    }
    // a good grant inside a block that is refused (bad proposal signature): nothing is learned from a block that was not accepted
    let mut v = verifier(&a);
    let m = block(&a, &TIP_ROOT, TIP_H + 1, rule, vec![grant(&b, false, false)], true);
    assert!(!v.on_block(&m).accepted);
    assert!(!v.rd.pubkeys.contains_key(&idb) && !v.new_keys.contains_key(&idb));
    // a grant of a block whose proposer is unknown is likewise not learned
    let mut v = verifier(&a);
    let stranger = Key::new(9);
    let m = block(&stranger, &TIP_ROOT, TIP_H + 1, rule, vec![grant(&b, false, false)], false);
    assert!(!v.on_block(&m).accepted);
    assert!(!v.rd.pubkeys.contains_key(&idb));
}
