//! Local verification of one fetched block before the follower stores it (docs/FOLLOWER.md section 1).
//!
//! Reuses the existing verify code: `header::parse_header` / `block_root` (via `BlockMessage::parse`),
//! `body::body_root`, `bls::verify` on the proposal signature and the RANDAO reveal. No I/O.
//!
//! Not checked here (needs state execution, phase P2): the results root of a block that carries
//! transactions, the state root, and vote or attestation aggregates (they need the day roster).
use super::blocks::BlockMessage;
use crate::hash::*;
use crate::{bls, header};
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Header, body root and both BLS signatures verified.
    Verified,
    /// Structure and body root are fine but the proposer's key is not in the key list, so the signature could not be checked.
    NoKey,
    /// Failed a check; the reason is a short static text.
    Bad(&'static str),
}

/// `key_id (0x hex) -> 48-byte public key`, as `data::load_pubkeys` returns it.
pub type Pubkeys = BTreeMap<String, Vec<u8>>;

/// Drop key list entries whose key id does not recompute from the key (a corrupted list must not vouch for anything).
pub fn sanitize_pubkeys(p: Pubkeys) -> Pubkeys {
    p.into_iter().filter(|(id, pk)| hex0x(&header::key_id(pk)) == *id).collect()
}

pub fn check_block(m: &BlockMessage, keys: &Pubkeys) -> Verdict {
    let h = &m.header;
    if h.network != NETWORK_ID {
        return Verdict::Bad("wrong network id");
    }
    match m.body_root_matches() {
        Ok(true) => {}
        Ok(false) => return Verdict::Bad("body root mismatch"),
        Err(_) => return Verdict::Bad("body does not parse"),
    }
    // An empty block must carry the empty results root. With transactions the root needs execution results (P2).
    if let Ok(b) = crate::body::parse_body(&m.body) {
        let has_txs = b.sections.iter().any(|(sid, it)| *sid == crate::body::SECTION_TXS && !it.is_empty());
        if !has_txs && h.results_root != EMPTY_RESULTS_ROOT {
            return Verdict::Bad("results root of an empty block");
        }
    }
    let Some(pk) = keys.get(&hex0x(&h.proposer)) else { return Verdict::NoKey };
    if !bls::verify(pk, &header::proposal_msg(h.slot, &m.root), &h.signature) {
        return Verdict::Bad("proposal signature");
    }
    if !bls::verify(pk, &header::randao_msg(h.slot), &h.randao_reveal) {
        return Verdict::Bad("randao reveal");
    }
    Verdict::Verified
}

/// Real mainnet blocks of `testdata/blocks-dump.txt` in gossip form (test support).
#[cfg(test)]
pub fn tests_dump() -> Vec<Vec<u8>> {
    let txt = std::fs::read_to_string("testdata/blocks-dump.txt").unwrap();
    txt.lines()
        .map(|l| {
            let j: serde_json::Value = serde_json::from_str(l).unwrap();
            let hdr = unhex(j["header"].as_str().unwrap()).unwrap();
            let body_len = j["body_len"].as_u64().unwrap() as usize;
            let body = unhex(j["body"].as_str().unwrap()).unwrap();
            BlockMessage::encode(&hdr, &body[..body_len - 2])
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys() -> Pubkeys {
        sanitize_pubkeys(crate::data::load_pubkeys(std::path::Path::new("testdata/validator-pubkeys.txt")).unwrap())
    }

    #[test]
    fn real_blocks_verify() {
        let k = keys();
        assert!(!k.is_empty());
        let mut verified = 0;
        for raw in tests_dump() {
            let m = BlockMessage::parse(&raw).unwrap();
            match check_block(&m, &k) {
                Verdict::Verified => verified += 1,
                v => panic!("height {}: {v:?}", m.header.height),
            }
        }
        assert!(verified >= 20);
    }

    #[test]
    fn tampering_and_missing_key() {
        let k = keys();
        let raw = tests_dump().remove(8);
        let m = BlockMessage::parse(&raw).unwrap();
        assert_eq!(check_block(&m, &k), Verdict::Verified);
        assert_eq!(check_block(&m, &Pubkeys::new()), Verdict::NoKey);

        // Flip a body byte: the body root (or its parse) fails.
        let mut bad = m.clone();
        let n = bad.body.len() - 1;
        bad.body[n] ^= 1;
        assert!(matches!(check_block(&bad, &k), Verdict::Bad(_)));

        // Flip a signature byte.
        let mut sig = m.clone();
        sig.header.signature[5] ^= 1;
        assert_eq!(check_block(&sig, &k), Verdict::Bad("proposal signature"));

        // A different network id.
        let mut net = m.clone();
        net.header.network[0] ^= 1;
        assert_eq!(check_block(&net, &k), Verdict::Bad("wrong network id"));
    }

    #[test]
    fn corrupted_key_list_is_dropped() {
        let mut p = keys();
        let first = p.keys().next().unwrap().clone();
        p.insert(first.clone(), vec![1u8; 48]);
        assert!(!sanitize_pubkeys(p).contains_key(&first));
    }
}
