//! Full BLS sweep: proposal signature (ChainProposal.v1) and RANDAO reveal (ChainRandao.v1) of every archived block.
//! Input: the spec repo's `bodies-all/*.txt.gz` (JSON lines with the raw signed header), plus every public key we know
//! (validator-pubkeys.txt, pubkey-candidates-all.txt, day roster `.ce` files). Genesis block (height 0, zero proposer) is skipped.
use crate::{bls, data, hash::*, header};
use anyhow::Result;
use flate2::read::GzDecoder;
use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{atomic::{AtomicUsize, Ordering}, Arc};

#[derive(Default, Debug, serde::Serialize)]
pub struct SweepReport {
    pub blocks: usize,
    pub skipped_genesis: usize,
    pub sig_ok: usize,
    pub randao_ok: usize,
    pub no_key: usize,
    pub sig_fail: Vec<u64>,
    pub randao_fail: Vec<u64>,
    pub no_key_heights: Vec<u64>,
}

pub fn run(bodies: &[PathBuf], keyfiles: &[PathBuf], rosters: Option<&Path>, threads: usize) -> Result<SweepReport> {
    run_with(bodies, keyfiles, BTreeMap::new(), rosters, threads)
}

/// Like `run`, with extra id-checked keys (`data::registry_extra_pubkeys`) added for ids the key files and rosters lack.
pub fn run_with(bodies: &[PathBuf], keyfiles: &[PathBuf], extra: BTreeMap<String, Vec<u8>>, rosters: Option<&Path>, threads: usize) -> Result<SweepReport> {
    let mut keys: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for f in keyfiles {
        keys.extend(data::load_pubkeys(f)?);
    }
    if let Some(d) = rosters {
        keys.extend(crate::consensus::roster::pubkeys_from_dir(d)?);
    }
    for (id, pk) in extra {
        keys.entry(id).or_insert(pk);
    }
    // (height, header bytes)
    let mut blocks: Vec<(u64, Vec<u8>)> = Vec::new();
    // keys of the section-4 grants of the bodies themselves (pre-scan; files, records and `extra` keep precedence): the key map maintains itself as the chain grows
    let mut granted: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for f in bodies {
        let mut s = String::new();
        if f.extension().is_some_and(|x| x == "gz") {
            GzDecoder::new(std::fs::File::open(f)?).read_to_string(&mut s)?;
        } else {
            s = std::fs::read_to_string(f)?;
        }
        for l in s.lines().filter(|l| l.starts_with('{')) {
            let v: serde_json::Value = serde_json::from_str(l)?;
            if let (Some(h), Some(hx)) = (v["height"].as_u64(), v["header"].as_str()) {
                blocks.push((h, unhex(hx)?));
                if let Some(body) = v["body"].as_str().and_then(|b| unhex(b).ok()).and_then(|b| crate::body::parse_body(&b).ok()) {
                    data::learn_grant_keys(&mut granted, &body);
                }
            }
        }
    }
    for (id, pk) in granted {
        keys.entry(id).or_insert(pk);
    }
    let keys = Arc::new(keys);
    let blocks = Arc::new(blocks);
    let next = Arc::new(AtomicUsize::new(0));
    let mut hs = Vec::new();
    for _ in 0..threads.max(1) {
        let (blocks, keys, next) = (blocks.clone(), keys.clone(), next.clone());
        hs.push(std::thread::spawn(move || {
            let mut r = SweepReport::default();
            loop {
                let i = next.fetch_add(1, Ordering::Relaxed);
                if i >= blocks.len() { break }
                let (h, raw) = &blocks[i];
                r.blocks += 1;
                let Ok(hdr) = header::parse_header(raw) else { r.sig_fail.push(*h); continue };
                if hdr.proposer == [0u8; 32] { r.skipped_genesis += 1; continue }
                let Some(pk) = keys.get(&hex0x(&hdr.proposer)) else { r.no_key += 1; r.no_key_heights.push(*h); continue };
                let root = header::block_root(&hdr);
                if bls::verify(pk, &header::proposal_msg(hdr.slot, &root), &hdr.signature) { r.sig_ok += 1 } else { r.sig_fail.push(*h) }
                if bls::verify(pk, &header::randao_msg(hdr.slot), &hdr.randao_reveal) { r.randao_ok += 1 } else { r.randao_fail.push(*h) }
            }
            r
        }));
    }
    let mut t = SweepReport::default();
    for h in hs {
        let r = h.join().unwrap();
        t.blocks += r.blocks; t.skipped_genesis += r.skipped_genesis; t.sig_ok += r.sig_ok; t.randao_ok += r.randao_ok; t.no_key += r.no_key;
        t.sig_fail.extend(r.sig_fail); t.randao_fail.extend(r.randao_fail); t.no_key_heights.extend(r.no_key_heights);
    }
    t.sig_fail.sort(); t.randao_fail.sort(); t.no_key_heights.sort();
    Ok(t)
}
