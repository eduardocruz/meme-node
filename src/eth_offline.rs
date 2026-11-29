//! T4 offline Ethereum checks (spec PR #82, `data/ETH-OFFLINE-README.md`, tools `eth_offline_check.py`, `eth_history_check.py`,
//! `eth_bundle_build.py`). Static: no network. Everything here reads public Ethereum data committed in the spec archive.
//!
//! * [`check_bounds`]: the headers of B and B+1 of 22 days. The header hash is recomputed (RLP of the 21 Prague fields + keccak), the
//!   parent link, the timestamps and the cutoff record are compared. That binds `stateRoot(B)` to the signed `cutoff_hash`.
//! * [`verify_floor_file`]: Merkle-Patricia account and storage proofs of the Manifold claim contract against `stateRoot(B)`:
//!   codeHash pin, round 1 (`_claimTokenIds`, slot 8 -> instanceId), round 2 (`_claims`, slot 7 -> Claim word 0), decode of `totalMax`.
//!   The MPT verifier, the RLP reader and the header encoder are native (keccak from `hash.rs`).
//! * [`compare_eth_call`]: proven `totalMax` against the archived `eth_call getClaimForToken` results.
//! * [`history_check`]: `history_root` and `history_count` of every day, the `6529.TdhHistoryLog.v1` leaf fed with the `blockHash` of
//!   `eth-blockhashes-*.tsv.gz`; the logs and the bundle are streamed out of gzip, nothing but the 32-byte leaves is kept.
//! * [`bundle_check`]: the HistoryBundle of day 20784 (a reconstruction, see its doc for the half that cannot be checked).
use crate::eth_ingest::{self, Log};
use crate::hash::*;
use crate::tdh_derive::{Expect, DAY_20785, DAY_20785_CUTOFF};
use anyhow::{anyhow, bail, ensure, Context, Result};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{BufRead, BufReader, Read};
use std::path::Path;

pub const BOUNDARIES: &str = "eth-boundaries-20764-20785.json";
pub const FLOORS_LOW: &str = "eth-floor-proofs-20764-20785.json.gz";
pub const FLOORS_WIDE: &str = "eth-floor-proofs-wide-20764-20785.json.gz";
pub const CLAIM_TOTALMAX: &str = "eth-claim-totalmax-20764-20785.json";
pub const BLOCKHASHES: &str = "eth-blockhashes-13360863-26509993.tsv.gz";
pub const BUNDLE_20784: &str = "eth-history-bundle-20784.bundle.gz";
pub const MANIFOLD_CODE_HASH: &str = "3034e6a10a999c2a34a8f66c9df664cf37a6f7297b63ffa750e63c2fb5fdaabc";
const MEMES_TOKEN_SLOT: u64 = 8;

// ------------------------------------------------------------------------------------------------------------- RLP

/// A decoded RLP item (borrowing the input).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rlp<'a> {
    Bytes(&'a [u8]),
    List(Vec<Rlp<'a>>),
}

/// Decode one item at `p`; returns the item and the position after it.
pub fn rlp_at(b: &[u8], p: usize) -> Result<(Rlp<'_>, usize)> {
    let c = *b.get(p).ok_or_else(|| anyhow!("rlp: truncated"))?;
    let len_of = |l: usize, at: usize| -> Result<usize> {
        ensure!(l <= 8 && at + l <= b.len(), "rlp: bad length of length");
        Ok(be(&b[at..at + l]) as usize)
    };
    let slice = |s: usize, n: usize| -> Result<&[u8]> {
        ensure!(s.checked_add(n).is_some_and(|e| e <= b.len()), "rlp: item past the end");
        Ok(&b[s..s + n])
    };
    match c {
        0..=0x7f => Ok((Rlp::Bytes(&b[p..p + 1]), p + 1)),
        0x80..=0xb7 => {
            let n = (c - 0x80) as usize;
            Ok((Rlp::Bytes(slice(p + 1, n)?), p + 1 + n))
        }
        0xb8..=0xbf => {
            let l = (c - 0xb7) as usize;
            let n = len_of(l, p + 1)?;
            Ok((Rlp::Bytes(slice(p + 1 + l, n)?), p + 1 + l + n))
        }
        _ => {
            let (s, n) = if c < 0xf8 { (p + 1, (c - 0xc0) as usize) } else { let l = (c - 0xf7) as usize; (p + 1 + l, len_of(l, p + 1)?) };
            slice(s, n)?;
            let mut out = vec![];
            let mut q = s;
            while q < s + n {
                let (x, nq) = rlp_at(b, q)?;
                out.push(x);
                q = nq;
            }
            ensure!(q == s + n, "rlp: list overruns its length");
            Ok((Rlp::List(out), s + n))
        }
    }
}

/// Decode a whole buffer holding exactly one item.
pub fn rlp_decode(b: &[u8]) -> Result<Rlp<'_>> {
    let (x, e) = rlp_at(b, 0)?;
    ensure!(e == b.len(), "rlp: trailing bytes");
    Ok(x)
}

fn minimal_be(n: u64) -> Vec<u8> {
    n.to_be_bytes().iter().copied().skip_while(|x| *x == 0).collect()
}
fn len_prefix(base: u8, n: usize) -> Vec<u8> {
    if n < 56 {
        vec![base + n as u8]
    } else {
        let l = minimal_be(n as u64);
        let mut o = vec![base + 55 + l.len() as u8];
        o.extend(l);
        o
    }
}
pub fn rlp_bytes(x: &[u8]) -> Vec<u8> {
    if x.len() == 1 && x[0] < 0x80 {
        return x.to_vec();
    }
    let mut o = len_prefix(0x80, x.len());
    o.extend(x);
    o
}
pub fn rlp_list(items: &[Vec<u8>]) -> Vec<u8> {
    let body: Vec<u8> = items.concat();
    let mut o = len_prefix(0xc0, body.len());
    o.extend(body);
    o
}

// ------------------------------------------------------------------------------------------------------ header hash

fn hx(h: &serde_json::Value, f: &str) -> Result<Vec<u8>> {
    unhex(h[f].as_str().ok_or_else(|| anyhow!("header.{f} missing"))?)
}
fn hq(h: &serde_json::Value, f: &str) -> Result<u64> {
    let s = h[f].as_str().ok_or_else(|| anyhow!("header.{f} missing"))?;
    Ok(u64::from_str_radix(s.trim_start_matches("0x"), 16)?)
}

/// Keccak of the RLP of the 21 Prague header fields (the cutoff blocks are post-Pectra).
pub fn header_hash(h: &serde_json::Value) -> Result<B32> {
    let b = |f: &str| -> Result<Vec<u8>> { Ok(rlp_bytes(&hx(h, f)?)) };
    let q = |f: &str| -> Result<Vec<u8>> { Ok(rlp_bytes(&minimal_be(hq(h, f)?))) };
    let fields = vec![
        b("parentHash")?, b("sha3Uncles")?, b("miner")?, b("stateRoot")?, b("transactionsRoot")?, b("receiptsRoot")?, b("logsBloom")?,
        q("difficulty")?, q("number")?, q("gasLimit")?, q("gasUsed")?, q("timestamp")?, b("extraData")?, b("mixHash")?, b("nonce")?,
        q("baseFeePerGas")?, b("withdrawalsRoot")?, q("blobGasUsed")?, q("excessBlobGas")?, b("parentBeaconBlockRoot")?, b("requestsHash")?,
    ];
    Ok(k(&[&rlp_list(&fields)]))
}

// -------------------------------------------------------------------------------------------------------- MPT proof

fn nibbles(b: &[u8]) -> Vec<u8> {
    b.iter().flat_map(|c| [c >> 4, c & 15]).collect()
}

/// Verify a Merkle-Patricia proof of `key` (hashed here, as the secure trie of Ethereum does) against `root`. `Ok(Some(v))` = the value
/// stored (RLP bytes as in the trie), `Ok(None)` = a proof of absence. The proof nodes are root first; every node must hash to the
/// reference its parent holds (or to `root`), and every proof node must be used.
pub fn verify_proof(root: &B32, key: &[u8], proof: &[&[u8]]) -> Result<Option<Vec<u8>>> {
    let mut path = nibbles(&k(&[key]));
    let mut want: B32 = *root;
    for (n, raw) in proof.iter().enumerate() {
        ensure!(k(&[raw]) == want, "proof node {n}: hash mismatch");
        let mut node = rlp_decode(raw)?;
        // an embedded child (a list shorter than 32 bytes) is followed in place; a 32-byte reference loads the next proof node
        let next: B32 = loop {
            let Rlp::List(items) = &node else { bail!("proof node {n}: not a list") };
            match items.len() {
                17 => {
                    let Some(&first) = path.first() else {
                        let Rlp::Bytes(v) = &items[16] else { bail!("branch value is a list") };
                        ensure!(n + 1 == proof.len(), "proof has nodes past the value");
                        return Ok(if v.is_empty() { None } else { Some(v.to_vec()) });
                    };
                    path.remove(0);
                    match &items[first as usize] {
                        Rlp::Bytes(b) if b.is_empty() => {
                            ensure!(n + 1 == proof.len(), "proof has nodes past an empty branch slot");
                            return Ok(None);
                        }
                        Rlp::Bytes(b) => break (*b).try_into().map_err(|_| anyhow!("child reference is not 32 bytes"))?,
                        l @ Rlp::List(_) => node = l.clone(),
                    }
                }
                2 => {
                    let Rlp::Bytes(pre) = &items[0] else { bail!("path is a list") };
                    ensure!(!pre.is_empty(), "empty hex-prefix");
                    let pn = nibbles(pre);
                    let (odd, leaf) = (pn[0] & 1 == 1, pn[0] & 2 == 2);
                    let seg = if odd { &pn[1..] } else { &pn[2..] };
                    if path.len() < seg.len() || path[..seg.len()] != *seg {
                        ensure!(n + 1 == proof.len(), "proof has nodes past a diverging path");
                        return Ok(None);
                    }
                    path.drain(..seg.len());
                    if leaf {
                        ensure!(n + 1 == proof.len(), "proof has nodes past the leaf");
                        let Rlp::Bytes(v) = &items[1] else { bail!("leaf value is a list") };
                        return Ok(if path.is_empty() { Some(v.to_vec()) } else { None });
                    }
                    match &items[1] {
                        Rlp::Bytes(b) => break (*b).try_into().map_err(|_| anyhow!("extension reference is not 32 bytes"))?,
                        l @ Rlp::List(_) => node = l.clone(),
                    }
                }
                m => bail!("proof node {n}: {m} items"),
            }
        };
        want = next;
    }
    bail!("proof ended early")
}

/// An RLP-encoded storage value -> its integer bytes (left-padded to 32).
fn storage_word(v: Option<Vec<u8>>) -> Result<[u8; 32]> {
    let mut w = [0u8; 32];
    if let Some(v) = v {
        let Rlp::Bytes(b) = rlp_decode(&v)? else { bail!("storage value is a list") };
        ensure!(b.len() <= 32, "storage value longer than a word");
        w[32 - b.len()..].copy_from_slice(b);
    }
    Ok(w)
}

fn hex_word(s: &str) -> Result<[u8; 32]> {
    let s = s.trim_start_matches("0x");
    let s = if s.len() % 2 == 1 { format!("0{s}") } else { s.to_string() };
    let b = hex::decode(s)?;
    ensure!(b.len() <= 32, "value longer than a word");
    let mut w = [0u8; 32];
    w[32 - b.len()..].copy_from_slice(&b);
    Ok(w)
}

fn w20_hex(s: &str) -> Result<B32> {
    let a: [u8; 20] = unhex(s)?.try_into().map_err(|_| anyhow!("address length"))?;
    let mut w = [0u8; 32];
    w[12..].copy_from_slice(&a);
    Ok(w)
}

/// Packed Manifold Claim word 0 (big-endian slot value) -> (totalMax, storageProtocol): Solidity packs from the low byte, so with the
/// word reversed `totalMax` is the u32 LE at bytes 4..8 and `storageProtocol` byte 24.
pub fn decode_claim_word0(w: &[u8; 32]) -> (u32, u8) {
    (u32::from_be_bytes([w[24], w[25], w[26], w[27]]), w[7])
}

// --------------------------------------------------------------------------------------------------------- boundaries

#[derive(Debug, Clone)]
pub struct Boundary {
    pub number: u64,
    pub hash: B32,
    pub ts: u64,
    pub state_root: B32,
    pub next_hash: B32,
    pub next_ts: u64,
}

#[derive(Debug, Default)]
pub struct Bounds {
    pub days: BTreeMap<u64, Boundary>,
    pub hashes_ok: usize,
    pub links_ok: usize,
    pub ts_ok: usize,
    pub cutoff_ok: usize,
    pub failures: Vec<String>,
}

impl Bounds {
    pub fn n(&self) -> usize {
        self.days.len()
    }
    pub fn ok(&self) -> bool {
        self.n() == 22 && [self.hashes_ok, self.links_ok, self.ts_ok, self.cutoff_ok].iter().all(|x| *x == self.n()) && self.failures.is_empty()
    }
}

/// `eth-boundaries-*.json`: B and B+1 of 22 days, against the cycle records (days with one) and `eth-headers-20785.json` (day 20785).
pub fn check_bounds(data: &Path, cycles: &[Expect]) -> Result<Bounds> {
    let doc: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(data.join(BOUNDARIES)).with_context(|| format!("reading {BOUNDARIES}"))?)?;
    let old: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(data.join(crate::tdh_derive::HEADERS_20785))?)?;
    let mut r = Bounds::default();
    for (ds, v) in doc["days"].as_object().ok_or_else(|| anyhow!("{BOUNDARIES}: no days"))? {
        let day: u64 = ds.parse()?;
        let (b, b1) = (&v["B"], &v["B1"]);
        let (hb, hb1) = (header_hash(b)?, header_hash(b1)?);
        let (num, ts, num1, ts1) = (hq(b, "number")?, hq(b, "timestamp")?, hq(b1, "number")?, hq(b1, "timestamp")?);
        let hash = unhex32(b["hash"].as_str().unwrap_or(""))?;
        let next_hash = unhex32(b1["hash"].as_str().unwrap_or(""))?;
        let t_n = day * 86400;
        r.hashes_ok += (hb == hash && hb1 == next_hash) as usize;
        r.links_ok += (unhex32(b1["parentHash"].as_str().unwrap_or(""))? == hash && num1 == num + 1) as usize;
        r.ts_ok += (ts < t_n && t_n <= ts1 && ts == t_n - 1) as usize;
        let cut = if let Some(e) = cycles.iter().find(|e| e.day == day) {
            hex0x(&hash) == e.cutoff_hash.to_ascii_lowercase() && num == e.cutoff_number && ts == e.cutoff_timestamp
        } else {
            let o = &old[num.to_string()];
            o["hash"].as_str().map(|s| s.to_ascii_lowercase()) == Some(hex0x(&hash)) && o["timestamp"].as_u64() == Some(ts)
        };
        r.cutoff_ok += cut as usize;
        if !cut {
            r.failures.push(format!("day {day}: cutoff record differs"));
        }
        r.days.insert(day, Boundary { number: num, hash, ts, state_root: unhex32(b["stateRoot"].as_str().unwrap_or(""))?, next_hash, next_ts: ts1 });
    }
    if let Some(b) = r.days.get(&DAY_20785) {
        if b.number != DAY_20785_CUTOFF {
            r.failures.push(format!("day 20785 B is {} not {DAY_20785_CUTOFF}", b.number));
        }
    }
    Ok(r)
}

// ------------------------------------------------------------------------------------------------------------ floors

#[derive(Deserialize)]
struct ProofFile {
    address: String,
    nodes: HashMap<String, String>,
    days: BTreeMap<String, ProofDay>,
}
#[derive(Deserialize)]
struct ProofDay {
    block: u64,
    state_root: String,
    code_hash: String,
    storage_hash: String,
    account_proof: Vec<String>,
    #[serde(default)]
    ids: Vec<u64>,
    #[serde(default)]
    round1: BTreeMap<String, R1>,
    #[serde(default)]
    round2: BTreeMap<String, R2>,
}
#[derive(Deserialize)]
struct R1 {
    slot: String,
    value: String,
    proof: Vec<String>,
}
#[derive(Deserialize)]
struct R2 {
    instance_id: u64,
    slot: String,
    value: String,
    proof: Vec<String>,
}

/// Floors proven for the days of one proof file.
#[derive(Debug, Default)]
pub struct FloorReport {
    pub file: String,
    /// day -> (token id -> proven totalMax; 0 = no claim)
    pub floors: BTreeMap<u64, BTreeMap<u64, u32>>,
    pub days: usize,
    pub account_proofs: usize,
    pub storage_proofs: usize,
    pub protocols: BTreeSet<u8>,
    pub failures: Vec<String>,
}

impl FloorReport {
    pub fn ok(&self) -> bool {
        self.failures.is_empty() && self.days > 0
    }
    pub fn floor_ids(&self) -> usize {
        self.floors.values().map(|m| m.len()).sum()
    }
    pub fn days_with_ids(&self) -> usize {
        self.floors.values().filter(|m| !m.is_empty()).count()
    }
    /// `claim_max` of a day for the TDH engine: ids with a claim (totalMax > 0).
    pub fn claim_of(&self, day: u64) -> Option<BTreeMap<u64, u32>> {
        self.floors.get(&day).map(|m| m.iter().filter(|(_, v)| **v > 0).map(|(i, v)| (*i, *v)).collect())
    }
}

/// Verify every proof of a proof file against `stateRoot(B)` of the boundaries. Streams the gzip JSON (no tree of the whole file).
pub fn verify_floor_file(path: &Path, bounds: &Bounds) -> Result<FloorReport> {
    let f = std::fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let doc: ProofFile = serde_json::from_reader(BufReader::with_capacity(1 << 20, flate2::read::MultiGzDecoder::new(f))).with_context(|| format!("parsing {}", path.display()))?;
    let mut r = FloorReport { file: path.file_name().and_then(|n| n.to_str()).unwrap_or("").to_string(), ..Default::default() };
    let node = |h: &str| -> Result<Vec<u8>> { Ok(hex::decode(doc.nodes.get(h).ok_or_else(|| anyhow!("proof node {h} missing from the node table"))?)?) };
    let nodes_of = |hs: &[String]| -> Result<Vec<Vec<u8>>> { hs.iter().map(|h| node(h)).collect() };
    let addr: [u8; 20] = unhex(&doc.address)?.try_into().map_err(|_| anyhow!("address"))?;
    // the mapping bases are those of the Memes contract (the claim's token contract), not of the claim contract
    let memes_w = w20_hex(eth_ingest::MEMES)?;
    let base_r1 = k(&[&memes_w, &u(MEMES_TOKEN_SLOT)]);
    let base_r2 = k(&[&memes_w, &u(eth_ingest::MEMES_CLAIM_SLOT)]);
    for (ds, d) in &doc.days {
        let day: u64 = ds.parse()?;
        let mut fail = |m: String| {
            if r.failures.len() < 12 {
                r.failures.push(format!("{}: day {day}: {m}", r.file));
            }
        };
        let bd = bounds.days.get(&day);
        let sroot = unhex32(&d.state_root)?;
        if bd.map(|b| b.state_root) != Some(sroot) || bd.map(|b| b.number) != Some(d.block) {
            fail("state_root/block is not the one of the header of B".into());
            continue;
        }
        let acc = (|| -> Result<Vec<u8>> {
            let p = nodes_of(&d.account_proof)?;
            let pr: Vec<&[u8]> = p.iter().map(|x| x.as_slice()).collect();
            verify_proof(&sroot, &addr, &pr)?.ok_or_else(|| anyhow!("account absent"))
        })();
        let acc = match acc {
            Ok(a) => a,
            Err(e) => {
                fail(format!("account proof: {e:#}"));
                continue;
            }
        };
        let fields = rlp_decode(&acc)?;
        let (storage_root, code_hash) = match &fields {
            Rlp::List(f) if f.len() == 4 => match (&f[2], &f[3]) {
                (Rlp::Bytes(s), Rlp::Bytes(c)) => (s.to_vec(), c.to_vec()),
                _ => bail!("account fields"),
            },
            _ => bail!("account is not a 4-field list"),
        };
        r.account_proofs += 1;
        if hex::encode(&code_hash) != MANIFOLD_CODE_HASH || hex0x(&code_hash) != d.code_hash.to_ascii_lowercase() || hex0x(&storage_root) != d.storage_hash.to_ascii_lowercase() {
            fail("codeHash is not the pinned Manifold hash, or codeHash/storageHash differ from the record".into());
        }
        let sr: B32 = storage_root.as_slice().try_into().map_err(|_| anyhow!("storage root length"))?;
        let mut floors = BTreeMap::new();
        for id in &d.ids {
            let slot1 = k(&[&u(*id), &base_r1]);
            let Some(r1) = d.round1.get(&id.to_string()) else {
                fail(format!("id {id}: no round-1 proof"));
                continue;
            };
            if r1.slot.to_ascii_lowercase() != hex0x(&slot1) {
                fail(format!("id {id}: round-1 slot is not keccak(U(id) || base)"));
                continue;
            }
            let v1 = (|| -> Result<[u8; 32]> {
                let p = nodes_of(&r1.proof)?;
                let pr: Vec<&[u8]> = p.iter().map(|x| x.as_slice()).collect();
                storage_word(verify_proof(&sr, &slot1, &pr)?)
            })();
            let v1 = match v1 {
                Ok(v) => v,
                Err(e) => {
                    fail(format!("id {id}: round-1 proof: {e:#}"));
                    continue;
                }
            };
            r.storage_proofs += 1;
            if v1 != hex_word(&r1.value)? {
                fail(format!("id {id}: proven instanceId differs from the record"));
            }
            let inst = be(&v1[16..]) as u64;
            if v1[..16] != [0u8; 16] {
                fail(format!("id {id}: instanceId beyond 128 bits"));
                continue;
            }
            if inst == 0 {
                floors.insert(*id, 0);
                continue;
            }
            let slot2 = k(&[&u(inst), &base_r2]);
            let Some(r2) = d.round2.get(&id.to_string()) else {
                fail(format!("id {id}: no round-2 proof"));
                continue;
            };
            if r2.slot.to_ascii_lowercase() != hex0x(&slot2) || r2.instance_id != inst {
                fail(format!("id {id}: round-2 slot/instanceId is not the derived one"));
                continue;
            }
            let v2 = (|| -> Result<[u8; 32]> {
                let p = nodes_of(&r2.proof)?;
                let pr: Vec<&[u8]> = p.iter().map(|x| x.as_slice()).collect();
                storage_word(verify_proof(&sr, &slot2, &pr)?)
            })();
            let w = match v2 {
                Ok(v) => v,
                Err(e) => {
                    fail(format!("id {id}: round-2 proof: {e:#}"));
                    continue;
                }
            };
            r.storage_proofs += 1;
            if w != hex_word(&r2.value)? {
                fail(format!("id {id}: proven Claim word differs from the record"));
            }
            let (tm, sp) = decode_claim_word0(&w);
            r.protocols.insert(sp);
            if sp > 3 {
                fail(format!("id {id}: storageProtocol {sp} not in 0..3"));
            }
            floors.insert(*id, tm);
        }
        r.floors.insert(day, floors);
        r.days += 1;
    }
    Ok(r)
}

/// Proven `totalMax` against the archived `eth_call` results (`days[day].tokens[id].totalMax`). Returns (equal, compared, failures).
pub fn compare_eth_call(data: &Path, proven: &FloorReport) -> Result<(usize, usize, Vec<String>)> {
    let doc: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(data.join(CLAIM_TOTALMAX)).with_context(|| format!("reading {CLAIM_TOTALMAX}"))?)?;
    let (mut same, mut tot, mut bad) = (0, 0, vec![]);
    for (day, floors) in &proven.floors {
        let toks = &doc["days"][day.to_string()]["tokens"];
        for (id, tm) in floors {
            let Some(e) = toks.get(id.to_string()) else { continue }; // days outside 20780..20784 carry the floor ids only
            tot += 1;
            if e["totalMax"].as_u64() == Some(*tm as u64) {
                same += 1;
            } else if bad.len() < 8 {
                bad.push(format!("day {day} id {id}: proven {tm}, eth_call {}", e["totalMax"]));
            }
        }
    }
    Ok((same, tot, bad))
}

// ------------------------------------------------------------------------------------------------------------- logs

#[derive(Deserialize)]
struct LogLine {
    address: String,
    topics: Vec<String>,
    data: String,
    #[serde(rename = "blockNumber")]
    block_number: String,
    #[serde(rename = "transactionIndex")]
    transaction_index: String,
    #[serde(rename = "logIndex")]
    log_index: String,
    #[serde(rename = "transactionHash")]
    transaction_hash: String,
    #[serde(rename = "blockTimestamp")]
    block_timestamp: String,
    #[serde(rename = "blockHash", default)]
    block_hash: Option<String>,
}

fn q(s: &str) -> Result<u64> {
    Ok(u64::from_str_radix(s.trim_start_matches("0x"), 16)?)
}

/// `blockNumber -> blockHash` of `eth-blockhashes-*.tsv.gz` (201,702 blocks).
pub fn read_blockhashes(path: &Path) -> Result<HashMap<u64, B32>> {
    let f = std::fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let mut m = HashMap::new();
    for l in BufReader::new(flate2::read::MultiGzDecoder::new(f)).lines() {
        let l = l?;
        let mut it = l.split_whitespace();
        let (Some(a), Some(b)) = (it.next(), it.next()) else { continue };
        let prev = m.insert(a.parse::<u64>()?, unhex32(b)?);
        ensure!(prev.is_none(), "block {a} twice in the blockhash map");
    }
    Ok(m)
}

/// The committed logs, streamed in file order (main file, then the 154 logs of day 20785), with the blockHash joined from the map.
pub struct LogStream<'a> {
    files: Vec<std::path::PathBuf>,
    cur: Option<BufReader<flate2::read::MultiGzDecoder<std::fs::File>>>,
    bh: &'a HashMap<u64, B32>,
    line: String,
    up_to: u64,
    pub blockhash_mismatch: usize,
    pub with_own_blockhash: usize,
}

impl<'a> LogStream<'a> {
    /// Logs with `blockNumber <= up_to`.
    pub fn new(data: &Path, bh: &'a HashMap<u64, B32>, up_to: u64) -> Self {
        let mut files = vec![data.join(crate::tdh_derive::LOGS_MAIN)];
        if data.join(crate::tdh_derive::LOGS_20785).exists() {
            files.push(data.join(crate::tdh_derive::LOGS_20785));
        }
        files.reverse();
        LogStream { files, cur: None, bh, line: String::new(), up_to, blockhash_mismatch: 0, with_own_blockhash: 0 }
    }
    pub fn next_log(&mut self) -> Result<Option<Log>> {
        loop {
            if self.cur.is_none() {
                let Some(p) = self.files.pop() else { return Ok(None) };
                let f = std::fs::File::open(&p).with_context(|| format!("opening {}", p.display()))?;
                self.cur = Some(BufReader::with_capacity(1 << 20, flate2::read::MultiGzDecoder::new(f)));
            }
            self.line.clear();
            if self.cur.as_mut().unwrap().read_line(&mut self.line)? == 0 {
                self.cur = None;
                continue;
            }
            if self.line.trim().is_empty() {
                continue;
            }
            let l: LogLine = serde_json::from_str(&self.line).context("bad log line")?;
            let n = q(&l.block_number)?;
            if n > self.up_to {
                continue;
            }
            let from_map = *self.bh.get(&n).ok_or_else(|| anyhow!("block {n} has no blockHash in the map"))?;
            if let Some(own) = &l.block_hash {
                self.with_own_blockhash += 1;
                if unhex32(own)? != from_map {
                    self.blockhash_mismatch += 1;
                }
            }
            let topics = l.topics.iter().map(|t| unhex32(t)).collect::<Result<Vec<_>>>()?;
            return Ok(Some(Log {
                address: unhex(&l.address)?.try_into().map_err(|_| anyhow!("address length"))?,
                block_number: n,
                block_hash: from_map,
                block_ts: q(&l.block_timestamp)?,
                tx_index: q(&l.transaction_index)?,
                tx_hash: unhex32(&l.transaction_hash)?,
                log_index: q(&l.log_index)?,
                topics,
                data: unhex(&l.data)?,
            }));
        }
    }
}

// ------------------------------------------------------------------------------------------------------- history_root

/// The `history_root` / `history_count` the chain commits to for a day: the cycle record (21 days) or the attest items (day 20785).
#[derive(Debug, Clone)]
pub struct Attested {
    pub day: u64,
    pub root: String,
    pub count: u64,
    /// "cycles.json" or "N attest items of block ..".
    pub source: String,
}

/// day 20785: `history_root` (d) and `history_count` (e) of the non-abstain kind-2 items with `a == 20785` in the archived bodies. All must agree.
pub fn attested_20785(data: &Path) -> Result<Option<Attested>> {
    let dir = data.join("bodies-all");
    if !dir.exists() {
        return Ok(None);
    }
    let mut files: Vec<_> = std::fs::read_dir(&dir)?.filter_map(|e| e.ok()).map(|e| e.path()).filter(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with("bodies-") && n.ends_with(".txt.gz"))).collect();
    files.sort();
    let mut seen: BTreeMap<(String, u64), usize> = BTreeMap::new();
    let (mut abstain, mut first_h, mut last_h) = (0usize, u64::MAX, 0u64);
    for p in files {
        // file name bodies-<from>-<to>.txt.gz: nothing of day 20785 below height 37839
        let hi: u64 = p.file_name().and_then(|n| n.to_str()).and_then(|n| n.trim_end_matches(".txt.gz").rsplit('-').next().map(|s| s.to_string())).and_then(|s| s.parse().ok()).unwrap_or(u64::MAX);
        if hi < 37_839 {
            continue;
        }
        let f = std::fs::File::open(&p)?;
        for l in BufReader::new(flate2::read::GzDecoder::new(f)).lines() {
            let l = l?;
            let h = l.strip_prefix("{\"height\": ").and_then(|s| s.split(',').next()).and_then(|s| s.parse::<u64>().ok());
            if !h.is_some_and(|h| h >= 37_839) {
                continue;
            }
            let j: serde_json::Value = serde_json::from_str(&l)?;
            let body = unhex(j["body"].as_str().unwrap_or(""))?;
            let Ok(b) = crate::body::parse_body(&body) else { continue };
            for (sid, items) in &b.sections {
                if *sid != 2 {
                    continue;
                }
                for it in items {
                    if it.len() < 87 || be(&it[0..2]) != 2 || be(&it[2..6]) as u64 != DAY_20785 {
                        continue;
                    }
                    let (d, e) = (&it[42..74], be(&it[74..82]) as u64);
                    if d.iter().all(|x| *x == 0) && e == 0 {
                        abstain += 1;
                        continue;
                    }
                    *seen.entry((hex0x(d), e)).or_default() += 1;
                    let h = h.unwrap();
                    first_h = first_h.min(h);
                    last_h = last_h.max(h);
                }
            }
        }
    }
    match seen.len() {
        0 => Ok(None),
        1 => {
            let ((root, count), n) = seen.into_iter().next().unwrap();
            Ok(Some(Attested { day: DAY_20785, root, count, source: format!("{n} non-abstain attest items (a = 20785, {abstain} abstain) in blocks {first_h}..{last_h}") }))
        }
        m => bail!("the attest items of day 20785 name {m} different (history_root, history_count) pairs"),
    }
}

#[derive(Debug, Default)]
pub struct HistoryReport {
    pub logs: usize,
    pub blocks: usize,
    pub per_day: Vec<(u64, bool, String)>,
    pub own_blockhash_logs: usize,
    pub blockhash_mismatch: usize,
    pub failures: Vec<String>,
}

impl HistoryReport {
    pub fn equal(&self) -> usize {
        self.per_day.iter().filter(|x| x.1).count()
    }
    pub fn ok(&self) -> bool {
        !self.per_day.is_empty() && self.equal() == self.per_day.len() && self.failures.is_empty() && self.blockhash_mismatch == 0
    }
}

/// `history_root` and `history_count` of every day, recomputed from the committed logs + the blockHash map: the leaf `TdhHistoryLog.v1`
/// of each log (streamed), then `list_root("6529.TdhLogHistoryRoot.v1", leaves[..n])` for the logs at or below the cutoff block.
pub fn history_check(data: &Path, cycles: &[Expect], a20785: Option<&Attested>) -> Result<HistoryReport> {
    let bh = read_blockhashes(&data.join(BLOCKHASHES))?;
    let mut st = LogStream::new(data, &bh, u64::MAX);
    let mut leaves: Vec<B32> = vec![];
    let mut nums: Vec<u64> = vec![];
    let mut last = (0u64, 0u64);
    let mut r = HistoryReport { blocks: bh.len(), ..Default::default() };
    let mut max_ts_by_block: Vec<(u64, u64)> = vec![]; // (block, ts) of each log, to check no log after a cutoff timestamp
    while let Some(l) = st.next_log()? {
        let key = (l.block_number, l.log_index);
        ensure!(leaves.is_empty() || key > last, "logs out of order at block {}", l.block_number);
        last = key;
        leaves.push(eth_ingest::tdh_history_leaf(&l));
        nums.push(l.block_number);
        if max_ts_by_block.last().map(|x| x.0) != Some(l.block_number) {
            max_ts_by_block.push((l.block_number, l.block_ts));
        }
    }
    r.logs = leaves.len();
    r.own_blockhash_logs = st.with_own_blockhash;
    r.blockhash_mismatch = st.blockhash_mismatch;
    let mut days: Vec<(u64, u64, u64, String, Option<u64>, String)> = cycles
        .iter()
        .map(|e| (e.day, e.cutoff_number, e.cutoff_timestamp, "cycles.json".to_string(), e.history_count, String::new()))
        .collect();
    // on-chain roots of the cycle records
    let recs: Vec<serde_json::Value> = serde_json::from_str(&std::fs::read_to_string(data.join("cycles.json"))?)?;
    for d in &mut days {
        let rec = recs.iter().find(|x| x["day"].as_u64() == Some(d.0)).ok_or_else(|| anyhow!("cycle {}", d.0))?;
        d.5 = rec["history_root"].as_str().unwrap_or("").to_ascii_lowercase();
    }
    if let Some(a) = a20785 {
        days.push((a.day, DAY_20785_CUTOFF, 0, a.source.clone(), Some(a.count), a.root.to_ascii_lowercase()));
    }
    for (day, cut, cut_ts, src, want_n, want_root) in days {
        let n = nums.partition_point(|b| *b <= cut);
        let root = hex0x(&list_root("6529.TdhLogHistoryRoot.v1", &leaves[..n]));
        // no block of the set is stamped after the cutoff timestamp (day 20785: the cutoff block itself is at B)
        let late = cut_ts != 0 && max_ts_by_block[..max_ts_by_block.partition_point(|x| x.0 <= cut)].iter().any(|x| x.1 > cut_ts);
        let ok = root == want_root && want_n == Some(n as u64) && !late;
        r.per_day.push((day, ok, format!("{n} logs, root {} ({src}){}", if root == want_root { "equal" } else { "DIFFERS" }, if late { ", a log after the cutoff timestamp" } else { "" })));
        if !ok {
            r.failures.push(format!("day {day}: {n} logs vs {want_n:?}, root {root} vs {want_root}"));
        }
    }
    Ok(r)
}

// ----------------------------------------------------------------------------------------------------------- bundle

#[derive(Debug, Default)]
pub struct BundleReport {
    pub day: u64,
    pub logs: u64,
    pub blocks: usize,
    pub uncompressed: u64,
    /// (name, passed) of every check that needs nothing but the bundle and the public data.
    pub checks: Vec<(String, bool)>,
    pub failures: Vec<String>,
}

impl BundleReport {
    pub fn passed(&self) -> usize {
        self.checks.iter().filter(|c| c.1).count()
    }
    pub fn ok(&self) -> bool {
        !self.checks.is_empty() && self.passed() == self.checks.len() && self.failures.is_empty()
    }
}

struct Hashing<R: Read> {
    inner: R,
    keccak: tiny_keccak::Keccak,
    n: u64,
}
impl<R: Read> Hashing<R> {
    fn take(&mut self, buf: &mut [u8]) -> Result<()> {
        self.inner.read_exact(buf)?;
        tiny_keccak::Hasher::update(&mut self.keccak, buf);
        self.n += buf.len() as u64;
        Ok(())
    }
}

/// The HistoryBundle of a day, streamed from gzip (about 100 MB uncompressed for day 20784; one record in memory at a time).
///
/// Checked here (ETH-INGEST 13.4, the part of `HistoryBundle::check` that needs no chain data beyond the bundle and the boundary headers):
/// magic, keccak trailer over everything before it, no bytes after it; B, hash(B), ts(B), hash(B+1), ts(B+1) equal the boundary headers;
/// n equals the cycle record's `history_count`; every record equals the committed log of the same position (lockstep with the log stream);
/// address set (the 4 TDH contracts), no log at or after B / stamped after ts(B), at most 4 topics, tx/log index within 32 bits, strict
/// (block, logIndex) order, one hash and one time per block, strictly increasing block times, tx index <-> tx hash per block, a log in
/// block B names hash(B) and ts(B); and the `history_root` rebuilt from the bundle's leaves equals the cycle record.
///
/// NOT checkable: (a) the bundle is a reconstruction from the same committed logs, not the node's own file (none is archived; byte equality
/// with it, its start block and record order are [INF]); (b) the half of `check` that proves the logs against Ethereum itself (the header
/// chain from the anchor to B and the receipt proofs, ETH-INGEST 13.4 "were not checked against the node's own light client"): no
/// receipts, receipt proofs or headers of the 201,702 blocks are archived, only `receiptsRoot`/`stateRoot` of B and B+1.
pub fn bundle_check(data: &Path, day: u64, bounds: &Bounds, cycles: &[Expect]) -> Result<BundleReport> {
    let mut r = BundleReport { day, ..Default::default() };
    let bd = bounds.days.get(&day).ok_or_else(|| anyhow!("no boundary for day {day}"))?;
    let cyc = cycles.iter().find(|e| e.day == day);
    let recs: Vec<serde_json::Value> = serde_json::from_str(&std::fs::read_to_string(data.join("cycles.json"))?)?;
    let rec = recs.iter().find(|x| x["day"].as_u64() == Some(day));
    let path = data.join(BUNDLE_20784);
    let f = std::fs::File::open(&path).with_context(|| format!("opening {}", path.display()))?;
    let mut h = Hashing { inner: BufReader::with_capacity(1 << 20, flate2::read::MultiGzDecoder::new(f)), keccak: tiny_keccak::Keccak::v256(), n: 0 };
    let chk = |r: &mut BundleReport, name: &str, ok: bool| {
        r.checks.push((name.to_string(), ok));
        if !ok {
            r.failures.push(format!("bundle: {name}"));
        }
    };
    let mut head = [0u8; 96];
    h.take(&mut head)?;
    chk(&mut r, "magic 6529HB\\0\\1", &head[..8] == eth_ingest::HISTORY_MAGIC);
    let num = be(&head[8..16]) as u64;
    chk(&mut r, "header: B, hash(B), ts(B), hash(B+1), ts(B+1) equal the boundary headers of eth-boundaries", num == bd.number && head[16..48] == bd.hash && be(&head[48..56]) as u64 == bd.ts && head[56..88] == bd.next_hash && be(&head[88..96]) as u64 == bd.next_ts);
    // the header is 104 bytes: magic 0..8, B 8..16, hash 16..48, ts 48..56, hash(B+1) 56..88, ts(B+1) 88..96, n 96..104
    let mut ncount = [0u8; 8];
    h.take(&mut ncount)?;
    let n = be(&ncount) as u64;
    r.logs = n;
    chk(&mut r, "n equals history_count of the cycle record", cyc.and_then(|c| c.history_count).is_none_or(|c| c == n));

    let bh = read_blockhashes(&data.join(BLOCKHASHES))?;
    let mut refs = LogStream::new(data, &bh, bd.number);
    let addrs: Vec<[u8; 20]> = ["33fd426905f149f8376e227d0c9d3340aad17af1", "0c58ef43ff3032005e472cb5709f8908acb00205", "45882f9bc325e14fbb298a1df930c43a874b83ae", "2202cb9c00487e7e8ef21e6d8e914b32e709f43d"]
        .iter()
        .map(|a| hex::decode(a).unwrap().try_into().unwrap())
        .collect();
    let t_n = day * 86400;
    let (mut equal, mut addr_ok, mut before_b, mut idx_ok, mut order_ok, mut blk_ok, mut inc_ok, mut tx_ok, mut bnaming_ok) = (0u64, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64);
    let mut last = (0u64, 0u64);
    let mut have_last = false;
    let mut cur_blk: Option<(u64, B32, u64)> = None;
    let mut txs: HashMap<u64, B32> = HashMap::new();
    let mut leaves: Vec<B32> = Vec::with_capacity(n as usize);
    let mut buf = vec![];
    let mut blocks = 0usize;
    for i in 0..n {
        let mut lb = [0u8; 4];
        h.take(&mut lb)?;
        let ln = u32::from_be_bytes(lb) as usize;
        buf.resize(ln, 0);
        h.take(&mut buf)?;
        let (l, used) = eth_ingest::decode_log(&buf)?;
        ensure!(used == ln, "record {i}: length mismatch");
        equal += (refs.next_log()?.as_ref() == Some(&l)) as u64;
        addr_ok += addrs.contains(&l.address) as u64;
        before_b += (l.block_number <= bd.number && l.block_ts < t_n) as u64;
        idx_ok += (l.topics.len() <= 4 && l.tx_index < 1 << 32 && l.log_index < 1 << 32) as u64;
        let key = (l.block_number, l.log_index);
        order_ok += (!have_last || key > last) as u64;
        last = key;
        have_last = true;
        match cur_blk {
            Some((b, bhash, bts)) if b == l.block_number => {
                blk_ok += (bhash == l.block_hash && bts == l.block_ts) as u64;
                inc_ok += 1;
            }
            prev => {
                blocks += 1;
                inc_ok += prev.is_none_or(|(_, _, ts)| l.block_ts > ts) as u64;
                blk_ok += 1;
                cur_blk = Some((l.block_number, l.block_hash, l.block_ts));
                txs.clear();
            }
        }
        tx_ok += (*txs.entry(l.tx_index).or_insert(l.tx_hash) == l.tx_hash) as u64;
        bnaming_ok += (l.block_number != bd.number || (l.block_hash == bd.hash && l.block_ts == bd.ts)) as u64;
        leaves.push(eth_ingest::tdh_history_leaf(&l));
    }
    r.blocks = blocks;
    let mut trailer = [0u8; 32];
    let digest = {
        let kc = h.keccak.clone();
        let mut o = [0u8; 32];
        tiny_keccak::Hasher::finalize(kc, &mut o);
        o
    };
    h.inner.read_exact(&mut trailer)?;
    let mut extra = [0u8; 1];
    let tail = h.inner.read(&mut extra)?;
    r.uncompressed = h.n + 32;
    chk(&mut r, "keccak trailer over every byte before it; no bytes after it", trailer == digest && tail == 0);
    chk(&mut r, &format!("{n}/{n} records equal the committed logs (lockstep with the log files + blockHash map); the committed logs have no more"), equal == n && refs.next_log()?.is_none());
    chk(&mut r, "every log is of the TDH address set (Memes, Gradients, NextGen, Delegation)", addr_ok == n);
    chk(&mut r, "no log at or after B (block <= B, block time < t_N)", before_b == n);
    chk(&mut r, "at most 4 topics; tx index and log index within 32 bits (refused, not truncated)", idx_ok == n);
    chk(&mut r, "logs strictly ordered by (block, logIndex), none repeated", order_ok == n);
    chk(&mut r, "the logs of one block name one hash and one time", blk_ok == n);
    chk(&mut r, "block times strictly increase across the bundle", inc_ok == n);
    chk(&mut r, "tx index <-> tx hash agree within every block", tx_ok == n);
    chk(&mut r, "a log of block B names hash(B) and ts(B) of the header", bnaming_ok == n);
    if let Some(rec) = rec {
        let root = hex0x(&list_root("6529.TdhLogHistoryRoot.v1", &leaves));
        chk(&mut r, "history_root rebuilt from the bundle's leaves equals the cycle record", root == rec["history_root"].as_str().unwrap_or("").to_ascii_lowercase());
    }
    Ok(r)
}

/// Everything past the derivation: the wide floor test, `eth_call` comparison, history_root of 22 days and the bundle.
#[derive(Default)]
pub struct Offline {
    pub low_vs_call: Option<(usize, usize, Vec<String>)>,
    pub wide: Option<FloorReport>,
    pub wide_vs_call: Option<(usize, usize, Vec<String>)>,
    pub claims: crate::tdh_derive::ClaimComparison,
    pub attested_20785: Option<Attested>,
    pub history: Option<HistoryReport>,
    pub bundle: Option<BundleReport>,
    pub errors: Vec<String>,
}

/// Run the checks that need the logs and the committed proofs; `d` supplies the boundaries, the verified floors and the cycle records.
pub fn run_all(data: &Path, d: &crate::tdh_derive::Derived) -> Offline {
    let mut o = Offline { claims: crate::tdh_derive::compare_claims(d), ..Default::default() };
    let cycles: Vec<Expect> = d.days.iter().filter(|x| x.expect.day != DAY_20785).map(|x| x.expect.clone()).collect();
    let Some(bounds) = &d.bounds else {
        o.errors.push(format!("{BOUNDARIES} not in the data folder"));
        return o;
    };
    if let Some(f) = &d.floors {
        if data.join(CLAIM_TOTALMAX).exists() {
            match compare_eth_call(data, f) {
                Ok(x) => o.low_vs_call = Some(x),
                Err(e) => o.errors.push(format!("eth_call comparison: {e:#}")),
            }
        }
    }
    o.attested_20785 = match attested_20785(data) {
        Ok(a) => a,
        Err(e) => {
            o.errors.push(format!("day 20785 attest items: {e:#}"));
            None
        }
    };
    let has = |n: &str| data.join(n).exists();
    let (wide, hist, bundle) = std::thread::scope(|sc| {
        let w = sc.spawn(|| if has(FLOORS_WIDE) { Some(verify_floor_file(&data.join(FLOORS_WIDE), bounds)) } else { None });
        let h = sc.spawn(|| if has(BLOCKHASHES) { Some(history_check(data, &cycles, o.attested_20785.as_ref())) } else { None });
        let b = sc.spawn(|| if has(BLOCKHASHES) && has(BUNDLE_20784) { Some(bundle_check(data, 20784, bounds, &cycles)) } else { None });
        (w.join().unwrap(), h.join().unwrap(), b.join().unwrap())
    });
    match wide {
        Some(Ok(w)) => {
            if has(CLAIM_TOTALMAX) {
                match compare_eth_call(data, &w) {
                    Ok(x) => o.wide_vs_call = Some(x),
                    Err(e) => o.errors.push(format!("wide eth_call comparison: {e:#}")),
                }
            }
            o.wide = Some(w);
        }
        Some(Err(e)) => o.errors.push(format!("wide floors: {e:#}")),
        None => {}
    }
    match hist {
        Some(Ok(h)) => o.history = Some(h),
        Some(Err(e)) => o.errors.push(format!("history_root: {e:#}")),
        None => o.errors.push(format!("{BLOCKHASHES} not in the data folder")),
    }
    match bundle {
        Some(Ok(b)) => o.bundle = Some(b),
        Some(Err(e)) => o.errors.push(format!("bundle: {e:#}")),
        None => {}
    }
    o
}

/// Per-part verdicts of the offline Ethereum checks, each with its own sentence.
pub struct Summary {
    /// (a) history_root recomputed with blockHash, every day
    pub history_ok: bool,
    pub history: String,
    /// (b)+(c) floors by storage proof, proven totalMax equal to eth_call, TDH roots reproduced with them
    pub floors_ok: bool,
    pub floors: String,
    /// (c) proven totalMax against the search
    pub claims: String,
    /// (d) the part of the HistoryBundle check that is checkable passes (it still does not make a closed feature, see `bundle`)
    pub bundle_checkable_ok: bool,
    pub bundle: String,
}

pub fn summarize(d: &crate::tdh_derive::Derived, o: &Offline) -> Summary {
    let on_days = |p: bool| if p { "all equal" } else { "DIFFERENCES" };
    // (a)
    let (history_ok, history) = match &o.history {
        Some(h) => (
            h.ok(),
            format!(
                "history_root and history_count recomputed from {} logs in {} blocks with blockHash from {BLOCKHASHES} (the leaf TdhHistoryLog.v1 hashes it; the log file drops it): {}/{} days {} to the chain ({} cycle records of cycles.json{}); {} of the logs carry their own blockHash (day 20785's 154) and {} of those differ from the map; failures {:?}",
                h.logs,
                h.blocks,
                h.equal(),
                h.per_day.len(),
                on_days(h.ok()),
                h.per_day.iter().filter(|x| x.0 != DAY_20785).count(),
                match &o.attested_20785 {
                    Some(a) => format!(" + day 20785 from {}: history_root {}.., count {}", a.source, &a.root[..14], a.count),
                    None => "; day 20785: no attest item with a history_root in the archive, not compared".to_string(),
                },
                h.own_blockhash_logs,
                h.blockhash_mismatch,
                h.failures
            ),
        ),
        None => (false, format!("not run ({:?})", o.errors)),
    };
    // (b)
    let (floors_ok, floors) = match (&d.bounds, &d.floors) {
        (Some(b), Some(f)) => {
            let derived_with_proofs = d.days.iter().all(|x| x.claim_source == "proven" && x.ok());
            let (cs, ct, cb) = o.low_vs_call.clone().unwrap_or((0, 0, vec![]));
            let wide = match (&o.wide, &o.wide_vs_call) {
                (Some(w), Some((s, t, _))) => format!("; wide test: {} days, {} account proofs, {} storage proofs, {} minted ids, proven totalMax equal to eth_call on {s}/{t} ids, failures {:?}", w.days, w.account_proofs, w.storage_proofs, w.floor_ids(), w.failures),
                (Some(w), None) => format!("; wide test: {} storage proofs, failures {:?}", w.storage_proofs, w.failures),
                _ => String::new(),
            };
            (
                b.ok() && f.ok() && ct > 0 && cs == ct && derived_with_proofs && o.wide.as_ref().is_none_or(|w| w.ok()),
                format!(
                    "boundary headers of {} days: header hash recomputed (RLP of 21 Prague fields + keccak) equal on {}/{} (B and B+1), parent link {}/{}, ts(B) = t_N - 1 < t_N <= ts(B+1) {}/{}, hash/number/timestamp equal the cycle record cutoff (21 days) and eth-headers-20785.json {}/{}; floors: {} account proofs (codeHash = the pinned Manifold hash, stateRoot = the header's) and {} storage proofs (round 1 slot 8, round 2 slot 7, Claim word 0) verified by native Merkle-Patricia verification on {} days, {} floor ids on {} days, storageProtocol seen {:?}, failures {:?}; proven totalMax equal to the eth_call value on {cs}/{ct} ids {:?}; the TDH engine fed with the proven floors reproduces counts, total_tdh, wallet/token/cycle root on {}/{} days{wide}",
                    b.n(), b.hashes_ok, b.n(), b.links_ok, b.n(), b.ts_ok, b.n(), b.cutoff_ok, b.n(),
                    f.account_proofs, f.storage_proofs, f.days, f.floor_ids(), f.days_with_ids(), f.protocols, f.failures, cb,
                    d.days.iter().filter(|x| x.claim_source == "proven" && x.ok()).count(), d.days.len()
                ),
            )
        }
        _ => (false, "boundary headers or floor proofs are not in the data folder; totalMax falls back to the search".to_string()),
    };
    let c = &o.claims;
    let claims = if c.days == 0 {
        "no proven totalMax compared with the search".to_string()
    } else {
        format!(
            "the totalMax the engine uses is the proven one; the old search (accepted only when token_root equals the chain's) needed a value for {} (day, id) pairs on {} days and equals min(proven, cap 310) on {}/{} of them ({} of those proven totalMax above the cap, the search can only find the cap); {} proven claims were not needed by the search; differences {:?}",
            c.searched, c.days, c.equal, c.searched, c.proven_above_cap, c.proven_not_needed, c.diffs
        )
    };
    // (d)
    let (bundle_checkable_ok, bundle) = match &o.bundle {
        Some(b) => (
            b.ok(),
            format!(
                "HistoryBundle of day {}: {} logs in {} blocks ({} MB uncompressed) streamed from gzip; checks that need only the bundle and public data pass {}/{}: [{}]; failures {:?}. NOT checkable: (1) this file is a reconstruction from the same committed logs (no node-written bundle is archived), so byte equality with the real bundle, its start block and its record order are inference; (2) the half of HistoryBundle::check that proves the logs against Ethereum (header chain from the anchor to B, receipt proofs of 201,702 blocks): no receipts, receipt proofs or headers are archived, only stateRoot/receiptsRoot of B and B+1",
                b.day, b.logs, b.blocks, b.uncompressed / 1_000_000, b.passed(), b.checks.len(), b.checks.iter().map(|c| format!("{} {}", if c.1 { "ok" } else { "FAIL" }, c.0)).collect::<Vec<_>>().join("; "), b.failures
            ),
        ),
        None => (false, format!("not run {:?}", o.errors)),
    };
    Summary { history_ok, history, floors_ok, floors, claims, bundle_checkable_ok, bundle }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rlp_roundtrip() {
        let x = rlp_list(&[rlp_bytes(&[]), rlp_bytes(&[0x7f]), rlp_bytes(&[0x80]), rlp_bytes(&[1u8; 60]), rlp_list(&[rlp_bytes(b"ab")])]);
        let Rlp::List(v) = rlp_decode(&x).unwrap() else { panic!() };
        assert_eq!(v.len(), 5);
        assert_eq!(v[3], Rlp::Bytes(&[1u8; 60]));
        assert!(rlp_decode(&[0x82, 1]).is_err());
    }

    /// A one-leaf storage trie and a two-leaf one with a branch, proofs of presence and of absence.
    #[test]
    fn mpt_proofs() {
        let hp_leaf = |nibs: &[u8]| -> Vec<u8> {
            let mut o = vec![];
            if nibs.len() % 2 == 1 {
                o.push(0x30 | nibs[0]);
                for c in nibs[1..].chunks(2) {
                    o.push(c[0] << 4 | c[1]);
                }
            } else {
                o.push(0x20);
                for c in nibs.chunks(2) {
                    o.push(c[0] << 4 | c[1]);
                }
            }
            o
        };
        let (k1, k2) = (b"slot-a".to_vec(), b"slot-b".to_vec());
        let (p1, p2) = (nibbles(&k(&[&k1])), nibbles(&k(&[&k2])));
        let v1 = rlp_bytes(&[0x2a]);
        // single leaf trie
        let leaf = rlp_list(&[rlp_bytes(&hp_leaf(&p1)), rlp_bytes(&v1)]);
        let root = k(&[&leaf]);
        assert_eq!(verify_proof(&root, &k1, &[&leaf]).unwrap(), Some(v1.clone()));
        assert_eq!(verify_proof(&root, &k2, &[&leaf]).unwrap(), None);
        assert!(verify_proof(&[9u8; 32], &k1, &[&leaf]).is_err());
        // branch trie when the first nibbles differ
        if p1[0] != p2[0] {
            let v2 = rlp_bytes(&[0x2b]);
            let (l1, l2) = (rlp_list(&[rlp_bytes(&hp_leaf(&p1[1..])), rlp_bytes(&v1)]), rlp_list(&[rlp_bytes(&hp_leaf(&p2[1..])), rlp_bytes(&v2)]));
            let mut items: Vec<Vec<u8>> = vec![rlp_bytes(&[]); 17];
            items[p1[0] as usize] = rlp_bytes(&k(&[&l1]));
            items[p2[0] as usize] = rlp_bytes(&k(&[&l2]));
            let br = rlp_list(&items);
            let root = k(&[&br]);
            assert_eq!(verify_proof(&root, &k1, &[&br, &l1]).unwrap(), Some(v1));
            assert_eq!(verify_proof(&root, &k2, &[&br, &l2]).unwrap(), Some(v2));
            assert!(verify_proof(&root, &k1, &[&br, &l2]).is_err());
            assert!(verify_proof(&root, &k1, &[&br]).is_err());
        }
    }

    /// The committed public data (spec PR #82) when `MEME_DATA` points at it: headers, floor proofs, history_root, bundle.
    #[test]
    fn committed_offline_data() {
        let Some(data) = std::env::var("MEME_DATA").ok().map(std::path::PathBuf::from).filter(|p| p.join(BOUNDARIES).exists() && p.join(BLOCKHASHES).exists()) else {
            eprintln!("MEME_DATA (with the eth-offline files) not set: skipped");
            return;
        };
        let cycles = crate::tdh_derive::read_cycles(&data.join("cycles.json")).unwrap();
        let b = check_bounds(&data, &cycles).unwrap();
        assert!(b.ok(), "{:?}", b.failures);
        let f = verify_floor_file(&data.join(FLOORS_LOW), &b).unwrap();
        assert!(f.ok(), "{:?}", f.failures);
        assert_eq!(f.days, 22);
        assert_eq!(f.days_with_ids(), 11);
        let (same, tot, bad) = compare_eth_call(&data, &f).unwrap();
        assert!(tot >= 11 && same == tot, "{bad:?}");
        // a floor the proofs name: id 571 on day 20765 has totalMax 328
        assert_eq!(f.floors[&20765][&571], 328);
        // a proof against another state root must fail
        let mut b2 = Bounds::default();
        b2.days = b.days.clone();
        b2.days.get_mut(&20765).unwrap().state_root[0] ^= 1;
        assert!(!verify_floor_file(&data.join(FLOORS_LOW), &b2).unwrap().ok());
        let a = attested_20785(&data).unwrap();
        let h = history_check(&data, &cycles, a.as_ref()).unwrap();
        assert!(h.ok(), "{:?}", h.failures);
        assert_eq!(h.per_day.len(), if a.is_some() { 22 } else { 21 });
        if data.join(BUNDLE_20784).exists() {
            let r = bundle_check(&data, 20784, &b, &cycles).unwrap();
            assert!(r.ok(), "{:?}", r.failures);
            assert_eq!(r.logs, 420_954);
        }
    }

    #[test]
    fn claim_word() {
        // Solidity packs from the low byte: totalMax at le[4..8], storageProtocol at le[24]
        let mut le = [0u8; 32];
        le[4..8].copy_from_slice(&328u32.to_le_bytes());
        le[24] = 2;
        let mut w = le;
        w.reverse();
        assert_eq!(decode_claim_word0(&w), (328, 2));
    }
}
