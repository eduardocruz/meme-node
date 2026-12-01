//! T4: Ethereum ingestion (spec `ETH-INGEST.md`, `eth_ingest.py`, `HISTORY-ROOT.md`). Static: no network access.
//!
//! What the archive allows. `cycles.json` (21 certified cycles, days 20764..20784) holds, per day, the cutoff block (number, hash,
//! timestamp), the boundary, the finalization time, the anchor block number and `history_root` / `history_count`. That lets the cutoff
//! rule be checked on all 21 cycles. The raw logs behind `history_root` (420,954 of them for day 20784), the floors (`totalMax` per Memes
//! token) and any `HistoryBundle` file are NOT in the archive, so `history_root`, `floors_hash` and the bundle check are implemented
//! here (leaf layouts, roots, bundle codec, canonical log line) and pinned by cross-implementation vectors in the unit tests, but cannot
//! be compared with a real value.
use crate::hash::*;
use anyhow::{anyhow, ensure, Result};
use std::path::Path;

pub const MEMES: &str = "33fd426905f149f8376e227d0c9d3340aad17af1";
pub const MEMES_CLAIM_SLOT: u64 = 7;
/// `_claimTokenIds` mapping slot (round 1: token id -> instance id).
pub const MEMES_TOKEN_SLOT: u64 = 8;
pub const HISTORY_MAGIC: &[u8; 8] = b"6529HB\x00\x01";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Log {
    pub address: [u8; 20],
    pub block_number: u64,
    pub block_hash: B32,
    pub block_ts: u64,
    pub tx_index: u64,
    pub tx_hash: B32,
    pub log_index: u64,
    pub topics: Vec<B32>,
    pub data: Vec<u8>,
}

fn w20(a: &[u8; 20]) -> B32 {
    let mut w = [0u8; 32];
    w[12..].copy_from_slice(a);
    w
}

/// `6529.TdhHistoryLog.v1` leaf (history_root input) [BIN, verified on 420,954 logs by the python tool].
pub fn tdh_history_leaf(l: &Log) -> B32 {
    k(&[
        &t("6529.TdhHistoryLog.v1"),
        &u(l.block_number),
        &l.block_hash,
        &u(l.block_ts),
        &u(l.tx_index),
        &l.tx_hash,
        &u(l.log_index),
        &w20(&l.address),
        &u(l.topics.len() as u64),
        &k(&[&l.topics.concat()]),
        &k(&[&l.data]),
    ])
}

/// `6529.EthLog.v1` leaf (generic logs root) [BIN].
pub fn eth_log_leaf(l: &Log) -> B32 {
    k(&[&t("6529.EthLog.v1"), &u(l.block_number), &l.block_hash, &u(l.tx_index), &u(l.log_index), &w20(&l.address), &u(l.topics.len() as u64), &k(&[&l.topics.concat()]), &k(&[&l.data])])
}

fn sorted(logs: &[Log]) -> Vec<&Log> {
    let mut v: Vec<&Log> = logs.iter().collect();
    v.sort_by_key(|l| (l.block_number, l.log_index));
    v
}

pub fn history_root(logs: &[Log]) -> B32 {
    list_root("6529.TdhLogHistoryRoot.v1", &sorted(logs).iter().map(|l| tdh_history_leaf(l)).collect::<Vec<_>>())
}

pub fn logs_root(logs: &[Log]) -> B32 {
    list_root("6529.EthLogsRoot.v1", &sorted(logs).iter().map(|l| eth_log_leaf(l)).collect::<Vec<_>>())
}

/// `K(u32BE(n) || n x (24 zero || u64BE(id) || u64BE(totalMax)))`, sorted by id.
pub fn floors_hash(floors: &[(u64, u64)]) -> B32 {
    let mut v = floors.to_vec();
    v.sort();
    let mut b = (v.len() as u32).to_be_bytes().to_vec();
    for (id, m) in v {
        b.extend([0u8; 24]);
        b.extend(id.to_be_bytes());
        b.extend(m.to_be_bytes());
    }
    k(&[&b])
}

/// `keccak(pad32(Memes) || U(7))`, the per-contract mapping base of the Manifold claim storage.
pub fn floor_slot_base() -> B32 {
    let mut a = [0u8; 20];
    a.copy_from_slice(&hex::decode(MEMES).unwrap());
    k(&[&w20(&a), &u(MEMES_CLAIM_SLOT)])
}

/// `keccak(U(tokenId) || keccak(pad32(Memes) || U(8)))`: round 1 slot, `_claimTokenIds` (the value is the claim's instanceId) [BIN, verified live].
/// Earlier versions of this function used the claims base (slot 7), which is round 2; the conformance vector `eth.floor_slots` caught it.
pub fn floor_slot_k1(token_id: u64) -> B32 {
    let mut a = [0u8; 20];
    a.copy_from_slice(&hex::decode(MEMES).unwrap());
    k(&[&u(token_id), &k(&[&w20(&a), &u(MEMES_TOKEN_SLOT)])])
}

/// `keccak(U(instanceId) || base)`: second-round slot of Claim word 0 [BIN, verified live].
pub fn floor_slot_k2(instance_id: u64) -> B32 {
    k(&[&u(instance_id), &floor_slot_base()])
}

/// Store record of one log (big-endian).
pub fn encode_log(l: &Log) -> Vec<u8> {
    let mut o = vec![];
    o.extend(l.block_number.to_be_bytes());
    o.extend(l.block_hash);
    o.extend(l.block_ts.to_be_bytes());
    o.extend(l.tx_index.to_be_bytes());
    o.extend(l.tx_hash);
    o.extend(l.log_index.to_be_bytes());
    o.extend(l.address);
    o.push(l.topics.len() as u8);
    for tp in &l.topics {
        o.extend(tp);
    }
    o.extend((l.data.len() as u32).to_be_bytes());
    o.extend(&l.data);
    o
}

pub fn decode_log(b: &[u8]) -> Result<(Log, usize)> {
    let mut o = 0usize;
    let mut take = |n: usize| -> Result<&[u8]> {
        ensure!(o + n <= b.len(), "log record truncated");
        o += n;
        Ok(&b[o - n..o])
    };
    let block_number = be(take(8)?) as u64;
    let block_hash: B32 = take(32)?.try_into()?;
    let block_ts = be(take(8)?) as u64;
    let tx_index = be(take(8)?) as u64;
    let tx_hash: B32 = take(32)?.try_into()?;
    let log_index = be(take(8)?) as u64;
    let address: [u8; 20] = take(20)?.try_into()?;
    let nt = take(1)?[0] as usize;
    let mut topics = vec![];
    for _ in 0..nt {
        topics.push(take(32)?.try_into()?);
    }
    let dl = be(take(4)?) as usize;
    let data = take(dl)?.to_vec();
    Ok((Log { address, block_number, block_hash, block_ts, tx_index, tx_hash, log_index, topics, data }, o))
}

pub struct Bundle {
    pub number: u64,
    pub hash: B32,
    pub ts: u64,
    pub next_hash: B32,
    pub next_ts: u64,
    pub logs: Vec<Log>,
}

/// `"6529HB\0\1" | u64 B | hash(B) | u64 ts(B) | hash(B+1) | u64 ts(B+1) | u64 n | n x (u32 len || record) | K(all preceding bytes)`.
pub fn encode_bundle(b: &Bundle) -> Vec<u8> {
    let mut o = HISTORY_MAGIC.to_vec();
    o.extend(b.number.to_be_bytes());
    o.extend(b.hash);
    o.extend(b.ts.to_be_bytes());
    o.extend(b.next_hash);
    o.extend(b.next_ts.to_be_bytes());
    o.extend((b.logs.len() as u64).to_be_bytes());
    for l in &b.logs {
        let r = encode_log(l);
        o.extend((r.len() as u32).to_be_bytes());
        o.extend(r);
    }
    let tr = k(&[&o]);
    o.extend(tr);
    o
}

pub fn decode_bundle(raw: &[u8]) -> Result<Bundle> {
    ensure!(raw.len() >= 8 + 8 + 32 + 8 + 32 + 8 + 8 + 32 && &raw[..8] == HISTORY_MAGIC, "bad magic");
    ensure!(k(&[&raw[..raw.len() - 32]])[..] == raw[raw.len() - 32..], "bad keccak trailer");
    let r = &raw[8..raw.len() - 32];
    let n = be(&r[88..96]) as usize;
    let mut o = 96;
    let mut logs = vec![];
    for _ in 0..n {
        ensure!(o + 4 <= r.len(), "bundle truncated");
        let ln = be(&r[o..o + 4]) as usize;
        o += 4;
        ensure!(o + ln <= r.len(), "bundle truncated");
        let (l, e) = decode_log(&r[o..o + ln])?;
        ensure!(e == ln, "log record length mismatch");
        o += ln;
        logs.push(l);
    }
    ensure!(o == r.len(), "trailing bytes in bundle");
    Ok(Bundle { number: be(&r[0..8]) as u64, hash: r[8..40].try_into()?, ts: be(&r[40..48]) as u64, next_hash: r[48..80].try_into()?, next_ts: be(&r[80..88]) as u64, logs })
}

/// canonical-input.jsonl log line: alphabetical keys, compact, lowercase hex, canonical quantities.
pub fn log_line(l: &Log) -> String {
    let h = |b: &[u8]| format!("0x{}", hex::encode(b));
    let q = |n: u64| format!("0x{n:x}");
    let tp: Vec<String> = l.topics.iter().map(|x| format!("\"{}\"", h(x))).collect();
    format!(
        "{{\"address\":\"{}\",\"blockHash\":\"{}\",\"blockNumber\":\"{}\",\"blockTimestamp\":\"{}\",\"data\":\"{}\",\"logIndex\":\"{}\",\"topics\":[{}],\"transactionHash\":\"{}\",\"transactionIndex\":\"{}\"}}",
        h(&l.address), h(&l.block_hash), q(l.block_number), q(l.block_ts), h(&l.data), q(l.log_index), tp.join(","), h(&l.tx_hash), q(l.tx_index)
    )
}

pub fn parse_log_line(s: &str) -> Result<Log> {
    let v: serde_json::Value = serde_json::from_str(s)?;
    let o = v.as_object().ok_or_else(|| anyhow!("not an object"))?;
    let sget = |f: &str| o.get(f).and_then(|x| x.as_str()).ok_or_else(|| anyhow!("missing {f}"));
    let q = |f: &str| -> Result<u64> { Ok(u64::from_str_radix(sget(f)?.trim_start_matches("0x"), 16)?) };
    let hx = |x: &str| -> Result<Vec<u8>> { Ok(hex::decode(x.trim_start_matches("0x"))?) };
    Ok(Log {
        address: hx(sget("address")?)?.try_into().map_err(|_| anyhow!("address length"))?,
        block_number: q("blockNumber")?,
        block_hash: hx(sget("blockHash")?)?.try_into().map_err(|_| anyhow!("hash length"))?,
        block_ts: q("blockTimestamp")?,
        tx_index: q("transactionIndex")?,
        tx_hash: hx(sget("transactionHash")?)?.try_into().map_err(|_| anyhow!("hash length"))?,
        log_index: q("logIndex")?,
        topics: o.get("topics").and_then(|x| x.as_array()).ok_or_else(|| anyhow!("topics"))?.iter().map(|x| -> Result<B32> { hx(x.as_str().unwrap_or(""))?.try_into().map_err(|_| anyhow!("topic length")) }).collect::<Result<_>>()?,
        data: hx(sget("data")?)?,
    })
}

#[derive(Debug, Default, serde::Serialize)]
pub struct CycleReport {
    pub cycles: usize,
    pub first_day: u64,
    pub last_day: u64,
    /// (passed, total) of the per-cycle checks: cutoff_timestamp = boundary - 1 = opens - 1, boundary = day x 86400 = opens,
    /// finalized_unix - opens in 1000..1200, anchor_number > cutoff_number (B+1 at or below the finalized anchor).
    pub per_cycle: (u64, u64),
    /// (passed, total) of the consecutive-day checks: cutoff_number grows 7000..7300 blocks, history_count strictly grows.
    pub consecutive: (u64, u64),
    /// Cycles with anchor_number - cutoff_number == 18 (the documented rule; outliers are 17 and 7092).
    pub anchor_gap_18: u64,
    pub anchor_gaps_other: Vec<u64>,
    pub history_count_deltas: (u64, u64, f64),
    pub history_kinds: Vec<String>,
    pub failures: Vec<String>,
}

pub fn check_cycles(cycles_json: &Path) -> Result<CycleReport> {
    let c: Vec<serde_json::Value> = serde_json::from_str(&std::fs::read_to_string(cycles_json)?)?;
    ensure!(!c.is_empty(), "no cycles");
    let mut r = CycleReport { cycles: c.len(), ..Default::default() };
    let n = |x: &serde_json::Value| x.as_u64().unwrap_or(0);
    let mut prev: Option<(u64, u64)> = None; // (cutoff_number, history_count)
    let mut deltas = vec![];
    for x in &c {
        let (day, h) = (n(&x["day"]), &x["header"]);
        let (boundary, cts, opens) = (n(&h["boundary"]), n(&h["cutoff_timestamp"]), n(&x["window"]["opens"]));
        let (cno, anchor, hc) = (n(&h["cutoff_number"]), n(&x["source"]["anchor_number"]), n(&x["history_count"]));
        if r.first_day == 0 {
            r.first_day = day;
        }
        r.last_day = day;
        let kind = x["history_kind"].as_str().unwrap_or("").to_string();
        if !r.history_kinds.contains(&kind) {
            r.history_kinds.push(kind);
        }
        let checks = [
            ("cutoff_timestamp == boundary - 1 == opens - 1", cts + 1 == boundary && cts + 1 == opens),
            ("boundary == day * 86400 == opens", boundary == day * 86400 && boundary == opens),
            ("finalized_unix - opens in (1000, 1200)", n(&x["finalized_unix"]) > opens + 1000 && n(&x["finalized_unix"]) < opens + 1200),
            ("anchor_number > cutoff_number", anchor > cno),
        ];
        for (name, ok) in checks {
            r.per_cycle.1 += 1;
            r.per_cycle.0 += ok as u64;
            if !ok {
                r.failures.push(format!("day {day}: {name}"));
            }
        }
        if let Some((pc, ph)) = prev {
            let blocks = cno.saturating_sub(pc);
            let d = hc.saturating_sub(ph);
            for (name, ok) in [("cutoff_number grows 7000..7300 blocks", cno > pc && blocks > 7000 && blocks < 7300), ("history_count strictly grows", hc > ph)] {
                r.consecutive.1 += 1;
                r.consecutive.0 += ok as u64;
                if !ok {
                    r.failures.push(format!("day {day}: {name}"));
                }
            }
            deltas.push(d);
            // the first cycle has no predecessor in the archive, its anchor gap (7092) is an outlier by the spec; every other day is 17 or 18
            if anchor - cno == 18 {
                r.anchor_gap_18 += 1;
            } else {
                r.anchor_gaps_other.push(anchor - cno);
            }
        } else {
            r.anchor_gaps_other.push(anchor - cno);
        }
        prev = Some((cno, hc));
    }
    if !deltas.is_empty() {
        r.history_count_deltas = (*deltas.iter().min().unwrap(), *deltas.iter().max().unwrap(), deltas.iter().sum::<u64>() as f64 / deltas.len() as f64);
    }
    Ok(r)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn l1() -> Log {
        Log { address: hex::decode(MEMES).unwrap().try_into().unwrap(), block_number: 1, block_hash: [0x11; 32], block_ts: 2, tx_index: 3, tx_hash: [0x22; 32], log_index: 4, topics: vec![[0x33; 32], [0x44; 32]], data: vec![0x55; 64] }
    }
    fn l2() -> Log {
        Log { address: hex::decode("2202cb9c00487e7e8ef21e6d8e914b32e709f43d").unwrap().try_into().unwrap(), block_number: 5, block_hash: [0x66; 32], block_ts: 6, tx_index: 0, tx_hash: [0x77; 32], log_index: 1, topics: vec![], data: vec![] }
    }
    // expected values come from the python reference (spec/eth_ingest.py) on the same inputs
    #[test]
    fn leaves_and_roots_match_python() {
        assert_eq!(hex::encode(tdh_history_leaf(&l1())), "08dd81f68469b2ccb6c9c6aff7c41c1f68912c59a2cae6f0b36db98b628722aa");
        assert_eq!(hex::encode(eth_log_leaf(&l1())), "72fe94a9affa8aba4f630bf038485a1740e7cde9dc3b36b798bee12e2cadfccd");
        assert_eq!(hex::encode(history_root(&[l2(), l1()])), "e51db67c4826749f8f4c4efa352047d74a519bee7b84b2e5f4fb61ff32d55d3f");
        assert_eq!(hex::encode(logs_root(&[l2(), l1()])), "dcf0efae210612c3b7190fc7dfe77b11ffe2d7dd07bcf1578bcae0277c9af445");
    }
    #[test]
    fn floors_and_slots_match_python() {
        assert_eq!(hex::encode(floors_hash(&[(2, 5), (1, 3)])), "bd03edd53bc731deea4e3f3d5b5a6213996caba4dbb7020775b72482ac876c0b");
        assert_eq!(floors_hash(&[(2, 5), (1, 3)]), floors_hash(&[(1, 3), (2, 5)]));
        assert_eq!(hex::encode(floor_slot_base()), "8b2829c19bce89cb902556ec0ce7221360e9476f051942e57436c2f07ba2976f");
        // verified live by proof at block 26502817 (conformance vector eth.floor_slots)
        assert_eq!(hex::encode(floor_slot_k1(200)), "b5e64aa34ac4f3757a901dc88b16f735469f33096c4618601b930392182bd672");
        assert_eq!(hex::encode(floor_slot_k2(43081968)), "62f9c549653d75fc955967ecf6c7f713e56f95851b9ede7a19d3e301f077842c");
    }
    #[test]
    fn bundle_and_log_line_roundtrip() {
        let b = Bundle { number: 10, hash: [0xaa; 32], ts: 100, next_hash: [0xbb; 32], next_ts: 112, logs: vec![l1(), l2()] };
        let raw = encode_bundle(&b);
        assert_eq!(raw.len(), 514);
        assert_eq!(hex::encode(&raw[raw.len() - 32..]), "204bb287e83f9910c5dce749804914d8513e7769739b548bcb18c6f1a214ab57");
        let d = decode_bundle(&raw).unwrap();
        assert_eq!((d.number, d.ts, d.next_ts, d.logs), (10, 100, 112, vec![l1(), l2()]));
        let mut bad = raw.clone();
        bad[20] ^= 1;
        assert!(decode_bundle(&bad).is_err());
        assert_eq!(parse_log_line(&log_line(&l1())).unwrap(), l1());
        assert!(log_line(&l1()).starts_with("{\"address\":\"0x33fd426905f149f8376e227d0c9d3340aad17af1\",\"blockHash\":\"0x1111"));
    }
}
