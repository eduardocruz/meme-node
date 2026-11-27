//! Local read-only dashboard: `meme-node dashboard` serves one page on 127.0.0.1 showing verify results per
//! block, spec coverage and consensus progress. std only (no web framework), GET only, localhost only.
use crate::consensus::{probe, scan};
use crate::data::{self, BlockSource};
use crate::verify;
use anyhow::Result;
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;

pub struct Config {
    pub blocks: PathBuf,
    pub api: PathBuf,
    pub pubkeys: PathBuf,
    pub scan: Option<PathBuf>,
    pub roster: Option<PathBuf>,
    pub anchor: Option<PathBuf>,
    pub canonical: Option<PathBuf>,
    pub day: u64,
    pub port: u16,
}

const PAGE: &str = include_str!("dashboard.html");

/// What meme-node covers today versus the spec areas it needs (status: done, partial, blocked, todo).
fn coverage() -> Value {
    json!([
        {"area": "Block header and block root", "status": "done", "note": "verified on 26/26 sample blocks"},
        {"area": "Body wire format and body root", "status": "done", "note": "verified 26/26"},
        {"area": "BalanceTransfer: txId, sender, fee", "status": "done", "note": "EIP-712, secp256k1, fee formula"},
        {"area": "SignedTx envelope for other ops", "status": "partial", "note": "envelope and signatures parse; no typed bodies or txIds (MISSING Part 2 A)"},
        {"area": "Results root", "status": "done", "note": "verified"},
        {"area": "Validator keys, block signature, RANDAO reveal", "status": "done", "note": "BLS verified on all 26 blocks"},
        {"area": "Vote aggregates", "status": "partial", "note": "format parsed; signature needs committee order (HANDOFF 4.1)"},
        {"area": "TDH v1.4 computation", "status": "done", "note": "124/124 embedded vectors; rule id matches mainnet; real cycles need Ethereum logs"},
        {"area": "Proposer and committee selection", "status": "blocked", "note": "code scaffolded; rules word R, anchor and mix choice unknown (4.1, 4.2)"},
        {"area": "Finality (FFG)", "status": "partial", "note": "rules coded from binary; thresholds and tally fields unverified (4.3)"},
        {"area": "State root and execution", "status": "todo", "note": "state tree and per-op semantics not read yet (4.4, Part 2 A)"},
        {"area": "Rule versions v1 to v4", "status": "todo", "note": "needed to replay history (4.5)"},
        {"area": "Ethereum ingestion", "status": "todo", "note": "needed for TDH inputs (Part 2 C)"},
        {"area": "p2p, sync, proposing and voting", "status": "todo", "note": "full mode (Part 2 D to F)"}
    ])
}

fn build(c: &Config) -> Result<Value> {
    let api = if c.api.exists() { Some(data::Api::load(&c.api)?) } else { None };
    let pk = data::load_pubkeys(&c.pubkeys)?;
    let rep = verify::verify(&data::DumpFile(c.blocks.clone()), api.as_ref(), &pk, &verify::Options { bls: true })?;
    let blocks: Vec<Value> = data::DumpFile(c.blocks.clone()).blocks()?.iter().map(|b| json!({"height": b.height, "slot": b.slot, "rule": b.rule})).collect();

    // Consensus progress: proposer hypotheses over the header scan (or the sample blocks).
    let roster_json: Option<Value> = match &c.roster {
        Some(p) => Some(serde_json::from_str(&std::fs::read_to_string(p)?)?),
        None => api.as_ref().and_then(|a| a.0.get("/api/v1/chain/roster").cloned()),
    };
    let mut consensus = json!({"available": false});
    if let Some(rj) = roster_json {
        let roster = probe::roster_from_api(&rj);
        let canon = match &c.canonical {
            Some(p) => scan::load_canonical(p)?,
            None => Default::default(),
        };
        let (chain, from_slot, source) = match &c.scan {
            Some(p) => (scan::load(p, scan::Fork::First, &canon)?.0, scan::day_first_slot(c.day), "header scan"),
            None => {
                let mut hs = Vec::new();
                let mut prev: Option<u64> = None;
                for b in data::DumpFile(c.blocks.clone()).blocks()? {
                    if prev.is_some_and(|p| b.height != p + 1) {
                        hs.clear();
                    }
                    prev = Some(b.height);
                    hs.push(probe::light_of(&crate::header::parse_header(&b.header)?));
                }
                (hs, 0, "26 sample blocks (longest contiguous run)")
            }
        };
        let words: Vec<(String, crate::hash::B32)> = match &c.anchor {
            Some(p) => {
                let b = crate::hash::unhex(std::fs::read_to_string(p)?.trim())?;
                b.get(18..).unwrap_or(&[]).chunks_exact(32).enumerate().map(|(i, w)| (format!("w{i}"), w.try_into().unwrap())).collect()
            }
            None => vec![],
        };
        let mut res = probe::probe(&chain, &roster, from_slot, &probe::anchor_candidates(&words));
        res.sort_by_key(|h| std::cmp::Reverse(h.matches));
        res.truncate(10);
        consensus = json!({"available": true, "source": source, "headers": chain.len(), "roster": roster.len(), "hypotheses": res});
    }
    Ok(json!({
        "passed": rep.passed(), "failed": rep.failed(), "checks": rep.checks, "blocks": blocks,
        "coverage": coverage(), "consensus": consensus
    }))
}

pub fn serve(c: Config) -> Result<()> {
    let listener = TcpListener::bind(("127.0.0.1", c.port))?;
    println!("meme-node dashboard: http://127.0.0.1:{}/  (read-only, localhost only; Ctrl-C to stop)", c.port);
    for stream in listener.incoming() {
        let Ok(mut s) = stream else { continue };
        let mut buf = [0u8; 2048];
        let n = s.read(&mut buf).unwrap_or(0);
        let req = String::from_utf8_lossy(&buf[..n]);
        let line = req.lines().next().unwrap_or("");
        let (status, ctype, body) = match line.split_whitespace().collect::<Vec<_>>().as_slice() {
            ["GET", "/" | "/index.html", ..] => ("200 OK", "text/html; charset=utf-8", PAGE.to_string()),
            ["GET", p, ..] if p.starts_with("/api/report") => match build(&c) {
                Ok(v) => ("200 OK", "application/json", v.to_string()),
                Err(e) => ("500 Internal Server Error", "application/json", json!({"error": e.to_string()}).to_string()),
            },
            ["GET", ..] => ("404 Not Found", "text/plain", "not found".into()),
            _ => ("405 Method Not Allowed", "text/plain", "read-only: GET only".into()),
        };
        let _ = write!(s, "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{body}", body.len());
    }
    Ok(())
}
