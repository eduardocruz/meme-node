//! Local read-only dashboard: `meme-node dashboard` serves one page on 127.0.0.1 showing verify results per
//! block, spec coverage and consensus progress. std only (no web framework), GET only, localhost only.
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
    pub consensus: crate::consensus::report::Inputs,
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
        {"area": "Vote aggregates and committees", "status": "done", "note": "committee rebuilt from roster + mix(E-2); 22/22 vote slots inside it, 39/39 aggregates verify in seat order (day 20784 only)"},
        {"area": "TDH v1.4 computation", "status": "done", "note": "124/124 embedded vectors; rule id matches mainnet; real cycles need Ethereum logs"},
        {"area": "Proposer selection", "status": "partial", "note": "proposer model reproduces blocks 1 to 9541 (rules 1 and 2); rule 3 on is open (roster in force or voter-window filter, 4.2)"},
        {"area": "Finality (FFG)", "status": "done", "note": "tallies A and B from the bodies and the step rule reproduce the stored 0c1a record: 46/46 steps (epochs 5164 to 5210, live roster)"},
        {"area": "State root and execution", "status": "todo", "note": "state tree and per-op semantics not read yet (4.4, Part 2 A)"},
        {"area": "Rule versions v1 to v4", "status": "todo", "note": "needed to replay history (4.5)"},
        {"area": "Ethereum ingestion", "status": "todo", "note": "needed for TDH inputs (Part 2 C)"},
        {"area": "p2p, sync, proposing and voting", "status": "todo", "note": "full mode (Part 2 D to F)"}
    ])
}

fn build(c: &Config) -> Result<Value> {
    let api = if c.api.exists() { Some(data::Api::load(&c.api)?) } else { None };
    let pk = data::load_pubkeys(&c.pubkeys)?;
    let rep = verify::verify(&data::DumpFile(c.blocks.clone()), api.as_ref(), &pk, &verify::Options { bls: true, ..Default::default() })?;
    let blocks: Vec<Value> = data::DumpFile(c.blocks.clone()).blocks()?.iter().map(|b| json!({"height": b.height, "slot": b.slot, "rule": b.rule})).collect();

    let consensus = crate::consensus::report::run(&c.consensus).unwrap_or_else(|e| json!({"available": false, "error": e.to_string()}));
    Ok(json!({
        "passed": rep.passed(), "failed": rep.failed(), "checks": rep.checks, "blocks": blocks,
        "coverage": coverage(), "consensus": consensus,
        "progress": std::fs::read_to_string("testdata/progress.json").ok().and_then(|t| serde_json::from_str::<Value>(&t).ok()).unwrap_or(Value::Null),
        "predict": std::fs::read_to_string("testdata/state-full/predict.json").ok().and_then(|t| serde_json::from_str::<Value>(&t).ok()).unwrap_or(Value::Null),
        "settle": std::fs::read_to_string("testdata/state-full/settle.json").ok().and_then(|t| serde_json::from_str::<Value>(&t).ok()).unwrap_or(Value::Null),
        "stateroot": match crate::state::verify_dir(std::path::Path::new("testdata/state-full")) {
            Ok(r) => json!({"ok": r.ok, "height": r.height, "slot": r.slot, "tree1_leaves": r.tree1_leaves, "tree2_leaves": r.tree2_leaves, "computed": hex::encode(r.computed), "header": hex::encode(r.header)}),
            Err(e) => json!({"error": e.to_string()}),
        },
        "fullchain": std::fs::read_to_string("testdata/consensus/fullchain.json").ok().and_then(|t| serde_json::from_str::<Value>(&t).ok()).unwrap_or(Value::Null)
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
