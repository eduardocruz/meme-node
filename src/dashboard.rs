//! Local read-only dashboard: `meme-node dashboard` serves one page on 127.0.0.1 showing verify results per
//! block, what is missing and consensus progress. std only (no web framework), GET only, localhost only.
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
    /// Product name shown in the header and the JSON (`meme-watcher` or `meme-node`).
    pub product: &'static str,
    /// The watcher's home (`~/.meme-watcher`): the update status is read from `update/status.json` there. No network.
    pub home: Option<PathBuf>,
}

const PAGE: &str = include_str!("dashboard.html");

/// Version, build identity and the last recorded update status (never touches the network).
fn version_json(c: &Config) -> Value {
    let mut v = crate::version::info_json();
    v["product"] = c.product.into();
    let update = c.home.as_deref().map(crate::update::read_status).unwrap_or(Value::Null);
    json!({"version": v["version"], "git_sha": v["git_sha"], "build_date": v["build_date"], "target": v["target"], "product": v["product"], "update": update})
}

fn build(c: &Config) -> Result<Value> {
    let api = if c.api.exists() { Some(data::Api::load(&c.api)?) } else { None };
    let pk = data::load_pubkeys(&c.pubkeys)?;
    let rep = verify::verify(&data::DumpFile(c.blocks.clone()), api.as_ref(), &pk, &verify::Options { bls: true, ..Default::default() })?;
    let blocks: Vec<Value> = data::DumpFile(c.blocks.clone()).blocks()?.iter().map(|b| json!({"height": b.height, "slot": b.slot, "rule": b.rule})).collect();

    let consensus = crate::consensus::report::run(&c.consensus).unwrap_or_else(|e| json!({"available": false, "error": e.to_string()}));
    Ok(json!({
        "version": version_json(c),
        "passed": rep.passed(), "failed": rep.failed(), "checks": rep.checks, "blocks": blocks,
        "gaps": std::fs::read_to_string("testdata/gaps.json").ok().and_then(|t| serde_json::from_str::<Value>(&t).ok()).unwrap_or(Value::Null), "consensus": consensus,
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
    println!("{} dashboard: http://127.0.0.1:{}/  (read-only, localhost only; Ctrl-C to stop)", c.product, c.port);
    let c = std::sync::Arc::new(c);
    for stream in listener.incoming() {
        let Ok(mut s) = stream else { continue };
        let c = c.clone();
        std::thread::spawn(move || {
        let mut buf = [0u8; 2048];
        let n = s.read(&mut buf).unwrap_or(0);
        let req = String::from_utf8_lossy(&buf[..n]);
        let line = req.lines().next().unwrap_or("");
        let (status, ctype, body) = match line.split_whitespace().collect::<Vec<_>>().as_slice() {
            ["GET", "/" | "/index.html", ..] => ("200 OK", "text/html; charset=utf-8", PAGE.to_string()),
            ["GET", p, ..] if p.starts_with("/api/status") => ("200 OK", "application/json", crate::watcher_status::status_json(c.home.as_deref(), c.port, c.product).to_string()),
            ["GET", p, ..] if p.starts_with("/api/live") => ("200 OK", "application/json", crate::live_status::read_for_display(c.home.as_deref(), crate::watcher_status::now_secs()).to_string()),
            ["GET", p, ..] if p.starts_with("/api/day") => {
                let d = p.split("d=").nth(1).and_then(|x| x.split('&').next()).and_then(|x| x.parse::<u32>().ok()).unwrap_or(0);
                ("200 OK", "application/json", crate::watcher_status::day_json(d).to_string())
            }
            ["GET", p, ..] if p.starts_with("/api/version") => ("200 OK", "application/json", version_json(&c).to_string()),
            ["GET", p, ..] if p.starts_with("/api/report") => match build(&c) {
                Ok(v) => ("200 OK", "application/json", v.to_string()),
                Err(e) => ("500 Internal Server Error", "application/json", json!({"error": e.to_string()}).to_string()),
            },
            ["GET", ..] => ("404 Not Found", "text/plain", "not found".into()),
            _ => ("405 Method Not Allowed", "text/plain", "read-only: GET only".into()),
        };
        let _ = write!(s, "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{body}", body.len());
        });
    }
    Ok(())
}
