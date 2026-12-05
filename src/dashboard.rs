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

/// The forward-replay summary (`summary.json`, docs/EXECUTOR.md Update 7) read from `<watcher home>/dashboard-data/`, with plain-language lines. `{"available": false, "why": ...}` when the file is absent or unreadable.
pub fn replay_json(dir: &std::path::Path) -> Value {
    let none = |why: &str| json!({"available": false, "why": why});
    let Ok(text) = std::fs::read_to_string(dir.join("summary.json")) else { return none("No replay result has been saved here yet.") };
    let Ok(v) = serde_json::from_str::<Value>(&text) else { return none("The saved replay result could not be read.") };
    let (Some(from), Some(to)) = (v["from"].as_u64(), v["to"].as_u64()) else { return none("The saved replay result is not in the expected format.") };
    let matched = v["blocks_matched"].as_u64().unwrap_or(0);
    let last = v["last_matched_block"].as_u64();
    let stop = v["first_stop_block"].as_u64();
    let kind = v["first_stop_kind"].as_str().unwrap_or("");
    let what = match kind {
        "match" => "Every block in the range was rebuilt and matched the chain.",
        "gap" => "Stopped because one rule of the chain is not worked out yet.",
        "no_data" => "Stopped because some data needed for the next block is not available here.",
        "unsupported" => "Stopped at something the written spec does not cover yet.",
        "root_mismatch" => "Stopped because our result for this block differs from the chain's.",
        _ => "Stopped for a reason this page does not recognise.",
    };
    json!({
        "available": true, "from": from, "to": to,
        "headline": what, "stopped": kind != "match",
        "stop_block": stop, "last_matched_block": last, "blocks_matched": matched,
        "reason": v["reason"].as_str().unwrap_or(""),
        "generated_at": v["generated_at"].as_str().unwrap_or(""),
    })
}

/// `/api/block/<height>/txs` (a query string is ignored): the height, or `None` for any other shape.
fn block_height(path: &str) -> Option<u64> {
    let p = path.split('?').next()?;
    let mut it = p.strip_prefix("/api/block/")?.split('/');
    let h = it.next()?.parse::<u64>().ok()?;
    (it.next() == Some("txs") && it.next().is_none()).then_some(h)
}

fn replay_dir(c: &Config) -> PathBuf {
    let home = c.home.clone().or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".meme-watcher"))).unwrap_or_default();
    home.join("dashboard-data")
}

fn build(c: &Config) -> Result<Value> {
    let api = if c.api.exists() { Some(data::Api::load(&c.api)?) } else { None };
    let pk = data::load_pubkeys(&c.pubkeys)?;
    let rep = verify::verify(&data::DumpFile(c.blocks.clone()), api.as_ref(), &pk, &verify::Options { bls: true, ..Default::default() })?;
    let blocks: Vec<Value> = data::DumpFile(c.blocks.clone()).blocks()?.iter().map(|b| json!({"height": b.height, "slot": b.slot, "rule": b.rule})).collect();

    let consensus = crate::consensus::report::run(&c.consensus).unwrap_or_else(|e| json!({"available": false, "error": e.to_string()}));
    Ok(json!({
        "version": version_json(c),
        "replay": replay_json(&replay_dir(c)),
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
            ["GET", p, ..] if p.starts_with("/api/txtypes") => ("200 OK", "application/json", crate::watcher_status::txtypes_json().to_string()),
            ["GET", p, ..] if p.starts_with("/api/block/") => match block_height(p) {
                Some(h) => ("200 OK", "application/json", crate::watcher_status::block_txs_json(h).to_string()),
                None => ("404 Not Found", "text/plain", "not found".into()),
            },
            ["GET", p, ..] if p.starts_with("/api/failures") => ("200 OK", "application/json", crate::watcher_status::failures_json().to_string()),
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

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn the_page_knows_the_purple_state_and_the_failures_section() {
        // purple = checked except the ledger, skipped because the ledger did not match an earlier block (docs/EXECUTOR.md 14q); the reason shows when a square is clicked
        for needle in ["bgrid i.p{background:#8b5cf6}", "class=\"sw purple\"", "c.p", "k==='p'", "x.purple", "failuresCard", "/api/failures", "doesn't know this block's ledger rule yet"] {
            assert!(PAGE.contains(needle), "page lacks {needle}");
        }
    }
    #[test]
    fn the_block_route_takes_only_a_height_and_txs() {
        assert_eq!(block_height("/api/block/49210/txs"), Some(49210));
        assert_eq!(block_height("/api/block/49210/txs?x=1"), Some(49210));
        for bad in ["/api/block/", "/api/block/abc/txs", "/api/block/12", "/api/block/12/other", "/api/block/12/txs/more", "/api/block/-1/txs"] {
            assert_eq!(block_height(bad), None, "{bad}");
        }
    }
    #[test]
    fn the_page_asks_for_the_transaction_types_and_the_blocks_contents() {
        for needle in ["/api/txtypes", "'/api/block/'", "txapp", "Transaction types", "btx"] {
            assert!(PAGE.contains(needle), "page lacks {needle}");
        }
    }
    #[test]
    fn the_replay_panel_data_reads_summary_json_and_degrades_when_it_is_absent() {
        let d = std::env::temp_dir().join(format!("replay-panel-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        assert_eq!(replay_json(&d)["available"], false);
        std::fs::write(d.join("summary.json"), "not json").unwrap();
        assert_eq!(replay_json(&d)["available"], false);
        std::fs::write(d.join("summary.json"), r#"{"schema":1,"from":46636,"to":49300,"first_stop_block":49177,"first_stop_kind":"no_data","reason":"no data: TDH weights of day 20789","last_matched_block":49176,"blocks_matched":2541,"rule":9,"generated_at":"2026-12-03T10:00:00Z"}"#).unwrap();
        let v = replay_json(&d);
        assert_eq!((v["available"].clone(), v["stop_block"].clone(), v["last_matched_block"].clone(), v["blocks_matched"].clone(), v["stopped"].clone()), (true.into(), 49177.into(), 49176.into(), 2541.into(), true.into()));
        assert!(v["headline"].as_str().unwrap().contains("data needed"));
        std::fs::write(d.join("summary.json"), r#"{"schema":1,"from":1,"to":3,"first_stop_block":null,"first_stop_kind":"match","reason":"","last_matched_block":3,"blocks_matched":3,"rule":9,"generated_at":"x"}"#).unwrap();
        let v = replay_json(&d);
        assert_eq!((v["stopped"].clone(), v["stop_block"].clone()), (false.into(), serde_json::Value::Null));
        let _ = std::fs::remove_dir_all(&d);
    }
}
