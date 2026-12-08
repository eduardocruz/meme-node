//! Advisory cross-check against the public gateway (docs/GATEWAY.md). Read only, never a block source and never
//! used to accept anything: the watcher's own verified headers (`light/headers.log`) are compared with what
//! `https://gateway.6529.io` reports, and every disagreement is written down for people to look at later.
//!
//! Calls: `GET /v1/status` and `GET /v1/blocks/<height>` (state root, slot, time). One host, https only, no redirects,
//! generic user agent, small size cap, short timeout. A height the gateway does not hold is a counted skip, not a failure.
use crate::hash::B32;
use anyhow::{anyhow, bail, ensure, Result};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

pub const GATEWAY: &str = "https://gateway.6529.io";
const MAX_BODY: u64 = 256 * 1024;

pub trait Source {
    /// GET `path` (starting with `/v1/`), returning the parsed JSON body (also for 404s, whose body is JSON).
    fn get(&self, path: &str) -> Result<(u16, Value)>;
}

pub struct Http {
    agent: ureq::Agent,
    base: String,
}

impl Http {
    /// `base` must be the gateway itself, or a loopback http URL (tests).
    pub fn new(base: &str) -> Result<Self> {
        let loop_ok = base.starts_with("http://127.0.0.1:");
        ensure!(base == GATEWAY || loop_ok, "refusing {base}: only {GATEWAY} is allowed");
        let agent = ureq::Agent::config_builder().max_redirects(0).http_status_as_error(false).user_agent(concat!("meme-watcher/", env!("CARGO_PKG_VERSION"))).timeout_global(Some(Duration::from_secs(15))).build().into();
        Ok(Self { agent, base: base.to_string() })
    }
}

impl Source for Http {
    fn get(&self, path: &str) -> Result<(u16, Value)> {
        ensure!(path.starts_with("/v1/") && !path.contains(['?', '#', '@']), "bad gateway path {path}");
        let mut r = self.agent.get(&format!("{}{path}", self.base)).header("Accept", "application/json").call().map_err(|e| anyhow!("gateway request failed: {e}"))?;
        let st = r.status().as_u16();
        let raw = r.body_mut().with_config().limit(MAX_BODY).read_to_vec().map_err(|e| anyhow!("gateway answer unreadable (HTTP {st}): {e}"))?;
        let v: Value = serde_json::from_slice(&raw).map_err(|e| anyhow!("gateway answer is not JSON (HTTP {st}): {e}"))?;
        Ok((st, v))
    }
}

/// height -> (state root, block root, slot) of the verified headers in `headers.log` (u32 length, header bytes, repeated).
pub fn read_headers(path: &Path, newest: usize) -> Result<BTreeMap<u64, (B32, B32, u64)>> {
    let b = std::fs::read(path).map_err(|e| anyhow!("reading {}: {e}", path.display()))?;
    let (mut o, mut m) = (0usize, BTreeMap::new());
    while o + 4 <= b.len() {
        let n = u32::from_be_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]) as usize;
        o += 4;
        if o + n > b.len() {
            break;
        }
        if let Ok(h) = crate::header::parse_header(&b[o..o + n]) {
            m.insert(h.height, (h.state_root, crate::header::block_root(&h), h.slot));
            while m.len() > newest {
                let k = *m.keys().next().unwrap();
                m.remove(&k);
            }
        }
        o += n;
    }
    Ok(m)
}

fn h32(v: &Value) -> Option<B32> {
    hex::decode(v.as_str()?.strip_prefix("0x")?).ok()?.try_into().ok()
}

/// Compare the newest `limit` verified headers with the gateway. Returns a JSON report (public data only: heights, roots, versions).
pub fn check(src: &dyn Source, local: &BTreeMap<u64, (B32, B32, u64)>, limit: usize) -> Result<Value> {
    let (st, status) = src.get("/v1/status")?;
    if st != 200 {
        bail!("gateway /v1/status answered HTTP {st}");
    }
    let d = &status["data"];
    let (mut matched, mut skipped, mut other) = (0u64, 0u64, 0u64);
    let (mut kind_state, mut kind_block) = (0u64, 0u64);
    let mut mismatches = vec![];
    for (&height, (state_root, block_root, slot)) in local.iter().rev().take(limit) {
        let (st, r) = src.get(&format!("/v1/blocks/{height}"))?;
        if st == 404 {
            skipped += 1;
            continue;
        }
        if st != 200 {
            other += 1;
            continue;
        }
        let Some(g) = h32(&r["data"]["root"]) else {
            other += 1;
            continue;
        };
        // The gateway does not say which root it means; accept either of ours and count which one fits.
        let slot_ok = r["data"]["slot"].as_u64() == Some(*slot);
        if slot_ok && g == *state_root {
            matched += 1;
            kind_state += 1;
        } else if slot_ok && g == *block_root {
            matched += 1;
            kind_block += 1;
        } else {
            mismatches.push(json!({"height": height, "slot_matches": slot_ok, "local_state_root": format!("0x{}", hex::encode(state_root)), "local_block_root": format!("0x{}", hex::encode(block_root)), "gateway_root": format!("0x{}", hex::encode(g))}));
        }
    }
    let local_tip = local.keys().next_back().copied();
    Ok(json!({
        "gateway": {"node": d["node"], "rule_version": d["ruleVersion"], "ready": d["ready"], "finalized_height": d["finalized"]["height"], "head_height": d["head"]["height"], "feed": d["feed"]},
        "local_tip": local_tip,
        "behind_gateway_finalized": match (local_tip, d["finalized"]["height"].as_u64()) { (Some(l), Some(g)) => json!(g.saturating_sub(l)), _ => Value::Null },
        "checked": local.len().min(limit),
        "matched": matched, "matched_as_state_root": kind_state, "matched_as_block_root": kind_block,
        "not_held_by_gateway": skipped, "unusable_answers": other,
        "mismatches": mismatches,
        "verdict": if !mismatches.is_empty() { "mismatch: look at the list" } else if matched > 0 { "agrees" } else { "nothing to compare" },
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Mock(BTreeMap<String, (u16, Value)>);
    impl Source for Mock {
        fn get(&self, p: &str) -> Result<(u16, Value)> {
            Ok(self.0.get(p).cloned().unwrap_or((404, json!({"error": {"code": "not_found"}}))))
        }
    }
    fn hx(b: u8) -> String {
        format!("0x{}", hex::encode([b; 32]))
    }
    fn mock() -> Mock {
        let mut m = BTreeMap::new();
        m.insert("/v1/status".into(), (200, json!({"data": {"node": "0.31.7", "ruleVersion": 13, "ready": true, "finalized": {"height": 12}, "head": {"height": 14}, "feed": [[1, 12]]}})));
        m.insert("/v1/blocks/10".into(), (200, json!({"data": {"root": hx(1), "slot": 100}})));
        m.insert("/v1/blocks/11".into(), (200, json!({"data": {"root": hx(9), "slot": 101}})));
        Mock(m)
    }
    #[test]
    fn agrees_skips_and_flags() {
        let mut local = BTreeMap::new();
        local.insert(9, ([0; 32], [0; 32], 99)); // gateway holds nothing
        local.insert(10, ([1; 32], [2; 32], 100)); // state root fits
        local.insert(11, ([3; 32], [4; 32], 101)); // disagrees
        let r = check(&mock(), &local, 10).unwrap();
        assert_eq!((r["matched"].as_u64(), r["not_held_by_gateway"].as_u64(), r["mismatches"].as_array().unwrap().len()), (Some(1), Some(1), 1));
        assert_eq!(r["mismatches"][0]["height"], 11);
        assert_eq!(r["verdict"], "mismatch: look at the list");
        assert_eq!(r["behind_gateway_finalized"], 1);
    }
    #[test]
    fn only_the_gateway_host() {
        assert!(Http::new("https://gateway.6529.io").is_ok());
        assert!(Http::new("https://evil.example").is_err());
        assert!(Http::new("http://gateway.6529.io").is_err());
        assert!(Http::new("http://127.0.0.1:9").is_ok());
    }
}
