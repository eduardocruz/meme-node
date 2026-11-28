//! Signed release list and version policy (spec/RELEASES.md, reference code spec/tools/release_list.py).
//!
//! Envelope `6529RLS1 | u32 BE n | feed | signature file`, SHA-256 digest with the `"6529 Validator releases v1\0"` prefix,
//! ECDSA secp256k1 over the digest with `normalize_s`, the address match of the signature file's `key`, and the update
//! policy: semver precedence, channel, install / go-back gates, chain floor, the assess verdict, install file choice,
//! backup duty and the history checkpoint line. Feeds are handled as `serde_json::Value` (the verdict only reads a few fields).
use k256::ecdsa::signature::hazmat::PrehashVerifier;
use k256::ecdsa::{Signature, VerifyingKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::cmp::Ordering;

pub const MAGIC: &[u8; 8] = b"6529RLS1";
pub const MAX_FEED: usize = 0xE000;
pub const MAX_SIG: usize = 0x400;
pub const DIGEST_PREFIX: &[u8] = b"6529 Validator releases v1\x00";
pub const ALGORITHM: &str = "ecdsa-secp256k1-sha256";

/// 6529's release-signing key built into validator 0.27.1 (65-byte SEC1, RELEASES.md section 5).
pub const TRUST_PK: [u8; 65] = hex_pk(*b"0439827393cf57ca2b10d94ebea48fcb70fd9c3064c36993a75e69e7169b79722f36e05b7354a8c68833a7faa6e4bafebbadc18a13c1ae5ac7b862953eefd1b65f");

const fn hexv(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        _ => c - b'a' + 10,
    }
}
const fn hex_pk(h: [u8; 130]) -> [u8; 65] {
    let mut o = [0u8; 65];
    let mut i = 0;
    while i < 65 {
        o[i] = hexv(h[2 * i]) << 4 | hexv(h[2 * i + 1]);
        i += 1;
    }
    o
}

fn keccak256(b: &[u8]) -> [u8; 32] {
    crate::hash::k(&[b])
}

/// `keys::eip712::address_of_sec1`: keccak256(pk[1:])[12:].
pub fn address_of_sec1(pk: &[u8]) -> [u8; 20] {
    let h = keccak256(pk.get(1..).unwrap_or(&[]));
    h[12..].try_into().unwrap()
}

/// `releases::digest`: SHA-256 of the prefix followed by the feed.
pub fn digest(feed: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(DIGEST_PREFIX);
    h.update(feed);
    h.finalize().into()
}

/// `releases::envelope::decode`: (feed, signature file) or the binary's error wording.
pub fn envelope_decode(b: &[u8]) -> Result<(&[u8], &[u8]), &'static str> {
    if b.len() > MAX_FEED + 12 + MAX_SIG {
        return Err("the message releases.json is too big");
    }
    if b.len() < 8 || &b[..8] != MAGIC {
        return Err("not a release list");
    }
    if b.len() <= 11 {
        return Err("cut short");
    }
    let n = u32::from_be_bytes(b[8..12].try_into().unwrap()) as usize;
    if n > MAX_FEED {
        return Err("releases.json is too big");
    }
    if 12 + n > b.len() {
        return Err("cut short");
    }
    let rest = b.len() - 12 - n;
    if rest == 0 || rest > MAX_SIG {
        return Err("no signature");
    }
    Ok((&b[12..12 + n], &b[12 + n..]))
}

pub fn envelope_encode(feed: &[u8], sig: &[u8]) -> Vec<u8> {
    let mut o = MAGIC.to_vec();
    o.extend((feed.len() as u32).to_be_bytes());
    o.extend(feed);
    o.extend(sig);
    o
}

/// Python-style repr of a JSON scalar (for the "format X" / "algorithm X" messages).
fn py_repr(v: &Value) -> String {
    match v {
        Value::Null => "None".into(),
        Value::Bool(true) => "True".into(),
        Value::Bool(false) => "False".into(),
        Value::String(s) => format!("'{s}'"),
        other => other.to_string(),
    }
}

/// `SigFile::parse`: the four-field JSON object, or an error message.
pub fn sigfile_parse(b: &[u8]) -> Result<Value, String> {
    if b.len() > MAX_SIG {
        return Err("releases.json.sig: too big".into());
    }
    let j: Value = serde_json::from_slice(b).map_err(|e| format!("releases.json.sig: {e}"))?;
    let Some(o) = j.as_object() else { return Err("releases.json.sig: fields".into()) };
    let mut keys: Vec<&str> = o.keys().map(|s| s.as_str()).collect();
    keys.sort();
    if keys != ["algorithm", "format", "key", "signature"] {
        return Err("releases.json.sig: fields".into());
    }
    if o["format"] != json!(1) {
        return Err(format!("releases.json.sig: format {}", py_repr(&o["format"])));
    }
    if o["algorithm"] != json!(ALGORITHM) {
        return Err(format!("releases.json.sig: algorithm {}", py_repr(&o["algorithm"])));
    }
    Ok(j)
}

/// Mirror of `sig::verify` up to `Feed::parse`: "ok" or the error text.
pub fn verify(feed: &[u8], sigfile: &[u8], trusted: &[Vec<u8>]) -> String {
    if feed.len() > MAX_FEED {
        return "releases.json too big".into();
    }
    let j = match sigfile_parse(sigfile) {
        Ok(j) => j,
        Err(e) => return e,
    };
    let sg = j["signature"].as_str().unwrap_or("");
    if sg.len() != 130 || !sg.starts_with("0x") || !sg[2..].bytes().all(|c| c.is_ascii_hexdigit()) {
        return "releases.json.sig: signature is not 0x and 128 hex digits".into();
    }
    let raw = hex::decode(&sg[2..]).unwrap();
    let key = j["key"].as_str().unwrap_or("").trim().to_lowercase();
    for pk in trusted {
        if format!("0x{}", hex::encode(address_of_sec1(pk))) != key {
            continue;
        }
        let ok = (|| {
            let sig = Signature::from_slice(&raw).ok()?;
            let sig = sig.normalize_s(); // high-s signatures are accepted
            let vk = VerifyingKey::from_sec1_bytes(pk).ok()?;
            vk.verify_prehash(&digest(feed), &sig).ok()
        })()
        .is_some();
        return if ok { "ok".into() } else { "its signature is not 6529's".into() };
    }
    "the release list is signed by a key this release does not know".into()
}

/// `assess::chain_floor`: the lowest release that may run on a chain day (day = 20770 + (slot + 1440) / 2880).
pub fn chain_floor(day: u64) -> Option<&'static str> {
    if day <= 0x511C {
        None
    } else if day <= 0x5125 {
        Some("0.1.0-rc.9")
    } else if day <= 0x512C {
        Some("0.1.0-rc.21")
    } else {
        Some("0.1.0-rc.25")
    }
}

// ------------------------------------------------------------------ versions
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ident {
    Num(u128),
    Str(String),
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Version {
    pub core: (u128, u128, u128),
    pub pre: Vec<Ident>,
}

fn num_part(s: &str) -> Option<u128> {
    if s.is_empty() || !s.bytes().all(|c| c.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0')) {
        return None;
    }
    s.parse().ok()
}

/// `Version::parse` 0x103ac40a0: MAJOR.MINOR.PATCH[-pre], at most 64 chars, no leading zeros, no `+build`.
pub fn parse_version(s: &str) -> Option<Version> {
    if s.len() > 64 || s.contains('+') {
        return None;
    }
    let (core, pre) = match s.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (s, None),
    };
    let parts: Vec<&str> = core.split('.').collect();
    if parts.len() != 3 {
        return None;
    }
    let (a, b, c) = (num_part(parts[0])?, num_part(parts[1])?, num_part(parts[2])?);
    let mut idents = vec![];
    if let Some(p) = pre {
        for t in p.split('.') {
            if t.is_empty() || !t.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-') {
                return None;
            }
            if t.bytes().all(|c| c.is_ascii_digit()) {
                if t.len() > 1 && t.starts_with('0') {
                    return None;
                }
                idents.push(Ident::Num(t.parse().ok()?));
            } else {
                idents.push(Ident::Str(t.to_string()));
            }
        }
    }
    Some(Version { core: (a, b, c), pre: idents })
}

/// `Version::partial_cmp` 0x103ac3e30: semver precedence.
pub fn vcmp(a: &Version, b: &Version) -> Ordering {
    if a.core != b.core {
        return a.core.cmp(&b.core);
    }
    let (pa, pb) = (&a.pre, &b.pre);
    if pa.is_empty() || pb.is_empty() {
        return match (pa.is_empty(), pb.is_empty()) {
            (true, true) => Ordering::Equal,
            (true, false) => Ordering::Greater,
            _ => Ordering::Less,
        };
    }
    for (x, y) in pa.iter().zip(pb) {
        if x == y {
            continue;
        }
        return match (x, y) {
            (Ident::Num(_), Ident::Str(_)) => Ordering::Less,
            (Ident::Str(_), Ident::Num(_)) => Ordering::Greater,
            (Ident::Num(p), Ident::Num(q)) => p.cmp(q),
            (Ident::Str(p), Ident::Str(q)) => p.as_bytes().cmp(q.as_bytes()),
        };
    }
    pa.len().cmp(&pb.len())
}

fn ord_i(o: Ordering) -> i64 {
    o as i64
}

/// `Version(s) >= Version(floor)`; false when either does not parse.
pub fn v_ge(s: &str, floor: &str) -> bool {
    match (parse_version(s), parse_version(floor)) {
        (Some(a), Some(b)) => vcmp(&a, &b) != Ordering::Less,
        _ => false,
    }
}

/// `assess::channel_of`: `test` with a pre-release or major 0, else `stable`; unparseable gives `stable`.
pub fn channel_of(v: &str) -> &'static str {
    match parse_version(v) {
        None => "stable",
        Some(p) => {
            if !p.pre.is_empty() || p.core.0 == 0 {
                "test"
            } else {
                "stable"
            }
        }
    }
}

fn unsafe_list(feed: &Value) -> Vec<&Value> {
    feed.get("unsafe_versions").and_then(|x| x.as_array()).map(|a| a.iter().collect()).unwrap_or_default()
}
fn releases(feed: &Value) -> Vec<&Value> {
    feed.get("releases").and_then(|x| x.as_array()).map(|a| a.iter().collect()).unwrap_or_default()
}
fn s_of<'a>(v: &'a Value, k: &str) -> Option<&'a str> {
    v.get(k).and_then(|x| x.as_str())
}
fn unsafe_hit(feed: &Value, v: &str) -> bool {
    let Some(pv) = parse_version(v) else { return false };
    unsafe_list(feed).iter().any(|u| s_of(u, "version").and_then(parse_version).is_some_and(|pu| vcmp(&pu, &pv) == Ordering::Equal))
}
fn min_supported(feed: &Value) -> Option<&str> {
    feed.get("min_supported").and_then(|x| x.as_str())
}

/// `assess::may_install`.
pub fn may_install(feed: &Value, cand: &str) -> bool {
    if parse_version(cand).is_none() || unsafe_hit(feed, cand) {
        return false;
    }
    min_supported(feed).is_none_or(|ms| v_ge(cand, ms))
}

/// `assess::may_go_back`.
pub fn may_go_back(feed: &Value, target: &str, current: &str, day: u64, floor_on: bool) -> bool {
    if parse_version(target).is_none() || target == current {
        return false;
    }
    if !releases(feed).iter().any(|r| s_of(r, "version") == Some(target)) {
        return false;
    }
    if unsafe_list(feed).iter().any(|u| s_of(u, "version") == Some(target)) || unsafe_hit(feed, target) {
        return false;
    }
    let mut ok = true;
    if let Some(ms) = min_supported(feed) {
        ok = v_ge(target, ms);
    }
    if ok && floor_on {
        if let Some(fl) = chain_floor(day) {
            ok = v_ge(target, fl);
        }
    }
    ok
}

/// `node_api::install::version_number`: the part before the first `-` or `+`, exactly three u64.
pub fn version_number(s: &str) -> Option<(u64, u64, u64)> {
    let core = s.split(['-', '+']).next().unwrap_or("");
    let parts: Vec<&str> = core.split('.').collect();
    if parts.len() != 3 {
        return None;
    }
    let mut n = [0u64; 3];
    for (i, p) in parts.iter().enumerate() {
        if p.is_empty() || !p.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        n[i] = p.parse().ok()?;
    }
    Some((n[0], n[1], n[2]))
}

/// `UpdateChecker::recompute` -> `Install::go_back_blocked`, then the 0.1.0-rc.14 test.
pub fn go_back_blocked(kind: u64, target: &str, current: &str, auto_on: bool) -> Option<String> {
    if kind == 2 {
        if let (Some(t), Some(c)) = (version_number(target), version_number(current)) {
            if t < c {
                return Some(format!(
                    "Windows can't install {target} over {current}, which has a higher version number. Automatic updates go back to {target} by themselves if they installed {current} and it fails in its first day."
                ));
            }
        }
    }
    if !auto_on {
        if let (Some(pt), Some(rc14)) = (parse_version(target), parse_version("0.1.0-rc.14")) {
            if vcmp(&pt, &rc14) == Ordering::Less {
                return Some(format!("Turn on Settings \u{203a} About \u{203a} Install updates automatically first. {target} doesn't read that setting, so it wouldn't start."));
            }
        }
    }
    None
}

/// The `latest_unsafe` view field: reason of the first unsafe entry whose parsed version equals the parsed `latest`.
pub fn latest_unsafe(feed: &Value, latest: Option<&str>) -> Option<String> {
    let pl = parse_version(latest?)?;
    for u in unsafe_list(feed) {
        if s_of(u, "version").and_then(parse_version).is_some_and(|pu| vcmp(&pu, &pl) == Ordering::Equal) {
            return s_of(u, "reason").map(str::to_string);
        }
    }
    None
}

/// `Install::takes`: the release file name an install kind may fetch.
pub fn install_takes(kind: u64, name: &str) -> bool {
    if !(1..=128).contains(&name.len()) || name.starts_with('.') || !name.bytes().all(|c| c.is_ascii_alphanumeric() || b"+-._".contains(&c)) {
        return false;
    }
    let cls = if kind >= 2 { kind - 2 } else { 2 };
    match cls {
        0 => name.len() >= 21 && name.starts_with("6529-Validator-Setup-") && name.ends_with("-x64.exe"),
        1 => name.len() >= 15 && name.starts_with("6529-Validator-") && name.ends_with(".dmg"),
        _ => name.len() >= 15 && name.starts_with("6529-validator_") && name.ends_with(if kind & 1 == 1 { "_arm64.deb" } else { "_amd64.deb" }),
    }
}

/// `Install::pick`: the first file (feed order) that `takes` accepts, with a non-zero size and a lowercase hex sha256.
pub fn install_pick<'a>(kind: u64, files: &'a [Value]) -> Option<&'a Value> {
    files.iter().find(|f| {
        let h = f.get("sha256").and_then(|x| x.as_str()).unwrap_or("");
        let size_nonzero = match f.get("size") {
            Some(Value::Number(n)) => n.as_f64().is_some_and(|x| x != 0.0),
            Some(Value::String(s)) => !s.is_empty(),
            Some(Value::Bool(b)) => *b,
            Some(Value::Array(a)) => !a.is_empty(),
            Some(Value::Object(o)) => !o.is_empty(),
            _ => false,
        };
        s_of(f, "name").is_some_and(|n| install_takes(kind, n)) && size_nonzero && h.len() == 64 && h.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
    })
}

/// `YYYY-MM-DDTHH:MM:SSZ` -> unix seconds (UTC).
pub fn parse_utc(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() != 20 || b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' || b[19] != b'Z' {
        return None;
    }
    let n = |r: std::ops::Range<usize>| -> Option<i64> {
        let t = &s[r];
        if t.bytes().all(|c| c.is_ascii_digit()) { t.parse().ok() } else { None }
    };
    let (y, mo, d, h, mi, se) = (n(0..4)?, n(5..7)?, n(8..10)?, n(11..13)?, n(14..16)?, n(17..19)?);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || se > 60 {
        return None;
    }
    // days from civil (Howard Hinnant)
    let y2 = if mo <= 2 { y - 1 } else { y };
    let era = y2.div_euclid(400);
    let yoe = y2 - era * 400;
    let doy = (153 * (if mo > 2 { mo - 3 } else { mo + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    Some(days * 86400 + h * 3600 + mi * 60 + se)
}

fn max_first(c: &[&Value]) -> Option<usize> {
    let mut best: Option<(usize, Version)> = None;
    for (i, r) in c.iter().enumerate() {
        let v = parse_version(s_of(r, "version")?)?;
        if best.as_ref().is_none_or(|(_, b)| vcmp(&v, b) == Ordering::Greater) {
            best = Some((i, v));
        }
    }
    best.map(|(i, _)| i)
}

/// `assess::assess` plus the verdict step of `UpdateChecker::recompute`. `feed` is the parsed JSON of a verified list, or null.
pub fn assess(feed: &Value, running: &str, software_id: Option<&str>) -> Value {
    if feed.is_null() {
        return json!({"state": "UNKNOWN"});
    }
    let rels = releases(feed);
    let (mut cur, mut listed) = (running.to_string(), false);
    if let Some(sid) = software_id {
        if let Some(r) = rels.iter().find(|r| s_of(r, "software_id") == Some(sid)) {
            cur = s_of(r, "version").unwrap_or("").to_string();
            listed = true;
        }
    }
    let chan = if listed {
        rels.iter().find(|r| s_of(r, "version") == Some(cur.as_str())).and_then(|r| s_of(r, "channel")).unwrap_or("").to_string()
    } else {
        channel_of(&cur).to_string()
    };
    let pc = parse_version(&cur);
    let cands: Vec<&Value> = rels.iter().copied().filter(|r| s_of(r, "channel") == Some(chan.as_str()) && s_of(r, "version").and_then(parse_version).is_some()).collect();
    let latest = max_first(&cands).map(|i| cands[i]);
    let newer = match (&pc, latest) {
        (Some(p), Some(l)) => vcmp(&parse_version(s_of(l, "version").unwrap()).unwrap(), p) == Ordering::Greater,
        _ => false,
    };
    let mut urgent: Option<&Value> = None;
    if let Some(p) = &pc {
        let us: Vec<&Value> = cands
            .iter()
            .copied()
            .filter(|r| s_of(r, "severity").is_some_and(|s| s != "normal") && vcmp(&parse_version(s_of(r, "version").unwrap()).unwrap(), p) == Ordering::Greater)
            .collect();
        urgent = max_first(&us).map(|i| us[i]);
    }
    let mut unsafe_reason = None;
    if let Some(p) = &pc {
        for u in unsafe_list(feed) {
            if s_of(u, "version").and_then(parse_version).is_some_and(|pu| vcmp(&pu, p) == Ordering::Equal) {
                unsafe_reason = s_of(u, "reason").map(str::to_string);
                break;
            }
        }
    }
    let latest_v = latest.and_then(|l| s_of(l, "version"));
    let lu = latest_unsafe(feed, latest_v);
    let mut deadline = None;
    if let (Some(ms), Some(p)) = (min_supported(feed), &pc) {
        if parse_version(ms).is_some_and(|m| vcmp(p, &m) == Ordering::Less) {
            if let Some(d) = s_of(feed, "deadline").filter(|d| !d.is_empty()) {
                deadline = parse_utc(d);
            }
        }
    }
    let state = if urgent.is_some() || unsafe_reason.is_some() {
        "URGENT"
    } else if newer {
        "AVAILABLE"
    } else {
        "CURRENT"
    };
    json!({"state": state, "newer": newer, "latest": latest_v, "urgent": urgent.and_then(|u| s_of(u, "version")),
           "unsafe_reason": unsafe_reason, "latest_unsafe": lu, "deadline_unix": deadline, "listed": listed, "channel": chan})
}

/// `Updates::backup_duty`: true with no verified list; else the stored byte (0 false, 1 true, 2 unset = true).
pub fn backup_duty(list_present: bool, byte: u64) -> bool {
    !list_present || byte == 2 || byte & 1 == 1
}

#[derive(Debug, PartialEq)]
pub struct Checkpoint {
    pub cycle: u64,
    pub cutoff_number: u64,
    pub history_root: String,
    pub history_count: u64,
    pub cycle_root: String,
    pub roster_root: String,
}

/// The history-checkpoint line `cycle:cutoffNumber:historyRoot:historyCount:cycleRoot:rosterRoot`.
pub fn checkpoint_line(line: &str) -> Result<Checkpoint, String> {
    let p: Vec<&str> = line.split(':').collect();
    if p.len() != 6 {
        return Err(format!("a history checkpoint has 6 fields separated by ':', not {}", p.len()));
    }
    let numf = |nm: &str, v: &str| -> Result<u64, String> {
        if v.is_empty() || !v.bytes().all(|c| c.is_ascii_digit()) {
            return Err(format!("{nm}: not a number"));
        }
        v.parse().map_err(|_| format!("{nm}: too large"))
    };
    let (cycle, cutoff, count) = (numf("cycle", p[0])?, numf("cutoff number", p[1])?, numf("historyCount", p[3])?);
    let root = |nm: &str, v: &str| -> Result<String, String> {
        if v.len() == 66 && v.starts_with("0x") && v[2..].bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')) {
            Ok(v.to_string())
        } else {
            Err(format!("{nm}: want 0x and 64 lowercase hex digits"))
        }
    };
    Ok(Checkpoint { cycle, cutoff_number: cutoff, history_root: root("historyRoot", p[2])?, history_count: count, cycle_root: root("cycle root", p[4])?, roster_root: root("roster root", p[5])? })
}

pub fn ord_json(o: Ordering) -> i64 {
    ord_i(o)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn trust_anchor_address() {
        assert_eq!(hex::encode(address_of_sec1(&TRUST_PK)), "f005f32cb7ecf25566b8cf6685394e0cc694b832");
    }
    #[test]
    fn semver_order() {
        let v = |s| parse_version(s).unwrap();
        assert_eq!(vcmp(&v("1.0.0-rc.2"), &v("1.0.0-rc.10")), Ordering::Less);
        assert_eq!(vcmp(&v("1.0.0"), &v("1.0.0-rc.1")), Ordering::Greater);
        assert!(parse_version("01.0.0").is_none() && parse_version("1.0.0+b").is_none());
    }
    #[test]
    fn utc() {
        assert_eq!(parse_utc("2026-12-01T00:00:00Z"), Some(1796083200));
    }
}
