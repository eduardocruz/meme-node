//! State record family codec for the `fam.*` / `famA.*` conformance kinds (STATE-FAMILIES-A.md, STATE-FAMILIES-B.md).
//!
//! Schema driven: `testdata/state-families.json` (108 family definitions read from the binary) plus the nested struct types
//! the extraction did not reach. Wire form: key = tag(2) || fields; value = tag(2) || 00 01 || fields; uintN/intN big-endian,
//! bytesN raw, address 20 raw, bool 1 byte, bytes/string = u32 BE length || data, set/list = u32 BE count || items,
//! opt = 00 | 01 || body, struct = fields in order. Sets below tag 0x0a00 must be strictly ascending by encoded bytes;
//! sets of the 0x0a00.. families keep insertion order (0c21 keys). Reference: spec tools/family_codecs_a.py, family_codecs_b.py.
use anyhow::{anyhow, bail, ensure, Result};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Clone, Debug)]
pub enum Ty {
    Uint(u32),
    Int(u32),
    BytesN(usize),
    Address,
    Bool,
    Bytes(usize),
    Str(usize),
    Set(usize, Box<Ty>),
    List(usize, Box<Ty>),
    Opt(Box<Ty>),
    Struct(String),
}

pub fn parse_type(t: &str) -> Result<Ty> {
    let num = |s: &str| s.parse::<usize>().map_err(|_| anyhow!("type {t}"));
    if let Some(n) = t.strip_prefix("uint") {
        return Ok(Ty::Uint(num(n)? as u32));
    }
    if let Some(n) = t.strip_prefix("int") {
        return Ok(Ty::Int(num(n)? as u32));
    }
    if t == "address" {
        return Ok(Ty::Address);
    }
    if t == "bool" {
        return Ok(Ty::Bool);
    }
    if let Some(n) = t.strip_prefix("bytes<=") {
        return Ok(Ty::Bytes(num(n)?));
    }
    if let Some(n) = t.strip_prefix("string<=") {
        return Ok(Ty::Str(num(n)?));
    }
    if let Some(n) = t.strip_prefix("bytes") {
        return Ok(Ty::BytesN(num(n)?));
    }
    for (p, set) in [("set<=", true), ("list<=", false)] {
        if let Some(rest) = t.strip_prefix(p) {
            let (n, inner) = rest.split_once(" of ").ok_or_else(|| anyhow!("type {t}"))?;
            let inner = Box::new(parse_type(inner)?);
            return Ok(if set { Ty::Set(num(n)?, inner) } else { Ty::List(num(n)?, inner) });
        }
    }
    if let Some(r) = t.strip_prefix("opt ") {
        return Ok(Ty::Opt(Box::new(parse_type(r)?)));
    }
    if let Some(r) = t.strip_prefix("struct ") {
        return Ok(Ty::Struct(r.to_string()));
    }
    bail!("type {t}")
}

/// Nested struct field lists [BIN] (family_codecs_a.py STRUCTS plus the two of family_codecs_b.py).
fn struct_fields(name: &str) -> Result<&'static [(&'static str, &'static str)]> {
    Ok(match name {
        "PolicyMember" => &[("kind", "uint8"), ("id", "bytes32")],
        "PolicyNode" => &[("class", "uint8"), ("op", "uint8"), ("inputs", "set<=16 of uint8"), ("arg", "bytes<=64")],
        "Policy" => &[("version", "uint8"), ("members", "set<=16 of struct PolicyMember"), ("nodes", "set<=96 of struct PolicyNode")],
        "PendingPolicy" => &[("state", "uint8"), ("policy", "struct Policy"), ("effectiveMs", "uint64")],
        "WeightSum" => &[("weight", "uint128"), ("count", "uint32")],
        "BalanceTransferBody" => &[("assetId", "bytes32"), ("amount", "uint128"), ("recipientKind", "uint8"), ("recipient", "bytes32"), ("memo", "bytes32")],
        "AwardSplit" => &[("amount", "uint128"), ("total", "uint128"), ("cutRemainder", "uint128"), ("cutKey", "bytes32")],
        "GrantBudget" => &[("kind", "uint8"), ("assetId", "bytes32"), ("limit", "uint128"), ("spent", "uint128")],
        "PayoutRecipient" => &[("kind", "uint8"), ("id", "bytes32"), ("bps", "uint16")],
        "Reservation" => &[("handle", "string<=15"), ("wallets", "set<=3 of address"), ("cid", "bytes32"), ("reservedUntil", "uint64")],
        "Scope" => &[("objectKind", "uint16"), ("objectId", "bytes32")],
        "VestEntry" => &[("day", "uint32"), ("part", "uint128"), ("left", "uint128")],
        "NamedKey" => &[("pubkey", "bytes48"), ("share", "uint16")],
        "ChainCheckpoint" => &[("epoch", "uint64"), ("root", "bytes32")],
        _ => bail!("unknown struct {name}"),
    })
}

/// Parse a JSON number or decimal string as u128.
fn uval(v: &Value) -> Result<u128> {
    match v {
        Value::String(s) => Ok(s.parse()?),
        Value::Number(n) => Ok(n.to_string().parse()?),
        _ => bail!("not a number: {v}"),
    }
}
fn ival(v: &Value) -> Result<i128> {
    match v {
        Value::String(s) => Ok(s.parse()?),
        Value::Number(n) => Ok(n.to_string().parse()?),
        _ => bail!("not a number: {v}"),
    }
}
fn num_json(x: impl ToString) -> Value {
    serde_json::from_str(&x.to_string()).expect("decimal digits are valid JSON")
}
fn hexv(v: &Value) -> Result<Vec<u8>> {
    Ok(hex::decode(v.as_str().ok_or_else(|| anyhow!("not a hex string: {v}"))?)?)
}

fn is_zero(t: &Ty, v: &Value) -> bool {
    match t {
        Ty::Uint(_) | Ty::Int(_) => v.as_str().map_or_else(|| v.to_string() == "0", |s| s == "0"),
        Ty::BytesN(_) | Ty::Address => v.as_str().is_some_and(|s| s.bytes().all(|b| b == b'0')),
        _ => false,
    }
}

fn enc(t: &Ty, v: &Value, sorted: bool, out: &mut Vec<u8>) -> Result<()> {
    match t {
        Ty::Uint(n) => {
            let x = uval(v)?;
            ensure!(*n >= 128 || x < 1u128 << n, "uint range");
            out.extend_from_slice(&x.to_be_bytes()[16 - (*n as usize / 8)..]);
        }
        Ty::Int(n) => {
            let x = ival(v)?;
            ensure!(*n >= 128 || (-(1i128 << (n - 1))..(1i128 << (n - 1))).contains(&x), "int range");
            out.extend_from_slice(&x.to_be_bytes()[16 - (*n as usize / 8)..]);
        }
        Ty::Bool => out.push(v.as_bool().ok_or_else(|| anyhow!("bool"))? as u8),
        Ty::Address => {
            let b = hexv(v)?;
            ensure!(b.len() == 20, "address");
            out.extend_from_slice(&b);
        }
        Ty::BytesN(n) => {
            let b = hexv(v)?;
            ensure!(b.len() == *n, "bytesN");
            out.extend_from_slice(&b);
        }
        Ty::Bytes(n) | Ty::Str(n) => {
            let b = if matches!(t, Ty::Str(_)) { v.as_str().ok_or_else(|| anyhow!("string"))?.as_bytes().to_vec() } else { hexv(v)? };
            ensure!(b.len() <= *n, "bound");
            out.extend_from_slice(&(b.len() as u32).to_be_bytes());
            out.extend_from_slice(&b);
        }
        Ty::Set(n, it) | Ty::List(n, it) => {
            let a = v.as_array().ok_or_else(|| anyhow!("array"))?;
            ensure!(a.len() <= *n, "bound");
            let mut items: Vec<Vec<u8>> = vec![];
            for x in a {
                let mut b = vec![];
                enc(it, x, sorted, &mut b)?;
                items.push(b);
            }
            if matches!(t, Ty::Set(..)) {
                if sorted {
                    ensure!(items.windows(2).all(|w| w[0] < w[1]), "set not strictly ascending");
                } else {
                    // insertion order is kept (0c21 keys), but a duplicate is an error
                    ensure!(items.iter().collect::<std::collections::BTreeSet<_>>().len() == items.len(), "set with a duplicate");
                }
            }
            out.extend_from_slice(&(items.len() as u32).to_be_bytes());
            for b in items {
                out.extend_from_slice(&b);
            }
        }
        Ty::Opt(it) => {
            if v.is_null() || is_zero(it, v) {
                out.push(0);
            } else {
                out.push(1);
                enc(it, v, sorted, out)?;
            }
        }
        Ty::Struct(name) => {
            for (fname, ft) in struct_fields(name)? {
                enc(&parse_type(ft)?, v.get(*fname).ok_or_else(|| anyhow!("missing {fname}"))?, sorted, out)?;
            }
        }
    }
    Ok(())
}

struct Rd<'a> {
    b: &'a [u8],
    p: usize,
}
impl<'a> Rd<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        ensure!(self.p + n <= self.b.len(), "short");
        let r = &self.b[self.p..self.p + n];
        self.p += n;
        Ok(r)
    }
    fn u32(&mut self) -> Result<usize> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into()?) as usize)
    }
}

fn dec(t: &Ty, r: &mut Rd, sorted: bool) -> Result<Value> {
    Ok(match t {
        Ty::Uint(n) => {
            let b = r.take(*n as usize / 8)?;
            let mut w = [0u8; 16];
            w[16 - b.len()..].copy_from_slice(b);
            num_json(u128::from_be_bytes(w))
        }
        Ty::Int(n) => {
            let b = r.take(*n as usize / 8)?;
            let mut w = if b[0] & 0x80 != 0 { [0xffu8; 16] } else { [0u8; 16] };
            w[16 - b.len()..].copy_from_slice(b);
            num_json(i128::from_be_bytes(w))
        }
        Ty::Bool => match r.take(1)?[0] {
            0 => json!(false),
            1 => json!(true),
            _ => bail!("bool"),
        },
        Ty::Address => json!(hex::encode(r.take(20)?)),
        Ty::BytesN(n) => json!(hex::encode(r.take(*n)?)),
        Ty::Bytes(n) | Ty::Str(n) => {
            let len = r.u32()?;
            ensure!(len <= *n, "bound");
            let b = r.take(len)?;
            if matches!(t, Ty::Str(_)) { json!(String::from_utf8(b.to_vec())?) } else { json!(hex::encode(b)) }
        }
        Ty::Set(n, it) | Ty::List(n, it) => {
            let cnt = r.u32()?;
            ensure!(cnt <= *n, "bound");
            let mut out = vec![];
            let mut prev: Option<&[u8]> = None;
            for _ in 0..cnt {
                let p0 = r.p;
                out.push(dec(it, r, sorted)?);
                let raw = &r.b[p0..r.p];
                if sorted && matches!(t, Ty::Set(..)) {
                    ensure!(prev.is_none_or(|p| raw > p), "set not strictly ascending");
                }
                prev = Some(raw);
            }
            Value::Array(out)
        }
        Ty::Opt(it) => match r.take(1)?[0] {
            0 => Value::Null,
            1 => {
                let x = dec(it, r, sorted)?;
                ensure!(!is_zero(it, &x), "present-but-zero optional");
                x
            }
            _ => bail!("opt flag"),
        },
        Ty::Struct(name) => {
            let mut m = Map::new();
            for (fname, ft) in struct_fields(name)? {
                m.insert(fname.to_string(), dec(&parse_type(ft)?, r, sorted)?);
            }
            Value::Object(m)
        }
    })
}

type Fields = Vec<(String, Ty)>;
pub struct Schema {
    fam: BTreeMap<String, (Fields, Fields)>,
}

impl Schema {
    pub fn load(testdata: &Path) -> Result<Schema> {
        let j: Value = serde_json::from_str(&std::fs::read_to_string(testdata.join("state-families.json"))?)?;
        let mut fam = BTreeMap::new();
        for f in j.as_array().ok_or_else(|| anyhow!("families"))? {
            let part = |p: &str| -> Result<Fields> {
                f[p].as_array()
                    .ok_or_else(|| anyhow!("{p}"))?
                    .iter()
                    .map(|x| Ok((x[0].as_str().unwrap_or("").to_string(), parse_type(x[1].as_str().unwrap_or(""))?)))
                    .collect()
            };
            fam.insert(f["tag"].as_str().unwrap_or("").to_string(), (part("key")?, part("value")?));
        }
        Ok(Schema { fam })
    }
    fn get(&self, tag: &str) -> Result<&(Fields, Fields)> {
        self.fam.get(tag).ok_or_else(|| anyhow!("unknown family {tag}"))
    }
    pub fn encode_key(&self, tag: &str, d: &Value) -> Result<Vec<u8>> {
        let mut out = hex::decode(tag)?;
        for (n, t) in &self.get(tag)?.0 {
            enc(t, d.get(n).ok_or_else(|| anyhow!("missing key field {n}"))?, sorted(tag), &mut out)?;
        }
        Ok(out)
    }
    pub fn encode_value(&self, tag: &str, d: &Value) -> Result<Vec<u8>> {
        let mut out = hex::decode(tag)?;
        out.extend_from_slice(&[0, 1]);
        for (n, t) in &self.get(tag)?.1 {
            enc(t, d.get(n).ok_or_else(|| anyhow!("missing value field {n}"))?, sorted(tag), &mut out)?;
        }
        Ok(out)
    }
    pub fn decode_key(&self, tag: &str, b: &[u8]) -> Result<Value> {
        ensure!(b.len() >= 2 && hex::encode(&b[..2]) == tag, "tag");
        let mut r = Rd { b: &b[2..], p: 0 };
        let mut m = Map::new();
        for (n, t) in &self.get(tag)?.0 {
            m.insert(n.clone(), dec(t, &mut r, sorted(tag))?);
        }
        ensure!(r.p == r.b.len(), "trailing key bytes");
        Ok(Value::Object(m))
    }
    pub fn decode_value(&self, tag: &str, b: &[u8]) -> Result<Value> {
        let mut head = hex::decode(tag)?;
        head.extend_from_slice(&[0, 1]);
        ensure!(b.len() >= 4 && b[..4] == head[..], "value header");
        let mut r = Rd { b: &b[4..], p: 0 };
        let mut m = Map::new();
        for (n, t) in &self.get(tag)?.1 {
            m.insert(n.clone(), dec(t, &mut r, sorted(tag))?);
        }
        ensure!(r.p == r.b.len(), "trailing value bytes");
        Ok(Value::Object(m))
    }
}

/// Sets of the 0x0a00.. families keep insertion order; below that they are strictly ascending.
fn sorted(tag: &str) -> bool {
    u16::from_str_radix(tag, 16).is_ok_and(|t| t < 0x0a00)
}

const RECORD_OVERHEAD: usize = 64;
const RU_PER_BYTE: u64 = 50;
fn record_size(k: &[u8], v: &[u8]) -> usize {
    RECORD_OVERHEAD + k.len() + v.len()
}
fn ru_for_write(k: &[u8], new: &[u8], old: Option<&[u8]>) -> u64 {
    let o = old.map_or(0, |o| record_size(k, o));
    RU_PER_BYTE * record_size(k, new).saturating_sub(o) as u64
}

/// Invariants the writers guarantee (STATE-FAMILIES-A.md, STATE-FAMILIES-B.md); None when the record satisfies them.
fn invariant(tag: &str, k: &Value, v: &Value) -> Option<&'static str> {
    let g = |x: &Value, n: &str| x.get(n).cloned().unwrap_or(Value::Null);
    let u = |x: &Value, n: &str| x.get(n).and_then(|y| y.to_string().parse::<u128>().ok()).unwrap_or(0);
    let len = |x: &Value, n: &str| x.get(n).and_then(|y| y.as_array()).map_or(0, |a| a.len());
    match tag {
        "0101" => {
            if g(v, "handle").as_str().is_some_and(|s| s.len() > 15) {
                return Some("handle over 15 bytes");
            }
            if len(v, "mergedFrom") > 8 {
                return Some("mergedFrom over 8");
            }
        }
        "0105" => {
            if ![1, 2].contains(&u(v, "status")) {
                return Some("handle status not 1 (taken) or 2 (reserved)");
            }
            if g(k, "handle").as_str().is_some_and(|s| s.len() > 15) {
                return Some("handle over 15 bytes");
            }
        }
        "0109" => {
            let p = g(v, "pending");
            if !p.is_null() && ![1, 2].contains(&u(&p, "state")) {
                return Some("pending state not 1 or 2");
            }
        }
        "010b" if ![1, 2, 3, 4].contains(&u(v, "status")) => return Some("proposal status outside 1..4"),
        "0113" => {
            let s = u(v, "stage");
            if !(2..=8).contains(&s) || s == 6 {
                return Some("merge stage outside 2..8 or 6");
            }
        }
        "0201" if ![1, 2].contains(&u(v, "status")) => return Some("session key status not 1 or 2"),
        "0301" if ![1, 2, 4].contains(&u(v, "status")) => return Some("grant status not 1, 2 or 4"),
        "0701" | "0702" | "0703" | "0704" | "0706" | "0707" | "0708" | "0709" => {
            let m = ["matter"].iter().find_map(|n| k.get(*n)).or_else(|| v.get("scanMatter")).or_else(|| v.get("matter"));
            if let Some(m) = m {
                if ![1, 2].contains(&m.to_string().parse::<u128>().unwrap_or(0)) {
                    return Some("rating matter not 1 or 2");
                }
            }
        }
        "0907" => {
            for side in ["current", "next"] {
                let a = v.get(side).and_then(|x| x.as_array()).cloned().unwrap_or_default();
                if a.iter().any(|x| ![1, 2].contains(&u(x, "kind"))) {
                    return Some(if side == "current" { "current recipient kind not 1 or 2" } else { "next recipient kind not 1 or 2" });
                }
                if !a.is_empty() && a.iter().map(|x| u(x, "bps")).sum::<u128>() != 10000 {
                    return Some(if side == "current" { "current bps do not sum to 10000" } else { "next bps do not sum to 10000" });
                }
                if a.len() > 32 {
                    return Some(if side == "current" { "current over 32 recipients (Rules+0x1c8)" } else { "next over 32 recipients (Rules+0x1c8)" });
                }
            }
        }
        "0918" if u(v, "step") > 3 => return Some("incident step above 3"),
        "0919" if ![1, 2].contains(&u(v, "mode")) => return Some("delivery mode not 1 or 2"),
        "0c19" | "0c1b" => {
            if g(v, "bits").as_str().is_some_and(|s| s.len() / 2 > 4000) {
                return Some("bits over 4000");
            }
            if tag == "0c1b" && u(v, "safety") > 2 {
                return Some("safety > 2");
            }
        }
        "0c1a" if u(v, "bits") > 0x0f => return Some("justification bits over 4 bits"),
        "0c21" => {
            let keys = v.get("keys").and_then(|x| x.as_array()).cloned().unwrap_or_default();
            let set: std::collections::BTreeSet<String> = keys.iter().map(|x| g(x, "pubkey").to_string()).collect();
            if set.len() != keys.len() {
                return Some("duplicate key");
            }
        }
        _ => {}
    }
    None
}

fn inv_json(i: Option<&'static str>) -> Value {
    i.map_or(Value::Null, |s| json!(s))
}

fn obj(pairs: Vec<(&str, Value)>) -> Value {
    Value::Object(pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}

fn field<'a>(v: &'a Value, k: &str) -> Result<&'a Value> {
    v.get(k).ok_or_else(|| anyhow!("missing field {k}"))
}
fn sfield<'a>(v: &'a Value, k: &str) -> Result<&'a str> {
    field(v, k)?.as_str().ok_or_else(|| anyhow!("field {k} is not a string"))
}

/// Entry point: `kind` is the part after `fam.` / `famA.`; `strict` = famA (decode must re-encode byte for byte).
pub fn run(kind: &str, strict: bool, i: &Value, testdata: &Path) -> Result<Value> {
    let sch = Schema::load(testdata)?;
    match kind {
        "decode" => {
            let (k, v) = (hex::decode(sfield(i, "key")?)?, hex::decode(sfield(i, "value")?)?);
            ensure!(k.len() >= 2, "short key");
            let tag = hex::encode(&k[..2]);
            let (kd, vd) = (sch.decode_key(&tag, &k)?, sch.decode_value(&tag, &v)?);
            if strict {
                ensure!(sch.encode_key(&tag, &kd)? == k && sch.encode_value(&tag, &vd)? == v, "re-encode differs");
            }
            Ok(obj(vec![
                ("family", json!(tag)),
                ("key", kd.clone()),
                ("value", vd.clone()),
                ("invariant", inv_json(invariant(&tag, &kd, &vd))),
                ("size", json!(record_size(&k, &v))),
                ("ru_new", json!(ru_for_write(&k, &v, None))),
            ]))
        }
        "encode" => {
            let tag = sfield(i, "family")?;
            let (kd, vd) = (field(i, "key")?, field(i, "value")?);
            let (k, v) = (sch.encode_key(tag, kd)?, sch.encode_value(tag, vd)?);
            Ok(obj(vec![
                ("key", json!(hex::encode(&k))),
                ("value", json!(hex::encode(&v))),
                ("size", json!(record_size(&k, &v))),
                ("ru_new", json!(ru_for_write(&k, &v, None))),
                ("invariant", inv_json(invariant(tag, kd, vd))),
            ]))
        }
        "reject" => {
            let tag = sfield(i, "family")?;
            let r: Result<()> = (|| {
                if let Some(v) = i.get("value") {
                    sch.decode_value(tag, &hexv(v)?)?;
                }
                if let Some(k) = i.get("key") {
                    sch.decode_key(tag, &hexv(k)?)?;
                }
                if let Some(m) = i.get("model_value") {
                    sch.encode_value(tag, m)?;
                }
                Ok(())
            })();
            Ok(obj(vec![("error", json!(r.is_err()))]))
        }
        "ru" => {
            let tag = sfield(i, "family")?;
            let k = sch.encode_key(tag, field(i, "key")?)?;
            let new = sch.encode_value(tag, field(i, "new")?)?;
            let old = match i.get("old") {
                Some(o) if !o.is_null() => Some(sch.encode_value(tag, o)?),
                _ => None,
            };
            Ok(obj(vec![
                ("ru", json!(ru_for_write(&k, &new, old.as_deref()))),
                ("new_size", json!(record_size(&k, &new))),
                ("old_size", json!(old.as_ref().map_or(0, |o| record_size(&k, o)))),
            ]))
        }
        "ru_sum" => {
            let (mut tot, mut parts) = (0u64, vec![]);
            for w in field(i, "writes")?.as_array().ok_or_else(|| anyhow!("writes"))? {
                let r = run("ru", strict, w, testdata)?;
                let ru = r["ru"].as_u64().unwrap_or(0);
                tot += ru;
                parts.push(ru / RU_PER_BYTE);
            }
            Ok(obj(vec![("new_bytes", json!(parts)), ("new_bytes_total", json!(parts.iter().sum::<u64>())), ("ru", json!(tot))]))
        }
        "census" => {
            use sha2::{Digest, Sha256};
            let fam = sfield(i, "family")?;
            let name = Path::new(sfield(i, "file")?).file_name().ok_or_else(|| anyhow!("file"))?.to_owned();
            let txt = std::fs::read_to_string(testdata.join("state-full").join(name))?;
            let (mut n, mut h) = (0u64, Sha256::new());
            for l in txt.lines() {
                if l.starts_with('#') || !l.starts_with(fam) {
                    continue;
                }
                let mut it = l.split_whitespace();
                let (k, v) = (hex::decode(it.next().unwrap_or(""))?, hex::decode(it.next().ok_or_else(|| anyhow!("no value"))?)?);
                let tag = hex::encode(&k[..2]);
                let (kd, vd) = (sch.decode_key(&tag, &k)?, sch.decode_value(&tag, &v)?);
                ensure!(sch.encode_key(&tag, &kd)? == k && sch.encode_value(&tag, &vd)? == v, "record does not round-trip");
                n += 1;
                h.update(&k);
                h.update(&v);
            }
            Ok(obj(vec![("count", json!(n)), ("sha256", json!(hex::encode(h.finalize())))]))
        }
        "derived" => {
            use crate::hash::{k as keccak, t};
            match sfield(i, "name")? {
                "handle_key" => {
                    let h = sfield(i, "handle")?.as_bytes();
                    ensure!(h.len() < 16, "handle >= 16 bytes");
                    let mut key = vec![0x01, 0x05];
                    key.extend_from_slice(&(h.len() as u32).to_be_bytes());
                    key.extend_from_slice(h);
                    Ok(obj(vec![("key", json!(hex::encode(key)))]))
                }
                "auth_grant_seen_key" => {
                    let d = hexv(field(i, "digest")?)?;
                    let mut key = vec![0x03, 0x04];
                    key.extend_from_slice(&keccak(&[&t("6529.AuthGrant.v1"), &d]));
                    Ok(obj(vec![("key", json!(hex::encode(key)))]))
                }
                "fee_spend" => {
                    let now = uval(field(i, "now_ms")?)? / 86_400_000;
                    let amount = uval(field(i, "amount")?)?;
                    let track = i.get("track").and_then(|x| x.as_bool()).unwrap_or(true);
                    if amount == 0 || !track {
                        return Ok(obj(vec![("new", Value::Null)]));
                    }
                    let old = match i.get("old") {
                        Some(o) if !o.is_null() => Some((uval(&o[0])?, uval(&o[1])?)),
                        _ => None,
                    };
                    let spent = old.filter(|o| o.0 == now).map_or(0, |o| o.1);
                    match spent.checked_add(amount) {
                        Some(s) => Ok(obj(vec![("new", json!([num_json(now), num_json(s)]))])),
                        None => Ok(obj(vec![("error", json!(true))])),
                    }
                }
                "fee_spend_time_ok" => Ok(obj(vec![("ok", json!((uval(field(i, "now_ms")?)? >> 42) <= 0x14996))])),
                n => bail!("unknown famA.derived {n}"),
            }
        }
        k => bail!("unknown family kind {k}"),
    }
}
