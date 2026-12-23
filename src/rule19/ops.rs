//! Rules 15..19: the ordered body field lists of the operations, with signer flags, base work (where known) and the EIP-712 type hashes.
//!
//! Data: `data/rule19-op-bodies.json` (spec V107, read from the public validator 0.31.18, commit bd0c606, as untrusted data). 213 (code, version) pairs, 127 of them
//! opened by rules 15..19, 227 type strings (the proposal ops 0x0108 v2 and 0x0109 v3 have one type per action: 13 + 4 variants).
//!
//! **Status of everything here: field list known, not verified.** Nothing is executed from this table: no handler, no result code, no ledger effect.
//! `execute` is not changed, a block of rule 12 or later still ends the run with the clean `unsupported` stop, and no `state_root_mismatch` is raised from this code.
//! The wire layout used by [`decode_tolerant`] is the one of `opschema` (fixed ints big-endian, u32 BE counts, a presence byte for optionals), which is verified for the
//! older ops only; for the new ops it is an assumption, so a decoded value is a reading aid, never a check.
use crate::hash::k;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::OnceLock;

pub const DATA_JSON: &str = include_str!("../../data/rule19-op-bodies.json");

/// The label shown for an op whose fields we know and nothing else.
pub const STATUS_KEY: &str = "fields_known";
pub const STATUS_TEXT: &str = "Field list known, not verified";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Field {
    pub name: String,
    /// The EIP-712 type as written in the type string (`uint128`, `PolicyMember[]`).
    pub ty: String,
    /// The canonical-encoding type (`optional<bytes32>`, `list<PolicyNode><=96`): the wire shape and the caps.
    pub ce: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signer {
    pub wallet_key_only: bool,
    pub principal_zero_allowed: bool,
    pub principal_zero_only: bool,
    pub in_grant_list: bool,
}

/// The type string of one body shape: the official docs give `encode_type`; for three channel ops the code's own string differs (`derived`), and the field list follows the code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Variant {
    pub primary: String,
    pub fields: Vec<Field>,
    pub encode_type: String,
    pub type_hash: [u8; 32],
    pub derived: Option<(String, [u8; 32])>,
}

impl Variant {
    /// The string that matches the field list: the code's own (`derivedEncodeType`) where the docs and the code disagree, else the documented one.
    pub fn effective_encode_type(&self) -> &str {
        self.derived.as_ref().map(|d| d.0.as_str()).unwrap_or(&self.encode_type)
    }
    pub fn effective_type_hash(&self) -> [u8; 32] {
        self.derived.as_ref().map(|d| d.1).unwrap_or(self.type_hash)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpBody {
    pub code: u16,
    pub version: u16,
    pub name: String,
    pub first_rule: u32,
    pub area: String,
    pub signer: Signer,
    /// Base work (RU) before the handler adds its reads; `None` for the pairs where the spec has no value yet (47 of the 127).
    pub base_ru: Option<u64>,
    pub base_source: Option<String>,
    /// Empty for a pair without a type string in the data (0x1009 v1).
    pub variants: Vec<Variant>,
    pub execution_family: Option<String>,
    pub wallet_rule_class: Option<String>,
}

pub fn type_hash(encode_type: &str) -> [u8; 32] {
    k(&[encode_type.as_bytes()])
}

pub fn hex32(h: &[u8; 32]) -> String {
    format!("0x{}", h.iter().map(|b| format!("{b:02x}")).collect::<String>())
}

fn parse_hash(s: &str) -> [u8; 32] {
    let s = s.trim_start_matches("0x");
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex hash");
    }
    out
}

fn fields_of(v: &Value) -> Vec<Field> {
    v.as_array()
        .map(|a| a.iter().map(|f| Field { name: f["name"].as_str().unwrap_or("").into(), ty: f["type"].as_str().unwrap_or("").into(), ce: f["ce"].as_str().unwrap_or("").into() }).collect())
        .unwrap_or_default()
}

fn variant_of(t: &Value, fields: &Value) -> Variant {
    Variant {
        primary: t["primary"].as_str().unwrap_or("").into(),
        fields: fields_of(fields),
        encode_type: t["encodeType"].as_str().unwrap_or("").into(),
        type_hash: parse_hash(t["typeHash"].as_str().unwrap_or("0x")),
        derived: t["derivedEncodeType"].as_str().map(|e| (e.to_string(), parse_hash(t["derivedTypeHash"].as_str().unwrap_or("0x")))),
    }
}

/// All 213 pairs, in file order.
pub fn ops() -> &'static [OpBody] {
    static R: OnceLock<Vec<OpBody>> = OnceLock::new();
    R.get_or_init(|| {
        let v: Value = serde_json::from_str(DATA_JSON).expect("bundled op bodies");
        v["ops"]
            .as_array()
            .expect("ops")
            .iter()
            .map(|o| {
                let mut variants = vec![];
                if o["type"].is_object() {
                    variants.push(variant_of(&o["type"], &o["body"]));
                }
                for x in o["variants"].as_array().into_iter().flatten() {
                    variants.push(variant_of(x, &x["bodyFields"]));
                }
                let s = &o["signer"];
                let b = |k: &str| s[k].as_bool().unwrap_or(false);
                OpBody {
                    code: u16::from_str_radix(o["code"].as_str().expect("code").trim_start_matches("0x"), 16).expect("hex code"),
                    version: o["version"].as_u64().expect("version") as u16,
                    name: o["name"].as_str().unwrap_or("").into(),
                    first_rule: o["firstRule"].as_u64().expect("firstRule") as u32,
                    area: o["area"].as_str().unwrap_or("").into(),
                    signer: Signer { wallet_key_only: b("walletKeyOnly"), principal_zero_allowed: b("principalZeroAllowed"), principal_zero_only: b("principalZeroOnly"), in_grant_list: b("inGrantList") },
                    base_ru: o["baseWork"]["ru"].as_u64(),
                    base_source: o["baseWork"]["source"].as_str().map(String::from),
                    variants,
                    execution_family: o["executionFamily"].as_str().map(String::from),
                    wallet_rule_class: o["walletRuleClass"].as_str().map(String::from),
                }
            })
            .collect()
    })
}

pub fn op(code: u16, version: u16) -> Option<&'static OpBody> {
    ops().iter().find(|o| o.code == code && o.version == version)
}

/// Every version of a code that has a type string (so a field list).
pub fn with_fields(code: u16) -> Vec<&'static OpBody> {
    ops().iter().filter(|o| o.code == code && !o.variants.is_empty()).collect()
}

/// Nested struct field lists, as `(name, ce)` pairs.
pub fn nested() -> &'static BTreeMap<String, Vec<(String, String)>> {
    static N: OnceLock<BTreeMap<String, Vec<(String, String)>>> = OnceLock::new();
    N.get_or_init(|| {
        let v: Value = serde_json::from_str(DATA_JSON).expect("bundled op bodies");
        v["nested"]
            .as_object()
            .expect("nested")
            .iter()
            .map(|(k, f)| (k.clone(), f.as_array().expect("fields").iter().map(|p| (p[0].as_str().unwrap_or("").to_string(), p[2].as_str().unwrap_or("").to_string())).collect()))
            .collect()
    })
}

/// What a block page says about an op code: its name, each version's field names, nothing about what it does.
/// `None` when no version of the code has a field list.
pub fn fields_json(code: u16) -> Option<Value> {
    let v = with_fields(code);
    let first = v.first()?;
    let versions: Vec<Value> = v
        .iter()
        .map(|o| {
            json!({
                "version": o.version, "first_rule": o.first_rule, "variants": o.variants.len(),
                "fields": o.variants[0].fields.iter().map(|f| f.name.clone()).collect::<Vec<_>>(),
                "type_hash": hex32(&o.variants[0].effective_type_hash()),
            })
        })
        .collect();
    Some(json!({"name": first.name, "area": first.area, "status": STATUS_KEY, "status_text": STATUS_TEXT, "versions": versions}))
}

// ---------- tolerant decoder ----------

#[derive(Clone, Debug, PartialEq)]
pub struct Decoded {
    /// The fields read before the first problem, in order.
    pub fields: Vec<(String, Value)>,
    pub consumed: usize,
    /// Why reading stopped early (a short, a too-long or an unknown part), if it did.
    pub stopped: Option<String>,
    /// Bytes left after the last field when every field was read.
    pub trailing: usize,
}

struct Rd<'a> {
    b: &'a [u8],
    p: usize,
}
impl<'a> Rd<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        if n > self.b.len() - self.p {
            return Err(format!("short: wanted {n} bytes at offset {}", self.p));
        }
        let s = &self.b[self.p..self.p + n];
        self.p += n;
        Ok(s)
    }
    fn be(&mut self, n: usize) -> Result<u128, String> {
        Ok(self.take(n)?.iter().fold(0u128, |a, b| (a << 8) | *b as u128))
    }
}

fn hex(b: &[u8]) -> String {
    format!("0x{}", b.iter().map(|x| format!("{x:02x}")).collect::<String>())
}

/// `list<T><=N` / `set<T><=N` -> (T, N).
fn split_coll(ce: &str) -> Option<(&str, usize)> {
    let rest = ce.strip_prefix("list<").or_else(|| ce.strip_prefix("set<"))?;
    let i = rest.rfind("><=")?;
    Some((&rest[..i], rest[i + 3..].parse().ok()?))
}

fn dec(ce: &str, r: &mut Rd, depth: u32) -> Result<Value, String> {
    if depth > 6 {
        return Err("nested too deep".into());
    }
    let cap = |s: &str| s.parse::<usize>().map_err(|_| format!("bad cap in {ce}"));
    if let Some(w) = ce.strip_prefix("uint").and_then(|x| x.parse::<usize>().ok()) {
        let v = r.be(w / 8)?;
        return Ok(if w >= 64 { json!(v.to_string()) } else { json!(v as u64) });
    }
    if let Some(w) = ce.strip_prefix("int").and_then(|x| x.parse::<usize>().ok()) {
        let raw = r.be(w / 8)?;
        let sh = 128 - w as u32;
        return Ok(json!((((raw << sh) as i128) >> sh).to_string()));
    }
    match ce {
        "bool" => return match r.take(1)?[0] { 0 => Ok(json!(false)), 1 => Ok(json!(true)), x => Err(format!("bad bool byte {x}")) },
        "address" => return Ok(json!(hex(r.take(20)?))),
        _ => {}
    }
    if let Some(n) = ce.strip_prefix("bytes").and_then(|x| x.parse::<usize>().ok()) {
        return Ok(json!(hex(r.take(n)?)));
    }
    if let Some(m) = ce.strip_prefix("bytes<=") {
        let n = r.be(4)? as usize;
        if n > cap(m)? {
            return Err(format!("length {n} over cap {m}"));
        }
        return Ok(json!(hex(r.take(n)?)));
    }
    if let Some(m) = ce.strip_prefix("string<=") {
        let n = r.be(4)? as usize;
        if n > cap(m)? {
            return Err(format!("length {n} over cap {m}"));
        }
        return Ok(json!(String::from_utf8_lossy(r.take(n)?)));
    }
    if let Some(inner) = ce.strip_prefix("optional<").and_then(|x| x.strip_suffix('>')) {
        return match r.take(1)?[0] {
            0 => Ok(Value::Null),
            1 => dec(inner, r, depth + 1),
            x => Err(format!("bad presence byte {x}")),
        };
    }
    if let Some((inner, max)) = split_coll(ce) {
        let n = r.be(4)? as usize;
        if n > max {
            return Err(format!("count {n} over cap {max}"));
        }
        let mut out = Vec::new();
        for _ in 0..n {
            out.push(dec(inner, r, depth + 1)?);
        }
        return Ok(Value::Array(out));
    }
    if let Some(fs) = nested().get(ce) {
        let mut m = serde_json::Map::new();
        for (n, c) in fs {
            m.insert(n.clone(), dec(c, r, depth + 1)?);
        }
        return Ok(Value::Object(m));
    }
    Err(format!("unknown type {ce}"))
}

/// Read a body against a field list without ever failing: it returns the fields read so far and says where and why it stopped.
/// It allocates at most what the bytes can hold (counts are bounded by the caps and each item takes at least one byte or fails).
pub fn decode_tolerant(fields: &[Field], body: &[u8]) -> Decoded {
    let mut r = Rd { b: body, p: 0 };
    let mut out = vec![];
    let mut stopped = None;
    for f in fields {
        let before = r.p;
        match dec(&f.ce, &mut r, 0) {
            Ok(v) => out.push((f.name.clone(), v)),
            Err(e) => {
                stopped = Some(format!("field {}: {e}", f.name));
                r.p = before;
                break;
            }
        }
    }
    let trailing = if stopped.is_none() { body.len() - r.p } else { 0 };
    Decoded { fields: out, consumed: r.p, stopped, trailing }
}

/// `decode_tolerant` for a pair, using the first variant (the one of single-type ops); `None` when the pair has no field list.
pub fn decode_op_tolerant(code: u16, version: u16, body: &[u8]) -> Option<Decoded> {
    let o = op(code, version)?;
    Some(decode_tolerant(&o.variants.first()?.fields, body))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_type_hash_of_the_data_matches_keccak_of_its_type_string() {
        let mut n = 0;
        for o in ops() {
            for v in &o.variants {
                assert_eq!(type_hash(&v.encode_type), v.type_hash, "0x{:04x} v{} {}: documented type string", o.code, o.version, v.primary);
                n += 1;
                if let Some((e, h)) = &v.derived {
                    assert_eq!(type_hash(e), *h, "0x{:04x} v{} {}: derived type string", o.code, o.version, v.primary);
                    n += 1;
                }
            }
        }
        // 213 pairs: 210 with a type (13 + 4 proposal variants count 17 for 2 pairs), 3 derived strings on top
        assert_eq!(n, 227 + 3);
    }

    #[test]
    fn the_127_pairs_of_rules_15_to_19_all_have_a_field_list_and_a_matching_hash() {
        let r: Vec<&OpBody> = ops().iter().filter(|o| (15..=19).contains(&o.first_rule)).collect();
        assert_eq!(r.len(), 127);
        let mut matched = 0;
        for o in &r {
            assert!(!o.variants.is_empty(), "0x{:04x} v{} has no type string", o.code, o.version);
            for v in &o.variants {
                assert_eq!(type_hash(v.effective_encode_type()), v.effective_type_hash());
                assert!(v.effective_encode_type().starts_with(&format!("{}(TxHeader header,{}Body body)", v.primary, v.primary)) || v.effective_encode_type().starts_with(&v.primary), "{}", v.primary);
                matched += 1;
            }
        }
        // 127 pairs, 17 proposal variants replace 2 pairs: 125 + 17 = 142 type strings
        assert_eq!(matched, 142);
        assert_eq!(ops().len(), 213);
        assert_eq!(ops().iter().filter(|o| o.first_rule == 19).count(), 90);
        // the registry (names, first rule) and the bodies agree
        for o in ops() {
            let reg = crate::tx_types::registry_op(o.code, o.version).unwrap_or_else(|| panic!("0x{:04x} v{} not in the registry", o.code, o.version));
            assert_eq!((reg.first_rule, reg.name.as_str()), (o.first_rule, o.name.as_str()));
        }
    }

    #[test]
    fn the_three_channel_ops_follow_the_code_not_the_docs() {
        for (c, docs, code) in [(0x1010u16, 10usize, 5usize), (0x1012, 1, 7), (0x1013, 6, 5)] {
            let o = op(c, 1).unwrap();
            let v = &o.variants[0];
            let (d, h) = v.derived.as_ref().expect("derived string");
            assert_ne!(d, &v.encode_type, "0x{c:04x}: docs and code disagree");
            assert_eq!(v.effective_encode_type(), d);
            assert_eq!(v.effective_type_hash(), *h);
            assert_ne!(v.type_hash, *h);
            assert_eq!(v.fields.len(), code, "0x{c:04x}: the field list is the code's");
            let _ = docs;
        }
        assert_eq!(op(0x1010, 1).unwrap().variants[0].fields.iter().map(|f| f.name.as_str()).collect::<Vec<_>>(), ["provider", "amount", "expiresAt", "keyType", "key"]);
    }

    #[test]
    fn signer_flags_base_work_and_missing_pieces() {
        let t = op(0x901, 1).unwrap();
        assert!(!t.signer.wallet_key_only && t.base_ru.is_none());
        assert_eq!(t.variants[0].fields.iter().map(|f| f.name.as_str()).collect::<Vec<_>>(), ["assetId", "amount", "recipientKind", "recipient", "memo"]);
        assert_eq!(t.variants[0].fields[4].ce, "optional<bytes32>");
        let a = op(0x908, 1).unwrap();
        assert_eq!(a.first_rule, 19);
        // base work is known for 80 of the 127 pairs of rules 15..19, not for 47
        let r: Vec<_> = ops().iter().filter(|o| (15..=19).contains(&o.first_rule)).collect();
        assert_eq!(r.iter().filter(|o| o.base_ru.is_some()).count(), 80);
        assert_eq!(r.iter().filter(|o| o.base_ru.is_none()).count(), 47);
        // proposals: one type per action
        assert_eq!(op(0x108, 2).unwrap().variants.len(), 13);
        assert_eq!(op(0x109, 3).unwrap().variants.len(), 4);
        // 0x1009 has no type string in the data
        assert!(op(0x1009, 1).unwrap().variants.is_empty() && fields_json(0x1009).is_none());
        assert!(op(0x108, 1).is_none());
    }

    #[test]
    fn the_tolerant_decoder_reads_what_it_can_and_never_panics() {
        // 0x901: assetId, amount, recipientKind, recipient, memo (optional)
        let mut b = vec![7u8; 32];
        b.extend_from_slice(&5u128.to_be_bytes());
        b.push(1);
        b.extend_from_slice(&[9u8; 32]);
        b.push(0);
        let d = decode_op_tolerant(0x901, 1, &b).unwrap();
        assert_eq!((d.stopped.clone(), d.trailing, d.consumed), (None, 0, b.len()));
        assert_eq!(d.fields[1], ("amount".to_string(), json!("5")));
        assert_eq!(d.fields[4].1, Value::Null);
        // truncated: the prefix survives and the stop is named
        let d = decode_op_tolerant(0x901, 1, &b[..60]).unwrap();
        assert_eq!(d.fields.len(), 3);
        assert!(d.stopped.unwrap().contains("field recipient:"));
        // extra bytes are reported, not an error
        let mut c = b.clone();
        c.extend_from_slice(&[1, 2, 3]);
        assert_eq!(decode_op_tolerant(0x901, 1, &c).unwrap().trailing, 3);
        // an absurd count is refused by its cap before anything is allocated
        let big = [0xffu8; 40];
        for o in ops() {
            for v in &o.variants {
                let _ = decode_tolerant(&v.fields, &big);
                let _ = decode_tolerant(&v.fields, &[]);
            }
        }
        assert!(decode_op_tolerant(0x1009, 1, &b).is_none());
    }

    #[test]
    fn the_block_page_json_names_fields_and_is_not_the_not_understood_status() {
        let v = fields_json(0x1504).unwrap();
        assert_eq!(v["status"], STATUS_KEY);
        assert_eq!(v["name"], "POOL_SWAP");
        assert!(!v["versions"][0]["fields"].as_array().unwrap().is_empty());
        assert!(fields_json(0x7777).is_none());
    }
}
