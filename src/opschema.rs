//! Schema-driven op decoder and EIP-712 hashing for every op (spec/op-fields.md, data/op-schema.json).
//! Wire: fixed ints big-endian, bytesN/address raw, bytes/string/set/list = u32 BE length (or count) then items,
//! opt = presence byte (0 absent, 1 then the value) [INF, spec section 1]. EIP-712: standard encodeType/hashStruct;
//! opt is transparent (absent hashes as a zero word) [BIN].
use crate::hash::*;
use crate::tx::{parse_tx, SignedTx};
use anyhow::{anyhow, bail, ensure, Result};
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::OnceLock;

pub const SCHEMA_JSON: &str = include_str!("../testdata/op-schema.json");
/// The official registry of v0.31.18 (`tools/official-harness/src/bin/schemadump.rs`): every op of rules 1..19, 137 rows. The 59 ops `SCHEMA_JSON` shares with it are identical (tests/official_cases.rs checks it); the ops it lacks are taken from here.
pub const SCHEMA_OFFICIAL_JSON: &str = include_str!("../data/op-schema-official.json");
/// Ops of `SCHEMA_JSON` that the official registry replaces: 0xA01 / 0xA02 were read from P40 \u00a710.2 / 10.3 (the draft form no rule accepted); the chain's is P61's.
pub const SCHEMA_OFFICIAL_REPLACES: [u16; 2] = [0xa01, 0xa02];

#[derive(Clone, Debug, PartialEq)]
pub enum Ty {
    Uint(u32),
    Int(u32),
    Bool,
    Address,
    BytesN(usize),
    Bytes(usize),
    Str(usize),
    Arr(usize, Box<Ty>),
    Opt(Box<Ty>),
    Struct(String),
}

#[derive(Clone, Debug, PartialEq)]
pub enum Val {
    Uint(u128),
    Int(i128),
    Bool(bool),
    Addr([u8; 20]),
    BytesN(Vec<u8>),
    Bytes(Vec<u8>),
    Str(String),
    Arr(Vec<Val>),
    Opt(Option<Box<Val>>),
    Struct(Vec<(String, Val)>),
}

pub type Fields = Vec<(String, Ty)>;

pub struct Schema {
    pub types: BTreeMap<String, Fields>,
    /// op id -> (primary name, body fields)
    pub ops: BTreeMap<u16, (String, Fields)>,
    /// (op id, version) -> (primary name, body fields) for version > 1
    pub variants: BTreeMap<(u16, u16), (String, Fields)>,
}

fn ty(v: &Value) -> Result<Ty> {
    let a = v.as_array().ok_or_else(|| anyhow!("bad type {v}"))?;
    let tag = a[0].as_str().ok_or_else(|| anyhow!("bad tag"))?;
    let n = |i: usize| a.get(i).and_then(|x| x.as_u64()).ok_or_else(|| anyhow!("bad type arg {v}"));
    Ok(match tag {
        "uint" => Ty::Uint(n(1)? as u32),
        "int" => Ty::Int(n(1)? as u32),
        "bool" => Ty::Bool,
        "address" => Ty::Address,
        "bytesN" => Ty::BytesN(n(1)? as usize),
        "bytes" => Ty::Bytes(n(1)? as usize),
        "string" => Ty::Str(n(1)? as usize),
        "set" | "list" => Ty::Arr(n(1)? as usize, Box::new(ty(&a[2])?)),
        "opt" => Ty::Opt(Box::new(ty(&a[1])?)),
        "struct" => Ty::Struct(a[1].as_str().ok_or_else(|| anyhow!("bad struct"))?.to_string()),
        t => bail!("unknown type tag {t}"),
    })
}
fn fields(v: &Value) -> Result<Fields> {
    if v.is_null() {
        return Ok(vec![]);
    }
    v.as_array().ok_or_else(|| anyhow!("fields"))?.iter().map(|f| Ok((f[0].as_str().ok_or_else(|| anyhow!("name"))?.to_string(), ty(&f[1])?))).collect()
}

impl Schema {
    pub fn parse(json: &str) -> Result<Schema> {
        let v: Value = serde_json::from_str(json)?;
        let mut types = BTreeMap::new();
        for (name, f) in v["types"].as_object().ok_or_else(|| anyhow!("types"))? {
            types.insert(name.clone(), fields(f)?);
        }
        types.insert("EIP712Domain".into(), vec![("name".into(), Ty::Str(64)), ("version".into(), Ty::Str(8)), ("salt".into(), Ty::BytesN(32))]);
        let mut ops = BTreeMap::new();
        for o in v["ops"].as_array().ok_or_else(|| anyhow!("ops"))? {
            let id = o["id"].as_u64().unwrap() as u16;
            // Validator-lifecycle ops (flag != 0) carry no EIP-712 primary type: not user txs.
            let Some(p) = o["primary"].as_str().map(str::to_string) else { continue };
            let f = fields(&o["fields"])?;
            types.insert(format!("{p}Body"), f.clone());
            ops.insert(id, (p, f));
        }
        let mut variants = BTreeMap::new();
        for o in v["variants"].as_array().into_iter().flatten() {
            let id = o["base"].as_u64().unwrap() as u16;
            let ver = o["version"].as_u64().unwrap() as u16;
            let p = o["primary"].as_str().unwrap().to_string();
            let f = fields(&o["fields"])?;
            types.insert(format!("{p}Body"), f.clone());
            variants.insert((id, ver), (p, f));
        }
        Ok(Schema { types, ops, variants })
    }
    /// Adds what `json` (the official registry) has and this schema lacks: the ops not yet known and those in `replace`, their variants and the structs they name.
    pub fn overlay(&mut self, json: &str, replace: &[u16]) -> Result<()> {
        let o = Schema::parse(json)?;
        for (id, (p, f)) in o.ops {
            if replace.contains(&id) || !self.ops.contains_key(&id) {
                self.types.insert(format!("{p}Body"), f.clone());
                self.ops.insert(id, (p, f));
            }
        }
        for (k, (p, f)) in o.variants {
            if !self.variants.contains_key(&k) {
                self.types.insert(format!("{p}Body"), f.clone());
                self.variants.insert(k, (p, f));
            }
        }
        for (n, f) in o.types {
            self.types.entry(n).or_insert(f);
        }
        Ok(())
    }
    /// (primary type name, body fields) for an op id and version.
    pub fn op(&self, id: u16, version: u16) -> Result<(&str, &Fields)> {
        let r = if version <= 1 { self.ops.get(&id) } else { self.variants.get(&(id, version)) };
        r.map(|(p, f)| (p.as_str(), f)).ok_or_else(|| anyhow!("unknown op 0x{id:04x} v{version}"))
    }
}

pub fn schema() -> &'static Schema {
    static S: OnceLock<Schema> = OnceLock::new();
    S.get_or_init(|| {
        let mut s = Schema::parse(SCHEMA_JSON).expect("bundled op schema");
        s.overlay(SCHEMA_OFFICIAL_JSON, &SCHEMA_OFFICIAL_REPLACES).expect("official op schema");
        // SERVING_GRANT (0x1009) is a variant body: `uint16 case`, then case 1 `ServingGrantPost` (the overlay's) or case 2 `ServingGrantOwn` (the same fields up to `postBefore`, then `postBeforeSeconds`;
        // official `schema::SERVING_GRANT_CASES`, `serving_grant_fields`). Each case is its own EIP-712 primary type.
        if let Some(post) = s.types.get("ServingGrantPostBody").cloned() {
            let mut own: Fields = post.into_iter().take_while(|(n, _)| n != "anchorEpoch").collect();
            own.push(("postBeforeSeconds".into(), Ty::Uint(64)));
            s.types.insert("ServingGrantOwnBody".into(), own);
        }
        s
    })
}

// ---------- wire decode ----------
struct R<'a> {
    b: &'a [u8],
    p: usize,
}
impl<'a> R<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        ensure!(n <= self.b.len() - self.p, "op body truncated at offset {}", self.p);
        let s = &self.b[self.p..self.p + n];
        self.p += n;
        Ok(s)
    }
    fn len(&mut self, max: usize) -> Result<usize> {
        let n = be(self.take(4)?) as usize;
        ensure!(n <= max, "length {n} exceeds bound {max}");
        Ok(n)
    }
}

fn dec(s: &Schema, t: &Ty, r: &mut R) -> Result<Val> {
    Ok(match t {
        Ty::Uint(b) => Val::Uint(be(r.take((*b / 8) as usize)?)),
        Ty::Int(b) => {
            let w = (*b / 8) as usize;
            let raw = be(r.take(w)?);
            let sh = 128 - *b;
            Val::Int(((raw << sh) as i128) >> sh)
        }
        Ty::Bool => match r.take(1)?[0] {
            0 => Val::Bool(false),
            1 => Val::Bool(true),
            x => bail!("bad bool {x}"),
        },
        Ty::Address => Val::Addr(r.take(20)?.try_into()?),
        Ty::BytesN(n) => Val::BytesN(r.take(*n)?.to_vec()),
        Ty::Bytes(m) => {
            let n = r.len(*m)?;
            Val::Bytes(r.take(n)?.to_vec())
        }
        Ty::Str(m) => {
            let n = r.len(*m)?;
            Val::Str(String::from_utf8(r.take(n)?.to_vec())?)
        }
        Ty::Arr(m, e) => {
            let n = r.len(*m)?;
            Val::Arr((0..n).map(|_| dec(s, e, r)).collect::<Result<_>>()?)
        }
        Ty::Opt(i) => match r.take(1)?[0] {
            0 => Val::Opt(None),
            1 => Val::Opt(Some(Box::new(dec(s, i, r)?))),
            x => bail!("bad presence byte {x}"),
        },
        Ty::Struct(n) => dec_struct(s, s.types.get(n).ok_or_else(|| anyhow!("unknown struct {n}"))?, r)?,
    })
}
fn dec_struct(s: &Schema, f: &Fields, r: &mut R) -> Result<Val> {
    Ok(Val::Struct(f.iter().map(|(n, t)| Ok((n.clone(), dec(s, t, r)?))).collect::<Result<_>>()?))
}

/// Decode one op body; returns the value and bytes consumed.
pub fn decode_body(s: &Schema, op: u16, version: u16, body: &[u8]) -> Result<(Val, usize)> {
    let (_, f) = s.op(op, version)?;
    let mut r = R { b: body, p: 0 };
    let v = dec_struct(s, f, &mut r)?;
    Ok((v, r.p))
}

// ---------- encode (inverse, used by tests and the round-trip check) ----------
pub fn encode(t: &Ty, v: &Val, s: &Schema, out: &mut Vec<u8>) -> Result<()> {
    let be_n = |x: u128, n: usize, out: &mut Vec<u8>| out.extend_from_slice(&x.to_be_bytes()[16 - n..]);
    match (t, v) {
        (Ty::Uint(b), Val::Uint(x)) => be_n(*x, (*b / 8) as usize, out),
        (Ty::Int(b), Val::Int(x)) => be_n(*x as u128, (*b / 8) as usize, out),
        (Ty::Bool, Val::Bool(x)) => out.push(*x as u8),
        (Ty::Address, Val::Addr(a)) => out.extend_from_slice(a),
        (Ty::BytesN(_), Val::BytesN(x)) => out.extend_from_slice(x),
        (Ty::Bytes(_), Val::Bytes(x)) => {
            out.extend_from_slice(&(x.len() as u32).to_be_bytes());
            out.extend_from_slice(x)
        }
        (Ty::Str(_), Val::Str(x)) => {
            out.extend_from_slice(&(x.len() as u32).to_be_bytes());
            out.extend_from_slice(x.as_bytes())
        }
        (Ty::Arr(_, e), Val::Arr(xs)) => {
            out.extend_from_slice(&(xs.len() as u32).to_be_bytes());
            for x in xs {
                encode(e, x, s, out)?
            }
        }
        (Ty::Opt(_), Val::Opt(None)) => out.push(0),
        (Ty::Opt(i), Val::Opt(Some(x))) => {
            out.push(1);
            encode(i, x, s, out)?
        }
        (Ty::Struct(n), Val::Struct(fs)) => {
            let f = s.types.get(n).ok_or_else(|| anyhow!("unknown struct {n}"))?;
            ensure!(f.len() == fs.len(), "field count mismatch in {n}");
            for ((_, ft), (_, fv)) in f.iter().zip(fs) {
                encode(ft, fv, s, out)?
            }
        }
        _ => bail!("value does not match type {t:?}"),
    }
    Ok(())
}

// ---------- EIP-712 ----------
fn sol(t: &Ty) -> String {
    match t {
        Ty::Uint(b) => format!("uint{b}"),
        Ty::Int(b) => format!("int{b}"),
        Ty::Bool => "bool".into(),
        Ty::Address => "address".into(),
        Ty::BytesN(n) => format!("bytes{n}"),
        Ty::Bytes(_) => "bytes".into(),
        Ty::Str(_) => "string".into(),
        Ty::Arr(_, e) => format!("{}[]", sol(e)),
        Ty::Opt(i) => sol(i),
        Ty::Struct(n) => n.clone(),
    }
}
fn structs_in(t: &Ty, out: &mut Vec<String>) {
    match t {
        Ty::Struct(n) => out.push(n.clone()),
        Ty::Arr(_, e) | Ty::Opt(e) => structs_in(e, out),
        _ => {}
    }
}

/// EIP-712 encodeType of `primary` (with TxHeader/body fields) plus its dependencies sorted by name.
pub fn encode_type(s: &Schema, primary: &str, types: &BTreeMap<String, Fields>) -> String {
    let mut deps = std::collections::BTreeSet::new();
    let mut stack = vec![primary.to_string()];
    while let Some(n) = stack.pop() {
        for (_, t) in &types[&n] {
            let mut v = vec![];
            structs_in(t, &mut v);
            for d in v {
                if d != primary && deps.insert(d.clone()) {
                    stack.push(d);
                }
            }
        }
    }
    let one = |n: &str| format!("{n}({})", types[n].iter().map(|(f, t)| format!("{} {f}", sol(t))).collect::<Vec<_>>().join(","));
    let _ = s;
    let mut out = one(primary);
    for d in deps {
        out += &one(&d);
    }
    out
}

fn word_int(x: i128) -> B32 {
    let mut w = if x < 0 { [0xffu8; 32] } else { [0u8; 32] };
    w[16..].copy_from_slice(&(x as u128).to_be_bytes());
    w
}
/// The zero value of a type (what an absent optional stands for in EIP-712).
fn zero_val(types: &BTreeMap<String, Fields>, t: &Ty) -> Val {
    match t {
        Ty::Uint(_) => Val::Uint(0),
        Ty::Int(_) => Val::Int(0),
        Ty::Bool => Val::Bool(false),
        Ty::Address => Val::Addr([0; 20]),
        Ty::BytesN(n) => Val::BytesN(vec![0; *n]),
        Ty::Bytes(_) => Val::Bytes(vec![]),
        Ty::Str(_) => Val::Str(String::new()),
        Ty::Arr(..) => Val::Arr(vec![]),
        Ty::Opt(_) => Val::Opt(None),
        Ty::Struct(n) => Val::Struct(types[n].iter().map(|(f, ft)| (f.clone(), zero_val(types, ft))).collect()),
    }
}
fn enc_val(types: &BTreeMap<String, Fields>, t: &Ty, v: &Val) -> Result<B32> {
    Ok(match (t, v) {
        (Ty::Uint(_), Val::Uint(x)) => u(*x),
        (Ty::Int(_), Val::Int(x)) => word_int(*x),
        (Ty::Bool, Val::Bool(x)) => u(*x as u8),
        (Ty::Address, Val::Addr(a)) => {
            let mut w = [0u8; 32];
            w[12..].copy_from_slice(a);
            w
        }
        (Ty::BytesN(n), Val::BytesN(x)) => {
            ensure!(x.len() == *n && *n <= 32, "bad bytesN");
            let mut w = [0u8; 32];
            w[..*n].copy_from_slice(x);
            w
        }
        (Ty::Bytes(_), Val::Bytes(x)) => k(&[x]),
        (Ty::Str(_), Val::Str(x)) => k(&[x.as_bytes()]),
        (Ty::Arr(_, e), Val::Arr(xs)) => {
            let ws = xs.iter().map(|x| enc_val(types, e, x)).collect::<Result<Vec<_>>>()?;
            let parts: Vec<&[u8]> = ws.iter().map(|w| &w[..]).collect();
            k(&parts)
        }
        // An absent optional hashes as the ZERO VALUE of its inner type, EIP-712 sees no `Option` (official chain-tx `Registry::enc_data`: `Opt(inner)` is
        // transparent and an absent value decodes to `zero(inner)`). For bytes32 and the integers that is 32 zero bytes; for a struct (DecisionConfig of
        // WAVE_POLICY_REPLACE) it is the hashStruct of the all-zero struct and for `bytes` the hash of the empty string.
        (Ty::Opt(i), Val::Opt(None)) => enc_val(types, i, &zero_val(types, i))?,
        (Ty::Opt(i), Val::Opt(Some(x))) => enc_val(types, i, x)?,
        (Ty::Struct(n), Val::Struct(_)) => hash_struct(types, n, v)?,
        _ => bail!("value does not match type {t:?}"),
    })
}
pub fn hash_struct(types: &BTreeMap<String, Fields>, name: &str, v: &Val) -> Result<B32> {
    let Val::Struct(fs) = v else { bail!("not a struct") };
    let f = &types[name];
    ensure!(f.len() == fs.len(), "field count mismatch in {name}");
    let mut ws: Vec<B32> = vec![];
    for ((_, t), (_, x)) in f.iter().zip(fs) {
        ws.push(enc_val(types, t, x)?);
    }
    let th = k(&[encode_type(schema(), name, types).as_bytes()]);
    let mut parts: Vec<&[u8]> = vec![&th];
    parts.extend(ws.iter().map(|w| &w[..]));
    Ok(k(&parts))
}

fn header_val(x: &SignedTx) -> Val {
    let e = &x.env;
    let z = [0u8; 32];
    let b = |v: [u8; 32]| Val::BytesN(v.to_vec());
    let up = |v: u128| Val::Uint(v);
    Val::Struct(
        [
            ("ruleVersion", up(e.rule_version as u128)),
            ("principal", b(e.principal)),
            ("keyType", up(e.key_type as u128)),
            ("keyId", b(e.key_id)),
            ("authRef", b(e.auth_ref.unwrap_or(z))),
            ("nonceLane", up(e.nonce_lane as u128)),
            ("nonce", up(e.nonce as u128)),
            ("notBefore", up(e.not_before as u128)),
            ("expiresAt", up(e.expires_at as u128)),
            ("ethRefNumber", up(e.eth_ref.map_or(0, |r| r.0) as u128)),
            ("ethRefHash", b(e.eth_ref.map_or(z, |r| r.1))),
            ("feeMode", up(e.fee_mode as u128)),
            ("sponsorRef", b(e.sponsor_ref.unwrap_or(z))),
            ("maxFee", up(e.max_fee)),
            ("maxWork", up(e.max_work as u128)),
            ("tipPerRU", up(e.tip_per_ru)),
        ]
        .into_iter()
        .map(|(n, v)| (n.to_string(), v))
        .collect(),
    )
}

pub struct Decoded {
    pub op_type: u16,
    pub op_version: u16,
    pub primary: String,
    pub body: Val,
    pub tx_id: B32,
}

/// Decode any SignedTx whose op is in the schema: body by schema, signature section must start exactly where
/// the body ends, txId from generic EIP-712.
pub fn decode_tx(tx: &[u8]) -> Result<Decoded> {
    let s = schema();
    let x = parse_tx(tx)?;
    if x.op_type == SERVING_GRANT && x.op_version == 1 {
        return decode_serving_grant(s, tx, &x);
    }
    let (prim, _) = s.op(x.op_type, x.op_version)?;
    let (body, used) = decode_body(s, x.op_type, x.op_version, &tx[x.body_start..])?;
    ensure!(x.body_start + used == x.sigs_start, "body ends at {} but signatures start at {}", x.body_start + used, x.sigs_start);
    let mut types = s.types.clone();
    types.insert(prim.to_string(), vec![("header".into(), Ty::Struct("TxHeader".into())), ("body".into(), Ty::Struct(format!("{prim}Body")))]);
    let top = Val::Struct(vec![("header".into(), header_val(&x)), ("body".into(), body.clone())]);
    let sh = hash_struct(&types, prim, &top)?;
    let dom = Val::Struct(vec![("name".into(), Val::Str("6529 Network".into())), ("version".into(), Val::Str("1".into())), ("salt".into(), Val::BytesN(NETWORK_ID.to_vec()))]);
    let dh = hash_struct(&types, "EIP712Domain", &dom)?;
    Ok(Decoded { op_type: x.op_type, op_version: x.op_version, primary: prim.to_string(), body, tx_id: k(&[b"\x19\x01", &dh, &sh]) })
}

/// SERVING_GRANT's op code: a variant body (`uint16 case`, then the case's struct); the decoded `body` is one struct whose first field is `case`, then the case's fields.
pub const SERVING_GRANT: u16 = 0x1009;

fn decode_serving_grant(s: &Schema, tx: &[u8], x: &SignedTx) -> Result<Decoded> {
    let body = &tx[x.body_start..];
    ensure!(body.len() >= 2, "SERVING_GRANT body truncated");
    let case = be(&body[..2]) as u16;
    let prim = match case { 1 => "ServingGrantPost", 2 => "ServingGrantOwn", c => bail!("SERVING_GRANT case {c} is not defined") };
    let bname = format!("{prim}Body");
    let f = s.types.get(&bname).ok_or_else(|| anyhow!("no type {bname}"))?;
    let mut r = R { b: &body[2..], p: 0 };
    let inner = dec_struct(s, f, &mut r)?;
    ensure!(x.body_start + 2 + r.p == x.sigs_start, "body ends at {} but signatures start at {}", x.body_start + 2 + r.p, x.sigs_start);
    let mut types = s.types.clone();
    types.insert(prim.to_string(), vec![("header".into(), Ty::Struct("TxHeader".into())), ("body".into(), Ty::Struct(bname))]);
    let top = Val::Struct(vec![("header".into(), header_val(x)), ("body".into(), inner.clone())]);
    let sh = hash_struct(&types, prim, &top)?;
    let dom = Val::Struct(vec![("name".into(), Val::Str("6529 Network".into())), ("version".into(), Val::Str("1".into())), ("salt".into(), Val::BytesN(NETWORK_ID.to_vec()))]);
    let dh = hash_struct(&types, "EIP712Domain", &dom)?;
    let Val::Struct(mut fields) = inner else { bail!("not a struct") };
    fields.insert(0, ("case".into(), Val::Uint(case as u128)));
    Ok(Decoded { op_type: x.op_type, op_version: x.op_version, primary: prim.to_string(), body: Val::Struct(fields), tx_id: k(&[b"\x19\x01", &dh, &sh]) })
}

/// Full EIP-712 type string of an op (the `typeHash` preimage).
pub fn type_string(op: u16, version: u16) -> Result<String> {
    let s = schema();
    let (prim, _) = s.op(op, version)?;
    let mut types = s.types.clone();
    types.insert(prim.to_string(), vec![("header".into(), Ty::Struct("TxHeader".into())), ("body".into(), Ty::Struct(format!("{prim}Body")))]);
    Ok(encode_type(s, prim, &types))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn schema_loads_and_has_all_ops() {
        let s = schema();
        assert_eq!(s.ops.len(), 137); // ours 61 plus the official overlay (docs/OFFICIAL-CASES.md)
        assert!(s.variants.contains_key(&(0x101, 2)));
    }
    #[test]
    fn transfer_type_string_matches_verified() {
        let ts = type_string(0x901, 1).unwrap();
        assert!(ts.starts_with("BalanceTransfer(TxHeader header,BalanceTransferBody body)BalanceTransferBody(bytes32 assetId,uint128 amount,uint8 recipientKind,bytes32 recipient,bytes32 memo)TxHeader("));
        // every op yields a type string
        for (&id, _) in &schema().ops {
            type_string(id, 1).unwrap();
        }
    }
    #[test]
    fn roundtrip_synthetic_every_op() {
        // Build a deterministic value for each op's body, encode, decode, compare.
        let s = schema();
        fn mk(s: &Schema, t: &Ty, seed: u8) -> Val {
            match t {
                Ty::Uint(b) => Val::Uint(((seed as u128) + 1) & (if *b >= 128 { u128::MAX } else { (1u128 << *b) - 1 })),
                Ty::Int(b) => Val::Int(-(seed as i128) - 1 + if *b < 8 { 0 } else { 0 }),
                Ty::Bool => Val::Bool(seed % 2 == 1),
                Ty::Address => Val::Addr([seed; 20]),
                Ty::BytesN(n) => Val::BytesN(vec![seed; *n]),
                Ty::Bytes(m) => Val::Bytes(vec![seed; (*m).min(3)]),
                Ty::Str(m) => Val::Str("a".repeat((*m).min(2))),
                Ty::Arr(m, e) => Val::Arr((0..(*m).min(2)).map(|i| mk(s, e, seed.wrapping_add(i as u8 + 1))).collect()),
                Ty::Opt(i) => if seed % 2 == 0 { Val::Opt(None) } else { Val::Opt(Some(Box::new(mk(s, i, seed)))) },
                Ty::Struct(n) => Val::Struct(s.types[n].iter().enumerate().map(|(i, (f, t))| (f.clone(), mk(s, t, seed.wrapping_add(i as u8)))).collect()),
            }
        }
        let mut count = 0;
        for (&id, (_, f)) in s.ops.iter().chain(s.variants.iter().map(|((i, _), v)| (i, v))) {
            let _ = id;
            let v = Val::Struct(f.iter().enumerate().map(|(i, (n, t))| (n.clone(), mk(s, t, i as u8 + 1))).collect());
            let mut out = vec![];
            for ((_, t), (_, x)) in f.iter().zip(match &v { Val::Struct(x) => x, _ => unreachable!() }) {
                encode(t, x, s, &mut out).unwrap();
            }
            let mut r = R { b: &out, p: 0 };
            let back = dec_struct(s, f, &mut r).unwrap();
            assert_eq!(r.p, out.len());
            assert_eq!(back, v);
            count += 1;
        }
        assert!(count >= 49, "{count}");
    }
    #[test]
    fn synthetic_identity_create_tx_decodes() {
        // Take a real transfer, swap its body for an IdentityCreate body, keep the signature section.
        let txt = std::fs::read_to_string("testdata/blocks-dump.txt").unwrap();
        let v: serde_json::Value = serde_json::from_str(txt.lines().next().unwrap()).unwrap();
        let body = crate::body::parse_body(&unhex(v["body"].as_str().unwrap()).unwrap()).unwrap();
        let tx = body.sections.into_iter().find(|s| s.0 == 6).unwrap().1.remove(0);
        let mut o = tx[..177].to_vec();
        o.extend_from_slice(&[0x01, 0x01, 0x00, 0x01]);
        o.push(1);
        o.extend_from_slice(&[7u8; 16]);
        o.extend_from_slice(&5u32.to_be_bytes());
        o.extend_from_slice(b"alice");
        o.extend_from_slice(&3u32.to_be_bytes());
        o.extend_from_slice(&[1, 2, 3]);
        o.extend_from_slice(&tx[263..]);
        let d = decode_tx(&o).unwrap();
        assert_eq!(d.primary, "IdentityCreate");
        let Val::Struct(f) = &d.body else { panic!() };
        assert_eq!(f[1], ("handle".to_string(), Val::Str("alice".into())));
        assert_ne!(d.tx_id, [0u8; 32]);
    }
    #[test]
    fn rejects_overlong() {
        // handle string<=15 given length 16
        let mut b = vec![0u8]; // legacyId absent
        b.extend_from_slice(&16u32.to_be_bytes());
        b.extend_from_slice(&[b'a'; 16]);
        assert!(decode_body(schema(), 0x101, 1, &b).is_err());
    }
    #[test]
    fn real_transfers_match_hand_written_tx_id() {
        let txt = std::fs::read_to_string("testdata/blocks-dump.txt").unwrap();
        let mut n = 0;
        for l in txt.lines() {
            let v: serde_json::Value = serde_json::from_str(l).unwrap();
            let body = crate::body::parse_body(&unhex(v["body"].as_str().unwrap()).unwrap()).unwrap();
            for s in body.sections.into_iter().filter(|s| s.0 == 6) {
                for tx in s.1 {
                    let d = decode_tx(&tx).unwrap();
                    assert_eq!(d.tx_id, crate::tx::tx_id(&tx).unwrap());
                    n += 1;
                }
            }
        }
        assert!(n >= 5, "only {n} transfers");
    }
}
