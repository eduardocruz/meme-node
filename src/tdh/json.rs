//! Strict JSON reader (TDH spec S3.2) and typed readers.
//!
//! Mirrors the reference `load_document`: UTF-8 without BOM, no lone surrogates, no duplicate
//! members, integers in canonical form only (no fraction or exponent), no NaN or Infinity.
//! `-0` is kept as a distinct marker (it is outside every integer type). Objects keep their member
//! order, because the order in which members are checked decides which refusal is reported first.
use super::TdhError;
use ruint::aliases::U256;

#[derive(Debug, Clone, PartialEq)]
pub struct Int {
    pub neg: bool,
    /// Canonical decimal digits (no leading zero except "0").
    pub digits: String,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    Int(Int),
    /// JSON `-0`.
    NegZero,
    Str(String),
    Arr(Vec<Value>),
    Obj(Vec<(String, Value)>),
}

impl Value {
    pub fn from_u256(x: U256) -> Value {
        Value::Int(Int { neg: false, digits: x.to_string() })
    }
    pub fn from_u128(x: u128) -> Value {
        Value::Int(Int { neg: false, digits: x.to_string() })
    }
    pub fn from_i128(x: i128) -> Value {
        Value::Int(Int { neg: x < 0, digits: x.unsigned_abs().to_string() })
    }
    pub fn obj(members: Vec<(&str, Value)>) -> Value {
        Value::Obj(members.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
    }
    pub fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Obj(m) => m.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Str(s) => Some(s),
            _ => None,
        }
    }
    pub fn as_arr(&self) -> Option<&[Value]> {
        match self {
            Value::Arr(a) => Some(a),
            _ => None,
        }
    }
    pub fn as_obj(&self) -> Option<&[(String, Value)]> {
        match self {
            Value::Obj(m) => Some(m),
            _ => None,
        }
    }
    /// Non-negative integer that fits 256 bits.
    pub fn as_u256(&self) -> Option<U256> {
        match self {
            Value::Int(Int { neg: false, digits }) => U256::from_str_radix(digits, 10).ok(),
            _ => None,
        }
    }
    /// Deep equality where object member order does not matter (Python dict equality).
    pub fn same(&self, other: &Value) -> bool {
        match (self, other) {
            (Value::Obj(a), Value::Obj(b)) => {
                a.len() == b.len() && a.iter().all(|(k, v)| b.iter().any(|(k2, v2)| k == k2 && v.same(v2)))
            }
            (Value::Arr(a), Value::Arr(b)) => a.len() == b.len() && a.iter().zip(b).all(|(x, y)| x.same(y)),
            _ => self == other,
        }
    }
}

fn noi<T>(m: &str) -> Result<T, TdhError> {
    Err(TdhError::NoInput(m.to_string()))
}

struct Parser<'a> {
    s: &'a str,
    i: usize,
    depth: usize,
}

const MAX_DEPTH: usize = 900;
const MAX_INT_DIGITS: usize = 4300;

impl<'a> Parser<'a> {
    fn b(&self) -> Option<u8> {
        self.s.as_bytes().get(self.i).copied()
    }
    fn ws(&mut self) {
        while matches!(self.b(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.i += 1;
        }
    }
    fn lit(&mut self, w: &str, v: Value) -> Result<Value, TdhError> {
        if self.s[self.i..].starts_with(w) {
            self.i += w.len();
            Ok(v)
        } else {
            noi("not JSON")
        }
    }
    fn value(&mut self) -> Result<Value, TdhError> {
        self.ws();
        match self.b() {
            Some(b'{') => self.object(),
            Some(b'[') => self.array(),
            Some(b'"') => Ok(Value::Str(self.string()?)),
            Some(b't') => self.lit("true", Value::Bool(true)),
            Some(b'f') => self.lit("false", Value::Bool(false)),
            Some(b'n') => self.lit("null", Value::Null),
            Some(b'-' | b'0'..=b'9') => self.number(),
            _ => noi("not JSON (or NaN/Infinity)"),
        }
    }
    fn number(&mut self) -> Result<Value, TdhError> {
        let neg = self.b() == Some(b'-');
        if neg {
            self.i += 1;
        }
        let start = self.i;
        match self.b() {
            Some(b'0') => self.i += 1,
            Some(b'1'..=b'9') => {
                while matches!(self.b(), Some(b'0'..=b'9')) {
                    self.i += 1;
                }
            }
            _ => return noi("not JSON"),
        }
        if matches!(self.b(), Some(b'.' | b'e' | b'E')) {
            return noi("non-integer number");
        }
        let digits = &self.s[start..self.i];
        if digits.len() > MAX_INT_DIGITS {
            return noi("integer too long");
        }
        if neg && digits == "0" {
            return Ok(Value::NegZero);
        }
        Ok(Value::Int(Int { neg, digits: digits.to_string() }))
    }
    fn hex4(&mut self) -> Result<u32, TdhError> {
        let h = self.s.get(self.i..self.i + 4).ok_or_else(|| TdhError::NoInput("bad escape".into()))?;
        if !h.bytes().all(|c| c.is_ascii_hexdigit()) {
            return noi("bad \\u escape");
        }
        self.i += 4;
        Ok(u32::from_str_radix(h, 16).unwrap())
    }
    fn string(&mut self) -> Result<String, TdhError> {
        self.i += 1; // opening quote
        let mut out = String::new();
        loop {
            let start = self.i;
            while let Some(c) = self.b() {
                if c == b'"' || c == b'\\' || c < 0x20 {
                    break;
                }
                self.i += 1;
            }
            out.push_str(&self.s[start..self.i]);
            match self.b() {
                Some(b'"') => {
                    self.i += 1;
                    return Ok(out);
                }
                Some(b'\\') => {
                    self.i += 1;
                    let c = self.b().ok_or_else(|| TdhError::NoInput("unterminated string".into()))?;
                    self.i += 1;
                    match c {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let u = self.hex4()?;
                            let ch = if (0xD800..0xDC00).contains(&u) {
                                if !self.s[self.i..].starts_with("\\u") {
                                    return noi("lone surrogate in a string");
                                }
                                self.i += 2;
                                let lo = self.hex4()?;
                                if !(0xDC00..0xE000).contains(&lo) {
                                    return noi("lone surrogate in a string");
                                }
                                0x10000 + ((u - 0xD800) << 10) + (lo - 0xDC00)
                            } else if (0xDC00..0xE000).contains(&u) {
                                return noi("lone surrogate in a string");
                            } else {
                                u
                            };
                            out.push(char::from_u32(ch).unwrap());
                        }
                        _ => return noi("bad escape"),
                    }
                }
                _ => return noi("unterminated or control character in string"),
            }
        }
    }
    fn array(&mut self) -> Result<Value, TdhError> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return noi("too deep");
        }
        self.i += 1;
        let mut v = Vec::new();
        self.ws();
        if self.b() == Some(b']') {
            self.i += 1;
        } else {
            loop {
                v.push(self.value()?);
                self.ws();
                match self.b() {
                    Some(b',') => self.i += 1,
                    Some(b']') => {
                        self.i += 1;
                        break;
                    }
                    _ => return noi("not JSON"),
                }
            }
        }
        self.depth -= 1;
        Ok(Value::Arr(v))
    }
    fn object(&mut self) -> Result<Value, TdhError> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return noi("too deep");
        }
        self.i += 1;
        let mut m: Vec<(String, Value)> = Vec::new();
        let mut seen = std::collections::HashSet::new();
        self.ws();
        if self.b() == Some(b'}') {
            self.i += 1;
        } else {
            loop {
                self.ws();
                if self.b() != Some(b'"') {
                    return noi("not JSON");
                }
                let k = self.string()?;
                self.ws();
                if self.b() != Some(b':') {
                    return noi("not JSON");
                }
                self.i += 1;
                let v = self.value()?;
                if !seen.insert(k.clone()) {
                    return noi("object names a member twice");
                }
                m.push((k, v));
                self.ws();
                match self.b() {
                    Some(b',') => self.i += 1,
                    Some(b'}') => {
                        self.i += 1;
                        break;
                    }
                    _ => return noi("not JSON"),
                }
            }
        }
        self.depth -= 1;
        Ok(Value::Obj(m))
    }
}

/// Parse an input document (S3.2). Every failure is `NoInput`.
pub fn load_document(raw: &[u8]) -> Result<Value, TdhError> {
    if raw.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return noi("byte order mark");
    }
    let text = std::str::from_utf8(raw).map_err(|e| TdhError::NoInput(format!("not UTF-8: {e}")))?;
    let mut p = Parser { s: text, i: 0, depth: 0 };
    let v = p.value()?;
    p.ws();
    if p.i != text.len() {
        return noi("extra data after the document");
    }
    Ok(v)
}

// ---------------------------------------------------------------- typed readers (all refuse as Invalid)

pub fn inv<T>(m: impl Into<String>) -> Result<T, TdhError> {
    Err(TdhError::Invalid(m.into()))
}

/// `uint(x, bits)`: a canonical non-negative JSON integer below 2^bits (bits <= 256).
pub fn uint(x: &Value, bits: u32, what: &str) -> Result<U256, TdhError> {
    let v = match x.as_u256() {
        Some(v) => v,
        None => return inv(format!("{what} is not a uint{bits}")),
    };
    if bits < 256 && v >= (U256::from(1u8) << bits as usize) {
        return inv(format!("{what} is not a uint{bits}"));
    }
    Ok(v)
}
pub fn uint64(x: &Value, what: &str) -> Result<u64, TdhError> {
    Ok(uint(x, 64, what)?.to::<u64>())
}
pub fn uint32(x: &Value, what: &str) -> Result<u32, TdhError> {
    Ok(uint(x, 32, what)?.to::<u32>())
}

/// A JSON object key naming an integer: canonical decimal, no sign, no leading zero.
pub fn canon_dec_key(k: &str, what: &str) -> Result<U256, TdhError> {
    let ok = k == "0" || (k.as_bytes().first().is_some_and(|c| (b'1'..=b'9').contains(c)) && k.bytes().all(|c| c.is_ascii_digit()));
    if !ok {
        return inv(format!("{what} key {k:?} is not a canonical decimal"));
    }
    match U256::from_str_radix(k, 10) {
        Ok(v) => Ok(v),
        Err(_) => inv(format!("{what} key {k:?} is beyond 256 bits")),
    }
}

fn hex_ok(s: &str, n: usize) -> bool {
    s.len() == 2 + n && s.starts_with("0x") && s[2..].bytes().all(|c| c.is_ascii_hexdigit())
}

pub fn addr(x: &Value, what: &str) -> Result<String, TdhError> {
    match x {
        Value::Str(s) if hex_ok(s, 40) => Ok(s.to_ascii_lowercase()),
        _ => inv(format!("{what} is not a 20-byte address")),
    }
}
pub fn b32(x: &Value, what: &str) -> Result<String, TdhError> {
    match x {
        Value::Str(s) if hex_ok(s, 64) => Ok(s.to_ascii_lowercase()),
        _ => inv(format!("{what} is not bytes32")),
    }
}
/// eth_getLogs hex quantity for a uint64 field.
pub fn hexq(x: &Value, what: &str) -> Result<u64, TdhError> {
    let s = match x {
        Value::Str(s) if s.len() > 2 && s.starts_with("0x") && s[2..].bytes().all(|c| c.is_ascii_hexdigit()) => s,
        _ => return inv(format!("{what} is not a hex quantity")),
    };
    let t = s[2..].trim_start_matches('0');
    if t.len() > 16 {
        return inv(format!("{what} is not a uint64"));
    }
    Ok(if t.is_empty() { 0 } else { u64::from_str_radix(t, 16).unwrap() })
}
pub fn hexbytes(x: &Value, what: &str) -> Result<Vec<u8>, TdhError> {
    match x {
        Value::Str(s) if s.starts_with("0x") && s.len() % 2 == 0 && s[2..].bytes().all(|c| c.is_ascii_hexdigit()) => {
            Ok(hex::decode(&s[2..]).unwrap())
        }
        _ => inv(format!("{what} is not hex bytes")),
    }
}
