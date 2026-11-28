//! Cutoff block (S4): the block B with ts(B) < M <= ts(B+1), B+1 finalized, M = day * 86400.
use super::json::{canon_dec_key, inv, uint64, Value};
use super::TdhError;
use ruint::aliases::U256;
use std::collections::BTreeMap;

/// `date` as eight digits YYYYMMDD to days since 1970-01-01.
pub fn cycle_day(date: &Value) -> Result<u64, TdhError> {
    let s = match date {
        Value::Str(s) if s.len() == 8 && s.bytes().all(|c| c.is_ascii_digit()) => s,
        _ => return inv("date is not eight digits YYYYMMDD"),
    };
    let (y, m, d): (i64, i64, i64) = (s[..4].parse().unwrap(), s[4..6].parse().unwrap(), s[6..].parse().unwrap());
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let dim = match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => if leap { 29 } else { 28 },
        _ => 0,
    };
    if y < 1 || d < 1 || d > dim {
        return inv(format!("{s} is not a calendar date"));
    }
    // days from civil (Howard Hinnant)
    let yy = if m <= 2 { y - 1 } else { y };
    let era = yy.div_euclid(400);
    let yoe = yy - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let n = era * 146097 + doe - 719468;
    if n < 0 {
        return inv(format!("{s} is before 1970-01-01"));
    }
    Ok(n as u64)
}

/// S4.2: ordered by block number the timestamps strictly increase.
pub fn check_header_order(h: &BTreeMap<U256, u64>) -> Result<(), TdhError> {
    let v: Vec<_> = h.iter().collect();
    for w in v.windows(2) {
        if w[1].1 <= w[0].1 {
            return inv("header timestamps do not strictly increase");
        }
    }
    Ok(())
}

pub fn read_headers(h: &Value, what: &str) -> Result<BTreeMap<U256, u64>, TdhError> {
    let m = match h.as_obj() {
        Some(m) => m,
        None => return inv(format!("{what} is not an object")),
    };
    let mut out = BTreeMap::new();
    for (k, v) in m {
        out.insert(canon_dec_key(k, what)?, uint64(v, &format!("{what} timestamp"))?);
    }
    Ok(out)
}

/// Returns (B, T = ts(B)).
pub fn cutoff(date: &Value, headers: &Value, finalized: &Value) -> Result<(U256, u64), TdhError> {
    let n = cycle_day(date)?;
    let hs = read_headers(headers, "headers")?;
    let fin = uint64(finalized, "finalized")?;
    check_header_order(&hs)?;
    let m = n as u128 * 86400;
    for (b, tb) in &hs {
        if *b == U256::from(u64::MAX) {
            continue;
        }
        let Some(b1) = b.checked_add(U256::from(1u8)) else { continue };
        let Some(t1) = hs.get(&b1) else { continue };
        if (*tb as u128) < m && m <= *t1 as u128 {
            if b1 > U256::from(fin) {
                return inv(format!("block b + 1 = {b1} is not finalized"));
            }
            return Ok((*b, *tb));
        }
    }
    inv("no header pair straddles the boundary")
}

/// Whole days (T - a) // day_s, floor division (may be negative).
pub fn whole_days(t: u64, a: u64, day_s: u64) -> i128 {
    (t as i128 - a as i128).div_euclid(day_s as i128)
}
