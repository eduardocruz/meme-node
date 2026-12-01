//! Pure models behind the `walksteps.*`, `rule6w.*` and `scan.trace` conformance kinds: the settlement walk work meter
//! (STATE-TRANSITION V27, V32-V35, SETTLEMENT 17), the rule-6 system-budget chain (roster scan pace, import throttle),
//! and the 010d binding scan trace (V28, V29). References: spec tools/walk_steps.py, tools/rule6_walk.py, tools/scan_step.py.
//! Prices are table A of the 0.27.1 binary (unchanged under rule 6), see `settle.rs` for the ones the predictor uses.
use crate::scan;
use anyhow::{anyhow, bail, Result};
use serde_json::{json, Value};

type I = i128;

// ---- constants (price table A) --------------------------------------------------------------------------------------
const SYSTEM_WORK: I = 2_000_000;
const P_BASE: I = 18_500;
const P_ACCT: I = 14_800;
const P_UNIT: I = 22_700;
const P_RANGE: I = 5_700;
const P_PAY: I = 14_800;
const P_NOOP: I = 7_400;
const P_CLASS0: I = 29_600;
const P_CLASS1: I = 33_300;
const P_FOLD: I = 11_400; // walk_steps.py P_FOLD (key step of a no-unit key with class 0/1)
const SCAN_COST: I = 20_000;
const UNIT_COMPUTE: I = 1_000;
const WRITE_LIMIT: I = 8_188;
const P_FOLD0: I = P_CLASS0 + 2 * P_RANGE; // 41,000
const P_STEP: I = P_UNIT + P_RANGE; // 28,400
const P_STEP_MAX: I = P_ACCT + P_UNIT + P_RANGE + P_PAY; // 58,000
const REMOVAL_EXTRA: I = P_ACCT + P_NOOP;
const P_FIRST_CALL: I = 3_700;
const P_CLASS_OTHER: I = 33_300;
const P_DAY_PLAIN: I = 500;
const P_DAY_FLAGGED: I = 1_000;
const P_DAY_CREDIT: I = 3_700;
const P_MULTI: I = 1_500;
const VEST_FROM: I = 20_775;
const OFF_X: I = 2_200; // [INF] placeholder of the 43557 finish-path extra (rule6_walk.py OFF_X)
const WALK_END_BLOCK: I = 40_721;
const WALK_END_WORK: I = 1_745_300;

// ---- JSON helpers ---------------------------------------------------------------------------------------------------
fn iv(v: &Value) -> Result<I> {
    match v {
        Value::String(s) => Ok(s.parse()?),
        Value::Number(n) => Ok(n.to_string().parse()?),
        Value::Bool(b) => Ok(*b as I),
        _ => bail!("not a number: {v}"),
    }
}
fn gi(i: &Value, k: &str) -> Result<I> {
    iv(i.get(k).ok_or_else(|| anyhow!("missing field {k}"))?)
}
fn gi_or(i: &Value, k: &str, d: I) -> Result<I> {
    match i.get(k) {
        Some(v) if !v.is_null() => iv(v),
        _ => Ok(d),
    }
}
fn gb(i: &Value, k: &str, d: bool) -> bool {
    i.get(k).and_then(|v| v.as_bool()).unwrap_or(d)
}
fn arr<'a>(i: &'a Value, k: &str) -> Result<&'a Vec<Value>> {
    i.get(k).and_then(|v| v.as_array()).ok_or_else(|| anyhow!("missing array {k}"))
}
fn obj(pairs: Vec<(&str, Value)>) -> Value {
    Value::Object(pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}
fn truthy(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.to_string() != "0",
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::String(s)) => !s.is_empty(),
        Some(_) => true,
    }
}
fn rec3(v: Option<&Value>) -> Result<Option<(I, I, I)>> {
    if !truthy(v) {
        return Ok(None);
    }
    let a = v.and_then(|x| x.as_array()).ok_or_else(|| anyhow!("rec"))?;
    Ok(Some((iv(&a[0])?, iv(&a[1])?, iv(&a[2])?)))
}
fn rec_json(r: (I, I, I)) -> Value {
    json!([num(r.0), num(r.1), num(r.2)])
}
fn num(x: I) -> Value {
    serde_json::from_str(&x.to_string()).expect("digits")
}

// ---- walksteps.* (walk_steps.py) ------------------------------------------------------------------------------------
/// `chain_econ::daily::fold::key_unit` 0x103364a70: (class, dword).
fn key_unit(rec: Option<(I, I, I)>, day: I, walk_last: I, state: I) -> (I, I) {
    let esi = match rec { Some(r) if r.2 != 0 => r.2 + 1, _ => day };
    let edx = rec.map_or(0, |r| r.1);
    let edi = (edx + 1).max(esi);
    let (cls, ecx) = if edi <= walk_last && state != 2 && (esi > edx || state != 0) { (state, edi - 1) } else { (2, walk_last) };
    (cls, (esi <= ecx) as I)
}
fn key_step_cost(rec: Option<(I, I, I)>, pay: bool, day: I, walk_last: I) -> I {
    let (cls, dword) = key_unit(rec, day, walk_last, 0);
    let mut c = if dword != 0 { P_UNIT } else { 0 } + match cls { 0 => P_CLASS0, 1 => P_CLASS1, _ => 0 };
    if dword != 0 {
        c += P_RANGE + if pay { P_PAY } else { 0 };
    } else if cls != 2 {
        c += P_FOLD;
    }
    c
}
fn key0_step_cost(nstate: I, pay: bool) -> I {
    if nstate == 1 { P_NOOP } else { P_UNIT + P_RANGE + if pay { P_PAY } else { 0 } }
}
fn open_day(from_day: I, to_day: I, last: I) -> I {
    let v = (if to_day != 0 { to_day.max(last) } else { from_day }) + 1;
    v.min(0xffff_ffff)
}
fn enroll_update(rec: (I, I, I), d: I, od: I) -> Option<(I, I, I)> {
    let (a, b, c) = rec;
    let nb = b.max(d);
    let nc = if c >= d && d >= od { (d - 1).max(0) } else { c };
    if b >= d && nc == c { None } else { Some((a, nb, nc)) }
}

pub fn run_walksteps(kind: &str, i: &Value) -> Result<Value> {
    Ok(match kind {
        "walksteps.keyclass" => {
            let rec = rec3(i.get("rec"))?;
            let (day, wl) = (gi(i, "day")?, gi(i, "walk_last")?);
            let (cls, dw) = key_unit(rec, day, wl, gi_or(i, "state", 0)?);
            obj(vec![("cls", num(cls)), ("dword", num(dw)), ("cost", num(key_step_cost(rec, gb(i, "pay", false), day, wl)))])
        }
        "walksteps.block" => {
            let limit = gi_or(i, "limit", SYSTEM_WORK)?;
            let base = gi_or(i, "base", P_BASE)?;
            let start = arr(i, "start")?;
            let (sidx, sflag) = (iv(&start[0])?, iv(&start[1])?);
            let (mut w, mut n, mut before) = (base, 0i128, base);
            let mut cursor = Value::Null;
            'rows: for row in arr(i, "rows")? {
                let r = row.as_array().ok_or_else(|| anyhow!("row"))?;
                let idx = iv(&r[0])?;
                let mut st: Vec<I> = r[1].as_array().ok_or_else(|| anyhow!("keys"))?.iter().map(iv).collect::<Result<_>>()?;
                st.push(iv(&r[2])?);
                if sflag == 1 && idx == sidx {
                    st = st[st.len() - 1..].to_vec();
                }
                for (j, c) in st.iter().enumerate() {
                    if n > 0 && w >= limit {
                        cursor = json!([num(idx), if j == 0 { 0 } else { 1 }]);
                        break 'rows;
                    }
                    before = w;
                    w += (if j == 0 || st.len() == 1 { P_ACCT } else { 0 }) + c;
                    n += 1;
                }
            }
            obj(vec![("cursor", cursor), ("work", num(w)), ("steps", num(n)), ("before_last", num(before))])
        }
        "walksteps.enroll" => {
            let rec = rec3(i.get("rec"))?.ok_or_else(|| anyhow!("rec"))?;
            let r = enroll_update(rec, gi(i, "d")?, gi(i, "open_day")?);
            obj(vec![("put", json!(r.is_some())), ("rec", r.map_or(Value::Null, rec_json))])
        }
        "walksteps.enroll_full" => {
            let (d, od, today, n) = (gi(i, "d")?, gi(i, "open_day")?, gi(i, "today")?, gi_or(i, "n", 1)?);
            let into = d < today;
            match rec3(i.get("rec"))? {
                None => obj(vec![("new", json!(true)), ("rec", rec_json((n, d, (d - 1).max(0)))), ("put", json!(true)), ("into_range", json!(into))]),
                Some(rec) => {
                    let r = enroll_update(rec, d, od);
                    obj(vec![("new", json!(false)), ("rec", rec_json(r.unwrap_or(rec))), ("put", json!(r.is_some())), ("into_range", json!(into))])
                }
            }
        }
        "walksteps.openday" => obj(vec![("open_day", num(open_day(gi(i, "from_day")?, gi(i, "to_day")?, gi(i, "last")?)))]),
        "walksteps.share" => {
            let id: [u8; 32] = hex::decode(i["id"].as_str().unwrap_or(""))?.try_into().map_err(|_| anyhow!("id"))?;
            let rule = match i.get("R") {
                Some(r) if !r.is_null() => {
                    let piv: [u8; 32] = hex::decode(i["pivot"].as_str().unwrap_or(""))?.try_into().map_err(|_| anyhow!("pivot"))?;
                    Some((iv(r)? as u128, piv))
                }
                _ => None,
            };
            let (n, d, w) = (gi(i, "N")? as u128, gi(i, "D")? as u128, gi(i, "w")? as u128);
            let extra = rule.is_some_and(|(r, p)| {
                let rem = n * w % d;
                rem > r || (rem == r && id <= p)
            });
            obj(vec![("extra", json!(extra as u8)), ("share", num(crate::settle::share(rule, n, d, &id, w) as I))])
        }
        k => bail!("unknown walksteps kind {k}"),
    })
}

// ---- rule6w.* (rule6_walk.py) ---------------------------------------------------------------------------------------
fn scan_n(budget: I, remaining: I) -> I {
    if remaining == 0 { 0 } else { remaining.min((budget.div_euclid(SCAN_COST)).max(1)) }
}
fn import_units(left: I, costs: &[I], write_limit: I) -> I {
    let default: Vec<I>;
    let costs: &[I] = if costs.is_empty() {
        default = vec![0; (left.div_euclid(UNIT_COMPUTE)).max(1) as usize + 1];
        &default
    } else {
        costs
    };
    let (mut n, mut w) = (0, 0);
    for c in costs {
        if n > 0 && ((n + 1) * UNIT_COMPUTE > left || w + c > write_limit) {
            break;
        }
        n += 1;
        w += c;
    }
    n
}
fn window(n_scan: I, units: I, clean: I) -> (I, I) {
    let base = SYSTEM_WORK - n_scan * SCAN_COST - clean;
    (base - (units * UNIT_COMPUTE + 999) - 1, base - units * UNIT_COMPUTE)
}
fn scan_window(n_scan: I, clean: I) -> (I, I) {
    (SYSTEM_WORK - (n_scan + 1) * SCAN_COST - clean, SYSTEM_WORK - n_scan * SCAN_COST - clean)
}
fn run_days_work(d0: I, last: I, vest_from: I, listed: &[(I, bool)], credit_after: I) -> Result<I> {
    if d0 > last {
        bail!("run_days: d0 > last");
    }
    let mut ranges = vec![];
    if d0 < vest_from {
        ranges.push((d0, (vest_from - 1).min(last), false));
    }
    if vest_from.max(d0) <= last {
        ranges.push((vest_from.max(d0), last, true));
    }
    let list_end = d0 + listed.len() as I;
    let mut work = 0;
    for (frm, to, flag) in ranges {
        let p = if flag { P_DAY_FLAGGED } else { P_DAY_PLAIN };
        if flag {
            work += P_RANGE;
        }
        for (day, credit) in listed {
            if frm <= *day && *day <= to && *day > d0 {
                work += p;
                if *day > credit_after && *credit {
                    work += P_DAY_CREDIT;
                }
            }
        }
        let start = frm.max(list_end);
        if start <= to {
            let n = to - start + 1;
            if n > 1 {
                work += P_MULTI;
            } else if start > d0 {
                work += p;
            }
        }
    }
    Ok(work)
}

pub fn run_rule6w(kind: &str, i: &Value) -> Result<Value> {
    let costs = |i: &Value| -> Result<Vec<I>> { i.get("costs").and_then(|c| c.as_array()).map_or(Ok(vec![]), |a| a.iter().map(iv).collect()) };
    Ok(match kind {
        "rule6w.scan_n" => obj(vec![("n", num(scan_n(gi(i, "budget")?, gi(i, "remaining")?)))]),
        "rule6w.units" => obj(vec![("n", num(import_units(gi(i, "left")?, &costs(i)?, gi_or(i, "write_limit", WRITE_LIMIT)?)))]),
        "rule6w.chain" => {
            let (pre, rem, clean) = (gi(i, "work_pre")?, gi(i, "remaining")?, gi_or(i, "clean", 0)?);
            let budget = (SYSTEM_WORK - pre).max(0);
            let n = scan_n(budget, rem);
            let spent = n * SCAN_COST;
            let left = (SYSTEM_WORK - pre - spent - clean).max(0);
            obj(vec![("budget", num(budget)), ("n_scan", num(n)), ("scan_spent", num(spent)), ("left", num(left)), ("units", num(import_units(left, &costs(i)?, WRITE_LIMIT)))])
        }
        "rule6w.window" => {
            let (lo, hi) = window(gi(i, "n_scan")?, gi(i, "units")?, gi_or(i, "clean", 0)?);
            obj(vec![("lo", num(lo)), ("hi", num(hi))])
        }
        "rule6w.cursor910" => {
            let v = hex::decode(i["hex"].as_str().unwrap_or(""))?;
            if v.len() < 42 {
                bail!("0910 value too short");
            }
            let be = |a: usize, b: usize| v[a..b].iter().fold(0u64, |x, y| (x << 8) | *y as u64);
            let names = ["from_day", "to_day", "total", "n_a", "n_b", "n_c", "idx", "flag"];
            let mut pairs: Vec<(&str, Value)> = names.iter().enumerate().map(|(j, n)| (*n, json!(be(4 + 4 * j, 8 + 4 * j)))).collect();
            pairs.push(("u16", json!(be(36, 38))));
            pairs.push(("u32", json!(be(38, 42))));
            obj(pairs)
        }
        "rule6w.idle010d" => {
            let mut v = hex::decode("010d0001")?;
            v.extend([0u8; 4 + 1 + 8]);
            v.extend((gi(i, "day")? as u32).to_be_bytes());
            v.extend([0u8; 36 * 4]);
            obj(vec![("hex", json!(hex::encode(v)))])
        }
        "rule6w.top_up" => {
            let (count, mut next, mut left) = (gi(i, "count")?, gi(i, "next")?, gi(i, "left")?);
            if next >= count {
                next = 0;
            }
            left = (left + (count + 6).div_euclid(7)).min(count);
            let mut slot = Value::Null;
            if left != 0 {
                slot = num(next);
                next += 1;
                left -= 1;
            }
            obj(vec![("after", json!([num(count), num(next), num(left)])), ("slot", slot)])
        }
        "rule6w.resume" => {
            let mut st: Vec<Value> = arr(i, "keys")?.clone();
            st.push(i.get("k0").cloned().unwrap_or(Value::Null));
            let flag = gi(i, "flag")?;
            let steps = if flag == 0 {
                vec![]
            } else {
                let mut s = st.len() as I - flag;
                if s < 0 {
                    s = (s + st.len() as I).max(0);
                }
                st[(s as usize).min(st.len())..].to_vec()
            };
            obj(vec![("steps", Value::Array(steps))])
        }
        "rule6w.block_work" => {
            let (t, flag) = (gi(i, "T")?, gi(i, "flag")?);
            let (upay, unopay, fold, k0pay) = (gi(i, "upay")?, gi(i, "unopay")?, gi(i, "fold")?, gi(i, "k0pay")?);
            let retire = gi_or(i, "retire", 0)?;
            let n_k0 = t - (flag != 0) as I;
            let w = P_BASE + P_ACCT * t + P_STEP * n_k0 + P_PAY * k0pay + (P_STEP + P_PAY) * upay + P_STEP * unopay + P_FOLD0 * (fold + retire) + if gb(i, "removal", false) { REMOVAL_EXTRA } else { 0 };
            let over = w - SYSTEM_WORK;
            obj(vec![("work", num(w)), ("over", num(over)), ("stop_ok", json!((0..P_STEP_MAX).contains(&over)))])
        }
        "rule6w.finish" => {
            let n_scan = gi(i, "n_scan")?;
            let (lo, hi) = if truthy(i.get("units")) { window(n_scan, gi(i, "units")?, 0) } else { scan_window(n_scan, 0) };
            let walk = gi(i, "walk")?;
            obj(vec![("lo", num(lo)), ("hi", num(hi)), ("f_lo", num(lo - walk)), ("f_hi", num(hi - walk))])
        }
        "rule6w.finishx" => {
            let (lo, hi) = window(gi(i, "n_scan")?, gi(i, "units")?, 0);
            let w = gi(i, "walk")? + gi(i, "finish")?;
            let (a, b) = (lo - w, hi - w);
            obj(vec![("x_lo", num(a + 1)), ("x_hi", num(b)), ("placeholder_in_window", json!(a + 1 <= OFF_X && OFF_X <= b))])
        }
        "rule6w.account_work" => {
            let keys = arr(i, "keys")?;
            let mut w = if gb(i, "first", true) { P_ACCT } else { 0 };
            for p in keys {
                w += P_UNIT + P_RANGE + if truthy(Some(p)) { P_PAY } else { 0 };
            }
            w += P_UNIT + P_RANGE + if gb(i, "key0_pay", false) { P_PAY } else { 0 };
            obj(vec![("work", num(w))])
        }
        "rule6w.key0" => {
            let (state, day, rn) = (gi(i, "state")?, gi(i, "day")?, gb(i, "release_nonzero", false));
            if state == 1 {
                obj(vec![("cost", num(P_NOOP)), ("record", json!([0, 0, num(day - 1), 0, 0, 0])), ("release", json!(false)), ("put_0920", json!(false))])
            } else {
                obj(vec![("cost", num(P_STEP + if rn { P_PAY } else { 0 })), ("record", json!([0, 0, num(day), 0, rn as u8, 0])), ("release", json!(true)), ("put_0920", json!(true))])
            }
        }
        "rule6w.retires" => obj(vec![("retire", json!(gi(i, "state")? == 2 && !truthy(i.get("unit"))))]),
        "rule6w.span" => obj(vec![("days", num((gi(i, "day")? - gi(i, "c")?).max(0)))]),
        "rule6w.rundays" => {
            let mut listed = vec![];
            for x in i.get("listed").and_then(|l| l.as_array()).cloned().unwrap_or_default() {
                listed.push((iv(&x[0])?, truthy(x.get(1))));
            }
            let w = run_days_work(gi(i, "d0")?, gi(i, "last")?, gi_or(i, "vest_from", VEST_FROM)?, &listed, gi_or(i, "credit_after", 0)?)?;
            obj(vec![("work", num(w))])
        }
        "rule6w.offstep" => {
            let (c, day) = (gi(i, "c")?, gi(i, "day")?);
            let base = P_ACCT + if gb(i, "first_call", true) { P_FIRST_CALL } else { 0 };
            if c >= day {
                return Ok(obj(vec![("total", num(base)), ("run_days", json!(0)), ("span", json!(0))]));
            }
            let d0 = if c == 0 { day } else { c + 1 };
            if !gb(i, "receiver_self", true) {
                return Ok(obj(vec![("total", num(base + P_CLASS_OTHER)), ("run_days", json!(0)), ("span", num(day - d0 + 1))]));
            }
            let rd = run_days_work(d0, day, VEST_FROM, &[], 0)?;
            let pp = match i.get("pay").and_then(|p| p.as_str()) {
                None => 0,
                Some("direct") => P_PAY,
                Some("claim") => P_NOOP,
                Some(p) => bail!("pay {p}"),
            };
            obj(vec![("total", num(base + P_UNIT + rd + pp)), ("run_days", num(rd)), ("span", num(day - d0 + 1))])
        }
        "rule6w.renumber" => {
            let (count, ms) = (gi(i, "count")?, gi(i, "ms")?);
            let (n, tf, tl, c) = match rec3(i.get("old"))? {
                None => (count + 1, ms, 0, count + 1),
                Some((n, _tf, tl)) if n == 0 => (count + 1, ms, tl, count + 1),
                Some((n, _tf, tl)) => (n, ms, tl, count),
            };
            obj(vec![("number", num(n)), ("t_first", num(tf)), ("t_last", num(tl)), ("count", num(c))])
        }
        k => bail!("unknown rule6w kind {k}"),
    })
}

// ---- scan.trace (scan_step.py) --------------------------------------------------------------------------------------
pub fn run_scan_trace(i: &Value) -> Result<Value> {
    let b32 = |v: &Value| -> Result<[u8; 32]> { hex::decode(v.as_str().unwrap_or(""))?.try_into().map_err(|_| anyhow!("root is not 32 bytes")) };
    let f = i.get("fields").unwrap_or(i);
    let fday = gi(f, "day")?;
    let pr: [([u8; 32], u32); 4] = [
        (b32(&f["wallet_root"])?, gi(f, "wallet_count")? as u32),
        (b32(&f["x1"])?, gi(f, "n")? as u32),
        (b32(&f["x2"])?, gi(f, "m")? as u32),
        (b32(&f["x3"])?, gi(f, "p")? as u32),
    ];
    let (first, applied, last) = (gi(i, "first")?, gi(i, "applied")?, gi(i, "last")?);
    let identity_from = gi_or(i, "identity_from", 1 << 60)?;
    let ml: Vec<I> = i.get("members").and_then(|m| m.as_array()).map_or(Ok(vec![]), |a| a.iter().map(iv).collect())?;
    let walk_end: Option<I> = match i.get("walk_end_block") {
        Some(v) if v.is_null() => None,
        Some(v) => Some(iv(v)?),
        None => Some(WALK_END_BLOCK),
    };
    let walk_work = gi_or(i, "walk_work", WALK_END_WORK)?;
    let extra = gi_or(i, "extra", 0)?;
    let mut s = scan::BindingScan { day: 0, phase: 0, step: 0, done: (fday - 1) as u32, pairs: [([0; 32], 0); 4] };
    if let Some(st) = i.get("start").filter(|v| !v.is_null()) {
        s = scan::BindingScan { day: fday as u32, phase: iv(&st[0])? as u8, step: iv(&st[1])? as u64, done: (fday - 1) as u32, pairs: pr };
    }
    let mut out = vec![];
    for b in first..=last {
        let bud = match walk_end {
            None => 0,
            Some(e) if b < e => 0,
            Some(e) if b == e => (SYSTEM_WORK - walk_work - extra).max(0),
            Some(_) => SYSTEM_WORK,
        };
        let mut log = vec![];
        let (ns, spent, _) = scan::bs_call_log(s, applied as u32, bud as u64, |_| pr, |_, st| ml.get(st as usize).copied().unwrap_or(1) as u64, 1, &mut log);
        s = ns;
        let mut writes = vec![json!("010d")];
        if !log.is_empty() && b >= identity_from {
            writes.extend(["0101", "0102?", "0003", "0004", "0005"].map(|x| json!(x)));
        }
        out.push(obj(vec![
            ("block", num(b)),
            ("budget", num(bud)),
            ("phase", json!(s.phase)),
            ("step", json!(s.step)),
            ("items", Value::Array(log.iter().map(|(p, ix)| json!([p, ix])).collect())),
            ("spent", json!(spent)),
            ("scan_left", num((bud - spent as I).max(0))),
            ("writes", Value::Array(writes)),
            ("done", json!(s.done)),
            ("idle", json!(s.day == 0)),
        ]));
    }
    Ok(obj(vec![("trace", Value::Array(out))]))
}
