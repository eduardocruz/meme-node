//! Runs the 124 TDH v1.4 conformance vectors (same pass/refuse semantics as spec/check_tdh.py).
use meme_node::tdh::cutoff::{cutoff, whole_days};
use meme_node::tdh::compute::{compute, read_document};
use meme_node::tdh::events::{decode_raw_log, RawLog};
use meme_node::tdh::json::{addr, hexbytes, hexq, load_document, Value};
use meme_node::tdh::registry::{registry, registry_hash, rule_id};
use meme_node::tdh::values::{add_sets, base_tdh, final_tdh, rate};
use meme_node::tdh::TdhError;
use ruint::aliases::U256;
use std::collections::HashSet;

fn u(v: &Value) -> u128 {
    v.as_u256().expect("integer").to::<u128>()
}

/// Some(is_no_input) when the closure is refused.
fn refused<T>(r: Result<T, TdhError>) -> Option<bool> {
    r.err().map(|e| e.is_no_input())
}

fn sub(got: Option<&Value>, want: &Value) -> bool {
    match want {
        Value::Obj(m) => match got {
            Some(g @ Value::Obj(_)) => m.iter().all(|(k, v)| sub(g.get(k), v)),
            _ => false,
        },
        Value::Null => got.is_none_or(|g| *g == Value::Null),
        _ => got.is_some_and(|g| g.same(want)),
    }
}

fn check_expected(d: &Value, res: &Value, errs: &mut Vec<String>) {
    let e = d.get("expected").unwrap();
    if let Some(h) = e.get("H") {
        if !res.get("H").unwrap().same(h) {
            errs.push(format!("H {:?} != {:?}", res.get("H"), h));
        }
    }
    if let Some(m) = e.get("edition").and_then(|x| x.as_obj()) {
        for (k, v) in m {
            let key = U256::from_str_radix(k, 10).unwrap().to_string();
            if !sub(res.get("edition").unwrap().get(&key), v) {
                errs.push(format!("edition[{k}] != {v:?}"));
            }
        }
    }
    if let Some(m) = e.get("rates").and_then(|x| x.as_obj()) {
        for (k, v) in m {
            if !sub(res.get("rates").unwrap().get(k), v) {
                errs.push(format!("rate[{k}] {:?} != {v:?}", res.get("rates").unwrap().get(k)));
            }
        }
    }
    for section in ["identities", "wallets"] {
        if let Some(m) = e.get(section).and_then(|x| x.as_obj()) {
            let got = res.get(section).unwrap();
            for (k, v) in m {
                match got.get(k) {
                    None => errs.push(format!("{section}: missing {k}")),
                    Some(g) => {
                        if !sub(Some(g), v) {
                            errs.push(format!("{section}[{k}]: {g:?} != {v:?}"));
                        }
                    }
                }
            }
        }
    }
    if let Some(a) = e.get("absent").and_then(|x| x.as_arr()) {
        for x in a {
            let k = x.as_str().unwrap();
            if res.get("identities").unwrap().get(k).is_some() || res.get("wallets").unwrap().get(k).is_some() {
                errs.push(format!("absent {k} present"));
            }
        }
    }
    if let Some(m) = e.get("totals").and_then(|x| x.as_obj()) {
        for (k, v) in m {
            if !sub(res.get("totals").unwrap().get(k), v) {
                errs.push(format!("totals.{k} != {v:?}"));
            }
        }
    }
}

fn cluster_set(v: &[Value]) -> HashSet<Vec<String>> {
    v.iter()
        .map(|c| {
            let mut w: Vec<String> = c.as_arr().unwrap().iter().map(|x| x.as_str().unwrap().to_string()).collect();
            w.sort();
            w
        })
        .collect()
}

fn conv(l: &Value) -> Result<RawLog, TdhError> {
    Ok(RawLog {
        address: addr(l.get("address").unwrap(), "address")?,
        topics: l.get("topics").unwrap().as_arr().unwrap().iter().map(|x| x.as_str().unwrap().to_string()).collect(),
        data: hexbytes(l.get("data").unwrap(), "d")?,
        block_number: hexq(l.get("blockNumber").unwrap(), "b")?,
        transaction_index: hexq(l.get("transactionIndex").unwrap(), "t")?,
        log_index: hexq(l.get("logIndex").unwrap(), "l")?,
        transaction_hash: l.get("transactionHash").unwrap().as_str().unwrap().to_string(),
        removed: false,
    })
}

fn vector(name: &str, raw: &[u8]) -> Vec<String> {
    let d = match load_document(raw) {
        Ok(d) => d,
        Err(_) => {
            return if name.starts_with("nv") { vec![] } else { vec!["document refused but is a vector".into()] };
        }
    };
    let mut errs = Vec::new();
    if name.starts_with("nv") {
        return match refused(compute(&d)) {
            Some(true) => vec![],
            r => vec![format!("nv vector must be refused as no input, got {r:?}")],
        };
    }
    if let Some(inv) = d.get("expected_invalid") {
        let r = refused(compute(&d));
        let want_no_input = inv.as_str().unwrap().starts_with("no vector");
        match r {
            None => errs.push(format!("expected no result ({inv:?}) but computed")),
            Some(false) if want_no_input => errs.push("expected refusal as no-input".into()),
            _ => {}
        }
        return errs;
    }
    if let Some(rh) = d.get("registry_hashes") {
        for c in rh.as_arr().unwrap() {
            let reg = match registry(c.get("params")) {
                Ok(r) => r,
                Err(e) => {
                    errs.push(format!("registry refused: {e}"));
                    continue;
                }
            };
            let h = format!("0x{}", hex::encode(registry_hash(&reg)));
            if Some(h.as_str()) != c.get("hash").unwrap().as_str() {
                errs.push(format!("registry hash {h} != {:?}", c.get("hash")));
            }
        }
        if name.starts_with("28") {
            let rid = format!("0x{}", hex::encode(rule_id(&registry(None).unwrap(), "tdh-v1.4")));
            if rid != "0x772d61ed465c80ed3a801927d81183895e4d1f37b069bb9ceaef959a7418ab3f" {
                errs.push(format!("rule id {rid}"));
            }
        }
        return errs;
    }
    if let Some(a) = d.get("arithmetic") {
        for (k, v) in a.as_obj().unwrap() {
            for c in v.as_arr().unwrap() {
                match k.as_str() {
                    "rate_cents" => {
                        let min = if c.get("minimum_one").is_some_and(|x| *x == Value::Bool(true)) { Some(100) } else { None };
                        let got = rate(u(c.get("n").unwrap()), u(c.get("d").unwrap()), min);
                        if got != u(c.get("expected").unwrap()) {
                            errs.push(format!("rate {:?}/{:?}: {got}", c.get("n"), c.get("d")));
                        }
                    }
                    "base_tdh" => {
                        if base_tdh(u(c.get("rate_c").unwrap()), u(c.get("raw").unwrap())) != u(c.get("expected").unwrap()) {
                            errs.push(format!("base {c:?}"));
                        }
                    }
                    "final_tdh" => {
                        if final_tdh(u(c.get("base").unwrap()), u(c.get("beta_c").unwrap())) != u(c.get("expected").unwrap()) {
                            errs.push(format!("final {c:?}"));
                        }
                    }
                    "additional_sets_u" => {
                        if add_sets(u(c.get("sets").unwrap()), &registry(None).unwrap()) != u(c.get("expected").unwrap()) {
                            errs.push(format!("ADD {c:?}"));
                        }
                    }
                    _ => {
                        errs.push(format!("unchecked arithmetic section {k}"));
                        break;
                    }
                }
            }
        }
        return errs;
    }
    if d.get("cutoff").is_some() || d.get("cutoff_invalid").is_some() || d.get("days").is_some() {
        if let Some(c) = d.get("cutoff") {
            match cutoff(c.get("date").unwrap(), c.get("headers").unwrap(), c.get("finalized").unwrap()) {
                Ok((b, t)) => {
                    let e = c.get("expected").unwrap();
                    if Value::from_u256(b) != *e.get("block").unwrap() || Value::from_u128(t as u128) != *e.get("timestamp").unwrap() {
                        errs.push(format!("cutoff ({b}, {t})"));
                    }
                }
                Err(x) => errs.push(format!("cutoff refused: {x}")),
            }
        }
        for c in d.get("cutoff_invalid").and_then(|x| x.as_arr()).unwrap_or(&[]) {
            if cutoff(c.get("date").unwrap(), c.get("headers").unwrap(), c.get("finalized").unwrap()).is_ok() {
                errs.push(format!("cutoff should be refused: {:?}", c.get("reason")));
            }
        }
        for c in d.get("days").and_then(|x| x.as_arr()).unwrap_or(&[]) {
            let got = whole_days(u(c.get("T").unwrap()) as u64, u(c.get("acquired").unwrap()) as u64, 86400);
            if Value::from_i128(got) != *c.get("expected").unwrap() {
                errs.push(format!("days {c:?}"));
            }
        }
        return errs;
    }
    if let Some(logs) = d.get("logs") {
        let reg = registry(None).unwrap();
        let hdr = d.get("timestamps").unwrap();
        let (mut got_t, mut got_e) = (Vec::new(), Vec::new());
        for l in logs.as_arr().unwrap() {
            let log = conv(l).expect("well-formed log");
            let ts = hdr.get(&log.block_number.to_string()).expect("header").clone();
            match decode_raw_log(&log, &reg) {
                Err(e) => {
                    errs.push(format!("log refused: {e}"));
                }
                Ok(meme_node::tdh::events::Decoded::Transfers(v)) => {
                    for t in v {
                        got_t.push(Value::Arr(vec![
                            Value::from_u128(t.block as u128),
                            Value::from_u128(t.tx_index as u128),
                            Value::from_u128(t.log_index as u128),
                            Value::from_u128(t.batch_pos as u128),
                            ts.clone(),
                            Value::Str(t.tx.clone()),
                            Value::Str(t.contract.address(&reg).to_string()),
                            Value::from_u256(t.token),
                            Value::Str(t.from.clone()),
                            Value::Str(t.to.clone()),
                            Value::from_u256(t.amount),
                        ]));
                    }
                }
                Ok(meme_node::tdh::events::Decoded::Delegation(v)) => {
                    if v.use_case == reg.consolidation_use_case
                        && reg.consolidation_collections.contains(&v.collection_addr)
                        && v.from != v.to
                        && !reg.sinks.contains(&v.from)
                        && !reg.sinks.contains(&v.to)
                    {
                        got_e.push(Value::obj(vec![
                            ("block", Value::from_u128(v.block as u128)),
                            ("tx_index", Value::from_u128(v.tx_index as u128)),
                            ("log_index", Value::from_u128(v.log_index as u128)),
                            ("kind", Value::Str(if v.kind == meme_node::tdh::clusters::Kind::Register { "REGISTER" } else { "REVOKE" }.into())),
                            ("from", Value::Str(v.from.clone())),
                            ("to", Value::Str(v.to.clone())),
                        ]));
                    }
                }
                Ok(_) => {}
            }
        }
        if let Some(w) = d.get("expected_transfers") {
            if !Value::Arr(got_t.clone()).same(w) {
                errs.push(format!("decoded transfers differ: {got_t:?}"));
            }
        }
        if let Some(w) = d.get("expected_events") {
            if !Value::Arr(got_e.clone()).same(w) {
                errs.push(format!("decoded events differ: {got_e:?}"));
            }
        }
        for l in d.get("malformed_logs").and_then(|x| x.as_arr()).unwrap_or(&[]) {
            let r = conv(l).and_then(|log| decode_raw_log(&log, &reg));
            if r.is_ok() {
                errs.push(format!("malformed log accepted: {:?}", l.get("transactionHash")));
            }
        }
        return errs;
    }
    let e = d.get("expected");
    if let Some(cls) = e.and_then(|e| e.get("clusters")) {
        let res = match compute(&d) {
            Ok(r) => r,
            Err(x) => return vec![format!("refused: {x}")],
        };
        let mut allc: Vec<Vec<String>> = res.clusters.clone();
        allc.extend(res.singleton_pairs.iter().map(|s| vec![s.clone()]));
        let got: HashSet<Vec<String>> = allc.into_iter().map(|mut c| { c.sort(); c }).collect();
        if got != cluster_set(cls.as_arr().unwrap()) {
            errs.push(format!("clusters {got:?}"));
        }
        let mut want: Vec<String> = e.unwrap().get("unclustered").unwrap().as_arr().unwrap().iter().map(|x| x.as_str().unwrap().to_string()).collect();
        want.sort();
        if res.unclustered != want {
            errs.push(format!("unclustered {:?}", res.unclustered));
        }
        return errs;
    }
    if e.is_some() {
        let res = match compute(&d) {
            Ok(r) => r.to_value(),
            Err(x) => return vec![format!("refused: {x}")],
        };
        check_expected(&d, &res, &mut errs);
        return errs;
    }
    vec!["vector has no checkable section".into()]
}

#[test]
fn all_tdh_vectors() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/tdh-vectors");
    let mut files: Vec<_> = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().path()).filter(|p| p.extension().is_some_and(|x| x == "json")).collect();
    files.sort();
    assert_eq!(files.len(), 124);
    let _ = read_document;
    let (mut ok, mut bad) = (0, 0);
    for f in &files {
        let name = f.file_stem().unwrap().to_str().unwrap();
        let raw = std::fs::read(f).unwrap();
        let errs = std::panic::catch_unwind(|| vector(name, &raw)).unwrap_or_else(|_| vec!["crash (panic)".to_string()]);
        if errs.is_empty() {
            ok += 1;
        } else {
            bad += 1;
            println!("FAIL {name}");
            for e in errs.iter().take(6) {
                println!("      {e}");
            }
        }
    }
    println!("{ok} passed, {bad} failed");
    assert_eq!(bad, 0, "{bad} of 124 vectors failed");
}
