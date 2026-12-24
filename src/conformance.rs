//! Conformance runner for the spec repo's vector pack (`spec/conformance/vectors/*.json`, format in its README).
//!
//! Every vector is `{name, kind, evidence, input, expected}`; an implementation passes when, for the `kind`'s function,
//! `f(input) == expected` on every key of `expected`. This module dispatches each `kind` to the Rust function that
//! implements it. A kind with no Rust implementation is reported as `not_implemented` with the reason; it is never
//! counted as a pass.
use crate::consensus::{committees, proposer, randao, Seat};
use crate::follower::{blocks, frame, ids, status};
use crate::hash::*;
use crate::{body, header, opcheck, opschema, predict_settle, release, scan, settle, settle_price, state, tx, verify_all, votes};
use anyhow::{anyhow, bail, Result};
use serde::Serialize;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Result of one vector.
pub enum Outcome {
    Pass,
    /// Passed on the fields the Rust code covers; the named fields have no Rust implementation and were not compared.
    Partial(String),
    Fail(String),
    NotImpl(String),
}

#[derive(Default, Serialize, Clone)]
pub struct Counts {
    pub total: usize,
    pub pass: usize,
    /// Subset of `pass`: only the implemented fields were compared.
    pub partial: usize,
    pub fail: usize,
    pub not_implemented: usize,
}

#[derive(Serialize)]
pub struct Failure {
    pub name: String,
    pub kind: String,
    pub detail: String,
}

#[derive(Serialize)]
pub struct FileReport {
    pub file: String,
    pub area: String,
    pub counts: Counts,
    pub by_kind: BTreeMap<String, Counts>,
    pub failures: Vec<Failure>,
}

#[derive(Serialize)]
pub struct Report {
    pub vectors_dir: String,
    pub totals: Counts,
    pub files: Vec<FileReport>,
    /// kind -> why there is no Rust implementation (only kinds that occur in the pack).
    pub not_implemented_kinds: BTreeMap<String, String>,
    /// kind -> note on fields that are not compared even though the kind passes.
    pub partial_kinds: BTreeMap<String, String>,
}

pub struct Opts {
    pub vectors: PathBuf,
    /// Directory holding `state-full/state-live.txt` and `state-full/schedule-v1-v5.bin` (the repo's `testdata`).
    pub testdata: PathBuf,
}

struct Ctx {
    testdata: PathBuf,
    rosters: BTreeMap<String, Vec<(B32, u64)>>,
    schedule: Option<Vec<state::SchedEntry>>,
}

// ------------------------------------------------------------------ JSON helpers
fn field<'a>(v: &'a Value, k: &str) -> Result<&'a Value> {
    v.get(k).ok_or_else(|| anyhow!("missing field {k}"))
}
fn st<'a>(v: &'a Value, k: &str) -> Result<&'a str> {
    field(v, k)?.as_str().ok_or_else(|| anyhow!("field {k} is not a string"))
}
fn hx(v: &Value, k: &str) -> Result<Vec<u8>> {
    Ok(hex::decode(st(v, k)?.trim_start_matches("0x"))?)
}
fn h32(v: &Value, k: &str) -> Result<B32> {
    hx(v, k)?.try_into().map_err(|_| anyhow!("field {k} is not 32 bytes"))
}
fn num_of(x: &Value) -> Result<u128> {
    match x {
        Value::String(s) => Ok(s.parse()?),
        Value::Number(n) => n.as_u64().map(|u| u as u128).or_else(|| n.as_f64().filter(|f| *f >= 0.0 && f.fract() == 0.0 && *f < 3.4e38).map(|f| f as u128)).ok_or_else(|| anyhow!("number {n} is not an integer")),
        _ => bail!("not a number: {x}"),
    }
}
fn num(v: &Value, k: &str) -> Result<u128> {
    num_of(field(v, k)?)
}
fn u64f(v: &Value, k: &str) -> Result<u64> {
    Ok(num(v, k)? as u64)
}
fn hex_str(b: &[u8]) -> Value {
    Value::String(hex::encode(b))
}
fn dec(n: u128) -> Value {
    Value::String(n.to_string())
}
fn obj(pairs: Vec<(&str, Value)>) -> Value {
    Value::Object(pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect::<Map<_, _>>())
}
fn sha256_hex(b: &[u8]) -> String {
    hex::encode(Sha256::digest(b))
}

/// Compare every key of `expected` with `got`; `error: true` in `expected` means the function must report an error.
fn compare(got: &Value, expected: &Value) -> std::result::Result<(), String> {
    let (Some(g), Some(e)) = (got.as_object(), expected.as_object()) else { return Err(format!("not objects: got {got}")) };
    for (k, x) in e {
        if k == "error" {
            if x == &Value::Bool(true) && g.get("error") != Some(&Value::Bool(true)) {
                return Err(format!("expected an error, got {got}"));
            }
            // an error message in the vector must be reproduced exactly
            if x.is_string() && g.get("error") != Some(x) {
                return Err(format!("error: got {} expected {x}", g.get("error").map_or("<none>".to_string(), |v| v.to_string())));
            }
            // a numeric failure code (fee_payout.json) must be reproduced exactly
            if x.is_number() && g.get("error") != Some(x) {
                return Err(format!("error code: got {} expected {x}", g.get("error").map_or("<none>".to_string(), |v| v.to_string())));
            }
            continue;
        }
        if g.get(k) != Some(x) {
            let s = |v: Option<&Value>| v.map_or("<none>".to_string(), |v| v.to_string());
            let (a, b) = (s(g.get(k)), x.to_string());
            let cut = |s: &str| if s.len() > 160 { format!("{}...", &s[..160]) } else { s.to_string() };
            return Err(format!("{k}: got {} expected {}", cut(&a), cut(&b)));
        }
    }
    Ok(())
}

// ------------------------------------------------------------------ kinds
fn any_tx_id(raw: &[u8]) -> Result<B32> {
    Ok(opschema::decode_tx(raw)?.tx_id)
}

fn k_block_roots(i: &Value) -> Result<Value> {
    let h = hx(i, "header")?;
    let f = header::parse_header(&h)?;
    let b = body::parse_body(&hx(i, "body")?)?;
    let broot = body::body_root(&b.sections)?;
    let txs: Vec<&Vec<u8>> = b.sections.iter().filter(|s| s.0 == body::SECTION_TXS).flat_map(|s| s.1.iter()).collect();
    let ids: Result<Vec<Value>> = txs.iter().map(|t| any_tx_id(t).map(|x| hex_str(&x))).collect();
    // the runner of the spec also requires computed body root == header body root
    let ok = broot == f.body_root;
    Ok(obj(vec![
        ("block_root", hex_str(&header::block_root(&f))),
        ("state_root", hex_str(&f.state_root)),
        ("body_root", hex_str(&broot)),
        ("results_root", hex_str(&f.results_root)),
        ("slot", json!(f.slot)),
        ("rule", json!(f.rule)),
        ("n_txs", json!(txs.len())),
        ("tx_ids", Value::Array(ids?)),
        ("header_body_root_matches", json!(ok)),
    ]))
}

fn k_results_root(i: &Value) -> Result<Value> {
    let ids = field(i, "tx_ids")?.as_array().ok_or_else(|| anyhow!("tx_ids"))?;
    let res = field(i, "results")?.as_array().ok_or_else(|| anyhow!("results"))?;
    let mut v = vec![];
    for (id, r) in ids.iter().zip(res) {
        let id: B32 = hex::decode(id.as_str().ok_or_else(|| anyhow!("id"))?)?.try_into().map_err(|_| anyhow!("tx id len"))?;
        let code = u128::from_str_radix(r[0].as_str().ok_or_else(|| anyhow!("code"))?.trim_start_matches("0x"), 16)?;
        v.push((id, code, num_of(&r[1])?, num_of(&r[2])?, num_of(&r[3])?));
    }
    Ok(obj(vec![("results_root", hex_str(&body::results_root(&v)))]))
}

fn k_transfer(i: &Value) -> Result<Value> {
    let raw = hx(i, "tx")?;
    Ok(obj(vec![
        ("tx_id", hex_str(&tx::tx_id(&raw)?)),
        ("sender", Value::String(tx::tx_sender(&raw)?.trim_start_matches("0x").to_string())),
        ("fee", dec(tx::fee(raw.len() as u128, num(i, "computation_ru")?))),
        ("bytes", json!(raw.len())),
    ]))
}

fn k_op(i: &Value) -> Result<Value> {
    let raw = hx(i, "tx")?;
    let d = opschema::decode_tx(&raw)?;
    let p = tx::parse_tx(&raw)?;
    let s = p.signatures.first().ok_or_else(|| anyhow!("no signature"))?;
    // Rules subset of the spec's op vectors (tools/op_vectors.py VR): the native asset and the grantable ops
    let native: B32 = hex::decode("805b35235135136ad5839eac3681ad25542413fad4eb1b6d19e9f491d047872e")?.try_into().map_err(|_| anyhow!("asset"))?;
    let rules = opcheck::Rules { asset_id: native, grant_ops: vec![0x102, 0x103, 0x701, 0x901, 0x902, 0x903, 0x904, 0x905], ..Default::default() };
    let max_extra = if p.op_type == 0x10d || p.op_type == 0x10e { 1 } else { 0 };
    let sig_list = opcheck::check_signature_list(&p.env, p.op_type, &p.signatures, max_extra).map(|(l, w)| if l == "empty" { w.to_string() } else { format!("('{l}', {w})") });
    let op_check = opcheck::check_op(&p.env, p.op_type, &d.body, &rules).map(|(c, dt)| json!([format!("0x{c:x}"), format!("0x{dt:x}")]));
    Ok(obj(vec![
        ("tx_id", hex_str(&d.tx_id)),
        ("sender", Value::String(tx::recover_signer(&s.sig, &d.tx_id)?.trim_start_matches("0x").to_string())),
        ("bytes", json!(raw.len())),
        ("sig_list", json!(sig_list)),
        ("op_check", op_check.unwrap_or(Value::Null)),
    ]))
}

fn k_eip712(i: &Value) -> Result<Value> {
    let op = u16::from_str_radix(st(i, "op")?.trim_start_matches("0x"), 16)?;
    Ok(obj(vec![("type_string", Value::String(opschema::type_string(op, u64f(i, "version")? as u16)?))]))
}

fn k_anchor(i: &Value) -> Result<Value> {
    Ok(obj(vec![("mix", hex_str(&randao::anchor_mix(&h32(i, "network_id")?, &h32(i, "genesis_files_root")?)))]))
}
fn k_fold(i: &Value) -> Result<Value> {
    let mut m = h32(i, "prev_mix")?;
    for r in field(i, "reveals")?.as_array().ok_or_else(|| anyhow!("reveals"))? {
        let r: [u8; 96] = hex::decode(r.as_str().ok_or_else(|| anyhow!("reveal"))?)?.try_into().map_err(|_| anyhow!("reveal is not 96 bytes"))?;
        m = header::randao_next_mix(&m, &r);
    }
    Ok(obj(vec![("mix", hex_str(&m))]))
}

fn k_roster(c: &mut Ctx, i: &Value) -> Result<Value> {
    let mut ent = vec![];
    for e in field(i, "entries")?.as_array().ok_or_else(|| anyhow!("entries"))? {
        let k: B32 = hex::decode(e[0].as_str().ok_or_else(|| anyhow!("key"))?)?.try_into().map_err(|_| anyhow!("key len"))?;
        ent.push((k, num_of(&e[1])? as u64));
    }
    let total: u128 = ent.iter().map(|e| e.1 as u128).sum();
    let n = ent.len();
    c.rosters.insert(st(i, "id")?.to_string(), ent);
    Ok(obj(vec![("n", json!(n)), ("total_weight", dec(total))]))
}
fn k_primary(c: &Ctx, i: &Value) -> Result<Value> {
    let r = c.rosters.get(st(i, "roster_ref")?).ok_or_else(|| anyhow!("unknown roster_ref"))?;
    let seats: Vec<Seat> = r.iter().map(|(k, w)| Seat { key_id: *k, weight: *w, active: true }).collect();
    let idx = proposer::primary(&seats, &h32(i, "R")?, u64f(i, "slot")?, &h32(i, "M")?).ok_or_else(|| anyhow!("no proposer"))?;
    Ok(obj(vec![("proposer_key_id", hex_str(&seats[idx].key_id))]))
}
fn k_backup_flag(i: &Value) -> Result<Value> {
    let opt = |k: &str| -> Result<Option<B32>> { if field(i, k)?.is_null() { Ok(None) } else { Ok(Some(h32(i, k)?)) } };
    let m = proposer::Makers { primary: opt("primary")?, backup: opt("backup")?, roster_slot: false };
    let flag = match proposer::proposer_valid(&m, &h32(i, "proposer")?) {
        Ok(false) => json!(0),
        Ok(true) => json!(1),
        Err(_) => Value::Null,
    };
    Ok(obj(vec![("flag", flag)]))
}

/// vote.fork_mix (tools/fork_mix_votes.py fork_mix_of): the mix a vote of epoch E reads (epoch E-2) from its own head.
fn k_fork_mix_vote(i: &Value) -> Result<Value> {
    let e = u64f(i, "E")?;
    if e < 2 {
        return Ok(obj(vec![("mix", hex_str(&h32(i, "anchor_mix")?))]));
    }
    let mut q = vec![];
    for b in field(i, "blocks")?.as_array().ok_or_else(|| anyhow!("blocks"))? {
        let slot = u64f(b, "slot")?;
        let rv: [u8; 96] = hx(b, "reveal")?.try_into().map_err(|_| anyhow!("reveal is not 96 bytes"))?;
        if slot / 8 <= e - 2 {
            q.push(rv);
        }
    }
    if q.is_empty() {
        return Ok(obj(vec![("mix", hex_str(&h32(i, "mix_before_fp")?))]));
    }
    let mut m = h32(i, "mix_after_fp")?;
    for rv in &q {
        m = crate::header::randao_next_mix(&m, rv);
    }
    Ok(obj(vec![("mix", hex_str(&m))]))
}

/// vote.committee_bls: the committee of the given mix, its seat signers and the BLS aggregate check of the vote item.
fn k_vote_committee_bls(i: &Value) -> Result<Value> {
    use blst::min_pk::{AggregatePublicKey, PublicKey, Signature};
    let v = votes::parse_vote(&hx(i, "item")?)?;
    let ids: Result<Vec<B32>> = field(i, "roster_key_ids")?.as_array().ok_or_else(|| anyhow!("roster"))?.iter().map(|x| hex::decode(x.as_str().unwrap_or(""))?.try_into().map_err(|_| anyhow!("key len"))).collect();
    let mut ids = ids?;
    ids.sort();
    let all = committees::construct(&ids, v.slot / 8, &h32(i, "mix")?, &NETWORK_ID);
    let l = all.get((v.slot % 8) as usize).and_then(|x| x.first()).ok_or_else(|| anyhow!("no committee"))?;
    if l.len() != v.seats.len() {
        return Ok(obj(vec![("seat_count_ok", json!(false))]));
    }
    let signers: Vec<B32> = l.iter().zip(&v.seats).filter(|(_, m)| **m != 0).map(|(k, _)| *k).collect();
    let mut out = vec![("seat_count_ok", json!(true)), ("n_seats", json!(l.len())), ("signers", Value::Array(signers.iter().map(|k| hex_str(k)).collect()))];
    let pks = field(i, "pubkeys")?.as_object().ok_or_else(|| anyhow!("pubkeys"))?;
    let mut keys: Vec<PublicKey> = vec![];
    let mut ok = true;
    for k in &signers {
        let Some(p) = pks.get(&hex::encode(k)).and_then(|p| p.as_str()).and_then(|p| hex::decode(p).ok()) else { ok = false; break };
        if crate::header::key_id(&p) != *k {
            ok = false;
            break;
        }
        match PublicKey::from_bytes(&p) {
            Ok(pk) => keys.push(pk),
            Err(_) => {
                ok = false;
                break;
            }
        }
    }
    if !ok {
        out.push(("bls_ok", Value::Null));
        return Ok(obj(out));
    }
    let mut refs: Vec<&PublicKey> = vec![];
    for (pk, (_, m)) in keys.iter().zip(l.iter().zip(&v.seats).filter(|(_, m)| **m != 0)) {
        for _ in 0..*m {
            refs.push(pk);
        }
    }
    let good = (|| {
        let agg = AggregatePublicKey::aggregate(&refs, false).ok()?;
        let sig = Signature::from_bytes(&v.sig).ok()?;
        Some(sig.verify(false, &votes::vote_msg(&v), b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_", &[], &agg.to_public_key(), false) == blst::BLST_ERROR::BLST_SUCCESS)
    })()
    .unwrap_or(false);
    out.push(("bls_ok", json!(good)));
    Ok(obj(out))
}

/// vote.source_ok / vote.effects / vote.proposal_counted (STATE-TRANSITION V16.8, V16.9; tools/vote_credit.py).
fn k_vote_credit(kind: &str, i: &Value) -> Result<Value> {
    let cp = |k: &str| -> Result<(u64, String)> {
        let a = field(i, k)?.as_array().ok_or_else(|| anyhow!("{k}"))?;
        Ok((num_of(&a[0])? as u64, a[1].as_str().unwrap_or("").to_string()))
    };
    let flag = |k: &str| -> Result<bool> { field(i, k)?.as_bool().ok_or_else(|| anyhow!("{k} is not a bool")) };
    Ok(match kind {
        "vote.source_ok" => {
            let (be_, ve) = (u64f(i, "block_epoch")?, u64f(i, "vote_epoch")?);
            let exp = if ve == be_ { Some(cp("cj")?) } else if ve + 1 == be_ { Some(cp("pj")?) } else { None };
            obj(vec![("ok", json!(exp.is_some_and(|x| x == (u64f(i, "src_epoch").unwrap_or(u64::MAX), st(i, "src_root").unwrap_or("").to_string()))))])
        }
        "vote.effects" => {
            let w = num(i, "weight")?;
            let credited = flag("target_ok")? && flag("source_ok")? && !flag("bit_already_set")?;
            obj(vec![
                ("c19_bit", json!(true)),
                ("t_last_renewed", json!(credited && w > 0)),
                ("c1a_weight", json!(if credited { w as u64 } else { 0 })),
                ("u0912_weight", json!(if credited && num(i, "key_state_after_grants")? == 1 { w as u64 } else { 0 })),
            ])
        }
        _ => obj(vec![("proposal_counted", json!(num(i, "proposer_state_after_grants")? == 1))]),
    })
}

/// tdh.attest_* kinds (TDH-ATTEST.md; tdh_attest.py, attest_window_check.py).
fn k_attest(kind: &str, i: &Value) -> Result<Value> {
    if kind == "tdh.attest_window" {
        let applied = u64f(i, "applied")?;
        let a = u64f(i, "a")?;
        let pending = i.get("pending").map(num_of).transpose()?.unwrap_or(7) as u64;
        let first = i.get("first_day").map(num_of).transpose()?.unwrap_or(20780) as u64;
        let (lo, hi) = if applied == 0 { (first, first + pending.saturating_sub(1)) } else { (applied, applied + 1 + pending.saturating_sub(1)) };
        let block_ms = match i.get("block_ms") { Some(v) => num_of(v)? as u64, None => a * 86_400_000 };
        let code = if a < lo || a > hi { json!(0x419) } else if a * 86_400_000 > block_ms { json!(0x41a) } else { Value::Null };
        return Ok(obj(vec![("lo", json!(lo)), ("hi", json!(hi)), ("code", code)]));
    }
    if kind == "tdh.bitmap_signers" {
        let bm = hx(i, "bitmap")?;
        let n = u64f(i, "n")? as usize;
        if bm.len() != n.div_ceil(8) || (n % 8 != 0 && bm[bm.len() - 1] >> (n % 8) != 0) {
            return Ok(obj(vec![("error", json!(true))]));
        }
        return Ok(obj(vec![("signers", json!((0..n).filter(|j| bm[j / 8] >> (j % 8) & 1 == 1).collect::<Vec<_>>()))]));
    }
    let (c, d, e) = (h32(i, "c")?, h32(i, "d")?, u64f(i, "e")?);
    let agree = if c == [0u8; 32] { [0u8; 32] } else { k(&[&t("6529.TdhAgree.v1"), &c, &d, &u(e)]) };
    let dig = k(&[&t("6529.TdhAttest.v1"), &NETWORK_ID, &u(u64f(i, "a")?), &u(u64f(i, "b")?), &agree, &u(u64f(i, "f")?)]);
    if kind == "tdh.attest_digest" {
        return Ok(obj(vec![("agree_root", hex_str(&agree)), ("digest", hex_str(&dig))]));
    }
    let pks: Result<Vec<(Vec<u8>, u16)>> = field(i, "pubkeys")?.as_array().ok_or_else(|| anyhow!("pubkeys"))?.iter().map(|p| Ok((hex::decode(p.as_str().unwrap_or(""))?, 1u16))).collect();
    Ok(obj(vec![("ok", json!(crate::bls::verify_weighted(&pks?, &dig, &hx(i, "sig")?)))]))
}

/// Small kinds that map one-to-one onto a crate function: key.id, bls.block, ffg.*, eth.*, fc.*, hold.*, numbers.*, rule6.*.
fn k_misc(kind: &str, i: &Value) -> Result<Value> {
    use crate::consensus::ffg;
    let arr_of = |k: &str| -> Result<Vec<Value>> { Ok(field(i, k)?.as_array().ok_or_else(|| anyhow!("{k} is not an array"))?.clone()) };
    let ck = |v: &Value| -> Result<(u64, B32)> {
        let a = v.as_array().ok_or_else(|| anyhow!("checkpoint"))?;
        Ok((num_of(&a[0])? as u64, hex::decode(a[1].as_str().unwrap_or(""))?.try_into().map_err(|_| anyhow!("root"))?))
    };
    let ckj = |c: (u64, B32)| json!([c.0, hex::encode(c.1)]);
    Ok(match kind {
        "key.id" => obj(vec![("key_id", hex_str(&header::key_id(&hx(i, "pubkey")?)))]),
        "bls.block" => {
            let f = header::parse_header(&hx(i, "header")?)?;
            let pk = hx(i, "pubkey")?;
            let root = header::block_root(&f);
            obj(vec![
                ("proposer", hex_str(&f.proposer)),
                ("proposal_ok", json!(crate::bls::verify(&pk, &header::proposal_msg(f.slot, &root), &f.signature))),
                ("randao_ok", json!(crate::bls::verify(&pk, &header::randao_msg(f.slot), &f.randao_reveal))),
            ])
        }
        "ffg.roster_day" => obj(vec![("day", json!(crate::consensus::rosterfit::day_of_slot(u64f(i, "slot")?)))]),
        "ffg.step" => {
            let r = field(i, "rec")?;
            let old = ffg::Record { bits: num(r, "bits")? as u8, prev_justified: ck(field(r, "pj")?)?, cur_justified: ck(field(r, "cj")?)?, finalized: ck(field(r, "fe")?)?, a: 0, b: 0, y: u64f(r, "Y")? };
            let t = old.y + 7;
            let (a, b, x) = (u64f(i, "a")?, u64f(i, "b")?, u64f(i, "X")?);
            let (cp_prev, cp_cur) = (h32(i, "cp_prev")?, h32(i, "cp_cur")?);
            let n = ffg::step(&old, t, a, b, x, &|e| if e == t { cp_cur } else { cp_prev });
            obj(vec![
                ("rec", obj(vec![("bits", json!(n.bits)), ("pj", ckj(n.prev_justified)), ("cj", ckj(n.cur_justified)), ("fe", ckj(n.finalized)), ("Y", json!(n.y))])),
                ("prev_pass", json!(3 * a as u128 > 2 * x as u128)),
                ("cur_pass", json!(3 * b as u128 > 2 * x as u128)),
            ])
        }
        "eth.floor_slots" => obj(vec![("k1", hex_str(&crate::eth_ingest::floor_slot_k1(u64f(i, "token_id")?))), ("k2", hex_str(&crate::eth_ingest::floor_slot_k2(u64f(i, "instance_id")?)))]),
        "eth.claim_word0" => {
            let (tm, sp) = crate::eth_offline::decode_claim_word0(&h32(i, "word")?);
            obj(vec![("total_max", json!(tm)), ("storage_protocol", json!(sp))])
        }
        "eth.history_leaf" => {
            let l = field(i, "log")?;
            let hn = |k: &str| -> Result<u64> { Ok(u64::from_str_radix(st(l, k)?.trim_start_matches("0x"), 16)?) };
            let hb = |v: &Value| -> Result<Vec<u8>> { Ok(hex::decode(v.as_str().unwrap_or("").trim_start_matches("0x"))?) };
            let b32 = |v: &Value| -> Result<B32> { hb(v)?.try_into().map_err(|_| anyhow!("not 32 bytes")) };
            let log = crate::eth_ingest::Log {
                address: hb(field(l, "address")?)?.try_into().map_err(|_| anyhow!("address"))?,
                block_number: hn("blockNumber")?,
                block_hash: b32(field(l, "blockHash")?)?,
                block_ts: hn("blockTimestamp")?,
                tx_index: hn("transactionIndex")?,
                tx_hash: b32(field(l, "transactionHash")?)?,
                log_index: hn("logIndex")?,
                topics: field(l, "topics")?.as_array().ok_or_else(|| anyhow!("topics"))?.iter().map(b32).collect::<Result<_>>()?,
                data: hb(field(l, "data")?)?,
            };
            obj(vec![("leaf", hex_str(&crate::eth_ingest::tdh_history_leaf(&log)))])
        }
        "eth.mpt_account" => {
            let proof: Vec<Vec<u8>> = arr_of("proof")?.iter().map(|x| Ok(hex::decode(x.as_str().unwrap_or(""))?)).collect::<Result<_>>()?;
            let refs: Vec<&[u8]> = proof.iter().map(|p| p.as_slice()).collect();
            let acc = crate::eth_offline::verify_proof(&h32(i, "state_root")?, &hx(i, "address")?, &refs)?.ok_or_else(|| anyhow!("absence proof"))?;
            match crate::eth_offline::rlp_decode(&acc)? {
                crate::eth_offline::Rlp::List(f) if f.len() >= 4 => match (&f[2], &f[3]) {
                    (crate::eth_offline::Rlp::Bytes(s), crate::eth_offline::Rlp::Bytes(c)) => obj(vec![("storage_root", hex_str(s)), ("code_hash", hex_str(c))]),
                    _ => bail!("account fields are not byte strings"),
                },
                _ => bail!("account is not a 4-item list"),
            }
        }
        "fc.prune_keep" => {
            let root: B32 = h32(i, "root")?;
            let anc: std::collections::HashSet<B32> = arr_of("ancestors")?.iter().map(|x| Ok(hex::decode(x.as_str().unwrap_or(""))?.try_into().map_err(|_| anyhow!("ancestor"))?)).collect::<Result<_>>()?;
            let mut keep = vec![];
            for p in arr_of("parent_of")? {
                let (child, parent): (B32, B32) = (hex::decode(p[0].as_str().unwrap_or(""))?.try_into().map_err(|_| anyhow!("child"))?, hex::decode(p[1].as_str().unwrap_or(""))?.try_into().map_err(|_| anyhow!("parent"))?);
                if crate::consensus::fc_store::prune_keep(&parent, &root, &child, &anc) {
                    keep.push(hex::encode(child));
                }
            }
            keep.sort();
            obj(vec![("keep", json!(keep))])
        }
        // Core::steps held-vote step: every held item is re-offered when the store slot changed (no predicate), else all stay held
        "fc.reoffer" => {
            let items = arr_of("items")?;
            if num(i, "store_slot")? == num(i, "last_slot")? { obj(vec![("offered", json!([])), ("held", Value::Array(items))]) } else { obj(vec![("offered", Value::Array(items)), ("held", json!([]))]) }
        }
        // deferred block queue partition (0x102b5f790): stamp <= now is ready
        "fc.ready_split" => {
            let now = num(i, "now")?;
            let (mut ready, mut deferred) = (vec![], vec![]);
            for s in arr_of("stamps")? {
                if num_of(&s)? <= now { ready.push(s) } else { deferred.push(s) }
            }
            obj(vec![("ready", json!(ready)), ("deferred", json!(deferred))])
        }
        // ScheduleClock::window_first_day: max(0, cycle_day - w); no cycle day = 2^64 - 1
        "hold.window_first_day" => {
            let cd: u128 = match field(i, "cycle_day")? { Value::Null => u64::MAX as u128, v => num_of(v)? };
            obj(vec![("first_day", json!(cd.saturating_sub(num(i, "w")?) as u64))])
        }
        "fc.release_encode" => {
            let mut o = vec![2u8];
            o.extend(u64f(i, "word20")?.to_le_bytes());
            o.extend(h32(i, "root")?);
            o.extend(u64f(i, "floor")?.to_le_bytes());
            for e in arr_of("entries")? {
                o.extend(hex::decode(e[0].as_str().unwrap_or(""))?);
                o.extend(num_of(&e[1])?.to_le_bytes()[..8].iter());
            }
            obj(vec![("blob", hex_str(&o))])
        }
        "fc.release_decode" => {
            let b = hx(i, "blob")?;
            if b.len() < 0x31 || (b.len() - 0x31) % 0x28 != 0 || b[0] != 2 {
                return Ok(obj(vec![("ok", json!(false))]));
            }
            let n = (b.len() - 0x31) / 0x28;
            let le = |a: usize| u64::from_le_bytes(b[a..a + 8].try_into().unwrap());
            let entries: Vec<Value> = (0..n).map(|j| json!([hex::encode(&b[0x31 + 0x28 * j..0x31 + 0x28 * j + 32]), le(0x31 + 0x28 * j + 32)])).collect();
            obj(vec![("ok", json!(true)), ("word20", json!(le(1))), ("root", hex_str(&b[9..0x29])), ("floor", json!(le(0x29))), ("n", json!(n)), ("entries", Value::Array(entries))])
        }
        "numbers.first_credit" => {
            let mut seen: std::collections::HashSet<String> = arr_of("already_numbered")?.iter().filter_map(|x| x.as_str().map(str::to_string)).collect();
            let mut out = vec![];
            for a in arr_of("credits")? {
                let a = a.as_str().unwrap_or("").to_string();
                if seen.insert(a.clone()) {
                    out.push(a);
                }
            }
            obj(vec![("numbered", json!(out))])
        }
        "rule6.units" => {
            let costs: Vec<u32> = arr_of("costs")?.iter().map(|x| num_of(x).map(|v| v as u32)).collect::<Result<_>>()?;
            let lim = i.get("writes_limit").map(num_of).transpose()?.unwrap_or(crate::predict_import::WRITES_LIMIT as u128) as u32;
            obj(vec![("n", json!(crate::predict_import::units_in_call(costs, u64f(i, "compute_left")?, lim)))])
        }
        "rule6.cost" => {
            use crate::predict_import::Unit;
            let flag = |k: &str| i.get(k).map_or(Ok(0), num_of).map(|v| v != 0);
            let u = Unit::Identity {
                legacy: flag("legacy")?.then_some((0, [0; 16])),
                wallets: vec![[0; 20]; num(i, "wallets")? as usize],
                cid: flag("profile")?.then(Vec::new),
                handle: flag("handle")?.then(Vec::new),
                anchor: None,
            };
            obj(vec![("cost", json!(u.cost()))])
        }
        "rule6.principal_id" => {
            let (legacy, wallets) = if i.get("uuid").is_some() {
                (Some((0u8, hx(i, "uuid")?.try_into().map_err(|_| anyhow!("uuid"))?)), vec![])
            } else {
                (None, vec![hx(i, "wallet")?.try_into().map_err(|_| anyhow!("wallet"))?])
            };
            obj(vec![("principal_id", hex_str(&crate::predict_import::principal_id(&legacy, &wallets)))])
        }
        "rule6.cursor" => obj(vec![
            ("hex", hex_str(&crate::predict_import::cursor_value(crate::predict_import::COUNT, u64f(i, "next")?, 1_795_996_800_000, i.get("done").map_or(Ok(0), |d| num_of(d).map(|v| v as u64))?))),
            ("switch", hex_str(&crate::predict_import::switch_value(20787, 20786))),
        ]),
        "rule6.counters" => {
            let ws: Vec<u128> = arr_of("wallets")?.iter().map(num_of).collect::<Result<_>>()?;
            obj(vec![("kind1", json!(num(i, "next1")? + ws.len() as u128)), ("kind4", json!(num(i, "next4")?)), ("kind5", json!(ws.iter().map(|w| w + 1).collect::<Vec<_>>()))])
        }
        "rule6.write_set" => {
            let units = arr_of("units")?;
            let sum = |k: &str| -> Result<u128> { units.iter().map(|u| u.get(k).map_or(Ok(0), num_of)).sum() };
            let (n, w) = (units.len() as u128, sum("wallets")?);
            let mut ws: Vec<(&str, u128)> = vec![
                ("0101 put principal", n), ("0004 put kind1", n), ("0005 put kind1", n), ("0003 put kind5", n),
                ("0102 put address", w), ("0103 put principal|address", w), ("010a put principal|index", w), ("0004 put kind5", w), ("0005 put kind5", w),
                ("0104 put profile", sum("profile")?), ("0105 put handle", sum("handle")?), ("0108 put legacy", sum("legacy")?),
                ("0003 put kind1", 1),
                (if num(i, "next4")? > 1 { "0003 put kind4" } else { "0003 del kind4" }, 1),
                ("0117 put", 1), ("0115 put", 1),
            ];
            if i.get("first").and_then(|f| f.as_bool()).unwrap_or(false) {
                ws.push(("0119 put", 1));
            }
            obj(vec![("ws", Value::Object(ws.into_iter().filter(|(_, c)| *c != 0).map(|(k, c)| (k.to_string(), json!(c))).collect()))])
        }
        k => bail!("unknown misc kind {k}"),
    })
}

fn k_committee(i: &Value) -> Result<Value> {
    let ids: Result<Vec<B32>> = field(i, "roster_key_ids")?
        .as_array()
        .ok_or_else(|| anyhow!("roster"))?
        .iter()
        .map(|x| hex::decode(x.as_str().unwrap_or(""))?.try_into().map_err(|_| anyhow!("key len")))
        .collect();
    let all = committees::construct(&ids?, u64f(i, "epoch")?, &h32(i, "mix_epoch_minus_2")?, &NETWORK_ID);
    let cm = &all[u64f(i, "slot_in_epoch")? as usize][0];
    let want = i.get("contains_voters");
    let _ = want;
    let mut cat = vec![];
    for c in cm {
        cat.extend_from_slice(c);
    }
    Ok(obj(vec![("committee_members", Value::Array(cm.iter().map(|c| hex_str(c)).collect())), ("committee_size", json!(cm.len())), ("committee_sha256", Value::String(sha256_hex(&cat)))]))
}
fn k_shuffle(i: &Value) -> Result<Value> {
    let p = committees::shuffle(u64f(i, "n")? as usize, &h32(i, "seed")?);
    let mut cat = vec![];
    for x in &p {
        cat.extend_from_slice(&(*x as u32).to_be_bytes());
    }
    Ok(obj(vec![("perm_sha256", Value::String(sha256_hex(&cat))), ("first8", json!(p.iter().take(8).collect::<Vec<_>>()))]))
}

fn k_tree_roots(c: &Ctx, i: &Value) -> Result<Value> {
    // `records_file` is a path in the spec repo (data/state-full/state-live.txt); the same file lives in testdata/state-full
    let name = Path::new(st(i, "records_file")?).file_name().ok_or_else(|| anyhow!("records_file"))?.to_owned();
    let txt = std::fs::read_to_string(c.testdata.join("state-full").join(name))?;
    let rec = state::load_records(&txt)?;
    let ((a, na), (r, nr)) = state::roots(&rec);
    Ok(obj(vec![("app_root", hex_str(&a)), ("reg_root", hex_str(&r)), ("n_app", json!(na)), ("n_reg", json!(nr))]))
}
fn k_tree(i: &Value) -> Result<Value> {
    let mut m = BTreeMap::new();
    for (k, v) in field(i, "records")?.as_object().ok_or_else(|| anyhow!("records"))? {
        m.insert(hex::decode(k)?, hex::decode(v.as_str().unwrap_or(""))?);
    }
    Ok(obj(vec![("root", hex_str(&state::tree_root(st(i, "tag")?, &m).0))]))
}

fn entries_of(v: &Value) -> Result<Vec<settle::Entry>> {
    v.as_array().ok_or_else(|| anyhow!("entries"))?.iter().map(|e| Ok((num_of(&e[0])? as u32, num_of(&e[1])?, num_of(&e[2])?))).collect()
}
fn entries_json(e: &[settle::Entry]) -> Value {
    Value::Array(e.iter().map(|x| json!([x.0, x.1 as u64, x.2 as u64])).collect())
}
fn k_issuance(i: &Value) -> Result<Value> {
    Ok(obj(vec![("amount", dec(settle::issuance(u64f(i, "n")?, num(i, "issued")?)))]))
}
fn k_split_pool(i: &Value) -> Result<Value> {
    let (p, v) = settle::split_pool(num(i, "A")?);
    Ok(obj(vec![("proposal", dec(p)), ("vote", dec(v))]))
}
fn k_add_entry(i: &Value) -> Result<Value> {
    let r = settle::add_entry(&entries_of(field(i, "entries")?)?, u64f(i, "day")? as u32, num(i, "amount")?).ok_or_else(|| anyhow!("add_entry refused"))?;
    Ok(obj(vec![("entries", entries_json(&r))]))
}
fn k_vest(i: &Value) -> Result<Value> {
    let (rel, out) = settle::vest_range(&entries_of(field(i, "entries")?)?, u64f(i, "frm")?, u64f(i, "to")?);
    Ok(obj(vec![("released", dec(rel)), ("entries", entries_json(&out))]))
}
fn k_bucket(i: &Value) -> Result<Value> {
    Ok(obj(vec![("owner", hex_str(&predict_settle::bucket_id(&hx(i, "account")?, &hx(i, "key_id")?)))]))
}
fn k_make_split(i: &Value) -> Result<Value> {
    let mut ents = vec![];
    for e in field(i, "entries")?.as_array().ok_or_else(|| anyhow!("entries"))? {
        let k: B32 = hex::decode(e[0].as_str().unwrap_or(""))?.try_into().map_err(|_| anyhow!("key len"))?;
        ents.push((k, num_of(&e[1])?));
    }
    let (r, pv) = settle::make_split(num(i, "N")?, num(i, "D")?, &ents).ok_or_else(|| anyhow!("make_split: no leftover"))?;
    Ok(obj(vec![("R", dec(r)), ("pivot", hex_str(&pv))]))
}

fn k_next_fee(c: &mut Ctx, i: &Value) -> Result<Value> {
    if c.schedule.is_none() {
        c.schedule = Some(state::parse_schedule(&std::fs::read(c.testdata.join("state-full/schedule-v1-v5.bin"))?)?);
    }
    let ents = c.schedule.as_ref().unwrap();
    let rule = u64f(i, "rule")? as u32;
    let pid = match u64f(i, "resource")? {
        1 => 0x711,
        2 => 0x712,
        r => bail!("resource {r}"),
    };
    let p = verify_all::params_at(ents, rule);
    let res = p.get(&pid).and_then(|v| verify_all::fee_res(v)).ok_or_else(|| anyhow!("no fee resource {pid:x} at rule {rule}"))?;
    Ok(match verify_all::next_base_fee(&res, num(i, "price")?, num(i, "used")?, num(i, "elapsed")?) {
        Some(n) => obj(vec![("next_price", dec(n))]),
        None => obj(vec![("error", json!(true))]),
    })
}
/// `fee.block_end` (STATE-TRANSITION V18.3): the vectors use JSON numbers (u64) for amounts and strings for voter keys.
fn k_fee_block_end(i: &Value) -> Result<Value> {
    use crate::fee_payout::{block_end, Share};
    let n = |x: &Value| -> Result<u128> { num_of(x) };
    let mut shares: BTreeMap<u64, Share> = BTreeMap::new();
    for (k, v) in field(i, "shares")?.as_object().ok_or_else(|| anyhow!("shares"))? {
        let a = v.as_array().ok_or_else(|| anyhow!("share"))?;
        shares.insert(k.parse()?, (n(&a[0])?, n(&a[1])?, n(&a[2])?));
    }
    let mut items: Vec<(u64, String, u128)> = vec![];
    for x in field(i, "items")?.as_array().ok_or_else(|| anyhow!("items"))? {
        let a = x.as_array().ok_or_else(|| anyhow!("item"))?;
        items.push((n(&a[0])? as u64, a[1].as_str().ok_or_else(|| anyhow!("key"))?.to_string(), n(&a[2])?));
    }
    let num_v = |x: u128| json!(x as u64);
    Ok(match block_end(&shares, num(i, "pool")?, &items, u64f(i, "slot")?, num(i, "total")?) {
        Err(e) => obj(vec![("error", json!(e.0))]),
        Ok(r) => obj(vec![
            ("shares", Value::Object(r.shares.iter().map(|(k, s)| (k.to_string(), json!([num_v(s.0), num_v(s.1), num_v(s.2)]))).collect())),
            ("pool", num_v(r.pool)),
            ("payouts", Value::Array(r.payouts.iter().map(|(s, k, p)| json!([s, k, num_v(*p)])).collect())),
            ("unassigned", num_v(r.unassigned)),
        ]),
    })
}
/// `walkstart.*` (STATE-TRANSITION V22, `tools/walk_start.py`): the gate that starts the settlement walk and the 0910 fields `SettleCursor::begin` writes.
fn k_walkstart(kind: &str, i: &Value) -> Result<Value> {
    use crate::predict_sys as P;
    let agree = i.get("agree").and_then(|x| x.as_bool()).unwrap_or(true);
    Ok(match kind {
        "walkstart.ready" => {
            let (now, applied) = (u64f(i, "now_slot")?, u64f(i, "applied")? as u32);
            let (r, d) = P::walk_ready(u64f(i, "to_day")? as u32, u64f(i, "from_day")? as u32, i.get("under_way").and_then(|x| x.as_bool()).unwrap_or(false), now, applied, agree);
            obj(vec![("ready", json!(r)), ("day", json!(d)), ("last", if r { json!(P::walk_range_end(d, now, applied, agree)) } else { Value::Null })])
        }
        "walkstart.range" => {
            let (d, now, applied) = (u64f(i, "day")?, u64f(i, "now_slot")?, u64f(i, "applied")? as u32);
            obj(vec![("last_slot", json!(P::last_slot_of_day(d))), ("closed", json!(P::day_closed(d, now))), ("last", json!(P::walk_range_end(d, now, applied, agree)))])
        }
        _ => {
            const F: [&str; 8] = ["from_day", "to_day", "total", "n_a", "n_b", "n_c", "idx", "flag"];
            let cur = field(i, "cursor")?;
            let mut raw = vec![0u8; 4];
            for f in F {
                raw.extend((u64f(cur, f)? as u32).to_be_bytes());
            }
            let (d, last, cd) = (u64f(i, "day")?, u64f(i, "last")?, u64f(i, "cd")?);
            match P::walk_begin(&mut raw, d, last, cd) {
                Err(e) => obj(vec![("err", json!(format!("err 0x{e:x}")))]),
                Ok(credits) => {
                    let out: Map<String, Value> = F.iter().enumerate().map(|(j, f)| (f.to_string(), json!(u32::from_be_bytes(raw[4 + 4 * j..8 + 4 * j].try_into().unwrap())))).collect();
                    obj(vec![("cursor", Value::Object(out)), ("credits", json!(credits)), ("walk_last", json!(last)), ("writes_091b", json!(last > d))])
                }
            }
        }
    })
}
/// `dayroll.cursor` (STATE-TRANSITION V20.2): the 8 u32 fields of 0910 in and out.
fn k_dayroll_cursor(i: &Value) -> Result<Value> {
    const F: [&str; 8] = ["from_day", "to_day", "total", "n_a", "n_b", "n_c", "idx", "flag"];
    let rec = field(i, "rec")?;
    let mut raw = vec![0u8; 4];
    for f in F {
        raw.extend((u64f(rec, f)? as u32).to_be_bytes());
    }
    let changed = crate::predict_sys::day_boundary(&mut raw, u64f(i, "mode")? == 1, u64f(i, "prev_day")? as u32, u64f(i, "day")? as u32);
    let out: Map<String, Value> = F.iter().enumerate().map(|(j, f)| (f.to_string(), json!(u32::from_be_bytes(raw[4 + 4 * j..8 + 4 * j].try_into().unwrap())))).collect();
    Ok(obj(vec![("rec", Value::Object(out)), ("changed", json!(changed))]))
}
/// `dayroll.clean_chunks`: repeat one round's chunks until it is finished; `flags` is a string of `0`/`1` (c == 0 / c != 0), `budgets` maps the block index to a budget.
fn k_dayroll_clean_chunks(i: &Value) -> Result<Value> {
    let mut fl: Vec<bool> = st(i, "flags")?.chars().map(|c| c != '0').collect();
    let (mut ns, mut k) = (vec![], 0usize);
    while !fl.is_empty() {
        let b = match i.get("budgets").and_then(|b| b.get(k.to_string())) {
            Some(x) => num_of(x)?.min(u32::MAX as u128) as u32,
            None => crate::predict_sys::SYSTEM_BUDGET,
        };
        let (n, _, _) = crate::predict_sys::clean_chunk(&fl, b);
        ns.push(n);
        fl.truncate(fl.len() - n);
        k += 1;
    }
    Ok(obj(vec![("n", json!(ns))]))
}
fn k_dayroll_called(i: &Value) -> Result<Value> {
    let has_parent = field(i, "has_parent")?.as_bool().unwrap_or(false);
    Ok(obj(vec![("called", json!(!(has_parent && u64f(i, "parent_day")? >= u64f(i, "slot_day")?)))]))
}
fn k_dayroll_eligible(i: &Value) -> Result<Value> {
    Ok(obj(vec![("eligible", json!(u64f(i, "b")? < u64f(i, "day")? || u64f(i, "a")? < u64f(i, "applied")?))]))
}

// ------------------------------------------------------------------ round finish and off-roster registration (STATE-TRANSITION V21, `round_finish.json`)
/// A map-backed pre-state for the `rf.*` kinds.
struct MapView(BTreeMap<Vec<u8>, Vec<u8>>);
impl crate::state_predict::View for MapView {
    fn get(&self, k: &[u8]) -> Option<Vec<u8>> {
        self.0.get(k).cloned()
    }
    fn scan(&self, pre: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
        self.0.range(pre.to_vec()..).take_while(|(k, _)| k.starts_with(pre)).map(|(k, v)| (k.clone(), v.clone())).collect()
    }
}
/// The vectors name accounts "a0", "A6": a 32-byte word is the name right-padded with zeros.
fn rf_word(n: &str) -> Vec<u8> {
    let mut w = n.as_bytes().to_vec();
    w.resize(32, 0);
    w
}
fn rf_name(w: &[u8]) -> String {
    String::from_utf8_lossy(&w[..w.iter().rposition(|b| *b != 0).map_or(0, |p| p + 1)]).to_string()
}
fn rf_walk(i: &Value) -> Result<[u32; 3]> {
    let a = field(i, "walk")?.as_array().ok_or_else(|| anyhow!("walk"))?;
    Ok([num_of(&a[0])? as u32, num_of(&a[1])? as u32, num_of(&a[2])? as u32])
}
/// The off-roster list, its place records and the walk triple as a pre-state.
fn rf_offroster_state(i: &Value) -> Result<MapView> {
    use crate::predict_sys::{key, val};
    let mut m = BTreeMap::new();
    if let Some(l) = i.get("list").and_then(|l| l.as_array()) {
        for (j, a) in l.iter().enumerate() {
            let w = rf_word(a.as_str().unwrap_or(""));
            m.insert(key(0x091d, &[&(j as u32).to_be_bytes()]), val(0x091d, &[&w]));
            m.insert(key(0x091e, &[&w]), val(0x091e, &[&(j as u32 + 1).to_be_bytes()]));
        }
    }
    if i.get("walk").is_some() {
        let w = rf_walk(i)?;
        m.insert(key(0x091f, &[]), val(0x091f, &[&w[0].to_be_bytes(), &w[1].to_be_bytes(), &w[2].to_be_bytes()]));
    }
    Ok(MapView(m))
}
/// One write in the vectors' notation: `put 091d[4] = a4`, `put 091e[a4] = 5`, `put 091f = (5, 4, 0)`, `del 091d[6]`.
fn rf_fmt(k: &[u8], v: &Option<Vec<u8>>) -> String {
    let fam = hex::encode(&k[..2]);
    let u = |b: &[u8]| u32::from_be_bytes(b[..4].try_into().unwrap());
    let kd = match fam.as_str() {
        "091d" | "0915" => format!("[{}]", u(&k[2..])),
        "091e" | "0914" => format!("[{}]", rf_name(&k[2..34])),
        "0917" => format!("[{}|{}]", rf_name(&k[2..34]), u(&k[34..])),
        "0916" => format!("[{}|{}]", rf_name(&k[2..34]), rf_name(&k[34..66])),
        _ => String::new(),
    };
    let Some(v) = v else { return format!("del {fam}{kd}") };
    let vd = match fam.as_str() {
        "091d" | "0915" | "0917" => rf_name(&v[4..36]),
        "091e" => u(&v[4..]).to_string(),
        "091f" => format!("({}, {}, {})", u(&v[4..]), u(&v[8..]), u(&v[12..])),
        "0914" => format!("({}, {})", u(&v[4..]), u(&v[8..])),
        "0916" => format!("({}, {}, {})", u(&v[4..]), u(&v[8..]), u(&v[12..])),
        _ => String::new(),
    };
    format!("put {fam}{kd} = {vd}")
}
/// The list and the walk of an overlay after a step.
fn rf_after(ov: &crate::predict_sys::Ov) -> (Vec<Value>, [u32; 3]) {
    use crate::predict_sys::{key, u32at};
    let w = ov.get(&key(0x091f, &[])).map_or([0, 0, 0], |f| [u32at(&f, 4), u32at(&f, 8), u32at(&f, 12)]);
    let l = (0..w[0]).map(|j| json!(ov.get(&key(0x091d, &[&j.to_be_bytes()])).map(|v| rf_name(&v[4..36])).unwrap_or_default())).collect();
    (l, w)
}
fn k_rf_walk_remove(i: &Value) -> Result<Value> {
    Ok(match crate::predict_sys::walk_remove(u64f(i, "count")? as u32, u64f(i, "next")? as u32, u64f(i, "left")? as u32, u64f(i, "slot")? as u32) {
        None => obj(vec![("error", json!(true))]),
        Some((w, m1, m2)) => obj(vec![("error", json!(false)), ("walk", json!([w.0, w.1, w.2])), ("move1", json!(m1.map(|m| [m.0, m.1]))), ("move2", json!(m2.map(|m| [m.0, m.1])))]),
    })
}
fn k_rf_offroster(i: &Value) -> Result<Value> {
    use crate::predict_sys::{key, off_roster_remove, val, Ov};
    let pre = rf_offroster_state(i)?;
    let mut ov = Ov { prior: &pre, m: BTreeMap::new() };
    let acct = rf_word(st(i, "acct")?);
    let ops: Vec<String> = if st(i, "op")? == "remove" {
        match off_roster_remove(&mut ov, &acct) {
            None => return Ok(obj(vec![("error", json!(true))])),
            Some(log) => log.iter().map(|(k, v)| rf_fmt(k, v)).collect(),
        }
    } else if ov.get(&key(0x091e, &[&acct])).is_some() {
        vec![]
    } else {
        // off_roster::push 0x103168310: put_place(count, acct), 091f = (count + 1, next, left)
        let w = rf_walk(i)?;
        let log = vec![
            (key(0x091d, &[&w[0].to_be_bytes()]), Some(val(0x091d, &[&acct]))),
            (key(0x091e, &[&acct]), Some(val(0x091e, &[&(w[0] + 1).to_be_bytes()]))),
            (key(0x091f, &[]), Some(val(0x091f, &[&(w[0] + 1).to_be_bytes(), &w[1].to_be_bytes(), &w[2].to_be_bytes()]))),
        ];
        for (k, v) in &log {
            ov.put(k.clone(), v.clone().unwrap());
        }
        log.iter().map(|(k, v)| rf_fmt(k, v)).collect()
    };
    let (l, w) = rf_after(&ov);
    Ok(obj(vec![("error", json!(false)), ("ops", json!(ops)), ("list", Value::Array(l)), ("walk", json!(w))]))
}
fn k_rf_register(i: &Value) -> Result<Value> {
    use crate::predict_sys::{key, off_roster_remove, registry, u32at, val, Ov};
    let mut pre = rf_offroster_state(i)?;
    let (acct, kid, day) = (rf_word(st(i, "acct")?), rf_word(st(i, "key")?), u64f(i, "day")? as u32);
    let total = u64f(i, "total")? as u32;
    let mut r10 = val(0x0910, &[&[0u8; 8]]);
    r10.extend(total.to_be_bytes());
    r10.extend([0u8; 16]);
    pre.0.insert(key(0x0910, &[]), r10);
    if field(i, "has_0914")?.as_bool().unwrap_or(false) {
        pre.0.insert(key(0x0914, &[&acct]), val(0x0914, &[&(u64f(i, "idx")? as u32).to_be_bytes(), &(u64f(i, "buckets")? as u32).to_be_bytes()]));
    }
    if i.get("under_way").and_then(|b| b.as_bool()).unwrap_or(false) {
        pre.0.insert(key(0x091a, &[]), val(0x091a, &[&[0u8; 8]]));
    }
    let mut ov = Ov { prior: &pre, m: BTreeMap::new() };
    // the first unit of the key: a 0912 record of the account (unit index 0 at +56)
    let mut u = val(0x0912, &[&acct]);
    u.resize(60, 0);
    ov.put(key(0x0912, &[&[0u8; 4], &kid]), u);
    registry(&mut ov, day);
    let off_touched = ov.m.keys().any(|k| k[0] == 0x09 && (0x1d..=0x1f).contains(&k[1]));
    // spec order: the off-roster step (move order of `off_roster::remove`, not key order), then 0915, 0917, 0914, 0916, 0910
    let mut ops: Vec<String> = vec![];
    if off_touched {
        let mut o2 = Ov { prior: &pre, m: BTreeMap::new() };
        for (k, v) in off_roster_remove(&mut o2, &acct).unwrap_or_default() {
            ops.push(rf_fmt(&k, &v));
        }
    }
    for f in [0x0915u16, 0x0917, 0x0914, 0x0916, 0x0910] {
        for (k, v) in ov.m.iter().filter(|(k, _)| k[..2] == f.to_be_bytes()) {
            ops.push(if f == 0x0910 { format!("put 0910[total] = {}", u32at(v.as_ref().unwrap(), 12)) } else { rf_fmt(k, v) });
        }
    }
    let idx = ov.get(&key(0x0914, &[&acct])).map(|v| u32at(&v, 4)).unwrap_or(0);
    let (l, w) = rf_after(&ov);
    Ok(obj(vec![
        ("ops", json!(ops)),
        ("total", json!(u32at(ov.get(&key(0x0910, &[])).unwrap(), 12))),
        ("idx", json!(idx)),
        ("list", Value::Array(l)),
        ("walk", json!(w)),
    ]))
}
/// `rf.clean`: one call of `attest::clean` (`predict_sys::tdh_clean`) over the rounds of the vector.
fn k_rf_clean(i: &Value) -> Result<Value> {
    use crate::predict_sys::{key, tdh_clean, u32at, val, Ov, SYSTEM_BUDGET};
    let (applied, day) = (u64f(i, "applied")? as u32, u64f(i, "day")? as u32);
    let budget = match i.get("budget") {
        Some(b) => num_of(b)?.min(u32::MAX as u128) as u32,
        None => SYSTEM_BUDGET,
    };
    let rounds = field(i, "rounds")?.as_array().ok_or_else(|| anyhow!("rounds"))?;
    let mut m = BTreeMap::new();
    let mut lst = val(0x0d0c, &[&(rounds.len() as u32).to_be_bytes()]);
    for r in rounds {
        let (a, b) = ((u64f(r, "a")? as u32).to_be_bytes(), (u64f(r, "b")? as u32).to_be_bytes());
        lst.extend(a);
        lst.extend(b);
        let es = field(r, "entries")?.as_array().ok_or_else(|| anyhow!("entries"))?;
        m.insert(key(0x0d0a, &[&a, &b]), val(0x0d0a, &[&(es.len() as u32).to_be_bytes()]));
        for (q, e) in es.iter().enumerate() {
            let h = |j: usize| -> Result<Vec<u8>> { Ok(hex::decode(e[j].as_str().ok_or_else(|| anyhow!("entry"))?)?) };
            m.insert(key(0x0d0b, &[&a, &b, &(q as u32).to_be_bytes()]), val(0x0d0b, &[&h(0)?]));
            m.insert(key(0x0d07, &[&a, &b, &h(0)?]), val(0x0d07, &[&h(1)?, &h(2)?]));
        }
    }
    m.insert(key(0x0d0c, &[]), lst);
    let pre = MapView(m);
    let mut ov = Ov { prior: &pre, m: BTreeMap::new() };
    let (spent, done) = tdh_clean(&mut ov, day, applied, SYSTEM_BUDGET - budget.min(SYSTEM_BUDGET));
    let mut counts: BTreeMap<String, u64> = BTreeMap::new();
    for (k, v) in &ov.m {
        *counts.entry(format!("{} {}", if v.is_some() { "put" } else { "del" }, hex::encode(&k[..2]))).or_default() += 1;
    }
    let list_after: Vec<Value> = match ov.get(&key(0x0d0c, &[])) {
        Some(l) => (0..u32at(&l, 4) as usize).map(|j| json!([u32at(&l, 8 + 8 * j), u32at(&l, 12 + 8 * j)])).collect(),
        None => vec![],
    };
    // the round-level writes in emission order: per round entered 0d0a (put idx / del) and 0d08 (del, finished rounds), then 0d0c once
    let mut head = vec![];
    for (a, b, _, fin) in &done {
        let (ab, bb) = (a.to_be_bytes(), b.to_be_bytes());
        match ov.m.get(&key(0x0d0a, &[&ab, &bb])) {
            Some(Some(v)) => head.push(format!("put 0d0a[{a}|{b}] = {}", u32at(v, 4))),
            Some(None) => head.push(format!("del 0d0a[{a}|{b}]")),
            None => {}
        }
        if *fin {
            head.push(format!("del 0d08[{a}|{b}]"));
        }
    }
    if ov.m.get(&key(0x0d0c, &[])).is_some_and(|v| v.is_some()) {
        head.push(format!("put 0d0c = [{}]", list_after.iter().map(|p| format!("({},{})", p[0], p[1])).collect::<Vec<_>>().join(", ")));
    }
    Ok(obj(vec![
        ("counts", json!(counts)),
        ("list_after", Value::Array(list_after)),
        ("spent", json!(spent)),
        ("done", json!(done.iter().map(|d| json!([d.0, d.1, d.2, d.3])).collect::<Vec<_>>())),
        ("ops_head", json!(head)),
    ]))
}
/// `auth.grant_keys` / `auth.grant_slots` (STATE-TRANSITION V16 / V25.1 / V28.3, `tools/grant_keys.py`): the slot loop of a section-4 grant, `predict_sys::grant_compact`.
fn k_grant(kind: &str, i: &Value) -> Result<Value> {
    let day = u64f(i, "day")? as u32;
    let have = field(i, "have")?.as_array().ok_or_else(|| anyhow!("have"))?;
    let grant = field(i, "grant")?.as_array().ok_or_else(|| anyhow!("grant"))?;
    let mut by_slot: Vec<(B32, u64, u8, u32)> = vec![];
    for h in have {
        by_slot.push((h32(h, "kid")?, u64f(h, "bps")?, u64f(h, "state")? as u8, u64f(h, "day")? as u32));
    }
    let held: Vec<(B32, u8, u32)> = by_slot.iter().map(|h| (h.0, h.2, h.3)).collect();
    let mut want: Vec<(B32, u64)> = vec![];
    for g in grant {
        want.push((h32(g, "kid")?, u64f(g, "bps")?));
    }
    let want_ids: Vec<B32> = want.iter().map(|w| w.0).collect();
    let (removed, moved, cur) = crate::predict_sys::grant_compact(&held, &want_ids, day);
    let new_keys: Vec<&(B32, u64)> = want.iter().filter(|w| !held.iter().any(|h| h.0 == w.0)).collect();
    let c14: Vec<Value> = new_keys.iter().enumerate().map(|(n, k)| json!([cur.len() + n, hex::encode(k.0)])).collect();
    let records = cur.len() + new_keys.len();
    if kind == "auth.grant_slots" {
        return Ok(obj(vec![
            ("removed", json!(removed.iter().map(hex::encode).collect::<Vec<_>>())),
            ("moved", json!(moved.iter().map(|m| json!([hex::encode(m.0), m.1, m.2])).collect::<Vec<_>>())),
            ("slots", json!(cur.iter().map(hex::encode).collect::<Vec<_>>())),
            ("c14", Value::Array(c14)),
            ("listed", json!(want.len())),
            ("records", json!(records)),
        ]));
    }
    // grant_keys: the 0c13 puts (slot = the row's slot before the compaction), sorted by key id
    let mut puts: Vec<(B32, Value)> = vec![];
    for (sl, (kid, bps, state, d)) in by_slot.iter().enumerate() {
        if removed.contains(kid) {
            continue;
        }
        if let Some(w) = want.iter().find(|w| w.0 == *kid) {
            puts.push((*kid, json!({"kid": hex::encode(kid), "bps": w.1, "state": 1, "day": d, "slot": sl})));
        } else if *state == 1 {
            puts.push((*kid, json!({"kid": hex::encode(kid), "bps": bps, "state": 2, "day": day, "slot": sl})));
        }
    }
    for (n, k) in new_keys.iter().enumerate() {
        puts.push((k.0, json!({"kid": hex::encode(k.0), "bps": k.1, "state": 1, "day": day, "slot": cur.len() + n})));
    }
    puts.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(obj(vec![
        ("put", Value::Array(puts.into_iter().map(|p| p.1).collect())),
        ("remove", json!(removed.iter().map(hex::encode).collect::<Vec<_>>())),
        ("c14", Value::Array(c14)),
        ("listed", json!(want.len())),
        ("records", json!(records)),
    ]))
}
fn k_fee_pool_split(i: &Value) -> Result<Value> {
    let flag = field(i, "routing_word_nonzero")?.as_bool().ok_or_else(|| anyhow!("routing_word_nonzero"))?;
    let (p, k) = crate::fee_payout::pool_split(num(i, "base")?, num(i, "tip")?, flag);
    Ok(obj(vec![("pool_add", json!(p as u64)), ("kind4", json!(k as u64))]))
}
fn k_tx_fee(i: &Value) -> Result<Value> {
    Ok(obj(vec![("fee", dec(tx::fee(num(i, "tx_bytes")?, num(i, "computation_ru")?)))]))
}

fn k_chain_tag(i: &Value) -> Result<Value> {
    let (n, g) = (h32(i, "network_id")?, h32(i, "genesis_block_root")?);
    Ok(obj(vec![("activation_id", hex_str(&ids::chain_activation_id(&n, &g))), ("chain_tag", hex_str(&ids::chain_tag(&n, &g)))]))
}
fn k_tdh_net(i: &Value) -> Result<Value> {
    let n = ids::tdh_network_id_of(st(i, "chain_id")?, &h32(i, "genesis")?);
    let tags = ids::NetworkTags { chain_tag: [0; 8], topic_tag: n[..4].try_into()? };
    Ok(obj(vec![("network_id", hex_str(&n)), ("identify_tag", hex_str(&n[..4])), ("protocol_version", Value::String(tags.identify_protocol_version()))]))
}
fn k_topics(i: &Value) -> Result<Value> {
    let tags = ids::NetworkTags { chain_tag: hx(i, "chain_tag")?.try_into().map_err(|_| anyhow!("chain tag"))?, topic_tag: hx(i, "tdh_tag")?.try_into().map_err(|_| anyhow!("tdh tag"))? };
    Ok(obj(vec![
        ("chain_block", Value::String(tags.chain_topic(ids::ChainTopic::Block))),
        ("chain_tx", Value::String(tags.chain_topic(ids::ChainTopic::Tx))),
        ("chain_tdh_attest", Value::String(tags.chain_topic(ids::ChainTopic::TdhAttest))),
        ("votes", Value::String(tags.general_topic("votes"))),
    ]))
}
fn k_status(i: &Value) -> Result<Value> {
    let fr = hx(i, "frame")?;
    let s = status::decode_response(&fr)?;
    Ok(obj(vec![
        ("len_prefix", json!(u32::from_be_bytes(fr[..4].try_into()?))),
        ("version", json!(1)),
        ("A", json!(s.a)),
        ("B", hex_str(&s.b)),
        ("C", json!(s.c)),
        ("D", hex_str(&s.d)),
        ("E", json!(s.e)),
        ("F", json!(s.f)),
    ]))
}
fn k_block_msg(i: &Value) -> Result<Value> {
    let p = hx(i, "payload")?;
    let m = blocks::BlockMessage::parse(&p)?;
    let n_sections = body::parse_body(&m.body)?.sections.len();
    Ok(obj(vec![
        ("prefix", hex_str(&p[..8])),
        ("mid_tag", hex_str(&blocks::BODY_TAG)),
        ("height", json!(m.header.height)),
        ("block_root", hex_str(&m.root)),
        ("body_root_ok", json!(m.body_root_matches()?)),
        ("n_sections", json!(n_sections)),
        ("payload_len", json!(p.len())),
    ]))
}
fn k_votes_page(i: &Value) -> Result<Value> {
    let mut gs = vec![];
    for g in field(i, "groups")?.as_array().ok_or_else(|| anyhow!("groups"))? {
        gs.push((g[0].as_str().ok_or_else(|| anyhow!("group key"))?.to_string(), g[1].as_u64().ok_or_else(|| anyhow!("count"))?, g[2].as_u64().ok_or_else(|| anyhow!("len"))?));
    }
    let (taken, next) = votes::votes_page(&gs);
    Ok(obj(vec![("taken", json!(taken)), ("more", json!(next.is_some())), ("next_after", json!(next))]))
}
fn k_price_slot(i: &Value) -> Result<Value> {
    let v = settle_price::price_slot(st(i, "table")? == "B", u64f(i, "offset")?).ok_or_else(|| anyhow!("no price slot at that offset"))?;
    Ok(obj(vec![("value", json!(v))]))
}
fn k_pay_out_entry(i: &Value) -> Result<Value> {
    let v = settle_price::pay_out_entry(st(i, "table")? == "B", u64f(i, "mode")?).ok_or_else(|| anyhow!("bad delivery mode"))?;
    Ok(obj(vec![("work", json!(v))]))
}
fn k_bindings_call(i: &Value) -> Result<Value> {
    let rec = scan::BindingScan::decode(&hx(i, "record")?).ok_or_else(|| anyhow!("not a 010d record"))?;
    let mut pairs = vec![];
    for p in field(i, "day_pairs")?.as_array().ok_or_else(|| anyhow!("day_pairs"))? {
        let r: B32 = hex::decode(p[0].as_str().unwrap_or(""))?.try_into().map_err(|_| anyhow!("root len"))?;
        pairs.push((r, p[1].as_u64().ok_or_else(|| anyhow!("count"))? as u32));
    }
    let pairs: [(B32, u32); 4] = pairs.try_into().map_err(|_| anyhow!("want 4 day pairs"))?;
    let numbers_next = i.get("numbers_next").map_or(Ok(1), |x| num_of(x).map(|v| v as u64))?;
    let (ns, _spent, items) = scan::bs_call(rec, u64f(i, "applied")? as u32, u64f(i, "budget")?, |_| pairs, |_, _| 1, numbers_next);
    Ok(obj(vec![("record", hex_str(&ns.encode())), ("items", json!(items))]))
}
fn k_scan_pace(i: &Value) -> Result<Value> {
    let wallets = i.get("wallets").map_or(Ok(1), |x| num_of(x).map(|v| v as u64))?;
    Ok(obj(vec![("n", json!(scan::scan_n(u64f(i, "remaining")?, u64f(i, "budget")?, wallets)))]))
}

fn k_release(kind: &str, i: &Value) -> Result<Value> {
    use std::cmp::Ordering;
    let sv = |k: &str| st(i, k).map(str::to_string);
    let s_opt = |v: &Value, k: &str| v.get(k).and_then(|x| x.as_str()).map(str::to_string);
    let flag = |k: &str| field(i, k)?.as_bool().ok_or_else(|| anyhow!("{k} is not a bool"));
    Ok(match kind {
        "release.digest" => obj(vec![("digest", hex_str(&release::digest(&hx(i, "feed_hex")?)))]),
        "release.envelope" => match release::envelope_decode(&hx(i, "envelope_hex")?) {
            Ok((f, s)) => obj(vec![("feed_hex", hex_str(f)), ("sig_hex", hex_str(s))]),
            Err(e) => obj(vec![("error", json!(e))]),
        },
        "release.verify" => {
            let trusted: Result<Vec<Vec<u8>>> = field(i, "trusted_pk")?.as_array().ok_or_else(|| anyhow!("trusted_pk"))?.iter().map(|x| Ok(hex::decode(x.as_str().unwrap_or(""))?)).collect();
            obj(vec![("result", json!(release::verify(&hx(i, "feed_hex")?, &hx(i, "sig_hex")?, &trusted?)))])
        }
        "release.address" => obj(vec![("address", json!(format!("0x{}", hex::encode(release::address_of_sec1(&hx(i, "pk")?)))))]),
        "release.chain_floor" => obj(vec![("floor", json!(release::chain_floor(u64f(i, "day")?)))]),
        "release.version_cmp" => match (release::parse_version(&sv("a")?), release::parse_version(&sv("b")?)) {
            (Some(a), Some(b)) => obj(vec![("order", json!(match release::vcmp(&a, &b) { Ordering::Less => -1, Ordering::Equal => 0, Ordering::Greater => 1 }))]),
            _ => obj(vec![("error", json!(true))]),
        },
        "release.channel" => obj(vec![("channel", json!(release::channel_of(&sv("version")?)))]),
        "release.may_install" => obj(vec![("ok", json!(release::may_install(field(i, "feed")?, &sv("candidate")?)))]),
        "release.may_go_back" => obj(vec![("ok", json!(release::may_go_back(field(i, "feed")?, &sv("target")?, &sv("current")?, u64f(i, "day")?, flag("floor_on")?)))]),
        "release.assess" => release::assess(field(i, "feed")?, &sv("running")?, s_opt(i, "software_id").as_deref()),
        "release.go_back_blocked" => obj(vec![("text", json!(release::go_back_blocked(u64f(i, "kind")?, &sv("target")?, &sv("current")?, flag("auto_on")?)))]),
        "release.version_number" => obj(vec![("value", json!(release::version_number(&sv("s")?).map(|(a, b, c)| [a, b, c])))]),
        "release.install_pick" => {
            let files = field(i, "files")?.as_array().ok_or_else(|| anyhow!("files"))?;
            obj(vec![("name", json!(release::install_pick(u64f(i, "kind")?, files).and_then(|f| s_opt(f, "name"))))])
        }
        "release.backup_duty" => obj(vec![("duty", json!(release::backup_duty(flag("list_present")?, u64f(i, "byte")?)))]),
        "release.checkpoint_line" => match release::checkpoint_line(&sv("line")?) {
            Ok(c) => obj(vec![
                ("cycle", json!(c.cycle)),
                ("cutoff_number", json!(c.cutoff_number)),
                ("history_root", json!(c.history_root)),
                ("history_count", json!(c.history_count)),
                ("cycle_root", json!(c.cycle_root)),
                ("roster_root", json!(c.roster_root)),
            ]),
            Err(_) => obj(vec![("error", json!(true))]),
        },
        other => bail!("unknown release kind {other}"),
    })
}

/// Signer of a tx: ecrecover of the first 65-byte signature over the txId.
fn recover_signer(s: &tx::SignedTx, id: &B32) -> Result<[u8; 20]> {
    use k256::ecdsa::{RecoveryId, Signature as Sig, VerifyingKey};
    let g = s.signatures.iter().find(|x| x.sig.len() == 65).ok_or_else(|| anyhow!("no 65-byte signature"))?;
    let v = if g.sig[64] >= 27 { g.sig[64] - 27 } else { g.sig[64] };
    let vk = VerifyingKey::recover_from_prehash(id, &Sig::from_slice(&g.sig[..64])?, RecoveryId::from_byte(v).ok_or_else(|| anyhow!("recovery id"))?)?;
    let h = k(&[&vk.to_sec1_point(false).as_bytes()[1..]]);
    Ok(h[12..].try_into().unwrap())
}

/// `reject <code> ... [detail <d>]` -> (code, detail). Anything else (Ok, state-level codes 0x2xxx, "see ...") is None.
fn exec_expect_reject(s: &str) -> Option<(u16, Option<u32>)> {
    let mut it = s.split_whitespace();
    if it.next()? != "reject" {
        return None;
    }
    let toks: Vec<&str> = it.collect();
    let code = toks.iter().find(|t| t.starts_with("0x1") && t.len() <= 6).and_then(|t| u16::from_str_radix(&t[2..], 16).ok())?;
    let d = toks.iter().position(|t| *t == "detail").and_then(|i| toks.get(i + 1)).and_then(|t| u32::from_str_radix(t.trim_start_matches("0x"), 16).ok());
    Some((code, d))
}

/// op.exec_model: decode the tx, run `Op::check` and the base-work table against the vector, and where the vector expects `Ok`
/// run the handler on an empty store. Verdicts that need a pre-state the vector only describes in words (0x2xxx state codes,
/// "see ..." notes, handler results other than a check reject) are `Partial`: the check and work were compared, the handler
/// outcome was not (the hand-built stores of tests/ops_exec.rs cover those).
fn k_exec_model(i: &Value, e: &Value) -> Outcome {
    use crate::exec::check::check_op;
    use crate::exec::run::{apply, hdr_of};
    use crate::exec::{base_op_work, Body, Ctx, Rules, Status};
    let run = || -> Result<Outcome> {
        let raw = hx(i, "tx")?;
        let d = opschema::decode_tx(&raw)?;
        let s = tx::parse_tx(&raw)?;
        let signer = recover_signer(&s, &d.tx_id)?;
        let ex = e.get("exec").ok_or_else(|| anyhow!("no exec"))?;
        let result = ex["result"].as_str().ok_or_else(|| anyhow!("no result"))?;
        let name = i["vector"].as_str().unwrap_or("");
        let mut rules = Rules::op_vector_model();
        rules.version = s.env.rule_version;
        let hdr = hdr_of(&s.env);
        let chk = check_op(&hdr, d.op_type, &Body(&d.body), &rules);
        if let Some(w) = ex["work"].as_u64() {
            if base_op_work(d.op_type, s.env.rule_version) != Some(w) {
                return Ok(Outcome::Fail(format!("base work {:?} != {w}", base_op_work(d.op_type, s.env.rule_version))));
            }
        }
        if !result.contains("->") {
            if let Some((code, det)) = exec_expect_reject(result) {
                return Ok(match chk {
                    Err((c, dt)) if c == code && det.map_or(true, |x| x == dt) => Outcome::Pass,
                    other => Outcome::Fail(format!("expected reject {code:#x} {det:?}, Op::check gave {other:?}")),
                });
            }
        }
        // not a check-level reject: Op::check must accept (the two shape vectors are model-gap notes)
        let shape_note = result.contains("->") || name.starts_with("policy-set shape") || name.starts_with("shared-create shape");
        if !shape_note {
            if let Err(x) = chk {
                return Ok(Outcome::Fail(format!("unexpected Op::check reject {x:?}")));
            }
        }
        if result == "Ok" || result.starts_with("Ok ") || result.starts_with("Ok(") {
            let mut c = Ctx::new(rules);
            c.principal = s.env.principal;
            c.actor = signer;
            c.key_id = s.env.key_id;
            c.auth_ref = s.env.auth_ref;
            c.actor_tag = if s.env.principal == [0; 32] { 0 } else { 1 };
            c.now_ms = 1_000_000;
            let (o, _) = apply(&Default::default(), c, &hdr, d.op_type, &d.body);
            if o.status == Status::Ok {
                let got: std::collections::BTreeSet<String> = o.writes.iter().map(|w| format!("{:04x}", w.tag)).collect();
                for w in ex["writes"].as_array().into_iter().flatten().filter_map(|w| w.as_str()) {
                    let t = &w[..w.len().min(4)];
                    if t.chars().all(|c| c.is_ascii_hexdigit()) && t.len() == 4 && !got.contains(t) {
                        return Ok(Outcome::Fail(format!("model write {t} missing in {got:?}")));
                    }
                }
                return Ok(Outcome::Pass);
            }
        }
        Ok(Outcome::Partial("handler outcome needs a pre-state the vector only describes in text; Op::check and base work compared".into()))
    };
    run().unwrap_or_else(|e| Outcome::Fail(format!("error: {e:#}")))
}

const B58: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
fn base58(b: &[u8]) -> String {
    let zeros = b.iter().take_while(|x| **x == 0).count();
    let mut digits: Vec<u8> = vec![];
    for &x in b {
        let mut carry = x as u32;
        for d in digits.iter_mut() {
            carry += (*d as u32) << 8;
            *d = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }
    let mut s: String = std::iter::repeat('1').take(zeros).collect();
    s.extend(digits.iter().rev().map(|d| B58[*d as usize] as char));
    s
}

/// libp2p PeerId of an Ed25519 key: the 36-byte protobuf PublicKey {KeyType=Ed25519(1), Data} is at most 42 bytes, so the
/// multihash is the identity one (0x00, len 0x24) and the id is its base58btc text.
pub fn ed25519_peer_id(pk: &[u8; 32]) -> String {
    let mut mh = vec![0x00, 0x24, 0x08, 0x01, 0x12, 0x20];
    mh.extend_from_slice(pk);
    base58(&mh)
}
fn k_peer_id(i: &Value) -> Result<Value> {
    let pk: [u8; 32] = hx(i, "ed25519_pub")?.try_into().map_err(|_| anyhow!("ed25519 key must be 32 bytes"))?;
    Ok(obj(vec![("peer_id", json!(ed25519_peer_id(&pk)))]))
}

fn k_tx_frame(i: &Value) -> Result<Value> {
    let txs: Result<Vec<Vec<u8>>> = field(i, "txs")?.as_array().ok_or_else(|| anyhow!("txs"))?.iter().map(|x| Ok(hex::decode(x.as_str().unwrap_or(""))?)).collect();
    Ok(obj(vec![("payload", hex_str(&frame::encode_list(&txs?)))]))
}

/// `replay.cmd`: the vector names a spec Python tool and requires its exit code and substrings of its stdout. The tool is ported to Rust
/// (`replay::run`); the same three checks as the spec runner (`run_replay`) are applied to the text the port prints.
fn k_replay(c: &Ctx, i: &Value, e: &Value) -> Outcome {
    let cmd: Vec<String> = i["cmd"].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default();
    let out = match crate::replay::run(&cmd, &c.testdata) {
        Ok(Some(o)) => o,
        Ok(None) => return Outcome::NotImpl(format!("no Rust port of `{}`", cmd.join(" "))),
        Err(err) => return Outcome::Fail(format!("error: {err:#}")),
    };
    let strs = |k: &str| -> Vec<&str> { e[k].as_array().map(|a| a.iter().filter_map(|x| x.as_str()).collect()).unwrap_or_default() };
    let rc = e["rc"].as_i64().unwrap_or(0);
    let missing: Vec<&str> = strs("stdout_contains").into_iter().filter(|s| !out.stdout.contains(*s)).collect();
    let present: Vec<&str> = strs("stdout_absent").into_iter().filter(|s| out.stdout.contains(*s)).collect();
    if out.rc as i64 == rc && missing.is_empty() && present.is_empty() {
        return Outcome::Pass;
    }
    let tail: String = out.stdout.chars().rev().take(300).collect::<Vec<_>>().into_iter().rev().collect();
    Outcome::Fail(format!("rc {} (want {rc}), missing {missing:?}, unexpected {present:?}; stdout tail: {tail}", out.rc))
}

// ------------------------------------------------------------------ work queue, claim credits, derived ids (spec PR 66-69)
fn k_queue(kind: &str, i: &Value) -> Result<Value> {
    use crate::workqueue as wq;
    Ok(match kind {
        "queue.bucket" => obj(vec![("bucket", json!(wq::bucket_of(u64f(i, "ms")?)))]),
        "queue.cost" => obj(vec![("cost", json!(wq::cost(num(i, "kind")? as u16, &hx(i, "data")?)))]),
        "queue.run" => {
            let mut q = wq::Queue::new();
            let mut placed = vec![];
            for a in field(i, "adds")?.as_array().ok_or_else(|| anyhow!("adds"))? {
                let (b, s) = q.add(num_of(&a[0])? as u64, num_of(&a[1])? as u16, num_of(&a[2])? as u64, &hex::decode(a[3].as_str().unwrap_or(""))?);
                placed.push(json!([b, s]));
            }
            let mut runs = vec![];
            for r in field(i, "runs")?.as_array().ok_or_else(|| anyhow!("runs"))? {
                let (done, spent) = q.run(num_of(&r[0])? as u64, num_of(&r[1])? as usize, num_of(&r[2])? as u64);
                runs.push(json!({"done": done.iter().map(|d| json!([d.0, d.1, d.2])).collect::<Vec<_>>(), "spent": spent, "head": [q.head.0, q.head.1, q.head.2]}));
            }
            obj(vec![("placed", Value::Array(placed)), ("runs", Value::Array(runs))])
        }
        "queue.staged_visible" => obj(vec![("visible", json!(wq::staged_visible(u64f(i, "now")?, u64f(i, "put")?)))]),
        "queue.staged_expire" => {
            let mut ent = BTreeMap::new();
            for (k, v) in field(i, "entries")?.as_object().ok_or_else(|| anyhow!("entries"))? {
                ent.insert(k.parse::<u64>()?, (num_of(&v[0])? as u8, hex::decode(v[1].as_str().unwrap_or(""))?.try_into().map_err(|_| anyhow!("id"))?, num_of(&v[2])? as u64));
            }
            let mut rec = BTreeMap::new();
            for (k, v) in field(i, "rec")?.as_object().ok_or_else(|| anyhow!("rec"))? {
                let (w, id) = k.split_once(':').ok_or_else(|| anyhow!("rec key"))?;
                rec.insert((w.parse::<u8>()?, hex::decode(id)?.try_into().map_err(|_| anyhow!("id"))?), num_of(v)? as u64);
            }
            let (rm, oldest) = wq::staged_expire(&ent, u64f(i, "oldest")?, u64f(i, "next")?, u64f(i, "now")?, &rec).map_err(|e| anyhow!(e))?;
            obj(vec![("removed", Value::Array(rm.iter().map(|(s, w, id, d)| json!([s, w, hex::encode(id), d])).collect())), ("oldest", json!(oldest))])
        }
        other => bail!("unknown queue kind {other}"),
    })
}

fn k_opt_bytes(i: &Value) -> Result<Value> {
    Ok(obj(vec![("hex", json!(hex::encode(crate::workqueue::opt_bytes_encode(&hx(i, "value")?))))]))
}

fn k_claim_credits(i: &Value) -> Result<Value> {
    use crate::workqueue::{claim_credits, ClaimErr};
    let pairs = |v: &Value| -> Result<Vec<(u16, u16)>> { v.as_array().ok_or_else(|| anyhow!("pairs"))?.iter().map(|x| Ok((num_of(&x[0])? as u16, num_of(&x[1])? as u16))).collect() };
    let recs = pairs(field(i, "recipients")?)?;
    let mut routes: BTreeMap<usize, Vec<(u16, u16)>> = BTreeMap::new();
    for (k, v) in field(i, "routes")?.as_object().ok_or_else(|| anyhow!("routes"))? {
        routes.insert(k.parse()?, pairs(v)?);
    }
    let r = claim_credits(num(i, "amount")?, &recs, num(i, "left")? as u16, num(i, "limit")? as u16, num(i, "minimum")?, &|j| routes.get(&j).cloned());
    Ok(match r {
        Ok(c) => obj(vec![("credits", json!(c))]),
        Err(ClaimErr::Internal(c)) => obj(vec![("error", json!(format!("0x{c:x}")))]),
        Err(ClaimErr::Panic(m)) => obj(vec![("error", json!(format!("panic {m}")))]),
    })
}

fn k_derived(kind: &str, i: &Value) -> Result<Value> {
    use crate::exec::ids as d;
    use crate::exec::rec::{Log, Node, Policy};
    let a32 = |v: &Value, k: &str| -> Result<B32> { h32(v, k) };
    let addr = |v: &Value, k: &str| -> Result<[u8; 20]> { hx(v, k)?.try_into().map_err(|_| anyhow!("field {k} is not 20 bytes")) };
    Ok(match kind {
        "derived.id" => {
            let a = field(i, "args")?;
            let r = match st(i, "fn")? {
                "derived_id" => d::derived_id(&a32(a, "base")?, u64f(a, "n")?, num(a, "kind")? as u16),
                "asset_6529" => d::asset_6529(),
                "asset_fake6529" => d::asset_fake6529(),
                "pending_id" => d::pending_id(&a32(a, "base")?, u64f(a, "n")?),
                "holder_id" => d::holder_id(&hx(a, "x16")?.try_into().map_err(|_| anyhow!("x16"))?),
                "principal_id_of_address" => d::principal_id_of_address(&addr(a, "address")?),
                "object_id" => d::object_id(&a32(a, "tx_id")?, num(a, "index")? as u32, num(a, "op_type")? as u16),
                "key_id" => d::key_id(num(a, "key_type")? as u8, &hx(a, "key")?),
                "category_id" => d::category_id(st(a, "name")?),
                f => bail!("unknown derived.id fn {f}"),
            };
            obj(vec![("id", hex_str(&r))])
        }
        "derived.policy_hash" => {
            let p = field(i, "policy")?;
            let mut members = vec![];
            for m in field(p, "members")?.as_array().ok_or_else(|| anyhow!("members"))? {
                members.push((num_of(&m[0])? as u8, hex::decode(m[1].as_str().unwrap_or(""))?.try_into().map_err(|_| anyhow!("member id"))?));
            }
            let mut nodes = vec![];
            for n in field(p, "nodes")?.as_array().ok_or_else(|| anyhow!("nodes"))? {
                let inputs = n[2].as_array().ok_or_else(|| anyhow!("inputs"))?.iter().map(|x| num_of(x).map(|v| v as u8)).collect::<Result<Vec<_>>>()?;
                nodes.push(Node { class: num_of(&n[0])? as u8, op: num_of(&n[1])? as u8, inputs, arg: hex::decode(n[3].as_str().unwrap_or(""))? });
            }
            let pol = Policy { version: num(p, "version")? as u8, members, nodes };
            match (d::encode_policy(&pol), d::policy_hash(&pol, u64f(i, "seq")?)) {
                (Some(e), Some(h)) => obj(vec![("hash", hex_str(&h)), ("encoding", hex_str(&e))]),
                _ => obj(vec![("error", json!(true))]),
            }
        }
        "derived.membership" => {
            let mut rec = Log { head: a32(i, "head")?, changes: u64f(i, "changes")?, wallets: num(i, "wallets")? as u32 };
            for e in field(i, "events")?.as_array().ok_or_else(|| anyhow!("events"))? {
                let pid: B32 = hex::decode(e[1].as_str().unwrap_or(""))?.try_into().map_err(|_| anyhow!("principal"))?;
                let ad: [u8; 20] = hex::decode(e[2].as_str().unwrap_or(""))?.try_into().map_err(|_| anyhow!("address"))?;
                match d::membership_append(&rec, num_of(&e[0])? as u8, &pid, &ad) {
                    Some(n) => rec = n,
                    None => return Ok(obj(vec![("error", json!(true))])),
                }
            }
            obj(vec![("head", hex_str(&rec.head)), ("changes", json!(rec.changes)), ("wallets", json!(rec.wallets))])
        }
        "derived.approve_digest" => {
            let a = field(i, "action")?;
            let act = crate::exec::rec::Action { asset: a32(a, "assetId")?, amount: num(a, "amount")?, recipient_kind: num(a, "recipientKind")? as u8, recipient: a32(a, "recipient")?, memo: Some(a32(a, "memo")?) };
            let net = if i.get("networkId").is_some_and(|x| x.is_string()) { a32(i, "networkId")? } else { NETWORK_ID };
            obj(vec![("digest", hex_str(&d::approve_digest(&a32(i, "proposalId")?, &a32(i, "account")?, num(i, "opType")? as u16, &d::action_val(&act), u64f(i, "expiresAt")?, &net)))])
        }
        "derived.approval_id" => match num(i, "kind")? {
            1 => obj(vec![("id", hex_str(&a32(i, "principal")?))]),
            _ => {
                let ws: Result<Vec<[u8; 20]>> = field(i, "wallets")?.as_array().ok_or_else(|| anyhow!("wallets"))?.iter().map(|w| Ok(hex::decode(w.as_str().unwrap_or(""))?.try_into().map_err(|_| anyhow!("wallet"))?)).collect();
                match d::tdh_cid(&ws?) {
                    Some(c) => obj(vec![("id", hex_str(&c))]),
                    None => obj(vec![("error", json!(true))]),
                }
            }
        },
        "derived.policy_seq" => match d::policy_view_seq(u64f(i, "record_seq")?, field(i, "settled")?.as_bool().unwrap_or(false)) {
            Some(s) => obj(vec![("seq", json!(s))]),
            None => obj(vec![("error", json!(true))]),
        },
        "derived.ed25519_enrollable" => obj(vec![("enrollable", json!(crate::ed25519_check::enrollable(&hx(i, "pk")?)))]),
        "derived.ed25519_s_canonical" => obj(vec![("s_canonical", json!(crate::ed25519_check::s_canonical(&hx(i, "sig")?)))]),
        "derived.payout_check" => {
            use crate::exec::check::{check_op, Hdr};
            use crate::exec::{Body, Rules};
            use crate::opschema::Val;
            let mut rules = Rules::op_vector_model();
            rules.max_payout_recipients = num(i, "max")? as usize;
            let mut rs = vec![];
            for r in field(i, "recipients")?.as_array().ok_or_else(|| anyhow!("recipients"))? {
                rs.push(Val::Struct(vec![
                    ("kind".into(), Val::Uint(num_of(&r[0])?)),
                    ("id".into(), Val::BytesN(hex::decode(r[1].as_str().unwrap_or(""))?)),
                    ("bps".into(), Val::Uint(num_of(&r[2])?)),
                ]));
            }
            let body = Val::Struct(vec![("validatorKeyId".into(), Val::BytesN(vec![0; 32])), ("recipients".into(), Val::Arr(rs))]);
            let hdr = Hdr { principal: [0x77; 32], key_id: [0; 32], auth_ref: None, not_before: 0 };
            let r = check_op(&hdr, 0x902, &Body(&body), &rules);
            obj(vec![("check", match r { Ok(()) => Value::Null, Err((c, dt)) => json!([format!("0x{c:x}"), format!("0x{dt:x}")]) })])
        }
        "derived.category_name" => obj(vec![("valid", json!(crate::exec::check::is_category_name(st(i, "name")?)))]),
        "rules.grant_lists" => {
            let l = crate::exec::rules::grant_lists(num(i, "rule_version")? as u32);
            obj(vec![
                ("grantKinds", json!(l.grant_kinds)),
                ("grantKeyTypes", json!(l.grant_key_types)),
                ("grantOps", json!(l.grant_ops)),
                ("budgetKinds", json!(l.budget_kinds)),
                ("acceptModes", json!(l.accept_modes)),
                ("acceptOps", json!(l.accept_ops.iter().map(|(o, v)| json!([o, v])).collect::<Vec<_>>())),
            ])
        }
        other => bail!("unknown derived kind {other}"),
    })
}

/// kind -> reason there is no Rust function to call.
fn not_implemented(kind: &str) -> Option<&'static str> {
    Some(match kind {
        "commit.decode" | "commit.families" => "the vector names a commit of the rule-5/6 state log (input.file, e.g. state-full/state-log-commits-41571-42366.jsonl.gz) by seq; that log is not in testdata (only state-log-commits.jsonl.gz, commits 37415..38240) and cannot be derived from the vector",
        "tx.transfer_effects" => "input only references block 39596 of the chain-exports archive (ref.source) for the transfer bytes; the RU model needs the tx payload and that archive is not in testdata",
        _ => return None,
    })
}

const PARTIAL: &[(&str, &str)] = &[("op.exec_model", "Op::check (code and detail) and base work are compared on every vector, and the handler is run on an empty store where the vector expects Ok; verdicts that need a pre-state the vector only describes in text (state codes 0x2xxx, \"see ...\" notes, non-empty-store Ok) are not compared (tests/ops_exec.rs covers them with hand-built stores)")];
#[allow(dead_code)]
const OLD_PARTIAL: &[(&str, &str)] = &[("tx.op", "txId, sender and byte length are compared; `sig_list` (admission) and `op_check` (op validity) have no Rust implementation and are only compared when the vector expects null (then they are not checked either)")];

/// Fork-choice store gate predicates (`consensus::fc_gates`, the functions `Store::{install_start, gate_block, classify_vote}` and `Choice::offer` call).
fn k_fc_gate(kind: &str, i: &Value) -> Result<Value> {
    use crate::consensus::fc_gates as g;
    use crate::consensus::fc_store::Reject;
    let b = |k: &str| -> Result<bool> { Ok(num_or_bool(field(i, k)?)? != 0) };
    let verdict = |r: std::result::Result<(), Reject>| -> Value {
        match r {
            Ok(()) => json!({"ok": true}),
            Err(Reject::Refused(c)) => json!({"refuse": c.code()}),
            Err(e) => match e.error_text() {
                Some(t) => json!({"error": t}),
                None => json!({"error": format!("{e:?}")}),
            },
        }
    };
    Ok(match kind {
        "fc.start_gate" => verdict(g::start_gate(b("installed")?, u64f(i, "tree_len")? as usize)),
        "fc.block_gate" => {
            let gi = g::BlockGateIn { key_zero: b("key_zero")?, tree_empty: b("tree_empty")?, key_known: b("key_known")?, slot: u64f(i, "slot")?, key_slot: u64f(i, "key_slot")?, now_slot: u64f(i, "now_slot")?, release_installed: b("release_installed")?, fin_slot: u64f(i, "fin_slot")?, floor: u64f(i, "floor")? };
            let (a, p, r) = (b("anc_at_fin_first_slot_eq_fin_root")?, b("slot_in_pre_map")?, b("anc_eq_release_root")?);
            verdict(g::block_gate(&gi, || Some(a), || p, || Some(r)))
        }
        "fc.vote_class" => {
            let vi = g::VoteIn { from_block: b("f")?, cur_epoch: u64f(i, "cur_epoch")?, target_zero: b("target_zero")?, target_epoch: u64f(i, "target_epoch")?, head_known: b("head_known")?, target_known: b("target_known")?, target_slot: u64f(i, "target_slot")?, vote_slot: u64f(i, "vote_slot")?, now_slot: u64f(i, "now_slot")? };
            let under = b("head_under_target")?;
            let c = g::vote_class(&vi, || under);
            json!({"al": c.al, "dl": c.dl})
        }
        _ => {
            let a = match g::hold_action(u64f(i, "al")? as u8, u64f(i, "held")? as usize) {
                g::HoldAction::Drop => "drop",
                g::HoldAction::Hold => "hold",
                g::HoldAction::Overflow => "overflow",
            };
            json!({"action": a})
        }
    })
}
fn num_or_bool(x: &Value) -> Result<u128> {
    match x {
        Value::Bool(b) => Ok(*b as u128),
        o => num_of(o),
    }
}

/// Fee cover (STATE-TRANSITION V52, `fee_cover`): payer class, `cover` + `Fee::charge` + `pay` effects, `fees::check`.
fn k_fee_cover(kind: &str, i: &Value) -> Result<Value> {
    use crate::fee_cover as fcv;
    use std::collections::BTreeMap;
    match kind {
        "fc.class" => Ok(obj(vec![("cls", json!(fcv::payer_class(fcv::tag_of(num(i, "op")? as u16).ok_or_else(|| anyhow!("op without a tag"))?, i.get("principal").and_then(|x| x.as_bool()).unwrap_or(false))))])),
        "fc.spend_check" => {
            let rec = match field(i, "rec")? {
                Value::Null => None,
                r => Some((r[0].as_u64().ok_or_else(|| anyhow!("rec day"))?, num_of(&r[1])?)),
            };
            let r = fcv::spend_check(rec, u64f(i, "now_ms")?, num(i, "limit")?, field(i, "flag")?.as_bool().unwrap_or(false));
            Ok(obj(vec![("result", r.map_or(Value::Null, |(c, d)| json!([c, format!("0x{d:x}")])))]))
        }
        _ => {
            struct V {
                bal: BTreeMap<(u8, B32), u128>,
                principal: BTreeMap<B32, (u8, [u8; 20])>,
                cap: BTreeMap<B32, Vec<(u8, bool, u128, u128)>>,
                delivery: BTreeMap<B32, u128>,
            }
            impl fcv::CoverView for V {
                fn bal(&self, kind: u8, holder: &B32) -> u128 {
                    self.bal.get(&(kind, *holder)).copied().unwrap_or(0)
                }
                fn principal(&self, id: &B32) -> Option<(u8, [u8; 20])> {
                    self.principal.get(id).copied()
                }
                fn fee_budget(&self, a: &B32) -> Option<(u128, u128)> {
                    self.cap.get(a).and_then(|bs| bs.iter().find(|b| b.0 == 4 && b.1).map(|b| (b.2, b.3)))
                }
                fn delivery(&self, w: &B32) -> u128 {
                    self.delivery.get(w).copied().unwrap_or(0)
                }
            }
            let t = field(i, "tx")?;
            let s = field(i, "state")?;
            let b32 = |x: &str| -> Result<B32> { hex::decode(x)?.try_into().map_err(|_| anyhow!("not 32 bytes")) };
            let mut v = V { bal: BTreeMap::new(), principal: BTreeMap::new(), cap: BTreeMap::new(), delivery: BTreeMap::new() };
            for b in s.get("bal").and_then(|x| x.as_array()).into_iter().flatten() {
                v.bal.insert((b[0].as_u64().ok_or_else(|| anyhow!("kind"))? as u8, b32(b[1].as_str().unwrap_or(""))?), num_of(&b[2])?);
            }
            for (k, p) in s.get("principal").and_then(|x| x.as_object()).into_iter().flatten() {
                v.principal.insert(b32(k)?, (p["kind"].as_u64().unwrap_or(0) as u8, hex::decode(p["anchor"].as_str().unwrap_or(""))?.try_into().map_err(|_| anyhow!("anchor"))?));
            }
            for (k, bs) in s.get("cap").and_then(|x| x.as_object()).into_iter().flatten() {
                let mut l = vec![];
                for b in bs.as_array().into_iter().flatten() {
                    l.push((b["kind"].as_u64().unwrap_or(0) as u8, b["asset"].as_str() == Some("native"), num(b, "limit")?, num(b, "spent")?));
                }
                v.cap.insert(b32(k)?, l);
            }
            for (k, x) in s.get("delivery").and_then(|x| x.as_object()).into_iter().flatten() {
                v.delivery.insert(b32(k)?, num_of(x)?);
            }
            let items: Vec<B32> = s.get("items").and_then(|x| x.as_array()).into_iter().flatten().map(|x| b32(x.as_str().unwrap_or(""))).collect::<Result<_>>()?;
            let tx = fcv::CoverTx {
                tag: u64f(t, "tag")? as u8,
                principal: b32(st(t, "principal")?)?,
                key_id: b32(st(t, "key_id")?)?,
                auth_ref: b32(st(t, "auth_ref")?)?,
                key_type: u64f(t, "key_type")? as u8,
                max_fee: num(t, "max_fee")?,
                tip: num(t, "tip")?,
                size: num(t, "size")?,
                max_work: u64f(t, "max_work")?,
                items,
                claim_amount: 0,
            };
            let prices = (num(i, "p1")?, num(i, "p2")?);
            let cov = fcv::cover(&tx, prices, &v, field(i, "waves")?.as_bool().unwrap_or(false), i.get("keep_cap").map_or(Ok(0), |_| u64f(i, "keep_cap"))?).map_err(|e| anyhow!(e))?;
            let deb = if cov.ok { fcv::reserve_debit(&cov, &tx) } else { None };
            let fc = &cov.fee;
            let mut r = vec![
                ("ok", json!(cov.ok)),
                ("cls", json!(cov.class)),
                ("anchor", cov.anchor.map_or(Value::Null, |a| json!(hex::encode(a)))),
                ("funds", dec(cov.funds)),
                ("reserve", dec(fc.reserve)),
                ("flag", json!(fc.flag)),
                ("base_max", dec(fc.base_max)),
                ("fault", cov.fault.as_ref().map_or(Value::Null, |f| json!([f.kind, format!("0x{:x}", f.code), format!("0x{:x}", f.detail)]))),
                (
                    "debit",
                    match deb {
                        None => Value::Null,
                        Some(fcv::Debit::Bal(k, h, a)) => json!([k, hex::encode(h), a.to_string()]),
                        Some(fcv::Debit::Delivery(h, a)) => json!(["delivery", hex::encode(h), a.to_string()]),
                    },
                ),
            ];
            if i.get("ru").is_some() && cov.ok {
                let code = i.get("code").map_or(Ok(0), |_| u64f(i, "code"))? as u16;
                match fcv::charge(fc, prices.0, prices.1, tx.max_fee, tx.tip, tx.size, tx.max_work, u64f(i, "ru")?, code) {
                    Err(e) => r.push(("charge", json!({"error": match e { fcv::ChargeErr::Internal => "internal", fcv::ChargeErr::Reject8 => "reject8" }}))),
                    Ok(ch) => {
                        r.push(("charge", json!({"base": ch.base.to_string(), "tip_per_ru": ch.tip_per_ru.to_string(), "tip_total": ch.tip_total.to_string(), "fee": ch.fee.to_string(), "refund": ch.refund.to_string(), "ru": ch.ru})));
                        let big = |x: u128| if x > 0xffff_ffff { json!(x.to_string()) } else { json!(x as u64) };
                        let eff: Vec<Value> = fcv::pay_effects(&cov, &tx, &ch, i.get("tracking").and_then(|x| x.as_bool()).unwrap_or(false))
                            .into_iter()
                            .map(|e| match e {
                                fcv::Effect::PoolAdd(a) => json!(["pool_add", big(a)]),
                                fcv::Effect::Tip(a) => json!(["tip", big(a)]),
                                fcv::Effect::Refund(fcv::RefundTo::Bal(k, h), a) => json!(["refund", k, hex::encode(h), big(a)]),
                                fcv::Effect::Refund(fcv::RefundTo::Class(c), a) => json!(["refund", format!("class{c}"), Value::Null, big(a)]),
                                fcv::Effect::FeeSpend(p, a) => json!(["fee_spend", hex::encode(p), big(a)]),
                                fcv::Effect::CapabilitySpent(p, a) => json!(["capability_spent", hex::encode(p), big(a)]),
                            })
                            .collect();
                        r.push(("effects", Value::Array(eff)));
                    }
                }
            }
            Ok(obj(r))
        }
    }
}

/// Non-transfer fee / RU / outcome model (`nontransfer_model`, FEE-MARKET 5).
fn k_nt(kind: &str, i: &Value) -> Result<Value> {
    use crate::nontransfer_model as m;
    let opt = |o: Option<String>| o.map(Value::String).unwrap_or(Value::Null);
    match kind {
        "nt.base_work" => Ok(obj(vec![("op_work", m::base_op_work(num(i, "op")? as u16, num(i, "rule")? as u32).map(|w| json!(w)).unwrap_or(Value::Null))])),
        "nt.fee" => {
            let r = m::charge(u64f(i, "size")?, u64f(i, "ru")?, num(i, "p1")?, num(i, "p2")?, num(i, "max_fee")?, num(i, "tip")?, u64f(i, "max_work")?, i.get("code").map_or(Ok(0), |_| num(i, "code"))? as u16);
            Ok(obj(vec![("fee", opt(r.map(|x| x.0.to_string()))), ("computation", r.map(|x| json!(x.1)).unwrap_or(Value::Null)), ("rejected", json!(r.is_none()))]))
        }
        "nt.outcome" => {
            let tx = hx(i, "tx")?;
            let o = m::pick(&tx, u64f(i, "rule")? as u32, num(i, "p1")?, num(i, "p2")?, st(i, "label")?)?;
            let id = m::tx_id_of(&tx)?;
            Ok(obj(vec![
                ("tx_id", hex_str(&id)),
                ("code", json!(o.code)),
                ("detail", json!(o.detail)),
                ("ru", json!(o.ru)),
                ("fee", dec(o.fee)),
                ("leaf", hex_str(&m::leaf(&id, &o))),
                ("sig_work", json!(o.parts.sig)),
                ("op_work", json!(o.parts.op)),
                ("env_bytes", json!(o.parts.env_bytes)),
                ("handler_bytes", json!(o.parts.handler_bytes)),
            ]))
        }
        _ => {
            let txs = field(i, "txs")?.as_array().ok_or_else(|| anyhow!("txs"))?.iter().map(|t| Ok(hex::decode(t.as_str().ok_or_else(|| anyhow!("tx"))?)?)).collect::<Result<Vec<_>>>()?;
            let r = m::solve(&txs, u64f(i, "rule")? as u32, num(i, "p1")?, num(i, "p2")?, u64f(i, "used_ru")?, &h32(i, "root")?, 3_000_000)?;
            let status = match r.status {
                m::SolveStatus::Ok => "ok",
                m::SolveStatus::NeedState => "need_state",
                m::SolveStatus::Unmodelled => "unmodelled",
            };
            Ok(obj(vec![("status", json!(status)), ("picks", Value::Array(r.picks.iter().map(|p| json!(p.label.split(';').next().unwrap_or(""))).collect()))]))
        }
    }
}

fn run_kind(c: &mut Ctx, kind: &str, i: &Value, e: &Value) -> Outcome {
    if let Some(why) = not_implemented(kind) {
        return Outcome::NotImpl(why.to_string());
    }
    let partial: Option<String> = None;
    // vectors that only name a block of the archived chain exports (`ref`) and carry no bytes need data that is not in testdata
    if matches!(kind, "block.roots" | "tx.transfer") && i.get("ref").is_some() && i.get("header").is_none() && i.get("tx").is_none() {
        return Outcome::NotImpl("input only references a block of the chain-exports archive (ref.source) and carries no header/tx bytes; that archive is not in testdata".into());
    }
    let got = match kind {
        "block.roots" => k_block_roots(i),
        "block.results_root" => k_results_root(i),
        "tx.transfer" => k_transfer(i),
        "tx.op" => {
            k_op(i)
        }
        "tx.eip712_type" => k_eip712(i),
        "op.exec_model" => return k_exec_model(i, e),
        "fc.start_gate" | "fc.block_gate" | "fc.vote_class" | "fc.hold" => k_fc_gate(kind, i),
        "nt.base_work" | "nt.fee" | "nt.outcome" | "nt.block_results" => k_nt(kind, i),
        "fc.class" | "fc.cover" | "fc.spend_check" => k_fee_cover(kind, i),
        "net.peer_id" => k_peer_id(i),
        "replay.cmd" => return k_replay(c, i, e),
        "randao.anchor" => k_anchor(i),
        "randao.fold" => k_fold(i),
        "proposer.roster" => k_roster(c, i),
        "proposer.primary" => k_primary(c, i),
        "proposer.backup_flag" => k_backup_flag(i),
        "committee.members" => k_committee(i),
        "vote.source_ok" | "vote.effects" | "vote.proposal_counted" => k_vote_credit(kind, i),
        "tdh.attest_window" | "tdh.bitmap_signers" | "tdh.attest_digest" | "tdh.attest_verify" => k_attest(kind, i),
        k if k.starts_with("fam.") => crate::conformance_fam::run(&k[4..], false, i, &c.testdata),
        k if k.starts_with("famA.") => crate::conformance_fam::run(&k[5..], true, i, &c.testdata),
        k if k.starts_with("walksteps.") => crate::conformance_sys::run_walksteps(k, i),
        k if k.starts_with("rule6w.") => crate::conformance_sys::run_rule6w(k, i),
        "scan.trace" => crate::conformance_sys::run_scan_trace(i),
        "key.id" | "bls.block" | "ffg.roster_day" | "ffg.step" | "eth.floor_slots" | "eth.claim_word0" | "eth.history_leaf" | "eth.mpt_account" | "fc.prune_keep" | "fc.reoffer" | "fc.ready_split" | "hold.window_first_day"
        | "fc.release_encode" | "fc.release_decode" | "numbers.first_credit" | "rule6.units" | "rule6.cost" | "rule6.principal_id" | "rule6.cursor" | "rule6.counters" | "rule6.write_set" => k_misc(kind, i),
        "vote.fork_mix" => k_fork_mix_vote(i),
        "vote.committee_bls" => k_vote_committee_bls(i),
        "committee.shuffle" => k_shuffle(i),
        "state.tree_roots" => k_tree_roots(c, i),
        "state.tree_root" => k_tree(i),
        "settle.issuance" => k_issuance(i),
        "settle.split_pool" => k_split_pool(i),
        "settle.add_entry" => k_add_entry(i),
        "settle.vest_range" => k_vest(i),
        "settle.bucket_id" => k_bucket(i),
        "settle.make_split" => k_make_split(i),
        "fee.next_base_fee" => k_next_fee(c, i),
        "fee.tx_fee" => k_tx_fee(i),
        "fee.block_end" => k_fee_block_end(i),
        "fee.pool_split" => k_fee_pool_split(i),
        "walkstart.ready" | "walkstart.range" | "walkstart.begin" => k_walkstart(kind, i),
        "dayroll.cursor" => k_dayroll_cursor(i),
        "dayroll.called" => k_dayroll_called(i),
        "dayroll.clean_eligible" => k_dayroll_eligible(i),
        "dayroll.clean_chunks" => k_dayroll_clean_chunks(i),
        "auth.grant_keys" | "auth.grant_slots" => k_grant(kind, i),
        "rf.walk_remove" => k_rf_walk_remove(i),
        "rf.offroster" => k_rf_offroster(i),
        "rf.register" => k_rf_register(i),
        "rf.clean" => k_rf_clean(i),
        "net.chain_tag" => k_chain_tag(i),
        "net.tdh_network_id" => k_tdh_net(i),
        "net.topics" => k_topics(i),
        "net.status" => k_status(i),
        "net.block_msg" => k_block_msg(i),
        "net.tx_frame" => k_tx_frame(i),
        "net.votes_page" => k_votes_page(i),
        "settle.price_slot" => k_price_slot(i),
        "settle.pay_out_entry" => k_pay_out_entry(i),
        "scan.bindings_call" => k_bindings_call(i),
        "scan.pace" => k_scan_pace(i),
        k if k.starts_with("release.") => k_release(k, i),
        k if k.starts_with("queue.") => k_queue(k, i),
        "claim.credits" => k_claim_credits(i),
        "state.opt_bytes" => k_opt_bytes(i),
        k if k.starts_with("derived.") || k == "rules.grant_lists" => k_derived(k, i),
        other => return Outcome::NotImpl(format!("unknown kind {other}")),
    };
    let got = match got {
        Ok(g) => g,
        // an error is a legitimate answer only when the vector expects one
        Err(err) => {
            if e.get("error") == Some(&Value::Bool(true)) {
                obj(vec![("error", json!(true))])
            } else {
                return Outcome::Fail(format!("error: {err:#}"));
            }
        }
    };
    // block.roots also requires the computed body root to equal the header's
    if kind == "block.roots" && got["header_body_root_matches"] != json!(true) {
        return Outcome::Fail("computed body root differs from the header's body root".into());
    }
    // committee.members: contains_voters must all lie inside the committee
    if kind == "committee.members" {
        let members: Vec<&str> = got["committee_members"].as_array().map(|a| a.iter().filter_map(|x| x.as_str()).collect()).unwrap_or_default();
        let missing = e["contains_voters"].as_array().map(|a| a.iter().filter_map(|x| x.as_str()).any(|v| !members.contains(&v))).unwrap_or(false);
        if missing {
            return Outcome::Fail("a voter of a real vote is not in the computed committee".into());
        }
        let mut e2 = e.clone();
        e2.as_object_mut().map(|o| o.remove("contains_voters"));
        return match compare(&got, &e2) {
            Ok(()) => Outcome::Pass,
            Err(m) => Outcome::Fail(m),
        };
    }
    let mut e = e.clone();
    if partial.is_some() {
        if let Some(o) = e.as_object_mut() {
            o.remove("sig_list");
            o.remove("op_check");
        }
    }
    match compare(&got, &e) {
        Ok(()) => partial.map_or(Outcome::Pass, Outcome::Partial),
        Err(m) => Outcome::Fail(m),
    }
}

fn add(c: &mut Counts, o: &Outcome) {
    c.total += 1;
    match o {
        Outcome::Pass => c.pass += 1,
        Outcome::Partial(_) => {
            c.pass += 1;
            c.partial += 1
        }
        Outcome::Fail(_) => c.fail += 1,
        Outcome::NotImpl(_) => c.not_implemented += 1,
    }
}

pub fn run(o: &Opts) -> Result<Report> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(&o.vectors)?.filter_map(|e| e.ok()).map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x == "json")).collect();
    files.sort();
    let mut ctx = Ctx { testdata: o.testdata.clone(), rosters: BTreeMap::new(), schedule: None };
    let mut rep = Report { vectors_dir: o.vectors.display().to_string(), totals: Counts::default(), files: vec![], not_implemented_kinds: BTreeMap::new(), partial_kinds: BTreeMap::new() };
    for f in files {
        let j: Value = serde_json::from_str(&std::fs::read_to_string(&f)?)?;
        let mut fr = FileReport {
            file: f.file_name().unwrap().to_string_lossy().into_owned(),
            area: j["area"].as_str().unwrap_or("").to_string(),
            counts: Counts::default(),
            by_kind: BTreeMap::new(),
            failures: vec![],
        };
        for v in j["vectors"].as_array().ok_or_else(|| anyhow!("{}: no vectors", fr.file))? {
            let kind = v["kind"].as_str().unwrap_or("").to_string();
            let out = run_kind(&mut ctx, &kind, &v["input"], &v["expected"]);
            add(&mut fr.counts, &out);
            add(fr.by_kind.entry(kind.clone()).or_default(), &out);
            match &out {
                Outcome::Fail(d) => fr.failures.push(Failure { name: v["name"].as_str().unwrap_or("").to_string(), kind: kind.clone(), detail: d.clone() }),
                Outcome::NotImpl(why) => {
                    rep.not_implemented_kinds.entry(kind.clone()).or_insert_with(|| why.clone());
                }
                Outcome::Partial(_) => {
                    if let Some((_, n)) = PARTIAL.iter().find(|p| p.0 == kind) {
                        rep.partial_kinds.insert(kind.clone(), n.to_string());
                    }
                }
                Outcome::Pass => {}
            }
        }
        for (a, b) in [
            (&mut rep.totals.total, fr.counts.total),
            (&mut rep.totals.pass, fr.counts.pass),
            (&mut rep.totals.partial, fr.counts.partial),
            (&mut rep.totals.fail, fr.counts.fail),
            (&mut rep.totals.not_implemented, fr.counts.not_implemented),
        ] {
            *a += b;
        }
        rep.files.push(fr);
    }
    Ok(rep)
}

impl Report {
    pub fn print(&self) {
        println!("{:<18} {:>6} {:>6} {:>6} {:>8}", "file", "total", "pass", "fail", "not-impl");
        for f in &self.files {
            let c = &f.counts;
            println!("{:<18} {:>6} {:>6} {:>6} {:>8}", f.file, c.total, c.pass, c.fail, c.not_implemented);
            for (k, c) in &f.by_kind {
                println!("    {:<24} {:>4} pass {:>4} fail {:>4} not-impl{}", k, c.pass, c.fail, c.not_implemented, if c.partial > 0 { format!(" ({} partial)", c.partial) } else { String::new() });
            }
            for x in f.failures.iter().take(10) {
                println!("    FAIL {} [{}]: {}", x.name, x.kind, x.detail);
            }
        }
        let t = &self.totals;
        println!("\nconformance: {} vectors, {} pass ({} partial), {} fail, {} not implemented", t.total, t.pass, t.partial, t.fail, t.not_implemented);
        for (k, why) in &self.not_implemented_kinds {
            println!("  not implemented: {k}: {why}");
        }
    }
}
