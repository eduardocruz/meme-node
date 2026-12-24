//! 0x1001 MODEL_REGISTER and 0x1002 MODEL_WITHDRAW (6529 AI's model list, rule 12+): the ModelEntry record (0x1201), the step-6 checks and the handlers.
//!
//! Source: the official 6529 Validator 0.31.18 (https://github.com/6529-Collections/6529-validator, commit bd0c606, Apache-2.0, Copyright 6529 Collections), re-expressed here, not copied:
//! `chain-tx/src/ai_models.rs` (bodies, constants, `check_register`, `check_withdraw`, `model_id`), `chain-exec/src/handlers/ai_models.rs` (`register`, `withdraw`), `chain-exec/src/typed/ai_models.rs` (the record),
//! `chain-exec/src/numbers.rs` (a re-listed entry keeps its number).
//! Status: compared with the official handlers on made-up inputs (`tests/official_cases.rs`); NOT verified on a real block until block 63,536 is replayed.
//! Not modelled: an AuditRef (rule 12 takes none at step 6; a later rule opens it).
use super::check::{Chk, BOUND, CID, ENUM, FIELD};
use super::member::{number_of, numbers_assign};
use super::rec::*;
use super::{fail, Body, Exec, Res, R};
use crate::hash::{k, t, u, B32};

const REGISTERED: u8 = 1;
const WITHDRAWN: u8 = 2;
const N_MODEL: u8 = 13;
const MODEL_ENTRY_KIND: u64 = 0x1201;
const INPUTS_ALL: u128 = 0x0f;
const OUTPUTS_ALL: u128 = 0x03ff;
const CONDITIONS_ALL: u128 = 0x7fff;
const ENGINES_ALL: u128 = 0x01ff;
const ENGINES_UPSTREAM: u128 = 1 << 7;

fn d(f: u32) -> u32 { f << 16 }
fn e<T>(code: u16, f: u32) -> Result<T, (u16, u32)> { Err((code, d(f))) }
pub fn entry_key(id: &B32) -> Vec<u8> { key(0x1201, &[id]) }

/// `raw_digest`: the last 32 bytes of a valid 36-byte Cid whose codec is raw (0x55).
fn raw_digest(c: &[u8]) -> Option<&[u8]> { (c.len() == 36 && super::check::is_cid(c) && c[1] == 0x55).then(|| &c[4..]) }

/// `check_register`, checks 1 to 15 in field order.
pub fn check_register(b: &Body) -> Chk {
    let (kind, inputs, outputs, engines) = (b.u("kind"), b.u("inputs"), b.u("outputs"), b.u("engines"));
    if !(1..=2).contains(&kind) { return e(ENUM, 1); }
    let model = kind == 1;
    if inputs & !INPUTS_ALL != 0 || (inputs != 0) != model { return e(FIELD, 2); }
    if outputs & !OUTPUTS_ALL != 0 || (outputs != 0) != model { return e(FIELD, 3); }
    let files_cid = b.bytes("filesCid");
    if !(files_cid.is_empty() || super::check::is_cid(&files_cid)) { return e(CID, 4); }
    let files = !files_cid.is_empty();
    let upstream = engines == ENGINES_UPSTREAM;
    if files == upstream { return e(FIELD, 4); }
    if b.u("cidProfile") > 2 { return e(ENUM, 5); }
    if (b.u("cidProfile") != 0) != files { return e(FIELD, 5); }
    if (b.b32("filesRoot") != Z32) != files { return e(FIELD, 6); }
    if (b.u("totalBytes") != 0) != files { return e(FIELD, 7); }
    if b.u("licenseId") > 5 { return e(ENUM, 8); }
    let lc = b.u("licenseClass");
    if !(1..=4).contains(&lc) { return e(ENUM, 9); }
    if (lc == 4) != upstream { return e(FIELD, 9); }
    let cond = b.u("conditions");
    if cond & !CONDITIONS_ALL != 0 || (lc == 1 && cond & !1 != 0) { return e(FIELD, 10); }
    if engines & !ENGINES_ALL != 0 || (engines != 0) != model { return e(FIELD, 11); }
    let mc = b.bytes("manifestCid");
    if !super::check::is_cid(&mc) { return e(CID, 12); }
    let Some(digest) = raw_digest(&mc) else { return e(FIELD, 12) };
    if b.b32("manifestSha256")[..] != *digest { return e(FIELD, 13); }
    let rel = b.u("relation");
    if rel > 5 { return e(ENUM, 15); }
    if (rel != 0) != (b.b32("baseModelId") != Z32) { return e(FIELD, 15); }
    if !b.raw_arr("auditRef").is_empty() { return e(BOUND, 16); }
    Ok(())
}
pub fn check_withdraw(b: &Body) -> Chk { if b.b32("modelId") == Z32 { return e(FIELD, 1); } Ok(()) }

/// `model_id`: DerivedId(keccak256(body CE), 0, 0x1201). The body CE is the fields in order, each encoded by the op's schema.
fn model_id(b: &Body) -> Result<B32, Res> {
    let s = crate::opschema::schema();
    let (_, fields) = s.op(0x1001, 1).map_err(|_| Res::Internal("no schema for MODEL_REGISTER"))?;
    let mut ce = vec![];
    for (name, ty) in fields.iter() { crate::opschema::encode(ty, b.f(name), s, &mut ce).map_err(|_| Res::Internal("a MODEL_REGISTER body that does not re-encode"))?; }
    Ok(k(&[&t("6529.DerivedId.v1"), &k(&[&ce]), &u(0u64), &u(MODEL_ENTRY_KIND)]))
}

fn enc_entry(registrant: &B32, status: u8, b: &Body, registered_at: u64, withdrawn_at: u64) -> Vec<u8> {
    W::rec(0x1201).raw(registrant).u8(status).u8(b.u("kind") as u8).u8(b.u("inputs") as u8).u16(b.u("outputs") as u16).bytes(&b.bytes("filesCid")).u8(b.u("cidProfile") as u8).raw(&b.b32("filesRoot")).u64(b.u("totalBytes") as u64)
        .u16(b.u("licenseId") as u16).u8(b.u("licenseClass") as u8).u32(b.u("conditions") as u32).u16(b.u("engines") as u16).bytes(&b.bytes("manifestCid")).raw(&b.b32("manifestSha256")).raw(&b.b32("baseModelId")).u8(b.u("relation") as u8)
        .u32(0).u64(registered_at).u64(withdrawn_at).done()
}
fn dec_head(v: &[u8]) -> Option<(B32, u8)> { let mut r = Rd::val(v)?; Some((r.b32()?, r.u8()?)) }

fn signer(ex: &Exec) -> R {
    // the wallet of an address account signs with principal zero (`wallet_only` and `principal_zero_only`)
    if ex.ctx.actor_tag == 0 && ex.ctx.principal == Z32 { Ok(()) } else { Err(Res::Internal("a signer step 5 refuses for a model-list operation")) }
}

/// 0x1001 (`handlers::ai_models::register`).
pub fn register(ex: &mut Exec, b: &Body) -> R {
    signer(ex)?;
    let id = model_id(b)?;
    let ek = entry_key(&id);
    if let Some(v) = ex.get(&ek) {
        if dec_head(v).ok_or(Res::State("a ModelEntry that does not decode"))?.1 == REGISTERED { return fail(0x1003, 0); }
    }
    let base = b.b32("baseModelId");
    if base != Z32 {
        let Some(bv) = ex.get(&entry_key(&base)) else { return fail(0x1002, d(14)) };
        if dec_head(bv).ok_or(Res::State("a ModelEntry that does not decode"))?.1 != REGISTERED { return fail(0x100f, d(14)); }
    }
    let registrant = ex.ctx.key_id;
    let now = ex.ctx.now_ms;
    ex.put(ek, enc_entry(&registrant, REGISTERED, b, now, 0));
    if number_of(ex, N_MODEL, &Z32, &id).is_none() { numbers_assign(ex, N_MODEL, &Z32, &id); }
    Ok(())
}

/// 0x1002 (`handlers::ai_models::withdraw`).
pub fn withdraw(ex: &mut Exec, b: &Body) -> R {
    signer(ex)?;
    let ek = entry_key(&b.b32("modelId"));
    let Some(v) = ex.get(&ek).cloned() else { return fail(0x1002, d(1)) };
    let (registrant, status) = dec_head(&v).ok_or(Res::State("a ModelEntry that does not decode"))?;
    if registrant != ex.ctx.key_id { return fail(0x1004, d(1)); }
    if status != REGISTERED { return fail(0x100f, d(1)); }
    let mut nv = v;
    nv[4 + 32] = WITHDRAWN;
    let n = nv.len();
    nv[n - 8..].copy_from_slice(&ex.ctx.now_ms.to_be_bytes());
    ex.put(ek, nv);
    Ok(())
}

pub fn wants(op: u16, get: super::r7::Get, b: &Body, tx_id: &B32) -> Vec<Vec<u8>> {
    let _ = tx_id;
    let mut w = vec![];
    match op {
        0x1001 => {
            if let Ok(id) = model_id(b) { w.extend([entry_key(&id), key(0x0003, &[&[N_MODEL], &Z32]), key(0x0005, &[&[N_MODEL], &Z32, &id])]); }
            let base = b.b32("baseModelId");
            if base != Z32 { w.push(entry_key(&base)); }
        }
        _ => { let id = b.b32("modelId"); w.push(entry_key(&id)); let _ = get; }
    }
    w
}
