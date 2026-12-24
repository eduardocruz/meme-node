//! 0x1401 ASSET_CREATE (rule 12 "created assets"): the Asset record (0x0902), its AssetMeta (0x1701), the step-6 check and the handler.
//!
//! Source: the official 6529 Validator 0.31.18 (https://github.com/6529-Collections/6529-validator, commit bd0c606, Apache-2.0, Copyright 6529 Collections), re-expressed here, not copied:
//! `chain-tx/src/asset_ops.rs` (`AssetCreate`, `check_create`, `is_symbol_text`, `is_reserved_symbol`), `chain-tx/src/work/asset.rs` (CREATE 73,000), `chain-exec/src/handlers/asset.rs` (`create`),
//! `chain-exec/src/typed/{awards,assets}.rs` (`Asset`, `AssetMeta`), `chain-tx/src/assets.rs` (the entry sets `assetCreateFee` 0).
//! Status: compared with the official handler on made-up inputs (`tests/official_cases.rs`); NOT verified on a real block (one ASSET_CREATE is on chain, outside the replayable range).
//! `assetCreateFee` is 0 in the shipped schedule (`opcase <schedule> rules` prints it); a non-zero fee (a debit into FEE_POOL) stops with a named gap.
use super::check::{Chk, BOUND, CID, ENUM, FIELD, TEXT};
use super::member::{number_of, numbers_assign};
use super::rec::*;
use crate::hash::B32;
use super::{Body, Exec, Res, R};

const FIXED: u8 = 1;
const CAPPED: u8 = 2;
const MAX_DECIMALS: u64 = 18;
/// `Asset.kind` of a created asset.
pub const KIND_TEMPLATE: u8 = 2;
/// The ASSET number kind and the ADDRESS number kind.
const N_ASSET: u8 = 2;
const N_ADDRESS: u8 = 3;
const ADDRESS: u8 = 2;

fn d(f: u32) -> u32 { f << 16 }
/// `asset_ops::check_create`, in field order.
pub fn check_create(b: &Body, r: &super::Rules) -> Chk {
    let max = r.def().map(|x| x.max_amount.parse::<u128>().unwrap_or(u128::MAX)).unwrap_or(u128::MAX);
    let sym = b.s("symbol");
    if !((1..=11).contains(&sym.len()) && sym.bytes().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())) { return Err((TEXT, d(1))); }
    if sym.contains("6529") || sym == "LP" { return Err((FIELD, d(1))); }
    if b.u("decimals") as u64 > MAX_DECIMALS { return Err((BOUND, d(2))); }
    let (cap, initial) = (b.u("cap"), b.u("initialSupply"));
    if cap == 0 || cap > max { return Err((BOUND, d(3))); }
    let ok = match b.u("supplyMode") as u8 { FIXED => initial == cap, CAPPED => initial <= cap, _ => return Err((ENUM, d(4))) };
    if !ok { return Err((FIELD, d(5))); }
    let cid = b.bytes("metadataCid");
    if !(cid.is_empty() || super::check::is_cid(&cid)) { return Err((CID, d(6))); }
    Ok(())
}

pub fn asset_key(id: &B32) -> Vec<u8> { key(0x0902, &[id]) }
pub fn meta_key(id: &B32) -> Vec<u8> { key(0x1701, &[id]) }

/// 0x1401 (`handlers::asset::create`).
pub fn create(ex: &mut Exec, b: &Body) -> R {
    // an identity's op: a wallet bound to the header's principal signs (any other signer is one step 5 / 9 refuses: a stop)
    if ex.ctx.actor_tag != 1 { return Err(Res::Internal("a signer step 5 or step 9 refuses for a created asset's operation")); }
    let (w, p) = (ex.ctx.actor, ex.ctx.principal);
    if ex.ctx.rules.def().is_some_and(|x| x.max_amount.is_empty()) { return Err(Res::Internal("no rule definition")); }
    let id = super::ids::object_id(&ex.ctx.tx_id, 0, 0x0902);
    let capped = b.u("supplyMode") as u8 == CAPPED;
    let (cap, initial) = (b.u("cap"), b.u("initialSupply"));
    let asset = W::rec(0x0902).u8(KIND_TEMPLATE).u8(b.u("decimals") as u8).u128(cap).u128(initial).u128(0).raw(&if capped { p } else { Z32 }).bytes(b.s("symbol").as_bytes()).done();
    ex.put(asset_key(&id), asset);
    ex.put(meta_key(&id), W::rec(0x1701).raw(&p).raw(&Z32).u64(ex.ctx.now_ms).bytes(&b.bytes("metadataCid")).done());
    numbers_assign(ex, N_ASSET, &Z32, &id);
    if initial > 0 {
        // `credit_unbound`: the wallet's ADDRESS balance of the new asset; its first credit assigns the ADDRESS number
        let ww = addr_word(&w);
        let nb = ex.balance(ADDRESS, &ww, &id).checked_add(initial).ok_or(Res::Internal("a balance past u128"))?;
        ex.set_balance(ADDRESS, &ww, &id, nb);
        if number_of(ex, N_ADDRESS, &Z32, &ww).is_none() { numbers_assign(ex, N_ADDRESS, &Z32, &ww); }
    }
    Ok(())
}
