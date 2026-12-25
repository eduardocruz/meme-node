//! 0x140c ORDER_CREATE (the 6529 NFT market, rule 14's stored SELL order): the holding wallet lists and its units lock. A child module of `nft` (it uses the unit records and helpers there).
//!
//! Source: the official 6529 Validator 0.31.18 (https://github.com/6529-Collections/6529-validator, commit bd0c606, Apache-2.0, Copyright 6529 Collections), re-expressed, not copied:
//! `chain-tx/src/market_ops.rs` (`OrderCreate`, `check_create`, `Open::RV14`), `chain-tx/src/work/market.rs` (448,600 fixed, a pooled order's absent guard read 2,400, a numbered order's LISTED 500; the ORDER_END
//! prepay is inside the 448,600), `chain-exec/src/handlers/market.rs` (`order_create`, `lock_listing`, `order_bind`, `work_bind`, `unit_bind`, `order_end_item`), `typed/market.rs` (`Order` 0x1705,
//! `MakerOrders` 0x1706; the Fee struct is written inline: recipient, bps, flat).
//! Rules 14 to 18 only (rule 19 adds `binding_prepay` and the identity-binding release; named gaps, never a guess): rule 14's `Open` is SELL only, no marketplace fee, no `minKeep`, so those are step-6 refusals here.
//! Status: compared with the official handler on made-up inputs (`tests/official_cases.rs`, opcase `cases_market`); real block 95,033 is the one order on the chain (teacher-forced, docs/DIFF-60141-TIP.md).
//! ORDER_CANCEL 0x140d and ORDER_FILL 0x140e and the clearing step are not here (no block of the chain holds them).
use super::super::check::{Chk, BOUND, ENUM, FIELD};
use super::super::rec::*;
use super::super::{fail, Body, Exec, Res, R};
use super::*;
use crate::hash::{k, t, u, B32};

const MAX_OPEN_ORDERS_PER_MAKER: u32 = 1_000;
const MAX_ORDER_MS: u64 = 365 * 86_400_000;
const EV_LISTED: u8 = 16;
const SIDE_SELL: u8 = 1;
const ORDER_END: u16 = 0x0F87;
const MARKET_QUEUE: u8 = 4;
const LOCKED: u16 = 1 << 2;

pub fn order_key(id: &B32) -> Vec<u8> { key(0x1705, &[id]) }
pub fn maker_orders_key(maker: &B32) -> Vec<u8> { key(0x1706, &[maker]) }
pub fn fill_key(item: &B32, buyer: &B32) -> Vec<u8> { key(0x1729, &[item, buyer]) }
/// `classId = DerivedId(workId, classIndex, 0x1710)`.
pub fn class_id(work: &B32, ci: u8) -> B32 { super::super::ids::derived_id(work, u64::from(ci), 0x1710) }

/// Rule M-B `workBind`.
fn work_bind(wid: &B32, w: &Work) -> B32 { k(&[&t("6529.NftBind.v1"), wid, &u(w.content_version), &w.manifest_hash, &w.state_root]) }
/// Rule M-B `unitBind` (a seeded unit binds the zero word in place of its manifest).
fn unit_bind(wb: &B32, ci: u8, serial: u64, un: &Unit) -> B32 {
    let manifest = if un.seed_state != 0 { Z32 } else { un.unit_manifest };
    k(&[&t("6529.NftUnitBind.v1"), wb, &u(ci), &u(serial), &u(un.state_index), &u(un.content_version), &manifest, &un.vault_hash])
}

/// ORDER_CREATE step 6 (`check_create` under `Open::RV14`), in field order.
pub fn check_create(b: &Body, r: &Rules) -> Chk {
    let e = |c: u16, f: u32, i: u32| -> Chk { Err((c, (f << 16) | i)) };
    if b.u("side") != u128::from(SIDE_SELL) { return e(ENUM, 1, 0); }
    if !nz(&b.b32("workId")) { return e(FIELD, 2, 0); }
    if b.u("classIndex") == 0 { return e(BOUND, 3, 0); }
    let (q, price, end) = (b.u("quantity"), b.u("unitPrice"), b.u("endUnitPrice"));
    if q == 0 || q > MAX_QUANTITY as u128 { return e(BOUND, 5, 0); }
    if b.u("serial") != 0 && q != 1 { return e(FIELD, 5, 0); }
    let max = max_amount(r);
    if price == 0 || price > max { return e(BOUND, 6, 0); }
    if end == 0 { return e(BOUND, 7, 0); }
    if end > price { return e(FIELD, 7, 0); }
    if price.checked_mul(q).is_none_or(|t| t > max) { return e(BOUND, 6, 0); }
    if !nz(&b.b32("payAsset")) { return e(FIELD, 8, 0); }
    let (start, expires) = (b.u("startMs"), b.u("expiresMs"));
    if start != 0 && start >= expires { return e(FIELD, 9, 0); }
    let taker = b.b32("taker");
    if nz(&taker) && word_addr(&taker).is_none() { return e(FIELD, 11, 0); }
    let fee = Body(b.f("makerFee"));
    if !nz(&fee.b32("recipient")) && (fee.u("bps") != 0 || fee.u("flat") != 0) { return e(FIELD, 12, 0); }
    if fee.u("bps") > 10_000 || fee.u("flat") > max { return e(BOUND, 12, 0); }
    if nz(&fee.b32("recipient")) { return e(ENUM, 12, 0); }
    if !nz(&b.b32("bind")) { return e(FIELD, 13, 0); }
    let mk = b.u("minKeep");
    if mk > price { return e(BOUND, 14, 0); }
    if mk != 0 { return e(ENUM, 14, 0); }
    Ok(())
}

/// The keys the handler reads (the prefetch list of `later::wants`).
pub fn wants(b: &Body, tx_id: &B32, signer: &Addr) -> Vec<Vec<u8>> {
    let (wid, ci, serial) = (b.b32("workId"), b.u("classIndex") as u8, b.u("serial") as u64);
    let maker = addr_word(signer);
    let id = super::super::ids::object_id(tx_id, 0, 0x1705);
    let mut w = vec![work_key(&wid), class_key(&wid, ci), maker_orders_key(&maker), holding_key(&wid, ci, &maker), order_key(&id), fill_key(&class_id(&wid, ci), &maker)];
    if serial != 0 { w.push(unit_key(&wid, ci, serial)); }
    w
}

/// 0x140c (`handlers::market::order_create` and `lock_listing`).
pub fn order_create(ex: &mut Exec, b: &Body) -> R {
    pre_identity_signer(ex)?;
    if !(14..=18).contains(&ex.ctx.rules.version) { return Err(Res::Gap("ORDER_CREATE outside rules 14 to 18 (rule 19 adds the binding-release prepay)")); }
    let (wid, ci, serial, qty) = (b.b32("workId"), b.u("classIndex") as u8, b.u("serial") as u64, b.u("quantity") as u64);
    let (unit_price, end_price, expires) = (b.u("unitPrice"), b.u("endUnitPrice"), b.u("expiresMs") as u64);
    let (pay_asset, taker, bind) = (b.b32("payAsset"), b.b32("taker"), b.b32("bind"));
    // the case's read or event, from the body: a pooled order's guard, a numbered unit's LISTED
    ex.meter_add(if serial == 0 { ABSENT } else { 500 })?;
    let (maker, tau) = (addr_word(&ex.ctx.actor), ex.ctx.now_ms);
    let order_id = super::super::ids::object_id(&ex.ctx.tx_id, 0, 0x1705);
    // 3.
    let work = match get_rec(ex, &work_key(&wid), Work::dec, "a Work that does not decode")? { None => return fail(0x1002, d(2, 0)), Some(w) => w };
    if retired(ex, &work.birth_currency) { return fail(0x3411, d(2, 0)); }
    if work.status != OPEN_ { return fail(0x3410, d(2, 0)); }
    let class = match get_rec(ex, &class_key(&wid, ci), Class::dec, "a Class that does not decode")? { None => return fail(0x1002, d(3, 0)), Some(c) => c };
    if class.binding != BIND_FREE { return Err(Res::Gap("ORDER_CREATE of a class with an identity restriction (release_enabled / effective_binding)")); }
    let lock_mask = !Unit::PRIMARY_PENDING;
    if pay_asset != ex.ctx.rules.asset { return fail(0x3409, d(8, 0)); }
    // 4.
    if tau >= expires { return fail(0x100e, d(10, 0)); }
    if expires - tau > MAX_ORDER_MS { return fail(0x1006, d(10, 0)); }
    // 5.
    let pooled = class.numbering == NUM_NONE;
    if (serial == 0) != pooled { return fail(0x341a, d(4, 0)); }
    let uk = unit_key(&wid, ci, serial);
    let unit = if pooled {
        None
    } else {
        let un = match get_rec(ex, &uk, Unit::dec, "a Unit that does not decode")? { None => return fail(0x1002, d(4, 0)), Some(x) => x };
        if un.status == Unit::BURNED { return fail(0x341a, d(4, 0)); }
        Some(un)
    };
    // 6.
    let wb = work_bind(&wid, &work);
    let own_bind = match &unit {
        None => wb,
        Some(_) => {
            // `order_bind` reads the unit again (its read is the same record, not metered twice)
            let un = match get_rec(ex, &uk, Unit::dec, "a Unit that does not decode")? { None => return fail(0x1002, d(4, 0)), Some(x) => x };
            unit_bind(&wb, ci, serial, &un)
        }
    };
    if own_bind != bind { return fail(0x1001, d(13, 0)); }
    // 7.
    if taker == maker { return fail(0x3407, d(11, 0)); }
    // 8.
    let mk = maker_orders_key(&maker);
    let (open, counter) = match ex.get(&mk) { None => (0u32, 0u64), Some(v) => { let mut r = Rd::val(v).ok_or(Res::State("MakerOrders"))?; (r.u32().ok_or(Res::State("MakerOrders"))?, r.u64().ok_or(Res::State("MakerOrders"))?) } };
    if open >= MAX_OPEN_ORDERS_PER_MAKER { return fail(0x1006, d(0, 0)); }
    // 8.1: no wallet sells a pooled class into its own fill
    if pooled && ex.has(&fill_key(&class_id(&wid, ci), &maker)) { return fail(0x3407, d(2, 0)); }
    // 9: the lock
    let hk = holding_key(&wid, ci, &maker);
    let mut holding = hold_of(ex, &wid, ci, &maker)?;
    match &unit {
        None => {
            let free = holding.quantity.saturating_sub(holding.locked).saturating_sub(holding.granted);
            if free < qty { return fail(0x3405, d(5, 0)); }
        }
        Some(un) => {
            if un.status != Unit::HELD || un.holder != maker || un.flags & lock_mask != 0 { return fail(0x341a, d(4, 0)); }
        }
    }
    // effects
    let mut w = W::rec(0x1705).raw(&maker).u8(SIDE_SELL).raw(&wid).u8(ci).u64(serial).u64(qty).u64(0).u128(unit_price).u128(end_price).raw(&pay_asset).u64((b.u("startMs") as u64).max(tau)).u64(expires).raw(&taker);
    let fee = Body(b.f("makerFee"));
    w = w.raw(&fee.b32("recipient")).u16(fee.u("bps") as u16).u128(fee.u("flat")).u128(b.u("minKeep")).raw(&bind).u64(counter);
    ex.put(order_key(&order_id), w.done());
    ex.put(mk, W::rec(0x1706).u32(open + 1).u64(counter).done());
    match unit {
        None => {
            holding.locked += qty;
            ex.put(hk, holding.enc());
        }
        Some(mut un) => {
            let tx = ex.ctx.tx_id;
            un.flags |= LOCKED;
            un.lock_ref = order_id;
            un.history_root = event_root(&un.history_root, EV_LISTED, tau, &tx, &maker, &order_id, class_quantity(ci, 1), unit_price);
            ex.put(uk, un.enc());
        }
    }
    super::super::member::queue_add(ex, MARKET_QUEUE, expires, ORDER_END, &order_id, &[]);
    Ok(())
}
