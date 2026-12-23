//! 0x701 RATING_SET, 0x901 BALANCE_TRANSFER, 0x902 PAYOUT_SET, 0x903 PENDING_CLAIM, 0x904 AWARD_DELIVERY_SET, 0x905 AWARD_CLAIM
//! (OPS-HANDLERS-4xx-9xx, STATE-TRANSITION 4 and 10.2). 0x901 mechanics are [verified] on 496 chain txs (sizes, numbers kind 3);
//! the rest is [BIN] order with [INF]/MODEL stand-ins noted in the code and docs/OPS-GAPS.md.
use super::member::*;
use super::rec::*;
use super::{fail, Body, Exec, Res, R};
use crate::hash::B32;

fn credit(ex: &mut Exec, kind: u8, holder: &B32, amount: u128) -> R {
    let asset = ex.ctx.rules.asset;
    let new = !ex.has(&key(0x0901, &[&[kind], holder, &asset]));
    let b = ex.balance(kind, holder, &asset).checked_add(amount).ok_or(Res::Fail(0x1008, 0))?;
    ex.set_balance(kind, holder, &asset, b);
    if new && kind == 2 { numbers_assign(ex, 3, &Z32, holder); }
    Ok(())
}

/// `money::credit_address` (principal-origin transfers) / `credit_unbound` (bare-address origin) for a kind-2 recipient.
fn credit_address(ex: &mut Exec, rw: &B32, amount: u128, from_principal: bool, sender: &B32) -> R {
    let a = word_addr(rw).ok_or(Res::Internal("recipient is no address word"))?;
    if let Some(b) = ex.binding(&a) { return credit(ex, 1, &b.principal, amount); }
    if !from_principal || ex.has(&key(0x0904, &[&a])) { return credit(ex, 2, rw, amount); }
    // park as a pending claim (credit_address steps 4-6)
    let r = ex.ctx.rules.clone();
    if amount < r.min_pending_amount { return fail(0x2906, 0); }
    let (ks, kr) = (key(0x0906, &[&[1], sender]), key(0x0906, &[&[2], rw]));
    let cs = ex.get(&ks).and_then(|v| PendingCount::dec(v)).unwrap_or_default();
    let cr = ex.get(&kr).and_then(|v| PendingCount::dec(v)).unwrap_or_default();
    if cs.open >= r.max_pending_per_sender || cr.open >= r.max_pending_per_recipient { return fail(0x2902, 0); }
    let id = object_id(&ex.ctx.tx_id, 0, 0x901);
    let exp = ex.ctx.now_ms.saturating_add(r.pending_expiry_ms);
    ex.put(key(0x0905, &[&id]), PendingRec { recipient: a, sender: *sender, expires_ms: exp }.enc());
    ex.set_balance(0xf, &id, &r.asset, amount);
    ex.put(ks, PendingCount { open: cs.open + 1, next_seq: cs.next_seq + 1 }.enc());
    ex.put(kr, PendingCount { open: cr.open + 1, next_seq: cr.next_seq + 1 }.enc());
    queue_add(ex, 1, exp, 0, &id, &[]);
    ex.meter_add(5000)?;
    ex.note("pending expiry queue kind and 0906 side values are not decoded (MODEL)");
    Ok(())
}

/// `transfer::move_funds` 0x1031a2e10 / `from_address` 0x1031a3700: credit applied before debit. The fee debit and the nonce / proof
/// marker writes belong to the envelope, not to the handler. `kind` 1 = sender balance of a principal, 2 = of an address.
pub fn move_funds_from(ex: &mut Exec, kind: u8, holder: &B32, a: &Action) -> R {
    if a.asset != ex.ctx.rules.asset { return fail(0x10d, 0x10000); }
    let asset = a.asset;
    let same = match a.recipient_kind {
        1 => { if ex.principal(&a.recipient).is_none() { return fail(0x100f, 0); } kind == 1 && &a.recipient == holder }
        2 => kind == 2 && &a.recipient == holder,
        _ => return fail(0x10a, 0x30000),
    };
    if same { return fail(0x2901, 0); }
    if ex.balance(kind, holder, &asset) < a.amount { return fail(0x1007, 0); }
    if a.recipient_kind == 1 { credit(ex, 1, &a.recipient, a.amount)?; } else { credit_address(ex, &a.recipient, a.amount, kind == 1, holder)?; }
    let b = ex.balance(kind, holder, &asset) - a.amount;
    ex.set_balance(kind, holder, &asset, b);
    Ok(())
}

/// 0x901.
pub fn transfer(ex: &mut Exec, b: &Body) -> R {
    let action = Action { asset: b.b32("assetId"), amount: b.u("amount"), recipient_kind: b.u("recipientKind") as u8, recipient: b.b32("recipient"), memo: b.opt_b32("memo") };
    let (kind, holder) = if ex.ctx.principal != Z32 { (1, ex.ctx.principal) } else { (2, addr_word(&ex.ctx.actor)) };
    move_funds_from(ex, kind, &holder, &action)
}

/// 0x902 `payout::set` 0x1031a22c0. Cycle walk: direct and one nested level (route depth is two, 4xx-9xx 11); route meter charge not modelled.
pub fn payout_set(ex: &mut Exec, b: &Body) -> R {
    let (pid, vk) = (ex.ctx.principal, b.b32("validatorKeyId"));
    let own = ex.get(&key(0x0c13, &[&vk])).and_then(|v| Rd::val(v)?.b32()).map(|acct| acct == pid).unwrap_or(false);
    if !own { return fail(0x2905, 0x10000); }
    ex.principal(&pid).ok_or(Res::State("0101"))?;
    let mut legs: Vec<Leg> = vec![];
    for r in b.arr("recipients") {
        let (kd, id, bps) = (r.u("kind") as u8, r.b32("id"), r.u("bps") as u16);
        if kd == 1 {
            let p = ex.principal(&id).ok_or(Res::Fail(0x100f, 0))?;
            let _ = p;
            if id != pid { if let Some(rt) = ex.get(&key(0x0907, &[&id, &vk])).and_then(|v| Route::dec(v)) {
                if rt.current.iter().chain(rt.next.iter()).any(|l| l.0 == 1 && l.1 == pid) { return fail(0x2904, 0); }
            } }
        }
        legs.push((kd, id, bps));
    }
    legs.sort_by_key(|l| { let mut e = vec![l.0]; e.extend_from_slice(&l.1); e.extend_from_slice(&l.2.to_be_bytes()); e });
    let rk = key(0x0907, &[&pid, &vk]);
    let cur = ex.get(&rk).and_then(|v| Route::dec(v)).map(|r| r.current).unwrap_or_default();
    let day = ex.ctx.day() as u32;
    ex.put(rk, Route { current: cur, next: legs, next_from_day: day + 1 }.enc());
    ex.note("0x902: next/nextFromDay semantics inferred from the field set");
    Ok(())
}

/// `pending::check_items` gate (10.2) + 0x903 `pending::claim` 0x10320e8a0 (destination = the claimer's bound principal, else the
/// address: INF; `claim_reserving` flag path and `money::close` switch branch not modelled).
pub fn pending_claim(ex: &mut Exec, b: &Body) -> R {
    let claimer = ex.ctx.actor;
    let ids: Vec<B32> = b.arr("pendingIds").iter().map(|x| x.as_b32()).collect();
    let asset = ex.ctx.rules.asset;
    let mut live = vec![];
    for id in &ids {
        let rec = ex.get(&key(0x0905, &[id])).ok_or(Res::State("0905 pending row absent"))?;
        let amt = ex.balance(0xf, id, &asset);
        live.push(if amt != 0 { PendingRec::dec(rec) } else { None });
    }
    for (i, l) in live.iter().enumerate() {
        match l { Some(p) if p.recipient == claimer && ex.ctx.now_ms < p.expires_ms => {} _ => return fail(0x2903, 0x10000 | (i as u32 + 1)) }
    }
    ex.meter_add(6000)?;
    for id in &ids {
        let p = ex.get(&key(0x0905, &[id])).and_then(|v| PendingRec::dec(v)).ok_or(Res::State("0905 row absent (duplicate id)"))?;
        let rw = addr_word(&p.recipient);
        for (kk, _) in [(key(0x0906, &[&[1], &p.sender]), 0), (key(0x0906, &[&[2], &rw]), 1)] {
            if let Some(mut c) = ex.get(&kk).and_then(|v| PendingCount::dec(v)) { c.open = c.open.saturating_sub(1); ex.put(kk, c.enc()); }
        }
        ex.del(&key(0x0905, &[id]));
        let amt = ex.balance(0xf, id, &asset);
        ex.set_balance(0xf, id, &asset, 0);
        match ex.binding(&claimer) { Some(bd) => credit(ex, 1, &bd.principal, amt)?, None => credit(ex, 2, &rw, amt)? }
    }
    ex.note("0x903: pending side values of 0906 and the claim destination are MODEL");
    Ok(())
}

/// 0x904 `award::set` 0x1031d80f0: mode 1 is the default (no 0919 row; a stored 1 is removed [INF]), mode 2 writes the row.
/// `awards::list_account` (0910/0914/0915/091b refresh) is not modelled.
pub fn award_delivery_set(ex: &mut Exec, b: &Body) -> R {
    let pid = ex.ctx.principal;
    let cur = ex.get(&key(0x0919, &[&pid])).and_then(|v| Rd::val(v)?.u8()).unwrap_or(1);
    let mode = b.u("mode") as u8;
    if mode != cur {
        if mode == 2 { ex.put(key(0x0919, &[&pid]), W::rec(0x0919).u8(2).done()); } else { ex.del(&key(0x0919, &[&pid])); }
    }
    ex.note("0x904: awards::list_account refresh and delivery meter charge not modelled");
    Ok(())
}

/// 0x905 `award::claim` 0x1031d83c0 with the `award::check` gate. Only the no-route case is modelled (whole amount credited to the
/// principal, 4xx-9xx 12.2); a stored 0907 route stops with Gap. Claimable balance = kind 27 (MODEL).
pub fn award_claim(ex: &mut Exec, b: &Body) -> R {
    let (pid, amount, asset) = (ex.ctx.principal, b.u("amount"), ex.ctx.rules.asset);
    if ex.balance(27, &pid, &asset) < amount { return fail(0x1007, 0x10000); }
    let p = key(0x0907, &[&pid]);
    if ex.st.range(p.clone()..).next().map(|(k, _)| k.starts_with(&p)).unwrap_or(false) { return Err(Res::Gap("claim_credits / payout_by_route with a stored route")); }
    let left = ex.ctx.hooks.credits_left.unwrap_or(1024);
    if 1 > left { return fail(0x2907, 0x20000); }
    ex.note("0x905: settle::pay_claim / fees::pool_add legs not modelled; claimable balance kind 27 is MODEL");
    let nb = ex.balance(27, &pid, &asset) - amount;
    ex.set_balance(27, &pid, &asset, nb);
    credit(ex, 1, &pid, amount)
}

/// The third key byte of `0704`: the rating matter for a principal target, **3 for a wave target** (real rows of 48305, snapshots 46635 / 47659: `0704 02 <wave> 03 <cat>`; the other wave-rating keys are not seen).
pub fn totals_axis(tk: u8, matter: u8) -> u8 { if tk == 2 { 3 } else { matter } }
fn add_totals(ex: &mut Exec, tk: u8, target: &B32, matter: u8, cat: &B32, delta: i128, draters: i64) -> R {
    let mut keys = vec![*cat];
    if matter == 1 { keys.push([0xff; 32]); }
    for c in keys {
        let kk = key(0x0704, &[&[tk], target, &[totals_axis(tk, matter)], &c]);
        let mut t = ex.get(&kk).and_then(|v| Total::dec(v)).unwrap_or_default();
        t.sum = t.sum.checked_add(delta).ok_or(Res::Fail(0x1008, 0))?;
        t.raters = if draters >= 0 { t.raters.checked_add(draters as u64) } else { t.raters.checked_sub(draters.unsigned_abs()) }.ok_or(Res::Fail(0x1008, 0))?;
        // The last rater leaving a totals row deletes it (block 50604, the first rating removal in the replay: census 0704 d1 / p0, no put). Before this a zero row was put.
        // The test is on the rater count only (14zf, block 56,248): removing a NEGATIVE rating (56,115 wrote -10,000) has delta > 0, which the old `delta <= 0` guard let through as a zero put.
        if t.raters == 0 && draters < 0 { ex.del(&kk); } else { ex.put(kk, t.enc()); }
    }
    Ok(())
}

fn scan_get(ex: &Exec) -> (u32, u32, Vec<u8>) {
    match ex.get(&key(0x0708, &[])) { Some(v) => { let mut r = Rd::val(v).unwrap(); let (a, b) = (r.u32().unwrap_or(0), r.u32().unwrap_or(0)); (a, b, v[12..].to_vec()) } None => (0, 0, vec![0; 13]) }
}
fn scan_put(ex: &mut Exec, a: u32, b: u32, rest: &[u8]) { ex.put(key(0x0708, &[]), W::rec(0x0708).u32(a).u32(b).raw(rest).done()); }

/// 0x701 `rating::set` 0x1031da990 + `lists::set` (9.2). Order [BIN]: check_scope, credit_holder, self rating, category, cap::wallets_read (one `Meter::add`,
/// 3,700 per bound wallet: `Prices` table 0, fits the header RU of all 7 archived blocks, V50.2), stale check, spend_grant, over budget, writes.
/// Gaps (stop with `Res::Gap`): `check_scope` against grant scopes, `spend_grant` of a grantee (unless `hooks.guess_spend_grant`), a running 0709 job (the
/// `scan::reducing` predicate of this op is not decoded), and `cap::cap` itself (hook `rating_cap`; with `hooks.cap_unchecked` the 0x2702 test is skipped and noted).
/// A rating of an absent category with a name creates it (0705 + kind-4 number, V55.2); targetKind 2 is `wave_rep::set` (V56.1, first on chain: 48305).
pub fn rating_set(ex: &mut Exec, b: &Body) -> R {
    let (pid, matter, tk, target, cat) = (ex.ctx.principal, b.u("matter") as u8, b.u("targetKind") as u8, b.b32("target"), b.b32("category"));
    // the rating family (0701 / 0702 / 0703 / 0706 / 0704) of a wave target lives under axis 3, not the matter (real 48305 puts)
    let km = totals_axis(tk, matter);
    if tk == 2 {
        // `wave_rep::set` 0x103261e30 (V56.1): inline Meter 3 x 3,700 first (Rules::waves() is checked by Op::check)
        ex.meter_add(11_100)?;
    }
    if ex.has(&key(0x0709, &[])) { return Err(Res::Gap("RATING_SET while a 0709 reduction job exists: the scan::reducing / merging predicate of rating::set is not decoded")); }
    if ex.ctx.actor_tag == 3 && !ex.ctx.grant_scopes.is_empty() { return Err(Res::Gap("rating::check_scope against grant scopes")); }
    if tk == 2 {
        // wave target: the wave record (0x1002), the rater is not the wave's controller [INF which word] (0x2701), `Reader::is_member(rater)` on the wave's read group (0x260a);
        // 3,700 per group read inside is_member (V58.4 correction): the real 48305 fits two reads (0401 + 0402 of the read group) and no 3,700 x wallets
        let w = ex.get(&key(0x0501, &[&target])).and_then(|v| super::r7::Wave::dec(v)).ok_or(Res::Fail(0x1002, 0x30000))?;
        if w.controller == Some(pid) { return fail(0x2701, 0x30000); }
        let w0 = ex.work;
        // the real wave of 48305 has a zero read group, a non-zero admin group and costs exactly 2 group reads (RU 213,850): the reads are the admin group's 0401 + 0402 [INF: the
        // owner test of V56.1 step 4 is a manager test, `is_member(admin)`, a member being refused 0x2701]
        if w.admin.id != Z32 && super::submission::is_member(ex, &w.admin.id, w.admin.ver, &pid, &|_| String::new())? { return fail(0x2701, 0x30000); }
        if !super::submission::is_member(ex, &w.read.id, w.read.ver, &pid, &|_| String::new())? { return fail(0x260a, 0x30000); }
        let (c0, c1) = (key(0x0704, &[&[2], &target, &[totals_axis(2, matter)], &cat]), key(0x0704, &[&[2], &target, &[totals_axis(2, matter)], &[0xff; 32]]));
        ex.note(leak_note(format!("0x701 wave diag: read group {} ver {}; {} metered group reads (admin + read); 0703 count {}; 0704 category row {}, all-categories row {}; 0109 of the rater {}", super::submission::hx_pub(&w.read.id), w.read.ver, (ex.work - w0) / 3_700,
            ex.get(&key(0x0703, &[&pid, &[km]])).and_then(|v| RaterBudget::dec(v)).map(|b| b.count.to_string()).unwrap_or("absent".into()),
            if ex.has(&c0) { "present" } else { "ABSENT (charged new)" }, if ex.has(&c1) { "present" } else { "ABSENT (charged new)" }, if ex.has(&key(0x0109, &[&pid])) { "present" } else { "absent" })));
    } else {
        let holder = { let t = ex.principal(&target).filter(|t| t.kind == 1 && (1..=4).contains(&t.status)).ok_or(Res::Fail(0x100f, 0x30000))?; t.merged_into.unwrap_or(target) };
        if holder == pid { return fail(0x2701, 0x30000); }
    }
    // V55.3 order [BIN]: (6) the stale-version test comes BEFORE (7) the category test and (8) the wallets read + `Meter::add(3,700 x N)`, so a stale RATING_SET (0x1001 / 0x70000, blocks 50692 / 50696 / 50700)
    // meters nothing beyond the base work and takes the failed-tx leaf path of `tx_exec` (a failure after a Meter::add is refused there).
    let bk = key(0x0703, &[&pid, &[km]]);
    let mut bud = ex.get(&bk).and_then(|v| RaterBudget::dec(v)).unwrap_or_default();
    let rk = key(0x0701, &[&pid, &[km], &[tk], &target, &cat]);
    let old = ex.get(&rk).and_then(|v| Rating::dec(v));
    if b.u("priorVersion") as u64 != old.as_ref().map(|o| o.updated).unwrap_or(0) { return fail(0x1001, 0x70000); }
    let new_cat = matter == 1 && !ex.has(&key(0x0705, &[&cat]));
    let cat_name = b.s("categoryName");
    if new_cat && cat_name.is_empty() { return fail(0x2703, 0x40000); }
    if tk == 1 {
        let wallets = ex.principal(&pid).map(|p| p.wallets as u64).unwrap_or(0);
        ex.meter_add(3_700 * wallets)?;
    }
    let nv = b.i("value") as i64;
    let (ov, oabs) = old.as_ref().map(|o| (o.value, o.value.unsigned_abs())).unwrap_or((0, 0));
    // V56.2: a rating on a merged-type target (status 3/4) may only shrink
    if ex.principal(&target).map_or(false, |t| matches!(t.status, 3 | 4)) && nv.unsigned_abs() >= oabs { return fail(0x210c, 0); }
    let mut via: Option<B32> = None;
    if ex.ctx.actor_tag == 3 {
        let g = ex.ctx.auth_ref.ok_or(Res::Internal("a grant actor without authRef"))?;
        let gk = key(0x0301, &[&g]);
        let mut cap = ex.get(&gk).and_then(|v| Capability::dec(v)).ok_or(Res::State("0301 of the tx's authRef"))?;
        if let Some(i) = cap.budgets.iter().position(|x| x.0 as u64 == matter as u64) {
            // the grant has a rating budget (kind 1 / 2): `rating::spend_grant` 0x1031da560 charges it. Its amount and the viaGrant source are not decoded.
            if !ex.ctx.hooks.guess_spend_grant { return Err(Res::Gap("rating::spend_grant 0x1031da560 (which budget, which amount, and the viaGrant source of a grantee's rating are not decoded)")); }
            let delta = (nv.unsigned_abs() as u128).saturating_sub(oabs as u128);
            let (_, _, limit, spent) = cap.budgets[i];
            if spent.saturating_add(delta) > limit { return fail(0x100d, 0); }
            cap.budgets[i].3 = spent + delta;
            ex.put(gk, cap.enc());
            via = Some(g);
            ex.note("0x701: spend_grant is a MODEL guess (budget of kind = matter, spent += growth of |value|, viaGrant = grant)");
        } else if cap.budgets.iter().any(|x| matches!(x.0, 1 | 2)) {
            ex.note("0x701: the grant has a rating budget of the other matter only; spend_grant not applied (MODEL)");
        }
    }
    let spent = (bud.spent as u128 + nv.unsigned_abs() as u128).saturating_sub(oabs as u128);
    match ex.ctx.hooks.rating_cap {
        Some(cap) => if spent > cap.min(1u128 << 59) && nv.unsigned_abs() > oabs { return fail(0x2702, 0x60000); },
        None if ex.ctx.hooks.cap_unchecked => ex.note("0x701: cap::cap (TDH wallet leaves) not evaluated, 0x2702 OVER_RATING_BUDGET not checked"),
        None => return Err(Res::Gap("cap::cap (TDH day wallet leaves) needs the hook rating_cap")),
    }
    ex.note("0x701: 0x2704 limits not modelled");
    let h = ex.ctx.height;
    match old {
        None if nv == 0 => {}
        None => {
            if new_cat {
                // V55.2: the rating creates its category (record + kind-4 number) [INF sizes]
                ex.put(key(0x0705, &[&cat]), W::rec(0x0705).bytes(cat_name.as_bytes()).u64(h).done());
                numbers_assign(ex, 4, &Z32, &cat);
            }
            if bud.count == 0 {
                let (r1, r2, rest) = scan_get(ex);
                let c = if matter == 1 { r1 } else { r2 };
                ex.put(key(0x0707, &[&[matter], &c.to_be_bytes()]), W::rec(0x0707).raw(&pid).done());
                bud.rater_index = c;
                if matter == 1 { scan_put(ex, c.checked_add(1).ok_or(Res::Fail(0x1008, 0))?, r2, &rest) } else { scan_put(ex, r1, c.checked_add(1).ok_or(Res::Fail(0x1008, 0))?, &rest) }
            }
            let i = bud.count;
            ex.put(key(0x0706, &[&pid, &[km], &i.to_be_bytes()]), W::rec(0x0706).u8(tk).raw(&target).raw(&cat).done());
            ex.put(rk, Rating { value: nv, updated: h, via_grant: via, index: i }.enc());
            ex.put(key(0x0702, &[&[tk], &target, &[km], &cat, &pid]), empty_val(0x0702));
            add_totals(ex, tk, &target, matter, &cat, nv as i128, 1)?;
            bud.spent = bud.spent.checked_add(nv.unsigned_abs()).ok_or(Res::Internal("a rater's spent out of range"))?;
            bud.count += 1;
            ex.put(bk, bud.enc());
        }
        // block 51,171 (the same principal, target, category and value 504 as its own rating of 51,168, priorVersion 51,168): result Ok, RU with the wallets read, and a census with no
        // rating write at all (no 0701 / 0703 / 0704). An unchanged value rewrites nothing (the row keeps its updatedHeight).
        Some(o) if nv == o.value => {}
        Some(mut o) if nv != 0 => {
            add_totals(ex, tk, &target, matter, &cat, nv as i128 - ov as i128, 0)?;
            o.value = nv;
            o.updated = h;
            if via.is_some() { o.via_grant = via; }
            ex.put(rk, o.enc());
            bud.spent = spent as u64;
            ex.put(bk, bud.enc());
        }
        Some(o) => {
            ex.del(&rk);
            ex.del(&key(0x0702, &[&[tk], &target, &[km], &cat, &pid]));
            let last = bud.count - 1;
            if o.index != last {
                let lk = key(0x0706, &[&pid, &[km], &last.to_be_bytes()]);
                let lv = ex.get(&lk).cloned().ok_or(Res::State("0706 slot"))?;
                let mut r = Rd::val(&lv).ok_or(Res::State("0706"))?;
                let (ltk, lt, lc) = (r.u8().unwrap(), r.b32().unwrap(), r.b32().unwrap());
                ex.put(key(0x0706, &[&pid, &[km], &o.index.to_be_bytes()]), lv.clone());
                let mk = key(0x0701, &[&pid, &[km], &[ltk], &lt, &lc]);
                if let Some(mut mr) = ex.get(&mk).and_then(|v| Rating::dec(v)) { mr.index = o.index; ex.put(mk, mr.enc()); }
            }
            ex.del(&key(0x0706, &[&pid, &[km], &last.to_be_bytes()]));
            add_totals(ex, tk, &target, matter, &cat, -(ov as i128), -1)?;
            bud.spent = bud.spent.checked_sub(oabs).ok_or(Res::Internal("a rater's spent out of range"))?;
            bud.count = last;
            if bud.count == 0 {
                let (r1, r2, rest) = scan_get(ex);
                let c = if matter == 1 { r1 } else { r2 };
                let lastr = c - 1;
                if bud.rater_index != lastr {
                    let lk = key(0x0707, &[&[matter], &lastr.to_be_bytes()]);
                    let lv = ex.get(&lk).cloned().ok_or(Res::State("0707 slot"))?;
                    let moved: B32 = Rd::val(&lv).and_then(|mut r| r.b32()).ok_or(Res::State("0707"))?;
                    ex.put(key(0x0707, &[&[matter], &bud.rater_index.to_be_bytes()]), lv);
                    let mk = key(0x0703, &[&moved, &[km]]);
                    if let Some(mut mb) = ex.get(&mk).and_then(|v| RaterBudget::dec(v)) { mb.rater_index = bud.rater_index; ex.put(mk, mb.enc()); }
                }
                ex.del(&key(0x0707, &[&[matter], &lastr.to_be_bytes()]));
                if matter == 1 { scan_put(ex, lastr, r2, &rest) } else { scan_put(ex, r1, lastr, &rest) }
                // official `ratings::lists::remove`: the rater left with no rating loses its RaterBudget (46,391, official answer key)
                ex.del(&bk);
            } else {
                ex.put(bk, bud.enc());
            }
        }
    }
    Ok(())
}
fn numbers_n(ex: &Exec, kind: u8, id: &B32) -> Option<u64> { number_of(ex, kind, &Z32, id) }

fn leak_note(s: String) -> &'static str { Box::leak(s.into_boxed_str()) }
