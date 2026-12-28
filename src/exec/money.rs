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
    let r = ex.ctx.rules.clone();
    // Held transfers (rule 11, official `transfer::move_funds` / `money::credit_from_address`): an identity's credit lands at once and reads no binding; an address account's lands at once when
    // the recipient is proven (Receivable) or the amount is below `minPendingAmount`, else it is held with the sender's address word as the item's sender.
    let held_rule = r.version >= 11;
    if held_rule && (from_principal || amount < r.min_pending_amount || ex.has(&key(0x0904, &[&a]))) { return credit(ex, 2, rw, amount); }
    if !held_rule {
        if let Some(b) = ex.binding(&a) { return credit(ex, 1, &b.principal, amount); }
        if !from_principal || ex.has(&key(0x0904, &[&a])) { return credit(ex, 2, rw, amount); }
        if amount < r.min_pending_amount { return fail(0x2906, 0); }
    }
    // park as a pending claim (official `money::hold`); a held credit meters `work::held_counts` before it reads the two counts and `work::held_write` once 0x2902 has passed
    let (ks, kr) = (key(0x0906, &[&[1], sender]), key(0x0906, &[&[2], rw]));
    let cs = ex.get(&ks).and_then(|v| PendingCount::dec(v)).unwrap_or_default();
    let cr = ex.get(&kr).and_then(|v| PendingCount::dec(v)).unwrap_or_default();
    if held_rule { ex.meter_add(7_400)?; }
    if cs.open >= r.max_pending_per_sender || cr.open >= r.max_pending_per_recipient { return fail(0x2902, 0); }
    if held_rule { ex.meter_add(17_200)?; }
    let id = super::ids::pending_id(sender, cs.next_seq);
    let exp = ex.ctx.now_ms.saturating_add(r.pending_expiry_ms);
    ex.put(key(0x0905, &[&id]), PendingRec { recipient: a, sender: *sender, expires_ms: exp }.enc());
    ex.set_balance(0xf, &id, &r.asset, amount);
    ex.put(ks, PendingCount { open: cs.open + 1, next_seq: cs.next_seq + 1 }.enc());
    ex.put(kr, PendingCount { open: cr.open + 1, next_seq: cr.next_seq }.enc());
    queue_add(ex, 1, exp, 0x0f3c, &id, &[]);
    if !held_rule { ex.meter_add(5000)?; }
    Ok(())
}

/// `transfer::move_funds` 0x1031a2e10 / `from_address` 0x1031a3700: credit applied before debit. The fee debit and the nonce / proof
/// marker writes belong to the envelope, not to the handler. `kind` 1 = sender balance of a principal, 2 = of an address.
pub fn move_funds_from(ex: &mut Exec, kind: u8, holder: &B32, a: &Action) -> R {
    if a.asset != ex.ctx.rules.asset { return fail(0x10d, 0x10000); }
    let asset = a.asset;
    let same = match a.recipient_kind {
        1 => { if ex.principal(&a.recipient).is_none() { return fail(0x100f, 4 << 16); } kind == 1 && &a.recipient == holder }
        2 => kind == 2 && &a.recipient == holder,
        _ => return fail(0x10a, 0x30000),
    };
    // the details are official `transfer::move_funds` / `from_address`: field 4 for the recipient checks, field 2 for the balance
    if same { return fail(0x2901, 4 << 16); }
    if ex.balance(kind, holder, &asset) < a.amount { return fail(0x1007, 2 << 16); }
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

/// A balance write that follows the official `records::write`: an all-zero record is deleted, never stored (`chain_state::records::write`).
fn put_balance(ex: &mut Exec, kind: u8, holder: &B32, amount: u128) {
    let asset = ex.ctx.rules.asset;
    if amount == 0 { ex.del(&key(0x0901, &[&[kind], holder, &asset])); } else { ex.set_balance(kind, holder, &asset, amount); }
}

/// `PendingCount` after `open - 1` (official `money::close`): rewritten, an all-zero count (a recipient's, whose `nextSeq` stays 0) is deleted.
fn count_down(ex: &mut Exec, side: u8, party: &B32) -> R {
    let k = key(0x0906, &[&[side], party]);
    let c = ex.get(&k).and_then(|v| PendingCount::dec(v)).unwrap_or_default();
    let open = c.open.checked_sub(1).ok_or(Res::Internal("an open count below zero"))?;
    if open == 0 && c.next_seq == 0 { ex.del(&k); } else { ex.put(k, PendingCount { open, next_seq: c.next_seq }.enc()); }
    Ok(())
}

/// The ADDRESS number of `rw` (official `numbers::assign`, idempotent): the first credit to an address gives it one.
fn address_number(ex: &mut Exec, rw: &B32) {
    if number_of(ex, 3, &Z32, rw).is_none() { numbers_assign(ex, 3, &Z32, rw); }
}

/// PENDING_EXPIRE's effect under held transfers (rule 11 on; official `money::expire_to_address` / `close`, rule-20 source PR #34, Apache-2.0): a pending credit that still exists and has expired closes (both counts
/// fall, the record and its balance go) and the balance goes back to the sender's own ADDRESS, which gets its number. A holding in another asset (the official `delete_retired`) is a named gap.
pub fn pending_expire(ex: &mut Exec, id: &B32) -> R {
    let asset = ex.ctx.rules.asset;
    let Some(v) = ex.get(&key(0x0905, &[id])) else { return Ok(()) };
    let p = PendingRec::dec(v).ok_or(Res::State("typed get of an undecodable 0905"))?;
    if p.expires_ms > ex.ctx.now_ms { return Ok(()); }
    if p.sender[..12] != [0u8; 12] { return Err(Res::Internal("a held credit whose sender is not an address word")); }
    count_down(ex, 1, &p.sender)?;
    count_down(ex, 2, &addr_word(&p.recipient))?;
    ex.del(&key(0x0905, &[id]));
    let amount = ex.balance(0xf, id, &asset);
    put_balance(ex, 0xf, id, 0);
    if amount > 0 {
        let nb = ex.balance(2, &p.sender, &asset).checked_add(amount).ok_or(Res::Internal("a balance past u128"))?;
        put_balance(ex, 2, &p.sender, nb);
        address_number(ex, &p.sender);
    }
    Ok(())
}

/// 0x903 PENDING_CLAIM, re-expressed from the official `handlers::pending` (`claim`, `check_items`) and `money::claim_each` / `close` (validator 0.31.18, chain-exec; Apache-2.0).
/// Step 9 has already refused a claim whose item is absent, empty in the currency, another address's or expired (0x2903, field 1, the item's 1-based position): `tx_exec` turns that
/// failure into an invalid transaction. opWork is the table's start (10,300; 27,300 from rule 11, held transfers) plus 6,000 (23,200 from rule 11) for each item, metered as each closes.
/// The claimed total less the fee reservation (`hooks.claim_reserve`, section 6.3) goes to the claimant's principal when bound below rule 11, else to `Balance[ADDRESS a]`, and the claimant's
/// ADDRESS number is assigned even when nothing is left to credit.
pub fn pending_claim(ex: &mut Exec, b: &Body) -> R {
    let claimer = ex.ctx.actor;
    let held_rule = ex.ctx.rules.version >= 11;
    let ids: Vec<B32> = b.arr("pendingIds").iter().map(|x| x.as_b32()).collect();
    let asset = ex.ctx.rules.asset;
    let mut items: Vec<(B32, Option<PendingRec>)> = vec![];
    for id in &ids {
        let live = ex.get(&key(0x0905, &[id])).and_then(|v| PendingRec::dec(v)).filter(|_| ex.balance(0xf, id, &asset) != 0);
        items.push((*id, live));
    }
    for (i, (_, l)) in items.iter().enumerate() {
        match l { Some(p) if p.recipient == claimer && ex.ctx.now_ms < p.expires_ms => {} _ => return fail(0x2903, 0x10000 | (i as u32 + 1)) }
    }
    let per_item = if held_rule { 23_200 } else { 6_000 };
    for _ in &items { ex.meter_add(per_item)?; }
    // the claimant's proof: from rule 17 only where no Receivable is, below 17 written whole (`champions::prove_claimant`)
    let mk = key(0x0904, &[&claimer]);
    if ex.ctx.rules.version < 17 || !ex.has(&mk) { ex.put(mk, empty_val(0x0904)); }
    let mut total: u128 = 0;
    for (id, p) in &items {
        let p = p.as_ref().ok_or(Res::Internal("a claimed item step 9 did not admit"))?;
        count_down(ex, 1, &p.sender)?;
        count_down(ex, 2, &addr_word(&p.recipient))?;
        ex.del(&key(0x0905, &[id]));
        total = total.checked_add(ex.balance(0xf, id, &asset)).ok_or(Res::Internal("a claim past u128"))?;
        put_balance(ex, 0xf, id, 0);
    }
    let held = ex.ctx.hooks.claim_reserve.min(total);
    let rest = total - held;
    ex.claim_held = held;
    let rw = addr_word(&claimer);
    // below rule 11 the credit reads the binding (`bound_to`); held transfers never credit an identity
    match if held_rule { None } else { ex.binding(&claimer) } {
        Some(bd) => { let nb = ex.balance(1, &bd.principal, &asset).checked_add(rest).ok_or(Res::Fail(0x1008, 0))?; put_balance(ex, 1, &bd.principal, nb); }
        None => {
            if rest > 0 { let nb = ex.balance(2, &rw, &asset).checked_add(rest).ok_or(Res::Fail(0x1008, 0))?; put_balance(ex, 2, &rw, nb); }
            address_number(ex, &rw);
        }
    }
    Ok(())
}

/// The account an address-account operation names (official `delivery::account_of`): the principal, or at principal zero the signing wallet's address word.
fn delivery_account(ex: &Exec) -> B32 { if ex.ctx.principal != Z32 { ex.ctx.principal } else { ex.ctx.key_id } }

/// 0x904 AWARD_DELIVERY_SET, re-expressed from the official `handlers::award::set` and `chain_econ::delivery::set_mode` / `Delivery::record` (CHAIN-SPEC 1.13): the mode is written (CLAIM = record
/// `AwardDelivery{2}`, AUTO deletes it), the claimable (`Balance[27, account]`) is kept. A switch to AUTO with claimable above 0 lists the account in the settle (1,000 RU more); the list itself
/// (`awards::list_account`: SettleAccount, SettleAccountAt, the cursor) is written only by the day roll's code, so an account that is not listed yet stops with a named Gap.
pub fn award_delivery_set(ex: &mut Exec, b: &Body) -> R {
    let account = delivery_account(ex);
    let asset = ex.ctx.rules.asset;
    let mode = b.u("mode") as u8;
    let claimable = ex.balance(27, &account, &asset);
    let lists = mode == 1 && claimable > 0;
    let dk = key(0x0919, &[&account]);
    let cur = ex.get(&dk).and_then(|v| Rd::val(v)?.u8()).unwrap_or(1);
    if mode != cur { if mode == 2 { ex.put(dk, W::rec(0x0919).u8(2).done()); } else { ex.del(&dk); } }
    if lists {
        ex.meter_add(1_000)?;
        if !ex.has(&key(0x0914, &[&account])) { return Err(Res::Gap("awards::list_account: the account joins the settle's list (SettleAccount, SettleAccountAt, cursor)")); }
    }
    Ok(())
}

/// 0x905 AWARD_CLAIM, re-expressed from the official `handlers::award::claim` (CHAIN-SPEC 1.13). The fee reservation has already left the claimable (`hooks.claim_reserve`, `fees::take_reserve`);
/// the handler pays `amount - reserve` (all that is left for amount 0) out of it. An address account's goes to its address (1,500 RU, `credit_unbound`: the address number). A principal's goes by its
/// default route (`settle::pay_claim`, within `min(maxCredits, maxPayoutCredits)` credits): only the no-route case is modelled (whole amount to the principal, work not known), a stored route stops with a Gap.
pub fn award_claim(ex: &mut Exec, b: &Body) -> R {
    let (pid, amount, asset) = (ex.ctx.principal, b.u("amount"), ex.ctx.rules.asset);
    let account = delivery_account(ex);
    let reserve = ex.ctx.hooks.claim_reserve;
    let left = ex.balance(27, &account, &asset);
    if amount != 0 && amount > left.saturating_add(reserve) { return fail(0x1007, 0x10000); }
    let rest = if amount == 0 { left } else { amount - reserve.min(amount) };
    if rest > left { return Err(Res::Internal("a claim past its claimable")); }
    if pid != Z32 {
        let p = key(0x0907, &[&pid]);
        if ex.st.range(p.clone()..).next().map(|(k, _)| k.starts_with(&p)).unwrap_or(false) { return Err(Res::Gap("claim_credits / payout_by_route with a stored route")); }
        let cl = ex.ctx.hooks.credits_left.unwrap_or(1024);
        if 1 > cl { return fail(0x2907, 0x20000); }
        ex.note("0x905: settle::pay_claim work and credit legs of a principal's claim are not modelled");
    }
    put_balance(ex, 27, &account, left - rest);
    if rest == 0 { return Ok(()); }
    if pid == Z32 {
        // `Prices::credit`: 1,500 at the 9 November prices (rules below 6), 3 reads = 11,100 at W1 (official `from_reads(1_500, 0, READ_RU)`)
        ex.meter_add(if ex.ctx.rules.version >= 6 { 11_100 } else { 1_500 })?;
        let a = word_addr(&account).ok_or(Res::Internal("an address account with no address"))?;
        let rw = addr_word(&a);
        let nb = ex.balance(2, &rw, &asset).checked_add(rest).ok_or(Res::Fail(0x1008, 0))?;
        put_balance(ex, 2, &rw, nb);
        address_number(ex, &rw);
        return Ok(());
    }
    credit(ex, 1, &pid, rest)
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
/// The count of the rater list of a rating axis: matters 1 and 2 in the `0708` scan record, axis 3 (a wave target's REP, `totals_axis`) in `070a 03` (official `ratings::lists`; real 115,180).
fn rater_count(ex: &Exec, axis: u8) -> u32 {
    let (r1, r2, _) = scan_get(ex);
    match axis { 1 => r1, 2 => r2, _ => ex.get(&key(0x070a, &[&[3]])).and_then(|v| Rd::val(v)?.u32()).unwrap_or(0) }
}
fn set_rater_count(ex: &mut Exec, axis: u8, n: u32) {
    let (r1, r2, rest) = scan_get(ex);
    match axis {
        1 => scan_put(ex, n, r2, &rest),
        2 => scan_put(ex, r1, n, &rest),
        _ => { if n == 0 { ex.del(&key(0x070a, &[&[3]])); } else { ex.put(key(0x070a, &[&[3]]), W::rec(0x070a).u32(n).done()); } }
    }
}

/// 0x701 `rating::set` 0x1031da990 + `lists::set` (9.2). Order [BIN]: check_scope, credit_holder, self rating, category, cap::wallets_read (one `Meter::add`,
/// 3,700 per bound wallet: `Prices` table 0, fits the header RU of all 7 archived blocks, V50.2), stale check, spend_grant, over budget, writes.
/// Gaps (stop with `Res::Gap`): `check_scope` against grant scopes, `spend_grant` of a grantee (unless `hooks.guess_spend_grant`), a running 0709 job (the
/// `scan::reducing` predicate of this op is not decoded), and `cap::cap` itself (hook `rating_cap`; with `hooks.cap_unchecked` the 0x2702 test is skipped and noted).
/// A rating of an absent category with a name creates it (0705 + kind-4 number, V55.2); targetKind 2 is `wave_rep::set` (V56.1, first on chain: 48305).
/// `maxRatingsPerRater` (official `params`, 4,096).
pub const MAX_RATINGS_PER_RATER: u64 = 4_096;
pub fn rating_set(ex: &mut Exec, b: &Body) -> R {
    let (pid, matter, tk, target, cat) = (ex.ctx.principal, b.u("matter") as u8, b.u("targetKind") as u8, b.b32("target"), b.b32("category"));
    // the rating family (0701 / 0702 / 0703 / 0706 / 0704) of a wave target lives under axis 3, not the matter (real 48305 puts)
    let km = totals_axis(tk, matter);
    if ex.ctx.rules.version >= 10 && (ex.has(&key(0x0113, &[&pid])) || ex.principal(&pid).map_or(false, |x| x.status == 3)) { return fail(0x2705, 0); }
    if tk == 2 {
        // `wave_rep::set` 0x103261e30 (V56.1): inline Meter 3 x 3,700 first (Rules::waves() is checked by Op::check)
        ex.meter_add(11_100)?;
    }
    // official `rating::set` (chain-exec/src/handlers/rating.rs), first checks: under a rule set that runs the merges (rule 10+) RATING_SET fails 0x2705 (REDUCTION_UNDER_WAY, no field) while `MergeWork[p]` (the keyed
    // form, 0x0113) exists or p is MERGING (`merges::names`, status 3); a wave's REP (`wave_rep::set`) is next; then `scan::reducing(p, matter)`: the one RatingReduce job (0x0709) names this rater and matter.
    if let Some(v) = ex.get(&key(0x0709, &[])) {
        // `wave_rep::set` (handlers/wave_rep.rs) asks `scan::reducing(p, WAVE_REP = 3)` after its own work: the job must name this rater and matter 3; a wave rating's `matter` field is the wave-REP matter.
        let m = if tk == 2 { 3 } else { matter };
        match crate::day_roll::ReduceJob::dec(v) {
            Some(j) if j.rater == pid && j.matter == m => return fail(0x2705, 0),
            Some(_) => {}
            None => return Err(Res::State("an undecodable 0709 reduction job")),
        }
    }
    if ex.ctx.actor_tag == 3 && !ex.ctx.grant_scopes.is_empty() { return Err(Res::Gap("rating::check_scope against grant scopes")); }
    if tk == 2 {
        // wave target: the wave record (0x1002), the rater is not the wave's controller [INF which word] (0x2701), `Reader::is_member(rater)` on the wave's read group (0x260a);
        // 3,700 per group read inside is_member (V58.4 correction): the real 48305 fits two reads (0401 + 0402 of the read group) and no 3,700 x wallets
        let w = ex.get(&key(0x0501, &[&target])).and_then(|v| super::r7::Wave::dec(v)).ok_or(Res::Fail(0x1002, 0x30000))?;
        if w.controller == Some(pid) { return fail(0x2701, 0x30000); }
        let w0 = ex.work;
        // the real wave of 48305 has a zero read group, a non-zero admin group and costs exactly 2 group reads (RU 213,850): the reads are the admin group's 0401 + 0402 [INF: the
        // owner test of V56.1 step 4 is a manager test, `is_member(admin)`, a member being refused 0x2701]
        // official `handlers/wave_rep.rs` (v0.31.18, re-expressed): no admin-group test; `isMember(readGroup)` is the only group read (a zero group is free), and `cap(p)` reads each bound wallet once (below, as for a principal target)
        if !super::submission::is_member(ex, &w.read.id, w.read.ver, &pid, &|_| String::new())? { return fail(0x260a, 0x30000); }
        let (c0, c1) = (key(0x0704, &[&[2], &target, &[totals_axis(2, matter)], &cat]), key(0x0704, &[&[2], &target, &[totals_axis(2, matter)], &[0xff; 32]]));
        ex.note(leak_note(format!("0x701 wave diag: read group {} ver {}; {} metered group reads (read group); 0703 count {}; 0704 category row {}, all-categories row {}; 0109 of the rater {}", super::submission::hx_pub(&w.read.id), w.read.ver, (ex.work - w0) / 3_700,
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
    {
        let wallets = ex.principal(&pid).map(|p| p.wallets as u64).unwrap_or(0);
        ex.meter_add(3_700 * wallets)?;
    }
    let nv = b.i("value") as i64;
    let (ov, oabs) = old.as_ref().map(|o| (o.value, o.value.unsigned_abs())).unwrap_or((0, 0));
    // V56.2: a rating on a merged-type target (status 3/4) may only shrink
    if ex.principal(&target).map_or(false, |t| matches!(t.status, 3 | 4)) && nv.unsigned_abs() >= oabs { return fail(0x210c, 0); }
    let mut via: Option<B32> = None;
    let spent = (bud.spent as u128 + nv.unsigned_abs() as u128).saturating_sub(oabs as u128);
    // check 5 (official `handlers/rating.rs` `check_5`): cap(p) from the held TDH day list (hook `rating_cap` overrides); from the pTDH row (rule 10+) `ptdh::own::check5` reads p's PtdhHolder and the PtdhGrant the old
    // `viaGrant` names (each charged as made: present 3,700, absent 2,400) and passes `own_new <= cap - out && spent_new <= min(cap, 2^59)` or `own_new <= own`; before it `new <= min(cap, 2^59)` or `new <= spent`.
    let cap_val = match ex.ctx.hooks.rating_cap { Some(c) => Some(c), None => ex.tdh_cap(&pid) };
    if std::env::var_os("EXEC_RATING_TRACE").is_some() { eprintln!("[rating] h={} matter={matter} cap={:?} spent={} old={oabs} new={} day={:?} wallets={}", ex.ctx.height, cap_val, bud.spent, nv.unsigned_abs(), ex.meta_cycle(), super::member::bound_wallets(ex, &pid).len()); }
    match cap_val {
        None if ex.ctx.hooks.cap_unchecked => ex.note("0x701: cap::cap (TDH wallet leaves of the applied day) not held, 0x2702 OVER_RATING_BUDGET not checked"),
        None => return Err(Res::Gap("cap::cap (TDH day wallet leaves) needs the hook rating_cap")),
        Some(cap) if ex.ctx.rules.ptdh => {
            let hk = key(0x0816, &[&[1], &pid]);
            let holder = ex.get(&hk).cloned();
            let mut reads = if holder.is_some() { 3_700 } else { 2_400 };
            let h = match &holder { Some(v) => crate::ptdh_row::Holder::dec(v).ok_or(Res::State("0816 PtdhHolder"))?, None => crate::ptdh_row::Holder::default() };
            let (used, out) = match matter { 1 => (h.used_rep, h.out_rep), 2 => (h.used_nic, h.out_nic), 3 => (h.used_wave_rep, h.out_wave_rep), _ => return Err(Res::Internal("a rating of no matter pTDH knows")) };
            let mut used_new = i128::from(used);
            if let Some(g) = old.as_ref().and_then(|o| o.via_grant).filter(|g| *g != Z32) {
                let gv = ex.get(&key(0x0811, &[&g])).cloned();
                reads += if gv.is_some() { 3_700 } else { 2_400 };
                if let Some(gv) = gv {
                    let gr = crate::ptdh_row::Grant::dec(&gv).ok_or(Res::State("0811 PtdhGrant"))?;
                    if matches!(gr.status, crate::ptdh_row::PENDING | crate::ptdh_row::ACTIVE) && gr.grantor == pid && nv != ov { return Err(Res::Gap("0x701 check 5: a change of a rating that rides a live pTDH grant (the grant's trim / replace effects)")); }
                }
            }
            let (os, ns) = (i128::from(oabs), i128::from(nv.unsigned_abs()));
            let spent0 = i128::from(bud.spent);
            let (own, spent_new) = (spent0 - i128::from(used), spent0 - os + ns);
            let own_new = spent_new - used_new;
            used_new = 0; let _ = used_new;
            let capi = i128::try_from(cap).unwrap_or(i128::MAX);
            let room = own_new <= capi - i128::from(out) && spent_new <= capi.min(1i128 << 59);
            // `cx.meter.add(v.reads.ru(prices))`: the PtdhHolder read (present 3,700, absent 2,400) and the old viaGrant's PtdhGrant read, charged also when check 5 then refuses (the fitted +2,400 of `tx_exec`
            // `rating_extra` for a 0x701 was this read of an absent holder)
            ex.meter_add(reads)?;
            if !(room || own_new <= own) { return fail(0x2702, 0x60000); }
        }
        Some(cap) => if spent > cap.min(1u128 << 59) && nv.unsigned_abs() > oabs { return fail(0x2702, 0x60000); },
    }
    // check 6 (official `rating::set`): a new rating needs the rater's count below `maxRatingsPerRater` (4,096), else 0x2704 with no field; check 5's wallet reads are paid by then
    if old.as_ref().map_or(0, |o| o.value) == 0 && nv != 0 && u64::from(bud.count) >= MAX_RATINGS_PER_RATER { return fail(0x2704, 0); }
    // check 7 `rating::spend_grant` (official handlers/rating.rs): a session key's grant spends |value - old value| of its budget of kind = matter (0x100D OVER_GRANT_BUDGET with no such budget, or past its limit); a change of 0 spends
    // nothing; the rating's viaGrant is the grant
    if ex.ctx.actor_tag == 3 {
        let g = ex.ctx.auth_ref.ok_or(Res::Internal("a grant actor without authRef"))?;
        let gk = key(0x0301, &[&g]);
        let mut cap = ex.get(&gk).and_then(|v| Capability::dec(v)).ok_or(Res::State("0301 of the tx's authRef"))?;
        let change = (nv as i128 - old.as_ref().map_or(0, |o| o.value) as i128).unsigned_abs();
        if change != 0 {
            let i = cap.budgets.iter().position(|x| x.0 as u64 == matter as u64).ok_or(Res::Fail(0x100d, 0))?;
            let (_, _, limit, spent) = cap.budgets[i];
            match spent.checked_add(change) { Some(n) if n <= limit => cap.budgets[i].3 = n, _ => return fail(0x100d, 0) }
            ex.put(gk, cap.enc());
        }
        via = Some(g);
    }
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
                let c = rater_count(ex, km);
                ex.put(key(0x0707, &[&[km], &c.to_be_bytes()]), W::rec(0x0707).raw(&pid).done());
                bud.rater_index = c;
                set_rater_count(ex, km, c.checked_add(1).ok_or(Res::Fail(0x1008, 0))?);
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
                let c = rater_count(ex, km);
                let lastr = c - 1;
                if bud.rater_index != lastr {
                    let lk = key(0x0707, &[&[km], &lastr.to_be_bytes()]);
                    let lv = ex.get(&lk).cloned().ok_or(Res::State("0707 slot"))?;
                    let moved: B32 = Rd::val(&lv).and_then(|mut r| r.b32()).ok_or(Res::State("0707"))?;
                    ex.put(key(0x0707, &[&[km], &bud.rater_index.to_be_bytes()]), lv);
                    let mk = key(0x0703, &[&moved, &[km]]);
                    if let Some(mut mb) = ex.get(&mk).and_then(|v| RaterBudget::dec(v)) { mb.rater_index = bud.rater_index; ex.put(mk, mb.enc()); }
                }
                ex.del(&key(0x0707, &[&[km], &lastr.to_be_bytes()]));
                set_rater_count(ex, km, lastr);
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
