//! Shared mechanics: derived ids, `numbers::assign`, `queue::add`, bindings (bind / unlist / unbind / fix_anchor / lowest_bound),
//! membership log. OPS-HANDLERS-1xx sections 4, 9d, 9f, 9g; 4xx-9xx 9.4. [BIN] unless tagged.
use super::rec::*;
use super::{Exec, Res, R};
use crate::hash::B32;

pub use super::ids::object_id;

/// `numbers::assign(kind, scope, id)`: writes 0004 NumberToId, 0005 IdToNumber and the 0003 counter (`next`, first number 1) [BIN;
/// first number 1 and counter = last + 1 verified on the exported kind 2 and 3 records].
pub fn numbers_assign(ex: &mut Exec, kind: u8, scope: &B32, id: &B32) -> u64 {
    let ck = key(0x0003, &[&[kind], scope]);
    let next = ex.get(&ck).and_then(|v| rd_u64(v)).unwrap_or(1);
    let h = ex.ctx.height;
    ex.put(key(0x0004, &[&[kind], scope, &next.to_be_bytes()]), W::rec(0x0004).raw(id).u64(h).done());
    ex.put(key(0x0005, &[&[kind], scope, id]), W::rec(0x0005).u64(next).u64(h).done());
    ex.put(ck, u64_val(0x0003, next + 1));
    next
}
pub fn number_of(ex: &Exec, kind: u8, scope: &B32, id: &B32) -> Option<u64> { ex.get(&key(0x0005, &[&[kind], scope, id])).and_then(|v| rd_u64(v)) }

/// `queue::add(queue, now, item)` 0x10326c3f0 [BIN, STATE-FAMILIES-DECODED 1.2]: `head = 1101` (a missing record reads as zeros); `pending == 0` resets the head to
/// `(day(now), 0, 0)`; bucket = max(headBucket, day(due)); `seq` = the 1104 count of the bucket, which becomes `seq + 1`; the 1102 item is put and the
/// head is rewritten as `(headBucket, headSeq, pending + 1)` (so 1101 is written by every add: census 1101:1 in all 7 archived grants).
pub fn queue_add(ex: &mut Exec, queue: u8, due: u64, kind: u16, obj: &B32, data: &[u8]) {
    let hk = key(0x1101, &[&[queue]]);
    let head = ex.get(&hk).and_then(|v| { let mut r = Rd::val(v)?; Some((r.u64()?, r.u64()?, r.u64()?)) }).unwrap_or((0, 0, 0));
    let (hb, hs) = if head.2 == 0 { (ex.ctx.now_ms / 86_400_000, 0) } else { (head.0, head.1) };
    let bucket = hb.max(due / 86_400_000);
    let bk = key(0x1104, &[&[queue], &bucket.to_be_bytes()]);
    let seq = ex.get(&bk).and_then(|v| rd_u64(v)).unwrap_or(0);
    ex.put(bk, u64_val(0x1104, seq + 1));
    ex.put(key(0x1102, &[&[queue], &bucket.to_be_bytes(), &seq.to_be_bytes()]), W::rec(0x1102).u16(kind).u64(due).raw(obj).bytes(data).done());
    ex.put(hk, W::rec(0x1101).u64(hb).u64(hs).u64(head.2 + 1).done());
}

pub fn bound_wallets(ex: &Exec, principal: &B32) -> Vec<Addr> {
    let p = key(0x0103, &[principal]);
    ex.st.range(p.clone()..).take_while(|(k, _)| k.starts_with(&p)).filter(|(k, _)| k.len() == p.len() + 20).map(|(k, _)| k[p.len()..].try_into().unwrap()).collect()
}

pub fn rejoin_waits(ex: &Exec, a: &Addr, principal: &B32, now: u64, wait: u64) -> bool {
    match ex.get(&key(0x0114, &[a])).and_then(|v| LeftAt::dec(v)) {
        None => false,
        Some(l) if &l.from == principal => false,
        Some(l) => now < l.left_ms.saturating_add(wait),
    }
}

/// `MembershipLog::append` 0x103287b30 (OPS-HANDLERS-DERIVED 3): head' = K(T(MembershipChange.v1) || head || U(kind) || principalId ||
/// word(address)), changes + 1, wallets +-1; an overflow or an unknown kind is `None` (no write) and the caller errors. The genesis
/// record (all-zero head, 0 changes, 0 wallets, used when 0117 is absent) is [INF].
pub fn log_append(ex: &mut Exec, kind: u8, principal: &B32, a: &Addr) -> R {
    let l = ex.get(&key(0x0117, &[])).and_then(|v| Log::dec(v)).unwrap_or_default();
    let n = super::ids::membership_append(&l, kind, principal, a).ok_or(Res::Internal("MembershipLog::append overflow or unknown kind"))?;
    ex.note("MembershipLog genesis record (all-zero head) is [INF]");
    ex.put(key(0x0117, &[]), n.enc());
    Ok(())
}

/// `membership::bind` 0x103214d20 = `bindings::list` + clear LeftAt + `log_append(1)`.
pub fn bind(ex: &mut Exec, a: &Addr, principal: &B32, via: u8, cid: B32, bound_cycle: u32) -> R {
    let mut p = ex.principal(principal).ok_or(Res::State("bind: principal absent"))?;
    let index = p.wallets;
    if index == 255 { return Err(Res::Internal("a principal's wallet index past 255")); }
    ex.put(key(0x0102, &[a]), Binding { principal: *principal, via, cid, bound_cycle, index }.enc());
    ex.put(key(0x0103, &[principal, a]), empty_val(0x0103));
    ex.put(key(0x010a, &[principal, &[index]]), W::rec(0x010a).raw(a).done());
    numbers_assign(ex, 5, principal, &addr_word(a));
    p.wallets += 1;
    ex.put_principal(principal, &p);
    ex.del(&key(0x0114, &[a]));
    log_append(ex, 1, principal, a)
}

/// `bindings::unlist`: remove 0102, 0103, 010a (re-indexing the BoundAt slots), wallets - 1.
pub fn unlist(ex: &mut Exec, principal: &B32, a: &Addr) -> R {
    let mut p = ex.principal(principal).ok_or(Res::State("unlist: principal absent"))?;
    ex.del(&key(0x0102, &[a]));
    ex.del(&key(0x0103, &[principal, a]));
    let mut slots: Vec<Addr> = vec![];
    for i in 0..p.wallets {
        if let Some(v) = ex.get(&key(0x010a, &[principal, &[i]])) { slots.push(Rd::val(v).and_then(|mut r| r.addr()).ok_or(Res::State("010a"))?); }
    }
    slots.retain(|s| s != a);
    for (i, s) in slots.iter().enumerate() {
        ex.put(key(0x010a, &[principal, &[i as u8]]), W::rec(0x010a).raw(s).done());
        if let Some(mut b) = ex.binding(s) {
            if b.index != i as u8 { b.index = i as u8; ex.put(key(0x0102, &[s]), b.enc()); }
        }
    }
    ex.del(&key(0x010a, &[principal, &[slots.len() as u8]]));
    p.wallets = p.wallets.saturating_sub(1);
    ex.put_principal(principal, &p);
    Ok(())
}

/// `bindings::unbind` 0x103248410. Only the callee effects the spec pins are executed: unlist; `move_incident` (no-op when the
/// principal has no 0918 row), policy reduction (no-op when the wallet is no member), `reweigh` / `binding_moved` (no-op when the
/// accounts have no 0c12 row). Any other case stops with `Gap`.
pub fn unbind(ex: &mut Exec, principal: &B32, a: &Addr) -> R {
    unlist(ex, principal, a)?;
    if ex.has(&key(0x0918, &[principal])) { return Err(Res::Gap("awards::move_incident with an existing 0918 row (needs the settle cursor day)")); }
    if let Some(ap) = ex.policy_record(principal) {
        let w = addr_word(a);
        if ap.policy.member_index(&w).is_some() || ap.pending.as_ref().map(|p| p.policy.member_index(&w).is_some()).unwrap_or(false) {
            return Err(Res::Gap("Policy::reduced (0x10327f9b0) not decoded: a policy member left the account"));
        }
    }
    if ex.has(&key(0x0c12, &[principal])) { return Err(Res::Gap("bindings::reweigh / set_weight on a validator account (account_weight, LAPSE 9.3)")); }
    if ex.has(&key(0x0c12, &[&addr_word(a)])) || ex.has(&key(0x0c12, &[principal])) { return Err(Res::Gap("consensus::entries::binding_moved on a validator account")); }
    Ok(())
}

/// `bindings::fix_anchor` 0x103245f40: when the anchor is no longer bound, the wallet with the smallest kind-5 number becomes the anchor.
pub fn fix_anchor(ex: &mut Exec, principal: &B32) -> Result<bool, Res> {
    let mut p = ex.principal(principal).ok_or(Res::State("fix_anchor: principal absent"))?;
    if matches!(ex.binding(&p.anchor), Some(b) if &b.principal == principal) { return Ok(false); }
    let ws = bound_wallets(ex, principal);
    let mut best: Option<(u64, Addr)> = None;
    for w in ws {
        let n = number_of(ex, 5, principal, &addr_word(&w)).ok_or(Res::State("kind 5 number of a bound wallet"))?;
        if best.map(|b| n < b.0).unwrap_or(true) { best = Some((n, w)); }
    }
    let Some((_, best)) = best else { return Ok(false) };
    if let Some(mut b) = ex.binding(&best) { b.via = 1; ex.put(key(0x0102, &[&best]), b.enc()); }
    p.anchor = best;
    ex.put_principal(principal, &p);
    Ok(true)
}

/// `membership::lowest_bound` 0x103214940: lowest address bytes among the bound wallets, and the wallet count.
pub fn lowest_bound(ex: &Exec, principal: &B32) -> Option<(Addr, usize)> {
    let ws = bound_wallets(ex, principal);
    ws.iter().min().map(|m| (*m, ws.len()))
}
