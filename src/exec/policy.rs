//! Policy model (`Policy::check`, `eval_nodes`, `minimal_set_ok`, `rule`, `check_direct_only`; OPS-HANDLERS-2xx-3xx sections 1-3, 10)
//! and the handlers 0x105 POLICY_SET, 0x106 RECOVERY_START, 0x10a SHARED_CREATE, 0x10b POLICY_CANCEL (1xx 9a/9c, 2xx-3xx 8, 11.1).
//! [BIN] ordered conditions; nothing here occurs on the archived chain. Port of `tools/policy_check.py`.
use super::proposal::add_count;
use super::rec::*;
use super::{fail, Body, Exec, Rules, R, Res};
use crate::hash::B32;

const ARG_LEN: [(u8, usize); 11] = [(1, 1), (2, 0), (3, 0), (4, 1), (5, 8), (6, 4), (16, 18), (17, 12), (18, 12), (19, 50), (20, 48)];
fn arg_len(op: u8) -> Option<usize> { ARG_LEN.iter().find(|x| x.0 == op).map(|x| x.1) }
fn be(b: &[u8]) -> u64 { b.iter().fold(0u64, |a, x| (a << 8) | *x as u64) }
const U64MAX: u64 = u64::MAX;

/// Body of 0x105/0x106/0x10a -> Policy.
pub fn policy_of(b: &Body) -> Policy {
    Policy {
        version: b.u("version") as u8,
        members: b.arr("members").iter().map(|m| (m.u("kind") as u8, m.b32("id"))).collect(),
        nodes: b.arr("nodes").iter().map(|n| Node { class: n.u("class") as u8, op: n.u("op") as u8, inputs: n.arr("inputs").iter().map(|x| x.as_u() as u8).collect(), arg: n.bytes("arg") }).collect(),
    }
}
/// `policy::hash` 0x1031a1890: `PolicyHash.v1` = K(T(tag) || U(seq) || K(encode(Policy))) (OPS-HANDLERS-DERIVED 2), `seq` the 0109 seq of the
/// in-force view. A policy whose sets are not strictly ascending is an error exit in the binary (status 0xa).
pub fn policy_hash(p: &Policy, seq: u64) -> Result<B32, Res> {
    super::ids::policy_hash(p, seq).ok_or(Res::Internal("Policy::encode: a set is not strictly ascending"))
}

/// `Policy::rules`: runs of consecutive nodes with equal class -> (class, start, end).
pub fn runs(nodes: &[Node]) -> Vec<(u8, usize, usize)> {
    let mut out: Vec<(u8, usize, usize)> = vec![];
    for (i, n) in nodes.iter().enumerate() {
        match out.last_mut() {
            Some(l) if l.0 == n.class => l.2 = i + 1,
            _ => out.push((n.class, i, i + 1)),
        }
    }
    out
}
/// `Policy::rule(policy, class)`: the node slice of the first run with that class.
pub fn rule(p: &Policy, class: u8) -> Option<&[Node]> { runs(&p.nodes).into_iter().find(|r| r.0 == class).map(|r| &p.nodes[r.1..r.2]) }

pub struct EvalCtx { pub now: u64, pub start: u64, pub holds: std::collections::BTreeMap<usize, bool> }

/// `eval_nodes`: value of the last node. `ctx` None = signer logic only; `dry` makes DELAY true when there is no ctx or dry.
pub fn eval_nodes(nodes: &[Node], mask: u32, ctx: Option<&EvalCtx>, dry: bool) -> bool {
    let mut v: Vec<bool> = vec![];
    let r9 = ctx.is_none() || dry;
    for (i, n) in nodes.iter().enumerate() {
        let iv: Vec<bool> = n.inputs.iter().filter(|j| (**j as usize) < i).map(|j| v[*j as usize]).collect();
        let r = match n.op {
            1 => !n.arg.is_empty() && n.arg[0] <= 15 && (mask >> n.arg[0]) & 1 == 1,
            2 => iv.len() == n.inputs.len() && iv.iter().all(|x| *x),
            3 => iv.iter().any(|x| *x),
            4 => n.arg.is_empty() || iv.iter().filter(|x| **x).count() >= n.arg[0] as usize,
            5 => match ctx { None => false, Some(c) => n.arg.is_empty() || c.now >= be(&n.arg) },
            6 => {
                if r9 { dry } else {
                    let c = ctx.unwrap();
                    if c.start == 0 { false } else if n.arg.is_empty() { true } else {
                        let due = c.start.saturating_add(be(&n.arg).saturating_mul(3_600_000));
                        c.now >= due
                    }
                }
            }
            _ => ctx.map(|c| c.holds.get(&i).copied().unwrap_or(false)).unwrap_or(false),
        };
        v.push(r);
    }
    v.last().copied().unwrap_or(false)
}
/// `minimal_set_ok`: the mask satisfies the rule and no one-bit removal does.
pub fn minimal_set_ok(nodes: &[Node], mask: u32) -> bool {
    eval_nodes(nodes, mask, None, false) && (0..16).filter(|b| (mask >> b) & 1 == 1).all(|b| !eval_nodes(nodes, mask & !(1 << b), None, false))
}

fn weight_ok(op: u8, a: &[u8], max_reads: usize) -> bool {
    match op {
        16 => { let (x, bps) = (be(&a[0..8]), be(&a[8..10])); x != 0 && bps <= 10000 && (bps == 0 || bps * x >= 10000) }
        17 => { let (x, y) = (be(&a[0..2]), be(&a[2..4])); (1..=10000).contains(&x) && y <= 10000 }
        18 => be(&a[0..8]) != 0 && be(&a[8..12]) != 0,
        19 => { let (w, bps) = (be(&a[32..40]), be(&a[40..42])); bps <= 10000 && w != 0 && a[0..32] != [0u8; 32] && (bps == 0 || bps * w >= 10000) }
        20 => { let n = be(&a[40..44]) as usize; a[0..32] != [0u8; 32] && be(&a[32..40]) != 0 && n >= 1 && n <= max_reads }
        _ => true,
    }
}
fn rep_reads(op: u8, a: &[u8]) -> u64 {
    match op {
        20 => be(&a[40..44]),
        19 => { let (w, bps) = (be(&a[32..40]), be(&a[40..42])); let p = bps * w; if p < 10000 { 1 } else { w.div_ceil(p / 10000) } }
        _ => 0,
    }
}
fn depth(nodes: &[Node]) -> usize {
    let mut d: Vec<usize> = vec![];
    for n in nodes { d.push(1 + n.inputs.iter().filter(|j| (**j as usize) < d.len()).map(|j| d[*j as usize]).max().unwrap_or(0)); }
    d.last().copied().unwrap_or(0)
}

/// `Policy::check`: 0x18 valid, else the internal number (every failure is 0x10d detail 0 at the Op layer).
pub fn policy_check(p: &Policy, r: &Rules) -> u8 {
    if p.version != 1 { return 0; }
    let n = p.members.len();
    if n < 1 || n > r.max_shared_members { return 1; }
    if p.members.iter().any(|(kd, id)| *kd != 1 || id[..12] != [0u8; 12]) { return 2; }
    if p.members.iter().any(|(_, id)| *id == Z32) { return 3; }
    let mut ids: Vec<&B32> = p.members.iter().map(|m| &m.1).collect();
    ids.sort();
    ids.dedup();
    if ids.len() != n { return 4; }
    let rs = runs(&p.nodes);
    if rs.windows(2).any(|w| w[0].0 >= w[1].0) { return 5; }
    if rs.iter().any(|r| r.2 - r.1 > 32) { return 6; }
    if rs.iter().any(|r| !(1..=3).contains(&r.0)) || !rs.iter().any(|r| r.0 == 1) || !rs.iter().any(|r| r.0 == 2) { return 7; }
    let mut holds_total = 0;
    for &(cls, s, e) in &rs {
        let ns = &p.nodes[s..e];
        let mut dynamic = false;
        for (idx, nd) in ns.iter().enumerate() {
            match arg_len(nd.op) { Some(l) if l == nd.arg.len() => {} _ => return 8 }
            if nd.inputs.iter().any(|j| *j as usize >= idx) { return 9; }
            let mut ii = nd.inputs.clone();
            ii.sort();
            ii.dedup();
            if ii.len() != nd.inputs.len() { return 0xa; }
            let comb = matches!(nd.op, 2 | 3 | 4);
            if comb == nd.inputs.is_empty() { return 0xb; }
            if nd.op == 4 && (nd.arg[0] == 0 || (nd.inputs.len() as u8) < nd.arg[0]) { return 0xd; }
            if nd.op == 1 && nd.arg[0] as usize >= n { return 0xc; }
            if nd.op >= 16 && !weight_ok(nd.op, &nd.arg, r.max_rep_reads) { return 0xf; }
            dynamic |= matches!(nd.op, 5 | 6 | 16..=20);
            if nd.op >= 16 { holds_total += 1; }
        }
        let mut sig: Vec<u8> = ns.iter().filter(|x| x.op == 1).map(|x| x.arg[0]).collect();
        let l = sig.len();
        sig.sort();
        sig.dedup();
        if sig.len() != l { return 0xe; }
        if depth(ns) > 4 { return 0x10; }
        let mut seen = vec![false; ns.len()];
        let mut st = vec![ns.len() - 1];
        while let Some(j) = st.pop() {
            if seen[j] { continue; }
            seen[j] = true;
            st.extend(ns[j].inputs.iter().map(|x| *x as usize));
        }
        if seen.iter().any(|x| !*x) { return 0x11; }
        if dynamic && cls != 1 { return 0x12; }
        if eval_nodes(ns, 0, Some(&EvalCtx { now: U64MAX, start: 1, holds: Default::default() }), true) { return 0x13; }
        if ns.iter().map(|x| rep_reads(x.op, &x.arg)).sum::<u64>() > r.max_rep_reads as u64 { return 0x14; }
        if ns.iter().filter(|x| x.op == 6).count() > 1 { return 0x15; }
    }
    if holds_total > 8 { return 0x16; }
    if p.encoded().len() > 2000 { return 0x17; }
    0x18
}

/// `check_direct_only`: time and holds nodes (op >= 5) are refused: 0x2210 detail 0x30000 | (index + 1).
pub fn check_direct_only(p: &Policy) -> R {
    match p.nodes.iter().position(|n| n.op >= 5) { Some(i) => fail(0x2210, 0x30000 | (i as u32 + 1)), None => Ok(()) }
}

/// Lazy activation (1xx 9c): a pending change whose due time has passed is the effective record; seq + 1.
pub fn lazy(mut ap: AccountPolicy, now: u64) -> Result<AccountPolicy, Res> {
    if let Some(p) = ap.pending.clone() {
        if p.effective_ms <= now {
            ap.policy = p.policy;
            ap.pending = None;
            ap.seq = ap.seq.checked_add(1).ok_or(Res::Internal("a policy's seq past 2^64"))?;
        }
    }
    Ok(ap)
}

/// `policy::check_members` 0x103277750. `f` = mode flag (true: members need not be the actor's wallets). `old` = policy whose members are retained.
pub fn check_members(ex: &mut Exec, f: bool, members: &[(u8, B32)], old: Option<&Policy>) -> R {
    for (i, (_, id)) in members.iter().enumerate() {
        let n = (i as u32 + 1) & 0xffff;
        let retained = old.map(|o| o.members.iter().any(|m| &m.1 == id)).unwrap_or(false);
        // `Prices::new_member`: 400 at the 9 November prices (rules below 6), one read (3,700) at W1; the official `bound_member` read (3,700 at W1, only for a member the signer's wallets bind) is not modelled
        // official `check_members` (chain-exec/src/handlers/policy.rs): `new_member` for a member the account did not have, `bound_member` (3,700 from rule 6, none below) for every member of an identity (not shared)
        let bound = if !f && ex.ctx.rules.version >= 6 { 3_700 } else { 0 };
        let fresh = if retained { 0 } else if ex.ctx.rules.version >= 6 { 3_700 } else { 400 };
        if fresh + bound > 0 { ex.meter_add(fresh + bound)?; }
        let a = word_addr(id).ok_or(Res::Internal("a member that is no address word"))?;
        if !f {
            match ex.binding(&a) { Some(b) if b.principal == ex.ctx.principal => {} _ => return fail(0x220e, 0x20000 | n) }
        }
        if !retained && !ex.has(&key(0x0904, &[&a])) { return fail(0x2206, 0x20000 | n); }
    }
    Ok(())
}

/// `strengthening(a, b)` [BIN structure, direction INF]: same member sets, and every rule of `b` accepts a subset of the masks of `a`.
pub fn strengthening(a: &Policy, b: &Policy) -> bool {
    let mut ma: Vec<B32> = a.members.iter().map(|m| m.1).collect();
    let mut mb: Vec<B32> = b.members.iter().map(|m| m.1).collect();
    ma.sort();
    mb.sort();
    if ma != mb || ma.len() > 16 { return false; }
    let (ra, rb) = (runs(&a.nodes), runs(&b.nodes));
    if ra.iter().map(|r| r.0).collect::<Vec<_>>() != rb.iter().map(|r| r.0).collect::<Vec<_>>() { return false; }
    let n = ma.len();
    for (x, y) in ra.iter().zip(rb.iter()) {
        let (na, nb) = (&a.nodes[x.1..x.2], &b.nodes[y.1..y.2]);
        for mask in 0..(1u32 << n) {
            if eval_nodes(nb, mask, None, false) && !eval_nodes(na, mask, None, false) { return false; }
        }
    }
    true
}

fn actor_wallets(ex: &Exec, what: &'static str) -> Result<u8, Res> {
    match ex.ctx.actor_tag { t @ (1 | 2) => Ok(t), _ => Err(Res::Unsupported(what)) }
}

/// 0x105 `policy::policy_set` 0x103276480 [BIN ~85%]. Gaps: a call on a principal with no 0109 record, `policy_set_work` (shared
/// work budget, not RU), lazy activation of a due pending change before the call (not stated for this handler).
pub fn policy_set(ex: &mut Exec, b: &Body) -> R {
    let tag = actor_wallets(ex, "a POLICY_SET by other than an account's wallets")?;
    let pid = ex.ctx.principal;
    let new = policy_of(b);
    let Some(ap) = ex.policy_record(&pid) else { return first_policy(ex, tag, &pid, &new) };
    check_members(ex, tag == 2, &new.members, Some(&ap.policy))?;
    check_direct_only(&new)?;
    check_identity_members(ex, tag == 2, &new)?;
    ex.note("policy_set_work (shared work budget) not charged");
    let delay = ex.ctx.rules.policy_delay_ms;
    let now = ex.ctx.now_ms;
    let out = if strengthening(&ap.policy, &new) {
        AccountPolicy { policy: new, pending: None, seq: ap.seq.checked_add(1).ok_or(Res::Internal("a policy's seq overflow"))? }
    } else {
        if ap.pending.as_ref().map(|p| p.state == 2).unwrap_or(false) { return fail(0x220f, 0); }
        AccountPolicy { policy: ap.policy.clone(), pending: Some(Pending { state: 1, policy: new, effective_ms: now.checked_add(delay).ok_or(Res::Internal("a policy change past 2^64 ms"))? }), seq: ap.seq }
    };
    ex.put(key(0x0109, &[&pid]), out.enc());
    Ok(())
}

/// `wallet::check_identity_members` (rule 9's wallet rules, B5; chain-exec/src/wallet.rs): an identity's POLICY_SET names no wallet that holds a wallet policy of its own (0x2212, field 2, detail member index + 1); one read
/// of the member's wallet record is charged for each member that is an address word. Nothing from rule 17 (`wallet_cosign_open`) and below rule 9.
fn check_identity_members(ex: &mut Exec, shared: bool, new: &Policy) -> R {
    let v = ex.ctx.rules.version;
    if shared || !(9..=16).contains(&v) { return Ok(()); }
    for (i, (_, id)) in new.members.iter().enumerate() {
        let Some(a) = word_addr(id) else { continue };
        ex.meter_add(3_700)?;
        if ex.has(&key(0x0109, &[&addr_word(&a)])) { return fail(0x2212, 0x20000 | (i as u32 + 1)); }
    }
    Ok(())
}

/// `policy::policy_set_with` for a principal with no AccountPolicy record (an identity's first policy; chain-exec/src/handlers/policy.rs): the member checks, then `wallet::check_first_identity_policy` (rule 9..16: two reads
/// for each bound wallet, 0x2212 detail 0 when one holds a wallet policy of its own), then under the identity control rule (rule 11+) the control decision `CHANGE_FIRST_POLICY` (`extras::control_gate`: a change signed by
/// no senior majority waits as a pending change, a named Gap) and `settle_lapsed`; then the record `(new, no pending, seq 0)`. No subset charge on a first policy.
fn first_policy(ex: &mut Exec, tag: u8, pid: &B32, new: &Policy) -> R {
    if tag == 2 { return Err(Res::Gap("POLICY_SET by a shared account's member with no 0109 record")); }
    check_members(ex, false, &new.members, None)?;
    check_direct_only(new)?;
    check_identity_members(ex, false, new)?;
    let v = ex.ctx.rules.version;
    if (9..=16).contains(&v) {
        for w in super::member::bound_wallets(ex, pid) {
            ex.meter_add(2 * 3_700)?;
            if ex.has(&key(0x0109, &[&addr_word(&w)])) { return fail(0x2212, 0); }
        }
    }
    if super::extras::control_rule(v) { super::extras::control_gate(ex, pid)?; }
    ex.put(key(0x0109, &[pid]), AccountPolicy { policy: new.clone(), pending: None, seq: 0 }.enc());
    Ok(())
}

/// 0x106 `policy::recovery_start` 0x103278ab0 [BIN].
pub fn recovery_start(ex: &mut Exec, b: &Body) -> R {
    let f = match ex.ctx.actor_tag { 1 => false, 2 => true, _ => return Err(Res::Internal("a RECOVERY_START by other than an account's wallets")) };
    let pid = ex.ctx.principal;
    let ap = ex.policy_record(&pid).ok_or(Res::Internal("a RECOVERY_START with no policy"))?;
    let ap = lazy(ap, ex.ctx.now_ms)?;
    let new = policy_of(b);
    check_members(ex, f, &new.members, Some(&ap.policy))?;
    if !f { check_direct_only(&new)?; }
    if ap.pending.as_ref().map(|p| p.state == 1).unwrap_or(false) { return fail(0x2211, 0); }
    let due = ex.ctx.now_ms.checked_add(ex.ctx.rules.recovery_delay_ms).ok_or(Res::Internal("a policy change past 2^64 ms"))?;
    let rec = AccountPolicy { policy: ap.policy, pending: Some(Pending { state: 2, policy: new, effective_ms: due }), seq: ap.seq };
    ex.put(key(0x0109, &[&pid]), rec.enc());
    Ok(())
}

/// 0x10a `policy::shared_create` 0x103278430 [BIN partial]. Gaps: the `numbers` scope word (static at 0x104537303; zero used),
/// the `binding_moved` hook when the new id has its top 12 bytes zero (stops with Gap). The new id is `ObjectId.v1` (0x101, index 0).
pub fn shared_create(ex: &mut Exec, b: &Body) -> R {
    if ex.ctx.actor_tag != 1 { return Err(Res::Internal("a SHARED_CREATE by other than a wallet")); }
    let new_id = super::member::object_id(&ex.ctx.tx_id, 0, 0x101);
    if ex.has(&key(0x0101, &[&new_id])) { return Err(Res::Internal("new principal exists already")); }
    let pol = policy_of(b);
    check_members(ex, true, &pol.members, None)?;
    let mut p = Principal::new(2, ex.ctx.height, [0; 20], "");
    p.status = 1;
    ex.put_principal(&new_id, &p);
    if new_id[..12] == [0u8; 12] { return Err(Res::Gap("consensus::entries::binding_moved(kind 1) for a new id with zero top bytes")); }
    super::member::numbers_assign(ex, 1, &Z32, &new_id);
    ex.put(key(0x0109, &[&new_id]), AccountPolicy { policy: pol, pending: None, seq: 0 }.enc());
    ex.note("numbers::assign scope word of SHARED_CREATE unknown (zero used)");
    Ok(())
}

/// 0x10b `policy::policy_cancel` 0x103277c20 [BIN]; kind 3 = `proposal::cancel`.
pub fn policy_cancel(ex: &mut Exec, b: &Body) -> R {
    if !matches!(ex.ctx.actor_tag, 1 | 2) { return Err(Res::Internal("a POLICY_CANCEL by other than an account's wallets")); }
    let kd = b.u("kind") as u8;
    match kd {
        1 | 2 => {
            let pid = ex.ctx.principal;
            let ap = ex.policy_record(&pid).ok_or(Res::Fail(0x1002, 0x10000))?;
            let mut ap = lazy(ap, ex.ctx.now_ms)?;
            match &ap.pending { Some(p) if p.state == kd => {} _ => return fail(0x1002, 0x10000) }
            ap.pending = None;
            ex.put(key(0x0109, &[&pid]), ap.enc());
            Ok(())
        }
        3 => proposal_cancel(ex, &b.b32("proposalId")),
        _ => Err(Res::Internal("a POLICY_CANCEL kind step 6 refuses")),
    }
}

/// `proposal::cancel` 0x10318a710 [BIN].
pub fn proposal_cancel(ex: &mut Exec, id: &B32) -> R {
    let kk = key(0x010b, &[id]);
    let mut p = ex.get(&kk).and_then(|v| Proposal::dec(v)).ok_or(Res::State("typed get of an absent 010b"))?;
    if p.account != ex.ctx.principal { return fail(0x1002, 0x20000); }
    if p.status != 1 { return fail(0x2208, 0x20000); }
    p.status = 3;
    add_count(ex, &p.account, &p.policy_hash, &Z32, -1)?;
    if p.non_member_creator != Z32 { add_count(ex, &p.account, &p.policy_hash, &[0xff; 32], -1)?; }
    ex.put(kk, p.enc());
    Ok(())
}

/// True for the rule-9 body of POLICY_SET (opVersion 2: + dailyLimit u128, recoveryDelayDays u16, soloStop u8).
pub fn is_v2(b: &Body) -> bool { matches!(b.0, super::Val::Struct(fs) if fs.iter().any(|(n, _)| n == "dailyLimit")) }

/// The v2 `0109` record, decoded field by field from the one row on chain (block 54,114, snapshot 55,057: 244 bytes, test `policy_v2_row`): header `0109 0002`, the policy (version 2, same
/// member / node encoding as v1), `dailyLimit` u128, `recoveryDelayDays` u16, `soloStop` u8, `pending` none, `seq` u64 and then 13 bytes that are zero in that row [INF: they are not named
/// anywhere; the layout of the tail past `soloStop` (pending, seq, 13 bytes) is read from one row, so the order pending / seq and the zero tail are a fit].
pub fn enc_v2(p: &Policy, daily_limit: u128, recovery_delay_days: u16, solo_stop: u8, seq: u64) -> Vec<u8> {
    let mut w = p.put(W(vec![0x01, 0x09, 0x00, 0x02]));
    w = w.u128(daily_limit).u16(recovery_delay_days).u8(solo_stop).u8(0).u64(seq);
    for _ in 0..13 { w = w.u8(0); }
    w.done()
}

/// 0x105 `policy_set` v2 (rule 9) by a bare wallet that has no policy yet: puts `0109 || 12 zero bytes || wallet` (block 54,114: the 0109 family goes 0 -> 1 rows between the snapshots,
/// the row is the v2 record above). Everything else is a named Gap: an existing record, a principal-bound caller, the v2 `Policy::check` (version 2 bodies are accepted unchecked), the
/// order and codes of the handler, and its work: `Meter::add(176,300)` is the amount that closes the header RU of that block (294,100 = 90,000 + 10,700 + 176,300 + 50 x (64 + 34 + 244))
/// [INF, one block, fitted; the role-6 entry (keyType 5, 64 bytes) IS charged as sigWork, 135,000 (official `signatures_work`), so the fitted handler part is 19,300 above the base work].
pub fn policy_set_v2_bare(ex: &mut Exec, b: &Body) -> R {
    if ex.ctx.actor_tag != 0 { return Err(Res::Gap("POLICY_SET v2 by other than a bare wallet (principal-bound accounts)")); }
    let acct = addr_word(&ex.ctx.actor);
    let k = key(0x0109, &[&acct]);
    if ex.has(&k) { return Err(Res::Gap("POLICY_SET v2 on an account that already has a 0109 record (update path: weakening / strengthening for v2 is not decoded)")); }
    // official `wallet::first_policy_set`: `check_members` adds one read (3,700 at W1's table, `Prices::new_member`) for each member of the new policy, then `named_by_identity_policy` reads the wallet's
    // AddressBinding and, when it is bound, the identity's AccountPolicy: (members + 1) reads, one more when bound. Block 54,114 (3 members) 14,800; block 58,609 (2 members, METER trace of the official
    // harness) 11,100. The role-6 NEW_SIGNER entry's sigWork is charged with the envelope's.
    let pol = policy_of(b);
    // Below rule 11 the one block on chain (54,114, rules 9 / 10: 2 members, 14,800) has one read more than the official trace of rule 11 shows; the cause is not traced (INF, fitted).
    let reads = pol.members.len() as u64 + 1 + u64::from(ex.binding(&ex.ctx.actor).is_some()) + u64::from(ex.ctx.rules.version < 11);
    ex.meter_add(3_700 * reads)?;
    ex.note("POLICY_SET v2: Policy::check v2 and the handler's codes are not decoded; work = (members + 1) reads (official `wallet::first_policy_set`)");
    ex.put(k, enc_v2(&pol, b.u("dailyLimit"), b.u("recoveryDelayDays") as u16, b.u("soloStop") as u8, 0));
    Ok(())
}
