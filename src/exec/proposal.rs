//! 0x108 PROPOSAL_CREATE, 0x109 PROPOSAL_APPROVE, 0x10c PROPOSAL_EXECUTE (OPS-HANDLERS-2xx-3xx 11.2-11.7). [BIN] order, widths and
//! several predicates [INF]; model-only. Stops with `Gap` where the spec has no decoded rule (rep reads, holds). Policy hash, proposal id,
//! approval digest and approval ids are defined by OPS-HANDLERS-DERIVED (`ids`).
use super::ids::{action_val, approve_digest, ecrecover, tdh_cid};
use super::money::move_funds_from;
use super::policy::*;
use super::rec::*;
use super::{fail, Body, Exec, Res, R};
use crate::hash::{B32, NETWORK_ID};

/// `proposal::add_count` 0x10318f0f0: `010f account||policyHash||party` open counter +-1.
pub fn add_count(ex: &mut Exec, account: &B32, ph: &B32, party: &B32, delta: i32) -> R {
    let kk = key(0x010f, &[account, ph, party]);
    let open = ex.get(&kk).and_then(|v| Rd::val(v)?.u8()).unwrap_or(0);
    let n = if delta < 0 { open.checked_sub(1).ok_or(Res::Internal("a proposal count out of range"))? } else { open.checked_add(1).ok_or(Res::Internal("a proposal count out of range"))? };
    ex.put(kk, W::rec(0x010f).u8(n).done());
    Ok(())
}
fn open_count(ex: &Exec, account: &B32, ph: &B32, party: &B32) -> u8 { ex.get(&key(0x010f, &[account, ph, party])).and_then(|v| Rd::val(v)?.u8()).unwrap_or(0) }

fn is_proposal_mode(rule: &[Node]) -> bool { rule.iter().any(|n| matches!(n.op, 5 | 6 | 16..=20)) }

/// 0x108 `proposal::create` 0x10318acd0. Gaps: `proposal::eligible` (non-member creators stop with Gap), `node::is_proposal_only`
/// (INF: a rule with a time or holds node), aliases / leaf weight of the creator.
pub fn create(ex: &mut Exec, b: &Body) -> R {
    let account = b.b32("account");
    let ap = ex.policy_record(&account).ok_or(Res::Fail(0x1002, 0x10000))?;
    let ap = lazy(ap, ex.ctx.now_ms)?;
    let rule1 = rule(&ap.policy, 1).ok_or(Res::Fail(0x220a, 0x10000))?;
    if !is_proposal_mode(rule1) { return fail(0x220a, 0x10000); }
    let (now, exp) = (ex.ctx.now_ms, b.u("expiresAt") as u64);
    if exp <= now { return fail(0x100e, 0x20000); }
    if exp - now > ex.ctx.rules.max_proposal_ms { return fail(0x1006, 0x20000); }
    let day = ex.tdh_current_day().ok_or(Res::Fail(0x210a, 0))?;
    let dk = ex.get(&key(0x0d03, &[&day.to_be_bytes()])).cloned().unwrap_or_default();
    // 0d03: boundary u64, tdhRuleId b32, cutoffNumber u64, cutoffHash b32, cutoffTimestamp u64, walletRoot b32, walletCount u32, identityCount u32, totalTDH u64
    let (wallet_root, total) = {
        let mut r = Rd::val(&dk).ok_or(Res::State("0d03"))?;
        let _ = (r.u64(), r.b32(), r.u64(), r.b32(), r.u64());
        (r.b32().unwrap_or(Z32), { let _ = (r.u32(), r.u32()); r.u64().unwrap_or(0) })
    };
    let w = addr_word(&ex.ctx.actor);
    let bit = ap.policy.member_index(&w);
    if bit.is_none() { return Err(Res::Gap("proposal::eligible for a non-member creator")); }
    let ph = policy_hash(&ap.policy, ap.seq)?;
    if open_count(ex, &account, &ph, &Z32) >= ex.ctx.rules.max_open_proposals { return fail(0x2207, 0); }
    let id = super::member::object_id(&ex.ctx.tx_id, 0, 0x108);
    let a = Body(b.f("action"));
    let action = Action { asset: a.b32("assetId"), amount: a.u("amount"), recipient_kind: a.u("recipientKind") as u8, recipient: a.b32("recipient"), memo: a.opt_b32("memo") };
    let p = Proposal { account, non_member_creator: Z32, rule_version: ex.ctx.rules.version, op_type: b.u("opType") as u16, action, policy_hash: ph, snapshot_day: day, wallet_root, snapshot_total: total, created_ms: now, expires_ms: exp, queued_ms: 0, status: 1, member_bits: 0, sums: vec![], approvals: 0 };
    ex.put(key(0x010b, &[&id]), p.enc());
    add_count(ex, &account, &ph, &Z32, 1)?;
    super::member::queue_add(ex, 1, exp, 0x0f3d, &id, &[]);
    ex.note("proposal create: Meter::add, aliases, creator leaf weight not modelled");
    Ok(())
}

/// 0x109 `proposal::approve` 0x10318bfb0. Each 65-byte item is recovered over `approve_digest` (OPS-HANDLERS-DERIVED 4; no kind word);
/// the two `010c` ids are the signer's `0102` principal (kind 1) and its TDH identity cid (kind 2, the lone-wallet cid when the signer
/// has no cid); `010e` stores both. An unbound signer's kind 1 id is its address word [INF].
pub fn approve(ex: &mut Exec, b: &Body) -> R {
    let pid = b.b32("proposalId");
    let pk = key(0x010b, &[&pid]);
    let mut p = ex.get(&pk).and_then(|v| Proposal::dec(v)).ok_or(Res::Fail(0x1002, 0x10000))?;
    let ap = ex.policy_record(&p.account).ok_or(Res::State("policy in force"))?;
    let ap = lazy(ap, ex.ctx.now_ms)?;
    if policy_hash(&ap.policy, ap.seq)? != p.policy_hash { return Err(Res::State("policy hash mismatch (takes)")); }
    let digest = approve_digest(&pid, &p.account, p.op_type, &action_val(&p.action), p.expires_ms, &NETWORK_ID);
    for (i, sig) in b.arr("approvals").iter().enumerate() {
        let item = 0x20000 | (i as u32 + 1);
        let s = ecrecover(&sig.as_bytes(), &digest).ok_or(Res::Fail(0x220c, item))?;
        let w = addr_word(&s);
        let m = ap.policy.member_index(&w).ok_or(Res::Fail(0x220c, item))?;
        if m >= 16 { return Err(Res::Internal("member index >= 16")); }
        let bound = ex.binding(&s);
        let id1 = bound.as_ref().map(|x| x.principal).unwrap_or(w);
        let id2 = match &bound { Some(x) if x.cid != Z32 => x.cid, _ => tdh_cid(&[s]).expect("one wallet") };
        let (k1, k2) = (key(0x010c, &[&pid, &[1], &id1]), key(0x010c, &[&pid, &[2], &id2]));
        if ex.has(&k1) || ex.has(&k2) { return Err(Res::State("approval already present")); }
        ex.put(k1, empty_val(0x010c));
        ex.put(k2, empty_val(0x010c));
        let idx = p.approvals;
        ex.put(key(0x010e, &[&pid, &idx.to_be_bytes()]), W::rec(0x010e).raw(&id1).raw(&id2).done());
        p.member_bits |= 1 << m;
        p.approvals += 1;
        ex.note("approve: TDH weight sums (tdh_add) not applied; kind 2 id of a multi-wallet identity is [INF]");
    }
    ex.put(pk, p.enc());
    Ok(())
}

/// 0x10c `proposal::execute` 0x10318d5b0 [BIN outline]. Stops with Gap on repReads, hold nodes, and the rating-scan approver walk.
pub fn execute(ex: &mut Exec, b: &Body) -> R {
    let pid = b.b32("proposalId");
    let pk = key(0x010b, &[&pid]);
    let mut p = ex.get(&pk).and_then(|v| Proposal::dec(v)).ok_or(Res::Fail(0x1002, 0x10000))?;
    let ap = ex.policy_record(&p.account).ok_or(Res::State("policy in force"))?;
    let ap = lazy(ap, ex.ctx.now_ms)?;
    if policy_hash(&ap.policy, ap.seq)? != p.policy_hash { return Err(Res::State("policy hash mismatch (takes)")); }
    let rule1 = rule(&ap.policy, 1).ok_or(Res::Fail(0x1002, 0x10000))?.to_vec();
    if !b.arr("repReads").is_empty() { return Err(Res::Gap("ProposalExecute::check_reads")); }
    if rule1.iter().any(|n| n.op >= 16) { return Err(Res::Gap("tdh_holds / rep_holds")); }
    let now = ex.ctx.now_ms;
    let ctx = EvalCtx { now, start: p.queued_ms, holds: Default::default() };
    let mask = p.member_bits as u32;
    if eval_nodes(&rule1, mask, Some(&ctx), false) {
        let w = super::base_op_work(0x901, ex.ctx.rules.version).unwrap();
        ex.meter_add(w)?;
        move_funds_from(ex, 1, &p.account, &p.action)?;
        add_count(ex, &p.account, &p.policy_hash, &Z32, -1)?;
        if p.non_member_creator != Z32 { add_count(ex, &p.account, &p.policy_hash, &[0xff; 32], -1)?; }
        p.status = 2;
        ex.put(pk, p.enc());
        ex.note("execute: 0708 rating_scan approver walk (3000 x aliases) not modelled");
        Ok(())
    } else if p.queued_ms == 0 {
        // evaluate_except_delay: DELAY nodes count as satisfied
        if eval_nodes(&rule1, mask, Some(&ctx), true) {
            p.queued_ms = now;
            ex.put(pk, p.enc());
            Ok(())
        } else { fail(0x220d, 0) }
    } else { fail(0x220d, 0) }
}
