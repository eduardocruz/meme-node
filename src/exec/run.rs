//! Dispatch (`handlers::run`) of the 25 executable ops, with `Op::check` first and rollback on any non-Ok result.
use super::check::{check_op, Hdr};
use super::rec::*;
use super::*;
use crate::opschema::Val;
use crate::tx::Envelope;

pub fn is_registered_op(op: u16) -> bool { crate::ops::lookup(op).is_some() }

/// The 25 executable ops of OPS-TABLE.md plus the decision ops 0x604, 0x605 and 0x606 (EXECUTOR-0604-0605-0606).
pub const EXECUTABLE: [u16; 37] = [0x130, 0x112, 0x122, 0x123, 0x124, 0x131, 0x132, 0x113, 0x114, 0x604, 0x605, 0x606, 0x101, 0x102, 0x103, 0x105, 0x106, 0x10a, 0x10b, 0x108, 0x109, 0x10c, 0x10d, 0x10e, 0x10f, 0x110, 0x120, 0x121, 0x201, 0x301, 0x303, 0x701, 0x901, 0x902, 0x903, 0x904, 0x905];

pub fn hdr_of(e: &Envelope) -> Hdr { Hdr { principal: e.principal, key_id: e.key_id, auth_ref: e.auth_ref, not_before: e.not_before } }

/// Handler only (no `Op::check`).
fn dispatch(ex: &mut Exec, op: u16, b: &Body) -> R {
    use super::*;
    match op {
        0x101 => h1xx::identity_create(ex, b),
        0x102 => h1xx::profile_replace(ex, b),
        0x103 => h1xx::handle_claim(ex, b),
        0x105 if policy::is_v2(b) => policy::policy_set_v2_bare(ex, b),
        0x105 => policy::policy_set(ex, b),
        0x106 => policy::recovery_start(ex, b),
        0x10a => policy::shared_create(ex, b),
        0x10b => policy::policy_cancel(ex, b),
        0x108 => proposal::create(ex, b),
        0x109 => proposal::approve(ex, b),
        0x10c => proposal::execute(ex, b),
        0x10d => { h1xx::gate_keep_leave(ex, op)?; h1xx::keep(ex, b) }
        0x10e => { h1xx::gate_keep_leave(ex, op)?; h1xx::leave(ex, b) }
        0x10f => h1xx::join(ex, b),
        0x113 => h1xx::identity_merge(ex, b),
        0x114 => h1xx::identity_merge_step(ex, b),
        0x131 => statements::set(ex, b),
        0x132 => statements::remove(ex, b),
        0x110 if ex.ctx.rules.version >= 9 => extras::remove(ex, b),
        0x110 => h1xx::remove(ex, b),
        0x130 => extras::handle_release(ex, b),
        0x112 => extras::identity_exit(ex, b),
        0x122 => extras::manager_set(ex, b),
        0x123 => extras::manager_revoke(ex, b),
        0x120 => h1xx::delegation_set(ex, b),
        0x121 => h1xx::delegation_revoke(ex, b),
        0x124 => h1xx::delegation_renounce(ex, b),
        0x201 => grant::nonce_skip(ex, b),
        0x301 => grant::grant(ex, b),
        0x303 => grant::revoke(ex, b),
        0x604 => submission::submission_create(ex, b),
        0x401 => groups::group_create(ex, b),
        0x402 => groups::group_replace(ex, b),
        0x403 => groups::role_grant(ex, b),
        0x404 => groups::role_revoke(ex, b),
        0x501 => waves::wave_create(ex, b),
        0x502 => waves::wave_policy_replace(ex, b),
        0x503 => waves::wave_close(ex, b),
        0x504 => waves::moderation_decide(ex, b),
        0x605 => decisions::withdraw(ex, b),
        0x606 => vote::vote_set(ex, b),
        0x607 => polls::poll_create(ex, b),
        0x608 => polls::poll_ballot(ex, b),
        0x609 => decisions::settlement_request(ex, b),
        0x60a => decisions::vote_release(ex, b),
        0x701 => money::rating_set(ex, b),
        0x901 => money::transfer(ex, b),
        0x902 => money::payout_set(ex, b),
        0x903 => money::pending_claim(ex, b),
        0x904 => money::award_delivery_set(ex, b),
        0x905 => money::award_claim(ex, b),
        _ => later::dispatch(ex, op, b),
    }
}

/// `Op::check` then the handler on a copy of `store`. Returns the outcome and the new store (Some only on Ok).
pub fn apply(store: &BTreeMap<Vec<u8>, Vec<u8>>, ctx: Ctx, hdr: &Hdr, op: u16, body: &Val) -> (Outcome, Option<BTreeMap<Vec<u8>, Vec<u8>>>) {
    apply_with(store, ctx, hdr, op, body, &|ex, b| dispatch(ex, op, b))
}

/// `apply` with the handler supplied (tests use it to run a handler with a changed constant).
pub fn apply_with(store: &BTreeMap<Vec<u8>, Vec<u8>>, ctx: Ctx, hdr: &Hdr, op: u16, body: &Val, run: &dyn Fn(&mut Exec, &Body) -> Result<(), Res>) -> (Outcome, Option<BTreeMap<Vec<u8>, Vec<u8>>>) {
    let b = Body(body);
    let empty = |status, notes| Outcome { status, writes: vec![], work: 0, growth: 0, ru: 0, notes, claim_held: 0 };
    let Some(mut base) = base_op_work(op, ctx.rules.version) else { return (empty(Status::Unsupported("an operation without a handler here"), vec![]), None) };
    if let Err((c, d)) = check_op(hdr, op, &b, &ctx.rules) { return (empty(Status::CheckReject(c, d), vec![]), None); }
    if ctx.principal != Z32 {
        if let Some(v) = store.get(&key(0x0109, &[&ctx.principal])) { base += 12 * v.len() as u64; }
    } else if ctx.actor_tag == 0 && ctx.rules.version >= 9 {
        // a bare wallet with its own rules (rule 9+): step 9 reads its AccountPolicy at 12 RU a byte (official `work::policy_read`; the METER trace of block 58,609: 2,928 for a 244-byte record)
        if let Some(v) = store.get(&key(0x0109, &[&crate::exec::rec::addr_word(&ctx.actor)])) { base += 12 * v.len() as u64; }
    }
    let mut ex = Exec::new(store.clone(), ctx, base);
    let r = run(&mut ex, &b);
    let r = match r { Ok(()) if ex.ru() > ex.ctx.max_work => Err(Res::Fail(0x1009, 0)), x => x };
    let mk = |status, ex: &Exec, keep| Outcome { status, writes: if keep { ex.writes.clone() } else { vec![] }, work: ex.work, growth: ex.growth, ru: ex.work + 50 * ex.growth, notes: ex.notes.clone(), claim_held: ex.claim_held };
    match r {
        Ok(()) => { let o = mk(Status::Ok, &ex, true); (o, Some(ex.st)) }
        Err(e) => {
            let s = match e { Res::Fail(c, d) => Status::Fail(c, d), Res::Internal(m) => Status::Internal(m), Res::Unsupported(m) => Status::Unsupported(m), Res::State(m) => Status::State(m), Res::Gap(m) => Status::Gap(m) };
            (mk(s, &ex, false), None)
        }
    }
}
