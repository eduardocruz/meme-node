//! `Op::check` per executable op (spec OPS-WIRE section 5, OPS-HANDLERS-2xx-3xx 6.1; port of `tools/op_wire.py::check_op`).
//! Detail word = (field index << 16) | item index, both 1-based. [BIN], never observed on chain except 0x901 (accepted path verified).
use super::policy::{policy_check, policy_of};
use super::rec::*;
use super::{Body, Rules};
use crate::hash::B32;

pub const FIELD: u16 = 0x10d;
pub const BOUND: u16 = 0x109;
pub const ENUM: u16 = 0x10a;
pub const TEXT: u16 = 0x10b;
pub const CID: u16 = 0x111;
pub type Chk = Result<(), (u16, u32)>;

/// Header fields `Op::check` looks at.
#[derive(Clone, Debug)]
pub struct Hdr {
    pub principal: B32,
    pub key_id: B32,
    pub auth_ref: Option<B32>,
    pub not_before: u64,
}
fn d(f: u32, i: u32) -> u32 { (f << 16) | i }
fn e<T>(code: u16, f: u32, i: u32) -> Result<T, (u16, u32)> { Err((code, d(f, i))) }
fn nz(b: &[u8]) -> bool { b.iter().any(|x| *x != 0) }

pub fn is_handle(s: &str) -> bool {
    (3..=15).contains(&s.len()) && s.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
}
/// CIDv1: 36 bytes with byte1 < 0x80, or 37 bytes with byte1 >= 0x80 and byte2 in 1..127, then `12 20` and 32 digest bytes.
pub fn is_cid(b: &[u8]) -> bool {
    if !(b.len() == 36 || b.len() == 37) || b[0] != 1 || b[b.len() - 34..b.len() - 32] != [0x12, 0x20] { return false; }
    if b.len() == 36 { b[1] < 0x80 } else { b[1] >= 0x80 && b[2] > 0 && b[2] < 0x80 }
}
/// `text::is_category_name` 0x10331ca70: 1..100 BYTES, byte-wise ASCII (any byte >= 0x80 fails); first byte alphanumeric,
/// rest alphanumeric or one of `&'.-_ ,!?()`, last byte not a space (TX-PAYLOAD 0x701).
pub fn is_category_name(s: &str) -> bool {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > 100 || !b[0].is_ascii_alphanumeric() || b[b.len() - 1] == b' ' { return false; }
    b.iter().all(|x| x.is_ascii_alphanumeric() || b"&'.-_ ,!?()".contains(x))
}
pub use super::ids::category_id;

pub const GRANT_SCOPE_KINDS: [u16; 11] = [0x101, 0x102, 0x301, 0x401, 0x501, 0x601, 0x603, 0x60a, 0x680, 0x902, 0xa01];
const GRANT_NOT_OPS: [u16; 4] = [0x101, 0x104, 0x201, 0x301];

fn use_case_ok(u: u128) -> bool { (1..=17).contains(&u) || u == 999 || u == 1000 }

pub fn check_op(h: &Hdr, op: u16, b: &Body, r: &Rules) -> Chk {
    match op {
        0x901 => check_transfer(b, r),
        0x101 => {
            let leg = b.opt("legacyId").is_some();
            if leg && !r.legacy_id_ok { return e(FIELD, 1, 0); }
            let hd = b.s("handle");
            if !hd.is_empty() && !is_handle(&hd) { return e(TEXT, 2, 0); }
            if !hd.is_empty() && leg { return e(FIELD, 2, 0); }
            let c = b.bytes("profileDocCid");
            if !c.is_empty() && !is_cid(&c) { return e(CID, 3, 0); }
            Ok(())
        }
        0x102 => {
            let c = b.bytes("docCid");
            if c.is_empty() { return if b.u("expectedVersion") != 0 { Ok(()) } else { e(FIELD, 2, 0) }; }
            if is_cid(&c) { Ok(()) } else { e(CID, 2, 0) }
        }
        0x103 => {
            let (hd, cur) = (b.s("handle"), b.s("expectedCurrent"));
            if !is_handle(&hd) { return e(TEXT, 1, 0); }
            if !cur.is_empty() {
                if !is_handle(&cur) { return e(TEXT, 2, 0); }
                if cur == hd { return e(FIELD, 2, 0); }
            }
            Ok(())
        }
        0x201 => {
            if nz(&h.principal) && h.auth_ref.is_some() && b.b32("keyId") != h.key_id { return e(0x20e, 1, 0); }
            if b.u("lane") > 15 { return e(BOUND, 2, 0); }
            Ok(())
        }
        0x303 => {
            if b.b32("grantId") == Z32 { return e(FIELD, 1, 0); }
            if b.u("expectedVersion") == 0 { return e(BOUND, 2, 0); }
            if b.opt("p2pSeqCutoff").is_some() && !r.cutoff_ops.contains(&0x5f0) { return e(FIELD, 3, 0); }
            Ok(())
        }
        0x105 if super::policy::is_v2(b) => Ok(()), // [INF] the v2 Policy::check (classes 4 and 5, daily limit, delay) is not decoded: a v2 body is accepted unchecked
        0x105 | 0x106 | 0x10a => if policy_check(&policy_of(b), r) == 0x18 { Ok(()) } else { Err((FIELD, 0)) },
        0x10b => {
            let kd = b.u("kind");
            if !(1..=3).contains(&kd) { return e(FIELD, 1, 0); }
            if (b.b32("proposalId") != Z32) == (kd == 3) { Ok(()) } else { e(FIELD, 1, 0) }
        }
        0x108 => {
            if b.b32("account") == Z32 { return e(FIELD, 1, 0); }
            if b.u("opType") != 0x901 { return e(FIELD, 3, 0); }
            let a = Body(b.f("action"));
            if check_transfer(&a, r).is_err() { return e(FIELD, 4, 0); }
            Ok(())
        }
        0x109 => {
            if b.b32("proposalId") == Z32 { return e(FIELD, 1, 0); }
            let ap = b.arr("approvals");
            if ap.is_empty() { return e(FIELD, 2, 0); }
            for (i, a) in ap.iter().enumerate() {
                if a.as_bytes().len() != 65 { return e(FIELD, 2, i as u32 + 1); }
            }
            Ok(())
        }
        0x10c => {
            if b.b32("proposalId") == Z32 { return e(FIELD, 1, 0); }
            if b.arr("repReads").len() <= r.max_rep_reads { Ok(()) } else { e(FIELD, 2, 0) }
        }
        0x902 => {
            let rs = b.arr("recipients");
            for (i, x) in rs.iter().enumerate() { if !matches!(x.u("kind"), 1 | 2) { return e(FIELD, 2, i as u32 + 1); } }
            for (i, x) in rs.iter().enumerate() { if x.u("kind") == 2 && word_addr(&x.b32("id")).is_none() { return e(FIELD, 2, i as u32 + 1); } }
            for (i, x) in rs.iter().enumerate() { if x.b32("id") == Z32 || x.u("bps") == 0 { return e(FIELD, 2, i as u32 + 1); } }
            // count / sum failures are list-level: item index 0 (detail 0x20000)
            let sum: u128 = rs.iter().map(|x| x.u("bps")).sum();
            if rs.len() > r.max_payout_recipients || (!rs.is_empty() && sum != 10000) { return e(FIELD, 2, 0); }
            Ok(())
        }
        0x903 => {
            let ids = b.arr("pendingIds");
            if ids.is_empty() || ids[0].as_b32() == Z32 { e(FIELD, 1, 1) } else { Ok(()) }
        }
        0x904 => if matches!(b.u("mode"), 1 | 2) { Ok(()) } else { e(ENUM, 1, 0) },
        0x905 | 0x10d | 0x10e => Ok(()),
        // rule-10 profile statements: no stateless check is modelled (the wire layout only; `rule10_ops.check_guess` is a guess)
        0x131 | 0x132 => Ok(()),
        0x113 => if nz(&b.b32("from")) { Ok(()) } else { e(FIELD, 1, 0) },
        0x114 => if nz(&b.b32("into")) { Ok(()) } else { e(FIELD, 1, 0) },
        0x10f | 0x110 => if nz(&b.addr("wallet")) { Ok(()) } else { e(FIELD, 1, 0) },
        // rule-7 ops with no stateless check modelled (V65..V69: `wave_ops::check_*` field limits only reject, and a rejected tx never reaches a block)
        0x401..=0x404 | 0x501..=0x504 | 0x607..=0x60a => Ok(()),
        // 0x604 / 0x605 / 0x606 (EXECUTOR-0604-0605-0606 1.1 [BIN `check_op`]): the zero ids and the version / amount / scope bounds. The `contentCid` CID test (0x111 d 0x40000) is not re-run here: only
        // its length bound is (a tx the chain admitted passed the full test).
        0x604 => {
            if b.b32("decisionId") == Z32 { return e(FIELD, 1, 0); }
            if b.u("expectedConfigVersion") == 0 { return e(BOUND, 2, 0); }
            if b.b32("manifestHash") == Z32 { return e(FIELD, 3, 0); }
            if b.bytes("contentCid").len() <= 64 { Ok(()) } else { e(BOUND, 4, 0) }
        }
        0x605 => {
            if b.b32("entryId") == Z32 { return e(FIELD, 1, 0); }
            if b.u("expectedVersion") == 0 { return e(BOUND, 2, 0); }
            Ok(())
        }
        0x606 => {
            if b.b32("decisionId") == Z32 { return e(FIELD, 1, 0); }
            if b.u("expectedConfigVersion") == 0 { return e(BOUND, 2, 0); }
            if b.b32("entryId") == Z32 { return e(FIELD, 3, 0); }
            if b.i("amount").unsigned_abs() > u128::from(r.max_rating) { return e(BOUND, 4, 0); }
            if !matches!(b.u("budgetScope"), 1 | 2) { return e(ENUM, 6, 0); }
            Ok(())
        }
        0x701 => check_rating(h, b, r),
        0x120 | 0x121 => check_delegation(h, op, b, r),
        0x124 => check_renounce(h, b),
        // rule 10 identity extras (official `identity_extras::{check_handle_release, check_identity_exit, check_manager_set, check_manager_revoke}`)
        0x130 => if is_handle(&b.s("expectedCurrent")) { Ok(()) } else { e(TEXT, 1, 0) },
        0x112 => if nz(&b.b32("from")) { Ok(()) } else { e(FIELD, 1, 0) },
        0x122 => { check_holder(b)?; check_record_fields(b, 3, (2..17).contains(&b.u("useCase"))) }
        0x123 => { check_holder(b)?; check_record_fields(b, 3, (1..997).contains(&b.u("useCase"))) }
        0x301 => check_grant(h, b, r),
        _ => super::later::check(h, op, b, r),
    }
}

fn check_transfer(b: &Body, r: &Rules) -> Chk {
    if b.b32("assetId") != r.asset { return e(FIELD, 1, 0); }
    let a = b.u("amount");
    if !(1..=r.max_transfer).contains(&a) { return e(BOUND, 2, 0); }
    let rk = b.u("recipientKind") as u8;
    if !r.recipient_kinds.contains(&rk) { return e(ENUM, 3, 0); }
    let rc = b.b32("recipient");
    if rk == 1 && rc == Z32 { return e(FIELD, 4, 0); }
    if rk == 2 && (rc == Z32 || word_addr(&rc).is_none()) { return e(FIELD, 4, 0); }
    if rk != 1 && rk != 2 { return e(ENUM, 3, 0); }
    if b.opt("memo").is_some() && !r.memo_allowed { return e(FIELD, 5, 0); }
    Ok(())
}

fn check_rating(h: &Hdr, b: &Body, r: &Rules) -> Chk {
    let (m, tk) = (b.u("matter"), b.u("targetKind"));
    if m != 1 && m != 2 { return e(ENUM, 1, 0); }
    // V55.4: targetKind 2 (wave) needs matter 1 and `Rules::waves()`
    if tk != 1 && tk != 2 { return e(ENUM, 2, 0); }
    if tk == 2 && (m != 1 || !r.waves) { return e(FIELD, 2, 0); }
    let t = b.b32("target");
    if t == Z32 || (tk == 1 && t == h.principal) { return e(FIELD, 3, 0); }
    let (cat, name) = (b.b32("category"), b.s("categoryName"));
    // real 48305 (targetKind 2, matter 1, category + name `quality`) is accepted: a wave target follows the matter-1 category rules (V55.4's "wave targets: category zero" is wrong)
    if m == 1 {
        if cat == Z32 || cat == [0xff; 32] { return e(FIELD, 4, 0); }
        if !name.is_empty() {
            if !is_category_name(&name) { return e(TEXT, 5, 0); }
            if category_id(&name) != cat { return e(FIELD, 5, 0); }
        }
    } else if cat != Z32 || !name.is_empty() {
        return e(FIELD, if cat != Z32 { 4 } else { 5 }, 0);
    }
    if b.i("value").unsigned_abs() <= r.max_rating as u128 { Ok(()) } else { e(BOUND, 6, 0) }
}

/// 0x124 DELEGATION_RENOUNCE `Op::check` (official `identity_extras::check_renounce`, v0.31.18): the holder's fields (scope 1 or 2, a non-zero holder, an address word for scope 2),
/// the collection (field 3), the delegate = the signing wallet (field 4), then `check_record_fields` with `useCase::revocable` (1..=998, field 5), `allTokens` (field 6), `tokenId` (field 7).
/// Unlike the revoker, the renouncer need not be the holder: no tie of `holder` to the principal or the key.
fn check_renounce(h: &Hdr, b: &Body) -> Chk {
    check_holder(b)?;
    if !nz(&b.addr("collection")) { return e(FIELD, 3, 0); }
    if h.key_id[..12] != [0u8; 12] || h.key_id[12..] != b.addr("delegate")[..] { return e(FIELD, 4, 0); }
    check_record_fields(b, 3, (1..=998).contains(&b.u("useCase")))
}

/// The holder's two fields, the first two of each delegation body of rule 10's identity extras (official `identity_extras::check_holder`): `scope` 1 or 2 (0x10a, field 1); `holder` non-zero, and an address word with scope 2 (0x10d, field 2).
fn check_holder(b: &Body) -> Chk {
    let scope = b.u("scope");
    if scope != 1 && scope != 2 { return e(ENUM, 1, 0); }
    let holder = b.b32("holder");
    if holder == Z32 || (scope == 2 && holder[..12] != [0u8; 12]) { return e(FIELD, 2, 0); }
    Ok(())
}
/// `ops::check_record_fields(first = 3, ..)`: collection and delegate non-zero (0x10d, fields 3 and 4), the use case one the op takes (0x10a, field 5), `allTokens` 0 or 1 (0x10a, field 6), `tokenId` zero when `allTokens` is 1 (0x10d, field 7).
fn check_record_fields(b: &Body, first: u32, use_case_ok: bool) -> Chk {
    if !nz(&b.addr("collection")) { return e(FIELD, first, 0); }
    if !nz(&b.addr("delegate")) { return e(FIELD, first + 1, 0); }
    if !use_case_ok { return e(ENUM, first + 2, 0); }
    if b.u("allTokens") > 1 { return e(ENUM, first + 3, 0); }
    if b.u("allTokens") == 1 && nz(&b.b32("tokenId")) { return e(FIELD, first + 4, 0); }
    Ok(())
}

/// From rule 10 the use cases are the official ones (chain-tx `ops.rs` `use_case::settable` 1..=17, 997, 998; `revocable` 1..=998); below it the spec model's (999 and 1000 are in it).
fn deleg_use_case_ok(u: u128, set: bool, r: &Rules) -> bool {
    if r.version < 10 { return use_case_ok(u); }
    if set { (1..=17).contains(&u) || u == 997 || u == 998 } else { (1..=998).contains(&u) }
}

fn check_delegation(h: &Hdr, op: u16, b: &Body, r: &Rules) -> Chk {
    if op == 0x120 {
        if !nz(&b.addr("collection")) { return e(FIELD, 1, 0); }
        if !deleg_use_case_ok(b.u("useCase"), true, r) { return if !nz(&b.addr("delegate")) { e(FIELD, 2, 0) } else { e(ENUM, 3, 0) }; }
        if !nz(&b.addr("delegate")) { return e(FIELD, 2, 0); }
        if b.u("allTokens") > 1 { return e(ENUM, 4, 0); }
        if b.u("allTokens") == 1 && nz(&b.b32("tokenId")) { return e(FIELD, 5, 0); }
        return Ok(());
    }
    let scope = b.u("scope");
    if scope != 1 && scope != 2 { return e(ENUM, 1, 0); }
    let holder = b.b32("holder");
    if r.version >= 10 {
        // official `chain-tx/src/ops.rs::check_delegation_revoke` (v0.31.18, Apache-2.0): principal zero signs only its own wallet's record (scope 2, holder = the key id, field 1);
        // a principal p may name any wallet word under scope 2 (whether it is p's wallet is the handler's 0x2121); a use case outside 1..=998 is BAD_ENUM on field 5
        if !nz(&h.principal) && (scope != 2 || holder != h.key_id) { return e(FIELD, 1, 0); }
        if holder == Z32 || (nz(&h.principal) && scope == 1 && holder != h.principal) { return e(FIELD, 2, 0); }
        if !nz(&b.addr("collection")) { return e(FIELD, 3, 0); }
        if !nz(&b.addr("delegate")) { return e(FIELD, 4, 0); }
        if !deleg_use_case_ok(b.u("useCase"), false, r) { return e(ENUM, 5, 0); }
        if b.u("allTokens") > 1 { return e(ENUM, 6, 0); }
        if b.u("allTokens") == 1 && nz(&b.b32("tokenId")) { return e(FIELD, 7, 0); }
        return Ok(());
    }
    if holder == Z32 { return e(FIELD, 2, 0); }
    if scope == 1 && (!nz(&h.principal) || holder != h.principal) { return e(FIELD, 2, 0); }
    if scope == 2 && (nz(&h.principal) || holder != h.key_id) { return e(FIELD, 2, 0); }
    if !nz(&b.addr("collection")) { return e(FIELD, 3, 0); }
    if !nz(&b.addr("delegate")) { return e(FIELD, 4, 0); }
    if !deleg_use_case_ok(b.u("useCase"), false, r) { return e(FIELD, 5, 0); }
    if b.u("allTokens") > 1 { return e(ENUM, 6, 0); }
    if b.u("allTokens") == 1 && nz(&b.b32("tokenId")) { return e(FIELD, 7, 0); }
    Ok(())
}

/// 0x301 `Op::check` (arm discriminant 5; `tools/op_wire.py::check_grant`). `is_enrollable_ed25519_key` is `ed25519_check::enrollable`.
/// Not modelled: `ids::key_id(2, pk) == grantee` (the spec model does not apply it either: formula not pinned).
fn check_grant(h: &Hdr, b: &Body, r: &Rules) -> Chk {
    let gk = b.u("granteeKind") as u8;
    let key = gk == 1;
    if !matches!(gk, 1 | 2) || !r.grant_kinds.contains(&gk) {
        let both = r.grant_kinds.contains(&1) && r.grant_kinds.contains(&2);
        return e(if !matches!(gk, 1 | 2) && both { ENUM } else { FIELD }, 1, 0);
    }
    let grantee = b.b32("grantee");
    if grantee == Z32 { return e(FIELD, 2, 0); }
    let kt = b.u("granteeKeyType") as u8;
    let pk = b.bytes("granteePublicKey");
    if key {
        if !matches!(kt, 1 | 2) { return e(ENUM, 3, 0); }
        if !r.grant_key_types.contains(&kt) { return e(FIELD, 3, 0); }
        if kt == 1 {
            if !pk.is_empty() { return e(FIELD, 4, 0); }
            if word_addr(&grantee).is_none() { return e(FIELD, 2, 0); }
        } else if pk.len() != 32 || !crate::ed25519_check::enrollable(&pk) { return e(FIELD, 4, 0); }
    } else {
        if grantee == h.principal { return e(FIELD, 2, 0); }
        if kt != 0 { return e(FIELD, 3, 0); }
        if !pk.is_empty() { return e(FIELD, 4, 0); }
    }
    let ops: Vec<u16> = b.arr("ops").iter().map(|x| x.as_u() as u16).collect();
    if ops.is_empty() { return e(BOUND, 5, 0); }
    for (i, o) in ops.iter().enumerate() {
        let registered = super::run::is_registered_op(*o) || (r.version >= 7 && super::rules::RULE7_OPS.contains(o));
        let flagged = r.op_flags.iter().any(|(x, f)| x == o && *f != 0);
        if !(*o == 0x5f0 && key) && (GRANT_NOT_OPS.contains(o) || !registered || flagged) { return e(FIELD, 5, i as u32 + 1); }
        if !r.grant_ops.contains(o) { return e(FIELD, 5, i as u32 + 1); }
    }
    let budgets = b.arr("budgets");
    if ops.contains(&0x901) && !budgets.iter().any(|x| x.u("kind") == 3) { return e(FIELD, 5, 0); }
    let fl = b.u("flags") as u16;
    if fl & !r.grant_flags_mask != 0 || (!key && fl & 1 != 0) { return e(FIELD, 6, 0); }
    let scopes = b.arr("scopes");
    if !scopes.is_empty() && !r.scopes_allowed { return e(FIELD, 7, 0); }
    for (i, s) in scopes.iter().enumerate() {
        if !GRANT_SCOPE_KINDS.contains(&(s.u("objectKind") as u16)) || s.b32("objectId") == Z32 { return e(FIELD, 7, i as u32 + 1); }
    }
    for (i, bu) in budgets.iter().enumerate() {
        let n = i as u32 + 1;
        let kd = bu.u("kind") as u8;
        let ok_kind = r.budget_kinds.contains(&kd);
        let a = bu.b32("assetId");
        let nat = a == r.asset;
        if kd == 0 || kd > 5 || (kd == 5 && !ok_kind) { return e(ENUM, 8, n); }
        if !ok_kind { return e(FIELD, 8, n); }
        match kd {
            1 | 2 => if a != Z32 { return e(FIELD, 8, n); },
            3 => if !nat { return e(FIELD, 8, n); },
            _ => if !(nat || (a == Z32 && r.zero_asset_ok)) { return e(FIELD, 8, n); },
        }
        if bu.u("limit") == 0 { return e(FIELD, 8, n); }
        if budgets[..i].iter().any(|o| o.u("kind") == kd as u128 && o.b32("assetId") == a) { return e(FIELD, 8, n); }
    }
    if key && r.key_single_budget && budgets.iter().filter(|x| x.u("kind") == 4 && x.b32("assetId") == r.asset).count() != 1 { return e(FIELD, 8, 0); }
    if key && r.key_rating_budget && ops.contains(&0x701) && !budgets.iter().any(|x| matches!(x.u("kind"), 1 | 2)) { return e(FIELD, 8, 0); }
    let (nb, ex) = (b.u("notBefore") as u64, b.u("expiresAt") as u64);
    if ex <= nb { return e(FIELD, 10, 0); }
    if key {
        let s0 = if nb != 0 { nb } else { h.not_before };
        if ex <= s0 || ex - s0 > r.max_session_ttl_ms { return e(FIELD, 10, 0); }
    }
    match b.u("acceptMode") as u8 {
        1 => if r.accept_modes.contains(&1) { Ok(()) } else { e(FIELD, 11, 0) },
        2 => {
            if !r.accept_modes.contains(&2) || key { return e(FIELD, 11, 0); }
            if r.accept_ops.contains(&(0x302, 1)) { Ok(()) } else { e(FIELD, 11, 0) }
        }
        _ => e(if r.accept_modes.contains(&1) || r.accept_modes.contains(&2) { ENUM } else { FIELD }, 11, 0),
    }
}
