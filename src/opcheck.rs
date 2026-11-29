//! Signature-list admission and the stateless op validity check (spec OPS-WIRE.md; reference `tools/op_wire.py`
//! `check_signature_list` = `chain_tx` 0x10333fd20 and `check_op` = `chain_tx::ops::Op::check` 0x103304d40).
//!
//! `check_op` returns `None` when the op is valid, else `(code, detail)` with `detail = (1-based field index << 16) |
//! (1-based list item index)`. The rules subset is the one the conformance vectors use (`Rules`); ops without a model
//! in the spec report `("no model", 0)` as code 0xffff so a caller can tell them from a verdict.
use crate::hash::*;
use crate::opschema::{schema, Val};
use crate::tx::{Envelope, Signature};

pub const FIELD: u32 = 0x10d;
pub const BOUND: u32 = 0x109;
pub const ENUM: u32 = 0x10a;
pub const TEXT: u32 = 0x10b;
pub const CID: u32 = 0x111;
/// Code returned for an op the spec has no `Op::check` model for.
pub const NO_MODEL: u32 = 0xffff;

/// Subset of `Rules` read by `Op::check`.
#[derive(Clone)]
pub struct Rules {
    pub asset_id: B32,
    pub max_transfer: u128,
    pub recipient_kinds: Vec<u64>,
    pub memo_allowed: bool,
    pub legacy_id: bool,
    pub max_policy_members: usize,
    pub max_proposal_reads: usize,
    pub max_rating: i128,
    pub max_recipients: usize,
    pub grant_kinds: Vec<u64>,
    pub grant_key_types: Vec<u64>,
    pub grant_ops: Vec<u64>,
    pub scopes_allowed: bool,
    pub grant_flags_mask: u64,
    pub max_grant_ttl: u128,
    pub cutoff_ops: Vec<u64>,
    pub budget_kinds: Vec<u64>,
    pub zero_asset_ok: bool,
    pub key_single_budget: bool,
    pub key_rating_budget: bool,
    pub accept_modes: Vec<u64>,
    pub accept_ops: Vec<(u64, u64)>,
}

impl Default for Rules {
    fn default() -> Self {
        Rules {
            asset_id: [0; 32],
            max_transfer: 10u128.pow(30),
            recipient_kinds: vec![1, 2],
            memo_allowed: false,
            legacy_id: false,
            max_policy_members: 16,
            max_proposal_reads: 256,
            max_rating: 100,
            max_recipients: 64,
            grant_kinds: vec![1, 2],
            grant_key_types: vec![1, 2],
            grant_ops: vec![],
            scopes_allowed: true,
            grant_flags_mask: 0xffff,
            max_grant_ttl: 1 << 40,
            cutoff_ops: vec![],
            budget_kinds: vec![1, 2, 3, 4],
            zero_asset_ok: false,
            key_single_budget: false,
            key_rating_budget: false,
            accept_modes: vec![1, 2],
            accept_ops: vec![(0x302, 1)],
        }
    }
}

// ------------------------------------------------------------------ signature list
fn sig_len(kt: u8) -> usize {
    match kt {
        1 => 65,
        2 => 64,
        _ => 0,
    }
}

/// `check_signature_list` (0x10f SIGNATURE_LIST): `None` when admitted, else a description of the failing rung
/// (`label`, detail word). `max_extra` = `Rules+0x208`.
pub fn check_signature_list(env: &Envelope, op: u16, sigs: &[Signature], max_extra: usize) -> Option<(&'static str, u64)> {
    let bad = |i: u64| (2u64 << 24) | i;
    let r = 1 + usize::from(env.fee_mode == 2);
    let n = sigs.len();
    if n == 0 {
        return Some(("empty", bad(0)));
    }
    if n < r {
        return Some(("short", 0x2_0000_0001));
    }
    let s0 = &sigs[0];
    if s0.role != 0 || s0.key_type != env.key_type || !s0.proof.is_empty() || s0.sig.len() != sig_len(env.key_type) {
        return Some(("entry0", 0x1_0000_0001));
    }
    if op == 0x10f {
        if n == 1 {
            return Some(("join needs consent", 1));
        }
        let e = &sigs[1];
        if e.role != 4 || e.key_type != 1 || !e.proof.is_empty() || e.sig.len() != 65 {
            return Some(("join entry1", 0x2_0000_0001));
        }
        if n > 2 {
            return Some(("join extra", 0x3_0000_0001));
        }
        return None;
    }
    let extra_ok = env.key_type != 2 && env.auth_ref.is_none() && env.principal.iter().any(|b| *b != 0) && (op == 0x10d || op == 0x10e);
    if n != r && !extra_ok {
        return Some(("count", bad(r as u64)));
    }
    if n - r > max_extra {
        return Some(("too many co-signers", bad(r as u64)));
    }
    for (i, e) in sigs.iter().enumerate().skip(1) {
        let ok = if i < r {
            e.role == 1 && (e.key_type == 1 || e.key_type == 2) && e.proof.is_empty() && e.sig.len() == sig_len(e.key_type)
        } else {
            e.role == 2 && e.key_type == 1 && e.proof.is_empty() && e.sig.len() == 65
        };
        if !ok {
            return Some(("entry", bad(i as u64 + 1)));
        }
    }
    None
}

// ------------------------------------------------------------------ body accessors
type R = Option<(u32, u32)>;
fn d(f: u32, i: u32) -> u32 {
    (f << 16) | i
}
fn f<'a>(b: &'a Val, name: &str) -> &'a Val {
    match b {
        Val::Struct(v) => v.iter().find(|(k, _)| k == name).map(|(_, v)| v).unwrap_or_else(|| panic!("no field {name}")),
        _ => panic!("body is not a struct"),
    }
}
fn un(v: &Val) -> u128 {
    match v {
        Val::Uint(x) => *x,
        _ => panic!("not a uint"),
    }
}
fn int(v: &Val) -> i128 {
    match v {
        Val::Int(x) => *x,
        _ => panic!("not an int"),
    }
}
fn by(v: &Val) -> &[u8] {
    match v {
        Val::BytesN(b) | Val::Bytes(b) => b,
        Val::Addr(a) => a,
        _ => panic!("not bytes"),
    }
}
fn arr(v: &Val) -> &[Val] {
    match v {
        Val::Arr(a) => a,
        _ => panic!("not a list"),
    }
}
fn opt(v: &Val) -> Option<&Val> {
    match v {
        Val::Opt(o) => o.as_deref(),
        _ => panic!("not an opt"),
    }
}
fn txt(v: &Val) -> &str {
    match v {
        Val::Str(s) => s,
        _ => panic!("not a string"),
    }
}
fn is_z(b: &[u8]) -> bool {
    b.iter().all(|x| *x == 0)
}
fn word_address(w: &[u8]) -> bool {
    is_z(&w[..12])
}
fn z32() -> [u8; 32] {
    [0; 32]
}

pub fn is_handle(s: &str) -> bool {
    (3..=15).contains(&s.len()) && s.chars().all(|c| c.is_lowercase() || c.is_ascii_digit() || c == '_')
}
/// CIDv1 (dag-pb / sha2-256 multihash prefix `1220`), 36 or 37 bytes.
pub fn is_cid(b: &[u8]) -> bool {
    if !(b.len() == 36 || b.len() == 37) || b[0] != 1 || b[b.len() - 34..b.len() - 32] != [0x12, 0x20] {
        return false;
    }
    if b.len() == 36 {
        b[1] < 0x80
    } else {
        b[1] >= 0x80 && 0 < b[2] && b[2] < 0x80
    }
}
fn is_category_name(s: &str) -> bool {
    let n = s.chars().count();
    if !(1..=100).contains(&n) || !s.chars().next().is_some_and(|c| c.is_alphanumeric()) || s.ends_with(' ') {
        return false;
    }
    s.chars().all(|c| c.is_alphanumeric() || "&'.-_ ,!?()".contains(c))
}
/// `ids::category_id` 0x103330a90 (OPS-HANDLERS-DERIVED 1).
fn category_id(name: &str) -> B32 {
    crate::exec::ids::category_id(name)
}

/// `Policy::check` subset: 0x18 on success else the internal error number (all map to 0x10d).
fn policy_check(b: &Val, r: &Rules) -> u32 {
    if un(f(b, "version")) != 1 {
        return 0;
    }
    let m = arr(f(b, "members"));
    if !(1..=r.max_policy_members).contains(&m.len()) {
        return 1;
    }
    if m.iter().any(|x| un(f(x, "kind")) != 1 || !is_z(&by(f(x, "id"))[..12])) {
        return 2;
    }
    if m.iter().any(|x| is_z(by(f(x, "id")))) {
        return 3;
    }
    let mut ids: Vec<&[u8]> = m.iter().map(|x| by(f(x, "id"))).collect();
    ids.sort();
    ids.dedup();
    if ids.len() != m.len() {
        return 4;
    }
    0x18
}

/// `Op::check` (0x103304d40): `None` = valid, else `(code, detail)`.
pub fn check_op(env: &Envelope, op: u16, b: &Val, r: &Rules) -> R {
    let z = z32();
    let principal = &env.principal;
    match op {
        0x901 => {
            if by(f(b, "assetId")) != r.asset_id {
                return Some((FIELD, d(1, 0)));
            }
            let a = un(f(b, "amount"));
            if !(1..=r.max_transfer).contains(&a) {
                return Some((BOUND, d(2, 0)));
            }
            let rk = un(f(b, "recipientKind")) as u64;
            if !r.recipient_kinds.contains(&rk) {
                return Some((ENUM, d(3, 0)));
            }
            let rc = by(f(b, "recipient"));
            if rk == 1 && rc == z {
                return Some((FIELD, d(4, 0)));
            }
            if rk == 2 && (rc == z || !word_address(rc)) {
                return Some((FIELD, d(4, 0)));
            }
            if rk != 1 && rk != 2 {
                return Some((ENUM, d(3, 0)));
            }
            if opt(f(b, "memo")).is_some() && !r.memo_allowed {
                return Some((FIELD, d(5, 0)));
            }
            None
        }
        0x101 => {
            let leg = opt(f(b, "legacyId"));
            if leg.is_some() && !r.legacy_id {
                return Some((FIELD, d(1, 0)));
            }
            let h = txt(f(b, "handle"));
            if !h.is_empty() && !is_handle(h) {
                return Some((TEXT, d(2, 0)));
            }
            if !h.is_empty() && leg.is_some() {
                return Some((FIELD, d(2, 0)));
            }
            let c = by(f(b, "profileDocCid"));
            if !c.is_empty() && !is_cid(c) {
                return Some((CID, d(3, 0)));
            }
            None
        }
        0x102 => {
            let c = by(f(b, "docCid"));
            if c.is_empty() {
                return if un(f(b, "expectedVersion")) != 0 { None } else { Some((FIELD, d(2, 0))) };
            }
            if is_cid(c) { None } else { Some((CID, d(2, 0))) }
        }
        0x103 => {
            let (h, e) = (txt(f(b, "handle")), txt(f(b, "expectedCurrent")));
            if !is_handle(h) {
                return Some((TEXT, d(1, 0)));
            }
            if !e.is_empty() {
                if !is_handle(e) {
                    return Some((TEXT, d(2, 0)));
                }
                if e == h {
                    return Some((FIELD, d(2, 0)));
                }
            }
            None
        }
        0x201 => {
            if !is_z(principal) && by(f(b, "keyId")) != env.key_id && env.auth_ref.is_some() {
                return Some((0x20e, d(1, 0)));
            }
            if un(f(b, "lane")) > 15 {
                return Some((BOUND, d(2, 0)));
            }
            None
        }
        0x303 => {
            if by(f(b, "grantId")) == z {
                return Some((FIELD, d(1, 0)));
            }
            if un(f(b, "expectedVersion")) == 0 {
                return Some((BOUND, d(2, 0)));
            }
            if opt(f(b, "p2pSeqCutoff")).is_some() && !r.cutoff_ops.contains(&0x5f0) {
                return Some((FIELD, d(3, 0)));
            }
            None
        }
        0x105 | 0x106 | 0x10a => {
            if policy_check(b, r) == 0x18 { None } else { Some((FIELD, 0)) }
        }
        0x10b => {
            let kd = un(f(b, "kind"));
            if !(1..=3).contains(&kd) {
                return Some((FIELD, d(1, 0)));
            }
            if (by(f(b, "proposalId")) != z) == (kd == 3) { None } else { Some((FIELD, d(1, 0))) }
        }
        0x108 => {
            if by(f(b, "account")) == z {
                return Some((FIELD, d(1, 0)));
            }
            if un(f(b, "opType")) != 0x901 {
                return Some((FIELD, d(3, 0)));
            }
            if check_op(env, 0x901, f(b, "action"), r).is_some() { Some((FIELD, d(4, 0))) } else { None }
        }
        0x109 => {
            if by(f(b, "proposalId")) == z {
                return Some((FIELD, d(1, 0)));
            }
            let a = arr(f(b, "approvals"));
            if a.is_empty() {
                return Some((FIELD, d(2, 0)));
            }
            for (i, x) in a.iter().enumerate() {
                if by(x).len() != 65 {
                    return Some((FIELD, d(2, i as u32 + 1)));
                }
            }
            None
        }
        0x10c => {
            if by(f(b, "proposalId")) == z {
                return Some((FIELD, d(1, 0)));
            }
            if arr(f(b, "repReads")).len() <= r.max_proposal_reads { None } else { Some((FIELD, d(2, 0))) }
        }
        0x902 => {
            let rs = arr(f(b, "recipients"));
            for (i, x) in rs.iter().enumerate() {
                if !matches!(un(f(x, "kind")), 1 | 2) {
                    return Some((FIELD, d(2, i as u32 + 1)));
                }
            }
            for (i, x) in rs.iter().enumerate() {
                if un(f(x, "kind")) == 2 && !word_address(by(f(x, "id"))) {
                    return Some((FIELD, d(2, i as u32 + 1)));
                }
            }
            for (i, x) in rs.iter().enumerate() {
                if is_z(by(f(x, "id"))) || un(f(x, "bps")) == 0 {
                    return Some((FIELD, d(2, i as u32 + 1)));
                }
            }
            let sum: u128 = rs.iter().map(|x| un(f(x, "bps"))).sum();
            if rs.len() > r.max_recipients || (!rs.is_empty() && sum != 10000) {
                // the count / sum failures are list-level: item index 0 (detail 0x20000), spec PR 69
                return Some((FIELD, d(2, 0)));
            }
            None
        }
        0x903 => {
            let p = arr(f(b, "pendingIds"));
            if p.is_empty() || is_z(by(&p[0])) { Some((FIELD, d(1, 1))) } else { None }
        }
        0x904 => {
            if matches!(un(f(b, "mode")), 1 | 2) { None } else { Some((ENUM, d(1, 0))) }
        }
        0x905 | 0x10d | 0x10e => None,
        0x10f | 0x110 => {
            if !is_z(by(f(b, "wallet"))) { None } else { Some((FIELD, d(1, 0))) }
        }
        0x701 => {
            let (m, tk) = (un(f(b, "matter")), un(f(b, "targetKind")));
            if m != 1 && m != 2 {
                return Some((ENUM, d(1, 0)));
            }
            if tk != 1 {
                return Some((if tk == 2 { FIELD } else { ENUM }, d(2, 0)));
            }
            let target = by(f(b, "target"));
            if target == z || target == principal {
                return Some((FIELD, d(3, 0)));
            }
            let (cat, name) = (by(f(b, "category")), txt(f(b, "categoryName")));
            if m == 1 {
                if cat == z || cat == [0xff; 32] {
                    return Some((FIELD, d(4, 0)));
                }
                if !name.is_empty() {
                    if !is_category_name(name) {
                        return Some((TEXT, d(5, 0)));
                    }
                    if category_id(name) != cat {
                        return Some((FIELD, d(5, 0)));
                    }
                }
            } else if cat != z || !name.is_empty() {
                return Some((FIELD, d(if cat != z { 4 } else { 5 }, 0)));
            }
            if int(f(b, "value")).abs() <= r.max_rating { None } else { Some((BOUND, d(6, 0))) }
        }
        0x120 | 0x121 => check_delegation(env, op, b),
        0x301 => check_grant(env, b, r),
        _ => Some((NO_MODEL, 0)),
    }
}

fn check_delegation(env: &Envelope, op: u16, b: &Val) -> R {
    let z = z32();
    let principal = &env.principal;
    let uc_ok = |u: u128| (1..=17).contains(&u) || u == 999 || u == 1000;
    if op == 0x120 {
        if is_z(by(f(b, "collection"))) {
            return Some((FIELD, d(1, 0)));
        }
        let (uc, del) = (un(f(b, "useCase")), by(f(b, "delegate")));
        if !uc_ok(uc) {
            return Some(if is_z(del) { (FIELD, d(2, 0)) } else { (ENUM, d(3, 0)) });
        }
        if is_z(del) {
            return Some((FIELD, d(2, 0)));
        }
        let at = un(f(b, "allTokens"));
        if at > 1 {
            return Some((ENUM, d(4, 0)));
        }
        if at == 1 && !is_z(by(f(b, "tokenId"))) {
            return Some((FIELD, d(5, 0)));
        }
        return None;
    }
    let (scope, holder) = (un(f(b, "scope")), by(f(b, "holder")));
    if scope != 1 && scope != 2 {
        return Some((ENUM, d(1, 0)));
    }
    if holder == z {
        return Some((FIELD, d(2, 0)));
    }
    if scope == 1 && (is_z(principal) || holder != principal) {
        return Some((FIELD, d(2, 0)));
    }
    if scope == 2 && (!is_z(principal) || holder != env.key_id) {
        return Some((FIELD, d(2, 0)));
    }
    if is_z(by(f(b, "collection"))) {
        return Some((FIELD, d(3, 0)));
    }
    if is_z(by(f(b, "delegate"))) {
        return Some((FIELD, d(4, 0)));
    }
    if !uc_ok(un(f(b, "useCase"))) {
        return Some((FIELD, d(5, 0)));
    }
    let at = un(f(b, "allTokens"));
    if at > 1 {
        return Some((ENUM, d(6, 0)));
    }
    if at == 1 && !is_z(by(f(b, "tokenId"))) {
        return Some((FIELD, d(7, 0)));
    }
    None
}

/// Scope kinds a grant may name (11 u16 at 0x1045421e0 [BIN]).
const GRANT_SCOPE_KINDS: [u128; 11] = [0x101, 0x102, 0x301, 0x401, 0x501, 0x601, 0x603, 0x60a, 0x680, 0x902, 0xa01];
const GRANT_NOT_OPS: [u64; 4] = [0x101, 0x104, 0x201, 0x301];

/// `Op::check` for 0x301 CAPABILITY_GRANT (arm of discriminant 5 at 0x1033052f0 and its tails) [BIN].
fn check_grant(env: &Envelope, b: &Val, r: &Rules) -> R {
    let z = z32();
    let principal = &env.principal;
    let gk = un(f(b, "granteeKind")) as u64;
    let key = gk == 1;
    if !matches!(gk, 1 | 2) || !r.grant_kinds.contains(&gk) {
        let both = r.grant_kinds.contains(&1) && r.grant_kinds.contains(&2);
        return Some((if !matches!(gk, 1 | 2) && both { ENUM } else { FIELD }, d(1, 0)));
    }
    let grantee = by(f(b, "grantee"));
    if grantee == z {
        return Some((FIELD, d(2, 0)));
    }
    let pkv = by(f(b, "granteePublicKey"));
    let kt = un(f(b, "granteeKeyType")) as u64;
    if key {
        if !matches!(kt, 1 | 2) {
            return Some((ENUM, d(3, 0)));
        }
        if !r.grant_key_types.contains(&kt) {
            return Some((FIELD, d(3, 0)));
        }
        if kt == 1 {
            if !pkv.is_empty() {
                return Some((FIELD, d(4, 0)));
            }
            if !word_address(grantee) {
                return Some((FIELD, d(2, 0)));
            }
        } else if pkv.len() != 32 || !crate::ed25519_check::enrollable(&pkv) {
            // `is_enrollable_ed25519_key` 0x10333c770: canonical, on the curve, not of small order
            return Some((FIELD, d(4, 0)));
        }
    } else {
        if grantee == principal {
            return Some((FIELD, d(2, 0)));
        }
        if kt != 0 {
            return Some((FIELD, d(3, 0)));
        }
        if !pkv.is_empty() {
            return Some((FIELD, d(4, 0)));
        }
    }
    let ops = arr(f(b, "ops"));
    if ops.is_empty() {
        return Some((BOUND, d(5, 0)));
    }
    let known = &schema().ops;
    for (i, o) in ops.iter().enumerate() {
        let o = un(o) as u64;
        let i = i as u32 + 1;
        if o == 0x5f0 && key {
        } else if GRANT_NOT_OPS.contains(&o) || !known.contains_key(&(o as u16)) {
            return Some((FIELD, d(5, i)));
        }
        if !r.grant_ops.contains(&o) {
            return Some((FIELD, d(5, i)));
        }
    }
    let budgets = arr(f(b, "budgets"));
    if !budgets.iter().any(|x| un(f(x, "kind")) == 3) && ops.iter().any(|o| un(o) == 0x901) {
        return Some((FIELD, d(5, 0)));
    }
    let fl = un(f(b, "flags")) as u64;
    if fl & !r.grant_flags_mask & 0xffff != 0 || (!key && fl & 1 != 0) {
        return Some((FIELD, d(6, 0)));
    }
    let scopes = arr(f(b, "scopes"));
    if !scopes.is_empty() && !r.scopes_allowed {
        return Some((FIELD, d(7, 0)));
    }
    for (i, sc) in scopes.iter().enumerate() {
        if !GRANT_SCOPE_KINDS.contains(&un(f(sc, "objectKind"))) || by(f(sc, "objectId")) == z {
            return Some((FIELD, d(7, i as u32 + 1)));
        }
    }
    for (i, bu) in budgets.iter().enumerate() {
        let (k, a) = (un(f(bu, "kind")) as u64, by(f(bu, "assetId")));
        let ok_kind = r.budget_kinds.contains(&k);
        let nat = a == r.asset_id;
        let ix = i as u32 + 1;
        if k == 0 || k > 5 || (k == 5 && !ok_kind) {
            return Some((ENUM, d(8, ix)));
        }
        if !ok_kind {
            return Some((FIELD, d(8, ix)));
        }
        match k {
            1 | 2 => {
                if a != z {
                    return Some((FIELD, d(8, ix)));
                }
            }
            3 => {
                if !nat {
                    return Some((FIELD, d(8, ix)));
                }
            }
            _ => {
                if !(nat || (a == z && r.zero_asset_ok)) {
                    return Some((FIELD, d(8, ix)));
                }
            }
        }
        if un(f(bu, "limit")) == 0 {
            return Some((FIELD, d(8, ix)));
        }
        if budgets[..i].iter().any(|o| un(f(o, "kind")) as u64 == k && by(f(o, "assetId")) == a) {
            return Some((FIELD, d(8, ix)));
        }
    }
    if key && r.key_single_budget && budgets.iter().filter(|x| un(f(x, "kind")) == 4 && by(f(x, "assetId")) == r.asset_id).count() != 1 {
        return Some((FIELD, d(8, 0)));
    }
    if key && r.key_rating_budget && ops.iter().any(|o| un(o) == 0x701) && !budgets.iter().any(|x| matches!(un(f(x, "kind")), 1 | 2)) {
        return Some((FIELD, d(8, 0)));
    }
    let (nb, ex) = (un(f(b, "notBefore")), un(f(b, "expiresAt")));
    if ex <= nb {
        return Some((FIELD, d(10, 0)));
    }
    if key {
        let s0 = if nb != 0 { nb } else { env.not_before as u128 };
        if ex <= s0 || ex - s0 > r.max_grant_ttl {
            return Some((FIELD, d(10, 0)));
        }
    }
    let m = un(f(b, "acceptMode")) as u64;
    match m {
        1 => {
            if r.accept_modes.contains(&1) { None } else { Some((FIELD, d(11, 0))) }
        }
        2 => {
            if !r.accept_modes.contains(&2) || key {
                return Some((FIELD, d(11, 0)));
            }
            if r.accept_ops.contains(&(0x302, 1)) { None } else { Some((FIELD, d(11, 0))) }
        }
        _ => Some((if r.accept_modes.contains(&1) || r.accept_modes.contains(&2) { ENUM } else { FIELD }, d(11, 0))),
    }
}
