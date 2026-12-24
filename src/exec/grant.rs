//! 0x201 NONCE_SKIP, 0x301 CAPABILITY_GRANT, 0x303 CAPABILITY_REVOKE (OPS-HANDLERS-2xx-3xx sections 4, 6.2, 7). [BIN].
use super::member::*;
use super::rec::*;
use super::{fail, Body, Exec, Res, R};
use crate::hash::B32;

/// 0x201 `nonce_skip::skip` 0x103288ba0.
pub fn nonce_skip(ex: &mut Exec, b: &Body) -> R {
    let (pid, kid) = (ex.ctx.principal, b.b32("keyId"));
    if (ex.ctx.actor_tag == 2) != (kid == Z32) { return fail(0x2202, 0x10000); }
    if kid != Z32 {
        let own = word_addr(&kid).and_then(|a| ex.binding(&a)).map(|x| x.principal == pid).unwrap_or(false);
        if !own {
            match ex.get(&key(0x0201, &[&pid, &kid])).and_then(|v| SessionKey::dec(v)) { Some(s) if s.status == 1 => {} _ => return fail(0x2202, 0x10000) }
        }
    }
    let lane = (b.u("lane") as u32).to_be_bytes();
    let nk = key(0x0202, &[&pid, &kid, &lane]);
    // official `nonce::expected`: the namespace's Nonce record, else the principal's `nonceFloor` (0 for principal zero). The envelope has already set the SIGNING namespace to nonce + 1 (the executor hands the handler that store)
    let e = match ex.get(&nk).and_then(|v| rd_u64(v)) {
        Some(n) => n,
        None if pid == Z32 => 0,
        None => ex.principal(&pid).ok_or(Res::State("typed get of an absent 0101"))?.nonce_floor,
    };
    let nn = b.u("newNext") as u64;
    if !(nn > e && nn <= e.saturating_add(0x100000)) { return fail(0x2201, 0x30000); }
    ex.put(nk, u64_val(0x0202, nn));
    // official `nonce::set_next`: a Nonce write in a session key's namespace sets the lane's bit of `SessionKey.lanesUsed` (a bitmask, `1 << lane`), which adds no bytes
    if pid != Z32 {
        let sk = key(0x0201, &[&pid, &kid]);
        if let Some(mut k) = ex.get(&sk).and_then(|v| SessionKey::dec(v)) {
            let bit = 1u16 << (b.u("lane") as u32);
            if k.lanes_used & bit == 0 { k.lanes_used |= bit; ex.put(sk, k.enc()); }
        }
    }
    Ok(())
}

/// 0x301 `grant::enroll` 0x1031d9450. Account grants (granteeKind 2) stop with status 0xb. Queue payload of 0x0f31 is [gap].
pub fn grant(ex: &mut Exec, b: &Body) -> R {
    if b.u("granteeKind") != 1 { return Err(Res::Unsupported("a grant to a principal (a proxy)")); }
    let (pid, now, height) = (ex.ctx.principal, ex.ctx.now_ms, ex.ctx.height);
    let gid = object_id(&ex.ctx.tx_id, 0, 0x301);
    let (grantee, kt, exp) = (b.b32("grantee"), b.u("granteeKeyType") as u8, b.u("expiresAt") as u64);
    if exp <= now { return fail(0x100e, 0xa0000); }
    let sk = key(0x0201, &[&pid, &grantee]);
    let prev = ex.get(&sk).and_then(|v| SessionKey::dec(v));
    if matches!(&prev, Some(s) if s.status == 1) { return fail(0x2204, 0x20000); }
    if kt == 1 {
        if let Some(a) = word_addr(&grantee) {
            if matches!(ex.binding(&a), Some(x) if x.principal == pid) { return fail(0x2101, 0x20000); }
        }
    }
    let mut p = ex.principal(&pid).ok_or(Res::State("0101"))?;
    if p.session_keys >= ex.ctx.rules.max_session_keys { return fail(0x2301, 0); }
    if p.grants >= ex.ctx.rules.max_grants { return fail(0x2302, 0); }
    let nb = b.u("notBefore") as u64;
    let cap = Capability {
        version: 1, grantor: pid, grantee_kind: 1, grantee,
        ops: b.arr("ops").iter().map(|x| x.as_u() as u16).collect(), flags: b.u("flags") as u16,
        scopes: b.arr("scopes").iter().map(|s| (s.u("objectKind") as u16, s.b32("objectId"))).collect(),
        budgets: b.arr("budgets").iter().map(|x| (x.u("kind") as u8, x.b32("assetId"), x.u("limit"), 0u128)).collect(),
        not_before: if nb == 0 { now } else { nb }, expires_at: exp, accept_mode: b.u("acceptMode") as u8,
        status: if b.u("acceptMode") == 1 { 2 } else { 1 }, predecessor: None, created_height: height,
    };
    ex.put(key(0x0301, &[&gid]), cap.enc());
    ex.put(sk, SessionKey { key_type: kt, public_key: b.bytes("granteePublicKey"), grant_id: gid, status: 1, added_height: height, revoked_height: 0, lanes_used: prev.map(|s| s.lanes_used).unwrap_or(0) }.enc());
    p.session_keys = p.session_keys.checked_add(1).ok_or(Res::Internal("sessionKeys overflow"))?;
    p.grants = p.grants.checked_add(1).ok_or(Res::Internal("grants overflow"))?;
    ex.put_principal(&pid, &p);
    numbers_assign(ex, 6, &pid, &grantee);
    numbers_assign(ex, 7, &pid, &gid);
    queue_add(ex, 1, exp, 0x0f31, &gid, &[]);
    ex.note("0x0f31 queue payload layout is a gap (objectRef = grantId, no data)");
    Ok(())
}

/// `grant::revoke_grant` 0x1031d8b80.
fn revoke_grant(ex: &mut Exec, gid: &B32, mut cap: Capability) -> R {
    cap.status = 4;
    let (height, _now) = (ex.ctx.height, ex.ctx.now_ms);
    let (grantor, grantee) = (cap.grantor, cap.grantee);
    ex.put(key(0x0301, &[gid]), cap.enc());
    let mut p = ex.principal(&grantor).ok_or(Res::State("grantor 0101"))?;
    p.grants = p.grants.checked_sub(1).ok_or(Res::Internal("a grantor's grants below zero"))?;
    let sk = key(0x0201, &[&grantor, &grantee]);
    if let Some(mut s) = ex.get(&sk).and_then(|v| SessionKey::dec(v)) {
        if s.status == 1 && &s.grant_id == gid {
            s.status = 2;
            s.revoked_height = height;
            ex.put(sk, s.enc());
            p.session_keys = p.session_keys.checked_sub(1).ok_or(Res::Internal("a grantor's sessionKeys below zero"))?;
        }
    }
    ex.put_principal(&grantor, &p);
    let mut data = grantor.to_vec();
    data.extend_from_slice(&grantee);
    let now = ex.ctx.now_ms;
    queue_add(ex, 1, now, 0x0f33, gid, &data);
    Ok(())
}

/// 0x303 `grant::revoke` 0x1031da160.
pub fn revoke(ex: &mut Exec, b: &Body) -> R {
    let gid = b.b32("grantId");
    let mut cap = ex.get(&key(0x0301, &[&gid])).and_then(|v| Capability::dec(v)).ok_or(Res::Fail(0x1002, 0x10000))?;
    if cap.grantee_kind != 1 { return Err(Res::Unsupported("a grant to a principal (a proxy)")); }
    if cap.grantor != ex.ctx.principal && ex.ctx.auth_ref != Some(gid) { return fail(0x1004, 0x10000); }
    if cap.version as u128 != b.u("expectedVersion") { return fail(0x1001, 0x20000); }
    if !matches!(cap.status, 1 | 2) { return fail(0x2304, 0x10000); }
    cap.version = cap.version.checked_add(1).ok_or(Res::Fail(0x1008, 0x20000))?;
    // rule 18 (`Rules::devices`, MLS devices): a revocation that revokes the key (the key is ACTIVE under this grant) also deletes `MlsDevice[(grantor, keyId)]` (`devices::end_with_key`)
    let (grantor, grantee) = (cap.grantor, cap.grantee);
    let ends_key = ex.ctx.rules.version >= 18 && ex.get(&key(0x0201, &[&grantor, &grantee])).and_then(|v| SessionKey::dec(v)).is_some_and(|k| k.status == 1 && k.grant_id == gid);
    revoke_grant(ex, &gid, cap)?;
    if ends_key { ex.del(&key(0x0205, &[&grantor, &grantee])); }
    Ok(())
}
