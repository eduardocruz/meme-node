//! Handlers 0x131 PROFILE_STATEMENT_SET and 0x132 PROFILE_STATEMENT_REMOVE (rule 10), read statically from the official 0.31.1 `validator`
//! (x86_64 slice, `llvm-objdump` only): `handlers::statements::{set 0x103361ea0, remove 0x1033622b0}`.
//!
//! Row: family 0x0106, key `0106 || principal || statement_id` (66 bytes, `keys::statement` 0x1035384e0), `statement_id = derived_id(principal, slot, 0x106)`
//! (`chain_tx::statements::statement_id`: `ids::derived_id(principal, slot as u64, 0x106)`). Value `Statement` (`typed::statements`, to_fields order): `type u16,
//! version u32, contentHash b32, status u8` (4-byte header + 39 = 43 bytes). An absent row reads as the zero value (version 0).
//!
//! `set` order: (1) authorization, 0x1004 d 0x10000; (2) `expectedVersion` vs the stored version, 0x1001 d 0x20000; (3) the same type and hash as stored, 0x100c d 0x40000;
//! (4) the stored version + 1 (overflow is an internal error); write {type, version + 1, hash, status}. `remove`: (1) stored version 0, 0x1002 d 0x10000; (2) authorization
//! 0x1004; (3) version 0x1001; then the zero record is written, which the zero-value elision drops: the row is deleted and the next set starts again at version 0 [INF: the
//! binary writes `Statement::default()`; that the store drops an all-zero record is the same rule as the 0605 count of 14zh].
//!
//! Authorization and status read the envelope struct (id @0, keyId @0x20, authRef @0x40, keyType @0xf0 -- the same `authRef` slot `grant::revoke` compares with the grant id):
//! a DELEGATED caller is a session key (keyType 2) or a tx with a non-zero authRef. A delegated caller may not touch a stored row whose `type` has bit 15 set (0x1004). The
//! status written by `set` is 2 for a delegated caller and 1 for the principal's own wallet; the bit-15 meaning ("direct only") and the two status names are [INF] from the
//! comparisons, the branches themselves are read from the binary.
use super::rec::*;
use super::{fail, Body, Exec, Res, R};
use crate::hash::B32;

/// `derived_id(principal, slot, 0x106)`.
pub fn statement_id(principal: &B32, slot: u8) -> B32 { super::ids::derived_id(principal, slot as u64, 0x106) }
/// `keys::statement(principal, statement_id)`.
pub fn statement_key(principal: &B32, slot: u8) -> Vec<u8> { key(0x0106, &[principal, &statement_id(principal, slot)]) }

/// 0x0106 Statement.
#[derive(Clone, Debug, PartialEq, Default)]
pub struct Statement { pub kind: u16, pub version: u32, pub hash: B32, pub status: u8 }
impl Statement {
    pub fn enc(&self) -> Vec<u8> { W::rec(0x0106).u16(self.kind).u32(self.version).raw(&self.hash).u8(self.status).done() }
    pub fn dec(v: &[u8]) -> Option<Statement> {
        let mut r = Rd::val(v)?;
        Some(Statement { kind: r.u16()?, version: r.u32()?, hash: r.b32()?, status: r.u8()? })
    }
}

fn stored(ex: &Exec, k: &[u8]) -> Result<Statement, Res> {
    match ex.get(k) {
        Some(v) => Statement::dec(v).ok_or(Res::State("typed get of an undecodable 0106")),
        None => Ok(Statement::default()),
    }
}

/// Session key (keyType 2, actor tag 3) or a non-zero authRef.
fn delegated(ex: &Exec) -> bool { ex.ctx.actor_tag == 3 || ex.ctx.auth_ref.is_some_and(|a| a != [0u8; 32]) }

fn authorize(ex: &Exec, cur: &Statement) -> R {
    if delegated(ex) && cur.kind & 0x8000 != 0 { return fail(0x1004, 0x10000); }
    Ok(())
}

pub fn set(ex: &mut Exec, b: &Body) -> R {
    let pid = ex.ctx.principal;
    let k = statement_key(&pid, b.u("slot") as u8);
    let cur = stored(ex, &k)?;
    authorize(ex, &cur)?;
    if cur.version as u128 != b.u("expectedVersion") { return fail(0x1001, 0x20000); }
    let (kind, hash) = (b.u("type") as u16, b.b32("contentHash"));
    if cur.kind == kind && cur.hash == hash { return fail(0x100c, 0x40000); }
    let version = cur.version.checked_add(1).ok_or(Res::Internal("statement version overflow"))?;
    let status = if delegated(ex) { 2 } else { 1 };
    ex.put(k, Statement { kind, version, hash, status }.enc());
    Ok(())
}

pub fn remove(ex: &mut Exec, b: &Body) -> R {
    let pid = ex.ctx.principal;
    let k = statement_key(&pid, b.u("slot") as u8);
    let cur = stored(ex, &k)?;
    if cur.version == 0 { return fail(0x1002, 0x10000); }
    authorize(ex, &cur)?;
    if cur.version as u128 != b.u("expectedVersion") { return fail(0x1001, 0x20000); }
    ex.del(&k);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exec::check::Hdr;
    use crate::exec::run::apply;
    use crate::exec::{record_size, Ctx, Rules, Status};
    use crate::opschema::Val;
    use std::collections::BTreeMap;

    const P: B32 = [0x7a; 32];
    fn set_body(slot: u8, ver: u32, kind: u16, hash: u8) -> Val {
        Val::Struct(vec![("slot".into(), Val::Uint(slot as u128)), ("expectedVersion".into(), Val::Uint(ver as u128)), ("type".into(), Val::Uint(kind as u128)), ("contentHash".into(), Val::BytesN(vec![hash; 32]))])
    }
    fn rm_body(slot: u8, ver: u32) -> Val { Val::Struct(vec![("slot".into(), Val::Uint(slot as u128)), ("expectedVersion".into(), Val::Uint(ver as u128))]) }
    fn run(st: &BTreeMap<Vec<u8>, Vec<u8>>, op: u16, body: &Val, delegated: bool) -> (crate::exec::Outcome, Option<BTreeMap<Vec<u8>, Vec<u8>>>) {
        let mut ctx = Ctx::new(Rules::chain(10));
        ctx.principal = P;
        ctx.actor_tag = if delegated { 3 } else { 1 };
        ctx.auth_ref = delegated.then_some([0x33; 32]);
        let hdr = Hdr { principal: P, key_id: [0; 32], auth_ref: ctx.auth_ref, not_before: 0 };
        apply(st, ctx, &hdr, op, body)
    }
    fn row(kind: u16, version: u32, hash: u8, status: u8) -> BTreeMap<Vec<u8>, Vec<u8>> {
        let mut m = BTreeMap::new();
        m.insert(statement_key(&P, 1), Statement { kind, version, hash: [hash; 32], status }.enc());
        m
    }

    /// The four real txs (57,137 / 57,142 / 57,148 / 57,635): a new row at version 0 costs 41,000 + 50 x 173 = 49,650, header RU 139,650 = 90,000 + 49,650.
    #[test]
    fn a_new_statement_is_a_173_byte_row_and_costs_139650() {
        let (o, ns) = run(&BTreeMap::new(), 0x131, &set_body(1, 0, 257, 0x81), false);
        assert_eq!(o.status, Status::Ok, "{:?}", o.notes);
        let ns = ns.unwrap();
        let k = statement_key(&P, 1);
        assert_eq!(k.len(), 66);
        assert_eq!(k[..2], [0x01, 0x06]);
        assert_eq!(k[2..34], P);
        assert_eq!(k[34..], statement_id(&P, 1));
        let v = &ns[&k];
        assert_eq!(v.len(), 43);
        assert_eq!(record_size(&k, v), 173);
        assert_eq!((o.growth, o.ru), (173, 41_000 + 50 * 173));
        assert_eq!(90_000 + o.ru, 139_650);
        // type u16, version u32, hash b32, status u8 after the 4-byte header
        assert_eq!(v[..4], [0x01, 0x06, 0, 1]);
        assert_eq!(v[4..6], 257u16.to_be_bytes());
        assert_eq!(v[6..10], 1u32.to_be_bytes());
        assert_eq!(v[10..42], [0x81; 32]);
        assert_eq!(v[42], 1);
        assert_eq!(o.writes.len(), 1);
        // the slots are distinct rows
        assert_ne!(statement_key(&P, 1), statement_key(&P, 2));
    }

    #[test]
    fn a_delegated_caller_writes_status_2() {
        let (o, ns) = run(&BTreeMap::new(), 0x131, &set_body(1, 0, 5, 9), true);
        assert_eq!(o.status, Status::Ok);
        assert_eq!(ns.unwrap()[&statement_key(&P, 1)][42], 2);
    }

    #[test]
    fn set_checks_in_order_version_then_no_change_then_updates_in_place() {
        let st = row(257, 3, 0x81, 1);
        // wrong expected version
        assert_eq!(run(&st, 0x131, &set_body(1, 2, 258, 0x82), false).0.status, Status::Fail(0x1001, 0x20000));
        // same type and hash: no change, even with the right version
        assert_eq!(run(&st, 0x131, &set_body(1, 3, 257, 0x81), false).0.status, Status::Fail(0x100c, 0x40000));
        // the version test comes first
        assert_eq!(run(&st, 0x131, &set_body(1, 0, 257, 0x81), false).0.status, Status::Fail(0x1001, 0x20000));
        // a different type with the same hash, or the other way round, is a change
        for (t, h) in [(258u16, 0x81u8), (257, 0x82)] {
            let (o, ns) = run(&st, 0x131, &set_body(1, 3, t, h), false);
            assert_eq!(o.status, Status::Ok);
            assert_eq!(o.growth, 0);
            assert_eq!(Statement::dec(&ns.unwrap()[&statement_key(&P, 1)]).unwrap(), Statement { kind: t, version: 4, hash: [h; 32], status: 1 });
        }
        // an absent row is version 0: a nothing-statement (type 0, zero hash) is "no change"
        let z = Val::Struct(vec![("slot".into(), Val::Uint(9)), ("expectedVersion".into(), Val::Uint(0)), ("type".into(), Val::Uint(0)), ("contentHash".into(), Val::BytesN(vec![0; 32]))]);
        assert_eq!(run(&BTreeMap::new(), 0x131, &z, false).0.status, Status::Fail(0x100c, 0x40000));
    }

    #[test]
    fn a_delegated_caller_cannot_touch_a_direct_only_row() {
        let st = row(0x8001, 1, 0x81, 1);
        assert_eq!(run(&st, 0x131, &set_body(1, 1, 5, 9), true).0.status, Status::Fail(0x1004, 0x10000));
        assert_eq!(run(&st, 0x132, &rm_body(1, 1), true).0.status, Status::Fail(0x1004, 0x10000));
        // the principal's own wallet may, and a delegated one may touch a row without the bit
        assert_eq!(run(&st, 0x131, &set_body(1, 1, 5, 9), false).0.status, Status::Ok);
        assert_eq!(run(&row(1, 1, 0x81, 1), 0x131, &set_body(1, 1, 5, 9), true).0.status, Status::Ok);
        // a delegated caller may create a row whose type has the bit (only the stored type is tested)
        assert_eq!(run(&BTreeMap::new(), 0x131, &set_body(1, 0, 0x8001, 9), true).0.status, Status::Ok);
    }

    #[test]
    fn remove_deletes_the_row_and_the_version_restarts_at_zero() {
        // nothing stored: not found (version 0), before the version test
        assert_eq!(run(&BTreeMap::new(), 0x132, &rm_body(1, 0), false).0.status, Status::Fail(0x1002, 0x10000));
        let st = row(257, 2, 0x81, 1);
        assert_eq!(run(&st, 0x132, &rm_body(1, 1), false).0.status, Status::Fail(0x1001, 0x20000));
        let (o, ns) = run(&st, 0x132, &rm_body(1, 2), false);
        assert_eq!(o.status, Status::Ok);
        assert_eq!((o.growth, o.ru), (0, 41_000));
        let ns = ns.unwrap();
        assert!(ns.is_empty());
        assert_eq!(o.writes.len(), 1);
        assert!(o.writes[0].removed);
        // set again from version 0
        assert_eq!(run(&ns, 0x131, &set_body(1, 0, 257, 0x81), false).0.status, Status::Ok);
    }
}
