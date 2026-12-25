//! Handlers of the ops that rules 10..19 open (the census of docs/TX-WORK.md), kept apart from `run.rs` / `check.rs` / `mod.rs` so each op is one arm here.
//! `run::dispatch`, `check::check_op` and `base_op_work` fall through to this module for an op they do not name.
//! Every op here is modelled on the official 0.31.18 code and compared with it on made-up inputs (`tests/official_cases.rs`); none is verified on a real block.
use super::check::{Chk, Hdr};
use super::{Body, Exec, Res, R, Rules};
use crate::hash::B32;

/// The ops this module executes (the order of the census).
pub const OPS: [u16; 28] = [0x140c, 0x801, 0x802, 0x803, 0xa01, 0xa02, 0x603, 0x610, 0x611, 0xb01, 0xb02, 0xb03, 0xb04, 0xb05, 0x1401, 0x1004, 0x1005, 0x1009, 0x1405, 0x1407, 0x1410, 0x1411, 0x1001, 0x1002, 0x1408, 0x1409, 0x140a, 0x1413];

/// `exec::base_op_work` for these ops.
pub fn base_work(op: u16, rule: u32) -> Option<u64> {
    match op {
        0xa01 if rule >= 11 => Some(57_400),
        0xa02 if rule >= 11 => Some(48_800),
        // rule 7 decision lifecycle (official `work::lifecycle`, data/official-op-work.json)
        0x1401 if rule >= 12 => super::official_work::op_work(rule, op, 1).flatten(),
        0xb01..=0xb05 if rule >= 11 => super::official_work::op_work(rule, op, 1).flatten(),
        0x603 | 0x610 | 0x611 if rule >= 7 => super::official_work::op_work(rule, op, 1).flatten(),
        0x1004 | 0x1005 | 0x1009 if rule >= 10 => super::official_work::op_work(rule, op, 1).flatten(),
        0x140c if (14..=18).contains(&rule) => super::official_work::op_work(rule, op, 1).flatten(),
        0x801..=0x803 if rule >= 17 => super::official_work::op_work(rule, op, 1).flatten(),
        0x1001 | 0x1002 if rule >= 12 => super::official_work::op_work(rule, op, 1).flatten(),
        0x1405 | 0x1407 | 0x1410 | 0x1411 | 0x1408 | 0x1409 | 0x140a | 0x1413 if (12..=18).contains(&rule) => super::official_work::op_work(rule, op, 1).flatten(),
        _ => None,
    }
}

/// `check::check_op` for these ops (`Err((0xffff, 0))` = not here).
pub fn check(h: &Hdr, op: u16, b: &Body, r: &Rules) -> Chk {
    match op {
        0xa01 => super::sponsor::check_set(b, h.not_before, &h.key_id, r),
        0xa02 => super::sponsor::check_revoke(b),
        0x610 => super::decision_ops::check_create(b),
        0x603 => super::decision_ops::check_open(b),
        0x611 => super::decision_ops::check_archive(b),
        0x1401 => super::assets::check_create(b, r),
        0x1004 => super::ai::check_register(b),
        0x1005 => super::ai::check_update(b),
        0x1009 => super::ai::check_grant(b, h),
        0xb01 => super::escrow::check_create(b, h, r),
        0xb02 => super::escrow::check_fund(b, r),
        0xb03..=0xb05 => super::escrow::check_id(b),
        0x1405 | 0x1407 | 0x1410 | 0x1411 | 0x1408 | 0x1409 | 0x140a | 0x1413 => super::nft::check(h, op, b, r),
        0x140c => super::nft::market::check_create(b, r),
        0x801 => super::ptdh_ops::check_grant(b),
        0x802 => super::ptdh_ops::check_revoke(b),
        0x803 => super::ptdh_ops::check_end_set(b),
        0x1001 => super::models::check_register(b),
        0x1002 => super::models::check_withdraw(b),
        _ => Err((0xffff, 0)),
    }
}

/// `run::dispatch` for these ops.
pub fn dispatch(ex: &mut Exec, op: u16, b: &Body) -> R {
    match op {
        0xa01 => super::sponsor::set(ex, b),
        0xa02 => super::sponsor::revoke(ex, b),
        0x610 => super::decision_ops::create(ex, b),
        0x603 => super::decision_ops::open(ex, b),
        0x611 => super::decision_ops::archive(ex, b),
        0x1401 => super::assets::create(ex, b),
        0x1004 => super::ai::register(ex, b),
        0x1005 => super::ai::update(ex, b),
        0x1009 => super::ai::grant(ex, b),
        0xb01 => super::escrow::create(ex, b),
        0xb02 => super::escrow::fund(ex, b),
        0xb03 => super::escrow::release(ex, b),
        0xb04 => super::escrow::refund(ex, b),
        0xb05 => super::escrow::cancel(ex, b),
        0x1405 => super::nft::collection_create(ex, b),
        0x1407 => super::nft::work_create(ex, b),
        0x1410 => super::nft::creator_accept(ex, b),
        0x1411 => super::nft::class_add(ex, b),
        0x1408 => super::nft::mint(ex, b),
        0x1409 => super::nft::transfer(ex, b),
        0x140a => super::nft::burn(ex, b),
        0x1413 => super::nft::receipt_accept(ex, b),
        0x140c => super::nft::market::order_create(ex, b),
        0x801 => super::ptdh_ops::grant(ex, b),
        0x802 => super::ptdh_ops::revoke(ex, b),
        0x803 => super::ptdh_ops::end_set(ex, b),
        0x1001 => super::models::register(ex, b),
        0x1002 => super::models::withdraw(ex, b),
        _ => Err(Res::Unsupported("an operation without a handler here")),
    }
}

/// The keys the handlers of `OPS` read (the prefetch list `tx_exec` hands `apply`; a key that is not listed reads as absent). `queue1(due)` is the queue-1 head and bucket keys an item due at `due` reads.
/// `signer` is the signing wallet (the sponsor of 0xa01 / 0xa02), `asset` the currency in force.
#[allow(clippy::too_many_arguments)]
pub fn wants(op: u16, get: super::r7::Get, scan: super::r7::Scan, who: &B32, b: &Body, tx_id: &B32, asset: &B32, signer: &[u8; 20], queue1: &dyn Fn(u64) -> Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    use super::rec::{addr_word, key, Z32};
    let mut w: Vec<Vec<u8>> = vec![];
    let bal = |kind: u8, holder: &crate::hash::B32| key(0x0901, &[&[kind], holder, asset]);
    match op {
        0xa01 => {
            // beneficiary principals, the sponsor's ADDRESS balance, the new allowance's escrow, the queue item
            for m in b.arr("beneficiaries") {
                if m.u("kind") == 1 { w.push(key(0x0101, &[&m.b32("value")])); }
            }
            let id = super::ids::object_id(tx_id, 0, 0x0a01);
            w.extend([bal(2, &addr_word(signer)), bal(5, &id), key(0x0a01, &[&id])]);
            w.extend(queue1(b.u("expiresAt") as u64));
        }
        0xa02 => {
            // the allowance, its escrow, the sponsor's ADDRESS balance and number, every SponsorUse slot
            let id = b.b32("allowanceId");
            w.push(key(0x0a01, &[&id]));
            if let Some(al) = get(&key(0x0a01, &[&id])).and_then(|v| crate::sponsor_fee::Allowance::dec(&v)) {
                let sw = addr_word(&al.sponsor);
                w.extend([bal(5, &id), bal(2, &sw), key(0x0003, &[&[3], &Z32]), key(0x0005, &[&[3], &Z32, &sw])]);
                for slot in 0..al.beneficiaries.len() { w.push(key(0x0a02, &[&id, &[slot as u8]])); }
            }
        }
        0x610 => {
            let wid = b.b32("waveId");
            super::r7::want_manager(get, scan, &mut w, &wid, who);
            for n in ["submitGroup", "voteGroup"] {
                let g = Body(b.f(n));
                super::r7::want_resolve(&mut w, &super::r7::GRef { id: g.b32("groupId"), ver: g.u("version") as u32 });
            }
            let c = Body(b.f("decision"));
            w.push(key(0x0705, &[&c.b32("creditParam")]));
            if let Some(cr) = c.opt_b32("creditor") { w.push(key(0x0101, &[&cr])); }
            let id = super::ids::object_id(tx_id, 0, 0x0601);
            w.extend([key(0x0601, &[&id]), key(0x0003, &[&[9], &Z32]), key(0x0005, &[&[9], &Z32, &id])]);
        }
        0x603 | 0x611 => {
            let id = b.b32("decisionId");
            w.push(key(0x0601, &[&id]));
            if let Some(d) = get(&key(0x0601, &[&id])).and_then(|v| super::decision_ops::Decision::dec(&v)) {
                super::r7::want_manager(get, scan, &mut w, &d.wave_id, who);
            }
        }
        0x1401 => {
            // the new asset and its meta, its ASSET number, the signer's balance of it and ADDRESS number
            let id = super::ids::object_id(tx_id, 0, 0x0902);
            let aw = addr_word(signer);
            w.extend([super::assets::asset_key(&id), super::assets::meta_key(&id), key(0x0003, &[&[2], &Z32]), key(0x0005, &[&[2], &Z32, &id]), key(0x0901, &[&[2], &aw, &id]), key(0x0003, &[&[3], &Z32]), key(0x0005, &[&[3], &Z32, &aw])]);
        }
        0xb01 => {
            // the PRINCIPAL controller, a prize's decision, the funder's ADDRESS balance, the new escrow and its held balance, the queue item
            if b.u("controllerKind") == 1 { w.push(key(0x0101, &[&b.b32("controller")])); }
            w.push(key(0x0601, &[&b.b32("decisionId")]));
            let id = super::ids::object_id(tx_id, 0, 0x0b01);
            w.extend([bal(2, &addr_word(signer)), bal(5, &id), super::escrow::escrow_key(&id)]);
            w.extend(queue1(b.u("deadline") as u64));
        }
        0xb02..=0xb05 => {
            let id = b.b32("escrowId");
            w.push(super::escrow::escrow_key(&id));
            if let Some(e) = get(&super::escrow::escrow_key(&id)).and_then(|v| super::escrow::Escrow::dec(&v)) {
                w.extend([bal(5, &id), bal(2, &addr_word(signer)), bal(2, &addr_word(&e.funder))]);
                let mut credit = |a: &super::rec::Addr| { let aw = addr_word(a); w.extend([bal(2, &aw), key(0x0005, &[&[3], &Z32, &aw])]); };
                for p in &e.payouts { if p.payee != [0u8; 20] { credit(&p.payee); } }
                credit(&e.refund_to);
                w.push(key(0x0003, &[&[3], &Z32]));
                if e.template == 2 {
                    // a prize: the Result, the Decision, each winner's entry, its author's principal and anchor wallet
                    let rk = super::result::result_key(&e.decision_id, e.result_time);
                    w.extend([rk.clone(), key(0x0601, &[&e.decision_id])]);
                    if let Some(r) = get(&rk).and_then(|v| super::result::ResultRecord::dec(&v)) {
                        for x in &r.winners {
                            let ek = key(0x0603, &[&x.entry]);
                            w.push(ek.clone());
                            let author = get(&ek).and_then(|v| v.get(super::decisions::ENTRY_OFF_AUTHOR..super::decisions::ENTRY_OFF_AUTHOR + 32).map(|s| <B32>::try_from(s).unwrap()));
                            if let Some(au) = author {
                                w.push(key(0x0101, &[&au]));
                                if let Some(p) = get(&key(0x0101, &[&au])).and_then(|v| super::rec::Principal::dec(&v)) {
                                    let aw = addr_word(&p.anchor);
                                    w.extend([bal(2, &aw), key(0x0005, &[&[3], &Z32, &aw])]);
                                }
                            }
                        }
                    }
                }
            }
        }
        0x1004 | 0x1005 | 0x1009 => w.extend(super::ai::wants(op, get, b, &addr_word(signer))),
        0x1405 | 0x1407 | 0x1410 | 0x1411 | 0x1408 | 0x1409 | 0x140a | 0x1413 => w.extend(super::nft::wants(op, get, b, who, tx_id, signer)),
        0x140c => w.extend(super::nft::market::wants(b, tx_id, signer)),
        0x801 => w.extend(super::ptdh_ops::wants(get, b, who, tx_id)),
        0x802 | 0x803 => w.extend(super::ptdh_ops::wants_revoke_end(op, get, scan, b)),
        0x1001 | 0x1002 => w.extend(super::models::wants(op, get, b, tx_id)),
        _ => {}
    }
    w
}

#[cfg(test)]
mod tests {
    //! The prefetch list of each routed op: the op run on the full store and on a store holding only the listed keys must agree (a missed key reads as absent and changes the answer).
    use super::super::check::Hdr;
    use super::super::r7::{role_key, th, GRef, RoleGrant, ROLE_MANAGER, WAVE_OPEN};
    use super::super::rec::*;
    use super::super::run::apply;
    use super::super::{Ctx, Rules};
    use crate::opschema::Val;
    use std::collections::BTreeMap;
    use crate::hash::B32;
    type Store = BTreeMap<Vec<u8>, Vec<u8>>;
    const M: [u8; 32] = [0xb1; 32];
    const WID: [u8; 32] = [0xe1; 32];
    fn bytes(x: &[u8]) -> Val { Val::BytesN(x.to_vec()) }
    fn ctx(rule: u32, principal: B32, actor: Addr) -> Ctx {
        let mut c = Ctx::new(Rules::chain(rule));
        c.principal = principal;
        c.actor = actor;
        c.actor_tag = if principal == Z32 { 0 } else { 1 };
        c.height = 91_000;
        c.now_ms = 1_800_000_000_000;
        c.tx_id = [0x42; 32];
        c
    }
    /// Run `op` on `st` and on its prefetched mini store; assert the same status, work, growth and writes; return the status text.
    fn both(st: &Store, rule: u32, principal: B32, actor: Addr, op: u16, body: &Val) -> String {
        let hdr = Hdr { principal, key_id: Z32, auth_ref: None, not_before: 1_800_000_000_000 };
        let c = ctx(rule, principal, actor);
        let b = super::super::Body(body);
        let get = |k: &[u8]| st.get(k).cloned();
        let scan = |p: &[u8]| st.range(p.to_vec()..).take_while(|(k, _)| k.starts_with(p)).map(|(k, v)| (k.clone(), v.clone())).collect::<Vec<_>>();
        let q1 = |_due: u64| vec![key(0x1101, &[&[1]]), key(0x1104, &[&[1], &(c.now_ms / 86_400_000).to_be_bytes()])];
        let w = super::wants(op, &get, &scan, &principal, &b, &c.tx_id, &c.rules.asset, &actor, &q1);
        let mini = th::mini(st, &w);
        let (o1, _) = apply(st, c.clone(), &hdr, op, body);
        let (o2, _) = apply(&mini, c, &hdr, op, body);
        assert_eq!((&o1.status, o1.work, o1.growth), (&o2.status, o2.work, o2.growth), "prefetch missed a key for 0x{op:x}");
        assert_eq!(o1.writes, o2.writes, "writes of 0x{op:x}");
        format!("{:?}", o1.status)
    }
    fn world() -> Store {
        let mut st = Store::new();
        let mut w = th::wave_with(GRef::default(), [0xcc; 32]);
        w.status = WAVE_OPEN;
        st.insert(key(0x0501, &[&WID]), w.enc());
        // M is a manager through a role row, not the controller
        st.insert(role_key(&WID, &M, ROLE_MANAGER), RoleGrant { version: 1, grantor: [0xcc; 32], expires: 0 }.enc());
        st
    }
    fn create_body() -> Val {
        let g = Val::Struct(vec![("groupId".into(), bytes(&[0; 32])), ("version".into(), Val::Uint(0))]);
        let dec = Val::Struct(vec![
            ("kind".into(), Val::Uint(1)), ("creditSource".into(), Val::Uint(1)), ("creditParam".into(), bytes(&[0; 32])), ("creditor".into(), Val::Opt(None)), ("creditScope".into(), Val::Uint(1)), ("creditMode".into(), Val::Uint(1)),
            ("minVote".into(), Val::Int(0)), ("maxVote".into(), Val::Int(100)), ("perEntryCap".into(), Val::Uint(0)), ("participationStart".into(), Val::Uint(0)), ("participationEnd".into(), Val::Uint(0)),
            ("votingStart".into(), Val::Uint(0)), ("votingEnd".into(), Val::Uint(0)), ("firstResult".into(), Val::Uint(0)), ("gaps".into(), Val::Arr(vec![])), ("rolling".into(), Val::Bool(false)), ("scheduleEnd".into(), Val::Uint(0)),
            ("timeLock".into(), Val::Uint(0)), ("winnersPerResult".into(), Val::Uint(1)), ("maxEntriesPerAuthor".into(), Val::Uint(1)), ("outcomeTemplateHash".into(), bytes(&[0; 32])), ("ballots".into(), Val::Uint(1)),
            ("threshold".into(), Val::Int(0)), ("holdMs".into(), Val::Uint(0)), ("maxWinners".into(), Val::Uint(0)),
        ]);
        Val::Struct(vec![("waveId".into(), bytes(&WID)), ("expectedVersion".into(), Val::Uint(1)), ("submitGroup".into(), g.clone()), ("voteGroup".into(), g), ("metadataCid".into(), Val::Bytes(vec![])), ("decision".into(), dec)])
    }
    #[test]
    fn sponsor_revoke_and_set_prefetch() {
        let sponsor = [0x5a; 20];
        let mut st = Store::new();
        let cur = Rules::chain(11).asset;
        let aw = addr_word(&sponsor);
        st.insert(key(0x0901, &[&[2], &aw, &cur]), u128_val(0x0901, 50_000_000_000));
        let ben = Val::Arr(vec![Val::Struct(vec![("kind".into(), Val::Uint(2)), ("value".into(), bytes(&addr_word(&[0x6b; 20])))])]);
        let set = Val::Struct(vec![
            ("beneficiaries".into(), ben), ("ops".into(), Val::Arr(vec![Val::Uint(0x901)])), ("perActionCap".into(), Val::Uint(1_000)), ("perBeneficiaryCap".into(), Val::Uint(0)), ("totalCap".into(), Val::Uint(10_000)),
            ("perBeneficiaryDayCap".into(), Val::Uint(0)), ("perBeneficiaryDayFailCap".into(), Val::Uint(0)), ("flags".into(), Val::Uint(0)), ("expiresAt".into(), Val::Uint(1_800_000_000_000 + 86_400_000)),
        ]);
        let s = both(&st, 11, Z32, sponsor, 0xa01, &set);
        assert_eq!(s, "Ok");
        let hdr = Hdr { principal: Z32, key_id: Z32, auth_ref: None, not_before: 1_800_000_000_000 };
        let (_, ns) = apply(&st, ctx(11, Z32, sponsor), &hdr, 0xa01, &set);
        let id = crate::exec::ids::object_id(&[0x42; 32], 0, 0x0a01);
        let rev = Val::Struct(vec![("allowanceId".into(), bytes(&id))]);
        assert_eq!(both(&ns.unwrap(), 11, Z32, sponsor, 0xa02, &rev), "Ok");
    }
    #[test]
    fn decision_lifecycle_prefetch() {
        let st = world();
        let hdr = Hdr { principal: M, key_id: Z32, auth_ref: None, not_before: 1_800_000_000_000 };
        let s = both(&st, 11, M, [0; 20], 0x610, &create_body());
        eprintln!("create: {s}");
        // the created decision, from the full run
        let (_, ns) = apply(&st, ctx(11, M, [0; 20]), &hdr, 0x610, &create_body());
        let st2 = ns.expect("created");
        let id = crate::exec::ids::object_id(&[0x42; 32], 0, 0x0601);
        let open = Val::Struct(vec![("decisionId".into(), bytes(&id)), ("expectedConfigVersion".into(), Val::Uint(1)), ("workCreditAU".into(), Val::Uint(0)), ("workFundTokens".into(), Val::Uint(0))]);
        let s = both(&st2, 11, M, [0; 20], 0x603, &open);
        eprintln!("open: {s}");
        let arch = Val::Struct(vec![("decisionId".into(), bytes(&id)), ("expectedConfigVersion".into(), Val::Uint(1)), ("disposition".into(), Val::Uint(1))]);
        let s = both(&st2, 11, M, [0; 20], 0x611, &arch);
        eprintln!("archive: {s}");
    }
}
