//! Executable op handlers (spec OPS-TABLE.md: the 25 executable ops) on an in-memory record store.
//!
//! Layout: `rec` (record codec and typed records), `rules` (Rules values), `check` (`Op::check`, OPS-WIRE section 5),
//! `member` (bindings, numbers, queue: shared mechanics), `h1xx` (identity, handle, profile, keep/leave, join/remove, delegation),
//! `policy` (Policy::check and 0x105/0x106/0x10a/0x10b), `proposal` (0x108/0x109/0x10c), `grant` (0x201/0x301/0x303),
//! `money` (0x701, 0x901-0x905). Every handler is `fn(&mut Exec, &Body) -> Result<(), Res>`; `apply` runs one on a copy of the
//! store and commits only on `Ok` (a 0xd/0xa/0xb/0xe result rolls back all writes, spec 4xx-9xx section 7).
//! Evidence tags as in the spec: [BIN] read from machine code, [INF] inferred, MODEL = this crate's stand-in where the spec stops
//! (listed in docs/OPS-GAPS.md; the handler records a `note` in the outcome when it takes such a path).
//! No non-transfer op exists on the archived chain, so only 0x901 (the 496 chain txs, in the verifier) is data-verified.
pub mod check;
pub mod control;
pub mod decisions;
pub mod extras;
pub mod grant;
pub mod groups;
pub mod h1xx;
pub mod ids;
pub mod member;
pub mod official_work;
pub mod money;
pub mod policy;
pub mod polls;
pub mod proposal;
pub mod r7;
pub mod result;
pub mod decision_ops;
pub mod later;
pub mod series;
pub mod ai;
pub mod assets;
pub mod nft;
pub mod ptdh_ops;
pub mod models;
pub mod escrow;
pub mod sponsor;
pub mod statements;
#[cfg(test)]
mod v73;
#[cfg(test)]
mod v76;
pub mod rec;
pub mod rules;
pub mod run;
pub mod submission;
pub mod vote;
pub mod waves;

use crate::hash::B32;
use crate::opschema::Val;
use rec::*;
use std::collections::BTreeMap;

pub use rules::Rules;

/// Handler result other than Ok. `Fail` is status 0xd (code, detail); the rest are the non-coded statuses of the binary.
#[derive(Clone, Debug, PartialEq)]
pub enum Res {
    /// status 0xd: coded failure, detail = (field << 16) | item.
    Fail(u16, u32),
    /// status 0xa: an internal "can't happen" error (admission must exclude it).
    Internal(&'static str),
    /// status 0xb: "an operation without a handler here" family.
    Unsupported(&'static str),
    /// status 0xe: state error of a typed get.
    State(&'static str),
    /// The spec does not decode this step; the model stops here instead of guessing.
    Gap(&'static str),
}
pub type R = Result<(), Res>;
pub fn fail<T>(code: u16, detail: u32) -> Result<T, Res> { Err(Res::Fail(code, detail)) }

/// Execution context of one tx (OPS-HANDLERS-1xx section 2).
#[derive(Clone, Debug)]
pub struct Ctx {
    pub height: u64,
    pub now_ms: u64,
    pub tx_id: B32,
    /// tx principal (zero for a bare key)
    pub principal: B32,
    /// actor tag: 0 bare key/wallet with principal zero, 1 wallet of the principal, 2 shared-account actor [INF], 3 grant
    pub actor_tag: u8,
    pub actor: Addr,
    pub key_id: B32,
    pub auth_ref: Option<B32>,
    pub rules: Rules,
    /// maxWork of the tx (the meter limit)
    pub max_work: u64,
    pub sig_work: u64,
    /// scopes of the grant the tx came through (actor tag 3), if any
    pub grant_scopes: Vec<(u16, B32)>,
    /// co-signer wallets (keep/leave) [INF: recovered from role-2 entries]
    pub cosigners: Vec<Addr>,
    /// MODEL hooks for inputs the spec leaves undecoded (docs/OPS-GAPS.md)
    pub hooks: Hooks,
}
#[derive(Clone, Debug, Default)]
pub struct Hooks {
    /// 0x113: the block's base fee for RU (`unitFee = base fee x 25,000`) and the currency in force (the reserve's asset); None = the handler cannot price the reserve (a Gap).
    pub merge_ru_fee: Option<u128>,
    pub merge_currency: B32,
    /// TDH weight of an address for `tdh::as_read` (proposal approvals); None = 0.
    pub tdh_weight: BTreeMap<Addr, u64>,
    /// 0x608 `TdhInputs::leaf_under` (V76.4): the node holds the TDH day lists of the poll's snapshot day (and the root matches). false = the node cannot answer, which is never a tx result.
    pub tdh_held: bool,
    /// 0x608: the voter wallet's leaf at the poll's snapshot day as `tdh::as_read` gives it: (cid, identity TDH); the ballot is keyed by the cid (official `polls::ballot`).
    pub tdh_leaf: BTreeMap<Addr, (B32, u64)>,
    /// `cap::cap` result for the rater (0x701); None = the cap cannot be computed (Gap).
    pub rating_cap: Option<u128>,
    /// `Credits::left` for 0x905.
    pub credits_left: Option<u32>,
    /// 0x701: when `rating_cap` is None, do not stop: skip the over-budget test (0x2702) and note it. Set by the forward executor, which has no TDH wallet leaves.
    pub cap_unchecked: bool,
    /// 0x701 by a grantee: MODEL guess of `rating::spend_grant` (budget of kind = matter, spent += growth of |value|, viaGrant = the grant). Off = Gap.
    pub guess_spend_grant: bool,
    /// 0x606 walk retry (spec 8.2; ON by default since V97 confirmed the vectors; false = a named Gap): `Room::test` refused 0x260d / 0x2603 with endedHeight >= the budget mark f2, so run `votes::walk` (releases the votes of ended decisions and inactive entries,
    /// 0609 f2 := height when the whole list was covered), `charge_walk` (examined x w0 + released x w1) and test again. [BIN, checked by the V97 vectors (29): no chain tx exercises it.]
    pub walk_retry: bool,
    /// 0x606 `entry::change`: the per-block ordinal counter (`wc4` of the entry) at the start of this tx; None = unknown, and a vote that grows an entry total stops with a `Gap` (spec EXECUTOR-0604-0605-0606 8.4).
    pub entry_ordinal: Option<u32>,
    /// 0x606 `vote::approve` probe knobs (docs/EXECUTOR.md 14zg); None = read `EXEC_APPROVE_*` from the environment (default: the modelled behaviour).
    pub approve: Option<vote::ApproveOpts>,
    /// POLICY_SET v2 (block 54,114): RU of the NEW_SIGNER's Receivable marker the envelope already wrote; the handler's fitted work (176,300, which contained it) is reduced by it, so the tx's RU stays the header's.
    pub policy_v2_marker_credit: u64,
    /// PENDING_CLAIM / AWARD_CLAIM (official `FeeStep::claim_reservation`, `fees::take_reserve`): the fee reserve section 6 holds out of the claimed total (0x903) or has already taken out
    /// of the claimable (0x905). 0 when the fee is not paid by the claim (sponsored, or no cover).
    pub claim_reserve: u128,
    /// 0x113: the signature entries after entry 0 beyond the first source consent (`signer::merge_signers`: p's other wallets, q's other wallets); each adds `per_entry_in` to the opWork.
    pub merge_extra_entries: u64,
}
impl Ctx {
    pub fn new(rules: Rules) -> Ctx {
        Ctx { height: 1000, now_ms: 1_700_000_000_000, tx_id: [7; 32], principal: Z32, actor_tag: 0, actor: [0; 20], key_id: Z32, auth_ref: None, rules, max_work: u64::MAX, sig_work: 90_000, grant_scopes: vec![], cosigners: vec![], hooks: Hooks { walk_retry: true, ..Hooks::default() } }
    }
    pub fn day(&self) -> u64 { self.now_ms / 86_400_000 }
}

/// One record write, in handler order (for the conformance vectors' `writes` lists).
#[derive(Clone, Debug, PartialEq)]
pub struct Write { pub tag: u16, pub key: Vec<u8>, pub removed: bool }

/// Working state of one tx: the store copy, the RU meter and the write log.
pub struct Exec {
    pub st: BTreeMap<Vec<u8>, Vec<u8>>,
    pub ctx: Ctx,
    /// base opWork + Meter::add charges
    pub work: u64,
    /// `Meter::wrote`: each written key's part of `newStateBytes` (`max(0, size now - size before the transaction)`, 0 once the key is deleted); `growth` is their sum
    counted: BTreeMap<Vec<u8>, u64>,
    /// each touched key's record size when the handler first touched it (the state before the transaction with the envelope's writes), 0 when absent
    before: BTreeMap<Vec<u8>, u64>,
    pub growth: u64,
    pub writes: Vec<Write>,
    pub notes: Vec<&'static str>,
    /// 0x903: the part of the reservation the handler held back from the claimed total (official `FeeStep::held_back`); `pay` needs it to equal the reserve.
    pub claim_held: u128,
}

pub fn record_size(k: &[u8], v: &[u8]) -> u64 { 64 + k.len() as u64 + v.len() as u64 }

impl Exec {
    pub fn new(st: BTreeMap<Vec<u8>, Vec<u8>>, ctx: Ctx, base_work: u64) -> Exec {
        Exec { st, ctx, work: base_work, counted: BTreeMap::new(), before: BTreeMap::new(), growth: 0, writes: vec![], notes: vec![], claim_held: 0 }
    }
    pub fn ru(&self) -> u64 { self.work.saturating_add(self.ctx.sig_work).saturating_add(50 * self.growth) }
    pub fn note(&mut self, n: &'static str) { if !self.notes.contains(&n) { self.notes.push(n); } }
    /// `Meter::add`: 0x1009 WORK_EXHAUSTED once RU exceeds maxWork.
    pub fn meter_add(&mut self, n: u64) -> R {
        self.work = self.work.saturating_add(n);
        if self.ru() > self.ctx.max_work { return fail(0x1009, 0); }
        Ok(())
    }
    pub fn get(&self, k: &[u8]) -> Option<&Vec<u8>> { self.st.get(k) }
    pub fn has(&self, k: &[u8]) -> bool { self.st.contains_key(k) }
    /// 0.3.30: `exec::meter::Metered` counts each key's part as `max(0, size now - size before the transaction)` and a delete resets it to 0 (a key unbound and bound again, as IDENTITY_MERGE does with the
    /// AddressBinding of q's wallet, grows nothing). Before 0.3.30 a delete only zeroed the counted size and the next write counted the whole record again (+160 bytes = 8,000 RU at block 54,963);
    /// `EXEC_METER_OFFICIAL=0` restores that.
    fn official_meter() -> bool { std::env::var("EXEC_METER_OFFICIAL").map_or(true, |v| v != "0") }
    pub fn put(&mut self, k: Vec<u8>, v: Vec<u8>) {
        let new = record_size(&k, &v);
        if Self::official_meter() {
            let before = *self.before.entry(k.clone()).or_insert_with(|| self.st.get(&k).map(|o| record_size(&k, o)).unwrap_or(0));
            let part = new.saturating_sub(before);
            let old = self.counted.insert(k.clone(), part).unwrap_or(0);
            self.growth = self.growth - old + part;
        } else {
            let old = *self.counted.entry(k.clone()).or_insert_with(|| self.st.get(&k).map(|o| record_size(&k, o)).unwrap_or(0));
            self.growth += new.saturating_sub(old);
            self.counted.insert(k.clone(), new);
        }
        self.writes.push(Write { tag: u16::from_be_bytes([k[0], k[1]]), key: k.clone(), removed: false });
        self.st.insert(k, v);
    }
    pub fn del(&mut self, k: &[u8]) -> bool {
        if let Some(o) = self.st.get(k) { let sz = record_size(k, o); self.before.entry(k.to_vec()).or_insert(sz); }
        let had = self.st.remove(k).is_some();
        if had {
            if Self::official_meter() {
                let old = self.counted.insert(k.to_vec(), 0).unwrap_or(0);
                self.growth -= old;
            } else {
                self.counted.insert(k.to_vec(), 0);
            }
            self.writes.push(Write { tag: u16::from_be_bytes([k[0], k[1]]), key: k.to_vec(), removed: true });
        }
        had
    }
    // ---- typed reads / writes of the families used by several handlers ----
    pub fn principal(&self, id: &B32) -> Option<Principal> { self.get(&key(0x0101, &[id])).and_then(|v| Principal::dec(v)) }
    pub fn put_principal(&mut self, id: &B32, p: &Principal) { self.put(key(0x0101, &[id]), p.enc()); }
    pub fn binding(&self, a: &Addr) -> Option<Binding> { self.get(&key(0x0102, &[a])).and_then(|v| Binding::dec(v)) }
    pub fn policy_record(&self, acct: &B32) -> Option<AccountPolicy> { self.get(&key(0x0109, &[acct])).and_then(|v| AccountPolicy::dec(v)) }
    pub fn balance(&self, kind: u8, holder: &B32, asset: &B32) -> u128 { self.get(&key(0x0901, &[&[kind], holder, asset])).and_then(|v| rd_u128(v)).unwrap_or(0) }
    pub fn set_balance(&mut self, kind: u8, holder: &B32, asset: &B32, amount: u128) {
        self.put(key(0x0901, &[&[kind], holder, asset]), u128_val(0x0901, amount));
    }
    /// `0001 Meta.tdhCycleCurrent`.
    /// `ratings::cap::cap(p)` (official `chain-exec/src/ratings/cap.rs`): p's bound wallets over the held TDH list of the applied day `Meta.tdhCycleCurrent`; 0 before the first day, None when that day's list is not held.
    pub fn tdh_cap(&self, p: &B32) -> Option<u128> {
        let day = self.meta_cycle()?;
        if day == 0 { return Some(0); }
        crate::day_roll::held_cap(day, &member::bound_wallets(self, p))
    }
    pub fn meta_cycle(&self) -> Option<u32> { self.get(&key(0x0001, &[])).and_then(|v| Rd::val(v)?.u32()) }
    /// `Meta` + `0d03 tdh_day` present: the `tdh::current_day` of the legacy create and proposal create.
    pub fn tdh_current_day(&self) -> Option<u32> {
        let d = self.meta_cycle()?;
        if self.has(&key(0x0d03, &[&d.to_be_bytes()])) { Some(d) } else { None }
    }
}

/// Accessor over a decoded op body.
pub struct Body<'a>(pub &'a Val);
impl<'a> Body<'a> {
    pub fn f(&self, name: &str) -> &'a Val {
        match self.0 {
            Val::Struct(fs) => fs.iter().find(|(n, _)| n == name).map(|(_, v)| v).unwrap_or_else(|| panic!("no field {name}")),
            _ => panic!("not a struct"),
        }
    }
    pub fn u(&self, name: &str) -> u128 { match self.f(name) { Val::Uint(x) => *x, v => panic!("{name}: not uint {v:?}") } }
    pub fn i(&self, name: &str) -> i128 { match self.f(name) { Val::Int(x) => *x, v => panic!("{name}: not int {v:?}") } }
    pub fn b32(&self, name: &str) -> B32 { match self.f(name) { Val::BytesN(b) => b.clone().try_into().expect("32 bytes"), v => panic!("{name}: {v:?}") } }
    pub fn addr(&self, name: &str) -> Addr { match self.f(name) { Val::Addr(a) => *a, v => panic!("{name}: {v:?}") } }
    pub fn bytes(&self, name: &str) -> Vec<u8> { match self.f(name) { Val::Bytes(b) | Val::BytesN(b) => b.clone(), v => panic!("{name}: {v:?}") } }
    pub fn bool(&self, name: &str) -> bool { match self.f(name) { Val::Bool(x) => *x, v => panic!("{name}: not bool {v:?}") } }
    pub fn s(&self, name: &str) -> String { match self.f(name) { Val::Str(s) => s.clone(), v => panic!("{name}: {v:?}") } }
    pub fn arr(&self, name: &str) -> Vec<Body<'a>> { match self.f(name) { Val::Arr(a) => a.iter().map(Body).collect(), v => panic!("{name}: {v:?}") } }
    pub fn raw_arr(&self, name: &str) -> &'a [Val] { match self.f(name) { Val::Arr(a) => a, v => panic!("{name}: {v:?}") } }
    pub fn opt(&self, name: &str) -> Option<Body<'a>> { match self.f(name) { Val::Opt(o) => o.as_ref().map(|b| Body(&**b)), v => panic!("{name}: {v:?}") } }
    pub fn opt_b32(&self, name: &str) -> Option<B32> { self.opt(name).map(|b| match b.0 { Val::BytesN(x) => x.clone().try_into().unwrap(), v => panic!("{v:?}") }) }
    pub fn opt_u(&self, name: &str) -> Option<u128> { self.opt(name).map(|b| match b.0 { Val::Uint(x) => *x, v => panic!("{v:?}") }) }
    pub fn opt_bytes(&self, name: &str) -> Option<Vec<u8>> { self.opt(name).map(|b| match b.0 { Val::BytesN(x) | Val::Bytes(x) => x.clone(), v => panic!("{v:?}") }) }
    // for array elements that are plain values
    pub fn as_u(&self) -> u128 { match self.0 { Val::Uint(x) => *x, v => panic!("{v:?}") } }
    pub fn as_b32(&self) -> B32 { match self.0 { Val::BytesN(b) | Val::Bytes(b) => b.clone().try_into().expect("32 bytes"), v => panic!("{v:?}") } }
    pub fn as_bytes(&self) -> Vec<u8> { match self.0 { Val::BytesN(b) | Val::Bytes(b) => b.clone(), v => panic!("{v:?}") } }
}

/// Base opWork per op (OPS-WIRE section 7, OPS-TABLE): `rule` = tx rule version. None = not executable at that rule.
pub fn base_op_work(op: u16, rule: u32) -> Option<u64> {
    let r6 = rule >= 6;
    Some(match op {
        0x101 => if r6 { 61300 } else { 27300 },
        0x102 => if r6 { 37300 } else { 10300 },
        // rule 10 identity extras: HANDLE_CLAIM's opWork also counts HandleTakeBack and the Handle it names, 2 reads of 3,700 (official chain-tx `work::operation_base`, `extras`; block 58570 real RU 183,950)
        // rule 8's handle limits add three reads to the opWork (Meta, IdentitySwitch, HandleClaimAt: official `handles::op_work_extra`, 3 x 3,700); the seasoned cap's wallets are charged at the claim's check after P40's checks 1 and 2 (`handle_claim`), a take-back or an early refusal pays only the base (blocks 75,471, 75,474: header RU differences of exactly these reads)
        0x103 => if rule >= 10 { 43800 + 7400 + 11100 } else if rule >= 8 { 43800 + 11100 } else if r6 { 43800 } else { 15700 },
        // official table (`official_work`, tests/official_work.rs): the shared-account ops are priced at their worst reads from rule 9 (wallet rules), the proposal ops from rule 10
        0x105 | 0x106 => if rule >= 9 { 32700 } else { 10700 },
        0x10b => if rule >= 9 { 43800 } else { 10700 },
        0x108 => if rule >= 10 { 108600 } else { 20000 },
        0x109 => if rule >= 10 { 30700 } else { 5000 },
        0x10a => if rule >= 9 { 50800 } else { 20300 },
        0x10c => if rule >= 10 { 62900 } else { 15000 },
        0x10d => 10300,
        0x10e => 20000,
        0x10f if r6 => 52300,
        0x110 if r6 => 56800,
        // rule 10 IDENTITY_MERGE (0.3.30, official `chain_tx::merges::{start_op_work, per_entry_in}`, commit bd0c606): 95,000 when the handler starts (the envelope's worst reads, thirteen present reads, four absent,
        // 15,300 of compute) and 9,800 for each entry after entry 0 (`per_entry`: its AddressBinding read 3,700 and Receivable absent 2,400, plus its wallet's AccountPolicy read 3,700 under wallet rules, rule 9),
        // one role-5 entry on chain = 104,800. The handler meters the rest (`h1xx::identity_merge`: caps, PtdhHolder reads, a moved wallet, each unit). Before 0.3.30 this was a FITTED 172,000 (387,250 before
        // 0.3.24) that also hid the role-5 signature's 90,000 sigWork and two PtdhHolder reads: no free parameter is left (docs/EXECUTOR.md update 15t).
        // `EXEC_MERGE_INCLUDE=0` (the 0.3.23 net-effect model) keeps its own fit, 297,250 (387,250 less the 90,000 of sigWork that is now charged).
        // IDENTITY_MERGE_STEP: `step_op_work` with principal zero, 33,600, less the two reserve reads the handler adds back at what it finds (`step_reserve_reads`, 7,400)
        0x114 if rule >= 10 => 26_200,
        0x113 if rule >= 10 => if h1xx::merge_inclusion() { h1xx::MERGE_START_WORK + h1xx::MERGE_PER_ENTRY } else { 297_250 },
        // rule 10 PROFILE_STATEMENT_SET / REMOVE [BIN 0.31.1]: `work::base_op_work_at` calls `v6_op_work(a, b, kinds [0, 1], 2, 2, 0, 10,300)` = 10,300 + 2a + max(4a + 3b, 5a + 2b)
        // with a = 3,700 (read) and b = 2,400 = 41,000; the four on-chain txs (57,137 / 57,142 / 57,148 / 57,635, each a new 173-byte 0106 row = 8,650) cost 139,650 = 90,000 + 41,000 + 8,650
        0x131 | 0x132 if rule >= 10 => 41_000,
        0x120 if r6 => 34700,
        0x121 if r6 => 39700,
        // rule 10 identity extras (official `identity_extras_op_work`): the reads of each op are inside these figures
        0x130 if rule >= 10 => 56200,
        0x112 if rule >= 10 => 50700,
        0x122 | 0x123 if rule >= 10 => 47100 + 2 * 5600,
        0x124 if rule >= 10 => 36000, // identity extras: the Delegation read and DELEGATION_SET's compute (official `identity_extras_op_work`)
        0x201 => if r6 { 37300 } else { 10300 },
        0x301 => if r6 { 57000 } else { 18200 },
        0x303 => if rule >= 18 { 50100 } else if r6 { 46400 } else { 15700 }, // rule 18 prices one more read (official table)
        // V50.1 base opWork of the other rule-7 ops (executed by `exec::{groups, waves, polls, decisions}`)
        0x401 if rule >= 7 => 45700,
        0x402 if rule >= 7 => 53100,
        0x403 if rule >= 7 => 50800,
        0x404 if rule >= 7 => 48800,
        0x501 if rule >= 7 => 53800,
        0x502 if rule >= 7 => 57100,
        0x503 if rule >= 7 => 40400,
        0x504 if rule >= 7 => 41400,
        0x604 if rule >= 7 => 62900,
        0x605 if rule >= 7 => 58200,
        0x606 if rule >= 7 => 103800,
        0x609 if rule >= 7 => 48100,
        0x60a if rule >= 7 => 59900,
        0x607 if rule >= 7 => 63900,
        0x608 if rule >= 7 => 55800,
        0x701 => if r6 { 71600 } else { 21500 },
        0x901 => 55300,
        0x902 => 12800,
        0x903 => if rule >= 11 { 27300 } else { 10300 }, // rule 11 opens the pending-credit claim at its worst reads (official table)
        0x904 => if r6 { 26200 } else { 10300 },
        0x905 => if r6 { 22500 } else { 10300 },
        _ => return later::base_work(op, rule),
    })
}

/// Result of `run::apply`.
#[derive(Clone, Debug, PartialEq)]
pub enum Status {
    Ok,
    /// rejected by `Op::check` (admission), before any handler
    CheckReject(u16, u32),
    Fail(u16, u32),
    Internal(&'static str),
    Unsupported(&'static str),
    State(&'static str),
    Gap(&'static str),
}
#[derive(Clone, Debug)]
pub struct Outcome {
    pub status: Status,
    /// ordered writes (empty unless Ok)
    pub writes: Vec<Write>,
    /// base opWork + 12 x len(0109) + Meter::add (no signature work)
    pub work: u64,
    /// state growth in bytes (only growth is charged)
    pub growth: u64,
    /// RU without signature work = work + 50 x growth
    pub ru: u64,
    /// model-only simplifications taken on this path
    pub notes: Vec<&'static str>,
    /// 0x903: what the handler held back of the claimed total for the fee
    pub claim_held: u128,
}
