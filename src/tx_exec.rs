//! Section-6 transactions in the executor (spec STATE-TRANSITION V17, V48, OPS-HANDLERS-4xx-9xx section 15, FEE-MARKET 5):
//! the ops the spec defines end to end are 0x901 BALANCE_TRANSFER from a bare wallet (principal 0, secp256k1, fee mode 3) to an address
//! word, and 0x301 CAPABILITY_GRANT of a key (granteeKind 1) by a principal-bound secp256k1 wallet (V48, `grant_tx`), success paths. Everything else is refused with `unsupported: <what>` (an `Unsupported` error, shown by `meme-node execute` as the
//! divergence kind) instead of being guessed; a tx that makes the block invalid is an `InvalidTx`.
//!
//! Order of one tx (V17.4): envelope overlay (`0202` nonce + 1, `0904` prove marker of a first-time bare wallet), handler overlay (credit the
//! recipient first, number a new address, then debit the sender), RU = sigWork + opWork + 50 x new state bytes, `fees::pay` (debit the fee
//! from the sender, credit FEE_POOL kind 0xb and `0a07.unassigned`; at block end `unassigned` moves into the block's own `0a06` share, [verified] by
//! the state root of 39596; the payout and the share are `fee_block_end`; `credit_fees` (tip) is not modelled),
//! result leaf `(txId, 0, 0, fee, ru)`. Then the fee market `0a05` of the block from the bytes and RU used.
use crate::hash::*;
use crate::predict_sys::{key, u64at, val, Ov};
use crate::tx::{parse_tx, tx_id, tx_sender, Op};
use std::fmt;

pub const NATIVE_ASSET: &str = "805b35235135136ad5839eac3681ad25542413fad4eb1b6d19e9f491d047872e";
use crate::nontransfer_model::{base_op_work, SIG_SECP256K1 as SIG_WORK, STATE_RU_PER_BYTE as RU_PER_NEW_BYTE};
/// FEE_MARKET 2: (resource id, min base fee, target per slot, max per block, divisor). Divisor 8 from the tx-less decay `price / 8`.
const MARKET: [(u8, u128, u64, u64, u128); 2] = [(1, 1_600_000_000_000, 8_192, 15_760, 8), (2, 16_000_000_000, 10_000_000, 20_000_000, 8)];

/// The tx (or its kind) is outside what the spec defines; nothing was written for the block.
#[derive(Debug)]
pub struct Unsupported(pub String);
impl fmt::Display for Unsupported {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "unsupported: {}", self.0)
    }
}
impl std::error::Error for Unsupported {}

/// The tx makes the block invalid (admission or `Fee::charge` reject).
#[derive(Debug)]
pub struct InvalidTx(pub String);
impl fmt::Display for InvalidTx {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid block: {}", self.0)
    }
}
impl std::error::Error for InvalidTx {}

fn unsupported<T>(s: impl Into<String>) -> anyhow::Result<T> {
    Err(Unsupported(s.into()).into())
}
fn invalid<T>(s: impl Into<String>) -> anyhow::Result<T> {
    Err(InvalidTx(s.into()).into())
}

/// Who pays the fee of a principal-bound tx. 0.27.1 (rules 1..=6): the signer wallet. 0.29.0 adds a fee-cover layer (`chain_exec::fees::cover`,
/// STATE-TRANSITION V48.6 [BIN, not decoded]) that, under `Rules::waves()` (rule 7), debits the **anchor wallet** of the tx principal (`0101` value +10)
/// instead. Which of the two the chain does at the first rule-7 grant is not known yet, so it is a switch (`meme-node execute --fee-cover`);
/// the default `ByRule` takes what V48.6 says is most likely: the anchor at rule 7 and above, the signer below. The two differ only when the signer
/// is not the anchor. Kinds 1 and 15 of the 0901 balance, which `cover` also reads, are not modelled (gap: only the kind-2 balance is debited).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FeeCover {
    #[default]
    ByRule,
    Signer,
    Anchor,
    /// STATE-TRANSITION V51.2 (rule 7, plain wallet): the signer pays unless its kind-1 funds are below the fee, then the principal's anchor pays. The kind
    /// debited afterwards is open (V51.4): kind 2 is taken (V48.6). Modes 0x12 (list, kind 0xf) and 0x14 (delivery) are not modelled (never a 0x301 payer).
    Waves,
    /// STATE-TRANSITION V52 (`fee_cover::cover`): faithful 0.29.0 fee cover: the principal's kind-1 funds pay unless they are below the reserve, then (rule 7, identity
    /// principal) the anchor (session key) or the signer (wallet) pays from its kind-2 balance; faults are invalid blocks; a session key spends its capability budget.
    V52,
}
impl FeeCover {
    /// The payer rule for a tx of rule version `rule`.
    pub fn resolve(self, rule: u32) -> FeeCover {
        match self {
            // rule 6 (the identity phase, 43,511..): the principal's kind-1 funds already pay a principal-bound tx (checked on the real chain: 37,415..=46,327 all match with it, the
            // signer-pays reading fails at 44,988, the first principal-bound tx after the transfer that funded the principal)
            FeeCover::ByRule if rule >= 6 => FeeCover::V52,
            FeeCover::ByRule => FeeCover::Signer,
            x => x,
        }
    }
    pub fn parse(s: &str) -> Option<FeeCover> {
        Some(match s {
            "by-rule" | "default" => FeeCover::ByRule,
            "signer" => FeeCover::Signer,
            "anchor" => FeeCover::Anchor,
            "waves" => FeeCover::Waves,
            "v52" => FeeCover::V52,
            _ => return None,
        })
    }
}

/// Fee payer facts of one executed tx, for the first-divergence report: which wallet was charged and which wallets the alternative would have charged.
#[derive(Debug, Clone, PartialEq)]
pub struct FeeHint {
    pub tx_id: B32,
    pub signer: [u8; 20],
    /// the principal's anchor wallet (principal-bound txs only)
    pub anchor: Option<[u8; 20]>,
    /// the wallet whose kind-2 balance was debited
    pub payer: [u8; 20],
    pub mode: FeeCover,
    /// signer's 0901 kind-1, kind-2 and kind-0xf balances and the fee, for the report (V51: funds of a plain wallet are kind 1, a list payer's kind 0xf)
    /// the tx principal and the V52 payer class (4 = principal kind 1, 2 = kind 2 of `payer`)
    pub principal: Option<B32>,
    pub payer_class: Option<u8>,
    pub signer_kind1: u128,
    pub signer_kind2: u128,
    pub signer_kind_f: u128,
    pub fee: u128,
}

/// 0901 key (family, kind, holder word, asset) -> holder's address when it is an address word.
fn holder20(k: &[u8]) -> Option<[u8; 20]> {
    (k.len() == 67 && k[..2] == [0x09, 0x01] && k[3..15] == [0u8; 12]).then(|| k[15..35].try_into().unwrap())
}

/// `ab12cd34..` : the first 4 bytes of an address, the rest redacted.
fn redact(a: &[u8; 20]) -> String {
    format!("{}..", hex::encode(&a[..4]))
}

/// For each 0901 key whose predicted value differs from the real commit: does the holder equal the signer or the anchor of a tx of the block? (first 4 bytes only)
pub fn describe_fee_keys(pred: &[(Vec<u8>, Option<Vec<u8>>)], real: &std::collections::BTreeMap<Vec<u8>, Option<Vec<u8>>>, hints: &[FeeHint]) -> Vec<String> {
    let pm: std::collections::BTreeMap<&Vec<u8>, &Option<Vec<u8>>> = pred.iter().map(|(k, v)| (k, v)).collect();
    let mut keys: Vec<&Vec<u8>> = pm.keys().copied().chain(real.keys()).filter(|k| k.len() == 67 && k[..2] == [0x09, 0x01]).collect();
    keys.sort();
    keys.dedup();
    let mut out = vec![];
    for k in keys {
        let (p, r) = (pm.get(k).map(|x| (*x).clone()), real.get(k).cloned());
        if p == r {
            continue;
        }
        let kind = k[2];
        let who = match holder20(k) {
            None if k.len() == 67 && k[2] == 1 && hints.iter().any(|h| h.principal.map_or(false, |p| p[..] == k[3..35])) => "kind 1 holder equals the tx principal (V52 class 4)".to_string(),
            None => "holder is not an address word".to_string(),
            Some(a) => {
                let mut tags = vec![];
                for h in hints {
                    if h.signer == a { tags.push("signer"); }
                    if h.anchor == Some(a) { tags.push("anchor"); }
                    if h.payer == a { tags.push("charged payer"); }
                }
                tags.dedup();
                let t = if tags.is_empty() { "neither signer nor anchor".to_string() } else { format!("equals the {}", tags.join(" + ")) };
                let kinds = hints.iter().filter(|h| h.signer == a).map(|h| format!(" [signer balances kind1 {} kind2 {} kind0xf {}, fee {}]", h.signer_kind1, h.signer_kind2, h.signer_kind_f, h.fee)).next().unwrap_or_default();
                let km = match kind { 1 => "kind 1 (wallet funds, V51 class 4)", 2 => "kind 2 (single payer 0x13 / V48.6)", 0x0f => "kind 0xf (list payer 0x12)", _ => "other kind" };
                format!("{km} holder {} {t}{kinds}", redact(&a))
            }
        };
        let val = |v: &Option<Option<Vec<u8>>>| match v { Some(Some(b)) if b.len() == 20 => u128::from_be_bytes(b[4..20].try_into().unwrap()).to_string(), Some(None) => "delete".into(), None => "absent".into(), _ => "?".into() };
        out.push(format!("0901 {who}: predicted {} real {}", val(&p), val(&r)));
    }
    out
}

/// What the block's transactions did, to be compared with the header (resources used, results root).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct TxReport {
    pub used_bytes: u64,
    pub used_ru: u64,
    pub fee_total: u128,
    /// (txId, code, detail, fee, computation)
    pub results: Vec<(B32, u128, u128, u128, u128)>,
    pub results_root: B32,
    /// One per executed tx (the fee payer and the alternatives), for the divergence report.
    pub fee_hints: Vec<FeeHint>,
    /// model notes of the executed txs (guesses taken, checks skipped), printed by `execute -v`
    pub notes: Vec<String>,
}

pub fn native_asset() -> B32 {
    let mut a = [0u8; 32];
    a.copy_from_slice(&hex::decode(NATIVE_ASSET).unwrap());
    a
}

/// `K(T("6529.SystemAccount.v1") || K("FEE_POOL"))` (3be96b3d..1162).
pub fn fee_pool() -> B32 {
    k(&[&t("6529.SystemAccount.v1"), &k(&[b"FEE_POOL"])])
}

fn put_grow(ov: &mut Ov, k: Vec<u8>, v: Vec<u8>, grow: &mut u64) {
    if ov.get(&k).is_none() {
        *grow += 64 + k.len() as u64 + v.len() as u64;
    }
    ov.put(k, v);
}

/// Present and absent read prices of the shipped table (`PriceTable::W1`, official `work::sponsor`): `sponsorWork` = 3 reads (mode 1) or 2 reads (+ one absent read from rule 12) in mode 2.
const SPONSOR_READ_RU: u64 = 3_700;
const SPONSOR_ABSENT_RU: u64 = 2_400;

/// The official definition of rule version `rv` (`data/official-rule-defs.json`); an unmodelled rule never reaches here (6..=MAX_RULE are checked first).
fn rule_def_of(rv: u32) -> &'static crate::rule_defs::RuleDef {
    crate::rule_defs::rule_def(rv).expect("a modelled rule version has a definition")
}

/// Steps 5 of the official admission, re-expressed in `envelope`: the header and the signature list against the rule's definition. A refusal is an invalid transaction (the block could not hold it);
/// a path of the official code that is not modelled is a named `unsupported`. Compared with the official functions over every rule set by `tests/official_envelope.rs`.
fn envelope_precheck(x: &crate::tx::SignedTx, rv: u32, opname: &str) -> anyhow::Result<()> {
    use crate::envelope::{check_header, check_signature_list, Hdr, Outcome};
    let d = rule_def_of(rv);
    let h = Hdr::from(&x.env);
    let res = check_header(&h, x.op_type, x.op_version, d).and_then(|_| check_signature_list(&h, x.op_type, x.op_version, &x.signatures, None, d));
    match res {
        Ok(()) => Ok(()),
        Err(Outcome::Reject(r)) => invalid(format!("{opname}: the envelope is refused at admission with 0x{:04x} detail 0x{:x} (official envelope::admit, rule {rv})", r.code, r.detail)),
        Err(Outcome::Gap(g)) => unsupported(format!("{opname}: {g}")),
    }
}

fn bal(ov: &Ov, k: &[u8]) -> Option<u128> {
    ov.get(k).filter(|v| v.len() == 20).map(|v| u128::from_be_bytes(v[4..20].try_into().unwrap()))
}

fn price(ov: &Ov, kind: u8) -> Option<u128> {
    ov.prior.get(&[0x0a, 0x05, kind]).filter(|p| p.len() >= 20).map(|p| u128::from_be_bytes(p[p.len() - 16..].try_into().unwrap()))
}

/// `Fee::charge` + `fees::pay` (V17.4/V17.5): fee = bytes x p1 + RU x p2 + tip x RU with the tip capped by maxFee; the payer's kind-2 balance (`payer_bal`, after the
/// handler's own debit) pays it, FEE_POOL kind 0xb and `0a07.unassigned` receive it. Returns the fee.
fn charge_fee(ov: &mut Ov, payer_key: Vec<u8>, payer_bal: u128, e: &crate::tx::Envelope, tx_len: usize, ru: u64, (p1, p2): (u128, u128)) -> anyhow::Result<u128> {
    let Some((fee, _)) = crate::nontransfer_model::charge(tx_len as u64, ru, p1, p2, e.max_fee, e.tip_per_ru, e.max_work, 0) else {
        return invalid("maxFee below the base fee (Fee::charge reject 8)");
    };
    if payer_bal < fee {
        return invalid("payer balance below the fee (Fee::charge reject 8)");
    }
    ov.put(payer_key, val(0x0901, &[&(payer_bal - fee).to_be_bytes()]));
    // fees::pool_add (V17.5 route "zero": FEE_POOL kind 0xb balance and 0a07.unassigned); the awards::credit_fees route is not modelled
    pool_add(ov, fee)?;
    Ok(fee)
}

/// Switches for what the spec leaves undecoded. Default (all off): the tx stops with a named `unsupported:`. On: a MODEL guess, for a diagnostic run only
/// (`meme-node execute --guess lanes-used,spend-grant`); the divergence report then shows which guessed record was wrong.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Guess {
    /// first use of a nonce lane by a session key bumps `0201.lanesUsed` (STATE-FAMILIES-A 0201 meaning; `nonce::set_next` is only "write?" in the code paths)
    pub lanes_used: bool,
    /// `rating::spend_grant` of a grantee: budget of kind = matter, spent += growth of |value|, viaGrant = the grant
    pub spend_grant: bool,
    /// day roll (`day_roll`): no rating job and no vote job is ever opened, so the rating scan needs no `cap::cap` and the vote scan no credit data. Diagnostic only: the
    /// first rater over its cap on the real chain makes the state root differ.
    pub roll_no_jobs: bool,
    /// day roll (`day_roll::RUN_QUEUE_TAKES_FIRST_ON_ZERO_BUDGET` flipped): `items::run_queue` refuses its first item on a zero budget, so a daily apply that finds nothing left
    /// after `attest::clean` slips by one block (V74.5 open).
    pub roll_apply_slips: bool,
    /// the block's EntryOrdinal when the transactions start: the vote scan's job steps run in the system step before the txs and each `entry::change` there takes one (V95 8.4, V96 2); set by `state_predict` from `RollOut::entry_changes`
    pub ordinal_start: u32,
}
impl Guess {
    pub fn parse(s: &str) -> Option<Guess> {
        let mut g = Guess::default();
        for p in s.split(',').map(str::trim).filter(|p| !p.is_empty() && *p != "none") {
            match p {
                "lanes-used" => g.lanes_used = true,
                "spend-grant" => g.spend_grant = true,
                "roll-no-jobs" => g.roll_no_jobs = true,
                "roll-apply-slips" => g.roll_apply_slips = true,
                "all" => g = Guess { lanes_used: true, spend_grant: true, roll_no_jobs: true, roll_apply_slips: false, ordinal_start: 0 },
                _ => return None,
            }
        }
        Some(g)
    }
}

fn pool_add(ov: &mut Ov, fee: u128) -> anyhow::Result<()> {
    let native = native_asset();
    let pk = key(0x0901, &[&[0x0b], &fee_pool(), &native]);
    let Some(pb) = bal(ov, &pk) else { return unsupported("no FEE_POOL balance record in the pre-state") };
    ov.put(pk, val(0x0901, &[&(pb + fee).to_be_bytes()]));
    let Some(mut v7) = ov.get(&[0x0a, 0x07]).filter(|v| v.len() == 36) else { return unsupported("no 0a07 record") };
    let un = u128::from_be_bytes(v7[20..36].try_into().unwrap()) + fee;
    v7[20..36].copy_from_slice(&un.to_be_bytes());
    ov.put(vec![0x0a, 0x07], v7);
    Ok(())
}

/// `fee_cover::CoverView` over the overlay.
struct OvView<'a, 'b>(&'a Ov<'b>);
impl crate::fee_cover::CoverView for OvView<'_, '_> {
    fn bal(&self, kind: u8, holder: &B32) -> u128 {
        bal(self.0, &key(0x0901, &[&[kind], holder, &native_asset()])).unwrap_or(0)
    }
    fn principal(&self, id: &B32) -> Option<(u8, [u8; 20])> {
        self.0.get(&crate::exec::rec::key(0x0101, &[id])).and_then(|v| crate::exec::rec::Principal::dec(&v)).map(|p| (p.kind, p.anchor))
    }
    fn fee_budget(&self, a: &B32) -> Option<(u128, u128)> {
        let c = self.0.get(&crate::exec::rec::key(0x0301, &[a])).and_then(|v| crate::exec::rec::Capability::dec(&v))?;
        c.budgets.iter().find(|b| b.0 == 4 && b.1 == native_asset()).map(|b| (b.2, b.3))
    }
    fn delivery(&self, _w: &B32) -> u128 {
        0
    }
}

/// Principal-bound txs: 0x301 CAPABILITY_GRANT of a key (V48) and 0x701 RATING_SET (V55), signed by a wallet bound to the principal (keyType 1, secp256k1) or by an
/// ed25519 session key (keyType 2, `authRef` = its grant). Order (V17.4, V52.1): admission (signature, validity window, session-key ladder `check_session_key`:
/// 0201 active and its grant = authRef, capability live and in its window, op in the capability's ops), nonce check, V52 `cover` (payer, reserve, faults), envelope
/// (`0202` + 1), handler (`exec::run::apply`: `Op::check` then the handler on the keys it reads), RU = sigWork + opWork (+ 12 x len(0109)) + meters + 50 x new
/// bytes, `Fee::charge`, `pay` (net debit of the payer, FEE_POOL, `0a07`, a session key's capability budget kind 4 `spent` += fee).
/// Keys the unbinding of wallet `w` from identity `p` reads (`exec::extras::remove_effects`, `exec::member::{unlist, log_append, lowest_bound}`): the wallet's binding, LeftAt and the log head, the identity's wallet rows
/// (0103) with each wallet's binding and BOUND_ADDRESS number, its BoundAt slots (010a), the pTDH summary (0816), the control list (011e), the validator seat (0134) and the rows `unbind` checks for a Gap.
fn want_unbind(ov: &Ov, want: &mut Vec<Vec<u8>>, p: &B32, w: &[u8; 20]) {
    use crate::exec::rec::{addr_word, key as ekey};
    want.extend([ekey(0x0102, &[w]), ekey(0x0114, &[w]), ekey(0x0117, &[]), ekey(0x0918, &[p]), ekey(0x0c12, &[p]), ekey(0x0c12, &[&addr_word(w)]), ekey(0x0816, &[&[1], p]), ekey(0x011e, &[p]), ekey(0x0134, &[p]),
        ekey(0x0101, &[p]), ekey(0x0109, &[p]), ekey(0x0103, &[p, w])]);
    for kv in ov.scan(&ekey(0x0103, &[p])) {
        let a: [u8; 20] = kv.0[kv.0.len() - 20..].try_into().unwrap();
        want.extend([ekey(0x0102, &[&a]), ekey(0x0005, &[&[5], p, &addr_word(&a)])]);
        want.push(kv.0);
    }
    for i in 0..16u8 { want.push(ekey(0x010a, &[p, &[i]])); }
    // a policy that names the wallet, or a pending change, is read as a policy (the members' bindings are the policy's)
    if let Some(ap) = ov.get(&ekey(0x0109, &[p])).and_then(|v| crate::exec::rec::AccountPolicy::dec(&v)) {
        for m in ap.policy.members.iter().chain(ap.pending.iter().flat_map(|pe| pe.policy.members.iter())) {
            if let Some(a) = crate::exec::rec::word_addr(&m.1) { want.push(ekey(0x0102, &[&a])); }
        }
    }
}
/// Keys an IDENTITY_MERGE / IDENTITY_MERGE_STEP of source `from` into `p` reads and writes (the stages' rows included), signed by `signer20`.
fn want_merge(ov: &Ov, want: &mut Vec<Vec<u8>>, from: &B32, p: &B32, signer20: &[u8; 20], native: &B32, slot_ms: u64) {
    let native = *native;
    let signer20 = *signer20;
    use crate::exec::rec::{addr_word, key as ekey};
    let (from, p) = (*from, *p);
        // the source principal, its wallets (0102 / 0103 / 010a rows, 0114), the destination's slots and counter, the log head, Meta, and the rows `unbind` checks for a Gap
            want.extend([ekey(0x0101, &[&from]), ekey(0x0003, &[&[5], &p]), ekey(0x0117, &[]), ekey(0x0001, &[]), ekey(0x011c, &[]), ekey(0x0918, &[&from]), ekey(0x0109, &[&from]), ekey(0x0c12, &[&from])]);
        // the rows the official handler and its first units read: MergeWork of both sides and the singleton, a running reduction, the six RaterBudgets, q's GRANT counter, its leftover, routes, fee allowance,
        // the payer's address balance (the reserve is held from it) and q's 64 statement slots
        // stage 7's handle unit: q's 0104 row (deleted) and the expiry queue's head and the day bucket of the cooldown's end (`queue::add`)
        want.push(ekey(0x0104, &[&from]));
        if let Some(qq) = ov.get(&ekey(0x0101, &[&from])).and_then(|v| crate::exec::rec::Principal::dec(&v)) {
            if !qq.handle.is_empty() { want.push(crate::exec::h1xx::handle_key(&qq.handle)); }
        }
        want.extend(queue1_keys(ov, slot_ms, slot_ms + crate::merge_ratings::HANDLE_COOLDOWN_MS));
        want.extend([ekey(0x0113, &[&p]), ekey(0x0113, &[&from]), ekey(0x0113, &[]), ekey(0x0709, &[]), ekey(0x0003, &[&[7], &from]), ekey(0x0901, &[&[1], &from, &native]), ekey(0x0907, &[&from, &[0u8; 32]]), ekey(0x0130, &[&from]),
            ekey(0x0901, &[&[2], &addr_word(&signer20), &native])]);
        for x in [&from, &p] {
            for m in 1..=3u8 {
                want.push(ekey(0x0703, &[x, &[m]]));
            }
        }
        for slot in 1..=64u8 {
            want.push(crate::exec::statements::statement_key(&from, slot));
        }
        // docs/EXECUTOR.md 15q: the rows stages 4 and 5 read and write when either side gave ratings: both sides' rating lists (0706 slot, 0701 rating, 0702 link, the target's 0704 totals under the category and
        // ALL), p's rows for each target q rated (a moved rating adds to them), the rating scan 0708 and the wave count 070a, the last slots of the matters' rater lists (0707, with the rater's 0703: the swap of
        // a rater leaving a list), and the wave records (0501) of matter 3, which name the controller
        want.extend([ekey(0x0708, &[]), ekey(0x070a, &[&[3]])]);
        for m in 1..=3u8 {
            let raters = if m == 3 { ov.get(&ekey(0x070a, &[&[3]])).and_then(|v| crate::exec::rec::Rd::val(&v)?.u32()).unwrap_or(0) }
                else { ov.get(&ekey(0x0708, &[])).and_then(|v| crate::day_roll::RatingScan::dec(&v)).map(|s| if m == 1 { s.raters1 } else { s.raters2 }).unwrap_or(0) };
            for x in [&from, &p] {
                if let Some(rb) = ov.get(&ekey(0x0703, &[x, &[m]])).and_then(|v| crate::exec::rec::RaterBudget::dec(&v)) {
                    want.push(ekey(0x0707, &[&[m], &rb.rater_index.to_be_bytes()]));
                }
                for (k, v) in ov.scan(&ekey(0x0706, &[x, &[m]])) {
                    if v.len() != 69 { continue; }
                    let (tk, target, cat) = (&v[4..5], &v[5..37], &v[37..69]);
                    for who in [&from, &p] {
                        want.push(ekey(0x0701, &[who, &[m], tk, target, cat]));
                        want.push(ekey(0x0702, &[tk, target, &[m], cat, who]));
                    }
                    for c in [cat, &[0xffu8; 32][..]] {
                        want.push(ekey(0x0704, &[tk, target, &[m], c]));
                    }
                    if m == 3 { want.push(ekey(0x0501, &[target])); }
                    want.push(k);
                }
            }
            // the last slots of the matter's rater list and their budgets (a rater leaving the list is replaced by the last)
            for j in 0..4u32 {
                let Some(i) = raters.checked_sub(1 + j) else { break };
                let k = ekey(0x0707, &[&[m], &i.to_be_bytes()]);
                if let Some(v) = ov.get(&k) { if v.len() == 36 { want.push(ekey(0x0703, &[&v[4..36], &[m]])); } }
                want.push(k);
            }
        }
        for kv in ov.scan(&ekey(0x0103, &[&from])) {
            let w: [u8; 20] = kv.0[kv.0.len() - 20..].try_into().unwrap();
            want.extend([ekey(0x0102, &[&w]), ekey(0x0114, &[&w]), ekey(0x0c12, &[&addr_word(&w)]), ekey(0x0816, &[&[2], &addr_word(&w)])]);
            want.push(kv.0);
        }
        // the pTDH row's PtdhHolder reads (checks 7 and 8 read q's and p's; each moved wallet's)
        want.extend([ekey(0x0816, &[&[1], &from]), ekey(0x0816, &[&[1], &p])]);
        for pid in [&from, &p] {
            for i in 0..=255u8 {
                let k = ekey(0x010a, &[pid, &[i]]);
                if ov.get(&k).is_none() { break; }
                want.push(k);
            }
        }
        for kv in ov.scan(&ekey(0x0103, &[&p])) {
            want.push(kv.0);
        }
}
/// Keys the control rule's change reads and writes for principal `p` (`exec::control`): Meta, ControlPending (and every change it lists, the lapsed ones are deleted by `settle_lapsed` / `propose`), the id the
/// change would take from `tx_id` and the queue rows of its CONTROL_DUE item.
fn want_control(ov: &Ov, want: &mut Vec<Vec<u8>>, p: &B32, tx_id: &B32, op: u16, slot_ms: u64) {
    use crate::exec::rec::key as ekey;
    want.extend([ekey(0x0001, &[]), ekey(0x011e, &[p]), crate::exec::control::change_key(&crate::exec::ids::object_id(tx_id, 0, op))]);
    if let Some(l) = ov.get(&ekey(0x011e, &[p])).and_then(|v| crate::exec::control::Pending::dec(&v)) {
        for id in l.changes.iter().chain(l.lapsed.iter()) { want.push(crate::exec::control::change_key(id)); }
    }
    want.extend(queue1_keys(ov, slot_ms, slot_ms.saturating_add(crate::exec::control::DELAY_MS)));
}
/// Keys `handle::claim` / `identity_extras::give_up` read for principal `p` (rule 10, E7 / E15): `HandleTakeBack[p]` and the handle it names.
fn want_take_back(ov: &Ov, want: &mut Vec<Vec<u8>>, p: &B32) {
    use crate::exec::rec::key as ekey;
    want.push(crate::exec::extras::take_back_key(p));
    if let Some(v) = ov.get(&crate::exec::extras::take_back_key(p)) {
        if let Some(h) = crate::exec::rec::Rd::val(&v).and_then(|mut r| r.bytes()).and_then(|b| String::from_utf8(b).ok()) { want.push(crate::exec::h1xx::handle_key(&h)); }
    }
    let _ = ekey;
}

/// Keys `queue_add` (queue 1) reads for an item due at `due`: the head `1101` and the bucket row `1104` of `max(head bucket, day(due))`
/// (the head bucket being day(now) for an empty queue).
/// Ops of 0.29.0 whose body wire is taken from the registry strings of V65.1 (field names and widths; the order is the order listed there): a signer that does not
/// recover is `unsupported`, never `invalid`.
const NEW_WIRE_OPS: [u16; 4] = [0x607, 0x608, 0x609, 0x60a];
/// Ops a bare wallet (principal 0) may carry besides the BalanceTransfer: IDENTITY_CREATE, DELEGATION_SET, DELEGATION_REVOKE (actor tag 0).
const BARE_OPS: [u16; 29] = [0x114, 0x101, 0x120, 0x121, 0x124, 0x112, 0x122, 0x123, 0x903, 0x904, 0x905, 0xa01, 0xa02, 0xb01, 0xb02, 0xb03, 0xb04, 0xb05, 0x1004, 0x1005, 0x1009, 0x609, 0x60a, 0x1001, 0x1002, 0x1409, 0x140a, 0x1413, 0x140c];
/// Ops whose signature list may carry co-signers (role 2, secp256k1): the shared-account ops (official `signer.rs`, `cosigner_reads_for`). Admission of the list itself is `envelope::check_signature_list`.
const COSIGN_OPS: [u16; 6] = [0x106, 0x10a, 0x10b, 0x108, 0x109, 0x10c];
/// Ops no shipped rule set runs (official `Rules::accepts_op` is false for them at every rule version 1..19, `data/official-op-work.json`), or runs only from a later rule: the tx is refused at admission.
const GATED_OPS: [u16; 24] = [0x902, 0x903, 0x10d, 0x10e, 0x106, 0x108, 0x109, 0x10a, 0x10b, 0x10c, 0xa01, 0xa02, 0x603, 0x610, 0x611, 0xb01, 0xb02, 0xb03, 0xb04, 0xb05, 0x1401, 0x1004, 0x1005, 0x1009];
/// A (op, opVersion) that Rule Set 20 accepts and rule 19 did not, for an operation rule 19 also has.
fn is_new_form(op: u16, ver: u16) -> bool {
    use crate::exec::official_work::op_work;
    op_work(20, op, ver).is_some() && op_work(19, op, ver).is_none() && op_work(19, op, 1).is_some()
}
fn queue1_keys(ov: &Ov, slot_ms: u64, due: u64) -> Vec<Vec<u8>> { queue_keys(ov, slot_ms, due, 1) }
/// The head and bucket keys of queue `q` an item due at `due` reads (`member::queue_add`).
fn queue_keys(ov: &Ov, slot_ms: u64, due: u64, q: u8) -> Vec<Vec<u8>> {
    let head = ov.get(&[0x11, 0x01, q]).and_then(|v| (v.len() == 28).then(|| u64::from_be_bytes(v[4..12].try_into().unwrap())));
    let day = |ms: u64| ms / 86_400_000;
    let mut out = vec![vec![0x11, 0x01, q]];
    for hb in [head.unwrap_or(day(slot_ms)), day(slot_ms)] {
        let mut kb = vec![0x11, 0x04, q];
        kb.extend(hb.max(day(due)).to_be_bytes());
        out.push(kb);
    }
    out
}

/// Refused with a named `unsupported:` (never guessed): a policy account whose co-signers must sign, a failed handler (its leaf and RU are never seen on chain),
/// a grant to a principal, a RATING_SET of targetKind 2, `check_scope`, the undecoded `spend_grant` and (without `Guess`) the `lanesUsed` bump; the ed25519
/// message is taken to be the txId digest [INF: `envelope::resolve` 0x103340560 is not decoded]; a signature that does not verify is `unsupported`, not invalid.
#[allow(clippy::too_many_arguments)]
/// Diagnostic knob `EXEC_RU_DELTA=<height>:<delta>[,<height>:<delta>...]` (delta signed): adds the delta to the RU the model gives the tx of that block, so a replay can pass the blocks whose RU
/// the model is known to miss (the spec's RU gaps) and show the next, independent failure. Never set in production; the fee follows the changed RU.
/// Deltas found by `EXEC_RU_AUTO` (execute run): block height -> header RU minus the model's RU of its single transaction.
pub static RU_AUTO: std::sync::Mutex<std::collections::BTreeMap<u64, i64>> = std::sync::Mutex::new(std::collections::BTreeMap::new());
/// Heights whose `RU_AUTO` delta was already applied to a tx: a block with several txs takes the delta once, on its first tx (diagnostic; the split between the txs is unknown).
pub static RU_AUTO_USED: std::sync::Mutex<std::collections::BTreeSet<u64>> = std::sync::Mutex::new(std::collections::BTreeSet::new());

/// RU the rule-9 IDENTITY_JOIN meters beyond the rule-8 model: `wallet::check_joiner` reads the joiner's own policy record once at the read price (3,700; official chain-exec `wallet.rs`
/// `check_joiner`, run from rule 9 = `wallet_policies`). Until 0.3.19 this was 8,200 (fitted to block 54,447); the other 4,500 RU are the joiner's new 0904 marker, now written for real (`env_grow`).
pub const JOIN_RULE9_EXTRA_RU: u64 = 3_700;

#[cfg(test)]
mod join_ru_tests {
    #[test]
    fn the_rule9_join_constant_is_the_54447_gap() {
        assert_eq!(2 * 90_000 + 52_300 + 50 * 1_017, 283_150);
        // 54,447 = the check_joiner read (3,700) + the joiner's 90-byte 0904 marker (4,500), no longer fitted but written
        assert_eq!(super::JOIN_RULE9_EXTRA_RU + 50 * 90, 283_150 - 274_950);
        // 55,059: header 208,950, model 206,550
        assert_eq!(super::RATING_RULE10_EXTRA_RU, 208_950 - 206_550);
        assert_eq!(super::RATING_RULE10_EXTRA_RU, 50 * 48);
    }
}

/// [INF] RU a new rating row costs beyond the model at rule 10 (48 bytes x 50), fitted to block 55,059.
pub const RATING_RULE10_EXTRA_RU: u64 = 2_400;

pub fn ru_delta_knob(height: u64, ru: u64) -> u64 {
    if let Some(d) = RU_AUTO.lock().ok().and_then(|m| m.get(&height).copied()) {
        if RU_AUTO_USED.lock().map_or(true, |mut u| u.insert(height)) {
            return (ru as i64 + d).max(0) as u64;
        }
        return ru;
    }
    let Ok(v) = std::env::var("EXEC_RU_DELTA") else { return ru };
    for part in v.split(',') {
        if let Some((h, d)) = part.split_once(':') {
            if h.trim().parse::<u64>().ok() == Some(height) {
                if let Ok(d) = d.trim().parse::<i64>() {
                    return (ru as i64 + d).max(0) as u64;
                }
            }
        }
    }
    ru
}

/// The rule version a tx runs under: the block's rule (from its slot start), never below the rule the tx declares (a tx signed before a switch keeps its older number, docs/EXECUTOR.md 15l).
/// Capped at `fork_table::MAX_RULE` (19), the last rule with a schedule entry in the public validator 0.31.18 (a tx declaring more keeps its own number). `EXEC_TX_RULE=declared` restores the declared rule (0.3.21), for an A / B run.
pub fn block_rule(declared: u32, slot_ms: u64) -> u32 {
    if std::env::var("EXEC_TX_RULE").as_deref() == Ok("declared") {
        return declared;
    }
    let slot = slot_ms.saturating_sub(crate::state::GENESIS_MS) / crate::state::SLOT_MS;
    crate::fork_table::rule_at_slot(slot).min(crate::fork_table::MAX_RULE).max(declared)
}

/// What the official rule set says about an op the executor has no handler for (`exec::official_work`, dumped from `chain_tx::work::base_op_work_in` of the public validator 0.31.18):
/// its base work at the block's rule, or that the rule set does not accept it at that opVersion (the chain would refuse the tx).
fn official_note(rule: u32, op: u16, ver: u16) -> String {
    match crate::exec::official_work::op_work(rule, op, ver) {
        Some(Some(w)) => format!(" [official rule {rule} base work {w} RU, no handler here]"),
        Some(None) => format!(" [official rule {rule}: base work depends on the tx, no handler here]"),
        None => format!(" [the official rule {rule} set does not accept this op / version]"),
    }
}

fn bound_tx(tx: &[u8], x: &crate::tx::SignedTx, ov: &mut Ov, height: u64, slot_ms: u64, prices: (u128, u128), fee_cover: FeeCover, guess: Guess, notes: &mut Vec<String>, ordinal: &mut u32) -> anyhow::Result<(B32, u64, u128, FeeHint, (u128, u128))> {
    use crate::exec::rec::{addr_word, key as ekey, Binding, Capability, Principal, SessionKey};
    use crate::exec::run::{apply, hdr_of};
    use crate::exec::{Body, Ctx as ECtx, Rules as ERules, Status};
    let native = native_asset();
    let e = &x.env;
    // the rules in force are the BLOCK's (official `env.params`), not the rule the tx was signed under: block 54,978 (rule 10) holds a 0x606 signed with ruleVersion 9
    let rv = block_rule(e.rule_version, slot_ms);
    let op = x.op_type;
    let opname = crate::ops::lookup(op).map_or("?", |o| o.0);
    // rules 11..19 take every `>= 10` behaviour of the ops that have a handler (their per-op base work is checked against the official table, tests/official_work.rs);
    // an op the later rules changed (`exec::official_work::CHANGED`) or added has no handler and stops at a named `unsupported` below
    if !(6..=crate::fork_table::MAX_RULE).contains(&rv) {
        return unsupported(format!("{opname} at rule version {} (only 6 to {} are modelled)", rv, crate::fork_table::MAX_RULE));
    }
    if rv >= 8 {
        // the header `rule` reads 8 from block 49178; the spec has no rule-8 schedule entry, the executor takes rule 8 as rule 7 (docs/EXECUTOR.md, blocks 47814..49286: block 49286 reproduces under it)
        notes.push("rule 8 is modelled as rule 7 (no rule-8 entry in the spec)".into());
    }
    envelope_precheck(x, rv, opname)?;
    // Rule Set 20 opens new body forms of operations run here (0x604 v2, 0x1407 v2, 0x1408 v2, 0x1410 v2, 0x1411 v3): their bodies and effects differ and are not coded, so they are named, never run as version 1
    if rv >= 20 && is_new_form(op, x.op_version) {
        return unsupported(format!("{opname} v{}: a form Rule Set 20 adds, not handled yet", x.op_version));
    }
    if GATED_OPS.contains(&op) && crate::exec::official_work::op_work(rv, op, x.op_version).is_none() {
        return invalid(format!("{opname} v{} is not run by rule version {rv} (official Rules::accepts_op is false; docs/TX-WORK.md)", x.op_version));
    }
    // a bare wallet (principal 0, actor tag 0): IDENTITY_CREATE and the two delegation ops (docs/EXECUTOR.md, blocks 47814..49286); every other op needs a principal
    let bare = e.principal == [0u8; 32];
    let policy_v2 = op == 0x105 && x.op_version == 2;
    if bare && !BARE_OPS.contains(&op) && !policy_v2 {
        return unsupported(format!("{opname} of a bare key (no principal)"));
    }
    if !bare && op == 0x101 {
        return unsupported("IDENTITY_CREATE signed with a principal (the handler refuses it: internal error)");
    }
    // keyType 5 (a raw P-256 key, rule 9+) signs like keyType 1 with a 64-byte signature and the 33-byte key as its proof (`esig::verify_p256_tx`); 3, 4, 6 and 24 stop here
    // (3 and 24 need the approvals gate, shut in every shipped schedule entry, so `envelope_precheck` already refused them with 0x0204; 4 and 6 are named gaps)
    let session = match e.key_type {
        1 | 5 | 6 => false,
        2 => true,
        t => return unsupported(format!("{opname} signed by a key of type {t} (docs/TX-ENVELOPE.md)")),
    };
    if session && op == 0x903 {
        return unsupported("PENDING_CLAIM signed by a session key (official `pending::claim`: a session key stops the block)");
    }
    if session != e.auth_ref.is_some() {
        return unsupported(format!("{opname}: keyType {} with authRef {} (a wallet with an authRef, or a session key without one)", e.key_type, e.auth_ref.is_some()));
    }
    if e.eth_ref.is_some() {
        return unsupported("tx envelope with an Ethereum reference (ethRef): not modelled");
    }
    // fee modes 1 and 2 (rule 11+, `sponsor_fee`): a sponsor pays; entry 1 of mode 2 is the sponsor's approval (role 1, keyType 1)
    let mode2 = e.fee_mode == 2;
    let sref: B32 = e.sponsor_ref.unwrap_or([0u8; 32]);
    let siglen = if session || e.key_type == 5 || e.key_type == 6 { 64 } else { 65 };
    // IDENTITY_JOIN carries exactly two entries: the principal's wallet (role 0) and the joining wallet's consent (role 4, secp256k1, 65 bytes; OPS-WIRE 3); every other op has one
    let join = op == 0x10f;
    // an identity's first POLICY_SET under the control rule (rule 11+) takes identity co-signers (role 2): `control::decide` counts them (block 102,874)
    let ctl_cosign = (op == 0x105 || op == 0x110) && !policy_v2 && !bare && crate::exec::extras::control_rule(rv);
    let merge = op == 0x113;
    if merge {
        // IDENTITY_MERGE (rule 10, blocks 54,963 and 110,617): the signer's wallet (role 0), p's other wallets (role 2, each side with no identity policy signs with every wallet bound to it: `signer::merge_signers`) and the source's
        // wallets' consents (role 5, secp256k1, 65 bytes); every entry is charged as sigWork (official `signatures_work` lists ROLE_COSIGNER and ROLE_MERGE_SOURCE; 0.3.30)
        let ok_sig = |g: &crate::tx::Signature| g.key_type == 1 && g.sig.len() == 65;
        if session || x.signatures.len() < 2 || x.signatures[0].role != 0 || x.signatures[0].sig.len() != 65 || x.signatures[1..].iter().any(|g| !(g.role == 2 || g.role == 5) || !ok_sig(g)) || !x.signatures[1..].iter().any(|g| g.role == 5) {
            return unsupported("IDENTITY_MERGE with a signature list other than (role 0 wallet key, role 2 co-signers, role 5 consents) of 65-byte secp256k1 signatures");
        }
    } else if join {
        if session || x.signatures.len() != 2 || x.signatures[0].role != 0 || x.signatures[1].role != 4 || x.signatures[1].key_type != 1 || x.signatures[0].sig.len() != 65 || x.signatures[1].sig.len() != 65 {
            return unsupported("IDENTITY_JOIN with a signature list other than (role 0 wallet key, role 4 consent) of two 65-byte signatures");
        }
    } else if policy_v2 {
        // rule-9 wallet rules (block 54,114): the wallet key (role 0, 65 bytes) and an entry of role 6 with a 64-byte signature [INF: not verified here (its message and key are not decoded) and not charged as sigWork]
        if session || x.signatures.len() != 2 || x.signatures[0].role != 0 || x.signatures[0].sig.len() != siglen || x.signatures[1].role != 6 || x.signatures[1].sig.len() != 64 {
            return unsupported(format!("POLICY_SET v2 with a signature list other than (role 0 wallet key 65 bytes, role 6 entry of 64 bytes): entries (role, keyType, sig len) {:?}, header keyType {}", x.signatures.iter().map(|g| (g.role, g.key_type, g.sig.len())).collect::<Vec<_>>(), e.key_type));
        }
    } else if (COSIGN_OPS.contains(&op) || bare || ctl_cosign) && !mode2 && !session && x.signatures.len() > 1 {
        // co-signed shared-account ops: entry 0 the wallet (role 0), then role-2 co-signers, each a 65-byte secp256k1 signature over the txId (official `signer.rs`; the list is admitted by `envelope::check_signature_list`)
        if x.signatures[0].role != 0 || x.signatures[0].sig.len() != siglen || x.signatures[1..].iter().any(|g| g.role != 2 || !((g.key_type == 1 && g.sig.len() == 65) || (matches!(g.key_type, 5 | 6) && g.sig.len() == 64))) {
            return unsupported(format!("{opname} with a signature list other than (role 0 wallet key, role 2 co-signers of 65 bytes)"));
        }
    } else if mode2 {
        if x.signatures.len() != 2 || x.signatures[0].sig.len() != siglen || x.signatures[1].role != 1 || x.signatures[1].key_type != 1 || x.signatures[1].sig.len() != 65 {
            return unsupported("fee mode 2 with a signature list other than (entry 0 of one key, the sponsor's role-1 keyType-1 approval of 65 bytes)");
        }
    } else if x.signatures.len() != 1 || x.signatures[0].sig.len() != siglen {
        return unsupported(format!("{opname} v{} with a signature list other than one {siglen}-byte signature: entries (role, keyType, sig len) {:?}", x.op_version, x.signatures.iter().map(|g| (g.role, g.key_type, g.sig.len())).collect::<Vec<_>>()));
    }
    let sig_work = crate::nontransfer_model::sig_work(&x.signatures).map_err(|er| InvalidTx(format!("{er}")))?;
    let d = crate::opschema::decode_tx(tx).map_err(|er| Unsupported(format!("{opname} that does not decode ({er})")))?;
    if slot_ms < e.not_before || slot_ms > e.expires_at {
        return invalid(format!("tx not valid at the slot time {slot_ms} (notBefore {}, expiresAt {})", e.not_before, e.expires_at));
    }
    // co-signers (role 2): each recovers over the txId; the envelope proves each address like a later entry (`0904` when absent), the meter charges `Prices::cosigner` (2 reads = 7,400 at W1) for each
    let mut cosigners: Vec<[u8; 20]> = vec![];
    if (COSIGN_OPS.contains(&op) || bare || ctl_cosign) && !policy_v2 && !join && !merge && x.signatures.len() > 1 && !mode2 && !session {
        for g in &x.signatures[1..] {
            let a: [u8; 20] = match g.key_type {
                // a P-256 / passkey co-signer (rule 9+): the key address the proof names (official `sig::verify_p256_tx` / `verify_webauthn_tx`)
                5 | 6 => {
                    let s64: [u8; 64] = g.sig[..].try_into().map_err(|_| InvalidTx("co-signer signature is not 64 bytes".into()))?;
                    let r = if g.key_type == 5 { crate::esig::verify_p256_tx(&d.tx_id, &s64, &g.proof) } else { crate::esig::verify_webauthn_tx(&d.tx_id, &s64, &g.proof) };
                    r.map_err(|er| InvalidTx(format!("keyType {} co-signer refused: 0x{:04x}", g.key_type, er.code())))?
                }
                _ => {
                    let c = crate::tx::recover_signer(&g.sig, &d.tx_id).map_err(|er| InvalidTx(format!("co-signer signature: {er}")))?;
                    hex::decode(c.trim_start_matches("0x")).ok().and_then(|v| v.try_into().ok()).ok_or_else(|| Unsupported("co-signer is not an address".into()))?
                }
            };
            cosigners.push(a);
        }
    }
    // IDENTITY_MERGE: p's role-2 wallets and q's role-5 consents each recover over the txId; the role-5 wallets must be exactly the wallets bound to q and the role-2 wallets (with entry 0) p's [INF: the consent rule
    // `signer::merge_signers` is by the official step 9; a list that differs is not a block the chain admits]
    let mut merge_p_wallets: Vec<[u8; 20]> = vec![];
    let mut merge_q_wallets: Vec<[u8; 20]> = vec![];
    if merge {
        let from = Body(&d.body).b32("from");
        for g in &x.signatures[1..] {
            let c = crate::tx::recover_signer(&g.sig, &d.tx_id).map_err(|er| InvalidTx(format!("merge signature: {er}")))?;
            let a: [u8; 20] = hex::decode(c.trim_start_matches("0x")).ok().and_then(|v| v.try_into().ok()).ok_or_else(|| Unsupported("merge signer is not an address".into()))?;
            if g.role == 5 { merge_q_wallets.push(a) } else { merge_p_wallets.push(a) }
        }
        let mut theirs: Vec<[u8; 20]> = ov.scan(&ekey(0x0103, &[&from])).into_iter().filter(|kv| kv.0.len() == 2 + 32 + 20).map(|kv| kv.0[kv.0.len() - 20..].try_into().unwrap()).collect();
        theirs.sort();
        let mut got = merge_q_wallets.clone();
        got.sort();
        if got != theirs {
            return unsupported(format!("IDENTITY_MERGE: the role-5 signers {} are not every wallet bound to the source principal ({}): the consent rule is not decoded", got.len(), theirs.len()));
        }
    }
    if join {
        // [INF] the consent is signed over the same txId digest (OP-VECTORS: "join consent entries are signed with the same digest"); its signer must be the joining wallet
        let c = crate::tx::recover_signer(&x.signatures[1].sig, &d.tx_id).map_err(|er| InvalidTx(format!("join consent signature: {er}")))?;
        if c != hex0x(&Body(&d.body).addr("wallet")) {
            return unsupported(format!("IDENTITY_JOIN: the role-4 signature recovers {c}, not the joining wallet: the signed message of the consent is not decoded [INF: txId digest]"));
        }
    }
    let sig = &x.signatures[0].sig;
    let (signer20, mut skey, mut cap): ([u8; 20], Option<SessionKey>, Option<Capability>) = if !session {
        if e.key_id[..12] != [0u8; 12] {
            return invalid("key id of a type-1 key is not an address word");
        }
        let signer = if e.key_type == 5 {
            // keyType 5: the 33-byte key (the proof) verifies the 64-byte signature over the txId, and its key address is the signer (official `sig::verify_p256_tx`)
            let s64: [u8; 64] = x.signatures[0].sig[..].try_into().map_err(|_| InvalidTx("keyType 5 signature is not 64 bytes".into()))?;
            let a = crate::esig::verify_p256_tx(&d.tx_id, &s64, &x.signatures[0].proof).map_err(|er| InvalidTx(format!("keyType 5 signature refused: 0x{:04x}", er.code())))?;
            hex0x(&a)
        } else if e.key_type == 6 {
            // keyType 6, a passkey: the WebAuthnProof rebuilds the client data and authenticator data, its key address is the signer (official `sig::verify_webauthn_tx`)
            let s64: [u8; 64] = x.signatures[0].sig[..].try_into().map_err(|_| InvalidTx("keyType 6 signature is not 64 bytes".into()))?;
            let a = crate::esig::verify_webauthn_tx(&d.tx_id, &s64, &x.signatures[0].proof).map_err(|er| InvalidTx(format!("keyType 6 signature refused: 0x{:04x}", er.code())))?;
            hex0x(&a)
        } else {
            tx_sender(tx).map_err(|er| InvalidTx(format!("signature: {er}")))?
        };
        if signer != hex0x(&e.key_id[12..]) {
            if NEW_WIRE_OPS.contains(&op) {
                return unsupported(format!("{opname}: signer {signer} is not the key id; the body wire of this 0.29.0 op is read from V65.1 [INF field order], so the txId may be wrong"));
            }
            return invalid(format!("signer {signer} is not the key id"));
        }
        let s20: [u8; 20] = e.key_id[12..].try_into().unwrap();
        if !bare {
            match ov.get(&ekey(0x0102, &[&s20])).and_then(|v| Binding::dec(&v)) {
                Some(b) if b.principal == e.principal => {}
                _ => return unsupported("signer wallet is not bound to the principal (an unbound wallet: not specified)"),
            }
        }
        (s20, None, None)
    } else {
        let auth = e.auth_ref.unwrap();
        let Some(sk) = ov.get(&ekey(0x0201, &[&e.principal, &e.key_id])).and_then(|v| SessionKey::dec(&v)) else {
            return invalid("session key has no 0201 record (0x206 KEY_REVOKED detail 0x1040000)");
        };
        if sk.status != 1 || sk.grant_id != auth {
            return invalid("session key not active or its grant is not the tx's authRef (0x206 KEY_REVOKED detail 0x1040000)");
        }
        let Some(c) = ov.get(&ekey(0x0301, &[&auth])).and_then(|v| Capability::dec(&v)) else { return invalid("authRef names no capability (0x207 GRANT_INACTIVE detail 0x1050000)") };
        // [INF] the capability view's live flag is status 2 (accepted; V48.5)
        if c.status != 2 || !(c.not_before <= slot_ms && slot_ms < c.expires_at) {
            return invalid(format!("capability not live at {slot_ms} (status {}, window {}..{}): 0x207 GRANT_INACTIVE detail 0x1050000", c.status, c.not_before, c.expires_at));
        }
        if op != 0x201 && !c.ops.contains(&op) && !(op == 0x303 && Body(&d.body).b32("grantId") == auth) {
            return invalid(format!("op 0x{op:x} not in the capability's ops {:?} (0x208 OP_NOT_GRANTED detail 0x1050000)", c.ops));
        }
        if sk.public_key.len() != 32 {
            return unsupported("session key public key is not 32 bytes (ed25519)");
        }
        let pk: [u8; 32] = sk.public_key[..].try_into().unwrap();
        let vk = ed25519_dalek::VerifyingKey::from_bytes(&pk).map_err(|er| Unsupported(format!("session key is not a valid ed25519 point ({er})")))?;
        let sg = ed25519_dalek::Signature::from_bytes(sig[..].try_into().unwrap());
        if vk.verify_strict(&d.tx_id, &sg).is_err() && ed25519_dalek::Verifier::verify(&vk, &d.tx_id, &sg).is_err() {
            return unsupported("ed25519 signature of the session key does not verify over the txId digest: the signed message of envelope::resolve 0x103340560 is not decoded [INF: txId]");
        }
        ([0u8; 20], Some(sk), Some(c))
    };
    let pr = if bare {
        // no principal: the "anchor" of the report is the signer itself
        Principal::new(1, 0, signer20, "")
    } else {
        let Some(pr) = ov.get(&ekey(0x0101, &[&e.principal])).and_then(|v| Principal::dec(&v)) else { return unsupported("no 0101 principal record in the pre-state") };
        pr
    };
    if !bare && ov.get(&ekey(0x0109, &[&e.principal])).is_some() && !session {
        // a policy account: the signers must satisfy its direct rule (check_signers); not modelled for a co-signed policy
        notes.push("principal has a 0109 policy: Policy::check_direct_signers for the single signer is not evaluated".into());
    }
    let b = Body(&d.body);
    // keys the handler reads (the store handed to `apply` holds only these)
    let mut want = vec![ekey(0x0101, &[&e.principal]), ekey(0x0109, &[&e.principal])];
    if let Some(a) = e.auth_ref {
        want.push(ekey(0x0301, &[&a]));
    }
    match op {
        0x301 => {
            want.extend([ekey(0x0003, &[&[6], &e.principal]), ekey(0x0003, &[&[7], &e.principal]), vec![0x11, 0x01, 1]]);
            if b.u("granteeKind") == 1 {
                let grantee = b.b32("grantee");
                want.push(ekey(0x0201, &[&e.principal, &grantee]));
                if grantee[..12] == [0u8; 12] {
                    want.push(ekey(0x0102, &[&grantee[12..]]));
                }
                want.extend(queue1_keys(ov, slot_ms, b.u("expiresAt") as u64));
            }
        }
        0x105 if policy_v2 => {
            // POLICY_SET v2 of a bare wallet: the account's own 0109 row (12 zero bytes + the wallet)
            want.push(ekey(0x0109, &[&addr_word(&e.key_id[12..].try_into().unwrap())]));
        }
        0x105 => {
            // POLICY_SET v1 of an identity: the members' binding and 0904 / wallet-policy rows, the control rule's reads (Meta, p's wallets and bindings, ControlPending, the signers' own policy rows)
            for m in b.arr("members") {
                let id = m.b32("id");
                if id[..12] == [0u8; 12] {
                    want.extend([ekey(0x0102, &[&id[12..]]), ekey(0x0904, &[&id[12..]]), ekey(0x0109, &[&id])]);
                }
            }
            want.extend([ekey(0x0001, &[]), ekey(0x011e, &[&e.principal]), ekey(0x0109, &[&addr_word(&signer20)])]);
            for kv in ov.scan(&ekey(0x0103, &[&e.principal])) {
                let a: [u8; 20] = kv.0[kv.0.len() - 20..].try_into().unwrap();
                want.extend([ekey(0x0102, &[&a]), ekey(0x0109, &[&addr_word(&a)]), kv.0]);
            }
            for c in &cosigners { want.push(ekey(0x0109, &[&addr_word(c)])); }
        }
        0x10f => {
            // the joining wallet's binding and LeftAt row, the principal's wallets (0103 rows, 0101 above), the kind-5 counter, the membership log head and Meta (the bound cycle)
            let w = b.addr("wallet");
            want.extend([ekey(0x0102, &[&w]), ekey(0x0114, &[&w]), ekey(0x0003, &[&[5], &e.principal]), ekey(0x0117, &[]), ekey(0x0001, &[]), ekey(0x0904, &[&w]), ekey(0x0109, &[&addr_word(&w)])]);
            for kv in ov.scan(&ekey(0x0103, &[&e.principal])) {
                let a: [u8; 20] = kv.0[kv.0.len() - 20..].try_into().unwrap();
                want.push(ekey(0x0102, &[&a]));
                want.push(kv.0);
            }
            // rule 11, the identity control rule (`control::join`): p's policy and ControlPending, the signers' own policy rows and the joiner's PtdhHolder
            want.extend([ekey(0x0109, &[&e.principal]), ekey(0x011e, &[&e.principal]), ekey(0x0816, &[&[0], &addr_word(&w)]), ekey(0x0109, &[&addr_word(&signer20)])]);
            for c in &cosigners { want.push(ekey(0x0109, &[&addr_word(c)])); }
            want_control(ov, &mut want, &e.principal, &d.tx_id, 0x10f, slot_ms);
        }
        0x130 => {
            // HANDLE_RELEASE: the principal's handle row, HandleTakeBack and the handle it names, the cooldown-end queue item
            let cur = b.s("expectedCurrent");
            want.push(crate::exec::h1xx::handle_key(&cur));
            want_take_back(ov, &mut want, &e.principal);
            want.extend(queue1_keys(ov, slot_ms, slot_ms.saturating_add(ERules::chain(rv).handle_cooldown_ms)));
        }
        0x110 => {
            want_unbind(ov, &mut want, &e.principal, &b.addr("wallet"));
            want_control(ov, &mut want, &e.principal, &d.tx_id, 0x110, slot_ms);
            want.push(ekey(0x0109, &[&addr_word(&signer20)]));
            for c in &cosigners { want.push(ekey(0x0109, &[&addr_word(c)])); }
        }
        0x112 => {
            // IDENTITY_EXIT (principal zero): the leaving wallet's binding and everything its removal reads, in the identity it leaves
            let from = b.b32("from");
            want_unbind(ov, &mut want, &from, &signer20);
            want.extend([ekey(0x0102, &[&signer20]), ekey(0x0101, &[&from])]);
        }
        0x122 | 0x123 => {
            // the delegation record and its index rows, both 998 appointments (the body's collection, then every collection), the holder's principal, its AccountPolicy and, for a wallet holder, its binding and the identity's policy
            let (scope, holder, coll, del) = (b.u("scope") as u8, b.b32("holder"), b.addr("collection"), b.addr("delegate"));
            let (k0, k1, k2) = crate::exec::h1xx::deleg_keys(scope, &holder, &coll, &del, b.u("useCase") as u16, b.u("allTokens") as u8, &b.b32("tokenId"));
            want.extend([k0, k1, k2, ekey(0x0101, &[&holder]), ekey(0x0109, &[&holder])]);
            for c in [coll, [0x88u8; 20]] { want.push(crate::exec::h1xx::deleg_keys(scope, &holder, &c, &signer20, 998, 1, &[0u8; 32]).0); }
            if holder[..12] == [0u8; 12] {
                want.push(ekey(0x0102, &[&holder[12..]]));
                if let Some(bd) = ov.get(&ekey(0x0102, &[&holder[12..]])).and_then(|v| Binding::dec(&v)) { want.push(ekey(0x0109, &[&bd.principal])); }
            }
            if scope == 2 && holder[..12] == [0u8; 12] { let _ = holder; }
        }
        0x201 => {
            // NONCE_SKIP: the target namespace's nonce row, the session key (its lanesUsed bit), the wallet's binding
            let (kid, lane) = (b.b32("keyId"), b.u("lane") as u32);
            want.extend([ekey(0x0202, &[&e.principal, &kid, &lane.to_be_bytes()]), ekey(0x0201, &[&e.principal, &kid])]);
            if kid[..12] == [0u8; 12] { want.push(ekey(0x0102, &[&kid[12..]])); }
        }
        0x303 => {
            // CAPABILITY_REVOKE: the grant, its grantor, the key it enrolled, the queue item and (rule 18) the key's MLS device
            let gid = b.b32("grantId");
            want.extend([ekey(0x0301, &[&gid])]);
            if let Some(c) = ov.get(&ekey(0x0301, &[&gid])).and_then(|v| Capability::dec(&v)) {
                want.extend([ekey(0x0101, &[&c.grantor]), ekey(0x0201, &[&c.grantor, &c.grantee]), ekey(0x0205, &[&c.grantor, &c.grantee])]);
            }
            want.extend(queue1_keys(ov, slot_ms, slot_ms));
        }
        // the principal's 0106 statement row of the body's slot (absent = version 0)
        0x131 | 0x132 => want.push(crate::exec::statements::statement_key(&e.principal, b.u("slot") as u8)),
        0x113 => want_merge(ov, &mut want, &b.b32("from"), &e.principal, &signer20, &native, slot_ms),
        0x114 => {
            // the merge under way: MergeWork[into], and the rows its source and the reserve's payer need
            let into = b.b32("into");
            want.extend([ekey(0x0113, &[&into]), ekey(0x0101, &[&into])]);
            if let Some(mw) = ov.get(&ekey(0x0113, &[&into])).and_then(|v| crate::exec::h1xx::MergeWork::dec(&v)) {
                want.extend([ekey(0x0901, &[&[5], &mw.merge_id, &mw.asset]), ekey(0x0901, &[&[2], &addr_word(&mw.payer), &mw.asset]), ekey(0x0901, &[&[0x0b], &fee_pool(), &mw.asset])]);
                want_merge(ov, &mut want, &mw.from, &into, &signer20, &native, slot_ms);
            }
        }
        0x101 => {
            // the new principal id, the signer's binding and LeftAt row, the handle row, the kind-1 and kind-5 counters and the membership log head
            let pid = crate::exec::member::object_id(&d.tx_id, 0, 0x101);
            let signer: [u8; 20] = e.key_id[12..].try_into().unwrap();
            want.extend([ekey(0x0101, &[&pid]), ekey(0x0102, &[&signer]), ekey(0x0114, &[&signer]), ekey(0x0003, &[&[1], &[0u8; 32]]), ekey(0x0003, &[&[5], &pid]), ekey(0x0117, &[]), ekey(0x0104, &[&pid]), ekey(0x0001, &[])]);
            let h = b.s("handle");
            if !h.is_empty() {
                want.push(crate::exec::h1xx::handle_key(&h));
            }
        }
        0x120 | 0x121 | 0x124 => {
            // the three delegation rows (0120 / 0121 / 0122) of the body; a delegation of a principal-bound wallet (scope 2) also reads the holder's binding
            let (scope, holder) = if op == 0x120 {
                if bare { (2u8, addr_word(&e.key_id[12..].try_into().unwrap())) } else { (1u8, e.principal) }
            } else {
                (b.u("scope") as u8, b.b32("holder"))
            };
            let (k0, k1, k2) = crate::exec::h1xx::deleg_keys(scope, &holder, &b.addr("collection"), &b.addr("delegate"), b.u("useCase") as u16, b.u("allTokens") as u8, &b.b32("tokenId"));
            want.extend([k0, k1, k2]);
            if holder[..12] == [0u8; 12] {
                want.push(ekey(0x0102, &[&holder[12..]]));
            }
        }
        // the principal's profile row (absent = version 0, the first replace of a native identity created without a profile)
        0x102 => want.push(ekey(0x0104, &[&e.principal])),
        0x103 => {
            // the new handle's 0105 row, the old one's (it becomes a status-2 reservation) and the cooldown-end queue item of the old one
            let (new, cur) = (b.s("handle"), b.s("expectedCurrent"));
            want.push(crate::exec::h1xx::handle_key(&new));
            want.push(ekey(0x0132, &[&e.principal]));
            if rv >= 10 { want_take_back(ov, &mut want, &e.principal); }
            if !cur.is_empty() {
                want.push(crate::exec::h1xx::handle_key(&cur));
                want.extend(queue1_keys(ov, slot_ms, slot_ms.saturating_add(ERules::chain(rv).handle_cooldown_ms)));
            }
        }
        0x604 => {
            // the decision, the author's 0605 count, the next 0610 slot, the submit group's 0402 / 0401 / 0404 rows and the kind-10 number counter
            use crate::exec::submission::{DEC_OFF_COUNT_BASE, DEC_OFF_SUBMIT_GROUP};
            let dec = b.b32("decisionId");
            want.extend([ekey(0x0601, &[&dec]), ekey(0x0605, &[&dec, &e.principal]), ekey(0x0003, &[&[10], &[0u8; 32]])]);
            if let Some(dv) = ov.get(&ekey(0x0601, &[&dec])).filter(|v| v.len() >= 4 + 174 + 177 && (v.len() - 355 - usize::from(v[2..4] == [0, 2])) % 8 == 0) {
                let g = (dv.len() - 355) / 8;
                let co = DEC_OFF_COUNT_BASE + 8 * g;
                want.push(ekey(0x0610, &[&dec, &dv[co..co + 4]]));
                // the decision's wave (`wave_open`, check 2)
                want.push(ekey(0x0501, &[&dv[4..36]]));
                // both GroupRefs (submit, vote): 0401 / 0402 at the resolved version (ref version 0 = current) and every 0404 row of the group (diagnostics)
                for off in [DEC_OFF_SUBMIT_GROUP, DEC_OFF_SUBMIT_GROUP + 36] {
                    let grp: [u8; 32] = dv[off..off + 32].try_into().unwrap();
                    let rv = u32::from_be_bytes(dv[off + 32..off + 36].try_into().unwrap());
                    let ev = crate::exec::submission::resolve_group_version(&|k| ov.get(k), &grp, rv);
                    want.extend([ekey(0x0402, &[&grp, &ev.to_be_bytes()]), ekey(0x0401, &[&grp])]);
                    for (k, _) in ov.scan(&ekey(0x0404, &[&grp])) {
                        want.push(k);
                    }
                    // V63 clause evaluation reads state the mini store must hold: the rating of the author by each metric-2 rater (0701), the metric-3 total (0704), the
                    // rater / author records and wallets (diagnostics, `Reader::wallets`), and the wide rating evidence (0701 rows of the rater / on the author, 0702, 0704)
                    if let Some(def) = ov.get(&ekey(0x0402, &[&grp, &ev.to_be_bytes()])).and_then(|v| crate::exec::submission::GroupDef::dec(&v)) {
                        for c in &def.clauses {
                            use crate::exec::submission::{CLAUSE_MATTER, TOTAL_MATTER};
                            match c.metric {
                                2 => {
                                    want.extend([ekey(0x0701, &[&c.rater, &[CLAUSE_MATTER], &[1], &e.principal, &c.category]), ekey(0x0101, &[&c.rater])]);
                                    want.extend(ov.scan(&ekey(0x0701, &[&c.rater])).into_iter().take(40).map(|(k, _)| k));
                                }
                                3 => want.push(ekey(0x0704, &[&[1], &e.principal, &[TOTAL_MATTER], &[0u8; 32]])),
                                _ => {}
                            }
                        }
                    }
                }
                want.push(ekey(0x0101, &[&e.principal]));
                for w in ov.scan(&ekey(0x0103, &[&e.principal])) { want.push(w.0); }
                want.extend(ov.scan(&ekey(0x0701, &[])).into_iter().filter(|(k, _)| k.windows(32).any(|x| x == e.principal)).take(40).map(|(k, _)| k));
                want.extend(ov.scan(&ekey(0x0702, &[&[1], &e.principal])).into_iter().take(20).map(|(k, _)| k));
            }
            if let Some(v) = ov.get(&ekey(0x0003, &[&[10], &[0u8; 32]])) {
                if v.len() == 12 {
                    want.push(ekey(0x0004, &[&[10], &[0u8; 32], &v[4..12]]));
                }
            }
        }
        0x607 | 0x608 | 0x609 | 0x60a | 0x605 | 0x606 | 0x504 | 0x501 | 0x502 | 0x503 | 0x401 | 0x402 | 0x403 | 0x404 => {
            // rule-7 handlers of `exec::{polls, decisions, waves, groups}`: each `want_*` lists every key its handler reads (a missed key reads as absent)
            let (get, scan) = (|k: &[u8]| ov.get(k), |p: &[u8]| ov.scan(p));
            want.extend(crate::exec::r7::wants(op, &get, &scan, &e.principal, &b, slot_ms));
        }
        0x701 => {
            let (matter, tk) = (b.u("matter") as u8, b.u("targetKind") as u8);
            let (target, cat) = (b.b32("target"), b.b32("category"));
            want.extend([ekey(0x0113, &[&e.principal]), ekey(0x0101, &[&target]), ekey(0x0705, &[&cat]), ekey(0x0709, &[]), ekey(0x0708, &[]), ekey(0x070a, &[&[3]]), ekey(0x0003, &[&[4], &[0u8; 32]]), ekey(0x0005, &[&[4], &[0u8; 32], &cat])]);
            if tk == 2 {
                // wave target (V56.1): the wave record and the read group's membership reads
                want.push(ekey(0x0501, &[&target]));
                if let Some(w) = ov.get(&ekey(0x0501, &[&target])).and_then(|v| crate::exec::r7::Wave::dec(&v)) {
                    let (get, scan) = (|k: &[u8]| ov.get(k), |p: &[u8]| ov.scan(p));
                    crate::exec::r7::want_member(&get, &scan, &mut want, &w.read, &e.principal);
                    crate::exec::r7::want_member(&get, &scan, &mut want, &w.admin, &e.principal);
                }
            }
            want.push(ekey(0x0109, &[&e.principal]));
            // check 5's reads: Meta (the applied TDH day of cap(p)), p's PtdhHolder and the PtdhGrant the old rating's viaGrant names (rule 10+, `ptdh::own::check5`)
            want.extend([ekey(0x0001, &[]), ekey(0x0816, &[&[1], &e.principal])]);
            let km0 = crate::exec::money::totals_axis(tk, matter);
            if let Some(g) = ov.get(&ekey(0x0701, &[&e.principal, &[km0], &[tk], &target, &cat])).and_then(|v| crate::exec::rec::Rating::dec(&v)).and_then(|r| r.via_grant) { want.push(ekey(0x0811, &[&g])); }
            let km = crate::exec::money::totals_axis(tk, matter);
            want.push(ekey(0x0703, &[&e.principal, &[km]]));
            want.push(ekey(0x0701, &[&e.principal, &[km], &[tk], &target, &cat]));
            // the rating's 0702 link: a removal deletes it, and a delete of a key that was never loaded is not seen by the executor (block 50,604 lost this write)
            want.push(ekey(0x0702, &[&[tk], &target, &[km], &cat, &e.principal]));
            for c in [cat, [0xffu8; 32]] {
                want.push(ekey(0x0704, &[&[tk], &target, &[crate::exec::money::totals_axis(tk, matter)], &c]));
            }
            // removal / swap-remove keys: the rater's 0706 slots and the rating moved into a freed slot, the last 0707 rater and its 0703
            for (k, v) in ov.scan(&ekey(0x0706, &[&e.principal, &[km]])) {
                if v.len() == 69 {
                    want.push(ekey(0x0701, &[&e.principal, &[km], &v[4..5], &v[5..37], &v[37..69]]));
                }
                want.push(k);
            }
            for (k, v) in ov.scan(&ekey(0x0707, &[&[km]])) {
                if v.len() == 36 {
                    want.push(ekey(0x0703, &[&v[4..36], &[km]]));
                }
                want.push(k);
            }
            for w in ov.scan(&ekey(0x0103, &[&e.principal])) {
                want.push(w.0);
            }
        }
        0x901 => {
            // BALANCE_TRANSFER of a principal-bound tx (`money::move_funds_from` with a kind-1 holder): the principal's balance, the recipient's record and balance, a new address's number and Receivable / pending counts
            let (rk, rec) = (b.u("recipientKind"), b.b32("recipient"));
            want.push(ekey(0x0901, &[&[1], &e.principal, &native]));
            if rk == 1 {
                want.extend([ekey(0x0101, &[&rec]), ekey(0x0901, &[&[1], &rec, &native])]);
            } else if rec[..12] == [0u8; 12] {
                want.extend([ekey(0x0901, &[&[2], &rec, &native]), ekey(0x0904, &[&rec[12..]]), ekey(0x0102, &[&rec[12..]]), ekey(0x0003, &[&[3], &[0u8; 32]]), ekey(0x0005, &[&[3], &[0u8; 32], &rec]),
                    ekey(0x0906, &[&[1], &e.principal]), ekey(0x0906, &[&[2], &rec])]);
            }
        }
        0x903 | 0x904 | 0x905 => {
            // address-account ops (official `ADDRESS_ACCOUNT_OPS`): the account is the principal, or at principal zero the signing wallet's address word
            let acct = if bare { addr_word(&signer20) } else { e.principal };
            want.extend([ekey(0x0102, &[&signer20]), ekey(0x0904, &[&signer20]), ekey(0x0003, &[&[3], &[0u8; 32]]), ekey(0x0005, &[&[3], &[0u8; 32], &addr_word(&signer20)]), ekey(0x0901, &[&[2], &addr_word(&signer20), &native]),
                ekey(0x0919, &[&acct]), ekey(0x0901, &[&[27], &acct, &native]), ekey(0x0914, &[&acct]), ekey(0x0901, &[&[1], &e.principal, &native])]);
            if op == 0x903 {
                for id in b.arr("pendingIds").iter().map(|x| x.as_b32()) {
                    want.extend([ekey(0x0905, &[&id]), ekey(0x0901, &[&[0xf], &id, &native])]);
                    if let Some(pr) = ov.get(&ekey(0x0905, &[&id])).and_then(|v| crate::exec::rec::PendingRec::dec(&v)) {
                        want.extend([ekey(0x0906, &[&[1], &pr.sender]), ekey(0x0906, &[&[2], &addr_word(&pr.recipient)])]);
                    }
                }
            }
            if op == 0x905 && !bare {
                want.extend(ov.scan(&ekey(0x0907, &[&e.principal])).into_iter().map(|kv| kv.0));
            }
        }
        0x106 | 0x10a | 0x10b => {
            // POLICY_SET-family reads (exec::policy): the account's policy, each new member's binding and Receivable, the new shared account's record and number counter, a kind-3 cancel's proposal and its two counts
            want.extend([ekey(0x0109, &[&e.principal]), ekey(0x0003, &[&[1], &[0u8; 32]])]);
            let members: Vec<B32> = if matches!(op, 0x106 | 0x10a) { crate::exec::policy::policy_of(&b).members.iter().map(|m| m.1).collect() } else { vec![] };
            for w in members.iter().filter_map(|m| crate::exec::rec::word_addr(m)) { want.extend([ekey(0x0102, &[&w]), ekey(0x0904, &[&w])]); }
            if op == 0x10a {
                let nid = crate::exec::member::object_id(&d.tx_id, 0, 0x101);
                want.extend([ekey(0x0101, &[&nid]), ekey(0x0109, &[&nid]), ekey(0x0005, &[&[1], &[0u8; 32], &nid])]);
            }
            if op == 0x10b && b.u("kind") == 3 {
                let pid = b.b32("proposalId");
                want.push(ekey(0x010b, &[&pid]));
                if let Some(pp) = ov.get(&ekey(0x010b, &[&pid])).and_then(|v| crate::exec::rec::Proposal::dec(&v)) {
                    want.extend([ekey(0x010f, &[&pp.account, &pp.policy_hash, &[0u8; 32]]), ekey(0x010f, &[&pp.account, &pp.policy_hash, &[0xffu8; 32]])]);
                }
            }
        }
        0x140c | 0x801 | 0x802 | 0x803 | 0xa01 | 0xa02 | 0x603 | 0x610 | 0x611 | 0xb01..=0xb05 | 0x1401 | 0x1004 | 0x1005 | 0x1009 | 0x1405 | 0x1407 | 0x1410 | 0x1411 | 0x1001 | 0x1002 | 0x1408 | 0x1409 | 0x140a | 0x1413 => {
            // rule 11 fee sponsors and escrow and the rule 7 decision lifecycle (`exec::later`): the keys each handler reads
            let (get, scan) = (|k: &[u8]| ov.get(k), |p: &[u8]| ov.scan(p));
            let q1 = |due: u64| queue1_keys(ov, slot_ms, due);
            want.extend(crate::exec::later::wants(op, &get, &scan, &e.principal, &b, &d.tx_id, &native, &signer20, &q1));
            // a unit sent or minted to an address that never signed opens a Receipt and queues RECEIPT_END `receiptExpiryMs` (30 days) on
            if matches!(op, 0x1408 | 0x1409) { want.extend(queue1_keys(ov, slot_ms, slot_ms + 2_592_000_000)); }
            // ORDER_CREATE queues ORDER_END (0x0F87) on the market queue (4) at its expiry
            if op == 0x140c { want.extend(queue_keys(ov, slot_ms, b.u("expiresMs") as u64, 4)); }
        }
        _ => return unsupported(format!("op 0x{op:x} {opname} in a principal-bound tx{}", official_note(rv, op, x.op_version))),
    }
    let mut mini: std::collections::BTreeMap<Vec<u8>, Vec<u8>> = Default::default();
    for k in want {
        if let Some(v) = ov.get(&k) {
            mini.insert(k, v);
        }
    }
    // admission: the nonce
    let nk = key(0x0202, &[&e.principal, &e.key_id, &e.nonce_lane.to_be_bytes()]);
    let stored_rec = ov.get(&nk).filter(|v| v.len() == 12);
    let stored = stored_rec.as_ref().map(|v| u64at(v, 4)).unwrap_or(0);
    if stored != e.nonce {
        return unsupported(format!("nonce failure 0x301 (stored next {stored}, tx {}): the failure leaf is never seen on chain", e.nonce));
    }
    // NONCE_SKIP reads the namespace AFTER the envelope set it to nonce + 1 (official `nonce::consume` runs before the handler; `handlers::nonce_skip` "When the target is the signing namespace, the envelope has already set next")
    if op == 0x201 { mini.insert(nk.clone(), val(0x0202, &[&(e.nonce + 1).to_be_bytes()])); }
    // V52 cover (before any write of the tx)
    let v52 = fee_cover.resolve(rv) == FeeCover::V52;
    let ctx_tx = crate::fee_cover::CoverTx {
        // the 0.29.0 `Op::code` table (51 tags) predates the rule-10..19 ops; they take the stand-in tag (`fee_cover::T_RULE10_OTHER`: only tags 0x00, 0x12, 0x14, 0x15 and 0x16 change the cover)
        tag: crate::fee_cover::tag_of(op).unwrap_or(crate::fee_cover::T_RULE10_OTHER),
        principal: e.principal,
        key_id: e.key_id,
        auth_ref: e.auth_ref.unwrap_or([0u8; 32]),
        key_type: e.key_type,
        max_fee: e.max_fee,
        tip: e.tip_per_ru,
        size: tx.len() as u128,
        max_work: e.max_work,
        items: if op == 0x903 { b.arr("pendingIds").iter().map(|x| x.as_b32()).collect() } else { vec![] },
        claim_amount: if op == 0x905 { b.u("amount") } else { 0 },
    };
    let cov = if v52 && e.fee_mode == 3 {
        let c = crate::fee_cover::cover(&ctx_tx, prices, &OvView(ov), rv >= 7, 0).map_err(Unsupported)?;
        if !c.ok {
            let f = c.fault.as_ref().unwrap();
            return invalid(format!("fee cover fault {} code 0x{:x} detail 0x{:x} (payer class {}, funds {}, reserve {})", f.kind, f.code, f.detail, c.class, c.funds, c.fee.reserve));
        }
        Some(c)
    } else {
        None
    };
    // envelope: 0202 + 1 (+ the session key's lane counter)
    let mut env_grow = 0u64;
    put_grow(ov, nk, val(0x0202, &[&(e.nonce + 1).to_be_bytes()]), &mut env_grow);
    if !session {
        // `tx::prove` (V17.4): the 90-byte 0904 marker of a signing wallet that has none, written once per signer address whether or not the tx is principal-bound
        // (real commits of 48011 and 48273: a principal-bound wallet's first tx writes `0904 || addr`, +4,500 RU; 47396 and 48251 had one already). The earlier reading
        // that `envelope_writes` skips `prove` for a principal-bound tx (FEE-MARKET 5.4) is wrong for an address with no marker.
        let mk = key(0x0904, &[&signer20]);
        if ov.get(&mk).is_none() {
            put_grow(ov, mk, val(0x0904, &[]), &mut env_grow);
        }
    }
    // fee mode 2 (rule 11+): the sponsor's approval is a keyType-1 signature over `SponsorApproval(txId, maxFee)` (EIP-712) that must recover to the sponsorRef address (0x0201 naming entry 2), and the
    // envelope proves the sponsor's address like a co-signer: `0904 || sponsor` when absent (official `tx::envelope_writes`, "the mode-2 sponsor's Receivable"). NOT checked against a real block.
    let mut sponsor_s20: Option<[u8; 20]> = None;
    if mode2 {
        crate::esig::verify_sponsor_entry(&NETWORK_ID, &d.tx_id, e.max_fee, &sref, &x.signatures[1].sig).map_err(|r| InvalidTx(format!("sponsor approval refused: 0x{:04x} detail 0x{:x}", r.code, r.detail)))?;
        let s20 = crate::envelope::word_address(&sref).ok_or_else(|| InvalidTx("sponsorRef is not an address word".into()))?;
        // from rule 12 a sponsor whose address has an AccountPolicy (0109) is refused with 0x0306 naming field 12 (official `sponsor::resolve`)
        crate::sponsor_fee::resolve_mode2(rule_def_of(rv).mode2_no_rules, ov.get(&ekey(0x0109, &[&addr_word(&s20)])).is_some()).map_err(|r| InvalidTx(format!("sponsor refused: 0x{:04x} detail 0x{:x}", r.code, r.detail)))?;
        let mk = key(0x0904, &[&s20]);
        if ov.get(&mk).is_none() {
            put_grow(ov, mk, val(0x0904, &[]), &mut env_grow);
            notes.push("fee mode 2: the sponsor's Receivable marker 0904 written (envelope proves the sponsor)".into());
        }
        sponsor_s20 = Some(s20);
    }
    // fee mode 1 (rule 11+): the allowance `0A01[sponsorRef]` pays. `resolve` (0x0306 / 0x0308 / tip 0x0213) and the envelope's write of the slot's SponsorUse `0A02[id, slot]` when absent (day, zeros; 156 bytes of state).
    // A failure the allowance does not pay goes to a second payer (the account): not modelled, a named stop. NOT checked against a real block.
    let mut mode1_ctx: Option<crate::sponsor_fee::Mode1> = None;
    if e.fee_mode == 1 {
        let reserve = crate::fee_cover::fee_calc(prices.0, prices.1, e.max_fee, e.tip_per_ru, tx.len() as u128, e.max_work, 0, None).reserve;
        let m = {
            let get = |k: &[u8]| ov.get(k);
            crate::sponsor_fee::resolve_mode1(&get, &sref, op, &e.principal, &e.key_id, session, e.tip_per_ru, slot_ms, &native, rule_def_of(rv).sponsor_fail_strikes, reserve)
                .map_err(|r| InvalidTx(format!("sponsor allowance refused: 0x{:04x} detail 0x{:x}", r.code, r.detail)))?
        };
        if !m.pays_failure {
            return unsupported("fee mode 1 with an allowance that does not cover failures: a failure falls to the account as the second payer (not modelled)");
        }
        let uk = ekey(0x0a02, &[&sref, &[m.slot]]);
        if ov.get(&uk).is_none() {
            put_grow(ov, uk, crate::sponsor_fee::Use { day: m.day, ..Default::default() }.enc(), &mut env_grow);
        }
        mode1_ctx = Some(m);
    }
    // IDENTITY_JOIN (block 54,447, rule 9; official `tx::envelope_writes_in`, `prove_joiner`): the joiner's role-4 signature proves ITS address, so `0904 || joiner` (empty value, 90 bytes = 4,500 RU) is
    // written whatever the handler does, when it is absent. The joiner of 54,447 had only received a BALANCE_TRANSFER (54,446, which writes no marker), so the marker was new; the joiner of the rule-8 join
    // 49,339 had signed before (47,964..49,335), which is why that block needed no marker. Before 0.3.20 the 4,500 RU were hidden in the fitted `JOIN_RULE9_EXTRA_RU` (8,200) and the row was never
    // written, which is the state-root mismatch of 54,447. `EXEC_JOIN_MARKER=0` restores the 0.3.19 behaviour (no marker; pair it with the old 8,200 via `EXEC_RU_DELTA`).
    if join && !session && std::env::var("EXEC_JOIN_MARKER").map_or(true, |v| v != "0") {
        let jw = b.addr("wallet");
        let mk = key(0x0904, &[&jw]);
        if ov.get(&mk).is_none() {
            put_grow(ov, mk, val(0x0904, &[]), &mut env_grow);
            notes.push("IDENTITY_JOIN: the joiner's Receivable marker 0904 written (envelope prove_joiner; 90 bytes)".into());
        }
    }
    // IDENTITY_MERGE (rule 10, block 54,963; official `signer::merge_signers`: "the signers handed on are every address after entry 0, whose Receivable the envelope writes when it has none"):
    // the role-5 consent wallet of the source is proven like a co-signer, so `0904 || its address` (empty value, 90 bytes = 4,500 RU) is written when absent. Since 0.3.30 the RU of 54,963 is reproduced
    // term by term WITH this write (docs/EXECUTOR.md 15t: 527,400 = 180,000 + 197,600 + 50 x 1,262 only if the 90 bytes are in the 1,262), so the marker was absent and is written; `EXEC_MERGE_MARKER=0`
    // writes no row and charges the same 4,500 RU (to compare the state root with and without the row).
    let mut merge_marker_extra = 0u64;
    if op == 0x113 && !session {
        for cw in merge_q_wallets.iter().chain(merge_p_wallets.iter()) {
            if std::env::var("EXEC_MERGE_MARKER").map_or(true, |v| v != "0") {
                let mk = key(0x0904, &[cw]);
                if ov.get(&mk).is_none() {
                    put_grow(ov, mk, val(0x0904, &[]), &mut env_grow);
                    notes.push("IDENTITY_MERGE: a signer's Receivable marker 0904 written (envelope prove of a later entry; 90 bytes)".into());
                }
            } else {
                merge_marker_extra += 4_500;
            }
        }
    }
    // co-signers (role 2): the envelope proves each address like a later entry (`0904 || address` when absent; official `envelope_writes_in`, `signer::cosigners`)
    for a in &cosigners {
        let mk = key(0x0904, &[a]);
        if ov.get(&mk).is_none() {
            put_grow(ov, mk, val(0x0904, &[]), &mut env_grow);
            notes.push("co-signer's Receivable marker 0904 written (envelope proves every role-2 entry)".into());
        }
    }
    // Rule-9 wallet rules (block 54,114): `tx::envelope_writes` of the official chain-exec (tx.rs lines 1662 to 1666) proves, whatever the handler does, the key of the wallet's entry 0 AND of every
    // NEW_SIGNER entry (role 6): a Receivable marker (`0904 || key address`, empty value) written when absent. The NEW_SIGNER of a first POLICY_SET is the member that step 9 found `needed`, i.e. a
    // wallet member other than the signer whose Receivable is absent (`wallet::needed`, chain-tx `needs_new_signer`), so the marker is written exactly when it is absent. Its 90 bytes are +4,500 RU,
    // which the fitted handler work (176,300) already contained (the header RU of block 54,114 is checked): `policy_v2_marker_credit` takes them back out of the handler's fit, so RU is unchanged.
    let mut policy_v2_marker_credit = 0u64;
    if policy_v2 && !session {
        let news = x.signatures.iter().filter(|g| g.role == 6).count();
        let members: Vec<[u8; 20]> = crate::exec::policy::policy_of(&b).members.iter().filter(|(kind, _)| *kind == 1).filter_map(|(_, id)| <[u8; 20]>::try_from(&id[12..]).ok()).filter(|a| *a != signer20).collect();
        if news != members.len() {
            return unsupported(format!("POLICY_SET v2 with {news} NEW_SIGNER entries for {} new wallet members: which member each entry proves is not decoded here", members.len()));
        }
        for a in members {
            let mk = key(0x0904, &[&a]);
            if ov.get(&mk).is_none() {
                let before = env_grow;
                put_grow(ov, mk, val(0x0904, &[]), &mut env_grow);
                policy_v2_marker_credit += RU_PER_NEW_BYTE * (env_grow - before);
                notes.push("NEW_SIGNER's Receivable marker 0904 written (tx::envelope_writes proves every NEW_SIGNER key)".into());
            }
        }
    }
    if let (Some(sk), None) = (skey.as_mut(), stored_rec.as_ref()) {
        // official `chain-exec/src/nonce.rs::set_next` (v0.31.18, Apache-2.0): every Nonce write in (p, keyId, lane) of an existing SessionKey sets the lane bit in `lanesUsed` (a fixed-width field: no new bytes)
        if e.nonce_lane >= 16 {
            return unsupported(format!("nonce lane {} does not fit the 16-bit 0201.lanesUsed bitmask", e.nonce_lane));
        }
        sk.lanes_used |= 1u16 << e.nonce_lane;
        ov.put(ekey(0x0201, &[&e.principal, &e.key_id]), sk.enc());
        mini.insert(ekey(0x0201, &[&e.principal, &e.key_id]), sk.enc());
        notes.push("0201.lanesUsed |= 1<<lane on the first use of the lane (official nonce::set_next)".into());
    }
    // PENDING_CLAIM / AWARD_CLAIM (class 0 / 3): section 6.3's reservation comes out of the claimed total (the handler holds it back) or out of the claimable (official `fees::take_reserve`,
    // `delivery::take`, before the handler: the handler sees the claimable without it)
    let mut claim_reserve = 0u128;
    if let Some(c) = &cov {
        if c.fee.flag && matches!(c.class, 0 | 3) {
            claim_reserve = c.fee.reserve;
            if c.class == 3 && claim_reserve != 0 {
                let acct = if bare { addr_word(&signer20) } else { e.principal };
                let ak = key(0x0901, &[&[27], &acct, &native]);
                let left = bal(ov, &ak).unwrap_or(0).checked_sub(claim_reserve).ok_or_else(|| InvalidTx("AWARD_CLAIM reservation above the claimable (0x0305)".into()))?;
                if left == 0 { ov.del(ak.clone()); mini.remove(&ak); } else { let v = val(0x0901, &[&left.to_be_bytes()]); ov.put(ak.clone(), v.clone()); mini.insert(ak, v); }
            }
        }
    }
    // PENDING_CLAIM (block 58,606): the envelope's `prove` has already written the claimant's `0904` marker, so the handler's own write of it (`prove_claimant`) grows nothing; the handler overlay must see it
    if op == 0x903 && !session {
        let mk = ekey(0x0904, &[&signer20]);
        if let Some(v) = ov.get(&mk) { mini.insert(mk, v); }
    }
    let mut ctx = ECtx::new(ERules::chain(rv));
    ctx.height = height;
    ctx.now_ms = slot_ms;
    ctx.tx_id = d.tx_id;
    ctx.principal = e.principal;
    ctx.actor_tag = if session { 3 } else if bare { 0 } else { 1 };
    ctx.actor = signer20;
    ctx.key_id = e.key_id;
    ctx.auth_ref = e.auth_ref;
    ctx.max_work = e.max_work;
    ctx.sig_work = sig_work;
    if let Some(c) = &cap {
        ctx.grant_scopes = c.scopes.clone();
    }
    ctx.hooks.cap_unchecked = true;
    ctx.hooks.claim_reserve = claim_reserve;
    if !cosigners.is_empty() && !bare {
        // a control change's identity co-signers (role 2) stay the identity's wallets (tag 1); a shared account's are its members (tag 2)
        if !ctl_cosign { ctx.actor_tag = 2; }
        ctx.cosigners = cosigners.clone();
    }
    if merge { ctx.hooks.merge_extra_entries = (x.signatures.len() as u64).saturating_sub(2); }
    if merge && std::env::var("EXEC_MERGE_DUMP").is_ok_and(|v| v == "1") { eprintln!("[merge-dump] signature entries (role, keyType, len): {:?}", x.signatures.iter().map(|g| (g.role, g.key_type, g.sig.len())).collect::<Vec<_>>()); }
    ctx.hooks.merge_ru_fee = Some(prices.1);
    ctx.hooks.merge_currency = native;
    ctx.hooks.policy_v2_marker_credit = policy_v2_marker_credit;
    // 0x606 `entry::change`: the per-block ordinal counter [INF: starts at 0 each block, +1 per entry change] (spec EXECUTOR-0604-0605-0606 8.4)
    ctx.hooks.entry_ordinal = Some(*ordinal);
    ctx.hooks.guess_spend_grant = guess.spend_grant;
    if op == 0x608 {
        // `TdhInputs::leaf_under` of the poll's snapshot day (official polls::ballot step 4): the node's held day lists (`day_roll::set_held_leaves`); a day the run does not hold keeps the named gap
        let (pid, w) = (b.b32("pollId"), b.addr("wallet"));
        if let Some(poll) = ov.get(&ekey(0x060b, &[&pid])).and_then(|v| crate::exec::polls::Poll::dec(&v)) {
            if let Some(l) = crate::day_roll::held_leaf_as_read(poll.snapshot_day as u32, &w) {
                ctx.hooks.tdh_held = true;
                if let Some((cid, t)) = l {
                    ctx.hooks.tdh_leaf.insert(w, (cid, t));
                    let k = ekey(0x060c, &[&pid, &cid]);
                    if let Some(v) = ov.get(&k) { mini.insert(k, v); }
                }
            }
        }
    }
    if bare && !session {
        let pk = ekey(0x0109, &[&addr_word(&signer20)]);
        if let Some(v) = ov.get(&pk) { mini.insert(pk, v); }
    }
    let (out, store) = apply(&mini, ctx, &hdr_of(e), op, &d.body);
    if op == 0x606 && out.status == Status::Ok && out.writes.iter().any(|w| w.tag == 0x0603) { *ordinal = ordinal.wrapping_add(1); }
    notes.extend(out.notes.iter().map(|n| n.to_string()));
    // A user failure (docs/EXECUTOR.md, blocks 47814..49286, the first one on chain: 49286, DELEGATION_REVOKE 0x2120): the handler overlay is dropped, the envelope overlay (nonce, marker) stays, the fee
    // is paid and the leaf carries (code, detail) with computation = sigWork + opWork + envelope bytes. Taken only when the handler metered nothing but the base work and wrote
    // nothing; a failure after a `Meter::add` or a write is refused (whether the binary keeps that work and growth in the charge is not known).
    let policy_term = if bare { 0 } else { ov.get(&ekey(0x0109, &[&e.principal])).map_or(0, |v| 12 * v.len() as u64) };
    let base_only = crate::exec::base_op_work(op, rv).map(|b| b + policy_term) == Some(out.work) && out.growth == 0;
    let mut leaf = (0u128, 0u128);
    let mut generalised_leaf = false;
    match out.status {
        Status::Ok => {}
        Status::Fail(c, dt) if base_only => {
            leaf = (c as u128, dt as u128);
            notes.push(format!("{opname} failed with 0x{c:x} detail 0x{dt:x}: leaf with the failure code, handler overlay dropped, nonce kept, fee paid (docs/EXECUTOR.md, blocks 47814..49286)"));
        }
        // from rule 19 the official step 6 admits more NFT values than the ones re-expressed here, so a refusal there is a gap, not a bad block
        Status::CheckReject(c, dt) if e.rule_version >= 19 && matches!(op, 0x1405 | 0x1407..=0x140a | 0x1410 | 0x1411 | 0x1413) => return unsupported(format!("{opname} with a value opened since rule 19 (step 6 here refuses it: code 0x{c:x}, detail 0x{dt:x})")),
        Status::CheckReject(c, dt) => return invalid(format!("Op::check rejected the {opname} (code 0x{c:x}, detail 0x{dt:x})")),
        // step 9 refuses these before the nonce: a claim whose item is not open, this address's and unexpired (0x2903), AWARD_CLAIM above the claimable (0x1007) or past maxCredits (0x2907)
        Status::Fail(c, dt) if matches!((op, c), (0x903, 0x2903) | (0x905, 0x1007) | (0x905, 0x2907)) => return invalid(format!("{opname} is inadmissible: 0x{c:x} detail 0x{dt:x} (official step 9)")),
        // Any other handler failure (official `tx.rs`: a `Fail::Rule` is charged opWork-so-far + sigWork + 50 x envelope bytes, the handler's writes and bytes dropped): MODELLED, NOT VERIFIED -
        // only the two leaves above are on the chain (0x2120 at 49,286; the stale rating 0x1001 of 50,692 / 50,696 / 50,700). The state growth the handler met is not charged.
        Status::Fail(c, dt) => {
            leaf = (c as u128, dt as u128);
            generalised_leaf = true;
            notes.push(format!("{opname} failed with 0x{c:x} detail 0x{dt:x}: leaf charged opWork-so-far + sigWork + envelope bytes, handler overlay dropped (official tx.rs; MODELLED, not verified against a real block)"));
        }
        Status::Gap(m) => return unsupported(format!("gap in {opname}: {m}{}", if out.notes.is_empty() { String::new() } else { format!(" [{}]", out.notes.join(" || ")) })),
        st => return unsupported(format!("{opname} handler stopped: {st:?}")),
    }
    if leaf == (0, 0) {
        let store = store.expect("Ok has a store");
        let mut seen = std::collections::BTreeSet::new();
        for w in &out.writes {
            if seen.insert(w.key.clone()) {
                match store.get(&w.key) {
                    Some(v) => ov.put(w.key.clone(), v.clone()),
                    None => ov.del(w.key.clone()),
                }
            }
        }
    }
    // Rule-9 IDENTITY_JOIN (54,447): header RU 283,150 = 2 x 90,000 + 52,300 + 50 x 1,017; the model counts 853 bytes. The 164 bytes are 74 bytes' worth (3,700) of the `check_joiner` read and the joiner's 90-byte
    // 0904 marker (written above since 0.3.20). Switch off the read with EXEC_JOIN_EXTRA=0.
    let join_extra = if op == 0x10f && rv >= 9 && std::env::var("EXEC_JOIN_EXTRA").map_or(true, |v| v != "0") { JOIN_RULE9_EXTRA_RU } else { 0 };
    // [INF] fitted constant: the first RATING_SET of rule 10 (block 55,059, a new 0701 row of a rater with no 0703 row) has header RU 208,950, the model 206,550: +48 bytes = 2,400 RU. Which row grows by
    // 48 bytes (a rule-10 ptdh row, or a larger 0703 / 0701 value) is NOT known, so only the RU is fitted (the state root of 55,059 shows the rest). The only 0x701 in the headers 54,900..55,539 is 55,059.
    // Switch off with EXEC_RATING_EXTRA=0.
    let rating_extra = if false && op == 0x701 && rv >= 10 && out.writes.iter().any(|w| w.tag == 0x0701) && std::env::var("EXEC_RATING_EXTRA").map_or(true, |v| v != "0") { RATING_RULE10_EXTRA_RU } else { 0 };
    // A refused create (0x2101 at 81,866: header RU 155,000, the model 157,400) writes no binding, so it carries none of those 48 bytes: only a successful 0x101 takes the extra.
    // [INF] run 46: the six +2,400 gaps (56,043 second tx, 56,070, 56,115, 56,248, 56,807 = ratings that UPDATE an existing row, and 56,194 = IDENTITY_CREATE v1) show the same 48 bytes: at rule 10 every rating write (new or update) and the 0x101 carry them. 54,969 (an earlier 0x101, a +2,100 gap under the old model) is not checked.
    let rating_extra = rating_extra + if op == 0x101 && rv >= 10 && leaf == (0, 0) && std::env::var("EXEC_RATING_EXTRA").map_or(true, |v| v != "0") { RATING_RULE10_EXTRA_RU } else { 0 };
    let sponsor_ru = crate::sponsor_fee::sponsor_work(e.fee_mode, rule_def_of(rv).mode2_no_rules, SPONSOR_READ_RU, SPONSOR_ABSENT_RU);
    // a failed handler's leaf counts the work it metered (`out.work`), not its state growth (official `tx.rs`); sponsorWork is part of opWork, so a failure pays it too
    let handler_ru = if generalised_leaf { out.work } else { out.ru };
    // `Prices::cosigner` (2 reads = 7,400 at W1) per role-2 entry, counted in opWork as the meter starts (`cosigner_reads_for`)
    let cosign_ru = 7_400 * cosigners.len() as u64;
    // rule 9 and later (official `tx.rs` step 9, `wallet_read`): a transaction signed by a wallet key (no authRef) of an account with the wallet's own AccountPolicy at its address word pays that record's read, 12 RU a byte,
    // whether the account is the bare wallet or an identity the wallet is bound to (a bare wallet's read is in its handler's work; docs/EXECUTOR.md, 62,264: 244 bytes = 2,928 RU on a PROFILE_REPLACE of rule 11)
    let wallet_term = if !bare && !session && rv >= 9 { ov.get(&ekey(0x0109, &[&addr_word(&signer20)])).map_or(0, |v| 12 * v.len() as u64) } else { 0 };
    let ru = ru_delta_knob(height, sig_work + sponsor_ru + handler_ru + RU_PER_NEW_BYTE * env_grow + join_extra + rating_extra + merge_marker_extra + cosign_ru + wallet_term);
    if ru > e.max_work {
        return unsupported(format!("failure 0x1009 (RU {ru} above maxWork {})", e.max_work));
    }
    let kbal = |ov: &Ov, kind: u8, a: &[u8; 20]| bal(ov, &key(0x0901, &[&[kind], &addr_word(a), &native])).unwrap_or(0);
    let (k1, k2, kf) = (kbal(ov, 1, &signer20), kbal(ov, 2, &signer20), kbal(ov, 0x0f, &signer20));
    let base_fee = tx.len() as u128 * prices.0 + ru as u128 * prices.1;
    let mode = fee_cover.resolve(rv);
    if e.fee_mode != 3 {
        // a sponsored transaction (official `fees::sponsor`): the reserve must be held by the payer, the fee (base + tip) leaves it, the pool takes it. The signer pays nothing.
        let reserve = crate::fee_cover::fee_calc(prices.0, prices.1, e.max_fee, e.tip_per_ru, tx.len() as u128, e.max_work, 0, None).reserve;
        let refuse = |r: crate::envelope::Reject| InvalidTx(format!("sponsored fee refused: 0x{:04x} detail 0x{:x}", r.code, r.detail));
        let (pk, payer20, held) = if let Some(m) = &mode1_ctx {
            let pk = key(0x0901, &[&[5], &sref, &native]);
            let held = bal(ov, &pk).unwrap_or(0);
            crate::sponsor_fee::cover_mode1(m, reserve, held).map_err(refuse)?;
            (pk, m.al.sponsor, held)
        } else {
            let s20 = sponsor_s20.ok_or_else(|| Unsupported("fee mode 2 without a sponsor".into()))?;
            let pk = key(0x0901, &[&[2], &addr_word(&s20), &native]);
            let held = bal(ov, &pk).unwrap_or(0);
            crate::sponsor_fee::cover_mode2(held, reserve).map_err(refuse)?;
            (pk, s20, held)
        };
        let fee = charge_fee(ov, pk, held, e, tx.len(), ru, prices)?;
        if let Some(m) = &mode1_ctx {
            ov.put(ekey(0x0a02, &[&sref, &[m.slot]]), crate::sponsor_fee::settle_use(m, fee, leaf == (0, 0)).enc());
        }
        notes.push(format!("fee mode {}: the {} pays {fee} (reserve {reserve}); the signer pays nothing (official fees::sponsor; NOT verified against a real block)", e.fee_mode, if mode1_ctx.is_some() { "allowance" } else { "sponsor" }));
        return Ok((d.tx_id, ru, fee, FeeHint { tx_id: d.tx_id, signer: signer20, anchor: Some(pr.anchor), payer: payer20, mode, principal: Some(e.principal), payer_class: None, signer_kind1: k1, signer_kind2: k2, signer_kind_f: kf, fee }, leaf));
    }
    if let Some(cov) = cov {
        // V52: net effect = payer -fee (reserve taken, refund returned), pool_add(base + tip), a delegated tx's capability budget kind 4 spent += fee
        let ch = crate::fee_cover::charge(&cov.fee, prices.0, prices.1, e.max_fee, e.tip_per_ru, tx.len() as u128, e.max_work, ru, 0).map_err(|er| InvalidTx(format!("Fee::charge {er:?}")))?;
        if matches!(cov.class, 0 | 3) {
            // a claim pays its fee out of what it claims (official `fees::pay`): the reservation already left the claimed total (class 0, held back by the handler) or the claimable (class 3);
            // the base goes to FEE_POOL, the refund (reserve - fee) returns to the same holder. A failed claim handler is an invariant stop in the official `pay`.
            if leaf != (0, 0) {
                return unsupported("a claim whose handler failed: the official `pay` stops on a claim that did not take its reservation");
            }
            if cov.class == 0 && out.claim_held != cov.fee.reserve {
                return unsupported(format!("PENDING_CLAIM held back {} of a reservation of {} (the official `pay` stops: a claim whose handler did not take its reservation)", out.claim_held, cov.fee.reserve));
            }
            if cov.fee.flag {
                pool_add(ov, ch.fee)?;
                if ch.refund != 0 {
                    if cov.class == 0 {
                        // `RefundTo::ClaimHolder`: rules 6.. read no binding (native membership), held transfers never do: `Balance[ADDRESS signer]`, no number
                        let rk = key(0x0901, &[&[2], &addr_word(&signer20), &native]);
                        let nb = bal(ov, &rk).unwrap_or(0).checked_add(ch.refund).ok_or_else(|| Unsupported("refund overflow".into()))?;
                        ov.put(rk, val(0x0901, &[&nb.to_be_bytes()]));
                    } else {
                        // `delivery::refund`: back to the claimable; an AUTO account is listed in the settle when it is not (`awards::list_account`, not modelled)
                        let acct = if bare { addr_word(&signer20) } else { e.principal };
                        let auto = ov.get(&ekey(0x0919, &[&acct])).is_none();
                        if auto && ov.get(&ekey(0x0914, &[&acct])).is_none() {
                            return unsupported("AWARD_CLAIM refund to an AUTO account that is not in the settle's list (awards::list_account is not modelled)");
                        }
                        let ak = key(0x0901, &[&[27], &acct, &native]);
                        let nb = bal(ov, &ak).unwrap_or(0).checked_add(ch.refund).ok_or_else(|| Unsupported("refund overflow".into()))?;
                        ov.put(ak, val(0x0901, &[&nb.to_be_bytes()]));
                    }
                }
            }
            let payer20 = signer20;
            if cov.gate && ch.fee != 0 {
                return unsupported("a session key's claim: the capability FEE budget spend of a claim is not modelled");
            }
            notes.push(format!("fee class {}: the claim pays {} out of what it claims (official fees::pay; NOT verified against a real block)", cov.class, ch.fee));
            return Ok((d.tx_id, ru, ch.fee, FeeHint { tx_id: d.tx_id, signer: signer20, anchor: Some(pr.anchor), payer: payer20, mode, principal: Some(e.principal), payer_class: Some(cov.class), signer_kind1: k1, signer_kind2: k2, signer_kind_f: kf, fee: ch.fee }, leaf));
        }
        let (pk, payer20) = match cov.class {
            4 => (key(0x0901, &[&[1], &e.principal, &native]), signer20),
            // a bare wallet: class 1 (IDENTITY_CREATE) and class 2 pay from the signer's kind-2 balance (V52.2)
            1 => (key(0x0901, &[&[2], &addr_word(&signer20), &native]), signer20),
            2 => {
                let a = cov.anchor.unwrap_or(signer20);
                (key(0x0901, &[&[2], &addr_word(&a), &native]), a)
            }
            c => return unsupported(format!("fee payer class {c}")),
        };
        let pb = bal(ov, &pk).unwrap_or(0);
        if pb < ch.fee {
            return invalid("payer balance below the fee (Fee::charge reject 8)");
        }
        ov.put(pk, val(0x0901, &[&(pb - ch.fee).to_be_bytes()]));
        pool_add(ov, ch.fee)?;
        if cov.gate && ch.fee != 0 {
            let auth = e.auth_ref.unwrap();
            let mut c = ov.get(&ekey(0x0301, &[&auth])).and_then(|v| Capability::dec(&v)).ok_or_else(|| Unsupported("capability missing at pay (internal error in the chain)".into()))?;
            match c.budgets.iter_mut().find(|bg| bg.0 == 4 && bg.1 == native) {
                Some(bg) => bg.3 += ch.fee,
                None => return unsupported("capability has no native kind-4 budget at pay (internal error in the chain)"),
            }
            cap = Some(c.clone());
            ov.put(ekey(0x0301, &[&auth]), c.enc());
        }
        let _ = &cap;
        notes.push("fees::check (0130 fee_spend): the tracking flag +0xe5 is taken as off (source not decoded); no 0130 write".into());
        return Ok((d.tx_id, ru, ch.fee, FeeHint { tx_id: d.tx_id, signer: signer20, anchor: Some(pr.anchor), payer: payer20, mode, principal: Some(e.principal), payer_class: Some(cov.class), signer_kind1: k1, signer_kind2: k2, signer_kind_f: kf, fee: ch.fee }, leaf));
    }
    if session {
        return unsupported("session-key fee payer under a legacy --fee-cover mode (use by-rule / v52)");
    }
    let payer20 = match mode {
        FeeCover::Anchor => pr.anchor,
        FeeCover::Waves if k1 < base_fee => pr.anchor,
        _ => signer20,
    };
    let pk = key(0x0901, &[&[2], &addr_word(&payer20), &native]);
    let Some(pbal) = bal(ov, &pk) else { return unsupported("fee payer has no kind-2 balance (failure 0x1007)") };
    let fee = charge_fee(ov, pk, pbal, e, tx.len(), ru, prices)?;
    Ok((d.tx_id, ru, fee, FeeHint { tx_id: d.tx_id, signer: signer20, anchor: Some(pr.anchor), payer: payer20, mode, principal: Some(e.principal), payer_class: None, signer_kind1: k1, signer_kind2: k2, signer_kind_f: kf, fee }, leaf))
}

/// Execute the block's transactions over the overlay `ov` (which already holds the block's system writes). `height` is the assignedHeight of new numbers, `slot_ms` = slot start time,
/// `slot` and `parent_slot` give the fee-market elapsed slots. Returns the tally; writes the balances, nonce, numbering, `0a07` and `0a05`.
pub fn execute_txs(txs: &[Vec<u8>], ov: &mut Ov, height: u64, slot: u64, slot_ms: u64, parent_slot: Option<u64>) -> anyhow::Result<TxReport> {
    execute_txs_with(txs, ov, height, slot, slot_ms, parent_slot, FeeCover::default())
}

/// `execute_txs` with the fee-cover choice for principal-bound txs (`FeeCover`).
#[allow(clippy::too_many_arguments)]
pub fn execute_txs_with(txs: &[Vec<u8>], ov: &mut Ov, height: u64, slot: u64, slot_ms: u64, parent_slot: Option<u64>, fee_cover: FeeCover) -> anyhow::Result<TxReport> {
    execute_txs_opts(txs, ov, height, slot, slot_ms, parent_slot, fee_cover, Guess::default())
}

/// `execute_txs_with` and the `Guess` switches.
#[allow(clippy::too_many_arguments)]
pub fn execute_txs_opts(txs: &[Vec<u8>], ov: &mut Ov, height: u64, slot: u64, slot_ms: u64, parent_slot: Option<u64>, fee_cover: FeeCover, guess: Guess) -> anyhow::Result<TxReport> {
    let native = native_asset();
    let (Some(p1), Some(p2)) = (price(ov, 1), price(ov, 2)) else { return unsupported("no 0a05 fee market record in the pre-state") };
    let mut rep = TxReport::default();
    let mut ordinal = guess.ordinal_start;
    for tx in txs {
        let x = parse_tx(tx).map_err(|e| Unsupported(format!("tx that does not parse ({e})")))?;
        // rule 9 wallet rules: RECOVERY_START v2 (+ starters u16) is still a named gap; POLICY_SET v2 of a bare wallet is wired (`exec::policy::policy_set_v2_bare`, block 54,114)
        if x.op_type == 0x106 && x.op_version >= 2 {
            return unsupported("gap in RECOVERY_START v2: the rule-9 wallet-rule handler (starters, dailyLimit, recoveryDelayDays, soloStop) is not decoded");
        }
        if x.op_type == 0x105 && x.op_version >= 2 && x.env.principal != [0u8; 32] {
            return unsupported("gap in POLICY_SET v2: only the bare-wallet creation of block 54,114 is wired (a principal-bound v2 policy is not decoded)");
        }
        // rule 10 IDENTITY_MERGE (0x113) is wired for the one shape seen on chain (`exec::h1xx::identity_merge`, [INF]); the stepped merge 0x114 is a named gap
        if (x.op_type == 0x901 && x.env.principal != [0u8; 32]) || matches!(x.op_type, 0x140c | 0x801 | 0x802 | 0x803 | 0x1001 | 0x1002 | 0x1401 | 0x1405 | 0x1407 | 0x1410 | 0x1411 | 0x1408 | 0x1409 | 0x140a | 0x1413 | 0x1004 | 0x1005 | 0x1009 | 0xb01..=0xb05 | 0xa01 | 0xa02 | 0x603 | 0x610 | 0x611 | 0x903 | 0x904 | 0x905 | 0x902 | 0x10d | 0x10e | 0x106 | 0x108 | 0x109 | 0x10a | 0x10b | 0x10c | 0x130 | 0x112 | 0x122 | 0x123 | 0x110 | 0x201 | 0x303 | 0x101 | 0x105 | 0x10f | 0x113 | 0x114 | 0x131 | 0x132 | 0x120 | 0x121 | 0x124 | 0x102 | 0x103 | 0x301 | 0x604 | 0x701 | 0x401 | 0x402 | 0x403 | 0x404 | 0x501 | 0x502 | 0x503 | 0x504 | 0x605 | 0x606 | 0x607 | 0x608 | 0x609 | 0x60a) {
            let (id, ru, fee, hint, (code, detail)) = bound_tx(tx, &x, ov, height, slot_ms, (p1, p2), fee_cover, guess, &mut rep.notes, &mut ordinal)?;
            if std::env::var("EXEC_TX_RU_TRACE").is_ok() { eprintln!("tx ru h={height} op=0x{:03x} v{} ru={ru} code={code:#x} signers={}", x.op_type, x.op_version, x.signatures.len()); }
            rep.used_bytes += tx.len() as u64;
            rep.used_ru += ru;
            rep.fee_total += fee;
            rep.results.push((id, code, detail, fee, ru as u128));
            rep.fee_hints.push(hint);
            continue;
        }
        let Op::Transfer(t) = &x.op else {
            return unsupported(format!("op 0x{:03x} {}{}", x.op_type, crate::ops::lookup(x.op_type).map_or("(no such op)", |o| o.0), official_note(block_rule(x.env.rule_version, slot_ms), x.op_type, x.op_version)));
        };
        let rvt = block_rule(x.env.rule_version, slot_ms);
        if (6..=crate::fork_table::MAX_RULE).contains(&rvt) {
            envelope_precheck(&x, rvt, "BALANCE_TRANSFER")?;
        }
        let e = &x.env;
        if e.principal != [0u8; 32] {
            return unsupported("BALANCE_TRANSFER of a principal-bound tx (kind-1 holder, policy term, auth)");
        }
        if e.key_type != 1 || e.auth_ref.is_some() || e.eth_ref.is_some() || e.sponsor_ref.is_some() || e.fee_mode != 3 {
            return unsupported(format!("tx envelope (key type {}, auth {}, eth ref {}, fee mode {}, sponsor {}): only a bare secp256k1 wallet paying its own fee is specified", e.key_type, e.auth_ref.is_some(), e.eth_ref.is_some(), e.fee_mode, e.sponsor_ref.is_some()));
        }
        if x.signatures.len() != 1 || x.signatures[0].sig.len() != 65 {
            return unsupported("tx with a signature list other than one 65-byte signature");
        }
        if e.key_id[..12] != [0u8; 12] {
            return invalid("key id of a type-1 key is not an address word");
        }
        let id = tx_id(tx)?;
        let signer = tx_sender(tx).map_err(|er| InvalidTx(format!("signature: {er}")))?;
        if signer != hex0x(&e.key_id[12..]) {
            return invalid(format!("signer {signer} is not the key id"));
        }
        if slot_ms < e.not_before || slot_ms > e.expires_at {
            return invalid(format!("tx not valid at the slot time {slot_ms} (notBefore {}, expiresAt {})", e.not_before, e.expires_at));
        }
        if t.asset_id != native {
            return unsupported("transfer of a non-native asset (failure 0x10d)");
        }
        if t.recipient_kind != 2 && t.recipient_kind != 1 {
            return unsupported(format!("BALANCE_TRANSFER to a recipient of kind {} (neither a principal nor an address)", t.recipient_kind));
        }
        if t.recipient_kind == 2 && t.recipient[..12] != [0u8; 12] {
            return unsupported("recipient is not an address word");
        }
        let (sender, addr20) = (e.key_id, &e.key_id[12..]);
        let mut grow = 0u64;
        // envelope: nonce::check, then 0202 = nonce + 1 and the 0904 marker of a first-time bare wallet
        let nk = key(0x0202, &[&[0u8; 32], &sender, &e.nonce_lane.to_be_bytes()]);
        let stored = ov.get(&nk).filter(|v| v.len() == 12).map(|v| u64at(&v, 4)).unwrap_or(0);
        if stored != e.nonce {
            return unsupported(format!("nonce failure 0x301 (stored next {stored}, tx {}): the failure leaf is never seen on chain", e.nonce));
        }
        put_grow(ov, nk, val(0x0202, &[&(e.nonce + 1).to_be_bytes()]), &mut grow);
        let mk = key(0x0904, &[addr20]);
        if ov.get(&mk).is_none() {
            put_grow(ov, mk, val(0x0904, &[]), &mut grow);
        }
        // handler: credit first (credit_unbound: a kind-2 balance and the kind-3 number of a new address), then debit
        let to_principal = t.recipient_kind == 1;
        if to_principal && ov.get(&key(0x0101, &[&t.recipient])).is_none() {
            return unsupported("BALANCE_TRANSFER to a principal that does not exist (failure 0x100f)");
        }
        // `money::move_funds_from` with recipientKind 1 (0.27.1 `transfer::from_address`): the credit goes to the principal's own kind-1 row; a kind-1 holder has its number since
        // its creation (or import), so a new row grows by its bytes only and no kind-3 number is assigned
        let rk = key(0x0901, &[&[if to_principal { 1 } else { 2 }], &t.recipient, &native]);
        let sk = key(0x0901, &[&[2], &sender, &native]);
        let Some(sb) = bal(ov, &sk) else { return unsupported("sender has no kind-2 balance (failure 0x1007)") };
        // check 2 of the official `transfer::from_address` for a PRINCIPAL recipient (chain-exec handlers/transfer.rs, Apache-2.0; block 85,395): `takes_principal`. Under identity policies (rule version 7 on) money
        // never goes into an identity: only a SHARED principal that is ACTIVE takes it; before, ACTIVE or HELD. Else 0x100F, field 4: the handler's effects are dropped, the envelope's (nonce, marker) stay,
        // the fee is charged, and the RU is the signature work and the op's base work plus the growth of what stayed (no recipient row).
        if to_principal {
            let rec = ov.get(&key(0x0101, &[&t.recipient])).unwrap();
            let (kind, status) = (rec[4], rec[5]);
            let takes = if rvt >= 7 { kind == 2 && status == 1 } else { status == 1 || status == 2 };
            if !takes {
                let ru = SIG_WORK + base_op_work(0x901, e.rule_version).unwrap_or(55_300) + RU_PER_NEW_BYTE * grow;
                let fee = charge_fee(ov, sk.clone(), sb, e, tx.len(), ru, (p1, p2))?;
                rep.fee_hints.push(FeeHint { tx_id: id, signer: addr20.try_into().unwrap(), anchor: None, payer: addr20.try_into().unwrap(), mode: FeeCover::Signer, principal: None, payer_class: None, signer_kind1: 0, signer_kind2: sb, signer_kind_f: 0, fee });
                rep.used_bytes += tx.len() as u64;
                rep.used_ru += ru;
                rep.fee_total += fee;
                rep.results.push((id, 0x100f, 4 << 16, fee, ru as u128));
                continue;
            }
        }
        // checks 3 and 5 of `transfer::from_address`: the signer's own address (0x2901, field 4), then the balance AFTER the fee reservation below the amount (0x1007, field 2). The handler's effects are dropped,
        // the envelope's stay and the fee is charged.
        let reserve = crate::fee_cover::fee_calc(p1, p2, e.max_fee, e.tip_per_ru, tx.len() as u128, e.max_work, 0, None).reserve;
        if sb < reserve {
            return invalid("payer balance below the fee reservation (official step 9)");
        }
        let refused = if !to_principal && sender == t.recipient {
            Some((0x2901u128, 4u128 << 16))
        } else if sb - reserve < t.amount {
            Some((0x1007, 2 << 16))
        } else {
            None
        };
        if let Some((code, detail)) = refused {
            let ru = SIG_WORK + base_op_work(0x901, e.rule_version).unwrap_or(55_300) + RU_PER_NEW_BYTE * grow;
            if ru > e.max_work {
                return unsupported(format!("failure 0x1009 (RU {ru} above maxWork {})", e.max_work));
            }
            let fee = charge_fee(ov, sk.clone(), sb, e, tx.len(), ru, (p1, p2))?;
            rep.fee_hints.push(FeeHint { tx_id: id, signer: addr20.try_into().unwrap(), anchor: None, payer: addr20.try_into().unwrap(), mode: FeeCover::Signer, principal: None, payer_class: None, signer_kind1: 0, signer_kind2: sb, signer_kind_f: 0, fee });
            rep.used_bytes += tx.len() as u64;
            rep.used_ru += ru;
            rep.fee_total += fee;
            rep.results.push((id, code, detail, fee, ru as u128));
            continue;
        }
        // A recipient address bound to a principal is credited like any address: `from_address` reads no 0102 (0.27.1 skeleton) and the real 47814 credits the bound
        // address's own kind-2 row (existing record, so no number and no new bytes); a bound address with no kind-2 row would get a new row and a number like any other.
        // Held transfers (rule 11, official `transfer::from_address` / `money::credit_from_address` / `money::hold`): a credit to an address that is not proven (no 0904 Receivable) and not below
        // `minPendingAmount` is parked as a Pending item with the sender's address word as its sender, 0x2902 at a bound; the meter takes `held_counts` (7,400) before the counts and `held_write` (17,200) after.
        let er = crate::exec::Rules::chain(rvt);
        let held = rvt >= 11 && !to_principal && t.amount >= er.min_pending_amount && ov.get(&key(0x0904, &[&t.recipient[12..]])).is_none();
        let mut held_ru = 0u64;
        if held {
            use crate::exec::rec::{PendingCount, PendingRec, W};
            let (ks, kr) = (crate::exec::rec::key(0x0906, &[&[1], &sender]), crate::exec::rec::key(0x0906, &[&[2], &t.recipient]));
            let cs = ov.get(&ks).and_then(|v| PendingCount::dec(&v)).unwrap_or_default();
            let cr = ov.get(&kr).and_then(|v| PendingCount::dec(&v)).unwrap_or_default();
            if cs.open >= er.max_pending_per_sender || cr.open >= er.max_pending_per_recipient {
                return unsupported("held transfer refused at a pending bound (failure 0x2902): the failure leaf is never seen on chain");
            }
            held_ru = 24_600;
            let pid = crate::exec::ids::pending_id(&sender, cs.next_seq);
            let exp = slot_ms.saturating_add(er.pending_expiry_ms);
            let r20: [u8; 20] = t.recipient[12..].try_into().unwrap();
            put_grow(ov, crate::exec::rec::key(0x0905, &[&pid]), PendingRec { recipient: r20, sender, expires_ms: exp }.enc(), &mut grow);
            put_grow(ov, key(0x0901, &[&[0x0f], &pid, &native]), val(0x0901, &[&t.amount.to_be_bytes()]), &mut grow);
            put_grow(ov, ks, PendingCount { open: cs.open + 1, next_seq: cs.next_seq + 1 }.enc(), &mut grow);
            put_grow(ov, kr, PendingCount { open: cr.open + 1, next_seq: cr.next_seq }.enc(), &mut grow);
            // `queue::add` (queue 1, PENDING_EXPIRE 0x0f3c): the bucket of max(head bucket, day(expiry)), its item, the head
            let hk = vec![0x11u8, 0x01, 1];
            let head = ov.get(&hk).and_then(|v| { let mut r = crate::exec::rec::Rd::val(&v)?; Some((r.u64()?, r.u64()?, r.u64()?)) }).unwrap_or((0, 0, 0));
            let (hb, hs) = if head.2 == 0 { (slot_ms / 86_400_000, 0) } else { (head.0, head.1) };
            let bucket = hb.max(exp / 86_400_000);
            let bk = crate::exec::rec::key(0x1104, &[&[1], &bucket.to_be_bytes()]);
            let seq = ov.get(&bk).and_then(|v| crate::exec::rec::rd_u64(&v)).unwrap_or(0);
            put_grow(ov, bk, crate::exec::rec::u64_val(0x1104, seq + 1), &mut grow);
            put_grow(ov, crate::exec::rec::key(0x1102, &[&[1], &bucket.to_be_bytes(), &seq.to_be_bytes()]), W::rec(0x1102).u16(0x0f3c).u64(exp).raw(&pid).bytes(&[]).done(), &mut grow);
            put_grow(ov, hk, W::rec(0x1101).u64(hb).u64(hs).u64(head.2 + 1).done(), &mut grow);
        } else {
            let new_recipient = ov.get(&rk).is_none();
            let rb = bal(ov, &rk).unwrap_or(0).checked_add(t.amount).ok_or_else(|| Unsupported("recipient balance overflow (failure 0x1008)".into()))?;
            put_grow(ov, rk, val(0x0901, &[&rb.to_be_bytes()]), &mut grow);
            if new_recipient && !to_principal {
                let (c3, mut k5) = (key(0x0003, &[&[3], &[0u8; 32]]), key(0x0005, &[&[3], &[0u8; 32]]));
                k5.extend(t.recipient);
                if ov.get(&k5).is_none() {
                    let Some(old) = ov.get(&c3).filter(|v| v.len() == 12) else { return unsupported("no 0003 kind-3 counter in the pre-state") };
                    let num = u64at(&old, 4);
                    put_grow(ov, c3, val(0x0003, &[&(num + 1).to_be_bytes()]), &mut grow);
                    put_grow(ov, key(0x0004, &[&[3], &[0u8; 32], &num.to_be_bytes()]), val(0x0004, &[&t.recipient, &height.to_be_bytes()]), &mut grow);
                    put_grow(ov, k5, val(0x0005, &[&num.to_be_bytes(), &height.to_be_bytes()]), &mut grow);
                }
            }
        }
        let after_amount = sb - t.amount;
        put_grow(ov, sk.clone(), val(0x0901, &[&after_amount.to_be_bytes()]), &mut grow);
        // RU and fee
        let ru = SIG_WORK + base_op_work(0x901, e.rule_version).unwrap_or(55_300) + held_ru + RU_PER_NEW_BYTE * grow;
        if ru > e.max_work {
            return unsupported(format!("failure 0x1009 (RU {ru} above maxWork {})", e.max_work));
        }
        let fee = charge_fee(ov, sk, after_amount, e, tx.len(), ru, (p1, p2))?;
        rep.fee_hints.push(FeeHint { tx_id: id, signer: addr20.try_into().unwrap(), anchor: None, payer: addr20.try_into().unwrap(), mode: FeeCover::Signer, principal: None, payer_class: None, signer_kind1: 0, signer_kind2: sb, signer_kind_f: 0, fee });
        rep.used_bytes += tx.len() as u64;
        rep.used_ru += ru;
        rep.fee_total += fee;
        rep.results.push((id, 0, 0, fee, ru as u128));
    }
    rep.results_root = crate::body::results_root(&rep.results);
    fee_market(ov, &rep, slot, parent_slot)?;
    Ok(rep)
}

/// One vote credit of the block as `awards::block_end` sees it (V18.3): the vote's slot, the voter key, the account the key belongs to (0c13) and the roster
/// weight of the key on the day of the vote slot (`None` when the day's weights are unknown).
pub struct FeeItem {
    pub slot: u64,
    pub key: B32,
    pub account: B32,
    pub weight: Option<u128>,
}

/// kind-4 bucket owner of a credit: the account itself when the key id is 0, else `K(T("6529.KeyBucket.v1") || account || keyId)`.
pub fn bucket_owner(account: &B32, key_id: &B32) -> B32 {
    if *key_id == [0u8; 32] {
        *account
    } else {
        k(&[&t("6529.KeyBucket.v1"), account, key_id])
    }
}

/// `fees::shares_at_block_end` -> `awards::block_end` (V18.3, `fee_payout::block_end`), run at the end of EVERY block after its transactions: pays the
/// earlier shares to the voters whose votes the block credits (FEE_POOL debit, kind-4 bucket credit, `paid`), drops the expired shares, assigns the rest
/// of the pool (the block's own `pool_add`s, returned dust, `0a07.unassigned`) to the new share of the block's slot with `totalWeight` = `total_s`, rewrites
/// every live share, sets `0a07 = (oldest, slot, 0)`. [verified 2026-11-29: block 39596's state root (no payout yet); the payout itself has no state
/// commit to compare with before 41570, only the 1-wei payout of block 42227 in the spec's replay.]
pub fn fee_block_end(ov: &mut Ov, slot: u64, total_s: u128, items: &[FeeItem]) -> anyhow::Result<()> {
    use crate::fee_payout::{block_end, parse_share, share_value, Share};
    use std::collections::BTreeMap;
    let native = native_asset();
    let mut shares: BTreeMap<u64, Share> = BTreeMap::new();
    let mut next: BTreeMap<u64, u64> = BTreeMap::new();
    for (k6, v) in ov.scan(&[0x0a, 0x06]) {
        if k6.len() != 10 {
            continue;
        }
        let Some((s, n)) = parse_share(&v) else { return unsupported("a 0a06 record that is not 60 bytes") };
        let sl = u64::from_be_bytes(k6[2..10].try_into().unwrap());
        shares.insert(sl, s);
        next.insert(sl, n);
    }
    let pk = key(0x0901, &[&[0x0b], &fee_pool(), &native]);
    let pool = bal(ov, &pk).unwrap_or(0);
    let mut vitems: Vec<(u64, B32, u128)> = vec![];
    for it in items {
        if it.account == [0u8; 32] {
            continue;
        }
        let w = match it.weight {
            Some(w) => w,
            None if shares.contains_key(&it.slot) => return unsupported(format!("fee payout for a vote of slot {} whose day's key weights are unknown", it.slot)),
            None => 0,
        };
        vitems.push((it.slot, it.key, w));
    }
    let r = block_end(&shares, pool, &vitems, slot, total_s).map_err(|e| InvalidTx(format!("fee block end failure 0x{:x}", e.0)))?;
    if std::env::var("EXEC_FEE_TRACE").is_ok() {
        // run 46 evidence for 54,114 (docs 14zd): pool before / after, what the block pays, the shares' assigned and paid sums, the unassigned dust. Invariant of a sound state: pool = sum(assigned - paid) + unassigned.
        let (a, p): (u128, u128) = r.shares.values().fold((0, 0), |(a, p), (x, _, y)| (a + x, p + y));
        eprintln!("[fee-trace] slot={slot} pool_in={pool} pool_out={} paid={} shares={} assigned={a} share_paid={p} unassigned={} invariant_gap={}", r.pool, r.payouts.iter().map(|x| x.2).sum::<u128>(), r.shares.len(), r.unassigned, (r.pool as i128) - (a as i128 - p as i128) - (r.unassigned as i128));
    }
    // payouts: kind-4 credits in item order, FEE_POOL debit
    let acct = |kid: &B32| items.iter().find(|i| i.key == *kid).map(|i| i.account);
    for (_, kid, p) in &r.payouts {
        if *p == 0 {
            continue;
        }
        let owner = bucket_owner(&acct(kid).unwrap_or([0u8; 32]), kid);
        let bk = key(0x0901, &[&[4], &owner, &native]);
        let nb = bal(ov, &bk).unwrap_or(0) + p;
        ov.put(bk, val(0x0901, &[&nb.to_be_bytes()]));
    }
    if r.pool != pool {
        ov.put(pk, val(0x0901, &[&r.pool.to_be_bytes()]));
    }
    // shares: expired ones are deleted, every kept one is rewritten (tail link = the new slot), then the new share
    for sl in shares.keys().filter(|s| !r.shares.contains_key(s)) {
        let mut kk = vec![0x0a, 0x06];
        kk.extend(sl.to_be_bytes());
        ov.del(kk);
    }
    let tail = r.shares.range(..slot).next_back().map(|(s, _)| *s);
    for (sl, sv) in &r.shares {
        let mut kk = vec![0x0a, 0x06];
        kk.extend(sl.to_be_bytes());
        let n = if *sl == slot { 0 } else if Some(*sl) == tail { slot } else { next.get(sl).copied().unwrap_or(0) };
        ov.put(kk, share_value(sv, n));
    }
    let oldest = *r.shares.keys().next().unwrap();
    let mut v7 = vec![0x0a, 0x07, 0, 1];
    v7.extend(oldest.to_be_bytes());
    v7.extend(slot.to_be_bytes());
    v7.extend(r.unassigned.to_be_bytes());
    ov.put(vec![0x0a, 0x07], v7);
    Ok(())
}

/// FEE_MARKET 2: `0a05` price update of a block with transactions. The decrease branch (`used <= T`) only; an increase is [BIN] never seen.
fn fee_market(ov: &mut Ov, rep: &TxReport, slot: u64, parent_slot: Option<u64>) -> anyhow::Result<()> {
    let Some(ps) = parent_slot else { return unsupported("fee market of a block whose parent slot is unknown") };
    let elapsed = slot.saturating_sub(ps);
    if elapsed == 0 {
        return invalid("slot not above the parent slot");
    }
    for (kind, min, target, max, den) in MARKET {
        let used = if kind == 1 { rep.used_bytes } else { rep.used_ru };
        if used > max {
            return invalid(format!("resource {kind} used {used} above the block maximum {max}"));
        }
        let tt = max.min(target * elapsed);
        if used > tt {
            return unsupported(format!("fee market increase branch (resource {kind} used {used} above T {tt}): never seen on chain"));
        }
        let price = price(ov, kind).ok_or_else(|| Unsupported("no 0a05 record".into()))?;
        let step = price * (tt - used) as u128 / (tt as u128 * den);
        let next = (price - step).max(min);
        ov.put(vec![0x0a, 0x05, kind], val(0x0a05, &[&next.to_be_bytes()]));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    /// EXEC_RU_DELTA / EXEC_RU_AUTO move the RU of the named block only (heights that no other test uses).
    #[test]
    fn the_ru_delta_knobs_move_only_the_named_block() {
        unsafe { std::env::set_var("EXEC_RU_DELTA", "999999991:-50, 999999992:6750") };
        assert_eq!(ru_delta_knob(999_999_991, 1_000), 950);
        assert_eq!(ru_delta_knob(999_999_992, 191_550), 198_300);
        assert_eq!(ru_delta_knob(999_999_993, 5), 5);
        RU_AUTO.lock().unwrap().insert(999_999_994, 100);
        assert_eq!(ru_delta_knob(999_999_994, 5), 105);
    }
    use crate::state_predict::View;
    use std::collections::BTreeMap;

    struct M(BTreeMap<Vec<u8>, Vec<u8>>);
    impl View for M {
        fn get(&self, k: &[u8]) -> Option<Vec<u8>> {
            self.0.get(k).cloned()
        }
        fn scan(&self, pre: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
            self.0.iter().filter(|(k, _)| k.starts_with(pre)).map(|(k, v)| (k.clone(), v.clone())).collect()
        }
    }

    /// Tx of block 39596 (vector tx_live_39596.json, public chain data).
    pub const TX_39596: &str = "40010001f2da16732d8b1807cf341522824d9942be9c3d21def66ac1ee79610191c7dedf00000005000000000000000000000000000000000000000000000000000000000000000001000000000000000000000000027a64f22ba0721dac8cbe1e7da40940b3502c4a00000000000000000000000002000001a222a390f9000001a222db69d90003000000000000000000001c12d3bf03e000000000000002d3d40000000000000000000000000000000009010001805b35235135136ad5839eac3681ad25542413fad4eb1b6d19e9f491d047872e00000000000000000de0b6b3a7640000020000000000000000000000002354a92e93eb7267397e54c05bd4d7df7e88b3840000000001000100000041f529624d191abfce684e58660f8ae2b003300c129f1a485b30e11733995b671a3848a9c3de02d4d452254e448a5256457061287d29fc9cc3619d0e072b7f48d31c00000000";
    const SLOT_START_MS: u64 = 1_795_877_640_000;

    fn pre_state(nonce: u64, with_marker: bool) -> M {
        let native = native_asset();
        let sender = hex::decode("000000000000000000000000027a64f22ba0721dac8cbe1e7da40940b3502c4a").unwrap();
        let mut m = BTreeMap::new();
        let w = |m: &mut BTreeMap<Vec<u8>, Vec<u8>>, k: Vec<u8>, v: Vec<u8>| {
            m.insert(k, v);
        };
        w(&mut m, key(0x0a05, &[&[1]]), val(0x0a05, &[&1_600_000_000_000u128.to_be_bytes()]));
        w(&mut m, key(0x0a05, &[&[2]]), val(0x0a05, &[&16_000_000_000u128.to_be_bytes()]));
        w(&mut m, key(0x0202, &[&[0u8; 32], &sender, &0u32.to_be_bytes()]), val(0x0202, &[&nonce.to_be_bytes()]));
        w(&mut m, key(0x0901, &[&[2], &sender, &native]), val(0x0901, &[&10_459_000_000_000_000_000_000u128.to_be_bytes()]));
        w(&mut m, key(0x0901, &[&[0x0b], &fee_pool(), &native]), val(0x0901, &[&2u128.to_be_bytes()]));
        w(&mut m, key(0x0003, &[&[3], &[0u8; 32]]), val(0x0003, &[&295u64.to_be_bytes()]));
        w(&mut m, key(0x0a07, &[]), val(0x0a07, &[&1u64.to_be_bytes(), &43548u64.to_be_bytes(), &0u128.to_be_bytes()]));
        if with_marker {
            w(&mut m, key(0x0904, &[&sender[12..]]), val(0x0904, &[]));
        }
        M(m)
    }

    fn run<'a>(m: &'a M, tx: &[u8]) -> (anyhow::Result<TxReport>, Ov<'a>) {
        let mut ov = Ov { prior: m, m: BTreeMap::new() };
        let r = execute_txs(&[tx.to_vec()], &mut ov, 39596, 43548, SLOT_START_MS, Some(43547));
        (r, ov)
    }

    /// Block 54,114 (POLICY_SET v2 of a bare wallet, NEW_SIGNER entry of role 6): the official `envelope_writes` proves the NEW_SIGNER's key too, so a Receivable marker (`0904 || member`) is written when it
    /// has none, and the tx's RU is the header's 294,100 either way (the 4,500 RU of the marker come out of the fitted handler work).
    #[test]
    fn policy_set_v2_of_54114_proves_the_new_signer_and_keeps_the_header_ru() {
        let native = native_asset();
        let tx = hex::decode(std::fs::read_to_string("testdata/tx-54114.hex").unwrap().trim()).unwrap();
        let w = hex::decode("0000000000000000000000001206204292d706d6e684cf6f425bd89f179041b2").unwrap();
        let member = hex::decode("239ff0b5449ebde032fc87042f1acfd3760a9f15").unwrap();
        let mut base = BTreeMap::new();
        base.insert(key(0x0a05, &[&[1]]), val(0x0a05, &[&1_600_000_000_000u128.to_be_bytes()]));
        base.insert(key(0x0a05, &[&[2]]), val(0x0a05, &[&16_000_000_000u128.to_be_bytes()]));
        base.insert(key(0x0202, &[&[0u8; 32], &w, &0u32.to_be_bytes()]), val(0x0202, &[&1u64.to_be_bytes()]));
        base.insert(key(0x0901, &[&[2], &w, &native]), val(0x0901, &[&10_459_000_000_000_000_000_000u128.to_be_bytes()]));
        base.insert(key(0x0901, &[&[0x0b], &fee_pool(), &native]), val(0x0901, &[&2u128.to_be_bytes()]));
        base.insert(key(0x0003, &[&[3], &[0u8; 32]]), val(0x0003, &[&295u64.to_be_bytes()]));
        base.insert(key(0x0a07, &[]), val(0x0a07, &[&1u64.to_be_bytes(), &58_000u64.to_be_bytes(), &0u128.to_be_bytes()]));
        base.insert(key(0x0904, &[&w[12..]]), val(0x0904, &[]));
        fn run<'a>(m: &'a M, tx: &[u8]) -> (anyhow::Result<TxReport>, Ov<'a>) {
            let mut ov = Ov { prior: m, m: BTreeMap::new() };
            let r = execute_txs(&[tx.to_vec()], &mut ov, 54114, 58_001, 1_796_319_000_000, Some(58_000));
            (r, ov)
        }
        let m = M(base.clone());
        let (r, ov) = run(&m, &tx);
        let absent = r.expect("the tx executes");
        assert_eq!(absent.used_bytes, 585);
        assert_eq!(absent.used_ru, 294_100, "the header RU of block 54,114");
        assert!(ov.m.get(&key(0x0904, &[&member])).is_some_and(|v| v.is_some()), "NEW_SIGNER's Receivable marker is written");
        assert!(ov.m.get(&key(0x0109, &[&w])).is_some_and(|v| v.is_some()), "the policy row");
        // the marker already there (a signer proven before): nothing written for it and its 90 bytes (4,500 RU) are not charged (the handler's own work is the official reads, not a fit that held the marker)
        base.insert(key(0x0904, &[&member]), val(0x0904, &[]));
        let m2 = M(base);
        let (r2, ov2) = run(&m2, &tx);
        assert_eq!(r2.expect("the tx executes").used_ru, 294_100 - 4_500);
        assert!(!ov2.m.contains_key(&key(0x0904, &[&member])));
    }

    #[test]
    fn fee_pool_account_is_the_documented_one() {
        assert!(hex::encode(fee_pool()).starts_with("3be96b3d"));
        assert!(hex::encode(fee_pool()).ends_with("1162"));
    }

    /// Block 39596: one fixed 342-byte transfer; RU 167,950, fee 3,234,400,000,000,000, the results root of the header, the writes of V17.4.
    #[test]
    fn transfer_of_39596_matches_the_header_and_the_v17_write_list() {
        let m = pre_state(2, true);
        let tx = hex::decode(TX_39596).unwrap();
        let (r, ov) = run(&m, &tx);
        let rep = r.unwrap();
        assert_eq!((rep.used_bytes, rep.used_ru, rep.fee_total), (342, 167_950, 3_234_400_000_000_000));
        assert_eq!(hex::encode(rep.results_root), "85a6fd94121786034ad4e2cd8061c4b9d6a9ebf74e129ee0ec397092910c3fe2");
        let sender = hex::decode("000000000000000000000000027a64f22ba0721dac8cbe1e7da40940b3502c4a").unwrap();
        let recip = hex::decode("0000000000000000000000002354a92e93eb7267397e54c05bd4d7df7e88b384").unwrap();
        let native = native_asset();
        let amt = |k: Vec<u8>| u128::from_be_bytes(ov.m[&k].clone().unwrap()[4..20].try_into().unwrap());
        assert_eq!(amt(key(0x0901, &[&[2], &recip, &native])), 1_000_000_000_000_000_000);
        assert_eq!(amt(key(0x0901, &[&[2], &sender, &native])), 10_459_000_000_000_000_000_000 - 1_000_000_000_000_000_000 - 3_234_400_000_000_000);
        assert_eq!(amt(key(0x0901, &[&[0x0b], &fee_pool(), &native])), 2 + 3_234_400_000_000_000);
        assert_eq!(ov.m[&key(0x0202, &[&[0u8; 32], &sender, &0u32.to_be_bytes()])].clone().unwrap(), val(0x0202, &[&3u64.to_be_bytes()]));
        assert_eq!(ov.m[&key(0x0003, &[&[3], &[0u8; 32]])].clone().unwrap(), val(0x0003, &[&296u64.to_be_bytes()]));
        assert_eq!(ov.m[&key(0x0004, &[&[3], &[0u8; 32], &295u64.to_be_bytes()])].clone().unwrap(), val(0x0004, &[&recip, &39596u64.to_be_bytes()]));
        assert_eq!(ov.m[&key(0x0005, &[&[3], &[0u8; 32], &recip])].clone().unwrap(), val(0x0005, &[&295u64.to_be_bytes(), &39596u64.to_be_bytes()]));
        // 0a05 stays at the floor
        assert_eq!(ov.m[&vec![0x0a, 0x05, 1]].clone().unwrap(), val(0x0a05, &[&1_600_000_000_000u128.to_be_bytes()]));
        // execute_txs only pools the fee: unassigned = fee until the block end assigns it
        assert_eq!(u128::from_be_bytes(ov.m[&vec![0x0a, 0x07]].clone().unwrap()[20..36].try_into().unwrap()), 3_234_400_000_000_000);
        let mut ov = ov;
        fee_block_end(&mut ov, 43548, 90_000_000, &[]).unwrap();
        assert_eq!(u128::from_be_bytes(ov.m[&vec![0x0a, 0x07]].clone().unwrap()[20..36].try_into().unwrap()), 0);
        let r6 = ov.m[&key(0x0a06, &[&43548u64.to_be_bytes()])].clone().unwrap();
        // amount = pool (2 wei dust + fee) - 0 paid - 0 owed by older shares; totalWeight of the slot; paid 0
        assert_eq!(crate::fee_payout::parse_share(&r6), Some(((3_234_400_000_000_002u128, 90_000_000, 0), 0)));
    }


    /// Block 47814 (rule 7, the first BalanceTransfer to a recipient address bound to a principal): 342 bytes, header RU 145,300 (= 90,000 + 55,300, no new record),
    /// results root of the header. The credit goes to the principal's kind-1 balance (docs/EXECUTOR.md, blocks 47814..49286); no number is assigned and no 0905 parked credit is written.
    pub const TX_47814: &str = "40010001f2da16732d8b1807cf341522824d9942be9c3d21def66ac1ee79610191c7dedf00000007000000000000000000000000000000000000000000000000000000000000000001000000000000000000000000a96d4549729c2a826237d91b3a3700cad7dfec4a00000000000000000000000001000001a23198a4f8000001a231d07dd80003000000000000000000001c12d3bf03e000000000000002d3d40000000000000000000000000000000009010001805b35235135136ad5839eac3681ad25542413fad4eb1b6d19e9f491d047872e0000000000000003c7249dc43cf9000002000000000000000000000000a5dce742f3775059d9406342d2ecbb0ff8e3a3c20000000001000100000041d02b0ecb33b4dccd2f45485cb9045a01f86b894b3561fd0df8a033d0949e06eb4605bf6ac64ff2dcd5a822e44c76a8ba49e61868b8eda60169bfdf9281c799f01b00000000";
    const SLOT_START_47814: u64 = 1_796_128_560_000;

    /// The Mac's real 47814 pre-state of the recipient: the bound address `a5dce742..` holds a kind-2 balance of 273,674,770,680,521,919,155,749 - 69.69e18 before the tx
    /// (real value after: 0x39f3f06556db1635ce25); the principal it is bound to (here 0x5a..) is NOT written.
    fn pre_state_47814(kind2: Option<u128>) -> (M, B32) {
        use crate::exec::rec::{Binding, Principal};
        let native = native_asset();
        let sender = hex::decode("000000000000000000000000a96d4549729c2a826237d91b3a3700cad7dfec4a").unwrap();
        let recip = hex::decode("000000000000000000000000a5dce742f3775059d9406342d2ecbb0ff8e3a3c2").unwrap();
        let pid = [0x5au8; 32];
        let mut m = pre_state(1, true).0;
        m.remove(&key(0x0202, &[&[0u8; 32], &hex::decode("000000000000000000000000027a64f22ba0721dac8cbe1e7da40940b3502c4a").unwrap(), &0u32.to_be_bytes()]));
        m.insert(key(0x0202, &[&[0u8; 32], &sender, &0u32.to_be_bytes()]), val(0x0202, &[&1u64.to_be_bytes()]));
        m.insert(key(0x0904, &[&sender[12..]]), val(0x0904, &[]));
        m.insert(key(0x0901, &[&[2], &sender, &native]), val(0x0901, &[&500_000_000_000_000_000_000u128.to_be_bytes()]));
        m.insert(crate::exec::rec::key(0x0101, &[&pid]), Principal::new(1, 1000, [9; 20], "bound").enc());
        m.insert(key(0x0102, &[&recip[12..]]), Binding { principal: pid, via: 1, cid: [0; 32], bound_cycle: 1, index: 0 }.enc());
        m.insert(key(0x0901, &[&[1], &pid, &native]), val(0x0901, &[&7u128.to_be_bytes()]));
        if let Some(b) = kind2 {
            m.insert(key(0x0901, &[&[2], &recip, &native]), val(0x0901, &[&b.to_be_bytes()]));
        }
        (M(m), pid)
    }

    fn run_47814<'a>(m: &'a M) -> (anyhow::Result<TxReport>, Ov<'a>) {
        let mut ov = Ov { prior: m, m: BTreeMap::new() };
        let r = execute_txs(&[hex::decode(TX_47814).unwrap()], &mut ov, 47814, 51912, SLOT_START_47814, Some(51911));
        (r, ov)
    }

    #[test]
    fn transfer_to_a_bound_address_credits_its_kind2_row_47814() {
        let native = native_asset();
        let before: u128 = 273_674_770_680_521_919_155_749 - 69_690_000_000_000_000_000;
        let (m, pid) = pre_state_47814(Some(before));
        let (r, ov) = run_47814(&m);
        let rep = r.unwrap();
        assert_eq!((rep.used_bytes, rep.used_ru, rep.fee_total), (342, 145_300, 342 * 1_600_000_000_000 + 145_300 * 16_000_000_000));
        assert_eq!(hex::encode(rep.results_root), "5c0d878189b84db720de9eae22e20d69a95f1a05de670e8a2e019494de42c353");
        let amt = |k: Vec<u8>| u128::from_be_bytes(ov.m[&k].clone().unwrap()[4..20].try_into().unwrap());
        let recip = hex::decode("000000000000000000000000a5dce742f3775059d9406342d2ecbb0ff8e3a3c2").unwrap();
        assert_eq!(amt(key(0x0901, &[&[2], &recip, &native])), 273_674_770_680_521_919_155_749);
        // the principal's kind-1 row is not touched; nothing numbered or parked
        assert!(!ov.m.contains_key(&key(0x0901, &[&[1], &pid, &native])));
        assert!(!ov.m.keys().any(|k| k.starts_with(&[0x00, 0x03]) || k.starts_with(&[0x00, 0x04]) || k.starts_with(&[0x00, 0x05]) || k.starts_with(&[0x09, 0x05]) || k.starts_with(&[0x09, 0x06])));
        assert_eq!(ov.m.len(), 7, "{:?}", ov.m.keys().map(hex::encode).collect::<Vec<_>>());
    }

    /// Block 44435 (rule 6): the first BALANCE_TRANSFER to a recipient of kind 1 (a principal), from a bare wallet (nonce 6). The credit goes to the principal's own kind-1 row (a new row
    /// grows by its bytes), no kind-3 number is assigned and nothing is parked; a principal that does not exist is a named gap (failure 0x100f). The block's state root matches in the replay 37,415..=46,327 (docs/EXECUTOR.md, 14zk).
    pub const TX_44435: &str = "40010001f2da16732d8b1807cf341522824d9942be9c3d21def66ac1ee79610191c7dedf00000006000000000000000000000000000000000000000000000000000000000000000001000000000000000000000000a85061a6f9bb26ca0789d0b14925a33eccf72d9100000000000000000000000006000001a22b724c6f000001a22baa254f0003000000000000000000002f421938cd60000000000000051dc40000000000000000000000000000000009010001805b35235135136ad5839eac3681ad25542413fad4eb1b6d19e9f491d047872e0000000000000002b5e3af16b1880000015cd42654de2dfe9e05aaae167d3ddc0c58d8d31d8b05843fe47a7776f395e4d100000000010001000000417088bdf72464d5762d23219bfc8c50c02970635cd267620e911cc770a07ecab64698cea0e9f98a8d1945ef9cf84fd091bc08990c216ac639a329edfc809990d61b00000000";
    const SLOT_START_44435: u64 = 1_796_025_390_000;

    fn pre_state_44435(principal: bool, kind1: Option<u128>) -> (M, B32, B32) {
        use crate::exec::rec::Principal;
        let native = native_asset();
        let x = parse_tx(&hex::decode(TX_44435).unwrap()).unwrap();
        let (sender, recip) = (x.env.key_id, [0u8; 0].to_vec());
        let _ = recip;
        let Op::Transfer(t) = &x.op else { panic!("a transfer") };
        let mut m = pre_state(1, true).0;
        m.retain(|k, _| !k.starts_with(&[0x02, 0x02]) && !k.starts_with(&[0x09, 0x01]) && !k.starts_with(&[0x09, 0x04]));
        m.insert(key(0x0202, &[&[0u8; 32], &sender, &0u32.to_be_bytes()]), val(0x0202, &[&x.env.nonce.to_be_bytes()]));
        m.insert(key(0x0904, &[&sender[12..]]), val(0x0904, &[]));
        m.insert(key(0x0901, &[&[2], &sender, &native]), val(0x0901, &[&(t.amount + 1_000_000_000_000_000_000_000u128).to_be_bytes()]));
        m.insert(key(0x0901, &[&[0x0b], &fee_pool(), &native]), val(0x0901, &[&2u128.to_be_bytes()]));
        if principal {
            m.insert(crate::exec::rec::key(0x0101, &[&t.recipient]), Principal::new(1, 1000, [9; 20], "bound").enc());
        }
        if let Some(b) = kind1 {
            m.insert(key(0x0901, &[&[1], &t.recipient, &native]), val(0x0901, &[&b.to_be_bytes()]));
        }
        (M(m), sender, t.recipient)
    }

    fn run_44435<'a>(m: &'a M) -> (anyhow::Result<TxReport>, Ov<'a>) {
        let mut ov = Ov { prior: m, m: BTreeMap::new() };
        let r = execute_txs(&[hex::decode(TX_44435).unwrap()], &mut ov, 44435, 48473, SLOT_START_44435, Some(48472));
        (r, ov)
    }

    #[test]
    fn transfer_to_a_principal_credits_its_kind1_row_44435() {
        let native = native_asset();
        let amount = 50_000_000_000_000_000_000u128;
        for before in [None, Some(7u128)] {
            let (m, sender, recip) = pre_state_44435(true, before);
            let (r, ov) = run_44435(&m);
            let rep = r.unwrap();
            let amt = |k: Vec<u8>| u128::from_be_bytes(ov.m[&k].clone().unwrap()[4..20].try_into().unwrap());
            assert_eq!(amt(key(0x0901, &[&[1], &recip, &native])), before.unwrap_or(0) + amount);
            assert_eq!(amt(key(0x0901, &[&[2], &sender, &native])), 1_000_000_000_000_000_000_000u128 - rep.fee_total);
            // an existing row adds no bytes: 90,000 + 55,300; a new kind-1 row grows by its record (151 bytes x 50 = 7,550)
            assert_eq!(rep.used_ru, 145_300 + if before.is_none() { 151 * 50 } else { 0 });
            // no number is assigned to a kind-1 holder here, nothing is parked, no kind-2 row of the recipient
            assert!(!ov.m.keys().any(|k| k.starts_with(&[0x00, 0x03]) || k.starts_with(&[0x00, 0x04]) || k.starts_with(&[0x00, 0x05]) || k.starts_with(&[0x09, 0x05]) || k.starts_with(&[0x09, 0x06])));
            assert!(!ov.m.contains_key(&key(0x0901, &[&[2], &recip, &native])));
        }
    }

    #[test]
    fn transfer_to_a_missing_principal_is_a_named_gap() {
        let (m, _, _) = pre_state_44435(false, None);
        let e = run_44435(&m).0.unwrap_err();
        assert!(format!("{e:#}").contains("0x100f"), "{e:#}");
    }

    /// A bound address with no kind-2 row is credited like any new address (new row + number, RU 167,950).
    #[test]
    fn bound_address_without_kind2_row_is_a_new_recipient() {
        let (mut m, _) = pre_state_47814(None);
        m.0.insert(key(0x0003, &[&[3], &[0u8; 32]]), val(0x0003, &[&295u64.to_be_bytes()]));
        assert_eq!(run_47814(&m).0.unwrap().used_ru, 167_950);
    }

    /// Block 48305 (rule 7, the first RATING_SET of targetKind 2, a wave target): 353 bytes, matter 1, category `quality` (existing), value 1000, nonce 0, header RU 213,850,
    /// results root of the header. RU = 90,000 + 11,100 + 2 x 3,700 (admin group 0401 + 0402) + 50 x new bytes; docs/EXECUTOR.md.
    pub const TX_48305: &str = "40010001f2da16732d8b1807cf341522824d9942be9c3d21def66ac1ee79610191c7dedf000000070e21edb87522367b60f55a83767b0db5135a53b62ae7bbb2deb00abb142fdaa901000000000000000000000000a454daff2609603b169e6290fe69667705ed11fb00000000000000000000000000000001a2327de260000001a232b5bb400003000000000000000000004f79c2a17bc000000000000008f17400000000000000000000000000000000070100010102a946f5e438ef0b79a982cb4cbabada2f500a1d797b94da1d90c6b2efb66e713e5d871351bc927e282ec1785ac186a6dc5b9b8787ab18016f70a292d0d4be8f4c000000077175616c69747900000000000003e80000000000000000000000010001000000419ef84a7fa00395280d6b49c96b68203300b57bcf553b30ad504125220ac4a0a90d54d158f0f836eeb14309dbd7efbc1427d8b6ea8e9aababad1d353b34ccfea21c00000000";

    /// Pre-state of 48305: the principal `0e21..` bound to the signer wallet, an existing rater budget (not the rater's first rating), category `quality`, the wave `a946..`
    /// (controller another principal) whose read group has 0401 (version 1) + 0402 with the rater in its include list: two metered group reads. `totals_old` of the two totals
    /// rows (all-categories `ff..` and `quality`) of the wave exist.
    fn pre_state_48305(totals_old: usize, marker: bool) -> M {
        use crate::exec::r7::{GRef, Group, Wave};
        use crate::exec::rec::{Binding, Principal, RaterBudget, Total, W};
        use crate::exec::submission::GroupDef;
        let native = native_asset();
        let x = parse_tx(&hex::decode(TX_48305).unwrap()).unwrap();
        let (pid, wave, cat) = (x.env.principal, hex::decode("a946f5e438ef0b79a982cb4cbabada2f500a1d797b94da1d90c6b2efb66e713e").unwrap(), hex::decode("5d871351bc927e282ec1785ac186a6dc5b9b8787ab18016f70a292d0d4be8f4c").unwrap());
        let signer = hex::decode("a454daff2609603b169e6290fe69667705ed11fb").unwrap();
        let mut sw = [0u8; 32];
        sw[12..].copy_from_slice(&signer);
        let mut m = BTreeMap::new();
        m.insert(key(0x0a05, &[&[1]]), val(0x0a05, &[&1_600_000_000_000u128.to_be_bytes()]));
        m.insert(key(0x0a05, &[&[2]]), val(0x0a05, &[&16_000_000_000u128.to_be_bytes()]));
        m.insert(key(0x0a07, &[]), val(0x0a07, &[&1u64.to_be_bytes(), &52414u64.to_be_bytes(), &0u128.to_be_bytes()]));
        m.insert(key(0x0901, &[&[0x0b], &fee_pool(), &native]), val(0x0901, &[&2u128.to_be_bytes()]));
        m.insert(key(0x0901, &[&[2], &sw, &native]), val(0x0901, &[&500_000_000_000_000_000_000u128.to_be_bytes()]));
        if marker {
            m.insert(key(0x0904, &[&signer]), val(0x0904, &[]));
        }
        let mut p = Principal::new(1, 1000, signer.clone().try_into().unwrap(), "rater");
        // the real rater holds 2 bound wallets (0103 rows of the 54,962 state): the official `Reader::cap` reads each once, which are the two 3,700 reads of this block's RU (not group reads)
        p.wallets = 2;
        m.insert(key(0x0101, &[&pid]), p.enc());
        m.insert(key(0x0102, &[&signer]), Binding { principal: pid, via: 1, cid: [0; 32], bound_cycle: 0, index: 0 }.enc());
        m.insert(key(0x0705, &[&cat]), W::rec(0x0705).bytes(b"quality").u64(1).done());
        // real row (46635 / 48305 puts): the wave rating budget lives under axis 3, after the tx spent 0x5208 = 21,000 with count 2 and rater index 0x68
        m.insert(key(0x0703, &[&pid, &[3]]), RaterBudget { spent: 20_000, count: 1, rater_index: 0x68 }.enc());
        // the REAL wave (Mac snapshot 46635, 231-byte 0501 value): controller 2f76b3b7.., read and post groups zero (public), admin group e48a72ff.. version 0 (0401 version 1,
        // 0402 = allow-list mode with 3 principals, the rater not among them), policy version 1, cid of 36 bytes, origin 2
        let h32 = |x: &str| -> [u8; 32] { hex::decode(x).unwrap().try_into().unwrap() };
        let (ctl, g) = (h32("2f76b3b7a9849612bf5a165b9492d336ab746e5747fe68268bc80de4e793e57e"), h32("e48a72ff5ce4827255c8ec2659b0aaf279d5e9e5257ed42b2c3d113791d6d821"));
        let z = GRef { id: [0; 32], ver: 0 };
        let w = Wave { version: 1, controller: Some(ctl), wave_type: 1, status: 1, read: z.clone(), post: z.clone(), admin: GRef { id: g, ver: 0 }, policy_version: 1, policy_hash: h32("82efbde4ad889c95f577cc7bf9605502b13c844b0984b6e0a36c28e42e5ac0ac"),
            cid: hex::decode("0155122000127c2a78f60473474e8961fd1957f4d74d8a52ae21dffe42e35f91ccea79a6").unwrap(), decision_count: 0, origin: 2 };
        assert_eq!(w.enc().len(), 231);
        m.insert(key(0x0501, &[&wave]), w.enc());
        m.insert(key(0x0401, &[&g]), Group { version: 1, controller: ctl, visibility: 1, active_from: 0x19e0dc922d0, origin: 2 }.enc());
        m.insert(key(0x0402, &[&g, &1u32.to_be_bytes()]), GroupDef { mode: 1, clauses: vec![], incl: vec![(1, ctl), (1, [0x8a; 32]), (1, [0x9b; 32])], excl: vec![], incl_refs: 0, excl_refs: 0 }.enc(&g));
        for (i, c) in [[0xffu8; 32].to_vec(), cat.clone()].into_iter().enumerate().take(totals_old) {
            // real rows (46635): category `quality` sum 0x18b829 / 0x21 raters, all-categories sum 0x1bc99f / 0x32 raters
            m.insert(key(0x0704, &[&[2], &wave, &[3], &c]), if i == 0 { Total { sum: 0x1bc99f, raters: 0x32 } } else { Total { sum: 0x18b829, raters: 0x21 } }.enc());
            let _ = i;
        }
        M(m)
    }

    fn run_48305<'a>(m: &'a M) -> (anyhow::Result<TxReport>, Ov<'a>) {
        let mut ov = Ov { prior: m, m: BTreeMap::new() };
        let r = execute_txs(&[hex::decode(TX_48305).unwrap()], &mut ov, 48305, 52414, 1_796_143_441_480, Some(52413));
        (r, ov)
    }

    #[test]
    fn wave_rating_of_48305_matches_the_header() {
        let m = pre_state_48305(2, true);
        let (r, ov) = run_48305(&m);
        let rep = r.unwrap();
        // 90,000 sig + 11,100 inline prefix + 2 x 3,700 wallet reads of `cap(p)` (the read group is zero: free) + 50 x (353 + 0701 + 0702 + 0706 new bytes) = header resource 2 of 48305
        assert_eq!((rep.used_bytes, rep.used_ru), (353, 213_850));
        assert_eq!(hex::encode(rep.results_root), "c8e8ed7bdade5291c2e86451a22e67df6d80e59e208d537e25725ac28a102ffb");
        let pid = parse_tx(&hex::decode(TX_48305).unwrap()).unwrap().env.principal;
        assert!(rep.notes.iter().any(|n| n.contains("0 metered group reads") && n.contains("0703 count 1") && n.contains("category row present, all-categories row present")), "{:?}", rep.notes);
        let t = |c: &[u8]| crate::exec::rec::Total::dec(ov.m[&key(0x0704, &[&[2], &hex::decode("a946f5e438ef0b79a982cb4cbabada2f500a1d797b94da1d90c6b2efb66e713e").unwrap(), &[3], c])].as_ref().unwrap()).unwrap();
        assert_eq!((t(&[0xff; 32]).sum, t(&[0xff; 32]).raters), (0x1bc99f + 1000, 0x33));
        // the whole rating family sits under axis 3 with the real values
        let pid2 = pid;
        let (wv, cv) = (hex::decode("a946f5e438ef0b79a982cb4cbabada2f500a1d797b94da1d90c6b2efb66e713e").unwrap(), hex::decode("5d871351bc927e282ec1785ac186a6dc5b9b8787ab18016f70a292d0d4be8f4c").unwrap());
        assert_eq!(hex::encode(ov.m[&key(0x0701, &[&pid2, &[3], &[2], &wv, &cv])].clone().unwrap()), "0701000100000000000003e8000000000000bcb10000000001");
        assert_eq!(hex::encode(ov.m[&key(0x0702, &[&[2], &wv, &[3], &cv, &pid2])].clone().unwrap()), "07020001");
        assert_eq!(hex::encode(ov.m[&key(0x0703, &[&pid2, &[3]])].clone().unwrap()), "0703000100000000000052080000000200000068");
        assert_eq!(hex::encode(ov.m[&key(0x0706, &[&pid2, &[3], &1u32.to_be_bytes()])].clone().unwrap()), format!("0706000102{}{}", hex::encode(&wv), hex::encode(&cv)));
        // one totals row less in the pre-state = one more new record (+160 bytes = +8,000 RU)
        assert_eq!(run_48305(&pre_state_48305(1, true)).0.unwrap().used_ru, 221_850);
        // official `wave_rep.rs` has no admin-group test (the old 0x2701 for a rater inside the admin group was a model of the 0.29-era binary): the controller is the only 0x2701
    }

    /// Payout at a later block: the vote of slot 43548 pays floor(amount * w / total) into the voter's key bucket (kind 4) and debits FEE_POOL.
    #[test]
    fn later_block_pays_the_voter_into_the_key_bucket() {
        let native = native_asset();
        let mut m = pre_state(2, true).0;
        let amount = 3_234_400_000_000_002u128;
        m.insert(key(0x0a06, &[&43548u64.to_be_bytes()]), crate::fee_payout::share_value(&(amount, 90_000_000, 0), 0));
        m.insert(key(0x0a07, &[]), val(0x0a07, &[&43548u64.to_be_bytes(), &43548u64.to_be_bytes(), &0u128.to_be_bytes()]));
        m.insert(key(0x0901, &[&[0x0b], &fee_pool(), &native]), val(0x0901, &[&amount.to_be_bytes()]));
        let m = M(m);
        let mut ov = Ov { prior: &m, m: BTreeMap::new() };
        let (kid, acct) = ([7u8; 32], [9u8; 32]);
        let items = [FeeItem { slot: 43548, key: kid, account: acct, weight: Some(1_234_567) }];
        fee_block_end(&mut ov, 43549, 91_000_000, &items).unwrap();
        let pay = amount * 1_234_567 / 90_000_000;
        let owner = bucket_owner(&acct, &kid);
        let bal4 = u128::from_be_bytes(ov.m[&key(0x0901, &[&[4], &owner, &native])].clone().unwrap()[4..20].try_into().unwrap());
        assert_eq!(bal4, pay);
        let pool = u128::from_be_bytes(ov.m[&key(0x0901, &[&[0x0b], &fee_pool(), &native])].clone().unwrap()[4..20].try_into().unwrap());
        assert_eq!(pool, amount - pay);
        let (s, n) = crate::fee_payout::parse_share(&ov.m[&key(0x0a06, &[&43548u64.to_be_bytes()])].clone().unwrap()).unwrap();
        assert_eq!((s, n), ((amount, 90_000_000, pay), 43549));
        let (s, n) = crate::fee_payout::parse_share(&ov.m[&key(0x0a06, &[&43549u64.to_be_bytes()])].clone().unwrap()).unwrap();
        assert_eq!((s, n), ((0, 91_000_000, 0), 0));
        // an unknown weight for a live share stops cleanly
        let mut ov = Ov { prior: &m, m: BTreeMap::new() };
        let items = [FeeItem { slot: 43548, key: kid, account: acct, weight: None }];
        assert!(fee_block_end(&mut ov, 43549, 91_000_000, &items).unwrap_err().downcast_ref::<Unsupported>().is_some());
    }

    /// Without the 0904 marker the first tx of a wallet pays 90 more bytes (4,500 RU); the model charges it from the pre-state.
    #[test]
    fn missing_marker_adds_the_prove_record_to_the_ru() {
        let m = pre_state(2, false);
        let (r, _) = run(&m, &hex::decode(TX_39596).unwrap());
        assert_eq!(r.unwrap().used_ru, 167_950 + 4_500);
    }

    /// Block 54,447 (the only rule-9 IDENTITY_JOIN): the real tx, principal `5039..` signed by `c7b7..`, joiner `04d7..`. Header RU 283,150. The joiner had only RECEIVED funds (54,446), so its
    /// Receivable marker `0904 || joiner` is new (90 bytes = 4,500 RU, the envelope's `prove_joiner`), and `check_joiner` meters one read (3,700): 3,700 + 4,500 = the 8,200 once fitted as a constant.
    fn pre_state_54447(joiner_marker: bool) -> (M, [u8; 20]) {
        use crate::exec::rec::{Binding, Principal};
        let native = native_asset();
        let tx = hex::decode(std::fs::read_to_string("testdata/tx-54447-join.hex").unwrap().trim()).unwrap();
        let x = parse_tx(&tx).unwrap();
        let pid = x.env.principal;
        let signer: [u8; 20] = x.env.key_id[12..].try_into().unwrap();
        let joiner: [u8; 20] = hex::decode("04d7c2ee4cdbac9a0fc46d3e35e79aba5cca471d").unwrap().try_into().unwrap();
        let mut m = BTreeMap::new();
        m.insert(key(0x0a05, &[&[1]]), val(0x0a05, &[&1_600_000_000_000u128.to_be_bytes()]));
        m.insert(key(0x0a05, &[&[2]]), val(0x0a05, &[&16_000_000_000u128.to_be_bytes()]));
        m.insert(key(0x0a07, &[]), val(0x0a07, &[&1u64.to_be_bytes(), &58_583u64.to_be_bytes(), &0u128.to_be_bytes()]));
        m.insert(key(0x0901, &[&[0x0b], &fee_pool(), &native]), val(0x0901, &[&2u128.to_be_bytes()]));
        m.insert(key(0x0901, &[&[1], &pid, &native]), val(0x0901, &[&500_000_000_000_000_000_000u128.to_be_bytes()]));
        m.insert(key(0x0001, &[]), val(0x0001, &[&20_790u32.to_be_bytes()]));
        m.insert(key(0x0003, &[&[5], &pid]), val(0x0003, &[&1u64.to_be_bytes()]));
        m.insert(key(0x0904, &[&signer]), val(0x0904, &[]));
        if joiner_marker {
            m.insert(key(0x0904, &[&joiner]), val(0x0904, &[]));
        }
        m.insert(key(0x0117, &[]), crate::exec::rec::Log { head: [7u8; 32], changes: 40, wallets: 30 }.enc());
        m.insert(key(0x0202, &[&pid, &x.env.key_id, &0u32.to_be_bytes()]), val(0x0202, &[&0u64.to_be_bytes()]));
        let mut p = Principal::new(1, 1000, signer, "joiner-test");
        p.wallets = 1;
        m.insert(key(0x0101, &[&pid]), p.enc());
        m.insert(key(0x0102, &[&signer]), Binding { principal: pid, via: 1, cid: [0; 32], bound_cycle: 0, index: 0 }.enc());
        m.insert(key(0x0103, &[&pid, &signer]), val(0x0103, &[]));
        m.insert(key(0x010a, &[&pid, &[0u8]]), val(0x010a, &[&signer]));
        (M(m), joiner)
    }

    fn run_54447(m: &M) -> (anyhow::Result<TxReport>, Ov<'_>) {
        let tx = hex::decode(std::fs::read_to_string("testdata/tx-54447-join.hex").unwrap().trim()).unwrap();
        let mut ov = Ov { prior: m, m: BTreeMap::new() };
        let r = execute_txs(&[tx], &mut ov, 54447, 58_584, 1_796_328_720_000, Some(58_583));
        (r, ov)
    }

    #[test]
    fn join_of_54447_writes_the_joiners_marker_and_matches_the_header_ru() {
        let (m, joiner) = pre_state_54447(false);
        let (r, ov) = run_54447(&m);
        let rep = r.expect("the join executes");
        assert_eq!(rep.used_ru, 283_150, "the header RU of block 54,447");
        assert!(ov.m.get(&key(0x0904, &[&joiner])).is_some_and(|v| v.is_some()), "the joiner's Receivable marker is written");
        assert!(ov.m.get(&key(0x0102, &[&joiner])).is_some_and(|v| v.is_some()), "the binding");
        // a joiner that signed before (49,339) has a marker: nothing is written for it and the RU is 4,500 lower
        let (m2, joiner2) = pre_state_54447(true);
        let (r2, ov2) = run_54447(&m2);
        assert_eq!(r2.expect("executes").used_ru, 283_150 - 4_500);
        assert!(!ov2.m.contains_key(&key(0x0904, &[&joiner2])), "an existing marker is not rewritten");
    }

    #[test]
    fn refusals_are_clean() {
        let tx = hex::decode(TX_39596).unwrap();
        // wrong nonce: failure leaf not modelled
        let m = pre_state(5, true);
        let e = run(&m, &tx).0.unwrap_err();
        assert!(e.downcast_ref::<Unsupported>().unwrap().0.contains("nonce"));
        // other ops are named
        let mut o = tx[..177].to_vec();
        o.extend_from_slice(&[0x01, 0x01, 0x00, 0x01]);
        o.extend_from_slice(&[7u8; 10]);
        o.extend_from_slice(&tx[263..]);
        let m = pre_state(2, true);
        let e = run(&m, &o).0.unwrap_err();
        assert_eq!(e.to_string(), "unsupported: IDENTITY_CREATE at rule version 5 (only 6 to 20 are modelled)");
        // not valid before notBefore: invalid block
        let mut ov = Ov { prior: &m, m: BTreeMap::new() };
        let e = execute_txs(&[tx.clone()], &mut ov, 39596, 43548, 1_795_877_474_552, Some(43547)).unwrap_err();
        assert!(e.downcast_ref::<InvalidTx>().is_some());
        // a flipped amount byte breaks the signature
        let mut bad = tx.clone();
        bad[263 - 60] ^= 1;
        let e = execute_txs(&[bad], &mut Ov { prior: &m, m: BTreeMap::new() }, 39596, 43548, SLOT_START_MS, Some(43547)).unwrap_err();
        assert!(e.downcast_ref::<InvalidTx>().is_some());
    }

    /// FEE_MARKET 2: above the floor the price decays by (T - used) / (T x 8) of itself; used above T is refused (increase branch never seen).
    #[test]
    fn fee_market_decreases_and_refuses_the_increase() {
        let mut m = pre_state(2, true);
        m.0.insert(key(0x0a05, &[&[1]]), val(0x0a05, &[&3_200_000_000_000u128.to_be_bytes()]));
        let mut ov = Ov { prior: &m, m: BTreeMap::new() };
        let rep = TxReport { used_bytes: 342, used_ru: 167_950, ..Default::default() };
        fee_market(&mut ov, &rep, 10, Some(9)).unwrap();
        let step = 3_200_000_000_000u128 * (8192 - 342) / (8192 * 8);
        assert_eq!(ov.m[&vec![0x0a, 0x05, 1]].clone().unwrap(), val(0x0a05, &[&(3_200_000_000_000 - step).to_be_bytes()]));
        let big = TxReport { used_bytes: 9_000, used_ru: 0, ..Default::default() };
        assert!(fee_market(&mut Ov { prior: &m, m: BTreeMap::new() }, &big, 10, Some(9)).unwrap_err().downcast_ref::<Unsupported>().is_some());
    }
}

#[cfg(test)]
mod block_rule_tests {
    use super::block_rule;
    /// Block 54,978 (slot 59,115, rule 10) holds a 0x606 signed with ruleVersion 9: it runs under the block's rule (ptdh on).
    #[test]
    fn a_tx_signed_under_the_old_rule_runs_under_the_blocks() {
        let ms = |slot: u64| crate::state::GENESIS_MS + slot * crate::state::SLOT_MS;
        assert_eq!(block_rule(9, ms(59_115)), 10);
        assert_eq!(block_rule(10, ms(59_115)), 10);
        assert_eq!(block_rule(9, ms(59_039)), 9);
        assert_eq!(block_rule(7, 0), 7); // synthetic slot: the declared rule stands
        let r19 = crate::fork_table::slot_of(19).unwrap();
        assert_eq!(block_rule(11, ms(r19)), 19);
        assert_eq!(block_rule(12, ms(r19 - 1)), 18, "a rule past the table is never taken from the slot");
        assert_eq!(block_rule(11, ms(crate::fork_table::slot_of(11).unwrap())), 11);
        assert!(crate::exec::Rules::chain(block_rule(9, ms(59_115))).ptdh);
    }
}

#[cfg(test)]
mod new_forms {
    #[test]
    fn rule_20_forms_of_run_ops_are_named() {
        for (op, ver) in [(0x604, 2), (0x1407, 2), (0x1408, 2), (0x1410, 2), (0x1411, 3)] {
            assert!(super::is_new_form(op, ver), "{op:#x} v{ver}");
        }
        for (op, ver) in [(0x901, 1), (0x604, 1), (0x1411, 2), (0x106, 2), (0x105, 2)] {
            assert!(!super::is_new_form(op, ver), "{op:#x} v{ver}");
        }
    }
}
