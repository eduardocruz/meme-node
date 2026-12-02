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
            FeeCover::ByRule if rule >= 7 => FeeCover::V52,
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

/// Credit of a transfer to an address bound to a principal (`0102` record `bv`): `money::bound_to`, then the principal's `0101` must exist and be active
/// (status 1; else 0x100f TARGET_INACTIVE, a failure leaf never seen on chain), and the amount is added to `0901 || 01 || principal || asset` (a new record
/// grows `grow` by 151 bytes). RU stays 145,300 + growth: block 47814 (the first bound recipient) has header RU 145,300, i.e. no number record, no parked-credit 5,000.
fn credit_bound(ov: &mut Ov, bv: &[u8], amount: u128, native: &B32, grow: &mut u64) -> anyhow::Result<()> {
    use crate::exec::rec::{Binding, Principal};
    let Some(b) = Binding::dec(bv) else { return unsupported("0102 record that does not decode") };
    match ov.get(&key(0x0101, &[&b.principal])).and_then(|v| Principal::dec(&v)) {
        Some(p) if p.status == 1 => {}
        _ => return unsupported("bound recipient's principal is absent or not active (failure 0x100f TARGET_INACTIVE): the failure leaf is never seen on chain"),
    }
    let pk = key(0x0901, &[&[1], &b.principal, native]);
    let nb = bal(ov, &pk).unwrap_or(0).checked_add(amount).ok_or_else(|| Unsupported("principal balance overflow (failure 0x1008)".into()))?;
    put_grow(ov, pk, val(0x0901, &[&nb.to_be_bytes()]), grow);
    Ok(())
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
                "all" => g = Guess { lanes_used: true, spend_grant: true, roll_no_jobs: true, roll_apply_slips: false },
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
/// Keys `queue_add` (queue 1) reads for an item due at `due`: the head `1101` and the bucket row `1104` of `max(head bucket, day(due))`
/// (the head bucket being day(now) for an empty queue).
/// Ops of 0.29.0 whose body wire is taken from the registry strings of V65.1 (field names and widths; the order is the order listed there): a signer that does not
/// recover is `unsupported`, never `invalid`.
const NEW_WIRE_OPS: [u16; 4] = [0x607, 0x608, 0x609, 0x60a];
/// Ops a bare wallet (principal 0) may carry besides the BalanceTransfer: IDENTITY_CREATE, DELEGATION_SET, DELEGATION_REVOKE (actor tag 0).
const BARE_OPS: [u16; 3] = [0x101, 0x120, 0x121];
fn queue1_keys(ov: &Ov, slot_ms: u64, due: u64) -> Vec<Vec<u8>> {
    let head = ov.get(&[0x11, 0x01, 1]).and_then(|v| (v.len() == 28).then(|| u64::from_be_bytes(v[4..12].try_into().unwrap())));
    let day = |ms: u64| ms / 86_400_000;
    let mut out = vec![vec![0x11, 0x01, 1]];
    for hb in [head.unwrap_or(day(slot_ms)), day(slot_ms)] {
        let mut kb = vec![0x11, 0x04, 1];
        kb.extend(hb.max(day(due)).to_be_bytes());
        out.push(kb);
    }
    out
}

/// Refused with a named `unsupported:` (never guessed): a policy account whose co-signers must sign, a failed handler (its leaf and RU are never seen on chain),
/// a grant to a principal, a RATING_SET of targetKind 2, `check_scope`, the undecoded `spend_grant` and (without `Guess`) the `lanesUsed` bump; the ed25519
/// message is taken to be the txId digest [INF: `envelope::resolve` 0x103340560 is not decoded]; a signature that does not verify is `unsupported`, not invalid.
#[allow(clippy::too_many_arguments)]
fn bound_tx(tx: &[u8], x: &crate::tx::SignedTx, ov: &mut Ov, height: u64, slot_ms: u64, prices: (u128, u128), fee_cover: FeeCover, guess: Guess, notes: &mut Vec<String>) -> anyhow::Result<(B32, u64, u128, FeeHint, (u128, u128))> {
    use crate::exec::rec::{addr_word, key as ekey, Binding, Capability, Principal, SessionKey};
    use crate::exec::run::{apply, hdr_of};
    use crate::exec::{Body, Ctx as ECtx, Rules as ERules, Status};
    let native = native_asset();
    let e = &x.env;
    let op = x.op_type;
    let opname = crate::ops::lookup(op).map_or("?", |o| o.0);
    if !(6..=8).contains(&e.rule_version) {
        return unsupported(format!("{opname} at rule version {} (only 6, 7 and 8 are modelled)", e.rule_version));
    }
    if e.rule_version == 8 {
        // the header `rule` reads 8 from block 49178; the spec has no rule-8 schedule entry, the executor takes rule 8 as rule 7 (docs/EXECUTOR.md, blocks 47814..49286: block 49286 reproduces under it)
        notes.push("rule 8 is modelled as rule 7 (no rule-8 entry in the spec)".into());
    }
    // a bare wallet (principal 0, actor tag 0): IDENTITY_CREATE and the two delegation ops (docs/EXECUTOR.md, blocks 47814..49286); every other op needs a principal
    let bare = e.principal == [0u8; 32];
    if bare && !BARE_OPS.contains(&op) {
        return unsupported(format!("{opname} of a bare key (no principal)"));
    }
    if !bare && op == 0x101 {
        return unsupported("IDENTITY_CREATE signed with a principal (the handler refuses it: internal error)");
    }
    let session = match e.key_type {
        1 => false,
        2 => true,
        t => return unsupported(format!("{opname} signed by a key of type {t}")),
    };
    if session != e.auth_ref.is_some() {
        return unsupported(format!("{opname}: keyType {} with authRef {} (a wallet with an authRef, or a session key without one)", e.key_type, e.auth_ref.is_some()));
    }
    if e.eth_ref.is_some() || e.sponsor_ref.is_some() || e.fee_mode != 3 {
        return unsupported(format!("tx envelope (eth ref {}, fee mode {}, sponsor {}): only a principal paying its own fee is specified", e.eth_ref.is_some(), e.fee_mode, e.sponsor_ref.is_some()));
    }
    let siglen = if session { 64 } else { 65 };
    if x.signatures.len() != 1 || x.signatures[0].sig.len() != siglen {
        return unsupported(format!("tx with a signature list other than one {siglen}-byte signature"));
    }
    let sig_work = crate::nontransfer_model::sig_work(&x.signatures).map_err(|er| InvalidTx(format!("{er}")))?;
    let d = crate::opschema::decode_tx(tx).map_err(|er| Unsupported(format!("{opname} that does not decode ({er})")))?;
    if slot_ms < e.not_before || slot_ms > e.expires_at {
        return invalid(format!("tx not valid at the slot time {slot_ms} (notBefore {}, expiresAt {})", e.not_before, e.expires_at));
    }
    let sig = &x.signatures[0].sig;
    let (signer20, mut skey, mut cap): ([u8; 20], Option<SessionKey>, Option<Capability>) = if !session {
        if e.key_id[..12] != [0u8; 12] {
            return invalid("key id of a type-1 key is not an address word");
        }
        let signer = tx_sender(tx).map_err(|er| InvalidTx(format!("signature: {er}")))?;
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
        0x101 => {
            // the new principal id, the signer's binding and LeftAt row, the handle row, the kind-1 and kind-5 counters and the membership log head
            let pid = crate::exec::member::object_id(&d.tx_id, 0, 0x101);
            let signer: [u8; 20] = e.key_id[12..].try_into().unwrap();
            want.extend([ekey(0x0101, &[&pid]), ekey(0x0102, &[&signer]), ekey(0x0114, &[&signer]), ekey(0x0003, &[&[1], &[0u8; 32]]), ekey(0x0003, &[&[5], &pid]), ekey(0x0117, &[]), ekey(0x0104, &[&pid])]);
            let h = b.s("handle");
            if !h.is_empty() {
                want.push(crate::exec::h1xx::handle_key(&h));
            }
        }
        0x120 | 0x121 => {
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
            if !cur.is_empty() {
                want.push(crate::exec::h1xx::handle_key(&cur));
                want.extend(queue1_keys(ov, slot_ms, slot_ms.saturating_add(ERules::chain(e.rule_version).handle_cooldown_ms)));
            }
        }
        0x604 => {
            // the decision, the author's 0605 count, the next 0610 slot, the submit group's 0402 / 0401 / 0404 rows and the kind-10 number counter
            use crate::exec::submission::{DEC_OFF_COUNT_BASE, DEC_OFF_SUBMIT_GROUP};
            let dec = b.b32("decisionId");
            want.extend([ekey(0x0601, &[&dec]), ekey(0x0605, &[&dec, &e.principal]), ekey(0x0003, &[&[10], &[0u8; 32]])]);
            if let Some(dv) = ov.get(&ekey(0x0601, &[&dec])).filter(|v| v.len() >= 4 + 174 + 177 && (v.len() - 355) % 8 == 0) {
                let g = (dv.len() - 355) / 8;
                let co = DEC_OFF_COUNT_BASE + 8 * g;
                want.push(ekey(0x0610, &[&dec, &dv[co..co + 4]]));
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
        0x607 | 0x608 | 0x609 | 0x60a | 0x605 | 0x504 | 0x501 | 0x502 | 0x503 | 0x401 | 0x402 | 0x403 | 0x404 => {
            // rule-7 handlers of `exec::{polls, decisions, waves, groups}`: each `want_*` lists every key its handler reads (a missed key reads as absent)
            let (get, scan) = (|k: &[u8]| ov.get(k), |p: &[u8]| ov.scan(p));
            want.extend(crate::exec::r7::wants(op, &get, &scan, &e.principal, &b, slot_ms));
        }
        0x701 => {
            let (matter, tk) = (b.u("matter") as u8, b.u("targetKind") as u8);
            let (target, cat) = (b.b32("target"), b.b32("category"));
            want.extend([ekey(0x0101, &[&target]), ekey(0x0705, &[&cat]), ekey(0x0709, &[]), ekey(0x0708, &[]), ekey(0x0003, &[&[4], &[0u8; 32]]), ekey(0x0005, &[&[4], &[0u8; 32], &cat])]);
            want.push(ekey(0x0703, &[&e.principal, &[matter]]));
            want.push(ekey(0x0701, &[&e.principal, &[matter], &[tk], &target, &cat]));
            for c in [cat, [0xffu8; 32]] {
                want.push(ekey(0x0704, &[&[tk], &target, &[matter], &c]));
            }
            // removal / swap-remove keys: the rater's 0706 slots and the rating moved into a freed slot, the last 0707 rater and its 0703
            for (k, v) in ov.scan(&ekey(0x0706, &[&e.principal, &[matter]])) {
                if v.len() == 69 {
                    want.push(ekey(0x0701, &[&e.principal, &[matter], &v[4..5], &v[5..37], &v[37..69]]));
                }
                want.push(k);
            }
            for (k, v) in ov.scan(&ekey(0x0707, &[&[matter]])) {
                if v.len() == 36 {
                    want.push(ekey(0x0703, &[&v[4..36], &[matter]]));
                }
                want.push(k);
            }
            for w in ov.scan(&ekey(0x0103, &[&e.principal])) {
                want.push(w.0);
            }
        }
        _ => return unsupported(format!("op 0x{op:x} {opname} in a principal-bound tx")),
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
    // V52 cover (before any write of the tx)
    let v52 = fee_cover.resolve(e.rule_version) == FeeCover::V52;
    let ctx_tx = crate::fee_cover::CoverTx {
        tag: crate::fee_cover::tag_of(op).ok_or_else(|| Unsupported(format!("op 0x{op:x} has no Op tag")))?,
        principal: e.principal,
        key_id: e.key_id,
        auth_ref: e.auth_ref.unwrap_or([0u8; 32]),
        key_type: e.key_type,
        max_fee: e.max_fee,
        tip: e.tip_per_ru,
        size: tx.len() as u128,
        max_work: e.max_work,
        items: vec![],
    };
    let cov = if v52 {
        let c = crate::fee_cover::cover(&ctx_tx, prices, &OvView(ov), e.rule_version >= 7, 0).map_err(Unsupported)?;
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
    if !session && (bare || op == 0x120) {
        // `tx::prove` (V17.4): the 90-byte 0904 marker of a signing wallet that has none. For a bare wallet it is the verified rule. A principal-bound wallet is taken to write it
        // only for 0x120: block 48011 (principal-bound DELEGATION_SET, nonce 0) has header RU 165,650 = the bare 47968's, i.e. +4,500 over the 583 + 146 bytes, which is one 90-byte
        // record; FEE-MARKET 5.4 reads `envelope_writes` as skipping `prove` for a principal-bound tx and the 7 archived rule-6 grants and the 1178 rule-7 blocks matched without it,
        // so the marker is not widened to the other principal-bound ops (docs/EXECUTOR.md, blocks 47814..49286: the Mac checks `0904 || c9eae131..` in the commit of 48011).
        let mk = key(0x0904, &[&signer20]);
        if ov.get(&mk).is_none() {
            put_grow(ov, mk, val(0x0904, &[]), &mut env_grow);
        }
    }
    if let (Some(sk), None) = (skey.as_mut(), stored_rec.as_ref()) {
        if !guess.lanes_used {
            return unsupported("session key uses a nonce lane for the first time (0202 absent): whether the envelope's nonce::set_next bumps 0201.lanesUsed (and any lane limit) is not decoded [INF: STATE-FAMILIES-A 0201 says it does, the code paths list `write?`]; rerun with --guess lanes-used");
        }
        sk.lanes_used = sk.lanes_used.checked_add(1).ok_or_else(|| Unsupported("lanesUsed overflow".into()))?;
        ov.put(ekey(0x0201, &[&e.principal, &e.key_id]), sk.enc());
        mini.insert(ekey(0x0201, &[&e.principal, &e.key_id]), sk.enc());
        notes.push("0201.lanesUsed + 1 on the first use of the lane (MODEL guess)".into());
    }
    let mut ctx = ECtx::new(ERules::chain(e.rule_version));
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
    ctx.hooks.guess_spend_grant = guess.spend_grant;
    let (out, store) = apply(&mini, ctx, &hdr_of(e), op, &d.body);
    notes.extend(out.notes.iter().map(|n| n.to_string()));
    // A user failure (docs/EXECUTOR.md, blocks 47814..49286, the first one on chain: 49286, DELEGATION_REVOKE 0x2120): the handler overlay is dropped, the envelope overlay (nonce, marker) stays, the fee
    // is paid and the leaf carries (code, detail) with computation = sigWork + opWork + envelope bytes. Taken only when the handler metered nothing but the base work and wrote
    // nothing; a failure after a `Meter::add` or a write is refused (whether the binary keeps that work and growth in the charge is not known).
    let policy_term = if bare { 0 } else { ov.get(&ekey(0x0109, &[&e.principal])).map_or(0, |v| 12 * v.len() as u64) };
    let base_only = crate::exec::base_op_work(op, e.rule_version).map(|b| b + policy_term) == Some(out.work) && out.growth == 0;
    let mut leaf = (0u128, 0u128);
    match out.status {
        Status::Ok => {}
        Status::Fail(c, dt) if base_only => {
            leaf = (c as u128, dt as u128);
            notes.push(format!("{opname} failed with 0x{c:x} detail 0x{dt:x}: leaf with the failure code, handler overlay dropped, nonce kept, fee paid (docs/EXECUTOR.md, blocks 47814..49286)"));
        }
        Status::CheckReject(c, dt) => return invalid(format!("Op::check rejected the {opname} (code 0x{c:x}, detail 0x{dt:x})")),
        Status::Fail(c, dt) => return unsupported(format!("{opname} failed with 0x{c:x} detail 0x{dt:x}: the failed-tx leaf and fee are never seen on chain{}", if out.notes.is_empty() { String::new() } else { format!(" [{}]", out.notes.join(" || ")) })),
        Status::Gap(m) => return unsupported(format!("{opname}: {m}{}", if out.notes.is_empty() { String::new() } else { format!(" [{}]", out.notes.join(" || ")) })),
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
    let ru = sig_work + out.ru + RU_PER_NEW_BYTE * env_grow;
    if ru > e.max_work {
        return unsupported(format!("failure 0x1009 (RU {ru} above maxWork {})", e.max_work));
    }
    let kbal = |ov: &Ov, kind: u8, a: &[u8; 20]| bal(ov, &key(0x0901, &[&[kind], &addr_word(a), &native])).unwrap_or(0);
    let (k1, k2, kf) = (kbal(ov, 1, &signer20), kbal(ov, 2, &signer20), kbal(ov, 0x0f, &signer20));
    let base_fee = tx.len() as u128 * prices.0 + ru as u128 * prices.1;
    let mode = fee_cover.resolve(e.rule_version);
    if let Some(cov) = cov {
        // V52: net effect = payer -fee (reserve taken, refund returned), pool_add(base + tip), a delegated tx's capability budget kind 4 spent += fee
        let ch = crate::fee_cover::charge(&cov.fee, prices.0, prices.1, e.max_fee, e.tip_per_ru, tx.len() as u128, e.max_work, ru, 0).map_err(|er| InvalidTx(format!("Fee::charge {er:?}")))?;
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
    for tx in txs {
        let x = parse_tx(tx).map_err(|e| Unsupported(format!("tx that does not parse ({e})")))?;
        if matches!(x.op_type, 0x101 | 0x120 | 0x121 | 0x102 | 0x103 | 0x301 | 0x604 | 0x701 | 0x401 | 0x402 | 0x403 | 0x404 | 0x501 | 0x502 | 0x503 | 0x504 | 0x605 | 0x607 | 0x608 | 0x609 | 0x60a) {
            let (id, ru, fee, hint, (code, detail)) = bound_tx(tx, &x, ov, height, slot_ms, (p1, p2), fee_cover, guess, &mut rep.notes)?;
            rep.used_bytes += tx.len() as u64;
            rep.used_ru += ru;
            rep.fee_total += fee;
            rep.results.push((id, code, detail, fee, ru as u128));
            rep.fee_hints.push(hint);
            continue;
        }
        let Op::Transfer(t) = &x.op else {
            return unsupported(format!("op 0x{:03x} {}", x.op_type, crate::ops::lookup(x.op_type).map_or("(no such op)", |o| o.0)));
        };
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
        if t.recipient_kind != 2 {
            return unsupported(format!("BALANCE_TRANSFER to a recipient of kind {} (principal, 0x100f path)", t.recipient_kind));
        }
        if t.recipient[..12] != [0u8; 12] {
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
        let rk = key(0x0901, &[&[2], &t.recipient, &native]);
        let sk = key(0x0901, &[&[2], &sender, &native]);
        if sender == t.recipient {
            return unsupported("self transfer (failure 0x2901)");
        }
        let Some(sb) = bal(ov, &sk) else { return unsupported("sender has no kind-2 balance (failure 0x1007)") };
        if sb < t.amount {
            return unsupported("insufficient balance (failure 0x1007)");
        }
        let bound = ov.get(&key(0x0102, &[&t.recipient[12..]]));
        let new_recipient = bound.is_none() && ov.get(&rk).is_none();
        if let Some(bv) = &bound {
            // a recipient address bound to a principal: the credit goes to the principal's kind-1 balance, nothing is numbered or parked (docs/EXECUTOR.md, blocks 47814..49286)
            credit_bound(ov, bv, t.amount, &native, &mut grow)?;
        } else {
            let rb = bal(ov, &rk).unwrap_or(0).checked_add(t.amount).ok_or_else(|| Unsupported("recipient balance overflow (failure 0x1008)".into()))?;
            put_grow(ov, rk, val(0x0901, &[&rb.to_be_bytes()]), &mut grow);
        }
        if new_recipient {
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
        let after_amount = sb - t.amount;
        put_grow(ov, sk.clone(), val(0x0901, &[&after_amount.to_be_bytes()]), &mut grow);
        // RU and fee
        let ru = SIG_WORK + base_op_work(0x901, e.rule_version).unwrap_or(55_300) + RU_PER_NEW_BYTE * grow;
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

    fn pre_state_47814(principal_status: u8, kind1: Option<u128>) -> (M, B32) {
        use crate::exec::rec::{Binding, Principal};
        let native = native_asset();
        let sender = hex::decode("000000000000000000000000a96d4549729c2a826237d91b3a3700cad7dfec4a").unwrap();
        let recip20 = hex::decode("a5dce742f3775059d9406342d2ecbb0ff8e3a3c2").unwrap();
        let pid = [0x5au8; 32];
        let mut m = pre_state(1, true).0;
        m.remove(&key(0x0202, &[&[0u8; 32], &hex::decode("000000000000000000000000027a64f22ba0721dac8cbe1e7da40940b3502c4a").unwrap(), &0u32.to_be_bytes()]));
        m.insert(key(0x0202, &[&[0u8; 32], &sender, &0u32.to_be_bytes()]), val(0x0202, &[&1u64.to_be_bytes()]));
        m.insert(key(0x0904, &[&sender[12..]]), val(0x0904, &[]));
        m.insert(key(0x0901, &[&[2], &sender, &native]), val(0x0901, &[&500_000_000_000_000_000_000u128.to_be_bytes()]));
        let mut pr = Principal::new(1, 1000, [9; 20], "bound");
        pr.status = principal_status;
        m.insert(crate::exec::rec::key(0x0101, &[&pid]), pr.enc());
        m.insert(key(0x0102, &[&recip20]), Binding { principal: pid, via: 1, cid: [0; 32], bound_cycle: 1, index: 0 }.enc());
        if let Some(b) = kind1 {
            m.insert(key(0x0901, &[&[1], &pid, &native]), val(0x0901, &[&b.to_be_bytes()]));
        }
        (M(m), pid)
    }

    fn run_47814<'a>(m: &'a M) -> (anyhow::Result<TxReport>, Ov<'a>) {
        let mut ov = Ov { prior: m, m: BTreeMap::new() };
        let r = execute_txs(&[hex::decode(TX_47814).unwrap()], &mut ov, 47814, 51912, SLOT_START_47814, Some(51911));
        (r, ov)
    }

    #[test]
    fn transfer_to_a_bound_address_credits_the_principals_kind1_balance_47814() {
        let native = native_asset();
        let (m, pid) = pre_state_47814(1, Some(7_000_000_000_000_000_000));
        let (r, ov) = run_47814(&m);
        let rep = r.unwrap();
        // header of 47814: resources (1, 342) (2, 145,300), results root 5c0d8781..
        assert_eq!((rep.used_bytes, rep.used_ru, rep.fee_total), (342, 145_300, 342 * 1_600_000_000_000 + 145_300 * 16_000_000_000));
        assert_eq!(hex::encode(rep.results_root), "5c0d878189b84db720de9eae22e20d69a95f1a05de670e8a2e019494de42c353");
        let amt = |k: Vec<u8>| u128::from_be_bytes(ov.m[&k].clone().unwrap()[4..20].try_into().unwrap());
        let sender = hex::decode("000000000000000000000000a96d4549729c2a826237d91b3a3700cad7dfec4a").unwrap();
        let fee = rep.fee_total;
        assert_eq!(amt(key(0x0901, &[&[1], &pid, &native])), 7_000_000_000_000_000_000 + 69_690_000_000_000_000_000);
        assert_eq!(amt(key(0x0901, &[&[2], &sender, &native])), 500_000_000_000_000_000_000 - 69_690_000_000_000_000_000 - fee);
        // nothing is numbered, no kind-2 balance for the bound address, nothing parked
        let recip = hex::decode("000000000000000000000000a5dce742f3775059d9406342d2ecbb0ff8e3a3c2").unwrap();
        assert!(!ov.m.contains_key(&key(0x0901, &[&[2], &recip, &native])));
        assert!(!ov.m.keys().any(|k| k.starts_with(&[0x00, 0x03]) || k.starts_with(&[0x00, 0x04]) || k.starts_with(&[0x00, 0x05]) || k.starts_with(&[0x09, 0x05]) || k.starts_with(&[0x09, 0x06])));
        assert_eq!(ov.m[&key(0x0202, &[&[0u8; 32], &sender, &0u32.to_be_bytes()])].clone().unwrap(), val(0x0202, &[&2u64.to_be_bytes()]));
        assert_eq!(amt(key(0x0901, &[&[0x0b], &fee_pool(), &native])), 2 + fee);
        // write set (7 keys): sender kind 2, principal kind 1, nonce, FEE_POOL kind 0xb, 0a07, the two 0a05 prices
        let keys: Vec<Vec<u8>> = ov.m.keys().cloned().collect();
        assert_eq!(keys.len(), 7, "{:?}", keys.iter().map(hex::encode).collect::<Vec<_>>());
    }

    /// A principal without a kind-1 record gets a new 151-byte record (+7,550 RU); an inactive principal is a named refusal (0x100f).
    #[test]
    fn bound_credit_variants() {
        let (m, _) = pre_state_47814(1, None);
        let rep = run_47814(&m).0.unwrap();
        assert_eq!(rep.used_ru, 145_300 + 151 * 50);
        let (m, _) = pre_state_47814(2, Some(1));
        let e = run_47814(&m).0.unwrap_err();
        assert!(e.downcast_ref::<Unsupported>().unwrap().0.contains("0x100f"));
    }


    // ---- the other ops of 47643..49298 that a bare wallet signs (docs/EXECUTOR.md, blocks 47814..49286): real txs, header RU and results root ----
    const TX_47968_DELEG_SET: &str = "40010001f2da16732d8b1807cf341522824d9942be9c3d21def66ac1ee79610191c7dedf000000070000000000000000000000000000000000000000000000000000000000000000010000000000000000000000004153a32eb65014f6a348dc91d16155e6f7a984ca00000000000000000000000000000001a231e2b564000001a2321a8e44000300000000000000000000290792899500000000000000045f24000000000000000000000000000000000120000188888888888888888888888888888888888888884153a32eb65014f6a348dc91d16155e6f7a984ca0001010000000000000000000000000000000000000000000000000000000000000000000000000000000000000001000100000041eda079173c37ba34f9504daf6820fcece36b41fd64c6bcdcc3f41330374fbb42437909b1c24db06230ae7b0e9a6252b681cf5ba1087b74935381be677f9daca51c00000000";
    const TX_47978_CREATE: &str = "40010001f2da16732d8b1807cf341522824d9942be9c3d21def66ac1ee79610191c7dedf00000007000000000000000000000000000000000000000000000000000000000000000001000000000000000000000000c7eb1e89b8e1fe3fd4463ff1cbcf19702541c25200000000000000000000000000000001a231e65dd2000001a2321e36b20003000000000000000000002ba3815cb48000000000000004c70c0000000000000000000000000000000001010001000000000c70616e7465615f706970617200000000000000010001000000417ec1e750cb587d377739b554b4801b089f42047914234001002bccdbab3f8ec9629f883c2ddeb7da38cc8e051a90d3e29cfe9db90b15c36027c4ec50a649b4391b00000000";
    const TX_47987_DELEG_SET: &str = "40010001f2da16732d8b1807cf341522824d9942be9c3d21def66ac1ee79610191c7dedf000000070000000000000000000000000000000000000000000000000000000000000000010000000000000000000000004153a32eb65014f6a348dc91d16155e6f7a984ca00000000000000000000000001000001a231eaf4ac000001a23222cd8c000300000000000000000000290792899500000000000000045f2400000000000000000000000000000000012000018888888888888888888888888888888888888888c9eae131858bb939e5117b283dc2ca70b0589fc00001010000000000000000000000000000000000000000000000000000000000000000000000000000000000000001000100000041d1394df0d45263e8c0c9df9011e27394e040b096f875636551b440062adad7a20cc31d39fc86a3dbc9dc46257fd3580454a2b9c383c202347bad02dea3bbb3391c00000000";
    const TX_48416_CREATE: &str = "40010001f2da16732d8b1807cf341522824d9942be9c3d21def66ac1ee79610191c7dedf0000000700000000000000000000000000000000000000000000000000000000000000000100000000000000000000000031963b060d71ee24a6d458b75aa85e63b99bd7fb00000000000000000000000000000001a232b214fb000001a232e9eddb0003000000000000000000002b966899d20000000000000004c70c0000000000000000000000000000000001010001000000000863616e6f6e64656500000000000000010001000000418025289c329af20350c07d31ac528e754d89b72a807a950e53e771fdabdac0b030db1ff2b64e8de4f00d70250fccfb33de239d7e8983b065c18de3b0128332f51c00000000";
    const TX_49286_DELEG_REVOKE: &str = "40010001f2da16732d8b1807cf341522824d9942be9c3d21def66ac1ee79610191c7dedf000000080000000000000000000000000000000000000000000000000000000000000000010000000000000000000000004153a32eb65014f6a348dc91d16155e6f7a984ca00000000000000000000000002000001a23444e995000001a2347cc27500030000000000000000000029fd22cfabe00000000000000472ac0000000000000000000000000000000001210001020000000000000000000000004153a32eb65014f6a348dc91d16155e6f7a984ca88888888888888888888888888888888888888884153a32eb65014f6a348dc91d16155e6f7a984ca0001000000000000000000000000000000000000000000000000000000000000000000000000010001000000413b95030e7534d82303a2d6d960cc52018a3bccf85499c2de30d41e56bc2c89404c9af2e74e4e95bcd66cb5ed40815c0d762ea3285a3c4bf6425a1d64c811058c1b00000000";
    const GENESIS_MS_T: u64 = 1_794_571_200_000;

    /// Prices, FEE_POOL, `0a07` and a funded signer (kind 2); optional nonce record and 0904 marker.
    fn bare_state(signer20: &str, nonce: Option<u64>, marker: bool) -> BTreeMap<Vec<u8>, Vec<u8>> {
        let native = native_asset();
        let sender = hex::decode(format!("000000000000000000000000{signer20}")).unwrap();
        let mut m = pre_state(0, marker).0;
        m.retain(|k, _| !(k[..2] == [0x02, 0x02] || k[..2] == [0x09, 0x04] || (k[..2] == [0x09, 0x01] && k[2] == 2)));
        m.insert(key(0x0901, &[&[2], &sender, &native]), val(0x0901, &[&10_000_000_000_000_000_000_000u128.to_be_bytes()]));
        if let Some(n) = nonce {
            m.insert(key(0x0202, &[&[0u8; 32], &sender, &0u32.to_be_bytes()]), val(0x0202, &[&n.to_be_bytes()]));
        }
        if marker {
            m.insert(key(0x0904, &[&sender[12..]]), val(0x0904, &[]));
        }
        m
    }
    fn run_one(m: BTreeMap<Vec<u8>, Vec<u8>>, txhex: &str, height: u64, slot: u64) -> (anyhow::Result<TxReport>, BTreeMap<Vec<u8>, Option<Vec<u8>>>) {
        let m = M(m);
        let mut ov = Ov { prior: &m, m: BTreeMap::new() };
        let r = execute_txs(&[hex::decode(txhex).unwrap()], &mut ov, height, slot, GENESIS_MS_T + 30_000 * slot, Some(slot - 1));
        (r, ov.m)
    }
    fn deleg_state(signer20: &str, nonce: Option<u64>, marker: bool) -> BTreeMap<Vec<u8>, Vec<u8>> {
        bare_state(signer20, nonce, marker)
    }

    /// 47968: the first DELEGATION_SET (0x120) of a bare wallet, nonce 0 and no 0904 marker: RU 165,650 = 90,000 + 34,700 + 50 x (227 + 178 + 178 + 146 + 90).
    #[test]
    fn delegation_set_47968_matches_the_header() {
        let (r, w) = run_one(deleg_state("4153a32eb65014f6a348dc91d16155e6f7a984ca", None, false), TX_47968_DELEG_SET, 47968, 52074);
        let rep = r.unwrap();
        assert_eq!((rep.used_bytes, rep.used_ru), (343, 165_650));
        assert_eq!(hex::encode(rep.results_root), "9a72c9e9b2f21807d292dc5bdca85b69b43447142275a29f21c3c69296571ef4");
        let holder = hex::decode("0000000000000000000000004153a32eb65014f6a348dc91d16155e6f7a984ca").unwrap();
        let (coll, del) = ([0x88u8; 20], <[u8; 20]>::try_from(&holder[12..]).unwrap());
        let (k0, k1, k2) = crate::exec::h1xx::deleg_keys(2, &holder.clone().try_into().unwrap(), &coll, &del, 1, 1, &[0u8; 32]);
        assert_eq!((k0.len(), k1.len(), k2.len()), (110, 110, 110));
        assert!([k0, k1, k2].iter().all(|k| w.get(k).map_or(false, |v| v.is_some())));
        assert_eq!(w[&key(0x0202, &[&[0u8; 32], &holder, &0u32.to_be_bytes()])], Some(val(0x0202, &[&1u64.to_be_bytes()])));
        assert!(w[&key(0x0904, &[&holder[12..]])].is_some());
    }

    /// 47987: the second delegation (nonce 1, marker exists): RU 153,850 = 90,000 + 34,700 + 50 x 583.
    #[test]
    fn delegation_set_47987_matches_the_header() {
        let (r, _) = run_one(deleg_state("4153a32eb65014f6a348dc91d16155e6f7a984ca", Some(1), true), TX_47987_DELEG_SET, 47987, 52093);
        let rep = r.unwrap();
        assert_eq!(rep.used_ru, 153_850);
        assert_eq!(hex::encode(rep.results_root), "5e0c7f555a619140a5dbfb09aa9eb224f123bc87f856040f75bd02b3a6a7d2a4");
    }

    /// 49286 (rule 8): DELEGATION_REVOKE of a row that does not exist. The body's allTokens is 0 while block 47968 set the row with allTokens 1, so the handler fails with
    /// 0x2120 DELEGATION_ABSENT: **the first failure leaf on chain**. The header results root is the leaf (txId, 0x2120, 0, fee, 129,700): the handler overlay is dropped, the
    /// nonce (2 -> 3) stays, the fee is paid, the RU is sigWork + opWork 39,700 with no growth.
    #[test]
    fn delegation_revoke_49286_is_the_first_failure_leaf() {
        let mut m = deleg_state("4153a32eb65014f6a348dc91d16155e6f7a984ca", Some(2), true);
        let holder: B32 = hex::decode("0000000000000000000000004153a32eb65014f6a348dc91d16155e6f7a984ca").unwrap().try_into().unwrap();
        // the row 47968 set (allTokens 1) exists; the revoke names allTokens 0
        let (k0, k1, k2) = crate::exec::h1xx::deleg_keys(2, &holder, &[0x88u8; 20], &<[u8; 20]>::try_from(&holder[12..]).unwrap(), 1, 1, &[0u8; 32]);
        m.insert(k0.clone(), vec![0; 53]);
        m.insert(k1.clone(), vec![0; 4]);
        m.insert(k2.clone(), vec![0; 4]);
        let (r, w) = run_one(m, TX_49286_DELEG_REVOKE, 49286, 53407);
        let rep = r.unwrap();
        assert_eq!((rep.used_bytes, rep.used_ru), (368, 129_700));
        assert_eq!(rep.results[0].1, 0x2120);
        assert_eq!(hex::encode(rep.results_root), "bf22bb9e60cc4f8ea2c7d077f827d23f5554e5e4ce59f408141b5c8108d80960");
        // the rows stay, the nonce moved, the fee left the signer
        assert!(![k0, k1, k2].iter().any(|k| w.contains_key(k)));
        let signer = holder;
        assert_eq!(w[&key(0x0202, &[&[0u8; 32], &signer, &0u32.to_be_bytes()])], Some(val(0x0202, &[&3u64.to_be_bytes()])));
        let sb = u128::from_be_bytes(w[&key(0x0901, &[&[2], &signer, &native_asset()])].clone().unwrap()[4..20].try_into().unwrap());
        assert_eq!(sb, 10_000_000_000_000_000_000_000 - rep.fee_total);
    }


    const TX_48011_DELEG_SET_BOUND: &str = "40010001f2da16732d8b1807cf341522824d9942be9c3d21def66ac1ee79610191c7dedf00000007d9374957075226455361d938c7967a8f418504a47f45de2afec804d761949eed01000000000000000000000000c9eae131858bb939e5117b283dc2ca70b0589fc000000000000000000000000000000001a231f5ed3d000001a2322dc61d000300000000000000000000290792899500000000000000045f24000000000000000000000000000000000120000188888888888888888888888888888888888888884153a32eb65014f6a348dc91d16155e6f7a984ca000101000000000000000000000000000000000000000000000000000000000000000000000000000000000000000100010000004150597d9a35b53d66cd86b95673865dab659ee6dbb8eee2b848810706a00c6da04f8152ca8fd8165380f0af401933dc48f720b046e20499b7979be30b8f5ff84f1c00000000";

    /// 48011: a principal-bound DELEGATION_SET (scope 1, holder = the principal), nonce 0, signer wallet without a 0904 marker: RU 165,650 = 90,000 + 34,700 + 50 x (583 + 146 + 90).
    #[test]
    fn principal_bound_delegation_set_48011_matches_the_header() {
        use crate::exec::rec::{Binding, Principal};
        let native = native_asset();
        let pid: B32 = hex::decode("d9374957075226455361d938c7967a8f418504a47f45de2afec804d761949eed").unwrap().try_into().unwrap();
        let w20 = hex::decode("c9eae131858bb939e5117b283dc2ca70b0589fc0").unwrap();
        let mut m = bare_state("c9eae131858bb939e5117b283dc2ca70b0589fc0", None, false);
        m.insert(crate::exec::rec::key(0x0101, &[&pid]), Principal::new(1, 1000, w20.clone().try_into().unwrap(), "p").enc());
        m.insert(key(0x0102, &[&w20]), Binding { principal: pid, via: 1, cid: [0; 32], bound_cycle: 1, index: 0 }.enc());
        m.insert(key(0x0901, &[&[1], &pid, &native]), val(0x0901, &[&10_000_000_000_000_000_000_000u128.to_be_bytes()]));
        let (r, w) = run_one(m, TX_48011_DELEG_SET_BOUND, 48011, 52117);
        let rep = r.unwrap();
        assert_eq!(rep.used_ru, 165_650);
        assert_eq!(hex::encode(rep.results_root), "d736eb3f2b5e592b231950b07b9e6185078e6d5674c75472d0c1e0ee84b9733d");
        let (k0, _, _) = crate::exec::h1xx::deleg_keys(1, &pid, &[0x88u8; 20], &<[u8; 20]>::try_from(hex::decode("4153a32eb65014f6a348dc91d16155e6f7a984ca").unwrap().as_slice()).unwrap(), 1, 1, &[0u8; 32]);
        assert!(w[&k0].is_some());
        // the principal's kind 1 paid, not the signer's kind 2
        assert!(w.contains_key(&key(0x0901, &[&[1], &pid, &native])));
        assert!(!w.contains_key(&key(0x0901, &[&[2], &hex::decode("000000000000000000000000c9eae131858bb939e5117b283dc2ca70b0589fc0").unwrap(), &native])));
    }

    fn create_state(signer20: &str, marker: bool) -> BTreeMap<Vec<u8>, Vec<u8>> {
        let mut m = bare_state(signer20, None, marker);
        m.insert(key(0x0003, &[&[1], &[0u8; 32]]), val(0x0003, &[&700u64.to_be_bytes()]));
        m.insert(key(0x0117, &[]), crate::exec::rec::Log::default().enc());
        m
    }

    /// 48416: IDENTITY_CREATE with the handle `canondee` (h = 8), marker present: 1,417 + 146 bytes, RU 229,450 = 90,000 + 61,300 + 50 x 1,563 (V55.5).
    #[test]
    fn identity_create_48416_matches_the_header() {
        let (r, w) = run_one(create_state("31963b060d71ee24a6d458b75aa85e63b99bd7fb", true), TX_48416_CREATE, 48416, 52526);
        let rep = r.unwrap();
        assert_eq!(rep.used_ru, 229_450);
        assert_eq!(hex::encode(rep.results_root), "b87a029476af811bc6ad71d1e6220accfc61d482eede999018105b5be722ae9b");
        assert!(w[&crate::exec::h1xx::handle_key("canondee")].is_some());
        assert_eq!(w[&key(0x0003, &[&[1], &[0u8; 32]])], Some(val(0x0003, &[&701u64.to_be_bytes()])));
    }

    /// 47978: IDENTITY_CREATE `pantea_pipar` (h = 12) by a wallet that has no 0904 marker: RU 234,350 = 90,000 + 61,300 + 50 x (1,425 + 146 + 90).
    #[test]
    fn identity_create_47978_matches_the_header() {
        let (r, _) = run_one(create_state("c7eb1e89b8e1fe3fd4463ff1cbcf19702541c252", false), TX_47978_CREATE, 47978, 52084);
        let rep = r.unwrap();
        assert_eq!(rep.used_ru, 234_350);
        assert_eq!(hex::encode(rep.results_root), "0672055fd4a0c0471d969d7c25033651fb4ec9fdb6be4442d30289131ec61db6");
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
        assert_eq!(e.to_string(), "unsupported: IDENTITY_CREATE at rule version 5 (only 6, 7 and 8 are modelled)");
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
