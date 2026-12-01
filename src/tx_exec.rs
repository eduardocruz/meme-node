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
const SIG_WORK: u64 = 90_000;
const BASE_WORK_0X901: u64 = 55_300;
const RU_PER_NEW_BYTE: u64 = 50;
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
}
impl FeeCover {
    /// The payer rule for a tx of rule version `rule`.
    pub fn resolve(self, rule: u32) -> FeeCover {
        match self {
            FeeCover::ByRule if rule >= 7 => FeeCover::Anchor,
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
    let native = native_asset();
    let base = tx_len as u128 * p1 + ru as u128 * p2;
    if e.max_fee < base {
        return invalid("maxFee below the base fee (Fee::charge reject 8)");
    }
    let tip = ((e.max_fee - base) / ru as u128).min(e.tip_per_ru);
    let fee = base + tip * ru as u128;
    if payer_bal < fee {
        return invalid("payer balance below the fee (Fee::charge reject 8)");
    }
    ov.put(payer_key, val(0x0901, &[&(payer_bal - fee).to_be_bytes()]));
    // fees::pool_add (V17.5 route "zero": FEE_POOL kind 0xb balance and 0a07.unassigned); the awards::credit_fees route is not modelled
    let pk = key(0x0901, &[&[0x0b], &fee_pool(), &native]);
    let Some(pb) = bal(ov, &pk) else { return unsupported("no FEE_POOL balance record in the pre-state") };
    ov.put(pk, val(0x0901, &[&(pb + fee).to_be_bytes()]));
    let Some(mut v7) = ov.get(&[0x0a, 0x07]).filter(|v| v.len() == 36) else { return unsupported("no 0a07 record") };
    let un = u128::from_be_bytes(v7[20..36].try_into().unwrap()) + fee;
    v7[20..36].copy_from_slice(&un.to_be_bytes());
    ov.put(vec![0x0a, 0x07], v7);
    Ok(fee)
}

/// 0x301 CAPABILITY_GRANT of a key (granteeKind 1) by a principal-bound tx signed by one secp256k1 wallet of the principal (V48; the 7 archived rule-6
/// grants have exactly this shape). Order (V17.4 with the V48.3 handler): admission (signature, binding of the signer wallet to the principal, validity window),
/// `0202` nonce + 1, the handler of `exec::grant::grant` run on the keys it reads (`exec::run::apply`: `Op::check`, writes 0301, 0201, 0101, numbers kinds 6 and 7,
/// queue 1102/1104/1101), RU = 90,000 + opWork 57,000 (+ 12 x len(0109)) + 50 x new bytes, the fee from the payer chosen by `FeeCover`.
/// Gaps (refused, never guessed): a tx signed by a session key (keyType 2/3; its `0201` lanesUsed bump and the ed25519 message are not decoded), a policy account
/// whose co-signers must sign, a failed handler (the failure leaf and fee of a status-0xd tx are never seen on chain), a grant to a principal.
fn grant_tx(tx: &[u8], x: &crate::tx::SignedTx, ov: &mut Ov, height: u64, slot_ms: u64, prices: (u128, u128), fee_cover: FeeCover) -> anyhow::Result<(B32, u64, u128, FeeHint)> {
    use crate::exec::rec::{addr_word, key as ekey, Binding, Principal};
    use crate::exec::run::{apply, hdr_of};
    use crate::exec::{Body, Ctx as ECtx, Rules as ERules, Status};
    let native = native_asset();
    let e = &x.env;
    if !(6..=7).contains(&e.rule_version) {
        return unsupported(format!("CAPABILITY_GRANT at rule version {} (only 6 and 7 are modelled)", e.rule_version));
    }
    if e.principal == [0u8; 32] {
        return unsupported("CAPABILITY_GRANT of a bare key (no principal): the grantor is the principal");
    }
    if e.key_type != 1 {
        return unsupported(format!("CAPABILITY_GRANT signed by a key of type {} (session key): signature message, lanesUsed bump of the signer's 0201 and the fee payer are not decoded", e.key_type));
    }
    if e.auth_ref.is_some() || e.eth_ref.is_some() || e.sponsor_ref.is_some() || e.fee_mode != 3 {
        return unsupported(format!("tx envelope (auth {}, eth ref {}, fee mode {}, sponsor {}): only a principal wallet paying its own fee is specified", e.auth_ref.is_some(), e.eth_ref.is_some(), e.fee_mode, e.sponsor_ref.is_some()));
    }
    if x.signatures.len() != 1 || x.signatures[0].sig.len() != 65 {
        return unsupported("tx with a signature list other than one 65-byte signature");
    }
    if e.key_id[..12] != [0u8; 12] {
        return invalid("key id of a type-1 key is not an address word");
    }
    let d = crate::opschema::decode_tx(tx).map_err(|er| Unsupported(format!("CAPABILITY_GRANT that does not decode ({er})")))?;
    let signer = tx_sender(tx).map_err(|er| InvalidTx(format!("signature: {er}")))?;
    if signer != hex0x(&e.key_id[12..]) {
        return invalid(format!("signer {signer} is not the key id"));
    }
    if slot_ms < e.not_before || slot_ms > e.expires_at {
        return invalid(format!("tx not valid at the slot time {slot_ms} (notBefore {}, expiresAt {})", e.not_before, e.expires_at));
    }
    let signer20: [u8; 20] = e.key_id[12..].try_into().unwrap();
    // the signer wallet must be bound to the principal (signer::resolve_signed, keyType 1)
    match ov.get(&ekey(0x0102, &[&signer20])).and_then(|v| Binding::dec(&v)) {
        Some(b) if b.principal == e.principal => {}
        _ => return unsupported("signer wallet is not bound to the principal (a keyType-1 session key or an unbound wallet: not specified)"),
    }
    let Some(pr) = ov.get(&ekey(0x0101, &[&e.principal])).and_then(|v| Principal::dec(&v)) else { return unsupported("no 0101 principal record in the pre-state") };
    let b = Body(&d.body);
    // keys the handler reads (the store handed to `apply` holds only these)
    let mut mini: std::collections::BTreeMap<Vec<u8>, Vec<u8>> = Default::default();
    let mut want = vec![ekey(0x0101, &[&e.principal]), ekey(0x0109, &[&e.principal]), ekey(0x0003, &[&[6], &e.principal]), ekey(0x0003, &[&[7], &e.principal]), vec![0x11, 0x01, 1]];
    if b.u("granteeKind") == 1 {
        let grantee = b.b32("grantee");
        want.push(ekey(0x0201, &[&e.principal, &grantee]));
        if grantee[..12] == [0u8; 12] {
            want.push(ekey(0x0102, &[&grantee[12..]]));
        }
        let exp = b.u("expiresAt") as u64;
        let head = ov.get(&[0x11, 0x01, 1]).and_then(|v| (v.len() == 28).then(|| u64::from_be_bytes(v[4..12].try_into().unwrap())));
        let day = |ms: u64| ms / 86_400_000;
        // the bucket of the new item: max(head bucket, day(due)), the head bucket being day(now) for an empty queue
        for hb in [head.unwrap_or(day(slot_ms)), day(slot_ms)] {
            let mut kb = vec![0x11, 0x04, 1];
            kb.extend(hb.max(day(exp)).to_be_bytes());
            want.push(kb);
        }
    }
    for k in want {
        if let Some(v) = ov.get(&k) {
            mini.insert(k, v);
        }
    }
    // admission: the nonce, then 0202 = nonce + 1 (no 0904 marker for a principal-bound tx)
    let mut env_grow = 0u64;
    let nk = key(0x0202, &[&e.principal, &e.key_id, &e.nonce_lane.to_be_bytes()]);
    let stored = ov.get(&nk).filter(|v| v.len() == 12).map(|v| u64at(&v, 4)).unwrap_or(0);
    if stored != e.nonce {
        return unsupported(format!("nonce failure 0x301 (stored next {stored}, tx {}): the failure leaf is never seen on chain", e.nonce));
    }
    put_grow(ov, nk, val(0x0202, &[&(e.nonce + 1).to_be_bytes()]), &mut env_grow);
    let mut ctx = ECtx::new(ERules::chain(e.rule_version));
    ctx.height = height;
    ctx.now_ms = slot_ms;
    ctx.tx_id = d.tx_id;
    ctx.principal = e.principal;
    ctx.actor_tag = 1;
    ctx.actor = signer20;
    ctx.key_id = e.key_id;
    ctx.max_work = e.max_work;
    ctx.sig_work = SIG_WORK;
    let (out, store) = apply(&mini, ctx, &hdr_of(e), 0x301, &d.body);
    match out.status {
        Status::Ok => {}
        Status::CheckReject(c, dt) => return invalid(format!("Op::check rejected the grant (code 0x{c:x}, detail 0x{dt:x})")),
        Status::Fail(c, dt) => return unsupported(format!("CAPABILITY_GRANT failed with 0x{c:x} detail 0x{dt:x}: the failed-tx leaf and fee are never seen on chain")),
        st => return unsupported(format!("CAPABILITY_GRANT handler stopped: {st:?}")),
    }
    let store = store.expect("Ok has a store");
    let mut seen = std::collections::BTreeSet::new();
    for w in &out.writes {
        if seen.insert(w.key.clone()) {
            match store.get(&w.key) {
                Some(v) => ov.put(w.key.clone(), v.clone()),
                None => return unsupported("CAPABILITY_GRANT handler removed a record"),
            }
        }
    }
    let ru = SIG_WORK + out.ru + RU_PER_NEW_BYTE * env_grow;
    if ru > e.max_work {
        return unsupported(format!("failure 0x1009 (RU {ru} above maxWork {})", e.max_work));
    }
    // fee payer (V48.6, V51): signer, anchor, or (waves) the anchor when the signer's kind-1 funds are below the fee
    let kbal = |kind: u8, a: &[u8; 20]| bal(ov, &key(0x0901, &[&[kind], &addr_word(a), &native])).unwrap_or(0);
    let (k1, k2, kf) = (kbal(1, &signer20), kbal(2, &signer20), kbal(0x0f, &signer20));
    let base_fee = tx.len() as u128 * prices.0 + ru as u128 * prices.1;
    let mode = fee_cover.resolve(e.rule_version);
    let payer20 = match mode {
        FeeCover::Anchor => pr.anchor,
        FeeCover::Waves if k1 < base_fee => pr.anchor,
        _ => signer20,
    };
    let pk = key(0x0901, &[&[2], &addr_word(&payer20), &native]);
    let Some(pbal) = bal(ov, &pk) else { return unsupported("fee payer has no kind-2 balance (failure 0x1007)") };
    let fee = charge_fee(ov, pk, pbal, e, tx.len(), ru, prices)?;
    Ok((d.tx_id, ru, fee, FeeHint { tx_id: d.tx_id, signer: signer20, anchor: Some(pr.anchor), payer: payer20, mode, signer_kind1: k1, signer_kind2: k2, signer_kind_f: kf, fee }))
}

/// Execute the block's transactions over the overlay `ov` (which already holds the block's system writes). `height` is the assignedHeight of new numbers, `slot_ms` = slot start time,
/// `slot` and `parent_slot` give the fee-market elapsed slots. Returns the tally; writes the balances, nonce, numbering, `0a07` and `0a05`.
pub fn execute_txs(txs: &[Vec<u8>], ov: &mut Ov, height: u64, slot: u64, slot_ms: u64, parent_slot: Option<u64>) -> anyhow::Result<TxReport> {
    execute_txs_with(txs, ov, height, slot, slot_ms, parent_slot, FeeCover::default())
}

/// `execute_txs` with the fee-cover choice for principal-bound txs (`FeeCover`).
#[allow(clippy::too_many_arguments)]
pub fn execute_txs_with(txs: &[Vec<u8>], ov: &mut Ov, height: u64, slot: u64, slot_ms: u64, parent_slot: Option<u64>, fee_cover: FeeCover) -> anyhow::Result<TxReport> {
    let native = native_asset();
    let (Some(p1), Some(p2)) = (price(ov, 1), price(ov, 2)) else { return unsupported("no 0a05 fee market record in the pre-state") };
    let mut rep = TxReport::default();
    for tx in txs {
        let x = parse_tx(tx).map_err(|e| Unsupported(format!("tx that does not parse ({e})")))?;
        if x.op_type == 0x301 {
            let (id, ru, fee, hint) = grant_tx(tx, &x, ov, height, slot_ms, (p1, p2), fee_cover)?;
            rep.used_bytes += tx.len() as u64;
            rep.used_ru += ru;
            rep.fee_total += fee;
            rep.results.push((id, 0, 0, fee, ru as u128));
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
        if ov.get(&key(0x0102, &[&t.recipient[12..]])).is_some() {
            return unsupported("recipient address bound to a principal (credit goes to the kind-1 balance)");
        }
        let Some(sb) = bal(ov, &sk) else { return unsupported("sender has no kind-2 balance (failure 0x1007)") };
        if sb < t.amount {
            return unsupported("insufficient balance (failure 0x1007)");
        }
        let new_recipient = ov.get(&rk).is_none();
        let rb = bal(ov, &rk).unwrap_or(0).checked_add(t.amount).ok_or_else(|| Unsupported("recipient balance overflow (failure 0x1008)".into()))?;
        put_grow(ov, rk, val(0x0901, &[&rb.to_be_bytes()]), &mut grow);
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
        let ru = SIG_WORK + BASE_WORK_0X901 + RU_PER_NEW_BYTE * grow;
        if ru > e.max_work {
            return unsupported(format!("failure 0x1009 (RU {ru} above maxWork {})", e.max_work));
        }
        let fee = charge_fee(ov, sk, after_amount, e, tx.len(), ru, (p1, p2))?;
        rep.fee_hints.push(FeeHint { tx_id: id, signer: addr20.try_into().unwrap(), anchor: None, payer: addr20.try_into().unwrap(), mode: FeeCover::Signer, signer_kind1: 0, signer_kind2: sb, signer_kind_f: 0, fee });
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
        assert_eq!(e.to_string(), "unsupported: op 0x101 IDENTITY_CREATE");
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
