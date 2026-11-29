//! Section-6 transactions in the executor (spec STATE-TRANSITION V17, OPS-HANDLERS-4xx-9xx section 15, FEE-MARKET 5):
//! the only op the spec defines end to end is 0x901 BALANCE_TRANSFER from a bare wallet (principal 0, secp256k1, fee mode 3) to an address
//! word, success path. Everything else is refused with `unsupported: <what>` (an `Unsupported` error, shown by `meme-node execute` as the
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

/// What the block's transactions did, to be compared with the header (resources used, results root).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct TxReport {
    pub used_bytes: u64,
    pub used_ru: u64,
    pub fee_total: u128,
    /// (txId, code, detail, fee, computation)
    pub results: Vec<(B32, u128, u128, u128, u128)>,
    pub results_root: B32,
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

/// Execute the block's transactions over the overlay `ov` (which already holds the block's system writes). `height` is the assignedHeight of new numbers, `slot_ms` = slot start time,
/// `slot` and `parent_slot` give the fee-market elapsed slots. Returns the tally; writes the balances, nonce, numbering, `0a07` and `0a05`.
pub fn execute_txs(txs: &[Vec<u8>], ov: &mut Ov, height: u64, slot: u64, slot_ms: u64, parent_slot: Option<u64>) -> anyhow::Result<TxReport> {
    let native = native_asset();
    let (Some(p1), Some(p2)) = (price(ov, 1), price(ov, 2)) else { return unsupported("no 0a05 fee market record in the pre-state") };
    let mut rep = TxReport::default();
    for tx in txs {
        let x = parse_tx(tx).map_err(|e| Unsupported(format!("tx that does not parse ({e})")))?;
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
        let bytes = tx.len() as u128;
        let base = bytes * p1 + ru as u128 * p2;
        if e.max_fee < base {
            return invalid("maxFee below the base fee (Fee::charge reject 8)");
        }
        let tip = ((e.max_fee - base) / ru as u128).min(e.tip_per_ru);
        let fee = base + tip * ru as u128;
        if after_amount < fee {
            return invalid("payer balance below the fee (Fee::charge reject 8)");
        }
        ov.put(sk, val(0x0901, &[&(after_amount - fee).to_be_bytes()]));
        // fees::pool_add (V17.5 route "zero": FEE_POOL kind 0xb balance and 0a07.unassigned); the awards::credit_fees route is not modelled
        let pk = key(0x0901, &[&[0x0b], &fee_pool(), &native]);
        let Some(pb) = bal(ov, &pk) else { return unsupported("no FEE_POOL balance record in the pre-state") };
        ov.put(pk, val(0x0901, &[&(pb + fee).to_be_bytes()]));
        let Some(mut v7) = ov.get(&[0x0a, 0x07]).filter(|v| v.len() == 36) else { return unsupported("no 0a07 record") };
        let un = u128::from_be_bytes(v7[20..36].try_into().unwrap()) + fee;
        v7[20..36].copy_from_slice(&un.to_be_bytes());
        ov.put(vec![0x0a, 0x07], v7);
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
