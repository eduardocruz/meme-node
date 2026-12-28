//! Rule 13's Ethereum input and rule 18's delivery, re-expressed from the official executor (6529-validator v0.31.18, Apache-2.0; no official file is copied) over the overlay `Ov`.
//!
//! * `open` / `open_deliver` (`chain-exec/src/eth/head.rs` `open`, `eth/lines.rs` `open`): the two openings, written once, in the slot processing of the first block at or after rule 13's / rule 18's
//!   first slot, before any system step.
//! * `apply_items` (`eth/head.rs` `apply_items`, `one`, `commit`): the block's ETH_HEAD_ATTEST items (SystemItem kind 0x0004), after the system steps and the TDH_ATTEST items
//!   (`chain-block/src/frame.rs` `system_steps`). Each item is checked (class, the head's seven rules, rule 18's rule 8, the round, the roster's bitlist), counted on EthRound / EthRootAt / EthTally /
//!   EthClean, and commits the head (EthHeader, the link from the head before, the two oldest past their keep time, EthInput) when the round's tally passes the bar (`attest::bar`). The
//!   committed head's `itemLeaf` is returned for `ethItemAcc`.
//! * rule 18's commit / completion (`eth/lines.rs` `on_commit`, `complete`; `eth/events.rs` `complete_at_commit`, `head_rule_8`): EthDeliver, for heads whose events root is NO_EVENTS and with no line
//!   ending. A head with events (ETH_EVENTS items, listed lines) is not modelled and stops with a named gap.
//!
//! BLS semantics of this light executor (check 5, official `bls.verify_counted(digest, counted, aggregate)`): the item's aggregate is decoded for its shape only (exactly 96 bytes after the signers bitlist, no
//! trailing byte) and the pairing check is NOT run, so no claim in this repository says an Ethereum head's attestation verified. Every item applied without the check is counted in `BLS_UNVERIFIED`
//! (reports print it next to the state-root comparison). What the roster check does cover: the bitlist's length and padding bits, a non-empty signer set, and the tally. A node that wants the pairing check
//! runs it where it holds the keys' public keys; the official harness stubs it (`AcceptAll`) too.
//!
//! The aggregate BLS signature of an item (check 5) is not verified here: a block the chain accepted carries a verifying aggregate, and a node that wants the check runs it where it holds the keys' public
//! keys (the official harness stubs it too). An item that fails any other check in a block the chain accepted means the model differs, so it stops with `Unsupported`, never as an invalid block.
use crate::exec::rec::{Rd, W};
use crate::hash::{k as kk, list_root, t as tt, u as uu, B32};
use crate::predict_sys::{key, Ov};
use crate::tx_exec::Unsupported;

fn gap<T>(what: impl Into<String>) -> Result<T, Unsupported> {
    Err(Unsupported(what.into()))
}

/// Items applied with the aggregate's pairing check not run (see the module note); never reset by a run.
pub static BLS_UNVERIFIED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

pub const FAM_HEADER: u16 = 0x0e01;
pub const FAM_INPUT: u16 = 0x0e05;
pub const FAM_TALLY: u16 = 0x0e0d;
pub const FAM_ROUND: u16 = 0x0e0e;
pub const FAM_ROOT_AT: u16 = 0x0e0f;
pub const FAM_CLEAN: u16 = 0x0e10;
pub const FAM_DELIVER: u16 = 0x0e11;
const DAY_MS: u64 = 86_400_000;
/// `EthHeader.source` of a committed head.
const SOURCE_HEAD: u8 = 1;
/// EthClean's most pairs (`head::MAX_PAIRS`).
const MAX_PAIRS: usize = 64;

/// The rule values of rules 13 to 19 the Ethereum input reads (`chain_tx::rules::Rules`, dumped from the official schedule file `schedule-v1-v19.bin`; `data/official-eth-params.json`).
/// Only `window` changes between the rules (8 to 13..17, 1 from 18).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Params {
    pub start_number: u64,
    pub start_hash: B32,
    pub start_timestamp: u64,
    pub min_age_ms: u64,
    pub known_until: u64,
    pub header_keep_ms: u64,
    pub frozen: bool,
    pub grid: u64,
    pub window: u64,
    pub items_max: usize,
    pub fin_num: u128,
    pub fin_den: u128,
    pub floor_num: u128,
    pub floor_den: u128,
    pub lines: bool,
}

/// The rule's values; `None` before rule 13 (no Ethereum input).
pub fn params(rule: u32) -> Option<Params> {
    if rule < 13 {
        return None;
    }
    let start_hash = crate::hash::unhex32(START_HASH_HEX).expect("ethStart.hash");
    Some(Params {
        start_number: 26_574_595,
        start_hash,
        start_timestamp: 1_796_601_431,
        min_age_ms: 720_000,
        // rule 20 moves ethKnownUntil (param 0x1203) from 2027-01-15 to the Glamsterdam time, 2027-01-26 14:40:23 UTC
        known_until: if rule >= 20 { 1_800_974_423 } else { 1_799_971_200 },
        header_keep_ms: 604_800_000,
        frozen: false,
        grid: 32,
        window: if rule >= 18 { 1 } else { 8 },
        items_max: 2,
        fin_num: 2,
        fin_den: 3,
        floor_num: 3,
        floor_den: 4,
        lines: rule >= 18,
    })
}

/// `ethStart.hash` of the rule sets 13 to 19.
pub const START_HASH_HEX: &str = "0xd10fcdde13d4ecaf3902d7b626426703d2b6559ddf3a1f19b3989a94f41af40a";

/// `NO_EVENTS = ROOT("6529.EthEvents.v1", [])`.
pub fn no_events() -> B32 {
    list_root("6529.EthEvents.v1", &[])
}

/// `EthHead` of the input: (number, hash, stateRoot, receiptsRoot, timestamp), 112 bytes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Head {
    pub number: u64,
    pub hash: B32,
    pub state_root: B32,
    pub receipts_root: B32,
    pub timestamp: u64,
}

impl Head {
    /// `headLeaf`.
    pub fn leaf(&self) -> B32 {
        kk(&[&tt("6529.EthHead.v1"), &uu(self.number), &self.hash, &self.state_root, &self.receipts_root, &uu(self.timestamp)])
    }
    fn enc(&self) -> Vec<u8> {
        let mut o = self.number.to_be_bytes().to_vec();
        o.extend_from_slice(&self.hash);
        o.extend_from_slice(&self.state_root);
        o.extend_from_slice(&self.receipts_root);
        o.extend_from_slice(&self.timestamp.to_be_bytes());
        o
    }
}

/// `EthInput[0]`: the committed head, its sequence, the events delivered and the oldest committed head kept.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Input {
    pub seq: u64,
    pub head: Head,
    pub event_total: u64,
    pub oldest_head: u64,
}

pub fn input_key() -> Vec<u8> {
    key(FAM_INPUT, &[&[0]])
}

pub fn read_input(ov: &Ov) -> Result<Option<Input>, Unsupported> {
    let Some(v) = ov.get(&input_key()) else { return Ok(None) };
    let bad = || Unsupported("EthInput not decodable".into());
    let mut r = Rd::val(&v).ok_or_else(bad)?;
    let seq = r.u64().ok_or_else(bad)?;
    let head = Head {
        number: r.u64().ok_or_else(bad)?,
        hash: r.b32().ok_or_else(bad)?,
        state_root: r.b32().ok_or_else(bad)?,
        receipts_root: r.b32().ok_or_else(bad)?,
        timestamp: r.u64().ok_or_else(bad)?,
    };
    let (event_total, oldest_head) = (r.u64().ok_or_else(bad)?, r.u64().ok_or_else(bad)?);
    Ok(Some(Input { seq, head, event_total, oldest_head }))
}

fn write_input(ov: &mut Ov, i: &Input) {
    ov.put(input_key(), W::rec(FAM_INPUT).u64(i.seq).raw(&i.head.enc()).u64(i.event_total).u64(i.oldest_head).done());
}

/// The opening (`head::open`): `EthInput = (0, ethStart, 0, 0)`. Its work is one write, outside the budget.
pub fn open(ov: &mut Ov, p: &Params) {
    let head = Head { number: p.start_number, hash: p.start_hash, state_root: [0; 32], receipts_root: [0; 32], timestamp: p.start_timestamp };
    write_input(ov, &Input { seq: 0, head, event_total: 0, oldest_head: 0 });
}

/// Whether the block at `slot` (its parent at `parent_slot`) runs the opening of the rule that first holds at `first_slot`: the first block whose slot is at or after it.
pub fn opens(first_slot: u64, parent_slot: Option<u64>, slot: u64) -> bool {
    first_slot <= slot && parent_slot.is_none_or(|p| p < first_slot)
}

/// `EthDeliver` (rule 18): (expect, delivered, doneNumber, doneTimestamp, ending, root).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Deliver {
    pub expect: B32,
    pub delivered: u32,
    pub done_number: u64,
    pub done_timestamp: u64,
    pub ending: u32,
    pub root: B32,
}

fn deliver_key() -> Vec<u8> {
    key(FAM_DELIVER, &[])
}

pub fn read_deliver(ov: &Ov) -> Result<Option<Deliver>, Unsupported> {
    let Some(v) = ov.get(&deliver_key()) else { return Ok(None) };
    let bad = || Unsupported("EthDeliver not decodable".into());
    let mut r = Rd::val(&v).ok_or_else(bad)?;
    Ok(Some(Deliver {
        expect: r.b32().ok_or_else(bad)?,
        delivered: r.u32().ok_or_else(bad)?,
        done_number: r.u64().ok_or_else(bad)?,
        done_timestamp: r.u64().ok_or_else(bad)?,
        ending: r.u32().ok_or_else(bad)?,
        root: r.b32().ok_or_else(bad)?,
    }))
}

fn write_deliver(ov: &mut Ov, d: &Deliver) {
    ov.put(deliver_key(), W::rec(FAM_DELIVER).raw(&d.expect).u32(d.delivered).u64(d.done_number).u64(d.done_timestamp).u32(d.ending).raw(&d.root).done());
}

/// Rule 18's opening (`lines::open`): `EthDeliver = (NO_EVENTS, 0, EthInput.head.number, EthInput.head.timestamp, 0, NO_EVENTS)`.
pub fn open_deliver(ov: &mut Ov) -> Result<(), Unsupported> {
    let Some(i) = read_input(ov)? else { return gap("the delivery's opening before the Ethereum input's (official: `get` of an absent record)") };
    write_deliver(ov, &Deliver { expect: no_events(), delivered: 0, done_number: i.head.number, done_timestamp: i.head.timestamp, ending: 0, root: no_events() });
    Ok(())
}

/// One ETH_HEAD_ATTEST item's body (`EthHeadAttest::decode_body`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Item {
    pub head: Head,
    pub events_root: B32,
    pub round: u32,
    pub source_class: u8,
    pub signers: Vec<u8>,
}

/// SystemItem kind 0x0004's id.
pub const KIND: u16 = 4;

/// Decodes a section-2 item of kind 4 (`uint16 4 || body`); `None` when it is another kind or malformed (the chain accepted the block, so a malformed one is a codec gap the caller names).
pub fn decode(it: &[u8]) -> Option<Item> {
    if it.len() < 2 || u16::from_be_bytes([it[0], it[1]]) != KIND {
        return None;
    }
    let mut r = Cur { b: &it[2..], p: 0 };
    let head = Head { number: r.u64()?, hash: r.b32()?, state_root: r.b32()?, receipts_root: r.b32()?, timestamp: r.u64()? };
    let events_root = r.b32()?;
    let round = r.u32()?;
    let source_class = r.u8()?;
    let n = r.u32()? as usize;
    if n > 4_000 {
        return None;
    }
    let signers = r.take(n)?.to_vec();
    r.take(96)?;
    if r.p != r.b.len() {
        return None;
    }
    Some(Item { head, events_root, round, source_class, signers })
}

struct Cur<'a> {
    b: &'a [u8],
    p: usize,
}
impl<'a> Cur<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let s = self.b.get(self.p..self.p + n)?;
        self.p += n;
        Some(s)
    }
    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(self.take(4)?.try_into().ok()?))
    }
    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_be_bytes(self.take(8)?.try_into().ok()?))
    }
    fn b32(&mut self) -> Option<B32> {
        self.take(32)?.try_into().ok()
    }
}

impl Item {
    /// `attestRoot = H("6529.EthAttestRoot.v1", headLeaf, eventsRoot)`.
    pub fn attest_root(&self) -> B32 {
        kk(&[&tt("6529.EthAttestRoot.v1"), &self.head.leaf(), &self.events_root])
    }
}

/// `itemLeaf = H("6529.EthItem.v1", seq, headLeaf, eventsRoot, eventCount)`.
pub fn item_leaf(seq: u64, head: &Head, events_root: &B32, event_count: u32) -> B32 {
    kk(&[&tt("6529.EthItem.v1"), &uu(seq), &head.leaf(), events_root, &uu(event_count)])
}

/// What the block's roster of the round gives: its key ids in roster order (bit i of a bitlist), and each key's weight counted in the tally (zero for an inactive key).
pub struct RoundRoster<'a> {
    pub ids: &'a [B32],
    pub counted: &'a dyn Fn(&B32) -> u64,
}

/// A block's context.
pub struct Cx<'a> {
    pub rule: u32,
    pub time_ms: u64,
    pub roster: Option<RoundRoster<'a>>,
}

fn refused<T>(i: usize, what: &str) -> Result<T, Unsupported> {
    gap(format!("ETH_HEAD_ATTEST item {i} refused ({what}) in a block the chain accepted: the model of the Ethereum input differs"))
}

/// The head check's seven rules (`head::head_rules`) against the rule head; the first that fails, by its number.
fn head_rules(item: &Item, head: &Head, p: &Params, time_ms: u64) -> Result<(), u32> {
    let h = &item.head;
    let top = (head.number / p.grid + p.window) * p.grid;
    let checks = [
        !p.frozen,
        p.grid != 0 && h.number % p.grid == 0,
        head.number < h.number && h.number <= top,
        h.timestamp > head.timestamp,
        h.timestamp < p.known_until,
        u128::from(h.timestamp) * 1_000 + u128::from(p.min_age_ms) <= u128::from(time_ms),
        p.lines || item.events_root == no_events(),
    ];
    match checks.iter().position(|ok| !ok) {
        Some(i) => Err(i as u32 + 1),
        None => Ok(()),
    }
}

/// `participates`: bit `i` of a bitlist, least significant first.
fn participates(bits: &[u8], i: usize) -> bool {
    bits.get(i / 8).is_some_and(|b| (b >> (i % 8)) & 1 == 1)
}

fn round_key(number: u64, round: u32) -> Vec<u8> {
    key(FAM_ROUND, &[&number.to_be_bytes(), &round.to_be_bytes()])
}
fn tally_key(number: u64, round: u32, root: &B32) -> Vec<u8> {
    key(FAM_TALLY, &[&number.to_be_bytes(), &round.to_be_bytes(), root])
}
fn root_at_key(number: u64, round: u32, i: u32) -> Vec<u8> {
    key(FAM_ROOT_AT, &[&number.to_be_bytes(), &round.to_be_bytes(), &i.to_be_bytes()])
}
fn header_key(number: u64) -> Vec<u8> {
    key(FAM_HEADER, &[&[0], &number.to_be_bytes()])
}

/// The block's ETH_HEAD_ATTEST items, in order, each checked and counted before the next (`head::apply_items`). Returns each committed head's `itemLeaf`, in order, for `ethItemAcc`.
pub fn apply_items(ov: &mut Ov, items: &[Item], cx: &Cx) -> Result<Vec<B32>, Unsupported> {
    let mut leaves = vec![];
    if items.is_empty() {
        return Ok(leaves);
    }
    let Some(p) = params(cx.rule) else { return gap("an ETH_HEAD_ATTEST item before rule 13") };
    if items.len() > p.items_max {
        return refused(p.items_max, "more items than ethAttestItemsMax");
    }
    for (i, item) in items.iter().enumerate() {
        if let Some(l) = one(ov, i, item, &p, cx)? {
            leaves.extend(l);
        }
    }
    Ok(leaves)
}

/// One item's checks 1 to 7 and its counting; the committed head's leaf when it commits one (rule 18: when the head completes at once).
fn one(ov: &mut Ov, i: usize, item: &Item, p: &Params, cx: &Cx) -> Result<Option<Option<B32>>, Unsupported> {
    // 1. The class.
    if !(1..=2).contains(&item.source_class) {
        return refused(i, "source class");
    }
    // 2. The head: rule head (no timestamp bound before the first head is committed), its seven rules, and rule 18's rule 8.
    let Some(inp) = read_input(ov)? else { return gap("an ETH_HEAD_ATTEST item before the input's opening (official: `get` of an absent record)") };
    let rule_head = if inp.seq == 0 { Head { timestamp: 0, ..inp.head } } else { inp.head };
    if let Err(n) = head_rules(item, &rule_head, p, cx.time_ms) {
        return refused(i, &format!("head rule {n}"));
    }
    if p.lines && read_deliver(ov)?.is_some_and(|d| d.expect != no_events()) {
        return refused(i, "head rule 8: events of the head before are not delivered");
    }
    // 3. The round is the block's day.
    let round = (cx.time_ms / DAY_MS).min(u32::MAX as u64) as u32;
    if item.round != round {
        return refused(i, "round");
    }
    // 4. Roster(round) and the bitlist over it; some bit set. The bar's totals are the roster record's (0c17: W, X, F).
    let Some(ro) = &cx.roster else { return gap(format!("ETH_HEAD_ATTEST: the roster of round {round} is not held (rosters / weights of the day)")) };
    let Some(rv) = ov.get(&key(0x0c17, &[&round.to_be_bytes()])) else { return refused(i, "no Roster(round)") };
    if rv.len() < 101 {
        return gap("Roster record not decodable");
    }
    let (w, x, f) = (u64::from_be_bytes(rv[76..84].try_into().unwrap()), u64::from_be_bytes(rv[84..92].try_into().unwrap()), u64::from_be_bytes(rv[92..100].try_into().unwrap()));
    let n = ro.ids.len();
    let bytes = n.div_ceil(8);
    let used = n % 8;
    if item.signers.len() != bytes || (used != 0 && item.signers.last().is_some_and(|l| l >> used != 0)) {
        return refused(i, "signers bitlist");
    }
    let set: Vec<usize> = (0..n).filter(|&j| participates(&item.signers, j)).collect();
    if set.is_empty() {
        return refused(i, "no signer");
    }
    // 5. The aggregate is not verified here (module note): its SHAPE was checked at decode (96 bytes, nothing after it), the pairing check was not run. Counted in `BLS_UNVERIFIED`.
    BLS_UNVERIFIED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    // 6. A set key new to the pair.
    let number = item.head.number;
    let rk = round_key(number, round);
    let old_round = ov.get(&rk);
    let opens = old_round.is_none();
    let (mut roots, mut signed) = match &old_round {
        Some(v) => {
            let mut r = Rd::val(v).ok_or_else(|| Unsupported("EthRound not decodable".into()))?;
            (r.u32().ok_or_else(|| Unsupported("EthRound not decodable".into()))?, r.bytes().ok_or_else(|| Unsupported("EthRound not decodable".into()))?)
        }
        None => (0, vec![]),
    };
    if signed.len() < bytes {
        signed.resize(bytes, 0);
    }
    let new: Vec<usize> = set.iter().copied().filter(|&j| !participates(&signed, j)).collect();
    if new.is_empty() {
        return refused(i, "no key new to the pair");
    }
    // 7. A new pair finds room on EthClean.
    let ck = key(FAM_CLEAN, &[]);
    let mut pairs: Vec<(u64, u32)> = match ov.get(&ck) {
        Some(v) => {
            let bad = || Unsupported("EthClean not decodable".into());
            let mut r = Rd::val(&v).ok_or_else(bad)?;
            let n = r.u32().ok_or_else(bad)?;
            (0..n).map(|_| Some((r.u64()?, r.u32()?))).collect::<Option<_>>().ok_or_else(bad)?
        }
        None => vec![],
    };
    if opens && pairs.len() >= MAX_PAIRS {
        return refused(i, "EthClean is full");
    }
    // Counting.
    let root = item.attest_root();
    for &j in &new {
        signed[j / 8] |= 1 << (j % 8);
    }
    if opens {
        pairs.push((number, round));
        let mut wr = W::rec(FAM_CLEAN).u32(pairs.len() as u32);
        for (nn, rr) in &pairs {
            wr = wr.u64(*nn).u32(*rr);
        }
        ov.put(ck, wr.done());
    }
    let tk = tally_key(number, round, &root);
    let old_tally = ov.get(&tk);
    if old_tally.is_none() {
        ov.put(root_at_key(number, round, roots), W::rec(FAM_ROOT_AT).raw(&root).done());
        roots = roots.checked_add(1).ok_or_else(|| Unsupported("a pair of 2^32 roots".into()))?;
    }
    ov.put(rk, W::rec(FAM_ROUND).u32(roots).bytes(&signed).done());
    let added = new.iter().map(|&j| (ro.counted)(&ro.ids[j])).fold(0u64, |a, w| a.saturating_add(w));
    let (mut keys_n, mut weight, mut c1, mut c2) = match &old_tally {
        Some(v) => {
            let bad = || Unsupported("EthTally not decodable".into());
            let mut r = Rd::val(v).ok_or_else(bad)?;
            (r.u32().ok_or_else(bad)?, r.u64().ok_or_else(bad)?, r.u64().ok_or_else(bad)?, r.u64().ok_or_else(bad)?)
        }
        None => (0, 0, 0, 0),
    };
    keys_n = keys_n.saturating_add(new.len() as u32);
    weight = weight.saturating_add(added);
    if item.source_class == 1 {
        c1 = c1.saturating_add(added);
    } else {
        c2 = c2.saturating_add(added);
    }
    ov.put(tk, W::rec(FAM_TALLY).u32(keys_n).u64(weight).u64(c1).u64(c2).done());
    // The bar (`attest::Bar::passes`): weight x finalityDen x floorDen > finalityNum x max(X x floorDen, (W - F) x floorNum).
    let counted = u128::from(w.saturating_sub(f));
    let rhs = p.fin_num * (u128::from(x) * p.floor_den).max(counted * p.floor_num);
    if u128::from(weight) * p.fin_den * p.floor_den <= rhs {
        return Ok(None);
    }
    commit(ov, &item.head, &item.events_root, cx.time_ms, p, inp).map(Some)
}

/// `head::commit`: the head's EthHeader (a header already there is replaced), the link from the head before, up to two of the oldest past their keep time deleted, EthInput's head and `seq`; its
/// `itemLeaf`. From rule 18 the leaf comes at the completion of the head's delivery: at once for a root of NO_EVENTS, else from an ETH_EVENTS item (not modelled).
fn commit(ov: &mut Ov, h: &Head, events_root: &B32, time_ms: u64, p: &Params, mut inp: Input) -> Result<Option<B32>, Unsupported> {
    let hdr = |hh: &Head, added: u64, next: u64| W::rec(FAM_HEADER).raw(&hh.hash).raw(&hh.state_root).raw(&hh.receipts_root).u64(hh.timestamp).u8(SOURCE_HEAD).u64(added).u64(next).done();
    ov.put(header_key(h.number), hdr(h, time_ms, 0));
    let read_header = |ov: &Ov, number: u64| -> Result<(Vec<u8>, u64, u64), Unsupported> {
        let v = ov.get(&header_key(number)).ok_or_else(|| Unsupported("no record of a committed head (official: `get` of an absent record)".into()))?;
        let bad = || Unsupported("EthHeader not decodable".into());
        let mut r = Rd::val(&v).ok_or_else(bad)?;
        r.take(32 * 3 + 8 + 1).ok_or_else(bad)?;
        let (added, next) = (r.u64().ok_or_else(bad)?, r.u64().ok_or_else(bad)?);
        Ok((v, added, next))
    };
    if inp.oldest_head == 0 {
        inp.oldest_head = h.number;
    } else {
        let (mut v, _, _) = read_header(ov, inp.head.number)?;
        let n = v.len();
        v[n - 8..].copy_from_slice(&h.number.to_be_bytes());
        ov.put(header_key(inp.head.number), v);
    }
    for _ in 0..2 {
        let at = inp.oldest_head;
        if at == h.number {
            break;
        }
        let (_, added, next) = read_header(ov, at)?;
        if added.saturating_add(p.header_keep_ms) > time_ms {
            break;
        }
        inp.oldest_head = next;
        ov.del(header_key(at));
    }
    inp.head = *h;
    inp.seq = inp.seq.checked_add(1).ok_or_else(|| Unsupported("a head sequence past 2^64 - 1".into()))?;
    write_input(ov, &inp);
    if !p.lines {
        return Ok(Some(item_leaf(inp.seq, h, events_root, 0)));
    }
    // rule 18: `lines::on_commit`, then, for a head with no events, `events::complete_at_commit`.
    let Some(mut d) = read_deliver(ov)? else { return gap("a head commit before the delivery's opening (official: `get` of an absent record)") };
    d.expect = *events_root;
    d.root = *events_root;
    d.delivered = 0;
    write_deliver(ov, &d);
    if d.ending != 0 {
        return gap("a head commit with a listed line ending (EthDeliver.ending is not 0): the lines' end-by-time steps (`lines::on_commit`, `complete`) are not modelled");
    }
    if *events_root != no_events() {
        return gap("a committed head with events: its ETH_EVENTS items and the role handlers (`eth::events::apply_item`) are not modelled");
    }
    d.done_number = h.number;
    d.done_timestamp = h.timestamp;
    d.delivered = 0;
    write_deliver(ov, &d);
    Ok(Some(item_leaf(inp.seq, h, &no_events(), 0)))
}
