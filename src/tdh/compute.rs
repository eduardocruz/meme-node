//! Document reading and the cycle computation (S3-S9). A direct port of the reference `compute`.
use super::clusters::{clusters, pair_rows, Event, Kind};
use super::cutoff::check_header_order;
use super::events::{decode_raw_log, Contract, Decoded, RawLog, Transfer};
use super::json::*;
use super::registry::{registry, registry_hash, Registry, ZERO};
use super::values::{base_tdh, beta_cents, final_tdh, rate};
use super::TdhError;
use ruint::aliases::U256;
use std::collections::{BTreeMap, HashMap, HashSet};

const TWO53: u128 = 1 << 53;
const TWO64: u128 = 1 << 64;

const TOP_META: &[&str] = &["description", "derivation", "expected", "expected_invalid", "legacy_expected", "effective_time_variant"];
const TOP_DATA: &[&str] = &["params", "cycle", "transfers", "consolidation_events", "claim_max", "raw_logs", "timestamps"];
const TRANSFER_KEYS: &[&str] = &["block", "tx_index", "log_index", "batch_pos", "timestamp", "tx", "contract", "token", "from", "to", "amount"];
const EVENT_REQ: &[&str] = &["block", "tx_index", "log_index", "kind", "from", "to", "collection"];
const EVENT_OPT: &[&str] = &["timestamp", "use_case"];
const RAW_LOG_KEYS: &[&str] = &["address", "topics", "data", "blockNumber", "transactionIndex", "logIndex", "transactionHash"];

fn noi<T>(m: &str) -> Result<T, TdhError> {
    Err(TdhError::NoInput(m.to_string()))
}
fn obj<'a>(x: &'a Value, what: &str) -> Result<&'a [(String, Value)], TdhError> {
    x.as_obj().ok_or_else(|| TdhError::NoInput(format!("{what} is not an object")))
}
fn lst<'a>(x: &'a Value, what: &str) -> Result<&'a [Value], TdhError> {
    x.as_arr().ok_or_else(|| TdhError::NoInput(format!("{what} is not a list")))
}
fn has_all(m: &[(String, Value)], set: &[&str]) -> bool {
    set.iter().all(|s| m.iter().any(|(k, _)| k == s))
}
fn get<'a>(m: &'a [(String, Value)], k: &str) -> &'a Value {
    &m.iter().find(|(x, _)| x == k).unwrap().1
}
fn opt<'a>(m: &'a [(String, Value)], k: &str) -> Option<&'a Value> {
    m.iter().find(|(x, _)| x == k).map(|(_, v)| v)
}

/// Typed inputs of one cycle.
#[derive(Debug)]
pub struct Input {
    pub b: u64,
    pub t: u64,
    pub reg: Registry,
    pub transfers: Vec<Transfer>,
    pub events: Vec<Event>,
    pub claim: BTreeMap<U256, u32>,
    pub headers: BTreeMap<U256, u64>,
    pub raw: Vec<RawLog>,
    /// `Source::Membership` (tdh-v1.5 after the identity switch; official tdh-core `consolidation.rs` 6.6, chain-node `membership.rs`): the wallet groups of the chain's own identities
    /// (the `AddressBinding` rows grouped by principal), lowercase `0x` wallets. When set, the Ethereum delegation events form no clusters; burn addresses are dropped and a group of
    /// one wallet is a singleton.
    pub membership: Option<Vec<Vec<String>>>,
}

/// Structural and type validation of an input document.
pub fn read_document(doc: &Value) -> Result<Input, TdhError> {
    let top = obj(doc, "document")?;
    for (k, _) in top {
        if !TOP_META.contains(&k.as_str()) && !TOP_DATA.contains(&k.as_str()) {
            return noi(&format!("unknown top-level key {k:?}"));
        }
    }
    let Some(cycle) = opt(top, "cycle") else { return noi("no cycle") };
    let cyc = obj(cycle, "cycle")?;
    if cyc.len() != 2 || !has_all(cyc, &["block", "timestamp"]) {
        return noi("cycle members are block and timestamp");
    }
    let b = uint64(get(cyc, "block"), "cycle block")?;
    let t = uint64(get(cyc, "timestamp"), "cycle timestamp")?;
    let empty = Value::Obj(vec![]);
    let params = opt(top, "params").unwrap_or(&empty);
    obj(params, "params")?;
    let reg = registry(Some(params))?;

    let mut transfers = Vec::new();
    for t in lst(opt(top, "transfers").unwrap_or(&Value::Arr(vec![])), "transfers")? {
        let m = obj(t, "transfer")?;
        if m.len() != TRANSFER_KEYS.len() || !has_all(m, TRANSFER_KEYS) {
            return noi("a transfer holds exactly its eleven members");
        }
        let contract = match get(m, "contract").as_str().and_then(Contract::from_name) {
            Some(c) => c,
            None => return inv("unknown contract"),
        };
        transfers.push(Transfer {
            block: uint64(get(m, "block"), "block")?,
            tx_index: uint64(get(m, "tx_index"), "tx_index")?,
            log_index: uint64(get(m, "log_index"), "log_index")?,
            batch_pos: uint64(get(m, "batch_pos"), "batch_pos")?,
            timestamp: uint64(get(m, "timestamp"), "timestamp")?,
            tx: b32(get(m, "tx"), "tx")?,
            contract,
            token: uint(get(m, "token"), 256, "token")?,
            amount: uint(get(m, "amount"), 256, "amount")?,
            from: addr(get(m, "from"), "from")?,
            to: addr(get(m, "to"), "to")?,
        });
    }
    let mut events = Vec::new();
    for e in lst(opt(top, "consolidation_events").unwrap_or(&Value::Arr(vec![])), "consolidation_events")? {
        let m = obj(e, "consolidation event")?;
        if !has_all(m, EVENT_REQ) || !m.iter().all(|(k, _)| EVENT_REQ.contains(&k.as_str()) || EVENT_OPT.contains(&k.as_str())) {
            return noi("a consolidation event holds its seven required members and optionally use_case, timestamp");
        }
        let kind = match get(m, "kind").as_str() {
            Some("REGISTER") => Kind::Register,
            Some("REVOKE") => Kind::Revoke,
            _ => return inv("kind"),
        };
        let cv = get(m, "collection");
        let c = match cv.as_str() {
            Some("memes") => reg.memes.clone(),
            Some("gradients") => reg.gradients.clone(),
            Some("nextgen") => reg.nextgen.clone(),
            Some("all") => format!("0x{}", "88".repeat(20)),
            _ => addr(cv, "collection")?,
        };
        events.push(Event {
            block: uint64(get(m, "block"), "block")?,
            tx_index: uint64(get(m, "tx_index"), "tx_index")?,
            log_index: uint64(get(m, "log_index"), "log_index")?,
            kind,
            collection_addr: c,
            use_case: match opt(m, "use_case") {
                None => reg.consolidation_use_case,
                Some(v) => uint(v, 256, "use_case")?,
            },
            timestamp: match opt(m, "timestamp") {
                None => None,
                Some(v) => Some(uint64(v, "timestamp")?),
            },
            from: addr(get(m, "from"), "from")?,
            to: addr(get(m, "to"), "to")?,
        });
    }
    let mut claim = BTreeMap::new();
    if let Some(cm) = opt(top, "claim_max") {
        let Some(m) = cm.as_obj() else { return noi("claim_max is not an object") };
        for (k, v) in m {
            claim.insert(canon_dec_key(k, "claim_max")?, uint32(v, "claim_max")?);
        }
    }
    let mut headers = BTreeMap::new();
    if let Some(ts) = opt(top, "timestamps") {
        let Some(m) = ts.as_obj() else { return noi("timestamps is not an object") };
        for (k, v) in m {
            headers.insert(canon_dec_key(k, "timestamps")?, uint64(v, "header timestamp")?);
        }
    }
    let mut raw = Vec::new();
    for l in lst(opt(top, "raw_logs").unwrap_or(&Value::Arr(vec![])), "raw_logs")? {
        let m = obj(l, "raw log")?;
        if !has_all(m, RAW_LOG_KEYS) {
            return noi("a raw log lacks a required member");
        }
        let removed = match opt(m, "removed") {
            None => false,
            Some(Value::Bool(b)) => *b,
            Some(_) => return inv("removed is not a boolean"),
        };
        let topics = match get(m, "topics").as_arr() {
            Some(a) if a.iter().all(|x| x.as_str().is_some()) => a,
            _ => return inv("topics"),
        };
        raw.push(RawLog {
            address: addr(get(m, "address"), "address")?,
            topics: topics.iter().map(|x| b32(x, "topic")).collect::<Result<_, _>>()?,
            data: hexbytes(get(m, "data"), "data")?,
            block_number: hexq(get(m, "blockNumber"), "blockNumber")?,
            transaction_index: hexq(get(m, "transactionIndex"), "transactionIndex")?,
            log_index: hexq(get(m, "logIndex"), "logIndex")?,
            transaction_hash: b32(get(m, "transactionHash"), "transactionHash")?,
            removed,
        });
    }
    Ok(Input { b, t, reg, transfers, events, claim, headers, raw, membership: None })
}

// ---------------------------------------------------------------- result

#[derive(Debug, Clone)]
pub struct TokenRec {
    pub balance: u128,
    pub raw: u128,
    pub base: u128,
    pub final_tdh: u128,
}

#[derive(Debug, Clone)]
pub struct Record {
    pub balance: u128,
    pub raw: u128,
    pub base: u128,
    pub boost_c: u128,
    pub final_tdh: u128,
    pub rate_e4: U256,
    pub tokens: BTreeMap<String, TokenRec>,
}

#[derive(Debug, Clone)]
pub struct Totals {
    pub final_tdh: u128,
    pub base: u128,
    pub raw: u128,
    pub final_excluding_sinks: u128,
}

#[derive(Debug, Clone)]
pub struct TdhResult {
    pub b: u64,
    pub t: u64,
    pub h: u128,
    pub g: u128,
    pub edition: BTreeMap<U256, u128>,
    pub unclustered: Vec<String>,
    pub rates: BTreeMap<String, u128>,
    pub wallets: BTreeMap<String, Record>,
    pub identities: BTreeMap<String, Record>,
    pub totals: Totals,
    pub registry_hash: String,
    pub clusters: Vec<Vec<String>>,
    pub singleton_pairs: Vec<String>,
    pub n_memes: usize,
}

fn vu(x: u128) -> Value {
    Value::from_u128(x)
}
fn strs(l: &[String]) -> Value {
    Value::Arr(l.iter().map(|s| Value::Str(s.clone())).collect())
}

impl Record {
    pub fn to_value(&self) -> Value {
        let toks = self
            .tokens
            .iter()
            .map(|(k, t)| {
                (
                    k.clone(),
                    Value::obj(vec![("balance", vu(t.balance)), ("raw", vu(t.raw)), ("base", vu(t.base)), ("final", vu(t.final_tdh))]),
                )
            })
            .collect();
        Value::obj(vec![
            ("balance", vu(self.balance)),
            ("raw", vu(self.raw)),
            ("base", vu(self.base)),
            ("boost_c", vu(self.boost_c)),
            ("final", vu(self.final_tdh)),
            ("rate_e4", Value::from_u256(self.rate_e4)),
            ("tokens", Value::Obj(toks)),
        ])
    }
}

impl TdhResult {
    /// The result as a JSON-like tree, with the member names of the reference implementation.
    pub fn to_value(&self) -> Value {
        let recs = |m: &BTreeMap<String, Record>| Value::Obj(m.iter().map(|(k, r)| (k.clone(), r.to_value())).collect());
        Value::obj(vec![
            ("B", Value::from_u128(self.b as u128)),
            ("T", Value::from_u128(self.t as u128)),
            ("H", vu(self.h)),
            ("G", vu(self.g)),
            ("edition", Value::Obj(self.edition.iter().map(|(k, v)| (k.to_string(), vu(*v))).collect())),
            ("unclustered", strs(&self.unclustered)),
            ("rates", Value::Obj(self.rates.iter().map(|(k, v)| (k.clone(), vu(*v))).collect())),
            ("wallets", recs(&self.wallets)),
            ("identities", recs(&self.identities)),
            (
                "totals",
                Value::obj(vec![
                    ("final", vu(self.totals.final_tdh)),
                    ("base", vu(self.totals.base)),
                    ("raw", vu(self.totals.raw)),
                    ("final_excluding_sinks", vu(self.totals.final_excluding_sinks)),
                ]),
            ),
            ("registry_hash", Value::Str(self.registry_hash.clone())),
            ("clusters", Value::Arr(self.clusters.iter().map(|c| strs(c)).collect())),
            ("singleton_pairs", strs(&self.singleton_pairs)),
            ("n_memes", vu(self.n_memes as u128)),
        ])
    }
}

// ---------------------------------------------------------------- computation

type Key = (Contract, U256);
/// A stack of acquisition runs [timestamp, count], oldest first.
type Runs = Vec<(u64, u128)>;
/// (balance, raw, base, live, rate)
type Tok = (u128, u128, u128, u128, u128);

fn pop_end(runs: &mut Runs, k: u128) -> Result<Runs, TdhError> {
    let mut out = Vec::new();
    let mut need = k;
    while need > 0 {
        let Some(last) = runs.last_mut() else { return inv("underflow after netting") };
        if last.1 <= need {
            need -= last.1;
            out.push(*last);
            runs.pop();
        } else {
            last.1 -= need;
            out.push((last.0, need));
            need = 0;
        }
    }
    out.reverse();
    Ok(out)
}

/// Parse and compute a cycle from the raw bytes of an input document.
pub fn compute_bytes(raw: &[u8]) -> Result<TdhResult, TdhError> {
    compute(&load_document(raw)?)
}

pub fn compute(doc: &Value) -> Result<TdhResult, TdhError> {
    let inp = read_document(doc)?;
    compute_input(&inp, &inp.raw)
}

/// The computation over a typed input, with the raw logs given separately (so a caller can hand in a prefix of one big
/// log vector for each cycle instead of copying it); `inp.raw` is not read.
pub fn compute_input(inp: &Input, raw: &[RawLog]) -> Result<TdhResult, TdhError> {
    let (b, t, reg) = (inp.b, inp.t, &inp.reg);
    let mut headers = inp.headers.clone();
    let bk = U256::from(b);
    if headers.get(&bk).copied().unwrap_or(t) != t {
        return inv("block B is stamped other than T");
    }
    headers.insert(bk, t);
    check_header_order(&headers)?;

    let sources: HashSet<&String> = [&reg.memes, &reg.gradients, &reg.nextgen, &reg.delegation].into_iter().collect();
    let mut occupants: Vec<(u64, u64, u64)> = Vec::new();
    let mut transfers: Vec<Transfer> = Vec::new();
    let mut events: Vec<Event> = Vec::new();

    let mut raw_positions: HashSet<(u64, u64)> = HashSet::new();
    for l in raw {
        if l.removed || !sources.contains(&l.address) || l.block_number > b {
            continue;
        }
        let key = (l.block_number, l.log_index);
        if !raw_positions.insert(key) {
            return inv("two logs share one (block, logIndex)");
        }
        let Some(&ts) = headers.get(&U256::from(l.block_number)) else {
            return inv("no header timestamp for the block of a raw log");
        };
        let dec = decode_raw_log(l, reg)?;
        occupants.push((l.block_number, l.log_index, l.transaction_index));
        match dec {
            Decoded::Transfers(v) => {
                for mut tr in v {
                    tr.timestamp = ts;
                    transfers.push(tr);
                }
            }
            Decoded::Delegation(mut e) => {
                e.timestamp = Some(ts);
                events.push(e);
            }
            Decoded::Ignored => {}
        }
    }
    let mut seen_t: HashSet<(u64, u64, u64, u64)> = HashSet::new();
    let u64max = U256::from(u64::MAX);
    for tr in &inp.transfers {
        if tr.block > b {
            continue;
        }
        if raw_positions.contains(&(tr.block, tr.log_index)) {
            return inv("a decoded transfer at a raw log's position");
        }
        if !seen_t.insert((tr.block, tr.tx_index, tr.log_index, tr.batch_pos)) {
            return inv("two transfers with one canonical key");
        }
        if tr.amount > u64max {
            return inv("a transfer amount of 2^64 or more in a block <= B");
        }
        if tr.timestamp > t {
            return inv("a transfer in a block <= B stamped after T");
        }
        occupants.push((tr.block, tr.log_index, tr.tx_index));
        transfers.push(tr.clone());
    }
    for e in &inp.events {
        if e.block > b {
            continue;
        }
        if raw_positions.contains(&(e.block, e.log_index)) {
            return inv("a decoded delegation event at a raw log's position");
        }
        if e.timestamp.is_some_and(|x| x > t) {
            return inv("a delegation event in a block <= B stamped after T");
        }
        events.push(e.clone());
    }
    let mut pos_t: HashMap<(u64, u64), Vec<&Transfer>> = HashMap::new();
    for tr in &transfers {
        pos_t.entry((tr.block, tr.log_index)).or_default().push(tr);
    }
    let mut pos_e: HashSet<(u64, u64)> = HashSet::new();
    for e in &events {
        let k = (e.block, e.log_index);
        if !pos_e.insert(k) {
            return inv("two delegation events at one position");
        }
        if !raw_positions.contains(&k) {
            occupants.push((k.0, k.1, e.tx_index));
        }
        if pos_t.contains_key(&k) {
            return inv("a transfer and a delegation event at one position");
        }
    }
    for l in pos_t.values() {
        let f = l[0];
        if l.iter().any(|x| (x.contract, &x.from, &x.to) != (f.contract, &f.from, &f.to)) {
            return inv("transfers at one log position differ in contract, from or to");
        }
    }
    // log order rule
    let mut byblock: BTreeMap<u64, BTreeMap<u64, Vec<u64>>> = BTreeMap::new();
    for (blk, li, ti) in &occupants {
        byblock.entry(*blk).or_default().entry(*li).or_default().push(*ti);
    }
    for d in byblock.values() {
        let mut prev_max: i128 = -1;
        for v in d.values() {
            let (mn, mx) = (*v.iter().min().unwrap() as i128, *v.iter().max().unwrap() as i128);
            if mn < prev_max {
                return inv("txIndex falls as logIndex rises within a block");
            }
            prev_max = prev_max.max(mx);
        }
    }
    // one timestamp and one txHash per transaction
    let mut tx_meta: HashMap<(u64, u64), (u64, &String)> = HashMap::new();
    for tr in &transfers {
        let m = *tx_meta.entry((tr.block, tr.tx_index)).or_insert((tr.timestamp, &tr.tx));
        if m != (tr.timestamp, &tr.tx) {
            return inv("transfers of one transaction differ in timestamp or txHash");
        }
    }
    transfers.sort_by_key(|x| (x.block, x.tx_index, x.log_index, x.batch_pos));

    let sinks: HashSet<&String> = reg.sinks.iter().collect();
    // underflow test (before netting)
    {
        let mut cnt: HashMap<Key, HashMap<&String, u128>> = HashMap::new();
        for tr in &transfers {
            if tr.from == tr.to || tr.amount.is_zero() {
                continue;
            }
            let c = cnt.entry((tr.contract, tr.token)).or_default();
            if !sinks.contains(&tr.from) {
                let e = c.entry(&tr.from).or_insert(0);
                if *e < tr.amt() {
                    return inv("underflow (S7.1)");
                }
                *e -= tr.amt();
            }
            *c.entry(&tr.to).or_insert(0) += tr.amt();
        }
    }

    // S5 eligibility, editions (pre-netting facts)
    let mut first_mint: HashMap<Key, u64> = HashMap::new();
    let mut minted: HashMap<Key, u128> = HashMap::new();
    for tr in &transfers {
        if tr.from == ZERO && tr.to != ZERO {
            let key = (tr.contract, tr.token);
            first_mint.entry(key).or_insert(tr.timestamp);
            *minted.entry(key).or_insert(0) += tr.amt();
        }
    }
    let min_age = reg.eligibility_min_age_s as i128;
    let eligible = |key: &Key| -> bool {
        match first_mint.get(key) {
            None => false,
            Some(fm) => key.0 == Contract::Nextgen || (*fm as i128) <= t as i128 - min_age,
        }
    };
    let mut elig_memes: Vec<U256> =
        first_mint.keys().filter(|k| k.0 == Contract::Memes && eligible(k)).map(|k| k.1).collect();
    elig_memes.sort();
    let n_memes = elig_memes.len();
    let mut ed: HashMap<U256, u128> = HashMap::new();
    let edition_of = |i: &U256, m: i128| -> u128 {
        let adj = if *i == reg.firstgm_id { reg.firstgm_edition_adjustment as i128 } else { 0 };
        let tm = inp.claim.get(i).copied().unwrap_or(0) as i128;
        let fl = if m + adj < reg.edition_floor_threshold as i128 && tm > 0 { tm.min(reg.edition_floor_cap as i128) } else { 0 };
        (m + adj).max(fl).max(0) as u128
    };
    for ((c, i), m) in &minted {
        if *c == Contract::Memes {
            ed.insert(*i, edition_of(i, *m as i128));
        }
    }
    for (c, i) in first_mint.keys() {
        if *c == Contract::Memes && !ed.contains_key(i) {
            ed.insert(*i, edition_of(i, 0));
        }
    }
    let h = elig_memes.iter().map(|i| ed[i]).max().unwrap_or(0);
    let g = first_mint.keys().filter(|k| k.0 == Contract::Gradients).map(|k| k.1).collect::<HashSet<_>>().len() as u128;
    let div = U256::from(reg.nextgen_collection_divisor);
    let mut nc: HashMap<U256, u128> = HashMap::new();
    for (c, i) in first_mint.keys() {
        if *c == Contract::Nextgen {
            *nc.entry(*i / div).or_insert(0) += 1;
        }
    }
    if h >= TWO53 || g >= TWO53 || nc.values().any(|v| *v >= TWO53) {
        return inv("H, G or Nc >= 2^53 (S8.7)");
    }
    let token_rate = |c: Contract, i: &U256| -> Option<u128> {
        match c {
            Contract::Memes => {
                let e = ed.get(i).copied().unwrap_or(0);
                if e > 0 { Some(rate(h, e, None)) } else { None }
            }
            Contract::Gradients => Some(rate(h, g, Some(reg.gradient_rate_minimum))),
            Contract::Nextgen => Some(rate(h, nc[&(*i / div)], None)),
        }
    };

    // seasons (S5.4)
    let nm = U256::from(n_memes);
    let starts: Vec<U256> = reg.season_starts.iter().copied().filter(|s| *s <= nm).collect();
    let mut boostable: Vec<(U256, U256)> = Vec::new();
    for (k, s) in starts.iter().enumerate() {
        let k = k + 1;
        let is_current = k == starts.len();
        let bonus = if k <= reg.last_boosted_season as usize { reg.season_bonus } else { 0 };
        if !is_current && bonus > 0 {
            boostable.push((*s, reg.season_starts[k] - U256::from(1u8)));
        }
    }

    // clusters (S6)
    let colls: HashSet<&String> = reg.consolidation_collections.iter().collect();
    let mut sorted_ev: Vec<&Event> = events.iter().collect();
    sorted_ev.sort_by_key(|e| (e.block, e.tx_index, e.log_index));
    let kept: Vec<&Event> = sorted_ev
        .iter()
        .copied()
        .filter(|e| {
            e.use_case == reg.consolidation_use_case
                && colls.contains(&e.collection_addr)
                && e.from != e.to
                && !sinks.contains(&e.from)
                && !sinks.contains(&e.to)
        })
        .collect();
    let rows = pair_rows(&kept);
    let (cl, singles, _) = match &inp.membership {
        Some(groups) => (
            groups.iter().map(|g| g.iter().filter(|w| !sinks.contains(w)).cloned().collect::<Vec<String>>()).filter(|g| g.len() > 1).map(|mut g| { g.sort(); g }).collect::<Vec<_>>(),
            vec![],
            vec![],
        ),
        None => clusters(&rows, reg, &[]),
    };
    let mut ident: HashMap<String, (String, usize)> = HashMap::new();
    for c in &cl {
        let mut s = c.clone();
        s.sort();
        let key = s.join("-");
        for w in c {
            ident.insert(w.clone(), (key.clone(), c.len()));
        }
    }
    for w in &singles {
        ident.insert(w.clone(), (w.clone(), 1));
    }
    let cluster_of = |w: &str| -> String { ident.get(w).map(|x| x.0.clone()).unwrap_or_else(|| w.to_string()) };

    // S7.1 netting + stacks
    let mut stacks: HashMap<Key, HashMap<String, Runs>> = HashMap::new();
    let mut by_tx: BTreeMap<(u64, u64), Vec<&Transfer>> = BTreeMap::new();
    for tr in &transfers {
        by_tx.entry((tr.block, tr.tx_index)).or_default().push(tr);
    }
    for grp in by_tx.values() {
        let mut tokens: Vec<(Key, Vec<&Transfer>)> = Vec::new();
        for tr in grp {
            if tr.amt() > 0 && tr.from != tr.to {
                let key = (tr.contract, tr.token);
                match tokens.iter_mut().find(|(k, _)| *k == key) {
                    Some((_, v)) => v.push(tr),
                    None => tokens.push((key, vec![tr])),
                }
            }
        }
        for (key, m) in &tokens {
            let mut net: BTreeMap<&String, i128> = BTreeMap::new();
            for tr in m {
                *net.entry(&tr.from).or_insert(0) -= tr.amt() as i128;
                *net.entry(&tr.to).or_insert(0) += tr.amt() as i128;
            }
            if net.values().any(|v| v.unsigned_abs() >= TWO64) {
                return inv("a net movement of 2^64 or more");
            }
            let mut src: Vec<(&String, u128)> = net.iter().filter(|(_, v)| **v < 0).map(|(w, v)| (*w, (-*v) as u128)).collect();
            let mut dst: Vec<(&String, u128)> = net.iter().filter(|(_, v)| **v > 0).map(|(w, v)| (*w, *v as u128)).collect();
            src.sort();
            dst.sort();
            let mut pairs: Vec<(String, String, u128)> = Vec::new();
            while !src.is_empty() && !dst.is_empty() {
                let k = src[0].1.min(dst[0].1);
                pairs.push((src[0].0.clone(), dst[0].0.clone(), k));
                src[0].1 -= k;
                dst[0].1 -= k;
                if src[0].1 == 0 {
                    src.remove(0);
                }
                if dst[0].1 == 0 {
                    dst.remove(0);
                }
            }
            let st = stacks.entry(*key).or_default();
            let (ts, txh) = (m[0].timestamp, &m[0].tx);
            for (fr, to, k) in pairs {
                let mut moved: Option<Runs> = None;
                if !sinks.contains(&fr) {
                    moved = Some(pop_end(st.entry(fr.clone()).or_default(), k)?);
                }
                if sinks.contains(&to) {
                    if !(to == ZERO && *txh == reg.firstgm_burn_tx) {
                        st.entry(to).or_default().push((ts, k));
                    }
                } else if moved.is_some() && cluster_of(&fr) == cluster_of(&to) {
                    st.entry(to).or_default().extend(moved.unwrap());
                } else {
                    st.entry(to).or_default().push((ts, k));
                }
            }
        }
    }

    // S7.2 per wallet per token
    let day_s = reg.day_s as i128;
    let mut wrec: HashMap<String, HashMap<Key, Tok>> = HashMap::new();
    for (key, st) in &stacks {
        if !eligible(key) {
            continue;
        }
        let (c, i) = key;
        for (w, s_) in st {
            let n: u128 = s_.iter().map(|r| r.1).sum();
            if n == 0 {
                continue;
            }
            if *c == Contract::Memes && ed.get(i).copied().unwrap_or(0) == 0 {
                return inv("a holder of a Meme with E = 0 (S5.2)");
            }
            let r = token_rate(*c, i).unwrap();
            let mut raw: u128 = 0;
            let mut live: u128 = 0;
            for (a, m) in s_ {
                let days = (t as i128 - *a as i128).div_euclid(day_s);
                if days > 0 {
                    raw = raw.saturating_add((days as u128).saturating_mul(*m));
                    live += m;
                }
            }
            if n >= TWO64 || raw >= TWO64 {
                return inv("a balance or raw of 2^64 or more (S8.7)");
            }
            wrec.entry(w.clone()).or_default().insert(*key, (n, raw, base_tdh(r, raw), live, r));
        }
    }

    let record = |tokmap: &HashMap<Key, Tok>| -> Result<Record, TdhError> {
        let mut bal: BTreeMap<U256, u128> = BTreeMap::new();
        let mut gcount = 0u64;
        for ((c, i), v) in tokmap {
            if v.0 > 0 {
                if *c == Contract::Memes {
                    bal.insert(*i, v.0);
                } else if *c == Contract::Gradients {
                    gcount += 1;
                }
            }
        }
        let beta = beta_cents(&bal, gcount, &elig_memes, &boostable, reg);
        let mut fin = 0u128;
        let mut toks = BTreeMap::new();
        let (mut tb, mut tr, mut tbase, mut sum_live_rate) = (0u128, 0u128, 0u128, U256::ZERO);
        for ((c, i), (b_, r_, ba, live, rt)) in tokmap {
            if ba.saturating_mul(beta) >= TWO53 {
                return inv("base * beta >= 2^53 (S8.7)");
            }
            let f = final_tdh(*ba, beta);
            fin += f;
            toks.insert(format!("{}#{}", c.name(), i), TokenRec { balance: *b_, raw: *r_, base: *ba, final_tdh: f });
            tb += b_;
            tr += r_;
            tbase += ba;
            sum_live_rate += U256::from(*live) * U256::from(*rt);
        }
        if tb >= TWO64 || tr >= TWO64 {
            return inv("a record total of 2^64 or more (S8.7)");
        }
        Ok(Record { balance: tb, raw: tr, base: tbase, boost_c: beta, final_tdh: fin, rate_e4: sum_live_rate * U256::from(beta), tokens: toks })
    };

    let mut wallets: BTreeMap<String, Record> = BTreeMap::new();
    for (w, toks) in &wrec {
        wallets.insert(w.clone(), record(toks)?);
    }
    for (w, (_, n)) in &ident {
        if *n > 1 && !wallets.contains_key(w) {
            wallets.insert(w.clone(), record(&HashMap::new())?);
        }
    }
    let mut groups: BTreeMap<String, Vec<&String>> = BTreeMap::new();
    for w in wallets.keys() {
        groups.entry(cluster_of(w)).or_default().push(w);
    }
    let mut identities: BTreeMap<String, Record> = BTreeMap::new();
    for (key, ws) in &groups {
        let mut tm: HashMap<Key, Tok> = HashMap::new();
        for w in ws {
            if let Some(toks) = wrec.get(*w) {
                for (tk, v) in toks {
                    let o = tm.get(tk).copied().unwrap_or((0, 0, 0, 0, v.4));
                    tm.insert(*tk, (o.0 + v.0, o.1 + v.1, o.2 + v.2, o.3 + v.3, v.4));
                }
            }
        }
        if tm.values().any(|v| v.0 >= TWO64 || v.1 >= TWO64) {
            return inv("identity balance or raw of 2^64 or more");
        }
        identities.insert(key.clone(), record(&tm)?);
    }
    let tot_final: u128 = identities.values().map(|v| v.final_tdh).sum();
    if tot_final >= TWO53 {
        return inv("total_final >= 2^53");
    }
    let totals = Totals {
        final_tdh: tot_final,
        base: identities.values().map(|v| v.base).sum(),
        raw: identities.values().map(|v| v.raw).sum(),
        final_excluding_sinks: identities.iter().filter(|(k, _)| !sinks.contains(k)).map(|(_, v)| v.final_tdh).sum(),
    };
    let mut rates: BTreeMap<String, u128> = BTreeMap::new();
    for key in stacks.keys() {
        if eligible(key) && !(key.0 == Contract::Memes && ed.get(&key.1).copied().unwrap_or(0) == 0) {
            rates.insert(format!("{}#{}", key.0.name(), key.1), token_rate(key.0, &key.1).unwrap());
        }
    }
    for i in &elig_memes {
        if ed[i] > 0 {
            rates.insert(format!("memes#{i}"), token_rate(Contract::Memes, i).unwrap());
        }
    }
    let all_ev: HashSet<&String> = events.iter().flat_map(|e| [&e.from, &e.to]).collect();
    let in_p: HashSet<&String> = rows.values().filter(|r| r.confirmed).flat_map(|r| [&r.w1, &r.w2]).collect();
    let mut unclustered: Vec<String> = all_ev.difference(&in_p).map(|s| (*s).clone()).collect();
    unclustered.sort();
    Ok(TdhResult {
        b,
        t,
        h,
        g,
        edition: elig_memes.iter().map(|i| (*i, ed[i])).collect(),
        unclustered,
        rates,
        wallets,
        identities,
        totals,
        registry_hash: format!("0x{}", hex::encode(registry_hash(reg))),
        clusters: cl,
        singleton_pairs: singles,
        n_memes,
    })
}
