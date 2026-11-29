//! Native Rust ports of the six spec Python tools that the `replay.cmd` conformance vectors run. A vector of kind `replay.cmd`
//! names a tool (`python3 -I tools/<tool>.py [arg]`) and requires its exit code, substrings that must appear on stdout and
//! substrings that must not. [`run`] maps the tool name to the Rust port, which recomputes the same thing from the archived public
//! data under `testdata/` and prints the lines the vector greps for; the runner then applies the vector's own checks to that text.
//! Nothing here starts a process.
//!
//! | tool | port | data |
//! |---|---|---|
//! | `state_root_37846.py` | [`state_root_37846`] (`state::verify_dir`) | `testdata/state-full` |
//! | `binding_scan.py` | [`binding_scan`] (`scan::bs_call`, `scan::scan_n`) | `testdata/state-full` |
//! | `section4_apply_check.py` | [`section4_apply_check`] | `testdata/archive/bodies-all` |
//! | `state_root_verify.py anchor-mix` | [`anchor_mix`] | `testdata/archive/bodies-all`, `randao-mixes-all.txt` |
//! | `proposer_replay.py` | [`proposer_replay`] (genesis roster replay and the proposer draw of every block) | archive, genesis, snapshot |
//! | `settlement_check.py` | [`settlement_check`] (`settle::check`) | `testdata/state-full` |
use crate::body::parse_body;
use crate::consensus::{committees, proposer};
use crate::hash::*;
use crate::header::{key_id, randao_next_mix};
use crate::{scan, settle, state, votes};
use anyhow::{anyhow, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

/// Exit code and standard output of a ported tool.
pub struct Out {
    pub rc: i32,
    pub stdout: String,
}

/// Run the port of the tool named by `cmd` (`["python3", "-I", "tools/<tool>.py", args...]`). `Ok(None)`: no port for that tool.
/// `testdata` is the directory holding `state-full/`, `archive/`, `genesis/` and `consensus/`.
pub fn run(cmd: &[String], testdata: &Path) -> Result<Option<Out>> {
    let Some(i) = cmd.iter().position(|a| a.ends_with(".py")) else { return Ok(None) };
    let script = Path::new(&cmd[i]).file_name().and_then(|s| s.to_str()).unwrap_or("");
    let args = &cmd[i + 1..];
    Ok(Some(match script {
        "state_root_37846.py" => state_root_37846(&testdata.join("state-full"))?,
        "binding_scan.py" => binding_scan(&testdata.join("state-full"))?,
        "section4_apply_check.py" => section4_apply_check(&testdata.join("archive").join("bodies-all"))?,
        "state_root_verify.py" if args.first().map(String::as_str) == Some("anchor-mix") => anchor_mix(&testdata.join("archive"))?,
        "proposer_replay.py" => proposer_replay(testdata)?,
        "roster_replay.py" => roster_replay(testdata)?,
        "settlement_check.py" => settlement_check(&testdata.join("state-full"))?,
        _ => return Ok(None),
    }))
}

// ------------------------------------------------------------------------------------------------ small helpers
struct Text(String);
impl Text {
    fn line(&mut self, s: impl AsRef<str>) {
        self.0.push_str(s.as_ref());
        self.0.push('\n');
    }
}

fn gz_lines(path: &Path) -> Result<impl Iterator<Item = std::io::Result<String>>> {
    let f = std::fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
    Ok(BufReader::new(flate2::read::GzDecoder::new(f)).lines())
}

/// Ordered counter that prints like a Python `Counter`/`dict` (keys in first-touch order, `+= 0` inserts the key).
#[derive(Default, Clone)]
struct Counter(Vec<(String, u64)>);
impl Counter {
    fn add(&mut self, k: &str, n: u64) {
        match self.0.iter_mut().find(|e| e.0 == k) {
            Some(e) => e.1 += n,
            None => self.0.push((k.to_string(), n)),
        }
    }
    fn get(&self, k: &str) -> u64 {
        self.0.iter().find(|e| e.0 == k).map_or(0, |e| e.1)
    }
    fn dict(&self) -> String {
        format!("{{{}}}", self.0.iter().map(|(k, v)| format!("'{k}': {v}")).collect::<Vec<_>>().join(", "))
    }
}

// ------------------------------------------------------------------------------------------------ the block archive
/// One stored block of `bodies-all/bodies-*.txt.gz` (JSON lines `{height, root, header, body}`; forks included).
struct Stored {
    height: u64,
    slot: u64,
    root: B32,
    parent: B32,
    kid: B32,
    reveal: [u8; 96],
    body: Option<Vec<u8>>,
}

#[derive(Deserialize)]
struct StoredLine {
    height: u64,
    root: String,
    header: String,
    #[serde(default)]
    body: Option<String>,
}

/// Every stored block, file by file in name order (as Python's `sorted(glob(...))`), line by line. The header fields are cut
/// at the wire offsets the spec tools use (slot 36..44, parent 52..84, proposer key 84..116, RANDAO reveal 116..212).
fn for_each_stored(dir: &Path, mut f: impl FnMut(Stored) -> Result<()>) -> Result<()> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))?.filter_map(|e| e.ok()).map(|e| e.path()).filter(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with("bodies-") && n.ends_with(".txt.gz"))).collect();
    ensure!(!files.is_empty(), "no bodies-*.txt.gz in {}", dir.display());
    files.sort();
    for p in files {
        for l in gz_lines(&p)? {
            let l = l?;
            if l.trim().is_empty() {
                continue;
            }
            let j: StoredLine = serde_json::from_str(&l).with_context(|| format!("{}: bad line", p.display()))?;
            let h = unhex(&j.header)?;
            ensure!(h.len() >= 212, "short header at height {}", j.height);
            let body = match j.body.as_deref() {
                Some(b) if !b.is_empty() => Some(unhex(b)?),
                _ => None,
            };
            f(Stored {
                height: j.height,
                slot: be(&h[36..44]) as u64,
                root: unhex32(&j.root)?,
                parent: h[52..84].try_into()?,
                kid: h[84..116].try_into()?,
                reveal: h[116..212].try_into()?,
                body,
            })?;
        }
    }
    Ok(())
}

/// Canonical chain = ancestors of the tip (highest height, then slot; the first such row in file order) by parent links, oldest first.
fn canonical(rows: &[Stored]) -> Vec<usize> {
    let by: HashMap<B32, usize> = rows.iter().enumerate().rev().map(|(i, r)| (r.root, i)).collect(); // first row of a root wins
    let mut tip = 0;
    for (i, r) in rows.iter().enumerate() {
        if (r.height, r.slot) > (rows[tip].height, rows[tip].slot) {
            tip = i;
        }
    }
    let mut chain = vec![];
    let mut cur = Some(tip);
    while let Some(i) = cur {
        chain.push(i);
        cur = by.get(&rows[i].parent).copied();
    }
    chain.reverse();
    chain
}

// ------------------------------------------------------------------------------------------------ state_root_37846.py
/// `state_root_37846.py`: the state_root of height 37846 recomputed from the state-full export equals header field f8.
pub fn state_root_37846(sf: &Path) -> Result<Out> {
    let r = state::verify_dir(sf)?;
    let mut o = Text(String::new());
    o.line(format!("height {} slot {}: tree1 {} leaves, tree2 {} leaves", r.height, r.slot, r.tree1_leaves, r.tree2_leaves));
    o.line(format!("computed 0x{}", hex::encode(r.computed)));
    o.line(format!("header f8 0x{}", hex::encode(r.header)));
    o.line(if r.ok { "MATCH" } else { "NO MATCH" });
    Ok(Out { rc: if r.ok { 0 } else { 1 }, stdout: o.0 })
}

// ------------------------------------------------------------------------------------------------ binding_scan.py
/// `binding_scan.py main()`: 0c13 slot byte, 0c13 record size, the 010d record replayed block by block with `scan::bs_call`, and the
/// 0c16 roster scan pace with `scan::scan_n`.
pub fn binding_scan(sf: &Path) -> Result<Out> {
    let mut o = Text(String::new());
    let mut fails = 0;
    let mut ok = |o: &mut Text, name: &str, cond: bool, info: String| {
        fails += !cond as u32;
        o.line(format!("  {:<4} {} {}", if cond { "PASS" } else { "FAIL" }, name, info));
    };
    // (1) 0c13 trailing byte == slot of the key in the account's list: 0c14[a32 || slot] = key id
    let live = state::load_records(&std::fs::read_to_string(sf.join("state-live.txt"))?)?;
    let sub = |pre: [u8; 2]| -> BTreeMap<Vec<u8>, Vec<u8>> { live.iter().filter(|(k, _)| k[..2] == pre).map(|(k, v)| (k[2..].to_vec(), v.clone())).collect() };
    let (r13, r14) = (sub([0x0c, 0x13]), sub([0x0c, 0x14]));
    let good = r13.iter().filter(|(kid, v)| {
        let mut key = v[4..36].to_vec();
        key.push(*v.last().unwrap());
        r14.get(&key).map(|x| x[4..36].to_vec()).unwrap_or_else(|| vec![0; 32]) == **kid
    }).count();
    ok(&mut o, "0c13 last byte == slot index of 0c14[account || slot] -> key id", good == r13.len(), format!("{}/{}", good, r13.len()));
    let mut slots: BTreeMap<u8, u64> = BTreeMap::new();
    for v in r13.values() {
        *slots.entry(*v.last().unwrap()).or_default() += 1;
    }
    ok(&mut o, "0c13 record 92 bytes: acct32 pk48 u16 bps u8 state u32 day u8 slot", r13.values().all(|v| v.len() == 92), format!("slot values {slots:?}"));
    // (2) 010d puts 37874..37882 and 0c16 puts 37874..37889 from the log
    let mut puts: HashMap<&str, BTreeMap<u64, Vec<u8>>> = HashMap::new();
    for l in gz_lines(&sf.join("state-log-commits.jsonl.gz"))? {
        let d: serde_json::Value = serde_json::from_str(&l?)?;
        for op in d["ops"].as_array().into_iter().flatten() {
            let fam = match op[0].as_str() {
                Some("010d") => "010d",
                Some("0c16") => "0c16",
                Some("0001") => "0001",
                _ => continue,
            };
            if op[1] == "put" {
                puts.entry(fam).or_default().insert(d["seq"].as_u64().unwrap_or(0), hex::decode(op[2].as_str().unwrap_or(""))?);
            }
        }
    }
    let get = |fam: &str, h: u64| -> Result<&Vec<u8>> { puts.get(fam).and_then(|m| m.get(&h)).ok_or_else(|| anyhow!("no {fam} put at {h}")) };
    let applied = u32::from_be_bytes(get("0001", 37873)?[4..8].try_into()?);
    let first = scan::BindingScan::decode(get("010d", 37874)?).ok_or_else(|| anyhow!("010d record at 37874 does not decode"))?;
    let lists_day = first.day;
    let lists_pairs = first.pairs;
    let lists_of = |d: u32| -> [([u8; 32], u32); 4] { assert_eq!(d, lists_day); lists_pairs };
    let idle = |done: u32| scan::BindingScan { day: 0, phase: 0, step: 0, done, pairs: [([0; 32], 0); 4] };
    let mut s = idle(applied - 1);
    // in 37874..37886 the settlement walk spends the whole system budget (settlement_check.py), so the budget is 0
    let mut allok = true;
    for h in 37874..37883u64 {
        s = scan::bs_call(s, applied, 0, lists_of, |_, _| 1, 1).0;
        allok &= s.encode() == *get("010d", h)?;
    }
    ok(
        &mut o,
        "010d record replayed block by block 37874..37882 (start, phase 1 steps 1-4, phase 2 steps 1-4, end_pass), budget 0 = one item per block",
        allok,
        format!("bound c1 = {} (second pair count), day {} % 7 = {} so no phase 3", first.pairs[1].1, first.day, first.day % 7),
    );
    // with the full budget the same pass finishes in few calls: 22,200 per item floor
    let (s2, spent2, items2) = scan::bs_call(idle(applied - 1), applied, scan::SYSTEM_BUDGET, lists_of, |_, _| 1, 1);
    ok(&mut o, "model: with an empty budget used up elsewhere vs a full budget (info)", items2 == 8 && s2.day == 0 && s2.done == applied, format!("8 items, {} work, done={}", spent2, s2.done));
    // (3) roster scan pace: 0c16 = 0c160001 passDay remaining doneDay count oldest
    let f = |v: &[u8]| -> Vec<u32> { (0..5).map(|i| u32::from_be_bytes(v[4 + 4 * i..8 + 4 * i].try_into().unwrap())).collect() };
    let count = f(get("0c16", 37882)?)[3] as u64;
    let mut rem = count;
    let mut got = vec![];
    // budget left for the scan: 0 while the walk is on (37882..37885), 2,000,000 - 1,653,900 = 346,100 at 37886 (walk work before its last
    // step), 2,000,000 from 37887 (no walk)
    let budgets: [(u64, u64); 8] = [(37882, 0), (37883, 0), (37884, 0), (37885, 0), (37886, scan::SYSTEM_BUDGET - 1_653_900), (37887, scan::SYSTEM_BUDGET), (37888, scan::SYSTEM_BUDGET), (37889, scan::SYSTEM_BUDGET)];
    for (_, b) in budgets {
        let n = scan::scan_n(rem, b, 1);
        got.push(n);
        rem -= n;
    }
    let mut prev = count;
    let mut real = vec![];
    for (h, _) in budgets {
        let r = f(get("0c16", h)?);
        let after = if r[0] != 0 { r[1] as u64 } else { 0 };
        real.push(prev - after);
        prev = after;
    }
    let want = vec![1u64, 1, 1, 1, 17, 100, 100, 74];
    ok(&mut o, "roster scan pace 37882..37889 = 1,1,1,1,17,100,100,74 from budget and 20,000 per account", got == real && real == want, format!("model {got:?} real {real:?}"));
    ok(&mut o, "single-wallet account costs 20,000; 2,000,000 / 20,000 = 100 per free block", scan::SCAN_P60 + scan::SCAN_P68 == 20000 && scan::SYSTEM_BUDGET / 20000 == 100, String::new());
    o.line(format!("binding_scan: {}", if fails > 0 { "FAIL" } else { "ALL PASS" }));
    Ok(Out { rc: (fails > 0) as i32, stdout: o.0 })
}

// ------------------------------------------------------------------------------------------------ section4_apply_check.py
/// `section4_apply_check.py`: no archived block has section 4 (auth items) together with a kind-1 TdhDailyApply item (check_body 0x15).
pub fn section4_apply_check(bodies: &Path) -> Result<Out> {
    let mut c = Counter::default();
    let mut both: Vec<(u64, u64, u64)> = vec![];
    for_each_stored(bodies, |r| {
        let Some(b) = r.body else { return Ok(()) };
        let body = parse_body(&b).with_context(|| format!("body at height {}", r.height))?;
        let sec2: Vec<&Vec<u8>> = body.sections.iter().rev().find(|s| s.0 == 2).map(|s| s.1.iter().collect()).unwrap_or_default();
        let has4 = body.sections.iter().any(|s| s.0 == 4);
        let k1 = sec2.iter().filter(|it| it.starts_with(&[0, 1])).count() as u64;
        let k2 = sec2.iter().filter(|it| it.starts_with(&[0, 2])).count() as u64;
        c.add("blocks", 1);
        c.add("kind1 blocks", (k1 > 0) as u64);
        c.add("kind2 blocks", (k2 > 0) as u64);
        c.add("section4 blocks", has4 as u64);
        if has4 && (k1 > 0 || k2 > 0) {
            both.push((r.height, k1, k2));
        }
        if has4 && k1 > 0 {
            c.add("VIOLATIONS (section 4 with kind 1)", 1);
        }
        Ok(())
    })?;
    let mut o = Text(String::new());
    for (k, v) in &c.0 {
        o.line(format!("{k:<40} {v}"));
    }
    o.line(format!("section 4 with system items: {}", both.iter().map(|(h, a, b)| format!("{h}(kind1={a},kind2={b})")).collect::<Vec<_>>().join(", ")));
    let viol = c.get("VIOLATIONS (section 4 with kind 1)");
    o.line(if viol == 0 { "PASS" } else { "FAIL" });
    Ok(Out { rc: (viol != 0) as i32, stdout: o.0 })
}

// ------------------------------------------------------------------------------------------------ state_root_verify.py anchor-mix
/// genesis.hashes genesisFilesRoot
const GFR: &str = "49a82c6f01d96042935a9ee94cedbc2933dfb3fa68b6111b5f8a66e556af004d";

/// `state_root_verify.py anchor-mix`: the genesis RANDAO anchor folded over every canonical reveal up to the first stored epoch equals the stored mix.
/// The canonical chain is read from the headers inside `bodies-all` (the same 39,347 blocks as `headers-all-parents.txt`).
pub fn anchor_mix(archive: &Path) -> Result<Out> {
    let mut rows = vec![];
    for_each_stored(&archive.join("bodies-all"), |mut r| {
        r.body = None;
        rows.push(r);
        Ok(())
    })?;
    let chain = canonical(&rows);
    let mut mixes: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    for l in std::fs::read_to_string(archive.join("randao-mixes-all.txt"))?.lines().filter(|l| !l.starts_with('#') && !l.trim().is_empty()) {
        let p: Vec<&str> = l.split_whitespace().collect();
        if p[0] == "0c10" {
            continue;
        }
        mixes.insert(hex::decode(p[1])?, hex::decode(p[2])?);
    }
    let e0 = mixes.keys().map(|k| be(&k[2..]) as u64).min().ok_or_else(|| anyhow!("no 0c11 mixes"))?;
    let mut key = vec![0x0c, 0x11];
    key.extend(e0.to_be_bytes());
    let target = &mixes[&key][4..];
    let mut m = crate::consensus::randao::anchor_mix(&NETWORK_ID, &unhex32(GFR)?);
    for &i in &chain {
        let r = &rows[i];
        if r.slot / 8 > e0 {
            break;
        }
        if r.reveal != [0u8; 96] {
            m = randao_next_mix(&m, &r.reveal);
        }
    }
    let mut o = Text(String::new());
    o.line(format!("anchor_mix(NETWORK_ID, genesisFilesRoot) folded over all canonical reveals up to epoch {e0}"));
    o.line(format!("computed {}", hex::encode(m)));
    o.line(format!("stored   {}", hex::encode(target)));
    let ok = m[..] == *target;
    o.line(if ok { "MATCH" } else { "NO MATCH" });
    Ok(Out { rc: if ok { 0 } else { 1 }, stdout: o.0 })
}

// ------------------------------------------------------------------------------------------------ settlement_check.py
/// `settlement_check.py` on the 13 settlement blocks 37874..37886: the checks of `settle::check` (per-key amounts, 0916/0920/0901/0902/0910
/// writes, the step-model walk stop against the 0910 cursor) and the bound check on the work limit L over the 13 stops.
pub fn settlement_check(sf: &Path) -> Result<Out> {
    let r = settle::check(sf)?;
    let mut o = Text(String::new());
    o.line("settlement_check: blocks 37874..37886");
    let mut bad = false;
    // checks and `info:` counters are printed together in name order, as the Python tool does
    let mut rows: BTreeMap<&str, String> = BTreeMap::new();
    for (n, c) in &r.checks {
        rows.insert(n, format!("  {:<60} {:>4} / {:>4}", n, c.ok, c.total));
    }
    for (n, c) in &r.info {
        rows.insert(n, format!("  {n}: {c}"));
    }
    for l in rows.values() {
        o.line(l);
    }
    for (n, c) in &r.checks {
        if c.ok != c.total {
            bad = true;
            o.line(format!("  MISMATCH {n} [{} of {}]", c.total - c.ok, c.total));
        }
    }
    if !r.bounds.is_empty() {
        let lo = r.bounds.iter().filter_map(|b| b.1).max().map(|x| x as i64 + 1).ok_or_else(|| anyhow!("no lower bound on the work limit"))?;
        let hi = r.bounds.iter().filter_map(|b| b.2).min().ok_or_else(|| anyhow!("no upper bound on the work limit"))? as i64;
        o.line(format!("  info: charge model, L must satisfy  max(work before stop step)+1 = {lo}  <=  L  <=  min(work after stop step) = {hi}  ({})", if lo <= hi { "consistent".to_string() } else { format!("inconsistent by {}", lo - hi) }));
        o.line(format!("        per block (before, after): {}", r.bounds.iter().map(|(t, b, a)| format!("{t}:{}/{}", b.map_or("None".into(), |x| x.to_string()), a.map_or("None".into(), |x| x.to_string()))).collect::<Vec<_>>().join(", ")));
    }
    Ok(Out { rc: bad as i32, stdout: o.0 })
}

// ------------------------------------------------------------------------------------------------ proposer_replay.py
const GM: i64 = 1_794_571_200_000;
const DAY: i64 = 86_400_000;
const FIX: i64 = 79_200_000;
const LEASE: i64 = 7 * DAY;
const ACTIVE: i64 = DAY;
const WMIN: i64 = 1618;
const MASK64: u128 = (1u128 << 64) - 1;

fn dayof(slot: u64) -> u32 {
    ((GM + 30000 * slot as i64) / DAY) as u32
}
/// Rule in force at `slot`, from the fork schedule (`data/fork-schedule.json`, docs/FORK-SCHEDULE.md). A slot past the end of the
/// schedule is a loud failure, never "the last rule".
fn rule_of(slot: u64) -> u32 {
    match crate::fork_schedule::ForkSchedule::active().rule_at_slot(slot) {
        Ok(e) => e.version,
        Err(e) => panic!("{e}"),
    }
}
fn day_first_slot(d: u32) -> u64 {
    crate::fork_schedule::ForkSchedule::active().day_first_slot(d as u64)
}

type Acct = [u8; 20];

/// `roster_replay.Tdh`: account weight of the applied TDH day.
///
/// Every weight of days 20764..20784 is read from one table, `tdh-account-weights-20764-20784.json` (`{day: {account address: identity_final}}`):
/// 20764..20779 from the derived cycle tables, 20780..20784 recomputed from raw Ethereum logs by the spec's `tdh_e2e.py fetch` +
/// `tools/tdh_derive_days.py` (cycle root, `total_tdh` and `history_count` equal on chain). Nothing is forced from a stored `0c17` W, nothing is read
/// from a cycle list (`accounts[].tdh`) or from the state snapshot's `0c12` weight: those are oracle-side values. A day with no table (20785: its cycle
/// record is not in the archive) is empty, so only accounts that join after the last applied day see weight 0 there.
pub(crate) struct Tdh {
    compact: HashMap<u32, HashMap<String, u64>>,
    empty: HashMap<String, u64>,
    /// The batch tools treat day 20785 (no table in the archive) as an empty table; a live feed has the real table and never does.
    legacy_empty_20785: bool,
}

/// The TDH table of an applied day is not available (yet): a roster cannot be built from it.
#[derive(Debug)]
pub struct MissingTdh(pub u32);
impl std::fmt::Display for MissingTdh {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "no TDH table for day {}", self.0)
    }
}
impl std::error::Error for MissingTdh {}

impl Tdh {
    /// Tables of the live roster feed (`{day: {"0x<account>": identity_final}}`); a missing day is a [`MissingTdh`] error, never an empty table.
    pub(crate) fn from_tables(compact: HashMap<u32, HashMap<String, u64>>) -> Tdh {
        Tdh { compact, empty: HashMap::new(), legacy_empty_20785: false }
    }
    fn new(archive: &Path) -> Result<Tdh> {
        // Raw Ethereum logs in the archive: the weights of 20764..20784 are derived from them (src/tdh_derive.rs, equal to the on-chain cycle
        // records); the committed table is then only a cross-check (T4). Day 20785 stays empty here as before.
        if archive.join(crate::tdh_derive::LOGS_MAIN).exists() {
            let d = crate::tdh_derive::derived_cached(archive)?;
            let mut compact = HashMap::new();
            for day in 20764..=20784u32 {
                let x = d.day(day as u64).ok_or_else(|| anyhow!("no derived TDH for day {day}"))?;
                ensure!(x.ok(), "derived TDH of day {day} differs from the cycle record: {:?}", x.mismatches());
                compact.insert(day, d.account_weights(day as u64).unwrap());
            }
            let mut t = Tdh { compact, empty: HashMap::new(), legacy_empty_20785: true };
            t.add_day_tables(archive)?;
            return Ok(t);
        }
        let wfile = archive.join("tdh-account-weights-20764-20784.json");
        ensure!(
            wfile.exists(),
            "tdh-account-weights-20764-20784.json not found in {} (the 20764-20779 table has no weights for the applied days 20780..20784; those are recomputed from Ethereum logs)",
            archive.display()
        );
        let j: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(wfile)?)?;
        let mut compact = HashMap::new();
        for (d, m) in j.as_object().ok_or_else(|| anyhow!("compact weights not an object"))? {
            let mut mm = HashMap::new();
            for (a, w) in m.as_object().ok_or_else(|| anyhow!("bad day map"))? {
                mm.insert(a.clone(), w.as_u64().ok_or_else(|| anyhow!("weight is not an integer"))?);
            }
            compact.insert(d.parse()?, mm);
        }
        for d in 20764..=20784u32 {
            ensure!(compact.contains_key(&d), "no TDH table for day {d}");
        }
        let mut t = Tdh { compact, empty: HashMap::new(), legacy_empty_20785: true };
        t.add_day_tables(archive)?;
        Ok(t)
    }
    /// Days from 20785 on: the per-day `tdh-account-weights[-all]-<day>.json` tables of the data folder (or of `testdata/consensus`), read by the
    /// same loader the executor uses ([`crate::predict_sys::TdhTables::load`]; spec PR #92, the roster side is spec PR #96). The served cycle record of
    /// day 20785 omits account 83ee0458 (weight 29,073), so the roster of day 20786 built from it has 318 keys instead of 319; these tables are
    /// derived from Ethereum logs and replace the empty 20785 table. Days before 20785 keep their own source above; a day with no table stays missing.
    fn add_day_tables(&mut self, archive: &Path) -> Result<()> {
        let t = crate::predict_sys::TdhTables::load(&[archive.to_path_buf(), Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/consensus")])?;
        for d in t.days().into_iter().filter(|d| *d >= 20785) {
            let w = t.day_table(d).expect("listed day");
            self.compact.insert(d, w.by_addr.iter().map(|(a, w)| (format!("0x{}", hex::encode(a)), *w)).collect());
        }
        Ok(())
    }
    fn day(&self, d: u32) -> Result<&HashMap<String, u64>> {
        if let Some(m) = self.compact.get(&d) {
            Ok(m)
        } else if d == 20785 && self.legacy_empty_20785 {
            Ok(&self.empty)
        } else {
            Err(anyhow::Error::new(MissingTdh(d)))
        }
    }
    fn weight(&self, acct: &Acct, d: u32) -> Result<u64> {
        Ok(self.day(d)?.get(&format!("0x{}", hex::encode(acct))).copied().unwrap_or(0))
    }
}

struct AcctRec {
    /// Weight when `wday` is None (the genesis file); otherwise the account's weight is its entry in the TDH table of day `wday`, looked up
    /// when a roster is built (so a roster can wait for a table that is not available yet; the batch replay has them all).
    w: u64,
    wday: Option<u32>,
    tf: i64,
    tl: i64,
    keys: Vec<B32>,
}
struct KeyRec {
    acct: Acct,
    bps: u32,
    state: u8,
}
#[derive(Clone)]
struct Entry {
    kid: B32,
    acct: Acct,
    w: u64,
    /// Account not in the previous day's roster (`roster_replay.py` `first`); never set on the genesis days.
    first: bool,
    /// The account voted within the last day and is not `first`.
    active: bool,
}

/// cap::apportion: floor(w*s/sum) plus one unit to the largest remainders (ties to the smaller key id).
fn split(w: u64, shares: &[u32], kids: &[B32]) -> Vec<u64> {
    let tot: u128 = shares.iter().map(|s| *s as u128).sum();
    let w = w as u128;
    let mut base: Vec<u128> = shares.iter().map(|s| w * *s as u128 / tot).collect();
    let rem = (w - base.iter().sum::<u128>()) as usize;
    let mut order: Vec<usize> = (0..shares.len()).collect();
    order.sort_by_key(|&i| (std::cmp::Reverse(w * shares[i] as u128 % tot), kids[i]));
    for &i in order.iter().take(rem) {
        base[i] += 1;
    }
    base.into_iter().map(|x| x as u64).collect()
}

/// Layout of the embedded genesis roster file (RosterFile 0x4116 v2): per account address, weight and (pubkey, share) keys.
fn parse_genesis_roster(d: &[u8]) -> Result<Vec<(Acct, u64, Vec<([u8; 48], u32)>)>> {
    ensure!(d.len() > 12 && d[..4] == [0x41, 0x16, 0x00, 0x02], "not a genesis roster file");
    let n = be(&d[8..12]) as usize;
    let mut p = 12;
    let mut out = vec![];
    for _ in 0..n {
        let account: Acct = d[p..p + 20].try_into()?;
        let nk = be(&d[p + 128..p + 136]) as usize;
        let mut p2 = p + 136;
        let mut keys = vec![];
        for _ in 0..nk {
            keys.push((d[p2..p2 + 48].try_into()?, be(&d[p2 + 48..p2 + 50]) as u32));
            p2 += 146;
        }
        let weight = be(&d[p2 + 66..p2 + 74]) as u64;
        out.push((account, weight, keys));
        p = p2 + 74;
    }
    ensure!(p == d.len(), "genesis roster: {} trailing bytes", d.len() - p);
    Ok(out)
}

/// `roster_replay.Replay`: the committee roster of every day replayed from genesis.
struct Replay {
    tdh: Tdh,
    acc: HashMap<Acct, AcctRec>,
    keys: HashMap<B32, KeyRec>,
    cands: Vec<Acct>,
    roster: HashMap<u32, Vec<Entry>>,
    /// Per fixed day: (lease-removed accounts, largest account share of the roster weight); `roster_replay.py` `rmeta`.
    meta: HashMap<u32, (usize, f64)>,
    applied: Option<u32>,
    fixed: HashSet<u32>,
}
impl Replay {
    fn new(tdh: Tdh, genesis: &[u8]) -> Result<Replay> {
        let mut r = Replay { tdh, acc: HashMap::new(), keys: HashMap::new(), cands: vec![], roster: HashMap::new(), meta: HashMap::new(), applied: None, fixed: HashSet::new() };
        for (a, w, ks) in parse_genesis_roster(genesis)? {
            let mut kids = vec![];
            for (pk, share) in ks {
                let kid = key_id(&pk);
                r.keys.insert(kid, KeyRec { acct: a, bps: share, state: 1 });
                kids.push(kid);
            }
            r.acc.insert(a, AcctRec { w, wday: None, tf: GM, tl: GM, keys: kids });
            r.cands.push(a);
        }
        let cands = r.cands.clone();
        let ents = r.build(&cands, GM, None, true)?;
        r.roster.insert(20770, ents.clone());
        r.roster.insert(20771, ents);
        r.fixed = HashSet::from([20770, 20771]);
        Ok(r)
    }
    /// Roster entries (key, account, weight) of the candidate accounts: weight > 0, keys in state 1, the account weight split over its keys by
    /// bps. `first` = the account is not in `prev` (the previous day's roster), `active` = it voted within the last day and is not `first`
    /// (`roster_replay.py` `Replay.build`); both are 0 on the genesis days. Only weights and key order enter the proposer draw; the flags enter the roster root.
    fn build(&self, cands: &[Acct], now: i64, prev: Option<&[Entry]>, genesis: bool) -> Result<Vec<Entry>> {
        let prevacc: HashSet<Acct> = prev.map(|p| p.iter().map(|e| e.acct).collect()).unwrap_or_default();
        let mut by: Vec<(Acct, Vec<B32>)> = vec![];
        for a in cands {
            let ac = &self.acc[a];
            if self.eff_w(a)? == 0 {
                continue;
            }
            let ks: Vec<B32> = ac.keys.iter().filter(|k| self.keys[*k].state == 1).copied().collect();
            if !ks.is_empty() {
                by.push((*a, ks));
            }
        }
        let mut out = vec![];
        for (a, ks) in by {
            let ac = &self.acc[&a];
            let ws = split(self.eff_w(&a)?, &ks.iter().map(|k| self.keys[k].bps).collect::<Vec<_>>(), &ks);
            let first = !genesis && !prevacc.contains(&a);
            let active = !first && ac.tl > 0 && now - ac.tl < ACTIVE;
            for (kid, w) in ks.iter().zip(ws) {
                out.push(Entry { kid: *kid, acct: a, w, first, active });
            }
        }
        out.sort_by_key(|e| e.kid);
        Ok(out)
    }
    /// The weight of an account: the genesis file's, or its entry in the TDH table of the day it was last set from.
    fn eff_w(&self, a: &Acct) -> Result<u64> {
        let ac = &self.acc[a];
        match ac.wday {
            None => Ok(ac.w),
            Some(d) => self.tdh.weight(a, d),
        }
    }
    /// roster(D) at the 22:00 fix of day D-1: leases that ran out are removed first. Nothing changes when the build fails
    /// (a TDH table is missing): the call can be repeated once the table is there.
    fn fix(&mut self, d: u32, now: i64) -> Result<()> {
        let gone: Vec<Acct> = self.cands.iter().copied().filter(|a| now >= self.acc[a].tf.max(self.acc[a].tl) + LEASE).collect();
        let keep: Vec<Acct> = self.cands.iter().copied().filter(|a| !gone.contains(a)).collect();
        let ents = self.build(&keep, now, self.roster.get(&(d - 1)).map(|v| v.as_slice()), false)?;
        self.cands = keep;
        let tot: u64 = ents.iter().map(|e| e.w).sum();
        let mut accw: HashMap<Acct, u64> = HashMap::new();
        for e in &ents {
            *accw.entry(e.acct).or_default() += e.w;
        }
        let mx = accw.values().copied().max().unwrap_or(0);
        self.meta.insert(d, (gone.len(), if tot > 0 { mx as f64 / tot as f64 } else { 0.0 }));
        self.roster.insert(d, ents);
        Ok(())
    }
    fn grant(&mut self, it: &[u8], ms: i64) -> Result<()> {
        ensure!(it.len() >= 74 && it[..2] == [0, 2], "not a grant item");
        let n = be(&it[70..74]) as usize;
        ensure!(it.len() == 139 + 146 * n, "grant item length");
        let a: Acct = it[2..22].try_into()?;
        let want: Vec<(B32, [u8; 48], u32)> = (0..n).map(|j| (key_id(&it[74 + 146 * j..122 + 146 * j]), it[74 + 146 * j..122 + 146 * j].try_into().unwrap(), be(&it[122 + 146 * j..124 + 146 * j]) as u32)).collect();
        if !self.acc.contains_key(&a) {
            self.acc.insert(a, AcctRec { w: 0, wday: self.applied, tf: ms, tl: 0, keys: vec![] });
        }
        self.acc.get_mut(&a).unwrap().tf = ms;
        if !self.cands.contains(&a) {
            self.cands.push(a);
            let d = self.applied.ok_or_else(|| anyhow!("grant before any TDH apply"))?;
            self.acc.get_mut(&a).unwrap().wday = Some(d);
        }
        let have = self.acc[&a].keys.clone();
        for kid in have {
            if !want.iter().any(|w| w.0 == kid) && self.keys[&kid].state == 1 {
                self.keys.get_mut(&kid).unwrap().state = 2;
            }
        }
        // `want` is a dict in Python: a repeated key id keeps its last value at its first position
        let mut seen: Vec<B32> = vec![];
        for (kid, _, _) in &want {
            if !seen.contains(kid) {
                seen.push(*kid);
            }
        }
        for kid in seen {
            let (_, _, bps) = want.iter().rev().find(|w| w.0 == kid).unwrap();
            if self.keys.get(&kid).is_some_and(|k| k.acct == a) {
                let k = self.keys.get_mut(&kid).unwrap();
                k.bps = *bps;
                k.state = 1;
            } else {
                self.keys.insert(kid, KeyRec { acct: a, bps: *bps, state: 1 });
                self.acc.get_mut(&a).unwrap().keys.push(kid);
            }
        }
        Ok(())
    }
    fn rejoin(&mut self, it: &[u8], ms: i64) -> Result<()> {
        ensure!(it.len() >= 34, "rejoin item length");
        let a: Acct = it[14..34].try_into()?;
        if self.acc.contains_key(&a) {
            self.acc.get_mut(&a).unwrap().tf = ms;
            if !self.cands.contains(&a) {
                self.cands.push(a);
                let d = self.applied.ok_or_else(|| anyhow!("rejoin before any TDH apply"))?;
                self.acc.get_mut(&a).unwrap().wday = Some(d);
            }
        }
        Ok(())
    }
    fn scan(&mut self, day: u32) -> Result<()> {
        self.applied = Some(day);
        let cands = self.cands.clone();
        for a in cands {
            self.acc.get_mut(&a).unwrap().wday = Some(day);
        }
        Ok(())
    }
}

/// Everything `draw` reads besides the roster.
struct Drawn<'a> {
    mix_of: &'a dyn Fn(i64) -> B32,
    pools: &'a HashMap<u64, BTreeSet<B32>>,
}

/// `proposer_replay.draw`: (primary key, backup key, mode). Rules 1-2: whole day roster; rule 3+: voter pool of epochs E-7..E-4;
/// roster-slot mode; the backup (rule 4+) is the same pool without any seat of the primary's account.
fn draw(ros: &[Entry], dr: &Drawn, slot: u64) -> (Option<B32>, Option<B32>, &'static str) {
    let e = slot / 8;
    let rule = rule_of(slot);
    let m = (dr.mix_of)(e as i64 - 2);
    let byk: HashMap<B32, &Entry> = ros.iter().map(|x| (x.kid, x)).collect();
    let rs_slot = slot % 8 == if rule >= 4 { 1 } else { 0 };
    let all = || -> Vec<&Entry> { ros.iter().collect() };
    let (mut cand, mut mode): (Vec<&Entry>, &'static str) = if rule < 3 {
        (all(), "all")
    } else {
        let mut ps: BTreeSet<B32> = BTreeSet::new();
        for q in (e as i64 - 7)..(e as i64 - 3) {
            if q >= 0 {
                if let Some(p) = dr.pools.get(&(q as u64)) {
                    ps.extend(p.iter().copied());
                }
            }
        }
        (ps.iter().filter_map(|k| byk.get(k).copied()).collect(), "pool")
    };
    if rule >= 3 && (e as i64 - 7 < WMIN || cand.is_empty()) {
        cand = all();
        mode = "all";
    }
    let walk = |list: &[&Entry], mut r: u64| -> Option<usize> {
        for (i, x) in list.iter().enumerate() {
            if r < x.w {
                return Some(i);
            }
            r -= x.w;
        }
        None
    };
    let prim: Option<&Entry>;
    if rule >= 3 && e % 4 == 0 && rs_slot {
        let mut seats: Vec<&Entry> = ros.iter().collect();
        seats.sort_by_key(|x| (x.acct, x.kid));
        let tot: u64 = seats.iter().map(|x| x.w).sum();
        let h = k(&[&t("6529.ChainRosterSlot.v1"), &NETWORK_ID]);
        let point = ((be(&h[..8]) + ((e >> 2) as u128) * 0x9E37_79B9_7F4A_7C15u128) & MASK64) as u128;
        let r = ((point * tot as u128) >> 64) as u64;
        prim = walk(&seats, r).map(|i| seats[i]);
        mode = "rs";
    } else {
        let tot: u64 = cand.iter().map(|x| x.w).sum();
        let r = proposer::hash_mod(&proposer::proposer_hash(&NETWORK_ID, slot, &m), tot);
        prim = walk(&cand, r).map(|i| cand[i]);
    }
    let mut bk = None;
    if rule >= 4 && slot % 8 != 0 {
        if let Some(p) = prim {
            let c2: Vec<&Entry> = cand.iter().copied().filter(|x| x.acct != p.acct).collect();
            let t2: u64 = c2.iter().map(|x| x.w).sum();
            if t2 > 0 {
                let h = k(&[&t("6529.ChainBackupProposer.v1"), &NETWORK_ID, &u(slot), &m]);
                let r = proposer::hash_mod(&h, t2);
                bk = walk(&c2, r).map(|i| c2[i].kid);
            }
        }
    }
    (prim.map(|x| x.kid), bk, mode)
}

/// The replay both tools share (`roster_replay.Replay` over the canonical chain): rosters with their `first` / `active` flags, vote credit, leases,
/// voter pools, the vote field `x` of every day and the block that fixed each roster.
fn run_chain(testdata: &Path) -> Result<ChainRun> {
    run_chain_in(&RosterInputs { archive: testdata.join("archive"), anchor: testdata.join("consensus/anchor.hex"), genesis: testdata.join("genesis/roster"), state: testdata.join("state-full") })
}

/// Where the roster replay reads its inputs (the archive layout of the spec repo: `spec/data`, `spec/data/anchor.hex`,
/// `spec/extracted/genesis/roster`, `spec/data/state-full` with the 37414 snapshot and the commit log).
pub struct RosterInputs {
    /// Folder with `bodies-all/`, `tdh-account-weights-20764-20784.json`.
    pub archive: PathBuf,
    pub anchor: PathBuf,
    pub genesis: PathBuf,
    /// Folder with `state-snapshot-37414.snap.gz` and `state-log-commits.jsonl.gz`.
    pub state: PathBuf,
}

fn run_chain_in(inp: &RosterInputs) -> Result<ChainRun> {
    let archive = inp.archive.clone();
    let mut rows: Vec<Stored> = vec![];
    for_each_stored(&archive.join("bodies-all"), |r| {
        rows.push(r);
        Ok(())
    })?;
    let chain = canonical(&rows);
    let anchor = unhex(std::fs::read_to_string(&inp.anchor)?.trim())?;
    let gfr: B32 = anchor[74..106].try_into()?;
    let a0 = crate::consensus::randao::anchor_mix(&NETWORK_ID, &gfr);
    let genesis = std::fs::read(&inp.genesis)?;
    let mut cs = ChainState::new(&genesis, a0, Tdh::new(&archive)?)?;
    for &i in &chain {
        let r = &rows[i];
        let body = match &r.body {
            Some(b) => Some(parse_body(b).with_context(|| format!("body at height {}", r.height))?),
            None => None,
        };
        let ev = RosterEvent::from_body(r.height, r.slot, r.root, &r.reveal, body.as_ref())?;
        cs.apply(&ev)?;
        cs.try_fix()?;
    }
    let ChainState { rr, a0, mix_ep, pools, xs, fixed_blocks, .. } = cs;
    Ok(ChainRun { rows, chain, rr, mixes: Mixes { a0, ep: mix_ep }, pools, xs, fixed_blocks })
}

/// The canonical chain of an archive folder (`bodies-all/` inside it) as roster events, oldest first. Test and tool support.
pub fn roster_events(archive: &Path) -> Result<Vec<RosterEvent>> {
    let mut rows: Vec<Stored> = vec![];
    for_each_stored(&archive.join("bodies-all"), |r| {
        rows.push(r);
        Ok(())
    })?;
    canonical(&rows)
        .into_iter()
        .map(|i| {
            let r = &rows[i];
            let body = match &r.body {
                Some(b) => Some(parse_body(b).with_context(|| format!("body at height {}", r.height))?),
                None => None,
            };
            RosterEvent::from_body(r.height, r.slot, r.root, &r.reveal, body.as_ref())
        })
        .collect()
}

/// One block as the roster replay consumes it: what the vote credit, the lease clocks and the weights need, nothing else. Built from a parsed
/// body ([`RosterEvent::from_body`]); a block without a body (archive rows that kept only the header) has `has_body` false.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RosterEvent {
    pub height: u64,
    pub slot: u64,
    pub root: B32,
    /// The proposer's RANDAO reveal (96 bytes): the mix of the epoch folds it.
    pub reveal: Vec<u8>,
    /// The day of every TDH-apply item (section 2, item type 1), in body order.
    pub scans: Vec<u32>,
    /// Section-4 items of type 2 (key grant) and 3 (rejoin), in body order.
    pub auth: Vec<Vec<u8>>,
    /// Section-3 vote items, in body order.
    pub votes: Vec<Vec<u8>>,
    pub has_body: bool,
}

impl RosterEvent {
    pub fn from_body(height: u64, slot: u64, root: B32, reveal: &[u8], body: Option<&crate::body::Body>) -> Result<Self> {
        ensure!(reveal.len() == 96, "RANDAO reveal is {} bytes", reveal.len());
        let mut ev = RosterEvent { height, slot, root, reveal: reveal.to_vec(), scans: vec![], auth: vec![], votes: vec![], has_body: body.is_some() };
        let Some(b) = body else { return Ok(ev) };
        // the last section with an id wins, as in the spec tool
        let sec = |id: u16| -> Vec<&Vec<u8>> { b.sections.iter().rev().find(|s| s.0 == id).map(|s| s.1.iter().collect()).unwrap_or_default() };
        for it in sec(2) {
            if it.len() >= 6 && be(&it[..2]) == 1 {
                ev.scans.push(be(&it[2..6]) as u32);
            }
        }
        for it in sec(4) {
            if it.len() >= 2 && matches!(be(&it[..2]), 2 | 3) {
                ev.auth.push(it.clone());
            }
        }
        ev.votes = sec(3).into_iter().cloned().collect();
        Ok(ev)
    }
    /// Approximate size in memory (for the bounded queue of the live feed).
    pub fn bytes(&self) -> usize {
        160 + self.reveal.len() + self.scans.len() * 4 + self.auth.iter().map(|x| x.len() + 24).sum::<usize>() + self.votes.iter().map(|x| x.len() + 24).sum::<usize>()
    }
}

/// One key of a derived day roster.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RosterEntry {
    pub key_id: B32,
    pub account: [u8; 20],
    pub weight: u64,
    pub first: bool,
    pub active: bool,
}

/// The streaming roster replay (`roster_replay.py` `replay`): feed it the canonical blocks in order with [`ChainState::apply`], then build the
/// 22:00 roster with [`ChainState::try_fix`]. The batch tools drive it over the archive; the Meme Watcher drives it block by block as they verify.
/// `apply` never needs a TDH table; only `try_fix` does (it fails with [`MissingTdh`] and can be called again once the table is added).
pub struct ChainState {
    rr: Replay,
    a0: B32,
    mix: B32,
    mix_ep: HashMap<u64, B32>,
    /// (epoch, day) -> committees of the epoch built from that day's roster
    comm_cache: HashMap<(u64, u32), Vec<Vec<Vec<B32>>>>,
    cps: HashMap<u64, B32>,
    credited: HashSet<(u64, B32)>,
    pools: HashMap<u64, BTreeSet<B32>>,
    /// vote field x (the roster root the voters name) per day
    xs: BTreeMap<u32, BTreeSet<B32>>,
    /// (height, slot) of the block that fixed each roster
    fixed_blocks: BTreeMap<u32, (u64, u64)>,
    last_root: Option<B32>,
    last_slot: Option<u64>,
    /// A 22:00 fix that is due and not built yet: (day, block ms, height, slot).
    due_fix: Option<(u32, i64, u64, u64)>,
}

impl ChainState {
    pub(crate) fn new(genesis_roster: &[u8], a0: B32, tdh: Tdh) -> Result<ChainState> {
        Ok(ChainState {
            rr: Replay::new(tdh, genesis_roster)?,
            a0,
            mix: a0,
            mix_ep: HashMap::new(),
            comm_cache: HashMap::new(),
            cps: HashMap::new(),
            credited: HashSet::new(),
            pools: HashMap::new(),
            xs: BTreeMap::new(),
            fixed_blocks: BTreeMap::new(),
            last_root: None,
            last_slot: None,
            due_fix: None,
        })
    }

    /// A replay for the live feed: from the genesis roster file, with TDH tables `{day: {"0x<account>": identity_final}}` (more are added with
    /// [`ChainState::add_tdh_day`]; a day without a table is never treated as empty).
    pub fn new_live(genesis_roster: &[u8], a0: B32, tables: HashMap<u32, HashMap<String, u64>>) -> Result<ChainState> {
        ChainState::new(genesis_roster, a0, Tdh::from_tables(tables))
    }
    pub fn restore_live(snap: &ChainSnap, genesis_roster: &[u8], a0: B32, tables: HashMap<u32, HashMap<String, u64>>) -> Result<ChainState> {
        ChainState::restore(snap, genesis_roster, a0, Tdh::from_tables(tables))
    }

    fn mix_of(&self, mut kk: i64) -> B32 {
        while kk >= 0 && !self.mix_ep.contains_key(&(kk as u64)) {
            kk -= 1;
        }
        if kk < 0 { self.a0 } else { self.mix_ep[&(kk as u64)] }
    }

    /// Process one block: RANDAO mix, checkpoint roots, grants and rejoins, TDH applies, vote credit. When the block crosses the 22:00 line of
    /// its day the fix of the next day's roster becomes due; call [`ChainState::try_fix`] before the next block.
    pub fn apply(&mut self, ev: &RosterEvent) -> Result<()> {
        ensure!(self.due_fix.is_none(), "a roster fix is due: call try_fix before the next block");
        let (slot, ms) = (ev.slot, GM + 30000 * ev.slot as i64);
        let eb = slot / 8;
        if ev.height != 0 {
            let reveal: [u8; 96] = ev.reveal.as_slice().try_into()?;
            self.mix = randao_next_mix(&self.mix, &reveal);
            self.mix_ep.insert(eb, self.mix);
        }
        if let (Some(ls), Some(lr)) = (self.last_slot, self.last_root) {
            if ls <= eb * 8 && eb * 8 < slot {
                self.cps.insert(eb, lr);
            }
        }
        if ev.has_body {
            for &d in &ev.scans {
                self.rr.scan(d)?;
            }
            for it in &ev.auth {
                match be(&it[..2]) {
                    2 => self.rr.grant(it, ms)?,
                    3 => self.rr.rejoin(it, ms)?,
                    _ => {}
                }
            }
            let mut touched: HashMap<Acct, i64> = HashMap::new();
            for it in &ev.votes {
                let v = votes::parse_vote(it)?;
                let (e, d) = (v.slot / 8, dayof(v.slot));
                self.xs.entry(d).or_default().insert(v.x);
                if !self.rr.roster.contains_key(&d) {
                    continue;
                }
                if !self.comm_cache.contains_key(&(e, d)) {
                    let ids: Vec<B32> = self.rr.roster[&d].iter().map(|x| x.kid).collect();
                    let cm = committees::construct(&ids, e, &self.mix_of(e as i64 - 2), &NETWORK_ID);
                    self.comm_cache.insert((e, d), cm);
                }
                let l = &self.comm_cache[&(e, d)][(v.slot % 8) as usize][0];
                if l.len() != v.seats.len() {
                    continue;
                }
                for (j, m) in v.seats.iter().enumerate() {
                    if *m != 0 {
                        self.pools.entry(e).or_default().insert(l[j]);
                    }
                }
                if self.cps.get(&v.tgt_epoch) != Some(&v.tgt_root) {
                    continue;
                }
                for (j, m) in v.seats.iter().enumerate() {
                    if *m == 0 || !self.credited.insert((e, l[j])) {
                        continue;
                    }
                    let Some(a) = self.rr.keys.get(&l[j]).map(|k| k.acct) else { continue };
                    let tt = GM + 30000 * v.slot as i64;
                    if tt > self.rr.acc[&a].tl {
                        let e = touched.entry(a).or_insert(0);
                        *e = (*e).max(tt);
                    }
                }
            }
            for (a, tt) in touched {
                self.rr.acc.get_mut(&a).unwrap().tl = tt;
            }
        }
        let d = (ms / DAY) as u32;
        if ms >= d as i64 * DAY + FIX && !self.rr.fixed.contains(&(d + 1)) {
            self.rr.fixed.insert(d + 1);
            self.due_fix = Some((d + 1, ms, ev.height, slot));
        }
        self.last_root = Some(ev.root);
        self.last_slot = Some(slot);
        Ok(())
    }

    /// Build the roster that became due (leases pass, weights from the TDH table of the applied day, `first` / `active` flags). Returns the day
    /// built, `Ok(None)` when none is due. On [`MissingTdh`] nothing changed and the fix stays due.
    pub fn try_fix(&mut self) -> Result<Option<u32>> {
        let Some((d, ms, h, slot)) = self.due_fix else { return Ok(None) };
        self.rr.fix(d, ms)?;
        self.fixed_blocks.insert(d, (h, slot));
        self.due_fix = None;
        Ok(Some(d))
    }

    /// The day whose roster is due and not built (waiting for a TDH table).
    pub fn due_day(&self) -> Option<u32> {
        self.due_fix.map(|x| x.0)
    }
    /// The first TDH day a roster build would read whose table is missing.
    pub fn missing_tdh(&self) -> Option<u32> {
        let mut days: Vec<u32> = self.rr.cands.iter().filter_map(|a| self.rr.acc[a].wday).collect();
        days.sort();
        days.dedup();
        days.into_iter().find(|d| self.rr.tdh.day(*d).is_err())
    }
    pub fn add_tdh_day(&mut self, day: u32, weights: HashMap<String, u64>) {
        self.rr.tdh.compact.insert(day, weights);
    }
    pub fn has_tdh_day(&self, day: u32) -> bool {
        self.rr.tdh.day(day).is_ok()
    }
    /// Latest TDH day applied by a block (section 2).
    pub fn applied_tdh(&self) -> Option<u32> {
        self.rr.applied
    }
    /// The roster of a built day, keys ascending.
    pub fn entries(&self, day: u32) -> Option<Vec<RosterEntry>> {
        self.rr.roster.get(&day).map(|v| v.iter().map(|e| RosterEntry { key_id: e.kid, account: e.acct, weight: e.w, first: e.first, active: e.active }).collect())
    }
    /// `rosterRoot` of a built day (what the vote field x of that day must equal).
    pub fn root(&self, day: u32) -> Option<B32> {
        self.rr.roster.get(&day).map(|r| roster_root_of(day, r).0)
    }
    /// The distinct vote fields x seen for a day.
    pub fn x_seen(&self, day: u32) -> Vec<B32> {
        self.xs.get(&day).map(|s| s.iter().copied().collect()).unwrap_or_default()
    }
    /// Record a vote field x seen outside `apply` (the verifier reads the votes of a block before the block is applied).
    pub fn observe_x(&mut self, day: u32, x: B32) {
        self.xs.entry(day).or_default().insert(x);
    }
    pub fn built_days(&self) -> Vec<u32> {
        let mut v: Vec<u32> = self.rr.roster.keys().copied().collect();
        v.sort();
        v
    }
    pub fn tdh_days(&self) -> Vec<u32> {
        let mut v: Vec<u32> = self.rr.tdh.compact.keys().copied().collect();
        v.sort();
        v
    }

    /// Drop what is older than the replay can still read (live use; the batch tools keep everything).
    pub fn prune(&mut self, epoch: u64, day: u32) {
        let mut ks: Vec<u64> = self.mix_ep.keys().copied().collect();
        ks.sort();
        let keep_mix: BTreeSet<u64> = ks.into_iter().rev().take(64).collect();
        self.mix_ep.retain(|k, _| keep_mix.contains(k));
        self.comm_cache.retain(|(e, _), _| *e + 4 >= epoch);
        self.cps.retain(|e, _| *e + 64 >= epoch);
        self.credited.retain(|(e, _)| *e + 64 >= epoch);
        self.pools.retain(|e, _| *e + 64 >= epoch);
        self.xs.retain(|d, _| *d + 3 >= day);
        self.rr.roster.retain(|d, _| *d + 3 >= day);
        self.rr.meta.retain(|d, _| *d + 3 >= day);
        self.rr.fixed.retain(|d| *d + 8 >= day);
        while self.fixed_blocks.len() > 8 {
            let k = *self.fixed_blocks.keys().next().unwrap();
            self.fixed_blocks.remove(&k);
        }
    }
}

/// The state of a [`ChainState`] as plain JSON-able data (checkpoint of the Meme Watcher). The TDH tables are not part of it.
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct ChainSnap {
    /// (account, genesis weight, TDH day of the weight, first grant ms, last vote ms, key ids)
    acc: Vec<(String, u64, Option<u32>, i64, i64, Vec<String>)>,
    /// (key id, account, bps, state)
    keys: Vec<(String, String, u32, u8)>,
    cands: Vec<String>,
    /// day -> (key id, account, weight, first, active)
    roster: Vec<(u32, Vec<(String, String, u64, bool, bool)>)>,
    applied: Option<u32>,
    fixed: Vec<u32>,
    mix: String,
    mix_ep: Vec<(u64, String)>,
    cps: Vec<(u64, String)>,
    credited: Vec<(u64, String)>,
    xs: Vec<(u32, Vec<String>)>,
    fixed_blocks: Vec<(u32, u64, u64)>,
    last_root: Option<String>,
    last_slot: Option<u64>,
    due_fix: Option<(u32, i64, u64, u64)>,
}

impl ChainState {
    pub fn snapshot(&self) -> ChainSnap {
        let hx = |b: &[u8]| hex::encode(b);
        let mut acc: Vec<_> = self.rr.acc.iter().map(|(a, r)| (hx(a), r.w, r.wday, r.tf, r.tl, r.keys.iter().map(|k| hx(k)).collect())).collect();
        acc.sort_by(|x: &(String, u64, Option<u32>, i64, i64, Vec<String>), y| x.0.cmp(&y.0));
        let mut keys: Vec<_> = self.rr.keys.iter().map(|(k, r)| (hx(k), hx(&r.acct), r.bps, r.state)).collect();
        keys.sort();
        let mut roster: Vec<_> = self.rr.roster.iter().map(|(d, v)| (*d, v.iter().map(|e| (hx(&e.kid), hx(&e.acct), e.w, e.first, e.active)).collect())).collect();
        roster.sort_by_key(|x: &(u32, Vec<_>)| x.0);
        let mut fixed: Vec<u32> = self.rr.fixed.iter().copied().collect();
        fixed.sort();
        let mut mix_ep: Vec<_> = self.mix_ep.iter().map(|(e, m)| (*e, hx(m))).collect();
        mix_ep.sort();
        let mut cps: Vec<_> = self.cps.iter().map(|(e, m)| (*e, hx(m))).collect();
        cps.sort();
        let mut credited: Vec<_> = self.credited.iter().map(|(e, k)| (*e, hx(k))).collect();
        credited.sort();
        ChainSnap {
            acc,
            keys,
            cands: self.rr.cands.iter().map(|a| hx(a)).collect(),
            roster,
            applied: self.rr.applied,
            fixed,
            mix: hx(&self.mix),
            mix_ep,
            cps,
            credited,
            xs: self.xs.iter().map(|(d, s)| (*d, s.iter().map(|x| hx(x)).collect())).collect(),
            fixed_blocks: self.fixed_blocks.iter().map(|(d, (h, s))| (*d, *h, *s)).collect(),
            last_root: self.last_root.map(|r| hx(&r)),
            last_slot: self.last_slot,
            due_fix: self.due_fix,
        }
    }

    pub(crate) fn restore(s: &ChainSnap, genesis_roster: &[u8], a0: B32, tdh: Tdh) -> Result<ChainState> {
        let acct = |x: &str| -> Result<Acct> { unhex(x)?.try_into().map_err(|_| anyhow!("account length")) };
        let mut cs = ChainState::new(genesis_roster, a0, tdh)?;
        cs.rr.acc.clear();
        for (a, w, wday, tf, tl, ks) in &s.acc {
            cs.rr.acc.insert(acct(a)?, AcctRec { w: *w, wday: *wday, tf: *tf, tl: *tl, keys: ks.iter().map(|k| unhex32(k)).collect::<Result<_>>()? });
        }
        cs.rr.keys.clear();
        for (k, a, bps, st) in &s.keys {
            cs.rr.keys.insert(unhex32(k)?, KeyRec { acct: acct(a)?, bps: *bps, state: *st });
        }
        cs.rr.cands = s.cands.iter().map(|a| acct(a)).collect::<Result<_>>()?;
        cs.rr.roster.clear();
        for (d, es) in &s.roster {
            cs.rr.roster.insert(*d, es.iter().map(|(k, a, w, f, ac)| Ok(Entry { kid: unhex32(k)?, acct: acct(a)?, w: *w, first: *f, active: *ac })).collect::<Result<_>>()?);
        }
        cs.rr.meta.clear();
        cs.rr.applied = s.applied;
        cs.rr.fixed = s.fixed.iter().copied().collect();
        cs.mix = unhex32(&s.mix)?;
        cs.mix_ep = s.mix_ep.iter().map(|(e, m)| Ok((*e, unhex32(m)?))).collect::<Result<_>>()?;
        cs.cps = s.cps.iter().map(|(e, m)| Ok((*e, unhex32(m)?))).collect::<Result<_>>()?;
        cs.credited = s.credited.iter().map(|(e, k)| Ok((*e, unhex32(k)?))).collect::<Result<_>>()?;
        cs.xs = s.xs.iter().map(|(d, v)| Ok((*d, v.iter().map(|x| unhex32(x)).collect::<Result<BTreeSet<_>>>()?))).collect::<Result<_>>()?;
        cs.fixed_blocks = s.fixed_blocks.iter().map(|(d, h, sl)| (*d, (*h, *sl))).collect();
        cs.last_root = s.last_root.as_deref().map(unhex32).transpose()?;
        cs.last_slot = s.last_slot;
        cs.due_fix = s.due_fix;
        Ok(cs)
    }
}

/// Result of the replay of the whole canonical chain (`roster_replay.py` / `proposer_replay.py` `replay`).
struct ChainRun {
    rows: Vec<Stored>,
    chain: Vec<usize>,
    rr: Replay,
    mixes: Mixes,
    pools: HashMap<u64, BTreeSet<B32>>,
    xs: BTreeMap<u32, BTreeSet<B32>>,
    fixed_blocks: BTreeMap<u32, (u64, u64)>,
}

/// RANDAO mix per epoch: the fold of the canonical reveals from the genesis anchor; an epoch without a block takes the latest earlier mix.
struct Mixes {
    a0: B32,
    ep: HashMap<u64, B32>,
}
impl Mixes {
    fn of(&self, mut kk: i64) -> B32 {
        while kk >= 0 && !self.ep.contains_key(&(kk as u64)) {
            kk -= 1;
        }
        if kk < 0 { self.a0 } else { self.ep[&(kk as u64)] }
    }
}

/// `proposer_replay.py`: the proposer check of every canonical block of the days 20770..20785, with the day rosters, vote credit, leases and
/// weights replayed from genesis; then the proposer check of every non-canonical stored sibling.
pub fn proposer_replay(testdata: &Path) -> Result<Out> {
    let ChainRun { rows, chain, rr, mixes, pools, .. } = run_chain(testdata)?;
    let mix_of = |kk: i64| mixes.of(kk);
    let mut o = Text(String::new());
    o.line(format!("canonical blocks {} tip height {} tip slot {} of {} stored headers", chain.len(), rows[*chain.last().unwrap()].height, rows[*chain.last().unwrap()].slot, rows.len()));
    let mut days: Vec<u32> = rr.roster.keys().copied().collect();
    days.sort();
    o.line(format!("rosters {{{}}}", days.iter().map(|d| format!("{}: {}", d, rr.roster[d].len())).collect::<Vec<_>>().join(", ")));
    let dr = Drawn { mix_of: &mix_of, pools: &pools };
    let mut st: BTreeMap<u32, Counter> = BTreeMap::new();
    for &i in &chain {
        let r = &rows[i];
        if r.height == 0 {
            continue;
        }
        let d = dayof(r.slot);
        let Some(ros) = rr.roster.get(&d) else { continue };
        let (pk, bk, mode) = draw(ros, &dr, r.slot);
        let c = st.entry(d).or_default();
        let rs = (mode == "rs") as u64;
        c.add("blocks", 1);
        c.add("rs_slots", rs);
        if Some(r.kid) == pk {
            c.add("primary", 1);
            c.add("primary_rs", rs);
        } else if bk.is_some() && Some(r.kid) == bk {
            c.add("backup", 1);
            c.add("backup_rs", rs);
        } else {
            c.add("miss", 1);
            c.add("miss_rs", rs);
        }
    }
    o.line("day  rule  blocks primary backup miss | window-mode: blocks primary+backup | rs-mode: blocks primary+backup | match%");
    let mut t0 = Counter::default();
    for (d, c) in &st {
        let w = c.get("blocks") - c.get("rs_slots");
        let wok = c.get("primary") + c.get("backup") - c.get("primary_rs") - c.get("backup_rs");
        let rok = c.get("primary_rs") + c.get("backup_rs");
        o.line(format!(
            "{} {} {} {} {} {} | {} {} | {} {} | {:.2}%",
            d,
            rule_of(day_first_slot(*d) + 1440),
            c.get("blocks"),
            c.get("primary"),
            c.get("backup"),
            c.get("miss"),
            w,
            wok,
            c.get("rs_slots"),
            rok,
            100.0 * (c.get("primary") + c.get("backup")) as f64 / c.get("blocks") as f64
        ));
        for (k, v) in &c.0 {
            t0.add(k, *v);
        }
    }
    let matched = 100.0 * (t0.get("primary") + t0.get("backup")) as f64 / t0.get("blocks") as f64;
    o.line(format!("total {} match {:.3}%", t0.dict(), matched));
    // proposer_valid (check_header NOT_PROPOSER 0x2c0b) on every stored NON-canonical sibling
    let canon: HashSet<usize> = chain.iter().copied().collect();
    let (mut n_sib, mut n_valid) = (0u64, 0u64);
    for (i, r) in rows.iter().enumerate() {
        if canon.contains(&i) || r.height == 0 {
            continue;
        }
        let Some(ros) = rr.roster.get(&dayof(r.slot)) else { continue };
        let (pk, bk, _) = draw(ros, &dr, r.slot);
        n_sib += 1;
        n_valid += (Some(r.kid) == pk || (bk.is_some() && Some(r.kid) == bk)) as u64;
    }
    o.line(format!("non-canonical stored blocks passing the proposer check: {n_valid} of {n_sib}"));
    let miss = t0.get("miss");
    if miss > 0 {
        o.line(format!("MISMATCH {miss} canonical blocks are neither the primary nor the backup maker"));
    }
    Ok(Out { rc: (miss > 0) as i32, stdout: o.0 })
}

// ------------------------------------------------------------------------------------------------ roster roots (roster_replay.py)
/// Python `print` of a float: the shortest repr, with `.0` on a whole number.
fn pyfloat(x: f64) -> String {
    let s = format!("{x}");
    if s.contains('.') || s.contains('e') || s.contains("inf") || s.contains("NaN") { s } else { format!("{s}.0") }
}

/// The `roster_root` of `roster_x.py` for a day roster built by the replay: `(root, (n, W, X, F))`. The leaf hashes the key id, the 32-byte account
/// word, the weight and the `first` / `active` flags (`ChainRosterLeaf`), the leaves are folded in key order by the Merkle-sum tree and the root
/// commits to the day and the four counts (`ChainRosterRoot`); X = weight of active keys, F = weight of first-day keys.
fn roster_root_of(day: u32, ros: &[Entry]) -> (B32, (u32, u64, u64, u64)) {
    let es: Vec<crate::roster_derive::Entry> = ros
        .iter()
        .map(|e| {
            let mut acct = [0u8; 32];
            acct[12..].copy_from_slice(&e.acct);
            crate::roster_derive::Entry { key_id: e.kid, account: acct, weight: e.w, first: e.first, active: e.active }
        })
        .collect();
    let (_, root, (n, _, w, x, f)) = crate::roster_derive::roster_record(day, &es);
    (root, (n, w, x, f))
}

/// `roster_replay.py`: the table of the rosters of every day replayed from genesis, `day N W X F root x_match record_match fix(height,slot)
/// lease_removed maxshare%`. The roster root is recomputed with the replayed `first` / `active` flags and compared with the vote field x of the
/// day (`x_match`) and with the stored `0c17` record of `testdata/state-full` (`record_match`, None where the record is not in the export).
pub fn roster_replay(testdata: &Path) -> Result<Out> {
    let run = run_chain(testdata)?;
    let st = stored_rosters(&testdata.join("state-full"))?;
    let mut o = Text(String::new());
    o.line("day N W X F root x_match record_match fix(height,slot) lease_removed maxshare%");
    let mut days: Vec<u32> = run.rr.roster.keys().copied().collect();
    days.sort();
    let b = |x: Option<bool>| x.map_or("None".to_string(), |v| if v { "True".into() } else { "False".into() });
    for d in days {
        let ros = &run.rr.roster[&d];
        let (root, (n, w, x, f)) = roster_root_of(d, ros);
        let okx = run.xs.get(&d).filter(|s| !s.is_empty()).map(|s| s.len() == 1 && s.contains(&root));
        let mut k17 = vec![0x0c, 0x17];
        k17.extend(d.to_be_bytes());
        let okr = st.get(&k17).map(|v| v[4..36] == root);
        let (removed, share) = match run.rr.meta.get(&d) {
            Some((r, s)) => (r.to_string(), if *s == 0.0 { "0".to_string() } else { pyfloat(format!("{:.2}", s * 100.0).parse::<f64>()?) }),
            None => ("None".to_string(), "0".to_string()),
        };
        let fx = run.fixed_blocks.get(&d).map_or("None".to_string(), |(h, s)| format!("({h}, {s})"));
        o.line(format!("{d} {n} {w} {x} {f} {} {} {} {fx} {removed} {share}", &hex::encode(root)[..16], b(okx), b(okr)));
    }
    Ok(Out { rc: 0, stdout: o.0 })
}

/// The stored `0c17` records: the snapshot plus every commit of the export.
fn stored_rosters(state_dir: &Path) -> Result<BTreeMap<Vec<u8>, Vec<u8>>> {
    let (mut st, commits) = state::load_snapshot_and_commits(state_dir)?;
    for c in commits {
        for op in c["ops"].as_array().into_iter().flatten() {
            let k = unhex(op[0].as_str().unwrap_or(""))?;
            if k.starts_with(&[0x0c, 0x17]) {
                if op[1] == "put" {
                    st.insert(k, unhex(op[2].as_str().unwrap_or(""))?);
                } else {
                    st.remove(&k);
                }
            }
        }
    }
    overlay_export_rosters(state_dir, &mut st)?;
    Ok(st)
}

/// The `0c17` records of the Mac chain export, laid over the archive's: the family snapshots `state-snap-<height>-families.txt` (`key value` hex lines,
/// the lines of other families are skipped) in ascending height, then the `0c17` ops of the later commits in `state-log-commits-<first>-<last>.jsonl.gz`
/// (only commits above the newest family snapshot). The newest snapshot, 41570, holds the record of day 20786, the roster of the day the export ends in.
fn overlay_export_rosters(dir: &Path, st: &mut BTreeMap<Vec<u8>, Vec<u8>>) -> Result<()> {
    let height = |n: &str, pre: &str, suf: &str| n.strip_prefix(pre).and_then(|r| r.strip_suffix(suf)).and_then(|r| r.split('-').next()?.parse::<u64>().ok());
    let (mut snaps, mut logs) = (vec![], vec![]);
    for e in std::fs::read_dir(dir)?.filter_map(|e| e.ok()) {
        let n = e.file_name().to_string_lossy().to_string();
        if let Some(h) = height(&n, "state-snap-", "-families.txt") {
            snaps.push((h, e.path()));
        } else if let Some(h) = height(&n, "state-log-commits-", ".jsonl.gz") {
            logs.push((h, e.path()));
        }
    }
    snaps.sort();
    logs.sort();
    let mut top = 0u64;
    for (h, p) in &snaps {
        for l in std::fs::read_to_string(p)?.lines() {
            let mut it = l.split_whitespace();
            let (Some(k), Some(v)) = (it.next(), it.next()) else { continue };
            if k.starts_with("0c17") {
                st.insert(unhex(k)?, unhex(v)?);
            }
        }
        top = top.max(*h);
    }
    for (_, p) in &logs {
        let mut r = BufReader::new(flate2::read::GzDecoder::new(std::fs::File::open(p)?));
        let mut l = String::new();
        r.read_line(&mut l)?; // the note line
        loop {
            l.clear();
            if r.read_line(&mut l)? == 0 {
                break;
            }
            let c: serde_json::Value = serde_json::from_str(l.trim())?;
            if c["seq"].as_u64().unwrap_or(0) <= top {
                continue;
            }
            for op in c["ops"].as_array().into_iter().flatten() {
                let k = unhex(op[0].as_str().unwrap_or(""))?;
                if k.starts_with(&[0x0c, 0x17]) {
                    if op[1] == "put" {
                        st.insert(k, unhex(op[2].as_str().unwrap_or(""))?);
                    } else {
                        st.remove(&k);
                    }
                }
            }
        }
    }
    Ok(())
}

/// The roster of one UTC day derived by rule (no BLS fit, no stored roster): `roster_replay.py` over the canonical chain.
pub struct DerivedRoster {
    pub day: u32,
    /// Key ids, sorted ascending.
    pub keys: Vec<B32>,
    /// The keys of `keys` whose `active` flag is set, sorted ascending.
    pub active_keys: Vec<B32>,
    pub root: B32,
    /// (N, W, X, F) of the replayed roster.
    pub counts: (u32, u64, u64, u64),
    /// rosterRoot equals the single vote field x the voters of that day name (None: no vote of that day).
    pub x_match: Option<bool>,
    /// rosterRoot equals the stored `0c17` record (None: that record is not in the export).
    pub record_match: Option<bool>,
    /// (height, slot) of the 22:00 fix block that created it (None for the two genesis days).
    pub fixed_at: Option<(u64, u64)>,
}

/// Replay the committee rosters of every day from genesis by the roster rule (genesis file, section 4 grants and rejoins, the lease pass,
/// the vote credit that sets `t_last`, the TDH account weights, the 22:00 fix) and compare with the vote field x and the stored 0c17 records.
pub fn derive_rosters(inp: &RosterInputs) -> Result<Vec<DerivedRoster>> {
    let run = run_chain_in(inp)?;
    let st = stored_rosters(&inp.state)?;
    let mut days: Vec<u32> = run.rr.roster.keys().copied().collect();
    days.sort();
    let mut out = vec![];
    for d in days {
        let ros = &run.rr.roster[&d];
        let (root, counts) = roster_root_of(d, ros);
        let x_match = run.xs.get(&d).filter(|s| !s.is_empty()).map(|s| s.len() == 1 && s.contains(&root));
        let mut k17 = vec![0x0c, 0x17];
        k17.extend(d.to_be_bytes());
        let record_match = st.get(&k17).map(|v| v[4..36] == root);
        let mut keys: Vec<B32> = ros.iter().map(|e| e.kid).collect();
        keys.sort();
        let mut active_keys: Vec<B32> = ros.iter().filter(|e| e.active).map(|e| e.kid).collect();
        active_keys.sort();
        out.push(DerivedRoster { day: d, keys, active_keys, root, counts, x_match, record_match, fixed_at: run.fixed_blocks.get(&d).copied() });
    }
    Ok(out)
}

#[cfg(test)]
mod live_tests {
    use super::*;

    fn td() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata")
    }

    /// The archive (`testdata/archive/bodies-all`) is not in the repo; the tests that replay it skip without it (docs/CHAIN-DATA.md).
    fn have_archive() -> bool {
        let ok = td().join("archive/bodies-all").is_dir();
        if !ok {
            eprintln!("testdata/archive/bodies-all not present: skipped");
        }
        ok
    }

    fn events() -> Vec<RosterEvent> {
        roster_events(&td().join("archive")).unwrap()
    }

    fn a0() -> B32 {
        let anchor = unhex(std::fs::read_to_string(td().join("consensus/anchor.hex")).unwrap().trim()).unwrap();
        crate::consensus::randao::anchor_mix(&NETWORK_ID, &anchor[74..106].try_into().unwrap())
    }

    fn tables() -> HashMap<u32, HashMap<String, u64>> {
        Tdh::new(&td().join("archive")).unwrap().compact
    }

    fn genesis() -> Vec<u8> {
        std::fs::read(td().join("genesis/roster")).unwrap()
    }

    fn fresh() -> ChainState {
        ChainState::new_live(&genesis(), a0(), tables()).unwrap()
    }

    fn run(cs: &mut ChainState, evs: &[RosterEvent]) {
        for e in evs {
            cs.apply(e).unwrap();
            cs.try_fix().unwrap();
        }
    }

    /// A snapshot that went through JSON and back continues exactly like the uninterrupted replay (every roster of days 20770..20785 equal),
    /// and every day's root equals the vote field x the voters of that day name.
    #[test]
    fn snapshot_restores_and_continues_identically() {
        if !have_archive() {
            return;
        }
        let evs = events();
        let mut whole = fresh();
        run(&mut whole, &evs);
        let cut = evs.len() * 2 / 3;
        let mut first = fresh();
        run(&mut first, &evs[..cut]);
        let json = serde_json::to_string(&first.snapshot()).unwrap();
        let snap: ChainSnap = serde_json::from_str(&json).unwrap();
        let mut second = ChainState::restore_live(&snap, &genesis(), a0(), tables()).unwrap();
        run(&mut second, &evs[cut..]);
        for d in 20770..=20785u32 {
            assert!(whole.root(d).is_some(), "day {d} built");
            assert_eq!(whole.entries(d), second.entries(d), "roster of day {d}");
            let xs = whole.x_seen(d);
            if !xs.is_empty() {
                assert_eq!(xs, vec![whole.root(d).unwrap()], "vote field x of day {d}");
            }
        }
    }

    /// Without the table of an applied day the fix waits, nothing changes, and it completes once the table is added.
    #[test]
    fn a_roster_waits_for_its_tdh_table() {
        if !have_archive() {
            return;
        }
        let evs = events();
        let mut t = tables();
        let table = t.remove(&20783).unwrap();
        let mut cs = ChainState::new_live(&genesis(), a0(), t).unwrap();
        let mut stuck = None;
        for (i, e) in evs.iter().enumerate() {
            cs.apply(e).unwrap();
            if let Err(err) = cs.try_fix() {
                assert!(err.downcast_ref::<MissingTdh>().is_some(), "{err:#}");
                stuck = Some(i);
                break;
            }
        }
        let i = stuck.expect("a roster needs the table of day 20783");
        assert_eq!(cs.missing_tdh(), Some(20783));
        assert!(cs.due_day().is_some());
        assert!(cs.apply(&evs[i + 1]).is_err(), "no block may be applied while a fix is due");
        cs.add_tdh_day(20783, table);
        assert!(cs.try_fix().unwrap().is_some());
        run(&mut cs, &evs[i + 1..]);
        let mut whole = fresh();
        run(&mut whole, &evs);
        assert_eq!(cs.root(20785), whole.root(20785));
    }
}
