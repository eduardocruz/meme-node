//! `meme-node verify-all`: runs, in Rust, every VERIFIER.md check (spec `VERIFIER.md`, ids B1.. T6) for which this
//! repo has code and prints one table (id, passed/total, status). Checks with no Rust code are listed as
//! `python-only` (or `decoded-only` / `missing` when the spec itself says nothing in the archive exercises them), so
//! the gaps stay visible. The existing modules do the work; this file only wires data in and counts results. The
//! cheap block-level checks that had no Rust code (B1-B8 over the whole of `bodies-all`, canonical parent links,
//! section limits, results root with the per-tx RU search, PoP and rejoin signatures) are implemented here.
//!
//! Inputs: `--data` is the spec repo's `spec/data` (headers, `bodies-all/*.gz`, rosters, canonical chain, anchor,
//! live roster, mixes, finality records). `--sf` is an optional directory of state fixtures (snapshot, commit log,
//! beside); any state file missing there falls back to `<data>/state-full`, then to `testdata/state-full`.
//! Read-only: nothing is written except a temporary working directory, removed at the end, and `--report`.
use crate::body::{body_root, parse_body, results_root, Body};
use crate::hash::*;
use crate::header::{block_root, parse_header, Header};
use crate::{auth, bls, tx};
use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::time::Instant;

pub struct Opts {
    pub data: PathBuf,
    pub sf: Option<PathBuf>,
    /// Only these check ids (empty = all).
    pub only: Vec<String>,
    pub threads: usize,
    pub report: Option<PathBuf>,
}

#[derive(Serialize, Clone, Debug)]
pub struct Row {
    pub id: String,
    pub name: String,
    /// `rust` (computed here), `python-only`, `decoded-only` or `missing`.
    pub tool: String,
    pub passed: u64,
    pub total: u64,
    /// PASS, PARTIAL (short of total, and the spec documents the gap), FAIL, ERROR (inputs unusable), NO-DATA,
    /// PYTHON-ONLY, DECODED-ONLY, MISSING.
    pub status: String,
    pub note: String,
    pub seconds: f64,
}

#[derive(Serialize)]
pub struct Summary {
    pub rows: usize,
    pub pass: usize,
    pub partial: usize,
    pub fail: usize,
    pub error: usize,
    pub not_rust: usize,
}

#[derive(Serialize)]
pub struct Report {
    pub data: String,
    pub sf: Option<String>,
    pub summary: Summary,
    pub rows: Vec<Row>,
}

/// (id, name, what VERIFIER.md says when there is no Rust code: tool kind, note)
const CATALOG: &[(&str, &str, &str, &str)] = &[
    ("B1", "Header parse, header-fields hash, block root", "", ""),
    ("B2", "Body root (f9) and body_len (f11)", "", ""),
    ("B3", "Section 1 context item equals header", "", ""),
    ("B4", "Rule at slot, canonical parent links, increasing slots", "", ""),
    ("B5", "Body section limits per rule", "", ""),
    ("B6", "Results root, fee and RU of BalanceTransfer", "", ""),
    ("B7", "Tx decode, txId, sender recovery, tx rules", "", ""),
    ("B8", "Section 4 auth items: grant sig, PoP, rejoin", "", ""),
    ("B9", "Non-transfer ops (25 executable)", "decoded-only", "no such op in the archive; opschema decodes wire layouts, nothing to reproduce on"),
    ("B10", "Section 5 fault items", "decoded-only", "no section 5 item in the archive"),
    ("S1", "Block proposal signature (ChainProposal.v1)", "", ""),
    ("S2", "RANDAO reveal signature (ChainRandao.v1)", "", ""),
    ("S3", "Every block's signature and reveal verified", "", ""),
    ("S4", "Vote aggregate BLS over committee seats", "", ""),
    ("S5", "TDH attest BLS over the bitmap keys", "", ""),
    ("C1", "RANDAO mix fold vs stored mixes", "", ""),
    ("C2", "Committees: seed, shuffle, cut, seat order", "", ""),
    ("C3", "Roster root of each day equals vote x", "", ""),
    ("C4", "Roster derived by rule (22:00 fix, 0c17)", "", ""),
    ("C5", "Primary proposer draw (primary or rank-1 backup)", "", ""),
    ("C6", "Backup proposer (rank 1), roster-slot mode", "", ""),
    ("C7", "proposer_valid rule", "", ""),
    ("C7s", "proposer_valid of stored side blocks (parent-chain mix)", "", ""),
    ("C8", "FFG epoch step", "", ""),
    ("C9", "Fork choice (LMD-GHOST)", "", ""),
    ("C10", "Votes::apply validity", "", ""),
    ("R1", "State root formula (stored state vs header)", "", ""),
    ("R2", "Beside accumulators from bodies alone", "", ""),
    ("R3", "Root after each block from the real commits", "", ""),
    ("R4", "Per-block write set predicted from pre-state", "", ""),
    ("R5", "Forward prediction past the last commit", "", ""),
    ("R6", "state_root of heights < 37415", "missing", "no state before commit 37414 in the archive; header-authenticated only"),
    ("R7", "Genesis state and the height-0 root", "decoded-only", "root not reproduced in ~125,000 variants (spec VERIFIER section 4)"),
    ("T1", "TDH v1.4 recomputation (124 vectors)", "", ""),
    ("T2", "Daily item fields, cycle root", "", ""),
    ("T3", "Settlement walk and payout writes", "", ""),
    ("T4", "Ethereum ingestion: cutoff, floors, history_root", "", ""),
    ("T5", "Fee market update", "", ""),
    ("T6", "Rule params per version v1-v5 as effects on blocks", "", ""),
];

fn mk(id: &str, passed: u64, total: u64, gap: Option<&str>, note: String) -> Row {
    let status = if total == 0 {
        "NO-DATA"
    } else if passed == total {
        "PASS"
    } else if gap.is_some() {
        "PARTIAL"
    } else {
        "FAIL"
    };
    let note = match (gap, passed == total) {
        (Some(g), false) => format!("{note}{}known gap: {g}", if note.is_empty() { "" } else { "; " }),
        _ => note,
    };
    Row { id: id.into(), name: catalog_name(id).into(), tool: "rust".into(), passed, total, status: status.into(), note, seconds: 0.0 }
}

fn err_row(id: &str, e: &anyhow::Error) -> Row {
    Row { id: id.into(), name: catalog_name(id).into(), tool: "rust".into(), passed: 0, total: 0, status: "ERROR".into(), note: format!("{e:#}"), seconds: 0.0 }
}

fn catalog_name(id: &str) -> &'static str {
    CATALOG.iter().find(|c| c.0 == id).map(|c| c.1).unwrap_or("")
}

// ---------------------------------------------------------------------------------------------- inputs

fn first_existing(c: &[PathBuf]) -> Option<PathBuf> {
    c.iter().find(|p| p.exists()).cloned()
}

fn crate_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// Remove the working directory at the end, whatever happens.
struct TempDir(PathBuf);
impl Drop for TempDir {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).ok();
    }
}

fn chunk_start(p: &Path) -> u64 {
    p.file_name().and_then(|n| n.to_str()).and_then(|n| n.strip_prefix("bodies-")).and_then(|n| n.split('-').next()).and_then(|n| n.parse().ok()).unwrap_or(0)
}

fn chunk_end(p: &Path) -> u64 {
    p.file_name().and_then(|n| n.to_str()).and_then(|n| n.split('-').nth(2)).and_then(|n| n.split('.').next()).and_then(|n| n.parse().ok()).unwrap_or(u64::MAX)
}

fn body_chunks(data: &Path) -> Result<Vec<PathBuf>> {
    let v = crate::data::body_chunk_files(data)?;
    if v.is_empty() {
        bail!("no bodies-*.gz in {}", data.join("bodies-all").display());
    }
    Ok(v)
}

#[derive(Deserialize)]
struct Line {
    height: u64,
    slot: u64,
    root: String,
    header: String,
    body: String,
}

struct Blk {
    height: u64,
    slot: u64,
    root: String,
    header: Vec<u8>,
    body: Vec<u8>,
    hdr: Option<Header>,
    parsed: Option<Body>,
    broot: Option<B32>,
}

/// Every stored block (forks and header-only rows included); writes the concatenated JSON lines to `concat` for
/// the tools that read one body file.
fn load_corpus(data: &Path, concat: &Path) -> Result<Vec<Blk>> {
    use std::io::{Read, Write};
    let mut out = Vec::new();
    let mut w = std::io::BufWriter::new(std::fs::File::create(concat)?);
    for f in body_chunks(data)? {
        let mut s = String::new();
        flate2::read::GzDecoder::new(std::fs::File::open(&f)?).read_to_string(&mut s).with_context(|| format!("reading {}", f.display()))?;
        w.write_all(s.as_bytes())?;
        if !s.ends_with('\n') {
            w.write_all(b"\n")?;
        }
        for l in s.lines().filter(|l| !l.trim().is_empty()) {
            let d: Line = serde_json::from_str(l)?;
            let header = unhex(&d.header)?;
            let body = unhex(&d.body)?;
            let hdr = parse_header(&header).ok();
            let parsed = if body.is_empty() { None } else { parse_body(&body).ok() };
            let broot = hdr.as_ref().map(block_root);
            out.push(Blk { height: d.height, slot: d.slot, root: d.root.to_lowercase(), header, body, hdr, parsed, broot });
        }
    }
    w.flush()?;
    Ok(out)
}

/// Merge state fixture directories into one (symlinks): `--sf` first, then `<data>/state-full`, then `testdata/state-full`.
fn merged_state_dir(tmp: &Path, sf: Option<&Path>, data: &Path) -> Result<PathBuf> {
    let dir = tmp.join("state");
    std::fs::create_dir_all(&dir)?;
    let mut srcs: Vec<PathBuf> = Vec::new();
    if let Some(s) = sf {
        srcs.push(s.to_path_buf());
    }
    srcs.push(data.join("state-full"));
    srcs.push(crate_root().join("testdata/state-full"));
    for s in srcs {
        let Ok(rd) = std::fs::read_dir(&s) else { continue };
        for e in rd.flatten() {
            let p = e.path();
            let dst = dir.join(e.file_name());
            if p.is_file() && !dst.exists() {
                #[cfg(unix)]
                std::os::unix::fs::symlink(&p, &dst)?;
                #[cfg(not(unix))]
                std::fs::copy(&p, &dst).map(|_| ())?;
            }
        }
    }
    Ok(dir)
}

fn schedule(data: &Path, state: &Path) -> Result<Vec<crate::state::SchedEntry>> {
    let p = first_existing(&[data.join("../extracted/genesis/schedule-v1-v5.bin"), state.join("schedule-v1-v5.bin"), crate_root().join("testdata/state-full/schedule-v1-v5.bin")]).ok_or_else(|| anyhow!("schedule-v1-v5.bin not found"))?;
    crate::state::parse_schedule(&std::fs::read(p)?)
}

// ---------------------------------------------------------------------------------------------- B1..B8

const GENESIS_MS: u64 = 1_794_571_200_000;
const NATIVE: &str = "805b35235135136ad5839eac3681ad25542413fad4eb1b6d19e9f491d047872e";

fn res_of(h: &Header, kind: u8) -> Option<(u64, u128)> {
    h.resources.iter().find(|r| r.0 == kind).map(|r| (r.1, r.2))
}

/// DFS over per-tx RU choices (history_check.py `solve`): the RU list whose results root equals the header's.
fn solve(ids: &[B32], nonces: &[u64], total: u64, p1: u128, p2: u128, target: &B32) -> Option<Vec<u128>> {
    const NEW: [[u128; 3]; 2] = [[152600, 175250, 157100], [145300, 167950, 157100]];
    let cand: Vec<&[u128; 3]> = nonces.iter().map(|n| &NEW[(*n > 0) as usize]).collect();
    let n = ids.len();
    let mut sufmin = vec![0i128; n + 1];
    let mut sufmax = vec![0i128; n + 1];
    for i in (0..n).rev() {
        sufmin[i] = sufmin[i + 1] + *cand[i].iter().min().unwrap() as i128;
        sufmax[i] = sufmax[i + 1] + *cand[i].iter().max().unwrap() as i128;
    }
    #[allow(clippy::too_many_arguments)]
    fn rec(i: usize, left: i128, acc: &mut Vec<u128>, cand: &[&[u128; 3]], sufmin: &[i128], sufmax: &[i128], ids: &[B32], p1: u128, p2: u128, target: &B32) -> bool {
        if i == ids.len() {
            if left != 0 {
                return false;
            }
            let rs: Vec<(B32, u128, u128, u128, u128)> = ids.iter().zip(acc.iter()).map(|(t, c)| (*t, 0, 0, 342 * p1 + c * p2, *c)).collect();
            return results_root(&rs) == *target;
        }
        if left < sufmin[i] || left > sufmax[i] {
            return false;
        }
        for c in cand[i] {
            acc.push(*c);
            if rec(i + 1, left - *c as i128, acc, cand, sufmin, sufmax, ids, p1, p2, target) {
                return true;
            }
            acc.pop();
        }
        false
    }
    let mut acc = Vec::new();
    rec(0, total as i128, &mut acc, &cand, &sufmin, &sufmax, ids, p1, p2, target).then_some(acc)
}

/// Canonical chain: ancestors of the tip (highest height, latest slot) by parent links, as corpus indices, genesis first.
fn canonical_chain(corpus: &[Blk]) -> Vec<usize> {
    let by_root: HashMap<B32, usize> = corpus.iter().enumerate().filter_map(|(i, b)| b.broot.map(|r| (r, i))).collect();
    let tip = corpus.iter().enumerate().filter(|(_, b)| b.hdr.is_some()).max_by_key(|(_, b)| (b.height, b.slot)).map(|x| x.0);
    let mut chain: Vec<usize> = Vec::new();
    let mut cur = tip;
    while let Some(i) = cur {
        chain.push(i);
        cur = corpus[i].hdr.as_ref().and_then(|h| by_root.get(&h.parent).copied());
        if chain.len() > corpus.len() {
            break;
        }
    }
    chain.reverse();
    chain
}

/// Rule params in force at `rule` (schedule entries 1..=rule applied in order, later entries override).
pub fn params_at(ents: &[crate::state::SchedEntry], rule: u32) -> BTreeMap<u16, Vec<u8>> {
    let mut m = BTreeMap::new();
    for e in ents.iter().filter(|e| e.version <= rule) {
        for (id, v) in &e.params {
            m.insert(*id, v.clone());
        }
    }
    m
}

/// FeeResource of params 0x711 / 0x712: kind u8, u16 (6), u64 target per slot, u64 max per block, u128 min base fee, u16 den.
pub struct FeeRes {
    pub kind: u8,
    pub target: u128,
    pub max: u128,
    pub min: u128,
    pub den: u128,
}

pub fn fee_res(v: &[u8]) -> Option<FeeRes> {
    (v.len() == 37).then(|| FeeRes { kind: v[0], target: be(&v[3..11]), max: be(&v[11..19]), min: be(&v[19..35]), den: be(&v[35..37]) })
}

/// `FeeResource::next_base_fee` 0x10335b980 [BIN]; None = the two error cases (used > max, elapsed 0).
pub fn next_base_fee(r: &FeeRes, price: u128, used: u128, elapsed: u128) -> Option<u128> {
    const MAXP: u128 = 21_000_000_000 * 1_000_000_000_000_000_000;
    if used > r.max || elapsed == 0 {
        return None;
    }
    let tt = r.max.min(r.target * elapsed);
    Some(if used > tt { MAXP.min(price + 1u128.max(price * (used - tt) / (tt * r.den))) } else { r.min.max(price - price * (tt - used) / (tt * r.den)) })
}

/// T6, second half: parameters of each rule version (cumulative schedule entries, `params_at`) as effects on the blocks of that version, beyond
/// the section limits, price floors and tx rules. Every check reads its value from the schedule entry in force at the block's rule and is skipped
/// for a rule whose entries do not register the parameter (the struct default of the binary is not in the archive). Returns (ok, total, per-effect text).
fn t6_effects(ents: &[crate::state::SchedEntry], corpus: &[Blk]) -> (u64, u64, String) {
    let pcache: BTreeMap<u32, BTreeMap<u16, Vec<u8>>> = (1..=ents.len() as u32).map(|r| (r, params_at(ents, r))).collect();
    let pu = |rule: u32, id: u16| -> Option<u64> { pcache.get(&rule)?.get(&id).filter(|v| !v.is_empty() && v.len() <= 8).map(|v| v.iter().fold(0u64, |a, b| (a << 8) | *b as u64)) };
    let mut eff: BTreeMap<&'static str, (u64, u64)> = BTreeMap::new();
    let mut add = |name: &'static str, good: bool| {
        let e = eff.entry(name).or_default();
        e.1 += 1;
        e.0 += good as u64;
    };
    for b in corpus.iter().filter(|b| b.parsed.is_some() && b.height > 0) {
        let (Some(h), Some(p)) = (b.hdr.as_ref(), b.parsed.as_ref()) else { continue };
        let rule = h.rule;
        let sec = |id: u16| -> Vec<&Vec<u8>> { p.sections.iter().filter(|s| s.0 == id).flat_map(|s| s.1.iter()).collect() };
        let spe = pu(rule, 0x102);
        // slotMs 0x101 / slotsPerEpoch 0x102: the section 1 time fields of the block
        if let (Some(slot_ms), Some(spe)) = (pu(rule, 0x101), spe) {
            if let Some(s1) = sec(1).first().filter(|i| i.len() == 128) {
                let (sl, ms, ep) = (be(&s1[0..8]) as u64, be(&s1[8..16]) as u64, be(&s1[16..24]) as u64);
                add("slotMs+slotsPerEpoch (section 1 ms, epoch)", ms == GENESIS_MS + slot_ms * sl && ep == sl / spe);
            }
        }
        // blockMaxBytes 0x201: the body of every block fits
        if let Some(mx) = pu(rule, 0x201) {
            add("blockMaxBytes (body_len)", h.body_len as u64 <= mx);
        }
        // votes: committeeCap 0x401 (seats per vote item) and voteInclusionEpochs 0x404 (inclusion epoch - vote epoch)
        if let Some(spe) = spe {
            let block_epoch = h.slot / spe;
            for it in sec(3) {
                let Ok(v) = crate::votes::parse_vote(it) else { continue };
                if let Some(cap) = pu(rule, 0x401) {
                    add("committeeCap (seats per vote)", v.seats.len() as u64 <= cap);
                }
                if let Some(w) = pu(rule, 0x404) {
                    let ve = v.slot / spe;
                    add("voteInclusionEpochs (vote epoch <= block epoch < vote epoch + n)", ve <= block_epoch && block_epoch < ve + w);
                }
            }
        }
        // section 4 grants: maxValidatorKeysPerAccount 0x405
        if let Some(mx) = pu(rule, 0x405) {
            for it in sec(4).into_iter().filter(|i| i.len() >= 74 && be(&i[0..2]) == 2) {
                add("maxValidatorKeysPerAccount (keys of a section 4 grant)", be(&it[70..74]) as u64 <= mx);
            }
        }
        // TDH items: tdhAttestItemsMax 0x0a06 per block, tdhAttestKeysMax 0x0a07 (bitmap bits), tdhApplyFromMs 0x0a01 (daily item not before this offset into the UTC day)
        let s2 = sec(2);
        let attests: Vec<&&Vec<u8>> = s2.iter().filter(|i| i.len() >= 87 && be(&i[0..2]) == 2).collect();
        if let Some(mx) = pu(rule, 0x0a06).filter(|_| !attests.is_empty()) {
            add("tdhAttestItemsMax (kind 2 items per block, blocks that carry one)", attests.len() as u64 <= mx);
        }
        if let Some(mx) = pu(rule, 0x0a07) {
            for it in &attests {
                add("tdhAttestKeysMax (bitmap bytes * 8 <= max)", be(&it[83..87]) as u64 * 8 <= mx);
            }
        }
        if let (Some(from), Some(s1)) = (pu(rule, 0x0a01), sec(1).first().filter(|i| i.len() == 128)) {
            let ms = be(&s1[8..16]) as u64;
            for _ in s2.iter().filter(|i| i.len() >= 6 && be(&i[0..2]) == 1) {
                add("tdhApplyFromMs (daily item at or after the offset into the UTC day)", ms % 86_400_000 >= from);
            }
        }
    }
    // schedule values the replays and the proposer code take as constants: each must be what the schedule says in every rule that registers it
    for rule in 1..=ents.len() as u32 {
        if let Some(v) = pu(rule, 0x407) {
            add("rosterFixMs == 22:00 fix of the roster replay", v == 79_200_000);
        }
        if let Some(v) = pu(rule, 0x508) {
            add("leaseMs == 7 days of the roster replay", v == 604_800_000);
        }
        if let Some(v) = pu(rule, 0x507) {
            add("activeWindowMs == 1 day of the roster replay", v == 86_400_000);
        }
        let w = pu(rule, 0x40c).unwrap_or(0);
        add("proposerWindowEpochs: > 0 exactly when the proposer code uses the window, == WINDOW_LEN", (w > 0) == crate::consensus::proposer::window_on(rule) && (w == 0 || w == crate::consensus::proposer::WINDOW_LEN));
        add("backupDelayMs > 0 exactly when the proposer code has backups", (pu(rule, 0x105).unwrap_or(0) > 0) == crate::consensus::proposer::has_backup_rule(rule));
        if let Some(v) = pu(rule, 0x404) {
            add("voteInclusionEpochs == the constant of the proposer window", v == crate::consensus::proposer::VOTE_INCLUSION_EPOCHS);
        }
    }
    let (ok, tot) = eff.values().fold((0, 0), |a, e| (a.0 + e.0, a.1 + e.1));
    let note = eff.iter().map(|(k, (o, t))| format!("{k} {o}/{t}")).collect::<Vec<_>>().join("; ");
    (ok, tot, note)
}

/// T5 (fee market: base fee update replayed over every canonical transition) and T6 (rule params of each version as
/// effects on blocks). Params come from the embedded schedule, not from constants.
fn fee_and_rules(want: &dyn Fn(&[&str]) -> bool, ents: &[crate::state::SchedEntry], corpus: &[Blk], rows: &mut Vec<Row>) {
    let chain: Vec<&Blk> = canonical_chain(corpus).into_iter().map(|i| &corpus[i]).collect();
    let pcache: BTreeMap<u32, BTreeMap<u16, Vec<u8>>> = (1..=ents.len() as u32).map(|r| (r, params_at(ents, r))).collect();
    let res = |rule: u32, pid: u16| pcache.get(&rule).and_then(|m| m.get(&pid)).and_then(|v| fee_res(v));
    if want(&["T5"]) {
        let (mut ok, mut tot, mut used_pos, mut over_target, mut discr, mut gap_ge2) = (0u64, 0u64, 0u64, 0u64, 0u64, 0u64);
        for h in 0..chain.len().saturating_sub(1) {
            let (Some(a), Some(b)) = (chain[h].hdr.as_ref(), chain[h + 1].hdr.as_ref()) else { continue };
            // elapsed = slot - parent slot of block h (exec::end::end_of_block); the genesis block has no parent: 1
            let gap = if h == 0 { 1 } else { chain[h - 1].hdr.as_ref().map_or(1, |p| (a.slot - p.slot) as u128) };
            gap_ge2 += (gap >= 2) as u64;
            for (kind, pid) in [(1u8, 0x711u16), (2, 0x712)] {
                let (Some(r), Some((used, price)), Some((_, nx))) = (res(a.rule, pid), res_of(a, kind), res_of(b, kind)) else { continue };
                tot += 1;
                let e_gap = next_base_fee(&r, price, used as u128, gap);
                ok += (r.kind == kind && e_gap == Some(nx)) as u64;
                discr += (e_gap != next_base_fee(&r, price, used as u128, 1)) as u64;
                used_pos += (used > 0) as u64;
                over_target += (used as u128 > r.target) as u64;
            }
        }
        rows.push(mk("T5", ok, tot, None, format!("{tot} base-fee transitions (both resources, every canonical block, elapsed = slot gap, {gap_ge2} blocks with gap >= 2): floor, target, max, den from schedule params 0x711/0x712 of the block's rule; {used_pos} with used > 0 (all clamp at the floor), {over_target} with used > target, {discr} where elapsed > 1 changes the price; the increase path and the elapsed multiplier never act on chain (unit tests only)")));
    }
    if want(&["T6"]) {
        let native = |rule: u32| pcache.get(&rule).and_then(|m| m.get(&0x909)).map(|v| hex::encode(v));
        let limits = |rule: u32| -> BTreeMap<u16, (u64, u64)> { pcache.get(&rule).into_iter().flat_map(|m| m.iter()).filter(|(pid, v)| (0x211..=0x21c).contains(*pid) && v.len() >= 14).map(|(pid, v)| (pid - 0x210, (be(&v[0..2]) as u64, be(&v[2..6]) as u64))).collect() };
        let (mut ok, mut tot) = (0u64, 0u64);
        let (mut n_sec, mut n_price, mut n_tx, mut n_unparam, mut rules_seen) = (0u64, 0u64, 0u64, 0u64, std::collections::BTreeSet::new());
        for b in corpus.iter().filter(|b| b.parsed.is_some() && b.height > 0) {
            let (Some(h), Some(p)) = (b.hdr.as_ref(), b.parsed.as_ref()) else { continue };
            rules_seen.insert(h.rule);
            // a rule the schedule file does not carry (rule 6, 0.28.0) has no parameters to check against: counted as not checked, not as a failure
            if !pcache.contains_key(&h.rule) {
                n_unparam += 1;
                continue;
            }
            let lim = limits(h.rule);
            for (sid, items) in &p.sections {
                tot += 1;
                n_sec += 1;
                ok += lim.get(sid).is_some_and(|(mi, mb)| items.len() as u64 <= *mi && items.iter().map(|i| i.len() as u64).sum::<u64>() <= *mb) as u64;
            }
            // header prices respect the floor of the rule, and the bytes resource used equals the section-6 bytes
            for (kind, pid) in [(1u8, 0x711u16), (2, 0x712)] {
                tot += 1;
                n_price += 1;
                ok += (res(h.rule, pid).zip(res_of(h, kind)).is_some_and(|(r, (_, price))| price >= r.min)) as u64;
            }
            let txs: Vec<&Vec<u8>> = p.sections.iter().filter(|s| s.0 == 6).flat_map(|s| &s.1).collect();
            tot += 1;
            n_price += 1;
            ok += (res_of(h, 1).is_some_and(|(used, _)| used == txs.iter().map(|t| t.len() as u64).sum::<u64>())) as u64;
            for t in txs {
                tot += 1;
                n_tx += 1;
                let good = (|| -> Option<bool> {
                    let x = tx::parse_tx(t).ok()?;
                    let tx::Op::Transfer(tr) = &x.op else { return Some(false) };
                    Some(Some(hex::encode(tr.asset_id)) == native(h.rule) && x.env.rule_version == h.rule && t.len() <= 4096 && (1..=21 * 10u128.pow(27)).contains(&tr.amount))
                })()
                .unwrap_or(false);
                ok += good as u64;
            }
        }
        let (eo, et, en) = t6_effects(ents, corpus);
        rows.push(mk("T6", ok + eo, tot + et, None, format!("params of rule versions {:?} from the embedded schedule applied cumulatively: {n_sec} section limits (0x211-0x21c), {n_price} header price floors / used bytes (0x711/0x712), {n_tx} tx rules (native asset 0x909, ruleVersion == rule, cap, len), {n_unparam} blocks under rules without parameters in the schedule file (rule 6) not checked; the binary-derived 64-param table of rules_full.py is not in the archive and stays python-only. Further param effects ({eo}/{et}, values from the schedule entry in force): {en}", rules_seen)));
    }
}

fn blocks_group(want: &dyn Fn(&[&str]) -> bool, data: &Path, state: &Path, corpus: &[Blk], rows: &mut Vec<Row>) {
    let n_all = corpus.len() as u64;
    let with_body: Vec<&Blk> = corpus.iter().filter(|b| b.parsed.is_some()).collect();

    if want(&["B1"]) {
        let ok = corpus
            .iter()
            .filter(|b| {
                b.hdr.as_ref().is_some_and(|h| h.size == b.header.len() && h.network == NETWORK_ID && h.height == b.height && h.slot == b.slot) && b.broot.map(|r| hex0x(&r)) == Some(b.root.clone())
            })
            .count() as u64;
        rows.push(mk("B1", ok, n_all, None, format!("{n_all} stored headers (forks included): parse, network id, height/slot, block root == listed root")));
    }
    if want(&["B2"]) {
        let ok = with_body
            .iter()
            .filter(|b| {
                let (Some(h), Some(p)) = (&b.hdr, &b.parsed) else { return false };
                p.trailing.len() == 2 && h.body_len as usize == b.body.len() && body_root(&p.sections).is_ok_and(|r| r == h.body_root)
            })
            .count() as u64;
        rows.push(mk("B2", ok, with_body.len() as u64, None, format!("{} bodies: body_len (f11), 2 trailing tag bytes, body root == f9; {} header-only rows skipped", with_body.len(), n_all - with_body.len() as u64)));
    }
    if want(&["B3"]) {
        // the genesis block (height 0) has an empty body: no context item
        let ctx: Vec<&&Blk> = with_body.iter().filter(|b| b.height > 0).collect();
        let ok = ctx
            .iter()
            .filter(|b| {
                let (Some(h), Some(p)) = (&b.hdr, &b.parsed) else { return false };
                let Some((_, items)) = p.sections.iter().find(|s| s.0 == 1) else { return false };
                if items.len() != 1 || items[0].len() != 128 {
                    return false;
                }
                let s1 = &items[0];
                let (sl, ms, ep) = (be(&s1[0..8]) as u64, be(&s1[8..16]) as u64, be(&s1[16..24]) as u64);
                sl == h.slot && ms == GENESIS_MS + 30_000 * sl && ep == sl / 8 && be(&s1[24..28]) as u64 == ms / 86_400_000 && be(&s1[28..32]) as u32 == h.rule && s1[32..64] == h.parent
            })
            .count() as u64;
        rows.push(mk("B3", ok, ctx.len() as u64, None, "section 1 (slot, ms, epoch, day, rule, parent) == header; genesis block (empty body) excluded".into()));
    }
    if want(&["B4"]) {
        match schedule(data, state) {
            Err(e) => rows.push(err_row("B4", &e)),
            Ok(ents) => {
                let acts: Vec<u64> = crate::fork_schedule::activation_slots_with_observed(&ents.iter().map(|e| e.a).collect::<Vec<_>>());
                let rule_ok = corpus.iter().filter(|b| b.hdr.as_ref().is_some_and(|h| h.rule as usize == acts.iter().filter(|a| **a <= h.slot).count())).count() as u64;
                let chain = canonical_chain(corpus);
                let links_total = chain.len().saturating_sub(1) as u64;
                let links_ok = chain.windows(2).filter(|w| corpus[w[1]].height == corpus[w[0]].height + 1 && corpus[w[1]].slot > corpus[w[0]].slot).count() as u64;
                // the stored canonical list (canonical-chain.txt) must agree with the derived chain
                let (mut c_ok, mut c_tot) = (0u64, 0u64);
                if let Ok(txt) = std::fs::read_to_string(data.join("canonical-chain.txt")) {
                    let at: HashMap<u64, usize> = chain.iter().map(|i| (corpus[*i].height, *i)).collect();
                    for l in txt.lines().filter(|l| !l.starts_with('#') && !l.trim().is_empty()) {
                        let f: Vec<&str> = l.split_whitespace().collect();
                        if f.len() < 3 {
                            continue;
                        }
                        c_tot += 1;
                        if let (Ok(h), Ok(s)) = (f[0].parse::<u64>(), f[1].parse::<u64>()) {
                            if at.get(&h).is_some_and(|i| corpus[*i].slot == s && corpus[*i].root == format!("0x{}", f[2].to_lowercase())) {
                                c_ok += 1;
                            }
                        }
                    }
                }
                rows.push(mk(
                    "B4",
                    rule_ok + links_ok + c_ok,
                    n_all + links_total + c_tot,
                    None,
                    format!("rule == schedule rule at slot {rule_ok}/{n_all}; canonical parent links with height+1 and increasing slot {links_ok}/{links_total} (chain {} blocks); canonical-chain.txt agrees {c_ok}/{c_tot}", chain.len()),
                ));
            }
        }
    }
    if want(&["B5"]) {
        match schedule(data, state) {
            Err(e) => rows.push(err_row("B5", &e)),
            Ok(ents) => {
                let mut lim: BTreeMap<u16, (u64, u64)> = BTreeMap::new();
                for (pid, v) in &ents[0].params {
                    if (0x211..=0x21c).contains(pid) && v.len() >= 14 {
                        lim.insert(pid - 0x210, (be(&v[0..2]) as u64, be(&v[2..6]) as u64));
                    }
                }
                let (mut ok, mut tot) = (0u64, 0u64);
                for b in &with_body {
                    for (sid, items) in &b.parsed.as_ref().unwrap().sections {
                        tot += 1;
                        if lim.get(sid).is_some_and(|(mi, mb)| items.len() as u64 <= *mi && items.iter().map(|i| i.len() as u64).sum::<u64>() <= *mb) {
                            ok += 1;
                        }
                    }
                }
                rows.push(mk("B5", ok, tot, None, format!("section items <= max_items and bytes <= max_bytes of schedule entry 1 (params 0x211-0x21c, {} sections)", lim.len())));
            }
        }
    }
    if want(&["R2"]) {
        let chain: Vec<(u64, B32, &Body)> = canonical_chain(corpus).into_iter().filter(|i| corpus[*i].height >= 1).filter_map(|i| Some((corpus[i].height, corpus[i].broot?, corpus[i].parsed.as_ref()?))).collect();
        match crate::beside::check(&chain, &state.join("beside-by-block.jsonl.gz")) {
            Err(e) => rows.push(err_row("R2", &e)),
            Ok(r) => rows.push(mk(
                "R2",
                r.all_match,
                r.exported,
                None,
                format!("{} blocks from empty genesis: {} TxHistory pushes, {} TdhCycleAcc pushes; exported Besides equal: TxHistory {}, TdhCycleAcc {}, b32 {} (first diff {:?})", r.blocks, r.tx_pushes, r.cycle_pushes, r.tx_match, r.tdh_match, r.b32_match, r.first_diff),
            )),
        }
    }
    if want(&["T5", "T6"]) {
        match schedule(data, state) {
            Err(e) => {
                rows.push(err_row("T5", &e));
                rows.push(err_row("T6", &e));
            }
            Ok(ents) => fee_and_rules(want, &ents, corpus, rows),
        }
    }
    if want(&["C3"]) {
        let r = (|| -> Result<(u64, u64, String)> {
            let live = crate::state::load_records(&std::fs::read_to_string(state.join("state-live.txt"))?)?;
            let stored: BTreeMap<u64, B32> = live.iter().filter(|(k, v)| k.len() == 6 && k[0] == 0x0c && k[1] == 0x17 && v.len() >= 36).map(|(k, v)| (be(&k[2..6]) as u64, v[4..36].try_into().unwrap())).collect();
            // vote field x of every vote, by the UTC day of the vote's slot
            let (mut ok, mut tot) = (0u64, 0u64);
            let mut votes_by_day: BTreeMap<u64, (u64, u64)> = BTreeMap::new();
            for b in corpus.iter().filter(|b| b.parsed.is_some()) {
                for (sid, items) in &b.parsed.as_ref().unwrap().sections {
                    if *sid != 3 {
                        continue;
                    }
                    for it in items {
                        let Ok(v) = crate::votes::parse_vote(it) else { continue };
                        let d = 20770 + (v.slot + 1440) / 2880;
                        if let Some(root) = stored.get(&d) {
                            let e = votes_by_day.entry(d).or_default();
                            e.0 += (v.x == *root) as u64;
                            e.1 += 1;
                        }
                    }
                }
            }
            for (a, n) in votes_by_day.values() {
                ok += a;
                tot += n;
            }
            // recompute the root from the entries of day 20784 (roster-current-20784.json): leaf, MerkleSum tree, W, X, F
            let rj: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(data.join("roster-current-20784.json"))?)?;
            let mut es: Vec<crate::roster_derive::Entry> = Vec::new();
            for kj in rj["keys"].as_array().ok_or_else(|| anyhow!("no keys"))? {
                let mut acct = [0u8; 32];
                acct[12..].copy_from_slice(&unhex(kj["account"].as_str().unwrap_or(""))?);
                es.push(crate::roster_derive::Entry { key_id: unhex32(kj["key_id"].as_str().unwrap_or(""))?, account: acct, weight: kj["weight"].as_str().unwrap_or("0").parse()?, first: kj["first"].as_bool().unwrap_or(false), active: kj["active"].as_bool().unwrap_or(false) });
            }
            es.sort_by_key(|e| e.key_id);
            let (rec, root, counts) = crate::roster_derive::roster_record(20784, &es);
            let mut kk = vec![0x0c, 0x17];
            kk.extend(20784u32.to_be_bytes());
            let st = live.get(&kk);
            let rec_ok = st.is_some_and(|v| v.len() >= rec.len() - 1 && v[4..rec.len() - 1] == rec[4..rec.len() - 1]);
            tot += 2;
            ok += (st.is_some_and(|v| v[4..36] == root)) as u64 + rec_ok as u64;
            Ok((ok, tot, format!("vote x == stored 0c17 rosterRoot for {} days ({} votes: {}); day 20784 root recomputed from its {} entries (n, accounts, W, X, F = {:?}) equals the stored 0c17 record: {rec_ok}; the other days (VERIFIER C3: 16 days) need the python genesis replay and stay python-only", votes_by_day.len(), votes_by_day.values().map(|x| x.1).sum::<u64>(), votes_by_day.iter().map(|(d, x)| format!("{d}:{}/{}", x.0, x.1)).collect::<Vec<_>>().join(" "), es.len(), counts)))
        })();
        match r {
            Ok((p, n, note)) => rows.push(mk("C3", p, n, Some("the roster entries of days other than 20784 come from the python genesis replay (roster_replay.py, VERIFIER C3 16/16 days), not in Rust"), note)),
            Err(e) => rows.push(err_row("C3", &e)),
        }
    }
    if want(&["R5"]) {
        let r = (|| -> Result<crate::forward_tail::Report> {
            let last = 38438u64;
            let chain: Vec<(u64, &Header, B32, Option<&Body>)> = canonical_chain(corpus).into_iter().filter(|i| corpus[*i].height >= 38240).filter_map(|i| Some((corpus[i].height, corpus[i].hdr.as_ref()?, corpus[i].broot?, corpus[i].parsed.as_ref()))).collect();
            crate::forward_tail::check(&chain, state, last, &state.join("state-snap-38438-families.txt"))
        })();
        match r {
            Ok(r) => {
                let (p, n) = r.counts();
                let unch: Vec<String> = r.unchanged.iter().map(|(f, (a, b))| format!("{f} {a}/{b}")).collect();
                rows.push(mk("R5", p, n, None, format!("heights {}..{} ({} blocks) predicted from bodies alone on the replayed state after 38240, day-20785 roster of {} keys from the 22:00 fix state; {} vote items ({} with a valid target), {} credits, {} repeated seats, {} burned; vs the real families at commit {}: 0c12 t_last {}/{}, section-4 grants {}/{}, 0c12 other fields {}/{}, unchanged {} ; vote aggregates BLS-verified against the rebuilt committees {}/{}; mismatches {:?}; the state root itself cannot be recomputed (families 0901, 0910, 0913, 0d.. are not in the snapshot export)", r.first_height, r.last_height, r.tail_blocks, r.roster_n, r.vote_items, r.vote_items_valid_target, r.credits, r.seat_repeats, r.seats_burned_invalid_target, r.last_height, r.tlast_ok, r.tlast_total, r.grant_ok, r.grant_total, r.other_0c12_ok, r.other_0c12_total, unch.join(", "), r.bls_ok, r.bls_total, r.mismatches.iter().take(5).collect::<Vec<_>>())));
            }
            Err(e) => rows.push(err_row("R5", &e)),
        }
    }
    if want(&["B6"]) {
        let (mut ok, mut tot, mut txb, mut txs) = (0u64, 0u64, 0u64, 0u64);
        for b in &with_body {
            let (h, p) = (b.hdr.as_ref().unwrap(), b.parsed.as_ref().unwrap());
            tot += 1;
            let (r1, r2) = (res_of(h, 1), res_of(h, 2));
            let items: Vec<&Vec<u8>> = p.sections.iter().filter(|s| s.0 == 6).flat_map(|s| &s.1).collect();
            let good = if items.is_empty() {
                h.results_root == EMPTY_RESULTS_ROOT && r1.is_some_and(|x| x.0 == 0) && r2.is_some_and(|x| x.0 == 0)
            } else {
                txb += 1;
                txs += items.len() as u64;
                match (r1, r2) {
                    (Some((u1, p1)), Some((u2, p2))) => {
                        let mut ids = Vec::new();
                        let mut nonces = Vec::new();
                        let mut fine = u1 == 342 * items.len() as u64;
                        for t in &items {
                            match (tx::tx_id(t), tx::parse_tx(t)) {
                                (Ok(id), Ok(x)) if t.len() == 342 => {
                                    ids.push(id);
                                    nonces.push(x.env.nonce);
                                }
                                _ => fine = false,
                            }
                        }
                        fine && solve(&ids, &nonces, u2, p1, p2, &h.results_root).is_some()
                    }
                    _ => false,
                }
            };
            ok += good as u64;
        }
        rows.push(mk("B6", ok, tot, None, format!("{tot} blocks: tx-less -> empty results root and zero RU; {txb} tx blocks / {txs} txs -> code 0, fee = 342*price1 + RU*price2, RU per tx found by exact root search")));
    }
    if want(&["B7"]) {
        let (mut ok, mut tot) = (0u64, 0u64);
        for b in &with_body {
            let (h, p) = (b.hdr.as_ref().unwrap(), b.parsed.as_ref().unwrap());
            for t in p.sections.iter().filter(|s| s.0 == 6).flat_map(|s| &s.1) {
                tot += 1;
                let good = (|| -> Option<bool> {
                    let x = tx::parse_tx(t).ok()?;
                    let tx::Op::Transfer(tr) = &x.op else { return Some(false) };
                    tx::tx_id(t).ok()?;
                    tx::tx_sender(t).ok()?;
                    Some(
                        hex::encode(tr.asset_id) == NATIVE
                            && tr.recipient_kind == 2
                            && tr.memo.is_none_or(|m| m == [0u8; 32])
                            && (1..=21 * 10u128.pow(27)).contains(&tr.amount)
                            && x.env.nonce_lane == 0
                            && x.env.fee_mode == 3
                            && x.env.tip_per_ru == 0
                            && x.env.rule_version == h.rule
                            && t.len() <= 4096,
                    )
                })()
                .unwrap_or(false);
                ok += good as u64;
            }
        }
        rows.push(mk("B7", ok, tot, None, "decode, EIP-712 txId, secp256k1 sender recovery; native asset, kind 2, memo 0, 1 <= amount <= cap, lane 0, fee mode 3, tip 0, rule == block rule, len <= 4096".into()));
    }
    if want(&["B8"]) {
        // pubkeys by key id: the key list plus every key of every grant
        let mut pks: BTreeMap<String, Vec<u8>> = data::load_pubkeys(&data.join("validator-pubkeys.txt")).unwrap_or_default();
        // the 37 registry keys that the key list lacks (spec V25.4, id-checked; among them the day-20786 rejoin key 3f465f15..)
        for (id, pk) in data::registry_extra_pubkeys(&data) {
            pks.entry(id).or_insert(pk);
        }
        let items: Vec<(u64, auth::Item)> = with_body.iter().flat_map(|b| b.parsed.as_ref().unwrap().sections.iter().filter(|s| s.0 == 4).flat_map(move |s| s.1.iter().map(move |it| (b.height, auth::parse_item(it))))).filter_map(|(h, r)| r.ok().map(|i| (h, i))).collect();
        let parse_total = with_body.iter().map(|b| b.parsed.as_ref().unwrap().sections.iter().filter(|s| s.0 == 4).map(|s| s.1.len() as u64).sum::<u64>()).sum::<u64>();
        for (_, it) in &items {
            if let auth::Item::Grant(g) = it {
                for k in &g.keys {
                    pks.insert(hex0x(&auth::key_id(&k.pubkey)), k.pubkey.to_vec());
                }
            }
        }
        let salt = unhex32(auth::REGISTRY_DOMAIN).unwrap();
        let (mut sig_ok, mut sig_n, mut pop_ok, mut pop_n, mut rj_ok, mut rj_n, mut rj_unknown) = (0u64, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64);
        for (_, it) in &items {
            match it {
                auth::Item::Grant(g) => {
                    sig_n += 1;
                    sig_ok += auth::grant_signer(g).is_ok_and(|a| a == g.account) as u64;
                    for k in &g.keys {
                        pop_n += 1;
                        let d = crate::hash::k(&[&t("6529.ValidatorKeyPoP.v1"), &salt, &auth::key_id(&k.pubkey), &[0u8; 12], &g.account]);
                        pop_ok += bls::verify_pop(&k.pubkey, &d, &k.pop) as u64;
                    }
                }
                auth::Item::Rejoin(r) => {
                    // a rejoin by a key whose pubkey is in none of the key list, the registry extra list and an archived grant cannot be checked: counted apart, not a failure
                    let Some(pk) = pks.get(&hex0x(&r.key_id)) else {
                        rj_unknown += 1;
                        continue;
                    };
                    rj_n += 1;
                    let d = crate::hash::k(&[&t("6529.ChainRejoin.v1"), &NETWORK_ID, &r.account, &u(r.day)]);
                    rj_ok += bls::verify(pk, &d, &r.sig) as u64;
                }
            }
        }
        let parsed = items.len() as u64;
        rows.push(mk(
            "B8",
            parsed + sig_ok + pop_ok + rj_ok,
            parse_total + sig_n + pop_n + rj_n,
            None,
            format!("{parsed}/{parse_total} items parse; grant wallet signature {sig_ok}/{sig_n}; per-key PoP {pop_ok}/{pop_n}; rejoin digest {rj_ok}/{rj_n} ({rj_unknown} by a key without a known pubkey, not checked)"),
        ));
    }
}

use crate::data;

// ---------------------------------------------------------------------------------------------- runner

fn pubkeys(data: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut pk = data::load_pubkeys(&data.join("validator-pubkeys.txt")).or_else(|_| data::load_pubkeys(&crate_root().join("testdata/validator-pubkeys.txt"))).unwrap_or_default();
    if let Ok(m) = crate::consensus::roster::pubkeys_from_dir(&data.join("rosters")) {
        for (k, v) in m {
            pk.entry(k).or_insert(v);
        }
    }
    pk
}

fn timed(rows: &mut Vec<Row>, from: usize, t0: Instant) {
    let secs = t0.elapsed().as_secs_f64();
    let n = rows.len() - from;
    for r in &mut rows[from..] {
        r.seconds = secs / n.max(1) as f64;
    }
}

/// Distinguishes the scratch folders of several `run` calls in one process (parallel tests).
static RUN_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

pub fn run(opts: &Opts) -> Result<Report> {
    let data = std::fs::canonicalize(&opts.data).with_context(|| format!("--data {}", opts.data.display()))?;
    let sf = match &opts.sf {
        Some(p) => Some(std::fs::canonicalize(p).with_context(|| format!("--sf {}", p.display()))?),
        None => None,
    };
    // some existing modules read `testdata/...` relative to the crate root
    if !Path::new("testdata/consensus/account-weights.txt").exists() {
        std::env::set_current_dir(crate_root())?;
    }
    let only = &opts.only;
    let want = |ids: &[&str]| only.is_empty() || ids.iter().any(|i| only.iter().any(|o| o.eq_ignore_ascii_case(i)));
    let tmp = TempDir(std::env::temp_dir().join(format!("meme-verify-all-{}-{}", std::process::id(), RUN_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed))));
    std::fs::create_dir_all(&tmp.0)?;
    let state = merged_state_dir(&tmp.0, sf.as_deref(), &data)?;
    let concat = tmp.0.join("bodies.jsonl");
    let mut rows: Vec<Row> = Vec::new();
    let log = |s: &str| eprintln!("[verify-all] {s}");
    let tc = crate_root().join("testdata/consensus");
    let pick = |names: &[PathBuf]| first_existing(names);
    let chunks = body_chunks(&data);
    // rosters of every day derived by rule, replayed once and shared by C4 and S5
    let derived_cell: std::cell::OnceCell<std::result::Result<Vec<crate::replay::DerivedRoster>, String>> = std::cell::OnceCell::new();
    let derived_rosters = || -> Result<&Vec<crate::replay::DerivedRoster>> {
        derived_cell
            .get_or_init(|| {
                log("roster replay from genesis (rule-derived rosters of every day)");
                (|| -> Result<Vec<crate::replay::DerivedRoster>> {
                    let anchor = first_existing(&[data.join("anchor.hex"), tc.join("anchor.hex")]).ok_or_else(|| anyhow!("anchor.hex not found"))?;
                    let genesis = first_existing(&[data.join("../extracted/genesis/roster"), crate_root().join("testdata/genesis/roster")]).ok_or_else(|| anyhow!("genesis roster file not found"))?;
                    crate::replay::derive_rosters(&crate::replay::RosterInputs { archive: data.clone(), anchor, genesis, state: state.clone() })
                })()
                .map_err(|e| format!("{e:#}"))
            })
            .as_ref()
            .map_err(|e| anyhow!("{e}"))
    };

    // the concatenated body file is needed by most groups; load the corpus when B* or anything else needs it
    let need_corpus = want(&["B1", "B2", "B3", "B4", "B5", "B6", "B7", "B8", "R2", "C3", "R5", "T5", "T6"]);
    let need_concat = need_corpus || want(&["C10", "S4", "C2", "C5", "C6", "C7", "C8", "C9", "S5", "T2"]);
    let mut corpus: Vec<Blk> = Vec::new();
    if need_concat {
        let t0 = Instant::now();
        log("loading bodies-all");
        match load_corpus(&data, &concat) {
            Ok(c) => {
                log(&format!("{} blocks loaded in {:.1}s", c.len(), t0.elapsed().as_secs_f64()));
                corpus = c;
            }
            Err(e) => {
                for id in ["B1", "B2", "B3", "B4", "B5", "B6", "B7", "B8", "R2", "C3", "R5", "T5", "T6", "C10", "S4", "C2", "C5", "C6", "C7", "C8", "C9", "S5", "T2"] {
                    if want(&[id]) {
                        rows.push(err_row(id, &e));
                    }
                }
            }
        }
    }
    let have_corpus = !corpus.is_empty();

    if need_corpus && have_corpus {
        log("B1-B8");
        let (t0, from) = (Instant::now(), rows.len());
        blocks_group(&want, &data, &state, &corpus, &mut rows);
        timed(&mut rows, from, t0);
    }

    // S1-S3: every block's proposal signature and RANDAO reveal
    if want(&["S1", "S2", "S3"]) {
        log("S1-S3 bls sweep (every block)");
        let (t0, from) = (Instant::now(), rows.len());
        let r = chunks.as_ref().map_err(|e| anyhow!("{e:#}")).and_then(|c| crate::bls_sweep::run_with(c, &[data.join("validator-pubkeys.txt")], data::registry_extra_pubkeys(&data), Some(&data.join("rosters")), opts.threads));
        match r {
            Ok(r) => {
                let n = (r.blocks - r.skipped_genesis) as u64;
                let note = format!("{} blocks, genesis skipped {}, unknown keys {}", r.blocks, r.skipped_genesis, r.no_key);
                if want(&["S1"]) {
                    rows.push(mk("S1", r.sig_ok as u64, n, None, note.clone()));
                }
                if want(&["S2"]) {
                    rows.push(mk("S2", r.randao_ok as u64, n, None, note.clone()));
                }
                if want(&["S3"]) {
                    let both = n.saturating_sub(r.sig_fail.len() as u64 + r.randao_fail.len() as u64 + r.no_key as u64);
                    rows.push(mk("S3", both, n, None, format!("population coverage of S1/S2: every archived block verified; {note}")));
                }
            }
            Err(e) => {
                for id in ["S1", "S2", "S3"] {
                    if want(&[id]) {
                        rows.push(err_row(id, &e));
                    }
                }
            }
        }
        timed(&mut rows, from, t0);
    }

    // S4, C2, C5-C7: full chain run (roster per day from the BLS oracle cache, votes, proposer draws)
    if want(&["S4", "C2", "C5", "C6", "C7", "C7s"]) && have_corpus {
        log("S4/C2/C5-C7 full chain (about 1.5 min)");
        let (t0, from) = (Instant::now(), rows.len());
        let res = (|| -> Result<serde_json::Value> {
            let scan = data.join("headers-all-parents.txt");
            let anchor = data.join("anchor.hex");
            let roster = data.join("roster-current-20784.json");
            let reg_data = data.join("state-registry-records.txt");
            let registry = if std::fs::read_to_string(&reg_data).ok().and_then(|t| crate::consensus::rosterfit::load_registry(&t).ok()).is_some_and(|m| m.len() > 100) { reg_data } else { tc.join("registry-0c13.txt") };
            let cache = first_existing(&[sf.clone().unwrap_or_default().join("day-rosters.txt"), data.join("day-rosters.txt"), tc.join("day-rosters.txt")]).ok_or_else(|| anyhow!("day-rosters.txt not found"))?;
            let out = tmp.0.join("day-rosters.txt");
            std::fs::copy(&cache, &out)?;
            let rosters = if data.join("rosters").is_dir() { data.join("rosters") } else { tc.join("rosters") };
            crate::consensus::rosterfit::run(&concat, &scan, &anchor, &registry, &roster, &rosters, &out, 3e6, opts.threads, true, Some(&state))
        })();
        match res {
            Ok(v) => {
                let (mut votes, mut ok, mut norost, mut early) = (0u64, 0u64, 0u64, 0u64);
                let (mut m_head, mut m_inc, mut m_canon, mut m_diff, mut m_diff_ok) = (0u64, 0u64, 0u64, 0u64, 0u64);
                for d in v["days"].as_array().into_iter().flatten() {
                    votes += d["votes"].as_u64().unwrap_or(0);
                    ok += d["bls_ok"].as_u64().unwrap_or(0);
                    norost += d["no_roster"].as_u64().unwrap_or(0);
                    early += d["epoch_lt_2"].as_u64().unwrap_or(0);
                    m_head += d["mix_head"].as_u64().unwrap_or(0);
                    m_inc += d["mix_including"].as_u64().unwrap_or(0);
                    m_canon += d["mix_canonical_fallback"].as_u64().unwrap_or(0);
                    m_diff += d["mix_differs"].as_u64().unwrap_or(0);
                    m_diff_ok += d["mix_differs_ok"].as_u64().unwrap_or(0);
                }
                let checked = votes - norost;
                let mixnote = format!("mix source: head archived {m_head}, head not archived so an including block stands in {m_inc}, neither (canonical mix) {m_canon}; {m_diff} votes read a mix other than the canonical one, {m_diff_ok} of them verify");
                let gap = "votes whose head and including blocks are all outside the header scan fall back to the canonical mix; day-20785 votes need the scan to reach height 39199 (headers-all-parents.txt of the spec repo)";
                if want(&["S4"]) {
                    rows.push(mk("S4", ok, checked, Some(gap), format!("{votes} votes of days 20770-20785 (every distinct vote of the archive, forks included); {early} with epoch < 2 use the anchor mix and the genesis roster; {norost} without a roster; mix of epoch-2 read from the chain ending at the vote's head: the last block on that chain with slot/8 <= E-2, a canonical head older than that included (PROPOSER 16.3a); {mixnote}; roster of 20770-20784 from the BLS fit cache, roster of 20785 replayed from the state log at the fix commit (0c13 listed and 0c15 weight > 0)")));
                }
                if want(&["C2"]) {
                    rows.push(mk("C2", ok, checked, Some(gap), "committee = seed, shuffle, per-slot cut, seat order rebuilt from roster + the RANDAO mix of the vote's own fork; a vote aggregate verifies only if the seat order is right (same oracle as S4)".into()));
                }
                let (mut blocks, mut prim, mut back, mut valid, mut rej, mut rs, mut rs_ok, mut nowin) = (0u64, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64);
                for (k, d) in v["proposer"].as_object().into_iter().flatten() {
                    if k.starts_with('_') {
                        continue;
                    }
                    let g = |f: &str| d[f].as_u64().unwrap_or(0);
                    blocks += g("blocks");
                    prim += g("primary_match");
                    back += g("backup_match");
                    valid += g("valid_primary") + g("valid_backup");
                    rej += g("rejected");
                    rs += g("roster_slot_slots");
                    rs_ok += g("roster_slot_primary") + g("roster_slot_backup");
                    nowin += g("no_window_data");
                }
                if want(&["C5"]) {
                    rows.push(mk("C5", prim + back, blocks, None, format!("canonical blocks of days 20770-20785 (roster-slot slots aside; day 20785 weights from the 0c15 candidates of the state at its fix commit) equal to the drawn primary ({prim}) or the rank-1 backup ({back}), mix and voter pool of the parent chain (PROPOSER 16.3b); {nowin} blocks without window data")));
                }
                if want(&["C6"]) {
                    let tot = blocks - prim + rs;
                    rows.push(mk("C6", back + rs_ok, tot, None, format!("rank-1 backup {back}/{} of the non-primary blocks; roster-slot slots (primary or backup) {rs_ok}/{rs}", blocks - prim)));
                }
                if want(&["C7s"]) {
                    let sd = &v["proposer"]["_side"];
                    let g = |f: &str| sd[f].as_u64().unwrap_or(0);
                    rows.push(mk("C7s", g("valid_parent_mix"), g("checked"), None, format!("{} stored non-canonical blocks ({} checked); proposer_valid (primary or rank-1 backup) with mix(E-2) of the block's parent chain and the voter pool of votes included on that chain up to the parent (PROPOSER 16.3b); with the canonical mix only {}/{}; {} blocks read a different mix", g("stored"), g("checked"), g("valid_canonical_mix"), g("checked_canonical_mix"), g("mix_differs"))));
                }
                if want(&["C7"]) {
                    rows.push(mk("C7", valid, valid + rej, None, "proposer_valid (primary or backup) over the canonical blocks; rejected = NOT_PROPOSER 0x2c0b".into()));
                }
            }
            Err(e) => {
                for id in ["S4", "C2", "C5", "C6", "C7", "C7s"] {
                    if want(&[id]) {
                        rows.push(err_row(id, &e));
                    }
                }
            }
        }
        timed(&mut rows, from, t0);
    }

    // S5, T2 through the existing verify mode on the blocks that carry section 2 items
    if want(&["S5", "T2"]) && have_corpus {
        log("S5/T2 (verify mode on section 2 blocks)");
        let (t0, from) = (Instant::now(), rows.len());
        let res = (|| -> Result<(crate::report::Report, String)> {
            struct Subset(Vec<data::RawBlock>);
            impl data::BlockSource for Subset {
                fn blocks(&self) -> Result<Vec<data::RawBlock>> {
                    Ok(self.0.iter().map(|b| data::RawBlock { height: b.height, slot: b.slot, rule: b.rule, header: b.header.clone(), body: b.body.clone() }).collect())
                }
            }
            let sub: Vec<data::RawBlock> = corpus
                .iter()
                .filter(|b| b.parsed.as_ref().is_some_and(|p| p.sections.iter().any(|s| s.0 == 2)))
                .map(|b| data::RawBlock { height: b.height, slot: b.slot, rule: b.hdr.as_ref().map(|h| h.rule).unwrap_or(0), header: b.header.clone(), body: b.body.clone() })
                .collect();
            let api = pick(&[data.join("node-json.txt"), crate_root().join("testdata/node-json.txt")]).map(|p| data::Api::load(&p)).transpose()?;
            // rosters of the days by RULE (genesis file + grants + lease + votes + 22:00 fix replayed from the bodies, no BLS fit)
            let derived = derived_rosters()?;
            let rule_rosters: BTreeMap<u64, Vec<[u8; 32]>> = derived.iter().map(|d| (d.day as u64, d.keys.clone())).collect();
            // the BLS-fit list (day-rosters.txt), kept as a second opinion
            let fit_rosters = first_existing(&[sf.clone().unwrap_or_default().join("day-rosters.txt"), data.join("day-rosters.txt"), tc.join("day-rosters.txt")]).map(|p| std::fs::read_to_string(p).map_err(anyhow::Error::from).and_then(|t| crate::consensus::rosterfit::rosters_from_text(&t))).transpose()?;
            let mut pk = pubkeys(&data);
            // keys granted after the committed pubkey list (the 11 grants of the Mac export, 40709..41544): the grant item carries the BLS pubkey, and the
            // key id is its hash, so the table entry is self-certifying
            for b in &corpus {
                for it in b.parsed.iter().flat_map(|p| p.sections.iter()).filter(|s| s.0 == 4).flat_map(|s| s.1.iter()) {
                    if let Ok(crate::auth::Item::Grant(g)) = crate::auth::parse_item(it) {
                        for k in &g.keys {
                            pk.entry(hex0x(&crate::auth::key_id(&k.pubkey))).or_insert_with(|| k.pubkey.to_vec());
                        }
                    }
                }
            }
            let subset = Subset(sub);
            let mut extra = String::new();
            if let Some(m) = fit_rosters {
                let same = derived.iter().filter(|d| m.get(&(d.day as u64)).is_some_and(|k| *k == d.keys)).count();
                let r = crate::verify::verify(&subset, api.as_ref(), &pk, &crate::verify::Options { bls: true, day_rosters: Some(m.clone()), ..Default::default() })?;
                let c: Vec<_> = r.checks.iter().filter(|c| c.family == "tdh.attest_sig").collect();
                extra = format!("; the rule-derived rosters equal the BLS-fit list of day-rosters.txt on {same} of {} days; with that fitted list instead the count is {}/{}", m.len(), c.iter().filter(|c| c.ok).count(), c.len());
            }
            // the stored cycle records of the days after the bundled ones (cycle-<day>.json of the export): header and cycle root
            let mut extra_cycles: Vec<serde_json::Value> = vec![];
            for e in std::fs::read_dir(&data)?.flatten() {
                let n = e.file_name().to_string_lossy().to_string();
                let Some(day) = n.strip_prefix("cycle-").and_then(|r| r.strip_suffix(".json")).and_then(|r| r.parse::<u64>().ok()) else { continue };
                if crate::tdh_commit::BUNDLED_CYCLES.lines().filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok()).any(|v| v["header"]["cycle_day"].as_u64() == Some(day)) {
                    continue;
                }
                let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(e.path())?)?;
                let rec = &v["record"];
                if rec["header"]["cycle_day"].as_u64() == Some(day) && rec["cycle_root"].is_string() {
                    extra_cycles.push(serde_json::json!({"header": rec["header"], "cycle_root": rec["cycle_root"]}));
                }
            }
            let r = crate::verify::verify(&subset, api.as_ref(), &pk, &crate::verify::Options { bls: true, day_rosters: Some(rule_rosters), extra_cycles })?;
            Ok((r, extra))
        })();
        match res {
            Ok((r, extra)) => {
                let fam = |names: &[&str]| -> (u64, u64) {
                    let c: Vec<_> = r.checks.iter().filter(|c| names.contains(&c.family.as_str())).collect();
                    (c.iter().filter(|c| c.ok).count() as u64, c.len() as u64)
                };
                if want(&["S5"]) {
                    let (p, n) = fam(&["tdh.attest_sig"]);
                    let bad: Vec<&str> = r.checks.iter().filter(|c| c.family == "tdh.attest_sig" && !c.ok).map(|c| c.subject.as_str()).take(12).collect();
                    let extra = if bad.is_empty() { extra } else { format!("{extra}; failing attests: {}", bad.join(" | ")) };
                    rows.push(mk("S5", p, n, None, format!("TdhAttest aggregate over the bitmap keys of the roster of the item's inclusion day b, the roster derived BY RULE (roster_replay: genesis file, section 4 grants and rejoins, lease, vote credit, TDH weights, 22:00 fix; every day of the data, 20770 to 20785 and, with the Mac chain export, 20786 from the per-day TDH tables){extra}")));
                }
                if want(&["T2"]) {
                    let (p, n) = fam(&["tdh.daily_apply", "tdh.cycle_root"]);
                    rows.push(mk("T2", p, n, None, "daily-apply item fields == stored cycle header and cycle root (tdh.daily_apply) plus the bundled cycle roots (tdh.cycle_root); days after the bundled list (20785, 20786) are read from cycle-<day>.json of the data folder".into()));
                }
            }
            Err(e) => {
                for id in ["S5", "T2"] {
                    if want(&[id]) {
                        rows.push(err_row(id, &e));
                    }
                }
            }
        }
        timed(&mut rows, from, t0);
    }

    // C1: RANDAO mixes folded from the canonical headers vs the stored 0c11 mixes
    if want(&["C1"]) {
        let (t0, from) = (Instant::now(), rows.len());
        let r = (|| -> Result<(u64, u64, String)> {
            let (chain, _) = crate::consensus::scan::load_parents(&data.join("headers-all-parents.txt"))?;
            let bin = unhex(std::fs::read_to_string(data.join("anchor.hex"))?.trim())?;
            let root = crate::consensus::model::genesis_files_root(&bin).ok_or_else(|| anyhow!("anchor too short"))?;
            let em = crate::consensus::model::EpochMixes::fold(&chain, &crate::consensus::model::anchor_mix(&root));
            let txt = std::fs::read_to_string(data.join("randao-mixes-all.txt"))?;
            let mut by_epoch: BTreeMap<u64, Vec<Vec<u8>>> = BTreeMap::new();
            for l in txt.lines() {
                if l.starts_with('#') {
                    continue;
                }
                let f: Vec<&str> = l.split_whitespace().collect();
                if f.len() >= 3 {
                    if let (Ok(e), Ok(v)) = (f[0].parse::<u64>(), unhex(f[2])) {
                        if v.len() == 36 {
                            by_epoch.entry(e).or_default().push(v[4..].to_vec());
                        }
                    }
                }
            }
            let last = em.last_epoch().unwrap_or(0);
            let last_stored = by_epoch.keys().next_back().copied().unwrap_or(0);
            let (mut ok, mut tot) = (0, 0);
            let mut note = String::new();
            for (e, vs) in &by_epoch {
                if *e > last {
                    continue;
                }
                tot += 1;
                if vs.iter().any(|v| v[..] == em.mix_of(*e)[..]) {
                    ok += 1;
                } else if *e == last_stored {
                    // The state copy ends mid-epoch: every block rewrites its epoch's 0c11 record, so the last
                    // stored record is the running mix after the last block the copy had applied. Find that block.
                    let mut mx = crate::consensus::model::anchor_mix(&root);
                    for h in chain.iter().filter(|h| h.height >= 1) {
                        mx = crate::header::randao_next_mix(&mx, &h.reveal);
                        if h.slot / 8 == *e && vs.iter().any(|v| v[..] == mx[..]) {
                            ok += 1;
                            let in_epoch = chain.iter().filter(|c| c.height >= 1 && c.slot / 8 == *e).count();
                            let applied = chain.iter().filter(|c| c.height >= 1 && c.slot / 8 == *e && c.height <= h.height).count();
                            note = format!("explained: epoch {e} is the last stored epoch and its record is the running mix after block {} (slot {}, {applied} of {in_epoch} canonical blocks of that epoch): the state copy ends mid-epoch, the later blocks were never written to it", h.height, h.slot);
                            break;
                        }
                    }
                }
            }
            Ok((ok, tot, note))
        })();
        match r {
            Ok((p, n, note)) => rows.push(mk("C1", p, n, Some("epochs on fork mixes (VERIFIER C1: 2,564/2,569)"), format!("{note}{}mix of epoch k = running fold of the canonical reveals (parent-link chain) == a stored 0c11 record of epoch k", if note.is_empty() { "" } else { "; " }))),
            Err(e) => rows.push(err_row("C1", &e)),
        }
        timed(&mut rows, from, t0);
    }

    // T4: Ethereum ingestion: cutoff rule on the 21 cycles; with the offline Ethereum data (spec PR #82) also floors by storage proof, history_root of 22 days and the checkable half of the bundle
    if want(&["T4"]) {
        let (t0, from) = (Instant::now(), rows.len());
        match crate::eth_ingest::check_cycles(&data.join("cycles.json")) {
            Err(e) => rows.push(err_row("T4", &e)),
            Ok(r) => {
                let cut_ok = r.failures.is_empty() && r.per_cycle.0 == r.per_cycle.1 && r.consecutive.0 == r.consecutive.1;
                // scored like VERIFIER T4: features (cutoff, floors, history_root, bundle check), one reproduced without the raw logs
                let base = format!(
                    "cutoff rule on {} cycles (days {}..{}): {}/{} per-cycle checks (cutoff_timestamp = boundary - 1 = opens - 1, boundary = day x 86400, finalized_unix - opens in 1000..1200, anchor > cutoff block) and {}/{} consecutive-day checks (cutoff_number +7000..7300 blocks, history_count strictly up; {}..{} logs/day, mean {:.1}); anchor - cutoff block = 18 on {} of {} cycles (others {:?}); history kinds {:?}; failures {:?}",
                    r.cycles, r.first_day, r.last_day, r.per_cycle.0, r.per_cycle.1, r.consecutive.0, r.consecutive.1, r.history_count_deltas.0, r.history_count_deltas.1, r.history_count_deltas.2, r.anchor_gap_18, r.cycles, r.anchor_gaps_other, r.history_kinds, r.failures
                );
                let logs_present = data.join(crate::tdh_derive::LOGS_MAIN).exists();
                if !logs_present {
                    let note = format!("feature 1/4 reproduced: {base}. The raw logs (eth-logs-tdh-20764-20785.jsonl.gz) are not in this data folder, so history_count, the TDH roots and the account-weight tables are not re-derived; floors_hash (no totalMax per token) and the HistoryBundle check (no bundle file) have no data either");
                    rows.push(mk("T4", cut_ok as u64, 4, Some("raw logs, claim floors and a HistoryBundle are not in this data folder (VERIFIER T4: 1 of 4 features)"), note));
                } else {
                    match crate::tdh_derive::derived_cached(&data) {
                        Err(e) => rows.push(err_row("T4", &e)),
                        Ok(d) => {
                            let cyc = d.days.iter().filter(|x| x.expect.day != crate::tdh_derive::DAY_20785).count() as u64;
                            let cyc_ok = d.days.iter().filter(|x| x.expect.day != crate::tdh_derive::DAY_20785 && x.ok()).count() as u64;
                            let d85 = d.day(crate::tdh_derive::DAY_20785);
                            let mut continue_t4 = true;
                            let tc = crate::tdh_derive::check_tables(&d, &data);
                            let (tdays, teq, tacc, tfail) = match &tc { Ok(c) => (c.days, c.equal_days, c.accounts, format!("{:?}", c.failures)), Err(e) => (0, 0, 0, e.to_string()) };
                            let tdh_ok = cyc_ok == cyc && cyc > 0 && d85.is_none_or(|x| x.ok()) && teq == tdays;
                            if d.bounds.is_some() && d.floors.is_some() {
                                // spec PR #82 offline Ethereum data: blockHash map, boundary headers, floor storage proofs, eth_call totalMax, bundle
                                let o = crate::eth_offline::run_all(&data, &d);
                                let s = crate::eth_offline::summarize(&d, &o);
                                let floors_pass = s.floors_ok && tdh_ok;
                                // features: (1) cutoff rule, (2) floors by storage proof (and the TDH roots they feed), (3) history_root, (4) HistoryBundle::check.
                                // (4) is NOT counted: only the half that needs no chain data can be checked, on a bundle reconstructed from the same logs
                                let feats = cut_ok as u64 + floors_pass as u64 + s.history_ok as u64;
                                let note = format!(
                                    "features {feats}/4 reproduced. (1) cutoff: {base}. (2) floors{}: {}. TDH from raw Ethereum logs ({} logs streamed, + 154 for day 20785) with the proven floors: {cyc_ok}/{cyc} certified cycles equal on history_count, counts, total_tdh, wallet_root, token_root, cycle_root; day 20785: {}; account-weight tables {teq}/{tdays} days equal over {tacc} accounts (failures {tfail}). (2c) {}. (3) history_root{}: {}. (4) bundle{}: {}",
                                    if floors_pass { " PASS" } else { " FAIL" },
                                    s.floors,
                                    d.log_count,
                                    d85.map_or("not derived".to_string(), |x| if x.ok() { "equal".to_string() } else { format!("DIFFERS {:?}", x.mismatches()) }),
                                    s.claims,
                                    if s.history_ok { " PASS" } else { " FAIL" },
                                    s.history,
                                    if s.bundle_checkable_ok { " (checkable half PASS, feature not counted)" } else { " (checkable half FAIL)" },
                                    s.bundle
                                );
                                rows.push(mk("T4", feats, 4, Some("HistoryBundle::check: the node's own bundle is not archived (the file here is rebuilt from the same logs) and its receipt-proof / header-chain half needs receipts and headers that are not archived; the half that needs only the bundle and the boundary headers passes"), note));
                                continue_t4 = false;
                            }
                            if continue_t4 {
                            let claims: Vec<String> = d.days.iter().filter(|x| !x.claim.is_empty()).map(|x| format!("{}:{:?}", x.expect.day, x.claim)).collect();
                            let all_ok = cyc_ok == cyc && cyc > 0 && d85.is_none_or(|x| x.ok()) && teq == tdays;
                            let feats = cut_ok as u64 + all_ok as u64;
                            let note = format!(
                                "features {feats}/4 reproduced. (1) {base}. (2) TDH from raw Ethereum logs ({} logs streamed from eth-logs-tdh-20764-20785.jsonl.gz, + 154 for day 20785; the logs of a day are those at or below its cutoff block, block timestamps from the logs): {cyc_ok}/{cyc} certified cycles of cycles.json equal on history_count, wallet/identity/token counts, total_tdh, wallet_root, token_root and cycle_root; day 20785: {} (the TdhDailyApply item of block 37873: counts, total_tdh {}, wallet_root, token_root, cycle_root); identity_final per day then gives the account-weight tables: {teq}/{tdays} days of tdh-account-weights-20764-20784.json + tdh-account-weights-20785.json equal over {tacc} accounts (cross-check, failures {tfail}). The Memes claim totalMax (an eth_call in the spec tools, no network here) is recovered by search and accepted only when token_root equals the on-chain one: {} cycle days needed one, always the open mint, totalMax 310 (the edition floor cap): {:?}. Not reproduced: history_root (the archived log file drops blockHash, which the leaf TdhHistoryLog.v1 hashes; leaf and root are in src/eth_ingest.rs and equal the python vectors), floors_hash by storage proof (eth_getProof needs the network; only one sample proof is archived) and the HistoryBundle check (no bundle file)",
                                d.log_count, d85.map_or("not derived".to_string(), |x| if x.ok() { "equal".to_string() } else { format!("DIFFERS {:?}", x.mismatches()) }), d85.map_or(0, |x| x.commit.total_tdh), claims.len(), claims
                            );
                            rows.push(mk("T4", feats, 4, Some("history_root (blockHash not in the archived logs), floors by storage proof (network) and the HistoryBundle check (no bundle) are not reproducible from the archive"), note));
                            }
                        }
                    }
                }
            }
        }
        timed(&mut rows, from, t0);
    }

    // C4: roster rule: roster(D+1) from 0c13/0c15 vs stored 0c17, and the 22:00 fix replayed op for op
    if want(&["C4"]) {
        log("C4 roster derivation");
        let (t0, from) = (Instant::now(), rows.len());
        let r = (|| -> Result<(u64, u64, String)> {
            let (mut ok, mut tot) = (0u64, 0u64);
            for d in crate::roster_derive::derive(&state)? {
                if d.day == 20785 {
                    if let Some((n, a, w)) = d.stored {
                        tot += 1;
                        ok += (n as usize == d.keys && a as usize == d.accounts && w == d.w) as u64;
                    }
                }
            }
            // the rosters of the days by rule (roster_replay), not the BLS-fit list
            let derived = derived_rosters()?;
            let rosters: BTreeMap<u64, Vec<[u8; 32]>> = derived.iter().map(|d| (d.day as u64, d.keys.clone())).collect();
            let f = crate::roster_derive::fix_report(&state, &rosters)?;
            let (po, pt) = (f["fix_ops_matched"].as_u64().unwrap_or(0), f["fix_ops_predicted"].as_u64().unwrap_or(0));
            ok += po;
            tot += pt;
            let (mut dm, mut dn) = (0u64, 0u64);
            for d in f["stored_roster_days"].as_array().into_iter().flatten() {
                dn += 1;
                dm += (d["match"] == true) as u64;
            }
            ok += dm;
            tot += dn;
            let other = f["other_commits_with_fix_family_writes"].as_u64().unwrap_or(0);
            let missed = f["fix_family_ops_not_predicted"].as_u64().unwrap_or(0);
            tot += 1;
            ok += (other == 0 && missed == 0) as u64;
            // every derived day (20770..20785, and 20786 with the Mac export): rosterRoot of the rule-derived roster == the vote field x its voters name, and == the stored 0c17 record where one exists
            let (mut xd, mut xn, mut rd, mut rn) = (0u64, 0u64, 0u64, 0u64);
            for d in derived.iter() {
                if let Some(m) = d.x_match {
                    xn += 1;
                    xd += m as u64;
                }
                if let Some(m) = d.record_match {
                    rn += 1;
                    rd += m as u64;
                }
            }
            ok += xd + rd;
            tot += xn + rn;
            // days with a served roster (roster-current-<day>.json: key id, account, weight, first, active of every key) and the served active-key
            // list (active-keys-<day>.json), both public GET routes exported by the node: the rule-derived roster must give the same rosterRoot
            // (it commits to every key, account, weight and flag) and counts, and the same set of active keys
            let (mut sd, mut sn, mut ad, mut an) = (0u64, 0u64, 0u64, 0u64);
            let (mut served_days, mut active_days) = (vec![], vec![]);
            for d in derived.iter() {
                if let Ok(t) = std::fs::read_to_string(data.join(format!("roster-current-{}.json", d.day))) {
                    let rj: serde_json::Value = serde_json::from_str(&t)?;
                    let mut es: Vec<crate::roster_derive::Entry> = Vec::new();
                    for kj in rj["keys"].as_array().ok_or_else(|| anyhow!("roster-current-{}.json: no keys", d.day))? {
                        let mut acct = [0u8; 32];
                        acct[12..].copy_from_slice(&unhex(kj["account"].as_str().unwrap_or(""))?);
                        es.push(crate::roster_derive::Entry { key_id: unhex32(kj["key_id"].as_str().unwrap_or(""))?, account: acct, weight: kj["weight"].as_str().unwrap_or("0").parse()?, first: kj["first"].as_bool().unwrap_or(false), active: kj["active"].as_bool().unwrap_or(false) });
                    }
                    es.sort_by_key(|e| e.key_id);
                    let (_, root, (n, _, w, x, f)) = crate::roster_derive::roster_record(d.day, &es);
                    sn += 1;
                    let same = root == d.root && (n, w, x, f) == d.counts;
                    sd += same as u64;
                    served_days.push(format!("{} {}", d.day, if same { "ok" } else { "MISMATCH" }));
                }
                if let Ok(t) = std::fs::read_to_string(data.join(format!("active-keys-{}.json", d.day))) {
                    let served: Vec<String> = serde_json::from_str(&t)?;
                    let mut mine: Vec<String> = d.active_keys.iter().map(hex::encode).collect();
                    mine.sort();
                    let mut served = served;
                    served.sort();
                    an += 1;
                    let same = mine == served;
                    ad += same as u64;
                    let (only_mine, only_served) = (mine.iter().filter(|k| !served.contains(k)).count(), served.iter().filter(|k| !mine.contains(k)).count());
                    active_days.push(format!("{} {} ({} served, {} derived of {} keys; only derived {only_mine}, only served {only_served})", d.day, if same { "equal" } else { "DIFFER" }, served.len(), mine.len(), d.keys.len()));
                }
            }
            // Only the served roster is scored. The active-key lists are reported, not scored: day 20785's list (305 keys) is a capture of the live
            // API from before the export and differs from the roster record by 10 keys although the rule-derived rosterRoot of 20785 equals both the
            // vote field x and the stored 0c17 (so the record's flags are the derived ones); day 20786's list equals the record.
            ok += sd;
            tot += sn;
            let _ = an;
            let served_note = format!("; served roster (roster-current-<day>.json: rosterRoot and N/W/X/F recomputed from its entries) == rule-derived roster on {sd}/{sn} days [{}]; served active keys (active-keys-<day>.json, reported not scored) == rule-derived active keys on {ad}/{an} days [{}]", served_days.join(", "), active_days.join(", "));
            Ok((ok, tot, format!("roster(20785) == stored 0c17; 22:00 fix ops {po}/{pt}; stored 0c17 days matching their key lists {dm}/{dn}; no stray fix-family writes: {}; ROSTER BY RULE (genesis file + section 4 grants/rejoins + lease + vote credit + TDH weights + 22:00 fix, replayed from the bodies): {xd}/{xn} days whose rule-derived rosterRoot equals the vote field x of that day, {rd}/{rn} equal the stored 0c17 record; no input is forced: every TDH weight (genesis file for the 212 genesis accounts, tdh-account-weights-20764-20784.json for the rest, incl. account 83ee0458 = 28907/28948/28989/29033 for applied days 20781-20784) comes from identity_final tables recomputed from Ethereum logs by the spec tools (tdh_e2e.py + tdh_derive_days.py, ported to src/tdh_derive.rs: when the raw logs, 420,954, are in the data folder the weights are derived here from them, T4 cross-checks the committed table; without the logs the table is consumed); no stored 0c17 W, cycle-list weight or snapshot weight is read{served_note}", other == 0 && missed == 0)))
        })();
        match r {
            Ok((p, n, note)) => rows.push(mk("C4", p, n, None, note)),
            Err(e) => rows.push(err_row("C4", &e)),
        }
        timed(&mut rows, from, t0);
    }

    // C8 and C9: finality step and fork choice over the whole archive's votes
    if want(&["C8", "C9"]) && have_corpus {
        let i = crate::consensus::report::Inputs { scan: Some(data.join("headers-all-parents.txt")), anchor: Some(data.join("anchor.hex")), rosters: Some(data.join("rosters")), roster: Some(data.join("roster-current-20784.json")), ..Default::default() };
        if want(&["C8"]) {
            log("C8 finality replay");
            let t0 = Instant::now();
            let from = rows.len();
            match crate::consensus::report::ffg_replay(&i, std::slice::from_ref(&concat), &data.join("finality-records-all.txt")) {
                Ok(r) => rows.push(mk("C8", r.matched as u64, r.steps as u64, None, format!("epoch steps replayed against stored 0c1a records (justified, finalized, bits); B tally == stored last B in {}/{} epoch groups", r.versions_consistent, r.versions_checked))),
                Err(e) => rows.push(err_row("C8", &e)),
            }
            timed(&mut rows, from, t0);
        }
        if want(&["C9"]) {
            log("C9 fork choice");
            let t0 = Instant::now();
            let from = rows.len();
            match crate::consensus::report::fork_check(&i, std::slice::from_ref(&concat), 8) {
                Ok(r) => rows.push(mk("C9", r.agree as u64, r.forks as u64, Some("boost and tie-break never occur on chain (VERIFIER C9: 2 of 4 features)"), format!("LMD-GHOST over {} forks (votes up to 8 slots later): {} decided by votes, {} of those agree", r.forks, r.decided_by_votes, r.agree_decided))),
                Err(e) => rows.push(err_row("C9", &e)),
            }
            timed(&mut rows, from, t0);
        }
    }

    // C10: Votes::apply structural rules on every vote
    if want(&["C10"]) && have_corpus {
        let (t0, from) = (Instant::now(), rows.len());
        match crate::votes_check::run(&concat) {
            Ok(v) => {
                let (b, bad) = (v["blocks"].as_u64().unwrap_or(0), v["blocks_violating"].as_u64().unwrap_or(0));
                rows.push(mk("C10", b - bad, b, None, format!("{} votes in {} blocks: target, window, source/target structure, committee layout; repeats never occur", v["votes"], v["blocks_with_votes"])));
            }
            Err(e) => rows.push(err_row("C10", &e)),
        }
        timed(&mut rows, from, t0);
    }

    // R1, R3: state root
    if want(&["R1"]) {
        log("R1 state root");
        let (t0, from) = (Instant::now(), rows.len());
        match crate::state::verify_dir(&state) {
            Ok(r) => rows.push(mk("R1", r.ok as u64, 1, None, format!("header {} state_root recomputed from the stored state ({} + {} trie leaves)", r.height, r.tree1_leaves, r.tree2_leaves))),
            Err(e) => rows.push(err_row("R1", &e)),
        }
        timed(&mut rows, from, t0);
    }
    if want(&["R3"]) {
        log("R3 state replay (about 30 s)");
        let (t0, from) = (Instant::now(), rows.len());
        match crate::state::replay(&state) {
            Ok(r) => rows.push(mk("R3", r.matched as u64, r.with_header as u64, None, format!("snapshot 37414 + every commit replayed to {}; {} blocks recomputed, skipped for missing Beside: {:?}", r.last_height, r.blocks, r.skipped_no_beside))),
            Err(e) => rows.push(err_row("R3", &e)),
        }
        timed(&mut rows, from, t0);
    }

    // R4: write set predicted from pre-state and bodies
    if want(&["R4"]) {
        log("R4 state predict");
        let (t0, from) = (Instant::now(), rows.len());
        let r = (|| -> Result<crate::state_predict::Report> {
            let bodies: Vec<PathBuf> = body_chunks(&data)?.into_iter().filter(|p| chunk_end(p) >= 37415 && chunk_start(p) <= 38281).collect();
            let cache = first_existing(&[sf.clone().unwrap_or_default().join("day-rosters.txt"), data.join("day-rosters.txt"), tc.join("day-rosters.txt")]).ok_or_else(|| anyhow!("day-rosters.txt not found"))?;
            let rosters = crate::consensus::rosterfit::rosters_from_text(&std::fs::read_to_string(cache)?)?;
            let rj: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(first_existing(&[data.join("roster-current-20784.json"), tc.join("roster-current-20784.json")]).ok_or_else(|| anyhow!("roster-current-20784.json not found"))?)?)?;
            let kid = |k: &serde_json::Value| unhex32(k["key_id"].as_str()?).ok();
            let w: BTreeMap<B32, u64> = rj["keys"].as_array().into_iter().flatten().filter_map(|k| Some((kid(k)?, k["weight"].as_str()?.parse().ok()?))).collect();
            let act: BTreeMap<B32, u64> = rj["keys"].as_array().into_iter().flatten().filter_map(|k| Some((kid(k)?, if k["active"].as_bool()? { k["weight"].as_str()?.parse().ok()? } else { 0 }))).collect();
            crate::state_predict::run(&state, &bodies, &rosters, &w, &act)
        })();
        match r {
            Ok(r) => rows.push(mk("R4", r.fully_predicted as u64, r.commits as u64, Some("no input is read from the real commit any more (TDH weights from public Ethereum data, identity numbering derived); docs/EXECUTOR.md"), format!("commits fully predicted; ops predicted {}/{} (value equal)", r.real_ops_predicted, r.real_ops))),
            Err(e) => rows.push(err_row("R4", &e)),
        }
        timed(&mut rows, from, t0);
    }

    // T1: the TDH vectors
    if want(&["T1"]) {
        let (t0, from) = (Instant::now(), rows.len());
        let dir = first_existing(&[data.join("tdh-vectors"), crate_root().join("testdata/tdh-vectors")]).unwrap();
        match crate::tdh::vectors::run_dir(&dir) {
            Ok((ok, bad)) => rows.push(mk("T1", ok as u64, (ok + bad.len()) as u64, None, format!("TDH v1.4 conformance vectors ({}); the per-day recomputations from raw Ethereum logs are row T4 (src/tdh_derive.rs){}", dir.file_name().and_then(|n| n.to_str()).unwrap_or(""), if bad.is_empty() { String::new() } else { format!("; failing: {}", bad.iter().map(|b| b.0.clone()).take(5).collect::<Vec<_>>().join(",")) }))),
            Err(e) => rows.push(err_row("T1", &anyhow!(e))),
        }
        timed(&mut rows, from, t0);
    }

    // T3: settlement per-key amounts and walk
    if want(&["T3"]) {
        let (t0, from) = (Instant::now(), rows.len());
        match crate::settle::check(&state) {
            Ok(r) => {
                let (ok, n) = r.checks.values().fold((0u64, 0u64), |a, c| (a.0 + c.ok as u64, a.1 + c.total as u64));
                let bad: Vec<String> = r.checks.iter().filter(|(_, c)| c.ok != c.total).map(|(k, c)| format!("{k} {}/{}", c.ok, c.total)).collect();
                rows.push(mk("T3", ok, n, Some("0901 kind-3 bucket puts, work limit L is fitted (VERIFIER T3 judged 0.85)"), format!("{} settlement commits, {} keys, {} sub-checks{}", r.blocks, r.keys, r.checks.len(), if bad.is_empty() { String::new() } else { format!("; short: {}", bad.join(", ")) })));
            }
            Err(e) => rows.push(err_row("T3", &e)),
        }
        timed(&mut rows, from, t0);
    }

    // complete the table with the checks this repo has no code for
    let mut all: Vec<Row> = Vec::new();
    for (id, name, kind, note) in CATALOG {
        if !want(&[id]) {
            continue;
        }
        if let Some(r) = rows.iter().find(|r| r.id == *id) {
            all.push(r.clone());
        } else if !kind.is_empty() {
            let status = kind.to_uppercase();
            all.push(Row { id: id.to_string(), name: name.to_string(), tool: kind.to_string(), passed: 0, total: 0, status, note: note.to_string(), seconds: 0.0 });
        } else {
            all.push(Row { id: id.to_string(), name: name.to_string(), tool: "rust".into(), passed: 0, total: 0, status: "ERROR".into(), note: "not run (inputs unavailable)".into(), seconds: 0.0 });
        }
    }
    let c = |s: &str| all.iter().filter(|r| r.status == s).count();
    let summary = Summary { rows: all.len(), pass: c("PASS"), partial: c("PARTIAL"), fail: c("FAIL"), error: c("ERROR") + c("NO-DATA"), not_rust: all.iter().filter(|r| r.tool != "rust").count() };
    let report = Report { data: data.display().to_string(), sf: sf.map(|s| s.display().to_string()), summary, rows: all };
    if let Some(p) = &opts.report {
        std::fs::write(p, serde_json::to_string_pretty(&report)?)?;
    }
    Ok(report)
}

impl Report {
    pub fn print(&self) {
        println!("{:<4} {:<52} {:<12} {:>17}  {:<12} {}", "ID", "Check", "Tool", "passed/total", "Status", "Note");
        for r in &self.rows {
            let cnt = if r.tool == "rust" && r.status != "ERROR" { format!("{}/{}", r.passed, r.total) } else { "-".into() };
            let note: String = r.note.chars().take(110).collect();
            println!("{:<4} {:<52} {:<12} {:>17}  {:<12} {}", r.id, r.name.chars().take(52).collect::<String>(), r.tool, cnt, r.status, note);
        }
        let s = &self.summary;
        println!("\n{} checks: {} PASS, {} PARTIAL (documented gap), {} FAIL, {} ERROR/NO-DATA, {} without Rust code", s.rows, s.pass, s.partial, s.fail, s.error, s.not_rust);
    }
    /// Exit code is success unless a check FAILed or could not run.
    pub fn ok(&self) -> bool {
        self.summary.fail == 0 && self.summary.error == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_rules() {
        let r = FeeRes { kind: 1, target: 8192, max: 15760, min: 1_600_000_000_000, den: 8 };
        // decay clamps at the floor; increase path: used 15760 -> price + price * (15760 - 8192) / (8192 * 8)
        assert_eq!(next_base_fee(&r, 1_600_000_000_000, 0, 1), Some(1_600_000_000_000));
        assert_eq!(next_base_fee(&r, 1_000_000_000_000_000, 15760, 1), Some(1_000_000_000_000_000 + 1_000_000_000_000_000 * 7568 / (8192 * 8)));
        assert_eq!(next_base_fee(&r, 100, 15761, 1), None);
        assert_eq!(next_base_fee(&r, 100, 0, 0), None);
        // elapsed 2 doubles the target: used 8192 is then below target and decays
        assert!(next_base_fee(&r, 10_000_000_000_000_000, 8192, 2).unwrap() < 10_000_000_000_000_000);
        assert_eq!(mk("B1", 5, 5, None, String::new()).status, "PASS");
        assert_eq!(mk("B1", 4, 5, None, String::new()).status, "FAIL");
        let r = mk("S4", 4, 5, Some("fork mixes"), "n".into());
        assert_eq!(r.status, "PARTIAL");
        assert!(r.note.contains("known gap: fork mixes"));
        assert_eq!(mk("B1", 0, 0, None, String::new()).status, "NO-DATA");
    }

    #[test]
    fn every_catalog_id_is_unique_and_named() {
        let mut ids: Vec<&str> = CATALOG.iter().map(|c| c.0).collect();
        assert_eq!(ids.len(), 39);
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), 39);
        assert!(CATALOG.iter().all(|c| !c.1.is_empty()));
    }

    #[test]
    fn ru_search_finds_the_results_root() {
        let (p1, p2) = (160u128 * 10u128.pow(12), 1600u128 * 10u128.pow(9));
        let ids = [[1u8; 32], [2u8; 32]];
        // tx 0 has nonce 0 (152600), tx 1 nonce > 0 (167950)
        let rs: Vec<_> = ids.iter().zip([152600u128, 167950]).map(|(i, c)| (*i, 0u128, 0u128, 342 * p1 + c * p2, c)).collect();
        let target = results_root(&rs);
        assert_eq!(solve(&ids, &[0, 3], 152600 + 167950, p1, p2, &target), Some(vec![152600, 167950]));
        assert_eq!(solve(&ids, &[0, 3], 152600 + 167950 + 1, p1, p2, &target), None);
        assert_eq!(solve(&[], &[], 0, p1, p2, &EMPTY_RESULTS_ROOT), Some(vec![]));
    }
}
