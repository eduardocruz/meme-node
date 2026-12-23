//! Rule-6 identity import (blocks 43511..=43647), STATE-TRANSITION V31 / `tools/rule6_import.py` / docs/IDENTITY-IMPORT.md.
//!
//! The import file (194,353 units, hash in rule param 0x061b) is not in the archive. Its content is therefore taken, as an ORACLE INPUT, from the
//! public state log of Mac export run 5 (`state-full/state-log-commits-42595-43859.jsonl.gz`): [`ImportOracle::from_commits`] reads only the
//! primary record of each unit (the values that are the file: wallets, legacy uuid, profile cid, handle, reserved handles, delegation records,
//! category names, rating records, rater slots, total keys) and nothing else. Everything the engine derives from those is computed here and can
//! be compared with the real commits:
//!
//! derived by rule (not read from the log): principal id (`holder_id` / `derived_id(word(lowest wallet), 1, 0x101)`), unit order of the
//! identities, wallet order, numbering `0003/0004/0005` (kinds 1, 4 and 5 and every `assignedHeight`), the records `0101 0102 0103 010a 0104
//! 0105 0108` of an identity, the reserved-handle record, the mirrors `0121 0122` of a delegation, the category id and its `0705`, the mirrors
//! `0702 0706` of a rating, the rater budget `0703` (sums of the ratings) and `0707`, the totals `0704` (sums over the ratings of a target and
//! category), `0708`, the cursor `0115`, the switch `0119`, the membership log `0117` (head chain), the counters, the units per call (compute
//! meter 1,000 per unit against what the block's system steps left, write meter 8,188 records [INF]).
//! copied from the log: the unit CONTENT above and, for the phases after the identities, which units of a phase belong to which call (the file
//! order inside a phase is not observable; the count per call is derived and compared).
//!
//! Nothing identifying is ever printed or stored by this module: only counts.
use crate::exec::ids::{category_id_bytes, holder_id, membership_append, principal_id_of_address, word_addr};
use crate::exec::rec::Log;
use crate::hash::B32;
use crate::statestore::Op;
use anyhow::Result;
use std::collections::{BTreeMap, BTreeSet};
use std::io::BufRead;
use std::path::Path;

pub const FIRST_CALL: u64 = crate::fork_table::HEIGHT_R6;
pub const LAST_CALL: u64 = 43_647;
/// Units of the whole import (`0115` count); the oracle's own unit count is checked against it.
pub const COUNT: u64 = 194_353;
/// Hash of the import file (rule param 0x061b; the same b32 in `0115` and `0119`), public.
pub const FILE_HASH: B32 = [
    0x9e, 0xc9, 0xa5, 0x1b, 0xcd, 0xa4, 0x18, 0xa2, 0x65, 0xdc, 0x42, 0x1f, 0xfd, 0x44, 0x52, 0xf5, 0x61, 0x05, 0xb8, 0xd7, 0x2c, 0x3f, 0x60, 0xa5, 0xdb, 0xa7, 0x13, 0xa5, 0xb5, 0xc3, 0xf0, 0xa5,
];
/// Ethereum block at which TDH day 20786 was frozen (`0119`), public protocol value.
pub const FREEZE_BLOCK: u64 = 26_517_182;
pub const SYSTEM_WORK: u64 = 2_000_000;
pub const UNIT_COMPUTE: u64 = 1_000;
/// Write meter limit: 8,192 less the 4 fixed records of `finish` [INF, fitted on 27 commits, V31.2].
pub const WRITES_LIMIT: u32 = 8_188;
const DAY_MS: u64 = 86_400_000;
const Z32: B32 = [0u8; 32];

fn rec(tag: u16, parts: &[&[u8]]) -> Vec<u8> {
    let mut v = tag.to_be_bytes().to_vec();
    v.extend([0, 1]);
    for p in parts {
        v.extend_from_slice(p);
    }
    v
}
fn key(fam: u16, parts: &[&[u8]]) -> Vec<u8> {
    let mut k = fam.to_be_bytes().to_vec();
    for p in parts {
        k.extend_from_slice(p);
    }
    k
}

/// One unit of the import file (its content; every other record of the unit is derived).
#[derive(Debug, Clone, PartialEq)]
pub enum Unit {
    /// An identity: wallets (any order), legacy id (kind byte, uuid), profile document cid, handle.
    /// `anchor`: the wallet named by the identity when it is not the lowest wallet (a file field: 368 of 21,732; absent = the lowest wallet).
    Identity { legacy: Option<(u8, [u8; 16])>, wallets: Vec<[u8; 20]>, cid: Option<Vec<u8>>, handle: Option<Vec<u8>>, anchor: Option<[u8; 20]> },
    /// A reserved handle (`0105` status 2).
    Reserved { handle: Vec<u8> },
    /// A delegation: the `0120` record (key without tag, value without tag).
    Delegation { key: Vec<u8>, val: Vec<u8> },
    Category { name: Vec<u8> },
    /// A rating: rater, matter, target kind, target, category, value (i64), slot index in the rater's list.
    Rating { rater: B32, matter: u8, tk: u8, target: B32, category: B32, value: i64, index: u32 },
    /// A rater of a matter, with its slot `i` in the matter's list.
    Rater { rater: B32, matter: u8, i: u32 },
    /// The key of a rating total (`0704`): target kind, target, matter, category.
    Total { tk: u8, target: B32, matter: u8, category: B32 },
    Scan,
}

impl Unit {
    /// Records the unit writes (the write meter's weight, [INF]): identities per `tools/rule6_import.py unit_cost`.
    pub fn cost(&self) -> u32 {
        match self {
            Unit::Identity { legacy, wallets, cid, handle, .. } => 4 + 5 * wallets.len() as u32 + cid.is_some() as u32 + handle.is_some() as u32 + legacy.is_some() as u32,
            Unit::Reserved { .. } | Unit::Total { .. } | Unit::Scan => 1,
            Unit::Delegation { .. } | Unit::Category { .. } | Unit::Rating { .. } => 3,
            Unit::Rater { .. } => 2,
        }
    }
}

/// How many of the next units (costs in file order) one call takes. `run_block_in` 0x103265630 [BIN]: the first unit is always taken; before every
/// later unit the call stops if `used compute + 1,000 > compute_left` or `written + cost > limit`.
pub fn units_in_call(costs: impl IntoIterator<Item = u32>, compute_left: u64, writes_limit: u32) -> usize {
    let (mut n, mut w) = (0usize, 0u32);
    for c in costs {
        if n > 0 && (n as u64 * UNIT_COMPUTE + UNIT_COMPUTE > compute_left || w + c > writes_limit) {
            break;
        }
        n += 1;
        w += c;
    }
    n
}

/// `0115` value: tag | fileHash | count | next | startMs | doneHeight.
pub fn cursor_value(count: u64, next: u64, start_ms: u64, done_height: u64) -> Vec<u8> {
    rec(0x0115, &[&FILE_HASH, &count.to_be_bytes(), &next.to_be_bytes(), &start_ms.to_be_bytes(), &done_height.to_be_bytes()])
}
/// `0119` value: tag | dayC u32 | tdhDay u32 | freezeBlock u64 | fileHash (put once, in the first call).
pub fn switch_value(day_c: u32, tdh_day: u32) -> Vec<u8> {
    rec(0x0119, &[&day_c.to_be_bytes(), &tdh_day.to_be_bytes(), &FREEZE_BLOCK.to_be_bytes(), &FILE_HASH])
}

/// Principal id of an identity unit [BIN `holder_id` / the closure at 0x103285788]: with a legacy id `derived_id(uuid || 0^16, 0, 0x101)`, without
/// `derived_id(word(lowest wallet), 1, 0x101)`.
pub fn principal_id(legacy: &Option<(u8, [u8; 16])>, wallets: &[[u8; 20]]) -> B32 {
    match legacy {
        Some((_, u)) => holder_id(u),
        None => principal_id_of_address(wallets.iter().min().expect("an identity has a wallet")),
    }
}

pub struct ImportOracle {
    /// The units in file order (identities in rule order, then the later phases in the order of the log's calls).
    pub units: Vec<Unit>,
    /// Units per call in the real log (diagnostic, and the `EXEC_IMPORT_SPLIT=log` override).
    pub log_units: BTreeMap<u64, usize>,
    /// Real principal id per identity unit as the log has it (to count `principal id derived`): identity unit index -> id.
    pub log_pids: BTreeMap<usize, B32>,
    /// Sums over the ratings (derived): per (rater, matter) the spent magnitude and count; per total key the sum and the number of non-zero ratings.
    budget: BTreeMap<(B32, u8), (u64, u32)>,
    totals: BTreeMap<(u8, B32, u8, B32), (i128, u64)>,
    raters: [u32; 2],
}

fn fam(k: &[u8]) -> u16 {
    if k.len() < 2 { 0 } else { u16::from_be_bytes([k[0], k[1]]) }
}
fn b32(s: &[u8]) -> B32 {
    s.try_into().expect("32 bytes")
}

impl ImportOracle {
    /// Read the oracle from the state log of an export (`state-log-commits-<a>-<b>.jsonl.gz` with `b >= 43647`) in `dir`; None if there is none.
    pub fn load(dir: &Path) -> Result<Option<ImportOracle>> {
        Ok(load_commits(dir)?.map(|c| ImportOracle::from_commits(&c)))
    }
}

/// The real commits 43511..=43647 of the export's state log in `dir` (None if the log does not reach them).
pub fn load_commits(dir: &Path) -> Result<Option<BTreeMap<u64, Vec<Op>>>> {
    {
        let mut best: Option<(u64, std::path::PathBuf)> = None;
        for e in std::fs::read_dir(dir)?.flatten() {
            let n = e.file_name().to_string_lossy().to_string();
            if let Some(r) = n.strip_prefix("state-log-commits-").and_then(|r| r.strip_suffix(".jsonl.gz")) {
                if let Some((a, b)) = r.split_once('-') {
                    if let (Ok(a), Ok(b)) = (a.parse::<u64>(), b.parse::<u64>()) {
                        if a <= FIRST_CALL && b >= LAST_CALL && best.as_ref().is_none_or(|x| b > x.0) {
                            best = Some((b, e.path()));
                        }
                    }
                }
            }
        }
        let Some((_, p)) = best else { return Ok(None) };
        let rd = std::io::BufReader::new(flate2::read::GzDecoder::new(std::fs::File::open(&p)?));
        let mut commits: BTreeMap<u64, Vec<Op>> = BTreeMap::new();
        for (i, l) in rd.lines().enumerate() {
            let l = l?;
            if i == 0 {
                continue;
            }
            let Some(at) = l.find("\"seq\":") else { continue };
            let seq: u64 = l[at + 6..].split(|c: char| !c.is_ascii_digit()).next().and_then(|s| s.parse().ok()).unwrap_or(0);
            if seq < FIRST_CALL {
                continue;
            }
            if seq > LAST_CALL {
                break;
            }
            commits.insert(seq, crate::diskstate::parse_commit_line(&l)?.1);
        }
        if !commits.contains_key(&FIRST_CALL) || !commits.contains_key(&LAST_CALL) {
            return Ok(None);
        }
        Ok(Some(commits))
    }
}

impl ImportOracle {
    /// Build the unit list from the import-family primary records of commits 43511..=43647.
    pub fn from_commits(commits: &BTreeMap<u64, Vec<Op>>) -> ImportOracle {
        // identities: group by the principal id of the log (grouping key only; the id is re-derived)
        let mut ids: BTreeMap<B32, (Vec<[u8; 20]>, Option<(u8, [u8; 16])>, Option<Vec<u8>>, Option<Vec<u8>>, [u8; 20])> = BTreeMap::new();
        let mut reserved: Vec<(u64, Vec<u8>)> = vec![];
        let mut deleg: Vec<(u64, Vec<u8>, Vec<u8>)> = vec![];
        let mut cat_num: BTreeMap<u64, B32> = BTreeMap::new();
        let mut cat_name: BTreeMap<B32, Vec<u8>> = BTreeMap::new();
        let mut ratings: Vec<(u64, Unit)> = vec![];
        let mut raters: Vec<(u64, Unit)> = vec![];
        let mut totals: Vec<(u64, Unit)> = vec![];
        let mut scan = false;
        let mut log_units: BTreeMap<u64, usize> = BTreeMap::new();
        let mut prev_done = 0u64;
        for (&h, ops) in commits {
            for (k, v) in ops {
                let Some(v) = v else { continue };
                match fam(k) {
                    0x0101 => ids.entry(b32(&k[2..34])).or_default().4 = v[14..34].try_into().unwrap(),
                    0x0102 => ids.entry(b32(&v[4..36])).or_default().0.push(k[2..22].try_into().unwrap()),
                    0x0108 => ids.entry(b32(&v[4..36])).or_default().1 = Some((k[2], k[3..19].try_into().unwrap())),
                    0x0104 => ids.entry(b32(&k[2..34])).or_default().2 = Some(v[12..12 + u32::from_be_bytes(v[8..12].try_into().unwrap()) as usize].to_vec()),
                    0x0105 => {
                        let name = k[6..].to_vec();
                        if v[4..36] == Z32 {
                            reserved.push((h, name));
                        } else {
                            ids.entry(b32(&v[4..36])).or_default().3 = Some(name);
                        }
                    }
                    0x0120 => deleg.push((h, k[2..].to_vec(), v[4..].to_vec())),
                    0x0004 if k[2] == 4 => {
                        cat_num.insert(u64::from_be_bytes(k[35..43].try_into().unwrap()), b32(&v[4..36]));
                    }
                    0x0705 => {
                        let n = u32::from_be_bytes(v[4..8].try_into().unwrap()) as usize;
                        cat_name.insert(b32(&k[2..34]), v[8..8 + n].to_vec());
                    }
                    0x0701 => ratings.push((
                        h,
                        Unit::Rating {
                            rater: b32(&k[2..34]),
                            matter: k[34],
                            tk: k[35],
                            target: b32(&k[36..68]),
                            category: b32(&k[68..100]),
                            value: i64::from_be_bytes(v[4..12].try_into().unwrap()),
                            index: u32::from_be_bytes(v[v.len() - 4..].try_into().unwrap()),
                        },
                    )),
                    0x0707 => raters.push((h, Unit::Rater { rater: b32(&v[4..36]), matter: k[2], i: u32::from_be_bytes(k[3..7].try_into().unwrap()) })),
                    0x0704 => totals.push((h, Unit::Total { tk: k[2], target: b32(&k[3..35]), matter: k[35], category: b32(&k[36..68]) })),
                    0x0708 => scan = true,
                    0x0115 => {
                        let done = u64::from_be_bytes(v[44..52].try_into().unwrap());
                        log_units.insert(h, (done - prev_done) as usize);
                        prev_done = done;
                    }
                    _ => {}
                }
            }
        }
        let mut units: Vec<Unit> = vec![];
        // identities in file order: no legacy id first (ascending lowest wallet), then ascending legacy id
        let mut idl: Vec<(B32, Unit)> = ids
            .into_iter()
            .filter(|(_, v)| !v.0.is_empty())
            .map(|(pid, (mut w, legacy, cid, handle, anchor))| {
                w.sort();
                let anchor = (anchor != w[0]).then_some(anchor);
                (pid, Unit::Identity { legacy, wallets: w, cid, handle, anchor })
            })
            .collect();
        idl.sort_by_key(|(_, u)| match u {
            // no legacy id: ascending lowest wallet; then ascending (kind, uuid)
            Unit::Identity { legacy: None, wallets, .. } => (0u8, 0u8, [0u8; 16], wallets[0]),
            Unit::Identity { legacy: Some((kind, uuid)), .. } => (1u8, *kind, *uuid, [0u8; 20]),
            _ => unreachable!(),
        });
        let mut log_pids = BTreeMap::new();
        for (i, (pid, u)) in idl.into_iter().enumerate() {
            log_pids.insert(i, pid);
            units.push(u);
        }
        reserved.sort();
        units.extend(reserved.into_iter().map(|(_, handle)| Unit::Reserved { handle }));
        deleg.sort();
        units.extend(deleg.into_iter().map(|(_, key, val)| Unit::Delegation { key, val }));
        units.extend(cat_num.values().map(|id| Unit::Category { name: cat_name.get(id).cloned().unwrap_or_default() }));
        let rating_key = |u: &Unit| match u {
            Unit::Rating { rater, matter, index, .. } => [&rater[..], &[*matter][..], &index.to_be_bytes()[..]].concat(),
            _ => vec![],
        };
        let mut ro = ratings;
        ro.sort_by(|a, b| (a.0, rating_key(&a.1)).cmp(&(b.0, rating_key(&b.1))));
        let ratings: Vec<Unit> = ro.into_iter().map(|x| x.1).collect();
        let rater_key = |u: &Unit| match u {
            Unit::Rater { matter, i, .. } => [&[*matter][..], &i.to_be_bytes()[..]].concat(),
            _ => vec![],
        };
        let total_key = |u: &Unit| match u {
            Unit::Total { tk, target, matter, category } => [&[*tk][..], &target[..], &[*matter][..], &category[..]].concat(),
            _ => vec![],
        };
        let mut rt = raters;
        rt.sort_by(|a, b| (a.0, rater_key(&a.1)).cmp(&(b.0, rater_key(&b.1))));
        let mut tt = totals;
        tt.sort_by(|a, b| (a.0, total_key(&a.1)).cmp(&(b.0, total_key(&b.1))));
        // sums over the ratings (what the engine derives for the rater budgets and the totals)
        let mut budget: BTreeMap<(B32, u8), (u64, u32)> = BTreeMap::new();
        let mut tot: BTreeMap<(u8, B32, u8, B32), (i128, u64)> = BTreeMap::new();
        for u in &ratings {
            if let Unit::Rating { rater, matter, tk, target, category, value, .. } = u {
                let b = budget.entry((*rater, *matter)).or_default();
                b.0 += value.unsigned_abs();
                b.1 += 1;
                let t = tot.entry((*tk, *target, *matter, *category)).or_default();
                t.0 += *value as i128;
                t.1 += (*value != 0) as u64;
                if *matter == 1 {
                    // the all-categories total of a target (category word 0xff..ff), matter 1 only
                    let t = tot.entry((*tk, *target, *matter, [0xff; 32])).or_default();
                    t.0 += *value as i128;
                    t.1 += (*value != 0) as u64;
                }
            }
        }
        let mut rc = [0u32; 2];
        for (_, u) in &rt {
            if let Unit::Rater { matter, .. } = u {
                rc[(*matter as usize).saturating_sub(1).min(1)] += 1;
            }
        }
        units.extend(ratings);
        units.extend(rt.into_iter().map(|x| x.1));
        units.extend(tt.into_iter().map(|x| x.1));
        if scan {
            units.push(Unit::Scan);
        }
        ImportOracle { units, log_units, log_pids, budget, totals: tot, raters: rc }
    }

    /// The oracle of a parsed Identities file (`import_file`): the units are already in the official order; the rater budgets, the totals and the
    /// per-matter rater counts are derived from the rating units exactly as `from_commits` derives them.
    pub fn from_units(units: Vec<Unit>) -> ImportOracle {
        let mut budget: BTreeMap<(B32, u8), (u64, u32)> = BTreeMap::new();
        let mut tot: BTreeMap<(u8, B32, u8, B32), (i128, u64)> = BTreeMap::new();
        let mut rc = [0u32; 2];
        for u in &units {
            match u {
                Unit::Rating { rater, matter, tk, target, category, value, .. } => {
                    let b = budget.entry((*rater, *matter)).or_default();
                    b.0 += value.unsigned_abs();
                    b.1 += 1;
                    let t = tot.entry((*tk, *target, *matter, *category)).or_default();
                    t.0 += *value as i128;
                    t.1 += (*value != 0) as u64;
                    if *matter == 1 {
                        let t = tot.entry((*tk, *target, *matter, [0xff; 32])).or_default();
                        t.0 += *value as i128;
                        t.1 += (*value != 0) as u64;
                    }
                }
                Unit::Rater { matter, .. } => rc[(*matter as usize).saturating_sub(1).min(1)] += 1,
                _ => {}
            }
        }
        ImportOracle { units, log_units: BTreeMap::new(), log_pids: BTreeMap::new(), budget, totals: tot, raters: rc }
    }

    /// Units of the identity phase whose derived principal id differs from the log's (0 when the rule holds).
    pub fn pid_mismatches(&self) -> usize {
        self.log_pids.iter().filter(|(i, pid)| match &self.units[**i] {
            Unit::Identity { legacy, wallets, .. } => principal_id(legacy, wallets) != **pid,
            _ => true,
        }).count()
    }
}

/// What one call wrote.
pub struct Step {
    pub ops: Vec<Op>,
    /// Units taken by this call and, when the log has the call, the units the real commit took.
    pub units: usize,
    pub log_units: Option<usize>,
}

/// The import part of block `height` (slot start `slot_start_ms`): the identity-import write set of one call over the state `get` reads.
/// `compute_left` is the block's system budget minus the work of the earlier system steps; `force_units` overrides the meter (diagnostic).
/// Empty before the first call, after the last, and when the oracle has no unit left.
pub fn step(o: &ImportOracle, get: &dyn Fn(&[u8]) -> Option<Vec<u8>>, height: u64, slot_start_ms: u64, compute_left: u64, force_units: Option<usize>) -> Step {
    let none = Step { ops: vec![], units: 0, log_units: None };
    if height < FIRST_CALL {
        return none;
    }
    let cur = get(&key(0x0115, &[]));
    let (done, start_ms, done_height) = match &cur {
        Some(c) if c.len() == 68 => (u64::from_be_bytes(c[44..52].try_into().unwrap()), u64::from_be_bytes(c[52..60].try_into().unwrap()), u64::from_be_bytes(c[60..68].try_into().unwrap())),
        _ => (0, slot_start_ms / DAY_MS * DAY_MS, 0),
    };
    if done_height != 0 || done as usize >= o.units.len() {
        return none;
    }
    let first_call = cur.is_none();
    let rest = &o.units[done as usize..];
    let n = force_units.unwrap_or_else(|| units_in_call(rest.iter().map(|u| u.cost()), compute_left, WRITES_LIMIT)).min(rest.len());
    let h = height.to_be_bytes();
    let counter = |kind: u8, scope: &B32| get(&key(0x0003, &[&[kind], scope])).filter(|v| v.len() >= 12).map(|v| u64::from_be_bytes(v[4..12].try_into().unwrap())).unwrap_or(1);
    let mut next_p = counter(1, &Z32);
    let mut next_c = counter(4, &Z32);
    let mut log = get(&key(0x0117, &[])).and_then(|v| Log::dec(&v)).unwrap_or_default();
    let mut ops: Vec<Op> = vec![];
    let mut put = |k: Vec<u8>, v: Vec<u8>| ops.push((k, Some(v)));
    for u in &rest[..n] {
        match u {
            Unit::Identity { legacy, wallets, cid, handle, anchor } => {
                let mut ws = wallets.clone();
                ws.sort();
                let pid = principal_id(legacy, &ws);
                let num = next_p;
                next_p += 1;
                let hb = handle.clone().unwrap_or_default();
                let mut v = rec(0x0101, &[&[1, 1], &h, &anchor.unwrap_or(ws[0]), &(hb.len() as u32).to_be_bytes(), &hb]);
                v.extend(0u64.to_be_bytes());
                v.extend([0, 0, 0, 0, ws.len() as u8]);
                v.extend([0, 0, 0, 0, 0, 0, 0, 0, 0]);
                put(key(0x0101, &[&pid]), v);
                put(key(0x0004, &[&[1], &Z32, &num.to_be_bytes()]), rec(0x0004, &[&pid, &h]));
                put(key(0x0005, &[&[1], &Z32, &pid]), rec(0x0005, &[&num.to_be_bytes(), &h]));
                put(key(0x0003, &[&[5], &pid]), rec(0x0003, &[&(ws.len() as u64 + 1).to_be_bytes()]));
                for (i, a) in ws.iter().enumerate() {
                    let w = word_addr(a);
                    put(key(0x0102, &[a]), rec(0x0102, &[&pid, &[7], &Z32, &0u32.to_be_bytes(), &[i as u8]]));
                    put(key(0x0103, &[&pid, a]), rec(0x0103, &[]));
                    put(key(0x010a, &[&pid, &[i as u8]]), rec(0x010a, &[a]));
                    put(key(0x0004, &[&[5], &pid, &(i as u64 + 1).to_be_bytes()]), rec(0x0004, &[&w, &h]));
                    put(key(0x0005, &[&[5], &pid, &w]), rec(0x0005, &[&(i as u64 + 1).to_be_bytes(), &h]));
                    log = membership_append(&log, 1, &pid, a).unwrap_or(log);
                }
                if let Some(c) = cid {
                    put(key(0x0104, &[&pid]), rec(0x0104, &[&1u32.to_be_bytes(), &(c.len() as u32).to_be_bytes(), c, &h]));
                }
                if let Some(name) = handle {
                    put(key(0x0105, &[&(name.len() as u32).to_be_bytes(), name]), rec(0x0105, &[&pid, &[1], &start_ms.to_be_bytes(), &0u64.to_be_bytes()]));
                }
                if let Some((kind, uuid)) = legacy {
                    put(key(0x0108, &[&[*kind], uuid]), rec(0x0108, &[&pid, &[0]]));
                }
            }
            Unit::Reserved { handle } => {
                put(key(0x0105, &[&(handle.len() as u32).to_be_bytes(), handle]), rec(0x0105, &[&Z32, &[2], &start_ms.to_be_bytes(), &u64::MAX.to_be_bytes()]));
            }
            Unit::Delegation { key: k, val } => {
                // 0120 key: scope u8, holder b32, collection a20, delegate a20, useCase u16, allTokens u8, tokenId b32
                let (scope, holder, coll, dele, rest_) = (&k[0..1], &k[1..33], &k[33..53], &k[53..73], &k[73..]);
                // `setHeight` (value bytes 9..17) is the block of the call: a unit read from the file carries 0 there, a unit read from the log already has it
                let mut val = val.clone();
                if val.len() == 49 {
                    val[9..17].copy_from_slice(&h);
                }
                put(key(0x0120, &[k]), rec(0x0120, &[&val]));
                put(key(0x0121, &[dele, scope, holder, coll, rest_]), rec(0x0121, &[]));
                put(key(0x0122, &[coll, scope, holder, dele, rest_]), rec(0x0122, &[]));
            }
            Unit::Category { name } => {
                let id = category_id_bytes(name);
                let num = next_c;
                next_c += 1;
                put(key(0x0705, &[&id]), rec(0x0705, &[&(name.len() as u32).to_be_bytes(), name, &h]));
                put(key(0x0004, &[&[4], &Z32, &num.to_be_bytes()]), rec(0x0004, &[&id, &h]));
                put(key(0x0005, &[&[4], &Z32, &id]), rec(0x0005, &[&num.to_be_bytes(), &h]));
            }
            Unit::Rating { rater, matter, tk, target, category, value, index } => {
                put(key(0x0701, &[rater, &[*matter, *tk], target, category]), rec(0x0701, &[&value.to_be_bytes(), &h, &[0], &index.to_be_bytes()]));
                put(key(0x0702, &[&[*tk], target, &[*matter], category, rater]), rec(0x0702, &[]));
                put(key(0x0706, &[rater, &[*matter], &index.to_be_bytes()]), rec(0x0706, &[&[*tk], target, category]));
            }
            Unit::Rater { rater, matter, i } => {
                let (spent, count) = o.budget.get(&(*rater, *matter)).copied().unwrap_or((0, 0));
                put(key(0x0703, &[rater, &[*matter]]), rec(0x0703, &[&spent.to_be_bytes(), &count.to_be_bytes(), &i.to_be_bytes()]));
                put(key(0x0707, &[&[*matter], &i.to_be_bytes()]), rec(0x0707, &[rater]));
            }
            Unit::Total { tk, target, matter, category } => {
                let (sum, n) = o.totals.get(&(*tk, *target, *matter, *category)).copied().unwrap_or((0, 0));
                put(key(0x0704, &[&[*tk], target, &[*matter], category]), rec(0x0704, &[&sum.to_be_bytes(), &n.to_be_bytes()]));
            }
            Unit::Scan => {
                let day = (slot_start_ms / DAY_MS) as u32;
                put(key(0x0708, &[]), rec(0x0708, &[&o.raters[0].to_be_bytes(), &o.raters[1].to_be_bytes(), &0u32.to_be_bytes(), &[0], &0u32.to_be_bytes(), &day.to_be_bytes()]));
            }
        }
    }
    // finish (once per call): kind-1 counter, kind-4 counter (a counter of 1 is logged as a delete), membership log, cursor, switch (first call)
    put(key(0x0003, &[&[1], &Z32]), rec(0x0003, &[&next_p.to_be_bytes()]));
    if next_c > 1 {
        put(key(0x0003, &[&[4], &Z32]), rec(0x0003, &[&next_c.to_be_bytes()]));
    } else {
        ops.push((key(0x0003, &[&[4], &Z32]), None));
    }
    let mut put = |k: Vec<u8>, v: Vec<u8>| ops.push((k, Some(v)));
    put(key(0x0117, &[]), log.enc());
    let done_after = done + n as u64;
    let finished = done_after as usize >= o.units.len();
    put(key(0x0115, &[]), cursor_value(o.units.len() as u64, done_after, start_ms, if finished { height } else { 0 }));
    if first_call {
        let day = (slot_start_ms / DAY_MS) as u32;
        put(key(0x0119, &[]), switch_value(day, day - 1));
    }
    Step { ops, units: n, log_units: o.log_units.get(&height).copied() }
}

/// The rule-6 schedule entry [INF]: the 11 params of `versions::rule_v6_params` 0x103342c50 (spec `rule-params.md`) with the widths of
/// `rule-param-table.md`, the import hash in 0x061b, zero word, activation slot 47520 (first slot of day 20787). The real entry is in the 0.28.0
/// release file (not archived); this reconstruction reproduces the header `state_root` of 43511..43543 (the schedule root commits it).
pub fn rule6_schedule_entry() -> crate::state::SchedEntry {
    let a = crate::fork_table::SLOT_R6;
    let be = |v: u64, n: usize| v.to_be_bytes()[8 - n..].to_vec();
    let params = vec![
        (0x0605u16, be(31_536_000_000, 8)),
        (0x0606, be(64, 2)),
        (0x0607, be(256, 2)),
        (0x0608, be(4096, 4)),
        (0x0609, be((1u64 << 53) - 1, 8)),
        (0x060a, be(2_592_000_000, 8)),
        (0x0613, be(16, 1)),
        (0x061b, FILE_HASH.to_vec()),
        (0x061c, be(86_400_000, 8)),
        (0x061d, be(8192, 4)),
        (0x090d, be(7, 2)),
    ];
    crate::state::SchedEntry { version: 6, params, a, b: crate::state::GENESIS_MS + a * crate::state::SLOT_MS, word: [0; 32] }
}

/// Families (first two key bytes) that the import writes, for comparing a predicted write set with a real commit.
pub const FAMILIES: [u16; 24] = [
    0x0003, 0x0004, 0x0005, 0x0101, 0x0102, 0x0103, 0x0104, 0x0105, 0x0108, 0x010a, 0x0115, 0x0117, 0x0119, 0x0120, 0x0121, 0x0122, 0x0701, 0x0702, 0x0703, 0x0704, 0x0705, 0x0706, 0x0707, 0x0708,
];

/// Per family: (records predicted, records of the real commit, records equal), over the import families of one call.
pub fn compare(pred: &[Op], real: &[Op]) -> BTreeMap<u16, (usize, usize, usize)> {
    let fset: BTreeSet<u16> = FAMILIES.iter().copied().collect();
    // numbering kind 3 (an address that receives a balance, `predict_sys::numbering`) is the ordinary block's, not the import's
    let mine = |k: &Vec<u8>| fset.contains(&fam(k)) && !(matches!(fam(k), 3..=5) && k.get(2) == Some(&3));
    let pm: BTreeMap<&Vec<u8>, &Option<Vec<u8>>> = pred.iter().filter(|(k, _)| mine(k)).map(|(k, v)| (k, v)).collect();
    let rm: BTreeMap<&Vec<u8>, &Option<Vec<u8>>> = real.iter().filter(|(k, _)| mine(k)).map(|(k, v)| (k, v)).collect();
    let mut out: BTreeMap<u16, (usize, usize, usize)> = BTreeMap::new();
    for (k, v) in &pm {
        let e = out.entry(fam(k)).or_default();
        e.0 += 1;
        if rm.get(*k) == Some(v) {
            e.2 += 1;
        }
    }
    for k in rm.keys() {
        out.entry(fam(k)).or_default().1 += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// V31.2: 47 attest-clean entries (1,992,800) leave 7,200 of compute: 7 units (the 8th would reach 8,000), the first unit is always taken.
    #[test]
    fn compute_meter_takes_seven_units_after_the_clean() {
        assert_eq!(units_in_call(std::iter::repeat_n(10, 20), SYSTEM_WORK - 47 * 42_400, WRITES_LIMIT), 7);
        assert_eq!(units_in_call(std::iter::repeat_n(10, 20), 0, WRITES_LIMIT), 1, "the first unit is always taken");
        assert_eq!(units_in_call(std::iter::repeat_n(3, 5000), SYSTEM_WORK, WRITES_LIMIT), 2000, "compute binds at 2,000 units");
        assert_eq!(units_in_call(std::iter::repeat_n(10, 5000), SYSTEM_WORK, WRITES_LIMIT), 818, "writes bind: 818 x 10 = 8,180 <= 8,188");
    }

    #[test]
    fn cursor_and_switch_layout() {
        let c = cursor_value(COUNT, 7, 1_795_996_800_000, 0);
        assert_eq!(c.len(), 68);
        assert_eq!(&c[..4], &[1, 0x15, 0, 1]);
        assert_eq!(&c[36..44], &194_353u64.to_be_bytes());
        assert_eq!(&c[44..52], &7u64.to_be_bytes());
        let s = switch_value(20787, 20786);
        assert_eq!(s.len(), 52);
        assert_eq!(&s[4..8], &20787u32.to_be_bytes());
        assert_eq!(&s[8..12], &20786u32.to_be_bytes());
    }

    #[test]
    fn unit_cost_is_the_record_count() {
        let w = |n: usize| (0..n).map(|i| [i as u8; 20]).collect::<Vec<_>>();
        assert_eq!(Unit::Identity { legacy: None, wallets: w(2), cid: None, handle: None, anchor: None }.cost(), 14);
        assert_eq!(Unit::Identity { legacy: Some((1, [0; 16])), wallets: w(1), cid: Some(vec![1]), handle: Some(vec![1]), anchor: None }.cost(), 12);
    }

    /// A synthetic one-identity import: the call writes the documented family counts and the counters of V31.1.
    #[test]
    fn first_call_of_a_synthetic_import() {
        let o = ImportOracle {
            units: vec![Unit::Identity { legacy: None, wallets: vec![[2; 20], [1; 20]], cid: None, handle: None, anchor: None }, Unit::Reserved { handle: b"abc".to_vec() }],
            log_units: BTreeMap::new(),
            log_pids: BTreeMap::new(),
            budget: BTreeMap::new(),
            totals: BTreeMap::new(),
            raters: [0, 0],
        };
        let st = step(&o, &|_| None, FIRST_CALL, 1_795_996_800_000 + 30_000, SYSTEM_WORK, Some(1));
        let mut n: BTreeMap<u16, usize> = BTreeMap::new();
        for (k, _) in &st.ops {
            *n.entry(fam(k)).or_default() += 1;
        }
        assert_eq!(n[&0x0003], 3, "kind 5 + kind 1 put + kind 4 del");
        assert_eq!((n[&0x0004], n[&0x0005], n[&0x0101], n[&0x0102], n[&0x0103], n[&0x010a]), (3, 3, 1, 2, 2, 2));
        assert_eq!((n[&0x0115], n[&0x0117], n[&0x0119]), (1, 1, 1));
        let k1 = st.ops.iter().find(|(k, _)| k == &key(0x0003, &[&[1], &Z32])).unwrap().1.clone().unwrap();
        assert_eq!(u64::from_be_bytes(k1[4..12].try_into().unwrap()), 2, "1 + principals numbered so far");
        assert!(st.ops.iter().any(|(k, v)| k == &key(0x0003, &[&[4], &Z32]) && v.is_none()), "the kind-4 counter of 1 is a delete");
    }
}
