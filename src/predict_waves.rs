//! Rule-7 waves import, kind 2 (blocks 46,328.., 11 blocks on the chain): P61 1.15 and 1.16 as the official `crates/chain-exec/src/import/waves.rs` writes it, from the
//! parsed Waves v1 file ([`crate::waves_file`], hash `wavesImportFileHash` 0x0660). The sibling of [`crate::predict_import`] (kind 1, the identities): the same
//! per-block runner (the first unit always runs; after it a unit runs while the compute left holds 1,000 and the block's import records stay within
//! `importRecordsPerBlock`), with the plan of the second kind.
//!
//! The plan is the file as a list of units, each written whole in one block, in the official order (a one-line `docs/EXECUTOR.md` 15r table has the sections):
//! G groups, M stored members, W waves, C REP categories, D1 decisions, D2 pauses, D3 entries, D4 history rows, D5 (decision, author) pairs, D6 votes, D7 (decision, voter)
//! pairs, D8 results, D9 polls, D10 the vote scan's start, R1 wave REP rows, R2 raters, R3 totals, E the end. Every aggregate is one unit written once with its final value.
//! Once a block it reads and writes NumberCounter 8 (wave), 9 (decision), 10 (entry) and 4 (REP category) (four records; the cursor `050b` is the fifth).
//!
//! EXACT (read from the official source): unit order and content, the record layouts and key layouts of the 33 families the units write, the records each unit counts
//! for the block bound, the numbering, the derived ids, both policy hashes and the closed-poll outcome hash. HYPOTHESIS (no real file here to check): that the chain's
//! binary of the 0.29.0 era wrote these layouts byte for byte (they equal meme-node's own 0501 / 0401 layouts read from real snapshot rows, `exec/r7.rs`), the compute
//! left of blocks 46,328..46,338 (taken from what the other system steps leave, as the identity import does), and `startMs` = the entry's `activationTimeMs`.
//! Nothing identifying is ever printed or stored by this module: only counts.
use crate::exec::ids::{category_id_bytes, derived_id};
use crate::hash::{k, t, u, B32};
use crate::statestore::Op;
use crate::waves_file::{self as wf, DecisionConfig, RowMember, Uuid, WavesFile, ZERO16};
use anyhow::{anyhow, bail, Result};
use std::collections::{BTreeMap, BTreeSet};

pub const FIRST_CALL: u64 = crate::fork_table::HEIGHT_R7;
/// `importRecordsPerBlock` of the rule-7 entry (0x061d, 7,600); the cursor and the four counters are five of them.
pub const RECORDS_PER_BLOCK: u32 = 7_600;
pub const ONCE_RECORDS: u32 = 4;
/// The write meter for the units alone: `importRecordsPerBlock` less the four counters and the cursor.
pub const WRITES_LIMIT: u32 = RECORDS_PER_BLOCK - ONCE_RECORDS - 1;
pub const MAX_UNIT_RECORDS: u64 = 5;
const Z32: B32 = [0u8; 32];

const OBJ_PRINCIPAL: u16 = 0x0101;
const OBJ_GROUP: u16 = 0x0401;
const OBJ_WAVE: u16 = 0x0501;
const OBJ_DECISION: u16 = 0x0601;
const OBJ_ENTRY: u16 = 0x0603;
const OBJ_POLL: u16 = 0x060B;
const LEGACY_GROUP: u8 = 2;
const LEGACY_WAVE: u8 = 3;
const LEGACY_DECISION: u8 = 4;
const LEGACY_ENTRY: u8 = 5;
const LEGACY_POLL: u8 = 6;
const NUMBER_WAVE: u8 = 8;
const NUMBER_DECISION: u8 = 9;
const NUMBER_ENTRY: u8 = 10;
const NUMBER_REP_CATEGORY: u8 = 4;
const COUNTERS: [u8; 4] = [NUMBER_WAVE, NUMBER_DECISION, NUMBER_ENTRY, NUMBER_REP_CATEGORY];
const LEGACY: u8 = 2;
const PUBLIC: u8 = 1;
const CHAT: u8 = 1;
const MATTER_WAVE_REP: u8 = 3;
const TARGET_WAVE: u8 = 2;
const POLL_CLOSED: u8 = 2;
const STAGE_FINAL: u8 = 3;
const DECIDED: u8 = 2;

fn key(fam: u16, parts: &[&[u8]]) -> Vec<u8> {
    let mut k = fam.to_be_bytes().to_vec();
    for p in parts {
        k.extend_from_slice(p);
    }
    k
}

/// `legacy_object_id`: the 16-byte UUID left-aligned in the base word, index 0, the object's kind.
pub fn legacy_object_id(uuid: &Uuid, kind: u16) -> B32 {
    let mut base = Z32;
    base[..16].copy_from_slice(uuid);
    derived_id(&base, 0, kind)
}

/// A profile's principal (the id rule 6 imported).
pub fn principal(uuid: &Uuid) -> B32 {
    legacy_object_id(uuid, OBJ_PRINCIPAL)
}

/// A GroupRef at version 0 (a group's id and version), or the zero ref for no group.
fn group_ref(uuid: &Uuid) -> (B32, u32) {
    if *uuid == ZERO16 { (Z32, 0) } else { (legacy_object_id(uuid, OBJ_GROUP), 0) }
}

/// A value under construction: `tag || 0001 || fields`, and whether any field is non-zero (a record whose value fields are all zero is never stored, 4.1: the write is a delete).
struct V {
    b: Vec<u8>,
    nz: bool,
}

impl V {
    fn new(tag: u16) -> V {
        let mut b = tag.to_be_bytes().to_vec();
        b.extend_from_slice(&[0, 1]);
        V { b, nz: false }
    }
    /// A presence family: the record's existence is the fact.
    fn presence(tag: u16) -> V {
        let mut v = V::new(tag);
        v.nz = true;
        v
    }
    fn raw(mut self, x: &[u8], nonzero: bool) -> V {
        self.b.extend_from_slice(x);
        self.nz |= nonzero;
        self
    }
    fn u8(self, x: u8) -> V {
        self.raw(&[x], x != 0)
    }
    fn u32(self, x: u32) -> V {
        self.raw(&x.to_be_bytes(), x != 0)
    }
    fn u64(self, x: u64) -> V {
        self.raw(&x.to_be_bytes(), x != 0)
    }
    fn i64(self, x: i64) -> V {
        self.raw(&x.to_be_bytes(), x != 0)
    }
    fn i128(self, x: i128) -> V {
        self.raw(&x.to_be_bytes(), x != 0)
    }
    fn bool(self, x: bool) -> V {
        self.raw(&[u8::from(x)], x)
    }
    fn b32(self, x: &B32) -> V {
        self.raw(x, *x != Z32)
    }
    /// `bytes` / `string`: u32 length, then the bytes.
    fn bytes(self, x: &[u8]) -> V {
        self.raw(&(x.len() as u32).to_be_bytes(), false).raw(x, !x.is_empty())
    }
    /// A GroupRef: bytes32 id, uint32 version.
    fn gref(self, g: &(B32, u32)) -> V {
        self.b32(&g.0).u32(g.1)
    }
    /// A DecisionConfig as its record's struct, in field order (the same bytes as the CE the policy hash covers).
    fn config(self, c: &DecisionConfig) -> V {
        let mut e = Vec::with_capacity(256);
        c.encode(&mut e);
        // nonzero: any byte of the CE other than the optional's absent tag and the list's zero count, which every config has; a config of all zero fields is
        // not stored, and no record here is only a config
        let nz = e.iter().any(|b| *b != 0);
        self.raw(&e, nz)
    }
    fn done(self) -> Option<Vec<u8>> {
        self.nz.then_some(self.b)
    }
}

fn put(ops: &mut Vec<Op>, k: Vec<u8>, v: V) {
    ops.push((k, v.done()));
}

/// keccak256 of the CE of (submitGroup, voteGroup, metadataCid, config): a decision policy's signed fields (1.16).
pub fn decision_policy_hash(submit: &(B32, u32), vote: &(B32, u32), cid: &[u8], config: &DecisionConfig) -> B32 {
    let mut b = Vec::with_capacity(512);
    for g in [submit, vote] {
        b.extend_from_slice(&g.0);
        b.extend_from_slice(&g.1.to_be_bytes());
    }
    b.extend_from_slice(&(cid.len() as u32).to_be_bytes());
    b.extend_from_slice(cid);
    config.encode(&mut b);
    k(&[&b])
}

/// keccak256 of WavePolicy's CE value (P40 7.5): the three GroupRefs and the activation height. The 0502 value without its 4-byte header, as `exec::r7::policy_hash`.
pub fn wave_policy_hash(refs: &[(B32, u32); 3], height: u64) -> B32 {
    let mut b = Vec::with_capacity(116);
    for g in refs {
        b.extend_from_slice(&g.0);
        b.extend_from_slice(&g.1.to_be_bytes());
    }
    b.extend_from_slice(&height.to_be_bytes());
    k(&[&b])
}

/// A closed poll's outcome (1.16): `H("6529.PollOutcome.v1", bytes32 q, bytes32 optionsHash, uint32 ballots, bytes32 keccak256(CE of the tallies, list<uint32>))`.
pub fn poll_outcome(q: &B32, options_hash: &B32, ballots: u32, tallies: &[u32]) -> B32 {
    let mut ce = Vec::with_capacity(4 + 4 * tallies.len());
    ce.extend_from_slice(&(tallies.len() as u32).to_be_bytes());
    for x in tallies {
        ce.extend_from_slice(&x.to_be_bytes());
    }
    k(&[&t("6529.PollOutcome.v1"), q, options_hash, &u(ballots), &k(&[&ce])])
}

/// One unit of the plan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unit {
    Group(usize),
    Member(usize),
    Wave(usize),
    Category(usize),
    Decision(usize),
    Pause(usize),
    Entry(usize),
    History(usize),
    Author(usize),
    Vote(usize),
    Budget(usize),
    Result(usize),
    Poll(usize),
    DecisionsEnd,
    Rating(usize),
    Rater(usize),
    Total(usize),
    End,
}

/// The sections, in order; [`WavesPlan::sections`] counts each one's units.
pub const SECTIONS: [&str; 18] = [
    "groups", "members", "waves", "categories", "decisions", "pauses", "entries", "history", "authors", "votes", "budgets", "results", "polls", "decisionsEnd", "ratings", "raters", "totals", "end",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecisionUnit {
    pub id: B32,
    pub wave: B32,
    pub submit_group: (B32, u32),
    pub vote_group: (B32, u32),
    pub config: DecisionConfig,
    pub policy_hash: B32,
    pub active_entries: u32,
    pub live_pauses: u8,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntryUnit {
    pub id: B32,
    pub decision: B32,
    pub author: B32,
    pub total: i128,
    pub integral: i128,
    pub t_last: u64,
    pub history_next: u32,
    pub list_index: Option<u32>,
    pub integrals: Vec<i128>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BudgetUnit {
    pub voter: B32,
    pub decision: B32,
    pub spent: u64,
    pub count: u32,
    pub peak: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RaterUnit {
    pub rater: B32,
    pub spent: u64,
    pub count: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TotalUnit {
    pub wave: B32,
    pub category: B32,
    pub sum: i128,
    pub count: u64,
}

/// One step of an entry's integral (1.16): `integral + total * dt`, `None` when the sum leaves int128.
pub fn integral_step(integral: i128, total: i128, dt: i128) -> Option<i128> {
    let m = total.unsigned_abs().checked_mul(dt.unsigned_abs())?;
    if (total < 0) == (dt < 0) { integral.checked_add_unsigned(m) } else { integral.checked_sub_unsigned(m) }
}

/// The import's plan: the file and what its units need, built once (the official `WavesPlan`).
#[derive(Clone, Debug)]
pub struct WavesPlan {
    file: WavesFile,
    file_hash: B32,
    ends: [u64; 18],
    wave_decisions: Vec<u32>,
    categories: Vec<(B32, String)>,
    pub decisions: Vec<DecisionUnit>,
    pause_at: Vec<Option<u32>>,
    pause_decision: Vec<usize>,
    pub entries: Vec<EntryUnit>,
    history: Vec<(usize, u32)>,
    authors: Vec<(B32, B32, u8)>,
    vote_at: Vec<(u32, usize)>,
    budgets: Vec<BudgetUnit>,
    result_decision: Vec<usize>,
    pub polls: Vec<(B32, B32)>,
    ratings: Vec<(B32, u32)>,
    raters: Vec<RaterUnit>,
    totals: Vec<TotalUnit>,
}

impl WavesPlan {
    /// The plan of a file `WavesFile::check` accepted. It sums each entry's integral as the official start check does, which holds it to int128.
    pub fn new(file: WavesFile, file_hash: B32) -> Result<WavesPlan> {
        let f = &file;
        let t_w = f.header.freeze_ms;
        let wave_index: BTreeMap<Uuid, usize> = f.waves.iter().enumerate().map(|(i, w)| (w.legacy_id, i)).collect();
        let decision_index: BTreeMap<Uuid, usize> = f.decisions.iter().enumerate().map(|(i, d)| (d.legacy_id, i)).collect();
        let dix = |x: &Uuid| decision_index.get(x).copied().ok_or_else(|| anyhow!("rule 7: a row names no decision of the file"));
        // W: decisions not ARCHIVED per wave
        let mut wave_decisions = vec![0u32; f.waves.len()];
        for d in &f.decisions {
            if d.status != wf::ARCHIVED {
                if let Some(&w) = wave_index.get(&d.wave) {
                    wave_decisions[w] += 1;
                }
            }
        }
        // C: the names the decisions (DRAFT or PUBLISHED with REP credit), then the wave REP rows, give first; ascending by categoryId
        let mut names: BTreeMap<B32, String> = BTreeMap::new();
        let credit = f.decisions.iter().filter(|d| d.config.credit_source == wf::CREDIT_REP && matches!(d.status, wf::DRAFT | wf::PUBLISHED) && !d.credit_category.is_empty()).map(|d| d.credit_category.as_str());
        for name in credit.chain(f.wave_rep.iter().map(|r| r.category.as_str())) {
            if !name.is_empty() {
                names.entry(category_id_bytes(name.as_bytes())).or_insert_with(|| name.to_string());
            }
        }
        let categories: Vec<(B32, String)> = names.into_iter().collect();
        // D2: live pauses (ACTIVE, not ended at T_w), in pauseId order per decision
        let mut live: BTreeMap<usize, u32> = BTreeMap::new();
        let mut pause_at = Vec::with_capacity(f.pauses.len());
        let mut pause_decision = Vec::with_capacity(f.pauses.len());
        for p in &f.pauses {
            let d = dix(&p.decision)?;
            pause_decision.push(d);
            let is_live = p.status == wf::PAUSE_ACTIVE && (p.end == 0 || p.end >= t_w);
            pause_at.push(if is_live {
                let n = live.entry(d).or_insert(0);
                *n += 1;
                Some(*n - 1)
            } else {
                None
            });
        }
        // D3: ACTIVE entries' places per decision, totals from the history
        let mut active: BTreeMap<usize, u32> = BTreeMap::new();
        let mut entries = Vec::with_capacity(f.entries.len());
        let mut history = Vec::new();
        let mut entry_decision = Vec::with_capacity(f.entries.len());
        for (ei, e) in f.entries.iter().enumerate() {
            let d = dix(&e.decision)?;
            entry_decision.push(d);
            let keep = f.decisions[d].config.counted();
            let (mut integral, mut t_last, mut total) = (0i128, e.created_ms, 0i128);
            let mut integrals = Vec::with_capacity(e.history.len());
            for (j, h) in e.history.iter().enumerate() {
                if j > 0 {
                    let dt = i128::from(h.t) - i128::from(t_last);
                    integral = integral_step(integral, total, dt).ok_or_else(|| anyhow!("rule 7 item 3: an entry's integral past int128"))?;
                }
                integrals.push(integral);
                (t_last, total) = (h.t, h.total_after);
            }
            let list_index = if e.status == wf::ENTRY_ACTIVE {
                let n = active.entry(d).or_insert(0);
                *n += 1;
                Some(*n - 1)
            } else {
                None
            };
            let history_next = if keep { u32::try_from(e.history.len()).map_err(|_| anyhow!("a history past 2^32"))? } else { 0 };
            history.extend((0..history_next).map(|j| (ei, j)));
            entries.push(EntryUnit {
                id: legacy_object_id(&e.legacy_id, OBJ_ENTRY),
                decision: legacy_object_id(&f.decisions[d].legacy_id, OBJ_DECISION),
                author: principal(&e.author),
                total,
                integral,
                t_last,
                history_next,
                list_index,
                integrals,
            });
        }
        // D1
        let mut decisions = Vec::with_capacity(f.decisions.len());
        for (di, d) in f.decisions.iter().enumerate() {
            let mut config = d.config.clone();
            // the category's id only where a rule reads it: a DRAFT or PUBLISHED REP decision; zero otherwise (1.16's unit 5a)
            if config.credit_source == wf::CREDIT_REP && matches!(d.status, wf::DRAFT | wf::PUBLISHED) {
                config.credit_param = category_id_bytes(d.credit_category.as_bytes());
            }
            config.creditor = if d.creditor == ZERO16 { Z32 } else { principal(&d.creditor) };
            let (submit_group, vote_group) = (group_ref(&d.submit_group), group_ref(&d.vote_group));
            let policy_hash = decision_policy_hash(&submit_group, &vote_group, &d.metadata_cid, &config);
            let live_pauses = live.get(&di).copied().unwrap_or(0);
            decisions.push(DecisionUnit {
                id: legacy_object_id(&d.legacy_id, OBJ_DECISION),
                wave: legacy_object_id(&d.wave, OBJ_WAVE),
                submit_group,
                vote_group,
                config,
                policy_hash,
                active_entries: active.get(&di).copied().unwrap_or(0),
                live_pauses: u8::try_from(live_pauses).map_err(|_| anyhow!("rule 7 item 2: more than 255 live pauses"))?,
            });
        }
        // D5: (decision, author) with ACTIVE entries, in the order of each pair's first ACTIVE entry
        let mut author_place: BTreeMap<(usize, Uuid), usize> = BTreeMap::new();
        let mut authors: Vec<(B32, B32, u8)> = Vec::new();
        for (ei, e) in f.entries.iter().enumerate().filter(|(_, e)| e.status == wf::ENTRY_ACTIVE) {
            let d = entry_decision[ei];
            let at = *author_place.entry((d, e.author)).or_insert_with(|| {
                authors.push((decisions[d].id, principal(&e.author), 0));
                authors.len() - 1
            });
            let n = &mut authors[at].2;
            *n = n.checked_add(1).ok_or_else(|| anyhow!("rule 7 item 3: more than 255 ACTIVE entries an author"))?;
        }
        // D6 and D7: each vote's place among its (decision, voter)'s, and the pairs in the order of their first vote
        let mut pair_place: BTreeMap<(usize, Uuid), usize> = BTreeMap::new();
        let mut budgets: Vec<BudgetUnit> = Vec::new();
        let mut vote_at = Vec::with_capacity(f.votes.len());
        for v in &f.votes {
            let d = dix(&v.decision)?;
            let at = *pair_place.entry((d, v.voter)).or_insert_with(|| {
                budgets.push(BudgetUnit { voter: principal(&v.voter), decision: decisions[d].id, spent: 0, count: 0, peak: 0 });
                budgets.len() - 1
            });
            let b = &mut budgets[at];
            let size = v.value.unsigned_abs();
            vote_at.push((b.count, at));
            b.spent = b.spent.checked_add(size).ok_or_else(|| anyhow!("rule 7 item 4: a voter's sizes past 2^64"))?;
            b.count += 1;
            b.peak = b.peak.max(size);
        }
        let result_decision = f.results.iter().map(|r| dix(&r.decision)).collect::<Result<Vec<usize>>>()?;
        let polls = f.polls.iter().map(|q| (legacy_object_id(&q.legacy_id, OBJ_POLL), legacy_object_id(&q.wave, OBJ_WAVE))).collect();
        // R1-R3: the wave REP rows ascend by rater, so each rater's rows are one run
        let mut ratings = Vec::with_capacity(f.wave_rep.len());
        let mut raters: Vec<RaterUnit> = Vec::new();
        let mut last_rater: Option<Uuid> = None;
        let mut totals: BTreeMap<(Uuid, bool, B32), (i128, u64)> = BTreeMap::new();
        for r in &f.wave_rep {
            let c = r.category_id();
            let size = r.value.unsigned_abs();
            if last_rater != Some(r.rater) {
                raters.push(RaterUnit { rater: principal(&r.rater), spent: 0, count: 0 });
                last_rater = Some(r.rater);
            }
            let ru = raters.last_mut().expect("pushed");
            ratings.push((c, ru.count));
            ru.spent += size;
            ru.count += 1;
            for key in [(r.wave, false, c), (r.wave, true, wf::ALL)] {
                let tt = totals.entry(key).or_insert((0, 0));
                tt.0 += i128::from(r.value);
                tt.1 += 1;
            }
        }
        let totals: Vec<TotalUnit> = totals.into_iter().map(|((w, _, category), (sum, count))| TotalUnit { wave: legacy_object_id(&w, OBJ_WAVE), category, sum, count }).collect();
        let sizes = [f.groups.len(), f.members.len(), f.waves.len(), categories.len(), f.decisions.len(), f.pauses.len(), f.entries.len(), history.len(), authors.len(), f.votes.len(), budgets.len(), f.results.len(), f.polls.len(), 1, f.wave_rep.len(), raters.len(), totals.len(), 1];
        let mut ends = [0u64; 18];
        let mut at = 0u64;
        for (end, n) in ends.iter_mut().zip(sizes) {
            at += n as u64;
            *end = at;
        }
        Ok(WavesPlan { file_hash, ends, wave_decisions, categories, decisions, pause_at, pause_decision, entries, history, authors, vote_at, budgets, result_decision, polls, ratings, raters, totals, file })
    }

    pub fn file(&self) -> &WavesFile {
        &self.file
    }
    /// The file's keccak256.
    pub fn file_hash(&self) -> B32 {
        self.file_hash
    }
    /// The units of the whole import (`050b` count).
    pub fn count(&self) -> u64 {
        self.ends[17]
    }
    /// The units of each section ([`SECTIONS`]).
    pub fn sections(&self) -> [u64; 18] {
        let mut out = [0u64; 18];
        let mut start = 0;
        for (o, end) in out.iter_mut().zip(self.ends) {
            *o = end - start;
            start = end;
        }
        out
    }

    /// Unit `u`, `None` at or past `count`.
    pub fn unit(&self, u: u64) -> Option<Unit> {
        let s = self.ends.iter().position(|end| u < *end)?;
        let start = if s == 0 { 0 } else { self.ends[s - 1] };
        let i = (u - start) as usize;
        Some(match s {
            0 => Unit::Group(i),
            1 => Unit::Member(i),
            2 => Unit::Wave(i),
            3 => Unit::Category(i),
            4 => Unit::Decision(i),
            5 => Unit::Pause(i),
            6 => Unit::Entry(i),
            7 => Unit::History(i),
            8 => Unit::Author(i),
            9 => Unit::Vote(i),
            10 => Unit::Budget(i),
            11 => Unit::Result(i),
            12 => Unit::Poll(i),
            13 => Unit::DecisionsEnd,
            14 => Unit::Rating(i),
            15 => Unit::Rater(i),
            16 => Unit::Total(i),
            _ => Unit::End,
        })
    }

    /// The records unit `u` writes at most, the once-a-block ones apart: fixed by the file (a category unit counts its three even where the chain holds the category).
    pub fn records(&self, u: Unit) -> u64 {
        match u {
            Unit::Group(_) | Unit::Category(_) | Unit::Rating(_) | Unit::Poll(_) => 3,
            Unit::Member(_) | Unit::History(_) | Unit::Author(_) | Unit::Result(_) | Unit::DecisionsEnd | Unit::Total(_) => 1,
            Unit::Wave(_) | Unit::Decision(_) => 5,
            Unit::Pause(i) => 1 + u64::from(self.pause_at[i].is_some()),
            Unit::Entry(i) => 4 + u64::from(self.entries[i].list_index.is_some()),
            Unit::Vote(_) | Unit::Budget(_) | Unit::Rater(_) => 2,
            Unit::End => u64::from(!self.raters.is_empty()),
        }
    }

    /// The records of unit number `u` (0 past the end).
    pub fn unit_records(&self, u: u64) -> u64 {
        self.unit(u).map_or(0, |x| self.records(x))
    }
}

/// `050b` value: tag | fileHash | count | next | startMs | doneHeight (IdentityImport's five fields).
pub fn cursor_value(hash: &B32, count: u64, next: u64, start_ms: u64, done_height: u64) -> Vec<u8> {
    V::new(0x050B).raw(hash, true).raw(&count.to_be_bytes(), true).raw(&next.to_be_bytes(), true).raw(&start_ms.to_be_bytes(), true).raw(&done_height.to_be_bytes(), true).b
}

/// A block's writer: the counters read once, written after the last unit.
struct Writer<'a> {
    plan: &'a WavesPlan,
    height: u64,
    /// NumberCounter[(8, 9, 10, 4)] as stored, 0 when absent.
    next: [u64; 4],
    get: &'a dyn Fn(&[u8]) -> Option<Vec<u8>>,
    ops: Vec<Op>,
}

fn member_ce(m: &RowMember, map: &dyn Fn(&Uuid) -> B32) -> RowMember {
    if m.kind == wf::MEMBER_PROFILE { RowMember { kind: wf::MEMBER_PROFILE, value: map(&m.value[..16].try_into().expect("16")) } } else { *m }
}

/// GroupDef's value for file group `g` at `height`: its clauses and inline lists as GROUP_CREATE's sets, each profile mapped to its principal, then ascending by its
/// chain CE, a repeat dropped (1.15; the reference's `_canonical`). The stored counts are the file's: each stored row is a key of its own.
fn group_def(g: &wf::GroupRow, height: u64) -> V {
    let mut clauses: BTreeMap<Vec<u8>, [u8; 81]> = BTreeMap::new();
    for c in &g.clauses {
        let rater = if c.rater == ZERO16 { Z32 } else { principal(&c.rater) };
        let mut e = [0u8; 81];
        e[0] = c.metric;
        e[1..33].copy_from_slice(&c.category);
        e[33..65].copy_from_slice(&rater);
        e[65..73].copy_from_slice(&c.min.to_be_bytes());
        e[73..81].copy_from_slice(&c.max.to_be_bytes());
        clauses.entry(e.to_vec()).or_insert(e);
    }
    let list = |l: &[RowMember]| -> BTreeMap<Vec<u8>, [u8; 33]> {
        let mut m = BTreeMap::new();
        for x in l {
            let x = member_ce(x, &principal);
            m.entry(x.ce().to_vec()).or_insert(x.ce());
        }
        m
    };
    let mut v = V::new(0x0402).b32(&g.def_hash).u8(g.predicate_mode);
    v = v.raw(&(clauses.len() as u32).to_be_bytes(), !clauses.is_empty());
    for c in clauses.values() {
        v = v.raw(c, true);
    }
    for l in [list(&g.includes), list(&g.excludes)] {
        v = v.raw(&(l.len() as u32).to_be_bytes(), !l.is_empty());
        for m in l.values() {
            v = v.raw(m, true);
        }
    }
    v.u32(g.stored_includes).u32(g.stored_excludes).u64(height)
}

impl Writer<'_> {
    fn put(&mut self, k: Vec<u8>, v: V) {
        put(&mut self.ops, k, v);
    }

    /// The next number of counter `c` (an index into `COUNTERS`), and `id`'s NumberToId and IdToNumber records, blind.
    fn number(&mut self, c: usize, id: &B32) -> Result<()> {
        let n = self.next[c].max(1);
        self.next[c] = n.checked_add(1).ok_or_else(|| anyhow!("a number counter past 2^64"))?;
        let (kind, h) = (COUNTERS[c], self.height);
        self.put(key(0x0004, &[&[kind], &Z32, &n.to_be_bytes()]), V::new(0x0004).b32(id).u64(h));
        self.put(key(0x0005, &[&[kind], &Z32, id]), V::new(0x0005).u64(n).u64(h));
        Ok(())
    }

    fn legacy(&mut self, kind: u8, uuid: &Uuid, id: &B32) {
        // LegacyId: (objectId, reservation = absent)
        self.put(key(0x0108, &[&[kind], uuid]), V::new(0x0108).b32(id).raw(&[0], false));
    }

    /// The four counters, after the block's last unit: a counter read as absent that no unit moved stays absent (its zero is not stored: a delete).
    fn finish(&mut self) {
        for (i, kind) in COUNTERS.iter().enumerate() {
            let n = self.next[i];
            self.put(key(0x0003, &[&[*kind], &Z32]), V::new(0x0003).u64(n));
        }
    }

    fn write_unit(&mut self, unit: Unit) -> Result<()> {
        let (h, plan) = (self.height, self.plan);
        let f = &plan.file;
        match unit {
            Unit::Group(i) => {
                let g = &f.groups[i];
                let id = legacy_object_id(&g.legacy_id, OBJ_GROUP);
                self.put(key(0x0401, &[&id]), V::new(0x0401).u32(1).b32(&principal(&g.controller)).u8(PUBLIC).u64(g.created_ms).u8(LEGACY));
                self.put(key(0x0402, &[&id, &1u32.to_be_bytes()]), group_def(g, h));
                self.legacy(LEGACY_GROUP, &g.legacy_id, &id);
            }
            Unit::Member(i) => {
                let r = &f.members[i];
                let m = member_ce(&r.member, &principal);
                let id = legacy_object_id(&r.group, OBJ_GROUP);
                self.put(key(0x0404, &[&id, &1u32.to_be_bytes(), &[r.list, m.kind], &m.value]), V::presence(0x0404));
            }
            Unit::Wave(i) => {
                let w = &f.waves[i];
                let id = legacy_object_id(&w.legacy_id, OBJ_WAVE);
                let refs = [group_ref(&w.read_group), group_ref(&w.post_group), group_ref(&w.admin_group)];
                self.put(key(0x0502, &[&id, &1u32.to_be_bytes()]), V::new(0x0502).gref(&refs[0]).gref(&refs[1]).gref(&refs[2]).u64(h));
                self.put(
                    key(0x0501, &[&id]),
                    V::new(0x0501)
                        .u32(1)
                        .b32(&principal(&w.controller))
                        .u8(CHAT)
                        .u8(w.status)
                        .gref(&refs[0])
                        .gref(&refs[1])
                        .gref(&refs[2])
                        .u32(1)
                        .b32(&wave_policy_hash(&refs, h))
                        .bytes(&w.metadata_cid)
                        .u32(plan.wave_decisions[i])
                        .u8(LEGACY),
                );
                self.legacy(LEGACY_WAVE, &w.legacy_id, &id);
                self.number(0, &id)?;
            }
            Unit::Category(i) => {
                // the one key the import reads: a RATING_SET of a principal may have created the category before the import
                let (id, name) = &plan.categories[i];
                if (self.get)(&key(0x0705, &[id])).is_some() {
                    return Ok(());
                }
                self.put(key(0x0705, &[id]), V::new(0x0705).bytes(name.as_bytes()).u64(h));
                self.number(3, id)?;
            }
            Unit::Decision(i) => {
                let r = &f.decisions[i];
                let d = &plan.decisions[i];
                self.put(
                    key(0x0601, &[&d.id]),
                    V::new(0x0601)
                        .b32(&d.wave)
                        .u32(r.config_version)
                        .u8(r.status)
                        .bool(r.status != wf::DRAFT)
                        .u8(LEGACY)
                        .gref(&d.submit_group)
                        .gref(&d.vote_group)
                        .config(&d.config)
                        .u32(r.next_occurrence)
                        .u64(r.next_result_time)
                        .u8(r.phase)
                        .u32(d.active_entries)
                        .u8(0)
                        .b32(&d.policy_hash)
                        .u32(r.pause_seq)
                        .u8(d.live_pauses)
                        .u64(0),
                );
                self.put(key(0x060D, &[&d.id, &r.config_version.to_be_bytes()]), V::new(0x060D).gref(&d.submit_group).gref(&d.vote_group).bytes(&r.metadata_cid).config(&d.config).u64(h));
                self.legacy(LEGACY_DECISION, &r.legacy_id, &d.id);
                self.number(1, &d.id)?;
            }
            Unit::Pause(i) => {
                let p = &f.pauses[i];
                let d = plan.decisions[plan.pause_decision[i]].id;
                self.put(key(0x0602, &[&d, &p.pause_id.to_be_bytes()]), V::new(0x0602).u64(p.start).u64(p.end).raw(&p.reason.to_be_bytes(), p.reason != 0).u32(p.version).u8(p.status));
                if let Some(at) = plan.pause_at[i] {
                    self.put(key(0x0614, &[&d, &at.to_be_bytes()]), V::new(0x0614).u32(p.pause_id).u64(p.start).u64(p.end));
                }
            }
            Unit::Entry(i) => {
                let r = &f.entries[i];
                let e = &plan.entries[i];
                self.put(
                    key(0x0603, &[&e.id]),
                    V::new(0x0603)
                        .b32(&e.decision)
                        .b32(&e.author)
                        .u32(1)
                        .u8(LEGACY)
                        .b32(&r.manifest_hash)
                        .bytes(&r.content_cid)
                        .u8(r.status)
                        .i128(e.total)
                        .i128(e.integral)
                        .u64(e.t_last)
                        .u64(r.last_increase_ms)
                        .u64(0)
                        .u32(0)
                        .u32(0)
                        .u32(e.history_next)
                        .u32(e.list_index.unwrap_or(0))
                        .u64(r.created_ms)
                        .u64(r.result_time)
                        .u8(r.rank),
                );
                self.legacy(LEGACY_ENTRY, &r.legacy_id, &e.id);
                self.number(2, &e.id)?;
                if let Some(at) = e.list_index {
                    self.put(key(0x0610, &[&e.decision, &at.to_be_bytes()]), V::new(0x0610).b32(&e.id));
                }
            }
            Unit::History(i) => {
                let (ei, j) = plan.history[i];
                let row = &f.entries[ei].history[j as usize];
                let e = &plan.entries[ei];
                self.put(key(0x0604, &[&e.id, &j.to_be_bytes()]), V::new(0x0604).u64(row.t).i128(row.total_after).i128(e.integrals[j as usize]));
            }
            Unit::Author(i) => {
                let (d, p, n) = plan.authors[i];
                self.put(key(0x0605, &[&d, &p]), V::new(0x0605).u8(n));
            }
            Unit::Vote(i) => {
                let v = &f.votes[i];
                let (at, pair) = plan.vote_at[i];
                let bu = &plan.budgets[pair];
                let e = legacy_object_id(&v.entry, OBJ_ENTRY);
                self.put(key(0x0607, &[&bu.voter, &bu.decision, &e]), V::new(0x0607).i64(v.value).u64(h).u32(at));
                self.put(key(0x060E, &[&bu.voter, &bu.decision, &at.to_be_bytes()]), V::new(0x060E).b32(&e));
            }
            Unit::Budget(j) => {
                let bu = &plan.budgets[j];
                let at = u32::try_from(j).map_err(|_| anyhow!("a VoterAt place past 2^32"))?;
                self.put(key(0x0609, &[&bu.voter, &bu.decision]), V::new(0x0609).u64(bu.spent).u32(bu.count).u64(h).u32(at).u64(bu.peak));
                self.put(key(0x060F, &[&at.to_be_bytes()]), V::new(0x060F).b32(&bu.voter).b32(&bu.decision));
            }
            Unit::Result(i) => {
                let r = &f.results[i];
                let d = plan.decisions[plan.result_decision[i]].id;
                let mut v = V::new(0x060A).u32(r.occurrence).u8(r.status).u32(r.pause_id);
                v = v.raw(&(r.winners.len() as u32).to_be_bytes(), !r.winners.is_empty());
                for w in &r.winners {
                    let e = legacy_object_id(&w.entry, OBJ_ENTRY);
                    v = v.b32(&e).u8(w.rank).i128(w.score).u64(0).u64(0).u32(0);
                }
                v = v.b32(&Z32).u64(h).u8(STAGE_FINAL).u32(0).u8(LEGACY);
                self.put(key(0x060A, &[&d, &r.d.to_be_bytes()]), v);
            }
            Unit::Poll(i) => {
                let r = &f.polls[i];
                let (q, wave) = plan.polls[i];
                let mut v = V::new(0x060B).b32(&wave).b32(&r.options_hash).u8(r.option_count).u8(r.max_choices).u64(r.close_time).u32(0).b32(&Z32).u64(r.min_tdh).bool(r.only_posters).u8(POLL_CLOSED).u32(r.ballots);
                v = v.raw(&(r.tallies.len() as u32).to_be_bytes(), !r.tallies.is_empty());
                for x in &r.tallies {
                    v = v.u32(*x);
                }
                self.put(key(0x060B, &[&q]), v.u8(LEGACY));
                self.legacy(LEGACY_POLL, &r.legacy_id, &q);
                let outcome = poll_outcome(&q, &r.options_hash, r.ballots, &r.tallies);
                self.put(key(0x060A, &[&q, &r.close_time.to_be_bytes()]), V::new(0x060A).u32(0).u8(DECIDED).u32(0).raw(&0u32.to_be_bytes(), false).b32(&outcome).u64(h).u8(STAGE_FINAL).u32(0).u8(LEGACY));
            }
            Unit::DecisionsEnd => {
                // VoteScan: the pairs' count, no scan under way, and the day in force (Meta.tdhCycleCurrent) as its last finished day
                let day = (self.get)(&key(0x0001, &[])).and_then(|v| v.get(4..8).map(|b| u32::from_be_bytes(b.try_into().expect("4")))).unwrap_or(0);
                let voters = u32::try_from(plan.budgets.len()).map_err(|_| anyhow!("voters past 2^32"))?;
                self.put(key(0x0612, &[]), V::new(0x0612).u32(voters).u32(0).u8(0).u32(0).u32(day));
            }
            Unit::Rating(i) => {
                let r = &f.wave_rep[i];
                let (category, place) = plan.ratings[i];
                let (rater, w) = (principal(&r.rater), legacy_object_id(&r.wave, OBJ_WAVE));
                let m = MATTER_WAVE_REP;
                self.put(key(0x0701, &[&rater, &[m, TARGET_WAVE], &w, &category]), V::new(0x0701).i64(r.value).u64(h).raw(&[0], false).u32(place));
                self.put(key(0x0702, &[&[TARGET_WAVE], &w, &[m], &category, &rater]), V::presence(0x0702));
                self.put(key(0x0706, &[&rater, &[m], &place.to_be_bytes()]), V::new(0x0706).u8(TARGET_WAVE).b32(&w).b32(&category));
            }
            Unit::Rater(j) => {
                let r = &plan.raters[j];
                let index = u32::try_from(j).map_err(|_| anyhow!("a rater place past 2^32"))?;
                self.put(key(0x0703, &[&r.rater, &[MATTER_WAVE_REP]]), V::new(0x0703).u64(r.spent).u32(r.count).u32(index));
                self.put(key(0x0707, &[&[MATTER_WAVE_REP], &index.to_be_bytes()]), V::new(0x0707).b32(&r.rater));
            }
            Unit::Total(i) => {
                let tt = &plan.totals[i];
                self.put(key(0x0704, &[&[TARGET_WAVE], &tt.wave, &[MATTER_WAVE_REP], &tt.category]), V::new(0x0704).i128(tt.sum).u64(tt.count));
            }
            Unit::End => {
                if !plan.raters.is_empty() {
                    let n = u32::try_from(plan.raters.len()).map_err(|_| anyhow!("raters past 2^32"))?;
                    self.put(key(0x070A, &[&[MATTER_WAVE_REP]]), V::new(0x070A).u32(n));
                }
            }
        }
        Ok(())
    }
}

/// How many of the next units (records in file order) one call takes: the first unit is always taken; before every later unit the call stops if the compute used
/// plus the unit's 1,000 would pass `compute_left`, or the records written plus the unit's would pass `writes_limit`. As `predict_import::units_in_call`.
pub fn units_in_call(costs: impl IntoIterator<Item = u64>, compute_left: u64, writes_limit: u64) -> usize {
    let (mut n, mut w) = (0usize, 0u64);
    for c in costs {
        if n > 0 && (n as u64 * crate::predict_import::UNIT_COMPUTE + crate::predict_import::UNIT_COMPUTE > compute_left || w + c > writes_limit) {
            break;
        }
        n += 1;
        w += c;
    }
    n
}

/// What one call wrote.
#[derive(Debug)]
pub struct Step {
    pub ops: Vec<Op>,
    /// Units taken by this call.
    pub units: usize,
    /// The call completed the import (`doneHeight` set).
    pub done: bool,
}

/// `Some(true)` when the identities import (kind 1) has completed (`next == count` in `0115`), `Some(false)` while under way, `None` when it never started: kinds go in
/// number order, and a later kind waits until every earlier one has completed.
pub fn identities_completed(get: &dyn Fn(&[u8]) -> Option<Vec<u8>>) -> Option<bool> {
    let c = get(&key(0x0115, &[]))?;
    (c.len() == 68).then(|| c[36..44] == c[44..52])
}

/// The waves part of block `height`: one call of the import over the state `get` reads, `activation_ms` the `activationTimeMs` of the entry that sets the hash (the
/// cursor's `startMs`), `compute_left` the block's system budget less the earlier system steps. Empty before the rule-7 first block, while the identities import is
/// not complete, after the last call, and when the cursor names another file.
pub fn step(plan: &WavesPlan, get: &dyn Fn(&[u8]) -> Option<Vec<u8>>, height: u64, activation_ms: u64, compute_left: u64) -> Result<Step> {
    let none = Step { ops: vec![], units: 0, done: false };
    if height < FIRST_CALL || identities_completed(get) != Some(true) {
        return Ok(none);
    }
    let cur = get(&key(0x050B, &[]));
    let (done, start_ms, done_height) = match &cur {
        Some(c) if c.len() == 68 => {
            if c[4..36] != plan.file_hash || u64::from_be_bytes(c[36..44].try_into().expect("8")) != plan.count() {
                bail!("the waves import cursor names another file than the one this node holds");
            }
            (u64::from_be_bytes(c[44..52].try_into().expect("8")), u64::from_be_bytes(c[52..60].try_into().expect("8")), u64::from_be_bytes(c[60..68].try_into().expect("8")))
        }
        Some(_) => bail!("the waves import cursor is not 68 bytes"),
        None => (0, activation_ms, 0),
    };
    if done_height != 0 || done >= plan.count() {
        return Ok(none);
    }
    let costs = (done..plan.count()).map(|u| plan.unit_records(u));
    let n = units_in_call(costs, compute_left, WRITES_LIMIT as u64);
    let mut next = [0u64; 4];
    for (x, kind) in next.iter_mut().zip(COUNTERS) {
        *x = get(&key(0x0003, &[&[kind], &Z32])).filter(|v| v.len() >= 12).map(|v| u64::from_be_bytes(v[4..12].try_into().expect("8"))).unwrap_or(0);
    }
    let mut w = Writer { plan, height, next, get, ops: vec![] };
    for u in done..done + n as u64 {
        let unit = plan.unit(u).ok_or_else(|| anyhow!("a unit past the plan"))?;
        w.write_unit(unit)?;
    }
    w.finish();
    let done_after = done + n as u64;
    let finished = done_after >= plan.count();
    let mut ops = w.ops;
    ops.push((key(0x050B, &[]), Some(cursor_value(&plan.file_hash, plan.count(), done_after, start_ms, if finished { height } else { 0 }))));
    Ok(Step { ops, units: n, done: finished })
}

/// Families (first two key bytes) the import writes.
pub const FAMILIES: [u16; 33] = [
    0x0003, 0x0004, 0x0005, 0x0108, 0x0401, 0x0402, 0x0404, 0x0501, 0x0502, 0x050B, 0x0601, 0x0602, 0x0603, 0x0604, 0x0605, 0x0607, 0x0609, 0x060A, 0x060B, 0x060D, 0x060E, 0x060F, 0x0610, 0x0612, 0x0614, 0x0701, 0x0702, 0x0703, 0x0704, 0x0705, 0x0706, 0x0707, 0x070A,
];

/// `family:puts/deletes` per family of the ops, ascending, e.g. `0108:p28/d0 0401:p28/d0` (the `EXEC_WAVES_DUMP` line; counts only).
pub fn family_counts(ops: &[Op]) -> String {
    let mut m: BTreeMap<u16, (usize, usize)> = BTreeMap::new();
    for (k, v) in ops.iter().filter(|(k, _)| k.len() >= 2) {
        let e = m.entry(u16::from_be_bytes([k[0], k[1]])).or_default();
        if v.is_some() { e.0 += 1 } else { e.1 += 1 }
    }
    m.iter().map(|(f, (p, d))| format!("{f:04x}:p{p}/d{d}")).collect::<Vec<_>>().join(" ")
}

/// The set of families of the ops of a step, for the tests.
pub fn families(ops: &[Op]) -> BTreeSet<u16> {
    ops.iter().filter(|(k, _)| k.len() >= 2).map(|(k, _)| u16::from_be_bytes([k[0], k[1]])).collect()
}

// ---------------------------------------------------------------------------------------------------- the offline run and the cross-check

/// Per family: (rows the import writes, equal, different, missing in the snapshot).
#[derive(Debug, Default)]
pub struct CheckReport {
    pub units: u64,
    pub calls: u64,
    pub sections: Vec<(&'static str, u64)>,
    pub written: BTreeMap<u16, usize>,
    pub per_family: BTreeMap<u16, [usize; 4]>,
    pub snapshot_height: Option<u64>,
}

/// The bytes of a value that hold the block height of the call (they differ between a replay that has the real heights and this offline run).
fn mask(f: u16, v: &[u8]) -> Vec<u8> {
    let mut m = v.to_vec();
    let n = m.len();
    let z = |m: &mut Vec<u8>, a: usize, b: usize| {
        if n >= b {
            m[a..b].fill(0);
        }
    };
    match f {
        0x0004 | 0x0005 | 0x0402 | 0x0502 | 0x060D | 0x0705 => z(&mut m, n.saturating_sub(8), n),
        // the policy hash of a wave covers the activation height
        0x0501 => z(&mut m, 154, 186),
        0x0607 => z(&mut m, 12, 20),
        0x0609 => z(&mut m, 16, 24),
        0x0701 => z(&mut m, 12, 20),
        // occurrence, status, pauseId, winners (count + 69 each), outcomeHash, then settledHeight
        0x060A if n >= 17 => {
            let c = u32::from_be_bytes(m[13..17].try_into().expect("4")) as usize;
            let at = 17 + 69 * c + 32;
            z(&mut m, at, at + 8);
        }
        _ => {}
    }
    m
}

/// Run the whole import (every call 46,328..) from the plan over an empty in-memory state (the identities import marked complete, Meta at `meta_day`), with the
/// full compute of a clean block, and return the final rows, the calls and the rows written per family.
fn simulate(plan: &WavesPlan, meta_day: u32) -> Result<(BTreeMap<Vec<u8>, Vec<u8>>, u64, BTreeMap<u16, usize>)> {
    let mut state: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    state.insert(key(0x0115, &[]), crate::predict_import::cursor_value(crate::predict_import::COUNT, crate::predict_import::COUNT, 0, crate::predict_import::LAST_CALL));
    state.insert(key(0x0001, &[]), V::new(0x0001).u32(meta_day).b);
    let mut written: BTreeMap<u16, usize> = BTreeMap::new();
    let mut calls = 0;
    let mut h = FIRST_CALL;
    loop {
        let st = step(plan, &|k| state.get(k).cloned(), h, crate::state::GENESIS_MS + crate::fork_table::SLOT_R7 * crate::state::SLOT_MS, crate::predict_import::SYSTEM_WORK)?;
        if st.ops.is_empty() {
            break;
        }
        calls += 1;
        for (k, v) in st.ops {
            if k.len() >= 2 {
                *written.entry(u16::from_be_bytes([k[0], k[1]])).or_default() += 1;
            }
            match v {
                Some(v) => state.insert(k, v),
                None => state.remove(&k),
            };
        }
        if st.done {
            break;
        }
        h += 1;
    }
    Ok((state, calls, written))
}

/// The import from the plan, run offline, against the rows of a `6529STATE1` snapshot (plain or gzip) taken after it: per family how many derived rows the snapshot
/// holds equal (the height words masked), different (a later block changed them, or the file and the chain disagree) and missing. Counts only.
pub fn waves_check(plan: &WavesPlan, snapshot: Option<&std::path::Path>) -> Result<CheckReport> {
    use anyhow::Context;
    let day = 20_788u32;
    let (state, calls, written) = simulate(plan, day)?;
    let sections = SECTIONS.iter().copied().zip(plan.sections()).collect();
    let mut rep = CheckReport { units: plan.count(), calls, sections, written, ..Default::default() };
    let Some(sp) = snapshot else { return Ok(rep) };
    let b = std::fs::read(sp).with_context(|| format!("reading {}", sp.display()))?;
    let raw = if b.starts_with(&[0x1f, 0x8b]) { crate::diskstate::read_gz(sp)? } else { b };
    let (seq, it) = crate::diskstate::snapshot_records(&raw)?;
    rep.snapshot_height = Some(seq);
    let mut snap: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    for (k, v) in it {
        if state.contains_key(&k) {
            snap.insert(k, v);
        }
    }
    // rows a later block moves by design are not compared: the counters, the cursor, the vote scan, the rater count
    for (k, v) in &state {
        let f = u16::from_be_bytes([k[0], k[1]]);
        if matches!(f, 0x0001 | 0x0003 | 0x0115 | 0x050B | 0x0612 | 0x070A) {
            continue;
        }
        let e = rep.per_family.entry(f).or_default();
        match snap.get(k) {
            None => e[3] += 1,
            Some(s) if mask(f, s) == mask(f, v) => e[1] += 1,
            Some(_) => e[2] += 1,
        }
        e[0] += 1;
    }
    Ok(rep)
}

impl std::fmt::Display for CheckReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        writeln!(f, "import units {}, {} calls offline (compute of a clean block, {WRITES_LIMIT} unit records a call)", self.units, self.calls)?;
        writeln!(f, "units per section: {}", self.sections.iter().map(|(n, c)| format!("{n}:{c}")).collect::<Vec<_>>().join(" "))?;
        writeln!(f, "rows written per family: {}", self.written.iter().map(|(k, n)| format!("{k:04x}:{n}")).collect::<Vec<_>>().join(" "))?;
        if let Some(h) = self.snapshot_height {
            writeln!(f, "against the snapshot at {h} (height words masked): family derived equal different missing")?;
            let mut t = [0usize; 4];
            for (fam, c) in &self.per_family {
                writeln!(f, "  {fam:04x} {:>8} {:>8} {:>9} {:>7}", c[0], c[1], c[2], c[3])?;
                for i in 0..4 {
                    t[i] += c[i];
                }
            }
            writeln!(f, "  all  {:>8} {:>8} {:>9} {:>7}", t[0], t[1], t[2], t[3])?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::waves_file::testdata::*;

    const START: u64 = 1_795_996_800_000;

    fn plan_of(f: WavesFile) -> WavesPlan {
        WavesPlan::new(f, [0x11; 32]).unwrap()
    }
    fn plan() -> WavesPlan {
        plan_of(synthetic())
    }

    /// A state at the end of the identities import (cursor `0115` complete), Meta at day 20,788.
    fn base_state() -> BTreeMap<Vec<u8>, Vec<u8>> {
        let mut s = BTreeMap::new();
        s.insert(key(0x0115, &[]), crate::predict_import::cursor_value(crate::predict_import::COUNT, crate::predict_import::COUNT, 0, crate::predict_import::LAST_CALL));
        s.insert(key(0x0001, &[]), V::new(0x0001).u32(20_788).b);
        s
    }

    fn apply(state: &mut BTreeMap<Vec<u8>, Vec<u8>>, ops: Vec<Op>) {
        for (k, v) in ops {
            match v {
                Some(v) => state.insert(k, v),
                None => state.remove(&k),
            };
        }
    }

    /// Every call from `FIRST_CALL`, `left` compute each, over `state`; returns the units of each call.
    fn run(plan: &WavesPlan, state: &mut BTreeMap<Vec<u8>, Vec<u8>>, left: u64) -> Vec<usize> {
        let mut calls = vec![];
        for h in FIRST_CALL.. {
            let st = step(plan, &|k| state.get(k).cloned(), h, START, left).unwrap();
            if st.ops.is_empty() {
                break;
            }
            calls.push(st.units);
            apply(state, st.ops);
        }
        calls
    }

    fn get<'a>(s: &'a BTreeMap<Vec<u8>, Vec<u8>>, fam: u16, parts: &[&[u8]]) -> &'a Vec<u8> {
        s.get(&key(fam, parts)).unwrap_or_else(|| panic!("no row {fam:04x}"))
    }

    fn per_family(s: &BTreeMap<Vec<u8>, Vec<u8>>) -> BTreeMap<u16, usize> {
        let mut n = BTreeMap::new();
        for k in s.keys() {
            *n.entry(u16::from_be_bytes([k[0], k[1]])).or_default() += 1;
        }
        n
    }

    /// The official unit order and counts of the synthetic file, section by section.
    #[test]
    fn units_in_the_official_order() {
        let p = plan();
        let s = p.sections();
        let by: BTreeMap<&str, u64> = SECTIONS.iter().copied().zip(s).collect();
        assert_eq!(
            [by["groups"], by["members"], by["waves"], by["categories"], by["decisions"], by["pauses"], by["entries"], by["history"], by["authors"], by["votes"], by["budgets"], by["results"], by["polls"], by["decisionsEnd"], by["ratings"], by["raters"], by["totals"], by["end"]],
            [2, 1, 2, 1, 2, 2, 3, 5, 2, 3, 2, 1, 1, 1, 3, 2, 3, 1],
            "history: the two entries of the counted decision only; authors: (d1, p3) and (d2, p4); totals: '', Art, ALL"
        );
        assert_eq!(p.count(), s.iter().sum::<u64>());
        assert_eq!(p.unit(0), Some(Unit::Group(0)));
        assert_eq!(p.unit(2), Some(Unit::Member(0)));
        assert_eq!(p.unit(p.count() - 1), Some(Unit::End));
        assert_eq!(p.unit(p.count()), None);
        // the unit after the last of a section is the first of the next non-empty one
        assert_eq!(p.unit(3), Some(Unit::Wave(0)));
        // records per unit (the block bound): group 3, member 1, wave 5, category 3, decision 5, live pause 2, removed pause 1, active entry 5, winner entry 4
        let r: Vec<u64> = (0..p.count()).map(|u| p.unit_records(u)).collect();
        assert_eq!(&r[..5], &[3, 3, 1, 5, 5]);
        assert_eq!(p.records(Unit::Pause(0)), 1, "a REMOVED pause");
        assert_eq!(p.records(Unit::Pause(1)), 2, "a live pause is also in PauseAt");
        assert_eq!(p.records(Unit::Entry(0)), 5);
        assert_eq!(p.records(Unit::Entry(1)), 4, "WINNER: not in the decision's active list");
        assert_eq!(p.records(Unit::Category(0)), 3);
    }

    /// Plan values: places, aggregates and derived ids.
    #[test]
    fn plan_aggregates() {
        let p = plan();
        let e = &p.entries;
        assert_eq!((e[0].total, e[0].integral, e[0].t_last, e[0].history_next, e[0].list_index), (12, 1_500, 1_500, 3, Some(0)));
        assert_eq!(e[0].integrals, vec![0, 0, 1_500]);
        assert_eq!((e[1].total, e[1].integral, e[1].t_last, e[1].history_next, e[1].list_index), (-4, 400, 1_300, 2, None));
        assert_eq!((e[2].history_next, e[2].list_index), (0, Some(0)), "the archived APPROVE decision keeps no history");
        let d = &p.decisions;
        assert_eq!((d[0].active_entries, d[0].live_pauses, d[1].active_entries, d[1].live_pauses), (1, 1, 1, 0));
        assert_eq!(d[0].config.credit_param, category_id_bytes(b"art"), "a PUBLISHED REP decision carries its category id");
        assert_eq!(d[0].config.creditor, principal(&p_uuid(2)));
        assert_eq!(d[1].config.credit_param, Z32);
        assert_eq!(d[0].id, legacy_object_id(&id(0x30, 1), 0x601));
        assert_eq!(d[0].submit_group, (legacy_object_id(&id(0x10, 1), 0x401), 0));
        assert_eq!(d[1].submit_group, (Z32, 0), "no group");
        assert_eq!(p.budgets[0], BudgetUnit { voter: principal(&p_uuid(2)), decision: d[0].id, spent: 8, count: 2, peak: 5 });
        assert_eq!(p.budgets[1], BudgetUnit { voter: principal(&p_uuid(4)), decision: d[0].id, spent: 7, count: 1, peak: 7 });
        assert_eq!(p.vote_at, vec![(0, 0), (1, 0), (0, 1)]);
        assert_eq!(p.raters, vec![RaterUnit { rater: principal(&p_uuid(2)), spent: 15, count: 2 }, RaterUnit { rater: principal(&p_uuid(3)), spent: 4, count: 1 }]);
        let art = category_id_bytes(b"art");
        assert_eq!(p.totals.iter().map(|t| (t.category == wf::ALL, t.category == Z32, t.sum, t.count)).collect::<Vec<_>>(), vec![(false, true, -5, 1), (false, false, 14, 2), (true, false, 9, 3)]);
        assert_eq!(p.totals[1].category, art);
        assert_eq!(p.ratings, vec![(Z32, 0), (art, 1), (art, 0)]);
        // a counter of one: the principal of a profile is the id rule 6 imported
        assert_eq!(principal(&p_uuid(1)), crate::exec::ids::holder_id(&p_uuid(1)));
    }

    fn p_uuid(n: u8) -> Uuid {
        p(n)
    }

    /// The whole synthetic import in one call: the families, the numbering, the counters, the cursor.
    #[test]
    fn one_call_imports_everything() {
        let p = plan();
        let mut s = base_state();
        let calls = run(&p, &mut s, crate::predict_import::SYSTEM_WORK);
        assert_eq!(calls, vec![p.count() as usize], "all units in one call: 38 units, under the 2,000 compute units and the 7,595 records");
        let n = per_family(&s);
        let want: BTreeMap<u16, usize> = BTreeMap::from([
            (0x0001, 1),
            (0x0003, 4),
            (0x0004, 2 + 2 + 3 + 1),
            (0x0005, 2 + 2 + 3 + 1),
            (0x0108, 2 + 2 + 2 + 3 + 1),
            (0x0115, 1),
            (0x0401, 2),
            (0x0402, 2),
            (0x0404, 1),
            (0x0501, 2),
            (0x0502, 2),
            (0x050B, 1),
            (0x0601, 2),
            (0x0602, 2),
            (0x0603, 3),
            (0x0604, 5),
            (0x0605, 2),
            (0x0607, 3),
            (0x0609, 2),
            (0x060A, 2),
            (0x060B, 1),
            (0x060D, 2),
            (0x060E, 3),
            (0x060F, 2),
            (0x0610, 2),
            (0x0612, 1),
            (0x0614, 1),
            (0x0701, 3),
            (0x0702, 3),
            (0x0703, 2),
            (0x0704, 3),
            (0x0705, 1),
            (0x0706, 3),
            (0x0707, 2),
            (0x070A, 1),
        ]);
        assert_eq!(n, want);
        // numbering: waves 1..2, decisions 1..2, entries 1..3, one REP category; the counters hold the next number
        let h = FIRST_CALL.to_be_bytes();
        let w1 = legacy_object_id(&id(0x20, 1), 0x501);
        assert_eq!(get(&s, 0x0004, &[&[8], &Z32, &1u64.to_be_bytes()]), &[&[0x00, 0x04, 0, 1][..], &w1, &h].concat());
        assert_eq!(get(&s, 0x0005, &[&[8], &Z32, &w1]), &[&[0x00, 0x05, 0, 1][..], &1u64.to_be_bytes(), &h].concat());
        for (kind, next) in [(8u8, 3u64), (9, 3), (10, 4), (4, 2)] {
            assert_eq!(get(&s, 0x0003, &[&[kind], &Z32]), &[&[0x00, 0x03, 0, 1][..], &next.to_be_bytes()].concat(), "counter {kind}");
        }
        // the cursor: hash, count, next = count, startMs = the entry's activationTimeMs (START here), doneHeight = the block
        let c = get(&s, 0x050B, &[]);
        assert_eq!(c.len(), 68);
        assert_eq!(&c[4..36], &[0x11u8; 32]);
        assert_eq!(&c[36..44], &p.count().to_be_bytes());
        assert_eq!(&c[44..52], &p.count().to_be_bytes());
        assert_eq!(&c[52..60], &START.to_be_bytes());
        assert_eq!(&c[60..68], &h);
        // VoteScan: two voter pairs, no scan, Meta's day
        assert_eq!(get(&s, 0x0612, &[]), &[&[0x06, 0x12, 0, 1][..], &2u32.to_be_bytes(), &0u32.to_be_bytes(), &[0], &0u32.to_be_bytes(), &20_788u32.to_be_bytes()].concat());
        assert_eq!(get(&s, 0x070A, &[&[3]]), &[&[0x07, 0x0a, 0, 1][..], &2u32.to_be_bytes()].concat());
        // a second call after the import is empty
        assert!(step(&p, &|k| s.get(k).cloned(), FIRST_CALL + 1, START, crate::predict_import::SYSTEM_WORK).unwrap().ops.is_empty());
        assert!(families(&[]).is_empty());
    }

    /// The record layouts equal meme-node's own, which were read from real snapshot rows (`exec/r7.rs`): a wave with a 36-byte cid is 231 bytes, its policy 120, a group 50.
    #[test]
    fn layouts_equal_the_rows_of_the_real_chain() {
        use crate::exec::r7::{policy_value, GRef, Group, Wave};
        let p = plan();
        let mut s = base_state();
        run(&p, &mut s, crate::predict_import::SYSTEM_WORK);
        let g = |x: &Uuid, kind| (legacy_object_id(x, kind), 0u32);
        let gr = |(id, ver): (B32, u32)| GRef { id, ver };
        let (post, none) = (g(&id(0x10, 1), 0x401), (Z32, 0));
        let wid = legacy_object_id(&id(0x20, 1), 0x501);
        let refs = [none, post, none];
        let ph = k(&[&policy_value(gr(none), gr(post), gr(none), FIRST_CALL)[4..]]);
        let want = Wave { version: 1, controller: Some(principal(&p_uuid(1))), wave_type: 1, status: 1, read: gr(none), post: gr(post), admin: gr(none), policy_version: 1, policy_hash: ph, cid: vec![7; 36], decision_count: 1, origin: 2 };
        let got = get(&s, 0x0501, &[&wid]);
        assert_eq!(got.len(), 231);
        assert_eq!(got, &want.enc(), "0501 equals exr7::Wave (231 bytes, 1,096 of 1,096 imported values)");
        assert_eq!(wave_policy_hash(&refs, FIRST_CALL), ph);
        let pol = get(&s, 0x0502, &[&wid, &1u32.to_be_bytes()]);
        assert_eq!(pol.len(), 120);
        assert_eq!(pol, &policy_value(gr(none), gr(post), gr(none), FIRST_CALL));
        let gid = legacy_object_id(&id(0x10, 1), 0x401);
        let grp = Group { version: 1, controller: principal(&p_uuid(1)), visibility: 1, active_from: 1_700_000_000_000, origin: 2 };
        assert_eq!(get(&s, 0x0401, &[&gid]), &grp.enc());
        assert_eq!(get(&s, 0x0401, &[&gid]).len(), 50);
        // the second wave has two other groups, no cid: 195 bytes
        let w2 = legacy_object_id(&id(0x20, 2), 0x501);
        assert_eq!(get(&s, 0x0501, &[&w2]).len(), 195);
    }

    /// GroupDef: clauses and lists mapped to principals and ascending by chain CE; stored counts as in the file.
    #[test]
    fn group_def_is_canonical() {
        let p = plan();
        let mut s = base_state();
        run(&p, &mut s, crate::predict_import::SYSTEM_WORK);
        let gid = legacy_object_id(&id(0x10, 1), 0x401);
        let v = get(&s, 0x0402, &[&gid, &1u32.to_be_bytes()]);
        let mut want = vec![0x04, 0x02, 0, 1];
        want.extend([0u8; 32]); // defHash
        want.push(2); // ALL_CLAUSES
        want.extend(1u32.to_be_bytes());
        want.push(2);
        want.extend([9u8; 32]);
        want.extend(principal(&p_uuid(2)));
        want.extend((-5i64).to_be_bytes());
        want.extend(500i64.to_be_bytes());
        want.extend(2u32.to_be_bytes()); // includes: profile (kind 1) before address (kind 2)
        want.push(1);
        want.extend(principal(&p_uuid(2)));
        want.push(2);
        want.extend(crate::exec::ids::word_addr(&[0xaa; 20]));
        want.extend(0u32.to_be_bytes()); // excludes
        want.extend(0u32.to_be_bytes());
        want.extend(0u32.to_be_bytes());
        want.extend(FIRST_CALL.to_be_bytes());
        assert_eq!(v, &want);
        let g2 = legacy_object_id(&id(0x10, 2), 0x401);
        let m = get(&s, 0x0404, &[&g2, &1u32.to_be_bytes(), &[1, 1], &principal(&p_uuid(4))]);
        assert_eq!(m, &vec![0x04, 0x04, 0, 1], "a presence record");
    }

    /// The per-call slice: compute for three units, then the records bound; the split run ends in the same rows as the one-call run (height words masked).
    #[test]
    fn calls_split_by_the_meters_end_in_the_same_state() {
        let p = plan();
        let mut one = base_state();
        run(&p, &mut one, crate::predict_import::SYSTEM_WORK);
        let mut many = base_state();
        let calls = run(&p, &mut many, 3_000);
        assert_eq!(calls.iter().sum::<usize>() as u64, p.count());
        assert!(calls.iter().all(|n| *n == 3 || *n as u64 == p.count() % 3), "{calls:?}");
        let keep = |s: &BTreeMap<Vec<u8>, Vec<u8>>| -> BTreeMap<Vec<u8>, Vec<u8>> {
            s.iter()
                .filter(|(k, _)| k[..2] != [0x05, 0x0b])
                .map(|(k, v)| (k.clone(), mask(u16::from_be_bytes([k[0], k[1]]), v)))
                .collect()
        };
        assert_eq!(keep(&one), keep(&many));
        let c = get(&many, 0x050B, &[]);
        assert_eq!(&c[60..68], &(FIRST_CALL + calls.len() as u64 - 1).to_be_bytes(), "doneHeight is the last call's block");
        // the first unit is always taken, whatever is left
        let mut z = base_state();
        let st = step(&p, &|k| z.get(k).cloned(), FIRST_CALL, START, 0).unwrap();
        assert_eq!(st.units, 1);
        apply(&mut z, st.ops);
        // the records bound: 5 + 5 records need more than the bound of 7 (a toy bound through units_in_call)
        assert_eq!(units_in_call([5u64, 5, 5], 1_000_000, 7), 1);
        assert_eq!(units_in_call([3u64, 3, 3], 1_000_000, 7), 2);
        assert_eq!(WRITES_LIMIT, 7_595);
        assert_eq!(units_in_call(std::iter::repeat_n(1u64, 10_000), 2_000_000, WRITES_LIMIT as u64), 2_000);
        assert_eq!(units_in_call(std::iter::repeat_n(5u64, 10_000), 2_000_000, WRITES_LIMIT as u64), 1_519);
    }

    /// The gates: nothing before rule 7, nothing while the identities import is not complete, nothing after the last call, a bail on another file's cursor.
    #[test]
    fn gates() {
        let p = plan();
        let s = base_state();
        let go = |s: &BTreeMap<Vec<u8>, Vec<u8>>, h: u64| step(&p, &|k| s.get(k).cloned(), h, START, crate::predict_import::SYSTEM_WORK);
        assert!(go(&s, FIRST_CALL - 1).unwrap().ops.is_empty());
        let mut early = s.clone();
        early.insert(key(0x0115, &[]), crate::predict_import::cursor_value(crate::predict_import::COUNT, 7, 0, 0));
        assert!(go(&early, FIRST_CALL).unwrap().ops.is_empty(), "kind 1 under way: kind 2 waits");
        let mut none = s.clone();
        none.remove(&key(0x0115, &[]));
        assert!(go(&none, FIRST_CALL).unwrap().ops.is_empty(), "kind 1 never started: kind 2 waits");
        assert!(!go(&s, FIRST_CALL).unwrap().ops.is_empty());
        let mut other = s.clone();
        other.insert(key(0x050B, &[]), cursor_value(&[0x22; 32], p.count(), 1, START, 0));
        assert!(go(&other, FIRST_CALL).unwrap_err().to_string().contains("another file"));
        let mut done = s.clone();
        done.insert(key(0x050B, &[]), cursor_value(&[0x11; 32], p.count(), p.count(), START, 46_338));
        assert!(go(&done, FIRST_CALL + 20).unwrap().ops.is_empty());
    }

    /// A category an earlier RATING_SET created is not written again and takes no number (its records are still counted), and a counter that stays absent is a delete.
    #[test]
    fn a_category_that_exists_and_counters_that_stay_absent() {
        let p = plan();
        let art = category_id_bytes(b"art");
        let mut s = base_state();
        s.insert(key(0x0705, &[&art]), V::new(0x0705).bytes(b"Art").u64(1).b);
        s.insert(key(0x0003, &[&[4], &Z32]), V::new(0x0003).u64(5).b);
        let before = s[&key(0x0705, &[&art])].clone();
        run(&p, &mut s, crate::predict_import::SYSTEM_WORK);
        assert_eq!(s[&key(0x0705, &[&art])], before);
        assert_eq!(get(&s, 0x0003, &[&[4], &Z32]), &[&[0, 3, 0, 1][..], &5u64.to_be_bytes()].concat(), "the counter is rewritten unchanged");
        assert!(!s.contains_key(&key(0x0004, &[&[4], &Z32, &5u64.to_be_bytes()])));
        assert_eq!(p.records(Unit::Category(0)), 3);
        // a file of one group: the four counters stay absent, written as deletes
        let f = WavesFile { header: synthetic().header, groups: synthetic().groups[..1].to_vec(), ..WavesFile::default() }.with_counts();
        let q = plan_of(f);
        let st = step(&q, &|k| base_state().get(k).cloned(), FIRST_CALL, START, crate::predict_import::SYSTEM_WORK).unwrap();
        let dels: Vec<u8> = st.ops.iter().filter(|(k, v)| k[..2] == [0, 3] && v.is_none()).map(|(k, _)| k[2]).collect();
        assert_eq!(dels, vec![8, 9, 10, 4]);
        assert!(st.done && families(&st.ops).is_subset(&FAMILIES.iter().copied().collect()));
        // End writes no RaterCount for a file with no rater, and the vote scan of a file with no decision has no voters
        assert!(!st.ops.iter().any(|(k, _)| k[..2] == [0x07, 0x0a]));
        let vs = st.ops.iter().find(|(k, _)| k[..2] == [0x06, 0x12]).unwrap().1.clone().unwrap();
        assert_eq!(&vs[4..8], &0u32.to_be_bytes());
    }

    /// The closed poll and the result: record bytes and the outcome hash.
    #[test]
    fn polls_and_results() {
        let p = plan();
        let mut s = base_state();
        run(&p, &mut s, crate::predict_import::SYSTEM_WORK);
        let (q, wave) = p.polls[0];
        let h = FIRST_CALL.to_be_bytes();
        let v = get(&s, 0x060B, &[&q]);
        let mut want = vec![0x06, 0x0b, 0, 1];
        want.extend(wave);
        want.extend([4u8; 32]);
        want.extend([3, 1]);
        want.extend(1_794_000_000_000u64.to_be_bytes());
        want.extend(0u32.to_be_bytes());
        want.extend([0u8; 32]);
        want.extend(10u64.to_be_bytes());
        want.extend([1, POLL_CLOSED]);
        want.extend(6u32.to_be_bytes());
        want.extend(3u32.to_be_bytes());
        for x in [3u32, 2, 1] {
            want.extend(x.to_be_bytes());
        }
        want.push(LEGACY);
        assert_eq!(v, &want);
        let out = poll_outcome(&q, &[4; 32], 6, &[3, 2, 1]);
        let r = get(&s, 0x060A, &[&q, &1_794_000_000_000u64.to_be_bytes()]);
        assert_eq!(r.len(), 4 + 4 + 1 + 4 + 4 + 32 + 8 + 1 + 4 + 1);
        assert_eq!(&r[17..49], &out);
        assert_eq!(&r[49..57], &h);
        assert_eq!(r[9 + 4 + 4 + 32 + 8 + 1 + 4], LEGACY);
        // the decision's result: one winner of 69 bytes
        let d = p.decisions[0].id;
        let r = get(&s, 0x060A, &[&d, &7_000u64.to_be_bytes()]);
        assert_eq!(r.len(), 4 + 4 + 1 + 4 + 4 + 69 + 32 + 8 + 1 + 4 + 1);
        assert_eq!(&r[4..8], &1u32.to_be_bytes());
        assert_eq!(r[8], 2);
        assert_eq!(&r[17..49], &legacy_object_id(&id(0x40, 2), 0x603));
        assert_eq!(r[49], 1);
        assert_eq!(&r[50..66], &9i128.to_be_bytes());
        // the poll outcome binds every input
        assert_ne!(out, poll_outcome(&q, &[4; 32], 6, &[3, 2, 2]));
        assert_ne!(out, poll_outcome(&q, &[4; 32], 7, &[3, 2, 1]));
    }

    /// The entry, its history and the decision's lists.
    #[test]
    fn entries_and_decisions() {
        let p = plan();
        let mut s = base_state();
        run(&p, &mut s, crate::predict_import::SYSTEM_WORK);
        let e = &p.entries[0];
        let v = get(&s, 0x0603, &[&e.id]);
        // tag 4, decision 32, author 32, version 4, origin 1, manifest 32, cid 4 + 36, status 1, total 16, integral 16, tLast 8, lastIncreaseTime 8, lastIncreaseHeight 8,
        // lastIncreaseIndex 4, historyFirst 4, historyNext 4, listIndex 4, createdMs 8, resultTime 8, rank 1
        assert_eq!(v.len(), 4 + 32 + 32 + 4 + 1 + 32 + 40 + 1 + 16 + 16 + 8 + 8 + 8 + 4 + 4 + 4 + 4 + 8 + 8 + 1);
        assert_eq!(&v[4..36], &e.decision);
        assert_eq!(&v[36..68], &e.author);
        let h = get(&s, 0x0604, &[&e.id, &2u32.to_be_bytes()]);
        assert_eq!(h, &[&[0x06, 0x04, 0, 1][..], &1_500u64.to_be_bytes(), &12i128.to_be_bytes(), &1_500i128.to_be_bytes()].concat());
        assert_eq!(get(&s, 0x0610, &[&e.decision, &0u32.to_be_bytes()]), &[&[0x06, 0x10, 0, 1][..], &e.id].concat());
        let pa = get(&s, 0x0614, &[&p.decisions[0].id, &0u32.to_be_bytes()]);
        assert_eq!(pa, &[&[0x06, 0x14, 0, 1][..], &2u32.to_be_bytes(), &1_795_000_000_100u64.to_be_bytes(), &0u64.to_be_bytes()].concat());
        let d = get(&s, 0x0601, &[&p.decisions[0].id]);
        // the config of the record is the config of the policy, byte for byte
        let mut ce = Vec::new();
        p.decisions[0].config.encode(&mut ce);
        assert!(d.windows(ce.len()).any(|w| w == &ce[..]));
        let pol = get(&s, 0x060D, &[&p.decisions[0].id, &2u32.to_be_bytes()]);
        assert!(pol.windows(ce.len()).any(|w| w == &ce[..]));
        assert_eq!(p.decisions[0].policy_hash, decision_policy_hash(&p.decisions[0].submit_group, &p.decisions[0].vote_group, &[8; 36], &p.decisions[0].config));
        // votes
        let b = get(&s, 0x0609, &[&p.budgets[0].voter, &p.budgets[0].decision]);
        assert_eq!(b, &[&[0x06, 0x09, 0, 1][..], &8u64.to_be_bytes(), &2u32.to_be_bytes(), &FIRST_CALL.to_be_bytes(), &0u32.to_be_bytes(), &5u64.to_be_bytes()].concat());
        let vt = get(&s, 0x0607, &[&p.budgets[0].voter, &p.budgets[0].decision, &p.entries[1].id]);
        assert_eq!(vt, &[&[0x06, 0x07, 0, 1][..], &(-3i64).to_be_bytes(), &FIRST_CALL.to_be_bytes(), &1u32.to_be_bytes()].concat());
        // the rating rows of the wave REP
        let w = legacy_object_id(&id(0x20, 1), 0x501);
        let art = category_id_bytes(b"art");
        let rk = get(&s, 0x0701, &[&principal(&p_uuid(2)), &[3, 2], &w, &art]);
        assert_eq!(rk, &[&[0x07, 0x01, 0, 1][..], &10i64.to_be_bytes(), &FIRST_CALL.to_be_bytes(), &[0], &1u32.to_be_bytes()].concat());
        let tt = get(&s, 0x0704, &[&[2], &w, &[3], &wf::ALL]);
        assert_eq!(tt, &[&[0x07, 0x04, 0, 1][..], &9i128.to_be_bytes(), &3u64.to_be_bytes()].concat());
    }

    /// The offline check against a snapshot: equal with other height words, different, missing; counts only.
    #[test]
    fn the_check_reports_equal_different_and_missing() {
        let dir = std::env::temp_dir().join(format!("wvcheck-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = plan();
        let (state, calls, written) = simulate(&p, 20_788).unwrap();
        assert_eq!(calls, 1);
        assert!(written.keys().all(|f| FAMILIES.contains(f)), "only the import's families are written: {written:?}");
        let mut rows: Vec<(Vec<u8>, Vec<u8>)> = state.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        let mut changed = false;
        for (k, v) in rows.iter_mut() {
            let n = v.len();
            if k.starts_with(&[0x05, 0x02]) {
                v[n - 8..].copy_from_slice(&99u64.to_be_bytes());
            }
            if k.starts_with(&[0x06, 0x03]) && !changed {
                v[40] ^= 1;
                changed = true;
            }
        }
        rows.retain(|(k, _)| !k.starts_with(&[0x06, 0x0e]) || k[k.len() - 1] != 1);
        let mut raw = b"6529STATE1".to_vec();
        raw.extend(47_659u64.to_be_bytes());
        raw.extend((rows.len() as u64).to_be_bytes());
        for (k, v) in &rows {
            raw.extend((k.len() as u32).to_be_bytes());
            raw.extend(k);
            raw.extend((v.len() as u32).to_be_bytes());
            raw.extend(v);
        }
        let snap = dir.join("snap");
        std::fs::write(&snap, &raw).unwrap();
        let r = waves_check(&p, Some(&snap)).unwrap();
        assert_eq!(r.snapshot_height, Some(47_659));
        assert_eq!(r.per_family[&0x0502], [2, 2, 0, 0], "heights are masked: all equal");
        assert_eq!(r.per_family[&0x0603], [3, 2, 1, 0], "one changed row");
        assert_eq!(r.per_family[&0x060E], [3, 2, 0, 1], "one dropped row");
        assert_eq!(r.per_family[&0x0501], [2, 2, 0, 0], "the policy hash covers the height and is masked");
        assert!(!r.per_family.contains_key(&0x0003) && !r.per_family.contains_key(&0x050B));
        let text = r.to_string();
        assert!(text.contains("0603") && text.contains("groups:2"), "counts only: {text}");
        std::fs::remove_dir_all(&dir).ok();
    }
}
