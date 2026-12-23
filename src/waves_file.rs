//! The "Waves v1" import file of rule 7 (P61 4.7, 1.15 and 1.16; official `crates/chain-tx/src/waves_file.rs`): 6529.io's groups, waves, decisions, pauses, entries
//! with their recent history, votes, results already made, polls and wave REP at the freeze T_w. It is the file of the SECOND import (kind 2), whose keccak256 is the
//! schedule's `wavesImportFileHash` (rule param 0x0660, [`FILE_HASH`]); the release carries it beside its schedule as `waves`, like the identities file. This module
//! parses it exactly, checks it against that hash and hands the rows to [`crate::predict_waves`], which turns them into the official unit stream and the write set.
//!
//! The file is private data (wallet-linked profiles, votes, ratings): it is never committed anywhere. It is read from `MEME_WAVES_FILE` or from
//! `<data dir>/genesis/waves` (see [`locate`]); nothing here prints a row, only counts and hashes.
//!
//! Layout (big-endian, exact; no padding; list = u32 count then the items; bytes / string = u32 length then the bytes), official `Waves v1`:
//! ```text
//! u16 0x411D | u16 1 | header | list<GroupRow> | list<MemberRow> | list<WaveRow> | list<DecisionRow> | list<PauseRow> | list<EntryRow> | list<VoteRow>
//!   | list<ResultRow> | list<PollRow> | list<WaveRepRow>
//! header      = u64 freezeMs | b20 exporterRevision | b32 identitiesFileHash | b32 docsRoot | b32 dropArchiveRoot | u8 mainStage | b16 mainStageDecision | u32 x10 counts
//! GroupRow    = b16 legacyId | b16 controller | b32 defHash | u8 predicateMode | list<RowClause> (<=16) | list<RowMember> includes (<=16) | list<RowMember> excludes (<=16)
//!               | u32 storedIncludes | u32 storedExcludes | u64 createdMs
//! RowClause   = u8 metric | b32 category | b16 rater | i64 min | i64 max          RowMember = u8 kind | b32 value          MemberRow = b16 group | u8 list | RowMember
//! WaveRow     = b16 legacyId | b16 controller | b16 readGroup | b16 postGroup | b16 adminGroup | bytes cid (<=64) | u8 status | u64 createdMs
//! DecisionRow = b16 legacyId | b16 wave | b16 submitGroup | b16 voteGroup | bytes cid (<=64) | DecisionConfig | string creditCategory (<=100) | b16 creditor | u8 status
//!               | u8 phase | u32 configVersion | u32 nextOccurrence | u64 nextResultTime | u32 pauseSeq | u64 createdMs
//! DecisionConfig = u8 kind | u8 creditSource | b32 creditParam | optional<b32> creditor | u8 creditScope | u8 creditMode | i64 minVote | i64 maxVote | u64 perEntryCap
//!               | u64 participationStart | u64 participationEnd | u64 votingStart | u64 votingEnd | u64 firstResult | list<u64> gaps (<=16) | bool rolling | u64 scheduleEnd
//!               | u64 timeLock | u8 winnersPerResult | u8 maxEntriesPerAuthor | b32 outcomeTemplateHash | u8 ballots | i64 threshold | u64 holdMs | u32 maxWinners
//! PauseRow    = b16 decision | u32 pauseId | u64 start | u64 end | u16 reason | u32 version | u8 status
//! EntryRow    = b16 legacyId | b16 decision | b16 author | b32 manifestHash | bytes cid (<=64) | u8 status | u64 createdMs | u64 lastIncreaseMs | u64 resultTime | u8 rank
//!               | list<(u64 t, i128 totalAfter)> history (<=131,000)
//! VoteRow     = b16 decision | b16 voter | b16 entry | i64 value
//! ResultRow   = b16 decision | u64 D | u32 occurrence | u8 status | u32 pauseId | list<(b16 entry, u8 rank, i128 score)> winners (<=16)
//! PollRow     = b16 legacyId | b16 wave | b32 optionsHash | u8 optionCount | u8 maxChoices | u64 closeTime | u64 minTdh | bool onlyPosters | u32 ballots | list<u32> tallies (<=32)
//! WaveRepRow  = b16 rater | b16 wave | string category (<=100) | i64 value
//! ```
//! What is exact here: the layout and every maximum (rule 1), the header counts, the keccak256 against the schedule, the strict orders and the references the unit
//! derivation depends on (the rows of 4.7's rules 4 to 8 that order or name another row), rule 2 and rule 3 when an identities file is given, rule 11's two bounds. What is
//! NOT ported (the hash already authenticates the file, so these only matter for a file the network never accepted): the value-range rules of 1.16 for the rows (config
//! bounds, vote sizes against the config, winner lists, poll option counts), the CID and category-name text rules, and rules 9 and 10.
use crate::hash::{k, B32};
use anyhow::{bail, Context, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

pub const SCHEMA: u16 = 0x411D;
pub const VERSION: u16 = 1;
/// 4.7's waves rule 1: at most 64 MiB, checked before the file is read or hashed.
pub const MAX_FILE_BYTES: u64 = 67_108_864;
pub const FILE_NAME: &str = "waves";
pub const ENV: &str = "MEME_WAVES_FILE";
/// `wavesImportFileHash` (rule param 0x0660 of the rule-7 entry, `fork_table`), public: the keccak256 of the file the chain imported.
pub const FILE_HASH: B32 = [
    0xb2, 0x5f, 0x07, 0xff, 0x61, 0xa1, 0x9b, 0x40, 0x7d, 0xa6, 0xfa, 0x7a, 0x02, 0x58, 0x7d, 0x06, 0xdd, 0x15, 0x43, 0x8a, 0x6d, 0xd8, 0x67, 0xce, 0x58, 0xd4, 0x43, 0x5e, 0x19, 0x8c, 0xd1, 0xc9,
];

const MAX_GROUPS: u32 = 65_536;
const MAX_MEMBERS: u32 = 1_048_576;
const MAX_WAVES: u32 = 65_536;
const MAX_DECISIONS: u32 = 65_536;
const MAX_PAUSES: u32 = 65_536;
const MAX_ENTRIES: u32 = 1_048_576;
const MAX_VOTES: u32 = 4_194_304;
const MAX_RESULTS: u32 = 262_144;
const MAX_POLLS: u32 = 65_536;
const MAX_WAVE_REP: u32 = 1_048_576;
const MAX_CLAUSES: u32 = 16;
const MAX_INLINE: u32 = 16;
const MAX_CID: u32 = 64;
const MAX_CATEGORY: u32 = 100;
const MAX_GAPS: u32 = 16;
const MAX_HISTORY: u32 = 131_000;
const MAX_WINNERS: u32 = 16;
const MAX_TALLIES: u32 = 32;
const Z32: B32 = [0u8; 32];
pub const ZERO16: Uuid = [0u8; 16];
/// `ALL`, the category word every category's total sums into.
pub const ALL: B32 = [0xff; 32];

pub const RANK: u8 = 1;
pub const CREDIT_REP: u8 = 4;
pub const DRAFT: u8 = 1;
pub const PUBLISHED: u8 = 2;
pub const ARCHIVED: u8 = 4;
pub const ENTRY_ACTIVE: u8 = 1;
pub const PAUSE_ACTIVE: u8 = 1;
pub const MEMBER_PROFILE: u8 = 1;

/// A 6529.io UUID: a profile, group, wave, competition, drop or poll.
pub type Uuid = [u8; 16];

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Header {
    pub freeze_ms: u64,
    pub exporter_revision: [u8; 20],
    pub identities_file_hash: B32,
    pub docs_root: B32,
    pub drop_archive_root: B32,
    pub main_stage: u8,
    pub main_stage_decision: Uuid,
    pub counts: [u32; 10],
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RowClause {
    pub metric: u8,
    pub category: B32,
    pub rater: Uuid,
    pub min: i64,
    pub max: i64,
}

impl RowClause {
    /// Its CE bytes, the order a group's clauses ascend by.
    pub fn ce(&self) -> [u8; 65] {
        let mut b = [0u8; 65];
        b[0] = self.metric;
        b[1..33].copy_from_slice(&self.category);
        b[33..49].copy_from_slice(&self.rater);
        b[49..57].copy_from_slice(&self.min.to_be_bytes());
        b[57..].copy_from_slice(&self.max.to_be_bytes());
        b
    }
}

/// A list member: kind 1 a profile (its UUID, then 16 zero bytes), kind 2 an address word.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct RowMember {
    pub kind: u8,
    pub value: B32,
}

impl RowMember {
    pub fn profile(u: &Uuid) -> RowMember {
        let mut value = Z32;
        value[..16].copy_from_slice(u);
        RowMember { kind: MEMBER_PROFILE, value }
    }
    pub fn ce(&self) -> [u8; 33] {
        let mut b = [0u8; 33];
        b[0] = self.kind;
        b[1..].copy_from_slice(&self.value);
        b
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GroupRow {
    pub legacy_id: Uuid,
    pub controller: Uuid,
    pub def_hash: B32,
    pub predicate_mode: u8,
    pub clauses: Vec<RowClause>,
    pub includes: Vec<RowMember>,
    pub excludes: Vec<RowMember>,
    pub stored_includes: u32,
    pub stored_excludes: u32,
    pub created_ms: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MemberRow {
    pub group: Uuid,
    pub list: u8,
    pub member: RowMember,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WaveRow {
    pub legacy_id: Uuid,
    pub controller: Uuid,
    pub read_group: Uuid,
    pub post_group: Uuid,
    pub admin_group: Uuid,
    pub metadata_cid: Vec<u8>,
    pub status: u8,
    pub created_ms: u64,
}

/// Rule version 7's DecisionConfig: P40 8.7's 21 fields, then `ballots`, `threshold`, `holdMs` and `maxWinners`. `creditor` is CE's `optional<bytes32>`: zero is absent.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DecisionConfig {
    pub kind: u8,
    pub credit_source: u8,
    pub credit_param: B32,
    pub creditor: B32,
    pub credit_scope: u8,
    pub credit_mode: u8,
    pub min_vote: i64,
    pub max_vote: i64,
    pub per_entry_cap: u64,
    pub participation_start: u64,
    pub participation_end: u64,
    pub voting_start: u64,
    pub voting_end: u64,
    pub first_result: u64,
    pub gaps: Vec<u64>,
    pub rolling: bool,
    pub schedule_end: u64,
    pub time_lock: u64,
    pub winners_per_result: u8,
    pub max_entries_per_author: u8,
    pub outcome_template_hash: B32,
    pub ballots: u8,
    pub threshold: i64,
    pub hold_ms: u64,
    pub max_winners: u32,
}

impl DecisionConfig {
    /// 1.16's "counted": RANK with a result time. Only such a decision is ever counted, and only its entries keep history.
    pub fn counted(&self) -> bool {
        self.kind == RANK && self.first_result != 0
    }

    /// Its CE bytes (P28 2.6): the same bytes in a record and in a policy hash.
    pub fn encode(&self, out: &mut Vec<u8>) {
        out.push(self.kind);
        out.push(self.credit_source);
        out.extend_from_slice(&self.credit_param);
        if self.creditor == Z32 {
            out.push(0);
        } else {
            out.push(1);
            out.extend_from_slice(&self.creditor);
        }
        out.push(self.credit_scope);
        out.push(self.credit_mode);
        out.extend_from_slice(&self.min_vote.to_be_bytes());
        out.extend_from_slice(&self.max_vote.to_be_bytes());
        for x in [self.per_entry_cap, self.participation_start, self.participation_end, self.voting_start, self.voting_end, self.first_result] {
            out.extend_from_slice(&x.to_be_bytes());
        }
        out.extend_from_slice(&(self.gaps.len() as u32).to_be_bytes());
        for g in &self.gaps {
            out.extend_from_slice(&g.to_be_bytes());
        }
        out.push(u8::from(self.rolling));
        out.extend_from_slice(&self.schedule_end.to_be_bytes());
        out.extend_from_slice(&self.time_lock.to_be_bytes());
        out.push(self.winners_per_result);
        out.push(self.max_entries_per_author);
        out.extend_from_slice(&self.outcome_template_hash);
        out.push(self.ballots);
        out.extend_from_slice(&self.threshold.to_be_bytes());
        out.extend_from_slice(&self.hold_ms.to_be_bytes());
        out.extend_from_slice(&self.max_winners.to_be_bytes());
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DecisionRow {
    pub legacy_id: Uuid,
    pub wave: Uuid,
    pub submit_group: Uuid,
    pub vote_group: Uuid,
    pub metadata_cid: Vec<u8>,
    pub config: DecisionConfig,
    pub credit_category: String,
    pub creditor: Uuid,
    pub status: u8,
    pub phase: u8,
    pub config_version: u32,
    pub next_occurrence: u32,
    pub next_result_time: u64,
    pub pause_seq: u32,
    pub created_ms: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PauseRow {
    pub decision: Uuid,
    pub pause_id: u32,
    pub start: u64,
    pub end: u64,
    pub reason: u16,
    pub version: u32,
    pub status: u8,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HistoryRow {
    pub t: u64,
    pub total_after: i128,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EntryRow {
    pub legacy_id: Uuid,
    pub decision: Uuid,
    pub author: Uuid,
    pub manifest_hash: B32,
    pub content_cid: Vec<u8>,
    pub status: u8,
    pub created_ms: u64,
    pub last_increase_ms: u64,
    pub result_time: u64,
    pub rank: u8,
    pub history: Vec<HistoryRow>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VoteRow {
    pub decision: Uuid,
    pub voter: Uuid,
    pub entry: Uuid,
    pub value: i64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WinnerRow {
    pub entry: Uuid,
    pub rank: u8,
    pub score: i128,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResultRow {
    pub decision: Uuid,
    pub d: u64,
    pub occurrence: u32,
    pub status: u8,
    pub pause_id: u32,
    pub winners: Vec<WinnerRow>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PollRow {
    pub legacy_id: Uuid,
    pub wave: Uuid,
    pub options_hash: B32,
    pub option_count: u8,
    pub max_choices: u8,
    pub close_time: u64,
    pub min_tdh: u64,
    pub only_posters: bool,
    pub ballots: u32,
    pub tallies: Vec<u32>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WaveRepRow {
    pub rater: Uuid,
    pub wave: Uuid,
    /// A category name; empty for none.
    pub category: String,
    pub value: i64,
}

impl WaveRepRow {
    /// `categoryId`: the id of the name (ASCII-lowercased), zero for an empty name.
    pub fn category_id(&self) -> B32 {
        if self.category.is_empty() { Z32 } else { crate::exec::ids::category_id_bytes(self.category.as_bytes()) }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WavesFile {
    pub header: Header,
    pub groups: Vec<GroupRow>,
    pub members: Vec<MemberRow>,
    pub waves: Vec<WaveRow>,
    pub decisions: Vec<DecisionRow>,
    pub pauses: Vec<PauseRow>,
    pub entries: Vec<EntryRow>,
    pub votes: Vec<VoteRow>,
    pub results: Vec<ResultRow>,
    pub polls: Vec<PollRow>,
    pub wave_rep: Vec<WaveRepRow>,
}

/// keccak256 of the file's bytes: `wavesImportFileHash`.
pub fn file_hash(bytes: &[u8]) -> B32 {
    k(&[bytes])
}

struct Rd<'a> {
    b: &'a [u8],
    o: usize,
}

impl<'a> Rd<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.b.len() - self.o < n {
            bail!("not exact CE: the file ends inside a field at byte {}", self.o);
        }
        let s = &self.b[self.o..self.o + n];
        self.o += n;
        Ok(s)
    }
    fn fixed<const N: usize>(&mut self) -> Result<[u8; N]> {
        Ok(self.take(N)?.try_into().expect("N bytes"))
    }
    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.fixed()?))
    }
    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.fixed()?))
    }
    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.fixed()?))
    }
    fn i64(&mut self) -> Result<i64> {
        Ok(i64::from_be_bytes(self.fixed()?))
    }
    fn i128(&mut self) -> Result<i128> {
        Ok(i128::from_be_bytes(self.fixed()?))
    }
    fn b32(&mut self) -> Result<B32> {
        self.fixed()
    }
    fn boolean(&mut self) -> Result<bool> {
        let at = self.o;
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => bail!("not exact CE: a bool that is neither 0 nor 1 at byte {at}"),
        }
    }
    /// CE's `optional<bytes32>`: tag 0 is zero; tag 1 a non-zero word.
    fn opt_b32(&mut self) -> Result<B32> {
        let at = self.o;
        match self.u8()? {
            0 => Ok(Z32),
            1 => match self.b32()? {
                w if w == Z32 => bail!("not exact CE: an optional word present but zero at byte {at}"),
                w => Ok(w),
            },
            _ => bail!("not exact CE: an optional tag other than 0 or 1 at byte {at}"),
        }
    }
    /// A list count or a byte length, held to `max`.
    fn len(&mut self, max: u32, what: &str) -> Result<usize> {
        let at = self.o;
        let n = self.u32()?;
        if n > max {
            bail!("not exact CE: {what} of {n} (maximum {max}) at byte {at}");
        }
        Ok(n as usize)
    }
    fn bytes(&mut self, max: u32, what: &str) -> Result<Vec<u8>> {
        let n = self.len(max, what)?;
        Ok(self.take(n)?.to_vec())
    }
    fn string(&mut self, max: u32, what: &str) -> Result<String> {
        let at = self.o;
        let b = self.bytes(max, what)?;
        match String::from_utf8(b) {
            Ok(s) if !s.contains('\0') => Ok(s),
            _ => bail!("not exact CE: {what} is not text at byte {at}"),
        }
    }
    fn member(&mut self) -> Result<RowMember> {
        Ok(RowMember { kind: self.u8()?, value: self.b32()? })
    }
    fn members(&mut self, what: &str) -> Result<Vec<RowMember>> {
        let n = self.len(MAX_INLINE, what)?;
        (0..n).map(|_| self.member()).collect()
    }
    fn config(&mut self) -> Result<DecisionConfig> {
        Ok(DecisionConfig {
            kind: self.u8()?,
            credit_source: self.u8()?,
            credit_param: self.b32()?,
            creditor: self.opt_b32()?,
            credit_scope: self.u8()?,
            credit_mode: self.u8()?,
            min_vote: self.i64()?,
            max_vote: self.i64()?,
            per_entry_cap: self.u64()?,
            participation_start: self.u64()?,
            participation_end: self.u64()?,
            voting_start: self.u64()?,
            voting_end: self.u64()?,
            first_result: self.u64()?,
            gaps: {
                let n = self.len(MAX_GAPS, "gaps")?;
                (0..n).map(|_| self.u64()).collect::<Result<Vec<u64>>>()?
            },
            rolling: self.boolean()?,
            schedule_end: self.u64()?,
            time_lock: self.u64()?,
            winners_per_result: self.u8()?,
            max_entries_per_author: self.u8()?,
            outcome_template_hash: self.b32()?,
            ballots: self.u8()?,
            threshold: self.i64()?,
            hold_ms: self.u64()?,
            max_winners: self.u32()?,
        })
    }
}

fn put_bytes(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u32).to_be_bytes());
    out.extend_from_slice(b);
}

fn put_len(out: &mut Vec<u8>, n: usize) {
    out.extend_from_slice(&(n as u32).to_be_bytes());
}

fn put_member(out: &mut Vec<u8>, m: &RowMember) {
    out.push(m.kind);
    out.extend_from_slice(&m.value);
}

impl WavesFile {
    /// The header's ten counts set to the lists' lengths.
    pub fn with_counts(mut self) -> WavesFile {
        self.header.counts = [
            self.groups.len() as u32,
            self.members.len() as u32,
            self.waves.len() as u32,
            self.decisions.len() as u32,
            self.pauses.len() as u32,
            self.entries.len() as u32,
            self.votes.len() as u32,
            self.results.len() as u32,
            self.polls.len() as u32,
            self.wave_rep.len() as u32,
        ];
        self
    }

    /// The file's CE bytes, as given (a file that breaks a rule encodes too; `parse` refuses it). The tests build their synthetic files with it.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&SCHEMA.to_be_bytes());
        out.extend_from_slice(&VERSION.to_be_bytes());
        let h = &self.header;
        out.extend_from_slice(&h.freeze_ms.to_be_bytes());
        out.extend_from_slice(&h.exporter_revision);
        out.extend_from_slice(&h.identities_file_hash);
        out.extend_from_slice(&h.docs_root);
        out.extend_from_slice(&h.drop_archive_root);
        out.push(h.main_stage);
        out.extend_from_slice(&h.main_stage_decision);
        for c in h.counts {
            out.extend_from_slice(&c.to_be_bytes());
        }
        put_len(&mut out, self.groups.len());
        for g in &self.groups {
            out.extend_from_slice(&g.legacy_id);
            out.extend_from_slice(&g.controller);
            out.extend_from_slice(&g.def_hash);
            out.push(g.predicate_mode);
            put_len(&mut out, g.clauses.len());
            for c in &g.clauses {
                out.extend_from_slice(&c.ce());
            }
            for list in [&g.includes, &g.excludes] {
                put_len(&mut out, list.len());
                for m in list {
                    put_member(&mut out, m);
                }
            }
            out.extend_from_slice(&g.stored_includes.to_be_bytes());
            out.extend_from_slice(&g.stored_excludes.to_be_bytes());
            out.extend_from_slice(&g.created_ms.to_be_bytes());
        }
        put_len(&mut out, self.members.len());
        for m in &self.members {
            out.extend_from_slice(&m.group);
            out.push(m.list);
            put_member(&mut out, &m.member);
        }
        put_len(&mut out, self.waves.len());
        for w in &self.waves {
            for u in [&w.legacy_id, &w.controller, &w.read_group, &w.post_group, &w.admin_group] {
                out.extend_from_slice(u);
            }
            put_bytes(&mut out, &w.metadata_cid);
            out.push(w.status);
            out.extend_from_slice(&w.created_ms.to_be_bytes());
        }
        put_len(&mut out, self.decisions.len());
        for d in &self.decisions {
            for u in [&d.legacy_id, &d.wave, &d.submit_group, &d.vote_group] {
                out.extend_from_slice(u);
            }
            put_bytes(&mut out, &d.metadata_cid);
            d.config.encode(&mut out);
            put_bytes(&mut out, d.credit_category.as_bytes());
            out.extend_from_slice(&d.creditor);
            out.push(d.status);
            out.push(d.phase);
            out.extend_from_slice(&d.config_version.to_be_bytes());
            out.extend_from_slice(&d.next_occurrence.to_be_bytes());
            out.extend_from_slice(&d.next_result_time.to_be_bytes());
            out.extend_from_slice(&d.pause_seq.to_be_bytes());
            out.extend_from_slice(&d.created_ms.to_be_bytes());
        }
        put_len(&mut out, self.pauses.len());
        for p in &self.pauses {
            out.extend_from_slice(&p.decision);
            out.extend_from_slice(&p.pause_id.to_be_bytes());
            out.extend_from_slice(&p.start.to_be_bytes());
            out.extend_from_slice(&p.end.to_be_bytes());
            out.extend_from_slice(&p.reason.to_be_bytes());
            out.extend_from_slice(&p.version.to_be_bytes());
            out.push(p.status);
        }
        put_len(&mut out, self.entries.len());
        for e in &self.entries {
            for u in [&e.legacy_id, &e.decision, &e.author] {
                out.extend_from_slice(u);
            }
            out.extend_from_slice(&e.manifest_hash);
            put_bytes(&mut out, &e.content_cid);
            out.push(e.status);
            out.extend_from_slice(&e.created_ms.to_be_bytes());
            out.extend_from_slice(&e.last_increase_ms.to_be_bytes());
            out.extend_from_slice(&e.result_time.to_be_bytes());
            out.push(e.rank);
            put_len(&mut out, e.history.len());
            for h in &e.history {
                out.extend_from_slice(&h.t.to_be_bytes());
                out.extend_from_slice(&h.total_after.to_be_bytes());
            }
        }
        put_len(&mut out, self.votes.len());
        for v in &self.votes {
            for u in [&v.decision, &v.voter, &v.entry] {
                out.extend_from_slice(u);
            }
            out.extend_from_slice(&v.value.to_be_bytes());
        }
        put_len(&mut out, self.results.len());
        for r in &self.results {
            out.extend_from_slice(&r.decision);
            out.extend_from_slice(&r.d.to_be_bytes());
            out.extend_from_slice(&r.occurrence.to_be_bytes());
            out.push(r.status);
            out.extend_from_slice(&r.pause_id.to_be_bytes());
            put_len(&mut out, r.winners.len());
            for w in &r.winners {
                out.extend_from_slice(&w.entry);
                out.push(w.rank);
                out.extend_from_slice(&w.score.to_be_bytes());
            }
        }
        put_len(&mut out, self.polls.len());
        for p in &self.polls {
            out.extend_from_slice(&p.legacy_id);
            out.extend_from_slice(&p.wave);
            out.extend_from_slice(&p.options_hash);
            out.push(p.option_count);
            out.push(p.max_choices);
            out.extend_from_slice(&p.close_time.to_be_bytes());
            out.extend_from_slice(&p.min_tdh.to_be_bytes());
            out.push(u8::from(p.only_posters));
            out.extend_from_slice(&p.ballots.to_be_bytes());
            put_len(&mut out, p.tallies.len());
            for t in &p.tallies {
                out.extend_from_slice(&t.to_be_bytes());
            }
        }
        put_len(&mut out, self.wave_rep.len());
        for r in &self.wave_rep {
            out.extend_from_slice(&r.rater);
            out.extend_from_slice(&r.wave);
            put_bytes(&mut out, r.category.as_bytes());
            out.extend_from_slice(&r.value.to_be_bytes());
        }
        out
    }

    /// Rule 1 on a file that starts at `bytes[0]` and may be followed by other bytes: exact CE of the layout, each header count its list's length. Returns the file and
    /// the number of bytes it takes (the length `find_in` needs inside a release binary).
    pub fn decode_prefix(bytes: &[u8]) -> Result<(WavesFile, usize)> {
        let mut r = Rd { b: bytes, o: 0 };
        let (id, version) = (r.u16()?, r.u16()?);
        if (id, version) != (SCHEMA, VERSION) {
            bail!("rule 1: schema 0x{id:04X} version {version}, not Waves v1");
        }
        let mut header = Header {
            freeze_ms: r.u64()?,
            exporter_revision: r.fixed()?,
            identities_file_hash: r.b32()?,
            docs_root: r.b32()?,
            drop_archive_root: r.b32()?,
            main_stage: r.u8()?,
            main_stage_decision: r.fixed()?,
            counts: [0; 10],
        };
        for c in header.counts.iter_mut() {
            *c = r.u32()?;
        }
        let cap = |n: usize| n.min(1 << 16);
        let n = r.len(MAX_GROUPS, "groups")?;
        let mut groups = Vec::with_capacity(cap(n));
        for _ in 0..n {
            let legacy_id = r.fixed()?;
            let controller = r.fixed()?;
            let def_hash = r.b32()?;
            let predicate_mode = r.u8()?;
            let c = r.len(MAX_CLAUSES, "clauses")?;
            let mut clauses = Vec::with_capacity(c);
            for _ in 0..c {
                clauses.push(RowClause { metric: r.u8()?, category: r.b32()?, rater: r.fixed()?, min: r.i64()?, max: r.i64()? });
            }
            groups.push(GroupRow {
                legacy_id,
                controller,
                def_hash,
                predicate_mode,
                clauses,
                includes: r.members("includes")?,
                excludes: r.members("excludes")?,
                stored_includes: r.u32()?,
                stored_excludes: r.u32()?,
                created_ms: r.u64()?,
            });
        }
        let n = r.len(MAX_MEMBERS, "members")?;
        let mut members = Vec::with_capacity(cap(n));
        for _ in 0..n {
            members.push(MemberRow { group: r.fixed()?, list: r.u8()?, member: r.member()? });
        }
        let n = r.len(MAX_WAVES, "waves")?;
        let mut waves = Vec::with_capacity(cap(n));
        for _ in 0..n {
            waves.push(WaveRow {
                legacy_id: r.fixed()?,
                controller: r.fixed()?,
                read_group: r.fixed()?,
                post_group: r.fixed()?,
                admin_group: r.fixed()?,
                metadata_cid: r.bytes(MAX_CID, "a CID")?,
                status: r.u8()?,
                created_ms: r.u64()?,
            });
        }
        let n = r.len(MAX_DECISIONS, "decisions")?;
        let mut decisions = Vec::with_capacity(cap(n));
        for _ in 0..n {
            decisions.push(DecisionRow {
                legacy_id: r.fixed()?,
                wave: r.fixed()?,
                submit_group: r.fixed()?,
                vote_group: r.fixed()?,
                metadata_cid: r.bytes(MAX_CID, "a CID")?,
                config: r.config()?,
                credit_category: r.string(MAX_CATEGORY, "a credit category")?,
                creditor: r.fixed()?,
                status: r.u8()?,
                phase: r.u8()?,
                config_version: r.u32()?,
                next_occurrence: r.u32()?,
                next_result_time: r.u64()?,
                pause_seq: r.u32()?,
                created_ms: r.u64()?,
            });
        }
        let n = r.len(MAX_PAUSES, "pauses")?;
        let mut pauses = Vec::with_capacity(cap(n));
        for _ in 0..n {
            pauses.push(PauseRow { decision: r.fixed()?, pause_id: r.u32()?, start: r.u64()?, end: r.u64()?, reason: r.u16()?, version: r.u32()?, status: r.u8()? });
        }
        let n = r.len(MAX_ENTRIES, "entries")?;
        let mut entries = Vec::with_capacity(cap(n));
        for _ in 0..n {
            let legacy_id = r.fixed()?;
            let decision = r.fixed()?;
            let author = r.fixed()?;
            let manifest_hash = r.b32()?;
            let content_cid = r.bytes(MAX_CID, "a CID")?;
            let status = r.u8()?;
            let created_ms = r.u64()?;
            let last_increase_ms = r.u64()?;
            let result_time = r.u64()?;
            let rank = r.u8()?;
            let h = r.len(MAX_HISTORY, "history rows")?;
            let mut history = Vec::with_capacity(cap(h));
            for _ in 0..h {
                history.push(HistoryRow { t: r.u64()?, total_after: r.i128()? });
            }
            entries.push(EntryRow { legacy_id, decision, author, manifest_hash, content_cid, status, created_ms, last_increase_ms, result_time, rank, history });
        }
        let n = r.len(MAX_VOTES, "votes")?;
        let mut votes = Vec::with_capacity(cap(n));
        for _ in 0..n {
            votes.push(VoteRow { decision: r.fixed()?, voter: r.fixed()?, entry: r.fixed()?, value: r.i64()? });
        }
        let n = r.len(MAX_RESULTS, "results")?;
        let mut results = Vec::with_capacity(cap(n));
        for _ in 0..n {
            let decision = r.fixed()?;
            let d = r.u64()?;
            let occurrence = r.u32()?;
            let status = r.u8()?;
            let pause_id = r.u32()?;
            let w = r.len(MAX_WINNERS, "winners")?;
            let mut winners = Vec::with_capacity(w);
            for _ in 0..w {
                winners.push(WinnerRow { entry: r.fixed()?, rank: r.u8()?, score: r.i128()? });
            }
            results.push(ResultRow { decision, d, occurrence, status, pause_id, winners });
        }
        let n = r.len(MAX_POLLS, "polls")?;
        let mut polls = Vec::with_capacity(cap(n));
        for _ in 0..n {
            let legacy_id = r.fixed()?;
            let wave = r.fixed()?;
            let options_hash = r.b32()?;
            let option_count = r.u8()?;
            let max_choices = r.u8()?;
            let close_time = r.u64()?;
            let min_tdh = r.u64()?;
            let only_posters = r.boolean()?;
            let ballots = r.u32()?;
            let t = r.len(MAX_TALLIES, "tallies")?;
            let tallies = (0..t).map(|_| r.u32()).collect::<Result<Vec<u32>>>()?;
            polls.push(PollRow { legacy_id, wave, options_hash, option_count, max_choices, close_time, min_tdh, only_posters, ballots, tallies });
        }
        let n = r.len(MAX_WAVE_REP, "wave REP rows")?;
        let mut wave_rep = Vec::with_capacity(cap(n));
        for _ in 0..n {
            wave_rep.push(WaveRepRow { rater: r.fixed()?, wave: r.fixed()?, category: r.string(MAX_CATEGORY, "a category name")?, value: r.i64()? });
        }
        let used = r.o;
        let f = WavesFile { header, groups, members, waves, decisions, pauses, entries, votes, results, polls, wave_rep };
        let actual = [f.groups.len(), f.members.len(), f.waves.len(), f.decisions.len(), f.pauses.len(), f.entries.len(), f.votes.len(), f.results.len(), f.polls.len(), f.wave_rep.len()];
        let names = ["groups", "members", "waves", "decisions", "pauses", "entries", "votes", "results", "polls", "wave REP rows"];
        for i in 0..10 {
            if f.header.counts[i] as usize != actual[i] {
                bail!("rule 1: the header counts {} {}, the list holds {}", f.header.counts[i], names[i], actual[i]);
            }
        }
        Ok((f, used))
    }

    /// Rule 1 on a whole file: `decode_prefix` that takes every byte.
    pub fn decode(bytes: &[u8]) -> Result<WavesFile> {
        let (f, used) = WavesFile::decode_prefix(bytes)?;
        if used != bytes.len() {
            bail!("rule 1: not exact CE: {} bytes follow the file", bytes.len() - used);
        }
        Ok(f)
    }

    /// 4.7's rule 11, after rules 1 to 10: `freezeMs` at most the activationTimeMs of the entry that sets `wavesImportFileHash`, then at least the genesis time T0.
    pub fn check_activation(&self, activation_ms: u64, genesis_ms: u64) -> Result<()> {
        if self.header.freeze_ms > activation_ms {
            bail!("rule 11: freezeMs after the entry's activation");
        }
        if self.header.freeze_ms < genesis_ms {
            bail!("rule 11: freezeMs before the genesis time");
        }
        Ok(())
    }

    /// The rules the unit derivation rests on (see the module doc for what is not ported). `identities`: the schedule's `importFileHash` and the non-zero legacy ids of
    /// the identities file's identities; `None` skips rules 2 and 3 (a run without the identities file).
    pub fn check(&self, identities: Option<(&B32, &BTreeSet<Uuid>)>) -> Result<()> {
        let h = &self.header;
        if let Some((hash, profiles)) = identities {
            if h.identities_file_hash == Z32 || h.identities_file_hash != *hash {
                bail!("rule 2: the identities file's hash is not the schedule's importFileHash");
            }
            let ok = |u: &Uuid| profiles.contains(u);
            if self.groups.iter().any(|g| !ok(&g.controller) || g.clauses.iter().any(|c| c.rater != ZERO16 && !ok(&c.rater))) {
                bail!("rule 3: a group's controller or clause rater is not in the identities file");
            }
            let member_bad = |m: &RowMember| m.kind == MEMBER_PROFILE && !ok(&m.value[..16].try_into().expect("16"));
            if self.groups.iter().any(|g| g.includes.iter().chain(&g.excludes).any(member_bad)) || self.members.iter().any(|m| member_bad(&m.member)) {
                bail!("rule 3: a group member profile is not in the identities file");
            }
            if self.waves.iter().any(|w| !ok(&w.controller))
                || self.decisions.iter().any(|d| d.creditor != ZERO16 && !ok(&d.creditor))
                || self.entries.iter().any(|e| !ok(&e.author))
                || self.votes.iter().any(|v| !ok(&v.voter))
                || self.wave_rep.iter().any(|r| !ok(&r.rater))
            {
                bail!("rule 3: a profile of the file is not in the identities file");
            }
        }
        let asc = |what: &str, ok: bool| if ok { Ok(()) } else { Err(anyhow::anyhow!("{what} not strictly ascending")) };
        asc("rule 4: groups", self.groups.windows(2).all(|w| w[0].legacy_id < w[1].legacy_id))?;
        asc("rule 5: member rows", self.members.windows(2).all(|w| (w[0].group, w[0].list, w[0].member.ce()) < (w[1].group, w[1].list, w[1].member.ce())))?;
        asc("rule 6: waves", self.waves.windows(2).all(|w| w[0].legacy_id < w[1].legacy_id))?;
        asc("rule 7 item 1: decisions", self.decisions.windows(2).all(|w| w[0].legacy_id < w[1].legacy_id))?;
        asc("rule 7 item 2: pauses", self.pauses.windows(2).all(|w| (w[0].decision, w[0].pause_id) < (w[1].decision, w[1].pause_id)))?;
        asc("rule 7 item 3: entries", self.entries.windows(2).all(|w| w[0].legacy_id < w[1].legacy_id))?;
        asc("rule 7 item 4: votes", self.votes.windows(2).all(|w| (w[0].decision, w[0].voter, w[0].entry) < (w[1].decision, w[1].voter, w[1].entry)))?;
        asc("rule 7 item 5: results", self.results.windows(2).all(|w| (w[0].decision, w[0].d) < (w[1].decision, w[1].d)))?;
        asc("rule 7 item 6: polls", self.polls.windows(2).all(|w| w[0].legacy_id < w[1].legacy_id))?;
        asc("rule 8: wave REP rows", self.wave_rep.windows(2).all(|w| (w[0].rater, w[0].wave, w[0].category_id()) < (w[1].rater, w[1].wave, w[1].category_id())))?;
        let groups: BTreeSet<Uuid> = self.groups.iter().map(|g| g.legacy_id).collect();
        let waves: BTreeSet<Uuid> = self.waves.iter().map(|w| w.legacy_id).collect();
        let decisions: BTreeSet<Uuid> = self.decisions.iter().map(|d| d.legacy_id).collect();
        let entries: BTreeSet<Uuid> = self.entries.iter().map(|e| e.legacy_id).collect();
        if self.members.iter().any(|m| !groups.contains(&m.group)) {
            bail!("rule 5: a member row names no group of the file");
        }
        if self.waves.iter().any(|w| [w.read_group, w.post_group, w.admin_group].iter().any(|g| *g != ZERO16 && !groups.contains(g))) {
            bail!("rule 6: a wave names a group not in the file");
        }
        if self.waves.iter().any(|w| w.read_group != ZERO16) {
            bail!("rule 10: a wave with a read group; only public waves are imported");
        }
        if self.decisions.iter().any(|d| !waves.contains(&d.wave) || [d.submit_group, d.vote_group].iter().any(|g| *g != ZERO16 && !groups.contains(g))) {
            bail!("rule 7 item 1: a decision names a wave or group not in the file");
        }
        if self.pauses.iter().any(|p| !decisions.contains(&p.decision)) || self.results.iter().any(|r| !decisions.contains(&r.decision)) || self.votes.iter().any(|v| !decisions.contains(&v.decision)) {
            bail!("rule 7: a row names no decision of the file");
        }
        if self.entries.iter().any(|e| !decisions.contains(&e.decision)) {
            bail!("rule 7 item 3: an entry names no decision of the file");
        }
        if self.votes.iter().any(|v| !entries.contains(&v.entry)) || self.results.iter().any(|r| r.winners.iter().any(|w| !entries.contains(&w.entry))) {
            bail!("rule 7: a vote or winner names no entry of the file");
        }
        if self.polls.iter().any(|p| !waves.contains(&p.wave)) || self.wave_rep.iter().any(|r| !waves.contains(&r.wave)) {
            bail!("rule 7 item 6 / rule 8: a poll or wave REP row names no wave of the file");
        }
        Ok(())
    }
}

/// Read, hash and decode a file's bytes. `want` = the schedule's `wavesImportFileHash` (`None` skips the comparison: only a synthetic test file).
pub fn parse(bytes: &[u8], want: Option<&B32>) -> Result<WavesFile> {
    if bytes.len() as u64 > MAX_FILE_BYTES {
        bail!("rule 1: the file is longer than 64 MiB");
    }
    if let Some(w) = want {
        let got = file_hash(bytes);
        if got != *w {
            bail!("the file's keccak256 is {}, not the schedule's wavesImportFileHash {} (rule param 0x0660): this is not the file the chain imported", hex::encode(got), hex::encode(w));
        }
    }
    WavesFile::decode(bytes)
}

/// The length of a file that starts at `b[0]` (the decoder's walk; nothing is kept or printed). `None` if the bytes are not a file.
pub fn skim(b: &[u8]) -> Option<usize> {
    WavesFile::decode_prefix(b).ok().map(|x| x.1)
}

/// Every place in `bin` (a release binary, a universal Mach-O) where the file with keccak256 `want` sits: (offset, length). The magic bytes `41 1d 00 01` find the
/// candidates; the length comes from the exact decoder; the hash decides.
pub fn find_in(bin: &[u8], want: &B32) -> Vec<(usize, usize)> {
    let magic = [(SCHEMA >> 8) as u8, SCHEMA as u8, 0, VERSION as u8];
    let mut out = vec![];
    let mut at = 0;
    while let Some(i) = bin[at..].windows(4).position(|w| w == magic) {
        let o = at + i;
        // a candidate longer than the cap cannot be the file: the walk stops at the cap
        let window = &bin[o..bin.len().min(o + MAX_FILE_BYTES as usize)];
        if let Some(n) = skim(window) {
            if file_hash(&window[..n]) == *want {
                out.push((o, n));
            }
        }
        at = o + 1;
    }
    out
}

/// True when `p` or a folder above it holds a `.git`: the file must never be written into a repository.
fn inside_git_repo(p: &Path) -> bool {
    let abs = std::fs::canonicalize(p.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new("."))).unwrap_or_else(|_| p.to_path_buf());
    abs.ancestors().any(|a| a.join(".git").exists())
}

/// Cut the file with keccak256 `want` out of the release binary at `bin` and write it to `out` (mode 600, never inside a git repository, never over an existing
/// file). Returns (offset, length, copies found). Reads the binary; never runs it. Prints nothing about the content.
pub fn extract(bin: &Path, out: &Path, want: &B32) -> Result<(usize, usize, usize)> {
    if inside_git_repo(out) {
        bail!("{} is inside a git repository: the waves file must never be committed; give a path outside every repository (for example ~/.meme-watcher/genesis/waves)", out.display());
    }
    if out.exists() {
        bail!("{} exists already: nothing is overwritten", out.display());
    }
    let b = std::fs::read(bin).with_context(|| format!("reading {}", bin.display()))?;
    let found = find_in(&b, want);
    let Some(&(o, n)) = found.first() else {
        bail!("no copy of the file with keccak256 {} in {} ({} bytes): is it a 0.29.0 or later release binary?", hex::encode(want), bin.display(), b.len());
    };
    if let Some(d) = out.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(d)?;
    }
    let mut f = {
        let mut oo = std::fs::OpenOptions::new();
        oo.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut oo, 0o600);
        oo.open(out).with_context(|| format!("creating {}", out.display()))?
    };
    std::io::Write::write_all(&mut f, &b[o..o + n])?;
    Ok((o, n, found.len()))
}

/// Where the file is looked for: `MEME_WAVES_FILE`, then `<dir>/genesis/waves`, `<dir>/../genesis/waves` and `<dir>/waves` for each data dir given (the Watcher passes
/// its `light` folders, so `~/.meme-watcher/genesis/waves` is found from `~/.meme-watcher/light`).
pub fn locate(dirs: &[PathBuf]) -> Option<PathBuf> {
    if let Some(p) = std::env::var_os(ENV).map(PathBuf::from).filter(|p| !p.as_os_str().is_empty()) {
        return Some(p);
    }
    for d in dirs {
        for c in [d.join("genesis").join(FILE_NAME), d.join("..").join("genesis").join(FILE_NAME), d.join("..").join("..").join("genesis").join(FILE_NAME), d.join(FILE_NAME)] {
            if c.is_file() {
                return Some(c);
            }
        }
    }
    None
}

/// The non-zero legacy ids of the identities file's identities (rule 3's set) and the file's keccak256, from the Identities v1 file found for these data dirs; `None`
/// when there is none (rules 2 and 3 are then skipped, with a note by the caller).
pub fn identities_of(dirs: &[PathBuf]) -> Result<Option<(B32, BTreeSet<Uuid>)>> {
    let Some(p) = crate::import_file::locate(dirs) else { return Ok(None) };
    let bytes = std::fs::read(&p).with_context(|| format!("reading {}", p.display()))?;
    let f = crate::import_file::parse(&bytes, Some(&crate::predict_import::FILE_HASH))?;
    Ok(Some((crate::predict_import::FILE_HASH, f.identities.iter().map(|e| e.legacy_id).filter(|l| *l != ZERO16).collect())))
}

/// The plan of the file at `path`, verified against the schedule's hash (and rules 2 and 3 against `identities` when given).
pub fn plan_from_path(path: &Path, identities: Option<&(B32, BTreeSet<Uuid>)>) -> Result<crate::predict_waves::WavesPlan> {
    let len = std::fs::metadata(path).with_context(|| format!("waves import file {}", path.display()))?.len();
    if len > MAX_FILE_BYTES {
        bail!("{}: longer than 64 MiB", path.display());
    }
    let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    plan_from_bytes(&bytes, Some(&FILE_HASH), identities)
}

pub fn plan_from_bytes(bytes: &[u8], want: Option<&B32>, identities: Option<&(B32, BTreeSet<Uuid>)>) -> Result<crate::predict_waves::WavesPlan> {
    let f = parse(bytes, want)?;
    f.check(identities.map(|(h, p)| (h, p)))?;
    let t0 = crate::state::GENESIS_MS;
    f.check_activation(crate::state::GENESIS_MS + crate::fork_table::SLOT_R7 * crate::state::SLOT_MS, t0)?;
    crate::predict_waves::WavesPlan::new(f, file_hash(bytes))
}

/// The plan from the file found by [`locate`]: `Ok(None)` when there is no file (the executor then keeps its named gap, unchanged), `Err` when a file is there but is
/// not the schedule's file. The Identities v1 file, when it is there too, holds the waves file to rules 2 and 3.
pub fn load(dirs: &[PathBuf]) -> Result<Option<crate::predict_waves::WavesPlan>> {
    match locate(dirs) {
        None => Ok(None),
        Some(p) => {
            let ids = identities_of(dirs)?;
            plan_from_path(&p, ids.as_ref()).map(Some)
        }
    }
}

/// Counts of the rows by list, for the check report (never a row).
pub fn counts(f: &WavesFile) -> BTreeMap<&'static str, usize> {
    BTreeMap::from([
        ("groups", f.groups.len()),
        ("members", f.members.len()),
        ("waves", f.waves.len()),
        ("decisions", f.decisions.len()),
        ("pauses", f.pauses.len()),
        ("entries", f.entries.len()),
        ("votes", f.votes.len()),
        ("results", f.results.len()),
        ("polls", f.polls.len()),
        ("waveRep", f.wave_rep.len()),
    ])
}

/// A synthetic file for the tests of this module and `predict_waves`: no real data, made-up ids.
#[cfg(test)]
pub mod testdata {
    use super::*;

    pub fn p(n: u8) -> Uuid {
        let mut u = [0u8; 16];
        u[0] = 0x70;
        u[15] = n;
        u
    }
    pub fn id(kind: u8, n: u8) -> Uuid {
        let mut u = [0u8; 16];
        u[0] = kind;
        u[15] = n;
        u
    }
    /// The identities file's keccak256 the synthetic header names (rule 2).
    pub const IDS_HASH: B32 = [0x5a; 32];
    pub fn profiles() -> BTreeSet<Uuid> {
        (1..=4).map(p).collect()
    }

    /// Two groups (one with a clause and a profile and an address member, one list-only with a stored member row), two waves, two decisions (a counted RANK with REP credit
    /// "Art" and an ARCHIVED APPROVE one), two pauses (one live), three entries (two with history, one ACTIVE of the archived decision), three votes of two voters, one
    /// result, one poll and three wave REP rows of two raters.
    pub fn synthetic() -> WavesFile {
        let counted = DecisionConfig {
            kind: RANK,
            credit_source: CREDIT_REP,
            min_vote: -100,
            max_vote: 100,
            per_entry_cap: 100,
            participation_start: 1_000,
            participation_end: 5_000,
            voting_start: 2_000,
            voting_end: 6_000,
            first_result: 7_000,
            gaps: vec![3_600_000],
            rolling: true,
            schedule_end: 9_000_000,
            winners_per_result: 1,
            max_entries_per_author: 3,
            ..DecisionConfig::default()
        };
        let archived = DecisionConfig { kind: 2, credit_source: 1, min_vote: 0, max_vote: 1, ballots: 1, max_winners: 4, ..DecisionConfig::default() };
        let mut f = WavesFile {
            header: Header { freeze_ms: 1_795_000_000_000, identities_file_hash: IDS_HASH, main_stage: 1, ..Header::default() },
            groups: vec![
                GroupRow {
                    legacy_id: id(0x10, 1),
                    controller: p(1),
                    predicate_mode: 2,
                    clauses: vec![RowClause { metric: 2, category: [9; 32], rater: p(2), min: -5, max: 500 }],
                    includes: vec![RowMember::profile(&p(2)), RowMember { kind: 2, value: crate::exec::ids::word_addr(&[0xaa; 20]) }],
                    created_ms: 1_700_000_000_000,
                    ..GroupRow::default()
                },
                GroupRow { legacy_id: id(0x10, 2), controller: p(3), predicate_mode: 1, includes: vec![], stored_includes: 17, created_ms: 1_700_000_000_001, ..GroupRow::default() },
            ],
            members: vec![MemberRow { group: id(0x10, 2), list: 1, member: RowMember::profile(&p(4)) }],
            waves: vec![
                WaveRow { legacy_id: id(0x20, 1), controller: p(1), post_group: id(0x10, 1), metadata_cid: vec![7; 36], status: 1, created_ms: 1_700_000_000_002, ..WaveRow::default() },
                WaveRow { legacy_id: id(0x20, 2), controller: p(2), admin_group: id(0x10, 2), status: 2, created_ms: 1_700_000_000_003, ..WaveRow::default() },
            ],
            decisions: vec![
                DecisionRow {
                    legacy_id: id(0x30, 1),
                    wave: id(0x20, 1),
                    submit_group: id(0x10, 1),
                    vote_group: id(0x10, 2),
                    metadata_cid: vec![8; 36],
                    config: counted,
                    credit_category: "Art".into(),
                    creditor: p(2),
                    status: PUBLISHED,
                    phase: 1,
                    config_version: 2,
                    next_occurrence: 4,
                    next_result_time: 7_000,
                    pause_seq: 2,
                    created_ms: 1_700_000_000_004,
                },
                DecisionRow { legacy_id: id(0x30, 2), wave: id(0x20, 1), config: archived, status: ARCHIVED, phase: 1, config_version: 1, created_ms: 1_700_000_000_005, ..DecisionRow::default() },
            ],
            pauses: vec![
                PauseRow { decision: id(0x30, 1), pause_id: 1, start: 10, end: 20, reason: 1, version: 1, status: 2 },
                PauseRow { decision: id(0x30, 1), pause_id: 2, start: 1_795_000_000_100, end: 0, reason: 2, version: 1, status: PAUSE_ACTIVE },
            ],
            entries: vec![
                EntryRow {
                    legacy_id: id(0x40, 1),
                    decision: id(0x30, 1),
                    author: p(3),
                    manifest_hash: [3; 32],
                    content_cid: vec![5; 36],
                    status: ENTRY_ACTIVE,
                    created_ms: 1_000,
                    last_increase_ms: 1_500,
                    rank: 0,
                    history: vec![HistoryRow { t: 1_000, total_after: 0 }, HistoryRow { t: 1_200, total_after: 5 }, HistoryRow { t: 1_500, total_after: 12 }],
                    ..EntryRow::default()
                },
                EntryRow {
                    legacy_id: id(0x40, 2),
                    decision: id(0x30, 1),
                    author: p(3),
                    status: 2,
                    created_ms: 1_100,
                    result_time: 7_000,
                    rank: 1,
                    history: vec![HistoryRow { t: 1_100, total_after: 2 }, HistoryRow { t: 1_300, total_after: -4 }],
                    ..EntryRow::default()
                },
                EntryRow { legacy_id: id(0x40, 3), decision: id(0x30, 2), author: p(4), status: ENTRY_ACTIVE, created_ms: 1_300, history: vec![HistoryRow { t: 1_300, total_after: 1 }], ..EntryRow::default() },
            ],
            votes: vec![
                VoteRow { decision: id(0x30, 1), voter: p(2), entry: id(0x40, 1), value: 5 },
                VoteRow { decision: id(0x30, 1), voter: p(2), entry: id(0x40, 2), value: -3 },
                VoteRow { decision: id(0x30, 1), voter: p(4), entry: id(0x40, 1), value: 7 },
            ],
            results: vec![ResultRow { decision: id(0x30, 1), d: 7_000, occurrence: 1, status: 2, pause_id: 0, winners: vec![WinnerRow { entry: id(0x40, 2), rank: 1, score: 9 }] }],
            polls: vec![PollRow { legacy_id: id(0x50, 1), wave: id(0x20, 1), options_hash: [4; 32], option_count: 3, max_choices: 1, close_time: 1_794_000_000_000, min_tdh: 10, only_posters: true, ballots: 6, tallies: vec![3, 2, 1] }],
            wave_rep: vec![
                WaveRepRow { rater: p(2), wave: id(0x20, 1), category: String::new(), value: -5 },
                WaveRepRow { rater: p(2), wave: id(0x20, 1), category: "Art".into(), value: 10 },
                WaveRepRow { rater: p(3), wave: id(0x20, 1), category: "art".into(), value: 4 },
            ],
        };
        // wave REP rows ascend by (rater, wave, categoryId)
        f.wave_rep.sort_by_key(|r| (r.rater, r.wave, r.category_id()));
        f.with_counts()
    }
}

#[cfg(test)]
mod tests {
    use super::testdata::*;
    use super::*;

    #[test]
    fn the_schedule_hash_is_the_rule_7_entry() {
        let e = crate::fork_table::entry(7).expect("rule 7 entry");
        let h = e.params.iter().find(|(k, _)| *k == 0x0660).expect("0x0660").1.clone();
        assert_eq!(h, FILE_HASH.to_vec());
    }

    /// The layout starts with the schema bytes and freezeMs; a round trip returns the same lists; the header is 181 bytes after the 4 of the schema.
    #[test]
    fn layout_and_round_trip() {
        let f = synthetic();
        let b = f.encode();
        assert_eq!(&b[..4], &[0x41, 0x1d, 0, 1]);
        assert_eq!(&b[4..12], &1_795_000_000_000u64.to_be_bytes());
        // 8 + 20 + 32 + 32 + 32 + 1 + 16 + 10 x 4
        assert_eq!(&b[4 + 181..4 + 181 + 4], &2u32.to_be_bytes(), "the group list follows the header");
        assert_eq!(WavesFile::decode(&b).unwrap(), f);
        assert_eq!(parse(&b, Some(&file_hash(&b))).unwrap(), f);
        assert!(parse(&b, Some(&FILE_HASH)).unwrap_err().to_string().contains("not the file the chain imported"));
        assert_eq!(skim(&b), Some(b.len()));
        let mut more = b.clone();
        more.extend([0u8; 3]);
        assert_eq!(skim(&more), Some(b.len()), "a prefix walk ignores what follows");
        assert!(WavesFile::decode(&more).unwrap_err().to_string().contains("3 bytes follow"));
    }

    #[test]
    fn broken_files_are_refused() {
        let f = synthetic();
        let b = f.encode();
        assert!(WavesFile::decode(&b[..b.len() - 1]).is_err(), "cut");
        let mut x = b.clone();
        x[1] = 0x1b;
        assert!(WavesFile::decode(&x).unwrap_err().to_string().contains("not Waves v1"));
        let mut x = b.clone();
        x[3] = 2;
        assert!(WavesFile::decode(&x).is_err(), "version");
        let mut g = f.clone();
        g.header.counts[3] = 9;
        assert!(WavesFile::decode(&g.encode()).unwrap_err().to_string().contains("header counts 9 decisions"));
        // a bool that is neither 0 nor 1: the poll's onlyPosters, the byte before the ballots and the tallies
        let mut g = f.clone();
        g.polls[0].only_posters = true;
        let mut x = g.encode();
        let at = x.len() - (4 + 12 + 4 + 4 + 8 + 5 + 4 + 12 + 1 + 0) - 1;
        let _ = at;
        let end_of_polls = x.len() - (4 + f.wave_rep.iter().map(|r| 16 + 16 + 4 + r.category.len() + 8).sum::<usize>());
        let only = end_of_polls - (4 + 12 + 1 + 4);
        assert_eq!(x[only], 1);
        x[only] = 2;
        assert!(WavesFile::decode(&x).unwrap_err().to_string().contains("bool"));
        // a creditor present but zero
        let mut g = f.clone();
        g.decisions[0].config.creditor = [1; 32];
        let mut x = g.encode();
        let tag_at = x.windows(33).position(|w| w[0] == 1 && w[1..] == [1u8; 32]).unwrap();
        x[tag_at + 1..tag_at + 33].fill(0);
        assert!(WavesFile::decode(&x).unwrap_err().to_string().contains("present but zero"));
        // a list over its maximum: 17 includes
        let mut g = f.clone();
        g.groups[0].includes = (0..17).map(|i| RowMember { kind: 2, value: [i; 32] }).collect();
        assert!(WavesFile::decode(&g.encode()).unwrap_err().to_string().contains("includes of 17"));
    }

    #[test]
    fn the_rules_the_units_rest_on() {
        let f = synthetic();
        let (ids, profs) = (IDS_HASH, profiles());
        f.check(Some((&ids, &profs))).unwrap();
        f.check(None).unwrap();
        assert!(f.check(Some((&[1u8; 32], &profs))).unwrap_err().to_string().contains("rule 2"));
        let some: BTreeSet<Uuid> = [p(1), p(2), p(3)].into_iter().collect();
        assert!(f.check(Some((&ids, &some))).unwrap_err().to_string().contains("rule 3"), "p(4) is a voter and an author");
        let mut g = f.clone();
        g.groups.swap(0, 1);
        assert!(g.check(None).unwrap_err().to_string().contains("rule 4"));
        let mut g = f.clone();
        g.entries.swap(0, 1);
        assert!(g.check(None).unwrap_err().to_string().contains("entries"));
        let mut g = f.clone();
        g.votes[0].entry = id(0x40, 0);
        assert!(g.check(None).unwrap_err().to_string().contains("no entry"));
        let mut g = f.clone();
        g.waves[0].read_group = id(0x10, 1);
        assert!(g.check(None).unwrap_err().to_string().contains("rule 10"));
        let mut g = f.clone();
        g.wave_rep.swap(0, 2);
        assert!(g.check(None).unwrap_err().to_string().contains("rule 8"));
        assert!(f.check_activation(1_795_000_000_000, crate::state::GENESIS_MS).is_ok());
        assert!(f.check_activation(1_794_999_999_999, 0).unwrap_err().to_string().contains("rule 11"));
        assert!(f.check_activation(u64::MAX, 1_795_000_000_001).unwrap_err().to_string().contains("rule 11"));
    }

    /// The extraction finds the file by magic, length and hash inside a bigger binary, writes it mode 600, and refuses a path inside a repository.
    #[test]
    fn extract_from_a_binary() {
        let file = synthetic().encode();
        let want = file_hash(&file);
        let mut bin = vec![0xcf, 0xfa, 0xed, 0xfe, 0x41, 0x1d, 0x00, 0x01, 0x00]; // a decoy with the magic and nothing behind it
        bin.extend((0..1000u32).map(|i| (i * 7) as u8));
        let at = bin.len();
        bin.extend(&file);
        bin.extend([0u8; 33]);
        // an identities file's magic is not this file's
        bin.extend([0x41, 0x1b, 0, 1, 9, 9]);
        assert_eq!(skim(&bin[at..]), Some(file.len()));
        assert_eq!(find_in(&bin, &want), vec![(at, file.len())]);
        assert!(find_in(&bin, &[1u8; 32]).is_empty());
        let dir = std::env::temp_dir().join(format!("wvextract-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let b = dir.join("bin");
        std::fs::write(&b, &bin).unwrap();
        let out = dir.join("genesis").join("waves");
        assert_eq!(extract(&b, &out, &want).unwrap(), (at, file.len(), 1));
        assert_eq!(std::fs::read(&out).unwrap(), file);
        #[cfg(unix)]
        assert_eq!(std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(&out).unwrap().permissions()) & 0o777, 0o600);
        assert!(extract(&b, &out, &want).unwrap_err().to_string().contains("exists already"));
        assert!(extract(&b, &dir.join("x"), &[2u8; 32]).unwrap_err().to_string().contains("no copy"));
        std::fs::create_dir_all(dir.join("repo").join(".git")).unwrap();
        assert!(extract(&b, &dir.join("repo").join("waves"), &want).unwrap_err().to_string().contains("git repository"));
        std::fs::remove_dir_all(&dir).ok();
    }

    /// `locate` finds `<dir>/genesis/waves` and `<dir>/../genesis/waves` (the Watcher's `light` folder); no file: unchanged (None); another file: an error.
    #[test]
    fn locate_looks_in_the_genesis_folder() {
        if std::env::var_os(ENV).is_some() {
            return;
        }
        let home = std::env::temp_dir().join(format!("wvlocate-{}", std::process::id()));
        std::fs::create_dir_all(home.join("light")).unwrap();
        assert_eq!(locate(&[home.join("light")]), None);
        assert!(load(&[home.join("light")]).unwrap().is_none(), "no file: unchanged (None)");
        std::fs::create_dir_all(home.join("genesis")).unwrap();
        std::fs::write(home.join("genesis").join(FILE_NAME), synthetic().encode()).unwrap();
        assert!(locate(&[home.join("light")]).is_some());
        let e = load(&[home.join("light")]).unwrap_err().to_string();
        assert!(e.contains("not the file the chain imported"), "a file that is not the schedule's file is an error, not silently ignored: {e}");
        std::fs::remove_dir_all(&home).ok();
    }
}
