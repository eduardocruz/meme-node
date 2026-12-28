//! Updatable fork schedule (docs/FORK-SCHEDULE.md).
//!
//! The 0.27.1 validator bakes two tables into its binary:
//!
//! * the **Ethereum** table (`eth::anchor::bootstrap_unchecked` fork-schedule struct, `ScanConfig::mainnet`, `ethverify::schema::Schedule::mainnet`):
//!   beacon fork epochs, a horizon epoch 502988 (2027-01-15 00:03:35 UTC) at and past which the light client answers `UnknownFork`,
//!   the weak-subjectivity limit and the scan horizon. This is what "stops on 2027-01-15" means. [spec/ETH-INGEST.md 6, 13.3]
//! * the **6529 rule schedule** (`schedule-v1-v5.bin`, rules 1..5 with their activation slots). It carries no end date, but the binary cannot
//!   activate rule 6 (needs a release and an import file, param 0x061b). [spec/RULE-SCHEDULE.md]
//!
//! Meme Node keeps both in one versioned data file (`data/fork-schedule.json`, embedded as the default, overridable by path or by the
//! `MEME_FORK_SCHEDULE` environment variable). Every lookup returns an error, never the last entry, when the question lies at or past
//! the end of what the file knows.

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
use std::path::Path;
use std::sync::OnceLock;

/// The shipped default, byte for byte the file `data/fork-schedule.json`.
pub const EMBEDDED_JSON: &str = include_str!("../data/fork-schedule.json");
/// Environment variable that names an override file (used when no explicit path is given).
pub const ENV_OVERRIDE: &str = "MEME_FORK_SCHEDULE";
pub const FORMAT: u32 = 1;
const DAY_MS: u64 = 86_400_000;

/// Rules the chain runs that are NOT in the 0.27.1 schedule file (`schedule-v1-v5.bin`), as `(version, first slot)`: since table version 1 this is `fork_table::OBSERVED` (rules 6 to 9), the one table
/// of the repo; the notes below are the history of rules 6 and 7 (rule 8: slot 53280, day 20789; rule 9: slot 56160, day 20790, see `fork_table::ROWS`).
///
/// Rule 6 ("identities and award claims", validator 0.28.0): the header `rule` first reads 6 at height 43511 (slot 47521, the last rule-5
/// header is slot 47519), so it is in force from slot 47520 = first slot of day 20787 = 2026-11-30 00:00 UTC. The exact slot is inferred
/// (every earlier rule starts on a day boundary); the parameters of rule 6 are not read (spec/RULE-SCHEDULE.md, STATE-TRANSITION V26.1).
/// This is an observation used to check the header `rule` field, not an activation: nothing here changes what the executor models.
/// Rule 7 (validator 0.29.0): the header `rule` first reads 7 at height 46328 (slot 50400, run-7 export); 50400 is the first slot of day 20788
/// = 2026-12-01 00:00 UTC, a day boundary like every earlier rule. Its parameters and state transitions are not read at all, so it is only an
/// observation for the header `rule` check; blocks under it are partly verified exactly like rule 6 (state root not recomputed).
/// Rule 8 (validator 0.30.0): the header `rule` first reads 8 at height 49159 (slot 53280 = first slot of day 20789 = 2026-12-02 00:00 UTC; the last rule-7 block 49158 is at slot 53279).
/// The activation slot is the `a` of the real schedule entry read from the 0.30.0 binary (`execute::RULE8_ENTRY_HEX`, checked equal in a test). Like rules 6 and 7 it is
/// used for the header `rule` check only; the state transitions of rule 8 are not modelled by the watcher's state-root check.
/// Rule 9 (official 0.31.0): activates at slot 56160 = first slot of day 20790 (2026-12-03 00:00 UTC), the `a` of the real entry `execute::rule9_schedule_entry`
/// (checked equal in a test). Header rule check only, like rules 6 to 8.
pub const OBSERVED_RULES: &[(u32, u64)] = &crate::fork_table::OBSERVED;
/// Highest rule the executor and the state-root recomputation model. Blocks under a higher rule are only partly verified
/// (rule 6 starts the identity import; its commits are not modelled, STATE-TRANSITION V26.2).
pub const MODELLED_RULE: u32 = 5;

/// Activation slots of the file rules followed by the observed rules, in version order: `rule(slot)` = number of entries with `a <= slot`.
/// An observed rule is appended only if it is the next version after the last one (a gap would make the count lie), so an unknown
/// rule 10 never appears here and stays "newer than this build".
pub fn activation_slots_with_observed(file: &[u64]) -> Vec<u64> {
    let mut v = file.to_vec();
    for &(ver, slot) in OBSERVED_RULES {
        if ver as usize == v.len() + 1 && v.last().is_none_or(|l| *l < slot) {
            v.push(slot);
        }
    }
    v
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScheduleError {
    /// The question lies at or past the end of the schedule: the schedule must be extended (docs/FORK-SCHEDULE.md), nothing is guessed.
    PastEnd { what: &'static str, asked: u64, ends_at: u64 },
    BeforeStart { what: &'static str, asked: u64 },
}
impl fmt::Display for ScheduleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ScheduleError::PastEnd { what, asked, ends_at } => write!(
                f,
                "fork schedule ends at {what} {ends_at}; {what} {asked} is past it. Update data/fork-schedule.json (or the file named by {ENV_OVERRIDE}), see docs/FORK-SCHEDULE.md"
            ),
            ScheduleError::BeforeStart { what, asked } => write!(f, "{what} {asked} is before the start of the fork schedule"),
        }
    }
}
impl std::error::Error for ScheduleError {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BeaconFork {
    pub name: String,
    pub epoch: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SchemaEntry {
    /// 0 = keyed by block number, 1 = keyed by timestamp.
    pub family: u8,
    pub from: u64,
    pub schema: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EthSchedule {
    pub genesis_time_unix: u64,
    pub seconds_per_slot: u64,
    pub slots_per_epoch: u64,
    pub beacon_forks: Vec<BeaconFork>,
    /// Explicit end marker: the schedule knows nothing at or past this beacon epoch (0.27.1: 502988, 2027-01-15 00:03:35 UTC).
    pub schedule_ends_at_epoch: u64,
    pub weak_subjectivity_epochs: u64,
    /// `ScanConfig::mainnet` fork horizon (unix seconds): no Ethereum block at or after it is read.
    pub scan_horizon_unix: u64,
    pub execution_schema: Vec<SchemaEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleEntry {
    pub version: u32,
    pub from_slot: u64,
    /// Activation time, ms since the Unix epoch (the `b` field of the schedule entry).
    pub activation_ms: u64,
    /// Parameter ids this entry sets. Rule 1 sets the 81-parameter base set (listed in spec/RULE-SCHEDULE.md), so it is empty here.
    pub params_changed: Vec<u16>,
    /// Hash of the import file (param 0x061b); only a rule-6 entry has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub import_hash: Option<String>,
    pub note: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleSchedule {
    pub genesis_ms: u64,
    pub slot_ms: u64,
    pub slots_per_epoch: u64,
    pub entries: Vec<RuleEntry>,
    /// Explicit end marker: no rule is known for a slot at or past this one. `None` = open-ended (only for a schedule that really is).
    pub schedule_ends_at_slot: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Body {
    pub provenance: String,
    pub ethereum: EthSchedule,
    pub rules: RuleSchedule,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct File {
    pub format: u32,
    /// Increases with every edit; an override must not be lower than the embedded one.
    pub schedule_version: u32,
    /// `sha256:<hex>` of the compact JSON of `body` (struct field order). Detects corruption and hand edits; it is not a signature.
    pub checksum: String,
    pub body: Body,
}

pub fn body_checksum(b: &Body) -> Result<String> {
    Ok(format!("sha256:{}", hex::encode(Sha256::digest(serde_json::to_vec(b)?))))
}

#[derive(Debug, Clone)]
pub struct ForkSchedule {
    pub schedule_version: u32,
    pub body: Body,
}

impl ForkSchedule {
    /// Parse, verify the format and checksum, and validate. Nothing is accepted that fails any of the three.
    pub fn from_json(s: &str) -> Result<ForkSchedule> {
        let f: File = serde_json::from_str(s).context("fork schedule is not valid JSON of the expected shape")?;
        if f.format != FORMAT {
            bail!("fork schedule format {} is not supported (this build reads format {FORMAT})", f.format);
        }
        let want = body_checksum(&f.body)?;
        if f.checksum != want {
            bail!("fork schedule checksum mismatch: file says {}, contents hash to {want}", f.checksum);
        }
        let fs = ForkSchedule { schedule_version: f.schedule_version, body: f.body };
        fs.validate()?;
        Ok(fs)
    }

    /// The file text with a fresh checksum ("seal").
    pub fn to_json(&self) -> Result<String> {
        let f = File { format: FORMAT, schedule_version: self.schedule_version, checksum: body_checksum(&self.body)?, body: self.body.clone() };
        Ok(serde_json::to_string_pretty(&f)? + "\n")
    }

    /// Recompute the checksum of a hand-edited file (`meme-node fork-schedule --seal`). The edited body must still validate and
    /// extend the shipped schedule; the result is the new file text.
    pub fn seal(edited: &str) -> Result<String> {
        let f: File = serde_json::from_str(edited).context("fork schedule is not valid JSON of the expected shape")?;
        let fs = ForkSchedule { schedule_version: f.schedule_version, body: f.body };
        fs.validate()?;
        fs.check_extends(&ForkSchedule::embedded())?;
        fs.to_json()
    }

    pub fn embedded() -> ForkSchedule {
        ForkSchedule::from_json(EMBEDDED_JSON).expect("embedded data/fork-schedule.json is valid (tested)")
    }

    /// Process-wide default used by library code: the file named by `MEME_FORK_SCHEDULE` if set, else the embedded one.
    /// A bad override file is a startup error, never a silent fallback.
    pub fn active() -> &'static ForkSchedule {
        static ACTIVE: OnceLock<ForkSchedule> = OnceLock::new();
        ACTIVE.get_or_init(|| match ForkSchedule::load(None) {
            Ok(s) => s,
            Err(e) => panic!("fork schedule: {e:#}"),
        })
    }

    /// `path` (config / CLI) wins over the environment, which wins over the embedded default. An override must extend the embedded
    /// schedule (see `check_extends`).
    pub fn load(path: Option<&Path>) -> Result<ForkSchedule> {
        let env = std::env::var_os(ENV_OVERRIDE).map(std::path::PathBuf::from);
        match path.map(Path::to_path_buf).or(env) {
            None => Ok(ForkSchedule::embedded()),
            Some(p) => {
                let s = std::fs::read_to_string(&p).with_context(|| format!("reading fork schedule {}", p.display()))?;
                let o = ForkSchedule::from_json(&s).with_context(|| format!("fork schedule {}", p.display()))?;
                o.check_extends(&ForkSchedule::embedded()).with_context(|| format!("fork schedule {}", p.display()))?;
                Ok(o)
            }
        }
    }

    /// An override may only add to what is known: every shipped fork, rule entry and schema entry stays as it is, constants stay, the
    /// ends only move later and the version does not go down. Anything else is a different history and is refused.
    pub fn check_extends(&self, base: &ForkSchedule) -> Result<()> {
        if self.schedule_version < base.schedule_version {
            bail!("schedule_version {} is older than the shipped {}", self.schedule_version, base.schedule_version);
        }
        let (a, b) = (&self.body.ethereum, &base.body.ethereum);
        if (a.genesis_time_unix, a.seconds_per_slot, a.slots_per_epoch, a.weak_subjectivity_epochs) != (b.genesis_time_unix, b.seconds_per_slot, b.slots_per_epoch, b.weak_subjectivity_epochs) {
            bail!("ethereum constants differ from the shipped schedule");
        }
        if !a.beacon_forks.starts_with(&b.beacon_forks) {
            bail!("beacon forks do not keep the shipped forks as a prefix");
        }
        if !a.execution_schema.starts_with(&b.execution_schema) {
            bail!("execution schema entries do not keep the shipped entries as a prefix");
        }
        if a.schedule_ends_at_epoch < b.schedule_ends_at_epoch || a.scan_horizon_unix < b.scan_horizon_unix {
            bail!("an override may move the end of the schedule later, never earlier");
        }
        let (a, b) = (&self.body.rules, &base.body.rules);
        if (a.genesis_ms, a.slot_ms, a.slots_per_epoch) != (b.genesis_ms, b.slot_ms, b.slots_per_epoch) {
            bail!("rule schedule constants differ from the shipped schedule");
        }
        if !a.entries.starts_with(&b.entries) {
            bail!("rule entries do not keep the shipped entries as a prefix");
        }
        if let (Some(x), Some(y)) = (a.schedule_ends_at_slot, b.schedule_ends_at_slot) {
            if x < y {
                bail!("an override may move the end of the rule schedule later, never earlier");
            }
        }
        if a.schedule_ends_at_slot.is_some() && b.schedule_ends_at_slot.is_none() {
            bail!("an override may not add an end to an open-ended rule schedule");
        }
        Ok(())
    }

    /// Monotonic, self-consistent and with an explicit end after the last entry.
    pub fn validate(&self) -> Result<()> {
        let e = &self.body.ethereum;
        if e.seconds_per_slot == 0 || e.slots_per_epoch == 0 {
            bail!("ethereum slot constants must be non-zero");
        }
        let mut prev: Option<&BeaconFork> = None;
        for f in &e.beacon_forks {
            match prev {
                None if f.epoch != 0 => bail!("first beacon fork {} must start at epoch 0", f.name),
                Some(p) if f.epoch <= p.epoch => bail!("beacon forks not strictly increasing: {} at {} after {} at {}", f.name, f.epoch, p.name, p.epoch),
                _ => {}
            }
            prev = Some(f);
        }
        let last = prev.ok_or_else(|| anyhow!("no beacon forks"))?;
        if e.schedule_ends_at_epoch <= last.epoch {
            bail!("ethereum schedule_ends_at_epoch {} must be after the last fork {} at {}", e.schedule_ends_at_epoch, last.name, last.epoch);
        }
        if let Some(s) = e.execution_schema.iter().find(|s| s.family > 1) {
            bail!("unknown execution schema family {}", s.family);
        }
        for fam in 0..=1u8 {
            let mut p: Option<(u64, u32)> = None;
            for s in e.execution_schema.iter().filter(|s| s.family == fam) {
                if let Some((pf, ps)) = p {
                    if s.from <= pf || s.schema <= ps {
                        bail!("execution schema family {fam} not strictly increasing at from {}", s.from);
                    }
                }
                p = Some((s.from, s.schema));
            }
        }

        let r = &self.body.rules;
        if r.slot_ms == 0 || r.slots_per_epoch == 0 {
            bail!("rule slot constants must be non-zero");
        }
        let mut p: Option<&RuleEntry> = None;
        for en in &r.entries {
            match p {
                None if en.from_slot != 0 || en.version != 1 => bail!("the first rule entry must be version 1 from slot 0"),
                Some(q) if en.from_slot <= q.from_slot || en.version != q.version + 1 => {
                    bail!("rule entries must have consecutive versions and increasing slots: v{} from {} after v{} from {}", en.version, en.from_slot, q.version, q.from_slot)
                }
                _ => {}
            }
            if en.activation_ms != r.genesis_ms + en.from_slot * r.slot_ms {
                bail!("rule {} activation_ms {} does not match slot {} (expected {})", en.version, en.activation_ms, en.from_slot, r.genesis_ms + en.from_slot * r.slot_ms);
            }
            if en.import_hash.as_deref().is_some_and(|h| h.len() != 64 || hex::decode(h).is_err()) {
                bail!("rule {} import_hash must be 64 hex characters", en.version);
            }
            p = Some(en);
        }
        let lastr = p.ok_or_else(|| anyhow!("no rule entries"))?;
        if let Some(end) = r.schedule_ends_at_slot {
            if end <= lastr.from_slot {
                bail!("rule schedule_ends_at_slot {end} must be after the last entry's slot {}", lastr.from_slot);
            }
        }
        Ok(())
    }

    // ---------------------------------------------------------------- Ethereum lookups

    pub fn beacon_epoch_of_slot(&self, slot: u64) -> u64 {
        slot / self.body.ethereum.slots_per_epoch
    }

    /// Beacon fork in force at `epoch`; an error at or past `schedule_ends_at_epoch` (the 0.27.1 `UnknownFork`).
    pub fn beacon_fork_at_epoch(&self, epoch: u64) -> Result<&BeaconFork, ScheduleError> {
        let e = &self.body.ethereum;
        if epoch >= e.schedule_ends_at_epoch {
            return Err(ScheduleError::PastEnd { what: "epoch", asked: epoch, ends_at: e.schedule_ends_at_epoch });
        }
        Ok(e.beacon_forks.iter().rev().find(|f| f.epoch <= epoch).expect("first fork is at epoch 0 (validated)"))
    }
    pub fn beacon_fork_at_slot(&self, slot: u64) -> Result<&BeaconFork, ScheduleError> {
        self.beacon_fork_at_epoch(self.beacon_epoch_of_slot(slot))
    }
    pub fn beacon_fork_at_time(&self, unix: u64) -> Result<&BeaconFork, ScheduleError> {
        let e = &self.body.ethereum;
        if unix < e.genesis_time_unix {
            return Err(ScheduleError::BeforeStart { what: "time", asked: unix });
        }
        self.beacon_fork_at_epoch((unix - e.genesis_time_unix) / e.seconds_per_slot / e.slots_per_epoch)
    }
    /// `day` = days since the Unix epoch (the chain's day number, 20833 = 2027-01-15). A day is covered only if its last second is, so a day that straddles the end is an error.
    pub fn beacon_fork_at_day(&self, day: u64) -> Result<&BeaconFork, ScheduleError> {
        self.beacon_fork_at_time(day * 86_400 + 86_399)
    }
    /// Loud check for ingestion: may Ethereum data at `unix` still be read under this schedule? (`ScanConfig` horizon, then the fork table.)
    pub fn check_eth_time(&self, unix: u64) -> Result<(), ScheduleError> {
        let e = &self.body.ethereum;
        if unix >= e.scan_horizon_unix {
            return Err(ScheduleError::PastEnd { what: "unix time", asked: unix, ends_at: e.scan_horizon_unix });
        }
        self.beacon_fork_at_time(unix).map(|_| ())
    }
    /// Header schema for `family` (0 block number, 1 timestamp) at `key`: the last entry with `from <= key`, or `None` before the first.
    pub fn execution_schema_at(&self, family: u8, key: u64) -> Option<u32> {
        self.body.ethereum.execution_schema.iter().filter(|s| s.family == family && s.from <= key).last().map(|s| s.schema)
    }

    // ---------------------------------------------------------------- Rule lookups

    /// Rule entry in force at `slot`; an error at or past `schedule_ends_at_slot` instead of the last rule.
    pub fn rule_at_slot(&self, slot: u64) -> Result<&RuleEntry, ScheduleError> {
        let r = &self.body.rules;
        if let Some(end) = r.schedule_ends_at_slot {
            if slot >= end {
                return Err(ScheduleError::PastEnd { what: "slot", asked: slot, ends_at: end });
            }
        }
        Ok(r.entries.iter().rev().find(|e| e.from_slot <= slot).expect("first entry is from slot 0 (validated)"))
    }
    pub fn rule_at_epoch(&self, epoch: u64) -> Result<&RuleEntry, ScheduleError> {
        self.rule_at_slot(epoch * self.body.rules.slots_per_epoch)
    }
    /// First slot whose time is at or after the start of `day` (days since the Unix epoch); 0 for days before genesis.
    pub fn day_first_slot(&self, day: u64) -> u64 {
        let r = &self.body.rules;
        (day * DAY_MS).saturating_sub(r.genesis_ms).div_ceil(r.slot_ms)
    }
    /// Day number (days since the Unix epoch) of `slot`.
    pub fn day_of_slot(&self, slot: u64) -> u64 {
        let r = &self.body.rules;
        (r.genesis_ms + slot * r.slot_ms) / DAY_MS
    }
    /// Rule in force at the first slot of `day`.
    pub fn rule_at_day(&self, day: u64) -> Result<&RuleEntry, ScheduleError> {
        self.rule_at_slot(self.day_first_slot(day))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn builtin() -> Body {
        let fork = |n: &str, e| BeaconFork { name: n.into(), epoch: e };
        let rule = |v, s: u64, p: &[u16], note: &str| RuleEntry { version: v, from_slot: s, activation_ms: 1_794_571_200_000 + s * 30_000, params_changed: p.to_vec(), import_hash: None, note: note.into() };
        Body {
            provenance: "Embedded in the 6529 Validator 0.27.1 binary: spec/ETH-INGEST.md 6 and 13.3 (Ethereum table), spec/RULE-SCHEDULE.md (rules 1 to 5). Static analysis only.".into(),
            ethereum: EthSchedule {
                genesis_time_unix: 1_606_824_023,
                seconds_per_slot: 12,
                slots_per_epoch: 32,
                beacon_forks: vec![fork("Phase0", 0), fork("Altair", 74240), fork("Bellatrix", 144896), fork("Capella", 194048), fork("Deneb", 269568), fork("Electra", 364032), fork("Fulu", 411392)],
                schedule_ends_at_epoch: 502_988,
                weak_subjectivity_epochs: 3532,
                scan_horizon_unix: 1_799_971_200,
                execution_schema: [(0, 12_965_000, 0), (0, 15_537_394, 1), (1, 1_681_338_455, 2), (1, 1_710_338_135, 3), (1, 1_746_612_311, 4), (1, 1_764_966_487, 5)]
                    .iter()
                    .map(|&(family, from, schema)| SchemaEntry { family, from, schema })
                    .collect(),
            },
            rules: RuleSchedule {
                genesis_ms: 1_794_571_200_000,
                slot_ms: 30_000,
                slots_per_epoch: 8,
                entries: vec![
                    rule(1, 0, &[], "genesis: the 81-parameter base set"),
                    rule(2, 10080, &[], "the join rules; code paths only"),
                    rule(3, 12960, &[0x040c, 0x0904, 0x090b, 0x090c], "proposer change and linear vesting"),
                    rule(4, 18720, &[0x0105], "the backup maker"),
                    rule(5, 27360, &[0x0711, 0x0712, 0x0a01, 0x0a04, 0x0a05, 0x0a06, 0x0a07, 0x0a08, 0x0a09], "daily TDH on the chain"),
                ],
                // Conservative, ours: 0.27.1 stops signing and reading Ethereum at the 2027-01-15 horizon (slot 180000) and has no entry after rule 5.
                schedule_ends_at_slot: Some(180_000),
            },
        }
    }
    fn sched() -> ForkSchedule {
        ForkSchedule { schedule_version: 1, body: builtin() }
    }

    /// Writes the shipped file from the table above: `MEME_WRITE_FORK_SCHEDULE=1 cargo test --release fork_schedule::tests::write_builtin`.
    #[test]
    fn write_builtin() {
        if std::env::var_os("MEME_WRITE_FORK_SCHEDULE").is_some() {
            std::fs::write(concat!(env!("CARGO_MANIFEST_DIR"), "/data/fork-schedule.json"), sched().to_json().unwrap()).unwrap();
        }
    }

    /// The shipped file stays equal to the table taken from the spec.
    #[test]
    fn embedded_file_is_the_0_27_1_table() {
        let e = ForkSchedule::embedded();
        assert_eq!(e.body, builtin());
        assert_eq!(e.schedule_version, 1);
        assert_eq!(e.to_json().unwrap(), EMBEDDED_JSON);
    }

    #[test]
    fn horizon_matches_the_spec_dates() {
        let s = sched();
        assert_eq!(s.body.ethereum.genesis_time_unix + 502_988 * 384, 1_799_971_415); // 2027-01-15 00:03:35 UTC
        assert_eq!(s.body.ethereum.scan_horizon_unix, 20833 * 86400);
        assert_eq!(s.body.rules.genesis_ms + 180_000 * 30_000, 1_799_971_200_000);
    }

    #[test]
    fn beacon_lookups() {
        let s = sched();
        assert_eq!(s.beacon_fork_at_epoch(0).unwrap().name, "Phase0");
        assert_eq!(s.beacon_fork_at_epoch(74239).unwrap().name, "Phase0");
        assert_eq!(s.beacon_fork_at_epoch(74240).unwrap().name, "Altair");
        assert_eq!(s.beacon_fork_at_epoch(411391).unwrap().name, "Electra");
        assert_eq!(s.beacon_fork_at_epoch(411392).unwrap().name, "Fulu");
        assert_eq!(s.beacon_fork_at_epoch(502_987).unwrap().name, "Fulu");
        assert_eq!(s.beacon_fork_at_slot(411_392 * 32).unwrap().name, "Fulu");
        assert_eq!(s.beacon_fork_at_slot(411_392 * 32 - 1).unwrap().name, "Electra");
        assert_eq!(s.beacon_fork_at_day(20832).unwrap().name, "Fulu");
        assert_eq!(s.beacon_fork_at_time(1_606_824_022), Err(ScheduleError::BeforeStart { what: "time", asked: 1_606_824_022 }));
    }

    #[test]
    fn past_the_end_is_loud() {
        let s = sched();
        let err = s.beacon_fork_at_epoch(502_988).unwrap_err();
        assert_eq!(err, ScheduleError::PastEnd { what: "epoch", asked: 502_988, ends_at: 502_988 });
        assert!(err.to_string().contains("fork schedule ends at epoch 502988"));
        assert!(s.beacon_fork_at_day(20833).is_err());
        assert!(s.beacon_fork_at_slot(502_988 * 32).is_err());
        assert!(s.check_eth_time(1_799_971_199).is_ok());
        assert!(s.check_eth_time(1_799_971_200).is_err());
        assert!(s.rule_at_slot(179_999).is_ok());
        assert!(s.rule_at_slot(180_000).is_err());
        assert!(s.rule_at_day(20833).is_err());
        assert!(s.rule_at_epoch(22_500).is_err());
    }

    #[test]
    fn rule_lookups_match_the_old_table() {
        let s = sched();
        let old = [(0u64, 1u32), (10080, 2), (12960, 3), (18720, 4), (27360, 5)];
        let old_rule = |slot: u64| old.iter().rev().find(|(a, _)| slot >= *a).unwrap().1;
        for slot in (0..60_000).chain([10079, 10080, 12959, 12960, 18719, 18720, 27359, 27360, 179_999]) {
            assert_eq!(s.rule_at_slot(slot).unwrap().version, old_rule(slot), "slot {slot}");
        }
        assert_eq!(s.rule_at_epoch(1260).unwrap().version, 2);
        assert_eq!(s.rule_at_epoch(1259).unwrap().version, 1);
        // day_first_slot / day_of_slot against the closed form used by the replay code
        for d in 20775..20833u64 {
            assert_eq!(s.day_first_slot(d), 12960 + 2880 * (d - 20775), "day {d}");
            assert_eq!(s.day_of_slot(s.day_first_slot(d)), d);
        }
        assert_eq!(s.rule_at_day(20775).unwrap().version, 3);
        assert_eq!(s.rule_at_day(20780).unwrap().version, 5);
        assert_eq!(s.day_first_slot(1), 0);
    }

    #[test]
    fn execution_schema_lookup() {
        let s = sched();
        assert_eq!(s.execution_schema_at(0, 12_964_999), None);
        assert_eq!(s.execution_schema_at(0, 12_965_000), Some(0));
        assert_eq!(s.execution_schema_at(0, 20_000_000), Some(1));
        assert_eq!(s.execution_schema_at(1, 1_764_966_487), Some(5));
        assert_eq!(s.execution_schema_at(1, 1_700_000_000), Some(2));
    }

    fn reject(f: impl Fn(&mut Body), what: &str) {
        let mut b = builtin();
        f(&mut b);
        let e = ForkSchedule { schedule_version: 1, body: b }.validate().unwrap_err().to_string();
        assert!(e.contains(what), "{e} should mention {what}");
    }

    #[test]
    fn validation_rejects_non_monotonic_or_uncovered() {
        reject(|b| b.ethereum.beacon_forks[3].epoch = 74240, "strictly increasing");
        reject(|b| b.ethereum.beacon_forks.swap(1, 2), "strictly increasing");
        reject(|b| b.ethereum.beacon_forks[0].epoch = 1, "epoch 0");
        reject(|b| b.ethereum.schedule_ends_at_epoch = 411_392, "must be after the last fork");
        reject(|b| b.ethereum.execution_schema[1].from = 100, "family 0 not strictly increasing");
        reject(|b| b.rules.entries[2].from_slot = 10080, "increasing slots");
        reject(|b| b.rules.entries[3].version = 9, "consecutive versions");
        reject(|b| b.rules.entries[1].activation_ms += 1, "activation_ms");
        reject(|b| b.rules.entries[0].from_slot = 5, "version 1 from slot 0");
        reject(|b| b.rules.schedule_ends_at_slot = Some(27_360), "must be after the last entry");
        reject(|b| b.rules.entries[4].import_hash = Some("zz".into()), "import_hash");
    }

    #[test]
    fn checksum_and_format_are_enforced() {
        let json = sched().to_json().unwrap();
        assert!(ForkSchedule::from_json(&json).is_ok());
        let tampered = json.replace("\"epoch\": 411392", "\"epoch\": 411393");
        assert_ne!(tampered, json);
        assert!(ForkSchedule::from_json(&tampered).unwrap_err().to_string().contains("checksum mismatch"));
        let bad_fmt = json.replace("\"format\": 1", "\"format\": 2");
        assert!(ForkSchedule::from_json(&bad_fmt).unwrap_err().to_string().contains("format 2"));
        assert!(ForkSchedule::from_json("{}").is_err());
        let extra = json.replace("\"schedule_version\": 1", "\"schedule_version\": 1,\n  \"extra\": 1");
        assert!(ForkSchedule::from_json(&extra).is_err());
    }

    #[test]
    fn seal_fixes_the_checksum_of_an_edit() {
        let json = sched().to_json().unwrap();
        let edited = json.replace("\"schedule_version\": 1", "\"schedule_version\": 2");
        assert!(ForkSchedule::from_json(&edited).is_ok(), "version is outside the checksummed body");
        let edited = edited.replace("\"slot_ms\": 30000", "\"slot_ms\": 30000").replace("\"note\": \"the backup maker\"", "\"note\": \"x\"");
        assert!(ForkSchedule::from_json(&edited).is_err());
        let sealed = ForkSchedule::seal(&edited);
        assert!(sealed.is_err(), "a changed shipped entry is refused even when sealed");
        let mut ext = json.replace("\"schedule_ends_at_slot\": 180000", "\"schedule_ends_at_slot\": 190000");
        ext = ext.replace("\"schedule_version\": 1", "\"schedule_version\": 2");
        assert!(ForkSchedule::from_json(&ext).is_err());
        let sealed = ForkSchedule::seal(&ext).unwrap();
        assert_eq!(ForkSchedule::from_json(&sealed).unwrap().rule_at_slot(185_000).unwrap().version, 5);
    }

    #[test]
    fn an_override_may_only_extend() {
        let base = sched();
        // extending: a rule 6 entry with an import hash, a new beacon fork, later ends
        let mut ext = base.clone();
        ext.schedule_version = 2;
        ext.body.rules.entries.push(RuleEntry { version: 6, from_slot: 200_000, activation_ms: ext.body.rules.genesis_ms + 200_000 * 30_000, params_changed: vec![0x061b], import_hash: Some("ab".repeat(32)), note: "test".into() });
        ext.body.rules.schedule_ends_at_slot = Some(300_000);
        ext.body.ethereum.beacon_forks.push(BeaconFork { name: "Next".into(), epoch: 520_000 });
        ext.body.ethereum.schedule_ends_at_epoch = 600_000;
        ext.body.ethereum.scan_horizon_unix = 1_900_000_000;
        ext.validate().unwrap();
        ext.check_extends(&base).unwrap();
        let back = ForkSchedule::from_json(&ext.to_json().unwrap()).unwrap();
        assert_eq!(back.rule_at_slot(250_000).unwrap().version, 6);
        assert!(back.rule_at_slot(300_000).is_err());
        assert_eq!(back.beacon_fork_at_epoch(550_000).unwrap().name, "Next");
        assert_eq!(back.rule_at_slot(179_999).unwrap().version, 5);

        let mut lower = ext.clone();
        lower.schedule_version = 0;
        assert!(lower.check_extends(&base).unwrap_err().to_string().contains("older"));
        let mut rewrite = ext.clone();
        rewrite.body.rules.entries[2].from_slot = 12_961;
        rewrite.body.rules.entries[2].activation_ms += 30_000;
        assert!(rewrite.check_extends(&base).unwrap_err().to_string().contains("prefix"));
        let mut fork_edit = ext.clone();
        fork_edit.body.ethereum.beacon_forks[6].epoch = 411_393;
        assert!(fork_edit.check_extends(&base).is_err());
        let mut earlier = ext.clone();
        earlier.body.ethereum.schedule_ends_at_epoch = 502_000;
        assert!(earlier.check_extends(&base).unwrap_err().to_string().contains("never earlier"));
        let mut earlier_rules = base.clone();
        earlier_rules.body.rules.schedule_ends_at_slot = Some(100_000);
        assert!(earlier_rules.validate().is_ok() && earlier_rules.check_extends(&base).is_err());
    }

    #[test]
    fn load_reads_an_explicit_path_and_refuses_bad_files() {
        let dir = std::env::temp_dir().join(format!("fork-schedule-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let good = dir.join("good.json");
        let mut ext = sched();
        ext.schedule_version = 2;
        ext.body.rules.schedule_ends_at_slot = Some(200_000);
        std::fs::write(&good, ext.to_json().unwrap()).unwrap();
        let l = ForkSchedule::load(Some(&good)).unwrap();
        assert_eq!(l.schedule_version, 2);
        assert!(l.rule_at_slot(190_000).is_ok());
        let bad = dir.join("bad.json");
        std::fs::write(&bad, "{\"format\":1}").unwrap();
        assert!(ForkSchedule::load(Some(&bad)).is_err());
        assert!(ForkSchedule::load(Some(&dir.join("missing.json"))).is_err());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn observed_rule_6_extends_the_file_rules_in_order_only() {
        let file = [0u64, 10080, 12960, 18720, 27360];
        assert_eq!(activation_slots_with_observed(&file), vec![0, 10080, 12960, 18720, 27360, 47520, 50400, 53280, 56160, 59040, 61920, 67680, 70560, 73440, 76320, 79200, 93600, 99360, 110880, 133920]);
        // idempotent on a list that already has rule 6, and never invents a rule after a gap
        assert_eq!(activation_slots_with_observed(&[0, 10080, 12960, 18720, 27360, 47520, 50400]).len(), 20);
        assert_eq!(activation_slots_with_observed(&[0, 10080]).len(), 2);
        let n = |slot: u64| activation_slots_with_observed(&file).iter().filter(|a| **a <= slot).count();
        assert_eq!((n(47519), n(47520), n(47521), n(50399), n(50400), n(53279), n(53280), n(56159), n(56160)), (5, 6, 6, 6, 7, 7, 8, 8, 9));
        assert_eq!((n(59039), n(59040)), (9, 10));
        assert_eq!((50_400 - 1440) % 2880, 0, "rule 7 starts on a UTC day boundary (first slot of day 20788)");
        assert_eq!((47_520 - 1440) % 2880, 0, "rule 6 starts on a UTC day boundary (genesis is at 12:00 UTC, 2880 slots a day), like rule 5 at 27360");
        assert!(MODELLED_RULE < 6);
        // rule 8: slot 53280 = first slot of day 20789, equal to the `a` of the real entry of the 0.30.0 binary
        assert_eq!((n(53279), n(53280)), (7, 8));
        assert_eq!((53_280 - 1440) % 2880, 0);
        assert_eq!(crate::execute::rule8_schedule_entry().a, 53_280);
        assert_eq!(OBSERVED_RULES[2], (8, crate::execute::rule8_schedule_entry().a));
        // rule 9: slot 56160 = first slot of day 20790, equal to the `a` of the real entry of the 0.31.0 binary
        assert_eq!((n(56159), n(56160)), (8, 9));
        assert_eq!((56_160 - 1440) % 2880, 0);
        assert_eq!(OBSERVED_RULES[3], (9, crate::execute::rule9_schedule_entry().a));
        // rule 10: slot 59040 = first slot of day 20791, equal to the `a` of the real entry of the 0.31.1 binary
        assert_eq!(OBSERVED_RULES[4], (10, crate::fork_table::entry(10).unwrap().a));
        assert_eq!(OBSERVED_RULES[5], (11, 61_920));
        assert_eq!(OBSERVED_RULES.last(), Some(&(20, 133_920)));
        assert_eq!((59_040 - 1440) % 2880, 0);
    }
}
