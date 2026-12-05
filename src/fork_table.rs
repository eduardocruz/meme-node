//! The single versioned table of the chain's rule set (rules 1 to 10): activation slot, first header height, day, source and, where known, the schedule entry bytes.
//! Every hard-coded rule switch of this repo (`execute`, `fork_schedule::OBSERVED_RULES`, `day_roll`, `state_predict`, `predict_import`) reads it from here.
//! Rules 1 to 5 are in the 0.27.1 schedule file (`testdata/state-full/schedule-v1-v5.bin`, spec RULE-SCHEDULE.md); their slots here are checked against that file by a test.
//! Day of a slot: `day = 20770 + (slot + 1440) / 2880` (genesis is at 12:00 UTC, 2880 slots a day), so every activation below is the first slot of a UTC day.
//! Docs: docs/EXECUTOR.md, "Update 10".
use crate::state::{parse_schedule, SchedEntry, GENESIS_MS, SLOT_MS};

/// Bump on every change of a row (slot, height, entry bytes, source).
pub const TABLE_VERSION: u32 = 2;

pub const GENESIS_DAY: u64 = 20_770;
pub const DAY_SLOTS: u64 = 2_880;
pub const DAY_SLOT_OFFSET: u64 = 1_440;
/// Day of a slot.
pub const fn day_of_slot(slot: u64) -> u64 { GENESIS_DAY + (slot + DAY_SLOT_OFFSET) / DAY_SLOTS }
/// First slot of a day (>= GENESIS_DAY + 1; day 20770 starts before slot 0).
pub const fn first_slot_of_day(day: u64) -> u64 { (day - GENESIS_DAY) * DAY_SLOTS - DAY_SLOT_OFFSET }

pub const SLOT_R1: u64 = 0;
pub const SLOT_R2: u64 = 10_080;
pub const SLOT_R3: u64 = 12_960;
pub const SLOT_R4: u64 = 18_720;
pub const SLOT_R5: u64 = 27_360;
pub const SLOT_R6: u64 = 47_520;
pub const SLOT_R7: u64 = 50_400;
pub const SLOT_R8: u64 = 53_280;
pub const SLOT_R9: u64 = 56_160;
pub const SLOT_R10: u64 = 59_040;

/// First block whose header says the rule (height), from the archived headers (`headers-all.txt`, `headers-39200-52379.txt`); the rule-6 identity import starts at the rule-6 height.
pub const HEIGHT_R6: u64 = 43_511;
pub const HEIGHT_R7: u64 = 46_328;
pub const HEIGHT_R8: u64 = 49_159;
pub const HEIGHT_R9: u64 = 52_030;
/// Rule 10: the first header is block 54,903 (slot 59,040; `headers-52380-55539.txt` of the spec's data/chain-exports branch).
pub const HEIGHT_R10: u64 = 54_903;

/// Rule 11 (the next rule after 0.31.1): the Mac saw header rule 11 in run 41 (Watcher: "rule 11 is newer than this build knows (up to 10)"), but the archived headers end at block 55,539
/// (slot 59,676, rule 10) and no rule-11 header, release file or binary is in this repo, so there is NO row for it in `ROWS`: a guessed slot would turn every block around it into a hard
/// `rule` failure in the verifier. [INF] The pattern of rules 6 to 10 (each on a UTC day boundary, one a day: 20787..20791) puts rule 11 on day 20792 = slot 61,920 (2026-12-05 00:00 UTC);
/// this constant is only a hint for tools (the first height is not derivable from the headers held). Add the row, the entry hex and `HEIGHT_R11` when a header file past 55,539 or the release file is archived.
pub const PENDING_RULE: u32 = 11;
pub const SLOT_R11_INF: u64 = 61_920;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Evidence {
    /// The entry is in the 0.27.1 schedule file.
    File,
    /// Rebuilt from the binary's parameter table and checked only through the state roots it reproduces; the real entry bytes are in a release file we do not hold.
    Reconstructed,
    /// Read from the RuleSchedule / DEFINITIONS table embedded in the named release binary.
    Binary,
}

#[derive(Clone, Copy, Debug)]
pub struct Row {
    pub version: u32,
    /// Activation slot (the entry's `a`); the rule is in force from this slot.
    pub slot: u64,
    /// Height of the first block whose header carries the rule; None = not read.
    pub first_height: Option<u64>,
    pub evidence: Evidence,
    pub source: &'static str,
    pub note: &'static str,
}
impl Row {
    pub const fn day(&self) -> u64 { day_of_slot(self.slot) }
}

pub const ROWS: [Row; 10] = [
    Row { version: 1, slot: SLOT_R1, first_height: Some(0), evidence: Evidence::File, source: "0.27.1 schedule file (spec RULE-SCHEDULE.md)", note: "genesis" },
    Row { version: 2, slot: SLOT_R2, first_height: Some(7_230), evidence: Evidence::File, source: "0.27.1 schedule file (spec RULE-SCHEDULE.md)", note: "" },
    Row { version: 3, slot: SLOT_R3, first_height: Some(9_542), evidence: Evidence::File, source: "0.27.1 schedule file (spec RULE-SCHEDULE.md)", note: "slots 12960..12961 hold no block" },
    Row { version: 4, slot: SLOT_R4, first_height: Some(15_131), evidence: Evidence::File, source: "0.27.1 schedule file (spec RULE-SCHEDULE.md)", note: "" },
    Row { version: 5, slot: SLOT_R5, first_height: Some(23_661), evidence: Evidence::File, source: "0.27.1 schedule file (spec RULE-SCHEDULE.md)", note: "slot 27360 holds no block" },
    Row { version: 6, slot: SLOT_R6, first_height: Some(HEIGHT_R6), evidence: Evidence::Reconstructed, source: "0.28.0 (release file not archived); params of the binary table rule_v6_params, spec rule-params.md", note: "identity import window 43511..=43647; the entry reproduces the header state_root of 43511..43543 [INF]" },
    Row { version: 7, slot: SLOT_R7, first_height: Some(HEIGHT_R7), evidence: Evidence::Binary, source: "0.29.0 binary, DEFINITIONS table (ten params, word zero)", note: "day-20788 roll; waves" },
    Row { version: 8, slot: SLOT_R8, first_height: Some(HEIGHT_R8), evidence: Evidence::Binary, source: "0.30.0 binary release file (spec RULE8-SCHEDULE-0.30.0.md)", note: "day 20789: the handle rule (0x065d handleMinTdh 1000, 0x065e handleClaimWaitMs 30 days, 0x065f handleSeasonDays 30; names INF); the ten rule-7 params are not inherited" },
    Row { version: 9, slot: SLOT_R9, first_height: Some(HEIGHT_R9), evidence: Evidence::Binary, source: "0.31.0 binary release file (spec RULE9-SCHEDULE-0.31.0.md)", note: "day 20790; five params (recoveryDelayMs, maxSharedMembers 16, policyDelayMs, policyFeePerDay, everydayReserve); entries 1..8 unchanged" },
    Row { version: 10, slot: SLOT_R10, first_height: Some(HEIGHT_R10), evidence: Evidence::Binary, source: "0.31.1 binary RuleSchedule file (spec RULE10-SCHEDULE-0.31.1.md, branch notes/rule10-schedule-0.31.1)", note: "day 20791, a 59040, b 1796342400000; 13 params: importRecordsPerBlock 6400 (was 7600), maxVotesPerVoter 248 (was 256) and eleven new (proposals, merged aliases, rep reads, grants); entries 1..9 byte-identical to 0.31.0; ops 0x113 / 0x114 identity merge" },
];

/// `(version, first slot)` of the rules that are NOT in the 0.27.1 file (the old `fork_schedule::OBSERVED_RULES`, now rules 6 to 10).
pub const OBSERVED: [(u32, u64); 5] = [(6, SLOT_R6), (7, SLOT_R7), (8, SLOT_R8), (9, SLOT_R9), (10, SLOT_R10)];

pub fn row(version: u32) -> Option<&'static Row> { ROWS.iter().find(|r| r.version == version) }
pub fn slot_of(version: u32) -> Option<u64> { row(version).map(|r| r.slot) }
/// The rule in force at a slot: the number of rows with `slot >= activation`.
pub fn rule_at_slot(slot: u64) -> u32 { ROWS.iter().filter(|r| r.slot <= slot).count() as u32 }

pub const RULE8_ENTRY_HEX: &str = "0000000800000003065d0000000800000000000003e8065e00000008000000009a7ec800065f00000002001e000000000000d020000001a2340d0c000000000000000000000000000000000000000000000000000000000000000000";
pub const RULE10_ENTRY_HEX: &str = "0000000a0000000d061600000008000000009a7ec80006170000000114061a0000000108061d0000000400001900064000000002010006680000000200f806800000000200140681000000040000100006820000000108068300000002004006840000000110068500000008000000000000000106860000000800000000006ddd00000000000000e6a0000001a23e59c4000000000000000000000000000000000000000000000000000000000000000000";
pub const RULE9_ENTRY_HEX: &str = "0000000900000005061100000008000000009a7ec80006140000000110061500000008000000000a4cb80006500000001000000000000000008ac7230489e8000006900000001000000000000000000de0b6b3a7640000000000000000db60000001a2393368000000000000000000000000000000000000000000000000000000000000000000";

fn from_hex(h: &str) -> SchedEntry {
    let mut file = vec![0x41, 0x11, 0, 1, 0, 0, 0, 1];
    file.extend(hex::decode(h).unwrap());
    parse_schedule(&file).unwrap().remove(0)
}

fn rule7_entry() -> SchedEntry {
    let be = |v: u64, n: usize| v.to_be_bytes()[8 - n..].to_vec();
    SchedEntry {
        version: 7,
        params: vec![
            (0x061d, be(7600, 4)),
            (0x0660, hex::decode("b25f07ff61a19b407da6fa7a02587d06dd15438a6dd867ce58d4435e198cd1c9").unwrap()),
            (0x0661, be(64, 2)),
            (0x0662, be(255, 1)),
            (0x0663, be(3_600_000, 8)),
            (0x0664, be(0x5bc826a6000, 8)),
            (0x0665, be(2_592_000_000, 8)),
            (0x0666, be(16, 2)),
            (0x0667, be(1024, 2)),
            (0x0668, be(256, 2)),
        ],
        a: SLOT_R7,
        b: GENESIS_MS + SLOT_R7 * SLOT_MS,
        word: [0; 32],
    }
}

/// The schedule entry of rules 6 to 10 (rules 1 to 5 come from the file: None).
pub fn entry(version: u32) -> Option<SchedEntry> {
    match version {
        6 => Some(crate::predict_import::rule6_schedule_entry()),
        7 => Some(rule7_entry()),
        8 => Some(from_hex(RULE8_ENTRY_HEX)),
        9 => Some(from_hex(RULE9_ENTRY_HEX)),
        10 => Some(from_hex(RULE10_ENTRY_HEX)),
        _ => None,
    }
}

/// Wire bytes of an entry (version u32, param count u32, per param id u16 + length u32 + bytes, a u64, b u64, word 32): the inverse of `parse_schedule` for one entry.
pub fn entry_bytes(e: &SchedEntry) -> Vec<u8> {
    let mut o = e.version.to_be_bytes().to_vec();
    o.extend((e.params.len() as u32).to_be_bytes());
    for (id, v) in &e.params {
        o.extend(id.to_be_bytes());
        o.extend((v.len() as u32).to_be_bytes());
        o.extend(v);
    }
    o.extend(e.a.to_be_bytes());
    o.extend(e.b.to_be_bytes());
    o.extend(e.word);
    o
}
pub fn entry_hex(version: u32) -> Option<String> { entry(version).map(|e| hex::encode(entry_bytes(&e))) }

/// The 0.27.1 file entries followed by the table entries of the rules after the file's last one, up to `up_to` (inclusive).
pub fn known_schedule(file: &[SchedEntry], up_to: u32) -> Vec<SchedEntry> {
    let mut v = file.to_vec();
    for r in ROWS.iter().filter(|r| r.version <= up_to) {
        if !v.iter().any(|e| e.version == r.version) {
            if let Some(e) = entry(r.version) { v.push(e); }
        }
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_table_is_in_order_on_day_boundaries_and_matches_the_day_formula() {
        assert_eq!(ROWS.len(), 10);
        assert_eq!(PENDING_RULE as usize, ROWS.len() + 1);
        assert_eq!(first_slot_of_day(day_of_slot(SLOT_R11_INF)), SLOT_R11_INF, "the inferred rule-11 slot is a UTC day start");
        assert_eq!(day_of_slot(SLOT_R11_INF), 20_792);
        for (i, r) in ROWS.iter().enumerate() {
            assert_eq!(r.version as usize, i + 1);
            assert_eq!(r.day(), 20_770 + (r.slot + 1_440) / 2_880);
            // rule 1 is the genesis slot 0 (12:00 UTC); every later rule starts on a UTC day boundary
            if i > 0 {
                assert_eq!((r.slot + DAY_SLOT_OFFSET) % DAY_SLOTS, 0, "rule {} starts on a UTC day boundary", r.version);
                assert_eq!(first_slot_of_day(r.day()), r.slot);
            }
            if i > 0 { assert!(ROWS[i - 1].slot < r.slot && ROWS[i - 1].first_height < r.first_height); }
        }
        assert_eq!(ROWS.iter().skip(5).map(|r| r.day()).collect::<Vec<_>>(), vec![20_787, 20_788, 20_789, 20_790, 20_791]);
        assert_eq!(OBSERVED.to_vec(), ROWS.iter().filter(|r| r.version >= 6).map(|r| (r.version, r.slot)).collect::<Vec<_>>());
    }

    #[test]
    fn the_entries_of_rules_6_to_10_carry_the_table_slots_and_round_trip_their_bytes() {
        for v in 6..=10 {
            let e = entry(v).unwrap();
            assert_eq!((e.version, e.a, e.b), (v, slot_of(v).unwrap(), GENESIS_MS + slot_of(v).unwrap() * SLOT_MS), "rule {v}");
            let mut file = vec![0x41, 0x11, 0, 1, 0, 0, 0, 1];
            file.extend(entry_bytes(&e));
            assert_eq!(entry_bytes(&parse_schedule(&file).unwrap()[0]), entry_bytes(&e), "rule {v}");
        }
        assert_eq!(entry_hex(8).unwrap(), RULE8_ENTRY_HEX);
        assert_eq!(entry_hex(9).unwrap(), RULE9_ENTRY_HEX);
        assert_eq!(entry_hex(10).unwrap(), RULE10_ENTRY_HEX);
        // the 0.31.1 file: 8 header bytes + nine 0.31.0 entries (2,077 B) + this entry = 2,263 bytes
        assert_eq!(RULE10_ENTRY_HEX.len() / 2, 178);
        let e = entry(10).unwrap();
        assert_eq!((e.a, e.b, e.params.len()), (59_040, 1_796_342_400_000, 13));
        let p = |id: u16| e.params.iter().find(|x| x.0 == id).map(|x| x.1.clone()).unwrap();
        assert_eq!((p(0x061d), p(0x0668), p(0x0686)), (6400u32.to_be_bytes().to_vec(), 248u16.to_be_bytes().to_vec(), 7_200_000u64.to_be_bytes().to_vec()));
        assert!(entry(5).is_none());
    }

    #[test]
    fn rules_1_to_5_match_the_0_27_1_schedule_file() {
        let f = parse_schedule(&std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/state-full/schedule-v1-v5.bin")).unwrap()).unwrap();
        assert_eq!(f.iter().map(|e| (e.version, e.a)).collect::<Vec<_>>(), ROWS.iter().take(5).map(|r| (r.version, r.slot)).collect::<Vec<_>>());
        let k = known_schedule(&f, 10);
        assert_eq!(k.iter().map(|e| e.version).collect::<Vec<_>>(), (1..=10).collect::<Vec<_>>());
        assert_eq!(known_schedule(&f, 6).len(), 6);
        assert_eq!(known_schedule(&k, 10).len(), 10, "idempotent");
        assert_eq!(known_schedule(&f, 9).len(), 9);
    }

    /// `testdata/rule_switches.tsv`: `height slot rule` of the headers around every rule switch (public chain headers from the spec archive, `headers-all.txt` / `headers-39200-52379.txt`).
    #[test]
    fn every_rule_switch_in_the_archived_headers_falls_on_the_right_side_of_the_table() {
        let txt = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/rule_switches.tsv")).unwrap();
        check_headers(txt.lines().filter(|l| !l.starts_with('#')).filter_map(|l| {
            let p: Vec<u64> = l.split_whitespace().filter_map(|x| x.parse().ok()).collect();
            (p.len() == 3).then(|| (p[0], p[1], p[2] as u32))
        }));
    }

    /// Rule 10 (0.31.1): block 54,903 (slot 59,040) is the first rule-10 header; 54,902 (slot 59,039) is still rule 9; the table switches at the first slot of day 20791.
    #[test]
    fn the_rule_10_switch_is_at_block_54903() {
        assert_eq!((rule_at_slot(59_039), rule_at_slot(59_040), rule_at_slot(59_676)), (9, 10, 10));
        assert_eq!(first_slot_of_day(20_791), SLOT_R10);
        assert_eq!(row(10).unwrap().first_height, Some(54_903));
        assert_eq!(GENESIS_MS + SLOT_R10 * SLOT_MS, 1_796_342_400_000);
        check_headers([(54_901, 59_038, 9), (54_902, 59_039, 9), (54_903, 59_040, 10), (54_904, 59_041, 10)].into_iter());
    }

    fn check_headers(hs: impl Iterator<Item = (u64, u64, u32)>) -> usize {
        let mut n = 0;
        let mut first: std::collections::BTreeMap<u32, u64> = Default::default();
        for (h, slot, rule) in hs {
            assert_eq!(rule_at_slot(slot), rule, "block {h} slot {slot}: header rule {rule} vs the table");
            let e = first.entry(rule).or_insert(h);
            *e = (*e).min(h);
            n += 1;
        }
        for (rule, h) in &first {
            // the first header of a rule is at or after its first height (the fixture holds only the blocks around the switches)
            let want = row(*rule).and_then(|r| r.first_height).unwrap();
            assert!(*h >= want, "rule {rule}: header {h} before the table's first height {want}");
        }
        n
    }

    /// With the full spec archive (env `SPEC_DATA` = spec/data, or ../spec-main/spec/data next to the repo): every header of `headers-39200-*.txt` and `headers-all.txt`.
    #[test]
    fn the_full_header_archive_agrees_with_the_table_when_present() {
        let dir = std::env::var("SPEC_DATA").map(std::path::PathBuf::from).unwrap_or_else(|_| std::path::PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/../spec-main/spec/data")));
        let Ok(rd) = std::fs::read_dir(&dir) else { eprintln!("no spec data at {}: skipped", dir.display()); return };
        let mut files: Vec<_> = rd.filter_map(|e| e.ok()).map(|e| e.path()).filter(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n == "headers-all.txt" || ((n.starts_with("headers-39200-") || n.starts_with("headers-52380-")) && n.ends_with(".txt")))).collect();
        files.sort();
        let mut total = 0;
        let mut first_h: std::collections::BTreeMap<u32, u64> = Default::default();
        for f in &files {
            let t = std::fs::read_to_string(f).unwrap();
            let hs: Vec<(u64, u64, u32)> = t.lines().filter(|l| !l.starts_with('#')).filter_map(|l| {
                let mut p = l.split_whitespace();
                Some((p.next()?.parse().ok()?, p.next()?.parse().ok()?, p.next()?.parse().ok()?))
            }).collect();
            for &(h, _, r) in &hs { let e = first_h.entry(r).or_insert(h); *e = (*e).min(h); }
            total += check_headers(hs.into_iter());
        }
        for (rule, h) in &first_h { assert_eq!(Some(*h), row(*rule).and_then(|r| r.first_height), "first header of rule {rule}"); }
        eprintln!("{total} archived headers agree with the table ({} files)", files.len());
    }
}
