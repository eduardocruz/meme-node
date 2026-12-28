//! The single versioned table of the chain's rule set (rules 1 to 19): activation slot, first header height, day, source and, where known, the schedule entry bytes.
//! Every hard-coded rule switch of this repo (`execute`, `fork_schedule::OBSERVED_RULES`, `day_roll`, `state_predict`, `predict_import`) reads it from here.
//! Rules 1 to 5 are in the 0.27.1 schedule file (`testdata/state-full/schedule-v1-v5.bin`, spec RULE-SCHEDULE.md); their slots here are checked against that file by a test.
//! Day of a slot: `day = 20770 + (slot + 1440) / 2880` (genesis is at 12:00 UTC, 2880 slots a day), so every activation below is the first slot of a UTC day.
//! Docs: docs/EXECUTOR.md, "Update 10".
use crate::state::{parse_schedule, SchedEntry, GENESIS_MS, SLOT_MS};

/// Bump on every change of a row (slot, height, entry bytes, source).
pub const TABLE_VERSION: u32 = 6;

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
/// Rule 11: first header is block 57,776 at slot 61,920 (day 20792, 2026-12-05 00:00 UTC; `headers-55540-57892.txt`, Mac run42; all 117 headers 57,776..57,892 are rule 11).
pub const SLOT_R11: u64 = 61_920;
/// Rules 12 to 19 (the public validator 0.31.18, `schedule.bin` with 19 entries; entries 1..14 equal the 0.31.6 file, spec TX-CATALOG 13.1): slot = (activation ms - genesis ms) / 30,000.
/// A rule switches at its slot even when that slot holds no block. Rule 12 starts 2026-12-07, 13 on 12-08, 14 on 12-09, 15 on 12-10, 16 on 12-11, 17 on 12-16, 18 on 12-18, 19 on 12-22.
pub const SLOT_R12: u64 = 67_680;
pub const SLOT_R13: u64 = 70_560;
pub const SLOT_R14: u64 = 73_440;
pub const SLOT_R15: u64 = 76_320;
pub const SLOT_R16: u64 = 79_200;
pub const SLOT_R17: u64 = 93_600;
pub const SLOT_R18: u64 = 99_360;
pub const SLOT_R19: u64 = 110_880;
/// Rule 20: 2026-12-30 00:00 UTC (public validator pull request 34, commit 83ea6f4, `crates/chain-node/release/schedule.bin`, 20 entries; entries 1..19 are byte-identical to the rule-19 file).
pub const SLOT_R20: u64 = 133_920;
/// The 20-entry schedule of the public validator 0.31.21 (7,711 bytes), as released (Apache-2.0, Copyright 6529 Collections).
pub const SCHEDULE_V20: &[u8] = include_bytes!("../testdata/state-full/schedule-v1-v20.bin");
/// The 19-entry schedule of the public validator (7,462 bytes), rebuilt from the spec's `schedule-v1-v14.bin` and `data/rule-schedule-15-19.json`; its sha256 is the one the source states (a test).
pub const SCHEDULE_V19: &[u8] = include_bytes!("../testdata/state-full/schedule-v1-v19.bin");
pub const SCHEDULE_V19_SHA256: &str = "fffa65545fd4f3a94d1870739c4e0df32b800f4b60ec2e8dedcc39ffed14a769";

/// First block whose header says the rule (height), from the archived headers (`headers-all.txt`, `headers-39200-52379.txt`); the rule-6 identity import starts at the rule-6 height.
pub const HEIGHT_R6: u64 = 43_511;
pub const HEIGHT_R7: u64 = 46_328;
pub const HEIGHT_R8: u64 = 49_159;
pub const HEIGHT_R9: u64 = 52_030;
/// Rule 10: the first header is block 54,903 (slot 59,040; `headers-52380-55539.txt` of the spec's data/chain-exports branch).
pub const HEIGHT_R10: u64 = 54_903;
pub const HEIGHT_R11: u64 = 57_776;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Evidence {
    /// The entry is in the 0.27.1 schedule file.
    File,
    /// Rebuilt from the binary's parameter table and checked only through the state roots it reproduces; the real entry bytes are in a release file we do not hold.
    Reconstructed,
    /// Read from the RuleSchedule / DEFINITIONS table embedded in the named release binary.
    Binary,
    /// Only the headers show it (activation slot, first height, rule word): the schedule entry bytes and params are in no file or binary we hold, so `entry` is None and the executor cannot model the rule.
    HeaderOnly,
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

pub const ROWS: [Row; 20] = [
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
    Row { version: 11, slot: SLOT_R11, first_height: Some(HEIGHT_R11), evidence: Evidence::Binary, source: "0.31.2 binary RuleSchedule file (eleven entries; docs/EXECUTOR.md 14zp); first rule-11 header 57,776, slot 61,920, state_root 1896c75e35f7ff9853e72b6693c2279424d6e18c412abb5261b2d2ce9a3134e6 (headers-55540-57892.txt, Mac run42)", note: "day 20792, a 61920, b 1796428800000; 12 params: pendingExpiryMs 30 d, maxPendingPerSender / Recipient 64, minPendingAmount 1e18, seniorDays 2 (held transfers), memberChangeDelayMs 7 d (0x061e), maxSponsorMs 365 d, sponsorFailStrikes 3, maxEscrowMs 350 d, escrowSettleMarginMs 7 d, escrowEndRetries 7, heldFromRuleVersion 11; ops: escrow 0x0b01..0x0b05, fee sponsor 0x0a01 / 0x0a02 (modes 1 and 2), held transfers (0x0903 claim); entries 1..10 unchanged; the rule-11 op handlers and per-op work are not modelled (no tx in blocks 57,776..57,973)" },
    Row { version: 12, slot: SLOT_R12, first_height: None, evidence: Evidence::Binary, source: "public validator 0.31.18 schedule.bin (spec TX-CATALOG 13.1, data/rule-schedule-15-19.json)", note: "day 20794 (2026-12-07); entry 12 of the 0.31.6 file (16 params); first header height not read" },
    Row { version: 13, slot: SLOT_R13, first_height: None, evidence: Evidence::Binary, source: "public validator 0.31.18 schedule.bin (spec TX-CATALOG 13.1, data/rule-schedule-15-19.json)", note: "day 20795 (2026-12-08); entry 13 (12 params); first header height not read" },
    Row { version: 14, slot: SLOT_R14, first_height: None, evidence: Evidence::Binary, source: "public validator 0.31.18 schedule.bin (spec TX-CATALOG 13.1, data/rule-schedule-15-19.json)", note: "day 20796 (2026-12-09); entry 14 (2 params, the NFT order ops 0x140c..0x140e); first header height not read" },
    Row { version: 15, slot: SLOT_R15, first_height: None, evidence: Evidence::Binary, source: "public validator 0.31.18 schedule.bin (spec TX-CATALOG 13.1, data/rule-schedule-15-19.json)", note: "day 2026-12-10; six params (proposalFormsFromRuleVersion 15, chMin/MaxDeposit, chMin/MaxLifetime, chGrace); 0x108 v1 is refused from here" },
    Row { version: 16, slot: SLOT_R16, first_height: None, evidence: Evidence::Binary, source: "public validator 0.31.18 schedule.bin (spec TX-CATALOG 13.1, data/rule-schedule-15-19.json)", note: "day 2026-12-11; no params: an entry that only bumps the number" },
    Row { version: 17, slot: SLOT_R17, first_height: None, evidence: Evidence::Binary, source: "public validator 0.31.18 schedule.bin (spec TX-CATALOG 13.1, data/rule-schedule-15-19.json)", note: "day 2026-12-16; four params (holdWindowFactor, holdDelayMs, holdLifeMs, walletCosignFromRuleVersion); new end-of-block queue: the hold queue changes the state root with no tx" },
    Row { version: 18, slot: SLOT_R18, first_height: None, evidence: Evidence::Binary, source: "public validator 0.31.18 schedule.bin (spec TX-CATALOG 13.1, data/rule-schedule-15-19.json)", note: "day 2026-12-18; 68 params: maxTxWork 6,150,000, ethAttestWindow 1, bridge lines; new end-of-block queues: outbox, bridge, delivery; feeMode must be 3" },
    Row { version: 19, slot: SLOT_R19, first_height: None, evidence: Evidence::Binary, source: "public validator 0.31.18 schedule.bin (spec TX-CATALOG 13.1, data/rule-schedule-15-19.json)", note: "day 2026-12-22; 52 params (allowances, standing payments, network proposals); new end-of-block queues: payments, champions, pools; 213 op pairs (data/rule19-ops-registry.json)" },
    Row { version: 20, slot: SLOT_R20, first_height: None, evidence: Evidence::Binary, source: "public validator source 83ea6f4 (pull request 34), schedule.bin with 20 entries", note: "day 2026-12-30; 15 params (ethKnownUntil 1,800,974,423, sectionCap.13, audit, lien and NFT bridge settings); roster handover record 0c29 at every roster fix; Decision v2; 78 new op codes, not all modelled" },
];

/// `(version, first slot)` of the rules that are NOT in the 0.27.1 file (the old `fork_schedule::OBSERVED_RULES`, now rules 6 to 10).
pub const OBSERVED: [(u32, u64); 15] = [(6, SLOT_R6), (7, SLOT_R7), (8, SLOT_R8), (9, SLOT_R9), (10, SLOT_R10), (11, SLOT_R11), (12, SLOT_R12), (13, SLOT_R13), (14, SLOT_R14), (15, SLOT_R15), (16, SLOT_R16), (17, SLOT_R17), (18, SLOT_R18), (19, SLOT_R19), (20, SLOT_R20)];
/// Highest rule of the table: every header rule up to here passes the `rule` check; the executor models fewer (`light::exec_check::EXEC_RULE`).
pub const MAX_RULE: u32 = 20;

pub fn row(version: u32) -> Option<&'static Row> { ROWS.iter().find(|r| r.version == version) }
pub fn slot_of(version: u32) -> Option<u64> { row(version).map(|r| r.slot) }
/// The rule in force at a slot: the number of rows with `slot >= activation`.
pub fn rule_at_slot(slot: u64) -> u32 { ROWS.iter().filter(|r| r.slot <= slot).count() as u32 }

pub const RULE8_ENTRY_HEX: &str = "0000000800000003065d0000000800000000000003e8065e00000008000000009a7ec800065f00000002001e000000000000d020000001a2340d0c000000000000000000000000000000000000000000000000000000000000000000";
pub const RULE10_ENTRY_HEX: &str = "0000000a0000000d061600000008000000009a7ec80006170000000114061a0000000108061d0000000400001900064000000002010006680000000200f806800000000200140681000000040000100006820000000108068300000002004006840000000110068500000008000000000000000106860000000800000000006ddd00000000000000e6a0000001a23e59c4000000000000000000000000000000000000000000000000000000000000000000";
/// The real rule-11 entry: `tools/rule_schedule_scan.py <0.31.2 validator> --entry-hex 11` (the RuleSchedule file of the 0.31.2 binary has eleven entries; the four embedded copies hold this entry byte for byte; 195 bytes, 12 params, a 61,920, b 1,796,428,800,000, word zero). The env override still wins.
pub const RULE11_ENTRY_HEX: Option<&str> = Some("0000000b0000000c060c00000008000000009a7ec800060d000000020040060e00000002004006120000001000000000000000000de0b6b3a764000006180000000102061e0000000800000000240c84000651000000080000000757b12c0006520000000103065300000008000000070a71c80006550000000800000000240c840006560000000107065c000000040000000b000000000000f1e0000001a2438020000000000000000000000000000000000000000000000000000000000000000000");
/// Env override for `RULE11_ENTRY_HEX` (the hex of one entry, as `entry_hex` prints it), so a read entry works without a rebuild.
pub const RULE11_ENTRY_ENV: &str = "MEME_RULE11_ENTRY_HEX";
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

/// One entry from its hex (the bytes `entry_bytes` writes), checked against the table row: the version and the activation slot must be the row's.
pub fn parse_entry_hex(version: u32, h: &str) -> anyhow::Result<SchedEntry> {
    let raw = hex::decode(h.trim())?;
    // walk the layout first (version u32, count u32, count x {id u16, len u32, bytes}, a u64, b u64, word 32): `parse_schedule` indexes without checks
    let mut o = 8usize;
    anyhow::ensure!(raw.len() >= 8 + 8 + 8 + 32, "entry too short");
    let n = u32::from_be_bytes(raw[4..8].try_into()?) as usize;
    for _ in 0..n {
        anyhow::ensure!(raw.len() >= o + 6, "truncated param header");
        let l = u32::from_be_bytes(raw[o + 2..o + 6].try_into()?) as usize;
        o = o.checked_add(6 + l).filter(|x| *x <= raw.len()).ok_or_else(|| anyhow::anyhow!("truncated param"))?;
    }
    anyhow::ensure!(raw.len() == o + 8 + 8 + 32, "entry length does not fit its params");
    let mut file = vec![0x41, 0x11, 0, 1, 0, 0, 0, 1];
    file.extend(&raw);
    let mut v = parse_schedule(&file)?;
    anyhow::ensure!(v.len() == 1, "one entry expected");
    let e = v.remove(0);
    anyhow::ensure!(entry_bytes(&e) == raw, "trailing bytes after the entry");
    anyhow::ensure!(e.version == version, "entry is version {}, not {version}", e.version);
    let slot = slot_of(version).ok_or_else(|| anyhow::anyhow!("no row for rule {version}"))?;
    anyhow::ensure!(e.a == slot, "entry activates at slot {}, the table says {slot}", e.a);
    Ok(e)
}

/// The schedule entry of rules 6 to 19 (rules 12 to 20 from the public validator's file, `SCHEDULE_V20`; rules 1 to 5 come from the file: None; rule 11 only when `RULE11_ENTRY_HEX` or the env override holds it).
pub fn entry(version: u32) -> Option<SchedEntry> {
    match version {
        6 => Some(crate::predict_import::rule6_schedule_entry()),
        7 => Some(rule7_entry()),
        8 => Some(from_hex(RULE8_ENTRY_HEX)),
        9 => Some(from_hex(RULE9_ENTRY_HEX)),
        10 => Some(from_hex(RULE10_ENTRY_HEX)),
        11 => RULE11_ENTRY_HEX.map(String::from).or_else(|| std::env::var(RULE11_ENTRY_ENV).ok()).and_then(|h| match parse_entry_hex(11, &h) {
            Ok(e) => Some(e),
            Err(err) => { eprintln!("[fork_table] {RULE11_ENTRY_ENV} / RULE11_ENTRY_HEX ignored: {err:#}"); None }
        }),
        12..=20 => parse_schedule(SCHEDULE_V20).ok().and_then(|f| f.into_iter().find(|e| e.version == version)),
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
        assert_eq!(ROWS.len(), 20);
        assert_eq!(MAX_RULE as usize, ROWS.len());
        assert_eq!(day_of_slot(SLOT_R11), 20_792);
        assert!(entry(11).is_some(), "the rule-11 entry is the 0.31.2 one (or the env override)");
        for (i, r) in ROWS.iter().enumerate() {
            assert_eq!(r.version as usize, i + 1);
            assert_eq!(r.day(), 20_770 + (r.slot + 1_440) / 2_880);
            // rule 1 is the genesis slot 0 (12:00 UTC); every later rule starts on a UTC day boundary
            if i > 0 {
                assert_eq!((r.slot + DAY_SLOT_OFFSET) % DAY_SLOTS, 0, "rule {} starts on a UTC day boundary", r.version);
                assert_eq!(first_slot_of_day(r.day()), r.slot);
            }
            if i > 0 { assert!(ROWS[i - 1].slot < r.slot); }
            if let (Some(a), Some(b)) = (ROWS[i.saturating_sub(1)].first_height, r.first_height) { assert!(i == 0 || a < b, "rule {} first height", r.version); }
        }
        assert_eq!(ROWS.iter().skip(5).map(|r| r.day()).collect::<Vec<_>>(), vec![20_787, 20_788, 20_789, 20_790, 20_791, 20_792, 20_794, 20_795, 20_796, 20_797, 20_798, 20_803, 20_805, 20_809, 20_817]);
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

    /// Rule 11 (the sponsorship day): block 57,776 (slot 61,920, day 20792) is the first rule-11 header; 57,775 (slot 61,919) is still rule 10. The entry is the 0.31.2 one (`RULE11_ENTRY_HEX`).
    #[test]
    fn the_rule_11_switch_is_at_block_57776_and_its_entry_is_the_0_31_2_one() {
        assert_eq!((rule_at_slot(61_919), rule_at_slot(61_920), rule_at_slot(62_119)), (10, 11, 11));
        assert_eq!(first_slot_of_day(20_792), SLOT_R11);
        assert_eq!(row(11).unwrap().first_height, Some(57_776));
        assert_eq!(row(11).unwrap().evidence, Evidence::Binary);
        assert_eq!(GENESIS_MS + SLOT_R11 * SLOT_MS, 1_796_428_800_000);
        assert_eq!(GENESIS_MS + SLOT_R11 * SLOT_MS - (GENESIS_MS + SLOT_R10 * SLOT_MS), 86_400_000, "one day after rule 10");
        check_headers([(57_774, 61_918, 10), (57_775, 61_919, 10), (57_776, 61_920, 11), (57_777, 61_921, 11), (57_973, 62_119, 11)].into_iter());
        assert_eq!(known_schedule(&parse_schedule(&std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/state-full/schedule-v1-v5.bin")).unwrap()).unwrap(), 11).len(), 11);
    }

    /// The real rule-11 entry read from the 0.31.2 binary (RuleSchedule file with eleven entries; entries 1..10 equal the 0.31.1 ones): 195 bytes, 12 params, a 61,920, b = the day-20792 start, word zero.
    /// Param ids 0x061e, 0x0651, 0x0652, 0x0653, 0x0655, 0x0656, 0x065c are not in the 0.31.1 id table (names are guesses, see tools/rule_schedule_scan.py).
    #[test]
    fn the_rule_11_entry_is_the_one_of_the_0_31_2_binary() {
        let h = RULE11_ENTRY_HEX.unwrap();
        assert_eq!(h.len() / 2, 195);
        let e = parse_entry_hex(11, h).unwrap();
        assert_eq!((e.version, e.a, e.b, e.word), (11, SLOT_R11, GENESIS_MS + SLOT_R11 * SLOT_MS, [0u8; 32]));
        assert_eq!(e.b, 1_796_428_800_000);
        assert_eq!(e.params.iter().map(|p| p.0).collect::<Vec<_>>(), vec![0x060c, 0x060d, 0x060e, 0x0612, 0x0618, 0x061e, 0x0651, 0x0652, 0x0653, 0x0655, 0x0656, 0x065c]);
        let p = |id: u16| e.params.iter().find(|x| x.0 == id).map(|x| x.1.clone()).unwrap();
        assert_eq!(p(0x060c), 2_592_000_000u64.to_be_bytes().to_vec(), "pendingExpiryMs: 30 days");
        assert_eq!((p(0x060d), p(0x060e)), (64u16.to_be_bytes().to_vec(), 64u16.to_be_bytes().to_vec()));
        assert_eq!(p(0x0612), (1_000_000_000_000_000_000u128).to_be_bytes().to_vec(), "minPendingAmount: 1e18");
        assert_eq!(p(0x0618), vec![2]);
        assert_eq!((p(0x061e), p(0x0655)), (604_800_000u64.to_be_bytes().to_vec(), 604_800_000u64.to_be_bytes().to_vec()), "7 days each");
        assert_eq!(p(0x0651), 31_536_000_000u64.to_be_bytes().to_vec());
        assert_eq!((p(0x0652), p(0x0656)), (vec![3], vec![7]));
        assert_eq!(p(0x0653), 30_240_000_000u64.to_be_bytes().to_vec());
        assert_eq!(p(0x065c), 11u32.to_be_bytes().to_vec());
        // the entry survives the wire round trip and sits behind the ten rule entries in the schedule file
        assert_eq!(entry_hex(11).unwrap(), h);
        let f = parse_schedule(&std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/state-full/schedule-v1-v5.bin")).unwrap()).unwrap();
        let k = known_schedule(&f, 11);
        assert_eq!(k.iter().map(|e| e.version).collect::<Vec<_>>(), (1..=11).collect::<Vec<_>>());
        // the 0.31.2 binary's file: 8 header bytes + eleven entries = 2,458 bytes
        assert_eq!(8 + k.iter().map(|e| entry_bytes(e).len()).sum::<usize>(), 2_458);
        // the root changes exactly at slot 61,920
        assert_ne!(crate::state::schedule_root(&k, 61_919), crate::state::schedule_root(&k, 61_920));
    }

    /// A real rule-11 entry (once read) is taken from its hex only when it names rule 11 and the table's activation slot; anything else is refused.
    #[test]
    fn a_rule_11_entry_hex_is_checked_against_the_row() {
        let e = SchedEntry { version: 11, params: vec![(0x061d, 6400u32.to_be_bytes().to_vec())], a: SLOT_R11, b: GENESIS_MS + SLOT_R11 * SLOT_MS, word: [0; 32] };
        let h = hex::encode(entry_bytes(&e));
        let back = parse_entry_hex(11, &h).unwrap();
        assert_eq!(entry_bytes(&back), entry_bytes(&e));
        assert!(parse_entry_hex(11, &format!(" {h}\n")).is_ok(), "whitespace around the hex is fine");
        assert!(parse_entry_hex(10, &h).is_err(), "wrong version");
        let late = SchedEntry { a: SLOT_R11 + 1, ..e.clone() };
        assert!(parse_entry_hex(11, &hex::encode(entry_bytes(&late))).is_err(), "wrong activation slot");
        assert!(parse_entry_hex(11, &format!("{h}00")).is_err(), "trailing byte");
        assert!(parse_entry_hex(11, &h[..h.len() - 2]).is_err(), "truncated");
        assert!(parse_entry_hex(11, "zz").is_err());
        // the real rule-10 entry passes as rule 10
        assert_eq!(parse_entry_hex(10, RULE10_ENTRY_HEX).unwrap().a, SLOT_R10);
    }

    /// Rules 12 to 19: the public validator's 19-entry schedule (7,462 bytes, sha256 as the source states) holds the slots of the table; entries 1..14 equal the 0.31.6 file; rule 16 has no params.
    #[test]
    fn rules_12_to_19_are_the_entries_of_the_public_validators_schedule() {
        use sha2::{Digest, Sha256};
        assert_eq!(SCHEDULE_V19.len(), 7_462);
        assert_eq!(hex::encode(Sha256::digest(SCHEDULE_V19)), SCHEDULE_V19_SHA256);
        let f = parse_schedule(SCHEDULE_V19).unwrap();
        assert_eq!(f.len(), 19);
        assert_eq!(f.iter().map(|e| (e.version, e.a)).collect::<Vec<_>>(), ROWS[..19].iter().map(|r| (r.version, r.slot)).collect::<Vec<_>>());
        for e in &f {
            assert_eq!(e.b, GENESIS_MS + e.a * SLOT_MS, "rule {}: ms = genesis + 30,000 x slot", e.version);
            assert_eq!(e.word, [0u8; 32]);
        }
        assert_eq!(f.iter().skip(11).map(|e| e.params.len()).collect::<Vec<_>>(), vec![16, 12, 2, 6, 0, 4, 68, 52]);
        // rules 1..=11 of the 19-entry file are what the rest of the table holds
        for v in 6..=11 { assert_eq!(entry_bytes(&f[v as usize - 1]), entry_bytes(&entry(v).unwrap()), "rule {v}"); }
        for v in 12..=19 { assert_eq!(entry_bytes(&entry(v).unwrap()), entry_bytes(&f[v as usize - 1]), "rule {v}"); }
        assert!(entry(21).is_none());
        // the 20-entry release file: the 19-entry file plus one entry (the leading count aside), 15 params
        assert_eq!((SCHEDULE_V20.len(), &SCHEDULE_V20[8..7_462]), (7_711, &SCHEDULE_V19[8..]));
        let e20 = entry(20).unwrap();
        assert_eq!((e20.a, e20.b, e20.params.len()), (SLOT_R20, 1_798_588_800_000, 15));
        for id in [0x1203, 0x063b] { assert_eq!(e20.params.iter().find(|p| p.0 == id).map(|p| p.1.clone()), Some(1_800_974_423u64.to_be_bytes().to_vec())); }
        // the milliseconds the spec thread gives
        assert_eq!([SLOT_R15, SLOT_R16, SLOT_R17, SLOT_R18, SLOT_R19].map(|s| GENESIS_MS + s * SLOT_MS), [1_796_860_800_000, 1_796_947_200_000, 1_797_379_200_000, 1_797_552_000_000, 1_797_897_600_000]);
        // the rule-18 breaking parameters: maxTxWork 6,150,000 (0x0603)
        let e18 = entry(18).unwrap();
        assert_eq!(e18.params.iter().find(|p| p.0 == 0x0603).map(|p| p.1.clone()), Some(6_150_000u64.to_be_bytes().to_vec()));
        // known_schedule up to 19 appends rules 12..19 behind the 0.27.1 file and the table's 6..11
        let k = known_schedule(&parse_schedule(&std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/state-full/schedule-v1-v5.bin")).unwrap()).unwrap(), 19);
        assert_eq!(k.iter().map(|e| e.version).collect::<Vec<_>>(), (1..=19).collect::<Vec<_>>());
        assert_eq!(8 + k.iter().map(|e| entry_bytes(e).len()).sum::<usize>(), 7_462, "the table rebuilds the public file's 7,462 bytes");
    }

    /// The rule at and around each activation slot of rules 12 to 19 (a rule switches at its slot even if the slot holds no block).
    #[test]
    fn rule_lookup_at_every_boundary_slot_from_rule_12_to_19() {
        let b = [(12, SLOT_R12), (13, SLOT_R13), (14, SLOT_R14), (15, SLOT_R15), (16, SLOT_R16), (17, SLOT_R17), (18, SLOT_R18), (19, SLOT_R19)];
        assert_eq!(b.map(|(_, s)| s), [67_680, 70_560, 73_440, 76_320, 79_200, 93_600, 99_360, 110_880]);
        for (rule, slot) in b {
            assert_eq!(rule_at_slot(slot - 1), rule - 1, "slot {} is still rule {}", slot - 1, rule - 1);
            assert_eq!(rule_at_slot(slot), rule, "slot {slot} is rule {rule}");
            assert_eq!(rule_at_slot(slot + 1), rule, "slot {} is rule {rule}", slot + 1);
            assert_eq!(slot_of(rule), Some(slot));
            assert_eq!(first_slot_of_day(day_of_slot(slot)), slot, "rule {rule} starts on a UTC day boundary");
        }
        // rule 11 ends where rule 12 starts; rule 19 has no end
        assert_eq!((rule_at_slot(61_920), rule_at_slot(67_679)), (11, 11));
        assert_eq!((rule_at_slot(110_879), rule_at_slot(110_880), rule_at_slot(133_919), rule_at_slot(133_920), rule_at_slot(u64::MAX)), (18, 19, 19, 20, 20));
        // the fork schedule used by the verifier (`fork_schedule::activation_slots_with_observed`) now has 19 entries
        let acts = crate::fork_schedule::activation_slots_with_observed(&[0, 10_080, 12_960, 18_720, 27_360]);
        assert_eq!(acts.len() as u32, MAX_RULE);
        assert_eq!(acts.iter().filter(|a| **a <= 93_599).count(), 16);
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
            let Some(want) = row(*rule).and_then(|r| r.first_height) else { continue };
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
        for (rule, h) in &first_h { if let Some(want) = row(*rule).and_then(|r| r.first_height) { assert_eq!(*h, want, "first header of rule {rule}"); } }
        eprintln!("{total} archived headers agree with the table ({} files)", files.len());
    }
}
