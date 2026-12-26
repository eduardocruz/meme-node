//! Chain follower that re-executes blocks (docs/EXECUTOR.md): load the 37414 state snapshot into a `DiskState`, then for every canonical block
//! derive the block's writes (`state_predict::predict`: system steps in the STATE-TRANSITION order, FFG epoch step, roster fix and lapse, daily apply,
//! settlement, registrations), apply them to the `DiskState`, compute both trie roots incrementally, add the Beside accumulators (TxHistory,
//! TdhCycleAcc, b32), the roster roots and the rule-schedule root to the 18-word `StateCommitment` and compare it with the header's `state_root`.
//!
//! The real commit log is read for two things only: the named inputs that are still borrowed (`predict_sys::Borrowed`) and, when a block fails, the
//! diagnosis of the first diverging write. It is never applied to the store.
use crate::beside::{history_leaf, tdh_cycle_leaf, txs_section_root, ListAcc};
use crate::body::{parse_body, Body};
use crate::diskstate::{peak_rss_kb, read_gz, snapshot_records, DiskCfg, DiskState};
use crate::hash::{be, unhex, unhex32, B32, NETWORK_ID};
use crate::header::{block_root, parse_header, Header};
use crate::predict_sys::{Ops, TdhTables};
use crate::state::{commitment, listacc_root, parse_schedule, schedule_root, Words, GENESIS_MS, SLOT_MS};
use crate::state_predict::{derive_roster_next, predict_tx, Ctx, DayW, View};
use crate::tx_exec::{InvalidTx, TxReport, Unsupported};
use crate::statestore::{Op, StateStore};
use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Instant;

pub struct Opts {
    /// The spec repo's `spec/data` directory.
    pub data: PathBuf,
    /// State fixtures (snapshot, commit log, schedule); falls back to `<data>/state-full`, then `testdata/state-full`.
    pub sf: Option<PathBuf>,
    /// Directory of the on-disk state (created; must not hold a store).
    pub state_dir: PathBuf,
    /// Height of the snapshot to start from (37414); execution starts at `max(from, 37414) + 1`.
    pub from: u64,
    pub to: u64,
    pub report: Option<PathBuf>,
    /// Per-block trace as gzip TSV (docs/EXECUTOR.md, `TRACE_HEADER`): height, header and computed state_root, match flag, write-set size, per-family counts.
    pub trace: Option<PathBuf>,
    pub verbose: bool,
    /// Do not read the real commit log at all (it is only a diagnostic now: nothing is derived from it).
    pub no_borrowed: bool,
    /// After a run that left the state consistent (every executed block matched, or the run stopped before applying a block it could not
    /// execute), write `exec-resume.json` into `state_dir` and checkpoint the store, so the light node's executor mode (`light::exec_check`)
    /// can continue from that height. Off by default (docs/LIGHT-MODE.md, "Executor-verified level").
    pub save_resume: bool,
    /// Start from this snapshot file (`6529STATE1`, plain or gzip) instead of `state-snapshot-37414.snap.gz`: the executor then runs from
    /// the snapshot's height + 1. Local use only: a later snapshot holds identity state and is never committed.
    pub snapshot: Option<PathBuf>,
    /// Who pays the fee of a principal-bound tx (`tx_exec::FeeCover`, STATE-TRANSITION V48.6): `ByRule` = the anchor wallet at rule 7, the signer below.
    pub fee_cover: crate::tx_exec::FeeCover,
    /// `--guess`: model guesses for undecoded steps (`tx_exec::Guess`)
    pub guess: crate::tx_exec::Guess,
}

#[derive(Debug, Serialize, Clone)]
pub struct Divergence {
    pub height: u64,
    /// "state_root" (roots differ, writes equal the real commit), "writes" (a predicted write differs from the real commit) or an error text.
    pub kind: String,
    pub family: String,
    pub key: String,
    pub predicted: Option<String>,
    pub real: Option<String>,
    pub detail: String,
}

#[derive(Debug, Serialize, Default)]
pub struct ExecReport {
    pub snapshot_height: u64,
    pub snapshot_records: usize,
    pub first: u64,
    pub last_requested: u64,
    pub executed: u64,
    pub matched: u64,
    /// Blocks whose predicted write set equals the real commit op for op (a diagnostic; roots are the verdict).
    pub writes_equal: u64,
    pub ops_applied: u64,
    /// Blocks with section-6 transactions that were executed, and the transactions in them (`tx_exec`).
    pub tx_blocks: u64,
    pub txs: u64,
    pub first_divergence: Option<Divergence>,
    /// Days that have a TDH weights table (spec/data `tdh-account-weights[-all]-<day>.json`).
    pub tdh_days: Vec<u32>,
    /// Derived workarounds in force (`residual_applied`, unverified leaves): repeated in summary.json's reason.
    pub workarounds: Vec<String>,
    /// Every `TdhDailyApply` item (kind 1) of an executed block that has a derived item for its day (`tdh-daily-item-derived-<day>.json`): the
    /// executor takes the item from the block body, the derived one is only compared (informational, never a verdict).
    pub derived_item_checks: Vec<DerivedItemCheck>,
    pub final_app_leaves: usize,
    pub final_reg_leaves: usize,
    pub peak_rss_kb: u64,
    pub disk_bytes: u64,
    pub seconds: f64,
}

/// `summary.json`, written next to `--report` (docs/EXECUTOR.md, "summary.json"): the few fields a dashboard needs. No paths, addresses or other private data.
#[derive(Debug, Serialize, Clone, PartialEq)]
pub struct Summary {
    pub schema: u32,
    /// First block the run was asked to execute and the last one requested.
    pub from: u64,
    pub to: u64,
    /// `null` when every requested block matched.
    pub first_stop_block: Option<u64>,
    /// `match` (no stop), `gap` (a named Gap), `no_data` (an input file or block is missing), `unsupported` (outside what the spec defines) or `root_mismatch` (the state root differs).
    pub first_stop_kind: String,
    pub reason: String,
    pub last_matched_block: Option<u64>,
    pub blocks_matched: u64,
    /// Rule (schedule) version of the last executed block.
    pub rule: Option<u32>,
    pub generated_at: String,
}

/// Map `Divergence::kind` to the summary's kind.
pub fn stop_kind(kind: &str) -> &'static str {
    if kind.starts_with("no data") { "no_data" }
    else if kind == "state_root" || kind == "writes" { "root_mismatch" }
    else if kind.starts_with("unsupported: gap in ") || kind.starts_with("unsupported: day roll [") { "gap" }
    else { "unsupported" }
}

impl ExecReport {
    pub fn summary(&self, to: u64, last_matched: Option<u64>, rule: Option<u32>, now_secs: u64) -> Summary {
        let complete = self.first_divergence.is_none() && self.matched == (to + 1).saturating_sub(self.first);
        let (block, kind, reason) = match &self.first_divergence {
            Some(d) => (Some(d.height), stop_kind(&d.kind), format!("{}{}", d.kind, if d.detail.is_empty() { String::new() } else { format!(" ({})", d.detail) })),
            None if complete => (None, "match", String::new()),
            None => (Some(self.first + self.executed), "unsupported", "the run ended without a recorded stop".to_string()),
        };
        let mut reason: String = if self.workarounds.is_empty() { reason.chars().take(600).collect() } else { reason.chars().take(380).collect() };
        if !self.workarounds.is_empty() {
            reason.push_str(&format!(" [{}]", self.workarounds.join("; ")));
        }
        Summary { schema: 1, from: self.first, to, first_stop_block: block, first_stop_kind: kind.into(), reason, last_matched_block: last_matched, blocks_matched: self.matched, rule, generated_at: crate::civil::iso(now_secs) }
    }
}

#[derive(Debug, Serialize, Clone, PartialEq)]
pub struct DerivedItemCheck {
    pub height: u64,
    pub day: u32,
    /// The block's item bytes equal the item derived from public Ethereum data.
    pub equal: bool,
}

/// Kind-1 `TdhDailyApply` items (286 bytes: u16 kind, u32 day, ...) of a block body: (day, item bytes).
pub fn daily_items(body: &Body) -> Vec<(u32, &[u8])> {
    body.sections.iter().filter(|s| s.0 == 2).flat_map(|s| s.1.iter()).filter(|it| it.len() == 286 && be(&it[..2]) == 1).map(|it| (be(&it[2..6]) as u32, it.as_slice())).collect()
}

/// `EXEC_TDH_DUMP=1` (docs/EXECUTOR.md 15x): at a `TdhDailyApply` block, field by field, the 286-byte item of the real block body against what the tables in force give. Numbers and public
/// chain roots only, no wallet. `leaves`/`tdh` are the tables the replay prices with; `derived` is `tdh-daily-item-derived-<day>.json` when the folder has one (its token root / token count and the
/// other fields the wallet list cannot give). A field the tables cannot give is `ours n/a`.
pub fn tdh_dump_lines(h: u64, day: u32, item: &[u8], tdh: &TdhTables, leaves: &crate::day_roll::WalletLeaves, derived: Option<&[u8]>, dw: &BTreeMap<u64, DayW>) -> Vec<String> {
    use crate::follower::tdh_lists::{list_root_of, Entry, ListKind};
    let mut out = vec![];
    let src = if tdh.is_own(day) { "validator's OWN wallet list" } else if tdh.has_day(day) { "Ethereum-DERIVED table (substitute; fails the chain's numbers for day 20788)" } else { "NO table" };
    let (lsrc, ldays) = (if leaves.is_own(day) { "own list" } else if leaves.has_day(day) { "derived list" } else { "none" }, leaves.days());
    out.push(format!("[tdh-dump] block {h} day {day}: account-weight table source: {src}; wallet-leaf list source: {lsrc} (leaf days loaded {ldays:?}); a root mismatch with source DERIVED is the table's, not the executor's"));
    if let Some(t) = tdh.day_table(day) {
        out.push(format!("[tdh-dump] block {h} day {day}: account table {} accounts, total_tdh {}", t.by_addr.len(), t.total_tdh));
    }
    let be4 = |a: usize| u32::from_be_bytes(item[a..a + 4].try_into().unwrap()) as u64;
    let be8 = |a: usize| u64::from_be_bytes(item[a..a + 8].try_into().unwrap());
    let r32 = |a: usize| format!("0x{}", hex::encode(&item[a..a + 32]));
    // (field, body value, ours)
    let mut rows: Vec<(&str, String, Option<String>)> = vec![];
    let dv = |f: &dyn Fn(&[u8]) -> String| derived.filter(|d| d.len() == 286).map(f);
    let (mut wc, mut ic, mut tt, mut wr): (Option<String>, Option<String>, Option<String>, Option<String>) = (None, None, None, None);
    if let Some(l) = leaves.day(day) {
        let mut per_cid: BTreeMap<[u8; 32], u64> = BTreeMap::new();
        let mut entries = vec![];
        for (w, x) in l {
            per_cid.insert(x.cid, x.identity_final);
            entries.push(Entry::Wallet { wallet: *w, cid: x.cid, identity_final: x.identity_final, wallet_final: x.wallet_final, n_wallets: x.n_wallets });
        }
        wc = Some(l.len().to_string());
        ic = Some(per_cid.len().to_string());
        tt = Some(per_cid.values().sum::<u64>().to_string());
        wr = Some(format!("0x{}", hex::encode(list_root_of(ListKind::Wallets, &entries))));
    } else if let Some(t) = tdh.day_table(day) {
        wc = Some(t.by_addr.len().to_string());
        tt = Some(t.total_tdh.to_string());
    }
    let hx = |d: &[u8], a: usize| format!("0x{}", hex::encode(&d[a..a + 32]));
    let n4 = |d: &[u8], a: usize| u32::from_be_bytes(d[a..a + 4].try_into().unwrap()).to_string();
    let n8 = |d: &[u8], a: usize| u64::from_be_bytes(d[a..a + 8].try_into().unwrap()).to_string();
    rows.push(("day", be4(2).to_string(), Some(day.to_string())));
    rows.push(("cycle_ts", be8(6).to_string(), Some((day as u64 * 86_400).to_string())));
    rows.push(("tdh_rule_id", r32(14), dv(&|d| hx(d, 14))));
    rows.push(("cutoff_number", be8(46).to_string(), dv(&|d| n8(d, 46))));
    rows.push(("cutoff_hash", r32(54), dv(&|d| hx(d, 54))));
    rows.push(("cutoff_timestamp", be8(86).to_string(), dv(&|d| n8(d, 86))));
    rows.push(("wallet_root", r32(94), wr.or(dv(&|d| hx(d, 94)))));
    rows.push(("wallet_count", be4(126).to_string(), wc.or(dv(&|d| n4(d, 126)))));
    rows.push(("identity_count", be4(130).to_string(), ic.or(dv(&|d| n4(d, 130)))));
    rows.push(("total_tdh", be8(134).to_string(), tt.or(dv(&|d| n8(d, 134)))));
    rows.push(("token_root", r32(142), dv(&|d| hx(d, 142))));
    rows.push(("token_count", be4(174).to_string(), dv(&|d| n4(d, 174))));
    rows.push(("changes_root", r32(178), dv(&|d| hx(d, 178))));
    rows.push(("changes_count", be4(210).to_string(), dv(&|d| n4(d, 210))));
    rows.push(("pairs_root", r32(214), dv(&|d| hx(d, 214))));
    rows.push(("pairs_count", be4(246).to_string(), dv(&|d| n4(d, 246))));
    rows.push(("actors_root", r32(250), dv(&|d| hx(d, 250))));
    rows.push(("actors_count", be4(282).to_string(), dv(&|d| n4(d, 282))));
    for (f, body, ours) in rows {
        let verdict = match &ours {
            Some(o) if *o == body => "equal",
            Some(_) => "DIFFERENT",
            None => "not computable here (token list is not served; no derived item)",
        };
        out.push(format!("[tdh-dump] block {h} day {day} {f}: body {body} ours {} {verdict}", ours.as_deref().unwrap_or("n/a")));
    }
    // the roster key weights the 0d05 / 0d06 tallies sum (state `0c12`-derived, per roster day): sizes only
    for (d, x) in dw.range(day as u64 - 1..=day as u64 + 1) {
        out.push(format!("[tdh-dump] block {h}: roster day {d}: {} keys, sum of weights {}, sum of active weights {}", x.w.len(), x.w.values().sum::<u64>(), x.act.values().sum::<u64>()));
    }
    out
}

/// The derived item of `day` (`tdh-daily-item-derived-<day>.json`, field `item_hex`), if the data folder has one.
fn derived_item(data: &Path, day: u32) -> Option<Vec<u8>> {
    let name = format!("tdh-daily-item-derived-{day}.json");
    let f = first_existing(&[data.join(&name), crate_root().join("testdata/consensus").join(&name)])?;
    let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(f).ok()?).ok()?;
    unhex(v["item_hex"].as_str()?).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    /// The validator's roster file (run39): `6529ROST`, u16 version, u32 count, 122-byte records, 32-byte footer; flags are (first, active).
    #[test]
    fn the_validator_roster_file_parses_and_a_day_is_rebuilt_from_the_state() {
        let mut f = b"6529ROST".to_vec();
        f.extend([0, 1]);
        f.extend(2u32.to_be_bytes());
        for (i, (w, fl)) in [(500u64, [0u8, 1]), (66, [1, 0])].iter().enumerate() {
            let mut r = vec![0u8; 122];
            r[..32].copy_from_slice(&[i as u8 + 1; 32]);
            r[32..80].copy_from_slice(&[9; 48]);
            r[92..112].copy_from_slice(&[0xa0 + i as u8; 20]);
            r[112..120].copy_from_slice(&w.to_be_bytes());
            r[120..122].copy_from_slice(fl);
            f.extend(r);
        }
        f.extend([7u8; 32]);
        let es = parse_rost(&f).unwrap();
        assert_eq!((es.len(), es[0].weight, es[0].first, es[0].active, es[1].first, es[1].active), (2, 500, false, true, true, false));
        assert_eq!(&es[1].account[12..], &[0xa1u8; 20]);
        assert!(parse_rost(&f[..f.len() - 1]).is_none(), "the length is 14 + 122 N + 32");
        // a state with one weighted candidate account and one live key: the rebuilt roster is taken only when its root equals the 0c17 record's
        let (addr, id) = ([0xaau8; 20], [3u8; 32]);
        let mut st = BTreeMap::new();
        let mut c15 = vec![0u8; 66];
        c15[16..36].copy_from_slice(&addr);
        c15[36..44].copy_from_slice(&100u64.to_be_bytes());
        st.insert([&[0x0c, 0x15][..], &0u32.to_be_bytes()].concat(), c15);
        let mut c13 = vec![0u8; 92];
        c13[16..36].copy_from_slice(&addr);
        c13[84..86].copy_from_slice(&10_000u16.to_be_bytes());
        c13[86] = 1;
        st.insert([&[0x0c, 0x13][..], &id].concat(), c13);
        let mut c12 = vec![0u8; 102];
        c12[94..102].copy_from_slice(&1u64.to_be_bytes());
        st.insert([&[0x0c, 0x12][..], &[0u8; 12], &addr].concat(), c12);
        let view = MemView(st);
        let mut a32 = [0u8; 32];
        a32[12..].copy_from_slice(&addr);
        let (_, root, (n, _, w, x, fw)) = crate::roster_derive::roster_record(20791, &[crate::roster_derive::Entry { key_id: id, account: a32, weight: 100, first: true, active: false }]);
        let rec = ChainR17 { root, n: n as usize, w, x, f: fw };
        let (mut rosters, mut dw) = (BTreeMap::from([(20790u64, vec![])]), BTreeMap::new());
        let bad = BTreeMap::from([(20791u64, ChainR17 { root: [1; 32], n: 1, w: 100, x: 0, f: 100 })]);
        let notes = rosters_from_state(&view, &bad, &mut rosters, &mut dw);
        assert!(!rosters.contains_key(&20791) && notes[0].contains("NOT rebuilt"), "{notes:?}");
        let notes = rosters_from_state(&view, &BTreeMap::from([(20791u64, rec)]), &mut rosters, &mut dw);
        assert_eq!(rosters.get(&20791), Some(&vec![id]), "{notes:?}");
        assert_eq!(dw[&20791].w[&id], 100);
        assert!(notes[0].contains("exact"));
    }
    /// The 54,114 hypothesis probes: fee moves of the 0901 rows, and adopting a later snapshot's values for the rows that differ.
    #[test]
    fn the_fee_and_adopt_variants_are_built_from_the_write_set() {
        let row = |b: u128| Some([&[0x09u8, 0x01, 0, 1][..], &b.to_be_bytes()[..]].concat());
        let base: Vec<Op> = vec![(vec![0x09, 0x01, 1], row(100)), (vec![0x09, 0x01, 2], row(7)), (vec![0x01, 0x09, 3], Some(vec![1, 2, 3]))];
        let v = fee_variants(&base, 10);
        // op 0: +10 -10 +5 -5 (the 4 single moves; 100 - 5 and 100 - 10 fit), op 1: +10 +5 +/-... (7 - 10 and 7 - 5 -> only -5 underflows? 7 >= 5 so it fits, 7 < 10 does not) and two pair moves (1 -> 0 needs 7 >= 10: no)
        assert!(v.iter().any(|(n, o)| n == "fee op 0 0901 -fee" && o[0].1 == row(90)));
        assert!(v.iter().any(|(n, o)| n == "fee move from 0901 op 0 to op 1" && o[0].1 == row(90) && o[1].1 == row(17)));
        assert!(!v.iter().any(|(n, _)| n == "fee move from 0901 op 1 to op 0"), "7 cannot pay 10");
        assert!(v.iter().all(|(_, o)| o[2] == base[2]), "only 0901 ops change");
        let snap: BTreeMap<Vec<u8>, Vec<u8>> = [(vec![0x09, 0x01, 1], row(90).unwrap()), (vec![0x09, 0x01, 2], row(7).unwrap()), (vec![0x01, 0x09, 3], vec![9])].into();
        let a = adopt_variants(&base, &snap);
        assert_eq!(a.len(), 3, "two rows differ: 2^2 - 1 subsets");
        assert!(a.iter().any(|(_, o)| o[0].1 == row(90) && o[2].1 == Some(vec![9]) && o[1].1 == row(7)));
        // a delete of a row the snapshot still holds is a candidate too (the row is kept), and more than 14 candidates give singles and pairs only
        let base2: Vec<Op> = vec![(vec![0x09, 0x01, 4], None), (vec![0x09, 0x01, 5], row(1))];
        let snap2: BTreeMap<Vec<u8>, Vec<u8>> = [(vec![0x09, 0x01, 4], row(3).unwrap())].into();
        let a2 = adopt_variants(&base2, &snap2);
        assert_eq!(a2.len(), 1);
        assert_eq!(a2[0].1[0].1, row(3));
        let many: Vec<Op> = (0..16u8).map(|i| (vec![0x09, 0x01, i], row(1))).collect();
        let snap3: BTreeMap<Vec<u8>, Vec<u8>> = (0..16u8).map(|i| (vec![0x09, 0x01, i], row(2).unwrap())).collect();
        assert_eq!(adopt_variants(&many, &snap3).len(), 16 + 16 * 15 / 2);
    }
    /// Both derived workarounds (the residual and the unverified leaves) are named in summary.json's reason.
    #[test]
    fn the_summary_reason_reports_the_derived_workarounds() {
        let mut r = ExecReport { first: 1, executed: 1, matched: 0, ..Default::default() };
        r.workarounds = vec!["residual_applied: derived_not_checked_against_chain (x)".into(), "leaves_unverified: derived_not_checked_against_chain (y)".into()];
        r.first_divergence = Some(Divergence { height: 5, kind: "state_root".into(), family: String::new(), key: String::new(), predicted: None, real: None, detail: String::new() });
        let s = r.summary(5, None, Some(9), 0);
        assert!(s.reason.contains("residual_applied") && s.reason.contains("leaves_unverified"), "{}", s.reason);
    }
    #[test]
    fn the_summary_names_the_first_stop_and_its_kind() {
        let div = |kind: &str| Divergence { height: 49203, kind: kind.into(), family: String::new(), key: String::new(), predicted: None, real: None, detail: "d".into() };
        let mut r = ExecReport { first: 46636, executed: 10, matched: 10, ..Default::default() };
        let s = r.summary(46645, Some(46645), Some(9), 1_700_000_000);
        assert_eq!((s.first_stop_kind.as_str(), s.first_stop_block, s.blocks_matched, s.rule), ("match", None, 10, Some(9)));
        assert_eq!(s.generated_at, "2023-11-14T22:13:20Z");
        for (k, want) in [("no data: TDH weights of day 20789", "no_data"), ("state_root", "root_mismatch"), ("writes", "root_mismatch"), ("unsupported: gap in vote: x", "gap"), ("unsupported: day roll [vote-job-step]: x", "gap"), ("unsupported: queue::run", "unsupported"), ("invalid block: x", "unsupported")] {
            r.first_divergence = Some(div(k));
            let s = r.summary(46700, Some(49202), Some(9), 0);
            assert_eq!((s.first_stop_kind.as_str(), s.first_stop_block, s.last_matched_block), (want, Some(49203), Some(49202)), "{k}");
        }
    }

    use super::*;

    fn body_with(items: Vec<Vec<u8>>) -> Body {
        Body { version: 1, sections: vec![(1, vec![vec![0u8; 4]]), (2, items)], trailing: vec![] }
    }

    fn item_of_day(day: u32) -> Vec<u8> {
        let mut it = vec![0u8; 286];
        it[..2].copy_from_slice(&1u16.to_be_bytes());
        it[2..6].copy_from_slice(&day.to_be_bytes());
        it
    }

    fn tables() -> TdhTables {
        TdhTables::load(&[crate_root().join("testdata/consensus")]).unwrap()
    }

    /// A synthetic block past 39199 that applies day 20786: its table exists, so the follower goes on; one applying day 20787 has no data.
    #[test]
    fn synthetic_blocks_past_39199_select_a_table_or_report_no_data() {
        let t = tables();
        let b86 = body_with(vec![item_of_day(20786)]);
        assert_eq!(daily_items(&b86).iter().map(|d| d.0).collect::<Vec<_>>(), vec![20786]);
        assert_eq!(missing_tdh_day(&b86, &t), None);
        assert_eq!(missing_tdh_day(&body_with(vec![item_of_day(20785)]), &t), None);
        assert_eq!(missing_tdh_day(&body_with(vec![item_of_day(20787)]), &t), Some(20787));
        assert_eq!(missing_tdh_day(&body_with(vec![]), &t), None); // an ordinary block needs no new table
        // an item of another kind or length is not a daily apply
        let mut other = item_of_day(20787);
        other[..2].copy_from_slice(&2u16.to_be_bytes());
        assert!(daily_items(&body_with(vec![other, vec![1, 2, 3]])).is_empty());
    }

    /// The derived day-20786 item is a well-formed kind-1 item of day 20786 and is what `derived_item` hands to the comparison.
    #[test]
    fn derived_item_of_20786_is_a_daily_apply_of_that_day() {
        let it = derived_item(&crate_root().join("testdata/consensus"), 20786).expect("derived item");
        assert_eq!(it.len(), 286);
        let b = body_with(vec![it.clone()]);
        assert_eq!(daily_items(&b)[0].0, 20786);
        assert_eq!(missing_tdh_day(&b, &tables()), None);
        assert!(derived_item(&crate_root().join("testdata/consensus"), 20787).is_none());
    }
}

/// "No data" verdict of a block: a daily-apply item of a day for which the data folder has no TDH weights table. Predicting it would price every join and
/// scan write with weight 0 or a stale weight, so the follower stops here instead.
pub fn missing_tdh_day(body: &Body, tables: &TdhTables) -> Option<u32> {
    daily_items(body).into_iter().map(|d| d.0).find(|d| !tables.has_day(*d))
}

/// The executed transactions against the header: resources used (bytes, RU) and the results root f10. A block without transactions must
/// carry the empty results root and zero use; the check on those is the state root itself, so only blocks with transactions are compared.
pub fn tx_header_check(h: u64, hdr: &Header, r: Option<&TxReport>) -> Option<Divergence> {
    let r = r?;
    let used = |id: u8| hdr.resources.iter().find(|x| x.0 == id).map(|x| x.1);
    let bad = |what: &str, p: String, real: String| Some(Divergence { height: h, kind: format!("tx results: {what}"), family: String::new(), key: String::new(), predicted: Some(p), real: Some(real), detail: format!("the header's resources/results root disagree with the executed transactions (tx_exec){}", if r.notes.is_empty() { String::new() } else { format!("; model notes: {}", r.notes.join(" || ")) }) });
    if used(1) != Some(r.used_bytes) {
        return bad("bytes used", r.used_bytes.to_string(), format!("{:?}", used(1)));
    }
    if used(2) != Some(r.used_ru) {
        return bad("RU used", r.used_ru.to_string(), format!("{:?}", used(2)));
    }
    if hdr.results_root != r.results_root {
        return bad("results root", hex::encode(r.results_root), hex::encode(hdr.results_root));
    }
    None
}

pub const TRACE_HEADER: &str = "height\theader_state_root\tcomputed_state_root\tmatch\tops\tdeletes\tops_sha256\tfamilies";

/// One trace row: the write set summed up as its size, the number of deletes, the SHA-256 of the ops in key order (`len(k) k len(v)|0xffffffff v`)
/// and the count of ops per 2-byte family prefix (`0c12:3,0d03:5`, ascending).
fn trace_row(h: u64, hdr_root: &B32, computed: &B32, ops: &[Op]) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    let mut fam: BTreeMap<String, u64> = BTreeMap::new();
    let mut dels = 0u64;
    for (k, v) in ops {
        hasher.update((k.len() as u32).to_be_bytes());
        hasher.update(k);
        match v {
            Some(v) => {
                hasher.update((v.len() as u32).to_be_bytes());
                hasher.update(v);
            }
            None => {
                dels += 1;
                hasher.update(u32::MAX.to_be_bytes());
            }
        }
        *fam.entry(hex::encode(&k[..k.len().min(2)])).or_default() += 1;
    }
    let fams: Vec<String> = fam.iter().map(|(f, n)| format!("{f}:{n}")).collect();
    format!("{h}\t{}\t{}\t{}\t{}\t{dels}\t{}\t{}\n", hex::encode(hdr_root), hex::encode(computed), (hdr_root == computed) as u8, ops.len(), hex::encode(hasher.finalize()), fams.join(","))
}

#[derive(Deserialize)]
struct Line {
    height: u64,
    header: String,
    body: String,
}

fn first_existing(c: &[PathBuf]) -> Option<PathBuf> {
    c.iter().find(|p| p.exists()).cloned()
}

fn crate_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn chunk_start(p: &Path) -> u64 {
    crate::data::chunk_range(p).map(|r| r.0).unwrap_or(0)
}

/// The block's state view for the predictors: reads go to the on-disk store.
pub struct DiskView<'a>(pub &'a DiskState);

impl View for DiskView<'_> {
    fn get(&self, k: &[u8]) -> Option<Vec<u8>> {
        self.0.get(k).ok().flatten()
    }
    fn scan(&self, pre: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
        match self.0.scan_prefix(pre) {
            Ok(it) => it.filter_map(|r| r.ok()).collect(),
            Err(_) => vec![],
        }
    }
}

struct Canon {
    header: Vec<u8>,
    body: Vec<u8>,
}

/// Stream every body chunk once: fold the canonical blocks 1..=snapshot height into the Beside accumulators and keep the canonical blocks above it
/// up to `to` (header and body bytes).
fn load_chain(data: &Path, snapshot: u64, to: u64) -> Result<(ListAcc, ListAcc, B32, BTreeMap<u64, Canon>)> {
    use std::io::Read;
    // canonical block roots by height (canonical-chain.txt, extended by the parent walk over the chunks of a later export)
    let canon = crate::data::canonical_heights(data, to)?;
    let files: Vec<PathBuf> = crate::data::body_chunk_files(data)?;
    let (mut th, mut td, mut b32) = (ListAcc::default(), ListAcc::default(), [0u8; 32]);
    let mut folded_to = 0u64;
    let mut keep: BTreeMap<u64, Canon> = BTreeMap::new();
    for f in files {
        if chunk_start(&f) > to {
            break;
        }
        let mut s = String::new();
        flate2::read::GzDecoder::new(std::fs::File::open(&f)?).read_to_string(&mut s).with_context(|| format!("reading {}", f.display()))?;
        let mut mine: BTreeMap<u64, Canon> = BTreeMap::new();
        for l in s.lines().filter(|l| !l.trim().is_empty()) {
            let d: Line = serde_json::from_str(l)?;
            if d.height > to || d.height == 0 || d.body.is_empty() {
                continue;
            }
            let header = unhex(&d.header)?;
            let Ok(hdr) = parse_header(&header) else { continue };
            if canon.get(&block_root(&hdr)) != Some(&d.height) {
                continue;
            }
            mine.insert(d.height, Canon { header, body: unhex(&d.body)? });
        }
        for (h, c) in mine {
            if h <= snapshot {
                // chunk files that overlap (a gap export and the Watcher export both hold some heights) must fold each block once, in order
                if h <= folded_to {
                    continue;
                }
                let body = parse_body(&c.body)?;
                fold_beside(&mut th, &mut td, &mut b32, h, &body)?;
                folded_to = h;
            } else {
                keep.insert(h, c);
            }
        }
    }
    if th.count != snapshot {
        bail!("canonical blocks 1..={snapshot} not all found in the body chunks: TxHistory holds {}", th.count);
    }
    Ok((th, td, b32, keep))
}

/// Every canonical block `0..=to` of a data folder in height order, one chunk file at a time (memory stays at one chunk): `f(height, header bytes, body bytes)`;
/// return false to stop. Block 0 is included when the export has it. Errors when a height is missing.
pub fn for_each_canonical(data: &Path, to: u64, mut f: impl FnMut(u64, Vec<u8>, Vec<u8>) -> Result<bool>) -> Result<()> {
    use std::io::Read;
    let canon = crate::data::canonical_heights(data, to)?;
    let mut next = 0u64;
    for file in crate::data::body_chunk_files(data)? {
        if chunk_start(&file) > to {
            break;
        }
        let mut s = String::new();
        flate2::read::GzDecoder::new(std::fs::File::open(&file)?).read_to_string(&mut s).with_context(|| format!("reading {}", file.display()))?;
        let mut mine: BTreeMap<u64, Canon> = BTreeMap::new();
        for l in s.lines().filter(|l| !l.trim().is_empty()) {
            let d: Line = serde_json::from_str(l)?;
            if d.height > to || d.body.is_empty() {
                continue;
            }
            let header = unhex(&d.header)?;
            let Ok(hdr) = parse_header(&header) else { continue };
            if canon.get(&block_root(&hdr)) != Some(&d.height) {
                continue;
            }
            mine.insert(d.height, Canon { header, body: unhex(&d.body)? });
        }
        for (h, c) in mine {
            if h < next {
                continue;
            }
            if h != next {
                bail!("the canonical block {next} is not in the body chunks (next found: {h})");
            }
            next = h + 1;
            if !f(h, c.header, c.body)? {
                return Ok(());
            }
        }
    }
    if next <= to {
        bail!("the canonical blocks {next}..={to} are not in the body chunks of {}", data.display());
    }
    Ok(())
}

/// Diagnostic (EXEC_TRY, EXEC_TRY_H, EXEC_DUMP): evaluate alternative write sets for one block. Each line of the JSONL file is
/// `{"name":..,"ops":[[key_hex, value_hex|null],..]}`; the ops are applied, the state root is compared with the header's, and the store is restored.
#[allow(clippy::too_many_arguments)]
fn try_variants(disk: &mut DiskState, path: &str, base: &[Op], hdr: &Header, body: &[u8], th0: &ListAcc, td0: &ListAcc, b320: &B32, sched: &[crate::state::SchedEntry]) -> Result<()> {
    let h = hdr.height;
    if let Ok(dp) = std::env::var("EXEC_DUMP") {
        let v: Vec<(String, Option<String>)> = base.iter().map(|(k, v)| (hex::encode(k), v.as_ref().map(hex::encode))).collect();
        std::fs::write(dp, serde_json::to_string(&v)?)?;
    }
    let body = parse_body(body)?;
    let mut fake = 1_000_000_000u64;
    let mut eval = |disk: &mut DiskState, ops: &[Op]| -> Result<bool> {
        let inv: Vec<Op> = ops.iter().map(|(k, _)| (k.clone(), disk.get(k).ok().flatten())).collect();
        fake += 1;
        disk.apply_commit(fake, ops)?;
        let ok = (|| -> Result<bool> {
            let (mut th, mut td, mut b32) = (th0.clone(), td0.clone(), *b320);
            fold_beside(&mut th, &mut td, &mut b32, h, &body)?;
            let ((t1, _n1), (t2, _n2)) = disk.roots()?;
            let slot_start_ms = GENESIS_MS + SLOT_MS * hdr.slot;
            let day = day_of_ms(slot_start_ms);
            let roster = |d: u32| disk.get(&[&[0x0c, 0x17][..], &d.to_be_bytes()].concat()).ok().flatten().map(|v| -> B32 { v[4..36].try_into().unwrap() });
            let (rd, rd1, nd) = match (roster(day), roster(day + 1)) {
                (Some(r), Some(r1)) => (r, r1, ((day as u64 + 1) * 86_400_000 - GENESIS_MS) / SLOT_MS),
                (Some(r), None) => (r, [0; 32], 0),
                (None, _) => return Ok(false),
            };
            let rule = sched.iter().filter(|e| e.a <= hdr.slot).map(|e| e.version).max().unwrap_or(1);
            let words = Words { r: NETWORK_ID, tree1: t1, tree2: t2, b80: b32, tdh: listacc_root("6529.TdhCycleAcc.v1", td.count, &td.peaks), roster_d: rd, roster_d1: rd1, txh: listacc_root("6529.TxHistory.v2", th.count, &th.peaks), sched: schedule_root(sched, hdr.slot), height: h, slot_start_ms, epoch: hdr.slot / 8, next_day_slot: nd, rule };
            Ok(commitment(&words) == hdr.state_root)
        })().unwrap_or(false);
        fake += 1;
        disk.apply_commit(fake, &inv)?;
        Ok(ok)
    };
    for l in std::fs::read_to_string(path)?.lines().filter(|l| !l.trim().is_empty()) {
        let v: serde_json::Value = serde_json::from_str(l)?;
        let ops: Vec<Op> = v["ops"].as_array().into_iter().flatten().map(|o| (hex::decode(o[0].as_str().unwrap()).unwrap(), o[1].as_str().map(|x| hex::decode(x).unwrap()))).collect();
        let ok = eval(disk, &ops)?;
        println!("TRY {} {}", v["name"].as_str().unwrap_or("?"), if ok { "MATCH" } else { "no" });
    }
    // EXEC_TRY_SCAN=1: single-op variants of the derived write set: (a) each op removed, (b) each key of the pre-state not written by the block deleted in addition,
    // (c) each op of the block that is a put gets its key deleted instead
    // EXEC_TRY_EXTRA=<jsonl>: like EXEC_TRY, but each line's ops are ADDED to the derived write set (a key already in it is replaced), e.g. a row the real block may write that we do not
    if let Ok(path) = std::env::var("EXEC_TRY_EXTRA") {
        for l in std::fs::read_to_string(path)?.lines().filter(|l| !l.trim().is_empty()) {
            let v: serde_json::Value = serde_json::from_str(l)?;
            let extra: Vec<Op> = v["ops"].as_array().into_iter().flatten().map(|o| (hex::decode(o[0].as_str().unwrap()).unwrap(), o[1].as_str().map(|x| hex::decode(x).unwrap()))).collect();
            let mut ops: Vec<Op> = base.iter().filter(|b| !extra.iter().any(|e| e.0 == b.0)).cloned().collect();
            ops.extend(extra);
            println!("TRY {} {}", v["name"].as_str().unwrap_or("?"), if eval(disk, &ops)? { "MATCH" } else { "no" });
        }
    }
    // EXEC_TRY_FEE=<n> (default 5641600000000000, the fee of the 54,114 POLICY_SET v2) [INF hypothesis probe]: see `fee_variants`
    if let Ok(f) = std::env::var("EXEC_TRY_FEE") {
        let mut hits = 0;
        let vs = fee_variants(base, f.parse().unwrap_or(5_641_600_000_000_000));
        for (name, ops) in &vs {
            if eval(disk, ops)? {
                println!("TRY {name} MATCH");
                hits += 1;
            }
        }
        println!("TRY fee done, {hits} matches over {} variants", vs.len());
    }
    // EXEC_TRY_ADOPT=<snapshot of a LATER height> [INF hypothesis probe]: see `adopt_variants`. A MATCH names the rows whose real value this block's write set gets wrong.
    if let Ok(sp) = std::env::var("EXEC_TRY_ADOPT") {
        let spath = Path::new(&sp);
        let b = std::fs::read(spath)?;
        let raw = if b.starts_with(&[0x1f, 0x8b]) { read_gz(spath)? } else { b };
        let (_, it) = snapshot_records(&raw)?;
        let keys: std::collections::BTreeSet<&Vec<u8>> = base.iter().map(|o| &o.0).collect();
        let mut snap: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
        for (k, v) in it {
            if keys.contains(&k) {
                snap.insert(k, v);
            }
        }
        let vs = adopt_variants(base, &snap);
        eprintln!("[try-adopt] {} variants", vs.len());
        let mut hits = 0;
        for (name, ops) in &vs {
            if eval(disk, ops)? {
                println!("TRY {name} MATCH");
                hits += 1;
            }
        }
        println!("TRY adopt done, {hits} matches over {} variants", vs.len());
    }
    if std::env::var("EXEC_TRY_PAIRS").is_ok() {
        // every pair of ops removed together (n^2/2 variants)
        let mut hits = 0;
        for i in 0..base.len() {
            for j in i + 1..base.len() {
                let ops: Vec<Op> = base.iter().enumerate().filter(|(x, _)| *x != i && *x != j).map(|(_, o)| o.clone()).collect();
                if eval(disk, &ops)? {
                    println!("TRY pair remove op #{i} family {} and op #{j} family {} MATCH", hex::encode(&base[i].0[..2.min(base[i].0.len())]), hex::encode(&base[j].0[..2.min(base[j].0.len())]));
                    hits += 1;
                }
            }
        }
        println!("TRY pairs done, {hits} matches");
    }
    if std::env::var("EXEC_TRY_SCAN").is_ok() {
        let mut hits = 0;
        for i in 0..base.len() {
            let mut ops: Vec<Op> = base.to_vec();
            let k = ops.remove(i).0;
            if eval(disk, &ops)? {
                println!("TRY scan remove op #{i} family {} MATCH", hex::encode(&k[..2.min(k.len())]));
                hits += 1;
            }
        }
        let written: std::collections::BTreeSet<Vec<u8>> = base.iter().map(|(k, _)| k.clone()).collect();
        let keys: Vec<Vec<u8>> = disk.range(&[], None)?.map(|kv| kv.map(|(k, _)| k)).collect::<Result<_>>()?;
        eprintln!("[try-scan] {} ops, {} pre-state keys", base.len(), keys.len());
        for k in keys.iter().filter(|k| !written.contains(*k)) {
            let mut ops: Vec<Op> = base.to_vec();
            ops.push((k.clone(), None));
            if eval(disk, &ops)? {
                println!("TRY scan extra delete family {} ({} key bytes) MATCH", hex::encode(&k[..2.min(k.len())]), k.len());
                hits += 1;
            }
        }
        for i in 0..base.len() {
            if base[i].1.is_some() {
                let mut ops: Vec<Op> = base.to_vec();
                ops[i].1 = None;
                if eval(disk, &ops)? {
                    println!("TRY scan put->delete op #{i} family {} MATCH", hex::encode(&base[i].0[..2.min(base[i].0.len())]));
                    hits += 1;
                }
            }
        }
        println!("TRY scan done, {hits} matches");
    }
    // the store's sequence number has moved past the block: the search ends the run
    bail!("EXEC_TRY: variants of block {h} evaluated (diagnostic run, stop)")
}

/// Hypothesis variants of a block's write set for the fee split [INF]: each 0901 balance op (4-byte tag + big-endian u128) moved by +-n and +-n/2, and every ordered pair of
/// 0901 ops with n moved from one to the other (a fee charged to / credited to another account, or split differently).
pub fn fee_variants(base: &[Op], fee: u128) -> Vec<(String, Vec<Op>)> {
    let bal = |v: &Option<Vec<u8>>| v.as_ref().filter(|v| v.len() == 20).map(|v| u128::from_be_bytes(v[4..20].try_into().unwrap()));
    let with = |v: &Option<Vec<u8>>, nb: u128| v.as_ref().map(|v| [&v[..4], &nb.to_be_bytes()[..]].concat());
    let idx: Vec<usize> = (0..base.len()).filter(|i| base[*i].0.starts_with(&[0x09, 0x01]) && bal(&base[*i].1).is_some()).collect();
    let mut out = vec![];
    for &i in &idx {
        let b = bal(&base[i].1).unwrap();
        for (name, nb) in [("+fee", b.checked_add(fee)), ("-fee", b.checked_sub(fee)), ("+fee/2", b.checked_add(fee / 2)), ("-fee/2", b.checked_sub(fee / 2))] {
            let Some(nb) = nb else { continue };
            let mut ops = base.to_vec();
            ops[i].1 = with(&base[i].1, nb);
            out.push((format!("fee op {i} 0901 {name}"), ops));
        }
        for &j in idx.iter().filter(|j| **j != i) {
            let (Some(nb), Some(nj)) = (b.checked_sub(fee), bal(&base[j].1).unwrap().checked_add(fee)) else { continue };
            let mut ops = base.to_vec();
            ops[i].1 = with(&base[i].1, nb);
            ops[j].1 = with(&base[j].1, nj);
            out.push((format!("fee move from 0901 op {i} to op {j}"), ops));
        }
    }
    out
}

/// Hypothesis variants [INF]: every non-empty subset (at most 14 rows) of the written rows that differ from a LATER snapshot is replaced by the snapshot's value (a row that
/// nothing touched after the block still holds its real value of that block).
/// `EXEC_ADOPT_AT` (see `run`): the write set of the block with the later snapshot's values. Prints the families and counts of rows whose snapshot value differs from the prediction.
fn adopt_at(disk: &DiskState, ops: &[Op]) -> Result<Vec<Op>> {
    let sp = std::env::var("EXEC_ADOPT_SNAP").map_err(|_| anyhow!("EXEC_ADOPT_AT needs EXEC_ADOPT_SNAP=<snapshot file>"))?;
    let spath = Path::new(&sp);
    let b = std::fs::read(spath)?;
    let raw = if b.starts_with(&[0x1f, 0x8b]) { read_gz(spath)? } else { b };
    let (_, it) = snapshot_records(&raw)?;
    let fams: Vec<[u8; 2]> = std::env::var("EXEC_ADOPT_FAMILIES").unwrap_or_default().split(',').filter_map(|f| hex::decode(f.trim()).ok().filter(|x| x.len() == 2).map(|x| [x[0], x[1]])).collect();
    // Rows that EVERY block rewrites (the fee market: 0901 balances of the fee pool and fee accounts, 0a06 shares, 0a07, 0c10 / 0c11 fee-cover rows, 0001 meta) hold the LATER value in a later snapshot:
    // adopting them at h makes the next block's fee block end fail (run 44: 54,115 `fee block end failure 0x13`, the 55,057 pool balance against the shares of 54,114). They are skipped by default;
    // EXEC_ADOPT_SKIP=<csv of 4-hex families, `-` for none> overrides (run 44 adopted exactly these: 0901 x2, 0a07, 0c10, 0c11).
    let skip: Vec<[u8; 2]> = match std::env::var("EXEC_ADOPT_SKIP") { Ok(v) if v.trim() == "-" => vec![], Ok(v) => v.split(',').filter_map(|f| hex::decode(f.trim()).ok().filter(|x| x.len() == 2).map(|x| [x[0], x[1]])).collect(), Err(_) => vec![[0x00, 0x01], [0x09, 0x01], [0x0a, 0x06], [0x0a, 0x07], [0x0c, 0x10], [0x0c, 0x11]] };
    let keys: std::collections::BTreeSet<Vec<u8>> = ops.iter().map(|o| o.0.clone()).filter(|k| !(k.len() >= 2 && skip.contains(&[k[0], k[1]]))).collect();
    let mut out: Vec<Op> = ops.to_vec();
    let (mut same, mut diff, mut fam_rows) = (0usize, 0usize, 0usize);
    let mut by_fam: BTreeMap<String, usize> = BTreeMap::new();
    for (k, v) in it {
        if keys.contains(&k) {
            if let Some(o) = out.iter_mut().find(|o| o.0 == k) {
                if o.1.is_some() {
                    if o.1.as_ref() == Some(&v) { same += 1 } else { diff += 1; *by_fam.entry(hex::encode(&k[..2.min(k.len())])).or_default() += 1; }
                    o.1 = Some(v);
                }
            }
        } else if k.len() >= 2 && fams.contains(&[k[0], k[1]]) && disk.get(&k)?.as_ref() != Some(&v) {
            out.push((k, Some(v)));
            fam_rows += 1;
        }
    }
    eprintln!("[adopt-at] block ops {}: {same} rows already equal to the snapshot, {diff} adopted from it (by family {by_fam:?}), {fam_rows} extra rows of families {fams:?}", ops.len());
    Ok(out)
}
pub fn adopt_variants(base: &[Op], snap: &BTreeMap<Vec<u8>, Vec<u8>>) -> Vec<(String, Vec<Op>)> {
    // candidates: a put whose snapshot row differs, and a delete whose key the snapshot still holds (the row stays: `keep`)
    let cand: Vec<usize> = (0..base.len()).filter(|i| match (&base[*i].1, snap.get(&base[*i].0)) { (Some(v), Some(r)) => v != r, (None, Some(_)) => true, _ => false }).collect();
    let label = |sel: &[usize]| format!("adopt rows {:?}", sel.iter().map(|&b| format!("{}#{}", hex::encode(&base[cand[b]].0[..2]), cand[b])).collect::<Vec<_>>());
    let apply = |sel: &[usize]| {
        let mut ops = base.to_vec();
        for &b in sel {
            ops[cand[b]].1 = snap.get(&base[cand[b]].0).cloned();
        }
        ops
    };
    let mut out = vec![];
    if cand.len() <= 14 {
        for mask in 1u32..(1u32 << cand.len()) {
            let sel: Vec<usize> = (0..cand.len()).filter(|b| mask >> b & 1 == 1).collect();
            out.push((label(&sel), apply(&sel)));
        }
    } else {
        // too many candidates for every subset: every single row and every pair
        for i in 0..cand.len() {
            out.push((label(&[i]), apply(&[i])));
            for j in i + 1..cand.len() {
                out.push((label(&[i, j]), apply(&[i, j])));
            }
        }
    }
    out
}

pub fn fold_beside(th: &mut ListAcc, td: &mut ListAcc, b32: &mut B32, h: u64, body: &Body) -> Result<()> {
    let sec = |id: u16| body.sections.iter().find(|s| s.0 == id).map(|s| s.1.as_slice()).unwrap_or(&[]);
    let ctx = sec(1).first().ok_or_else(|| anyhow!("block {h}: no section 1"))?;
    let txs = sec(6);
    th.push(history_leaf(h, ctx, &txs_section_root(txs).with_context(|| format!("block {h}: transaction ids"))?, txs.len() as u64));
    for it in sec(2) {
        if it.len() == 286 && be(&it[..2]) == 1 {
            *b32 = tdh_cycle_leaf(it);
            td.push(*b32);
        }
    }
    Ok(())
}

fn load_rosters(data: &Path, sf: &Path) -> Result<(BTreeMap<u64, Vec<B32>>, BTreeMap<u64, DayW>)> {
    let tc = crate_root().join("testdata/consensus");
    let cache = first_existing(&[sf.join("day-rosters.txt"), data.join("day-rosters.txt"), tc.join("day-rosters.txt")]).ok_or_else(|| anyhow!("day-rosters.txt not found"))?;
    let rosters = crate::consensus::rosterfit::rosters_from_text(&std::fs::read_to_string(cache)?)?;
    let rc = first_existing(&[data.join("roster-current-20784.json"), tc.join("roster-current-20784.json")]).ok_or_else(|| anyhow!("roster-current-20784.json not found"))?;
    let rj: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(rc)?)?;
    let kid = |k: &serde_json::Value| unhex32(k["key_id"].as_str()?).ok();
    let w: BTreeMap<B32, u64> = rj["keys"].as_array().into_iter().flatten().filter_map(|k| Some((kid(k)?, k["weight"].as_str()?.parse().ok()?))).collect();
    let act: BTreeMap<B32, u64> = rj["keys"].as_array().into_iter().flatten().filter_map(|k| Some((kid(k)?, if k["active"].as_bool()? { k["weight"].as_str()?.parse().ok()? } else { 0 }))).collect();
    let mut dw = BTreeMap::new();
    dw.insert(20784u64, DayW { w, act });
    Ok((rosters, dw))
}

/// The fixture roster of the snapshot's day (day-rosters.txt, roster-current-20784.json) must agree with the snapshot's own 0c17 record:
/// key count N (u32 at 68) and total weight W (u64 at 76).
fn check_roster_fixture(disk: &DiskState, rosters: &BTreeMap<u64, Vec<B32>>, dw: &BTreeMap<u64, DayW>) -> Result<()> {
    for (day, w) in dw {
        let Some(r17) = disk.get(&[&[0x0c, 0x17][..], &(*day as u32).to_be_bytes()].concat())? else { continue };
        let ids = rosters.get(day).ok_or_else(|| anyhow!("no roster fixture for day {day}"))?;
        let (n, total) = (u32::from_be_bytes(r17[68..72].try_into()?) as usize, u64::from_be_bytes(r17[76..84].try_into()?));
        let sum: u64 = w.w.values().sum();
        if ids.len() != n || sum != total {
            let ids_len = ids.len();
            bail!("roster fixture of day {day}: {ids_len} keys, weight {sum}; the snapshot's 0c17 says N {n}, W {total}");
        }
    }
    Ok(())
}

fn real_commits(sf: &Path, from: u64, to: u64) -> Result<BTreeMap<u64, Ops>> {
    let mut out = BTreeMap::new();
    // the first log (37415..38240) and the later export slices (`state-log-commits-<from>-<to>.jsonl.gz`, 41571..42366 and 42595..43288)
    let mut files = vec![sf.join("state-log-commits.jsonl.gz")];
    let mut extra: Vec<PathBuf> = std::fs::read_dir(sf).into_iter().flatten().filter_map(|e| e.ok().map(|e| e.path())).filter(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with("state-log-commits-") && n.ends_with(".jsonl.gz"))).collect();
    extra.sort();
    files.extend(extra);
    for f in files {
        let Ok(raw) = read_gz(&f) else { continue };
        let log = String::from_utf8(raw)?;
        for l in log.lines().skip(1) {
            let (seq, ops) = crate::diskstate::parse_commit_line(l)?;
            if seq >= from && seq <= to {
                out.insert(seq, ops.into_iter().collect());
            }
        }
    }
    Ok(out)
}

fn hexs(v: &Option<Vec<u8>>) -> Option<String> {
    v.as_ref().map(hex::encode)
}

/// First differing write between the predicted ops and the real commit (key order), or None when they are the same set.
fn diff_writes(h: u64, pred: &[Op], real: &Ops) -> Option<Divergence> {
    let pm: BTreeMap<&Vec<u8>, &Option<Vec<u8>>> = pred.iter().map(|(k, v)| (k, v)).collect();
    let mut keys: Vec<&Vec<u8>> = pm.keys().copied().chain(real.keys()).collect();
    keys.sort();
    keys.dedup();
    for k in keys {
        let (p, r) = (pm.get(k).map(|x| (*x).clone()), real.get(k).cloned());
        if p != r {
            if std::env::var("EXEC_DIFF_ALL").is_ok() {
                eprintln!("[diff {h}] {} pred {:?} real {:?}", hex::encode(k), p.as_ref().map(|x| x.as_ref().map(hex::encode)), r.as_ref().map(|x| x.as_ref().map(hex::encode)));
                continue;
            }
            let kind = match (&p, &r) {
                (Some(_), None) => "extra predicted write",
                (None, Some(_)) => "missing predicted write",
                _ => "different value",
            };
            return Some(Divergence {
                height: h,
                kind: "writes".into(),
                family: hex::encode(&k[..2.min(k.len())]),
                key: hex::encode(k),
                predicted: p.as_ref().and_then(hexs),
                real: r.as_ref().and_then(hexs),
                detail: kind.into(),
            });
        }
    }
    None
}

/// The 0.27.1 file entries plus the entries of the later rules up to `up_to` (6 to 11; 11 only when its entry is known), all from the one fork table (`fork_table`).
pub fn known_schedule(file: &[crate::state::SchedEntry], up_to: u32) -> Vec<crate::state::SchedEntry> {
    crate::fork_table::known_schedule(file, up_to)
}

fn day_of_ms(ms: u64) -> u32 {
    (ms / 86_400_000) as u32
}

/// Re-execute blocks `max(from, snapshot) + 1 ..= to` over the on-disk state and compare each block's state root with its header.
pub fn run(o: &Opts) -> Result<ExecReport> {
    let t0 = Instant::now();
    let sf = {
        let c = [o.sf.clone().unwrap_or_default(), o.data.join("state-full"), crate_root().join("testdata/state-full")];
        c.iter().find(|d| d.join("state-snapshot-37414.snap.gz").exists() || (o.snapshot.is_some() && d.join("schedule-v1-v5.bin").exists())).cloned().ok_or_else(|| anyhow!("state-snapshot-37414.snap.gz not found"))?
    };
    let sched_file = first_existing(&[o.data.join("../extracted/genesis/schedule-v1-v5.bin"), sf.join("schedule-v1-v5.bin"), crate_root().join("testdata/state-full/schedule-v1-v5.bin")]).ok_or_else(|| anyhow!("schedule-v1-v5.bin not found"))?;
    let mut sched = parse_schedule(&std::fs::read(sched_file)?)?;
    // The rule-6 entry is not in the 0.27.1 schedule file. Its 11 params are the table `rule_v6_params` of the binary (spec `rule-params.md`) with the import
    // hash in 0x061b, zero word, activation slot 47520 [INF]: the commitment of block 43511 and every block to 43543 equals the header's `state_root`
    // with it (`predict_import::rule6_schedule_entry`). It activates at slot 47520, so no earlier block sees it.
    if sched.last().is_some_and(|e| e.version == 5) {
        sched = known_schedule(&sched, 6);
    }
    // snapshot into the disk store
    if o.state_dir.join("META").exists() {
        bail!("{} already holds a store; use a new directory", o.state_dir.display());
    }
    let cfg = DiskCfg { fsync: false, ..DiskCfg::default() };
    let mut disk = DiskState::open(&o.state_dir, cfg)?;
    let raw = match &o.snapshot {
        Some(p) => {
            let b = std::fs::read(p).with_context(|| format!("reading {}", p.display()))?;
            if b.starts_with(&[0x1f, 0x8b]) {
                read_gz(p)?
            } else {
                b
            }
        }
        None => read_gz(&sf.join("state-snapshot-37414.snap.gz"))?,
    };
    let (snap, mut it) = snapshot_records(&raw)?;
    disk.load_snapshot(snap, &mut it)?;
    drop(raw);
    // Rule 7 (slot 50400, height 46328) is not in any schedule file we have: its entry is [INF] the rule-6 entry with version 7 and the import hash
    // of the second import (family 050b holds the file hash, 32 bytes after a 4-byte tag or at the start). Which one is tried against the first
    // block's header state root (the schedule root is one of its words); the run says which variant matched.
    let mut variants: Vec<(String, Vec<crate::state::SchedEntry>)> = vec![];
    if snap >= 46_327 {
        let st = disk.get(&[0x05, 0x0b])?.unwrap_or_default();
        let mut hashes: Vec<(String, Option<Vec<u8>>)> = vec![("rule6-hash".into(), None)];
        for off in [4usize, 0] {
            if st.len() >= off + 32 {
                hashes.push((format!("050b@{off}"), Some(st[off..off + 32].to_vec())));
            }
        }
        let r6 = crate::predict_import::rule6_schedule_entry();
        let mut n = 0;
        for (hn, h) in &hashes {
            // parameter sets: all eleven rule-6 params; only the import hash (the one param that differs between the rule-6 and rule-7 definitions
            // if the 0.27.1 table is right: version 7 = the rule-6 Definition); no params at all; the eleven without the import hash
            for (pn, mode) in [("full", 0), ("hash-only", 1), ("empty", 2), ("full-no-hash", 3)] {
                for (wn, zero_word) in [("word0", true), ("word=hash", false)] {
                    if !zero_word && h.is_none() {
                        continue;
                    }
                    let mut e = r6.clone();
                    e.version = 7;
                    e.a = crate::fork_table::SLOT_R7;
                    e.b = crate::state::GENESIS_MS + crate::fork_table::SLOT_R7 * crate::state::SLOT_MS;
                    let hv = h.clone().unwrap_or_else(|| r6.params.iter().find(|p| p.0 == 0x061b).map(|p| p.1.clone()).unwrap_or_default());
                    e.params = match mode {
                        0 => r6.params.iter().map(|p| if p.0 == 0x061b { (p.0, hv.clone()) } else { p.clone() }).collect(),
                        1 => vec![(0x061b, hv.clone())],
                        2 => vec![],
                        _ => r6.params.iter().filter(|p| p.0 != 0x061b).cloned().collect(),
                    };
                    if !zero_word {
                        e.word = hv.clone().try_into().unwrap_or([0; 32]);
                    }
                    let mut v = sched.clone();
                    v.push(e);
                    n += 1;
                    variants.push((format!("#{n} {hn} {pn} {wn}"), v));
                }
            }
        }
        // The real entries of rules 7 to 9 come from the one fork table (`fork_table::entry`: 0.29.0 / 0.30.0 / 0.31.0 binaries).
        let e7 = crate::fork_table::entry(7).unwrap();
        let e8 = rule8_schedule_entry();
        let e9 = rule9_schedule_entry();
        let with = known_schedule(&sched, crate::fork_table::MAX_RULE); // rule 11 only when its real entry is known (fork table const / MEME_RULE11_ENTRY_HEX); else the candidate search below
        let mut plain = sched.clone();
        plain.push(e7);
        plain.push(e8);
        plain.push(e9);
        variants.insert(0, ("binary-0.29.0 entry (rule 6 included)".into(), with));
        variants.insert(1, ("binary-0.29.0 entry (schedule as loaded)".into(), plain));
        sched = variants[0].1.clone();
    } else {
        // a start below block 46,327 (the 37,414 snapshot) that runs on into rule 7 and later: the real entries of rules 6 to 10 come from the fork table; an entry only counts
        // from its activation slot, so the blocks before it see the schedule they always saw
        sched = known_schedule(&sched, 10);
    }
    let first = o.from.max(snap) + 1;
    if first != snap + 1 {
        bail!("start at the snapshot: --from {} (the first block executed is {})", snap, snap + 1);
    }
    let mut rep = ExecReport { snapshot_height: snap, first, last_requested: o.to, ..Default::default() };
    rep.snapshot_records = disk.range(&[], None)?.count();
    let (mut th, mut td, mut b32, chain) = load_chain(&o.data, snap, o.to)?;
    // the two lists kept beside the state that are no state record: `ethItemAcc` (rule 13) and the outbox's list (rule 18). Both are empty before rule 13's opening; a snapshot taken after it needs
    // them from an earlier run's `exec-beside-lists.json` (EXEC_BESIDE_LISTS_FROM or the state dir), else the run says so at the first block that needs the root (`guard_uncoded`).
    let (mut eth_acc, mut outbox_acc, beside_known) = load_beside_lists(&o.state_dir, snap, &disk);
    crate::block_end::set_beside_carried(beside_known);
    let (rosters, dw) = rosters_for(&o.data, &sf, &|day| disk.get(&[&[0x0c, 0x17][..], &(day as u32).to_be_bytes()].concat()).ok().flatten().is_some())?;
    let (mut rosters, mut dw) = (rosters, dw);
    // a start from a snapshot of a later day: the rosters the data folder lacks come from other runs' exec-resume.json files (EXEC_ROSTERS_FROM, comma list) and / or the
    // validator's chain folder (EXEC_ROSTERS_CHAIN = the folder holding lists/roster), each accepted only when it equals the snapshot's own 0c17 (see `borrow_rosters`)
    {
        let froms: Vec<PathBuf> = std::env::var("EXEC_ROSTERS_FROM").map(|v| v.split(',').filter(|x| !x.is_empty()).map(PathBuf::from).collect()).unwrap_or_default();
        let chain_dir = std::env::var("EXEC_ROSTERS_CHAIN").ok().map(PathBuf::from);
        if !froms.is_empty() || chain_dir.is_some() {
            let mut votes_x: BTreeMap<u64, std::collections::BTreeSet<B32>> = BTreeMap::new();
            for c in chain.values() {
                vote_roots(&c.body, &mut votes_x);
            }
            let view = DiskView(&disk);
            let (r17, r17full, key_acct, t_last) = roster_inputs(&view);
            for n in borrow_rosters(Some(&view), &mut rosters, &mut dw, &r17, &r17full, &votes_x, &key_acct, &t_last, &froms, chain_dir.as_deref())? {
                eprintln!("[execute] roster: {n}");
            }
        }
    }
    check_roster_fixture(&disk, &rosters, &dw)?;
    // TDH account weights per day: public Ethereum data (spec/data/tdh-account-weights[-all]-<day>.json), not a commit. The table is chosen by the day
    // of the applied daily item (day 20785 until the block that applies the day-20786 item; the -all- table of 20786 also prices accounts that join later).
    let mut tdh = TdhTables::load(&[o.data.clone(), crate_root().join("testdata/consensus")])?;
    if !tdh.has_day(20785) {
        bail!("tdh-account-weights-20785.json not found");
    }
    // the validator's own day lists (spec run 29) define the account weights of their days; the residual workarounds below only act where the derived value is still loaded
    for n in tdh.apply_own_leaves(&[o.data.clone(), crate_root().join("testdata/consensus")])? {
        eprintln!("[execute] note: {n}");
    }
    rep.tdh_days = tdh.days();
    // TDH wallet leaves per applied day for the rating scan's cap::cap (`day_roll`): `tdh-wallet-leaves-<day>.json`, V96 spec data: format 1 hex leaves for 20785 and 20787..20790
    let leaves = crate::day_roll::WalletLeaves::load(&[o.data.clone(), crate_root().join("testdata/consensus")])?;
    crate::day_roll::set_held_leaves(&leaves);
    if let Ok(t) = std::fs::read_to_string(o.data.join("tdh-residual-20789.json")) {
        match tdh.apply_residual(&t) {
            Ok(Some(n)) => {
                eprintln!("[execute] note: {n}");
                rep.workarounds.push(n);
            }
            Ok(None) => eprintln!("[execute] note: tdh-residual-20789.json present but not applied (MEME_NO_RESIDUAL=1, or the table / account does not match exactly)"),
            Err(e) => eprintln!("[execute] note: tdh-residual-20789.json unreadable: {e}"),
        }
    }
    if let Some(n) = tdh.apply_residual_20790() {
        eprintln!("[execute] note: {n}");
        rep.workarounds.push(n);
    }
    for d in leaves.days().into_iter().filter(|d| leaves.is_unverified(*d)) {
        rep.workarounds.push(format!("leaves_unverified: derived_not_checked_against_chain (wallet leaves of day {d} do not hash to the chain's wallet_root)"));
        eprintln!("[execute] note: wallet leaves of day {d} are derived from public Ethereum data and do NOT hash to the chain's wallet_root (derived_not_checked_against_chain): a root mismatch caused by the rating or vote scan of that day may be this table's, not the executor's");
    }
    let mut derived: BTreeMap<u32, Option<Vec<u8>>> = BTreeMap::new();
    // the real commits are a diagnostic only (writes_equal, the first differing write); `no_borrowed` does not even load them
    let real = if o.no_borrowed { BTreeMap::new() } else { real_commits(&sf, first, o.to)? };
    // the rule-6 import (blocks 43511..=43647): its file is not archived, the unit content is read from the export's state log when it holds those commits
    let import = if o.no_borrowed {
        None
    } else if std::env::var_os(crate::import_file::ENV).is_some() {
        // MEME_IDENTITIES_FILE names the Identities v1 file: it wins over the state log, so a run with both is a run from the file (the cross-check of docs/EXECUTOR.md 15p)
        crate::import_file::load(&[])?
    } else {
        match crate::predict_import::ImportOracle::load(&sf)? {
            Some(x) => Some(x),
            // no state log: <data dir>/genesis/identities, checked against the schedule's importFileHash
            None => crate::import_file::load(&[sf.clone(), o.data.clone()])?,
        }
    };
    // the rule-7 waves import (blocks 46,328..=46,338, kind 2): its file is `MEME_WAVES_FILE` or `<data dir>/genesis/waves`, checked against the schedule's 0x0660 and, when the
    // Identities v1 file is there too, against rules 2 and 3; without it the block 46,328 is the named gap it always was (a root mismatch from there on)
    let waves = crate::waves_file::load(&[sf.clone(), o.data.clone()])?;
    crate::handle_fix_import::load_from_env();
    if let Some(p) = &waves {
        eprintln!("[execute] waves import file loaded: {} units, {} sections with units, keccak256 {}", p.count(), p.sections().iter().filter(|n| **n > 0).count(), hex::encode(p.file_hash()));
    }
    let mut parent_slot: Option<u64> = DiskView(&disk).scan(&[0x0a, 0x06]).into_iter().filter(|(k, _)| k.len() == 10).map(|(k, _)| u64::from_be_bytes(k[2..10].try_into().unwrap())).max();
    // a snapshot start: the slot of the snapshot's own block (canonical-chain.txt: `height slot root`) is exact; the highest 0a06 key is only a guess (a snapshot of a
    // later rule holds no 0a06 rows, and `predict` then leaves every slot-dependent family out)
    if o.snapshot.is_some() {
        if let Ok(t) = std::fs::read_to_string(o.data.join("canonical-chain.txt")) {
            let slot = t.lines().filter(|l| !l.starts_with('#')).filter_map(|l| { let mut p = l.split_whitespace(); Some((p.next()?.parse::<u64>().ok()?, p.next()?.parse::<u64>().ok()?)) }).find(|(h, _)| *h == snap).map(|x| x.1);
            if let Some(sl) = slot {
                if parent_slot != Some(sl) {
                    eprintln!("[execute] note: parent slot {sl} (canonical-chain.txt, block {snap}); the state's highest 0a06 slot was {parent_slot:?}");
                }
                parent_slot = Some(sl);
            }
        }
    }
    let mut trace = String::new();
    // (height, block root, header state root) of the last block that matched; `dirty`: a block was applied whose root did not match
    let mut last_ok: Option<(u64, B32, B32)> = None;
    let mut prev_words_slot: Option<Vec<(&'static str, String)>> = None;
    let mut dirty = false;
    let mut last_rule: Option<u32> = None;
    // teacher-forced differential (src/teacher.rs, docs/DIFF-60141-TIP.md): EXEC_TEACHER = the official write sets, EXEC_TEACHER_OUT = one JSON line per block
    let mut teacher = match std::env::var("EXEC_TEACHER") {
        Ok(p) => Some(crate::teacher::TeacherFeed::open(Path::new(&p))?),
        Err(_) => None,
    };
    let mut tf_out = match std::env::var("EXEC_TEACHER_OUT") {
        Ok(p) => Some(std::io::BufWriter::new(std::fs::File::create(p)?)),
        Err(_) => None,
    };
    let mut tf_beside_err = false;
    for h in first..=o.to {
        let mut tf_note: Option<(&'static str, String)> = None;
        let mut tf_line: Option<serde_json::Value> = None;
        let off = match teacher.as_mut() {
            Some(t) => match t.next()? {
                Some(r) if r.height == h => Some(r),
                Some(r) => bail!("EXEC_TEACHER: the official dump holds block {} where block {h} is next", r.height),
                None => break,
            },
            None => None,
        };
        let Some(c) = chain.get(&h) else {
            rep.first_divergence = Some(Divergence { height: h, kind: format!("no data: no canonical block {h} in the archive"), family: String::new(), key: String::new(), predicted: None, real: None, detail: format!("the archive's block data ends before {h} (canonical-chain.txt and bodies-all/*.gz); ingest a fresh chain export (scripts/export_chain_mac.sh, docs/EXPORT-MAC.md) and re-run") });
            break;
        };
        let hdr: Header = parse_header(&c.header)?;
        let body = parse_body(&c.body)?;
        if let (Some(day), true) = (missing_tdh_day(&body, &tdh), teacher.is_some()) {
            tf_note = Some(("unsupported", format!("no TDH account weights of day {day} in this run (our tables)")));
        } else if let Some(day) = missing_tdh_day(&body, &tdh) {
            rep.first_divergence = Some(Divergence { height: h, kind: format!("no data: TDH weights of day {day}"), family: String::new(), key: String::new(), predicted: None, real: None, detail: format!("block {h} applies the day-{day} TDH item; {} (tables loaded: {:?})", crate::day_roll::weights_need(day), tdh.days()) });
            break;
        }
        for (day, item) in daily_items(&body) {
            if std::env::var("EXEC_TDH_DUMP").is_ok() {
                let dv = derived.entry(day).or_insert_with(|| derived_item(&o.data, day)).clone();
                for l in tdh_dump_lines(h, day, item, &tdh, &leaves, dv.as_deref(), &dw) {
                    eprintln!("{l}");
                }
            }
            if let Some(d) = derived.entry(day).or_insert_with(|| derived_item(&o.data, day)) {
                rep.derived_item_checks.push(DerivedItemCheck { height: h, day, equal: d.as_slice() == item });
            }
        }
        crate::block_end::SKIPPED_UNCODED.lock().unwrap().clear();
        crate::block_end::ETH_LEAVES.lock().unwrap().clear();
        let predicted = if tf_note.is_some() {
            Ok((Vec::new(), None))
        } else {
            let view = DiskView(&disk);
            let cx = Ctx { rosters: &rosters, dw: &dw, parent_slot, tdh: Some(&tdh), seq: Some(h), import: import.as_ref(), waves: waves.as_ref(), fee_cover: o.fee_cover, guess: o.guess, leaves: Some(&leaves) };
            predict_tx(&c.body, &view, &cx)
        };
        let tf_skipped: Vec<String> = { let mut v = std::mem::take(&mut *crate::block_end::SKIPPED_UNCODED.lock().unwrap()); v.sort(); v.dedup(); v };
        // EXEC_RU_AUTO=1 [diagnostic]: a single-transaction block whose model RU differs from the header's is predicted again with the header's RU (the delta is printed), so a replay passes
        // the blocks whose RU the model misses and shows the next independent failure; the blocks are listed at the end of the run
        let predicted = match predicted {
            Ok((ops, Some(r))) if std::env::var("EXEC_RU_AUTO").is_ok() && !r.results.is_empty() && hdr.resources.iter().find(|x| x.0 == 2).is_some_and(|x| x.1 != r.used_ru) => {
                let real = hdr.resources.iter().find(|x| x.0 == 2).map(|x| x.1).unwrap_or(0);
                let d = real as i64 - r.used_ru as i64;
                eprintln!("[execute] EXEC_RU_AUTO: block {h} RU model {} header {} (delta {d:+}), predicted again with the header's RU", r.used_ru, real);
                crate::tx_exec::RU_AUTO.lock().unwrap().insert(h, d);
                crate::tx_exec::RU_AUTO_USED.lock().unwrap().remove(&h);
                crate::block_end::ETH_LEAVES.lock().unwrap().clear();
                let view = DiskView(&disk);
                let cx = Ctx { rosters: &rosters, dw: &dw, parent_slot, tdh: Some(&tdh), seq: Some(h), import: import.as_ref(), waves: waves.as_ref(), fee_cover: o.fee_cover, guess: o.guess, leaves: Some(&leaves) };
                let _ = ops;
                predict_tx(&c.body, &view, &cx)
            }
            other => other,
        };
        let (mut ops, txr): (Vec<Op>, Option<TxReport>) = match predicted {
            Ok(x) => x,
            // a transaction the spec does not define (or one that makes the block invalid) stops the run with a named reason, not an error
            Err(e) => match e.chain().find_map(|c| c.downcast_ref::<Unsupported>().map(|u| u.to_string()).or_else(|| c.downcast_ref::<InvalidTx>().map(|u| u.to_string()))) {
                Some(kind) if teacher.is_some() => {
                    tf_note = Some((if kind.starts_with("unsupported") { "unsupported" } else { "invalid" }, kind));
                    (Vec::new(), None)
                }
                Some(kind) => {
                    rep.first_divergence = Some(Divergence { height: h, kind, family: String::new(), key: String::new(), predicted: None, real: None, detail: format!("block {h}: section 6 (see docs/EXECUTOR.md, Transactions)") });
                    break;
                }
                None if teacher.is_some() => {
                    tf_note = Some(("error", format!("{e:#}")));
                    (Vec::new(), None)
                }
                None => return Err(e.context(format!("block {h}"))),
            },
        };
        // Known real numbers of this block (`block_facts`, docs/EXECUTOR.md 14zm; blocks 49,196..=49,230): compared with the predicted write set BEFORE it is applied. A difference is printed as numbers
        // (real vs predicted), then the roll's work budget is swept: which `already used` delta (and whether the off-roster step counts) makes every known fact equal.
        if crate::block_facts::has(h) {
            let (nf, diffs) = crate::block_facts::check(h, &ops);
            if diffs.is_empty() {
                eprintln!("[facts {h}] {nf} known real values of this block equal");
            } else {
                eprintln!("[facts {h}] {} of {nf} known real values DIFFER:", diffs.len());
                for d in &diffs {
                    eprintln!("[facts {h}]   {d}");
                }
                if std::env::var("EXEC_FACTS_NO_SWEEP").is_err() {
                    crate::block_facts::QUIET.store(true, std::sync::atomic::Ordering::Relaxed);
                    let mut run = |delta: i64, no_off: bool| -> Option<usize> {
                        *crate::block_facts::SWEEP.lock().unwrap() = Some((h, delta, no_off));
                        let view = DiskView(&disk);
                        let cx = Ctx { rosters: &rosters, dw: &dw, parent_slot, tdh: Some(&tdh), seq: Some(h), import: import.as_ref(), waves: waves.as_ref(), fee_cover: o.fee_cover, guess: o.guess, leaves: Some(&leaves) };
                        predict_tx(&c.body, &view, &cx).ok().map(|(p, _)| crate::block_facts::check(h, &p).1.len())
                    };
                    for no_off in [false, true] {
                        let (mut lo, mut hi, mut best): (Option<i64>, Option<i64>, (usize, i64)) = (None, None, (usize::MAX, 0));
                        for delta in (-300_000i64..=300_000).step_by(500) {
                            if let Some(n) = run(delta, no_off) {
                                if n < best.0 {
                                    best = (n, delta);
                                }
                                if n == 0 {
                                    lo = lo.or(Some(delta));
                                    hi = Some(delta);
                                }
                            }
                        }
                        let what = if no_off { "off-roster step left out of the roll's used work" } else { "off-roster step counted (the current model)" };
                        match (lo, hi) {
                            (Some(l), Some(hh)) => eprintln!("[facts-sweep {h}] {what}: every known fact equal for used-work delta {l}..={hh} (step 500)"),
                            _ => eprintln!("[facts-sweep {h}] {what}: no delta in -300000..=300000 makes every fact equal; fewest differences {} at delta {}", best.0, best.1),
                        }
                    }
                    *crate::block_facts::SWEEP.lock().unwrap() = None;
                    crate::block_facts::QUIET.store(false, std::sync::atomic::Ordering::Relaxed);
                    // the baseline breakdown (walk / off-roster / bindings / roll work and the steps taken), numbers only
                    crate::block_facts::BREAKDOWN.store(true, std::sync::atomic::Ordering::Relaxed);
                    let view = DiskView(&disk);
                    let cx = Ctx { rosters: &rosters, dw: &dw, parent_slot, tdh: Some(&tdh), seq: Some(h), import: import.as_ref(), waves: waves.as_ref(), fee_cover: o.fee_cover, guess: o.guess, leaves: Some(&leaves) };
                    let _ = predict_tx(&c.body, &view, &cx);
                    crate::block_facts::BREAKDOWN.store(false, std::sync::atomic::Ordering::Relaxed);
                }
            }
        }
        // diagnostic (default off): this block's write set as JSON lines [key_hex, value_hex|null] for `meme-node ops-vs-snapshot` (EXEC_OPS_DUMP_H, EXEC_OPS_DUMP = file)
        if let (Ok(f), Some(at)) = (std::env::var("EXEC_OPS_DUMP"), std::env::var("EXEC_OPS_DUMP_H").ok().and_then(|x| x.parse::<u64>().ok())) {
            if at == h {
                let text: String = ops.iter().map(|(k, v)| format!("{}\n", serde_json::json!([hex::encode(k), v.as_ref().map(hex::encode)]))).collect();
                std::fs::write(f, text)?;
            }
        }
        // diagnostic (default off, docs/EXECUTOR.md 15i): EXEC_DAYROLL_DUMP=<from>-<to> (or `1` = 52085-52090) prints, for each block of the range, the predicted post-block value of the day-roll singleton rows and of
        // every checkpoint / off-roster row the block writes (key and value hex, `=` = unchanged row of the store, `put` / `del` = this block's write), numbers only. The Mac compares them with the next kept snapshot
        // after the range through `meme-node ops-vs-snapshot` (same keys).
        if let Ok(spec) = std::env::var("EXEC_DAYROLL_DUMP") {
            let (lo, hi) = match spec.split_once('-').and_then(|(a, b)| Some((a.parse::<u64>().ok()?, b.parse::<u64>().ok()?))) {
                Some(r) => r,
                None => (52_085, 52_090),
            };
            if h >= lo && h <= hi {
                let view = DiskView(&disk);
                let singles: [(&str, &[u8]); 9] = [("0001", &[0x00, 0x01]), ("0708", &[0x07, 0x08]), ("0709", &[0x07, 0x09]), ("0612", &[0x06, 0x12]), ("0611", &[0x06, 0x11]), ("0c16", &[0x0c, 0x16]), ("0910", &[0x09, 0x10]), ("091f", &[0x09, 0x1f]), ("010d", &[0x01, 0x0d])];
                for (name, k) in singles {
                    match ops.iter().find(|(ok, _)| ok.as_slice() == k) {
                        Some((_, Some(v))) => eprintln!("[dayroll-dump {h}] {name} put {}", hex::encode(v)),
                        Some((_, None)) => eprintln!("[dayroll-dump {h}] {name} del"),
                        None => match view.get(k) {
                            Some(v) => eprintln!("[dayroll-dump {h}] {name} = {}", hex::encode(v)),
                            None => eprintln!("[dayroll-dump {h}] {name} absent"),
                        },
                    }
                }
                for (k, v) in ops.iter() {
                    let fam = u16::from_be_bytes([k[0], k[1]]);
                    if matches!(fam, 0x0c18 | 0x0c19 | 0x0916 | 0x091d | 0x091e | 0x0917 | 0x0914 | 0x0915 | 0x0920 | 0x0911) {
                        match v {
                            Some(v) => eprintln!("[dayroll-dump {h}] {} put {}", hex::encode(k), hex::encode(v)),
                            None => eprintln!("[dayroll-dump {h}] {} del", hex::encode(k)),
                        }
                    }
                }
            }
        }
        if let Some(off) = off.as_ref() {
            let pre = |k: &[u8]| disk.get(k).ok().flatten();
            let hdr_div = tx_header_check(h, &hdr, txr.as_ref());
            let ours_n = crate::teacher::normalise(&ops, &pre);
            let off_n = crate::teacher::normalise(&off.ops, &pre);
            let d = crate::teacher::compare(&ours_n, &off_n, 6);
            // EXEC_TEACHER_DUMP=<height>: the full keys and values of every row that differs, on stderr (a diagnostic of the differential; nothing else reads it)
            if std::env::var("EXEC_TEACHER_DUMP").ok().and_then(|v| v.parse::<u64>().ok()) == Some(h) {
                let ks: std::collections::BTreeSet<&Vec<u8>> = ours_n.keys().chain(off_n.keys()).collect();
                for k in ks { if ours_n.get(k) != off_n.get(k) { eprintln!("[teacher-dump] {h} key {} official {:?} ours {:?}", hex::encode(k), off_n.get(k).map(|v| v.as_ref().map(hex::encode)), ours_n.get(k).map(|v| v.as_ref().map(hex::encode))); } }
            }
            // diagnostic (local only, stderr): EXEC_TEACHER_DIFF_H=h1,h2,.. prints each differing row of those blocks: family, category, key / values hex (public chain data; never written to EXEC_TEACHER_OUT)
            if let Ok(l) = std::env::var("EXEC_TEACHER_DIFF_H") {
                if l.split(',').any(|x| x.trim().parse::<u64>().ok() == Some(h)) {
                    let keys: std::collections::BTreeSet<&Vec<u8>> = ours_n.keys().chain(off_n.keys()).collect();
                    let hx = |v: &Option<Option<Vec<u8>>>| match v { None => "-".to_string(), Some(None) => "del".to_string(), Some(Some(b)) => hex::encode(b) };
                    for k in keys {
                        let (a, b) = (off_n.get(k).cloned(), ours_n.get(k).cloned());
                        if a != b {
                            eprintln!("[tf-diff {h}] {} official {} ours {}", hex::encode(k), hx(&a), hx(&b));
                        }
                    }
                }
            }
            let body_p = parse_body(&c.body)?;
            let status = if off.status == 2 {
                "official-stopped"
            } else if let Some((s, _)) = &tf_note {
                s
            } else if !d.equal() {
                "diff"
            } else if hdr_div.is_some() {
                "ru-diff"
            } else {
                "ok"
            };
            let msg = match (&tf_note, off.status, &hdr_div) {
                (Some((_, m)), _, _) => m.clone(),
                (_, 2, _) => off.err.clone(),
                (_, _, Some(dv)) => format!("{}: ours {:?} header {:?}", dv.kind, dv.predicted, dv.real),
                _ => String::new(),
            };
            let ru = |id: u8| hdr.resources.iter().find(|x| x.0 == id).map(|x| x.1);
            tf_line = Some(serde_json::json!({
                "h": h, "rule": hdr.rule, "status": status, "msg": msg.chars().take(300).collect::<String>(),
                "ops": crate::teacher::op_types(&body_p), "dayroll": !daily_items(&body_p).is_empty(),
                "official_root_ok": off.status == 0, "n_ours": d.n_ours, "n_official": d.n_official,
                "fams": d.json_fams(), "sig": d.signature(), "ex": d.examples,
                "ru_ours": txr.as_ref().map(|r| r.used_ru), "ru_header": ru(2), "skipped_steps": tf_skipped,
            }));
            if off.status != 2 {
                // the official write set is the state the next block starts from
                ops = off.ops.clone();
            }
        } else if let Some(d) = tx_header_check(h, &hdr, txr.as_ref()) {
            rep.first_divergence = Some(d);
            break;
        }
        rep.tx_blocks += txr.is_some() as u64;
        rep.txs += txr.as_ref().map_or(0, |r| r.results.len() as u64);
        let writes_equal = real.get(&h).map(|r| diff_writes(h, &ops, r).is_none()).unwrap_or(false);
        rep.writes_equal += writes_equal as u64;
        rep.ops_applied += ops.len() as u64;
        if let (Ok(tp), Some(th_h)) = (std::env::var("EXEC_TRY"), std::env::var("EXEC_TRY_H").ok().and_then(|x| x.parse::<u64>().ok())) {
            if th_h == h {
                try_variants(&mut disk, &tp, &ops, &hdr, &c.body, &th, &td, &b32, &sched)?;
            }
        }
        // EXEC_ADOPT_AT=<h> EXEC_ADOPT_SNAP=<snapshot of a LATER height> [diagnostic, INF]: block h is applied with the snapshot's value for every key its predicted write set touches (a put of a key the
        // snapshot lacks stays ours, a delete stays a delete), and for every snapshot row of the families in EXEC_ADOPT_FAMILIES (csv of 4-hex, default none) that differs from the store. A row that
        // a block after h changes again holds that later value, so the roots right after h can still mismatch; what the mode shows is the first block whose mismatch is NOT 54,114's propagation.
        let ops = if std::env::var("EXEC_ADOPT_AT").ok().and_then(|x| x.parse::<u64>().ok()) == Some(h) {
            match adopt_at(&disk, &ops) {
                Ok(o) => o,
                Err(e) => { eprintln!("[adopt-at] {e:#}"); ops }
            }
        } else {
            ops
        };
        disk.apply_commit(h, &ops)?;
        parent_slot = Some(hdr.slot);
        // roster(D+1), written by the 22:00 fix of this block, is rebuilt from the new state (keys of 0c13 state 1 with a weighted candidate)
        for (k, v) in &ops {
            if k.len() == 6 && k[0] == 0x0c && k[1] == 0x17 && v.is_some() {
                let d = u32::from_be_bytes(k[2..6].try_into().unwrap()) as u64;
                if let (false, Some(prev)) = (rosters.contains_key(&d), rosters.get(&(d - 1))) {
                    let (ids, w) = crate::state_predict::derive_roster_next_l(&DiskView(&disk), prev, GENESIS_MS + hdr.slot * SLOT_MS, Some(&leaves));
                    rosters.insert(d, ids);
                    dw.insert(d, w);
                }
            }
        }
        // teacher mode: the roster list the official 22:00 fix produced replaces ours, so a different list (the line says so) does not turn later blocks into noise
        if let Some(off) = off.as_ref() {
            for (day, ent) in &off.fixes {
                let mut ids: Vec<B32> = ent.iter().map(|e| e.0).collect();
                ids.sort();
                let w: BTreeMap<B32, u64> = ent.iter().map(|e| (e.0, e.1)).collect();
                let act: BTreeMap<B32, u64> = ent.iter().map(|e| (e.0, if e.3 { e.1 } else { 0 })).collect();
                let mut ours_ids = rosters.get(&(*day as u64)).cloned().unwrap_or_default();
                ours_ids.sort();
                let same = ours_ids == ids && dw.get(&(*day as u64)).is_some_and(|x| x.w == w && x.act == act);
                if let Some(l) = tf_line.as_mut() {
                    let od = dw.get(&(*day as u64));
                    let only_off = ids.iter().filter(|k| ours_ids.binary_search(k).is_err()).count();
                    let only_ours = ours_ids.iter().filter(|k| ids.binary_search(k).is_err()).count();
                    let w_diff = od.map_or(0, |x| w.iter().filter(|(k, v)| x.w.get(*k).is_some_and(|y| y != *v)).count());
                    let a_diff = od.map_or(0, |x| act.iter().filter(|(k, v)| x.act.get(*k).is_some_and(|y| y != *v)).count());
                    l["roster_fix"] = serde_json::json!({"day": day, "keys_official": ids.len(), "keys_ours": ours_ids.len(), "only_official": only_off, "only_ours": only_ours, "weight_differs": w_diff, "active_differs": a_diff, "ours_equal": same});
                }
                if std::env::var("EXEC_TEACHER_DIFF_H").is_ok_and(|l| l.split(',').any(|x| x.trim().parse::<u64>().ok() == Some(h))) && !same {
                    let view = DiskView(&disk);
                    for k in ours_ids.iter().filter(|k| ids.binary_search(k).is_err()) {
                        let k13 = [vec![0x0c, 0x13], k.to_vec()].concat();
                        let v13 = view.get(&k13);
                        let acct = v13.as_ref().and_then(|v| v.get(4..36)).map(|a| a.to_vec());
                        let v12 = acct.as_ref().and_then(|a| view.get(&[vec![0x0c, 0x12], a.clone()].concat()));
                        eprintln!("[tf-roster {h}] only-ours key {} 0c13 {} 0c12 {}", hex::encode(k), v13.map(hex::encode).unwrap_or_default(), v12.map(hex::encode).unwrap_or_default());
                        if let Some(a) = &acct {
                            let mut n = 0;
                            for (kk, vv) in view.scan(&[0x0c, 0x13]) { if kk.len() == 34 && vv.len() > 86 && vv[4..36] == a[..] { n += 1; eprintln!("[tf-roster {h}]   acct key {} state {} share {}", hex::encode(&kk[2..]), vv[86], u16::from_be_bytes([vv[84], vv[85]])); } }
                            let _ = n;
                        }
                    }
                }
                rosters.insert(*day as u64, ids);
                dw.insert(*day as u64, DayW { w, act });
            }
        }
        if let Err(e) = fold_beside(&mut th, &mut td, &mut b32, h, &body) {
            // teacher mode only: the Beside lists (history leaf of the block's tx ids) are not part of the write-set comparison; a block whose tx ids our codec cannot form leaves them stale
            if teacher.is_none() {
                return Err(e);
            }
            tf_beside_err = true;
            if let Some(l) = tf_line.as_mut() {
                l["beside_error"] = serde_json::json!(format!("{e:#}").chars().take(160).collect::<String>());
            }
        }
        // slots 11 and 15 of the commitment: the head's lists are kept beside the state (`ethItemAcc`, the outbox's list), the roots are read from the state after the block
        for leaf in std::mem::take(&mut *crate::block_end::ETH_LEAVES.lock().unwrap()) {
            eth_acc.push(leaf);
        }
        let slots = {
            let rule_now = crate::fork_table::rule_at_slot(hdr.slot);
            let get = |k: &[u8]| disk.get(k).ok().flatten();
            match crate::block_end::commitment_slots(&get, rule_now, &eth_acc, &mut outbox_acc) {
                Ok(x) => x,
                Err(e) if teacher.is_some() => {
                    tf_beside_err = true;
                    if let Some(l) = tf_line.as_mut() {
                        l["beside_error"] = serde_json::json!(format!("{e}").chars().take(160).collect::<String>());
                    }
                    ([0; 32], [0; 32])
                }
                Err(e) => {
                    rep.first_divergence = Some(Divergence { height: h, kind: format!("{e}"), family: String::new(), key: String::new(), predicted: None, real: None, detail: format!("block {h}: commitment slots 11 / 15") });
                    break;
                }
            }
        };
        let ((t1, n1), (t2, n2)) = disk.roots()?;
        let slot_start_ms = GENESIS_MS + SLOT_MS * hdr.slot;
        let day = day_of_ms(slot_start_ms);
        let roster = |d: u32| disk.get(&[&[0x0c, 0x17][..], &d.to_be_bytes()].concat()).ok().flatten().map(|v| -> B32 { v[4..36].try_into().unwrap() });
        let (rd, rd1, nd) = match (roster(day), roster(day + 1)) {
            (Some(r), Some(r1)) => (r, r1, ((day as u64 + 1) * 86_400_000 - GENESIS_MS) / SLOT_MS),
            (Some(r), None) => (r, [0; 32], 0),
            (None, _) => bail!("block {h}: no roster record for day {day}"),
        };
        let rule = sched.iter().filter(|e| e.a <= hdr.slot).map(|e| e.version).max().unwrap_or(1);
        let words = Words {
            r: NETWORK_ID,
            tree1: t1,
            tree2: t2,
            b80: b32,
            tdh: listacc_root("6529.TdhCycleAcc.v1", td.count, &td.peaks),
            roster_d: rd,
            roster_d1: rd1,
            txh: listacc_root("6529.TxHistory.v2", th.count, &th.peaks),
            sched: schedule_root(&sched, hdr.slot),
            height: h,
            slot_start_ms,
            epoch: hdr.slot / 8,
            next_day_slot: nd,
            rule,
        };
        // A header whose rule is newer than every activated schedule entry (rule 8 from block 49159, slot 53280): the entry is in no binary we hold (0.29.0 knows versions 1..7), so
        // candidates for it are tried against the header's state root (the tree roots are right, only the rule word and the schedule root move). [INF] until one matches.
        let words = if hdr.rule > rule && commitment_s(&slots, &words) != hdr.state_root {
            let mut chosen = None;
            // the rule word alone (no new schedule entry), then the candidate entries
            let alone = Words { rule: hdr.rule, ..words };
            if commitment_s(&slots, &alone) == hdr.state_root {
                chosen = Some(("rule word only, schedule unchanged".to_string(), sched.clone(), alone));
            }
            for (vn, v) in rule_next_candidates(&sched, hdr.rule, hdr.slot) {
                let r2 = v.iter().filter(|e| e.a <= hdr.slot).map(|e| e.version).max().unwrap_or(1);
                let w2 = Words { sched: schedule_root(&v, hdr.slot), rule: r2, ..words };
                if chosen.is_none() && commitment_s(&slots, &w2) == hdr.state_root {
                    chosen = Some((vn, v, w2));
                    break;
                }
            }
            match chosen {
                Some((vn, v, w2)) => {
                    eprintln!("[execute] rule-{} schedule entry candidate `{vn}` reproduces the header state root of block {h} (INF: the entry is in no binary)", hdr.rule);
                    sched = v;
                    w2
                }
                None => {
                    eprintln!(
                        "[execute] no rule-{} schedule entry candidate matched block {h}; words: rule {} height {} slot_start_ms {} epoch {} tree1 {} tree2 {} b80 {} tdh {} roster_d {} roster_d1 {} next_day_slot {} txh {} sched {} header_state_root {}",
                        hdr.rule, words.rule, words.height, words.slot_start_ms, words.epoch, hex::encode(words.tree1), hex::encode(words.tree2), hex::encode(words.b80), hex::encode(words.tdh), hex::encode(words.roster_d), hex::encode(words.roster_d1), words.next_day_slot, hex::encode(words.txh), hex::encode(words.sched), hex::encode(hdr.state_root)
                    );
                    words
                }
            }
        } else {
            words
        };
        let words = if h == first && !variants.is_empty() && commitment_s(&slots, &words) != hdr.state_root {
            let mut chosen = None;
            for (vn, v) in variants.iter() {
                let w2 = Words { sched: schedule_root(v, hdr.slot), ..words };
                if commitment_s(&slots, &w2) == hdr.state_root {
                    chosen = Some((vn.clone(), v.clone(), w2));
                    break;
                }
            }
            if chosen.is_none() {
                // public commitment words (roots, no state content) so the schedule word can be searched offline: commitment(words) must equal the header root
                eprintln!(
                    "[execute] no schedule variant matched block {h} ({} tried); words: rule {} height {} slot_start_ms {} epoch {} tree1 {} tree2 {} b80 {} tdh {} roster_d {} roster_d1 {} next_day_slot {} txh {} sched(variant 1) {} header_state_root {}",
                    variants.len(), words.rule, words.height, words.slot_start_ms, words.epoch, hex::encode(words.tree1), hex::encode(words.tree2), hex::encode(words.b80), hex::encode(words.tdh), hex::encode(words.roster_d), hex::encode(words.roster_d1), words.next_day_slot, hex::encode(words.txh), hex::encode(words.sched), hex::encode(hdr.state_root)
                );
            }
            if chosen.is_none() {
                third_tree_experiment(&disk, &words, &variants, &hdr.state_root, hdr.slot)?;
            }
            match chosen {
                Some((vn, v, w2)) => {
                    eprintln!("[execute] rule-7 schedule entry variant {vn} reproduces the header state root of block {h}");
                    sched = v;
                    w2
                }
                None => words,
            }
        } else {
            words
        };
        if o.trace.is_some() {
            trace.push_str(&trace_row(h, &hdr.state_root, &commitment_s(&slots, &words), &ops));
        }
        rep.executed += 1;
        last_rule = Some(words.rule as u32);
        let prev_words = prev_words_slot.replace(word_list(&words));
        rep.final_app_leaves = n1;
        rep.final_reg_leaves = n2;
        if commitment_s(&slots, &words) == hdr.state_root {
            rep.matched += 1;
            last_ok = Some((h, block_root(&hdr), hdr.state_root));
            if o.verbose {
                eprintln!("[execute] {h} ok, {} writes, state_root {}", ops.len(), hex::encode(hdr.state_root));
            }
        } else {
            // words diff: our commitment inputs at the mismatch, and which of them moved since the previous executed block (the header holds
            // only the root, so the real words are not known)
            {
                let now = word_list(&words);
                let moved: Vec<&str> = match &prev_words {
                    Some(p) => now.iter().zip(p.iter()).filter(|(a, b)| a.1 != b.1).map(|(a, _)| a.0).collect(),
                    None => Vec::new(),
                };
                eprintln!("[execute] ROOT MISMATCH at block {h}: words: {} header_state_root {} computed {}", now.iter().map(|(n, v)| format!("{n} {v}")).collect::<Vec<_>>().join(" "), hex::encode(hdr.state_root), hex::encode(commitment_s(&slots, &words)));
                eprintln!("[execute] words changed since the previous executed block: {}", if prev_words.is_some() { moved.join(",") } else { "(no previous block)".into() });
            }
            // predicted put / delete counts per family in the census format (`0701:p0/d1`), next to the spec census line of this height when MEME_SPEC_DATA holds it: a family whose counts differ is the cause
            {
                let mut fam: BTreeMap<u16, (u32, u32)> = BTreeMap::new();
                for (k, v) in &ops {
                    let e = fam.entry(u16::from_be_bytes([k[0], k[1]])).or_default();
                    if v.is_some() { e.0 += 1 } else { e.1 += 1 }
                }
                let pred: Vec<String> = fam.iter().map(|(f, (p, d))| format!("{f:04x}:p{p}/d{d}")).collect();
                eprintln!("[execute] {h} predicted writes by family: {}", pred.join(" "));
                if std::env::var("MEME_SPEC_DATA").is_err() { eprintln!("[execute] {h} census diagnostic off: set MEME_SPEC_DATA to the spec's data folder"); }
                if let Ok(dir) = std::env::var("MEME_SPEC_DATA") {
                    let f = std::path::Path::new(&dir).join("state-full/derived-census-family-counts-47660-47672-49503-51390.run20.tsv");
                    if !f.exists() { eprintln!("[execute] {h} census diagnostic: no file {} (MEME_SPEC_DATA must be the spec's data folder)", f.display()); }
                    if let Ok(t) = std::fs::read_to_string(f) {
                        if let Some(l) = t.lines().find(|l| l.split('\t').next() == Some(&h.to_string())) {
                            let cen: Vec<&str> = l.split('\t').nth(2).unwrap_or("").split(' ').collect();
                            let diff: Vec<String> = cen.iter().filter(|c| !pred.contains(&c.to_string())).map(|c| format!("census {c}")).chain(pred.iter().filter(|c| !cen.contains(&c.as_str())).map(|c| format!("predicted {c}"))).collect();
                            eprintln!("[execute] {h} census family counts {}: {}", if diff.is_empty() { "EQUAL".to_string() } else { "DIFFER".into() }, diff.join(", "));
                        }
                    }
                }
            }
            // diagnose: the first write that differs from the real commit; none means the state is right and a root word is wrong
            let d = real.get(&h).and_then(|r| diff_writes(h, &ops, r)).unwrap_or_else(|| Divergence {
                height: h,
                kind: "state_root".into(),
                family: String::new(),
                key: String::new(),
                predicted: Some(hex::encode(commitment_s(&slots, &words))),
                real: Some(hex::encode(hdr.state_root)),
                detail: if rule != hdr.rule {
                    format!("rule {rule} from the schedule, {} in the header", hdr.rule)
                } else if real.contains_key(&h) {
                    "writes equal the real commit; a non-trie word differs (Beside, roster root, schedule, epoch)".into()
                } else {
                    "no real commit for this height (past the export, no borrowed input available): a derived write or a root word differs".into()
                },
            });
            // fee-cover diagnosis (V48.6): every 0901 key that differs from the real commit, with whether its holder is the tx signer or the principal's anchor
            let mut d = d;
            if let (Some(r), Some(tr)) = (real.get(&h), txr.as_ref()) {
                let lines = crate::tx_exec::describe_fee_keys(&ops, r, &tr.fee_hints);
                if !lines.is_empty() {
                    let modes: Vec<String> = tr.fee_hints.iter().map(|x| format!("{:?}", x.mode)).collect();
                    eprintln!("[execute] {h} fee payer model {}; differing 0901 keys:", modes.join(","));
                    for l in &lines {
                        eprintln!("[execute]   {l}");
                    }
                    d.detail = format!("{}; fee payer model {}; 0901 diffs: {}", d.detail, modes.join(","), lines.join(" | "));
                }
            }
            if o.verbose && !real.contains_key(&h) {
                for (k, v) in &ops {
                    eprintln!("[execute] {h} write {} = {}", hex::encode(k), v.as_ref().map(hex::encode).unwrap_or_else(|| "delete".into()));
                }
            }
            dirty = true;
            if std::env::var("EXEC_CONTINUE").is_ok() {
                eprintln!("[execute] diverged at {h}, continuing (EXEC_CONTINUE){}", if real.contains_key(&h) { format!(": {} {} {} {}", d.kind, d.family, d.key, d.detail) } else { String::new() });
                if rep.first_divergence.is_none() {
                    rep.first_divergence = Some(d);
                }
            } else {
                rep.first_divergence = Some(d);
                break;
            }
        }
        if let (Some(mut l), Some(w)) = (tf_line.take(), tf_out.as_mut()) {
            l["ours_root_ok"] = serde_json::json!(!tf_beside_err && commitment_s(&slots, &words) == hdr.state_root);
            std::io::Write::write_all(w, format!("{l}\n").as_bytes())?;
        }
        if let (Ok(f), Some(at)) = (std::env::var("EXEC_DUMP_FAMILIES"), std::env::var("EXEC_DUMP_AT").ok().and_then(|x| x.parse::<u64>().ok())) {
            if at == h {
                let mut out = String::new();
                for kv in disk.range(&[], None)? {
                    let (k, v) = kv?;
                    let extra: Vec<Vec<u8>> = std::env::var("EXEC_DUMP_PFX").map(|x| x.split(',').filter_map(|p| hex::decode(p).ok()).collect()).unwrap_or_default();
                    if extra.iter().any(|p| k.starts_with(p)) || (extra.is_empty() && matches!(k.get(..2), Some([0x0c, 0x12] | [0x0c, 0x16] | [0x0c, 0x17] | [0x00, 0x01] | [0x09, 0x04] | [0x09, 0x02] | [0x09, 0x10]))) {
                        out.push_str(&format!("{} {}\n", hex::encode(&k), hex::encode(&v)));
                    }
                }
                std::fs::write(f, out)?;
            }
        }
    }
    if let Some(w) = tf_out.as_mut() {
        std::io::Write::flush(w)?;
    }
    // EXEC_DIFF_FINAL=<snapshot at the height the run ended on> (use with EXEC_CONTINUE): the final store against the real snapshot, by family, numbers only (no keys)
    if let Ok(sp) = std::env::var("EXEC_DIFF_FINAL") {
        for l in diff_store_vs_snapshot(&disk, Path::new(&sp))? {
            println!("{l}");
        }
    }
    if o.save_resume && !dirty {
        if let Some((height, root, state_root)) = last_ok.filter(|l| l.0 == disk.seq()) {
            disk.checkpoint()?;
            save_beside_lists(&o.state_dir, height, &eth_acc, &outbox_acc)?;
            Resume { height, block_root: root, state_root, th: th.clone(), td: td.clone(), b32, rosters: rosters.clone(), dw: dw.clone(), parent_slot }.save(&o.state_dir)?;
        }
    }
    rep.peak_rss_kb = peak_rss_kb().unwrap_or(0);
    rep.disk_bytes = disk.disk_bytes();
    rep.seconds = t0.elapsed().as_secs_f64();
    if let Some(p) = &o.trace {
        // deterministic gzip: fixed header (mtime 0, no name), fixed level
        let mut w = flate2::GzBuilder::new().mtime(0).write(std::fs::File::create(p)?, flate2::Compression::new(9));
        std::io::Write::write_all(&mut w, format!("{TRACE_HEADER}\n{trace}").as_bytes())?;
        w.finish()?;
    }
    if let Some(p) = &o.report {
        std::fs::write(p, serde_json::to_string_pretty(&rep)? + "\n")?;
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        let sm = rep.summary(o.to, last_ok.map(|l| l.0), last_rule, now);
        std::fs::write(p.with_file_name("summary.json"), serde_json::to_string_pretty(&sm)? + "\n")?;
    }
    Ok(rep)
}


/// The day rosters and key weights an executor start needs: the cached rosters plus `roster-current-<day>.json` for the days 20785..=20790 whose `0c17`
/// record the snapshot holds (`has_roster17(day)`).
pub fn rosters_for(data: &Path, sf: &Path, has_roster17: &dyn Fn(u64) -> bool) -> Result<(BTreeMap<u64, Vec<B32>>, BTreeMap<u64, DayW>)> {
    let (mut rosters, mut dw) = load_rosters(data, sf)?;
    for day in 20_785u64..=20_790 {
        if rosters.contains_key(&day) && dw.contains_key(&day) || !has_roster17(day) {
            continue;
        }
        if let Some(f) = first_existing(&[data.join(format!("roster-current-{day}.json")), crate_root().join(format!("testdata/consensus/roster-current-{day}.json"))]) {
            let rj: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(f)?)?;
            let kid = |k: &serde_json::Value| unhex32(k["key_id"].as_str()?).ok();
            let ids: Vec<B32> = rj["keys"].as_array().into_iter().flatten().filter_map(kid).collect();
            let w: BTreeMap<B32, u64> = rj["keys"].as_array().into_iter().flatten().filter_map(|k| Some((kid(k)?, k["weight"].as_str()?.parse().ok()?))).collect();
            let act: BTreeMap<B32, u64> = rj["keys"].as_array().into_iter().flatten().filter_map(|k| Some((kid(k)?, if k["active"].as_bool()? { k["weight"].as_str()?.parse().ok()? } else { 0 }))).collect();
            rosters.entry(day).or_insert(ids);
            dw.entry(day).or_insert(DayW { w, act });
        }
    }
    Ok((rosters, dw))
}

/// The snapshot's own `0c17[day]` record: root, key count, total weight, active weight X, first-day weight F.
pub struct ChainR17 {
    pub root: B32,
    pub n: usize,
    pub w: u64,
    pub x: u64,
    pub f: u64,
}

/// Days the data folder lacks: first from other runs' `exec-resume.json` files (key count and total weight must equal the snapshot's 0c17), then from the chain
/// folder's `lists/roster` (`rosters_from_chain`). `r17` holds (N, W) of every 0c17 record, `r17full` the whole record (only filled when a chain folder is given).
#[allow(clippy::too_many_arguments)]
fn borrow_rosters(view: Option<&dyn View>, rosters: &mut BTreeMap<u64, Vec<B32>>, dw: &mut BTreeMap<u64, DayW>, r17: &BTreeMap<u64, (usize, u64)>, r17full: &BTreeMap<u64, ChainR17>, votes_x: &BTreeMap<u64, std::collections::BTreeSet<B32>>, key_acct: &BTreeMap<B32, [u8; 20]>, t_last: &BTreeMap<[u8; 20], u64>, rosters_from: &[PathBuf], chain_dir: Option<&Path>) -> Result<Vec<String>> {
    let mut roster_notes = vec![];
    for f in rosters_from {
        let r = Resume::load_file(f).with_context(|| format!("--rosters-from {}", f.display()))?;
        for (d, ids) in r.rosters {
            let Some(w) = r.dw.get(&d) else { continue };
            if rosters.contains_key(&d) && dw.contains_key(&d) {
                continue;
            }
            match r17.get(&d) {
                Some(&(n, total)) if ids.len() == n && w.w.values().sum::<u64>() == total => {
                    roster_notes.push(format!("day {d}: roster of {n} keys, weight {total} taken from {} (equals the snapshot's 0c17)", f.display()));
                    rosters.insert(d, ids);
                    dw.insert(d, w.clone());
                }
                Some(&(n, total)) => roster_notes.push(format!("day {d}: roster in {} dropped: {} keys / weight {} but the snapshot's 0c17 says {n} / {total}", f.display(), ids.len(), w.w.values().sum::<u64>())),
                None => roster_notes.push(format!("day {d}: roster in {} not used: the snapshot has no 0c17 record for that day", f.display())),
            }
        }
    }
    if let Some(v) = view {
        roster_notes.extend(rosters_from_state(v, r17full, rosters, dw));
    }
    if let Some(cd) = chain_dir {
        roster_notes.extend(rosters_from_chain(cd, r17full, key_acct, t_last, votes_x, rosters, dw)?);
    }
    Ok(roster_notes)
}

/// What `rosters_from_chain` needs from a state: every 0c17 record, the 0c13 key -> account words, the 0c12 t_last of each account.
pub fn roster_inputs(view: &impl View) -> (BTreeMap<u64, (usize, u64)>, BTreeMap<u64, ChainR17>, BTreeMap<B32, [u8; 20]>, BTreeMap<[u8; 20], u64>) {
    let (mut r17, mut r17full, mut key_acct, mut t_last) = (BTreeMap::new(), BTreeMap::new(), BTreeMap::new(), BTreeMap::new());
    for (k, v) in view.scan(&[0x0c, 0x17]) {
        if k.len() == 6 && v.len() >= 100 {
            let d = u32::from_be_bytes(k[2..6].try_into().unwrap()) as u64;
            let rec = ChainR17 { root: v[4..36].try_into().unwrap(), n: u32::from_be_bytes(v[68..72].try_into().unwrap()) as usize, w: u64::from_be_bytes(v[76..84].try_into().unwrap()), x: u64::from_be_bytes(v[84..92].try_into().unwrap()), f: u64::from_be_bytes(v[92..100].try_into().unwrap()) };
            r17.insert(d, (rec.n, rec.w));
            r17full.insert(d, rec);
        }
    }
    for (k, v) in view.scan(&[0x0c, 0x13]) {
        if k.len() == 34 && v.len() == 92 {
            key_acct.insert(<B32>::try_from(&k[2..34]).unwrap(), <[u8; 20]>::try_from(&v[16..36]).unwrap());
        }
    }
    for (k, v) in view.scan(&[0x0c, 0x12]) {
        if k.len() == 34 && v.len() == 102 {
            t_last.insert(<[u8; 20]>::try_from(&k[14..34]).unwrap(), u64::from_be_bytes(v[94..102].try_into().unwrap()));
        }
    }
    (r17, r17full, key_acct, t_last)
}

/// The watcher's fallback (an optional read-only setting for the validator's folder): the missing day rosters of a state held in `disk`, from the folder's
/// `lists/roster` (either layout), checked as in `seed-kept`. `votes_x` = the roster roots the canonical votes seen name, by day. One note per file and per candidate day.
pub fn rosters_from_chain_folder(disk: &DiskState, chain: &Path, votes_x: &BTreeMap<u64, std::collections::BTreeSet<B32>>, rosters: &mut BTreeMap<u64, Vec<B32>>, dw: &mut BTreeMap<u64, DayW>) -> Result<Vec<String>> {
    let (_r17, r17full, key_acct, t_last) = roster_inputs(&DiskView(disk));
    rosters_from_chain(chain, &r17full, &key_acct, &t_last, votes_x, rosters, dw)
}

/// The validator's roster file (`chain/<id>/lists/roster/<day>-<hash>`, from the Mac's run39, read only): ASCII magic `6529ROST`, u16 BE version 1, u32 BE record count (14-byte
/// header), then `N` records of 122 bytes and a 32-byte footer. Record: key id 0..32, public key 32..80 (so 32..64 + 64..80), the account word 80..112 (12 zero bytes + the 20-byte
/// address), weight u64 BE 112..120, flags 120..122 = (first, active) [INF mapping: 0001 = active, 0100 = first; checked by recomputing the roster root, which must equal the
/// 0c17 root]. The first 120 bytes of a record are the `.ce` record's. None when it is not that format.
pub fn parse_rost(b: &[u8]) -> Option<Vec<crate::roster_derive::Entry>> {
    if b.len() < 46 || &b[..8] != b"6529ROST" || b[8..10] != [0, 1] {
        return None;
    }
    let n = u32::from_be_bytes(b[10..14].try_into().ok()?) as usize;
    if b.len() != 14 + 122 * n + 32 {
        return None;
    }
    Some((0..n).map(|i| {
        let r = &b[14 + 122 * i..14 + 122 * (i + 1)];
        crate::roster_derive::Entry { key_id: r[..32].try_into().unwrap(), account: r[80..112].try_into().unwrap(), weight: u64::from_be_bytes(r[112..120].try_into().unwrap()), first: r[120] != 0, active: r[121] != 0 }
    }).collect())
}

/// The store against a snapshot, row by row, reported by family (4-hex tag): rows only ours, only the snapshot's, and changed (lengths, first differing byte; for a 0901 balance both
/// u128 values and their difference). Keys are never printed, only the family tag and a rank inside it. Used with EXEC_CONTINUE after a divergence to see which rows our state
/// gets wrong at the height the run ends on [INF: the first wrong block is the earliest cause, later blocks can carry its error on].
pub fn diff_store_vs_snapshot(disk: &DiskState, snapshot: &Path) -> Result<Vec<String>> {
    let b = std::fs::read(snapshot)?;
    let raw = if b.starts_with(&[0x1f, 0x8b]) { read_gz(snapshot)? } else { b };
    let (seq, it) = snapshot_records(&raw)?;
    let theirs: BTreeMap<Vec<u8>, Vec<u8>> = it.collect();
    let mut ours: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    for kv in disk.range(&[], None)? {
        let (k, v) = kv?;
        ours.insert(k, v);
    }
    let mut out = vec![format!("diff-final: store at seq {}, snapshot at seq {seq}: {} rows ours, {} rows theirs", disk.seq(), ours.len(), theirs.len())];
    let fam = |k: &[u8]| hex::encode(&k[..k.len().min(2)]);
    let mut per: BTreeMap<String, (usize, usize, usize)> = BTreeMap::new();
    let mut lines = vec![];
    for (k, v) in &ours {
        match theirs.get(k) {
            None => per.entry(fam(k)).or_default().0 += 1,
            Some(t) if t != v => {
                per.entry(fam(k)).or_default().2 += 1;
                let at = v.iter().zip(t.iter()).position(|(a, b)| a != b).map(|i| i.to_string()).unwrap_or_else(|| "length".into());
                let bal = if k.starts_with(&[0x09, 0x01]) && v.len() == 20 && t.len() == 20 { let (a, b) = (u128::from_be_bytes(v[4..20].try_into().unwrap()), u128::from_be_bytes(t[4..20].try_into().unwrap())); format!("; balance ours {a}, snapshot {b}, snapshot - ours = {}", b as i128 - a as i128) } else { String::new() };
                lines.push(format!("changed {} ({} B ours, {} B theirs, first differing byte {at}{bal})", fam(k), v.len(), t.len()));
            }
            _ => {}
        }
    }
    for k in theirs.keys().filter(|k| !ours.contains_key(*k)) {
        per.entry(fam(k)).or_default().1 += 1;
    }
    for (f, (only_ours, only_theirs, changed)) in &per {
        out.push(format!("diff-final family {f}: {only_ours} only ours, {only_theirs} only in the snapshot, {changed} changed"));
    }
    lines.truncate(400);
    out.extend(lines);
    Ok(out)
}

fn name_hash_bytes(h: &str) -> Option<B32> {
    hex::decode(h).ok()?.try_into().ok()
}

/// A plain in-memory `View` over the few families a roster rebuild reads (0c12, 0c13, 0c15).
pub struct MemView(pub BTreeMap<Vec<u8>, Vec<u8>>);
impl View for MemView {
    fn get(&self, k: &[u8]) -> Option<Vec<u8>> {
        self.0.get(k).cloned()
    }
    fn scan(&self, pre: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
        self.0.range(pre.to_vec()..).take_while(|(k, _)| k.starts_with(pre)).map(|(k, v)| (k.clone(), v.clone())).collect()
    }
}

/// Day rosters rebuilt from the state itself (no outside file): for every day with a `0c17` record and no roster held, `derive_roster_next` is run on the state (keys of
/// 0c13 in state 1 whose account is a weighted 0c15 candidate, weights split by bps, first / active from the previous day's roster and 0c12 t_last at the 22:00 fix) and the
/// roster ROOT recomputed from it must equal the record's root. A state taken after the fix may have moved a weight or a candidate since: then the roster is not taken and the
/// note gives the derived N / W / X / F next to the record's, so the size of the drift is visible. Days ascending (a day's rebuild needs the day before).
pub fn rosters_from_state(view: &dyn View, r17: &BTreeMap<u64, ChainR17>, rosters: &mut BTreeMap<u64, Vec<B32>>, dw: &mut BTreeMap<u64, DayW>) -> Vec<String> {
    let mut notes = vec![];
    for (&day, rec) in r17 {
        if rosters.contains_key(&day) && dw.contains_key(&day) {
            continue;
        }
        let Some(prev) = rosters.get(&(day.wrapping_sub(1))).cloned() else {
            notes.push(format!("day {day}: not rebuilt from the state: the roster of day {} is not held", day.wrapping_sub(1)));
            continue;
        };
        let (ids, w) = crate::state_predict::derive_roster_next(view, &prev, day * 86_400_000 - 7_200_000);
        let acct = |id: &B32| -> Option<[u8; 20]> {
            let mut k = vec![0x0c, 0x13];
            k.extend(id);
            view.get(&k).and_then(|v| v.get(16..36).and_then(|a| a.try_into().ok()))
        };
        let prev_accts: std::collections::BTreeSet<[u8; 20]> = prev.iter().filter_map(&acct).collect();
        let mut es: Vec<crate::roster_derive::Entry> = ids.iter().filter_map(|id| {
            let a = acct(id)?;
            let mut a32 = [0u8; 32];
            a32[12..].copy_from_slice(&a);
            Some(crate::roster_derive::Entry { key_id: *id, account: a32, weight: *w.w.get(id)?, first: !prev_accts.contains(&a), active: w.act.get(id).is_some_and(|x| *x > 0) })
        }).collect();
        es.sort_by_key(|e| e.key_id);
        let (_, root, (n, _, wt, x, f)) = crate::roster_derive::roster_record(day as u32, &es);
        if root == rec.root && es.len() == ids.len() {
            notes.push(format!("day {day}: roster of {n} keys, weight {wt} rebuilt from the snapshot's own state (0c13 / 0c15 / 0c12); its root equals the snapshot's 0c17 root: exact"));
            rosters.insert(day, ids);
            dw.insert(day, w);
        } else {
            notes.push(format!("day {day}: NOT rebuilt from the state: derived N {n} W {wt} X {x} F {f}, record N {} W {} X {} F {} (the state moved since the 22:00 fix, or the rule differs)", rec.n, rec.w, rec.x, rec.f));
        }
    }
    notes
}

fn w_first(id: &B32, prev_accts: &std::collections::BTreeSet<[u8; 20]>, key_acct: &BTreeMap<B32, [u8; 20]>) -> bool {
    key_acct.get(id).is_none_or(|a| !prev_accts.contains(a))
}

/// The folders that hold roster files: `<chain>/lists/roster`, or (when `chain` is the validator's `chain/` and the data sits one level down) `<chain>/<id>/lists/roster`.
fn chain_roster_dirs(chain: &Path) -> Result<Vec<PathBuf>> {
    let direct = chain.join("lists").join("roster");
    if direct.is_dir() {
        return Ok(vec![direct]);
    }
    let mut v = vec![];
    for e in std::fs::read_dir(chain).with_context(|| format!("reading {}", chain.display()))? {
        let d = e?.path().join("lists").join("roster");
        if d.is_dir() {
            v.push(d);
        }
    }
    if v.is_empty() {
        bail!("no lists/roster under {} (give the validator's chain folder or its <id> subfolder)", chain.display());
    }
    v.sort();
    Ok(v)
}

/// The roster roots the votes of a body name: `(day of the vote's slot, field x)`.
pub fn vote_roots(body: &[u8], out: &mut BTreeMap<u64, std::collections::BTreeSet<B32>>) {
    let Ok(b) = parse_body(body) else { return };
    for s in b.sections.iter().filter(|s| s.0 == 3) {
        for it in &s.1 {
            if let Ok(v) = crate::votes::parse_vote(it) {
                out.entry(crate::consensus::model::day_of_slot(v.slot)).or_default().insert(v.x);
            }
        }
    }
}

/// Day rosters from the validator's own chain folder (`<chain>/lists/roster/*` or `<chain>/<id>/lists/roster/*`, read only): files of the roster-sync format
/// (`5307 0001`, day u32 at 4, roster root at 8..40, key count u32 at 40, then 152-byte records: key id 0..32, public key 32..80, weight u64 at 112..120). A file
/// is used for a day nothing else supplied. With a `0c17` record for the day in the snapshot: only when its root equals the record's root and its key count and
/// total weight equal N and W. Without one: only when its root is the field x of a vote of that day in the canonical blocks (`votes_x`), or, when no vote of
/// that day was scanned, taken and named UNVERIFIED (the first block's state root is then the check). The file has no `first` / `active` flags: `first` = the
/// key's account (0c13, from the snapshot) is not an account of the previous day's roster; `active` = not first and the account's t_last (0c12, as of the
/// snapshot) within 24 h before the 22:00 fix. With a 0c17 they are checked against its F and X, without one the roster root is recomputed from the derived
/// leaves and compared with the vote root: equal = exact, else the roster is still used and the note says the active weights are approximate [INF].
fn rosters_from_chain(chain: &Path, r17: &BTreeMap<u64, ChainR17>, key_acct: &BTreeMap<B32, [u8; 20]>, t_last: &BTreeMap<[u8; 20], u64>, votes_x: &BTreeMap<u64, std::collections::BTreeSet<B32>>, rosters: &mut BTreeMap<u64, Vec<B32>>, dw: &mut BTreeMap<u64, DayW>) -> Result<Vec<String>> {
    let mut notes = vec![];
    let dirs = chain_roster_dirs(chain)?;
    let mut files: Vec<PathBuf> = vec![];
    for dir in &dirs {
        for e in std::fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))? {
            let p = e?.path();
            if p.is_file() {
                files.push(p);
            }
        }
    }
    files.sort();
    notes.push(format!("chain folder {}: roster folder(s) {}, {} file(s)", chain.display(), dirs.iter().map(|d| d.display().to_string()).collect::<Vec<_>>().join(", "), files.len()));
    let mut found: BTreeMap<u64, Vec<(B32, u64)>> = BTreeMap::new();
    let mut rost: BTreeMap<u64, Vec<crate::roster_derive::Entry>> = BTreeMap::new();
    let (mut roots_by_day, mut name_roots): (BTreeMap<u64, B32>, BTreeMap<u64, B32>) = (BTreeMap::new(), BTreeMap::new());
    let mut file_days: BTreeMap<u64, usize> = BTreeMap::new();
    for p in &files {
        let b = std::fs::read(p)?;
        let (day, root, ents): (u64, B32, Vec<(B32, u64)>) = if let Some(r) = parse_rost(&b) {
            // the validator's own roster file ("6529ROST"): the day is in the file name `<day>-<64 hex>`, the root is recomputed from the records (exact flags)
            let name = p.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
            let Some(day) = name.split('-').next().and_then(|d| d.parse::<u64>().ok()) else {
                notes.push(format!("file {}: 6529ROST with {} records but the name is not <day>-<hash>: ignored", p.display(), r.len()));
                continue;
            };
            let mut es: Vec<crate::roster_derive::Entry> = r;
            es.sort_by_key(|e| e.key_id);
            let (_, root, (n, _, wsum, x, f)) = crate::roster_derive::roster_record(day as u32, &es);
            let footer = &b[b.len() - 32..];
            let name_hash = name.split('-').nth(1).unwrap_or("").to_string();
            notes.push(format!("file {name}: 6529ROST, {n} records, weight {wsum}, first weight {f}, active weight {x}; recomputed root {}; footer {} the recomputed root, name hash {} it", hex::encode(root), if footer == root { "equals" } else { "differs from" }, if name_hash == hex::encode(root) { "equals" } else { "differs from" }));
            rost.insert(day, es.clone());
            roots_by_day.insert(day, root);
            if let Some(h) = name_hash_bytes(&name_hash) {
                name_roots.insert(day, h);
            }
            (day, root, es.iter().map(|e| (e.key_id, e.weight)).collect())
        } else if b.len() >= 44 && b[0..2] == [0x53, 0x07] {
            let day = u32::from_be_bytes(b[4..8].try_into()?) as u64;
            let n = u32::from_be_bytes(b[40..44].try_into()?) as usize;
            if b.len() < 44 + 152 * n {
                notes.push(format!("file {}: day {day}, {n} keys but only {} bytes (need {}): truncated or another record size, ignored", p.display(), b.len(), 44 + 152 * n));
                continue;
            }
            let root: B32 = b[8..40].try_into()?;
            (day, root, (0..n).map(|i| { let e = &b[44 + 152 * i..44 + 152 * (i + 1)]; (e[..32].try_into().unwrap(), u64::from_be_bytes(e[112..120].try_into().unwrap())) }).collect())
        } else {
            notes.push(format!("file {}: {} bytes, starts {}: not a roster file (6529ROST or 5307 ...), ignored", p.display(), b.len(), hex::encode(&b[..b.len().min(8)])));
            continue;
        };
        *file_days.entry(day).or_default() += 1;
        match r17.get(&day) {
            Some(rec) => {
                if root != rec.root {
                    notes.push(format!("day {day}: {} is not the roster of the snapshot's 0c17 (root differs)", p.display()));
                    continue;
                }
                if ents.len() != rec.n || ents.iter().map(|e| e.1).sum::<u64>() != rec.w {
                    notes.push(format!("day {day}: {} has {} keys / weight {} but 0c17 says {} / {}", p.display(), ents.len(), ents.iter().map(|e| e.1).sum::<u64>(), rec.n, rec.w));
                    continue;
                }
            }
            None => {
                if rosters.contains_key(&day) && dw.contains_key(&day) {
                    notes.push(format!("day {day}: roster already held, file {} not needed", p.display()));
                    continue;
                }
                match votes_x.get(&day) {
                    Some(xs) if xs.contains(&root) => {}
                    Some(_) => {
                        notes.push(format!("day {day}: {} not used: its root is not the vote field x of that day", p.display()));
                        continue;
                    }
                    // no vote of that day in the blocks scanned: nothing to compare the root with; the roster is still taken and named unverified
                    None => {}
                }
            }
        }
        found.insert(day, ents);
    }
    // every candidate day: needed (0c17 record or a vote names it) and not held, or having a file: one line with the verdict
    let mut cand: std::collections::BTreeSet<u64> = r17.keys().copied().chain(votes_x.keys().copied()).chain(file_days.keys().copied()).collect();
    cand.retain(|d| !rosters.contains_key(d) || !dw.contains_key(d) || file_days.contains_key(d));
    for d in cand {
        let held = rosters.contains_key(&d) && dw.contains_key(&d);
        let why = if found.contains_key(&d) && !held {
            "a file passed the checks (see the next lines)".to_string()
        } else if held {
            "already held by the executor (nothing to take)".to_string()
        } else if !file_days.contains_key(&d) {
            format!("NOT taken: no file for this day in the roster folder (days of the files: {:?})", file_days.keys().collect::<Vec<_>>())
        } else {
            "NOT taken: the file was refused (reason on the line above)".to_string()
        };
        notes.push(format!("day {d}: candidate (0c17 record: {}, votes naming a root: {}, files: {}): {why}", r17.contains_key(&d), votes_x.get(&d).map_or(0, |x| x.len()), file_days.get(&d).copied().unwrap_or(0)));
    }
    for (day, ents) in found {
        if rosters.contains_key(&day) && dw.contains_key(&day) {
            continue;
        }
        let rec = r17.get(&day);
        if let Some(es) = rost.get(&day) {
            // exact flags from the file itself: first = flags[0], active = flags[1]; the root recomputed from them already passed the 0c17 / vote check above
            let (mut w, mut act) = (BTreeMap::new(), BTreeMap::new());
            for e in es {
                w.insert(e.key_id, e.weight);
                act.insert(e.key_id, if e.active { e.weight } else { 0 });
            }
            let how = match rec {
                Some(_) => "root recomputed from the records equals the snapshot's 0c17 root, N and W equal".to_string(),
                None if votes_x.get(&day).is_some() => "no 0c17 for the day: root recomputed from the records equals the vote field x of that day".to_string(),
                None if name_roots.get(&day).is_some_and(|r| *r == roots_by_day[&day]) => "no 0c17 and no vote of the day: the root recomputed from the records equals the root in the file name (run40: the name hash is the roster root); still not checked against the chain".to_string(),
                None => "no 0c17 for the day and no vote of that day in the scanned blocks: UNVERIFIED, the first block's state root is the check".to_string(),
            };
            notes.push(format!("day {day}: roster of {} keys, weight {} from the chain folder's lists/roster ({how}); flags exact (from the file)", es.len(), es.iter().map(|e| e.weight).sum::<u64>()));
            let mut ids: Vec<B32> = es.iter().map(|e| e.key_id).collect();
            ids.sort();
            rosters.insert(day, ids);
            dw.insert(day, DayW { w, act });
            continue;
        }
        let prev_accts: std::collections::BTreeSet<[u8; 20]> = rosters.get(&(day - 1)).into_iter().flatten().filter_map(|id| key_acct.get(id).copied()).collect();
        let fix_ms = day * 86_400_000 - 7_200_000;
        let (mut w, mut act, mut fsum, mut xsum) = (BTreeMap::new(), BTreeMap::new(), 0u64, 0u64);
        let mut missing_acct = 0usize;
        for (id, wt) in &ents {
            let a = key_acct.get(id);
            missing_acct += a.is_none() as usize;
            let first = w_first(id, &prev_accts, key_acct);
            let tl = a.and_then(|a| t_last.get(a)).copied().unwrap_or(0);
            let active = !first && tl > 0 && fix_ms.saturating_sub(tl) < 86_400_000;
            w.insert(*id, *wt);
            act.insert(*id, if active { *wt } else { 0 });
            fsum += if first { *wt } else { 0 };
            xsum += if active { *wt } else { 0 };
        }
        let (exact, how) = match rec {
            Some(rec) => (fsum == rec.f && xsum == rec.x, format!("root equals the snapshot's 0c17); first weight {fsum} (0c17 {}), active weight {xsum} (0c17 {})", rec.f, rec.x)),
            None => {
                // no 0c17: recompute the roster root from the derived leaves (account words from 0c13) and compare it with the vote root
                let mut es: Vec<crate::roster_derive::Entry> = ents.iter().filter_map(|(id, wt)| {
                    let a = key_acct.get(id)?;
                    let mut acct = [0u8; 32];
                    acct[12..].copy_from_slice(a);
                    Some(crate::roster_derive::Entry { key_id: *id, account: acct, weight: *wt, first: w_first(id, &prev_accts, key_acct), active: act.get(id).is_some_and(|x| *x > 0) })
                }).collect();
                es.sort_by_key(|e| e.key_id);
                let rr = (es.len() == ents.len()).then(|| crate::roster_derive::roster_record(day as u32, &es).1);
                let file_root = votes_x.get(&day).and_then(|xs| xs.iter().next().copied());
                let how = match file_root {
                    Some(_) => "no 0c17 for the day in the snapshot: file root equals the vote field x of that day".to_string(),
                    None => "no 0c17 for the day and no vote of that day in the scanned blocks: UNVERIFIED, the first block's state root is the check".to_string(),
                };
                (rr.is_some() && rr == file_root, format!("{how}; recomputed root {}", if rr == file_root && rr.is_some() { "equals it" } else { "not compared / differs" }))
            }
        };
        let wsum: u64 = ents.iter().map(|e| e.1).sum();
        notes.push(format!("day {day}: roster of {} keys, weight {wsum} from the chain folder's lists/roster ({how}{}", ents.len(), if exact { "; flags exact".to_string() } else { format!("; flags APPROXIMATE [INF] ({missing_acct} keys without a 0c13 account); the active weights feed the FFG tally and vote credits") }));
        let mut ids: Vec<B32> = ents.iter().map(|e| e.0).collect();
        ids.sort();
        rosters.insert(day, ids);
        dw.insert(day, DayW { w, act });
    }
    Ok(notes)
}

pub struct SeedReport {
    /// One line per day roster taken from `--rosters-from` files or dropped because its N / W disagree with the snapshot's own 0c17 record.
    pub roster_notes: Vec<String>,
    pub height: u64,
    pub records: u64,
    pub block_root: B32,
    pub dir: PathBuf,
}

/// Turn a bare state snapshot (`6529STATE1`, plain or gzip, at height S) into a kept snapshot the watcher can seed its executor from:
/// `<kept>/<S>/state.snap.gz` and `exec-resume.json`. What the snapshot lacks is rebuilt from the public chain export in `data` (the same folder `meme-node
/// execute --data` reads: `canonical-chain.txt`, `bodies-all/`): the Beside accumulators (every canonical block 1..=S folded), the header of block S (its
/// root is what block S+1 must name as parent), the day rosters, and the parent slot (from the state). No chain state is invented: the state itself is the
/// input, and the first block executed after it is compared with its header, so a snapshot that is not the state of block S fails there, visibly.
pub fn seed_kept_from_snapshot(data: &Path, snapshot: &Path, kept: &Path) -> Result<SeedReport> {
    seed_kept_with(data, snapshot, kept, &[], None)
}

/// `seed_kept_from_snapshot` plus `rosters_from`: `exec-resume.json` files of other executor runs (public: key ids and weights). The days the data folder lacks are
/// taken from them, but only when the roster's key count and total weight equal the snapshot's own `0c17[day]` record (N at 68, W at 76); a day that disagrees is
/// dropped and named in `roster_notes`. The parent slot is the slot of block S's header (the snapshot's own block), not a guess from the state.
pub fn seed_kept_with(data: &Path, snapshot: &Path, kept: &Path, rosters_from: &[PathBuf], chain_dir: Option<&Path>) -> Result<SeedReport> {
    use std::io::Write;
    let sf = crate_root().join("testdata/state-full");
    let raw_in = std::fs::read(snapshot).with_context(|| format!("reading {}", snapshot.display()))?;
    let gz = raw_in.starts_with(&[0x1f, 0x8b]);
    let raw = if gz { read_gz(snapshot)? } else { raw_in.clone() };
    let (snap, it) = snapshot_records(&raw)?;
    let mut has17 = std::collections::BTreeSet::new();
    let mut r17: BTreeMap<u64, (usize, u64)> = BTreeMap::new();
    let mut r17full: BTreeMap<u64, ChainR17> = BTreeMap::new();
    let mut key_acct: BTreeMap<B32, [u8; 20]> = BTreeMap::new();
    let mut t_last: BTreeMap<[u8; 20], u64> = BTreeMap::new();
    let mut records = 0u64;
    let mut state_rows: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    for (k, v) in it {
        records += 1;
        if k.len() >= 2 && k[0] == 0x0c && matches!(k[1], 0x12 | 0x13 | 0x15) {
            state_rows.insert(k.clone(), v.clone());
        }
        if chain_dir.is_some() {
            if k.len() == 34 && k[0] == 0x0c && k[1] == 0x13 && v.len() == 92 {
                key_acct.insert(k[2..34].try_into().unwrap(), v[16..36].try_into().unwrap());
            }
            if k.len() == 34 && k[0] == 0x0c && k[1] == 0x12 && v.len() == 102 {
                t_last.insert(k[14..34].try_into().unwrap(), u64::from_be_bytes(v[94..102].try_into().unwrap()));
            }
            if k.len() == 6 && k[0] == 0x0c && k[1] == 0x17 && v.len() >= 100 {
                r17full.insert(u32::from_be_bytes(k[2..6].try_into().unwrap()) as u64, ChainR17 { root: v[4..36].try_into().unwrap(), n: u32::from_be_bytes(v[68..72].try_into().unwrap()) as usize, w: u64::from_be_bytes(v[76..84].try_into().unwrap()), x: u64::from_be_bytes(v[84..92].try_into().unwrap()), f: u64::from_be_bytes(v[92..100].try_into().unwrap()) });
            }
        }
        if k.len() == 6 && k[0] == 0x0c && k[1] == 0x17 {
            let d = u32::from_be_bytes(k[2..6].try_into().unwrap()) as u64;
            has17.insert(d);
            if v.len() >= 84 {
                r17.insert(d, (u32::from_be_bytes(v[68..72].try_into().unwrap()) as usize, u64::from_be_bytes(v[76..84].try_into().unwrap())));
            }
        }
    }
    drop(raw);
    let (mut th, mut td, mut b32, chain) = load_chain(data, snap.saturating_sub(1), snap)?;
    let c = chain.get(&snap).ok_or_else(|| anyhow!("the canonical block {snap} (the snapshot's own block) is not in {}: its header is needed", data.display()))?;
    let hdr: Header = parse_header(&c.header)?;
    fold_beside(&mut th, &mut td, &mut b32, snap, &parse_body(&c.body)?)?;
    if th.count != snap {
        bail!("TxHistory holds {} leaves after folding blocks 1..={snap}", th.count);
    }
    let (mut rosters, mut dw) = rosters_for(data, &sf, &|d| has17.contains(&d))?;
    let r17n: BTreeMap<u64, ChainR17> = r17full.iter().map(|(d, r)| (*d, ChainR17 { root: r.root, n: r.n, w: r.w, x: r.x, f: r.f })).collect();
    let _ = &r17;
    let mut votes_x: BTreeMap<u64, std::collections::BTreeSet<B32>> = BTreeMap::new();
    if chain_dir.is_some() {
        // the roster roots the canonical votes name (field x), for a day without a 0c17: the last 20,000 blocks up to the snapshot; a chain export that cannot be
        // read in order is not fatal here: the days then have no vote to compare with and are named UNVERIFIED
        let from = snap.saturating_sub(20_000);
        let _ = for_each_canonical(data, snap, |h, _hdr, body| {
            if h >= from {
                vote_roots(&body, &mut votes_x);
            }
            Ok(true)
        });
    }
    let roster_notes = borrow_rosters(Some(&MemView(state_rows)), &mut rosters, &mut dw, &r17, &r17n, &votes_x, &key_acct, &t_last, rosters_from, chain_dir)?;
    // the parent slot of the first block after the snapshot is the slot of the snapshot's own block
    let parent_slot = Some(hdr.slot);
    let dir = kept.join(snap.to_string());
    if dir.is_file() {
        bail!("{} is a file (a bare snapshot of that name): write the seedable copy to another folder with --kept and move it in, so nothing is overwritten", dir.display());
    }
    let tmp = kept.join(format!("{snap}.tmp"));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp)?;
    if gz {
        std::fs::write(tmp.join("state.snap.gz"), &raw_in)?;
    } else {
        let mut w = flate2::write::GzEncoder::new(std::fs::File::create(tmp.join("state.snap.gz"))?, flate2::Compression::new(1));
        w.write_all(&raw_in)?;
        w.finish()?;
    }
    let root = block_root(&hdr);
    Resume { height: snap, block_root: root, state_root: hdr.state_root, th, td, b32, rosters, dw, parent_slot }.save(&tmp)?;
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::rename(&tmp, &dir)?;
    Ok(SeedReport { roster_notes, height: snap, records, block_root: root, dir })
}

/// The named inputs of the state commitment, as printable strings (the `words:` line of a root mismatch).
fn word_list(w: &Words) -> Vec<(&'static str, String)> {
    vec![
        ("rule", w.rule.to_string()),
        ("height", w.height.to_string()),
        ("slot_start_ms", w.slot_start_ms.to_string()),
        ("epoch", w.epoch.to_string()),
        ("tree1", hex::encode(w.tree1)),
        ("tree2", hex::encode(w.tree2)),
        ("b80", hex::encode(w.b80)),
        ("tdh", hex::encode(w.tdh)),
        ("roster_d", hex::encode(w.roster_d)),
        ("roster_d1", hex::encode(w.roster_d1)),
        ("next_day_slot", w.next_day_slot.to_string()),
        ("txh", hex::encode(w.txh)),
        ("sched", hex::encode(w.sched)),
    ]
}

/// File name of the resume record inside an executor state directory.
pub const RESUME_FILE: &str = "exec-resume.json";

const BESIDE_LISTS_FILE: &str = "exec-beside-lists.json";

/// The lists beside the state that `Resume` does not hold, as of block `snap`: `(ethItemAcc, outbox list, known)`. Known when a sidecar of the same height says so (EXEC_BESIDE_LISTS_FROM, else the
/// state dir) or when the snapshot is before rule 13's opening (no EthInput record: both lists are empty). A state that holds an EthInput and has no sidecar is not known.
pub(crate) fn load_beside_lists(state_dir: &Path, snap: u64, disk: &DiskState) -> (ListAcc, ListAcc, bool) {
    let from = std::env::var_os("EXEC_BESIDE_LISTS_FROM").map(PathBuf::from).unwrap_or_else(|| state_dir.join(BESIDE_LISTS_FILE));
    if let Some(v) = std::fs::read(&from).ok().and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok()) {
        if v["height"].as_u64() == Some(snap) {
            if let (Ok(e), Ok(ob)) = (acc_from(&v["eth_items"]), acc_from(&v["outbox"])) {
                return (e, ob, true);
            }
        }
    }
    let opened = disk.get(&crate::block_end::eth::input_key()).ok().flatten().is_some();
    (ListAcc::default(), ListAcc::default(), !opened)
}

pub(crate) fn save_beside_lists(state_dir: &Path, height: u64, eth: &ListAcc, outbox: &ListAcc) -> Result<()> {
    let tmp = state_dir.join(format!("{BESIDE_LISTS_FILE}.tmp"));
    std::fs::write(&tmp, serde_json::to_vec(&serde_json::json!({"height": height, "eth_items": acc_json(eth), "outbox": acc_json(outbox)}))?)?;
    std::fs::rename(&tmp, state_dir.join(BESIDE_LISTS_FILE))?;
    Ok(())
}

/// `commitment` with slots 11 and 15 filled (`rule19::commit::commitment19`); zero slots give `commitment`.
fn commitment_s(slots: &(B32, B32), w: &Words) -> B32 {
    crate::rule19::commit::commitment19(w, &slots.0, &slots.1)
}

/// Everything besides the store that the executor needs to continue after block `height` (`light::exec_check` reads it): the Beside
/// accumulators, the day rosters and key weights it derived, the parent slot, and the root of the last block (the next block's `parent` must
/// equal it: that binds the pre-state to a chain). Public chain data only (key ids, weights, accumulator peaks); no identity records.
#[derive(Clone)]
pub struct Resume {
    pub height: u64,
    pub block_root: B32,
    pub state_root: B32,
    pub th: ListAcc,
    pub td: ListAcc,
    pub b32: B32,
    pub rosters: BTreeMap<u64, Vec<B32>>,
    pub dw: BTreeMap<u64, DayW>,
    pub parent_slot: Option<u64>,
}

fn acc_json(a: &ListAcc) -> serde_json::Value {
    serde_json::json!({"count": a.count, "peaks": a.peaks.iter().map(hex::encode).collect::<Vec<_>>()})
}

fn acc_from(v: &serde_json::Value) -> Result<ListAcc> {
    let peaks = v["peaks"].as_array().ok_or_else(|| anyhow!("peaks"))?.iter().map(|p| unhex32(p.as_str().unwrap_or(""))).collect::<Result<Vec<B32>>>()?;
    Ok(ListAcc { count: v["count"].as_u64().ok_or_else(|| anyhow!("count"))?, peaks })
}

fn wmap_json(m: &BTreeMap<B32, u64>) -> serde_json::Value {
    serde_json::Value::Array(m.iter().map(|(k, w)| serde_json::json!([hex::encode(k), w])).collect())
}

fn wmap_from(v: &serde_json::Value) -> Result<BTreeMap<B32, u64>> {
    v.as_array().ok_or_else(|| anyhow!("weight list"))?.iter().map(|e| Ok((unhex32(e[0].as_str().unwrap_or(""))?, e[1].as_u64().ok_or_else(|| anyhow!("weight"))?))).collect()
}

impl Resume {
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "version": 1,
            "height": self.height,
            "block_root": hex::encode(self.block_root),
            "state_root": hex::encode(self.state_root),
            "th": acc_json(&self.th),
            "td": acc_json(&self.td),
            "b32": hex::encode(self.b32),
            "parent_slot": self.parent_slot,
            "rosters": self.rosters.iter().map(|(d, ids)| (d.to_string(), serde_json::json!(ids.iter().map(hex::encode).collect::<Vec<_>>()))).collect::<serde_json::Map<_, _>>(),
            "dw": self.dw.iter().map(|(d, w)| (d.to_string(), serde_json::json!({"w": wmap_json(&w.w), "act": wmap_json(&w.act)}))).collect::<serde_json::Map<_, _>>(),
        })
    }

    pub fn from_json(v: &serde_json::Value) -> Result<Resume> {
        if v["version"] != 1 {
            bail!("exec-resume.json: unknown version {}", v["version"]);
        }
        let mut rosters = BTreeMap::new();
        for (d, ids) in v["rosters"].as_object().ok_or_else(|| anyhow!("rosters"))? {
            rosters.insert(d.parse::<u64>()?, ids.as_array().ok_or_else(|| anyhow!("roster"))?.iter().map(|x| unhex32(x.as_str().unwrap_or(""))).collect::<Result<Vec<B32>>>()?);
        }
        let mut dw = BTreeMap::new();
        for (d, w) in v["dw"].as_object().ok_or_else(|| anyhow!("dw"))? {
            dw.insert(d.parse::<u64>()?, DayW { w: wmap_from(&w["w"])?, act: wmap_from(&w["act"])? });
        }
        Ok(Resume {
            height: v["height"].as_u64().ok_or_else(|| anyhow!("height"))?,
            block_root: unhex32(v["block_root"].as_str().unwrap_or(""))?,
            state_root: unhex32(v["state_root"].as_str().unwrap_or(""))?,
            th: acc_from(&v["th"])?,
            td: acc_from(&v["td"])?,
            b32: unhex32(v["b32"].as_str().unwrap_or(""))?,
            parent_slot: v["parent_slot"].as_u64(),
            rosters,
            dw,
        })
    }

    /// Write `<dir>/exec-resume.json` atomically (temporary file, then rename).
    pub fn save(&self, dir: &Path) -> Result<()> {
        let tmp = dir.join(format!("{RESUME_FILE}.tmp"));
        std::fs::write(&tmp, serde_json::to_vec(&self.to_json())?)?;
        std::fs::rename(&tmp, dir.join(RESUME_FILE))?;
        Ok(())
    }

    /// Read an `exec-resume.json` by its file path.
    pub fn load_file(f: &Path) -> Result<Resume> {
        Resume::from_json(&serde_json::from_slice(&std::fs::read(f).with_context(|| format!("reading {}", f.display()))?)?)
    }

    pub fn load(dir: &Path) -> Result<Resume> {
        let b = std::fs::read(dir.join(RESUME_FILE)).with_context(|| format!("reading {}/{RESUME_FILE} (write it with `meme-node execute --save-resume`)", dir.display()))?;
        Resume::from_json(&serde_json::from_slice(&b)?)
    }
}

/// The canonical blocks `from..=to` of a data folder as (header bytes, body bytes), for offline replays into the light node's executor mode.
/// Needs every canonical body from 1 on (the Beside accumulators are folded on the way), like `run`.
pub fn canonical_blocks(data: &Path, from: u64, to: u64) -> Result<BTreeMap<u64, (Vec<u8>, Vec<u8>)>> {
    let (_, _, _, chain) = load_chain(data, from.saturating_sub(1), to)?;
    Ok(chain.into_iter().map(|(h, c)| (h, (c.header, c.body))).collect())
}

/// Experiment: in rule 7 the 23 new families may live in a third tree whose root sits in one of the three ZERO words
/// of the commitment (positions 8, 11, 15). Try partitions x tags x positions x schedule variants against the header root.
fn third_tree_experiment(disk: &DiskState, w: &Words, variants: &[(String, Vec<crate::state::SchedEntry>)], header: &B32, slot: u64) -> Result<()> {
    use crate::hash::{k, t, u};
    use crate::state::SchedEntry;
    const ZERO: [u8; 32] = [0; 32];
    use crate::statestore::{is_registration, path_of, stream_root, StateStore};
    const FAMS: [[u8; 2]; 23] = [
        [4, 1], [4, 2], [4, 4], [5, 1], [5, 2], [5, 0x0b], [6, 1], [6, 2], [6, 3], [6, 4], [6, 5], [6, 6], [6, 7], [6, 8], [6, 9],
        [6, 0x0a], [6, 0x0b], [6, 0x0c], [6, 0x0d], [6, 0x0e], [6, 0x10], [6, 0x14], [7, 0x0a],
    ];
    let mut recs: Vec<(Vec<u8>, B32)> = Vec::new();
    for r in disk.range(&[], None)? {
        let (key, v) = r?;
        recs.push((key, k(&[&v])));
    }
    let parts: Vec<(&str, Box<dyn Fn(&[u8]) -> bool>)> = vec![
        ("exact23", Box::new(|key: &[u8]| key.len() >= 2 && FAMS.contains(&[key[0], key[1]]))),
        ("first-byte-04-06", Box::new(|key: &[u8]| matches!(key.first(), Some(4..=6)))),
        ("first-byte-04-06+070a", Box::new(|key: &[u8]| matches!(key.first(), Some(4..=6)) || key.starts_with(&[7, 0x0a]))),
        ("family-05-06-07", Box::new(|key: &[u8]| matches!(key.first(), Some(5..=7)))),
    ];
    let tags = ["6529.AppStateRoot.v1", "6529.RegistrationRoot.v1", "6529.AppStateRoot.v2", "6529.FamilyRoot.v1", "6529.State.v2"];
    let mut found = false;
    let mut tried = 0usize;
    for (pn, f) in parts.iter() {
        let mut t1: Vec<(B32, B32)> = Vec::new();
        let mut t3: Vec<(B32, B32)> = Vec::new();
        for (key, vh) in &recs {
            if is_registration(key) {
                continue;
            }
            let leaf = (path_of(key), *vh);
            if f(key) { t3.push(leaf) } else { t1.push(leaf) }
        }
        t1.sort();
        t3.sort();
        let (r1, _) = stream_root("6529.AppStateRoot.v1", t1.iter().map(|x| Ok(*x)))?;
        for tag in tags {
            let (r3, _) = stream_root(tag, t3.iter().map(|x| Ok(*x)))?;
            for pos in [8usize, 11, 15] {
                for (vn, v) in std::iter::once(&("current".to_string(), Vec::new())).chain(variants.iter()) {
                    for use_r1 in [true, false] {
                        let sched = if v.is_empty() { w.sched } else { schedule_root(v, slot) };
                        let tree1 = if use_r1 { r1 } else { w.tree1 };
                        let mut words: [B32; 18] = [
                            t("6529.State.v2"), w.r, u(w.rule), u(w.height), u(w.slot_start_ms), u(w.epoch),
                            tree1, w.tree2, ZERO, w.b80, w.tdh, ZERO, w.roster_d, w.roster_d1,
                            u(w.next_day_slot), ZERO, w.txh, sched,
                        ];
                        words[pos] = r3;
                        let refs: Vec<&[u8]> = words.iter().map(|x| &x[..]).collect();
                        tried += 1;
                        if &k(&refs) == header {
                            found = true;
                            eprintln!("[execute] THIRD TREE MATCH: partition {pn} tag {tag} position {pos} schedule {vn} tree1-excluded {use_r1} (t3 leaves {})", t3.len());
                        }
                    }
                }
            }
        }
    }
    eprintln!("[execute] third-tree experiment: {tried} combinations, match: {found}");
    Ok(())
}

/// The real rule-7 entry, read from the DEFINITIONS table inside the official 0.29.0 binary: version 7, ten params, a = 50400, word zero.
pub fn rule7_schedule_entry() -> crate::state::SchedEntry {
    let be = |v: u64, n: usize| v.to_be_bytes()[8 - n..].to_vec();
    crate::state::SchedEntry {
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
        a: 50_400,
        b: crate::state::GENESIS_MS + 50_400 * crate::state::SLOT_MS,
        word: [0; 32],
    }
}

/// Candidates for the schedule entry of a rule newer than the loaded schedule (rule 8: activation slot 53280 = the first slot of day 20789, the header's first `rule` 8 block 49159
/// and the last rule-7 block 49158 at slot 53279 leave no other activation slot). The parameter set is unknown: the binary 0.29.0 has Definitions for versions 1..7 only.
pub fn rule_next_candidates(sched: &[crate::state::SchedEntry], rule: u32, slot: u64) -> Vec<(String, Vec<crate::state::SchedEntry>)> {
    let Some(last) = sched.iter().max_by_key(|e| e.version).cloned() else { return vec![] };
    let a = slot;
    let ms = GENESIS_MS + a * SLOT_MS;
    let have = |ids: &[u16]| -> Vec<(u16, Vec<u8>)> { last.params.iter().filter(|p| ids.contains(&p.0)).cloned().collect() };
    let without = |ids: &[u16]| -> Vec<(u16, Vec<u8>)> { last.params.iter().filter(|p| !ids.contains(&p.0)).cloned().collect() };
    let sets: Vec<(&str, Vec<(u16, Vec<u8>)>)> = vec![
        ("params of the previous entry", last.params.clone()),
        ("no params", vec![]),
        ("only 0x061d", have(&[0x061d])),
        ("without 0x061d (= only 0x0660..0x0668)", without(&[0x061d])),
    ];
    let mut out = vec![];
    if rule == 8 && !sched.iter().any(|e| e.version == 8) {
        let mut v = sched.to_vec();
        v.push(rule8_schedule_entry());
        out.push(("real entry of the 0.30.0 binary".to_string(), v));
    }
    if rule == 9 && !sched.iter().any(|e| e.version == 9) {
        let mut v = sched.to_vec();
        if !v.iter().any(|e| e.version == 8) {
            v.push(rule8_schedule_entry());
        }
        v.push(rule9_schedule_entry());
        out.push(("real entry of the 0.31.0 binary".to_string(), v));
    }
    // a real entry from the table or its env override (rule 11 once the Mac has read it): tried first, for any rule
    if rule >= 11 && !sched.iter().any(|e| e.version == rule) {
        if let Some(e) = crate::fork_table::entry(rule).filter(|e| e.version == rule && e.a == a) {
            let mut v = sched.to_vec();
            v.push(e);
            out.push((format!("v{rule} entry of the fork table / {}", crate::fork_table::RULE11_ENTRY_ENV), v));
        }
    }
    for (n, params) in sets {
        for (bn, b) in [("b = slot time", ms), ("b = 0", 0)] {
            let mut v = sched.to_vec();
            v.push(crate::state::SchedEntry { version: rule, params: params.clone(), a, b, word: [0; 32] });
            out.push((format!("v{rule} a={a} {n}, {bn}"), v));
        }
    }
    out
}

/// The first candidate schedule (of `rule_next_candidates`) for which `reproduces` holds, i.e. whose commitment equals the header's state root: how both the CLI and the Watcher find
/// the entry of a rule newer than every entry they hold (rule 11, whose entry is in no binary we hold, docs/EXECUTOR.md 14zj). [INF] until the real entry is read.
pub fn find_rule_entry(sched: &[crate::state::SchedEntry], rule: u32, slot: u64, mut reproduces: impl FnMut(&[crate::state::SchedEntry]) -> bool) -> Option<(String, Vec<crate::state::SchedEntry>)> {
    rule_next_candidates(sched, rule, slot).into_iter().find(|(_, v)| reproduces(v))
}

#[cfg(test)]
mod rule11_find_tests {
    use super::*;
    use crate::state::{schedule_root, SchedEntry};
    fn known10() -> Vec<SchedEntry> {
        crate::fork_table::known_schedule(&crate::state::parse_schedule(include_bytes!("../testdata/state-full/schedule-v1-v5.bin")).unwrap(), 10)
    }
    fn e11(params: Vec<(u16, Vec<u8>)>, b: u64) -> SchedEntry {
        SchedEntry { version: 11, params, a: crate::fork_table::SLOT_R11, b, word: [0; 32] }
    }
    /// The candidates for rule 11 start at slot 61,920, are not active a slot earlier (block 57,775 keeps the rule-10 root) and give distinct roots.
    #[test]
    fn rule11_candidates_activate_at_the_first_rule11_slot() {
        let s = known10();
        let r10 = schedule_root(&s, 61_919);
        let c = rule_next_candidates(&s, 11, 61_920);
        // the real 0.31.2 entry of the fork table comes first (unless the env override is bad), then the eight [INF] sets
        assert_eq!(c.len(), 8 + crate::fork_table::entry(11).is_some() as usize, "the real entry plus the eight [INF] sets");
        assert!(c[0].0.contains("fork table") || c.len() == 8, "{}", c[0].0);
        let mut roots = std::collections::BTreeSet::new();
        for (n, v) in &c {
            let e = v.last().unwrap();
            assert_eq!((e.version, e.a), (11, 61_920), "{n}");
            assert_eq!(schedule_root(v, 61_919), r10, "{n}");
            assert_ne!(schedule_root(v, 61_920), r10, "{n}");
            roots.insert(schedule_root(v, 61_920));
        }
        assert_eq!(roots.len(), c.len());
    }
    /// The search finds an entry that is among the candidates (here: no params, b = the slot time), and reports None for one that is not (params the 0.31.1 table does not know).
    #[test]
    fn find_rule_entry_matches_a_known_shape_and_refuses_an_unknown_one() {
        let s = known10();
        let ms = GENESIS_MS + crate::fork_table::SLOT_R11 * SLOT_MS;
        let mut real = s.clone();
        real.push(e11(vec![], ms));
        let want = schedule_root(&real, 61_920);
        let (name, v) = find_rule_entry(&s, 11, 61_920, |c| schedule_root(c, 61_920) == want).expect("a candidate");
        assert!(name.contains("no params") && name.contains("b = slot time"), "{name}");
        assert_eq!(v.len(), 11);
        // the rule-10 params carried over with the slot time as b
        let mut real = s.clone();
        real.push(e11(s.iter().find(|e| e.version == 10).unwrap().params.clone(), ms));
        let want = schedule_root(&real, 61_920);
        assert!(find_rule_entry(&s, 11, 61_920, |c| schedule_root(c, 61_920) == want).unwrap().0.contains("params of the previous entry"));
        // a new param id (0x0a0a) is in no candidate
        let mut real = s.clone();
        real.push(e11(vec![(0x0a0a, vec![0, 0, 0, 1])], ms));
        let want = schedule_root(&real, 61_920);
        assert!(find_rule_entry(&s, 11, 61_920, |c| schedule_root(c, 61_920) == want).is_none());
    }
    /// With the real entry known (table const or env override) it is the first candidate, whatever it holds.
    #[test]
    fn a_known_rule11_entry_is_tried_first() {
        let s = known10();
        let ms = GENESIS_MS + crate::fork_table::SLOT_R11 * SLOT_MS;
        let real_entry = e11(vec![(0x0a0a, vec![0, 0, 0, 1])], ms);
        // the override path itself (`fork_table::entry(11)` reads the env var): exercised through parse_entry_hex, since env vars are process-global in parallel tests
        let hex = hex::encode(crate::fork_table::entry_bytes(&real_entry));
        let parsed = crate::fork_table::parse_entry_hex(11, &hex).unwrap();
        let mut with = s.clone();
        with.push(parsed);
        let want = schedule_root(&with, 61_920);
        assert_eq!(schedule_root(&with, 61_919), schedule_root(&s, 61_919));
        assert_ne!(want, schedule_root(&s, 61_920));
    }
}

#[cfg(test)]
mod rule_next_tests {
    use super::*;
    use crate::state::SchedEntry;
    #[test]
    fn rule8_candidates_activate_at_the_first_rule8_slot_and_change_the_schedule_root() {
        let e7 = SchedEntry { version: 7, params: vec![(0x061d, vec![0, 0, 0x1d, 0xb0]), (0x0660, vec![9; 32]), (0x0661, vec![0, 64])], a: 50_400, b: GENESIS_MS + 50_400 * SLOT_MS, word: [0; 32] };
        let c = rule_next_candidates(&[e7.clone()], 8, 53_280);
        assert_eq!(c.len(), 9);
        let r7 = crate::state::schedule_root(&[e7], 53_280);
        let mut roots = std::collections::BTreeSet::new();
        for (n, v) in &c {
            let e = v.last().unwrap();
            assert_eq!((e.version, e.a), (8, 53_280), "{n}");
            assert_ne!(crate::state::schedule_root(v, 53_280), r7);
            // not yet active one slot earlier: the rule-7 root, as block 49158 needs
            assert_eq!(crate::state::schedule_root(v, 53_279), r7, "{n}");
            roots.insert(crate::state::schedule_root(v, 53_280));
        }
        assert_eq!(roots.len(), 9);
    }
}

/// The real rule-8 entry, read by the Mac from the RuleSchedule file embedded in the installed 0.30.0 binary (spec branch notes/rule8-schedule-0.30.0, RULE8-SCHEDULE-0.30.0.md; entries 1..7
/// identical to 0.29.0): version 8, three params (0x065d u64 1000, 0x065e u64 2,592,000,000 = 30 days in ms, 0x065f u16 30; the ten params of v7 are not inherited), a = 53280, b = 1796169600000, word 0.
pub use crate::fork_table::{RULE8_ENTRY_HEX, RULE9_ENTRY_HEX};
pub fn rule8_schedule_entry() -> crate::state::SchedEntry { crate::fork_table::entry(8).unwrap() }

#[cfg(test)]
mod rule8_entry_tests {
    use super::*;
    #[test]
    fn the_real_rule8_entry_parses_and_activates_at_slot_53280() {
        let e = rule8_schedule_entry();
        assert_eq!((e.version, e.a, e.b, e.word), (8, 53_280, 1_796_169_600_000, [0; 32]));
        assert_eq!(e.b, GENESIS_MS + 53_280 * SLOT_MS);
        assert_eq!(e.params.iter().map(|p| (p.0, hex::encode(&p.1))).collect::<Vec<_>>(), vec![(0x065d, "00000000000003e8".to_string()), (0x065e, "000000009a7ec800".into()), (0x065f, "001e".into())]);
        let e7 = crate::state::SchedEntry { version: 7, params: vec![], a: 50_400, b: 0, word: [0; 32] };
        let before = crate::state::schedule_root(&[e7.clone()], 53_279);
        assert_eq!(crate::state::schedule_root(&[e7.clone(), e.clone()], 53_279), before);
        assert_ne!(crate::state::schedule_root(&[e7, e], 53_280), before);
    }
}

/// A big-endian integer param of the real rule-8 schedule entry (0x065d handleMinTdh 1000, 0x065e handleClaimWaitMs 2,592,000,000, 0x065f handleSeasonDays 30 [names INF]).
pub fn rule8_param_u64(id: u16) -> Option<u64> {
    let e = rule8_schedule_entry();
    let v = &e.params.iter().find(|p| p.0 == id)?.1;
    (v.len() <= 8).then(|| v.iter().fold(0u64, |a, b| (a << 8) | *b as u64))
}

/// The real rule-9 entry, read from the RuleSchedule file embedded in the official 0.31.0 binary (spec branch notes/rule9-schedule-0.31.0, RULE9-SCHEDULE-0.31.0.md; entries 1..8 unchanged):
/// version 9, five params (0x0611 recoveryDelayMs u64 2,592,000,000; 0x0614 maxSharedMembers u8 16; 0x0615 policyDelayMs u64 172,800,000; 0x0650 policyFeePerDay u128 1e19; 0x0690 everydayReserve u128 1e18, new),
/// a = 56160 (first slot of day 20790), b = 1796256000000, word 0.
pub fn rule9_schedule_entry() -> crate::state::SchedEntry { crate::fork_table::entry(9).unwrap() }

#[cfg(test)]
mod rule9_entry_tests {
    use super::*;
    #[test]
    fn the_real_rule9_entry_parses_and_activates_at_slot_56160() {
        let e = rule9_schedule_entry();
        assert_eq!((e.version, e.a, e.b, e.word), (9, 56_160, 1_796_256_000_000, [0; 32]));
        assert_eq!(e.b, GENESIS_MS + 56_160 * SLOT_MS);
        assert_eq!(e.params.iter().map(|p| (p.0, hex::encode(&p.1))).collect::<Vec<_>>(), vec![(0x0611, "000000009a7ec800".to_string()), (0x0614, "10".into()), (0x0615, "000000000a4cb800".into()), (0x0650, "00000000000000008ac7230489e80000".into()), (0x0690, "00000000000000000de0b6b3a7640000".into())]);
        let (e7, e8) = (rule8_schedule_entry(), rule8_schedule_entry());
        let before = crate::state::schedule_root(&[e7.clone(), e8.clone()], 56_159);
        assert_eq!(crate::state::schedule_root(&[e7.clone(), e8.clone(), e.clone()], 56_159), before);
        assert_ne!(crate::state::schedule_root(&[e7, e8, e], 56_160), before);
    }

    /// A data folder without `tdh-wallet-leaves-own-20788.json` must not price day 20788 with the Ethereum-derived substitute: the bundled own list stands in (docs/EXECUTOR.md 15x), for the account
    /// table and for the rating scan's leaves; `EXEC_TDH_DUMP` then finds every field the wallet list gives equal to a body item carrying the chain's numbers (wallet_root 0x294b344a.., 11,195 wallets).
    #[test]
    fn the_bundled_own_day_20788_list_stands_in_and_the_tdh_dump_compares_the_item_field_by_field() {
        let empty = std::env::temp_dir().join(format!("tdh-dump-empty-{}", std::process::id()));
        std::fs::create_dir_all(&empty).unwrap();
        let mut t = TdhTables::default();
        let notes = t.apply_own_leaves(&[empty.clone()]).unwrap();
        assert!(t.is_own(20788) && t.is_own(20787) && notes.iter().any(|n| n.contains("20788") && n.contains("bundled")), "{notes:?}");
        let leaves = crate::day_roll::WalletLeaves::load(&[empty.clone()]).unwrap();
        assert!(leaves.is_own(20788) && leaves.has_day(20788) && !leaves.is_unverified(20788));
        let day = leaves.day(20788).unwrap();
        assert_eq!(day.len(), 11_195);
        assert_eq!(t.day_table(20788).unwrap().by_addr.len(), 11_195);
        // a body item with the chain's real day-20788 numbers (wallet root, wallet and identity count, total from the on-chain item; the sum over one identity_final per cid is the table's)
        let mut item = vec![0u8; 286];
        item[1] = 1;
        item[2..6].copy_from_slice(&20788u32.to_be_bytes());
        item[6..14].copy_from_slice(&(20788u64 * 86_400).to_be_bytes());
        let own: serde_json::Value = serde_json::from_str(&crate::light::replay_seed::bundled_own_list(20788).unwrap()).unwrap();
        item[94..126].copy_from_slice(&hex::decode(own["wallet_root"].as_str().unwrap().trim_start_matches("0x")).unwrap());
        item[126..130].copy_from_slice(&11_195u32.to_be_bytes());
        item[130..134].copy_from_slice(&10_247u32.to_be_bytes());
        item[134..142].copy_from_slice(&2_208_752_327u64.to_be_bytes());
        let lines = tdh_dump_lines(46_363, 20788, &item, &t, &leaves, None, &BTreeMap::new());
        let find = |f: &str| lines.iter().find(|l| l.contains(&format!(" {f}: body"))).unwrap().clone();
        assert!(lines[0].contains("validator's OWN wallet list") && lines[0].contains("own list"), "{}", lines[0]);
        for f in ["day", "cycle_ts", "wallet_count", "identity_count", "total_tdh"] {
            assert!(find(f).ends_with("equal"), "{}", find(f));
        }
        // the root recomputed from the leaves (address order) equals the chain's 0x294b344a.. of the item
        assert!(find("wallet_root").contains("0x294b344a") && find("wallet_root").ends_with("equal"), "{}", find("wallet_root"));
        assert!(find("token_root").contains("not computable"));
        // a derived table without the own list says so
        let mut d = TdhTables::default();
        d.insert(crate::predict_sys::TdhWeights { day: 20788, total_tdh: 1, by_addr: BTreeMap::from([([1u8; 20], 1u64)]) }, false).unwrap();
        let l2 = tdh_dump_lines(46_363, 20788, &item, &d, &crate::day_roll::WalletLeaves::default(), None, &BTreeMap::new());
        assert!(l2[0].contains("Ethereum-DERIVED"), "{}", l2[0]);
        std::fs::remove_dir_all(&empty).ok();
    }
}
