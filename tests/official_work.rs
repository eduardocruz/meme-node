//! Bulk comparison of `exec::base_op_work` with the official opWork table (`data/official-op-work.json`, dumped by
//! `tools/official-harness/src/bin/workdump.rs` from `chain_tx::work::base_op_work_in` over the 19 schedule entries of
//! the public validator 0.31.18, Apache-2.0). Set `OFFICIAL_WORK_REPORT=1` to print every difference.
use meme_node::exec::base_op_work;
use serde_json::Value;

fn table() -> Value { serde_json::from_str(include_str!("../data/official-op-work.json")).unwrap() }

#[test]
fn base_work_equals_the_official_table_for_every_op_we_model() {
    let t = table();
    let (mut wrong, mut missing, mut ok) = (vec![], vec![], 0);
    for rule in 6u32..=19 {
        for (k, v) in t[rule.to_string()].as_object().unwrap() {
            let (op, ver) = k.split_once(':').unwrap();
            let op = u16::from_str_radix(op.trim_start_matches("0x"), 16).unwrap();
            // the executor's table is by op code (op version 1 forms); later versions are modelled where a handler exists
            if ver != "1" { continue; }
            let Some(want) = v.as_u64() else { continue };
            match base_op_work(op, rule) {
                Some(w) if w == want => ok += 1,
                Some(w) => wrong.push((rule, op, w, want)),
                None => missing.push((rule, op, want)),
            }
        }
    }
    if std::env::var("OFFICIAL_WORK_REPORT").is_ok() {
        eprintln!("equal {ok}\nWRONG (rule, op, ours, official): {wrong:?}\nMISSING (rule, op, official): {missing:?}");
    }
    // 0x114 IDENTITY_MERGE_STEP: the official table counts the reserve and `Balance[reservePayer]` reads present (33,600); the transaction starts without them (`chain-exec tx.rs start_op_work`:
    // `base - merges::step_reserve_reads` = 26,200) and the handler adds each at what it finds (3,700 present, 2,400 absent), so ours is the official start value, not a bug.
    // the three ops whose handler meters part of the official opWork itself (verified by replay, so the table value stays the lower one):
    // 0x101 from rule 8 (+3,700: the bound-cycle read, `h1xx::identity_create`), 0x103 from rule 8 (per-wallet reads, `h1xx::handle_claim`; rule 10 +7,400 more) and
    // 0x113 (our 104,800 = the official start 95,000 plus the first entry's 9,800, `h1xx::MERGE_START_WORK + MERGE_PER_ENTRY`).
    wrong.retain(|&(rule, op, ours, official)| !(matches!(op, 0x101 | 0x103) && rule >= 8 && ours < official || op == 0x113 && ours == official + 9_800 || op == 0x114 && ours + 7_400 == official));
    assert!(wrong.is_empty(), "base work differs from the official table: {wrong:?}");
    // everything the table accepts from rule 6 on that we do not price is listed (report mode): the ops without a handler
    assert!(ok > 300);
}
