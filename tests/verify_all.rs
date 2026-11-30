//! `meme-node verify-all` on the real archive. Set `MEME_DATA` to the spec repo's `spec/data` (with `bodies-all/*.gz`);
//! without it the test only reports that it was skipped. Runs the block-level checks (B1-B8) and C10, which take
//! a few seconds; the full table (BLS sweep, full chain, state replay) is `meme-node verify-all --data ...`.
use meme_node::verify_all::{run, Opts};

#[test]
fn block_checks_pass_on_the_archive() {
    let Ok(d) = std::env::var("MEME_DATA") else {
        eprintln!("MEME_DATA not set: skipping the archive run");
        return;
    };
    let only = ["B1", "B2", "B3", "B4", "B5", "B6", "B7", "B8", "C10", "B9", "T5", "T6", "R2"].map(String::from).to_vec();
    let r = run(&Opts { data: d.into(), sf: None, only, threads: 2, report: None }).expect("run");
    for row in &r.rows {
        if row.tool == "rust" {
            assert_eq!(row.status, "PASS", "{}: {}/{} {}", row.id, row.passed, row.total, row.note);
        }
    }
    assert!(r.rows.iter().any(|x| x.id == "B9" && x.status == "DECODED-ONLY"));
    assert!(r.rows.iter().any(|x| x.id == "T6" && (x.status == "PASS" || x.status == "PARTIAL")));
}

/// C4 (roster by rule: 16 of 16 days, 17 of 17 with the Mac export), S5 (attest BLS over the rule-derived day rosters) and T6 (param effects) on the real archive.
#[test]
fn roster_by_rule_attest_and_param_effects_pass_on_the_archive() {
    let Ok(d) = std::env::var("MEME_DATA") else {
        eprintln!("MEME_DATA not set: skipping the archive run");
        return;
    };
    let only = ["C4", "S5", "T6"].map(String::from).to_vec();
    let r = run(&Opts { data: d.clone().into(), sf: None, only, threads: 2, report: None }).expect("run");
    let row = |id: &str| r.rows.iter().find(|x| x.id == id).unwrap_or_else(|| panic!("no row {id}"));
    for id in ["C4", "S5", "T6"] {
        let x = row(id);
        assert_eq!(x.status, "PASS", "{id}: {}/{} {}", x.passed, x.total, x.note);
    }
    // 16/16 on the archive alone; with the Mac chain export (day 20786) 17/17
    // (run 4 export, validator 0.28.0: day 20787 by rule too, 18/18)
    let has = |day: u32| std::path::Path::new(&d).join(format!("roster-current-{day}.json")).exists();
    let n = if has(20787) { 18 } else if has(20786) { 17 } else { 16 };
    assert!(row("C4").note.contains(&format!("{n}/{n} days whose rule-derived rosterRoot equals the vote field x")), "{}", row("C4").note);
    assert!(row("S5").total >= if n >= 17 { 523 } else { 416 } && row("S5").passed == row("S5").total);
    if n >= 17 {
        // day 20786 by rule: root == vote x == stored 0c17 (snapshot 41570) == the served roster
        assert!(row("C4").note.contains("8/8 equal the stored 0c17 record") && row("C4").note.contains("20786 ok"), "{}", row("C4").note);
    }
    assert!(row("T6").note.contains("Further param effects"), "{}", row("T6").note);
}
