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
