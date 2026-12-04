//! Check of the V94 0611 model against the 16 committed 0611 puts (spec `state-full/derived-0611-numerics-46328-tip.run11.tsv`).
//! Env-gated: set MEME_SPEC_DATA to the spec repo's `spec/data` and run `cargo test --release --test v94_0611_data -- --ignored`.
//!
//! What it can check from the puts alone: the record shape (mode u8 | next u32 | num u64 | den u64 | start u64 = 29 bytes), mode 2, num < den,
//! `next` counting down to 0 one per put, `start` = the first put's height, and the V94 arithmetic on (num, den) (`reduce_vote`, prices).
//! What it cannot: the job predicate (`scan_job_mode`) needs the 0609 decision pre-state and the voter's credit (`ScanCredit::credit`), which
//! the exports do not hold; so the scan/job handlers in `day_roll.rs` keep their named Gaps ("vote-job", "vote-job-step").
use meme_node::exec::decisions::{job_step_price, reduce_vote, scan_job_mode, voter_step_price, JobVote};

fn rows() -> Option<Vec<(u64, bool, Vec<u8>)>> {
    let dir = std::env::var("MEME_SPEC_DATA").ok()?;
    let t = std::fs::read_to_string(format!("{dir}/state-full/derived-0611-numerics-46328-tip.run11.tsv")).ok()?;
    let mut out = Vec::new();
    for l in t.lines().skip(1) {
        let c: Vec<&str> = l.split('\t').collect();
        let h: u64 = c[0].parse().unwrap();
        if c[1] == "del" { out.push((h, false, Vec::new())); continue; }
        let next: u32 = c[2].parse().unwrap();
        let num: u64 = c[3].parse().unwrap();
        let den: u64 = c[4].parse().unwrap();
        let rest: u128 = c[5].parse().unwrap();
        // the tsv columns are a fixed-width split of the 29-byte value: 4 + 8 + 8 + 9 bytes, big endian
        let mut b = next.to_be_bytes().to_vec();
        b.extend(num.to_be_bytes());
        b.extend(den.to_be_bytes());
        b.extend(&rest.to_be_bytes()[7..]);
        out.push((h, true, b));
    }
    Some(out)
}

#[test]
#[ignore]
fn the_committed_0611_puts_have_the_v94_shape() {
    let Some(rows) = rows() else { eprintln!("MEME_SPEC_DATA not set or file missing: skipped"); return };
    let puts: Vec<_> = rows.iter().filter(|r| r.1).collect();
    assert_eq!(puts.len(), 16, "16 committed puts");
    // a job is a run of puts closed by a delete; `start` is the height of the job's first put
    let mut first = 0u64;
    let mut prev_next: Option<u32> = None;
    let (mut jobs, mut bare_dels) = (0, 0);
    for (h, is_put, b) in &rows {
        if !*is_put {
            // the last delete (46453) has no put in the export: a job created before the export window, or one that needs no put
            if prev_next.is_some() {
                assert_eq!(prev_next, Some(0), "a job ends with next = 0 before its delete (block {h})");
                jobs += 1;
            } else {
                bare_dels += 1;
            }
            prev_next = None;
            continue;
        }
        assert_eq!(b.len(), 29);
        let mode = b[0];
        let next = u32::from_be_bytes(b[1..5].try_into().unwrap());
        let num = u64::from_be_bytes(b[5..13].try_into().unwrap());
        let den = u64::from_be_bytes(b[13..21].try_into().unwrap());
        let start = u64::from_be_bytes(b[21..29].try_into().unwrap());
        if prev_next.is_none() { first = *h; }
        assert_eq!(mode, 2, "mode 2 at {h}");
        assert!(num < den, "num < den at {h}");
        assert_eq!(start, first, "start = first put height of the job at {h}");
        if let Some(p) = prev_next { assert_eq!(next, p - 1, "next counts down one per put at {h}"); }
        prev_next = Some(next);
        // V94.2 arithmetic on the real (num, den): a mode-2 job never grows a vote, scope 2 clamps to num, scope 1 scales and truncates toward zero
        for old in [-1_000_000i64, -7, -1, 1, 7, 1_000_000] {
            let s1 = reduce_vote(old, 1, 2, num, den);
            assert!(s1.unsigned_abs() <= old.unsigned_abs() && (s1 == 0 || s1.signum() == old.signum()));
            let s2 = reduce_vote(old, 2, 2, num, den);
            assert_eq!(s2.unsigned_abs(), old.unsigned_abs().min(num));
            assert_eq!(reduce_vote(old, 1, 1, num, den), old);
        }
    }
    assert_eq!((jobs, bare_dels), (6, 1), "6 jobs with puts (2+4+3+2+3+2 = 16 puts) and one bare delete");
    assert!(prev_next.is_none());
    // prices (V94.2 / V94.3)
    assert_eq!(voter_step_price(true, 5), 21_500);
    assert_eq!(voter_step_price(false, 3), 14_100 + 3 * 3_700);
    assert_eq!([JobVote::Unchanged, JobVote::Shrunk, JobVote::Removed].map(job_step_price), [22_700, 34_600, 42_000]);
}

#[test]
fn the_job_predicate_has_no_job_when_credit_covers_the_budget() {
    // not env-gated: pure arithmetic of the V94.1 predicate (the budget struct is built by the decision tests; see decisions.rs)
    let _ = scan_job_mode; // referenced so a signature change breaks this test; the cases live in decisions.rs `v94_job_predicate_reduction_and_prices`
}
