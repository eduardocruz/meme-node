//! The calendar day colour in `src/dashboard.html` (`dayState`) must come from the per-day counts, never from the tip alone.
//! Runs the page's own function under `node` (skipped when node is not installed).
use std::process::Command;

fn state(js_call: &str) -> Option<String> {
    let html = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/dashboard.html")).unwrap();
    let a = html.find("function dayState(").expect("dayState");
    let b = a + html[a..].find("\n  return done?'done':'part'}").expect("end of dayState") + "\n  return done?'done':'part'}".len();
    let src = format!("let DAYS={{}};const dayStart=d=>d*10;{}\n{}", &html[a..b], js_call);
    let out = Command::new("node").args(["-e", &src]).output().ok()?;
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    Some(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

#[test]
fn day_colours_follow_the_counts_not_the_tip() {
    // day 5 spans slots 50..60; a tip of 59 means the day is complete, 55 in progress, 49 not reached
    let cases = [
        ("DAYS[5]={full:10,partial:0,failed:0}", 59, "done"),
        ("DAYS[5]={full:0,partial:10,failed:0}", 59, "amber"),
        ("DAYS[5]={full:4,partial:6,failed:0}", 59, "mixed"),
        ("DAYS[5]={full:9,partial:0,failed:1}", 59, "red"),
        ("DAYS[5]={full:9,partial:1,failed:1}", 59, "red"),
        ("", 59, "unk"),                                   // a complete day with no per-block record is never green
        ("DAYS[5]={full:3,partial:0,failed:0}", 55, "part"), // in progress
        ("DAYS[5]={full:3,partial:2,failed:0}", 55, "mixed"),
        ("DAYS[5]={full:10,partial:0,failed:0}", 49, "todo"),
    ];
    for (setup, tip, want) in cases {
        let Some(got) = state(&format!("{setup};console.log(dayState(5,{tip}))")) else { eprintln!("node not installed: skipped"); return };
        assert_eq!(got, want, "{setup} tip {tip}");
    }
}

/// The transaction-types list is a separate page (`/types`); the main page keeps one link after the day grid, and every clicked block carries its own transaction-types heading.
#[test]
fn transaction_types_have_their_own_page_and_clicked_blocks_keep_their_box() {
    let html = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/dashboard.html")).unwrap();
    assert!(!html.contains("txOpen") && !html.contains("txapp"));
    assert!(html.contains(r#"<div id="gridapp"></div><p class="sub" style="margin-top:14px"><a href="/types">"#));
    assert!(html.contains("Transaction types in this block"));
    assert!(html.contains("ht&&k!=='t'"));
}
