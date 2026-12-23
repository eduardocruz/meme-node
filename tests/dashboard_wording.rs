//! Wording of "needs an update" and of the time behind on the Watcher page (`src/dashboard.html`).
//! The page must claim "needs an update" only when the server says a version is unknown (`update_required`); partly verified blocks get a plain note.
//! JS parts run under `node` (skipped when node is not installed).
use std::process::Command;

fn html() -> String {
    std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/dashboard.html")).unwrap()
}

fn node(src: &str) -> Option<String> {
    let out = Command::new("node").args(["-e", src]).output().ok()?;
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    Some(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn grab(h: &str, from: &str, to: &str) -> String {
    let a = h.find(from).unwrap_or_else(|| panic!("{from}"));
    let b = a + h[a..].find(to).unwrap_or_else(|| panic!("{to}"));
    h[a..b].to_string()
}

#[test]
fn the_page_asks_for_an_update_only_when_the_server_says_so() {
    let h = html();
    assert!(h.contains("function needsUpdate(st){return st.update_required===true}"));
    assert!(!h.contains("/rule \\d+/"), "no guessing from the reason text any more");
    let Some(out) = node(&format!(
        "{}\n{}\nconst a={{needs_update:true,update_required:false,partial_verification_note:'Blocks are still being checked'}};const b={{needs_update:true,update_required:true}};const c={{needs_update:false,update_required:false}};\nconsole.log([needsUpdate(a),partialOnly(a),needsUpdate(b),partialOnly(b),needsUpdate(c),partialOnly(c)].join())",
        grab(&h, "function needsUpdate(", "\nfunction renderWatcher"), ""
    )) else { return };
    assert_eq!(out, "false,true,true,false,false,false");
}

#[test]
fn partly_verified_blocks_say_no_update_is_needed() {
    let h = html();
    assert!(h.contains("The full ledger check is not available for these blocks yet (no update needed)"));
    assert!(h.contains("st.partial_verification_note"));
    // the update line is built only from needsUpdate(st)
    assert!(h.contains("n.textContent=needsUpdate(st)?'This version needs an update to keep checking the chain.'"));
    assert!(h.contains("if(st.state==='needs_update'&&needsUpdate(st))"));
}

#[test]
fn time_is_shown_in_days_and_hours_not_minutes() {
    let h = html();
    assert!(!h.contains("L.lag_minutes"), "the page shows the server's lag_text, never raw minutes");
    assert!(h.contains("L.lag_text"));
    let src = format!("{}\n{}\nconsole.log([ago(7200),ago(86400*2+10),ago(86400*17),ago(600)].join('|'))", grab(&h, "function ago(", "\nfunction words"), "");
    let Some(out) = node(&src) else { return };
    assert_eq!(out, "2 hours ago|2.0 days ago|17 days ago|10 minutes ago");
    // 10 blocks per second and 2,592,000 blocks to go is 3 days
    let src = format!("const samples=[];{}\nlet n=0;Date.now=()=>n;eta(0,1e9);n=500;eta(5,1e9);n=1000;console.log(eta(10,10+2592000))", grab(&h, "function eta(", "\nfunction ago"));
    let Some(out) = node(&src) else { return };
    assert_eq!(out, "about 3.0 days");
}
