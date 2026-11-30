//! Shape of the rule-6 IdentityImport in the public state log of Mac export run 5 (`state-full/state-log-commits-42595-43859.jsonl.gz`,
//! commits 42595..=43859). Family level only, see `docs/IDENTITY-IMPORT.md`. Runs with `MEME_DATA=<spec>/spec/data` and skips without the file.
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::PathBuf;

const FIRST_IMPORT: u64 = 43_511;
const LAST_IMPORT: u64 = 43_647;
const LAST_COMMIT: u64 = 43_859;
const TOTAL_ROWS: u64 = 194_353;

/// (seq, [(family, is_put, value)]) per commit.
type Commit = (u64, Vec<(String, bool, Vec<u8>)>);

fn load() -> Option<Vec<Commit>> {
    let p = PathBuf::from(std::env::var("MEME_DATA").ok()?).join("state-full/state-log-commits-42595-43859.jsonl.gz");
    if !p.exists() {
        eprintln!("{} not found: skipped", p.display());
        return None;
    }
    let mut s = String::new();
    flate2::read::GzDecoder::new(std::fs::File::open(p).unwrap()).read_to_string(&mut s).unwrap();
    let mut out = Vec::new();
    for l in s.lines().skip(1) {
        let j: serde_json::Value = serde_json::from_str(l).unwrap();
        let seq = j["seq"].as_u64().unwrap();
        let ops = j["ops"]
            .as_array()
            .unwrap()
            .iter()
            .map(|o| {
                let k = o[0].as_str().unwrap();
                (k[..4].to_string(), o[1] == "put", o[2].as_str().map(|v| hex::decode(v).unwrap()).unwrap_or_default())
            })
            .collect();
        out.push((seq, ops));
    }
    Some(out)
}

const IMPORT_FAMILIES: [&str; 18] = [
    "0101", "0102", "0103", "0104", "0105", "0108", "010a", "0115", "0117", "0119", "0120", "0121", "0122", "0701", "0702", "0703", "0704", "0705",
];

#[test]
fn identity_import_has_the_documented_shape() {
    let Some(commits) = load() else { return };
    assert_eq!(commits.first().unwrap().0, 42_595);
    assert_eq!(commits.last().unwrap().0, LAST_COMMIT);
    assert!(commits.windows(2).all(|w| w[1].0 == w[0].0 + 1), "commits are consecutive");
    assert_eq!(commits.len(), 1265);

    let since: usize = commits.iter().filter(|c| c.0 >= FIRST_IMPORT).map(|c| c.1.len()).sum();
    assert_eq!(since, 647_553, "ops since the first rule-6 commit");

    // family counts over the import commits
    let mut n: BTreeMap<String, usize> = BTreeMap::new();
    for (seq, ops) in &commits {
        if (FIRST_IMPORT..=LAST_IMPORT).contains(seq) {
            for (f, _, _) in ops {
                *n.entry(f.clone()).or_default() += 1;
            }
        }
    }
    let want: [(&str, usize); 17] = [
        ("0101", 21_732),
        ("0102", 22_680),
        ("0103", 22_680),
        ("010a", 22_680),
        ("0104", 5_707),
        ("0105", 6_067),
        ("0108", 21_725),
        ("0115", 137),
        ("0117", 137),
        ("0119", 1),
        ("0120", 1_589),
        ("0121", 1_589),
        ("0122", 1_589),
        ("0705", 6_043),
        ("0701", 89_355),
        ("0703", 1_471),
        ("0704", 73_792),
    ];
    for (f, c) in want {
        assert_eq!(n.get(f).copied().unwrap_or(0), c, "family {f}");
    }
    assert_eq!(n["0702"], 89_355);
    assert_eq!(n["0706"], 89_355);
    assert_eq!(n["0707"], 1_471);
    assert_eq!(n["0708"], 1);

    // the 0115 cursor: one put per import commit, constant total, done rises to the total and the finishing height is set once
    let mut done_prev = 0u64;
    for (seq, ops) in &commits {
        let cur: Vec<&Vec<u8>> = ops.iter().filter(|o| o.0 == "0115").map(|o| &o.2).collect();
        if !(FIRST_IMPORT..=LAST_IMPORT).contains(seq) {
            assert!(cur.is_empty(), "0115 outside the import: commit {seq}");
            continue;
        }
        assert_eq!(cur.len(), 1, "one 0115 put in commit {seq}");
        let v = cur[0];
        assert_eq!(v.len(), 68);
        let u = |a: usize| u64::from_be_bytes(v[a..a + 8].try_into().unwrap());
        assert_eq!(u(36), TOTAL_ROWS, "total rows");
        let (done, done_height) = (u(44), u(60));
        assert!(done > done_prev && done - done_prev <= 2_000, "commit {seq}: {done_prev} -> {done}");
        done_prev = done;
        assert_eq!(done_height, if *seq == LAST_IMPORT { LAST_IMPORT } else { 0 }, "doneHeight at {seq}");
    }
    assert_eq!(done_prev, TOTAL_ROWS);
}

#[test]
fn ordinary_commits_hold_no_identity_family_and_no_new_family() {
    let Some(commits) = load() else { return };
    let fams = |lo: u64, hi: u64| -> BTreeSet<String> { commits.iter().filter(|c| (lo..=hi).contains(&c.0)).flat_map(|c| c.1.iter().map(|o| o.0.clone())).collect() };
    let before = fams(42_595, FIRST_IMPORT - 1);
    let ordinary = fams(LAST_IMPORT + 1, LAST_COMMIT);
    for f in IMPORT_FAMILIES {
        assert!(!before.contains(f), "{f} before the import");
        assert!(!ordinary.contains(f), "{f} after the import");
    }
    for f in ["0708", "0706", "0707"] {
        assert!(!ordinary.contains(f), "{f} after the import");
    }
    let new: Vec<&String> = ordinary.difference(&before).collect();
    assert!(new.is_empty(), "families of commits 43648.. never seen before rule 6: {new:?}");
    // no BalanceTransfer effect: no nonce record, and the only balance puts are the two small system-account puts of commit 43772
    for (seq, ops) in commits.iter().filter(|c| c.0 > LAST_IMPORT) {
        assert!(ops.iter().all(|o| o.0 != "0202"), "nonce put in {seq}");
        let b = ops.iter().filter(|o| o.0 == "0901").count();
        assert_eq!(b, if *seq == 43_772 { 2 } else { 0 }, "0901 ops in {seq}");
    }
    // every commit of the range 43648.. is small
    assert!(commits.iter().filter(|c| c.0 > LAST_IMPORT).all(|c| c.1.len() < 400));
}
