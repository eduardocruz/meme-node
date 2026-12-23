//! The rule-6 import write set (`meme_node::predict_import`) against the real commits 43511..=43647 of the export's state log. The import file
//! is not in the archive, so the unit content (wallets, handles, ratings, ...) is the oracle input read from the same log; every other record is
//! derived (see the module doc). Runs with `MEME_DATA=<spec>/spec/data` (+ the run-5 files) and skips without the log. Prints counts only.
use meme_node::predict_import::*;
use std::collections::BTreeMap;
use std::path::PathBuf;

const START_MS: u64 = 1_795_996_800_000;

fn commits() -> Option<BTreeMap<u64, Vec<meme_node::statestore::Op>>> {
    let d = PathBuf::from(std::env::var("MEME_DATA").ok()?).join("state-full");
    match load_commits(&d) {
        Ok(Some(c)) => Some(c),
        _ => {
            eprintln!("state log through 43647 not found in {}: skipped", d.display());
            None
        }
    }
}

fn run(c: &BTreeMap<u64, Vec<meme_node::statestore::Op>>, derive_split: bool) -> (BTreeMap<u16, (usize, usize, usize)>, Vec<u64>, usize) {
    let o = ImportOracle::from_commits(c);
    assert_eq!(o.pid_mismatches(), 0, "principal id derived for every identity");
    run_with(&o, c, derive_split)
}

fn run_with(o: &ImportOracle, c: &BTreeMap<u64, Vec<meme_node::statestore::Op>>, derive_split: bool) -> (BTreeMap<u16, (usize, usize, usize)>, Vec<u64>, usize) {
    assert_eq!(o.units.len() as u64, COUNT, "the oracle holds every unit of the file");
    let mut state: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    let mut total: BTreeMap<u16, (usize, usize, usize)> = BTreeMap::new();
    let mut bad_calls = vec![];
    let mut split_ok = 0usize;
    for h in FIRST_CALL..=LAST_CALL {
        // compute left of the block: after the 47-entry attest clean 7,200 at 43511..43516; otherwise all of it (the later calls are write bound or
        // run at 2,000 units); 43544..43559 (settlement walk of day 20786) are not derivable from this log alone: the real unit count is used
        let left = if h <= 43_516 { SYSTEM_WORK - 47 * 42_400 } else { SYSTEM_WORK };
        let walk = (43_544..=43_559).contains(&h);
        let force = if derive_split && !walk { None } else { Some(o.log_units[&h]) };
        let st = step(o, &|k| state.get(k).cloned(), h, START_MS, left, force);
        split_ok += (st.units == o.log_units[&h]) as usize;
        if std::env::var("IMPORT_DIAG").is_ok() {
            // structure of the differences only: family, first differing byte offset, lengths (no values)
            let real: BTreeMap<&Vec<u8>, &Option<Vec<u8>>> = c[&h].iter().map(|(k, v)| (k, v)).collect();
            for (k, v) in &st.ops {
                if let (Some(Some(r)), Some(p)) = (real.get(k), v) {
                    if r != p {
                        let off = r.iter().zip(p.iter()).position(|(a, b)| a != b).unwrap_or(r.len().min(p.len()));
                        eprintln!("diff h={h} fam={:02x}{:02x} first-diff-offset={off} pred-len={} real-len={}", k[0], k[1], p.len(), r.len());
                    }
                } else if real.get(k).is_none() && std::env::var("IMPORT_DIAG_MISSING").is_ok() {
                    eprintln!("extra h={h} fam={:02x}{:02x}", k[0], k[1]);
                }
            }
        }
        let cmp = compare(&st.ops, &c[&h]);
        let mut ok = true;
        for (f, (p, r, e)) in &cmp {
            let t = total.entry(*f).or_default();
            t.0 += p;
            t.1 += r;
            t.2 += e;
            ok &= p == r && p == e;
        }
        if !ok {
            bad_calls.push(h);
        }
        for (k, v) in st.ops {
            match v {
                Some(v) => state.insert(k, v),
                None => state.remove(&k),
            };
        }
    }
    (total, bad_calls, split_ok)
}

#[test]
fn import_write_set_equals_the_real_commits() {
    let Some(c) = commits() else { return };
    let (total, bad, split_ok) = run(&c, false);
    for (f, (p, r, e)) in &total {
        eprintln!("family {f:04x}: predicted {p}, real {r}, equal {e}");
    }
    eprintln!("calls with a differing import write set: {} (first {:?}); units per call equal (forced split): {split_ok}/137", bad.len(), bad.first());
    assert!(bad.is_empty(), "import families differ in calls {:?}", &bad[..bad.len().min(10)]);
    for (p, r, e) in total.values() {
        assert!(p == r && p == e);
    }
}

#[test]
fn units_per_call_follow_the_meters() {
    let Some(c) = commits() else { return };
    let (_, _, split_ok) = run(&c, true);
    eprintln!("units per call derived by the meters equal the real call: {split_ok}/137 (43544..43559 use the real count)");
    assert_eq!(split_ok, 137);
}

/// The real file against the real commits: with `MEME_IDENTITIES_FILE` (the Identities v1 file, private, never in a repo) and `MEME_DATA` (the run-5 log), the
/// units the FILE yields in the official order write, call by call, exactly what the 137 real commits wrote. Skips without both. Prints counts only.
#[test]
fn the_file_gives_the_real_write_set() {
    let Some(c) = commits() else { return };
    let Some(p) = std::env::var_os("MEME_IDENTITIES_FILE") else {
        eprintln!("MEME_IDENTITIES_FILE not set: skipped");
        return;
    };
    let mut f = meme_node::import_file::oracle_from_path(std::path::Path::new(&p)).expect("the file is the schedule's file");
    let l = ImportOracle::from_commits(&c);
    let same = f.units.iter().zip(&l.units).filter(|(a, b)| a == b).count();
    eprintln!("units from the file {} (log {}), equal in place {same}", f.units.len(), l.units.len());
    // the walk blocks 43544..43559 take the real count of units (as in `run`)
    f.log_units = l.log_units.clone();
    let (total, bad, split_ok) = run_with(&f, &c, true);
    for (fam, (p, r, e)) in &total {
        eprintln!("family {fam:04x}: predicted {p}, real {r}, equal {e}");
    }
    eprintln!("calls with a differing write set: {} (first {:?}); units per call as the meters give them: {split_ok}/137", bad.len(), bad.first());
    assert!(bad.is_empty());
}
