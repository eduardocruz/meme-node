//! Known real post-commit numbers of single blocks, checked against our predicted write set (docs/EXECUTOR.md 14zm). Numbers only, no ids.
//!
//! The Mac's raw state log of 47,673..49,502 is gone (spec data run 20), but its derived tables survive in the spec repo (`state-full/derived-*.run13 / run19.tsv`):
//! per block 49,196..49,230 the values of `0708`, `0612`, `0c16`, `0910`, the 0916 puts, the 0709 job and the put / delete counts of the roll families.
//! `testdata/block_facts_49196_49230.tsv` holds them. A root mismatch in that range then says WHICH item differs (expected vs predicted, as numbers),
//! and `sweep` (execute.rs, EXEC_FACTS_SWEEP) says whether a different work budget for the roll would make every fact equal.
use crate::predict_sys::u32at;
use crate::statestore::Op;
use std::collections::BTreeMap;

/// The sweep's knobs (block, used-work delta, off-roster step left out), set only by `execute` while it sweeps; `state_predict::sys_items` reads them. None = no effect.
pub static SWEEP: std::sync::Mutex<Option<(u64, i64, bool)>> = std::sync::Mutex::new(None);
/// While true the day-roll log lines are muted (the sweep predicts one block hundreds of times).
pub static QUIET: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// While true `sys_items` prints the work breakdown of the block it predicts.
pub static BREAKDOWN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

const FACTS: &str = include_str!("../testdata/block_facts_49196_49230.tsv");
/// The families the `fam` lines count (spec `derived-rule7-family-puts-deletes`): a family of this list that is absent from a block's `fam` lines has 0 puts and 0 deletes.
const FAMS: [u16; 21] = [0x0401, 0x0402, 0x0404, 0x0501, 0x0502, 0x050b, 0x0601, 0x0602, 0x0603, 0x0604, 0x0605, 0x0606, 0x0607, 0x0608, 0x0609, 0x060a, 0x060b, 0x060c, 0x060d, 0x060e, 0x0612];

fn lines(h: u64) -> impl Iterator<Item = (&'static str, &'static str)> {
    FACTS.lines().filter(|l| !l.starts_with('#')).filter_map(move |l| {
        let mut p = l.splitn(3, '\t');
        let (hh, it, v) = (p.next()?, p.next()?, p.next().unwrap_or(""));
        (hh.parse::<u64>().ok()? == h).then_some((it, v))
    })
}

/// Does the table know this block?
pub fn has(h: u64) -> bool {
    (49_196..=49_230).contains(&h) && lines(h).next().is_some()
}

fn nums(s: &str) -> Vec<String> {
    s.split(',').map(|x| x.to_string()).collect()
}
fn u128at(v: &[u8], o: usize) -> u128 {
    u128::from_be_bytes(v[o..o + 16].try_into().unwrap())
}
fn fmt(x: &[String]) -> String {
    format!("({})", x.join(","))
}

/// The scalar record `0xFFFF` of the predicted write set as the same comma list the table uses; None when the block does not write it or the length is wrong.
fn scalar(ops: &[Op], fam: u16) -> Result<Vec<String>, String> {
    let k = fam.to_be_bytes().to_vec();
    let Some((_, v)) = ops.iter().find(|(kk, _)| *kk == k) else { return Err("not written by us".into()) };
    let Some(v) = v else { return Err("deleted by us".into()) };
    let u = |o: usize| u32at(v, o).to_string();
    let need = |n: usize| if v.len() == n { Ok(()) } else { Err(format!("{} value bytes, expected {n}", v.len())) };
    match fam {
        0x0708 => need(25).map(|_| vec![u(4), u(8), u(12), v[16].to_string(), u(17), u(21)]),
        0x0612 => need(21).map(|_| vec![u(4), u(8), v[12].to_string(), u(13), u(17)]),
        0x0c16 => need(24).map(|_| (0..5).map(|i| u(4 + 4 * i)).collect()),
        0x0910 => {
            if v.len() < 42 {
                return Err(format!("{} value bytes", v.len()));
            }
            Ok(vec![u(4), u(8), u(12), u(16), u(20), u(24), u(28), u(32), u16::from_be_bytes([v[36], v[37]]).to_string(), u(38)])
        }
        _ => Err("no decoder".into()),
    }
}

/// (number of facts compared, the differences as printable lines). Every line is numbers only.
pub fn check(h: u64, ops: &[Op]) -> (usize, Vec<String>) {
    let (mut n, mut diffs) = (0usize, Vec::new());
    let mut e16: Vec<Vec<String>> = vec![];
    let mut fam_seen = false;
    let mut e_fam: BTreeMap<u16, (u32, u32)> = BTreeMap::new();
    let mut e709: Option<&str> = None;
    for (it, v) in lines(h) {
        match it {
            "0708" | "0612" | "0c16" | "0910" => {
                n += 1;
                let fam = u16::from_str_radix(it, 16).unwrap();
                let want = nums(v);
                match scalar(ops, fam) {
                    Ok(got) if got == want => {}
                    Ok(got) => diffs.push(format!("{it} real {} predicted {}", fmt(&want), fmt(&got))),
                    Err(e) => diffs.push(format!("{it} real {} predicted: {e}", fmt(&want))),
                }
            }
            "0916" => e16.push(nums(v)),
            "0902issued" => {
                n += 1;
                let got = ops.iter().find(|(k, v)| k.len() == 34 && k.starts_with(&[0x09, 0x02]) && v.as_ref().is_some_and(|v| v.len() >= 38)).map(|(_, v)| u128at(v.as_ref().unwrap(), 22).to_string());
                if got.as_deref() != Some(v) {
                    diffs.push(format!("0902 issued real {v} predicted {}", got.unwrap_or_else(|| "not written".into())));
                }
            }
            "fam" => {
                fam_seen = true;
                let p: Vec<&str> = v.split(',').collect();
                e_fam.insert(u16::from_str_radix(p[0], 16).unwrap(), (p[1].parse().unwrap(), p[2].parse().unwrap()));
            }
            "0709put" | "0709del" => e709 = Some(if it == "0709put" { v } else { "del" }),
            "0911ops" => {
                n += 1;
                let got = ops.iter().filter(|(k, _)| k.starts_with(&[0x09, 0x11])).count();
                if got.to_string() != v {
                    diffs.push(format!("0911 ops real {v} predicted {got}"));
                }
            }
            _ => {}
        }
    }
    // 0916: the puts as a multiset of value tuples (keys carry ids and are not compared)
    let got16: Vec<Vec<String>> = ops
        .iter()
        .filter(|(k, v)| k.starts_with(&[0x09, 0x16]) && v.is_some())
        .map(|(_, v)| {
            let v = v.as_ref().unwrap();
            vec![u32at(v, 4).to_string(), u32at(v, 8).to_string(), u32at(v, 12).to_string(), u128at(v, 16).to_string(), u128at(v, 32).to_string(), u128at(v, 48).to_string(), u128at(v, 64).to_string(), u128at(v, 80).to_string()]
        })
        .collect();
    n += 1;
    let mut left = got16.clone();
    let mut missing: Vec<&Vec<String>> = vec![];
    for e in &e16 {
        match left.iter().position(|g| g == e) {
            Some(i) => {
                left.remove(i);
            }
            None => missing.push(e),
        }
    }
    let dels16 = ops.iter().filter(|(k, v)| k.starts_with(&[0x09, 0x16]) && v.is_none()).count();
    if !missing.is_empty() || !left.is_empty() || dels16 > 0 {
        diffs.push(format!("0916 puts: real {} predicted {} deletes {}", e16.len(), got16.len(), dels16));
        for m in missing {
            diffs.push(format!("  0916 real put (index,lastDay,cycle,award,released,fees,forfeited,charged) {} has no equal predicted put", fmt(m)));
        }
        for g in left {
            diffs.push(format!("  0916 predicted put {} has no equal real put", fmt(&g)));
        }
    }
    // 0709: the reduction job
    n += 1;
    let k709 = vec![0x07, 0x09];
    let got709 = ops.iter().find(|(k, _)| *k == k709).map(|(_, v)| v.clone());
    match (e709, got709) {
        (None, None) => {}
        (Some("del"), Some(None)) => {}
        (Some(e), Some(Some(v))) if e != "del" && v.len() == 57 => {
            let g = vec![v[36].to_string(), u32at(&v, 37).to_string(), u64::from_be_bytes(v[41..49].try_into().unwrap()).to_string(), u64::from_be_bytes(v[49..57].try_into().unwrap()).to_string()];
            if g != nums(e) {
                diffs.push(format!("0709 real put (matter,next,num,den) {} predicted {}", fmt(&nums(e)), fmt(&g)));
            }
        }
        (e, g) => diffs.push(format!("0709 real {} predicted {}", e.unwrap_or("no op"), match g { None => "no op".to_string(), Some(None) => "delete".into(), Some(Some(_)) => "put".into() })),
    }
    // family put / delete counts
    if fam_seen || lines(h).next().is_some() {
        n += 1;
        let mut g: BTreeMap<u16, (u32, u32)> = BTreeMap::new();
        for (k, v) in ops {
            let f = u16::from_be_bytes([k[0], k[1]]);
            if FAMS.contains(&f) {
                let e = g.entry(f).or_default();
                if v.is_some() { e.0 += 1 } else { e.1 += 1 }
            }
        }
        let all: std::collections::BTreeSet<u16> = g.keys().chain(e_fam.keys()).copied().collect();
        for f in all {
            let (e, p) = (e_fam.get(&f).copied().unwrap_or((0, 0)), g.get(&f).copied().unwrap_or((0, 0)));
            if e != p {
                diffs.push(format!("family {f:04x} puts/deletes real {}/{} predicted {}/{}", e.0, e.1, p.0, p.1));
            }
        }
    }
    (n, diffs)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn val(fam: u16, parts: &[&[u8]]) -> Vec<u8> {
        crate::predict_sys::val(fam, parts)
    }
    #[test]
    fn the_table_covers_the_walk_finish_block() {
        assert!(has(49_210) && has(49_196) && has(49_230) && !has(49_231));
        assert_eq!(lines(49_210).filter(|(i, _)| *i == "0916").count(), 2);
    }
    #[test]
    fn the_real_numbers_of_49210_pass_and_a_changed_scan_pace_is_named() {
        let (p1, p2): (Vec<u8>, Vec<u8>) = (
            val(0x0916, &[&0u32.to_be_bytes(), &0u32.to_be_bytes(), &20788u32.to_be_bytes(), &0u128.to_be_bytes(), &1_006_356_848_511_899_624_978u128.to_be_bytes(), &0u128.to_be_bytes(), &[0u8; 32]]),
            val(0x0916, &[&1u32.to_be_bytes(), &20789u32.to_be_bytes(), &20788u32.to_be_bytes(), &85_870_015_424_349_390u128.to_be_bytes(), &0u128.to_be_bytes(), &9_432_029_387u128.to_be_bytes(), &[0u8; 32]]),
        );
        let scan = |next: u32| val(0x0708, &[&854u32.to_be_bytes(), &594u32.to_be_bytes(), &20789u32.to_be_bytes(), &[1u8], &next.to_be_bytes(), &20788u32.to_be_bytes()]);
        let v612 = val(0x0612, &[&164u32.to_be_bytes(), &20789u32.to_be_bytes(), &[1u8], &149u32.to_be_bytes(), &20788u32.to_be_bytes()]);
        let c16 = val(0x0c16, &[&20789u32.to_be_bytes(), &305u32.to_be_bytes(), &20788u32.to_be_bytes(), &325u32.to_be_bytes(), &20783u32.to_be_bytes()]);
        let mut v910 = val(0x0910, &[&20788u32.to_be_bytes(), &0u32.to_be_bytes(), &317u32.to_be_bytes(), &0u32.to_be_bytes(), &310u32.to_be_bytes(), &310u32.to_be_bytes(), &0u32.to_be_bytes(), &0u32.to_be_bytes(), &0u16.to_be_bytes(), &0u32.to_be_bytes()]);
        v910.extend([0u8; 8]);
        let mk = |next: u32| -> Vec<Op> {
            let mut k916a = vec![0x09, 0x16, 1];
            k916a.extend([0u8; 63]);
            let mut k916b = vec![0x09, 0x16, 2];
            k916b.extend([0u8; 63]);
            let mut k902 = vec![0x09, 0x02];
            k902.extend([7u8; 32]);
            let mut v902 = vec![0x09, 0x02, 0, 1];
            v902.extend([0u8; 18]);
            v902.extend(144_319_874_639_541_503_333_991_045u128.to_be_bytes());
            v902.extend([0u8; 8]);
            vec![
                (k902, Some(v902)),
                (vec![0x07, 0x08], Some(scan(next))),
                (vec![0x06, 0x12], Some(v612.clone())),
                (vec![0x0c, 0x16], Some(c16.clone())),
                (vec![0x09, 0x10], Some(v910.clone())),
                (k916a, Some(p1.clone())),
                (k916b, Some(p2.clone())),
                (vec![0x09, 0x11, 0, 0, 0x51, 0x34], None),
                (vec![0x09, 0x11, 0, 0, 0x51, 0x35], Some(vec![0x09, 0x11, 0, 1])),
            ]
        };
        let (n, d) = check(49_210, &mk(746));
        assert!(n >= 7 && d.is_empty(), "{d:?}");
        // one more rating step than the chain took: the line names the item and both numbers
        let (_, d) = check(49_210, &mk(745));
        assert_eq!(d.len(), 1, "{d:?}");
        assert!(d[0].contains("0708 real (854,594,20789,1,746,20788) predicted (854,594,20789,1,745,20788)"), "{d:?}");
        // a missing 0916 put and a 0916 put with another award are named with their numbers
        let mut o = mk(746);
        o.remove(6);
        let (_, d) = check(49_210, &o);
        assert!(d.iter().any(|l| l.contains("0916 puts: real 2 predicted 1")) && d.iter().any(|l| l.contains("85870015424349390")), "{d:?}");
    }
}
