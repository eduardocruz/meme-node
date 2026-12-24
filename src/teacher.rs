//! Teacher-forced differential (docs/DIFF-60141-TIP.md): `execute` with `EXEC_TEACHER=<file>` reads the official executor's write set of every block
//! (`tools/official-harness --dump-all`, a gzip stream `TFOPS2`), runs OUR block executor on each block from the OFFICIAL pre-state, compares the two
//! write sets (rows that do not change the pre-state are dropped on both sides), writes one JSON line per block to `EXEC_TEACHER_OUT`, and then
//! applies the OFFICIAL writes so that a difference never hides a later block. Numbers and family names only: no key, value or wallet is written.
use crate::statestore::Op;
use anyhow::{bail, Context, Result};
use serde_json::json;
use std::collections::BTreeMap;
use std::io::Read;

/// One block of the official dump.
pub struct OfficialRec {
    pub height: u64,
    /// 0 official root = header root, 1 it differs, 2 the official executor stopped (`err`).
    pub status: u8,
    pub pred: [u8; 32],
    pub real: [u8; 32],
    pub ops: Vec<Op>,
    pub err: String,
    /// Roster lists the block's 22:00 fix wrote: (day, [(key id, weight, first, active)]).
    pub fixes: Vec<(u32, Vec<([u8; 32], u64, bool, bool)>)>,
}

pub struct TeacherFeed {
    r: std::io::BufReader<flate2::read::MultiGzDecoder<std::fs::File>>,
}

impl TeacherFeed {
    pub fn open(p: &std::path::Path) -> Result<Self> {
        let f = std::fs::File::open(p).with_context(|| format!("EXEC_TEACHER {}", p.display()))?;
        let mut r = std::io::BufReader::with_capacity(1 << 20, flate2::read::MultiGzDecoder::new(f));
        let mut m = [0u8; 7];
        r.read_exact(&mut m)?;
        if &m != b"TFOPS2\n" {
            bail!("{}: not a TFOPS2 dump", p.display());
        }
        Ok(Self { r })
    }
    fn u32(&mut self) -> Result<u32> {
        let mut b = [0u8; 4];
        self.r.read_exact(&mut b)?;
        Ok(u32::from_be_bytes(b))
    }
    /// The next record, None at the end of the stream.
    pub fn next(&mut self) -> Result<Option<OfficialRec>> {
        let mut hb = [0u8; 8];
        match self.r.read_exact(&mut hb) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(e) => return Err(e.into()),
        }
        let mut st = [0u8; 1];
        self.r.read_exact(&mut st)?;
        let (mut pred, mut real) = ([0u8; 32], [0u8; 32]);
        self.r.read_exact(&mut pred)?;
        self.r.read_exact(&mut real)?;
        let n = self.u32()?;
        let mut ops = Vec::with_capacity(n as usize);
        for _ in 0..n {
            let kl = self.u32()? as usize;
            let mut k = vec![0u8; kl];
            self.r.read_exact(&mut k)?;
            let vl = self.u32()?;
            let v = if vl == u32::MAX {
                None
            } else {
                let mut v = vec![0u8; vl as usize];
                self.r.read_exact(&mut v)?;
                Some(v)
            };
            ops.push((k, v));
        }
        let mut err = String::new();
        let mut fixes = vec![];
        if st[0] != 2 {
            for _ in 0..self.u32()? {
                let day = self.u32()?;
                let n = self.u32()?;
                let mut l = Vec::with_capacity(n as usize);
                for _ in 0..n {
                    let mut e = [0u8; 42];
                    self.r.read_exact(&mut e)?;
                    l.push((e[..32].try_into().unwrap(), u64::from_be_bytes(e[32..40].try_into().unwrap()), e[40] != 0, e[41] != 0));
                }
                fixes.push((day, l));
            }
        }
        if st[0] == 2 {
            let mut l = [0u8; 2];
            self.r.read_exact(&mut l)?;
            let mut e = vec![0u8; u16::from_be_bytes(l) as usize];
            self.r.read_exact(&mut e)?;
            err = String::from_utf8_lossy(&e).into_owned();
        }
        Ok(Some(OfficialRec { height: u64::from_be_bytes(hb), status: st[0], pred, real, ops, err, fixes }))
    }
}

/// Write set as key -> value, later writes of a key win, rows equal to the pre-state dropped (a put of the stored value, a delete of an absent key).
pub fn normalise(ops: &[Op], pre: &dyn Fn(&[u8]) -> Option<Vec<u8>>) -> BTreeMap<Vec<u8>, Option<Vec<u8>>> {
    let mut m: BTreeMap<Vec<u8>, Option<Vec<u8>>> = BTreeMap::new();
    for (k, v) in ops {
        m.insert(k.clone(), v.clone());
    }
    m.retain(|k, v| &pre(k) != v);
    m
}

fn first_diff(a: &[u8], b: &[u8]) -> usize {
    a.iter().zip(b).position(|(x, y)| x != y).unwrap_or(a.len().min(b.len()))
}

/// Per `family:key-length` counts of equal / value-differs / only-official / only-ours / put-vs-delete, and up to `max_ex` example descriptions (numbers only).
pub struct SetDiff {
    pub fams: BTreeMap<String, BTreeMap<&'static str, u64>>,
    pub examples: Vec<String>,
    pub n_official: usize,
    pub n_ours: usize,
}

pub fn compare(ours: &BTreeMap<Vec<u8>, Option<Vec<u8>>>, off: &BTreeMap<Vec<u8>, Option<Vec<u8>>>, max_ex: usize) -> SetDiff {
    let mut fams: BTreeMap<String, BTreeMap<&'static str, u64>> = BTreeMap::new();
    let mut examples = vec![];
    let keys: std::collections::BTreeSet<&Vec<u8>> = ours.keys().chain(off.keys()).collect();
    for k in keys {
        let fam = format!("{}:{}", hex::encode(&k[..k.len().min(2)]), k.len());
        let cat = match (off.get(k), ours.get(k)) {
            (Some(_), None) => "only-official",
            (None, Some(_)) => "only-ours",
            (Some(a), Some(b)) if a == b => "equal",
            (Some(a), Some(b)) if a.is_none() != b.is_none() => "put-vs-delete",
            _ => "value-differs",
        };
        *fams.entry(fam.clone()).or_default().entry(cat).or_default() += 1;
        if cat != "equal" && examples.len() < max_ex {
            let extra = match (off.get(k), ours.get(k)) {
                (Some(Some(a)), Some(Some(b))) => format!(" @byte {} len {}/{}", first_diff(a, b), a.len(), b.len()),
                _ => String::new(),
            };
            examples.push(format!("{fam}:{cat}{extra}"));
        }
    }
    SetDiff { fams, examples, n_official: off.len(), n_ours: ours.len() }
}

impl SetDiff {
    pub fn equal(&self) -> bool {
        self.fams.values().all(|c| c.keys().all(|k| *k == "equal"))
    }
    /// `family:category` of every differing row kind, sorted, the cause signature of the block.
    pub fn signature(&self) -> Vec<String> {
        let mut v = vec![];
        for (f, c) in &self.fams {
            for (k, n) in c {
                if *k != "equal" && *n > 0 {
                    v.push(format!("{f}:{k}"));
                }
            }
        }
        v
    }
    pub fn json_fams(&self) -> serde_json::Value {
        let mut m = serde_json::Map::new();
        for (f, c) in &self.fams {
            let d: serde_json::Map<String, serde_json::Value> = c.iter().filter(|(k, _)| **k != "equal").map(|(k, n)| (k.to_string(), json!(n))).collect();
            if !d.is_empty() {
                m.insert(f.clone(), d.into());
            }
        }
        m.into()
    }
}

/// The op types of a block's transactions (section 6) as `0x1004` strings, in order; `parse-fail` for one that does not decode.
pub fn op_types(body: &crate::body::Body) -> Vec<String> {
    body.sections
        .iter()
        .filter(|s| s.0 == crate::body::SECTION_TXS)
        .flat_map(|s| s.1.iter())
        .map(|t| match crate::tx::parse_tx(t) {
            Ok(x) => format!("0x{:03x}", x.op_type),
            Err(_) => "parse-fail".into(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rows_that_change_nothing_are_not_differences() {
        let pre = |k: &[u8]| if k == [0x0c, 0x10] { Some(vec![1]) } else { None };
        // ours puts the stored value (a no-op) and deletes an absent key; the official side writes neither
        let ours = normalise(&[(vec![0x0c, 0x10], Some(vec![1])), (vec![0x0a, 0x06], None), (vec![0x09, 0x01], Some(vec![5]))], &pre);
        let off = normalise(&[(vec![0x09, 0x01], Some(vec![5]))], &pre);
        let d = compare(&ours, &off, 3);
        assert!(d.equal(), "{:?}", d.signature());
    }

    #[test]
    fn categories_and_signature() {
        let pre = |_: &[u8]| None;
        let ours = normalise(&[(vec![0x09, 0x01, 1], Some(vec![1, 2])), (vec![0x0c, 0x12], Some(vec![9]))], &pre);
        let off = normalise(&[(vec![0x09, 0x01, 1], Some(vec![1, 3])), (vec![0x0e, 0x05], Some(vec![4]))], &pre);
        let d = compare(&ours, &off, 3);
        assert!(!d.equal());
        assert_eq!(d.signature(), vec!["0901:3:value-differs", "0c12:2:only-ours", "0e05:2:only-official"]);
        assert!(d.examples[0].starts_with("0901:3:value-differs @byte 1"));
    }
}
