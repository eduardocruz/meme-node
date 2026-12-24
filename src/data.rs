//! Input data for verify mode: raw blocks (JSON lines), optional node-API JSON, validator public keys.
//! The block source is a trait so later modes can read `.seg` files or the network instead.
use crate::hash::*;
use anyhow::{Context, Result};
use serde::Deserialize;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use std::path::Path;

/// A block as stored: signed header (from the network id on) and body bytes.
pub struct RawBlock {
    pub height: u64,
    pub slot: u64,
    pub rule: u32,
    pub header: Vec<u8>,
    pub body: Vec<u8>,
}

pub trait BlockSource {
    fn blocks(&self) -> Result<Vec<RawBlock>>;
}

#[derive(Deserialize)]
struct DumpLine {
    height: u64,
    slot: u64,
    #[serde(default)]
    rule: u32,
    header: String,
    body: String,
}

/// Blocks from a `blocks-dump.txt` JSON-lines file (the spec repo's sample format).
pub struct DumpFile(pub std::path::PathBuf);

impl BlockSource for DumpFile {
    fn blocks(&self) -> Result<Vec<RawBlock>> {
        let txt = std::fs::read_to_string(&self.0).with_context(|| format!("reading {}", self.0.display()))?;
        let mut out = Vec::new();
        for l in txt.lines().filter(|l| !l.trim().is_empty()) {
            let d: DumpLine = serde_json::from_str(l)?;
            out.push(RawBlock { height: d.height, slot: d.slot, rule: d.rule, header: unhex(&d.header)?, body: unhex(&d.body)? });
        }
        out.sort_by_key(|b| b.height);
        Ok(out)
    }
}

/// Public local-API JSON (`{route, body}` lines), keyed by route. Optional cross-check data.
pub struct Api(pub HashMap<String, Value>);

impl Api {
    pub fn load(path: &Path) -> Result<Api> {
        let txt = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        let mut m = HashMap::new();
        for l in txt.lines().filter(|l| !l.trim().is_empty()) {
            let v: Value = serde_json::from_str(l)?;
            let route = v["route"].as_str().unwrap_or_default().to_string();
            let body: Value = serde_json::from_str(v["body"].as_str().unwrap_or("null"))?;
            m.insert(route, body);
        }
        Ok(Api(m))
    }
    pub fn block(&self, height: u64) -> Option<&Value> {
        self.0.get(&format!("/api/v1/chain/block/{height}"))
    }
}

/// key_id (0x hex) -> 48-byte BLS public key.
pub fn load_pubkeys(path: &Path) -> Result<BTreeMap<String, Vec<u8>>> {
    let txt = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let mut m = BTreeMap::new();
    for l in txt.lines().filter(|l| !l.trim().is_empty()) {
        let mut it = l.split_whitespace();
        let (Some(id), Some(pk)) = (it.next(), it.next()) else { continue };
        m.insert(id.to_string(), unhex(pk)?);
    }
    Ok(m)
}

/// Like `load_pubkeys`, but an entry is kept only if its key id recomputes from the 48-byte key (`K(T("6529.KeyId.v1") || U(4) || K(pk))`, the sha256-prefix id of
/// the spec); a wrong or truncated line is dropped, never trusted.
pub fn load_pubkeys_checked(path: &Path) -> Result<BTreeMap<String, Vec<u8>>> {
    Ok(load_pubkeys(path)?.into_iter().filter(|(id, pk)| pk.len() == 48 && format!("0x{}", hex::encode(crate::header::key_id(pk))) == *id).collect())
}

/// The id-checked keys of `validator-pubkeys-registry-extra.txt` (spec data, V25.4: the 37 keys of the `0c13` registry records that `validator-pubkeys.txt` lacks,
/// among them the rejoin key `3f465f15..` of day 20786): from the data folder when it has the file, else the copy bundled in `testdata/`; plus, always, the
/// bundled `testdata/validator-pubkeys-late.txt` (the five keys registered after those lists were cut, proposers of blocks up to 43775; id-checked; the fifth, 98414e63.., is in no state log: its 48 bytes are in the body of block 40709).
pub fn registry_extra_pubkeys(data: &Path) -> BTreeMap<String, Vec<u8>> {
    let td = Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata");
    let mut m = load_pubkeys_checked(&data.join("validator-pubkeys-registry-extra.txt")).or_else(|_| load_pubkeys_checked(&td.join("validator-pubkeys-registry-extra.txt"))).unwrap_or_default();
    for (id, pk) in load_pubkeys_checked(&td.join("validator-pubkeys-late.txt")).unwrap_or_default() {
        m.entry(id).or_insert(pk);
    }
    m
}

/// The validator keys carried by the section-4 grants of one block body, as `(0x key id, 48-byte key)`. The id is recomputed from the 48 bytes
/// (`header::key_id`), so an entry is self-certifying; an item that does not parse adds nothing. This does NOT check the grant's wallet signature or
/// the per-key PoP: a caller that must be fail-closed (the light verifier) learns keys only from grants it has verified
/// (`light::verifier::grants_check`); offline sweeps over an archived chain pre-scan the bodies with this.
pub fn grant_keys_of_body(body: &crate::body::Body) -> Vec<(String, Vec<u8>)> {
    let mut out = vec![];
    for (sid, items) in &body.sections {
        if *sid != 4 {
            continue;
        }
        for it in items {
            if let Ok(crate::auth::Item::Grant(g)) = crate::auth::parse_item(it) {
                for k in &g.keys {
                    out.push((format!("0x{}", hex::encode(crate::header::key_id(&k.pubkey))), k.pubkey.to_vec()));
                }
            }
        }
    }
    out
}

/// Adds the grant keys of `body` to `into` for ids it does not hold yet (files and records keep precedence); returns how many were added.
pub fn learn_grant_keys(into: &mut BTreeMap<String, Vec<u8>>, body: &crate::body::Body) -> usize {
    let mut n = 0;
    for (id, pk) in grant_keys_of_body(body) {
        if let std::collections::btree_map::Entry::Vacant(e) = into.entry(id) {
            e.insert(pk);
            n += 1;
        }
    }
    n
}

/// Pre-scan: every section-4 grant key of the bodies in the given chunk files (`bodies-all/*.txt.gz`, or plain JSON-line dumps with a `body` field).
/// Blocks without a stored body are skipped. Fork siblings are scanned too: a key is self-certifying (its id is its hash), so a sibling's grant
/// adds no trust to anything but a signature check against that very key.
pub fn scan_grant_pubkeys(chunks: &[std::path::PathBuf]) -> Result<BTreeMap<String, Vec<u8>>> {
    use std::io::Read;
    let mut m = BTreeMap::new();
    for f in chunks {
        let mut s = String::new();
        if f.extension().is_some_and(|x| x == "gz") {
            flate2::read::GzDecoder::new(std::fs::File::open(f).with_context(|| format!("opening {}", f.display()))?).read_to_string(&mut s)?;
        } else {
            s = std::fs::read_to_string(f).with_context(|| format!("reading {}", f.display()))?;
        }
        for l in s.lines().filter(|l| l.starts_with('{')) {
            let v: Value = serde_json::from_str(l)?;
            let Some(hx) = v["body"].as_str() else { continue };
            if let Ok(body) = unhex(hx).and_then(|b| crate::body::parse_body(&b)) {
                learn_grant_keys(&mut m, &body);
            }
        }
    }
    Ok(m)
}

/// Blocks read straight from `.seg` files under a chain folder (read-only scan; same recognition rule as the spec's
/// `dump_bodies.py`: network id preceded by `41010001`, plausible rule, a body length that fits). Fork siblings are all
/// returned, deduplicated by block root; the optional range limits heights.
pub struct SegDir {
    pub dir: std::path::PathBuf,
    pub range: Option<(u64, u64)>,
}

fn collect_segs(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) -> Result<()> {
    for e in std::fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))? {
        let p = e?.path();
        if p.is_dir() {
            collect_segs(&p, out)?;
        } else if p.extension().is_some_and(|x| x == "seg") {
            out.push(p);
        }
    }
    Ok(())
}

impl BlockSource for SegDir {
    fn blocks(&self) -> Result<Vec<RawBlock>> {
        let mut files = Vec::new();
        collect_segs(&self.dir, &mut files)?;
        files.sort();
        let net = NETWORK_ID;
        let u = |b: &[u8]| be(b) as u64;
        let mut seen = std::collections::HashSet::new();
        let mut out = Vec::new();
        for f in files {
            let d = std::fs::read(&f).with_context(|| format!("reading {}", f.display()))?;
            let mut i = 4;
            while i + 318 <= d.len() {
                let Some(off) = d[i..].iter().position(|b| *b == net[0]) else { break };
                i += off;
                if i + 318 > d.len() { break }
                if d[i..i + 32] == net && d[i - 4..i] == [0x41, 0x01, 0x00, 0x01] {
                    let (rule, slot, h) = (u(&d[i + 32..i + 36]) as u32, u(&d[i + 36..i + 44]), u(&d[i + 44..i + 52]));
                    let in_range = self.range.is_none_or(|(a, b)| a <= h && h <= b);
                    if (1..=50).contains(&rule) && in_range {
                        let (n, bl) = (u(&d[i + 314..i + 318]) as usize, u(&d[i + 308..i + 312]) as usize);
                        let end = i + 318 + 25 * n + 96;
                        if end + 2 + bl <= d.len() {
                            let header = d[i..end].to_vec();
                            if let Ok(hdr) = crate::header::parse_header(&header) {
                                if seen.insert(crate::header::block_root(&hdr)) {
                                    out.push(RawBlock { height: h, slot, rule, header, body: d[end + 2..end + 2 + bl].to_vec() });
                                }
                            }
                        }
                    }
                }
                i += 1;
            }
        }
        out.sort_by_key(|b| (b.height, b.slot));
        Ok(out)
    }
}

/// `(from, to)` of a body chunk file name `bodies-<from>-<to>.txt.gz`.
pub fn chunk_range(p: &Path) -> Option<(u64, u64)> {
    let n = p.file_name()?.to_str()?.strip_prefix("bodies-")?.strip_suffix(".txt.gz")?;
    // the gap exports (`bodies-gaps-60141-63379`) carry their range after a `gaps-` word
    let n = n.strip_prefix("gaps-").unwrap_or(n);
    let (a, b) = n.split_once('-')?;
    Some((a.parse().ok()?, b.parse().ok()?))
}

/// The body chunks of `<data>/bodies-all`, in height order. Chain exports are cumulative (`bodies-39200-42391.txt.gz`, then `bodies-39200-43316.txt.gz`
/// holds the first run again): a chunk whose range lies inside the range of another chunk is dropped, so the highest-range file of a start wins and
/// no block is read twice. Files that do not follow the naming are kept.
pub fn body_chunk_files(data: &Path) -> Result<Vec<std::path::PathBuf>> {
    let dir = data.join("bodies-all");
    let all: Vec<std::path::PathBuf> = std::fs::read_dir(&dir).with_context(|| format!("reading {}", dir.display()))?.filter_map(|e| e.ok().map(|e| e.path())).filter(|p| p.extension().is_some_and(|x| x == "gz")).collect();
    let ranges: Vec<Option<(u64, u64)>> = all.iter().map(|p| chunk_range(p)).collect();
    let mut keep: Vec<(u64, std::path::PathBuf)> = vec![];
    for (i, p) in all.iter().enumerate() {
        let r = ranges[i];
        let covered = r.is_some_and(|(a, b)| ranges.iter().enumerate().any(|(j, o)| j != i && o.is_some_and(|(c, d)| c <= a && b <= d && (c, d) != (a, b) || (c, d) == (a, b) && j < i)));
        if !covered {
            keep.push((r.map(|x| x.0).unwrap_or(0), p.clone()));
        }
    }
    keep.sort();
    Ok(keep.into_iter().map(|x| x.1).collect())
}

/// Canonical block roots by height up to `to`: `canonical-chain.txt`, extended past its last row by the chunks of a later chain export (blocks with their fork
/// siblings). The canonical chain beyond the list is the parent walk from the highest block (at most `to`) down to the last listed root; it is used only
/// if the walk reaches that root at height last + 1, so a chunk that does not continue the list adds nothing (the consumers then report `no data`).
pub fn canonical_heights(data: &Path, to: u64) -> Result<HashMap<B32, u64>> {
    use std::io::Read;
    let text = std::fs::read_to_string(data.join("canonical-chain.txt")).with_context(|| format!("reading {}/canonical-chain.txt", data.display()))?;
    let mut canon: HashMap<B32, u64> = HashMap::new();
    let mut last: Option<(u64, B32)> = None;
    for l in text.lines().filter(|l| !l.starts_with('#') && !l.trim().is_empty()) {
        let p: Vec<&str> = l.split_whitespace().collect();
        let h: u64 = p[0].parse()?;
        let r = unhex32(p[2])?;
        if last.is_none_or(|x| h > x.0) {
            last = Some((h, r));
        }
        if h <= to {
            canon.insert(r, h);
        }
    }
    let Some((last_h, last_root)) = last else { return Ok(canon) };
    if to <= last_h {
        return Ok(canon);
    }
    let mut blocks: HashMap<B32, (u64, B32)> = HashMap::new();
    for f in body_chunk_files(data)?.iter().filter(|f| chunk_range(f).map(|r| r.1).unwrap_or(u64::MAX) > last_h) {
        let mut s = String::new();
        flate2::read::GzDecoder::new(std::fs::File::open(f)?).read_to_string(&mut s).with_context(|| format!("reading {}", f.display()))?;
        for l in s.lines().filter(|l| !l.trim().is_empty()) {
            let j: Value = serde_json::from_str(l)?;
            let (Some(h), Some(hd), Some(bd)) = (j["height"].as_u64(), j["header"].as_str(), j["body"].as_str()) else { continue };
            if h <= last_h || h > to || bd.is_empty() {
                continue;
            }
            if let Ok(hdr) = crate::header::parse_header(&unhex(hd)?) {
                blocks.insert(crate::header::block_root(&hdr), (h, hdr.parent));
            }
        }
    }
    let top = blocks.values().map(|x| x.0).max().unwrap_or(0);
    let mut tips: Vec<&B32> = blocks.iter().filter(|(_, v)| v.0 == top).map(|(k, _)| k).collect();
    tips.sort();
    for tip in tips {
        let (mut cur, mut walk) = (*tip, vec![]);
        while let Some((h, parent)) = blocks.get(&cur) {
            walk.push((cur, *h));
            cur = *parent;
        }
        if cur == last_root && walk.last().map(|w| w.1) == Some(last_h + 1) {
            canon.extend(walk);
            break;
        }
    }
    Ok(canon)
}

#[cfg(test)]
mod chunk_tests {
    use super::*;

    fn dir_with(tag: &str, names: &[&str]) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("meme-chunks-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("bodies-all")).unwrap();
        for n in names {
            std::fs::write(d.join("bodies-all").join(n), b"").unwrap();
        }
        d
    }

    #[test]
    fn chunk_range_reads_the_file_name() {
        assert_eq!(chunk_range(Path::new("x/bodies-39200-43316.txt.gz")), Some((39200, 43316)));
        assert_eq!(chunk_range(Path::new("bodies-0-4999.txt.gz")), Some((0, 4999)));
        assert_eq!(chunk_range(Path::new("headers-39200-43316.txt")), None);
        assert_eq!(chunk_range(Path::new("bodies-gaps-60141-63379.txt.gz")), Some((60141, 63379)));
    }

    /// Run 1 (`bodies-39200-42391`) and run 2 (`bodies-39200-43316`, a superset) of the chain export are both in the folder: only the highest range is read.
    #[test]
    fn a_superset_chunk_replaces_the_earlier_export_chunk() {
        let d = dir_with("sup", &["bodies-38282-39199.txt.gz", "bodies-39200-42391.txt.gz", "bodies-39200-43316.txt.gz", "bodies-0-4999.txt.gz"]);
        let names: Vec<String> = body_chunk_files(&d).unwrap().iter().map(|p| p.file_name().unwrap().to_str().unwrap().to_string()).collect();
        assert_eq!(names, ["bodies-0-4999.txt.gz", "bodies-38282-39199.txt.gz", "bodies-39200-43316.txt.gz"]);
        std::fs::remove_dir_all(d).ok();
    }

    /// Disjoint and partly overlapping ranges are all kept (only a range inside another range is dropped).
    #[test]
    fn disjoint_chunks_are_all_kept() {
        let d = dir_with("dis", &["bodies-0-4999.txt.gz", "bodies-5000-9999.txt.gz", "bodies-9000-12000.txt.gz"]);
        assert_eq!(body_chunk_files(&d).unwrap().len(), 3);
        std::fs::remove_dir_all(d).ok();
    }
}

#[cfg(test)]
mod grant_scan_tests {
    use super::*;

    /// A body with one section-4 grant item per entry (the given 48-byte keys; no wallet signature, never checked here); `junk` adds items that do not parse.
    fn body_with(grants: &[&[[u8; 48]]], junk: bool) -> crate::body::Body {
        let mut items: Vec<Vec<u8>> = vec![];
        for keys in grants {
            let mut it = 2u16.to_be_bytes().to_vec();
            it.extend([0xAA; 20]);
            it.extend(1u64.to_be_bytes());
            it.extend(0u64.to_be_bytes());
            it.extend([0u8; 32]);
            it.extend((keys.len() as u32).to_be_bytes());
            for k in *keys {
                it.extend(k);
                it.extend(10_000u16.to_be_bytes());
                it.extend([0u8; 96]);
            }
            it.extend([0u8; 65]);
            items.push(it);
        }
        if junk {
            items.push(vec![0, 2, 1, 2, 3]);
            items.push(vec![0, 9]);
        }
        crate::body::Body { version: 1, sections: vec![(1, vec![vec![0; 128]]), (4, items)], trailing: vec![] }
    }

    #[test]
    fn grant_keys_resolve_with_their_recomputed_id_and_files_keep_precedence() {
        let (a, b, c) = ([1u8; 48], [2u8; 48], [3u8; 48]);
        let body = body_with(&[&[a, b], &[c]], true);
        let got = grant_keys_of_body(&body);
        assert_eq!(got.len(), 3, "junk items add nothing");
        for (id, pk) in &got {
            assert_eq!(*id, format!("0x{}", hex::encode(crate::header::key_id(pk))), "id recomputes from the 48 bytes");
        }
        let mut m = BTreeMap::new();
        // a key already supplied (a file or a record) is not replaced
        m.insert(got[0].0.clone(), vec![0xEE; 48]);
        assert_eq!(learn_grant_keys(&mut m, &body), 2);
        assert_eq!(m[&got[0].0], vec![0xEE; 48]);
        assert_eq!(m[&got[1].0], b.to_vec());
        // a second scan of the same body adds nothing
        assert_eq!(learn_grant_keys(&mut m, &body), 0);
        // a body without section 4 adds nothing
        let none = crate::body::Body { version: 1, sections: vec![(1, vec![vec![0; 128]])], trailing: vec![] };
        assert!(grant_keys_of_body(&none).is_empty());
    }

    #[test]
    fn scan_reads_gz_and_plain_chunks_and_skips_rows_without_a_body() {
        use std::io::Write;
        let k = [5u8; 48];
        let b = body_with(&[&[k]], false);
        let mut raw = b.version.to_be_bytes().to_vec();
        raw.extend((b.sections.len() as u32).to_be_bytes());
        for (sid, items) in &b.sections {
            raw.extend(sid.to_be_bytes());
            raw.extend((items.len() as u32).to_be_bytes());
            for it in items {
                raw.extend((it.len() as u32).to_be_bytes());
                raw.extend(it);
            }
        }
        let line = format!("{{\"height\":1,\"body\":\"{}\"}}\n{{\"height\":2}}\n", hex::encode(&raw));
        let d = std::env::temp_dir().join(format!("meme-grant-scan-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let (plain, gz) = (d.join("b.txt"), d.join("b.txt.gz"));
        std::fs::write(&plain, &line).unwrap();
        let mut e = flate2::write::GzEncoder::new(std::fs::File::create(&gz).unwrap(), flate2::Compression::fast());
        e.write_all(line.as_bytes()).unwrap();
        e.finish().unwrap();
        let id = format!("0x{}", hex::encode(crate::header::key_id(&k)));
        for f in [plain, gz] {
            let m = scan_grant_pubkeys(&[f]).unwrap();
            assert_eq!(m.get(&id), Some(&k.to_vec()));
            assert_eq!(m.len(), 1);
        }
        std::fs::remove_dir_all(d).ok();
    }
}

#[cfg(test)]
mod late_keys_tests {
    #[test]
    fn bundled_late_keys_recompute_their_ids() {
        // `load_pubkeys_checked` drops a key whose id does not recompute, so presence in the merged list proves the id check
        let m = super::registry_extra_pubkeys(std::path::Path::new("/nonexistent"));
        for id in ["1823beb1771341cefa27d44830ffafa8a7479d72b93bb8df1afa6f3a2ccd6925", "17a01dfee72389ac90dc9de3b9c81a3b00e88ad1258cd667265d299091452c73", "1fce12a08e7f7b681b86ed1a8ca714ba876c7f49a69da991075bf7b4d3ec0033", "5907e3dd2a2a67a1d1127dc4f7b4f690bc058a6601a776b53c40fc3911b9c806", "98414e63ac77957c03fc5a72997b8c1dfae277ae3c8f07c2105170d7e10cea75"] {
            assert!(m.contains_key(&format!("0x{id}")), "{id}");
        }
    }
}
