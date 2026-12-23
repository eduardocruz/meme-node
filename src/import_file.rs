//! The "Identities v1" import file of rule 6 (P61 1.14 / 4.7; official `crates/chain-tx/src/identities.rs` and `crates/chain-exec/src/import/identities.rs`):
//! parse it, check it against the schedule's `importFileHash` (rule param 0x061b, [`predict_import::FILE_HASH`]), and turn it into the unit list the
//! import executes ([`predict_import::Unit`], in the official order A..E: identities, reserved handles, delegations, REP categories, ratings, raters,
//! totals, the end unit). The result is an [`ImportOracle`], so the executor runs the 137 import calls (43,511..=43,647) from the FILE, not from the
//! export's state log (`ImportOracle::load`).
//!
//! The file is private data (wallets, handles, ratings): it is never committed anywhere. It is read from `MEME_IDENTITIES_FILE` or from
//! `<data dir>/genesis/identities` (see [`locate`]); nothing in this module prints a row, a wallet, a handle or a rating, only counts and hashes.
//!
//! Layout (big-endian, exact; no padding):
//! ```text
//! u16 0x411B | u16 1 | header | list<identity> | list<string> reserved | list<delegation> | list<rating>      (list = u32 count, then the items)
//! header     = u32 tdhDay | u64 freezeBlock | b32 freezeBlockHash | u64 freezeMs | b20 exporterRevision | b32 profileDocsRoot | u32 x4 counts
//! identity   = b16 legacyId | string handle | list<b20> wallets | b20 primary | bytes profileDocCid | u64 xtdh
//! delegation = b20 delegator | b20 collection | b20 delegate | u16 useCase | u64 expiry | u8 allTokens | b32 tokenId | u64 ethBlock | u32 logIndex
//! rating     = b16 rater | u8 matter | b16 target | string category | i64 value          (string / bytes = u32 length, then the bytes)
//! ```
use crate::exec::ids::{category_id_bytes, holder_id, principal_id_of_address, word_addr};
use crate::hash::{k, B32};
use crate::predict_import::{self as pi, ImportOracle, Unit};
use anyhow::{bail, Context, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

pub const SCHEMA: u16 = 0x411B;
pub const VERSION: u16 = 1;
/// The most bytes the file may hold (256 MiB, P61 4.7 rule 1).
pub const MAX_FILE_BYTES: u64 = 268_435_456;
/// The file's name beside the genesis files, and the environment variable that names it.
pub const FILE_NAME: &str = "identities";
pub const ENV: &str = "MEME_IDENTITIES_FILE";
const MAX_HANDLE: u32 = 15;
const MAX_CID: u32 = 64;
const MAX_CATEGORY: u32 = 100;
const MAX_WALLETS: u32 = 16;
const DAY_MS: u64 = 86_400_000;
const Z32: B32 = [0u8; 32];

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Header {
    pub tdh_day: u32,
    pub freeze_block: u64,
    pub freeze_block_hash: B32,
    pub freeze_ms: u64,
    pub exporter_revision: [u8; 20],
    pub profile_docs_root: B32,
    pub identity_count: u32,
    pub reserved_count: u32,
    pub delegation_count: u32,
    pub rating_count: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IdentityEntry {
    pub legacy_id: [u8; 16],
    pub handle: Vec<u8>,
    pub wallets: Vec<[u8; 20]>,
    pub primary: [u8; 20],
    pub profile_doc_cid: Vec<u8>,
    pub xtdh: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DelegationEntry {
    pub delegator: [u8; 20],
    pub collection: [u8; 20],
    pub delegate: [u8; 20],
    pub use_case: u16,
    pub expiry: u64,
    pub all_tokens: u8,
    pub token_id: B32,
    pub eth_block: u64,
    pub log_index: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RatingEntry {
    pub rater: [u8; 16],
    /// 1 REP, 2 NIC.
    pub matter: u8,
    pub target: [u8; 16],
    pub category: Vec<u8>,
    pub value: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IdentitiesFile {
    pub header: Header,
    pub identities: Vec<IdentityEntry>,
    pub reserved: Vec<Vec<u8>>,
    pub delegations: Vec<DelegationEntry>,
    pub ratings: Vec<RatingEntry>,
}

/// keccak256 of a file's bytes: the schedule's `importFileHash`.
pub fn file_hash(bytes: &[u8]) -> B32 {
    k(&[bytes])
}

struct Rd<'a> {
    b: &'a [u8],
    o: usize,
}

impl<'a> Rd<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.b.len() - self.o < n {
            bail!("not exact CE: the file ends inside a field at byte {}", self.o);
        }
        let s = &self.b[self.o..self.o + n];
        self.o += n;
        Ok(s)
    }
    fn fixed<const N: usize>(&mut self) -> Result<[u8; N]> {
        Ok(self.take(N)?.try_into().expect("N bytes"))
    }
    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.fixed()?))
    }
    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.fixed()?))
    }
    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.fixed()?))
    }
    /// A list count or a byte length, held to `max`.
    fn len(&mut self, max: u32, what: &str) -> Result<usize> {
        let at = self.o;
        let n = self.u32()?;
        if n > max {
            bail!("not exact CE: {what} of {n} (maximum {max}) at byte {at}");
        }
        Ok(n as usize)
    }
    fn bytes(&mut self, max: u32, what: &str) -> Result<Vec<u8>> {
        let n = self.len(max, what)?;
        Ok(self.take(n)?.to_vec())
    }
    /// A CE string: UTF-8 with no NUL.
    fn string(&mut self, max: u32, what: &str) -> Result<Vec<u8>> {
        let at = self.o;
        let b = self.bytes(max, what)?;
        if std::str::from_utf8(&b).is_err() || b.contains(&0) {
            bail!("not exact CE: {what} is not text at byte {at}");
        }
        Ok(b)
    }
}

fn put_bytes(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u32).to_be_bytes());
    out.extend_from_slice(b);
}

impl IdentitiesFile {
    /// The header's four counts set to the lists' lengths.
    pub fn with_counts(mut self) -> IdentitiesFile {
        self.header.identity_count = self.identities.len() as u32;
        self.header.reserved_count = self.reserved.len() as u32;
        self.header.delegation_count = self.delegations.len() as u32;
        self.header.rating_count = self.ratings.len() as u32;
        self
    }

    /// The file's bytes (the layout in the module doc). Used by the tests to build a small synthetic file; the official encoder is
    /// `IdentitiesFile::encode` of `chain-tx`.
    pub fn encode(&self) -> Vec<u8> {
        let mut o = Vec::new();
        o.extend_from_slice(&SCHEMA.to_be_bytes());
        o.extend_from_slice(&VERSION.to_be_bytes());
        let h = &self.header;
        o.extend_from_slice(&h.tdh_day.to_be_bytes());
        o.extend_from_slice(&h.freeze_block.to_be_bytes());
        o.extend_from_slice(&h.freeze_block_hash);
        o.extend_from_slice(&h.freeze_ms.to_be_bytes());
        o.extend_from_slice(&h.exporter_revision);
        o.extend_from_slice(&h.profile_docs_root);
        for c in [h.identity_count, h.reserved_count, h.delegation_count, h.rating_count] {
            o.extend_from_slice(&c.to_be_bytes());
        }
        o.extend_from_slice(&(self.identities.len() as u32).to_be_bytes());
        for e in &self.identities {
            o.extend_from_slice(&e.legacy_id);
            put_bytes(&mut o, &e.handle);
            o.extend_from_slice(&(e.wallets.len() as u32).to_be_bytes());
            for w in &e.wallets {
                o.extend_from_slice(w);
            }
            o.extend_from_slice(&e.primary);
            put_bytes(&mut o, &e.profile_doc_cid);
            o.extend_from_slice(&e.xtdh.to_be_bytes());
        }
        o.extend_from_slice(&(self.reserved.len() as u32).to_be_bytes());
        for r in &self.reserved {
            put_bytes(&mut o, r);
        }
        o.extend_from_slice(&(self.delegations.len() as u32).to_be_bytes());
        for d in &self.delegations {
            o.extend_from_slice(&d.delegator);
            o.extend_from_slice(&d.collection);
            o.extend_from_slice(&d.delegate);
            o.extend_from_slice(&d.use_case.to_be_bytes());
            o.extend_from_slice(&d.expiry.to_be_bytes());
            o.push(d.all_tokens);
            o.extend_from_slice(&d.token_id);
            o.extend_from_slice(&d.eth_block.to_be_bytes());
            o.extend_from_slice(&d.log_index.to_be_bytes());
        }
        o.extend_from_slice(&(self.ratings.len() as u32).to_be_bytes());
        for r in &self.ratings {
            o.extend_from_slice(&r.rater);
            o.push(r.matter);
            o.extend_from_slice(&r.target);
            put_bytes(&mut o, &r.category);
            o.extend_from_slice(&r.value.to_be_bytes());
        }
        o
    }

    /// Exact decoding (4.7 rule 1: the layout, every byte consumed, the header counts equal the lists' lengths) and the structural rules the
    /// units depend on (2 to 6 in part: the order of each list, wallets, the references of the ratings). Errors never quote a row.
    pub fn decode(bytes: &[u8]) -> Result<IdentitiesFile> {
        let mut r = Rd { b: bytes, o: 0 };
        let (id, version) = (r.u16()?, r.u16()?);
        if (id, version) != (SCHEMA, VERSION) {
            bail!("rule 1: schema 0x{id:04X} version {version}, not Identities v1");
        }
        let header = Header {
            tdh_day: r.u32()?,
            freeze_block: r.u64()?,
            freeze_block_hash: r.fixed()?,
            freeze_ms: r.u64()?,
            exporter_revision: r.fixed()?,
            profile_docs_root: r.fixed()?,
            identity_count: r.u32()?,
            reserved_count: r.u32()?,
            delegation_count: r.u32()?,
            rating_count: r.u32()?,
        };
        let n = r.len(1_048_576, "identity list")?;
        let mut identities = Vec::with_capacity(n.min(1 << 16));
        for _ in 0..n {
            let legacy_id = r.fixed()?;
            let handle = r.string(MAX_HANDLE, "a handle")?;
            let w = r.len(MAX_WALLETS, "a wallet list")?;
            let mut wallets = Vec::with_capacity(w);
            for _ in 0..w {
                wallets.push(r.fixed()?);
            }
            let primary = r.fixed()?;
            let profile_doc_cid = r.bytes(MAX_CID, "a profile document cid")?;
            let xtdh = r.u64()?;
            identities.push(IdentityEntry { legacy_id, handle, wallets, primary, profile_doc_cid, xtdh });
        }
        let n = r.len(65_536, "reserved-handle list")?;
        let mut reserved = Vec::with_capacity(n.min(1 << 16));
        for _ in 0..n {
            reserved.push(r.string(MAX_HANDLE, "a reserved handle")?);
        }
        let n = r.len(1_048_576, "delegation list")?;
        let mut delegations = Vec::with_capacity(n.min(1 << 16));
        for _ in 0..n {
            delegations.push(DelegationEntry {
                delegator: r.fixed()?,
                collection: r.fixed()?,
                delegate: r.fixed()?,
                use_case: r.u16()?,
                expiry: r.u64()?,
                all_tokens: r.u8()?,
                token_id: r.fixed()?,
                eth_block: r.u64()?,
                log_index: r.u32()?,
            });
        }
        let n = r.len(4_194_304, "rating list")?;
        let mut ratings = Vec::with_capacity(n.min(1 << 16));
        for _ in 0..n {
            ratings.push(RatingEntry {
                rater: r.fixed()?,
                matter: r.u8()?,
                target: r.fixed()?,
                category: r.string(MAX_CATEGORY, "a rating category")?,
                value: r.u64()? as i64,
            });
        }
        if r.o != bytes.len() {
            bail!("rule 1: {} bytes after the last list", bytes.len() - r.o);
        }
        let f = IdentitiesFile { header, identities, reserved, delegations, ratings };
        let h = &f.header;
        for (list, want, got) in [
            ("identities", h.identity_count, f.identities.len()),
            ("reserved handles", h.reserved_count, f.reserved.len()),
            ("delegations", h.delegation_count, f.delegations.len()),
            ("ratings", h.rating_count, f.ratings.len()),
        ] {
            if want as usize != got {
                bail!("rule 1: the header counts {want} {list}, the list holds {got}");
            }
        }
        f.check()?;
        Ok(f)
    }

    /// The part of 4.7's rules 2 to 7 that the unit generation relies on (order and references). The official check also tests handle and cid
    /// syntax; that is covered by the hash here (a file with the schedule's keccak256 is the file the chain accepted).
    fn check(&self) -> Result<()> {
        let mut prev: Option<([u8; 16], [u8; 20])> = None;
        let mut legacy: BTreeSet<[u8; 16]> = BTreeSet::new();
        let mut wallets: BTreeSet<[u8; 20]> = BTreeSet::new();
        for (i, e) in self.identities.iter().enumerate() {
            if e.wallets.is_empty() || e.wallets.iter().any(|w| *w == [0; 20]) {
                bail!("rule 2: identity {i}: no wallet or a zero wallet");
            }
            if e.wallets.windows(2).any(|p| p[0] >= p[1]) {
                bail!("rule 2: identity {i}: wallets not strictly ascending");
            }
            if !e.wallets.contains(&e.primary) {
                bail!("rule 2: identity {i}: a primary that is not one of its wallets");
            }
            if e.legacy_id == [0; 16] && (!e.handle.is_empty() || !e.profile_doc_cid.is_empty()) {
                bail!("rule 2: identity {i}: no profile, and a handle or a cid");
            }
            if e.xtdh != 0 {
                bail!("rule 2: identity {i}: an xTDH other than 0");
            }
            let key = (e.legacy_id, e.wallets[0]);
            if prev.is_some_and(|p| p >= key) {
                bail!("rule 2: identity {i}: not strictly ascending by (legacyId, first wallet)");
            }
            prev = Some(key);
            if e.legacy_id != [0; 16] && !legacy.insert(e.legacy_id) {
                bail!("rule 2: identity {i}: a legacyId twice");
            }
            if e.wallets.iter().any(|w| !wallets.insert(*w)) {
                bail!("rule 3: identity {i} holds a wallet another holds");
            }
        }
        if self.reserved.windows(2).any(|p| p[0] >= p[1]) {
            bail!("rule 4: reserved handles not strictly ascending");
        }
        for (i, p) in self.delegations.windows(2).enumerate() {
            let key = |d: &DelegationEntry| (d.delegator, d.collection, d.delegate, d.use_case, d.all_tokens, d.token_id);
            if key(&p[0]) >= key(&p[1]) {
                bail!("rule 5: delegation {}: not strictly ascending", i + 1);
            }
        }
        let mut prev: Option<([u8; 16], u8, [u8; 16], B32)> = None;
        for (i, r) in self.ratings.iter().enumerate() {
            if r.matter != 1 && r.matter != 2 {
                bail!("rule 6: rating {i}: a matter neither REP nor NIC");
            }
            if !legacy.contains(&r.rater) || !legacy.contains(&r.target) {
                bail!("rule 6: rating {i}: a rater or target that is no identity's legacyId");
            }
            if r.value == 0 {
                bail!("rule 6: rating {i}: a value of 0");
            }
            let key = (r.rater, r.matter, r.target, rating_category(r));
            if prev.is_some_and(|p| p >= key) {
                bail!("rule 6: rating {i}: not strictly ascending by (rater, matter, target, categoryId)");
            }
            prev = Some(key);
        }
        if u64::from(self.header.tdh_day).checked_mul(DAY_MS) != Some(self.header.freeze_ms) {
            bail!("rule 7: freezeMs is not tdhDay x 86,400,000");
        }
        Ok(())
    }

    /// The import's units in the official order (`ImportPlan`, P61 1.14): A one per identity (file order), B one per reserved handle (ascending), C one
    /// per delegation (file order), D1 one per REP category (ascending by category id, the name as the first rating that names it spells it), D2
    /// one per rating (file order), D3 one per (rater, matter) in the order of each one's first rating, D4 one per total (ascending by target, matter,
    /// category; the all-categories total of a REP target after its categories), E the end.
    pub fn units(&self) -> Vec<Unit> {
        let pid = |e: &IdentityEntry| -> B32 {
            if e.legacy_id == [0; 16] {
                principal_id_of_address(&e.wallets[0])
            } else {
                holder_id(&e.legacy_id)
            }
        };
        let by_legacy: BTreeMap<[u8; 16], B32> = self.identities.iter().filter(|e| e.legacy_id != [0; 16]).map(|e| (e.legacy_id, pid(e))).collect();
        let mut units: Vec<Unit> = Vec::with_capacity(self.identities.len() + self.ratings.len() * 2 + 1);
        for e in &self.identities {
            units.push(Unit::Identity {
                legacy: (e.legacy_id != [0; 16]).then_some((1u8, e.legacy_id)),
                wallets: e.wallets.clone(),
                cid: (!e.profile_doc_cid.is_empty()).then(|| e.profile_doc_cid.clone()),
                handle: (!e.handle.is_empty()).then(|| e.handle.clone()),
                anchor: (e.primary != e.wallets[0]).then_some(e.primary),
            });
        }
        units.extend(self.reserved.iter().map(|h| Unit::Reserved { handle: h.clone() }));
        for d in &self.delegations {
            // 0120 key: scope u8 (2 = address) | holder b32 | collection | delegate | useCase u16 | allTokens u8 | tokenId b32; value without its tag:
            // expiry u64 | source u8 (1 = imported) | setHeight u64 (the block of the call, filled in by `predict_import::step`) | ethBlock u64 | logIndex u32 | setBy b20
            let mut key = vec![2u8];
            key.extend_from_slice(&word_addr(&d.delegator));
            key.extend_from_slice(&d.collection);
            key.extend_from_slice(&d.delegate);
            key.extend_from_slice(&d.use_case.to_be_bytes());
            key.push(d.all_tokens);
            key.extend_from_slice(&d.token_id);
            let mut val = d.expiry.to_be_bytes().to_vec();
            val.push(1);
            val.extend_from_slice(&0u64.to_be_bytes());
            val.extend_from_slice(&d.eth_block.to_be_bytes());
            val.extend_from_slice(&d.log_index.to_be_bytes());
            val.extend_from_slice(&d.delegator);
            units.push(Unit::Delegation { key, val });
        }
        let mut cats: BTreeMap<B32, Vec<u8>> = BTreeMap::new();
        for r in self.ratings.iter().filter(|r| r.matter == 1) {
            cats.entry(rating_category(r)).or_insert_with(|| r.category.clone());
        }
        units.extend(cats.into_values().map(|name| Unit::Category { name }));
        // ratings, and the raters (the file is ascending by (rater, matter, ...), so each (rater, matter) is one run)
        let mut raters: Vec<Unit> = vec![];
        let (mut last, mut place, mut next) = (None::<(B32, u8)>, 0u32, [0u32; 2]);
        for r in &self.ratings {
            let (rater, target) = (by_legacy[&r.rater], by_legacy[&r.target]);
            if last != Some((rater, r.matter)) {
                let slot = &mut next[(r.matter - 1) as usize];
                raters.push(Unit::Rater { rater, matter: r.matter, i: *slot });
                *slot += 1;
                last = Some((rater, r.matter));
                place = 0;
            }
            units.push(Unit::Rating { rater, matter: r.matter, tk: 1, target, category: rating_category(r), value: r.value, index: place });
            place += 1;
        }
        units.extend(raters);
        let mut totals: BTreeSet<(B32, u8, B32)> = BTreeSet::new();
        for r in &self.ratings {
            let target = by_legacy[&r.target];
            totals.insert((target, r.matter, rating_category(r)));
            if r.matter == 1 {
                totals.insert((target, 1, [0xff; 32]));
            }
        }
        units.extend(totals.into_iter().map(|(target, matter, category)| Unit::Total { tk: 1, target, matter, category }));
        units.push(Unit::Scan);
        units
    }
}

/// `categoryId`: the REP category's id, zero for NIC.
fn rating_category(r: &RatingEntry) -> B32 {
    if r.matter == 1 { category_id_bytes(&r.category) } else { Z32 }
}

/// Read, hash and decode a file's bytes. `want` = the schedule's `importFileHash` (`None` skips the comparison: only a synthetic test file).
pub fn parse(bytes: &[u8], want: Option<&B32>) -> Result<IdentitiesFile> {
    if bytes.len() as u64 > MAX_FILE_BYTES {
        bail!("the file is longer than 256 MiB");
    }
    if let Some(w) = want {
        let got = file_hash(bytes);
        if got != *w {
            bail!("the file's keccak256 is {}, not the schedule's importFileHash {} (rule param 0x061b): this is not the file the chain imported", hex::encode(got), hex::encode(w));
        }
    }
    IdentitiesFile::decode(bytes)
}

/// The length of a file that starts at `b[0]`, by walking its lists (counts and lengths only, nothing is kept or printed). `None` if the bytes are not a file.
pub fn skim(b: &[u8]) -> Option<usize> {
    let mut r = Rd { b, o: 0 };
    let (id, v) = (r.u16().ok()?, r.u16().ok()?);
    if (id, v) != (SCHEMA, VERSION) {
        return None;
    }
    r.take(4 + 8 + 32 + 8 + 20 + 32 + 16).ok()?;
    let n = r.len(1_048_576, "").ok()?;
    for _ in 0..n {
        r.take(16).ok()?;
        let l = r.len(MAX_HANDLE, "").ok()?;
        r.take(l).ok()?;
        let w = r.len(MAX_WALLETS, "").ok()?;
        r.take(20 * w + 20).ok()?;
        let l = r.len(MAX_CID, "").ok()?;
        r.take(l).ok()?;
        r.take(8).ok()?;
    }
    let n = r.len(65_536, "").ok()?;
    for _ in 0..n {
        let l = r.len(MAX_HANDLE, "").ok()?;
        r.take(l).ok()?;
    }
    let n = r.len(1_048_576, "").ok()?;
    r.take(n.checked_mul(20 * 3 + 2 + 8 + 1 + 32 + 8 + 4)?).ok()?;
    let n = r.len(4_194_304, "").ok()?;
    for _ in 0..n {
        r.take(16 + 1 + 16).ok()?;
        let l = r.len(MAX_CATEGORY, "").ok()?;
        r.take(l).ok()?;
        r.take(8).ok()?;
    }
    Some(r.o)
}

/// Every place in `bin` (a release binary, a universal Mach-O) where the file with keccak256 `want` sits: (offset, length). The magic bytes
/// `41 1b 00 01` find the candidates; the length comes from walking the lists; the hash decides.
pub fn find_in(bin: &[u8], want: &B32) -> Vec<(usize, usize)> {
    let magic = [(SCHEMA >> 8) as u8, SCHEMA as u8, 0, VERSION as u8];
    let mut out = vec![];
    let mut at = 0;
    while let Some(i) = bin[at..].windows(4).position(|w| w == magic) {
        let o = at + i;
        if let Some(n) = skim(&bin[o..]) {
            if file_hash(&bin[o..o + n]) == *want {
                out.push((o, n));
            }
        }
        at = o + 1;
    }
    out
}

/// True when `p` or a folder above it holds a `.git`: the file must never be written into a repository.
fn inside_git_repo(p: &Path) -> bool {
    let abs = std::fs::canonicalize(p.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new("."))).unwrap_or_else(|_| p.to_path_buf());
    abs.ancestors().any(|a| a.join(".git").exists())
}

/// Cut the file with keccak256 `want` out of the release binary at `bin` and write it to `out` (mode 600, never inside a git repository, never over an
/// existing file). Returns (offset, length, copies found). Reads the binary; never runs it. Prints nothing about the content.
pub fn extract(bin: &Path, out: &Path, want: &B32) -> Result<(usize, usize, usize)> {
    if inside_git_repo(out) {
        bail!("{} is inside a git repository: the identity file must never be committed; give a path outside every repository (for example ~/.meme-watcher/genesis/identities)", out.display());
    }
    if out.exists() {
        bail!("{} exists already: nothing is overwritten", out.display());
    }
    let b = std::fs::read(bin).with_context(|| format!("reading {}", bin.display()))?;
    let found = find_in(&b, want);
    let Some(&(o, n)) = found.first() else {
        bail!("no copy of the file with keccak256 {} in {} ({} bytes): is it a 0.29.0 or later release binary?", hex::encode(want), bin.display(), b.len());
    };
    if let Some(d) = out.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(d)?;
    }
    let mut f = {
        let mut oo = std::fs::OpenOptions::new();
        oo.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut oo, 0o600);
        oo.open(out).with_context(|| format!("creating {}", out.display()))?
    };
    std::io::Write::write_all(&mut f, &b[o..o + n])?;
    Ok((o, n, found.len()))
}

/// Where the file is looked for: `MEME_IDENTITIES_FILE`, then `<dir>/genesis/identities`, `<dir>/../genesis/identities` and `<dir>/identities` for each
/// data dir given (the Watcher passes its `light` folders, so `~/.meme-watcher/genesis/identities` is found from `~/.meme-watcher/light`).
pub fn locate(dirs: &[PathBuf]) -> Option<PathBuf> {
    if let Some(p) = std::env::var_os(ENV).map(PathBuf::from).filter(|p| !p.as_os_str().is_empty()) {
        return Some(p);
    }
    for d in dirs {
        for c in [d.join("genesis").join(FILE_NAME), d.join("..").join("genesis").join(FILE_NAME), d.join("..").join("..").join("genesis").join(FILE_NAME), d.join(FILE_NAME)] {
            if c.is_file() {
                return Some(c);
            }
        }
    }
    None
}

/// Whether the file at `path` hashes to the schedule's `importFileHash` (reads and hashes it; nothing is decoded or kept).
pub fn hash_matches(path: &Path) -> Result<bool> {
    let len = std::fs::metadata(path).with_context(|| format!("identity import file {}", path.display()))?.len();
    if len > MAX_FILE_BYTES {
        return Ok(false);
    }
    let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    Ok(file_hash(&bytes) == pi::FILE_HASH)
}

/// The oracle of the file at `path`, verified against the schedule's hash.
pub fn oracle_from_path(path: &Path) -> Result<ImportOracle> {
    let len = std::fs::metadata(path).with_context(|| format!("identity import file {}", path.display()))?.len();
    if len > MAX_FILE_BYTES {
        bail!("{}: longer than 256 MiB", path.display());
    }
    let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    oracle_from_bytes(&bytes, Some(&pi::FILE_HASH))
}

pub fn oracle_from_bytes(bytes: &[u8], want: Option<&B32>) -> Result<ImportOracle> {
    Ok(ImportOracle::from_units(parse(bytes, want)?.units()))
}

/// The oracle from the file found by [`locate`]: `Ok(None)` when there is no file (the executor then needs the state log or stops, unchanged),
/// `Err` when a file is there but is not the schedule's file.
pub fn load(dirs: &[PathBuf]) -> Result<Option<ImportOracle>> {
    match locate(dirs) {
        None => Ok(None),
        Some(p) => oracle_from_path(&p).map(Some),
    }
}

// ---------------------------------------------------------------------------------------------------- the cross-check

/// Per family: (rows the import writes, equal, different, missing in the snapshot).
#[derive(Debug, Default)]
pub struct CheckReport {
    pub units: u64,
    pub calls: u64,
    pub written: BTreeMap<u16, usize>,
    pub per_family: BTreeMap<u16, [usize; 4]>,
    pub snapshot_height: Option<u64>,
}

/// The bytes of a value that hold the block height of the call (they differ between a replay that has the real heights and this offline run).
fn mask(f: u16, v: &[u8]) -> Vec<u8> {
    let mut m = v.to_vec();
    let z = |m: &mut Vec<u8>, a: usize, b: usize| {
        if m.len() >= b {
            m[a..b].fill(0);
        }
    };
    let n = m.len();
    match f {
        0x0101 => z(&mut m, 6, 14),
        0x0104 | 0x0004 | 0x0005 | 0x0705 if n >= 8 => z(&mut m, n - 8, n),
        0x0701 => z(&mut m, 12, 20),
        0x0120 => z(&mut m, 13, 21),
        _ => {}
    }
    m
}

/// Run the whole import (every call 43,511..) from the file over an empty in-memory state, with the compute left of the clean blocks as the real chain
/// had it, and return the final rows.
fn simulate(o: &ImportOracle) -> (BTreeMap<Vec<u8>, Vec<u8>>, u64, BTreeMap<u16, usize>) {
    const START_MS: u64 = 1_795_996_800_000;
    let mut state: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    let mut written: BTreeMap<u16, usize> = BTreeMap::new();
    let mut calls = 0;
    let mut h = pi::FIRST_CALL;
    loop {
        let left = if h <= 43_516 { pi::SYSTEM_WORK - 47 * 42_400 } else { pi::SYSTEM_WORK };
        let st = pi::step(o, &|k| state.get(k).cloned(), h, START_MS, left, None);
        if st.ops.is_empty() {
            break;
        }
        calls += 1;
        for (k, v) in st.ops {
            if k.len() >= 2 {
                *written.entry(u16::from_be_bytes([k[0], k[1]])).or_default() += 1;
            }
            match v {
                Some(v) => state.insert(k, v),
                None => state.remove(&k),
            };
        }
        h += 1;
    }
    (state, calls, written)
}

/// The import from the file, run offline, against the rows of a `6529STATE1` snapshot (plain or gzip) taken after it: per family how many derived rows
/// the snapshot holds equal (the height words masked), different (a later block changed them, or the file and the chain disagree) and missing. Counts only.
pub fn identities_check(file: &Path, snapshot: Option<&Path>) -> Result<CheckReport> {
    check_oracle(&oracle_from_path(file)?, snapshot)
}

/// `identities_check` over an oracle already built (the tests use a synthetic one).
pub fn check_oracle(o: &ImportOracle, snapshot: Option<&Path>) -> Result<CheckReport> {
    let (state, calls, written) = simulate(o);
    let mut rep = CheckReport { units: o.units.len() as u64, calls, written, ..Default::default() };
    let Some(sp) = snapshot else { return Ok(rep) };
    let b = std::fs::read(sp).with_context(|| format!("reading {}", sp.display()))?;
    let raw = if b.starts_with(&[0x1f, 0x8b]) { crate::diskstate::read_gz(sp)? } else { b };
    let (seq, it) = crate::diskstate::snapshot_records(&raw)?;
    rep.snapshot_height = Some(seq);
    let mut snap: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    for (k, v) in it {
        if state.contains_key(&k) {
            snap.insert(k, v);
        }
    }
    // rows the identity data decides: the counters (0003), the cursor, the log and the switch change after the import, so they are not compared
    for (k, v) in &state {
        let f = u16::from_be_bytes([k[0], k[1]]);
        if matches!(f, 0x0003 | 0x0115 | 0x0117 | 0x0119 | 0x0708) {
            continue;
        }
        let e = rep.per_family.entry(f).or_default();
        match snap.get(k) {
            None => e[3] += 1,
            Some(s) if mask(f, s) == mask(f, v) => e[1] += 1,
            Some(_) => e[2] += 1,
        }
        e[0] += 1;
    }
    Ok(rep)
}

impl std::fmt::Display for CheckReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        writeln!(f, "import units {} (the chain's count is {}), {} calls offline", self.units, pi::COUNT, self.calls)?;
        writeln!(f, "rows written per family: {}", self.written.iter().map(|(k, n)| format!("{k:04x}:{n}")).collect::<Vec<_>>().join(" "))?;
        if let Some(h) = self.snapshot_height {
            writeln!(f, "against the snapshot at {h} (height words masked): family derived equal different missing")?;
            let mut t = [0usize; 4];
            for (fam, c) in &self.per_family {
                writeln!(f, "  {fam:04x} {:>8} {:>8} {:>9} {:>7}", c[0], c[1], c[2], c[3])?;
                for i in 0..4 {
                    t[i] += c[i];
                }
            }
            writeln!(f, "  all  {:>8} {:>8} {:>9} {:>7}", t[0], t[1], t[2], t[3])?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn w(n: u8) -> [u8; 20] {
        let mut a = [0u8; 20];
        a[0] = 0x10;
        a[19] = n;
        a
    }
    fn lid(n: u8) -> [u8; 16] {
        let mut l = [0u8; 16];
        l[0] = 0x40;
        l[15] = n;
        l
    }

    /// A tiny synthetic file: a profile-less two-wallet identity, two profiles (one with a primary that is not the lowest wallet), two reserved handles,
    /// two delegations and ratings in both matters (REP twice in one category, once in another; NIC once). No real data.
    pub fn synthetic() -> IdentitiesFile {
        let mut f = IdentitiesFile {
            header: Header { tdh_day: 20_786, freeze_block: 26_517_182, freeze_ms: 20_786 * DAY_MS, ..Header::default() },
            identities: vec![
                IdentityEntry { wallets: vec![w(1), w(2)], primary: w(1), ..Default::default() },
                IdentityEntry { legacy_id: lid(1), handle: b"alpha_1".to_vec(), wallets: vec![w(3), w(4)], primary: w(4), profile_doc_cid: vec![1, 0x55, 0x12, 0x20, 7], xtdh: 0 },
                IdentityEntry { legacy_id: lid(2), handle: b"beta".to_vec(), wallets: vec![w(5)], primary: w(5), ..Default::default() },
            ],
            reserved: vec![b"admin".to_vec(), b"zeta".to_vec()],
            delegations: vec![
                DelegationEntry { delegator: w(3), collection: [0x88; 20], delegate: w(9), use_case: 1, expiry: 1_900_000_000, all_tokens: 1, token_id: Z32, eth_block: 17_000_000, log_index: 3 },
                DelegationEntry { delegator: w(3), collection: [0x88; 20], delegate: w(9), use_case: 2, expiry: 1_900_000_001, all_tokens: 1, token_id: Z32, eth_block: 17_000_001, log_index: 4 },
            ],
            ratings: vec![
                RatingEntry { rater: lid(1), matter: 1, target: lid(2), category: b"Art".to_vec(), value: 5 },
                RatingEntry { rater: lid(1), matter: 1, target: lid(2), category: b"builder".to_vec(), value: -2 },
                RatingEntry { rater: lid(1), matter: 2, target: lid(2), category: vec![], value: 7 },
                RatingEntry { rater: lid(2), matter: 1, target: lid(1), category: b"art".to_vec(), value: 3 },
            ],
        };
        // the file is ascending by (rater, matter, target, categoryId); the hash order of the two REP categories is not the order written above
        f.ratings.sort_by_key(|r| (r.rater, r.matter, r.target, rating_category(r)));
        f.with_counts()
    }

    /// The encoded layout starts with the schema bytes and tdhDay, and a round trip through `decode` returns the same lists.
    #[test]
    fn layout_and_round_trip() {
        let f = synthetic();
        let b = f.encode();
        assert_eq!(&b[..8], &[0x41, 0x1b, 0, 1, 0, 0, 0x51, 0x32], "magic, version, tdhDay 20786");
        assert_eq!(IdentitiesFile::decode(&b).unwrap(), f);
        assert_eq!(parse(&b, Some(&file_hash(&b))).unwrap(), f);
        assert!(parse(&b, Some(&[7u8; 32])).unwrap_err().to_string().contains("not the file the chain imported"));
    }

    #[test]
    fn broken_files_are_refused() {
        let b = synthetic().encode();
        assert!(IdentitiesFile::decode(&b[..b.len() - 1]).is_err(), "cut short");
        let mut longer = b.clone();
        longer.push(0);
        assert!(IdentitiesFile::decode(&longer).is_err(), "bytes after the last list");
        let mut bad = b.clone();
        bad[1] = 0x1c;
        assert!(IdentitiesFile::decode(&bad).is_err(), "schema");
        let mut f = synthetic();
        f.header.reserved_count = 5;
        assert!(IdentitiesFile::decode(&f.encode()).is_err(), "count");
        let mut f = synthetic();
        f.identities.swap(1, 2);
        assert!(IdentitiesFile::decode(&f.encode()).is_err(), "identity order");
        let mut f = synthetic();
        f.ratings[0].target = lid(9);
        assert!(IdentitiesFile::decode(&f.encode()).is_err(), "unknown target");
        let mut f = synthetic();
        f.identities[0].primary = w(7);
        assert!(IdentitiesFile::decode(&f.encode()).is_err(), "primary not a wallet");
    }

    /// The official order and counts: 3 + 2 + 2 + categories (2: art, builder, with the first spelling `Art`) + 4 ratings + raters (REP lid1, NIC lid1,
    /// REP lid2 = 3) + totals + the end.
    #[test]
    fn units_in_the_official_order() {
        let u = synthetic().units();
        let n = |f: fn(&Unit) -> bool| u.iter().filter(|x| f(x)).count();
        assert_eq!(n(|x| matches!(x, Unit::Identity { .. })), 3);
        assert_eq!(n(|x| matches!(x, Unit::Reserved { .. })), 2);
        assert_eq!(n(|x| matches!(x, Unit::Delegation { .. })), 2);
        assert_eq!(n(|x| matches!(x, Unit::Category { .. })), 2);
        assert_eq!(n(|x| matches!(x, Unit::Rating { .. })), 4);
        assert_eq!(n(|x| matches!(x, Unit::Rater { .. })), 3);
        // totals: (lid2, REP, Art), (lid2, REP, builder), (lid2, REP, ALL), (lid2, NIC, zero), (lid1, REP, art, same id as Art), (lid1, REP, ALL)
        assert_eq!(n(|x| matches!(x, Unit::Total { .. })), 6);
        assert_eq!(u.len(), 3 + 2 + 2 + 2 + 4 + 3 + 6 + 1);
        assert_eq!(*u.last().unwrap(), Unit::Scan);
        // phase order: A B C D1 D2 D3 D4 E
        let phase = |x: &Unit| match x {
            Unit::Identity { .. } => 0,
            Unit::Reserved { .. } => 1,
            Unit::Delegation { .. } => 2,
            Unit::Category { .. } => 3,
            Unit::Rating { .. } => 4,
            Unit::Rater { .. } => 5,
            Unit::Total { .. } => 6,
            Unit::Scan => 7,
        };
        assert!(u.windows(2).all(|p| phase(&p[0]) <= phase(&p[1])));
        // the first spelling of a category names it; the anchor is a file field only where the primary is not the lowest wallet
        let names: Vec<&Vec<u8>> = u.iter().filter_map(|x| if let Unit::Category { name } = x { Some(name) } else { None }).collect();
        assert!(names.contains(&&b"Art".to_vec()) && !names.contains(&&b"art".to_vec()));
        assert!(matches!(&u[0], Unit::Identity { legacy: None, anchor: None, .. }));
        assert!(matches!(&u[1], Unit::Identity { legacy: Some((1, _)), anchor: Some(a), .. } if *a == w(4)));
    }

    /// The whole synthetic import through `predict_import::step`: the first calls run after the attest clean (7 units each, 7,200 of compute left), so 23 units
    /// take 4 calls; the cursor reaches the count and `doneHeight` is the block of the last call.
    #[test]
    fn a_synthetic_file_imports_in_four_calls() {
        let o = oracle_from_bytes(&synthetic().encode(), None).unwrap();
        let n = o.units.len();
        let (state, calls, written) = simulate(&o);
        assert_eq!((n, calls), (23, 4));
        let cur = &state[&vec![0x01, 0x15]];
        assert_eq!(u64::from_be_bytes(cur[36..44].try_into().unwrap()), n as u64, "count");
        assert_eq!(u64::from_be_bytes(cur[44..52].try_into().unwrap()), n as u64, "next");
        assert_eq!(u64::from_be_bytes(cur[60..68].try_into().unwrap()), pi::FIRST_CALL + 3, "doneHeight");
        assert_eq!((written[&0x0101], written[&0x0102], written[&0x0105], written[&0x0108]), (3, 5, 4, 2), "principals, wallets, 2 handles + 2 reserved, legacy ids");
        assert_eq!((written[&0x0120], written[&0x0121], written[&0x0122]), (2, 2, 2));
        assert_eq!((written[&0x0701], written[&0x0702], written[&0x0706]), (4, 4, 4));
        assert_eq!((written[&0x0703], written[&0x0707], written[&0x0704], written[&0x0705]), (3, 3, 6, 2));
        // the delegation's setHeight is the call's block
        let (_, d) = state.iter().find(|(k, _)| k.starts_with(&[0x01, 0x20])).unwrap();
        assert_eq!(u64::from_be_bytes(d[4 + 9..4 + 17].try_into().unwrap()), pi::FIRST_CALL);
        // rater budgets: lid1's REP ratings spend |5| + |-2| = 7 over 2 ratings; the all-categories total of lid2 (REP) is 5 - 2 over 2 raters' ratings
        let mut budgets: Vec<(u64, u32)> = state.iter().filter(|(k, _)| k.starts_with(&[0x07, 0x03])).map(|(_, v)| (u64::from_be_bytes(v[4..12].try_into().unwrap()), u32::from_be_bytes(v[12..16].try_into().unwrap()))).collect();
        budgets.sort();
        assert_eq!(budgets, vec![(3, 1), (7, 1), (7, 2)]);
        let all_total = state.iter().find(|(k, _)| k.starts_with(&[0x07, 0x04]) && k[k.len() - 32..] == [0xff; 32] && k[3..35] == crate::exec::ids::holder_id(&lid(2))).unwrap().1;
        assert_eq!((i128::from_be_bytes(all_total[4..20].try_into().unwrap()), u64::from_be_bytes(all_total[20..28].try_into().unwrap())), (3, 2));
    }

    /// The extraction finds the file by magic, length and hash inside a bigger binary, writes it mode 600, and refuses a path inside a repository.
    #[test]
    fn extract_from_a_binary() {
        let file = synthetic().encode();
        let want = file_hash(&file);
        let mut bin = vec![0xcf, 0xfa, 0xed, 0xfe, 0x41, 0x1b, 0x00, 0x01, 0x00]; // a decoy with the magic and nothing behind it
        bin.extend((0..1000u32).map(|i| (i * 7) as u8));
        let at = bin.len();
        bin.extend(&file);
        bin.extend([0u8; 33]);
        assert_eq!(skim(&bin[at..]), Some(file.len()));
        assert_eq!(find_in(&bin, &want), vec![(at, file.len())]);
        assert!(find_in(&bin, &[1u8; 32]).is_empty());
        let dir = std::env::temp_dir().join(format!("idextract-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let b = dir.join("bin");
        std::fs::write(&b, &bin).unwrap();
        let out = dir.join("genesis").join("identities");
        assert_eq!(extract(&b, &out, &want).unwrap(), (at, file.len(), 1));
        assert_eq!(std::fs::read(&out).unwrap(), file);
        #[cfg(unix)]
        assert_eq!(std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(&out).unwrap().permissions()) & 0o777, 0o600);
        assert!(extract(&b, &out, &want).unwrap_err().to_string().contains("exists already"));
        assert!(extract(&b, &dir.join("x"), &[2u8; 32]).unwrap_err().to_string().contains("no copy"));
        // a path inside a repository is refused
        std::fs::create_dir_all(dir.join("repo").join(".git")).unwrap();
        assert!(extract(&b, &dir.join("repo").join("identities"), &want).unwrap_err().to_string().contains("git repository"));
        std::fs::remove_dir_all(&dir).ok();
    }

    /// `locate` finds `<dir>/genesis/identities` and `<dir>/../genesis/identities` (the Watcher's `light` folder); none, none.
    #[test]
    fn locate_looks_in_the_genesis_folder() {
        if std::env::var_os(ENV).is_some() {
            return;
        }
        let home = std::env::temp_dir().join(format!("idlocate-{}", std::process::id()));
        std::fs::create_dir_all(home.join("light")).unwrap();
        assert_eq!(locate(&[home.join("light")]), None);
        assert!(load(&[home.join("light")]).unwrap().is_none(), "no file: unchanged (None)");
        std::fs::create_dir_all(home.join("genesis")).unwrap();
        std::fs::write(home.join("genesis").join(FILE_NAME), b"x").unwrap();
        assert!(locate(&[home.join("light")]).is_some());
        assert!(load(&[home.join("light")]).is_err(), "a file that is not the schedule's file is an error, not silently ignored");
        std::fs::remove_dir_all(&home).ok();
    }

    /// The per-call slice: with 2,000,000 of compute 2,000 units fit a call; a first call after the attest clean (7,200 left) takes 7.
    #[test]
    fn units_per_block_slice() {
        let costs = vec![1u32; 5_000];
        assert_eq!(pi::units_in_call(costs.iter().copied(), pi::SYSTEM_WORK, pi::WRITES_LIMIT), 2_000);
        assert_eq!(pi::units_in_call(costs.iter().copied(), pi::SYSTEM_WORK - 47 * 42_400, pi::WRITES_LIMIT), 7);
    }

    /// With the same rows in a "snapshot" the check reports them all equal, even with other height words.
    #[test]
    fn the_check_reports_equal_different_and_missing() {
        let dir = std::env::temp_dir().join(format!("idcheck-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let bytes = synthetic().encode();
        let file = dir.join("identities");
        std::fs::write(&file, &bytes).unwrap();
        // the module's hash check wants the chain's hash: a synthetic file fails it, which is the point
        assert!(identities_check(&file, None).unwrap_err().to_string().contains("not the file the chain imported"));
        let o = oracle_from_bytes(&bytes, None).unwrap();
        let (state, _, _) = simulate(&o);
        // build a snapshot: every row, with the principal rows' height words changed (masked), one row changed (different), one dropped (missing)
        let mut rows: Vec<(Vec<u8>, Vec<u8>)> = state.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        let mut changed = 0;
        for (k, v) in rows.iter_mut() {
            if k.starts_with(&[0x01, 0x01]) {
                v[6..14].copy_from_slice(&99u64.to_be_bytes());
            }
            if k.starts_with(&[0x01, 0x08]) && changed == 0 {
                v[5] ^= 1;
                changed = 1;
            }
        }
        rows.retain(|(k, _)| !k.starts_with(&[0x01, 0x03]) || k[k.len() - 1] != 5);
        let mut raw = b"6529STATE1".to_vec();
        raw.extend(47_659u64.to_be_bytes());
        raw.extend((rows.len() as u64).to_be_bytes());
        for (k, v) in &rows {
            raw.extend((k.len() as u32).to_be_bytes());
            raw.extend(k);
            raw.extend((v.len() as u32).to_be_bytes());
            raw.extend(v);
        }
        let snap = dir.join("snap");
        std::fs::write(&snap, &raw).unwrap();
        let r = check_oracle(&o, Some(&snap)).unwrap();
        assert_eq!(r.snapshot_height, Some(47_659));
        assert_eq!(r.per_family[&0x0101], [3, 3, 0, 0], "heights are masked: all equal");
        assert_eq!(r.per_family[&0x0108], [2, 1, 1, 0], "one changed row");
        assert_eq!(r.per_family[&0x0103], [5, 4, 0, 1], "one dropped row");
        let text = r.to_string();
        assert!(text.contains("0101") && !text.contains("alpha"), "counts only");
        std::fs::remove_dir_all(&dir).ok();
    }
}
