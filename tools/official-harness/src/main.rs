// SPDX-License-Identifier: Apache-2.0
//! Answer-key harness: runs the OFFICIAL 6529 validator's block executor (Apache-2.0,
//! https://github.com/6529-Collections/6529-validator) offline on a state snapshot and exported block bodies.
//! No network, no keys, no node: only the library crates chain-block / chain-exec / chain-state / chain-tx.
use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};

use chain_block::codec::Block;
use chain_state::state::Diff;
use chain_state::State;

pub type Recs = BTreeMap<Vec<u8>, Vec<u8>>;

pub fn read_maybe_gz(p: &Path) -> Vec<u8> {
    let raw = std::fs::read(p).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
    if raw.starts_with(&[0x1f, 0x8b]) {
        let mut v = vec![];
        flate2::read::MultiGzDecoder::new(&raw[..]).read_to_end(&mut v).unwrap();
        v
    } else {
        raw
    }
}

/// `6529STATE1` snapshot: magic(10) u64 commit u64 n, n x (u32 klen key u32 vlen value), 32-byte trailer.
pub fn load_snapshot(p: &Path) -> (u64, Recs) {
    let raw = read_maybe_gz(p);
    assert_eq!(&raw[..10], b"6529STATE1", "bad snapshot magic");
    let commit = u64::from_be_bytes(raw[10..18].try_into().unwrap());
    let n = u64::from_be_bytes(raw[18..26].try_into().unwrap()) as usize;
    let mut o = 26;
    let mut m = Recs::new();
    for _ in 0..n {
        let kl = u32::from_be_bytes(raw[o..o + 4].try_into().unwrap()) as usize;
        let key = raw[o + 4..o + 4 + kl].to_vec();
        o += 4 + kl;
        let vl = u32::from_be_bytes(raw[o..o + 4].try_into().unwrap()) as usize;
        m.insert(key, raw[o + 4..o + 4 + vl].to_vec());
        o += 4 + vl;
    }
    (commit, m)
}

pub fn state_of(m: &Recs) -> State {
    let mut st = State::new();
    let diff: Diff = m.iter().map(|(k, v)| (k.clone(), Some(v.clone()))).collect();
    st.apply(&diff).expect("apply snapshot");
    st
}

pub struct RawBlock {
    pub height: u64,
    pub slot: u64,
    pub root: [u8; 32],
    pub bytes: Vec<u8>, // 4103 0001 4101 0001 header 4102 body
}

/// All blocks (every fork sibling) of heights in [lo, hi] from `bodies-all/*.txt.gz` (JSON lines of tools/dump_bodies.py).
pub fn load_blocks(dir: &Path, lo: u64, hi: u64) -> BTreeMap<u64, Vec<RawBlock>> {
    let mut out: BTreeMap<u64, BTreeMap<[u8; 32], RawBlock>> = BTreeMap::new();
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().path()).filter(|p| p.extension().is_some_and(|x| x == "gz")).collect();
    files.sort();
    for f in files {
        // file names carry their height range: bodies-A-B.txt.gz
        let stem = f.file_name().unwrap().to_string_lossy().to_string();
        let parts: Vec<&str> = stem.trim_start_matches("bodies-").trim_end_matches(".txt.gz").split('-').collect();
        if parts.len() == 2 {
            if let (Ok(a), Ok(b)) = (parts[0].parse::<u64>(), parts[1].parse::<u64>()) {
                if b < lo || a > hi {
                    continue;
                }
            }
        }
        let txt = String::from_utf8(read_maybe_gz(&f)).unwrap();
        for line in txt.lines() {
            // cheap height filter before the JSON parse
            let Some(rest) = line.strip_prefix("{\"height\": ") else { continue };
            let h: u64 = rest.split(',').next().unwrap().parse().unwrap();
            if h < lo || h > hi {
                continue;
            }
            let v: serde_json::Value = serde_json::from_str(line).unwrap();
            let root: [u8; 32] = hex::decode(v["root"].as_str().unwrap().trim_start_matches("0x")).unwrap().try_into().unwrap();
            let mut bytes = vec![0x41, 0x03, 0x00, 0x01, 0x41, 0x01, 0x00, 0x01];
            bytes.extend(hex::decode(v["header"].as_str().unwrap()).unwrap());
            bytes.extend([0x41, 0x02]);
            let bd = hex::decode(v["body"].as_str().unwrap()).unwrap();
            // the dump over-reads by the 2 schema bytes: header field 11 counts them
            let mut full = bytes.clone();
            bytes.extend(&bd[..bd.len() - 2]);
            if Block::decode(&bytes).is_err() {
                // the last record of a dump file has no over-read bytes: its body is whole
                full.extend(&bd);
                if Block::decode(&full).is_ok() {
                    bytes = full;
                }
            }
            out.entry(h).or_default().insert(root, RawBlock { height: h, slot: v["slot"].as_u64().unwrap(), root, bytes });
        }
    }
    out.into_iter().map(|(h, m)| (h, m.into_values().collect())).collect()
}


use chain_block::codec::{SEC_CONTEXT, SEC_SYSTEM, SEC_TXS};
use chain_block::frame::Beside;
use chain_tx::hash::{keccak256, B32};
use chain_tx::schedule::{decode_schedule_file, Schedule};

pub fn net_id() -> B32 {
    let v = hex::decode("f2da16732d8b1807cf341522824d9942be9c3d21def66ac1ee79610191c7dedf").unwrap();
    v.try_into().unwrap()
}

pub fn load_schedule(p: &Path) -> Schedule {
    let entries = decode_schedule_file(&std::fs::read(p).unwrap()).expect("schedule file");
    let s = Schedule::new(entries, net_id());
    let faults = s.check();
    assert!(faults.is_empty(), "schedule faults: {faults:?}");
    s
}

/// Canonical roots by height from `canonical-chain.txt` ("height slot root").
pub fn canonical(p: &Path) -> BTreeMap<u64, [u8; 32]> {
    let mut m = BTreeMap::new();
    for l in std::fs::read_to_string(p).unwrap().lines() {
        if l.starts_with('#') {
            continue;
        }
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.len() == 3 {
            m.insert(f[0].parse().unwrap(), hex::decode(f[2]).unwrap().try_into().unwrap());
        }
    }
    m
}

/// The lists kept beside the state after block `upto`, folded from the exported bodies the way the executor does
/// (history leaf per block, the daily applies' cycle roots). `blocks` must hold every height `first..=upto`.
pub fn beside_through(sched: &Schedule, blocks: &[Block]) -> Beside {
    let mut b = Beside::new();
    for blk in blocks {
        let h = &blk.header;
        let rules = sched.rules_at(h.slot).expect("rules at slot");
        let ctx = blk.body.sections.iter().find(|s| s.id == SEC_CONTEXT).and_then(|s| s.items.first()).expect("context item");
        let time = u64::from_be_bytes(ctx[8..16].try_into().unwrap());
        let txs = blk.body.sections.iter().find(|s| s.id == SEC_TXS).map(|s| s.items.len()).unwrap_or(0);
        let roots = chain_block::roots::body_roots(&blk.body, |_, item| {
            let tx = chain_tx::envelope::SignedTx::decode_admitted(item, rules).map_err(|e| format!("{e:?}"))?;
            let id = tx.tx_id().map_err(|e| format!("{e:?}"))?;
            Ok::<B32, String>(tx.tx_leaf(&id))
        })
        .expect("tx leaves");
        let leaf = chain_exec::end::history_leaf(h.height, time, &keccak256(ctx), &roots.txs_root(), txs as u32);
        assert!(b.history.try_push(leaf));
        let raw: Vec<Vec<u8>> = blk.body.sections.iter().find(|s| s.id == SEC_SYSTEM).map(|s| s.items.clone()).unwrap_or_default();
        let items = chain_block::validity::system_items(&raw, rules).expect("system items");
        for a in &items.apply {
            let c = a.daily_cycle_root();
            assert!(b.tdh_export.try_push(c));
            b.tdh_export_hash = c;
        }
    }
    b
}


use chain_block::copy::match_bytes;
use chain_block::frame::{build_block, Inputs, Parent, Verdict};
use chain_exec::consensus::auth::{verify_genesis_grants, GenesisPin, VerifiedGenesis};
use chain_exec::consensus::{Bls, Counted, RosterEntry, RosterStore};
use chain_exec::tdh::{Actor, DayLists, TdhInputs, TdhLeaf};
use chain_exec::ExecError;
use chain_tx::sig::Native;

/// Signature checks accept everything: the blocks are the chain's own (already valid), and the answer key only asks what
/// the executor writes. A block whose BLS material would not verify is not detected here.
pub struct AcceptAll;
impl Bls for AcceptAll {
    fn decodes_pubkey(&self, _: &[u8; 48]) -> bool {
        true
    }
    fn decodes_signature(&self, _: &[u8; 96]) -> bool {
        true
    }
    fn verify_pop(&self, _: &B32, _: &[u8; 48], _: &[u8; 96]) -> bool {
        true
    }
    fn verify_counted(&self, _: &B32, keys: &[(&[u8; 48], u16)], _: &[u8; 96]) -> Counted {
        if keys.is_empty() {
            Counted::Fails
        } else {
            Counted::Verifies
        }
    }
    fn key_sum(&self, start: Option<[u8; 48]>, _: &[(&[u8; 48], u16)]) -> Option<[u8; 48]> {
        Some(start.unwrap_or([1; 48]))
    }
    fn verify_sum(&self, _: &B32, _: &[u8; 48], _: &[u8; 96]) -> Counted {
        Counted::Verifies
    }
    fn keep_roster(&self, _: &[[u8; 48]]) {}
    fn keep_foreign(&self, _: &[[u8; 48]]) {}
}

/// TDH day lists as far as the repository holds them: real wallet-leaf lists (`tdh-wallet-leaves-own-<day>.json`, the validator's own
/// day files) for some days, and per-wallet weights (`tdh-account-weights-*.json`, derived, one weight per candidate wallet) for others.
/// A weight-only day gives each wallet a leaf of its own (cid = the wallet, one wallet). Lists the run does not hold stop the block with
/// `ExecError::Input`; so do the change, pair and actor lists, which no file here holds.
#[derive(Default)]
pub struct TdhStore {
    pub days: BTreeMap<u32, BTreeMap<[u8; 20], TdhLeaf>>,
    pub real: std::collections::BTreeSet<u32>,
    /// Substitute, when set, for the lists no file here holds (change, pair, actor): a change entry is an address no record names
    /// (0xff.. then the index), a pair is not joined, an actor did not act. Each use is counted (`subs`); a block run on them is
    /// right only if its state_root matches the header's.
    pub dummy: bool,
    pub subs: std::cell::Cell<u64>,
    /// A day with no list uses the newest held list of an earlier day (diagnostic runs that only need the identity membership, never an answer key).
    pub fill: bool,
}
impl TdhStore {
    pub fn add_real(&mut self, p: &Path) {
        let v: serde_json::Value = serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap();
        let day = v["day"].as_u64().unwrap() as u32;
        let mut m = BTreeMap::new();
        for l in v["leaves"].as_array().unwrap() {
            let b = hex::decode(l.as_str().unwrap()).unwrap();
            let leaf = TdhLeaf {
                wallet: b[..20].try_into().unwrap(),
                cid: b[20..52].try_into().unwrap(),
                identity_tdh: u64::from_be_bytes(b[52..60].try_into().unwrap()),
                wallet_tdh: u64::from_be_bytes(b[60..68].try_into().unwrap()),
                wallet_count: b[68],
            };
            m.insert(leaf.wallet, leaf);
        }
        self.real.insert(day);
        self.days.insert(day, m);
    }
    /// A weights file: `{"day": N, "weights": {"0x..": w}}` or `{"<day>": {"0x..": w}, ...}` (the archive's).
    pub fn add_weights(&mut self, p: &Path) {
        let v: serde_json::Value = serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap();
        let mut put = |day: u32, w: &serde_json::Value| {
            if self.real.contains(&day) {
                return;
            }
            let mut m = BTreeMap::new();
            for (k, x) in w.as_object().unwrap() {
                let wallet: [u8; 20] = hex::decode(k.trim_start_matches("0x")).unwrap().try_into().unwrap();
                let t = x.as_u64().unwrap();
                let mut cid = [0u8; 32];
                cid[12..].copy_from_slice(&wallet);
                m.insert(wallet, TdhLeaf { wallet, cid, identity_tdh: t, wallet_tdh: t, wallet_count: 1 });
            }
            self.days.insert(day, m);
        };
        if v.get("weights").is_some() {
            put(v["day"].as_u64().unwrap() as u32, &v["weights"]);
        } else {
            for (k, w) in v.as_object().unwrap() {
                if let Ok(d) = k.parse::<u32>() {
                    put(d, w);
                }
            }
        }
    }
    fn pick(&self, day: u32) -> Result<&BTreeMap<[u8; 20], TdhLeaf>, ExecError> {
        match self.days.get(&day) {
            Some(m) => Ok(m),
            None if self.fill => {
                self.subs.set(self.subs.get() + 1);
                self.days.range(..day).next_back().map(|x| x.1).ok_or(ExecError::Input("TDH day list not held by this run"))
            }
            None => Err(ExecError::Input("TDH day list not held by this run")),
        }
    }
    fn day(&self, d: &DayLists) -> Result<&BTreeMap<[u8; 20], TdhLeaf>, ExecError> {
        self.pick(d.day)
    }
}
impl TdhInputs for TdhStore {
    fn leaf(&self, d: &DayLists, a: &[u8; 20]) -> Result<Option<TdhLeaf>, ExecError> {
        Ok(self.day(d)?.get(a).copied())
    }
    fn cluster(&self, d: &DayLists, cid: &B32) -> Result<Vec<TdhLeaf>, ExecError> {
        Ok(self.day(d)?.values().filter(|l| &l.cid == cid).copied().collect())
    }
    fn change(&self, _: &DayLists, i: u32) -> Result<[u8; 20], ExecError> {
        if !self.dummy {
            return Err(ExecError::Input("TDH change list not held by this run"));
        }
        self.subs.set(self.subs.get() + 1);
        let mut a = [0xffu8; 20];
        a[16..].copy_from_slice(&i.to_be_bytes());
        Ok(a)
    }
    fn paired(&self, _: &DayLists, _: &[u8; 20], _: &[u8; 20]) -> Result<bool, ExecError> {
        if !self.dummy {
            return Err(ExecError::Input("TDH pair list not held by this run"));
        }
        self.subs.set(self.subs.get() + 1);
        Ok(false)
    }
    fn actor(&self, _: &DayLists, _: &[u8; 20]) -> Result<Option<Actor>, ExecError> {
        if !self.dummy {
            return Err(ExecError::Input("TDH actor list not held by this run"));
        }
        self.subs.set(self.subs.get() + 1);
        Ok(None)
    }
    fn leaf_under(&self, day: u32, _: &B32, a: &[u8; 20]) -> Result<Option<TdhLeaf>, ExecError> {
        Ok(self.pick(day)?.get(a).copied())
    }
}

/// Roster lists by (day, rosterRoot).
#[derive(Default)]
pub struct Held(pub BTreeMap<(u32, B32), Vec<RosterEntry>>);
impl RosterStore for Held {
    fn len(&self, day: u32, root: &B32) -> Result<Option<u32>, ExecError> {
        Ok(self.0.get(&(day, *root)).map(|l| l.len() as u32))
    }
    fn entry(&self, day: u32, root: &B32, i: u32) -> Result<RosterEntry, ExecError> {
        let l = self.0.get(&(day, *root)).ok_or(ExecError::Input("no roster list under the root"))?;
        l.get(i as usize).copied().ok_or(ExecError::Invariant("a roster index past the list"))
    }
}

/// Roster entries of `roster-current-<day>.json` (key_id, account, weight, active, first), pubkeys from the state's 0c13 records.
pub fn roster_from_json(p: &Path, recs: &Recs) -> Option<(u32, Vec<RosterEntry>)> {
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap();
    let day = v["day"].as_u64().unwrap() as u32;
    let h32 = |s: &str| -> Vec<u8> { hex::decode(s.trim_start_matches("0x")).unwrap() };
    let mut out = vec![];
    for k in v["keys"].as_array().unwrap() {
        let key_id: B32 = h32(k["key_id"].as_str().unwrap()).try_into().unwrap();
        // 0c13 record key = 0c13 || 32-byte key id; value = 4-byte header || account(32) || pubkey(48) ...
        let mut rk = vec![0x0c, 0x13];
        rk.extend(key_id);
        // a key the state no longer holds (its account left after the list's day): the list cannot be rebuilt from this state, skipped
        let Some(rec) = recs.get(&rk) else { return None };
        let pubkey: [u8; 48] = rec[36..84].try_into().unwrap();
        let acct = h32(k["account"].as_str().unwrap());
        let mut account = [0u8; 32];
        account[32 - acct.len()..].copy_from_slice(&acct);
        out.push(RosterEntry {
            key_id,
            pubkey,
            account,
            weight: k["weight"].as_str().unwrap().parse().unwrap(),
            first: k["first"].as_bool().unwrap(),
            active: k["active"].as_bool().unwrap(),
        });
    }
    out.sort_by(|a, b| a.key_id.cmp(&b.key_id));
    Some((day, out))
}

fn hashes_line(dir: &Path, name: &str) -> B32 {
    let t = std::fs::read_to_string(dir.join("genesis.hashes")).unwrap();
    let l = t.lines().find_map(|l| l.strip_prefix(&format!("{name} 0x"))).unwrap();
    hex::decode(l.trim()).unwrap().try_into().unwrap()
}

struct Opts {
    snapshot: PathBuf,
    bodies: PathBuf,
    schedule: PathBuf,
    canonical: PathBuf,
    genesis: PathBuf,
    roster_json: Vec<PathBuf>,
    roster_resume: Option<PathBuf>,
    roster_resume_days: Vec<u32>,
    beside_lists: Option<PathBuf>,
    to: u64,
    tdh_real: Vec<PathBuf>,
    tdh_weights: Vec<PathBuf>,
    tdh_dummy: bool,
    identities: Option<PathBuf>,
    waves: Option<PathBuf>,
    dump_h: Vec<u64>,
    dump_dir: PathBuf,
    quiet: bool,
    dump_all: Option<PathBuf>,
    keep_going: bool,
    members_days: Vec<u32>,
    members_dir: PathBuf,
    tdh_fill: bool,
    extra_imports: Vec<PathBuf>,
}

fn opts() -> Opts {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let mut o = Opts {
        snapshot: PathBuf::new(),
        bodies: PathBuf::new(),
        schedule: PathBuf::new(),
        canonical: PathBuf::new(),
        genesis: PathBuf::new(),
        roster_json: vec![],
        roster_resume: None,
        roster_resume_days: vec![],
        beside_lists: None,
        to: 0,
        tdh_real: vec![],
        tdh_weights: vec![],
        tdh_dummy: false,
        identities: None,
        waves: None,
        dump_h: vec![],
        dump_dir: PathBuf::from("."),
        quiet: false,
        dump_all: None,
        keep_going: false,
        members_days: vec![],
        members_dir: PathBuf::from("."),
        tdh_fill: false,
        extra_imports: vec![],
    };
    let list = |v: &str| v.split(',').filter(|x| !x.is_empty()).map(PathBuf::from).collect::<Vec<_>>();
    let mut i = 0;
    while i < a.len() {
        let flag = a[i].as_str();
        let need = |i: usize| a.get(i + 1).unwrap_or_else(|| panic!("{flag} needs a value")).clone();
        match flag {
            "--tdh-dummy" => o.tdh_dummy = true,
            "--quiet" => o.quiet = true,
            "--continue" => o.keep_going = true,
            "--tdh-fill" => o.tdh_fill = true,
            _ => {
                let v = need(i);
                i += 1;
                match flag {
                    "--snapshot" => o.snapshot = v.into(),
                    "--bodies" => o.bodies = v.into(),
                    "--schedule" => o.schedule = v.into(),
                    "--canonical" => o.canonical = v.into(),
                    "--genesis" => o.genesis = v.into(),
                    "--roster-json" => o.roster_json = list(&v),
                    "--roster-resume" => o.roster_resume = Some(v.into()),
                    "--beside-lists" => o.beside_lists = Some(v.into()),
                    "--roster-resume-days" => o.roster_resume_days = v.split(',').filter(|x| !x.is_empty()).map(|x| x.parse().unwrap()).collect(),
                    "--to" => o.to = v.parse().unwrap(),
                    "--tdh-real" => o.tdh_real = list(&v),
                    "--tdh-weights" => o.tdh_weights = list(&v),
                    "--identities" => o.identities = Some(v.into()),
                    "--waves" => o.waves = Some(v.into()),
                    "--dump-h" => o.dump_h = v.split(',').map(|x| x.parse().unwrap()).collect(),
                    "--dump-dir" => o.dump_dir = v.into(),
                    "--dump-all" => o.dump_all = Some(v.into()),
                    "--members-days" => o.members_days = v.split(',').filter(|x| !x.is_empty()).map(|x| x.parse().unwrap()).collect(),
                    "--members-dir" => o.members_dir = v.into(),
                    "--import-files" => o.extra_imports = list(&v),
                    other => panic!("unknown flag {other}"),
                }
            }
        }
        i += 1;
    }
    for (n, p) in [("--snapshot", &o.snapshot), ("--bodies", &o.bodies), ("--schedule", &o.schedule), ("--canonical", &o.canonical), ("--genesis", &o.genesis), ("--roster-json", &o.roster_json[0])] {
        assert!(!p.as_os_str().is_empty(), "{n} is required");
    }
    assert!(o.to > 0, "--to is required");
    o
}

/// Heights past the canonical list: walk the parent links back from the highest block that connects to the list's last entry.
fn extend_canonical(can: &mut BTreeMap<u64, [u8; 32]>, all: &BTreeMap<u64, Vec<RawBlock>>) {
    let top = *can.keys().max().unwrap();
    let tip = *all.keys().max().unwrap();
    if tip <= top {
        return;
    }
    let mut parent: BTreeMap<[u8; 32], [u8; 32]> = BTreeMap::new();
    for (h, v) in all.range(top + 1..) {
        let _ = h;
        for b in v {
            if let Ok(x) = Block::decode(&b.bytes) {
                parent.insert(b.root, x.header.parent_root);
            }
        }
    }
    for cand in all[&tip].iter().chain(all.get(&(tip - 1)).into_iter().flatten()) {
        let mut chain = vec![];
        let mut r = cand.root;
        let mut h = cand.height;
        let ok = loop {
            chain.push((h, r));
            let Some(p) = parent.get(&r) else { eprintln!("chain walk: no parent entry at {h}"); break false };
            h -= 1;
            if h == top {
                eprintln!("chain walk reached {top}: parent {} canonical {}", hex::encode(p), hex::encode(can[&top]));
                break *p == can[&top];
            }
            r = *p;
        };
        if ok {
            for (h, r) in chain {
                can.insert(h, r);
            }
            eprintln!("canonical list extended from {} to {} by parent links", top + 1, cand.height);
            return;
        }
    }
    eprintln!("warning: no parent chain connects the bodies past {top} to the canonical list");
}

fn dump_err(w: &mut impl std::io::Write, h: u64, e: &str) {
    let mut buf = vec![];
    buf.extend(h.to_be_bytes());
    buf.push(2);
    buf.extend([0u8; 64]);
    buf.extend(0u32.to_be_bytes());
    let e = &e.as_bytes()[..e.len().min(400)];
    buf.extend((e.len() as u16).to_be_bytes());
    buf.extend(e);
    w.write_all(&buf).unwrap();
}

fn main() {
    let o = opts();
    let (commit, recs) = load_snapshot(&o.snapshot);
    let mut st = state_of(&recs);
    let sched = load_schedule(&o.schedule);
    let mut can = canonical(&o.canonical);
    let all = load_blocks(&o.bodies, 0, o.to);
    extend_canonical(&mut can, &all);
    // heights past the end of the canonical list (a state kept after the last export of it): the chain is the parent walk through the bodies
    let mut can = can;
    if let Some(mut h) = can.keys().next_back().map(|m| m + 1) {
        let kid_of = |h: u64, prev: [u8; 32]| -> Vec<[u8; 32]> {
            all.get(&h).map(|v| v.iter().filter(|b| Block::decode(&b.bytes).map(|x| x.header.parent_root == prev).unwrap_or(false)).map(|b| b.root).collect()).unwrap_or_default()
        };
        while h <= commit {
            let prev = can[&(h - 1)];
            let mut kids = kid_of(h, prev);
            if kids.len() > 1 {
                let with_child: Vec<[u8; 32]> = kids.iter().copied().filter(|r| !kid_of(h + 1, *r).is_empty()).collect();
                if with_child.len() == 1 {
                    kids = with_child;
                }
            }
            let Some(root) = kids.first().copied() else { eprintln!("canonical walk stops at {h}: {} bodies at h, prev {}", all.get(&h).map(|v| v.len()).unwrap_or(0), hex::encode(prev)); for b in all.get(&h).into_iter().flatten() { eprintln!("  body root {} parent {}", hex::encode(b.root), match Block::decode(&b.bytes) { Ok(x) => hex::encode(x.header.parent_root), Err(e) => format!("DECODE ERROR {e:?} len {}", b.bytes.len()) }); } break };
            can.insert(h, root);
            h += 1;
        }
    }
    let mut chain = vec![];
    for h in 1..=commit {
        let root = can[&h];
        let rb = all.get(&h).and_then(|v| v.iter().find(|b| b.root == root)).unwrap_or_else(|| panic!("no body for canonical height {h}"));
        chain.push(Block::decode(&rb.bytes).expect("decode"));
    }
    let mut beside = beside_through(&sched, &chain);
    // `--beside-lists <file>` (the `.beside.json` next to a snapshot saved by `meme-node execute --save-resume`: `eth_items` and `outbox`, each {count, peaks}): the two lists the exported bodies do
    // not fold (an eth head's items, the outbox entries), set by their frontier, so a snapshot past the first eth head or outbox entry reproduces its header's state_root.
    if let Some(f) = &o.beside_lists {
        let j: serde_json::Value = serde_json::from_slice(&std::fs::read(f).unwrap()).unwrap();
        let acc = |v: &serde_json::Value, class: &'static str| {
            let peaks: Vec<B32> = v["peaks"].as_array().unwrap().iter().map(|p| hex::decode(p.as_str().unwrap()).unwrap().try_into().unwrap()).collect();
            chain_tx::hash::ListAcc::from_frontier(class, v["count"].as_u64().unwrap(), peaks).expect("a frontier with one peak per set bit")
        };
        beside.eth_items = acc(&j["eth_items"], chain_tx::eth_input::ITEM_ACC_CLASS);
        beside.outbox = acc(&j["outbox"], chain_tx::outbox::ROOT_CLASS);
    }
    let last = chain.last().unwrap();
    {
        let c = beside.finalized_commitment(&st, &sched, last.header.slot, last.header.height).expect("commitment");
        assert_eq!(c.hash(), last.header.state_commitment, "the seed state does not reproduce its header's state_root");
        eprintln!("seed {commit}: state + Beside reproduce the header state_root {}", hex::encode(c.hash()));
    }
    let (mut parent_root, mut parent_slot, mut parent_height) = (can[&commit], last.header.slot, last.header.height);

    // genesis start check (roster file + the entry-0 schedule file, pinned by genesis.hashes)
    let roster_f = std::fs::read(o.genesis.join("roster")).unwrap();
    // the genesis's `schedule` file is entry 0 alone: re-encode it from the release schedule's first entry and check the pinned hash
    let sched_f = chain_tx::schedule::encode_schedule_file(&sched.entries()[..1]).unwrap();
    let want = hashes_line(&o.genesis, "schedule");
    assert_eq!(keccak256(&sched_f), want, "entry 0 does not re-encode to the pinned genesis schedule file");
    let pin = hashes_line(&o.genesis, "genesisFilesRoot");
    let mut start: VerifiedGenesis = verify_genesis_grants(&[("roster", &roster_f[..]), ("schedule", &sched_f[..])], &net_id(), &chain_tx::consensus::registry_domain(), GenesisPin::FilesRoot(pin))
        .unwrap_or_else(|e| panic!("start check refused: {e:?}"));
    eprintln!("start check ok ({} genesis seats)", start.seats.seats().len());
    // the identity import / waves import files (private, never committed): hash-checked against the schedule by the official start check
    {
        let mut files: Vec<(&str, Vec<u8>)> = vec![];
        if let Some(f) = &o.identities {
            files.push(("identities", std::fs::read(f).unwrap()));
        }
        if let Some(f) = &o.waves {
            files.push(("waves", std::fs::read(f).unwrap()));
        }
        // per-hash import files (`handleFixes-<keccak256>`, the third kind): named by their own file names
        let names: Vec<String> = o.extra_imports.iter().map(|p| p.file_name().unwrap().to_string_lossy().into_owned()).collect();
        for (p, n) in o.extra_imports.iter().zip(&names) {
            files.push((n.as_str(), std::fs::read(p).unwrap()));
        }
        if !files.is_empty() {
            let refs: Vec<(&str, &[u8])> = files.iter().map(|(n, b)| (*n, &b[..])).collect();
            start.imports = chain_exec::import::verify_files(&sched, &refs).unwrap_or_else(|e| panic!("import files refused: {e:?}"));
            eprintln!("import files accepted by the official start check: {:?}", files.iter().map(|(n, b)| (*n, b.len())).collect::<Vec<_>>());
        }
    }

    let mut held = Held::default();
    // every roster list file given (a comma list): the ones that verify against the state's Roster record of their day are held
    for f in &o.roster_json {
        let Some((day, entries)) = roster_from_json(f, &recs) else {
            eprintln!("roster list {}: a key it names is not in the state, skipped", f.display());
            continue;
        };
        let Ok(rec) = chain_exec::typed::get::<chain_exec::typed::Roster, _>(&st, &chain_state::keys::roster(day)) else {
            eprintln!("roster list of day {day}: no Roster record in the state, skipped");
            continue;
        };
        match chain_exec::consensus::roster::verify_list(day, &rec, &entries) {
            Ok(_) => {
                held.0.insert((day, rec.roster_root), entries);
                eprintln!("roster list of day {day} verified against the state's Roster record");
            }
            Err(e) => eprintln!("roster list of day {day} does not verify against state ({e:?}), skipped"),
        }
    }

    // roster lists of days the Mac export does not hold, rebuilt from OUR executor's resume file (keys, weights, activity) and the state's 0c13 records;
    // each is held only if the official verify_list accepts it against the state's Roster record
    if let Some(rp) = &o.roster_resume {
        let v: serde_json::Value = serde_json::from_slice(&std::fs::read(rp).unwrap()).unwrap();
        let h32 = |s: &str| -> B32 { hex::decode(s).unwrap().try_into().unwrap() };
        let acct_of = |k: &B32| -> B32 {
            let mut rk = vec![0x0c, 0x13];
            rk.extend(k);
            recs.get(&rk).unwrap_or_else(|| panic!("no 0c13 record for a roster key"))[4..36].try_into().unwrap()
        };
        let acct_opt = |k: &B32| -> Option<B32> {
            let mut rk = vec![0x0c, 0x13];
            rk.extend(k);
            recs.get(&rk).map(|r| r[4..36].try_into().unwrap())
        };
        for &day in &o.roster_resume_days {
            let ids: Vec<B32> = v["rosters"][day.to_string()].as_array().unwrap().iter().map(|x| h32(x.as_str().unwrap())).collect();
            let prev: std::collections::BTreeSet<B32> = v["rosters"][(day - 1).to_string()].as_array().map(|a| a.iter().filter_map(|x| acct_opt(&h32(x.as_str().unwrap()))).collect()).unwrap_or_default();
            let dw = &v["dw"][day.to_string()];
            let mut w = BTreeMap::new();
            let mut act = BTreeMap::new();
            for x in dw["w"].as_array().unwrap() { w.insert(h32(x[0].as_str().unwrap()), x[1].as_u64().unwrap()); }
            for x in dw["act"].as_array().unwrap() { act.insert(h32(x[0].as_str().unwrap()), x[1].as_u64().unwrap()); }
            let mut entries = vec![];
            for k in &ids {
                let mut rk = vec![0x0c, 0x13];
                rk.extend(k);
                let rec = recs.get(&rk).unwrap_or_else(|| panic!("no 0c13 record for a roster key"));
                let account = acct_of(k);
                let first = !prev.contains(&account);
                let weight = w[k];
                let active = !first && act.get(k).copied().unwrap_or(0) > 0;
                entries.push(RosterEntry { key_id: *k, pubkey: rec[36..84].try_into().unwrap(), account, weight, first, active });
            }
            entries.sort_by(|a, b| a.key_id.cmp(&b.key_id));
            let Ok(rec) = chain_exec::typed::get::<chain_exec::typed::Roster, _>(&st, &chain_state::keys::roster(day)) else { eprintln!("resume roster of day {day}: no Roster record, skipped"); continue };
            match chain_exec::consensus::roster::verify_list(day, &rec, &entries) {
                Ok(_) => { held.0.insert((day, rec.roster_root), entries); eprintln!("roster list of day {day} rebuilt from the resume file and verified against the state's Roster record"); }
                Err(e) => eprintln!("resume roster of day {day} does not verify ({e:?}), skipped"),
            }
        }
    }

    let bls = AcceptAll;
    let mut tdh = TdhStore::default();
    for f in &o.tdh_real {
        tdh.add_real(f);
    }
    for f in &o.tdh_weights {
        tdh.add_weights(f);
    }
    tdh.dummy = o.tdh_dummy;
    tdh.fill = o.tdh_fill;
    eprintln!("TDH days held: {:?} (real leaf lists: {:?}); substitutes for change/pair/actor lists: {}", tdh.days.keys().collect::<Vec<_>>(), tdh.real, tdh.dummy);
    let secp = Native;
    let (mut matched, mut exec) = (0u64, 0u64);
    // --dump-all FILE: every block's official write set (and root) as one gzip stream: magic `TFOPS2\n`, then per block
    // u64 height, u8 status (0 official root = header root, 1 differs, 2 official stopped), 32 predicted root, 32 header root,
    // u32 writes, each u32 klen, key, u32 vlen (u32::MAX = delete), value. Status 2: u16 length + the error text, 0 writes.
    let mut dump_all = o.dump_all.as_ref().map(|p| flate2::write::GzEncoder::new(std::io::BufWriter::new(std::fs::File::create(p).unwrap()), flate2::Compression::new(3)));
    if let Some(w) = dump_all.as_mut() {
        std::io::Write::write_all(w, b"TFOPS2\n").unwrap();
    }
    // identity membership (0102 AddressBinding rows: key 0102 | wallet, value starts with the principal id), kept current from every block's write set
    let mut bind: BTreeMap<[u8; 20], [u8; 32]> = recs.iter().filter(|(k, _)| k.len() == 22 && k[..2] == [1, 2]).map(|(k, v)| (k[2..].try_into().unwrap(), v[..32].try_into().unwrap())).collect();
    let mut members_todo: Vec<u32> = o.members_days.clone();
    for h in commit + 1..=o.to {
        if !members_todo.is_empty() {
            // the state a day's first block runs on = the state before the first block whose slot is at or past the day's start (slot = (day - 20771) * 2880 + 1440)
            let nslot = all.get(&h).and_then(|v| v.first()).map(|b| b.slot).unwrap_or(0);
            let (due, rest): (Vec<u32>, Vec<u32>) = members_todo.iter().partition(|d| ((**d as u64) - 20771) * 2880 + 1440 <= nslot);
            members_todo = rest;
            for d in due {
                let mut by: BTreeMap<[u8; 32], Vec<String>> = BTreeMap::new();
                for (w, p) in &bind {
                    by.entry(*p).or_default().push(hex::encode(w));
                }
                let mut groups: Vec<Vec<String>> = by.into_values().map(|mut g| { g.sort(); g }).collect();
                groups.sort();
                let p = o.members_dir.join(format!("members-{d}.json"));
                std::fs::write(&p, serde_json::to_string(&groups).unwrap()).unwrap();
                eprintln!("members of day {d}: {} identities, {} bound wallets, state of block {} -> {}", groups.len(), bind.len(), h - 1, p.display());
            }
        }
        let cands = all.get(&h).map(|v| v.as_slice()).unwrap_or(&[]);
        let mut kids: Vec<&RawBlock> = cands.iter().filter(|b| Block::decode(&b.bytes).map(|x| x.header.parent_root == parent_root).unwrap_or(false)).collect();
        if kids.len() > 1 {
            if let Some(c) = can.get(&h) {
                kids.retain(|b| &b.root == c);
            } else {
                // a fork past the canonical list: prefer the sibling that has a child
                let next = all.get(&(h + 1)).map(|v| v.as_slice()).unwrap_or(&[]);
                let with_child: Vec<&RawBlock> = kids.iter().copied().filter(|b| next.iter().any(|n| Block::decode(&n.bytes).map(|x| x.header.parent_root == b.root).unwrap_or(false))).collect();
                if with_child.len() == 1 {
                    kids = with_child;
                } else {
                    eprintln!("note: {} siblings at {h}, taking the first", kids.len());
                }
            }
        }
        let Some(rb) = kids.first().copied() else {
            println!("h {h}: no block with parent {} in the bodies", hex::encode(parent_root));
            break;
        };
        let m = match_bytes(&rb.bytes, &net_id(), &sched, &bls).unwrap_or_else(|e| panic!("copy check h {h}: {e}"));
        let inputs = Inputs { sched: &sched, tdh: &tdh, rosters: &held, bls: &bls, secp: &secp, start: &start };
        let parent = Parent::new(&st, parent_root, parent_slot, parent_height, &beside);
        // `build_block` runs the block's own body with no header checks against fields 8/10/13: it returns what execution gives,
        // so the predicted root is compared with the header's here, and a block that does not match still shows its writes.
        let verdict = build_block(&parent, m.block(), m.body_roots(), &inputs);
        let applied = match verdict {
            Ok(Verdict::Valid(ap)) => ap,
            Ok(v) => {
                println!("h {h}: verdict {v:?}");
                if let Some(w) = dump_all.as_mut() {
                    dump_err(w, h, &format!("verdict {v:?}"));
                }
                break;
            }
            Err(e) => {
                println!("h {h}: STOP {e:?}");
                if let Some(w) = dump_all.as_mut() {
                    dump_err(w, h, &format!("{e:?}"));
                }
                break;
            }
        };
        exec += 1;
        let ap = *applied;
        let real = m.block().header.state_commitment;
        let pred = ap.commitment.hash();
        let ok = pred == real;
        if ok {
            matched += 1;
        }
        let diff = ap.prepared.diff().clone();
        for (k, v) in &diff {
            if k.len() == 22 && k[..2] == [1, 2] {
                let w: [u8; 20] = k[2..].try_into().unwrap();
                match v {
                    Some(v) => { bind.insert(w, v[..32].try_into().unwrap()); }
                    None => { bind.remove(&w); }
                }
            }
        }
        if let Some(w) = dump_all.as_mut() {
            use std::io::Write;
            let mut buf = Vec::with_capacity(4096);
            buf.extend(h.to_be_bytes());
            buf.push(if ok { 0 } else { 1 });
            buf.extend(pred);
            buf.extend(real);
            buf.extend((diff.len() as u32).to_be_bytes());
            for (k, v) in &diff {
                buf.extend((k.len() as u32).to_be_bytes());
                buf.extend(k);
                match v {
                    Some(v) => {
                        buf.extend((v.len() as u32).to_be_bytes());
                        buf.extend(v);
                    }
                    None => buf.extend(u32::MAX.to_be_bytes()),
                }
            }
            // roster lists fixed by this block (the official `ap.fixes`): u32 count, each u32 day, u32 n, n x (key_id 32, weight u64, first u8, active u8)
            buf.extend((ap.fixes.len() as u32).to_be_bytes());
            for f in &ap.fixes {
                buf.extend(f.day.to_be_bytes());
                buf.extend((f.entries.len() as u32).to_be_bytes());
                for e in &f.entries {
                    buf.extend(e.key_id);
                    buf.extend(e.weight.to_be_bytes());
                    buf.push(e.first as u8);
                    buf.push(e.active as u8);
                }
            }
            w.write_all(&buf).unwrap();
        }
        if o.dump_h.contains(&h) {
            // JSON lines [key_hex, value_hex | null], the format of meme-node's EXEC_OPS_DUMP; numbers only
            let mut out = String::new();
            for (k, v) in &diff {
                out.push_str(&format!("[\"{}\",{}]\n", hex::encode(k), v.as_ref().map(|v| format!("\"{}\"", hex::encode(v))).unwrap_or("null".into())));
            }
            let path = o.dump_dir.join(format!("official-ops-{h}.jsonl"));
            std::fs::write(&path, out).unwrap();
            eprintln!("wrote {} ({} writes)", path.display(), diff.len());
        }
        if !o.quiet || !ok || o.dump_h.contains(&h) {
            let mut fam: BTreeMap<String, (usize, usize)> = BTreeMap::new();
            for (k, v) in &diff {
                let e = fam.entry(hex::encode(&k[..2])).or_default();
                if v.is_some() { e.0 += 1 } else { e.1 += 1 }
            }
            let fams: Vec<String> = fam.iter().map(|(f, (p, d))| format!("{f}:{p}p{d}d")).collect();
            println!("h {h} slot {} pred {} real {} {} writes {} [{}]", m.block().header.slot, hex::encode(pred), hex::encode(real), if ok { "MATCH" } else { "DIFF" }, diff.len(), fams.join(" "));
        }
        held.0.retain(|(d, _), _| !ap.fixes.iter().any(|f| f.dropped.contains(d)));
        for f in &ap.fixes {
            held.0.insert((f.day, f.record.roster_root), f.entries.clone());
        }
        st.commit(ap.prepared).expect("commit");
        beside = ap.beside;
        parent_root = m.root();
        parent_slot = m.block().header.slot;
        parent_height = m.block().header.height;
        if !ok && !o.keep_going {
            break;
        }
    }
    if let Some(w) = dump_all {
        w.finish().unwrap();
    }
    println!("blocks {}..={}: executed {exec}, state_root matched {matched}/{exec}; TDH substitutes used {}", commit + 1, o.to, tdh.subs.get());
}
