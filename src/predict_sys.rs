//! State-write predictors beyond the vote/credit/FFG slice of `state_predict` (ported from the spec's `tools/write_set_check.py` predictors):
//! section-4 grants (V11.1), the roster-scan pass and 0c16 (V11.3), the 0001/010d binding scan (V11.5), the settlement-index registry
//! (0914/0915/0917/0916/0910 total, registry_check.py), identity numbering (0003/0004/0005), 0916 header at 0912 creation (V12.1) and the
//! zeroed units of non-attesters (V12.4).
//!
//! No input is taken from the real commit. The account weight written at join / by the scan pass (a TDH leaf of the applied day) comes from `TdhWeights`, derived from public Ethereum data. The scan pace (V13.2), the settlement-index
//! registrations (V12.5) and the key retire / account removal of the settlement walk are derived from the pre-state and the body.
use crate::hash::B32;
use crate::state_predict::{Ctx, View};
use std::collections::BTreeMap;

pub type Ops = BTreeMap<Vec<u8>, Option<Vec<u8>>>;

/// Overlay of the predicted ops over the pre-state.
pub struct Ov<'a> {
    pub prior: &'a dyn View,
    pub m: Ops,
}

impl<'a> Ov<'a> {
    pub fn get(&self, k: &[u8]) -> Option<Vec<u8>> {
        match self.m.get(k) {
            Some(v) => v.clone(),
            None => self.prior.get(k),
        }
    }
    pub fn put(&mut self, k: Vec<u8>, v: Vec<u8>) {
        self.m.insert(k, Some(v));
    }
    pub fn del(&mut self, k: Vec<u8>) {
        self.m.insert(k, None);
    }
    /// Live records whose key starts with `pre` (pre-state merged with the overlay), ascending.
    pub fn scan(&self, pre: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
        let mut r: BTreeMap<Vec<u8>, Vec<u8>> = self.prior.scan(pre).into_iter().collect();
        for (k, v) in self.m.range(pre.to_vec()..).take_while(|(k, _)| k.starts_with(pre)) {
            match v {
                Some(v) => r.insert(k.clone(), v.clone()),
                None => r.remove(k),
            };
        }
        r.into_iter().collect()
    }
}

pub fn u32at(v: impl AsRef<[u8]>, o: usize) -> u32 {
    u32::from_be_bytes(v.as_ref()[o..o + 4].try_into().unwrap())
}
pub fn u64at(v: impl AsRef<[u8]>, o: usize) -> u64 {
    u64::from_be_bytes(v.as_ref()[o..o + 8].try_into().unwrap())
}
pub fn key(fam: u16, parts: &[&[u8]]) -> Vec<u8> {
    let mut k = fam.to_be_bytes().to_vec();
    for p in parts {
        k.extend_from_slice(p);
    }
    k
}
pub fn val(fam: u16, parts: &[&[u8]]) -> Vec<u8> {
    let mut v = fam.to_be_bytes().to_vec();
    v.extend([0, 1]);
    for p in parts {
        v.extend_from_slice(p);
    }
    v
}
/// Account weights of one TDH day, derived from public Ethereum data (`spec/data/tdh-account-weights-<day>.json`, produced by the spec repo's
/// `tools/tdh_derive_days.py` from the TDH contract logs; its totals equal the day's kind-1 item): the `identity_final` per account address.
/// An account that is absent has weight 0. Nothing here is read from a commit.
#[derive(Debug, Clone, Default)]
pub struct TdhWeights {
    pub day: u32,
    pub total_tdh: u64,
    pub by_addr: BTreeMap<[u8; 20], u64>,
}

impl TdhWeights {
    pub fn parse(json: &str) -> anyhow::Result<TdhWeights> {
        let v: serde_json::Value = serde_json::from_str(json)?;
        let day = v["day"].as_u64().ok_or_else(|| anyhow::anyhow!("weights file: no day"))? as u32;
        let total_tdh = v["total_tdh"].as_u64().unwrap_or(0);
        let mut by_addr = BTreeMap::new();
        for (a, w) in v["weights"].as_object().ok_or_else(|| anyhow::anyhow!("weights file: no weights"))? {
            let raw = hex::decode(a.trim_start_matches("0x"))?;
            let a: [u8; 20] = raw.try_into().map_err(|_| anyhow::anyhow!("weights file: bad address"))?;
            by_addr.insert(a, w.as_u64().ok_or_else(|| anyhow::anyhow!("weights file: bad weight"))?);
        }
        Ok(TdhWeights { day, total_tdh, by_addr })
    }
    /// The weight of the account whose `0c12` key is `k12` on this day (absent = 0), if `day` is the day of this table.
    pub fn weight_of(&self, day: u32, k12: &[u8]) -> Option<[u8; 8]> {
        if day != self.day {
            return None;
        }
        let a: [u8; 20] = k12[k12.len() - 20..].try_into().unwrap();
        Some(self.by_addr.get(&a).copied().unwrap_or(0).to_be_bytes())
    }
}

/// The TDH weights tables of every day the executor can reach, keyed by the day of the applied `TdhDailyApply` item (the day boundary rule: a table
/// is selected by the applied day that the state carries, `0c12` weight leaves are written with the table of exactly that day and with no other;
/// day D's table is the one derived from the cutoff at the last second before D starts, so the 20785 -> 20786 switch happens in the block that applies
/// the day-20786 item, never by the wall clock of the block).
///
/// For a day that has a `tdh-account-weights-all-<day>.json` (every wallet of the day, spec PR #92) that table is used: it is a superset of the
/// 307-account `tdh-account-weights-<day>.json` and equal to it on those accounts (checked at load), and it is the only one that can price an
/// account that joins after block 39199. A day with only the narrow table keeps the old behavior (absent = 0).
#[derive(Debug, Clone, Default)]
pub struct TdhTables {
    days: BTreeMap<u32, TdhWeights>,
    /// Days whose table is the all-wallets one.
    all: std::collections::BTreeSet<u32>,
    /// Days defined by the validator's own wallet list (`apply_own_leaves`).
    own: std::collections::BTreeSet<u32>,
}

impl TdhTables {
    /// True when the day's table is the one defined by the validator's own wallet list (not the Ethereum-derived substitute).
    pub fn is_own(&self, day: u32) -> bool {
        self.own.contains(&day)
    }
    pub fn single(t: TdhWeights) -> TdhTables {
        let mut d = BTreeMap::new();
        d.insert(t.day, t);
        TdhTables { days: d, all: Default::default(), own: Default::default() }
    }
    /// Add a day's narrow table, or its all-wallets table (`all`); the all table wins, and must agree with a narrow one already loaded.
    pub fn insert(&mut self, t: TdhWeights, all: bool) -> anyhow::Result<()> {
        let day = t.day;
        if all {
            if let Some(n) = self.days.get(&day).filter(|_| !self.all.contains(&day)) {
                check_subset(n, &t)?;
            }
            self.all.insert(day);
            self.days.insert(day, t);
        } else if self.all.contains(&day) {
            check_subset(&t, &self.days[&day])?;
        } else {
            self.days.insert(day, t);
        }
        Ok(())
    }
    /// Load every `tdh-account-weights-<day>.json` and `tdh-account-weights-all-<day>.json` of the directories (first directory with a file of that
    /// name wins). The range file `tdh-account-weights-20764-20784.json` is not a single-day table and is skipped.
    pub fn load(dirs: &[std::path::PathBuf]) -> anyhow::Result<TdhTables> {
        let mut seen: BTreeMap<String, std::path::PathBuf> = BTreeMap::new();
        for d in dirs {
            let Ok(rd) = std::fs::read_dir(d) else { continue };
            for e in rd.filter_map(|e| e.ok()) {
                let n = e.file_name().to_string_lossy().to_string();
                let Some(rest) = n.strip_prefix("tdh-account-weights-").and_then(|r| r.strip_suffix(".json")) else { continue };
                if rest.strip_prefix("all-").unwrap_or(rest).parse::<u32>().is_ok() {
                    seen.entry(n).or_insert_with(|| e.path());
                }
            }
        }
        let mut t = TdhTables::default();
        let mut files: Vec<(&String, &std::path::PathBuf)> = seen.iter().collect();
        files.sort_by_key(|(n, _)| n.contains("-all-")); // narrow first
        for (n, p) in files {
            let w = TdhWeights::parse(&std::fs::read_to_string(p)?).map_err(|e| anyhow::anyhow!("{n}: {e}"))?;
            t.insert(w, n.contains("-all-"))?;
        }
        Ok(t)
    }
    pub fn days(&self) -> Vec<u32> {
        self.days.keys().copied().collect()
    }
    pub fn has_day(&self, day: u32) -> bool {
        self.days.contains_key(&day)
    }
    /// The table of `day` (the all-wallets one when there is one), if loaded.
    pub fn day_table(&self, day: u32) -> Option<&TdhWeights> {
        self.days.get(&day)
    }
    /// Weight leaf of the account `k12` under the table of `day`; None when there is no table of that day.
    pub fn weight_of(&self, day: u32, k12: &[u8]) -> Option<[u8; 8]> {
        self.days.get(&day)?.weight_of(day, k12)
    }
}


impl TdhTables {
    /// Replace the account table of every day that has the validator's OWN wallet-leaf list (`tdh-wallet-leaves-own-<day>.json`, spec run 29: the node's `days/<day>.bin`, whose wallet_root recomputes to the
    /// chain's) by the table that list defines: the weight of an account is the `identity_final` of its wallet's leaf (checked against the derived tables: equal on every account but the residual ones, which is
    /// what the residual workarounds patched; on day 20790 two more accounts differ, 0x0871e687.. 45,546 -> 5,338 and 0x51360d99.. 45,546 -> 40,208), an account without a leaf weighs 0, and `total_tdh` is the sum
    /// of one `identity_final` per cid (equal to the chain item's total on days 20789 and 20790). Returns one note per replaced day. The residual workarounds then do not apply (their derived value no longer matches).
    pub fn apply_own_leaves(&mut self, dirs: &[std::path::PathBuf]) -> anyhow::Result<Vec<String>> {
        let mut notes = vec![];
        let mut files: BTreeMap<u32, std::path::PathBuf> = BTreeMap::new();
        for d in dirs {
            let Ok(rd) = std::fs::read_dir(d) else { continue };
            for e in rd.filter_map(|e| e.ok()) {
                let n = e.file_name().to_string_lossy().to_string();
                if let Some(day) = n.strip_prefix("tdh-wallet-leaves-own-").and_then(|r| r.strip_suffix(".json")).and_then(|r| r.parse::<u32>().ok()) {
                    files.entry(day).or_insert_with(|| e.path());
                }
            }
        }
        // (day, JSON text, where from): the files of the folders first, then the bundled own lists for a day without a file
        let mut texts: Vec<(u32, String, String)> = vec![];
        for (day, p) in files.iter() {
            texts.push((*day, std::fs::read_to_string(p)?, p.display().to_string()));
        }
        if std::env::var("EXEC_NO_BUNDLED_OWN").is_err() {
            for day in crate::light::replay_seed::bundled_own_days() {
                if let (false, Some(t)) = (files.contains_key(&day), crate::light::replay_seed::bundled_own_list(day)) {
                    texts.push((day, t, "bundled".to_string()));
                }
            }
        }
        for (day, text, from) in texts {
            let (d, leaves) = crate::day_roll::WalletLeaves::parse(&text)?;
            anyhow::ensure!(d == day, "{from}: day {d} under the name of day {day}");
            let mut by_addr = BTreeMap::new();
            let mut per_cid: BTreeMap<[u8; 32], u64> = BTreeMap::new();
            for (w, l) in &leaves {
                by_addr.insert(*w, l.identity_final);
                per_cid.insert(l.cid, l.identity_final);
            }
            let total_tdh: u64 = per_cid.values().sum();
            let before = self.days.get(&day).map(|t| (t.by_addr.len(), t.total_tdh));
            self.all.insert(day);
            self.own.insert(day);
            self.days.insert(day, TdhWeights { day, total_tdh, by_addr });
            notes.push(format!("own_leaves: the validator's own day-{day} wallet list ({from}) defines the account weights ({} wallets, total {total_tdh}; replaced {:?})", leaves.len(), before));
        }
        Ok(notes)
    }
}

/// DERIVED WORKAROUND, remove when the Mac's own day-20789 leaf list replaces it (one function, one env switch `MEME_NO_RESIDUAL=1`, one doc line in docs/EXECUTOR.md Update 13).
/// V96.1 `tdh-residual-20789.json`: the chain's weight of ONE account differs from the Ethereum-derived one on day 20789. Applied ONLY for day [`RESIDUAL_DAY`] and ONLY for the account
/// [`RESIDUAL_ACCOUNT`] when the file's derived value equals the loaded table's (anything else in the file, any other day or account, is ignored). Sets that account's weight to the chain value
/// and moves `total_tdh` by the same delta. Returns the note to report (`residual_applied: derived_not_checked_against_chain ...`).
pub const RESIDUAL_DAY: u32 = 20789;
pub const RESIDUAL_ACCOUNT: [u8; 20] = [0x43, 0x71, 0x6e, 0x58, 0x82, 0x7d, 0x9f, 0x24, 0x9f, 0xdd, 0xe1, 0x53, 0xa0, 0xa4, 0x82, 0x7d, 0x0c, 0xe0, 0xa7, 0x25];
/// DERIVED WORKAROUND [INF], same switch (`MEME_NO_RESIDUAL=1`) and same removal rule as [`TdhTables::apply_residual`]: day 20790. Spec V96.1b: the derived minus chain difference at the
/// day-20790 item (block 52,066) keeps the same +1,957 TDH as day 20789 (derived total 2,214,904,290, chain 2,214,902,333) and all of it sits on the same identity, so the account's derived
/// 97,338 (`tdh-account-weights-all-20790.json`) becomes 95,381. Applied only when the loaded day-20790 table holds exactly those two numbers (account weight and total). The chain's own
/// value of this account on day 20790 is not published anywhere (only the item's total), so this is an inference; the block that first reads the day-20790 weight of the account decides it.
pub const RESIDUAL_DAY_2: u32 = 20790;
impl TdhTables {
    pub fn apply_residual_20790(&mut self) -> Option<String> {
        if std::env::var("MEME_NO_RESIDUAL").is_ok_and(|v| v == "1") {
            return None;
        }
        let t = self.days.get_mut(&RESIDUAL_DAY_2)?;
        if t.by_addr.get(&RESIDUAL_ACCOUNT) != Some(&97_338) || t.total_tdh != 2_214_904_290 {
            return None;
        }
        t.by_addr.insert(RESIDUAL_ACCOUNT, 97_338 - 1_957);
        t.total_tdh -= 1_957;
        Some(format!("residual_applied: derived_not_checked_against_chain (day {RESIDUAL_DAY_2}, account 0x{}: weight 97338 -> 95381, inferred from the item's total, V96.1b; a workaround until the Mac's own leaf list replaces it)", hex::encode(RESIDUAL_ACCOUNT)))
    }
}

impl TdhTables {
    pub fn apply_residual(&mut self, json: &str) -> anyhow::Result<Option<String>> {
        if std::env::var("MEME_NO_RESIDUAL").is_ok_and(|v| v == "1") {
            return Ok(None);
        }
        let v: serde_json::Value = serde_json::from_str(json)?;
        let day = v["day"].as_str().and_then(|d| d.parse::<u32>().ok()).or(v["day"].as_u64().map(|d| d as u32));
        if day != Some(RESIDUAL_DAY) {
            return Ok(None);
        }
        let Some(t) = self.days.get_mut(&RESIDUAL_DAY) else { return Ok(None) };
        let acct = format!("0x{}", hex::encode(RESIDUAL_ACCOUNT));
        let Some(e) = v["weights"].get(&acct) else { return Ok(None) };
        let (Some(derived), Some(chain)) = (e["derived"].as_u64(), e["chain"].as_u64()) else { return Ok(None) };
        if t.by_addr.get(&RESIDUAL_ACCOUNT) != Some(&derived) {
            return Ok(None);
        }
        t.by_addr.insert(RESIDUAL_ACCOUNT, chain);
        t.total_tdh = t.total_tdh.saturating_sub(derived).saturating_add(chain);
        Ok(Some(format!("residual_applied: derived_not_checked_against_chain (day {RESIDUAL_DAY}, account {acct}: weight {derived} -> {chain}; a workaround until the Mac's own leaf list replaces it)")))
    }
}

fn check_subset(narrow: &TdhWeights, all: &TdhWeights) -> anyhow::Result<()> {
    if narrow.day != all.day || narrow.total_tdh != all.total_tdh {
        anyhow::bail!("tdh tables of day {}: narrow and all-wallets tables disagree on day or total_tdh", narrow.day);
    }
    for (a, w) in &narrow.by_addr {
        if all.by_addr.get(a) != Some(w) {
            anyhow::bail!("tdh tables of day {}: account 0x{} is {w} in the narrow table and {:?} in the all-wallets table", narrow.day, hex::encode(a), all.by_addr.get(a));
        }
    }
    Ok(())
}

/// Keys that the block's section-4 grants retire (listed, state 1, not in the grant's key list). The settlement credit (the `0912` unit weight or
/// proposal count) of a key is taken against its state after the block's authorization items: a key retired in the same block earns no unit,
/// while its account's `t_last` renewal, the participation bit and the FFG weight still count (block 38437: skipping this one `0912` put is the
/// whole difference to the header root; the V16.2 order votes -> auth holds for the renewal, not for the unit).
pub fn retired_keys(b: &crate::body::Body, prior: &dyn View) -> std::collections::BTreeSet<B32> {
    let mut out = std::collections::BTreeSet::new();
    let Some(items) = b.sections.iter().find(|s| s.0 == 4) else { return out };
    for it in &items.1 {
        let Ok(crate::auth::Item::Grant(g)) = crate::auth::parse_item(it) else { continue };
        let mut a32 = [0u8; 32];
        a32[12..].copy_from_slice(&g.account);
        let Some(r12) = prior.get(&key(0x0c12, &[&a32])) else { continue };
        let want: Vec<B32> = g.keys.iter().map(|k| crate::auth::key_id(&k.pubkey)).collect();
        for sl in 0..r12[69] {
            let Some(r14) = prior.get(&key(0x0c14, &[&a32, &[sl]])) else { continue };
            let kid: B32 = r14[4..36].try_into().unwrap();
            if want.contains(&kid) {
                continue;
            }
            if prior.get(&key(0x0c13, &[&kid])).is_some_and(|r13| r13.len() == 92 && r13[86] == 1) {
                out.insert(kid);
            }
        }
    }
    out
}

/// The slot loop of a grant (STATE-TRANSITION V25.1 / V28.3, `auth::write` 0x1031950e0). `held` is the account's keys by slot
/// `(key id, state, day)`, `grant` the key ids the grant lists. Descending over the slots: a key not in the grant with state 2 and
/// `day + 2 <= block_day` (saturating) is removed by swap-with-last. Returns `(removed key ids in drop order, moves (key, from slot, to slot), key ids by slot after)`.
pub fn grant_compact(held: &[(B32, u8, u32)], grant: &[B32], block_day: u32) -> (Vec<B32>, Vec<(B32, usize, usize)>, Vec<B32>) {
    let mut cur: Vec<B32> = held.iter().map(|h| h.0).collect();
    let (mut removed, mut moved) = (vec![], vec![]);
    for sl in (0..held.len()).rev() {
        let (kid, state, d) = held[sl];
        if grant.contains(&kid) || state == 1 || d.saturating_add(2) > block_day {
            continue;
        }
        let last = cur.len() - 1;
        if sl != last {
            let m = cur[last];
            cur[sl] = m;
            moved.push((m, last, sl));
        }
        cur.pop();
        removed.push(kid);
    }
    (removed, moved, cur)
}

/// Kind-3 Rejoin of an account that left the candidate list (0c12 number 0), STATE-TRANSITION V11.7; the first one with a commit is block 43301 (account 08f1f366.., removed by the
/// settlement walk of 40721 and listed again): `0c12` authDay := the item day, number := the next candidate number (0c16 count + 1), t_first := the block's slot start;
/// `0c15[number - 1]` is appended with the account's weight and its t_last (= the 0c12 t_last); `0c16` count + 1. The key's `0c13` and the other fields are untouched.
/// Only the removed-account case is modelled (day = block day, number 0); anything else writes nothing.
fn rejoin(ov: &mut Ov, r: &crate::auth::Rejoin, ms: u64, day: u32, f16: &mut [u32; 5], cx: &Ctx, applied: u32) {
    let k12 = key(0x0c12, &[&r.account]);
    let Some(o) = ov.get(&k12) else { return };
    if o.len() != 102 || u32at(&o, 70) != 0 || r.day != day {
        return;
    }
    f16[3] += 1;
    let num = f16[3];
    let mut v = o.clone();
    v[12..16].copy_from_slice(&day.to_be_bytes());
    v[70..74].copy_from_slice(&num.to_be_bytes());
    v[86..94].copy_from_slice(&ms.to_be_bytes());
    // Block 46671 (rule 7, account removed on day 20784, weight 1106 / day 20784): the rejoin writes the account's weight of the applied day and the applied
    // day itself (real: weight 1233, weightDay 20788), like a grant does (`auth::apply_items` calls `account_weight`). Without that day's table the old pair stays.
    if let Some(w) = cx.tdh.and_then(|t| t.weight_of(applied, &k12)) {
        v[74..82].copy_from_slice(&w);
        v[82..86].copy_from_slice(&applied.to_be_bytes());
    }
    let o = v.clone();
    ov.put(k12, v);
    let k15 = key(0x0c15, &[&(num - 1).to_be_bytes()]);
    let flag = ov.get(&k15).map(|x| x[45]).unwrap_or(1);
    ov.put(k15, val(0x0c15, &[&r.account, &o[74..82], &[o[69], flag], &ms.to_be_bytes(), &o[94..102], &[0; 4]]));
}

/// Section 4 grants (V11.1), 0c16 candidate count.
pub fn grants(b: &crate::body::Body, ov: &mut Ov, cx: &Ctx, slot: u64, applied: u32, f16: &mut [u32; 5]) {
    let ms = crate::state::GENESIS_MS + slot * crate::state::SLOT_MS;
    let day = (ms / 86_400_000) as u32;
    let Some(items) = b.sections.iter().find(|s| s.0 == 4) else { return };
    for it in &items.1 {
        let g = match crate::auth::parse_item(it) {
            Ok(crate::auth::Item::Grant(g)) => g,
            Ok(crate::auth::Item::Rejoin(r)) => {
                rejoin(ov, &r, ms, day, f16, cx, applied);
                continue;
            }
            _ => continue,
        };
        let mut a32 = [0u8; 32];
        a32[12..].copy_from_slice(&g.account);
        let k12 = key(0x0c12, &[&a32]);
        let old = ov.get(&k12);
        let total = old.as_ref().map(|o| o[69]).unwrap_or(0);
        let mut oldkeys: Vec<(B32, Vec<u8>)> = vec![];
        let mut slots: Vec<(u8, B32)> = vec![];
        for sl in 0..total {
            let Some(r14) = ov.get(&key(0x0c14, &[&a32, &[sl]])) else { continue };
            let kid: B32 = r14[4..36].try_into().unwrap();
            if let Some(r13) = ov.get(&key(0x0c13, &[&kid])) {
                oldkeys.push((kid, r13));
                slots.push((sl, kid));
            }
        }
        // official `consensus::auth::write` step 3: "each key, ascending by keyId" (a BTreeMap over the item's keys, a repeated key id keeping its last entry): new keys take the next list slots in that order, not the item's
        let want: Vec<(B32, &crate::auth::GrantKey)> = g.keys.iter().map(|k| (crate::auth::key_id(&k.pubkey), k)).collect::<std::collections::BTreeMap<_, _>>().into_iter().collect();
        // STATE-TRANSITION V25.1 as corrected by V28.3 (block 40709, account c07a67f5..: rows 0 live, 1 and 2 ended since day 20781; 0c12 after the grant: keys 1, listed 1):
        // the slots are visited in descending order; a key that is not in the grant, has state 2 and `day + 2 <= block day` is dropped with the swap-with-last of
        // `list_remove` (the last 0c14 record moves into the hole, the moved key's 0c13 slot byte is rewritten, the last 0c14 is deleted) and its 0c13 is deleted.
        let mut held: Vec<(B32, u8, u32)> = oldkeys.iter().map(|(kid, rec)| (*kid, rec.get(86).copied().unwrap_or(1), u32at(rec, 87))).collect();
        let by_slot: Vec<B32> = slots.iter().map(|(_, kid)| *kid).collect();
        let contiguous = slots.iter().enumerate().all(|(i, (sl, _))| *sl as usize == i) && slots.len() == total as usize;
        let want_ids: Vec<B32> = want.iter().map(|w| w.0).collect();
        // official `consensus::auth::write` (chain-exec, Apache-2.0) step 3 appends the grant's new keys to the list (`list_add`), ascending by key id, BEFORE step 4 walks the list from its last index down and
        // removes the ended keys the grant leaves out (`list_remove`: the last entry moves into the hole). So an appended key is the "last entry" that fills a hole (block 80,800: the new key takes the dropped
        // key's slot 0, the key of slot 2 stays; the transient slot 3 is put and deleted).
        let appended: Vec<B32> = if contiguous { want_ids.iter().filter(|w| !oldkeys.iter().any(|o| o.0 == **w)).copied().collect() } else { vec![] };
        let mut by_slot_all = by_slot.clone();
        for kid in &appended {
            held.push((*kid, 1, day));
            by_slot_all.push(*kid);
        }
        let (removed, _moved, cur) = if contiguous { grant_compact(&held, &want_ids, day) } else { (vec![], vec![], by_slot.clone()) };
        for kid in &removed {
            ov.del(key(0x0c13, &[kid]));
        }
        for (i, kid) in cur.iter().enumerate() {
            if by_slot.get(i) != Some(kid) {
                ov.put(key(0x0c14, &[&a32, &[i as u8]]), val(0x0c14, &[kid]));
            }
        }
        for i in cur.len()..by_slot_all.len() {
            ov.del(key(0x0c14, &[&a32, &[slots.get(i).map(|s| s.0).unwrap_or(i as u8)]]));
        }
        let total = cur.len() as u8;
        let new_slot = |kid: &B32| cur.iter().position(|c| c == kid).map(|p| p as u8);
        let oldkeys: Vec<(B32, Vec<u8>)> = oldkeys.into_iter().filter(|(kid, _)| !removed.contains(kid)).collect();
        let mut listed: Vec<(B32, [u8; 48], u16)> = vec![];
        for (kid, rec) in &oldkeys {
            let slot = new_slot(kid).unwrap_or(rec[91]);
            if let Some((_, k)) = want.iter().find(|w| w.0 == *kid) {
                let mut v = rec[..84].to_vec();
                v.extend(k.bps.to_be_bytes());
                v.push(1);
                // official `auth::write` step 3: a key this account holds keeps its changedDay only while NAMED (state 1); a DROPPED one (state 2) named again takes the block's day
                if rec[86] == 1 { v.extend(&rec[87..91]); } else { v.extend(day.to_be_bytes()); }
                v.push(slot);
                ov.put(key(0x0c13, &[kid]), v);
                listed.push((*kid, k.pubkey, k.bps));
            } else if rec[86] == 1 {
                // retired by this grant: state 2 with the block's day, row kept
                let mut v = rec[..86].to_vec();
                v.push(2);
                v.extend(day.to_be_bytes());
                v.push(slot);
                ov.put(key(0x0c13, &[kid]), v);
            } else if rec[91] != slot {
                // an ended row that stays (day + 2 > block day) keeps its state and day; only a moved slot byte changes
                let mut v = rec.clone();
                v[91] = slot;
                ov.put(key(0x0c13, &[kid]), v);
            }
        }
        let mut nxt = total;
        for (kid, k) in &want {
            if oldkeys.iter().any(|o| o.0 == *kid) {
                continue;
            }
            // the slot the key holds after the list's removals (an appended key of a contiguous list is in `cur`)
            let slot = new_slot(kid).unwrap_or(nxt);
            ov.put(key(0x0c13, &[kid]), val(0x0c13, &[&a32, &k.pubkey, &k.bps.to_be_bytes(), &[1], &day.to_be_bytes(), &[slot]]));
            if new_slot(kid).is_none() {
                ov.put(key(0x0c14, &[&a32, &[nxt]]), val(0x0c14, &[kid]));
                nxt += 1;
            }
            listed.push((*kid, k.pubkey, k.bps));
        }
        listed.sort_by(|a, b| a.0.cmp(&b.0));
        let mut v21 = val(0x0c21, &[&(listed.len() as u32).to_be_bytes()]);
        for (_, pk, bps) in &listed {
            v21.extend(pk);
            v21.extend(bps.to_be_bytes());
        }
        v21.extend(0u32.to_be_bytes());
        ov.put(key(0x0c21, &[&a32]), v21);
        ov.put(key(0x0c24, &[&a32]), val(0x0c24, &[&[1], &g.ref_number.to_be_bytes(), &g.version.to_be_bytes()]));
        // the account weight at join (a TDH leaf of the applied day) is a borrowed input
        let wt: [u8; 8] = match cx.tdh.and_then(|t| t.weight_of(applied, &k12)) {
            Some(w) => w,
            None => old.as_ref().map(|o| o[74..82].try_into().unwrap()).unwrap_or([0; 8]),
        };
        let (num, tl): (u32, [u8; 8]);
        if old.is_none() {
            f16[3] += 1;
            num = f16[3];
            tl = [0; 8];
            ov.put(key(0x0904, &[&g.account]), val(0x0904, &[]));
        } else {
            let o = old.as_ref().unwrap();
            // an account that left the candidate list (number 0, removed by a walk) is numbered again by its grant: count + 1 (block 43586; as the kind-3 Rejoin of 43301)
            num = if u32at(o, 70) == 0 {
                f16[3] += 1;
                f16[3]
            } else {
                u32at(o, 70)
            };
            tl = o[94..102].try_into().unwrap();
        }
        let v12 = val(0x0c12, &[&g.version.to_be_bytes(), &day.to_be_bytes(), &g.account, &[0u8; 32], &[listed.len() as u8, nxt], &num.to_be_bytes(), &wt, &applied.to_be_bytes(), &ms.to_be_bytes(), &tl]);
        ov.put(k12, v12);
        let k15 = key(0x0c15, &[&(num - 1).to_be_bytes()]);
        let o15 = ov.get(&k15);
        let flag = o15.as_ref().map(|o| o[45]).unwrap_or(1);
        let t_last: [u8; 8] = o15.as_ref().map(|o| o[54..62].try_into().unwrap()).unwrap_or(tl);
        ov.put(k15, val(0x0c15, &[&a32, &wt, &[listed.len() as u8, flag], &ms.to_be_bytes(), &t_last, &[0; 4]]));
    }
}

/// Work of a binding-scan item (`Prices+0xc0`, `+0xc8`): 14,800 for the first member, 7,400 for each further one, 0 members: no work (V13.3).
pub fn bind_item_cost(members: u32) -> u32 {
    if members == 0 { 0 } else { 14_800 + 7_400 * (members - 1) }
}
/// The loop of one `bindings::step::step` call continues after an item only while the remaining budget is at least this (V13.3).
pub const BIND_MIN: u32 = 22_200;

/// Members of item `step` of the binding scan (`Day::members`: the identity group of the changed wallet in the day's wallet list, the wallet alone when absent).
/// Derived by the spec thread for the day-20786 item (`data/binding-scan-20786.json` members_per_item); 1 for any other day.
pub fn bind_members(day: u32, step: u64) -> u32 {
    const M20786: [u32; 13] = [1, 1, 1, 1, 1, 3, 3, 1, 1, 1, 1, 1, 3];
    if day == 20786 { M20786.get(step as usize).copied().unwrap_or(1) } else { 1 }
}

/// 010d binding scan (V11.5, V13.3; `tools/binding_scan.py bs_call`): one call of `bindings::step::step`, a loop of iterations over the record.
/// `budget` = system work the earlier steps of the block left (2,000,000 minus the walk's work). Returns the new 010d value if it is written
/// and the work the call spent (items only).
pub fn bind_scan(ov: &mut Ov, applied: u32, budget: u32, rule6: bool) -> (Option<Vec<u8>>, u32) {
    let k10d = key(0x010d, &[]);
    let Some(o) = ov.prior.get(&k10d) else { return (None, 0) };
    let (mut d0, mut ph, mut stp, mut done) = (u32at(&o, 4), o[8], u64at(&o, 9), u32at(&o, 17));
    let mut pairs = o[21..].to_vec();
    let before = (d0, ph, stp, done);
    let mut spent = 0u32;
    for _ in 0..100_000 {
        let mut did = false;
        if d0 == 0 {
            // idle: the pass of day done + 1 starts when it is not past the applied day; roots copied from the day's item (0d03[day] = tag | item[6..])
            let nxt = done + 1;
            if nxt > applied {
                break;
            }
            let Some(it) = ov.get(&key(0x0d03, &[&nxt.to_be_bytes()])) else { break };
            if rule6 {
                // rule 6 [INF, block 43544: the real 010d is idle with doneDay = the applied day 20787 although the day's item has 9 + 9 members]: the
                // binding pass of a day is not run, `doneDay := day` at once (the identity import replaces the bindings)
                done = nxt;
                continue;
            }
            let o_ = 2 + 4 + 8 + 32 + 8 + 32 + 8 - 2;
            pairs = it[o_..o_ + 36].to_vec();
            pairs.extend(&it[it.len() - 108..]);
            d0 = nxt;
            ph = 1;
            stp = 0;
        } else if ph == 1 || ph == 2 {
            let c1 = if pairs.len() >= 72 { u32::from_be_bytes(pairs[68..72].try_into().unwrap()) as u64 } else { 4 };
            if stp < c1 {
                spent += bind_item_cost(bind_members(d0, stp));
                stp += 1;
                did = true;
            } else if ph == 1 {
                ph = 2;
                stp = 0;
            } else {
                // end_pass (phase 3 only for a pass day divisible by 7: not modelled)
                done = d0;
                d0 = 0;
                ph = 0;
                stp = 0;
                pairs = vec![0; pairs.len()];
            }
        } else {
            break;
        }
        if did && budget.saturating_sub(spent) < BIND_MIN {
            break;
        }
    }
    if (d0, ph, stp, done) == before {
        return (None, spent);
    }
    let v = val(0x010d, &[&d0.to_be_bytes(), &[ph], &stp.to_be_bytes(), &done.to_be_bytes(), &pairs]);
    ov.put(k10d, v.clone());
    (Some(v), spent)
}

/// Work of one account of the roster scan (V13.2): `Prices+0x60 + wallets x Prices+0x68` = 12,600 + 7,400 x wallets; every candidate is an address account.
pub const SCAN_COST: u32 = 20_000;
/// System-step budget of a block ("systemChunkItems" work, `settle::walk_limit`).
pub const SYSTEM_BUDGET: u32 = 2_000_000;

/// Accounts the roster scan handles in a block (V13.2): `max(1, floor((2,000,000 - walk work) / 20,000))`; the first candidate of a call is always taken.
pub fn scan_pace(walk_work: Option<u32>) -> u32 {
    (SYSTEM_BUDGET.saturating_sub(walk_work.unwrap_or(0)) / SCAN_COST).max(1)
}

/// Roster-scan pass (V11.3): starts when the applied day is newer than the last scanned day and 010d is idle for it; then descending index.
/// The pace is derived (V13.2): n = min(remaining, max(1, floor(B / 20,000))) with B = 2,000,000 minus the work the settlement walk spent in this block
/// (`walk_work`, None when no walk ran).
pub fn scan_pass(ov: &mut Ov, cx: &Ctx, applied: u32, f16: &mut [u32; 5], candidates_at_start: u32, k10d_post: Option<&Vec<u8>>, walk_work: Option<u32>) -> u32 {
    let mut processed = 0u32;
    let b10 = k10d_post.cloned().or_else(|| ov.prior.get(&key(0x010d, &[])));
    let idle = b10.map(|b| u32at(&b, 4) == 0 && u32at(&b, 17) == applied).unwrap_or(false);
    if f16[0] == 0 && idle && applied > f16[2] {
        f16[0] = applied;
        // the scan starts on the list as it stood before the block's AUTH grants (system work runs first, official `system::run_with_imports`)
        f16[1] = candidates_at_start.min(f16[3]);
    }
    if f16[0] != 0 {
        let mut n = scan_pace(walk_work);
        // Diagnostic only (probe, no default effect): EXEC_SCAN_PACE_H=<height> EXEC_SCAN_PACE=<n> forces the scan pace of that one block, to brute-force
        // the pace against the header root of a block whose real commit is absent (52,068).
        if let (Some(h), Some(forced)) = (
            std::env::var("EXEC_SCAN_PACE_H").ok().and_then(|x| x.parse::<u64>().ok()),
            std::env::var("EXEC_SCAN_PACE").ok().and_then(|x| x.parse::<u32>().ok()),
        ) {
            if cx.seq == Some(h) {
                n = forced;
            }
        }
        let rem_after = f16[1].saturating_sub(n);
        processed = f16[1] - rem_after;
        let mut i = f16[1];
        while i > rem_after {
            i -= 1;
            let Some(o15) = ov.get(&key(0x0c15, &[&i.to_be_bytes()])) else { continue };
            let k12 = key(0x0c12, &[&o15[4..36]]);
            let Some(o12) = ov.get(&k12) else { continue };
            let Some(wt) = cx.tdh.and_then(|t| t.weight_of(f16[0], &k12)) else { continue };
            let mut v = o12.clone();
            v[74..82].copy_from_slice(&wt);
            v[82..86].copy_from_slice(&f16[0].to_be_bytes());
            ov.put(k12, v);
            if o15[36..44] != wt {
                let mut v = o15.clone();
                v[36..44].copy_from_slice(&wt);
                ov.put(key(0x0c15, &[&i.to_be_bytes()]), v);
            }
        }
        f16[1] = rem_after;
        if rem_after == 0 {
            f16[0] = 0;
            f16[2] = applied;
        }
    }
    processed
}

/// `SettleCursor::day_boundary` (STATE-TRANSITION V20.2, `tools/day_roll.py`): `n_b := (mode == 1 && prev_day + 1 == day) ? n_c : total`, `n_c := total`; nothing
/// if `mode == 1 && day <= prev_day`. Fields are the 8 u32 of 0910 at value offsets 4..36 (`from_day, to_day, total, n_a, n_b, n_c, idx, flag`).
pub fn day_boundary(rec: &mut [u8], mode: bool, prev_day: u32, day: u32) -> bool {
    if mode && day <= prev_day {
        return false;
    }
    let r: Vec<u8> = rec.to_vec();
    let src = if mode && prev_day + 1 == day { u32at(&r, 24) } else { u32at(&r, 12) };
    let total = u32at(&r, 12);
    let old = (u32at(&r, 20), u32at(&r, 24));
    rec[20..24].copy_from_slice(&src.to_be_bytes());
    rec[24..28].copy_from_slice(&total.to_be_bytes());
    old != (src, total)
}

/// `slot::advance_imported` (V20.1): for every epoch-start slot S in (parent slot, block slot], `settle::day_boundary` runs unless the parent's day >= day(S).
/// It reads the pre-block 0910, so it must run before the block's own registrations (which add to `total` only).
pub fn day_roll_cursor(ov: &mut Ov, parent_slot: Option<u64>, slot: u64) {
    let k10 = key(0x0910, &[]);
    let Some(mut r10) = ov.get(&k10) else { return };
    let (mode, prev_day) = match parent_slot {
        Some(ps) => (true, crate::consensus::model::day_of_slot(ps) as u32),
        None => (false, 0),
    };
    let mut changed = false;
    let mut s = parent_slot.map(|p| (p / 8 + 1) * 8).unwrap_or(0);
    while s <= slot {
        let d = crate::consensus::model::day_of_slot(s) as u32;
        if !(mode && prev_day >= d) {
            changed |= day_boundary(&mut r10, mode, prev_day, d);
        }
        s += 8;
    }
    if changed {
        ov.put(k10, r10);
    }
}

/// Settlement-index registrations (STATE-TRANSITION V12.5, SETTLEMENT.md section 17, derived): a key is registered in the block that creates its first
/// `0912` unit if the account has no `0917` entry for it yet; there is no registration pass. Units are taken in creation order (their index).
pub fn registry(ov: &mut Ov, day: u32) {
    let k10 = key(0x0910, &[]);
    let mut news: Vec<(u32, Vec<u8>, B32)> = ov
        .m
        .iter()
        .filter(|(k, v)| k.len() == 38 && k[0] == 0x09 && k[1] == 0x12 && v.is_some() && !ov.prior.contains_key(k))
        .map(|(k, v)| {
            let v = v.as_ref().unwrap();
            (u32at(v, 56), v[4..36].to_vec(), k[6..38].try_into().unwrap())
        })
        .collect();
    news.sort_by_key(|n| n.0);
    for (_, acct, kid) in news {
        if ov.scan(&key(0x0917, &[&acct])).iter().any(|(_, v)| v[4..36] == kid[..]) {
            continue;
        }
        let o14 = ov.get(&key(0x0914, &[&acct]));
        if o14.is_none() && ov.get(&key(0x091a, &[])).is_none() && ov.get(&key(0x091e, &[&acct])).is_some() {
            // V21.4 `awards::list_account_in`: an account on the off-roster list that registers again is taken off it first
            let _ = off_roster_remove(ov, &acct);
        }
        let n = o14.as_ref().map(|o| u32at(o, 8)).unwrap_or(1);
        let n4 = n.to_be_bytes();
        ov.put(key(0x0917, &[&acct, &n4]), val(0x0917, &[&kid]));
        let mut r10 = ov.get(&k10).unwrap();
        match o14 {
            None => {
                let idx = u32at(&r10, 12);
                ov.put(key(0x0914, &[&acct]), val(0x0914, &[&idx.to_be_bytes(), &(n + 1).to_be_bytes()]));
                ov.put(key(0x0915, &[&idx.to_be_bytes()]), val(0x0915, &[&acct]));
                r10[12..16].copy_from_slice(&(idx + 1).to_be_bytes());
                ov.put(k10.clone(), r10);
            }
            Some(o14) => {
                let mut v = o14;
                v[8..12].copy_from_slice(&(n + 1).to_be_bytes());
                ov.put(key(0x0914, &[&acct]), v);
            }
        }
        ov.put(key(0x0916, &[&acct, &kid]), val(0x0916, &[&n.to_be_bytes(), &day.to_be_bytes(), &(day - 1).to_be_bytes(), &[0u8; 80]]));
    }
}

/// `OffRosterWalk::remove` (V21.4, 0x103364710) on the triple (count, next, left): the slot is removed and the last entry fills the hole.
/// Returns the new walk and the two optional moves `(to, from)`; `None` when `count == 0` or `slot > count - 1` (error 0x16).
pub fn walk_remove(count: u32, next: u32, left: u32, slot: u32) -> Option<((u32, u32, u32), Option<(u32, u32)>, Option<(u32, u32)>)> {
    if count == 0 || slot > count - 1 {
        return None;
    }
    let last = count - 1;
    let m = count.min(next);
    let (move1, hole, r8) = if slot < m {
        (if slot == m - 1 { None } else { Some((slot, m - 1)) }, m - 1, m - 1)
    } else {
        (None, slot, m)
    };
    let move2 = if hole == last { None } else { Some((hole, last)) };
    Some(((last, r8.min(last), left.min(last)), move1, move2))
}

/// `off_roster::remove` (0x103168470): takes `acct` off the list `091d` / `091e` / `091f`. Returns the writes in emission order (`None` value = delete), or
/// `None` for an inconsistent list (error 0x1f / 0x2e / 0x16), which leaves the state untouched.
pub fn off_roster_remove(ov: &mut Ov, acct: &[u8]) -> Option<Vec<(Vec<u8>, Option<Vec<u8>>)>> {
    let place = ov.get(&key(0x091e, &[acct])).map(|v| u32at(&v, 4))?;
    let f = ov.get(&key(0x091f, &[]))?;
    let slot = place.checked_sub(1)?;
    let at = |ov: &Ov, s: u32| ov.get(&key(0x091d, &[&s.to_be_bytes()])).map(|v| v[4..36].to_vec());
    if at(ov, slot).as_deref() != Some(acct) {
        return None;
    }
    let (w, m1, m2) = walk_remove(u32at(&f, 4), u32at(&f, 8), u32at(&f, 12), slot)?;
    let last = u32at(&f, 4) - 1;
    let mut log: Vec<(Vec<u8>, Option<Vec<u8>>)> = vec![];
    let mut moves = vec![];
    for (to, from) in [m1, m2].into_iter().flatten() {
        moves.push((to, at(ov, from)?));
    }
    for (to, who) in moves {
        log.push((key(0x091d, &[&to.to_be_bytes()]), Some(val(0x091d, &[&who]))));
        log.push((key(0x091e, &[&who]), Some(val(0x091e, &[&(to + 1).to_be_bytes()]))));
    }
    log.push((key(0x091d, &[&last.to_be_bytes()]), None));
    log.push((key(0x091e, &[acct]), None));
    log.push((key(0x091f, &[]), Some(val(0x091f, &[&w.0.to_be_bytes(), &w.1.to_be_bytes(), &w.2.to_be_bytes()]))));
    for (k, v) in &log {
        match v {
            Some(v) => ov.put(k.clone(), v.clone()),
            None => ov.del(k.clone()),
        }
    }
    Some(log)
}

/// Identity numbering (0003/0004/0005, STATE-TRANSITION V15.1): `numbers::assign` numbers an address at its first credit, i.e. every address
/// that the block credits (puts a `0901 02` balance row) and that has no kind-3 `0005` record yet gets the next number. Credit order is not
/// kept by the overlay (key order is used); the archive has exactly one numbering (37882, one address).
pub fn numbering(ov: &mut Ov, cx: &Ctx, walk_order: &[Vec<u8>]) {
    let Some(seq) = cx.seq else { return };
    let mut credited: Vec<Vec<u8>> = ov.m.iter().filter(|(k, v)| k.len() == 67 && k[..3] == [0x09, 0x01, 0x02] && v.is_some()).map(|(k, _)| k[3..35].to_vec()).collect();
    // new numbers are handed out in the order the walk credits the accounts (block 43556), then by key for any other credit
    credited.sort_by_key(|a| walk_order.iter().position(|w| w == a).unwrap_or(usize::MAX));
    let mut seen = std::collections::BTreeSet::new();
    for acct in credited {
        if !seen.insert(acct.clone()) {
            continue;
        }
        let mut k5 = vec![0, 5, 3];
        k5.extend([0u8; 32]);
        k5.extend(&acct);
        if ov.get(&k5).is_some() {
            continue;
        }
        let mut k3 = vec![0, 3, 3];
        k3.extend([0u8; 32]);
        let Some(old3) = ov.get(&k3) else { return };
        let num = u64at(&old3, 4);
        ov.put(k3, val(0x0003, &[&(num + 1).to_be_bytes()]));
        let mut k4 = vec![0, 4, 3];
        k4.extend([0u8; 32]);
        k4.extend(num.to_be_bytes());
        ov.put(k4, val(0x0004, &[&acct, &seq.to_be_bytes()]));
        ov.put(k5, val(0x0005, &[&num.to_be_bytes(), &seq.to_be_bytes()]));
    }
}

/// V12.1: a new 0912 unit of a key that has a 0916 record sets the record's `b` to the unit's day (blocks that settle nothing).
pub fn unit_header(ov: &mut Ov) {
    let news: Vec<(Vec<u8>, Vec<u8>)> = ov.m.iter().filter(|(k, v)| k.len() == 38 && k[0] == 0x09 && k[1] == 0x12 && v.is_some() && !ov.prior.contains_key(*k)).map(|(k, v)| (k.clone(), v.clone().unwrap())).collect();
    for (k, v) in news {
        let k16 = key(0x0916, &[&v[4..36], &k[6..38]]);
        if let Some(o16) = ov.prior.get(&k16) {
            let mut n = o16;
            n[8..12].copy_from_slice(&k[2..6]);
            ov.put(k16, n);
        }
    }
}

/// STATE-TRANSITION V28.2 (block 40718, the first unit created while a walk is open; found with the header root): `awards::enroll_in` on an existing `0916` record of a key
/// that gets a new `0912` unit of day `d` sets `b := max(b, d)` and `c := d - 1` only if `c >= d` and `d >= open_day`. The record is read from the block's own overlay (the walk may
/// have settled the key in this block). `open_day` is taken as the walk's `to_day + 1` (inferred: at 40718 the unit day 20786 is the open day of a walk over day 20785; the `c` branch is
/// not observed in the archive). A key without a `0916` record gets nothing here (the registration path writes it).
pub fn unit_header_open(ov: &mut Ov) {
    let news: Vec<(Vec<u8>, Vec<u8>)> = ov.m.iter().filter(|(k, v)| k.len() == 38 && k[0] == 0x09 && k[1] == 0x12 && v.is_some() && !ov.prior.contains_key(*k)).map(|(k, v)| (k.clone(), v.clone().unwrap())).collect();
    let open_day = ov.get(&key(0x0910, &[])).map(|r| u32at(&r, 8).saturating_add(1)).unwrap_or(0);
    for (k, v) in news {
        let k16 = key(0x0916, &[&v[4..36], &k[6..38]]);
        let Some(o16) = ov.get(&k16) else { continue };
        let d = u32at(&k, 2);
        let mut n = o16.clone();
        let (b, c) = (u32at(&n, 8), u32at(&n, 12));
        n[8..12].copy_from_slice(&b.max(d).to_be_bytes());
        if c >= d && d >= open_day {
            n[12..16].copy_from_slice(&(d - 1).to_be_bytes());
        }
        if n != o16 {
            ov.put(k16, n);
        }
    }
}

/// V12.4: in the block that prunes the attest signer set of TDH day `a` (0924 deletes), every nonzero unit 0912[a||key] of a key that is not in the
/// signer set of `a` is rewritten with proposals = 0 and weight = 0.
pub fn zero_units(ov: &mut Ov, tdh: &[(Vec<u8>, Option<Vec<u8>>)]) {
    let mut days: Vec<u32> = tdh.iter().filter(|(k, v)| k.len() == 38 && k[0] == 0x09 && k[1] == 0x24 && v.is_none()).map(|(k, _)| u32at(k, 2)).collect();
    days.sort();
    days.dedup();
    for a in days {
        let mut signers: std::collections::BTreeSet<Vec<u8>> = ov.prior.scan(&key(0x0924, &[&a.to_be_bytes()])).into_iter().map(|(k, _)| k[6..].to_vec()).collect();
        for (k, v) in tdh {
            if k.len() == 38 && k[0] == 0x09 && k[1] == 0x24 && u32at(k, 2) == a && v.is_some() {
                signers.insert(k[6..].to_vec());
            }
        }
        for (k, v) in ov.scan(&key(0x0912, &[&a.to_be_bytes()])) {
            if !signers.contains(&k[6..]) && v[36..56] != [0u8; 20] && ov.prior.contains_key(&k) {
                let mut z = v[..36].to_vec();
                z.extend([0u8; 20]);
                z.extend(&v[56..]);
                ov.put(k, z);
            }
        }
    }
}

/// Prices table 0 fields `+0x10` and `+0x20` (V20.3) and the chunk item cap `Rules+0x3ac` (`systemChunkItems`).
pub const CLEAN_A: u32 = 3_700;
pub const CLEAN_B: u32 = 6_900;
pub const CLEAN_MAX_ITEMS: u32 = 1_024;

/// The loop test of `attest::clean` (0x1031d0532..0x1031d058f): the next entry is taken if none was done yet in this call (the first entry is always taken),
/// else only while `done < max_items` and the worst case `used + 4 (A + B)` still fits the budget.
pub fn clean_may_take(done: u32, used: u32, budget: u32) -> bool {
    done == 0 || (done < CLEAN_MAX_ITEMS && used + 4 * (CLEAN_A + CLEAN_B) <= budget)
}

/// One round (`tools/day_roll.py clean_chunk`): `flags[i]` = the entry's root c != 0; entries are taken tail first. Returns (entries taken, work spent, finished).
pub fn clean_chunk(flags: &[bool], budget: u32) -> (usize, u32, bool) {
    let (mut n, mut spent) = (0usize, 0u32);
    for &nz in flags.iter().rev() {
        if !clean_may_take(n as u32, spent, budget) {
            return (n, spent, false);
        }
        spent += (CLEAN_A + CLEAN_B) * if nz { 4 } else { 2 };
        n += 1;
    }
    (n, spent + 3 * (CLEAN_A + CLEAN_B), true)
}

/// `attest::clean` (STATE-TRANSITION V20.3), the last system step of a block. `spent` is what the earlier steps used of the 2,000,000 budget (settlement walk,
/// roster scan). Rounds of `0d0c` that are `b < day or a < applied` are cleaned in list order, entries from the tail (`0d0b[idx]`, `0d07[key]`, and
/// `0d05[c]`/`0d06[agree]` only for c != 0). An entry costs (A + B) x 4 (c != 0) or x 2 (c = 0); the next entry is taken only while
/// `done == 0 || (done < 1024 && used + 4 (A + B) <= budget)`; a finished round costs 3 (A + B) more and the call goes on with the next eligible round.
///
/// Returns the work spent by this call and, per round entered, `(a, b, entries done, finished)` (the shape of the `rf.clean` vectors).
pub fn tdh_clean(ov: &mut Ov, day: u32, applied: u32, spent: u32) -> (u32, Vec<(u32, u32, u32, bool)>) {
    let mut rep: Vec<(u32, u32, u32, bool)> = vec![];
    const AB: u32 = CLEAN_A + CLEAN_B;
    let budget = SYSTEM_BUDGET.saturating_sub(spent);
    let (mut used, mut done) = (0u32, 0u32);
    let mut pos = 0usize;
    loop {
        let Some(lst) = ov.get(&key(0x0d0c, &[])) else { return (used, rep) };
        let nround = u32at(&lst, 4) as usize;
        let Some(j) = (pos..nround).find(|&j| {
            let (a, b) = (u32at(&lst, 8 + 8 * j), u32at(&lst, 12 + 8 * j));
            b < day || a < applied
        }) else {
            return (used, rep);
        };
        let dk = lst[8 + 8 * j..16 + 8 * j].to_vec();
        let k0a = key(0x0d0a, &[&dk]);
        let Some(c) = ov.get(&k0a) else {
            pos = j + 1;
            continue;
        };
        let cnt = u32at(&c, 4);
        let mut idx = cnt;
        let done0 = done;
        while idx > 0 {
            if !clean_may_take(done, used, budget) {
                break;
            }
            idx -= 1;
            let Some(r0b) = ov.get(&key(0x0d0b, &[&dk, &idx.to_be_bytes()])) else {
                done += 1;
                used += 4 * AB;
                continue;
            };
            let kid = r0b[4..36].to_vec();
            let o7 = ov.get(&key(0x0d07, &[&dk, &kid]));
            ov.del(key(0x0d0b, &[&dk, &idx.to_be_bytes()]));
            ov.del(key(0x0d07, &[&dk, &kid]));
            let nz = o7.as_ref().map(|o| o[4..36] != [0u8; 32]).unwrap_or(true);
            if nz {
                if let Some(o7) = &o7 {
                    ov.del(key(0x0d05, &[&dk, &o7[4..36]]));
                    ov.del(key(0x0d06, &[&dk, &o7[36..68]]));
                }
            }
            done += 1;
            used += AB * if nz { 4 } else { 2 };
        }
        if idx > 0 {
            if idx < cnt {
                ov.put(k0a, val(0x0d0a, &[&idx.to_be_bytes()]));
            }
            rep.push((u32at(&dk, 0), u32at(&dk, 4), done - done0, false));
            return (used, rep);
        }
        rep.push((u32at(&dk, 0), u32at(&dk, 4), done - done0, true));
        ov.del(k0a);
        ov.del(key(0x0d08, &[&dk]));
        let mut nl = val(0x0d0c, &[&((nround - 1) as u32).to_be_bytes()]);
        nl.extend(&lst[8..8 + 8 * j]);
        nl.extend(&lst[16 + 8 * j..]);
        // official `typed::put` (chain-exec/src/typed/mod.rs, "an all-zero record is deleted"): a `TdhClean` whose last pair left is not written empty, it is deleted
        // (block 118,068, the first clean-up that ends the list: the header's root has no 0d0c)
        if nround == 1 {
            ov.del(key(0x0d0c, &[]));
        } else {
            ov.put(key(0x0d0c, &[]), nl);
        }
        used += 3 * AB;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// STATE-TRANSITION V13.2: n = 1,1,1,1,17,100,100 at 37882..37888 from the walk work of each block (the walk still running leaves no budget).
    #[test]
    fn scan_pace_matches_the_observed_blocks() {
        for w in [2_047_900u32, 2_016_100, 2_018_300, 2_042_300] {
            assert_eq!(scan_pace(Some(w)), 1);
        }
        assert_eq!(scan_pace(Some(1_653_900)), 17); // 37886: the walk ends with 1,653,900
        assert_eq!(scan_pace(None), 100); // 37887, 37888: no walk, the whole 2,000,000
        assert_eq!(scan_pace(Some(2_000_000)), 1); // at least the first candidate
    }

    /// 46,364 (official answer key): system work, the roster scan included, runs before the AUTH grants. A scan that starts in a block whose grant adds a candidate
    /// starts on the list as it stood before the grant, so the new candidate is not scanned and `next` ends one lower than a start on the grown list.
    #[test]
    fn a_scan_starting_in_a_block_with_a_grant_starts_on_the_list_before_the_grant() {
        struct P(Vec<u8>);
        impl View for P {
            fn get(&self, k: &[u8]) -> Option<Vec<u8>> { (k == key(0x010d, &[]).as_slice()).then(|| self.0.clone()) }
            fn scan(&self, _: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> { vec![] }
        }
        let mut b10 = vec![0x01, 0x0d, 0, 1];
        b10.extend([0u8; 17]);
        b10[17..21].copy_from_slice(&20_788u32.to_be_bytes());
        let prior = P(b10);
        let rosters = BTreeMap::new();
        let dw = BTreeMap::new();
        let cx = Ctx { rosters: &rosters, dw: &dw, parent_slot: None, tdh: None, seq: Some(1), import: None, waves: None, fee_cover: Default::default(), guess: Default::default(), leaves: None };
        // [scanDay, next, finishedDay, candidates, oldest]: 311 candidates before the grant, 312 after it
        let mut f16 = [0u32, 0, 20_787, 312, 20_782];
        let mut ov = Ov { prior: &prior, m: Default::default() };
        let n = scan_pass(&mut ov, &cx, 20_788, &mut f16, 311, None, Some(2_020_500));
        assert_eq!(n, 1);
        assert_eq!(f16, [20_788, 310, 20_787, 312, 20_782]);
        // without a grant in the block the start is the whole list
        let mut f16 = [0u32, 0, 20_787, 311, 20_782];
        let mut ov = Ov { prior: &prior, m: Default::default() };
        scan_pass(&mut ov, &cx, 20_788, &mut f16, 311, None, Some(2_020_500));
        assert_eq!(f16, [20_788, 310, 20_787, 311, 20_782]);
    }

    #[test]
    fn tdh_weights_by_address_and_day() {
        let t = TdhWeights::parse(r#"{"day":20785,"total_tdh":9,"weights":{"0x0707070707070707070707070707070707070707":5}}"#).unwrap();
        let mut a32 = [0u8; 32];
        a32[12..].copy_from_slice(&[7u8; 20]);
        let k = key(0x0c12, &[&a32]);
        assert_eq!(t.weight_of(20785, &k), Some(5u64.to_be_bytes()));
        assert_eq!(t.weight_of(20784, &k), None);
        assert_eq!(t.weight_of(20785, &key(0x0c12, &[&[1u8; 32]])), Some([0; 8])); // absent = 0
    }

    fn k12(b: u8) -> Vec<u8> {
        let mut a32 = [0u8; 32];
        a32[12..].copy_from_slice(&[b; 20]);
        key(0x0c12, &[&a32])
    }

    /// The table is chosen by the applied day; the all-wallets table of a day prices an account the narrow table does not know (a late joiner).
    #[test]
    fn tables_select_by_applied_day_and_all_covers_late_joiners() {
        let a = format!("0x{}", hex::encode([7u8; 20]));
        let b = format!("0x{}", hex::encode([8u8; 20]));
        let mut t = TdhTables::default();
        t.insert(TdhWeights::parse(&format!(r#"{{"day":20785,"total_tdh":9,"weights":{{"{a}":5}}}}"#)).unwrap(), false).unwrap();
        t.insert(TdhWeights::parse(&format!(r#"{{"day":20786,"total_tdh":14,"weights":{{"{a}":6}}}}"#)).unwrap(), false).unwrap();
        assert_eq!(t.weight_of(20785, &k12(7)), Some(5u64.to_be_bytes()));
        assert_eq!(t.weight_of(20786, &k12(7)), Some(6u64.to_be_bytes()));
        assert_eq!(t.weight_of(20786, &k12(8)), Some([0; 8])); // narrow table: absent = 0
        assert_eq!(t.weight_of(20787, &k12(7)), None); // no table: no answer, the caller must not guess
        // the all-wallets table replaces the narrow one and now knows account 8; inserted in either order
        let all = TdhWeights::parse(&format!(r#"{{"day":20786,"total_tdh":14,"weights":{{"{a}":6,"{b}":8}}}}"#)).unwrap();
        t.insert(all.clone(), true).unwrap();
        assert_eq!(t.weight_of(20786, &k12(8)), Some(8u64.to_be_bytes()));
        assert_eq!(t.weight_of(20785, &k12(8)), Some([0; 8]));
        let mut u = TdhTables::default();
        u.insert(all, true).unwrap();
        u.insert(TdhWeights::parse(&format!(r#"{{"day":20786,"total_tdh":14,"weights":{{"{a}":6}}}}"#)).unwrap(), false).unwrap();
        assert_eq!(u.weight_of(20786, &k12(8)), Some(8u64.to_be_bytes()));
        assert_eq!(u.days(), vec![20786]);
    }

    #[test]
    fn narrow_and_all_tables_must_agree() {
        let a = format!("0x{}", hex::encode([7u8; 20]));
        let mut t = TdhTables::default();
        t.insert(TdhWeights::parse(&format!(r#"{{"day":20786,"total_tdh":14,"weights":{{"{a}":6}}}}"#)).unwrap(), false).unwrap();
        let bad = TdhWeights::parse(&format!(r#"{{"day":20786,"total_tdh":14,"weights":{{"{a}":7}}}}"#)).unwrap();
        assert!(t.insert(bad, true).is_err());
    }

    /// The committed day-20786 tables (spec PR #92, derived, not checked against the chain): the all table extends the 307-account one.
    #[test]
    fn committed_20786_tables_load_and_agree() {
        let t = TdhTables::load(&[std::path::PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/consensus"))]).unwrap();
        assert_eq!(t.days(), vec![20785, 20786]);
        assert_eq!(t.days.get(&20786).unwrap().total_tdh, 2_202_638_211);
        assert!(t.all.contains(&20786) && !t.all.contains(&20785));
        assert!(t.days.get(&20786).unwrap().by_addr.len() > 10_000); // 11,198 wallets, not the 307 accounts
        // 0x001d..: 644,601 on day 20785, 645,871 on day 20786
        let mut a32 = [0u8; 32];
        a32[12..].copy_from_slice(&hex::decode("001d61493f8f404a0830873a7b95bf9cead58ae2").unwrap());
        let k = key(0x0c12, &[&a32]);
        assert_eq!(t.weight_of(20785, &k), Some(644_601u64.to_be_bytes()));
        assert_eq!(t.weight_of(20786, &k), Some(645_871u64.to_be_bytes()));
    }
}

// ------------------------------------------------------------------ settlement walk start (STATE-TRANSITION V22, `tools/walk_start.py`)
/// `voteInclusionEpochs` (Rules+0x3d4) and `issuanceStartDay` (Rules+0x3b0).
pub const VOTE_LAG_EPOCHS: u64 = 2;
pub const MAX_SETTLE_CREDITS: u64 = 16384;

/// `Schedule::slot_at_ms` of a day boundary, minus 1 (saturating): the last slot of day `d`.
pub fn last_slot_of_day(d: u64) -> u64 {
    ((d + 1) * 86_400_000).saturating_sub(crate::state::GENESIS_MS).div_euclid(crate::state::SLOT_MS).saturating_sub(1)
}
/// Day `d` is closed once the epoch of `now_slot` is at least `voteInclusionEpochs` past the epoch of its last slot.
pub fn day_closed(d: u64, now_slot: u64) -> bool {
    now_slot / 8 >= last_slot_of_day(d) / 8 + VOTE_LAG_EPOCHS
}
/// `SettleCursor::next_day`.
pub fn walk_next_day(from_day: u32) -> u64 {
    (from_day as u64 + 1).max(crate::settle::ISSUANCE_START_DAY)
}
/// `settle::ready_under`: (walk starts, the day D it settles). `applied` = the applied TDH day Z (rule 5 agree mode: D < Z).
pub fn walk_ready(to_day: u32, from_day: u32, under_way: bool, now_slot: u64, applied: u32, agree: bool) -> (bool, u64) {
    let d = walk_next_day(from_day);
    if to_day != 0 || under_way || !day_closed(d, now_slot) || (agree && d >= applied as u64) {
        return (false, d);
    }
    (true, d)
}
/// `range_end_under`: the last day of the batch (single day unless later days are closed too; capped at Z - 1 in agree mode).
pub fn walk_range_end(d: u64, now_slot: u64, applied: u32, agree: bool) -> u64 {
    let mut last = d;
    while day_closed(last + 1, now_slot) && !(agree && last + 1 > (applied as u64).saturating_sub(1)) {
        last += 1;
    }
    last
}
/// `SettleCursor::begin(D, last, cd)` on the 8 u32 fields of 0910 (value offsets 4..36): `n_a := n_b := n` with `n = n_b` if `last + 1 < cd` else `n_c`; `to_day := D`,
/// `idx := flag := 0`; `from_day`, `total` and `n_c` are not touched and 0c17 is not read. Errors: `0x1c` a walk is open, `0x16` a bad range or day.
/// Returns the settle credits of the walk.
pub fn walk_begin(rec: &mut [u8], d: u64, last: u64, cd: u64) -> Result<u64, u8> {
    let f = |r: &[u8], j: usize| u32::from_be_bytes(r[4 + 4 * j..8 + 4 * j].try_into().unwrap());
    if f(rec, 1) != 0 {
        return Err(0x1c);
    }
    if last < d || d != walk_next_day(f(rec, 0)) {
        return Err(0x16);
    }
    let n = if last + 1 < cd { f(rec, 4) } else { f(rec, 5) };
    for (j, v) in [(1usize, d as u32), (3, n), (4, n), (6, 0), (7, 0)] {
        rec[4 + 4 * j..8 + 4 * j].copy_from_slice(&v.to_be_bytes());
    }
    Ok((MAX_SETTLE_CREDITS * (last - d + 1)).min(u32::MAX as u64))
}

/// `membership_day::at_day_start` [BIN 0x103226690, STATE-FAMILIES-A 0118; official `chain-exec/src/membership_day.rs`, commit bd0c606]: at the first block of a UTC day, under native membership
/// (rule 6 on), the daily snapshot of `0117` is written to `0118[day]` = {height, head, changes, wallets} when the IDENTITIES import (kind 1, `import::completed`, which reads `0115` only)
/// has completed, or `0118[day - 1]` exists; records of days older than the retention window are removed [INF: 7 days]. The real block 49159 (day 20789) wrote
/// `0118 00005135` = height 0xc006 = 49158 (= the PARENT's height) + the 0117 words (changes = wallets = 22,684).
///
/// Day 20788 (block 46,328, the rule-7 first block) writes one too: slot processing runs this step BEFORE `import::activate_at` (consensus/slot.rs: "after the day's membership record
/// (none is written on the import's own day)"), so the waves cursor does not exist yet, and the identities import (done at 43,647) has completed. The real commit of 46,328 has 401 ops;
/// this model's 399 plus `0118` and `1104` are those 401 (docs/EXECUTOR.md 15u). Day 20787 (the identities import's own day: 0115 absent or running, no 0118 of 20786) writes none.
pub fn membership_day(ov: &mut Ov, height: u64, slot: u64, parent_slot: Option<u64>) {
    let Some(ps) = parent_slot else { return };
    let (d, pd) = (crate::consensus::model::day_of_slot(slot) as u32, crate::consensus::model::day_of_slot(ps) as u32);
    if slot < crate::fork_table::SLOT_R6 || d <= pd {
        return;
    }
    // from the rule-7 first slot the identities import has completed on the real chain (doneHeight 43,647), also for a state that does not carry `0115`
    let done = slot >= crate::fork_table::SLOT_R7 || crate::predict_waves::identities_completed(&|k| ov.get(k)) == Some(true);
    if !done && ov.get(&key(0x0118, &[&d.wrapping_sub(1).to_be_bytes()])).is_none() {
        return;
    }
    let l = ov.get(&key(0x0117, &[])).and_then(|v| crate::exec::rec::Log::dec(&v)).unwrap_or_default();
    ov.put(key(0x0118, &[&d.to_be_bytes()]), val(0x0118, &[&(height.saturating_sub(1)).to_be_bytes(), &l.head, &l.changes.to_be_bytes(), &l.wallets.to_be_bytes()]));
    for (k, _) in ov.scan(&[0x01, 0x18]) {
        if k.len() == 6 && u32::from_be_bytes(k[2..6].try_into().unwrap()) + 7 <= d {
            ov.del(k);
        }
    }
}


// ---- the pTDH grant scan record `0x081b` PtdhScan (rule 10 on; docs/EXECUTOR.md 15l) --------------------------------------------------------------------------------------------
// Official source (`chain-exec/src/ptdh/scan.rs`, `consensus/slot.rs`, `ptdh/settle.rs`, commit bd0c606): the rule set that first has the pTDH row (rule 10) writes the singleton `PtdhScan` in SLOT processing at its
// activation slot (`activate_row`: `finishedDay = lapseDay = settleCursor = Meta.tdhCycleCurrent`, `lentNext = groupTail = 2^32 - 1`, the rest 0); then every block's grant scan (`scan::run`, free steps only
// while no grant exists) and grant settle (`settle::run`) move its cursors. Layout (`typed/ptdh.rs`, 49 bytes after the 4-byte header): grantors u32, scanDay u32, phase u8, next u32, finishedDay u32,
// lapseDay u32, lapseNext u32, settleCursor u32, settleNext u32, startMs u64, lentNext u32, groupTail u32.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PtdhScan {
    pub grantors: u32,
    pub scan_day: u32,
    pub phase: u8,
    pub next: u32,
    pub finished_day: u32,
    pub lapse_day: u32,
    pub lapse_next: u32,
    pub settle_cursor: u32,
    pub settle_next: u32,
    pub start_ms: u64,
    pub lent_next: u32,
    pub group_tail: u32,
}

impl PtdhScan {
    /// `scan::activate_row`.
    pub fn activation(day: u32) -> PtdhScan {
        PtdhScan { grantors: 0, scan_day: 0, phase: 0, next: 0, finished_day: day, lapse_day: day, lapse_next: 0, settle_cursor: day, settle_next: 0, start_ms: 0, lent_next: u32::MAX, group_tail: u32::MAX }
    }
    pub fn dec(v: &[u8]) -> Option<PtdhScan> {
        if v.len() != 53 || v[..4] != [0x08, 0x1b, 0, 1] {
            return None;
        }
        Some(PtdhScan { grantors: u32at(v, 4), scan_day: u32at(v, 8), phase: v[12], next: u32at(v, 13), finished_day: u32at(v, 17), lapse_day: u32at(v, 21), lapse_next: u32at(v, 25), settle_cursor: u32at(v, 29), settle_next: u32at(v, 33), start_ms: u64at(v, 37), lent_next: u32at(v, 45), group_tail: u32at(v, 49) })
    }
    pub fn enc(&self) -> Vec<u8> {
        val(0x081b, &[&self.grantors.to_be_bytes(), &self.scan_day.to_be_bytes(), &[self.phase], &self.next.to_be_bytes(), &self.finished_day.to_be_bytes(), &self.lapse_day.to_be_bytes(), &self.lapse_next.to_be_bytes(), &self.settle_cursor.to_be_bytes(), &self.settle_next.to_be_bytes(), &self.start_ms.to_be_bytes(), &self.lent_next.to_be_bytes(), &self.group_tail.to_be_bytes()])
    }
}

fn ptdh_gap(what: &str) -> Result<(), crate::tx_exec::Unsupported> {
    Err(crate::tx_exec::Unsupported(format!("pTDH grant scan / settle (rule 10): {what}; only the empty-book steps are modelled (no grant exists: no 0818 / 0819 / 081a / 081c / 081d row)")))
}

/// Any pTDH book row: a grant list, a grantor, a reduce or a lent-cut queue entry (families 0x0818, 0x0819, 0x081a, 0x081c, 0x081d). The free steps below are exact only while none exists.
fn ptdh_book_rows(ov: &Ov) -> bool {
    [0x0818u16, 0x0819, 0x081a, 0x081c, 0x081d].iter().any(|f| !ov.scan(&f.to_be_bytes()).is_empty())
}

/// `scan::activate_row` in the block that holds the activation slot (the record is absent): `applied` is `Meta.tdhCycleCurrent` before the block. Env `EXEC_PTDH_SCAN=0` leaves the record out (0.3.21).
pub fn ptdh_activate(ov: &mut Ov, slot: u64, applied: u32) {
    if std::env::var("EXEC_PTDH_SCAN").as_deref() == Ok("0") || crate::fork_table::rule_at_slot(slot) < 10 {
        return;
    }
    let k = key(0x081b, &[]);
    if ov.get(&k).is_none() {
        ov.put(k, PtdhScan::activation(applied).enc());
    }
}

/// `ptdh::scan::run` with an empty book (the system step after the rating scan): while `Meta.tdhCycleCurrent` (`applied`) is above `finishedDay` and the binding scan has finished it, a scan starts (`scanDay` N,
/// phase 1, `startMs` the block time), its lapse walk finds every day's list empty (`lapseDay` -> N), phase 2 has no grantor (`grantors` 0), no P69 queue exists at rules 10 and 11 [INF: `signer::defined`, rule 14+],
/// so phase 3 ends at once: `finishedDay` N, phase 0. Every step is free (no unit runs), so it costs no budget. Needs `PtdhScan` present (`ptdh_activate`).
pub fn ptdh_grant_scan(ov: &mut Ov, applied: u32, now_ms: u64) -> Result<(), crate::tx_exec::Unsupported> {
    let k = key(0x081b, &[]);
    let Some(mut sc) = ov.get(&k).and_then(|v| PtdhScan::dec(&v)) else { return Ok(()) };
    let old = sc.clone();
    let bound = ov.get(&key(0x010d, &[])).filter(|b| b.len() >= 21).map(|b| u32at(&b, 17)).unwrap_or(0);
    if sc.phase == 0 && applied > sc.finished_day && bound >= applied {
        if ptdh_book_rows(ov) || sc.grantors != 0 {
            return ptdh_gap("a grant scan would start with grants on the book");
        }
        sc.scan_day = applied;
        sc.start_ms = now_ms;
        sc.lapse_day = sc.lapse_day.max(applied);
        sc.finished_day = applied;
        sc.next = 0;
        sc.phase = 0;
    } else if sc.phase != 0 {
        return ptdh_gap("a grant scan is under way");
    }
    if sc != old {
        ov.put(k, sc.enc());
    }
    Ok(())
}

/// `ptdh::settle::run` with an empty book (after the roster scan, the clean-up and the queue): while `settleCursor` is at or below `VoteScan.finishedDay` its day's SETTLE list has no entry, so the cursor moves up one
/// day at a time (free steps); a nonzero `settleNext` is a unit, not modelled.
pub fn ptdh_settle(ov: &mut Ov) -> Result<(), crate::tx_exec::Unsupported> {
    ptdh_settle_with(ov, u64::MAX)
}

/// `ptdh::settle::run` with `left` RU of the system budget: the empty-book free steps as above; with grants on the book (a SETTLE list, a unit under way) the official settle (`ptdh_sys::settle_step`: activation,
/// release and skip units, their prices, the first unit always running), matched with the official code on made-up state only (docs/EXECUTOR.md 16e).
pub fn ptdh_settle_with(ov: &mut Ov, left: u64) -> Result<(), crate::tx_exec::Unsupported> {
    let k = key(0x081b, &[]);
    let Some(sc) = ov.get(&k).and_then(|v| PtdhScan::dec(&v)) else { return Ok(()) };
    let fin = ov.get(&key(0x0612, &[])).filter(|v| v.len() >= 21).map(|v| u32at(&v, 17)).unwrap_or(0);
    if sc.settle_next == 0 && (sc.settle_cursor > fin || !ptdh_book_rows(ov)) {
        // the empty book: every day's SETTLE list has no entry, so the cursor moves up one day at a time (free steps)
        if sc.settle_cursor <= fin {
            let mut sc = sc;
            sc.settle_cursor = fin + 1;
            ov.put(k, sc.enc());
        }
        return Ok(());
    }
    crate::ptdh_sys::settle_step(ov, left, usize::MAX).map(|_| ()).map_err(|g| crate::tx_exec::Unsupported(format!("pTDH grant settle: {}: {}", g.name, g.need)))
}

const DAY_MS: u64 = 86_400_000;

/// `queue::run` [BIN, STATE-FAMILIES-DECODED 1.3] for the day gate only: a bucket is drained after its whole UTC day has ended. A head bucket with no item left (`headSeq >= count`) is
/// zeroed (its `1104` row removed) and the head moves to the first bucket whose day is still open (or the next non-empty one). Executing an item (`items::run_item_at`) is not modelled: it stops with
/// `Unsupported`. Real block 49159 (day 20789): `1104 01 <20788>` removed and `1101 01` = (20789, 0, 18).
pub fn queue_drain(ov: &mut Ov, now_ms: u64) -> Result<(), crate::tx_exec::Unsupported> {
    let hk = key(0x1101, &[&[1]]);
    let count = |ov: &Ov, b: u64| ov.get(&key(0x1104, &[&[1], &b.to_be_bytes()])).filter(|v| v.len() >= 12).map(|v| u64at(&v, 4)).unwrap_or(0);
    let zero = |ov: &mut Ov, b: u64| {
        let k = key(0x1104, &[&[1], &b.to_be_bytes()]);
        if ov.get(&k).is_some() {
            ov.del(k);
        }
    };
    loop {
        let (hb, hs, pend) = match ov.get(&hk).filter(|v| v.len() >= 28) {
            Some(v) => (u64at(&v, 4), u64at(&v, 12), u64at(&v, 20)),
            None => (0, 0, 0),
        };
        if pend == 0 || (hb + 1) * DAY_MS > now_ms {
            return Ok(());
        }
        if hs < count(ov, hb) {
            return Err(crate::tx_exec::Unsupported(format!("queue::run: item {hs} of bucket {hb} (day {hb}) is due and executing a queue item is not modelled (items::run_item_at)")));
        }
        zero(ov, hb);
        let mut c = hb + 2;
        let mut resumed = false;
        while c * DAY_MS <= now_ms {
            if count(ov, c - 1) == 0 {
                zero(ov, c - 1);
                c += 1;
            } else {
                resumed = true;
                break;
            }
        }
        ov.put(hk.clone(), val(0x1101, &[&(c - 1).to_be_bytes(), &0u64.to_be_bytes(), &pend.to_be_bytes()]));
        if !resumed {
            return Ok(());
        }
    }
}

/// `EXEC_WAVES_DUMP=1` (docs/EXECUTOR.md 15v): the expiry queue (queue 1) at a block, numbers only (no object ref, no data bytes): the head, the buckets with their counts, the
/// items by (kind, due day) and whether the head bucket has ended at the block's time. Official `queue::next_due`: an item runs only when `(headBucket + 1) * 86,400,000 <= time`,
/// i.e. after its whole bucket day is over, however early in the day its `dueTime` is; so while the head bucket is the running day (20788 until slot 53,280, block 49,159) nothing is due.
pub fn queue_dump(ov: &Ov, now_ms: u64) -> String {
    let head = ov.get(&key(0x1101, &[&[1]])).filter(|v| v.len() >= 28).map(|v| (u64at(&v, 4), u64at(&v, 12), u64at(&v, 20)));
    let buckets: Vec<String> = ov.scan(&[0x11, 0x04, 1]).iter().filter(|(k, v)| k.len() == 11 && v.len() >= 12).map(|(k, v)| format!("{}:{}", u64at(k, 3), u64at(v, 4))).collect();
    let mut by: std::collections::BTreeMap<(u16, u64), usize> = Default::default();
    for (k, v) in ov.scan(&[0x11, 0x02, 1]) {
        if k.len() == 19 && v.len() >= 14 {
            let (kind, due) = (u16::from_be_bytes([v[4], v[5]]), u64at(&v, 6));
            *by.entry((kind, due / DAY_MS)).or_default() += 1;
        }
    }
    let items: Vec<String> = by.iter().map(|((kind, day), n)| format!("kind {kind:#06x} due-day {day} x{n}")).collect();
    let state = match head {
        Some((b, s, p)) if p > 0 => {
            let ends = (b + 1) * DAY_MS;
            if ends > now_ms { format!("head bucket {b} seq {s} pending {p}: NOT due, the bucket ends in {} s (item runs only after its day)", (ends - now_ms) / 1000) } else { format!("head bucket {b} seq {s} pending {p}: bucket ENDED {} s ago, due", (now_ms - ends) / 1000) }
        }
        _ => "queue empty".to_string(),
    };
    format!("queue 1: {state}; buckets [{}]; items [{}]", buckets.join(" "), items.join("; "))
}

#[cfg(test)]
mod day_roll_queue_tests {
    use super::*;
    use crate::state_predict::View;
    use std::collections::BTreeMap;
    struct M(BTreeMap<Vec<u8>, Vec<u8>>);
    impl View for M {
        fn get(&self, k: &[u8]) -> Option<Vec<u8>> {
            self.0.get(k).cloned()
        }
        fn scan(&self, pre: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
            self.0.iter().filter(|(k, _)| k.starts_with(pre)).map(|(k, v)| (k.clone(), v.clone())).collect()
        }
    }
    /// 46,328 (rule 7, day 20788): the membership record is written (the identities import completed, the waves cursor is written after it by slot processing); day 20787
    /// (the identities import's own day, no `0115` yet) writes none; a day after a record exists continues even while a later import runs. Synthetic head and counts.
    #[test]
    fn membership_record_of_the_rule7_first_block_and_the_import_day() {
        let head = [0x5au8; 32];
        let mut m = BTreeMap::new();
        m.insert(key(0x0117, &[]), val(0x0117, &[&head, &7u64.to_be_bytes(), &5u32.to_be_bytes()]));
        let m = M(m);
        let slot = crate::fork_table::SLOT_R7;
        let mut ov = Ov { prior: &m, m: Default::default() };
        membership_day(&mut ov, crate::fork_table::HEIGHT_R7, slot, Some(slot - 1));
        let v = ov.get(&key(0x0118, &[&20_788u32.to_be_bytes()])).expect("0118 of day 20788");
        assert_eq!(u64at(&v, 4), 46_327, "the parent's height");
        assert_eq!(&v[12..44], &head);
        assert_eq!(ov.m.len(), 1);
        // day 20787, the identities import's own day: no 0115 yet and no 0118 of 20786
        let slot6 = crate::fork_table::SLOT_R6;
        let mut ov = Ov { prior: &m, m: Default::default() };
        membership_day(&mut ov, crate::fork_table::HEIGHT_R6, slot6, Some(slot6 - 1));
        assert!(ov.m.is_empty());
        // the same day with the import running (next < count) and no earlier record: none; with the earlier record: written
        let mut run = m.0.clone();
        run.insert(key(0x0115, &[]), crate::predict_import::cursor_value(10, 4, 0, 0));
        let r = M(run.clone());
        let mut ov = Ov { prior: &r, m: Default::default() };
        membership_day(&mut ov, crate::fork_table::HEIGHT_R6, slot6, Some(slot6 - 1));
        assert!(ov.m.is_empty());
        run.insert(key(0x0118, &[&20_786u32.to_be_bytes()]), val(0x0118, &[&1u64.to_be_bytes(), &head, &7u64.to_be_bytes(), &5u32.to_be_bytes()]));
        let r = M(run);
        let mut ov = Ov { prior: &r, m: Default::default() };
        membership_day(&mut ov, crate::fork_table::HEIGHT_R6, slot6, Some(slot6 - 1));
        assert!(ov.get(&key(0x0118, &[&20_787u32.to_be_bytes()])).is_some());
    }

    /// 46,363 (day 20788, 00:18:30 UTC): queue 1 holds imported items whose bucket is the RUNNING day 20788 (head (20788, 0, 7)); official `queue::next_due` runs an item only after its whole
    /// bucket day is over, so nothing is due at 46,363 and the dump says so; after the day ends (slot 53,280, block 49,159) the head bucket is due. Synthetic numbers.
    #[test]
    fn queue_dump_says_whether_the_head_bucket_has_ended() {
        let mut m = BTreeMap::new();
        m.insert(key(0x1101, &[&[1]]), val(0x1101, &[&20_788u64.to_be_bytes(), &0u64.to_be_bytes(), &7u64.to_be_bytes()]));
        m.insert(key(0x1104, &[&[1], &20_788u64.to_be_bytes()]), val(0x1104, &[&7u64.to_be_bytes()]));
        for i in 0..7u64 {
            m.insert(key(0x1102, &[&[1], &20_788u64.to_be_bytes(), &i.to_be_bytes()]), val(0x1102, &[&0x0f40u16.to_be_bytes(), &(20_788u64 * DAY_MS + 3_600_000).to_be_bytes(), &[0u8; 32]]));
        }
        let m = M(m);
        let ov = Ov { prior: &m, m: Default::default() };
        let early = queue_dump(&ov, 1_796_084_310_000);
        assert!(early.contains("pending 7: NOT due"), "{early}");
        assert!(early.contains("20788:7") && early.contains("kind 0x0f40 due-day 20788 x7"), "{early}");
        let late = queue_dump(&ov, 20_789 * DAY_MS + 5_000);
        assert!(late.contains("ENDED 5 s ago, due"), "{late}");
        assert!(queue_dump(&Ov { prior: &M(BTreeMap::new()), m: Default::default() }, 1).contains("queue empty"));
    }

    /// The three ops the Mac found missing at the day-20789 roll block 49159 (real values).
    #[test]
    fn day_roll_of_49159_writes_0118_1101_and_removes_the_old_bucket() {
        let head: Vec<u8> = hex::decode("f01cde65a195d2cb58ad8a1685fc59139f9889b034e3112f418023252f0e62fd").unwrap();
        let mut m = BTreeMap::new();
        m.insert(key(0x0117, &[]), val(0x0117, &[&head, &22_684u64.to_be_bytes(), &22_684u32.to_be_bytes()]));
        m.insert(key(0x1101, &[&[1]]), val(0x1101, &[&20_788u64.to_be_bytes(), &0u64.to_be_bytes(), &18u64.to_be_bytes()]));
        m.insert(key(0x1104, &[&[1], &20_788u64.to_be_bytes()]), val(0x1104, &[&0u64.to_be_bytes()]));
        let m = M(m);
        let mut ov = Ov { prior: &m, m: Default::default() };
        let slot = 53_280;
        membership_day(&mut ov, 49_159, slot, Some(slot - 1));
        queue_drain(&mut ov, crate::state::GENESIS_MS + slot * crate::state::SLOT_MS).unwrap();
        assert_eq!(hex::encode(ov.get(&key(0x0118, &[&20_789u32.to_be_bytes()])).unwrap()), "01180001000000000000c006f01cde65a195d2cb58ad8a1685fc59139f9889b034e3112f418023252f0e62fd000000000000589c0000589c");
        assert_eq!(hex::encode(ov.get(&key(0x1101, &[&[1]])).unwrap()), "11010001000000000000513500000000000000000000000000000012");
        assert!(ov.get(&key(0x1104, &[&[1], &20_788u64.to_be_bytes()])).is_none());
        // one slot earlier (the last block of day 20788): neither the snapshot nor the drain
        let mut ov = Ov { prior: &m, m: Default::default() };
        membership_day(&mut ov, 49_158, slot - 1, Some(slot - 2));
        queue_drain(&mut ov, crate::state::GENESIS_MS + (slot - 1) * crate::state::SLOT_MS).unwrap();
        assert!(ov.m.is_empty());
    }
}

#[cfg(test)]
mod ptdh_scan_tests {
    use super::*;
    use crate::state_predict::View;
    use std::collections::BTreeMap;
    struct M(BTreeMap<Vec<u8>, Vec<u8>>);
    impl View for M {
        fn get(&self, k: &[u8]) -> Option<Vec<u8>> {
            self.0.get(k).cloned()
        }
        fn scan(&self, pre: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
            self.0.iter().filter(|(k, _)| k.starts_with(pre)).map(|(k, v)| (k.clone(), v.clone())).collect()
        }
    }
    fn vote_scan(fin: u32) -> Vec<u8> {
        val(0x0612, &[&0u32.to_be_bytes(), &0u32.to_be_bytes(), &[0u8], &0u32.to_be_bytes(), &fin.to_be_bytes()])
    }
    fn bind(fin: u32) -> Vec<u8> {
        let mut v = val(0x010d, &[&[0u8; 13]]);
        v.extend(fin.to_be_bytes());
        v
    }

    /// Block 118,068 (first block of day 20813, official answer key from `valid` 116,226): the clean-up that ends the last pair of `TdhClean` deletes the record (the official
    /// `typed::put` deletes an all-zero record), where an empty list was written back as `0d0c 0001 00000000`. With a second pair left the record stays.
    #[test]
    fn the_clean_up_that_ends_the_last_pair_deletes_the_list() {
        let day = 20_813u32;
        let pair = |a: u32, b: u32| [a.to_be_bytes(), b.to_be_bytes()].concat();
        let list = |ps: &[Vec<u8>]| {
            let mut v = val(0x0d0c, &[&(ps.len() as u32).to_be_bytes()]);
            ps.iter().for_each(|p| v.extend(p));
            v
        };
        for (pairs, left) in [(vec![pair(20_811, 20_812)], 0usize), (vec![pair(20_811, 20_812), pair(20_813, 20_814)], 1)] {
            let mut m = BTreeMap::new();
            m.insert(key(0x0d0c, &[]), list(&pairs));
            m.insert(key(0x0d0a, &[&pairs[0]]), val(0x0d0a, &[&0u32.to_be_bytes()]));
            let m = M(m);
            let mut ov = Ov { prior: &m, m: Default::default() };
            let (_, rep) = tdh_clean(&mut ov, day, 20_813, 0);
            assert_eq!(rep, vec![(20_811, 20_812, 0, true)]);
            if left == 0 {
                assert_eq!(ov.m.get(&key(0x0d0c, &[])), Some(&None), "the empty list is deleted, not written");
            } else {
                assert_eq!(ov.get(&key(0x0d0c, &[])).unwrap(), list(&pairs[1..]));
            }
        }
    }

    /// Block 54,903 (slot 59,040, the first rule-10 slot): the record is written by activation (the three cursors at the applied day 20790) and the settle then moves `settleCursor` to 20791 (VoteScan finished 20790).
    #[test]
    fn rule_10_activation_writes_ptdh_scan_and_the_settle_moves_its_cursor() {
        let mut m = BTreeMap::new();
        m.insert(key(0x0612, &[]), vote_scan(20_790));
        let m = M(m);
        let mut ov = Ov { prior: &m, m: Default::default() };
        // the last rule-9 slot writes nothing
        ptdh_activate(&mut ov, 59_039, 20_790);
        assert!(ov.m.is_empty());
        ptdh_activate(&mut ov, 59_040, 20_790);
        assert_eq!(hex::encode(ov.get(&key(0x081b, &[])).unwrap()), concat!("081b0001", "00000000", "00000000", "00", "00000000", "00005136", "00005136", "00000000", "00005136", "00000000", "0000000000000000", "ffffffff", "ffffffff"));
        ptdh_settle(&mut ov).unwrap();
        let sc = PtdhScan::dec(&ov.get(&key(0x081b, &[])).unwrap()).unwrap();
        assert_eq!((sc.finished_day, sc.lapse_day, sc.settle_cursor, sc.phase, sc.lent_next, sc.group_tail), (20_790, 20_790, 20_791, 0, u32::MAX, u32::MAX));
        // a second block changes nothing; a present record is never re-activated
        let before = ov.m.clone();
        ptdh_activate(&mut ov, 59_041, 20_791);
        ptdh_settle(&mut ov).unwrap();
        assert_eq!(ov.m, before);
    }

    /// The day after the apply (Meta 20791, binding scan finished it): the empty grant scan starts and ends in the block.
    #[test]
    fn the_empty_grant_scan_runs_once_the_day_is_applied_and_bound() {
        let mut m = BTreeMap::new();
        m.insert(key(0x081b, &[]), PtdhScan::activation(20_790).enc());
        m.insert(key(0x010d, &[]), bind(20_790));
        let m = M(m);
        let mut ov = Ov { prior: &m, m: Default::default() };
        ptdh_grant_scan(&mut ov, 20_791, 1_796_345_000_000).unwrap(); // not bound yet
        assert!(ov.m.is_empty());
        ov.put(key(0x010d, &[]), bind(20_791));
        ptdh_grant_scan(&mut ov, 20_791, 1_796_345_000_000).unwrap();
        let sc = PtdhScan::dec(&ov.get(&key(0x081b, &[])).unwrap()).unwrap();
        assert_eq!((sc.scan_day, sc.finished_day, sc.lapse_day, sc.phase, sc.start_ms), (20_791, 20_791, 20_791, 0, 1_796_345_000_000));
        // a grant on the book is a named gap
        ov.put(key(0x0819, &[&[1], &20_792u32.to_be_bytes()]), val(0x0819, &[&1u32.to_be_bytes()]));
        assert!(ptdh_grant_scan(&mut ov, 20_792, 1).is_ok()); // nothing starts at 20,792 before it is applied and bound
        ov.put(key(0x010d, &[]), bind(20_792));
        assert!(ptdh_grant_scan(&mut ov, 20_792, 1).is_err());
    }

    #[test]
    fn the_scan_record_round_trips() {
        let sc = PtdhScan { grantors: 1, scan_day: 2, phase: 3, next: 4, finished_day: 5, lapse_day: 6, lapse_next: 7, settle_cursor: 8, settle_next: 9, start_ms: 10, lent_next: u32::MAX, group_tail: 11 };
        assert_eq!(PtdhScan::dec(&sc.enc()), Some(sc));
    }
}

#[cfg(test)]
mod residual_tests {
    use super::*;
    fn leaf_hex(w: u8, cid: u8, idf: u64, wf: u64, n: u8) -> String {
        let mut b = vec![w; 20];
        b.extend([cid; 32]);
        b.extend(idf.to_be_bytes());
        b.extend(wf.to_be_bytes());
        b.push(n);
        hex::encode(b)
    }
    #[test]
    fn own_leaves_define_the_account_table_and_the_total() {
        let dir = std::env::temp_dir().join(format!("own-leaves-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        // two wallets of one identity (identity_final 100) and one of another (7); the derived table says otherwise
        let leaves = [leaf_hex(1, 9, 100, 60, 2), leaf_hex(2, 9, 100, 40, 2), leaf_hex(3, 8, 7, 7, 1)];
        std::fs::write(dir.join("tdh-wallet-leaves-own-20790.json"), serde_json::json!({"format": 1, "day": 20790, "leaves": leaves}).to_string()).unwrap();
        let mut t = tables(20790, RESIDUAL_ACCOUNT, 97_338);
        let notes = t.apply_own_leaves(&[dir.clone()]).unwrap();
        // the file's day plus the bundled own lists of 20787 and 20788 (a day without a file in the folders)
        assert_eq!(notes.len(), 3, "{notes:?}");
        assert!(notes.iter().filter(|n| n.contains("(bundled)")).count() == 2 && notes.iter().any(|n| n.contains("day-20790") && !n.contains("bundled")));
        let d = t.day_table(20790).unwrap();
        assert_eq!((d.total_tdh, d.by_addr[&[1u8; 20]], d.by_addr[&[2u8; 20]], d.by_addr[&[3u8; 20]]), (107, 100, 100, 7));
        assert!(!d.by_addr.contains_key(&RESIDUAL_ACCOUNT), "an account without a leaf weighs 0");
        assert!(t.apply_residual_20790().is_none(), "the residual does not apply on top of an own list");
        // the same file feeds the rating scan's leaves, as verified
        let w = crate::day_roll::WalletLeaves::load(&[dir.clone()]).unwrap();
        assert!(w.has_day(20790) && !w.is_unverified(20790));
        std::fs::remove_dir_all(&dir).ok();
    }

    fn tables(day: u32, acct: [u8; 20], w: u64) -> TdhTables {
        let mut t = TdhTables::default();
        t.insert(TdhWeights { day, total_tdh: 100_000, by_addr: [(acct, w)].into_iter().collect() }, true).unwrap();
        t
    }
    fn file(day: u32, acct: &str, derived: u64) -> String {
        format!("{{\"format\":\"1\",\"day\":\"{day}\",\"weights\":{{\"{acct}\":{{\"derived\":{derived},\"chain\":95013,\"delta\":-1957}}}}}}")
    }
    /// V96.1 workaround: applied for day 20789 and exactly that account (and only when the derived value matches); ignored for any other day or account; reported as derived_not_checked_against_chain.
    #[test]
    fn the_residual_applies_to_one_account_of_one_day_only() {
        let acct = format!("0x{}", hex::encode(RESIDUAL_ACCOUNT));
        let mut t = tables(20789, RESIDUAL_ACCOUNT, 96970);
        let n = t.apply_residual(&file(20789, &acct, 96970)).unwrap().expect("applied");
        assert!(n.contains("residual_applied: derived_not_checked_against_chain"), "{n}");
        assert_eq!(t.day_table(20789).unwrap().by_addr[&RESIDUAL_ACCOUNT], 95013);
        assert_eq!(t.day_table(20789).unwrap().total_tdh, 100_000 - 1957);
        // another day's file, another day's table, another account, a derived value that does not match: nothing
        let mut t = tables(20789, RESIDUAL_ACCOUNT, 96970);
        assert!(t.apply_residual(&file(20788, &acct, 96970)).unwrap().is_none());
        assert!(t.apply_residual(&file(20789, "0x0000000000000000000000000000000000000001", 96970)).unwrap().is_none());
        assert!(t.apply_residual(&file(20789, &acct, 5)).unwrap().is_none());
        let mut t = tables(20790, RESIDUAL_ACCOUNT, 97338);
        t.days.get_mut(&20790).unwrap().total_tdh = 2_214_904_290;
        assert!(t.apply_residual_20790().is_some());
        assert_eq!(t.day_table(20790).unwrap().by_addr[&RESIDUAL_ACCOUNT], 95381);
        assert_eq!(t.day_table(20790).unwrap().total_tdh, 2_214_902_333);
        assert!(t.apply_residual_20790().is_none(), "applies once: the derived value is gone");
        let mut t = tables(20788, RESIDUAL_ACCOUNT, 96970);
        assert!(t.apply_residual(&file(20789, &acct, 96970)).unwrap().is_none());
        assert_eq!(t.day_table(20788).unwrap().by_addr[&RESIDUAL_ACCOUNT], 96970);
    }
}
