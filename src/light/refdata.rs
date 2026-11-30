//! Reference data the Meme Watcher verifier needs and cannot learn from blocks alone: the validator key list (plus the keys of the bundled roster `.ce` records), the per-day
//! roster key lists (recovered with the BLS vote oracle, days 20770-20784 and the replayed 20785), the key registry, account
//! weights and the rule schedule. All bundled from `testdata/` (public chain data). Days beyond the bundle need
//! `<data-dir>/light/rosters.txt` (same format as `testdata/consensus/day-rosters.txt`); without it votes of those days are
//! reported as skipped, never as passed.
use crate::consensus::rosterfit::{self, Reg};
use crate::hash::*;
use anyhow::Result;
use std::collections::BTreeMap;
use std::path::Path;

pub struct RefData {
    /// key id -> 48-byte public key (key id recomputed from the key, a corrupted entry is dropped).
    pub pubkeys: BTreeMap<B32, Vec<u8>>,
    pub day_rosters: BTreeMap<u64, Vec<B32>>,
    pub registry: BTreeMap<B32, Reg>,
    pub account_weights: BTreeMap<u64, BTreeMap<[u8; 20], u64>>,
    /// Weights of the live roster file (fallback for keys without an account weight).
    pub fallback_w: BTreeMap<B32, u64>,
    /// Weight of each key of the live roster file, 0 for inactive keys. FFG and fork choice use this snapshot for every day
    /// (it reproduces the stored finality steps 54 of 54, `docs/FORKCHOICE-RUST.md` gap 7); exact per-day weights are not archived.
    pub active_w: BTreeMap<B32, u64>,
    /// Activation slot of each rule schedule entry of the 0.27.1 file plus the observed rule 6 (`fork_schedule::OBSERVED_RULES`); rule(slot) = number of entries with `a <= slot`.
    pub sched_acts: Vec<u64>,
    pub schedule: Vec<crate::state::SchedEntry>,
    pub anchor_mix: B32,
    /// Weights of the 212 genesis keys (roster file of day 20769), used for days 20770-20774.
    pub genesis_w: BTreeMap<B32, u64>,
    /// Per-key weights of days 20775-20784 from the spec's roster-weights tool (keys the registry no longer knows).
    pub spec_w: BTreeMap<u64, BTreeMap<B32, u64>>,
}

impl RefData {
    pub fn bundled() -> Result<Self> {
        let mut pubkeys = BTreeMap::new();
        let mut add = |id: B32, pk: Vec<u8>| {
            if crate::header::key_id(&pk) == id {
                pubkeys.insert(id, pk);
            }
        };
        for l in include_str!("../../testdata/validator-pubkeys.txt").lines().filter(|l| !l.trim().is_empty()) {
            let mut it = l.split_whitespace();
            if let (Some(a), Some(b)) = (it.next(), it.next()) {
                if let (Ok(id), Ok(pk)) = (unhex32(a), unhex(b)) {
                    add(id, pk);
                }
            }
        }
        // the 37 keys of the registry records that the list above lacks (spec V25.4; includes the day-20786 rejoin key 3f465f15..); `add` keeps a key only if its id recomputes
        for l in include_str!("../../testdata/validator-pubkeys-registry-extra.txt").lines().filter(|l| !l.trim().is_empty()) {
            let mut it = l.split_whitespace();
            if let (Some(a), Some(b)) = (it.next(), it.next()) {
                if let (Ok(id), Ok(pk)) = (unhex32(a), unhex(b)) {
                    add(id, pk);
                }
            }
        }
        // the five keys registered after the lists above were cut (proposers of blocks up to 43775: 1823beb1.., 17a01dfe.., 1fce12a0.., 5907e3dd..; spec grant-38437-writeset.json and state-log 0c13 puts; 98414e63.. from the body of block 40709)
        for l in include_str!("../../testdata/validator-pubkeys-late.txt").lines().filter(|l| !l.trim().is_empty()) {
            let mut it = l.split_whitespace();
            if let (Some(a), Some(b)) = (it.next(), it.next()) {
                if let (Ok(id), Ok(pk)) = (unhex32(a), unhex(b)) {
                    add(id, pk);
                }
            }
        }
        // Roster `.ce` records carry the 48-byte public key beside the key id (bytes 32..80 of each 152-byte record). Two genesis keys
        // (b7e26f26..., fbc308d3...) are in no other list; each key is accepted only if its id recomputes from the key (`add`).
        for ce in [&include_bytes!("../../testdata/consensus/rosters/day-20769.ce")[..]] {
            for (id, pk) in crate::consensus::roster::ce_pubkeys(ce)? {
                add(id, pk);
            }
        }
        let registry = rosterfit::load_registry(include_str!("../../testdata/consensus/registry-0c13.txt"))?;
        for (id, r) in &registry {
            add(*id, r.pk.clone());
        }
        let rj: serde_json::Value = serde_json::from_str(include_str!("../../testdata/consensus/roster-current-20784.json"))?;
        let fallback_w = rj["keys"].as_array().into_iter().flatten().filter_map(|k| Some((unhex32(k["key_id"].as_str()?).ok()?, k["weight"].as_str()?.parse().ok()?))).collect();
        let active_w = rj["keys"].as_array().into_iter().flatten().filter_map(|k| Some((unhex32(k["key_id"].as_str()?).ok()?, if k["active"].as_bool()? { k["weight"].as_str()?.parse().ok()? } else { 0 }))).collect();
        let schedule = crate::state::parse_schedule(include_bytes!("../../testdata/state-full/schedule-v1-v5.bin"))?;
        let anchor = unhex(include_str!("../../testdata/consensus/anchor.hex").trim())?;
        let groot = crate::consensus::model::genesis_files_root(&anchor).ok_or_else(|| anyhow::anyhow!("anchor too short"))?;
        let (_, seats) = crate::consensus::roster::parse_ce(include_bytes!("../../testdata/consensus/rosters/day-20769.ce"))?;
        let mut spec_w: BTreeMap<u64, BTreeMap<B32, u64>> = BTreeMap::new();
        for l in include_str!("../../testdata/consensus/key-weights-spec.txt").lines().filter(|l| !l.starts_with('#')) {
            let f: Vec<&str> = l.split_whitespace().collect();
            if f.len() == 3 {
                if let (Ok(d), Ok(k), Ok(w)) = (f[0].parse::<u64>(), unhex32(f[1]), f[2].parse::<u64>()) {
                    spec_w.entry(d).or_default().insert(k, w);
                }
            }
        }
        Ok(Self {
            genesis_w: seats.iter().map(|x| (x.key_id, x.weight)).collect(),
            spec_w,
            pubkeys,
            day_rosters: rosterfit::rosters_from_text(include_str!("../../testdata/consensus/day-rosters.txt"))?
                .into_iter()
                .map(|(d, mut v)| {
                    v.sort();
                    (d, v)
                })
                .collect(),
            registry,
            account_weights: rosterfit::load_account_weights(include_str!("../../testdata/consensus/account-weights.txt")),
            fallback_w,
            active_w,
            sched_acts: crate::fork_schedule::activation_slots_with_observed(&schedule.iter().map(|e| e.a).collect::<Vec<_>>()),
            schedule,
            anchor_mix: crate::consensus::model::anchor_mix(&groot),
        })
    }

    /// Add `rosters.txt` and `pubkeys.txt` from `dir` when present (live days, new keys). Returns how many entries were added.
    pub fn extend_from(&mut self, dir: &Path) -> Result<usize> {
        let mut n = 0;
        if let Ok(t) = std::fs::read_to_string(dir.join("rosters.txt")) {
            for (d, mut v) in rosterfit::rosters_from_text(&t)? {
                v.sort();
                self.day_rosters.insert(d, v);
                n += 1;
            }
        }
        if let Ok(t) = std::fs::read_to_string(dir.join("pubkeys.txt")) {
            for l in t.lines().filter(|l| !l.trim().is_empty()) {
                let mut it = l.split_whitespace();
                if let (Some(a), Some(b)) = (it.next(), it.next()) {
                    if let (Ok(id), Ok(pk)) = (unhex32(a), unhex(b)) {
                        if crate::header::key_id(&pk) == id {
                            self.pubkeys.insert(id, pk);
                            n += 1;
                        }
                    }
                }
            }
        }
        Ok(n)
    }

    pub fn rule_at(&self, slot: u64) -> u32 {
        self.sched_acts.iter().filter(|a| **a <= slot).count() as u32
    }
}
