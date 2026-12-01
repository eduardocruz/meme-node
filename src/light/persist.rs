//! Checkpoint of the verifier state (JSON, written atomically) so the watcher resumes after a restart without refetching
//! the chain. Everything in it is bounded: a few epochs of mixes and voters, the FFG tally window, the fork-choice window
//! (blocks since the finalized checkpoint), the Beside accumulators (logarithmic), counters and the last failures.
use super::refdata::RefData;
use super::rosters::RosterFeed;
use super::verifier::*;
use crate::beside::ListAcc;
use crate::consensus::fc_replay::FfgTracker;
use crate::consensus::fc_store::{Params, VoteMsg};
use crate::consensus::finality::Checkpoint;
use crate::consensus::rosterfit::GrantEvent;
use crate::hash::*;
use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

fn h(b: &B32) -> String {
    hex::encode(b)
}
fn p(s: &str) -> Result<B32> {
    unhex32(s)
}
type Cp = (u64, String);

#[derive(Serialize, Deserialize)]
struct Win {
    height: u64,
    slot: u64,
    root: String,
    parent: String,
    cj: Cp,
    fin: Cp,
}

#[derive(Serialize, Deserialize)]
pub struct Ckpt {
    version: u32,
    pub height: u64,
    pub slot: u64,
    pub root: String,
    genesis_root: String,
    mix: String,
    epoch_mixes: Vec<(u64, String)>,
    voters: Vec<(u64, Vec<String>)>,
    #[serde(default)]
    voter_gap: Vec<u64>,
    grants: Vec<(u64, String, Vec<String>, Vec<u16>)>,
    new_keys: Vec<(String, String)>,
    ffg_rec: (u8, Cp, Cp, Cp, u64, u64, u64),
    ffg_tally: Vec<(u64, Vec<String>, u64)>,
    ffg_chain: Vec<Cp>,
    window: Vec<Win>,
    fc_votes: Vec<(u64, String, u64, String, Vec<String>)>,
    fc_just: Cp,
    fc_fin: Cp,
    fc_tick: u64,
    th: (u64, Vec<String>),
    td: (u64, Vec<String>),
    b32: String,
    counters: BTreeMap<String, Tally>,
    failures: Vec<Failure>,
    totals: [u64; 6],
    /// Length of `headers.log` at checkpoint time.
    pub hdr_log_len: u64,
    /// Height of the finalized block as the node last saw it (the block may have left the window).
    #[serde(default)]
    pub fin_height: Option<u64>,
    /// State of the roster feed (`rosters.rs`): the replay that derives day rosters from the verified blocks. None when it is off (see `rosters_off`).
    #[serde(default)]
    rosters: Option<serde_json::Value>,
    /// Height from which the tx history accumulator has a hole (unknown tx types, newer rule): the state root check stays off after a restart.
    #[serde(default)]
    acc_gap_since: Option<u64>,
    /// Blocks accepted only partly (newer rules) so far and the first of them: kept across restarts so the status stays honest.
    #[serde(default)]
    partial_blocks: u64,
    #[serde(default)]
    partial_first: Option<(u64, String)>,
    #[serde(default)]
    rosters_off: Option<String>,
    #[serde(default)]
    rosters_queue_len: usize,
    /// Blocks queued while a TDH table is missing, as written next to the checkpoint (`roster-queue.jsonl`); not part of the JSON.
    #[serde(skip)]
    pub roster_queue: String,
}

fn cp2(c: &(u64, B32)) -> Cp {
    (c.0, h(&c.1))
}
fn cp3(c: &Cp) -> Result<(u64, B32)> {
    Ok((c.0, p(&c.1)?))
}

impl LightVerifier {
    pub fn to_checkpoint(&self, hdr_log_len: u64) -> Option<Ckpt> {
        let tip = self.tip.as_ref()?;
        let r = &self.ffg.rec;
        let acc = |a: &ListAcc| (a.count, a.peaks.iter().map(h).collect());
        let (rosters, rq) = match self.feed.to_checkpoint() {
            Some((v, q)) => (Some(v), q),
            None => (None, String::new()),
        };
        Some(Ckpt {
            rosters,
            acc_gap_since: self.compat.acc_gap_since,
            partial_blocks: self.compat.partially_verified_blocks,
            partial_first: self.compat.first_unsupported_height.zip(self.compat.first_unsupported_reason.clone()),
            rosters_off: self.feed.off_reason(),
            rosters_queue_len: rq.lines().count(),
            roster_queue: rq,
            version: 1,
            height: tip.height,
            slot: tip.slot,
            root: h(&tip.root),
            genesis_root: h(&self.genesis_root),
            mix: h(&self.mix),
            epoch_mixes: self.epoch_mixes.iter().map(|(e, m)| (*e, h(m))).collect(),
            voters: self.voters.iter().map(|(e, s)| (*e, s.iter().map(h).collect())).collect(),
            voter_gap: self.voter_gap.iter().copied().collect(),
            grants: self.grants.iter().map(|g| (g.t, hex::encode(g.account), g.keys.iter().map(|k| h(&k.0)).collect(), g.bps.clone())).collect(),
            new_keys: self.new_keys.iter().map(|(k, v)| (h(k), hex::encode(v))).collect(),
            ffg_rec: (r.bits, cp2(&r.prev_justified), cp2(&r.cur_justified), cp2(&r.finalized), r.a, r.b, r.y),
            ffg_tally: self.ffg.tally.iter().map(|(e, (s, w))| (*e, s.iter().map(h).collect(), *w)).collect(),
            ffg_chain: self.ffg.chain.iter().map(|(s, r)| (*s, h(r))).collect(),
            window: self.fc.window.iter().map(|w| Win { height: w.height, slot: w.slot, root: h(&w.root), parent: h(&w.parent), cj: cp2(&w.cj), fin: cp2(&w.fin) }).collect(),
            fc_votes: self.fc.votes.iter().map(|(v, k)| (v.slot, h(&v.head), v.tgt_epoch, h(&v.tgt_root), k.iter().map(h).collect())).collect(),
            fc_just: (self.fc.store.justified().epoch, h(&self.fc.store.justified().root)),
            fc_fin: (self.fc.store.finalized().epoch, h(&self.fc.store.finalized().root)),
            fc_tick: self.fc.last_tick_slot,
            th: acc(&self.th),
            td: acc(&self.td),
            b32: h(&self.b32),
            counters: self.counters.clone(),
            failures: self.failures.iter().cloned().collect(),
            totals: [self.total_failures, self.hard_refusals, self.blocks_verified, self.side_blocks, self.head_not_tip, self.tx_blocks()],
            hdr_log_len,
            fin_height: None,
        })
    }

    pub fn from_checkpoint(mut rd: RefData, c: &Ckpt) -> Result<Self> {
        if c.version != 1 {
            return Err(anyhow!("checkpoint version {}", c.version));
        }
        for (k, v) in &c.new_keys {
            let (id, pk) = (p(k)?, unhex(v)?);
            if crate::header::key_id(&pk) == id {
                rd.pubkeys.insert(id, pk);
            }
        }
        let mut v = LightVerifier::new(rd);
        for (k, pk) in &c.new_keys {
            v.new_keys.insert(p(k)?, unhex(pk)?);
        }
        v.genesis_root = p(&c.genesis_root)?;
        v.tip = Some(Tip { height: c.height, slot: c.slot, root: p(&c.root)? });
        v.mix = p(&c.mix)?;
        v.epoch_mixes = c.epoch_mixes.iter().map(|(e, m)| Ok((*e, p(m)?))).collect::<Result<_>>()?;
        v.voters = c.voters.iter().map(|(e, s)| Ok((*e, s.iter().map(|x| p(x)).collect::<Result<BTreeSet<_>>>()?))).collect::<Result<_>>()?;
        v.voter_gap = c.voter_gap.iter().copied().collect();
        v.grants = c
            .grants
            .iter()
            .map(|(t, a, ks, bps)| Ok(GrantEvent { t: *t, account: unhex(a)?.try_into().map_err(|_| anyhow!("account"))?, keys: ks.iter().map(|k| Ok((p(k)?, Vec::new()))).collect::<Result<_>>()?, bps: bps.clone() }))
            .collect::<Result<_>>()?;
        let mut ffg = FfgTracker::new(v.genesis_root);
        let r = &c.ffg_rec;
        ffg.rec = crate::consensus::ffg::Record { bits: r.0, prev_justified: cp3(&r.1)?, cur_justified: cp3(&r.2)?, finalized: cp3(&r.3)?, a: r.4, b: r.5, y: r.6 };
        ffg.tally = c.ffg_tally.iter().map(|(e, s, w)| Ok((*e, (s.iter().map(|x| p(x)).collect::<Result<BTreeSet<_>>>()?, *w)))).collect::<Result<_>>()?;
        ffg.chain = c.ffg_chain.iter().map(|(s, r)| Ok((*s, p(r)?))).collect::<Result<_>>()?;
        v.ffg = ffg;
        let acc = |a: &(u64, Vec<String>)| -> Result<ListAcc> { Ok(ListAcc { count: a.0, peaks: a.1.iter().map(|x| p(x)).collect::<Result<_>>()? }) };
        v.th = acc(&c.th)?;
        v.td = acc(&c.td)?;
        v.b32 = p(&c.b32)?;
        v.counters = c.counters.clone();
        for k in CHECKS {
            v.counters.entry(k.to_string()).or_default();
        }
        v.failures = c.failures.iter().cloned().collect();
        let t = c.totals;
        (v.total_failures, v.hard_refusals, v.blocks_verified, v.side_blocks, v.head_not_tip) = (t[0], t[1], t[2], t[3], t[4]);
        v.set_tx_blocks(t[5]);
        v.compat.acc_gap_since = c.acc_gap_since;
        if c.partial_blocks > 0 {
            v.compat.partially_verified_blocks = c.partial_blocks;
            let (h0, why) = c.partial_first.clone().map(|(a, b)| (Some(a), b)).unwrap_or((None, "newer chain rules".into()));
            v.compat.note(h0, &why);
        }
        // fork choice: window, votes, then a rebuild at the saved finalized checkpoint
        v.fc.window = c.window.iter().map(|w| Ok(WinBlock { height: w.height, slot: w.slot, root: p(&w.root)?, parent: p(&w.parent)?, cj: cp3(&w.cj)?, fin: cp3(&w.fin)? })).collect::<Result<_>>()?;
        v.fc.votes = c
            .fc_votes
            .iter()
            .map(|(s, hd, te, tr, ks)| Ok((VoteMsg { slot: *s, head: p(hd)?, tgt_epoch: *te, tgt_root: p(tr)? }, ks.iter().map(|x| p(x)).collect::<Result<_>>()?)))
            .collect::<Result<_>>()?;
        let (j, f) = (cp3(&c.fc_just)?, cp3(&c.fc_fin)?);
        let a0 = v.rd.anchor_mix;
        v.feed = match (&c.rosters, &c.rosters_off) {
            (Some(_), _) if c.roster_queue.lines().count() != c.rosters_queue_len => RosterFeed::unavailable(a0, "roster-queue.jsonl does not match the checkpoint: resync from genesis (delete light/checkpoint.json) to derive rosters"),
            (Some(snap), _) => RosterFeed::from_checkpoint(a0, snap, &c.roster_queue).unwrap_or_else(|e| RosterFeed::unavailable(a0, &format!("roster state in the checkpoint unreadable: {e:#}"))),
            (None, Some(w)) => RosterFeed::unavailable(a0, w),
            (None, None) => RosterFeed::unavailable(a0, "the checkpoint predates roster derivation: resync from genesis (delete light/checkpoint.json) to derive rosters"),
        };
        v.feed_ver = v.feed.version();
        v.fc.params = Params::default();
        v.fc_rebuild_at(Checkpoint { epoch: f.0, root: f.1 }, Checkpoint { epoch: j.0, root: j.1 });
        v.fc.last_tick_slot = v.fc.last_tick_slot.max(c.fc_tick.min(c.slot));
        Ok(v)
    }
}

pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, bytes)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}
