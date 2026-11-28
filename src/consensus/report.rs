//! Consensus progress, shared by `meme-node consensus` and the dashboard.
//! With a header scan, the anchor file and a roster directory it scores the proven proposer model
//! (model.rs). Otherwise it falls back to the hypothesis probe on the sample blocks.
use super::{model, probe, roster, scan};
use crate::data::{self, BlockSource};
use anyhow::{anyhow, Result};
use serde_json::{json, Value};
use std::path::PathBuf;

#[derive(Clone, Default)]
pub struct Inputs {
    pub blocks: PathBuf,
    pub api: PathBuf,
    pub scan: Option<PathBuf>,
    pub canonical: Option<PathBuf>,
    pub oracle: Option<PathBuf>,
    pub anchor: Option<PathBuf>,
    pub rosters: Option<PathBuf>,
    pub roster: Option<PathBuf>,
    pub day: u64,
}

impl Inputs {
    /// Fill any missing scan/canonical/anchor/rosters with the committed fixtures (blocks 0 to 9542) when present.
    pub fn with_fixture_defaults(mut self) -> Self {
        let d = PathBuf::from("testdata/consensus");
        if self.scan.is_none() && self.anchor.is_none() && self.rosters.is_none() && d.join("headers-parents-9542.txt").exists() {
            self.scan = Some(d.join("headers-parents-9542.txt"));
            self.anchor = Some(d.join("anchor.hex"));
            self.rosters = Some(d.join("rosters"));
        }
        self
    }
}

pub fn run(i: &Inputs) -> Result<Value> {
    if let (Some(scan_p), Some(anchor_p), Some(ros_dir)) = (&i.scan, &i.anchor, &i.rosters) {
        let canon = match &i.canonical {
            Some(p) => scan::load_canonical(p)?,
            None => Default::default(),
        };
        let oracle = match &i.oracle {
            Some(p) => scan::load_oracle(p)?,
            None => Default::default(),
        };
        let (chain, dropped) = scan::load_auto(scan_p, &canon, &oracle)?;
        let bin = crate::hash::unhex(std::fs::read_to_string(anchor_p)?.trim())?;
        let root = model::genesis_files_root(&bin).ok_or_else(|| anyhow!("anchor file too short"))?;
        let rosters = roster::load_dir(ros_dir)?;
        let outcomes = model::predict(&chain, &model::anchor_mix(&root), &rosters);
        let s = model::summarize(&outcomes);
        let open = model::summarize(&model::predict_open(&chain, &model::anchor_mix(&root), &rosters));
        return Ok(json!({"available": true, "mode": "model", "headers": chain.len(), "dropped_fork_rows": dropped, "rosters": rosters.len(), "summary": s, "open_days": open, "finality": serde_json::to_value(super::ffg::replay_bundled()).unwrap_or(Value::Null)}));
    }
    // Legacy hypothesis probe on the sample blocks.
    let api = if i.api.exists() { Some(data::Api::load(&i.api)?) } else { None };
    let roster_json: Option<Value> = match &i.roster {
        Some(p) => Some(serde_json::from_str(&std::fs::read_to_string(p)?)?),
        None => api.as_ref().and_then(|a| a.0.get("/api/v1/chain/roster").cloned()),
    };
    let Some(rj) = roster_json else { return Ok(json!({"available": false})) };
    let seats = probe::roster_from_api(&rj);
    let mut chain = Vec::new();
    let mut prev: Option<u64> = None;
    for b in data::DumpFile(i.blocks.clone()).blocks()? {
        if prev.is_some_and(|p| b.height != p + 1) {
            chain.clear();
        }
        prev = Some(b.height);
        chain.push(probe::light_of(&crate::header::parse_header(&b.header)?));
    }
    let mut res = probe::probe(&chain, &seats, 0, &probe::anchor_candidates(&[]));
    res.sort_by_key(|h| std::cmp::Reverse(h.matches));
    res.truncate(10);
    Ok(json!({"available": true, "mode": "probe", "source": "26 sample blocks (longest contiguous run)", "headers": chain.len(), "roster": seats.len(), "hypotheses": res}))
}

/// Fold the canonical chain into per-epoch RANDAO mixes and render `epoch hex` lines for epochs `from..=to`.
pub fn dump_mixes(i: &Inputs, from: u64, to: u64) -> Result<String> {
    let (Some(scan_p), Some(anchor_p)) = (&i.scan, &i.anchor) else { return Err(anyhow!("--scan and --anchor are required")) };
    let canon = match &i.canonical { Some(p) => scan::load_canonical(p)?, None => Default::default() };
    let oracle = match &i.oracle { Some(p) => scan::load_oracle(p)?, None => Default::default() };
    let (chain, _) = scan::load_auto(scan_p, &canon, &oracle)?;
    let bin = crate::hash::unhex(std::fs::read_to_string(anchor_p)?.trim())?;
    let root = model::genesis_files_root(&bin).ok_or_else(|| anyhow!("anchor file too short"))?;
    let m = model::EpochMixes::fold(&chain, &model::anchor_mix(&root));
    let mut out = String::from("# epoch mix (RANDAO mix after the last block of the epoch; folded from the canonical chain)\n");
    for e in from..=to {
        out += &format!("{e} {}\n", &crate::hash::hex0x(&m.mix_of(e))[2..]);
    }
    Ok(out)
}

/// Per-epoch vote tally from real bodies (see ffg.rs).
pub fn ffg_tally(i: &Inputs, bodies: &[PathBuf], inclusive: bool) -> Result<Vec<super::ffg::EpochTally>> {
    let (Some(scan_p), Some(anchor_p), Some(ros_dir)) = (&i.scan, &i.anchor, &i.rosters) else { return Err(anyhow!("--scan, --anchor and --rosters are required")) };
    let (chain, _) = scan::load_parents(scan_p)?;
    let bin = crate::hash::unhex(std::fs::read_to_string(anchor_p)?.trim())?;
    let root = model::genesis_files_root(&bin).ok_or_else(|| anyhow!("anchor file too short"))?;
    let em = model::EpochMixes::fold(&chain, &model::anchor_mix(&root));
    let last = em.last_epoch().unwrap_or(0);
    let mixes: std::collections::BTreeMap<u64, crate::hash::B32> = (0..=last).map(|e| (e, em.mix_of(e))).collect();
    let mut rosters = roster::load_dir(ros_dir)?;
    if let Some(rp) = &i.roster {
        // The chain's key registry (live API roster) replaces the day files for every epoch.
        let rj: Value = serde_json::from_str(&std::fs::read_to_string(rp)?)?;
        rosters = std::collections::BTreeMap::from([(0u32, probe::roster_from_api(&rj))]);
    }
    let canon = super::ffg::canonical_roots(scan_p)?;
    super::ffg::tally(&super::ffg::Inputs { bodies, canon: &canon, rosters: &rosters, mixes: &mixes, inclusive })
}

/// Replay the finality step over the vote tallies and compare with the stored 0c1a versions.
pub fn ffg_replay(i: &Inputs, bodies: &[PathBuf], records: &std::path::Path) -> Result<super::ffg::Replay> {
    let tallies = ffg_tally(i, bodies, true)?;
    let canon = super::ffg::canonical_roots(i.scan.as_ref().ok_or_else(|| anyhow!("--scan required"))?)?;
    Ok(super::ffg::replay(&tallies, &canon, &super::ffg::load_records(records)?))
}

/// Replay LMD-GHOST at the forks of the exported bodies (live roster, bundled mixes extended from the scan fold).
pub fn fork_check(i: &Inputs, bodies: &[PathBuf], window: u64) -> Result<super::forkchoice::ForkReport> {
    let (Some(scan_p), Some(anchor_p)) = (&i.scan, &i.anchor) else { return Err(anyhow!("--scan and --anchor are required")) };
    let rp = i.roster.as_ref().ok_or_else(|| anyhow!("--roster required"))?;
    let rj: Value = serde_json::from_str(&std::fs::read_to_string(rp)?)?;
    let seats = { let mut s = probe::roster_from_api(&rj); s.sort_by_key(|x| x.key_id); s };
    let (chain, _) = scan::load_parents(scan_p)?;
    let bin = crate::hash::unhex(std::fs::read_to_string(anchor_p)?.trim())?;
    let root = model::genesis_files_root(&bin).ok_or_else(|| anyhow!("anchor file too short"))?;
    let em = model::EpochMixes::fold(&chain, &model::anchor_mix(&root));
    let last = em.last_epoch().unwrap_or(0);
    let mixes: std::collections::BTreeMap<u64, crate::hash::B32> = (0..=last).map(|e| (e, em.mix_of(e))).collect();
    super::forkchoice::fork_check(scan_p, bodies, &seats, &mixes, window)
}
