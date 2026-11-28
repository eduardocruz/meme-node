//! `Votes::apply` structural rules over every vote of a body export (VERIFIER C10, VOTES-APPLY.md).
use crate::consensus::rosterfit::n_of;
use crate::hash::*;
use crate::votes::*;
use anyhow::{anyhow, Result};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::BufRead;

/// Roster size of the vote's day: the table of PROPOSER.md 11 plus day 20785 (310, 0c17 record).
pub fn roster_n(slot: u64) -> Option<usize> {
    let day = crate::consensus::model::day_of_slot(slot);
    n_of(day).or(if day == 20785 { Some(310) } else { None })
}

/// Read a JSON-lines body export (`.jsonl`, one block per line, forks included), run `apply_check` on the section-3
/// items of every block, and count what was exercised. Returns a JSON report; `violations` must be 0 on chain data.
pub fn run(path: &std::path::Path) -> Result<Value> {
    let f = std::io::BufReader::new(std::fs::File::open(path)?);
    let (mut blocks, mut votes, mut violations) = (0u64, 0u64, 0u64);
    let mut first_violation: Option<Value> = None;
    let mut lag: BTreeMap<u64, u64> = BTreeMap::new();
    let mut per_rule: BTreeMap<&str, u64> = BTreeMap::new();
    let (mut dup_candidates, mut blocks_with_votes, mut max_votes_in_block) = (0u64, 0u64, 0usize);
    let (mut head_zero, mut src_zero, mut size_checked) = (0u64, 0u64, 0u64);
    for l in f.lines() {
        let l = l?;
        if l.trim().is_empty() {
            continue;
        }
        let d: Value = serde_json::from_str(&l)?;
        let slot = d["slot"].as_u64().ok_or_else(|| anyhow!("no slot"))?;
        let body = crate::body::parse_body(&unhex(d["body"].as_str().ok_or_else(|| anyhow!("no body"))?)?)?;
        blocks += 1;
        let items: Vec<Vec<u8>> = body.sections.iter().filter(|(s, _)| *s == crate::body::SECTION_VOTES).flat_map(|(_, i)| i.clone()).collect();
        if items.is_empty() {
            continue;
        }
        blocks_with_votes += 1;
        max_votes_in_block = max_votes_in_block.max(items.len());
        let mut seen = std::collections::HashSet::new();
        for it in &items {
            votes += 1;
            if !seen.insert(vote_digest(it)) {
                dup_candidates += 1;
            }
            if let Ok(v) = parse_vote(it) {
                *lag.entry((slot / SLOTS_PER_EPOCH).saturating_sub(v.slot / SLOTS_PER_EPOCH)).or_default() += 1;
                head_zero += (v.head == [0u8; 32]) as u64;
                src_zero += (v.src_epoch == 0) as u64;
                size_checked += roster_n(v.slot).is_some() as u64;
            }
        }
        if let Err(e) = apply_check(&items, slot, &roster_n) {
            violations += 1;
            let name = match e.code {
                VOTE_SLOT_ZERO => "0x414 slot zero",
                VOTE_WINDOW => "0x2c05 window",
                VOTE_CHECKPOINTS => "0x2c06 checkpoints",
                VOTE_COUNTS => "0x2c08 counts",
                VOTE_REPEATED => "0x2c09 repeated",
                _ => "other",
            };
            *per_rule.entry(name).or_default() += 1;
            first_violation.get_or_insert(json!({"height": d["height"], "slot": slot, "code": format!("{:#x}", e.code), "vote_index": e.index}));
        }
    }
    Ok(json!({
        "blocks": blocks,
        "blocks_with_votes": blocks_with_votes,
        "votes": votes,
        "max_votes_in_block": max_votes_in_block,
        "blocks_violating": violations,
        "violations_by_rule": per_rule,
        "first_violation": first_violation,
        "repeat_candidates": dup_candidates,
        "inclusion_lag_epochs": lag,
        "votes_with_size_check": size_checked,
        "votes_with_zero_head": head_zero,
        "votes_with_source_epoch_zero": src_zero,
    }))
}
