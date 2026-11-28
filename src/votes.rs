//! Aggregated vote items (body section 3) and the vote signing message (spec doc 9.5).
use crate::hash::*;
use anyhow::{ensure, Result};

pub struct Vote {
    pub slot: u64,
    pub head: B32,
    pub src_epoch: u64,
    pub src_root: B32,
    pub tgt_epoch: u64,
    pub tgt_root: B32,
    pub x: B32,
    pub part_version: u16,
    /// Multiplicity per committee seat.
    pub seats: Vec<u16>,
    pub sig: [u8; 96],
}

pub fn parse_vote(it: &[u8]) -> Result<Vote> {
    ensure!(it.len() >= 152 + 6 + 96, "vote item too short");
    let r = &it[152..it.len() - 96];
    let n = be(&r[2..6]) as usize;
    ensure!(r.len() == 6 + 2 * n, "participation length {} != 6 + 2*{n}", r.len());
    Ok(Vote {
        slot: be(&it[0..8]) as u64,
        head: it[8..40].try_into()?,
        src_epoch: be(&it[40..48]) as u64,
        src_root: it[48..80].try_into()?,
        tgt_epoch: be(&it[80..88]) as u64,
        tgt_root: it[88..120].try_into()?,
        x: it[120..152].try_into()?,
        part_version: be(&r[0..2]) as u16,
        seats: (0..n).map(|i| be(&r[6 + 2 * i..8 + 2 * i]) as u16).collect(),
        sig: it[it.len() - 96..].try_into()?,
    })
}

pub fn vote_msg(v: &Vote) -> B32 {
    k(&[
        &t("6529.ChainVote.v1"),
        &NETWORK_ID,
        &u(v.slot),
        &v.head,
        &u(v.src_epoch),
        &v.src_root,
        &u(v.tgt_epoch),
        &v.tgt_root,
        &v.x,
    ])
}
