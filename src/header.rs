//! Signed block header (spec doc 9.1) and block root.
use crate::hash::*;
use anyhow::{bail, Result};

#[derive(Debug, Clone)]
pub struct Header {
    pub network: B32,
    pub rule: u32,
    pub slot: u64,
    pub height: u64,
    pub parent: B32,
    pub proposer: B32,
    pub randao_reveal: [u8; 96],
    pub state_root: B32,
    pub body_root: B32,
    pub results_root: B32,
    pub body_len: u32,
    pub f12: u16,
    pub resources: Vec<(u8, u64, u128)>,
    pub resources_enc: Vec<u8>,
    pub signature: [u8; 96],
    pub size: usize,
}

/// `h` = raw signed header starting at the network id (no record tag / u16 version).
pub fn parse_header(h: &[u8]) -> Result<Header> {
    if h.len() < 318 {
        bail!("header too short ({} bytes)", h.len());
    }
    let n = be(&h[314..318]) as usize;
    let end = 318 + n.checked_mul(25).ok_or_else(|| anyhow::anyhow!("resource count overflow"))?;
    if h.len() < end + 96 {
        bail!("header truncated: need {} have {}", end + 96, h.len());
    }
    let resources = (0..n)
        .map(|i| {
            let o = 318 + 25 * i;
            (h[o], be(&h[o + 1..o + 9]) as u64, be(&h[o + 9..o + 25]))
        })
        .collect();
    Ok(Header {
        network: h[0..32].try_into()?,
        rule: be(&h[32..36]) as u32,
        slot: be(&h[36..44]) as u64,
        height: be(&h[44..52]) as u64,
        parent: h[52..84].try_into()?,
        proposer: h[84..116].try_into()?,
        randao_reveal: h[116..212].try_into()?,
        state_root: h[212..244].try_into()?,
        body_root: h[244..276].try_into()?,
        results_root: h[276..308].try_into()?,
        body_len: be(&h[308..312]) as u32,
        f12: be(&h[312..314]) as u16,
        resources,
        resources_enc: h[314..end].to_vec(),
        signature: h[end..end + 96].try_into()?,
        size: end + 96,
    })
}

pub fn header_fields_hash(f: &Header) -> B32 {
    k(&[
        &t("6529.BlockHeaderFields.v1"),
        &f.network,
        &u(f.rule),
        &u(f.slot),
        &u(f.height),
        &f.parent,
        &f.proposer,
        &k(&[&f.randao_reveal]),
        &f.body_root,
        &f.results_root,
        &u(f.body_len),
        &u(f.f12),
        &k(&[&f.resources_enc]),
    ])
}

pub fn block_root(f: &Header) -> B32 {
    k(&[&t("6529.BlockRoot.v1"), &u(1u8), &f.state_root, &header_fields_hash(f)])
}

/// Pin of one block whose proposer key is unknown: binds the root, the proposer, the signature and the randao reveal (the root alone
/// does not cover the signature).
pub fn unkeyed_pin(f: &Header, root: &B32) -> B32 {
    k(&[&t("6529.LightUnkeyedPin.v1"), root, &f.proposer, &f.signature, &f.randao_reveal])
}

/// Message signed by the proposer's BLS key over the block root.
pub fn proposal_msg(slot: u64, root: &B32) -> B32 {
    k(&[&t("6529.ChainProposal.v1"), &NETWORK_ID, &u(slot), root])
}

/// RANDAO reveal message: the epoch (slot / 8) signed by the proposer.
pub fn randao_msg(slot: u64) -> B32 {
    k(&[&t("6529.ChainRandao.v1"), &NETWORK_ID, &u(slot / 8)])
}

/// [BIN] `next_mix = K(T("6529.ChainRandaoMix.v1") || mix || K(reveal96))`; not yet data-checked.
pub fn randao_next_mix(mix: &B32, reveal: &[u8; 96]) -> B32 {
    k(&[&t("6529.ChainRandaoMix.v1"), mix, &k(&[reveal])])
}

/// Validator key id from its 48-byte BLS public key.
pub fn key_id(pk48: &[u8]) -> B32 {
    k(&[&t("6529.KeyId.v1"), &u(4u8), &k(&[pk48])])
}
