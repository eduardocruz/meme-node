//! RANDAO mix chain. `next_mix` [BIN]; the anchor value and which mix a draw reads are open (HANDOFF 4.1).
use crate::hash::*;
use crate::header::{randao_next_mix, Header};

/// Fold `next_mix` over contiguous headers from `anchor`; returns the mix AFTER each header.
pub fn fold(anchor: &B32, headers: &[Header]) -> Vec<B32> {
    let mut m = *anchor;
    headers
        .iter()
        .map(|h| {
            m = randao_next_mix(&m, &h.randao_reveal);
            m
        })
        .collect()
}

/// [BIN] anchor_mix = K(T("6529.ChainRandaoAnchor.v1") || a || b); `a` and `b` are unknown.
pub fn anchor_mix(a: &B32, b: &B32) -> B32 {
    k(&[&t("6529.ChainRandaoAnchor.v1"), a, b])
}
