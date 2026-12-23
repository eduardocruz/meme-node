//! Fail-safe handling of chain data this build does not understand (docs/LIGHT-MODE.md, "Newer chain rules").
//!
//! The chain moves on (new transaction types, new record or body versions, new rules). A verifier of an older build must
//! never crash on such data, never call it verified, and never stall without saying why. This module holds the pure parts:
//! classifying raw block messages, transactions and bodies, and the counters the status API reports (`Compat`).
//!
//! Three outcomes for a block, all explicit:
//! * fully understood: every check runs as before;
//! * partially understood (unknown tx types, unknown sections or item kinds, a rule newer than the schedule): the block is
//!   accepted on what can be checked (header signature, proposer, randao, section-1 context, votes, grants), the checks that
//!   cannot run are counted as Skip with the reason, the block is counted as partially verified, and `needs_update` is set;
//! * not readable at all (unknown record, header or body version): the block is not processed, the chain stops there with
//!   the reason, `needs_update` is set, and nothing is recorded as refused or failed (it is not evidence of tampering).
use crate::body::{self, Body, SECTION_TXS};
use crate::follower::blocks::{BlockMessage, BLOCK_RECORD, BODY_TAG, HEADER_RECORD};
use crate::tx;
use serde::Serialize;
use std::collections::BTreeMap;

/// Body version this build reads (`Body::version`).
pub const KNOWN_BODY_VERSION: u16 = 1;
/// Section ids this build understands: 1 context, 2 TDH cycle, 3 votes, 4 key grants, 6 transactions.
pub const KNOWN_SECTIONS: [u16; 5] = [1, 2, 3, 4, 6];
/// Gossip messages in an unknown format needed before they flip the state to `needs_update` (gossip is unauthenticated).
pub const GOSSIP_THRESHOLD: u64 = 3;
/// Distinct reasons kept in `Compat::reasons`.
const REASONS_CAP: usize = 16;

/// An error that means "newer than this build", as opposed to "malformed". `anyhow::Error::downcast_ref::<Unsupported>()` finds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unsupported(pub String);

impl std::fmt::Display for Unsupported {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "unsupported: {}", self.0)
    }
}
impl std::error::Error for Unsupported {}

/// What the verifier knows about things it could not understand. Reported under `light.compat` in `/api/status` (the main
/// fields are repeated at the top level of the status document). Counters are per process run; `acc_gap_since` is persisted.
#[derive(Default, Clone, Debug, Serialize, PartialEq, Eq)]
pub struct Compat {
    /// The chain or the peer signals something newer than this build (state `needs_update`). Sticky for the process.
    pub needs_update: bool,
    /// Accepted blocks that were only partly checked.
    pub partially_verified_blocks: u64,
    /// Accepted blocks with at least one transaction of an unknown type.
    pub unknown_tx_blocks: u64,
    pub unknown_txs: u64,
    /// Of `unknown_txs`: transactions whose (code, version) is in the rule-19 operation registry (`tx_types::registry`) and open at the block's rule. The op is known by name; its handler and per-op work are not modelled, so
    /// the transaction is skipped and counted here ("work unknown"), never a failure.
    pub work_unknown_txs: u64,
    /// `0x0a01 v1` -> how many transactions of that type were seen.
    pub unknown_tx_types: BTreeMap<String, u64>,
    /// Blocks (or answers) not processed at all because their format is unknown. Verification stands still at the first of them.
    pub unreadable_blocks: u64,
    /// Gossip messages in an unknown format (not authenticated, so only a threshold of them sets `needs_update`).
    pub unsupported_gossip: u64,
    /// First height with anything unsupported, and why. Never cleared while the process runs.
    pub first_unsupported_height: Option<u64>,
    pub first_unsupported_reason: Option<String>,
    pub last_unsupported_height: Option<u64>,
    pub last_unsupported_reason: Option<String>,
    /// Verification is stopped at this height (the block there cannot be read); None while it can go on.
    pub stopped_at: Option<u64>,
    /// Height from which the transaction-history accumulator has a hole (a block whose tx ids cannot be computed): the state root
    /// check is skipped from there on. Persisted in the checkpoint.
    pub acc_gap_since: Option<u64>,
    /// Distinct reasons seen, oldest first (bounded).
    pub reasons: Vec<String>,
}

impl Compat {
    /// Record something unsupported. `height` is None for a message whose header could not be read.
    pub fn note(&mut self, height: Option<u64>, reason: &str) {
        self.needs_update = true;
        if self.first_unsupported_reason.is_none() {
            self.first_unsupported_height = height;
            self.first_unsupported_reason = Some(reason.to_string());
        }
        self.last_unsupported_height = height.or(self.last_unsupported_height);
        self.last_unsupported_reason = Some(reason.to_string());
        if !self.reasons.iter().any(|r| r == reason) && self.reasons.len() < REASONS_CAP {
            self.reasons.push(reason.to_string());
        }
    }
    /// The one-line reason for a status or menu.
    pub fn headline(&self) -> Option<String> {
        if !self.needs_update {
            return None;
        }
        let r = self.last_unsupported_reason.as_deref().or(self.first_unsupported_reason.as_deref()).unwrap_or("newer chain rules");
        Some(match self.stopped_at {
            Some(h) => format!("Needs update: verification stopped at height {h}: {r}"),
            None => format!("Needs update: new chain rules seen, blocks are only partially verified: {r}"),
        })
    }
}

/// `unknown tx type 0x0a01 v1` and the like; None when the transaction is understood (a BalanceTransfer: its txId is computable).
pub fn classify_tx(t: &[u8]) -> Option<String> {
    if t.len() >= 2 && t[0] == 0x40 && t[1] == 0x01 && t.len() >= 4 && t[2..4] != [0, 1] {
        return Some(format!("unknown tx envelope version 0x{:04x}", u16::from_be_bytes([t[2], t[3]])));
    }
    if t.len() < 263 {
        return Some(format!("unreadable transaction ({} bytes)", t.len()));
    }
    match tx::parse_tx(t) {
        Ok(x) if matches!(x.op, tx::Op::Transfer(_)) => None,
        // any op of the 48-op schema decodes and has a computable txId
        Ok(_) if crate::opschema::decode_tx(t).is_ok() => None,
        Ok(x) => Some(format!("unknown tx type 0x{:04x} v{}", x.op_type, x.op_version)),
        Err(e) => Some(format!("unreadable transaction: {e}")),
    }
}

/// The type label used as a map key: `0x0a01 v1` from `unknown tx type 0x0a01 v1`.
pub fn tx_type_key(reason: &str) -> String {
    reason.strip_prefix("unknown tx type ").unwrap_or(reason).to_string()
}

/// A raw block message whose record versions are newer than this build reads (None: readable or plainly malformed).
pub fn unsupported_raw(raw: &[u8]) -> Option<String> {
    if raw.len() < 4 || raw[..2] != BLOCK_RECORD[..2] {
        return None;
    }
    if raw[..4] != BLOCK_RECORD {
        return Some(format!("block record version 0x{:04x} (this build reads 0x{:04x})", u16::from_be_bytes([raw[2], raw[3]]), u16::from_be_bytes([BLOCK_RECORD[2], BLOCK_RECORD[3]])));
    }
    if raw.len() >= 8 && raw[4..6] == HEADER_RECORD[..2] && raw[4..8] != HEADER_RECORD {
        return Some(format!("signed header record version 0x{:04x} (this build reads 0x{:04x})", u16::from_be_bytes([raw[6], raw[7]]), u16::from_be_bytes([HEADER_RECORD[2], HEADER_RECORD[3]])));
    }
    if raw.len() >= 8 && raw[4..8] == HEADER_RECORD {
        if let Ok(h) = crate::header::parse_header(&raw[8..]) {
            let at = 8 + h.size;
            if raw.len() >= at + 2 && raw[at] == BODY_TAG[0] && raw[at + 1] != BODY_TAG[1] {
                return Some(format!("body record tag 0x{:04x} (this build reads 0x{:04x})", u16::from_be_bytes([raw[at], raw[at + 1]]), u16::from_be_bytes(BODY_TAG)));
            }
        }
    }
    None
}

#[derive(Debug, PartialEq, Eq)]
pub enum RootState {
    /// The recomputed body root equals the header's.
    Match,
    /// All parts understood and the root differs.
    Mismatch,
    /// Something in the body is not understood, so the root cannot be recomputed (reasons in `Analysis::notes`).
    Unknown,
}

/// What a body is, as far as this build can tell.
pub struct Analysis {
    pub body: Option<Body>,
    pub root: RootState,
    /// The body is not readable at all (version) or does not parse: the reason. `unreadable` tells which.
    pub problem: Option<String>,
    pub unreadable: bool,
    /// Partial-verification reasons: unknown tx types, unknown sections.
    pub notes: Vec<String>,
    /// One entry per transaction of an unknown type (`unknown tx type 0x0a01 v1`).
    pub unknown_txs: Vec<String>,
}

pub fn analyze(m: &BlockMessage) -> Analysis {
    let mut a = Analysis { body: None, root: RootState::Unknown, problem: None, unreadable: false, notes: vec![], unknown_txs: vec![] };
    let b = match body::parse_body(&m.body) {
        Ok(b) => b,
        Err(e) => {
            a.problem = Some(format!("body does not parse: {e}"));
            return a;
        }
    };
    if b.version != KNOWN_BODY_VERSION {
        a.problem = Some(format!("body version {} (this build reads {KNOWN_BODY_VERSION})", b.version));
        a.unreadable = true;
        return a;
    }
    if !b.trailing.is_empty() {
        a.problem = Some(format!("body does not parse: {} trailing body bytes", b.trailing.len()));
        return a;
    }
    let mut unknown_sections = false;
    for (sid, items) in &b.sections {
        if !KNOWN_SECTIONS.contains(sid) {
            unknown_sections = true;
            let r = format!("unknown body section {sid} ({} items)", items.len());
            if !a.notes.contains(&r) {
                a.notes.push(r);
            }
        }
        if *sid == SECTION_TXS {
            for t in items {
                if let Some(r) = classify_tx(t) {
                    a.unknown_txs.push(r);
                }
            }
        }
    }
    for r in &a.unknown_txs {
        if !a.notes.contains(r) {
            a.notes.push(r.clone());
        }
    }
    a.root = if !a.unknown_txs.is_empty() {
        RootState::Unknown
    } else {
        match body::body_root(&b.sections) {
            Ok(r) if r == m.header.body_root => RootState::Match,
            Ok(_) if unknown_sections => RootState::Unknown,
            Ok(_) => RootState::Mismatch,
            Err(e) => {
                a.problem = Some(format!("body does not parse: {e}"));
                RootState::Unknown
            }
        }
    };
    a.body = Some(b);
    a
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_versions() {
        assert_eq!(unsupported_raw(&[]), None);
        assert_eq!(unsupported_raw(&[0x41, 0x03, 0x00, 0x01, 0, 0, 0, 0]), None);
        assert!(unsupported_raw(&[0x41, 0x03, 0x00, 0x02, 0, 0, 0, 0]).unwrap().contains("block record version 0x0002"));
        assert!(unsupported_raw(&[0x41, 0x03, 0x00, 0x01, 0x41, 0x01, 0x00, 0x03]).unwrap().contains("signed header record version 0x0003"));
        // garbage is malformed, not "newer"
        assert_eq!(unsupported_raw(&[0xff; 40]), None);
    }

    #[test]
    fn tx_labels() {
        assert!(classify_tx(&[0x40, 0x01, 0x00, 0x02, 1, 2, 3]).unwrap().contains("envelope version 0x0002"));
        assert!(classify_tx(&[1, 2, 3]).unwrap().starts_with("unreadable transaction"));
        assert_eq!(tx_type_key("unknown tx type 0x0a01 v1"), "0x0a01 v1");
    }

    #[test]
    fn compat_note_keeps_the_first_reason() {
        let mut c = Compat::default();
        assert!(c.headline().is_none());
        c.note(Some(10), "a");
        c.note(Some(12), "b");
        c.note(Some(13), "b");
        assert_eq!((c.first_unsupported_height, c.first_unsupported_reason.as_deref()), (Some(10), Some("a")));
        assert_eq!((c.last_unsupported_height, c.reasons.len()), (Some(13), 2));
        assert!(c.headline().unwrap().contains("partially verified"));
        c.stopped_at = Some(12);
        assert!(c.headline().unwrap().contains("stopped at height 12"));
    }
}
