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
/// Highest rule whose block body layout (sections, items, transaction ids, body root) this build has verified against real blocks.
/// A block of a higher rule whose body does not parse or whose body root cannot be reproduced is accepted as "partly verified: body not
/// understood for rule N" (header, signature, block maker, parent and slot checks still enforced) instead of stopping the stream.
pub const KNOWN_BODY_RULE: u32 = 11;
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
    /// Something was only partly checked or not readable (any `note`). Sticky for the process. Not by itself a reason to update: see `update_required`.
    pub needs_update: bool,
    /// The cause is truly a version this build does not know: a rule newer than its schedule, an unreadable record, body or section format, a transaction
    /// type or item kind it has no name for, or gossip in an unknown format. Only this sets the state `needs_update` and says "needs an update".
    /// Known work that is not modelled yet (ledger recomputation, a missing state snapshot, rules whose state is not recomputed) never sets it.
    pub update_required: bool,
    /// Accepted blocks that were only partly checked.
    pub partially_verified_blocks: u64,
    /// Accepted blocks with at least one transaction of an unknown type.
    pub unknown_tx_blocks: u64,
    /// Accepted blocks whose body layout is newer than this build understands (rule above `KNOWN_BODY_RULE`, body not parsed or body root not reproduced):
    /// only the header, signature, block maker, parent and slot were checked. Counted in `partially_verified_blocks` as well.
    pub layout_newer_blocks: u64,
    pub first_layout_newer_height: Option<u64>,
    pub last_layout_newer_height: Option<u64>,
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
        let upd = reason_requires_update(reason);
        self.note_with(height, reason, upd);
    }
    /// `note` with the classification given by the caller (which knows more than the text does).
    pub fn note_with(&mut self, height: Option<u64>, reason: &str, requires_update: bool) {
        self.needs_update = true;
        self.update_required |= requires_update;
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
    /// Verification stops at `height` (its block cannot be read): that always means a newer version is needed.
    pub fn stop_at(&mut self, height: Option<u64>) {
        self.stopped_at = self.stopped_at.or(height);
        self.update_required = true;
    }
    /// The one-line reason for a status or menu. "Needs update" only when `update_required`; otherwise a plain note that no update is needed.
    pub fn headline(&self) -> Option<String> {
        if !self.needs_update {
            return None;
        }
        if !self.update_required {
            if let Some(h) = self.last_layout_newer_height {
                return Some(layout_plain(h));
            }
        }
        let r = self.last_unsupported_reason.as_deref().or(self.first_unsupported_reason.as_deref()).unwrap_or("newer chain rules");
        Some(match (self.update_required, self.stopped_at) {
            (true, Some(h)) => format!("Needs update: verification stopped at height {h}: {r}"),
            (true, None) => format!("Needs update: this version does not know part of the chain data, blocks are only partially verified: {r}"),
            (false, _) => format!("{PARTIAL_PLAIN} Detail: {r}"),
        })
    }
}

/// Plain words for a block accepted without its body being understood.
pub fn layout_plain(height: u64) -> String {
    format!("Block {height}'s layout is newer than this version understands; checked its header, signature and block maker only.")
}

/// The plain sentence for blocks that are checked for signatures and block makers but whose ledger is not (yet) recomputed. No update is needed for this.
pub const PARTIAL_PLAIN: &str = "Blocks are still being checked for signatures and block makers; the full ledger check is not available for these blocks yet (no update needed).";

/// Is this reason (as recorded by `Compat::note`) truly about a version this build does not know? Work that is known but not modelled
/// (the state root not recomputed, no state snapshot, a missing roster or TDH table, an op whose handler is missing) is not.
pub fn reason_requires_update(reason: &str) -> bool {
    if reason.starts_with("state root not re-executed") || reason.contains("state root is not recomputed") || reason.contains("no state snapshot") {
        return false;
    }
    if let Some(k) = reason.strip_prefix("unknown tx type ") {
        // an op of the rule-19 registry is known by name (its per-op work is not modelled): not an update matter
        return !crate::tx_types::parse_type_key(k).is_some_and(|(c, v)| crate::tx_types::registry_op(c, v).is_some());
    }
    ["unknown tx envelope", "unreadable transaction", "unknown body section", "unknown section-4 item kind", "vote participation version", "record version", "record tag", "body version", "newer than this build", "claims rule", "internal error while verifying", "gossip messages", "this build reads"]
        .iter()
        .any(|p| reason.contains(p))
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
    /// Set when the block is accepted without its body understood (rule above `KNOWN_BODY_RULE`; the body did not parse or its root is not reproduced).
    /// Holds the reason ("body not understood for rule N: ..."). `body` is then the parsed body if it parsed, else an empty one.
    pub degraded: Option<String>,
    /// The body bytes did parse (structure only). False when `degraded` replaced `body` by an empty one.
    pub body_parsed: bool,
}

/// Does a block of this rule fall under the "body layout newer than understood" degrade path?
pub fn layout_unknown_for(rule: u32) -> bool {
    rule > KNOWN_BODY_RULE
}

pub fn analyze(m: &BlockMessage) -> Analysis {
    let mut a = analyze_strict(m);
    if layout_unknown_for(m.header.rule) && !a.unreadable && (a.root == RootState::Mismatch || a.problem.is_some()) {
        // Rules above the last verified layout: the body may be laid out differently. Keep following; the checks that need the body are skipped.
        let why = match &a.problem {
            Some(p) => p.clone(),
            None => "body root mismatch".to_string(),
        };
        let note = format!("body not understood for rule {}: {why} (block {}'s layout is newer than this version understands)", m.header.rule, m.header.height);
        a.body_parsed = a.body.is_some();
        if a.body.is_none() {
            a.body = Some(Body { version: KNOWN_BODY_VERSION, sections: vec![], trailing: vec![] });
        }
        a.problem = None;
        a.root = RootState::Unknown;
        a.degraded = Some(note);
    }
    a
}

/// The fail-closed analysis (every rule): what `analyze` returns for rules up to `KNOWN_BODY_RULE`.
pub fn analyze_strict(m: &BlockMessage) -> Analysis {
    let mut a = Analysis { body: None, root: RootState::Unknown, problem: None, unreadable: false, notes: vec![], unknown_txs: vec![], degraded: None, body_parsed: false };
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
    a.body_parsed = true;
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
        // "a" and "b" are not versions this build fails to know: plain wording, no update
        assert!(!c.update_required && !c.headline().unwrap().contains("Needs update") && c.headline().unwrap().contains("no update needed"));
        c.note(Some(14), "unknown body section 9 (1 items)");
        assert!(c.update_required && c.headline().unwrap().contains("partially verified"));
        c.stopped_at = Some(12);
        assert!(c.headline().unwrap().contains("stopped at height 12"));
    }

    #[test]
    fn reasons_are_classified_into_needs_update_and_known_work() {
        // truly newer than this build
        for r in ["unknown tx type 0x7fff v9", "unknown tx envelope version 0x0002", "unknown body section 9 (1 items)", "unknown section-4 item kind 9", "vote participation version 2 (this build reads 1)", "block record version 0x0002 (this build reads 0x0001)", "body version 2 (this build reads 1)", "rule 20 is newer than this build knows (up to 19): the rules of this block cannot be checked", "block claims rule 20 but this build knows rules up to 19: the refusal may be because of newer chain rules", "x (seen in 3 gossip messages)", "unreadable transaction (3 bytes)"] {
            assert!(reason_requires_update(r), "{r}");
        }
        // known work that is not modelled yet: never an update
        for r in ["no state snapshot to start the recomputation from", "state root not re-executed from here: unsupported: op 0x0b01 PROFILE_STATEMENT_SET in a principal-bound tx", "rule 6 is in the schedule but its state root is not recomputed for this block: the rule-6 schedule entry is unknown", "no data for a roster of a day", "no data for TDH weights of a day", "day roll [N-layout] State(\"N value size is not N + N g\")"] {
            assert!(!reason_requires_update(r), "{r}");
        }
        let mut c = Compat::default();
        c.note(Some(1), "state root not re-executed from here: unsupported: op x");
        assert!(c.needs_update && !c.update_required);
        c.stop_at(Some(5));
        assert!(c.update_required && c.stopped_at == Some(5));
    }
}
