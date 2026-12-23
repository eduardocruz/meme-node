//! What the follower may and must never do (docs/FOLLOWER.md section 2), as code that the future
//! network layer must route every action through, plus log redaction.
//!
//! Hard rules encoded here:
//! * never publish to any gossip topic, never open `chain-votes`, `chain-keep` or `chain-home-block`;
//! * never send anything on a protocol that is not in the allow list below;
//! * Tor first; a direct (clearnet) dial of a bootstrap peer's tcp address is allowed only as the fallback switched on by
//!   `MEME_WATCHER_CLEARNET` (default on, Eduardo's decision card of 2026-12-23), never from an address learned off the wire;
//! * IPs, onion addresses and PeerIds are redacted before they reach any log or note.
use super::ids::ChainTopic;
use std::net::Ipv4Addr;

/// Outbound request/response protocols the follower may open. Everything else is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outbound {
    ChainStatus,
    ChainBlocks,
    /// Read-only, one 41-byte request per chunk (needed to execute TDH items; the answer proves itself against the root of the on-chain item).
    ChainTdhLists,
    /// Optional, off by default: peer discovery by `/peers` records.
    Peers,
}

/// Every protocol or action the network layer might be asked to perform.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Request(Outbound),
    Subscribe(ChainTopic),
    Publish(ChainTopic),
    /// Open or write on a `chain-votes` stream.
    OpenChainVotes,
    ChainKeep,
    ChainHomeBlock,
    /// Any `/sync/*` request (legacy TDH cycle layer).
    SyncRequest,
    /// Subscribe to one of the seven general (TDH cycle) topics.
    SubscribeGeneral,
    /// Publish to a general topic.
    PublishGeneral,
    /// Send a `PeerKeyStatement` or any message signed by a BLS key.
    SignAnything,
    DialClearnet,
    DialOnion,
    /// Accept an inbound connection (the follower runs no onion service in phase 1).
    AcceptInbound,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Verdict {
    pub allowed: bool,
    pub why: &'static str,
}

const fn yes(why: &'static str) -> Verdict {
    Verdict { allowed: true, why }
}
const fn no(why: &'static str) -> Verdict {
    Verdict { allowed: false, why }
}

/// Phase-1 (passive follower) policy with the direct-internet fallback off: Tor only.
pub fn check(a: Action) -> Verdict {
    check_with(a, false)
}

/// The same policy; `clearnet` says whether the operator allows the direct-internet fallback (only `DialClearnet` changes).
pub fn check_with(a: Action, clearnet: bool) -> Verdict {
    match a {
        Action::Request(Outbound::ChainStatus) => yes("read-only head poll"),
        Action::Request(Outbound::ChainBlocks) => yes("read-only block fetch"),
        Action::Request(Outbound::ChainTdhLists) => yes("read-only fetch of a TDH day list chunk (the owner approved it for the ledger check); every chunk is verified against the on-chain root"),
        Action::Request(Outbound::Peers) => no("off by default; bootstrap list only in phase 1"),
        Action::Subscribe(_) => yes("passive gossip receive"),
        Action::Publish(_) => no("the follower never publishes"),
        Action::OpenChainVotes => no("votes are signed duties; the follower never sends votes"),
        Action::ChainKeep => no("rack keep protocol is for home validators"),
        Action::ChainHomeBlock => no("home-block hand-off is for proposers"),
        Action::SyncRequest => no("legacy TDH cycle layer is out of scope"),
        Action::SubscribeGeneral => no("general topics are out of scope and add scoring exposure"),
        Action::PublishGeneral => no("the follower never publishes"),
        Action::SignAnything => no("the follower holds no BLS key and signs nothing"),
        Action::DialClearnet if clearnet => yes("direct internet fallback to a bootstrap peer's tcp address, switched on"),
        Action::DialClearnet => no("Tor only"),
        Action::DialOnion => yes("Tor only"),
        Action::AcceptInbound => no("no onion service in phase 1"),
    }
}

/// Data directory layout of the follower (its own, never the operator's validator folder).
pub const DATA_SUBDIRS: [&str; 4] = ["chain", "p2p", "tor", "log"];
/// The only name the follower must refuse to read or create anywhere (operator secrets).
pub const FORBIDDEN_DIRS: [&str; 3] = ["keys", "signer", "secrets"];

/// True if `path` has a component that the follower must never touch.
pub fn forbidden_path(path: &str) -> bool {
    path.split(['/', '\\']).any(|c| FORBIDDEN_DIRS.contains(&c))
}

const BASE58: &str = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

fn is_peer_id(tok: &str) -> bool {
    // Ed25519 identity PeerIds: base58, start with "12D3KooW", 52 characters.
    tok.len() == 52 && tok.starts_with("12D3KooW") && tok.chars().all(|c| BASE58.contains(c))
}

fn is_onion3(tok: &str) -> bool {
    let h = tok.strip_suffix(".onion").unwrap_or(tok);
    h.len() == 56 && h.chars().all(|c| c.is_ascii_lowercase() || ('2'..='7').contains(&c))
}

/// Replace IPv4 addresses, onion3 hosts and PeerIds in one line of text.
pub fn redact(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut tok = String::new();
    let flush = |tok: &mut String, out: &mut String| {
        if tok.is_empty() {
            return;
        }
        let t = tok.as_str();
        if is_peer_id(t) {
            out.push_str("<peer>");
        } else if is_onion3(t) {
            out.push_str("<onion>");
        } else if t.parse::<Ipv4Addr>().is_ok() {
            out.push_str("<ip>");
        } else {
            out.push_str(t);
        }
        tok.clear();
    };
    for c in line.chars() {
        if c.is_ascii_alphanumeric() || c == '.' {
            tok.push(c);
        } else {
            flush(&mut tok, &mut out);
            out.push(c);
        }
    }
    flush(&mut tok, &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn never_publishes_or_votes() {
        for t in ChainTopic::ALL {
            assert!(!check(Action::Publish(t)).allowed);
            assert!(check(Action::Subscribe(t)).allowed);
        }
        for a in [
            Action::OpenChainVotes,
            Action::ChainKeep,
            Action::ChainHomeBlock,
            Action::PublishGeneral,
            Action::SignAnything,
            Action::DialClearnet,
            Action::AcceptInbound,
            Action::SyncRequest,
            Action::SubscribeGeneral,
        ] {
            assert!(!check(a).allowed, "{a:?}");
        }
    }

    #[test]
    fn clearnet_dial_only_with_the_switch_and_nothing_else_changes() {
        assert!(!check(Action::DialClearnet).allowed);
        assert!(check_with(Action::DialClearnet, true).allowed);
        for a in [Action::AcceptInbound, Action::SignAnything, Action::OpenChainVotes, Action::Publish(ChainTopic::ALL[0]), Action::Request(Outbound::Peers)] {
            assert!(!check_with(a, true).allowed, "{a:?}");
        }
    }

    #[test]
    fn the_allow_list_is_status_blocks_tdh_lists_and_tor() {
        let all = [
            Action::Request(Outbound::ChainStatus),
            Action::Request(Outbound::ChainBlocks),
            Action::Request(Outbound::ChainTdhLists),
            Action::Request(Outbound::Peers),
            Action::DialOnion,
        ];
        let allowed: Vec<_> = all.iter().filter(|a| check(**a).allowed).collect();
        assert_eq!(allowed.len(), 4);
        assert!(!check(Action::Request(Outbound::Peers)).allowed);
    }

    #[test]
    fn forbidden_paths() {
        assert!(forbidden_path("/home/x/Library/6529-validator/keys/a"));
        assert!(forbidden_path("secrets"));
        assert!(forbidden_path("a\\signer\\b"));
        assert!(!forbidden_path("/data/follower/chain/blocks"));
        assert!(!forbidden_path("/data/keystone/chain"));
        for d in DATA_SUBDIRS {
            assert!(!FORBIDDEN_DIRS.contains(&d));
        }
    }

    #[test]
    fn redaction() {
        let id = "12D3KooWAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        assert_eq!(id.len(), 52);
        let onion = "a".repeat(56);
        let line = format!("dial /ip4/203.0.113.9/tcp/4001/p2p/{id} via /onion3/{onion}:6529 ok 1.2.3");
        let r = redact(&line);
        assert_eq!(r, "dial /ip4/<ip>/tcp/4001/p2p/<peer> via /onion3/<onion>:6529 ok 1.2.3");
        assert!(!r.contains("203.0.113.9") && !r.contains(id));
        assert_eq!(redact(&format!("{onion}.onion")), "<onion>");
        assert_eq!(redact("height 35176 root 0xabc"), "height 35176 root 0xabc");
    }
}
