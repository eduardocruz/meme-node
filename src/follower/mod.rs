//! Offline skeleton of the read-only follower peer (see `docs/FOLLOWER.md`).
//!
//! This module only holds wire types, framing helpers and codecs for the protocols the follower
//! would speak, plus the policy gate that says what the follower may never do. It contains NO
//! socket, Tor, libp2p or file-system code: nothing in here can open a connection. Every layout
//! carries the evidence tag of the spec it came from ([verified], [BIN], [INF], [UNKNOWN]).
//!
//! All integers on the wire are big-endian.

pub mod blocks;
pub mod frame;
pub mod ids;
pub mod policy;
pub mod status;
pub mod sync;
pub mod tdh_lists;
pub mod votes;
