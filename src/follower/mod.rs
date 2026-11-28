//! The read-only, non-voting follower peer (see `docs/FOLLOWER.md`).
//!
//! The always-compiled part holds wire types, framing helpers and codecs for the protocols the follower
//! speaks, the policy gate that says what it may never do, local block verification (`check`) and the
//! follower's own data directory (`store`). None of that opens a socket. Every layout carries the evidence
//! tag of the spec it came from ([verified], [BIN], [INF], [UNKNOWN]).
//!
//! The network client is `live`, behind the cargo feature `live` (off by default): libp2p with Noise and yamux
//! over a Tor SOCKS5 proxy. Every send in it goes through `policy::check`.
//!
//! All integers on the wire are big-endian.

pub mod blocks;
pub mod check;
pub mod frame;
pub mod ids;
pub mod policy;
pub mod status;
pub mod store;
pub mod sync;
pub mod tdh_lists;
pub mod votes;

#[cfg(feature = "live")]
pub mod live;
