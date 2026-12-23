//! Live client of the read-only follower (cargo feature `live`, off by default). See `docs/FOLLOWER.md`.
//!
//! * `socks`: SOCKS5 client and the libp2p transport that only dials onion3 addresses through the follower's own Tor.
//! * `codec`: `SyncCodec` frames for libp2p request-response.
//! * `net`: swarm, behaviours and the policy-gated send functions.
//! * `dialplan`: the peers file as machines, the order of dials, onion first and then the direct-internet fallback.
//! * `run`: the `meme-node follow` session.
pub mod codec;
pub mod dialplan;
pub mod net;
pub mod run;
pub mod socks;
