//! Meme Watcher (light mode): the read-only follower plus a continuous verifier, persisted and bounded.
//! See docs/LIGHT-MODE.md. Nothing here touches the network except `tdh_derive_live` (a background thread, read-only Ethereum JSON-RPC, only when the replay lacks a TDH day list no peer holds); `follower::live` feeds blocks in.
pub mod archive;
pub mod bodies;
pub mod compat;
pub mod exec_check;
pub mod node;
pub mod persist;
pub mod refetch;
pub mod replay_seed;
pub mod refdata;
pub mod rosters;
pub mod state_check;
pub mod status;
pub mod tdh_derive_live;
pub mod tdh_fetch;
pub mod verifier;

pub use node::{Heights, LightNode, NodeCfg};
