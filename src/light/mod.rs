//! Meme Watcher (light mode): the read-only follower plus a continuous verifier, persisted and bounded.
//! See docs/LIGHT-MODE.md. Nothing here touches the network; `follower::live` feeds blocks in.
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
pub mod tdh_fetch;
pub mod verifier;

pub use node::{Heights, LightNode, NodeCfg};
