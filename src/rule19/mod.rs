//! Rules 15..19: the end-of-block work, as data tables, an ordered pipeline skeleton and the pieces of queue logic the spec pins down.
//!
//! Sources: spec `BLOCK-END-RULE19.md` (V105), `STATE-FAMILIES-RULE19.md`, `data/rule19-state-families.json`, `TX-CATALOG.md` section 13,
//! cross-checked against the public validator 0.31.18 (commit bd0c606, read as untrusted data; nothing is copied, constants and rules are stated in our words).
//!
//! **Status of everything in this module: partly checked, not verified against chain data.** Our chain data ends at height 66,796 (rule 13); no
//! block of rules 15..19 has ever been reproduced. Nothing here is called by `execute`: a block of rule 12 or later still ends the run with the
//! clean `unsupported` stop (or the "not recomputed" path of the light follower), and no `state_root_mismatch` is raised for rules above 11 from
//! this code. The module is a library to build on; every open question is listed in `docs/EXECUTOR.md`, section "Rules 15..19 end of block".
//!
//! - [`families`]: the 307 state families (+ the second form of 0x0113) as data.
//! - [`queues`]: queue ids, bucket sizes, the queue run loop over a store trait, an in-memory store.
//! - [`items`]: queue item kinds (ids, queue, first rule, cost) and the pure effects the spec pins (HOLD_END, OUTBOX_END, STANDING CLOSE/PURGE).
//! - [`pipeline`]: the 7 block stages, the 23 system-work steps (0..22), the 2,000,000 RU budget with the first-unit rule, and a runner that stops cleanly at
//!   the first step that is not implemented.
//! - [`standing`]: the standing seed step (0x0b15 DaySeeds, 0x0b16 SeedCursor) on an in-memory store.
//! - [`commit`]: commitment slots 11 (`ethInputRoot`) and 15 (`outboxRoot`).
//! - [`pool`]: the pool clearing step's choice (four passes A, B, A, B) as pure functions.

pub mod commit;
pub mod families;
pub mod items;
pub mod ops;
pub mod pipeline;
pub mod pool;
pub mod queues;
pub mod standing;

/// First rule of the family of rules this module covers.
pub const FIRST_RULE: u32 = 15;
/// Last rule covered (rule 20 is announced and may change facts; see `docs/EXECUTOR.md`).
pub const LAST_RULE: u32 = 19;
/// The label every rule 12..19 result of this module carries.
pub const STATUS: &str = "partly checked / not verified against chain data";
