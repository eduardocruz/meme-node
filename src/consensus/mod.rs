//! Consensus mode (scaffold). Everything here is read from the binary and tagged [BIN]/[INF] in the spec
//! repo (HANDOFF 4.1 to 4.3, PROPOSER.md, FINALITY.md); none of it is checked against mainnet yet because
//! the unknown inputs (rules word `R`, RANDAO mix values) need the full header scan from the Mac.
//! The functions are pure and take those unknowns as explicit parameters, so the `probe` command can try
//! hypotheses against real headers the moment the scan lands.

pub mod committee;
pub mod committees;
pub mod ffg;
pub mod finality;
pub mod duty_timing;
pub mod fc_replay;
pub mod fc_gates;
pub mod fc_store;
pub mod forkchoice;
pub mod model;
pub mod probe;
pub mod proposer;
pub mod roster;
pub mod rosterfit;
pub mod scan;
pub mod randao;
pub mod report;

/// One roster seat, in API order (`/chain/roster` `keys`). Seat index = position [INF, needs confirming].
#[derive(Clone, Debug)]
pub struct Seat {
    pub key_id: crate::hash::B32,
    pub weight: u64,
    pub active: bool,
}
