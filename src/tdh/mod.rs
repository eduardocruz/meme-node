//! TDH v1.4 reference computation (port of the Python reference `spec/tdh_v1.py`).
//!
//! Entry points: [`compute`] (raw document bytes to a [`TdhResult`]), [`registry_hash`],
//! [`json::load_document`], [`compute::compute`] (parsed document), [`cutoff::cutoff`].
//! Refusals are `TdhError::NoInput` (the text is no input document) or `TdhError::Invalid`
//! (the cycle input is invalid); both mean no result.
pub mod clusters;
pub mod compute;
pub mod cutoff;
pub mod events;
pub mod json;
pub mod registry;
pub mod values;
pub mod vectors;

pub use compute::{TdhResult, compute_bytes as compute};
pub use registry::{Registry, registry, registry_hash, rule_id};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TdhError {
    /// The text is not an input document at all; refused as a whole.
    NoInput(String),
    /// The cycle input is invalid: no result.
    Invalid(String),
}

impl TdhError {
    pub fn is_no_input(&self) -> bool {
        matches!(self, TdhError::NoInput(_))
    }
}

impl std::fmt::Display for TdhError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TdhError::NoInput(m) => write!(f, "no input: {m}"),
            TdhError::Invalid(m) => write!(f, "invalid: {m}"),
        }
    }
}

impl std::error::Error for TdhError {}
