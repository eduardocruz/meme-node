//! TDH daily-result commitment (spec TDH-COMMIT.md): the cycle root over a cycle header.
//! Checked against the five real cycle records of days 20780 to 20784 (`testdata/tdh-cycles.txt`).
use crate::hash::*;
use serde_json::Value;

/// Domain constant hashed after the tag: network id of the validator chain "6529-validator-2" [BIN, derived].
pub fn domain() -> B32 {
    k(&[&t("6529.Network.v1"), &k(&[b"6529-validator-2"]), &GENESIS])
}

fn h(v: &Value) -> Option<B32> {
    unhex32(v.as_str()?.trim_start_matches("0x")).ok()
}
fn n(v: &Value) -> Option<u64> {
    v.as_u64()
}

/// K(T("6529.TdhCycleRoot.v1") || domain || U(day) || U(cycle_ts) || rule_id || U(cutoff_number) || cutoff_hash
///   || U(cutoff_timestamp) || wallet_root || U(wallet_count) || U(identity_count) || U(total_tdh) || token_root || U(token_count))
/// with cycle_ts = day * 86400. `header` is the `record.header` object of a cycle record.
pub fn cycle_root(header: &Value) -> Option<B32> {
    let day = n(&header["cycle_day"])?;
    Some(k(&[
        &t("6529.TdhCycleRoot.v1"),
        &domain(),
        &u(day),
        &u(day * 86_400),
        &h(&header["tdh_rule_id"])?,
        &u(n(&header["cutoff_number"])?),
        &h(&header["cutoff_hash"])?,
        &u(n(&header["cutoff_timestamp"])?),
        &h(&header["wallet_root"])?,
        &u(n(&header["wallet_count"])?),
        &u(n(&header["identity_count"])?),
        &u(n(&header["total_tdh"])?),
        &h(&header["token_root"])?,
        &u(n(&header["token_count"])?),
    ]))
}

pub const BUNDLED_CYCLES: &str = include_str!("../testdata/tdh-cycles.txt");

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn domain_constant() {
        assert_eq!(hex0x(&domain()), "0x25e6b17a932ef0ac9ee3d4931c7fa43f6a90758493f8939617d28dbfe043a070");
    }
}
