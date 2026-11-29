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

/// The same root from typed fields (the cycle timestamp is `day * 86400`).
#[allow(clippy::too_many_arguments)]
pub fn cycle_root_fields(day: u64, rule_id: &B32, cutoff_number: u64, cutoff_hash: &B32, cutoff_timestamp: u64, wallet_root: &B32, wallet_count: u64, identity_count: u64, total_tdh: u64, token_root: &B32, token_count: u64) -> B32 {
    k(&[
        &t("6529.TdhCycleRoot.v1"),
        &domain(),
        &u(day),
        &u(day * 86_400),
        rule_id,
        &u(cutoff_number),
        cutoff_hash,
        &u(cutoff_timestamp),
        wallet_root,
        &u(wallet_count),
        &u(identity_count),
        &u(total_tdh),
        token_root,
        &u(token_count),
    ])
}

/// Fields of a section-2 TdhDailyApply item (kind 1) up to the token count; the 108 bytes after it (side-list roots
/// and counts, not needed for the cycle root) are not decoded yet [BIN layout of the head confirmed on block 35030].
/// `u16 kind=1 | u32 day | u64 cycle_ts | rule_id | u64 cutoff_number | cutoff_hash | u64 cutoff_ts | wallet_root |
///  u32 wallet_count | u32 identity_count | u64 total_tdh | token_root | u32 token_count | ...`
pub fn daily_apply_header(it: &[u8]) -> Option<Value> {
    if it.len() < 178 || be(&it[0..2]) != 1 {
        return None;
    }
    let hx = |a: usize| hex0x(&it[a..a + 32]);
    Some(serde_json::json!({
        "cycle_day": be(&it[2..6]) as u64, "cycle_ts": be(&it[6..14]) as u64, "tdh_rule_id": hx(14),
        "cutoff_number": be(&it[46..54]) as u64, "cutoff_hash": hx(54), "cutoff_timestamp": be(&it[86..94]) as u64,
        "wallet_root": hx(94), "wallet_count": be(&it[126..130]) as u64, "identity_count": be(&it[130..134]) as u64,
        "total_tdh": be(&it[134..142]) as u64, "token_root": hx(142), "token_count": be(&it[174..178]) as u64,
    }))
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
