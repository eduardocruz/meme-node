//! TDH from the raw Ethereum logs of the archive (`MEME_DATA` = the spec repo's `spec/data`): every cycle day 20764..20785 equals the on-chain record
//! and the committed account-weight tables. Skipped without `MEME_DATA` or without the log file.
use meme_node::tdh_derive::*;

#[test]
fn raw_logs_reproduce_the_cycle_records_and_weight_tables() {
    let Ok(d) = std::env::var("MEME_DATA") else {
        eprintln!("MEME_DATA not set: skipping");
        return;
    };
    let data = std::path::PathBuf::from(d);
    if !data.join(LOGS_MAIN).exists() {
        eprintln!("{LOGS_MAIN} not in MEME_DATA: skipping");
        return;
    }
    let der = derived_cached(&data).expect("derive");
    assert_eq!(der.log_count, 420_954);
    assert_eq!(der.days.len(), 22);
    for x in &der.days {
        assert!(x.ok(), "day {}: {:?}", x.expect.day, x.mismatches());
    }
    assert_eq!(der.day(20784).unwrap().history_count, 420_954);
    let c = check_tables(&der, &data).expect("tables");
    assert!(c.failures.is_empty() && c.equal_days == c.days && c.days == 22, "{c:?}");
    assert_eq!(der.account_weights(20785).unwrap().len() >= 307, true);
}
