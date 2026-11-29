/// Unix seconds to a civil UTC date (proleptic Gregorian). Shared by `build.rs` (via `include!`) and the library.
pub fn civil_date(secs: u64) -> (i64, u32, u32) {
    let z = (secs / 86400) as i64 + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// `YYYY-MM-DD` for unix seconds.
pub fn ymd(secs: u64) -> String {
    let (y, m, d) = civil_date(secs);
    format!("{y:04}-{m:02}-{d:02}")
}

/// `YYYY-MM-DDTHH:MM:SSZ` for unix seconds.
#[allow(dead_code)]
pub fn iso(secs: u64) -> String {
    let s = secs % 86400;
    format!("{}T{:02}:{:02}:{:02}Z", ymd(secs), s / 3600, s % 3600 / 60, s % 60)
}
