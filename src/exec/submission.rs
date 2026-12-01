//! 0x604 SUBMISSION_CREATE: the RU model of spec V60 only. The state transition is NOT executed (`tx_exec` still refuses the op with a named reason).
//! RU = sigWork + 62,900 + 3,700 x member reads + 50 x (146 if nonce 0 + 0603 (297 + len contentCid) + 0610 138 + numbers 302 [+ 0605 135 on an author's first entry]
//! [+ 111 when the (kind, decision) counter is new]). The read count is state (the wave's group definition and clauses; 3 at blocks 47059/47062, V60.2).
pub const BASE_WORK: u64 = 62_900;
pub const MEMBER_READ: u64 = 3_700;
pub fn submission_ru(sig: u64, nonce: u64, member_reads: u64, content_cid_len: u64, first_entry_of_author: bool, counter_new: bool) -> u64 {
    let bytes = if nonce == 0 { 146 } else { 0 } + 297 + content_cid_len + 138 + 302 + if first_entry_of_author { 135 } else { 0 } + if counter_new { 111 } else { 0 };
    sig + BASE_WORK + MEMBER_READ * member_reads + 50 * bytes
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn blocks_47059_and_47062() {
        assert_eq!(submission_ru(90_000, 1, 3, 36, false, false), 202_650);
        assert_eq!(submission_ru(90_000, 2, 3, 36, false, false), 202_650);
    }
}
