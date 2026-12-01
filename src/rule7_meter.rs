//! Rule 7 (validator 0.29.0) compute meter, the pure numbers only. Source: spec STATE-TRANSITION.md V39.2 / V39.3 (prices read from the
//! 0.27.1 binary, `Prices::of` with the rule-version-6 byte, checked against the Mac export runs 7..11 for rule 7). This is only the
//! price arithmetic: it does not execute any rule-7 state change, and no rule-7 state root is predicted here.
//!
//! * Per-block compute budget `BLOCK_BUDGET` (the system limit, 2,000,000).
//! * Rating-scan step (`0708`): `SCAN_FIXED + SCAN_PER_WALLET * wallets(rater)`.
//! * Reduction step (`0709`, one rating per step): `REDUCE_STEP`.
//! * Import unit (rule-7 object import, V39.2): `IMPORT_UNIT` per unit.

pub const BLOCK_BUDGET: u64 = 2_000_000;
pub const SCAN_FIXED: u64 = 14_100;
pub const SCAN_PER_WALLET: u64 = 3_700;
pub const REDUCE_STEP: u64 = 40_500;
pub const IMPORT_UNIT: u64 = 1_000;

/// Price of one rating-scan step for a rater who holds `wallets` wallets.
pub fn scan_step_price(wallets: u64) -> u64 {
    SCAN_FIXED + SCAN_PER_WALLET * wallets
}

/// Reduction steps that fit in `budget`.
pub fn reduce_steps_fit(budget: u64) -> u64 {
    budget / REDUCE_STEP
}

/// Import units (one unit = one object or one 0404 record) that fit in `budget`.
pub fn import_units_fit(budget: u64) -> u64 {
    budget / IMPORT_UNIT
}

/// The scan steps for the raters in `wallets` (in scan order) that fit in `budget`: returns (steps taken, compute left).
pub fn scan_steps_fit(budget: u64, wallets: &[u64]) -> (usize, u64) {
    let mut left = budget;
    let mut n = 0;
    for w in wallets {
        let p = scan_step_price(*w);
        if p > left {
            break;
        }
        left -= p;
        n += 1;
    }
    (n, left)
}

/// A reduction job covers one (rater, matter); its length is the rater's rating count at the start, one rating per step.
pub fn reduce_job_commits(ratings: u64, steps_per_block: u64) -> u64 {
    if steps_per_block == 0 {
        return 0;
    }
    ratings.div_ceil(steps_per_block)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_block_runs_49_reduce_steps_and_leaves_too_little_for_a_scan_step() {
        // V39.3: floor(2,000,000 / 40,500) = 49; 46378 has no walk, 49 steps and 15,500 left, below the cheapest scan step 17,800.
        assert_eq!(reduce_steps_fit(BLOCK_BUDGET), 49);
        assert_eq!(BLOCK_BUDGET - 49 * REDUCE_STEP, 15_500);
        assert_eq!(scan_step_price(1), 17_800);
        assert!(15_500 < scan_step_price(1));
        assert_eq!(scan_steps_fit(15_500, &[1]), (0, 15_500));
    }

    #[test]
    fn scan_step_prices() {
        assert_eq!(scan_step_price(0), 14_100);
        assert_eq!(scan_step_price(2), 21_500);
        // V39.3 F5: 24,000..17,800 per step means 1.56 wallets..1 wallet per rater on average
        assert_eq!(scan_step_price(3), 25_200);
    }

    #[test]
    fn import_block_is_2000_units() {
        // V39.2: 46335 ran exactly 2,000 units (402 objects + 1,598 0404 records) with nothing else running
        assert_eq!(import_units_fit(BLOCK_BUDGET), 2_000);
        assert_eq!(402 + 1_598, 2_000);
    }

    #[test]
    fn reduction_job_lengths() {
        // V40.4: inside a job `next` falls by 49 per commit; a job of 49 or fewer ratings ends in one commit
        assert_eq!(reduce_job_commits(49, 49), 1);
        assert_eq!(reduce_job_commits(50, 49), 2);
        assert_eq!(reduce_job_commits(158, 49), 4);
        assert_eq!(reduce_job_commits(5, 0), 0);
    }

    #[test]
    fn scan_steps_stop_when_a_step_no_longer_fits() {
        // with 100,000 left, five one-wallet scan steps (17,800 each) fit and the sixth does not
        let (n, left) = scan_steps_fit(100_000, &[1, 1, 1, 1, 1, 1]);
        assert_eq!((n, left), (5, 100_000 - 5 * 17_800));
    }
}
