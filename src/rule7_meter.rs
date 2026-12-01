//! Rule 7 (validator 0.29.0) compute meter, the pure numbers only. Source: spec STATE-TRANSITION.md V39.2 / V39.3 (prices read from the
//! 0.27.1 binary, `Prices::of` with the rule-version-6 byte, checked against the Mac export runs 7..11 for rule 7). This is only the
//! price arithmetic: it does not execute any rule-7 state change, and no rule-7 state root is predicted here.
//!
//! * Per-block compute budget `BLOCK_BUDGET` (the system limit, 2,000,000).
//! * Rating-scan step (`0708`): `SCAN_FIXED + SCAN_PER_WALLET * wallets(rater)`.
//! * Reduction step (`0709`, one rating per step): `REDUCE_STEP`.
//! * Import unit (rule-7 object import, V39.2): `IMPORT_UNIT` per unit.
//! * V54 (0.29.0 static read): the `decisions::Work::of` table, vote-job and vote-scan step prices, the first-step-always-taken rule,
//!   and the 49-step reduction block with its leftover.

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
/// V54.2 / V47.3: the first step of every call is always taken, later steps only while `price <= budget left`; compute left saturates at 0.
pub fn scan_steps_fit(budget: u64, wallets: &[u64]) -> (usize, u64) {
    let mut left = budget;
    let mut n = 0;
    for w in wallets {
        let p = scan_step_price(*w);
        if n > 0 && p > left {
            break;
        }
        left = left.saturating_sub(p);
        n += 1;
    }
    (n, left)
}

/// Budget left for a system step after `used` compute was spent earlier in the block (V54.2: `2,000,000 - used`, saturating).
pub fn budget_left(used: u64) -> u64 {
    BLOCK_BUDGET.saturating_sub(used)
}

/// Compute left after a reduction that was given `budget` and runs `reduce_steps_fit(budget)` steps (V54.3a: 15,500 for the whole block).
pub fn reduce_leftover(budget: u64) -> u64 {
    budget - reduce_steps_fit(budget) * REDUCE_STEP
}

/// The eleven outputs of `decisions::Work::of` (V54.1 [BIN]) for a work table (n, m), w0..w10.
pub fn work_of(n: u64, m: u64) -> [u64; 11] {
    [2 * n + 500, 3 * n + 1_500, 3 * n + m + 5_000, 3 * n, 3 * n + 3_000, 5 * n + 3_000, 5 * n + 5_000, 3 * n + 500, 7 * n + 5_000, 2 * n, n]
}

/// Work table selected by `Rules+0x488` (V54.1): table 1 is n = m = 500; table 2 (rules 6 and 7) is n = 3,700, m = 2,400.
pub fn work_table(table: u8) -> Option<(u64, u64)> {
    match table {
        1 => Some((500, 500)),
        2 => Some((3_700, 2_400)),
        _ => None,
    }
}

/// `Work::of` at table 2 (rules 6 and 7).
pub fn work_rule7() -> [u64; 11] {
    let (n, m) = (3_700, 2_400);
    work_of(n, m)
}

/// Price of one vote-job step (V54.2): w3 + one of (w7, w6, w8) by phase 0, 1, 2 (which job phase takes which is [INF]).
pub fn vote_job_step_price(phase: usize) -> Option<u64> {
    let w = work_rule7();
    let pick = [w[7], w[6], w[8]].get(phase).copied()?;
    Some(w[3] + pick)
}

/// Price of one vote-scan step on the capped path (V54.2): w4 + n k = 14,100 + 3,700 k, k = the `reads()` count of the step
/// (the exact `scan::unit_price` branch is not decoded, V54.5; 17,800 at k = 1). Same formula as the rating scan.
pub fn vote_scan_step_price(k: u64) -> u64 {
    work_rule7()[4] + work_rule7()[10] * k
}

/// Vote-scan voters advanced in one call with `budget` left, every step costing `price` (first step always taken, V54.2).
pub fn vote_scan_voters_in_call(budget: u64, price: u64, remaining: u64) -> u64 {
    if remaining == 0 {
        return 0;
    }
    let mut left = budget;
    let mut n = 0;
    while n < remaining && (n == 0 || price <= left) {
        left = left.saturating_sub(price);
        n += 1;
    }
    n
}

/// Records a plan charges once per entry into a call (V47.3 / V54.2: `once_records + 1`).
pub fn import_plan_records(once_records: u64) -> u64 {
    once_records + 1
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
        // V54.2 / V47.3 (V54 wins over the earlier (0, 15,500)): the first step of a call is always taken, so one step runs
        // and the compute left saturates at 0
        assert_eq!(scan_steps_fit(15_500, &[1]), (1, 0));
        assert_eq!(scan_steps_fit(15_500, &[1, 1]), (1, 0));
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

    #[test]
    fn v54_work_of_table() {
        // V54.1: table 2 (rules 6 and 7), n = 3,700, m = 2,400
        assert_eq!(work_table(2), Some((3_700, 2_400)));
        assert_eq!(work_rule7(), [7_900, 12_600, 18_500, 11_100, 14_100, 21_500, 23_500, 11_600, 30_900, 7_400, 3_700]);
        // V54.1: table 1 is n = m = 500
        assert_eq!(work_table(1), Some((500, 500)));
        assert_eq!(work_of(500, 500), [1_500, 3_000, 7_000, 1_500, 4_500, 5_500, 7_500, 2_000, 8_500, 1_000, 500]);
        assert_eq!(work_table(3), None);
    }

    #[test]
    fn v54_step_prices() {
        // V54.2: vote job step = w3 + (w7, w6, w8) = 22,700 / 34,600 / 42,000
        assert_eq!([0, 1, 2].map(|p| vote_job_step_price(p).unwrap()), [22_700, 34_600, 42_000]);
        assert_eq!(vote_job_step_price(3), None);
        // V54.2: vote scan step 14,100 + 3,700 k; 17,800 at k = 1 (= the rating scan price per wallet)
        assert_eq!([1, 2, 3].map(vote_scan_step_price), [17_800, 21_500, 25_200]);
        for k in 0..5 {
            assert_eq!(vote_scan_step_price(k), scan_step_price(k));
        }
        // W3: the reduction step 40,500 is unchanged from 0.27.1
        assert_eq!(REDUCE_STEP, 40_500);
        // V54.2: budget = 2,000,000 - used, saturating
        assert_eq!(budget_left(0), 2_000_000);
        assert_eq!(budget_left(1_984_500), 15_500);
        assert_eq!(budget_left(3_000_000), 0);
        // V47.3 / V54.2: a plan charges once_records + 1 (identities 3, waves 4)
        assert_eq!((import_plan_records(3), import_plan_records(4)), (4, 5));
    }

    #[test]
    fn v54_3a_reduction_block_49_steps() {
        // V54.3 (a): floor(2,000,000 / 40,500) = 49 steps, leaves 15,500; 0709 `next` falls by 49 in 36 of 49 consecutive-commit pairs
        assert_eq!(reduce_steps_fit(budget_left(0)), 49);
        assert_eq!(reduce_leftover(BLOCK_BUDGET), 15_500);
        assert_eq!(49 * REDUCE_STEP, 1_984_500);
        // the 36 + 13 = 49 pairs
        assert_eq!(36 + 13, 49);
        // a short run (fewer ratings than 49) takes the remainder: 50 ratings = 49 then 1 (V40.4 job lengths)
        assert_eq!(reduce_job_commits(50, 49), 2);
    }

    #[test]
    fn v54_3b_vote_scan_advances_one_voter_with_15500_left() {
        // V54.3 (b): in the 25 commits with the full 49-step reduction the vote scan advanced exactly one voter (15,500 < 17,800)
        let left = reduce_leftover(BLOCK_BUDGET);
        assert!(left < vote_scan_step_price(1));
        assert_eq!(vote_scan_voters_in_call(left, vote_scan_step_price(1), 163), 1);
        // the number of commits: 25 with 0612 changed among the 36 full reduction commits, 11 where the cursor did not move
        assert_eq!(25 + 11, 36);
        // V40.3 / V53.4: scan 162 -> 71 at 46452 is 91 voters in 73 puts (1 per commit in 63 of 66 pairs, 2 at 46380 and 46383, 18 at 46452)
        assert_eq!(162 - 71, 91);
    }

    #[test]
    fn v54_3c_rating_scan_untouched_when_it_yields() {
        // V54.3 (c): `0708` does not change in the 36 reduction commits (finished or yields); with no budget a scan step of a rater
        // with 1 wallet is still the always-taken first step of its call, so "yields" means the scan is not called at all
        assert_eq!(scan_steps_fit(0, &[]), (0, 0));
    }

    #[test]
    fn v54_3d_last_71_voters_in_one_commit() {
        // V54.3 (d): the last 71 voters finish in the single commit 46453 (18 at 46452); 71 x 17,800 = 1,263,800 fits in the block
        assert_eq!(71 * vote_scan_step_price(1), 1_263_800);
        assert!(1_263_800 <= BLOCK_BUDGET);
        assert_eq!(vote_scan_voters_in_call(BLOCK_BUDGET, vote_scan_step_price(1), 71), 71);
        // price per voter <= 28,169 there (71 p <= 2,000,000): 71 x 28,169 fits, 71 x 28,170 does not
        assert!(71 * 28_169 <= BLOCK_BUDGET);
        assert!(71 * 28_170 > BLOCK_BUDGET);
        // with a free budget 163 voters at 17,800 take floor(2,000,000 / 17,800) = 112 in one call
        assert_eq!(vote_scan_voters_in_call(BLOCK_BUDGET, 17_800, 163), 112);
    }

    #[test]
    fn v43_5_import_acceptance_numbers() {
        // V43.5 / V39.2 (`rule7_next.py --acceptance`): units 653 / 2,000 / 1,662 / 709 at 46334..46337
        let units = [653u64, 2_000, 1_662, 709];
        assert_eq!(units.iter().sum::<u64>(), 5_024);
        // 46335 exactly 2,000 units = 402 class-A objects + 1,598 0404 records = the compute meter (2,000 x 1,000)
        assert_eq!(units[1], import_units_fit(BLOCK_BUDGET));
        assert_eq!(402 + 1_598, 2_000);
        // 46336: 142 (0404) + 1,425 objects + 95 categories = 1,662 units
        assert_eq!(142 + 1_425 + 95, units[2]);
        // unit records per commit 46328..46338 (import-family writes minus the 5 fixed finish records)
        let recs = [84u64, 21, 21, 21, 21, 21, 1_959, 2_804, 7_484, 5_100, 2_916];
        // ops per commit 46328..46338
        let ops = [401u64, 189, 428, 144, 391, 286, 2_324, 2_914, 7_762, 5_204, 2_944];
        assert_eq!(recs.len(), ops.len());
        assert_eq!(ops.iter().sum::<u64>(), 22_987); // V36.3: the window holds 22,987 ops
        assert!(recs.iter().zip(ops.iter()).all(|(r, o)| r <= o));
        // 46336 decomposition of 7,484 records (V42 write meter): 142 + 5,480 + 444 (incl. 4 pauses) + 285 + 964 + 169
        assert_eq!(142 + 5_480 + 444 + 285 + 964 + 169, recs[8]);
        // 46334 at 653 units against a compute bound 685 (V37.3: 47 attest-clean deletes leave 7,200 -> 7 units; 31 deletes leave 685,200 -> 685)
        assert_eq!(import_units_fit(BLOCK_BUDGET - 31 * 42_400 - 0), 685);
        assert_eq!(import_units_fit(BLOCK_BUDGET - 47 * 42_400), 7);
    }
}
