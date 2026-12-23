//! The order of a block at rules 15..19 and of its system work (spec BLOCK-END-RULE19 sections 1 and 2), as data plus a runner.
//!
//! The runner calls a [`BlockHooks`] for every step in order and stops with a named `unsupported:` reason at the first step the hooks do not implement
//! (the default of every hook), so a caller can never get a silent partial block. The 22 system steps keep the code's order, not the doc comment's.
use super::queues::QueueId;

/// The seven stages of a block, with the sub-steps the spec lists, in order [spec section 1].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    /// 1. Slot processing for every slot from parent + 1 to the block's slot (empty slots too): see [`SLOT_STEPS`].
    SlotProcessing,
    /// 2. Header and body checks (no state); the RANDAO reveal gives the block's mix.
    HeaderChecksAndMix,
    /// 3a. System work, steps 0..22 of [`SYSTEM_STEPS`].
    SystemWork,
    /// 3b. SYSTEM section: TDH_ATTEST items first (from rule 5), then ETH items, then TDH_DAILY_APPLY (5,000 RU, drawn after system work).
    SystemSection,
    /// 3c. VOTES, AUTH, FAULTS.
    VotesAuthFaults,
    /// 4. TXS, each transaction at its position.
    Txs,
    /// 5a. Market clearing (rule 14 and later): after the last tx, no budget, reads the block's mix.
    MarketClear,
    /// 5b. Pool clearing (rule 19, only when the rule runs POOL_SWAP): after the market step; reads the mix after the reveal.
    PoolClear,
    /// 6a. `awards::block_end` (7.3 fee shares and award weights).
    AwardsBlockEnd,
    /// 6b. `fees::end_of_block` (6.2 fee market, field 13).
    FeesEndOfBlock,
    /// 6c. `randao::block_end` (4.5).
    RandaoBlockEnd,
    /// 7a. History leaf (`txHistoryAcc`).
    HistoryLeaf,
    /// 7b. The commitment, with `ethInputRoot` (slot 11, rule 13) and `outboxRoot` (slot 15, rule 18).
    Commitment,
}

/// A stage with the first rule it exists in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StageInfo {
    pub stage: Stage,
    pub name: &'static str,
    pub min_rule: u32,
}

pub const STAGES: [StageInfo; 13] = [
    StageInfo { stage: Stage::SlotProcessing, name: "slot processing", min_rule: 1 },
    StageInfo { stage: Stage::HeaderChecksAndMix, name: "header and body checks, RANDAO mix", min_rule: 1 },
    StageInfo { stage: Stage::SystemWork, name: "system work", min_rule: 1 },
    StageInfo { stage: Stage::SystemSection, name: "SYSTEM section", min_rule: 1 },
    StageInfo { stage: Stage::VotesAuthFaults, name: "VOTES, AUTH, FAULTS", min_rule: 1 },
    StageInfo { stage: Stage::Txs, name: "TXS", min_rule: 1 },
    StageInfo { stage: Stage::MarketClear, name: "market clearing", min_rule: 14 },
    StageInfo { stage: Stage::PoolClear, name: "pool clearing", min_rule: 19 },
    StageInfo { stage: Stage::AwardsBlockEnd, name: "awards::block_end", min_rule: 1 },
    StageInfo { stage: Stage::FeesEndOfBlock, name: "fees::end_of_block", min_rule: 1 },
    StageInfo { stage: Stage::RandaoBlockEnd, name: "randao::block_end", min_rule: 1 },
    StageInfo { stage: Stage::HistoryLeaf, name: "history leaf", min_rule: 1 },
    StageInfo { stage: Stage::Commitment, name: "commitment", min_rule: 1 },
];

/// The sub-steps of one slot of slot processing, in order [spec 1.1]. `min_rule` is the rule that adds the step (1 = old).
pub const SLOT_STEPS: [(&str, u32); 12] = [
    ("settle day boundary (first slot of a UTC day)", 1),
    ("membership day record", 1),
    ("currency switch step (only at an activation slot that changes currencyAsset)", 1),
    ("import activation", 1),
    ("pTDH row activation (writes 0x081b PtdhScan)", 1),
    ("EthInput[0] opening (eth::head::open)", 13),
    ("EthDeliver opening (eth::lines::open)", 18),
    ("listed-line and bridge-line creation (eth::lines::activate_at, bridge::make_lines_at)", 18),
    ("seat refs", 2),
    ("fences", 12),
    ("epoch processing (FFG) at an epoch's first slot, then the roster fix after rosterFixMs", 1),
    ("the slot's committee weight", 1),
];

/// How a system step draws on the budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Draw {
    /// Outside the budget (step 0).
    Outside,
    /// Takes what the steps before left; its first unit always runs.
    FirstUnitAlways,
    /// Free: costs nothing (step 9).
    Free,
    /// Takes what is left, and has no first unit (step 14, the off-roster best-effort walk).
    BestEffort,
    /// Own room: `min(left, TXS RU max x systemWorkBps x deadlineWorkBps / 1e8)` (step 10, 600,000 RU at rule 19).
    OwnRoom,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SystemStep {
    pub n: u8,
    pub name: &'static str,
    /// First rule in which the step runs (1 = older than our table).
    pub min_rule: u32,
    pub draw: Draw,
    /// Family ids it writes (spec table), where the spec lists them.
    pub writes: &'static [u16],
    /// The queue it runs, if it is a queue step.
    pub queue: Option<QueueId>,
}

macro_rules! s {
    ($n:expr, $name:expr, $r:expr, $d:ident, [$($w:expr),*], $q:expr) => {
        SystemStep { n: $n, name: $name, min_rule: $r, draw: Draw::$d, writes: &[$($w),*], queue: $q }
    };
}

/// The 23 steps (0..=22) of `system::run_with_imports` in the order of the code [SRC; spec section 2].
pub const SYSTEM_STEPS: [SystemStep; 23] = [
    s!(0, "fence cursor chunk (not in a block whose slot processing runs a roster fix)", 12, Outside, [0x0c27, 0x0c15, 0x0c16], None),
    s!(1, "lapse sweep", 1, FirstUnitAlways, [0x0c22, 0x0c23], None),
    s!(2, "switch deletion (only while CurrencySwitch exists; rule 19 adds phases 6 pools and 7 delivery jobs)", 1, FirstUnitAlways, [0x091a, 0x0916], None),
    s!(3, "standing seed (only when the rule runs 0x0b10 and standing::enabled)", 19, FirstUnitAlways, [0x0b15, 0x0b16], None),
    s!(4, "settle start and chunks (not while CurrencySwitch exists)", 1, FirstUnitAlways, [], None),
    s!(5, "class S raise (faults)", 1, FirstUnitAlways, [], None),
    s!(6, "expiry queue (queue 1, up to 1,024 items; at step 17 under native membership)", 1, FirstUnitAlways, [0x1101, 0x1102, 0x1104], Some(QueueId::Expiry)),
    s!(7, "binding step", 1, FirstUnitAlways, [0x010d], None),
    s!(8, "MERGE_WORK / merge queue", 1, FirstUnitAlways, [0x0113, 0x011b, 0x011c], None),
    s!(9, "AI live-clock decide (halt_clock::decide, only when joint_19)", 19, Free, [0x1243], None),
    s!(10, "AI deciding queue (queue 2, only when ai_payments::extended)", 19, OwnRoom, [0x1219], Some(QueueId::AiDeciding)),
    s!(11, "rating scan (only while RATING_SET is accepted)", 1, FirstUnitAlways, [0x0708], None),
    s!(12, "champion daily pass (champions::scan)", 17, FirstUnitAlways, [0x1426, 0x1401], None),
    s!(13, "pTDH grant scan (0x081b) and vote scan (0x0612)", 1, FirstUnitAlways, [0x0811, 0x081b, 0x081c, 0x081d], None),
    s!(14, "off-roster best-effort walk", 1, BestEffort, [], None),
    s!(15, "roster scan", 1, FirstUnitAlways, [], None),
    s!(16, "attest clean-up, Ethereum head clean-up (13), marks clean-up (13)", 1, FirstUnitAlways, [0x0d0c, 0x0e10, 0x0928], None),
    s!(17, "(native membership only) expiry queue again", 1, FirstUnitAlways, [0x1101, 0x1102, 0x1104], Some(QueueId::Expiry)),
    s!(18, "pTDH grant settle (ptdh::settle::run)", 1, FirstUnitAlways, [0x0811, 0x081b], None),
    s!(19, "import share", 1, FirstUnitAlways, [], None),
    s!(20, "market queue (queue 4, ORDER_END items)", 14, FirstUnitAlways, [0x1101, 0x1102, 0x1104], Some(QueueId::Market)),
    s!(21, "payment migration (ai_payments::legacy::run)", 19, FirstUnitAlways, [0x1214], None),
    s!(22, "AI reclaim queue (queue 16, up to 41 items, live time)", 19, FirstUnitAlways, [0x1204, 0x121a, 0x1205], Some(QueueId::AiReclaim)),
];

/// The system steps that run at `rule`, in order. `native_membership` is **open** for rule 19 (spec section 2 note): when true step 6 does not run at its
/// place and step 17 does; when false step 17 does not run.
pub fn system_order(rule: u32, native_membership: bool) -> Vec<&'static SystemStep> {
    SYSTEM_STEPS
        .iter()
        .filter(|s| s.min_rule <= rule)
        .filter(|s| match s.n {
            6 => !native_membership,
            17 => native_membership,
            _ => true,
        })
        .collect()
}

/// The stages that run at `rule`, in order.
pub fn stage_order(rule: u32) -> Vec<&'static StageInfo> {
    STAGES.iter().filter(|s| s.min_rule <= rule).collect()
}

/// System work budget: `systemWorkBps x TXS RU max / 10,000` (key 0x0801 = 1,000, TXS RU max 20,000,000: 2,000,000).
pub fn system_budget(txs_ru_max: u64, system_work_bps: u64) -> u64 {
    (txs_ru_max as u128 * system_work_bps as u128 / 10_000) as u64
}

/// Room of the AI deciding queue: `min(left, TXS RU max x systemWorkBps x deadlineWorkBps / 1e8)`.
pub fn deadline_room(left: u64, txs_ru_max: u64, system_work_bps: u64, deadline_work_bps: u64) -> u64 {
    let own = (txs_ru_max as u128 * system_work_bps as u128 * deadline_work_bps as u128 / 100_000_000) as u64;
    left.min(own)
}

/// Remaining system budget. A step takes what the steps before left, and its first unit always runs, so it can overshoot by one unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Budget {
    pub total: u64,
    pub used: u64,
}

impl Budget {
    pub fn new(total: u64) -> Self {
        Budget { total, used: 0 }
    }
    pub fn left(&self) -> u64 {
        self.total.saturating_sub(self.used)
    }
    /// Take `available` units of `unit_cost` each. With `first_unit_always` the first unit runs even over the budget; a step with no first unit (the
    /// off-roster walk) runs only the units that fit. Returns the units run; `used` grows by their cost.
    pub fn take_units(&mut self, unit_cost: u64, available: u64, first_unit_always: bool) -> u64 {
        let mut n = 0;
        while n < available {
            let fits = self.used.saturating_add(unit_cost) <= self.total;
            if !(fits || (n == 0 && first_unit_always)) {
                break;
            }
            self.used = self.used.saturating_add(unit_cost);
            n += 1;
        }
        n
    }
    /// Charge a cost already spent (for example the standing seed: 2,000 RU per day filled).
    pub fn charge(&mut self, ru: u64) {
        self.used = self.used.saturating_add(ru);
    }
}

// ---- the runner ----

/// A step result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StepOutcome {
    /// Ran; `used` RU were drawn from the system budget (0 for a free or non-system step).
    Done { used: u64 },
    /// The step's own condition says nothing to do (for example no CurrencySwitch).
    NotApplicable,
    /// Not implemented: the run stops cleanly with this reason.
    Unsupported(String),
}

/// What a block run hands each hook.
pub struct Ctx<'a> {
    pub rule: u32,
    pub native_membership: bool,
    pub budget: &'a mut Budget,
}

/// One method per stage and one for system steps. Every default is `Unsupported`: a hook set that implements nothing stops at slot processing.
pub trait BlockHooks {
    fn stage(&mut self, info: &StageInfo, _ctx: &mut Ctx) -> StepOutcome {
        StepOutcome::Unsupported(format!("rule 15..19 end of block: stage `{}` is not implemented", info.name))
    }
    fn system_step(&mut self, step: &SystemStep, _ctx: &mut Ctx) -> StepOutcome {
        StepOutcome::Unsupported(format!("rule 15..19 end of block: system step {} `{}` is not implemented", step.n, step.name))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Trace {
    Stage(Stage),
    System(u8),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockRun {
    pub trace: Vec<(Trace, StepOutcome)>,
    pub system_used: u64,
}

/// Run one block at `rule`: stages in order; at [`Stage::SystemWork`] the system steps of [`system_order`]. Returns `Err("unsupported: ...")` at the first
/// `Unsupported` outcome (the trace so far is lost on purpose: a partial block is never a result).
pub fn run_block(rule: u32, native_membership: bool, txs_ru_max: u64, system_work_bps: u64, hooks: &mut dyn BlockHooks) -> Result<BlockRun, String> {
    let mut budget = Budget::new(system_budget(txs_ru_max, system_work_bps));
    let mut trace = vec![];
    for info in stage_order(rule) {
        if info.stage == Stage::SystemWork {
            for step in system_order(rule, native_membership) {
                let mut ctx = Ctx { rule, native_membership, budget: &mut budget };
                let out = hooks.system_step(step, &mut ctx);
                if let StepOutcome::Unsupported(r) = &out {
                    return Err(format!("unsupported: {r}"));
                }
                trace.push((Trace::System(step.n), out));
            }
            continue;
        }
        let mut ctx = Ctx { rule, native_membership, budget: &mut budget };
        let out = hooks.stage(info, &mut ctx);
        if let StepOutcome::Unsupported(r) = &out {
            return Err(format!("unsupported: {r}"));
        }
        trace.push((Trace::Stage(info.stage), out));
    }
    Ok(BlockRun { trace, system_used: budget.used })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ns(rule: u32, native: bool) -> Vec<u8> {
        system_order(rule, native).iter().map(|s| s.n).collect()
    }

    #[test]
    fn steps_are_numbered_0_to_22_in_order() {
        assert!(SYSTEM_STEPS.iter().enumerate().all(|(i, s)| s.n as usize == i));
    }

    #[test]
    fn rule_19_order_without_native_membership() {
        // all but 17
        let expect: Vec<u8> = (0..=22).filter(|n| *n != 17).collect();
        assert_eq!(ns(19, false), expect);
        // the AI steps 9, 10, 21, 22 and the standing seed 3 sit in the order the code runs them
        let o = ns(19, false);
        let pos = |n: u8| o.iter().position(|x| *x == n).unwrap();
        assert!(pos(2) < pos(3) && pos(3) < pos(4), "standing seed after the switch deletion, before the settle");
        assert!(pos(8) < pos(9) && pos(9) < pos(10) && pos(10) < pos(11), "AI decide right after MERGE_WORK");
        assert!(pos(20) < pos(21) && pos(21) < pos(22), "payment migration and reclaim after the market queue");
    }

    #[test]
    fn native_membership_moves_the_expiry_queue_to_17() {
        let o = ns(19, true);
        assert!(!o.contains(&6) && o.contains(&17));
        assert_eq!(o.len(), 22);
        assert!(o.iter().position(|n| *n == 17).unwrap() > o.iter().position(|n| *n == 16).unwrap());
        assert_eq!(*SYSTEM_STEPS[17].queue.as_ref().unwrap(), QueueId::Expiry);
    }

    #[test]
    fn earlier_rules_drop_the_later_steps() {
        // rule 15: no standing seed (19), AI (19), champions (17), payment migration, reclaim; market queue (14) yes; fence (12) yes
        let o = ns(15, false);
        for gone in [3u8, 9, 10, 12, 21, 22, 17] {
            assert!(!o.contains(&gone), "step {gone} must not run at rule 15");
        }
        assert!(o.contains(&0) && o.contains(&20) && o.contains(&6));
        // rule 17 adds the champion pass only
        assert!(ns(17, false).contains(&12) && !ns(17, false).contains(&3));
        assert!(ns(18, false).contains(&12) && !ns(18, false).contains(&9));
    }

    #[test]
    fn stages_by_rule() {
        let names = |r| stage_order(r).iter().map(|s| s.stage).collect::<Vec<_>>();
        assert!(!names(13).contains(&Stage::MarketClear));
        assert!(names(14).contains(&Stage::MarketClear) && !names(14).contains(&Stage::PoolClear));
        let n = names(19);
        assert_eq!(n.len(), 13);
        let pos = |s: Stage| n.iter().position(|x| *x == s).unwrap();
        assert!(pos(Stage::Txs) < pos(Stage::MarketClear));
        assert!(pos(Stage::MarketClear) < pos(Stage::PoolClear));
        assert!(pos(Stage::PoolClear) < pos(Stage::AwardsBlockEnd));
        assert!(pos(Stage::AwardsBlockEnd) < pos(Stage::FeesEndOfBlock) && pos(Stage::FeesEndOfBlock) < pos(Stage::RandaoBlockEnd));
        assert!(pos(Stage::RandaoBlockEnd) < pos(Stage::HistoryLeaf) && pos(Stage::HistoryLeaf) < pos(Stage::Commitment));
    }

    #[test]
    fn budgets_from_the_spec() {
        assert_eq!(system_budget(20_000_000, 1_000), 2_000_000);
        // deadlineWorkBps 3,000 -> 600,000 RU
        assert_eq!(deadline_room(2_000_000, 20_000_000, 1_000, 3_000), 600_000);
        assert_eq!(deadline_room(100, 20_000_000, 1_000, 3_000), 100);
    }

    #[test]
    fn first_unit_always_runs_and_may_overshoot() {
        let mut b = Budget::new(10);
        assert_eq!(b.take_units(25, 4, true), 1);
        assert_eq!((b.used, b.left()), (25, 0));
        // the next step starts with nothing left: its first unit still runs
        assert_eq!(b.take_units(7, 3, true), 1);
        // the best-effort walk has no first unit
        let mut c = Budget::new(10);
        assert_eq!(c.take_units(25, 4, false), 0);
        assert_eq!(c.used, 0);
        // units that fit
        let mut d = Budget::new(100);
        assert_eq!(d.take_units(30, 10, true), 3);
        assert_eq!(d.used, 90);
    }

    #[test]
    fn the_47_entry_example_of_the_day_roll_budget_shape() {
        // docs/EXECUTOR.md (V20): 47 x 42,400 = 1,992,800 fit in 2,000,000 with the first-unit rule: the 48th does not fit.
        let mut b = Budget::new(system_budget(20_000_000, 1_000));
        assert_eq!(b.take_units(42_400, 1_024, true), 47);
        assert_eq!(b.used, 1_992_800);
    }

    #[derive(Default)]
    struct Rec {
        seen: Vec<String>,
        stop_at_stage: Option<Stage>,
    }
    impl BlockHooks for Rec {
        fn stage(&mut self, info: &StageInfo, _: &mut Ctx) -> StepOutcome {
            if self.stop_at_stage == Some(info.stage) {
                return StepOutcome::Unsupported(format!("stage `{}`", info.name));
            }
            self.seen.push(format!("stage:{}", info.name));
            StepOutcome::Done { used: 0 }
        }
        fn system_step(&mut self, step: &SystemStep, ctx: &mut Ctx) -> StepOutcome {
            self.seen.push(format!("sys:{}", step.n));
            let used = ctx.budget.take_units(300_000, 1, true) * 300_000;
            StepOutcome::Done { used }
        }
    }

    #[test]
    fn runner_visits_everything_in_order() {
        let mut r = Rec::default();
        let run = run_block(19, false, 20_000_000, 1_000, &mut r).unwrap();
        assert_eq!(r.seen.len(), 12 + 22);
        assert_eq!(r.seen[0], "stage:slot processing");
        assert_eq!(r.seen[1], "stage:header and body checks, RANDAO mix");
        assert!(r.seen[2].starts_with("sys:0"));
        assert_eq!(run.system_used, 22 * 300_000);
        assert_eq!(r.seen.last().unwrap(), "stage:commitment");
    }

    #[test]
    fn default_hooks_stop_cleanly_at_slot_processing() {
        struct None_;
        impl BlockHooks for None_ {}
        let e = run_block(19, false, 20_000_000, 1_000, &mut None_).unwrap_err();
        assert!(e.starts_with("unsupported: "), "{e}");
        assert!(e.contains("slot processing"));
    }

    #[test]
    fn an_unimplemented_stage_stops_the_block() {
        let mut r = Rec { stop_at_stage: Some(Stage::PoolClear), ..Default::default() };
        let e = run_block(19, false, 20_000_000, 1_000, &mut r).unwrap_err();
        assert!(e.contains("pool clearing"));
        // but at rule 18 there is no pool step
        let mut r = Rec { stop_at_stage: Some(Stage::PoolClear), ..Default::default() };
        assert!(run_block(18, false, 20_000_000, 1_000, &mut r).is_ok());
    }
}
