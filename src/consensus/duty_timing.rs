//! Pure duty timing of the proposer (spec DUTIES.md 2.7, 2.9, 7.4; "PR 65 notes"). No clock reads: every function takes
//! `now_ms` and the slot start as arguments, so a full-mode validator can drive it from any scheduler.
//!
//! Tags: [BIN] decoded from the binary, [INF] inferred (listed in `docs/FORKCHOICE-RUST.md`). Net timing model
//! (DUTIES 2.9): `t0 = slot_start(s)`; pre-step state at `t0 - 2000`; the primary builds at the first duty pass in
//! `[t0, t0 + 500]` and skips the slot if the first pass is later; a backup (rule >= 4) only when no block of the slot
//! is known, in `[t0 + 15000, t0 + 17000)`, all ranks in the same window (no stagger: the rank byte is always 0);
//! at most 5 build attempts, the last one from empty contents.

/// Constants of the rules in force (`Rules+0x368`, `+0x36c`, `+0x370`; `Proposer::new`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timing {
    pub slot_ms: u64,
    /// `Proposer+0x720`: pre-step lead [BIN].
    pub pre_step_lead_ms: u64,
    /// `blockSendMs`: a latest-start limit for the primary, not a send delay [BIN].
    pub block_send_ms: u64,
    /// `backupDelayMs`: 0 before rule 4 (no backup), 15000 from rule 4 [BIN].
    pub backup_delay_ms: u64,
    pub vote_deadline_ms: u64,
    /// Extra wait when the "hold" flag is set (`backup_call`, 2.7) [BIN].
    pub hold_extension_ms: u64,
    /// `Proposer+0x728`: vote-selection wall budget per build round [BIN].
    pub vote_budget_ms: u64,
}
impl Default for Timing {
    fn default() -> Self {
        Timing { slot_ms: 30_000, pre_step_lead_ms: 2_000, block_send_ms: 500, backup_delay_ms: 15_000, vote_deadline_ms: 17_000, hold_extension_ms: 1_000, vote_budget_ms: 200 }
    }
}

/// Rounds of `Proposer::build` (loop counter compared with 4, 0x102b7d619) [BIN].
pub const MAX_BUILD_ATTEMPTS: u8 = 5;

/// Time the pre-step state is computed from: `slot_start - 2000`, saturating at 0 (0x102b964f6).
pub fn pre_step_time(slot_start_ms: u64, t: &Timing) -> u64 {
    slot_start_ms.saturating_sub(t.pre_step_lead_ms)
}

/// True from `T = slot_start - 2000` on: the `Ahead` state (state stepped to the next slot on the current head) should be
/// computed. It is a state precompute, nothing is built or published before the slot.
pub fn pre_step_due(now_ms: u64, next_slot_start_ms: u64, t: &Timing) -> bool {
    now_ms >= pre_step_time(next_slot_start_ms, t)
}

/// What a primary proposer does at a duty pass at `now_ms` for the slot starting at `slot_start_ms`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Primary {
    /// Before `t0`: nothing to build yet (the pre-step may run, see [`pre_step_due`]).
    NotYet,
    /// First pass in `[t0, t0 + blockSendMs]`: build at once and publish at once (no sleep to `t0 + 500`).
    Build,
    /// `now > t0 + 500` on the primary path: progress-log note 5, the slot is skipped as primary.
    SkipLate,
}

/// `cmp [ctx+0x128], rcx; jbe` at 0x102b960e8: late iff `now > slot_start + blockSendMs` [BIN].
pub fn primary_action(now_ms: u64, slot_start_ms: u64, t: &Timing) -> Primary {
    if now_ms < slot_start_ms {
        Primary::NotYet
    } else if now_ms > slot_start_ms + t.block_send_ms {
        Primary::SkipLate
    } else {
        Primary::Build
    }
}

/// Stand-in for the arrival stamp of a block event (FINALITY 15.10.7). The store never reads a clock for it: the caller
/// stamps `NewBlock+0x78` (arrival, ms; for gossip the receipt time on the node's clock [INF]) and `+0x122` (the proposer's
/// backup flag, sent on the wire [INF]). Where only the slot is known, the earliest moment the duty timing lets the block
/// leave is the best stand-in: a primary block starts building in `[t0, t0 + blockSendMs]` (modelled at the late edge,
/// `t0 + blockSendMs`), a backup block is published from `t0 + backupDelayMs` (`t0 + backupDelayMs + holdExtensionMs` with
/// the hold flag, 2.7). Network latency is not modelled. [INF]
pub fn modelled_arrival_ms(slot_start_ms: u64, backup: bool, hold: bool, t: &Timing) -> u64 {
    if backup {
        slot_start_ms + t.backup_delay_ms + if hold { t.hold_extension_ms } else { 0 }
    } else {
        slot_start_ms + t.block_send_ms
    }
}

/// Lowest `offset` at which a backup block earns the proposer boost: `backupDelayMs - blockSendMs` (DUTIES 7.5, FINALITY
/// 15.9 item 3), 14,500 ms with the shipped constants. A backup block published on time ([`backup_call`] says `Go`) is
/// always at or above it.
pub fn backup_boost_floor_ms(t: &Timing) -> u64 {
    t.backup_delay_ms.saturating_sub(t.block_send_ms)
}

/// Input of `backup_call` (0x102b794e0), the 0x22-byte record of 2.7. The rank byte is always 0 [BIN], so it is not an
/// input here.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BackupIn {
    /// now - slot_start, ms.
    pub elapsed_ms: u64,
    /// now - max(snapshot+0x1a8, snapshot+0x1b0), ms; more than `2 * slot_ms` behind is code 1.
    pub lag_ms: u64,
    /// `+0x1c`: the node's horizon passed `slot_start + backupDelayMs`, so a missing primary block is really missing.
    pub primary_missing: bool,
    /// `+0x1d`: "off" flag.
    pub off: bool,
    /// `+0x1e`: some block of the slot is already in the tree.
    pub block_here: bool,
    /// `+0x1f`: hold (set when `backup_turn` returns Some).
    pub hold: bool,
    /// `+0x20`: network ready (armed and last slot < slot).
    pub net_ready: bool,
}

/// `backup_call` result codes [BIN]; the numeric code is kept for the conformance vectors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Backup {
    /// 9: `backupDelayMs == 0`, no backups (rules before 4).
    NoBackups,
    /// 7: wait.
    Wait,
    /// 10: off flag.
    Off,
    /// 3: elapsed >= voteDeadlineMs.
    TooLate,
    /// 0: a block of the slot is already here.
    BlockHere,
    /// 1: observed lag more than 2 slots.
    Lagging,
    /// 2: network not ready.
    NotReady,
    /// 4 (`4 + 4*k` with k = 0): publish a backup block now.
    Go,
}
impl Backup {
    pub fn code(self) -> u8 {
        match self {
            Backup::NoBackups => 9,
            Backup::Wait => 7,
            Backup::Off => 10,
            Backup::TooLate => 3,
            Backup::BlockHere => 0,
            Backup::Lagging => 1,
            Backup::NotReady => 2,
            Backup::Go => 4,
        }
    }
}

/// The order of the tests is the order of 2.7: 9, 7 (before the delay), 10, 3, 7 (primary not known missing), 0,
/// 7 (hold and before delay + 1000), 1, 2, go. There is no rank stagger: all backups share `[15000, 17000)` ms
/// (`[16000, 17000)` when the hold flag is set).
pub fn backup_call(i: &BackupIn, t: &Timing) -> Backup {
    if t.backup_delay_ms == 0 {
        return Backup::NoBackups;
    }
    if i.elapsed_ms < t.backup_delay_ms {
        return Backup::Wait;
    }
    if i.off {
        return Backup::Off;
    }
    if i.elapsed_ms >= t.vote_deadline_ms {
        return Backup::TooLate;
    }
    if !i.primary_missing {
        return Backup::Wait;
    }
    if i.block_here {
        return Backup::BlockHere;
    }
    if i.hold && i.elapsed_ms < t.backup_delay_ms + t.hold_extension_ms {
        return Backup::Wait;
    }
    if i.lag_ms > 2 * t.slot_ms {
        return Backup::Lagging;
    }
    if !i.net_ready {
        return Backup::NotReady;
    }
    Backup::Go
}

/// Next time the proposer duty asks to run (`Proposer+0x730`, 2.9): `min(T_next, backup_time, ahead_release)` where
/// `T_next = slot_start(s+1) - 2000` while `now < T_next`, else `min(slot_start(s+1), now + 1)` (run again at the next
/// pass). `backup_time` is the armed `slot_start + backupDelayMs` of a backup turn; `ahead_release` is never set in
/// 0.27.1. How the scheduler uses the value (sleep bound or poll interval) is [INF]/open.
pub fn next_wake_ms(now_ms: u64, next_slot_start_ms: u64, backup_time_ms: Option<u64>, ahead_release_ms: Option<u64>, t: &Timing) -> u64 {
    let t_next = pre_step_time(next_slot_start_ms, t);
    let cand = if now_ms < t_next { t_next } else { next_slot_start_ms.min(now_ms + 1) };
    [Some(cand), backup_time_ms, ahead_release_ms].into_iter().flatten().min().unwrap_or(cand)
}

/// One round of `Proposer::build` (2.9): rounds 0..=3 build the contents and retry with the refused item dropped;
/// round 4 starts from empty contents and is the last.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Round {
    pub index: u8,
    pub from_empty: bool,
}

pub fn round(index: u8) -> Option<Round> {
    (index < MAX_BUILD_ATTEMPTS).then_some(Round { index, from_empty: index == MAX_BUILD_ATTEMPTS - 1 })
}

/// Drive the build rounds: `attempt` builds and executes one round (the caller keeps the list of items to leave out and
/// clears it when `round.from_empty`); `Ok` ends the loop, `Err` starts the next round. After the fifth failing round
/// the last error is returned; at most 5 attempts are ever made. Returns the result and the attempts used.
pub fn build_rounds<T, E>(mut attempt: impl FnMut(Round) -> Result<T, E>) -> Result<(T, u8), E> {
    let mut last = None;
    for i in 0..MAX_BUILD_ATTEMPTS {
        let r = round(i).expect("index below the bound");
        match attempt(r) {
            Ok(v) => return Ok((v, i + 1)),
            Err(e) => last = Some(e),
        }
    }
    Err(last.expect("at least one attempt"))
}

#[cfg(test)]
mod tests {
    use super::*;
    const T0: u64 = 1_794_571_200_000 + 30_000 * 7;

    #[test]
    fn pre_step_two_seconds_before_the_slot() {
        let t = Timing::default();
        assert_eq!(pre_step_time(T0, &t), T0 - 2000);
        assert!(!pre_step_due(T0 - 2001, T0, &t));
        assert!(pre_step_due(T0 - 2000, T0, &t));
        assert_eq!(pre_step_time(1500, &t), 0); // saturating
    }

    #[test]
    fn primary_builds_in_the_first_pass_up_to_500_ms_else_skips() {
        let t = Timing::default();
        assert_eq!(primary_action(T0 - 1, T0, &t), Primary::NotYet);
        assert_eq!(primary_action(T0, T0, &t), Primary::Build);
        assert_eq!(primary_action(T0 + 500, T0, &t), Primary::Build);
        assert_eq!(primary_action(T0 + 501, T0, &t), Primary::SkipLate);
    }

    #[test]
    fn backup_window_has_no_stagger() {
        let t = Timing::default();
        let base = BackupIn { primary_missing: true, net_ready: true, ..Default::default() };
        let at = |ms: u64, f: &dyn Fn(&mut BackupIn)| {
            let mut i = BackupIn { elapsed_ms: ms, ..base };
            f(&mut i);
            backup_call(&i, &t)
        };
        assert_eq!(at(14_999, &|_| {}), Backup::Wait);
        assert_eq!(at(15_000, &|_| {}), Backup::Go);
        assert_eq!(at(16_999, &|_| {}), Backup::Go);
        assert_eq!(at(17_000, &|_| {}), Backup::TooLate);
        // hold shifts the start to 16000
        assert_eq!(at(15_999, &|i| i.hold = true), Backup::Wait);
        assert_eq!(at(16_000, &|i| i.hold = true), Backup::Go);
        // other gates
        assert_eq!(at(15_500, &|i| i.block_here = true), Backup::BlockHere);
        assert_eq!(at(15_500, &|i| i.primary_missing = false), Backup::Wait);
        assert_eq!(at(15_500, &|i| i.off = true), Backup::Off);
        assert_eq!(at(15_500, &|i| i.net_ready = false), Backup::NotReady);
        assert_eq!(at(15_500, &|i| i.lag_ms = 60_001), Backup::Lagging);
        assert_eq!(at(15_500, &|i| i.lag_ms = 60_000), Backup::Go);
        // before rule 4
        assert_eq!(backup_call(&BackupIn { elapsed_ms: 15_500, ..base }, &Timing { backup_delay_ms: 0, ..t }), Backup::NoBackups);
        assert_eq!([Backup::NoBackups, Backup::Wait, Backup::Off, Backup::TooLate, Backup::BlockHere, Backup::Lagging, Backup::NotReady, Backup::Go].map(Backup::code), [9, 7, 10, 3, 0, 1, 2, 4]);
    }

    /// FINALITY 15.10.7: arrival and the backup flag are block-event inputs. The stand-in stamps of a block made on time
    /// earn (backup) or keep (primary) the proposer boost in the store, and the earliest backup stamp is the Go time.
    #[test]
    fn modelled_arrival_matches_the_store_boost_rules() {
        use crate::consensus::fc_store::{Event, NewBlock, Params, Store};
        use crate::consensus::finality::Checkpoint;
        let t = Timing::default();
        let p = Params::default();
        let cp = Checkpoint { epoch: 0, root: [1; 32] };
        let blk = |root: u8, backup: bool, hold: bool| NewBlock {
            root: [root; 32],
            parent: [1; 32],
            slot: 5,
            backup,
            arrival_ms: modelled_arrival_ms(p.slot_start_ms(5), backup, hold, &t),
            justified: cp,
            finalized: cp,
            unrealized_justified: cp,
            unrealized_finalized: cp,
            evidence: vec![],
        };
        let store = || {
            let mut s = Store::new(p, [1; 32], 0).unwrap();
            s.apply(Event::Tick { now_ms: p.slot_start_ms(5) });
            s
        };
        assert_eq!(modelled_arrival_ms(T0, false, false, &t), T0 + 500);
        assert_eq!(modelled_arrival_ms(T0, true, false, &t), T0 + 15_000);
        assert_eq!(modelled_arrival_ms(T0, true, true, &t), T0 + 16_000);
        assert_eq!(backup_boost_floor_ms(&t), 14_500);
        // the earliest backup arrival is the first time `backup_call` says Go, and it is above the boost floor
        let go = |ms| backup_call(&BackupIn { elapsed_ms: ms, primary_missing: true, net_ready: true, ..Default::default() }, &t);
        assert_eq!(go(modelled_arrival_ms(0, true, false, &t)), Backup::Go);
        assert!(modelled_arrival_ms(0, true, false, &t) >= backup_boost_floor_ms(&t));
        for (backup, hold) in [(false, false), (true, false), (true, true)] {
            let mut s = store();
            s.apply(Event::Block(Box::new(blk(2, backup, hold))));
            assert_eq!(s.boost_root(), Some([2; 32]), "backup {backup} hold {hold}");
        }
    }

    #[test]
    fn wake_is_the_earliest_of_the_candidates() {
        let t = Timing::default();
        let next = T0 + 30_000;
        assert_eq!(next_wake_ms(T0, next, None, None, &t), next - 2000);
        assert_eq!(next_wake_ms(T0, next, Some(T0 + 15_000), None, &t), T0 + 15_000);
        assert_eq!(next_wake_ms(next - 1500, next, None, None, &t), next - 1499); // last 2 s: next pass
        assert_eq!(next_wake_ms(next - 1, next, None, None, &t), next);
    }

    #[test]
    fn at_most_five_attempts_the_last_from_empty() {
        let mut seen = vec![];
        let r: Result<((), u8), &str> = build_rounds(|r| {
            seen.push((r.index, r.from_empty));
            Err("refused")
        });
        assert_eq!(r, Err("refused"));
        assert_eq!(seen, vec![(0, false), (1, false), (2, false), (3, false), (4, true)]);
        // success on round 3 stops the loop
        let ok: Result<(u8, u8), ()> = build_rounds(|r| if r.index == 2 { Ok(r.index) } else { Err(()) });
        assert_eq!(ok, Ok((2, 3)));
        assert!(round(5).is_none());
    }
}
