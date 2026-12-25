//! Daily-roll hook of the forward executor (rule 7, validator 0.29.0; docs/EXECUTOR.md "Day roll").
//!
//! What a chain day does besides the settlement walk and the roster scan, as far as the spec pins it (STATE-TRANSITION V39.3, V40, V53, V54, V71.5):
//!
//! * the kind-1 `TdhDailyApply` item of day D sets `0001` (applied day = D). That is `state_predict::tdh_items`, not this module. The system steps of the
//!   apply block still see the old applied day (the real scans start in the commit after the apply, V40: apply 46363, scans 46364), so this hook fires
//!   from the next block on (`prior` is the state before the block).
//! * the rating scan `0708` restarts while the applied day is above `finishedDay` and the binding scan `010d` is idle; per step it reads the rater
//!   (`0707`), prices the step at 14,100 + 3,700 x wallets and compares `cap::cap` with the rater's `0703.spent`; a rater over the cap gets a `0709`
//!   reduction job, which then runs one rating per step at 40,500 (`reduce_one`). Matters 1, 2 and 3 (matter 3 = the count `070a`, no job, [INF]).
//! * the vote scan `0612` (`decisions::scan::start`, V71.5) is written by the start gate and stepped one voter at a time.
//! * the TDH weights of the applied day (`TdhTables`, keyed by the applied day) price the roster scan and a rejoin; a day without a table is a named
//!   Gap here, never the old weight.
//!
//! Everything the spec does not pin is a named constant below (tagged [INF]) or a `RollGap` that `state_predict` turns into
//! `unsupported: day roll [name]: ...` (the executor stops there, with what is needed). `Guess::roll_no_jobs` (diagnostic only) skips the two job decisions
//! that need data the executor does not have.
use crate::exec::rec::{Principal, RaterBudget, Rating, Rd, Total, W};
use crate::hash::B32;
use crate::predict_sys::{key, Ov, TdhTables, SYSTEM_BUDGET};
use crate::rule7_meter as meter;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// First slot of rule 7 (schedule entry of V44; `execute.rs` activates it at 50,400). The rating scan / reduction / vote scan are not run before it.
pub const RULE7_FIRST_SLOT: u64 = crate::fork_table::SLOT_R7;
/// `day = DAY_BASE + (slot + DAY_SHIFT_SLOTS) / SLOTS_PER_DAY` (30 s slots, genesis at 12:00 UTC); equal to `consensus::model::day_of_slot` (test).
pub const DAY_BASE: u64 = 20_770;
pub const SLOTS_PER_DAY: u64 = 2_880;
pub const DAY_SHIFT_SLOTS: u64 = 1_440;
pub fn roll_day(slot: u64) -> u32 {
    (DAY_BASE + (slot + DAY_SHIFT_SLOTS) / SLOTS_PER_DAY) as u32
}

/// [INF] k = the `reads()` count of one vote-scan step: V54.5 leaves the `scan::unit_price` branch open; k = 1 gives 17,800, the number the spec uses
/// for the 25 reduction commits (V54.3 b). A different k changes the voters per commit only in commits with a large leftover.
pub const VOTE_SCAN_K: u64 = 1;
/// Block 46,451 (official answer key): a rater over its cap on matter 3 (a wave's REP) gets a 0709 job like on matters 1 and 2 (rater d1445798.., spent 596, cap 539, six wave ratings reduced).
/// This replaces the [INF, V40.4] reading "no 0709 job is ever for matter 3".
pub const MATTER3_HAS_JOBS: bool = true;
/// [INF, V39.3 / V40.4] matter 2 -> 3 sets `scanNext := 070a[3]` (the one-u32 family), matter 3 -> end rewrites `0708 := (scanDay 0, scanMatter 0, finishedDay := scanDay)`.
pub const MATTER_LAST: u8 = 3;
/// [BIN, V74.4] `reduce_one` / `lists::remove` never touch `updatedHeight` (neither the reduced rating nor the one moved into the freed slot): the code has no height argument.
/// (`Rating::enc` keeps the decoded `updated` word; `reduce_one_never_touches_updated_height` pins it.)
/// [BIN, V74.5] order of one system call at rules 6 and 7 (`native_membership`): lapse sweep, settle walk, faults, `010d` bindings, merge, **rating scan (0708 / 0709)**,
/// grant_scan, **vote_scan (0612 / 0611)**, hook, roster scan `0c16`, `attest::clean`, **`run_queue` (the daily apply)**, imports (`block_order`). It replaces the [INF]
/// "roll before the roster scan" of V39.3 F3: same place, now read from the binary.
pub const ROLL_BEFORE_ROSTER_SCAN: bool = true;
/// [INF, V74.5 open] does `items::run_queue` (the daily apply, the LAST system step of the call) take its first item when the budget left is 0? true: it takes it on
/// whatever is left, even nothing (the apply lands in its block, no slip); false: the apply slips by one block. Decided on the Mac by the block of the real apply
/// (`docs/EXECUTOR.md` Day roll, "run_queue switch"); `--guess roll-apply-slips` flips it at run time.
pub const RUN_QUEUE_TAKES_FIRST_ON_ZERO_BUDGET: bool = true;
/// [BIN 0.29.0] the job trigger is decoded (`vote_voter_plan`, `decisions::scan_job_mode`: no job iff not r13 and credit >= B); the scan step opens a 0611 job only when the voter's credit is below its budget.
pub const VOTE_JOB_TRIGGER_DECODED: bool = true;
/// [BIN, V74.5] `Rules::native_membership` is true at rules 6 and 7, `Rules::ptdh` false at rule 7 [INF]; `attest::clean` runs when the attest rules are on.
pub const RULE7_NATIVE_MEMBERSHIP: bool = true;
pub const RULE7_PTDH: bool = false;

/// [BIN, V74.5] `system::run_with_imports`: the ordered steps of one block. `votes_first` is `ptdh::scan::votes_first` (false unless `ptdh`).
pub fn block_order(native_membership: bool, ptdh: bool, votes_first: bool, agree_rules: bool, import_pending: bool) -> Vec<&'static str> {
    let mut o = vec!["lapse::sweep", "deletion_then_settle", "faults::raise"];
    if !native_membership {
        o.push("items::run_queue");
    }
    o.extend(["bindings::step", "bindings::merge::step", "ratings::scan::run_priced"]);
    if ptdh && votes_first {
        o.extend(["vote_scan", "grant_scan"]);
    } else {
        o.extend(["grant_scan", "vote_scan"]);
    }
    o.extend(["hook", "roster::scan_step"]);
    if agree_rules {
        o.push("attest::clean");
    }
    if native_membership {
        o.push("items::run_queue");
    }
    if ptdh {
        o.push("ptdh::settle::run");
    }
    if import_pending {
        o.push("import::step");
    }
    o
}
/// A step that reads the applied day sees the new day in the same block only if it runs after `items::run_queue`.
pub fn apply_seen_by(order: &[&str], step: &str) -> bool {
    match (order.iter().position(|s| *s == step), order.iter().position(|s| *s == "items::run_queue")) {
        (Some(a), Some(q)) => a > q,
        _ => false,
    }
}
/// [INF] does the daily apply slip a block: only when the switch says `run_queue` refuses its first item on a zero budget and nothing is left after `attest::clean`.
pub fn apply_slips(takes_first_on_zero_budget: bool, budget_left: u32) -> bool {
    !takes_first_on_zero_budget && budget_left == 0
}

/// [BIN, V74.1] `cap::cap` of the bound wallets that have a TDH leaf: one value per cluster (a repeated cluster counts once, the first value), summed; **no leaf = Ok(0)**.
/// The 2^59 clamp is `handlers::rating::check_5` only (`check5_clamp`), never the scan.
pub fn cap_of<K: Ord + Copy>(leaves: &[(K, u128)]) -> u128 {
    let mut by: BTreeMap<K, u128> = BTreeMap::new();
    for (c, v) in leaves {
        by.entry(*c).or_insert(*v);
    }
    by.values().sum()
}
pub const CHECK5_CLAMP: u128 = 1 << 59;
pub fn check5_clamp(cap: u128) -> u128 {
    cap.min(CHECK5_CLAMP)
}

/// [BIN, V74.2] the three outcomes of one vote item under a limit (they are not job phases): unchanged / rewritten smaller and non-zero / scaled to zero and removed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VoteItem {
    /// price 22,700 (w3 + w7); writes nothing but the 0611 cursor
    Unchanged,
    /// price 34,600 (w3 + w6); `votes::release`, put 0607, `entry::change` + put 0603 (0604 history inside), lower 0609 by |old| - |new| (`budget_store`), put 0611
    Shrunk,
    /// price 42,000 (w3 + w8); `votes::release`, `votes::remove` (0607, the 060e link, list fix-up), `entry::change` + 0603, lower 0609 by |old|, put 0611
    Removed,
}
/// new amount of a vote under a per-vote limit: sign(old) x min(|old|, limit) (cmov chain 0x103334ae9..0x103334bb0)
pub fn vote_new(old: i64, limit: i128) -> i64 {
    if (old.unsigned_abs() as i128) <= limit { old } else { (limit.max(0) as i64) * old.signum() }
}
pub fn vote_item(old: i64, new: i64) -> VoteItem {
    if new == old { VoteItem::Unchanged } else if new == 0 { VoteItem::Removed } else { VoteItem::Shrunk }
}
/// `scan::unit_price` last block 0x103334b94..bdb: w3 + (w7 | w6 | w8), Work table 2.
pub fn vote_item_price(item: VoteItem) -> u64 {
    let w = meter::work_rule7();
    w[3] + match item {
        VoteItem::Unchanged => w[7],
        VoteItem::Shrunk => w[6],
        VoteItem::Removed => w[8],
    }
}

/// [BIN, V74.3] the voter list behind `0612.voters`, maintained by the voter budget code: `budget_create` writes `060f[voters] = voter` and `voters + 1` (other fields copied);
/// `leave_list` swap-removes (the last voter moves into the freed slot, V76.2: also `scanNext := min(n - 1, scanNext)`, as `exec::decisions::leave_list`). 0612 absent = all-zero record = 0 voters.
pub fn voter_add<T: Clone>(rec: &VoteScan, list: &[T], voter: T) -> (VoteScan, Vec<T>) {
    let mut l = list.to_vec();
    l.push(voter);
    (VoteScan { voters: rec.voters + 1, ..rec.clone() }, l)
}
pub fn voter_leave<T: Clone>(rec: &VoteScan, list: &[T], slot: usize) -> (VoteScan, Vec<T>) {
    let mut l = list.to_vec();
    let last = l.pop().expect("a voter list with a leaving voter is not empty");
    if slot < l.len() {
        l[slot] = last;
    }
    (VoteScan { voters: rec.voters - 1, next: rec.next.min(rec.voters - 1), ..rec.clone() }, l)
}
/// `scan::start` (V74.3): (voters, scanDay = A, 1, scanNext = voters, finishedDay unchanged)
pub fn vote_scan_start_row(rec: &VoteScan, meta_day: u32) -> VoteScan {
    VoteScan { voters: rec.voters, scan_day: meta_day, matter: 1, next: rec.voters, finished_day: rec.finished_day }
}

/// A named stop: what the spec does not give (or the data folder lacks) to execute a roll step.
#[derive(Clone, Debug, PartialEq)]
pub struct RollGap {
    pub name: &'static str,
    pub need: String,
}
impl fmt::Display for RollGap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "day roll [{}]: {}", self.name, self.need)
    }
}
impl std::error::Error for RollGap {}
fn gap<T>(name: &'static str, need: impl Into<String>) -> Result<T, RollGap> {
    Err(RollGap { name, need: need.into() })
}

/// The exact files a day-D roll needs from the data folder (also the text of `execute`'s "no data: TDH weights" stop).
pub fn weights_need(day: u32) -> String {
    format!(
        "no TDH weights table for applied day {day}: need spec/data/tdh-account-weights-all-{day}.json (or tdh-account-weights-{day}.json), JSON {{\"day\": {day}, \"total_tdh\", \"weights\": {{address: identity_final}}}}, \
         derived by tools/tdh_derive_days.py --write-data {day} from the public Ethereum logs up to the cutoff block of day {day} (eth-logs-*.jsonl.gz, eth-boundaries-{day}-{day}.json, \
         eth-claim-totalmax-{day}-{day}.json, eth-floor-proofs[-wide]-{day}-{day}.json.gz); the same file prices the roster scan and a Rejoin of the day"
    )
}
/// The rating scan's `cap::cap` needs the day's TDH wallet leaves (69 bytes: wallet, cid, identity_final, wallet_final, n_wallets); the spec repo holds days 20785 and 20787..20790 (V96).
pub fn leaves_need(day: u32) -> String {
    format!(
        "cap::cap of the rating scan needs the TDH wallet leaves of applied day {day} (cid, identity_final, wallet_final, n_wallets per wallet; OPS-HANDLERS-4xx-9xx 12.1) as \
         spec/data/tdh-wallet-leaves-{day}.json (spec repo, format 1: hex leaves of 69 bytes; present for 20785 and 20787..20790; or the object form {{\"day\": {day}, \"leaves\": [{{\"wallet\", \"cid\", \"identity_final\", \"wallet_final\", \"n_wallets\"}}]}}) (the leaves under wallet_root of cycle-{day}.json; \
         tdh-account-weights-all-{day}.json holds only identity_final per wallet); `--guess roll-no-jobs` skips the decision (diagnostic, the first rater over its cap makes the root differ)"
    )
}

// ---- records ----

/// `0708` RatingScan, 25 value bytes (4 header + 21): raters1 u32, raters2 u32, scanDay u32, scanMatter u8, scanNext u32, finishedDay u32 (V37, V40.4, `predict_import`).
#[derive(Clone, Debug, PartialEq)]
pub struct RatingScan {
    pub raters1: u32,
    pub raters2: u32,
    pub scan_day: u32,
    pub matter: u8,
    pub next: u32,
    pub finished_day: u32,
}
impl RatingScan {
    pub fn dec(v: &[u8]) -> Option<RatingScan> {
        let mut r = Rd::val(v)?;
        Some(RatingScan { raters1: r.u32()?, raters2: r.u32()?, scan_day: r.u32()?, matter: r.u8()?, next: r.u32()?, finished_day: r.u32()? })
    }
    pub fn enc(&self) -> Vec<u8> {
        W::rec(0x0708).u32(self.raters1).u32(self.raters2).u32(self.scan_day).u8(self.matter).u32(self.next).u32(self.finished_day).done()
    }
}
/// `0612` VoteScan, 21 value bytes (V40.3 / V53.2): voters u32, scanDay u32, scanMatter u8, scanNext u32, finishedDay u32.
#[derive(Clone, Debug, PartialEq, Default)]
pub struct VoteScan {
    pub voters: u32,
    pub scan_day: u32,
    pub matter: u8,
    pub next: u32,
    pub finished_day: u32,
}
impl VoteScan {
    pub fn dec(v: &[u8]) -> Option<VoteScan> {
        let mut r = Rd::val(v)?;
        Some(VoteScan { voters: r.u32()?, scan_day: r.u32()?, matter: r.u8()?, next: r.u32()?, finished_day: r.u32()? })
    }
    pub fn enc(&self) -> Vec<u8> {
        W::rec(0x0612).u32(self.voters).u32(self.scan_day).u8(self.matter).u32(self.next).u32(self.finished_day).done()
    }
}
/// `0709` reduction job, 57 value bytes (V39.3): rater b32, matter u8, next u32 (ratings left, counting down), num u64 (low word of the cap), den u64 (the rater's spent).
#[derive(Clone, Debug, PartialEq)]
pub struct ReduceJob {
    pub rater: B32,
    pub matter: u8,
    pub next: u32,
    pub num: u64,
    pub den: u64,
}
impl ReduceJob {
    pub fn dec(v: &[u8]) -> Option<ReduceJob> {
        let mut r = Rd::val(v)?;
        Some(ReduceJob { rater: r.b32()?, matter: r.u8()?, next: r.u32()?, num: r.u64()?, den: r.u64()? })
    }
    pub fn enc(&self) -> Vec<u8> {
        W::rec(0x0709).raw(&self.rater).u8(self.matter).u32(self.next).u64(self.num).u64(self.den).done()
    }
}

/// `0611` vote reduction job, 97 value bytes (`typed::waves::VoteReduce::{to_fields, from_fields}` [BIN 0.29.0]; the 16 committed puts are 97 bytes): voter b32, decision b32, mode u8
/// (1 only moves the cursor, 2 reduces; `1 + (endedHeight < f2)`), next u32 (the voter's live votes left, counting down; created = 0609 f1), num u64 (the voter's credit, saturated to
/// u64), den u64 (0609 f0, the spent budget), start u64 (the block height that created it). Which b32 is the voter: the first (it equals the first b32 of the 0609 row and of the 0607 keys).
#[derive(Clone, Debug, PartialEq)]
pub struct VoteJob {
    pub voter: B32,
    pub decision: B32,
    pub mode: u8,
    pub next: u32,
    pub num: u64,
    pub den: u64,
    pub start: u64,
}
impl VoteJob {
    pub fn dec(v: &[u8]) -> Option<VoteJob> {
        let mut r = Rd::val(v)?;
        let j = VoteJob { voter: r.b32()?, decision: r.b32()?, mode: r.u8()?, next: r.u32()?, num: r.u64()?, den: r.u64()?, start: r.u64()? };
        (r.left() == 0).then_some(j)
    }
    pub fn enc(&self) -> Vec<u8> {
        W::rec(0x0611).raw(&self.voter).raw(&self.decision).u8(self.mode).u32(self.next).u64(self.num).u64(self.den).u64(self.start).done()
    }
}

// ---- the vote-scan start gate (V72.8 [BIN], corrects V71.5; vectors r7.scan_gate2) ----

/// `decisions::scan::start` gate: import completed, `votes_may_start` (true at rule 7), `010d.doneDay >= Meta day` (A = the applied day), `A > 0612.finishedDay`, `scanMatter == 0`.
/// `Rules::grant_scan_wait_ms` (0x0686) at its default.
pub const GRANT_SCAN_WAIT_MS: u64 = 7_200_000;
pub fn vote_scan_gate(may_start: bool, import_completed: bool, meta_day: u32, binding_done_day: u32, finished_day: u32, scan_matter: u8) -> bool {
    may_start && import_completed && binding_done_day >= meta_day && meta_day > finished_day && scan_matter == 0
}

// ---- wallet leaves (cap::cap) ----

#[derive(Clone, Debug, PartialEq)]
pub struct Leaf {
    pub cid: B32,
    pub identity_final: u64,
    pub wallet_final: u64,
    pub n_wallets: u8,
}
/// The TDH day lists this process holds for the tx executor (`TdhInputs::leaf_under`, official chain-exec/src/tdh.rs): `execute` sets them once from the data folder (`set_held_leaves`); the run of a node
/// that holds none leaves it empty and a 0x608 stops at its named gap. Process-global because `tx_exec` has no handle on the run's data folder.
static HELD_LEAVES: std::sync::Mutex<Option<std::sync::Arc<WalletLeaves>>> = std::sync::Mutex::new(None);
pub fn set_held_leaves(l: &WalletLeaves) { *HELD_LEAVES.lock().unwrap() = Some(std::sync::Arc::new(l.clone())); }
/// `tdh::as_read(leaf_under(day, root, a))` for wallet `a`: `Some(None)` = the day is held and `a` has no leaf; `None` = the day is not held. A leaf of more than 16 wallets reads alone: its cid is the lone cluster
/// of its wallet and its identity TDH its wallet TDH (`tdh::reads_alone`, `lone_cid`). Returns (cid, identity TDH).
pub fn held_leaf_as_read(day: u32, a: &[u8; 20]) -> Option<Option<(B32, u64)>> {
    let g = HELD_LEAVES.lock().unwrap();
    let l = g.as_ref()?.day(day)?.get(a).cloned();
    Some(l.map(|l| if l.n_wallets > 16 { (crate::exec::ids::tdh_cid(&[*a]).unwrap_or(l.cid), l.wallet_final) } else { (l.cid, l.identity_final) }))
}
/// `cap::cap_wallets_on` over the node's held day lists (`set_held_leaves`): None when the day's list is not held.
pub fn held_cap(day: u32, bound: &[[u8; 20]]) -> Option<u128> {
    let g = HELD_LEAVES.lock().unwrap();
    g.as_ref()?.cap(day, bound)
}
/// TDH wallet leaves by applied day: `tdh-wallet-leaves-<day>.json` of the data folder (`parse_meta`: the spec repo's `format: 1` hex leaves of V96, or the older object form).
#[derive(Clone, Debug, Default)]
pub struct WalletLeaves {
    days: BTreeMap<u32, BTreeMap<[u8; 20], Leaf>>,
    unverified: BTreeSet<u32>,
    /// Days defined by the validator's own list (a file or the bundled one).
    own: BTreeSet<u32>,
}
impl WalletLeaves {
    pub fn insert_day(&mut self, day: u32, leaves: BTreeMap<[u8; 20], Leaf>) {
        self.days.insert(day, leaves);
    }
    pub fn has_day(&self, day: u32) -> bool {
        self.days.contains_key(&day)
    }
    /// The leaves of a day, if loaded.
    pub fn day(&self, day: u32) -> Option<&BTreeMap<[u8; 20], Leaf>> {
        self.days.get(&day)
    }
    /// True when the day's leaves are the validator's own list.
    pub fn is_own(&self, day: u32) -> bool {
        self.own.contains(&day)
    }
    /// True when the day's file says its leaves do NOT hash to the chain's wallet_root (derived_not_checked_against_chain; a root that then differs may be this table's fault).
    pub fn is_unverified(&self, day: u32) -> bool {
        self.unverified.contains(&day)
    }
    pub fn days(&self) -> Vec<u32> {
        self.days.keys().copied().collect()
    }
    pub fn parse(json: &str) -> anyhow::Result<(u32, BTreeMap<[u8; 20], Leaf>)> {
        let (d, m, _) = WalletLeaves::parse_meta(json)?;
        Ok((d, m))
    }
    /// Both file shapes: the spec repo's `format: 1` (`leaf_bytes: 69`, each leaf one hex string `wallet[20] | cid[32] | u64 BE identity_final | u64 BE wallet_final | u8 n_wallets`,
    /// V96, `spec/data/tdh-wallet-leaves-<day>.json`) and the older object form. The third value is `Some(true)` only when the file says `matches_chain_wallet_root: true`
    /// (days 20787..20790 say false: derived from public Ethereum data, NOT equal to the chain's wallet_root, so they are never treated as verified).
    pub fn parse_meta(json: &str) -> anyhow::Result<(u32, BTreeMap<[u8; 20], Leaf>, Option<bool>)> {
        let v: serde_json::Value = serde_json::from_str(json)?;
        let day = v["day"].as_u64().ok_or_else(|| anyhow::anyhow!("leaves file: no day"))? as u32;
        let verified = v["matches_chain_wallet_root"].as_bool();
        let mut m = BTreeMap::new();
        for l in v["leaves"].as_array().ok_or_else(|| anyhow::anyhow!("leaves file: no leaves"))? {
            if let Some(h) = l.as_str() {
                let b = hex::decode(h.trim_start_matches("0x"))?;
                anyhow::ensure!(b.len() == 69, "leaves file: leaf of {} bytes, want 69", b.len());
                let wallet: [u8; 20] = b[..20].try_into().unwrap();
                let cid: B32 = b[20..52].try_into().unwrap();
                let u = |a: usize| u64::from_be_bytes(b[a..a + 8].try_into().unwrap());
                m.insert(wallet, Leaf { cid, identity_final: u(52), wallet_final: u(60), n_wallets: b[68] });
                continue;
            }
            let wallet: [u8; 20] = hex::decode(l["wallet"].as_str().unwrap_or("").trim_start_matches("0x"))?.try_into().map_err(|_| anyhow::anyhow!("leaves file: bad wallet"))?;
            let cid: B32 = hex::decode(l["cid"].as_str().unwrap_or("").trim_start_matches("0x"))?.try_into().map_err(|_| anyhow::anyhow!("leaves file: bad cid"))?;
            let n = |k: &str| l[k].as_u64().ok_or_else(|| anyhow::anyhow!("leaves file: bad {k}"));
            m.insert(wallet, Leaf { cid, identity_final: n("identity_final")?, wallet_final: n("wallet_final")?, n_wallets: n("n_wallets")? as u8 });
        }
        Ok((day, m, verified))
    }
    /// Every `tdh-wallet-leaves-<day>.json` of the directories (first directory with a file of that name wins).
    pub fn load(dirs: &[std::path::PathBuf]) -> anyhow::Result<WalletLeaves> {
        let mut seen: BTreeMap<String, std::path::PathBuf> = BTreeMap::new();
        for d in dirs {
            let Ok(rd) = std::fs::read_dir(d) else { continue };
            for e in rd.filter_map(|e| e.ok()) {
                let n = e.file_name().to_string_lossy().to_string();
                if n.strip_prefix("tdh-wallet-leaves-").and_then(|r| r.strip_suffix(".json")).is_some_and(|r| r.parse::<u32>().is_ok()) {
                    seen.entry(n).or_insert_with(|| e.path());
                }
            }
        }
        // the validator's OWN day lists (`tdh-wallet-leaves-own-<day>.json`, spec run 29: days/<day>.bin of the node, their wallet_root recomputes to the chain's) replace the Ethereum-derived list of
        // the same day and are never "unverified" (no derived_not_checked_against_chain note)
        let mut own: BTreeMap<u32, std::path::PathBuf> = BTreeMap::new();
        for d in dirs {
            let Ok(rd) = std::fs::read_dir(d) else { continue };
            for e in rd.filter_map(|e| e.ok()) {
                let n = e.file_name().to_string_lossy().to_string();
                if let Some(day) = n.strip_prefix("tdh-wallet-leaves-own-").and_then(|r| r.strip_suffix(".json")).and_then(|r| r.parse::<u32>().ok()) {
                    own.entry(day).or_insert_with(|| e.path());
                }
            }
        }
        let mut t = WalletLeaves::default();
        for (n, p) in seen {
            let (day, m, ver) = WalletLeaves::parse_meta(&std::fs::read_to_string(&p)?).map_err(|e| anyhow::anyhow!("{n}: {e}"))?;
            if ver == Some(false) {
                t.unverified.insert(day);
            }
            t.insert_day(day, m);
        }
        // the bundled own lists (20787, 20788) stand in for a day whose own file is not in the folders (the CLI otherwise priced the day with the Ethereum-derived list)
        if std::env::var("EXEC_NO_BUNDLED_OWN").is_err() {
            for day in crate::light::replay_seed::bundled_own_days() {
                if own.contains_key(&day) {
                    continue;
                }
                if let Some(text) = crate::light::replay_seed::bundled_own_list(day) {
                    let (_, m, _) = WalletLeaves::parse_meta(&text)?;
                    t.unverified.remove(&day);
                    t.insert_day(day, m);
                    t.own.insert(day);
                }
            }
        }
        for (day, p) in own {
            let (d, m, _) = WalletLeaves::parse_meta(&std::fs::read_to_string(&p)?).map_err(|e| anyhow::anyhow!("{}: {e}", p.display()))?;
            anyhow::ensure!(d == day, "{}: file of day {d} under the name of day {day}", p.display());
            t.unverified.remove(&day);
            t.insert_day(day, m);
            t.own.insert(day);
        }
        Ok(t)
    }
    /// `ratings::cap::cap_wallets_on` (OPS-HANDLERS-4xx-9xx 12.1 [BIN, M = identity_final INF]): per bound wallet with a leaf, a leaf with `n_wallets > 16` adds its own
    /// `wallet_final`; otherwise each identity (cid) counts once: A = sum of `wallet_final` over the identity's leaves that are bound wallets, B = over all its leaves,
    /// M = the `identity_final` of the first leaf, contribution `B == 0 ? 0 : min(A, floor(A x M / B))`. [BIN, V74.1] no bound wallet with a leaf is `Ok(0)`, not
    /// a stop; None = the table of `day` is not loaded (the `wallet-leaves` gap). No 2^59 clamp (that is `check_5` only, `check5_clamp`).
    pub fn cap(&self, day: u32, bound: &[[u8; 20]]) -> Option<u128> {
        let leaves = self.days.get(&day)?;
        let bound_set: BTreeSet<[u8; 20]> = bound.iter().copied().collect();
        let mut total: u128 = 0;
        let mut seen: BTreeSet<B32> = BTreeSet::new();
        for w in bound {
            let Some(l) = leaves.get(w) else { continue };
            if l.n_wallets > 16 {
                total += l.wallet_final as u128;
                continue;
            }
            if !seen.insert(l.cid) {
                continue;
            }
            let (mut a, mut b, mut all_bound) = (0u128, 0u128, true);
            for (addr, x) in leaves.iter().filter(|(_, x)| x.cid == l.cid) {
                b += x.wallet_final as u128;
                if bound_set.contains(addr) {
                    a += x.wallet_final as u128;
                } else {
                    all_bound = false;
                }
            }
            // official `chain-exec/src/ratings/cap.rs` `cap_wallets_on` (0.31.18, docs/EXECUTOR.md 15f): every wallet of the cluster bound to p is the cluster's whole `identityTDH`
            // (also when it is above the wallets' sum, or the sum is 0), else the smaller of p's own wallets and floor(identity x own / all), 0 when all is 0.
            total += if all_bound { l.identity_final as u128 } else if b == 0 { 0 } else { a.min(a * l.identity_final as u128 / b) };
        }
        Some(total)
    }
}

// ---- state helpers ----

fn b32_of(v: &[u8]) -> Option<B32> {
    Rd::val(v)?.b32()
}
pub(crate) fn bound_wallets(ov: &Ov, principal: &B32) -> Vec<[u8; 20]> {
    ov.scan(&key(0x0103, &[principal])).into_iter().filter(|(k, _)| k.len() == 2 + 32 + 20).map(|(k, _)| k[34..54].try_into().unwrap()).collect()
}
/// `0707[matter, i]` (the rater at list position i) and the rater count of a matter (`0708` counters for 1 and 2, `070a` for 3).
fn rater_at(ov: &Ov, matter: u8, i: u32) -> Option<B32> {
    ov.get(&key(0x0707, &[&[matter], &i.to_be_bytes()])).and_then(|v| b32_of(&v))
}
/// `ratings::scan::merging`: the principal's status is MERGING (3), or the `MergeWork` singleton (0113: from, into) names it.
fn merging(ov: &Ov, rater: &B32, p: &Principal) -> bool {
    if p.status == 3 {
        return true;
    }
    let Some(v) = ov.get(&key(0x0113, &[])) else { return false };
    let Some(mut r) = Rd::val(&v) else { return false };
    matches!((r.b32(), r.b32()), (Some(f), Some(i)) if f == *rater || i == *rater)
}
/// Official `merges::queue::runs` (rule version 10 on: IDENTITY_MERGE is defined and membership is native): the merge step runs before the rating scan in every block and reads `MergeDueQueue` (0x011c)
/// first, 3,700 when the row exists, else 2,400 (`queue::step`: `used = read | absent`), and the rating scan prices each rater with the hook (below). `EXEC_MERGE_HOOK=0` restores 0.3.22 (A / B).
pub fn merges_run(slot: u64) -> bool {
    slot >= crate::fork_table::SLOT_R10 && std::env::var("EXEC_MERGE_HOOK").as_deref() != Ok("0")
}
const HOOK_READ: u64 = 3_700;
const HOOK_ABSENT: u64 = 2_400;
/// The merge step's own work in a block with an empty queue (nothing to unit): the `MergeDueQueue` read. A queue with places is not modelled (named gap at its first unit, `merge_queue_busy`).
pub fn merge_step_cost(ov: &Ov, slot: u64) -> u64 {
    if !merges_run(slot) {
        return 0;
    }
    if ov.get(&key(0x011c, &[])).is_some() { HOOK_READ } else { HOOK_ABSENT }
}
/// Official `merges::queue::hook_price` + `meet` at rule version 10: `(price added to the rater's check, passed over)`. A rater no merge names costs one absent read; a rater a keyed `MergeWork[x]` names
/// (x itself, or the identity a MERGING x merged into) costs a read plus, while the merge has no place in the queue (`duePlace` 0), a queue read, is passed over, and `meet` gives the merge its place (a write, not modelled: gap).
fn keyed_hook(ov: &Ov, rater: &B32, p: &Principal) -> (u64, bool, Option<B32>) {
    let named = if p.status == 3 { p.merged_into } else { Some(*rater) };
    let Some(mw) = named.and_then(|n| ov.get(&key(0x0113, &[&n]))).filter(|v| v.len() >= 90) else { return (HOOK_ABSENT, false, None) };
    let due_place = u64::from_be_bytes(mw[82..90].try_into().unwrap());
    if due_place == 0 {
        let place = if ov.get(&key(0x011c, &[])).is_some() { HOOK_READ } else { HOOK_ABSENT };
        let into: B32 = mw[36..68].try_into().unwrap();
        return (HOOK_READ + place, true, Some(into));
    }
    (HOOK_READ, true, None)
}
/// Official `merges::queue::meet` (the hook's effect once the scan takes the step): the merge `into` gets the place at the queue's tail: `MergeDueAt[tail]` = into, `duePlace` = tail + 1, `tail` + 1; the
/// queue row `MergeDueQueue` (0x011c, head and tail) is written (a first meeting creates it). The writes are inside the price of the step.
fn meet(ov: &mut Ov, into: &B32) {
    let qk = key(0x011c, &[]);
    let (head, tail) = ov.get(&qk).filter(|v| v.len() >= 20).map(|v| (u64::from_be_bytes(v[4..12].try_into().unwrap()), u64::from_be_bytes(v[12..20].try_into().unwrap()))).unwrap_or((0, 0));
    let mk = key(0x0113, &[into]);
    let Some(mut mw) = ov.get(&mk) else { return };
    ov.put(key(0x011b, &[&tail.to_be_bytes()]), crate::predict_sys::val(0x011b, &[into]));
    mw[82..90].copy_from_slice(&(tail + 1).to_be_bytes());
    ov.put(mk, mw);
    ov.put(qk, crate::predict_sys::val(0x011c, &[&head.to_be_bytes(), &(tail + 1).to_be_bytes()]));
}

const STEP_PER_UNIT: u64 = 5_000;
const STEP_ROOM: u64 = 30_000;
const CLEARING: u64 = 5_000;
fn bal_of(ov: &Ov, k: &[u8]) -> u128 {
    ov.get(k).and_then(|v| v.get(4..20).map(|b| u128::from_be_bytes(b.try_into().unwrap()))).unwrap_or(0)
}
fn set_bal(ov: &mut Ov, k: Vec<u8>, a: u128) {
    if a == 0 {
        ov.del(k);
    } else {
        ov.put(k, crate::predict_sys::val(0x0901, &[&a.to_be_bytes()]));
    }
}
/// Official `reserve::pay_fee` / `held_money::pay_fee`: the amount moves from the merge's reserve (`Balance[(5, mergeId, asset)]`) into FEE_POOL (kind 0x0b) and `FeeShares.unassigned` (0a07 bytes 20..36).
/// Nothing moves while the reserve has no record.
fn pay_fee(ov: &mut Ov, merge_id: &B32, asset: &B32, amount: u128) -> Result<(), RollGap> {
    let rk = key(0x0901, &[&[5], merge_id, asset]);
    if amount == 0 || ov.get(&rk).is_none() {
        return Ok(());
    }
    let held = bal_of(ov, &rk);
    if held < amount {
        return gap("merge-reserve", "a merge's reserve holds less than the fee it pays (the official handler stops the block)");
    }
    set_bal(ov, rk, held - amount);
    let pk = key(0x0901, &[&[0x0b], &crate::tx_exec::fee_pool(), asset]);
    let pool = bal_of(ov, &pk);
    set_bal(ov, pk, pool + amount);
    // official `fees::pool_add`: `typed::get::<FeeShares>` is the all-zero default while the record is absent (oldest u64, newest u64, unassigned u128)
    let mut v7 = match ov.get(&[0x0a, 0x07]) {
        Some(v) if v.len() == 36 => v,
        Some(_) => return gap("0a07-layout", "the FeeShares record 0a07 is not 36 bytes"),
        None => crate::predict_sys::val(0x0a07, &[&[0u8; 8], &[0u8; 8], &[0u8; 16]]),
    };
    let un = u128::from_be_bytes(v7[20..36].try_into().unwrap()) + amount;
    v7[20..36].copy_from_slice(&un.to_be_bytes());
    ov.put(vec![0x0a, 0x07], v7);
    Ok(())
}
/// Official `numbers::assign(ADDRESS, ZERO32, word, height)`: the address word gets the next kind-3 number unless it has one (`0005` IdToNumber), writing `0004` NumberToId, `0005` and the `0003` counter.
fn assign_address_number(ov: &mut Ov, word: &B32, height: u64) -> Result<(), RollGap> {
    let mut k5 = key(0x0005, &[&[3], &[0u8; 32]]);
    k5.extend(word);
    if ov.get(&k5).is_some() {
        return Ok(());
    }
    let c3 = key(0x0003, &[&[3], &[0u8; 32]]);
    let Some(old) = ov.get(&c3).filter(|v| v.len() == 12) else { return gap("number-counter", "no 0003 kind-3 counter (ADDRESS numbers) in the pre-state") };
    let num = u64::from_be_bytes(old[4..12].try_into().unwrap());
    ov.put(c3, crate::predict_sys::val(0x0003, &[&(num + 1).to_be_bytes()]));
    ov.put(key(0x0004, &[&[3], &[0u8; 32], &num.to_be_bytes()]), crate::predict_sys::val(0x0004, &[word, &height.to_be_bytes()]));
    ov.put(k5, crate::predict_sys::val(0x0005, &[&num.to_be_bytes(), &height.to_be_bytes()]));
    Ok(())
}
/// Official `money::credit_unbound`: `Balance[ADDRESS a]` (kind 2) in `asset` grows by `amount` and a first credit assigns the address's ADDRESS number at `height`.
fn credit_unbound(ov: &mut Ov, a: &[u8; 20], asset: &B32, amount: u128, height: u64) -> Result<(), RollGap> {
    let mut word = [0u8; 32];
    word[12..].copy_from_slice(a);
    let k = key(0x0901, &[&[2], &word, asset]);
    let had = bal_of(ov, &k);
    let Some(sum) = had.checked_add(amount) else { return gap("credit_unbound", "a balance overflows 2^128") };
    set_bal(ov, k, sum);
    assign_address_number(ov, &word, height)
}
/// Official `merges::reserve::end`: what the merge's reserve (`Balance[(5, mergeId, asset)]`) still holds goes to `Balance[ADDRESS payer]` (`held_money::pay_out`: the reserve's record goes, the payer's first
/// credit assigns its ADDRESS number); nothing moves while the reserve has no record.
fn reserve_end(ov: &mut Ov, merge_id: &B32, payer: &[u8; 20], asset: &B32, height: u64) -> Result<(), RollGap> {
    let rk = key(0x0901, &[&[5], merge_id, asset]);
    if ov.get(&rk).is_none() {
        return Ok(());
    }
    let rest = bal_of(ov, &rk);
    set_bal(ov, rk, 0);
    if rest == 0 {
        return Ok(());
    }
    credit_unbound(ov, payer, asset, rest, height)
}
/// One block's MERGE_WORK step (official `merges::queue::step`, rule version 10 on), after the binding step and before the rating scan: it reads `MergeDueQueue` first and, while `head` < `tail`, runs the next unit
/// of the merge at `MergeDueAt[head]` (a place whose merge ended or is another's costs a clearing unit of 5,000). Its first unit always runs; after it a unit starts only while `STEP_ROOM` (30,000) of the budget
/// (the block's system budget less `before`, what the steps before it used) remain and the step has used less than half the block's system budget. Each merge unit counts `STEP_PER_UNIT` (5,000) more. Modelled
/// units: stage 7 (q's statement slots, 3,500 each; the handle unit, 15,700, which reserves q's handle for the cooldown and queues its end) and stage 8 (the close, 5,000 + 2,500 per alias: q MERGED, its aliases re-pointed, MergeWork deleted); the reserve pays one `unitFee` per unit to
/// FEE_POOL while `unitsPaid` is above 0, and the ending unit pays its own and the clearing's. Every other stage is a named gap. Returns the RU used.
pub fn merge_step_run(ov: &mut Ov, slot: u64, before: u64, height: u64) -> Result<u64, RollGap> {
    if !merges_run(slot) {
        return Ok(0);
    }
    let qk = key(0x011c, &[]);
    let mut used = if ov.get(&qk).is_some() { HOOK_READ } else { HOOK_ABSENT };
    let (mut head, tail) = ov.get(&qk).filter(|v| v.len() >= 20).map(|v| (u64::from_be_bytes(v[4..12].try_into().unwrap()), u64::from_be_bytes(v[12..20].try_into().unwrap()))).unwrap_or((0, 0));
    let budget = (SYSTEM_BUDGET as u64).saturating_sub(before);
    let share = SYSTEM_BUDGET as u64 / 2;
    let dump = std::env::var("EXEC_MERGE_DUMP").is_ok_and(|v| v == "1");
    let mut ran = false;
    let mut units = 0u32;
    let mut stats = crate::merge_ratings::Stats::default();
    let mut stage_after = String::new();
    while head < tail {
        let left = budget.saturating_sub(used);
        let atk = key(0x011b, &[&head.to_be_bytes()]);
        let Some(at) = ov.get(&atk).filter(|v| v.len() >= 36) else { return gap("merge-place", format!("MergeDueAt[{head}] is absent below tail {tail}")) };
        let into: B32 = at[4..36].try_into().unwrap();
        let place = head + 1;
        let mk = key(0x0113, &[&into]);
        let rec = ov.get(&mk).and_then(|v| crate::exec::h1xx::MergeWork::dec(&v)).filter(|m| m.due_place == place);
        let Some(before_mw) = rec else {
            // 1. the clearing unit
            if ran && (left < STEP_ROOM || used >= share) {
                break;
            }
            ov.del(atk);
            head = place;
            ov.put(qk.clone(), crate::predict_sys::val(0x011c, &[&head.to_be_bytes(), &tail.to_be_bytes()]));
            used += CLEARING;
            ran = true;
            continue;
        };
        // 2. the merge's next unit
        // a P65 unit (stage 3, `matter` P65_WALK, under the pTDH row), unless it is the block's first, starts only while its price and `STEP_PER_UNIT` remain and the step's use with them stays within the half
        let is_p65 = crate::fork_table::rule_at_slot(slot) >= 10 && before_mw.stage == 3 && before_mw.matter == crate::merge_ratings::P65_WALK;
        if ran {
            let fits = if is_p65 {
                let with = crate::merge_ratings::PRICE_P65.saturating_add(STEP_PER_UNIT);
                left >= with && used.saturating_add(with) <= share
            } else {
                left >= STEP_ROOM && used < share
            };
            if !fits {
                break;
            }
        }
        let mut mw = before_mw.clone();
        let qk_p = key(0x0101, &[&mw.from]);
        if ov.get(&qk_p).and_then(|v| Principal::dec(&v)).is_none() { return gap("merge-q", "the principal of a queued merge is absent"); }
        let ru;
        let mut ended = false;
        match mw.stage {
            // stages 2 to 5 (leftover, routes, q's ratings moved into p's list, p's ratings walked, the aliases unit), shared with the transaction's units (docs/EXECUTOR.md 15q)
            2..=5 => match crate::merge_ratings::next_unit_in(ov, &mut mw, &mut stats, &crate::merge_ratings::Ctx::at(slot, height)) {
                Ok(Some(r)) => ru = r,
                Ok(None) => return gap("merge-unit", "stage 5's free moves led past the aliases unit"),
                Err(g) => return gap("merge-ratings", g.0),
            },
            // stages 7 (q's statement slots, then the handle unit) and 8 (the close, with q's aliases re-pointed), shared with the transaction (`merge_ratings::late_unit`)
            7 | 8 => match crate::merge_ratings::late_unit(ov, &mut mw, crate::state::GENESIS_MS + slot * crate::state::SLOT_MS, crate::merge_ratings::HANDLE_COOLDOWN_MS) {
                Ok(Some(l)) => {
                    ru = l.ru;
                    ended = l.ended;
                }
                Ok(None) => return gap("merge-unit", "a queued merge at stage 7 or 8 ran no unit"),
                Err(g) => return gap("merge-late", g.0),
            },
            st => return gap("merge-unit", format!("a queued merge at stage {st}, matter {}, next {} (stage 6 does not exist; stages 2 to 5, 7 and 8 are modelled)", mw.matter, mw.next)),
        }
        used += ru + STEP_PER_UNIT;
        ran = true;
        units += 1;
        stage_after = if ended { ", the merge ended (q MERGED, MergeWork deleted)".to_string() } else { format!(", MergeWork[{}] after: stage {} matter {} next {} unitsPaid {}", hex::encode(&mw.into[..4]), mw.stage, mw.matter, mw.next, mw.units_paid.saturating_sub(1)) };
        if !ended {
            // the reserve pays `p65_weight` unitFees for a P65 unit, one for any other, while `unitsPaid` lasts
            let paid = (if is_p65 { crate::merge_ratings::P65_WEIGHT } else { 1 }).min(mw.units_paid);
            pay_fee(ov, &mw.merge_id, &mw.asset, mw.unit_fee * paid as u128)?;
            mw.units_paid -= paid;
            ov.put(mk, mw.enc());
        } else {
            // point 4: the unit's own fee, then the clearing's, then the rest back to the payer and the reserve's end
            pay_fee(ov, &mw.merge_id, &mw.asset, mw.unit_fee * before_mw.units_paid.min(1) as u128)?;
            pay_fee(ov, &mw.merge_id, &mw.asset, mw.unit_fee)?;
            reserve_end(ov, &mw.merge_id, &mw.payer, &mw.asset, height)?;
        }
    }
    if dump && units > 0 {
        eprintln!("[merge-dump] MERGE_WORK step at slot {slot}: {units} units, used {used} RU (budget {budget}, share {share}), queue head {head} tail {tail}{}", stage_after);
        if stats.total_units() > 0 { eprintln!("[merge-dump] MERGE_WORK step at slot {slot} walk: {}", stats.line()); }
    }
    Ok(used)
}
fn matter3_count(ov: &Ov) -> u32 {
    ov.get(&key(0x070a, &[&[3]])).and_then(|v| Rd::val(&v)?.u32()).unwrap_or(0)
}
/// Binding scan idle for the applied day (the roster scan's test, `predict_sys::scan_pass`): 0 pending day and doneDay == applied.
fn bindings_idle(ov: &Ov, applied: u32) -> bool {
    ov.get(&key(0x010d, &[])).map(|b| b.len() >= 21 && crate::predict_sys::u32at(&b, 4) == 0 && crate::predict_sys::u32at(&b, 17) == applied).unwrap_or(false)
}
/// Official `waves::import_completed`: `WavesImport` (0x050B: file hash 32, count, next, startMs, doneHeight u64 each) present with `next == count`. An absent record is not completed (`Some(false)`); `None` only when the
/// record does not decode.
fn waves_import_complete(ov: &Ov) -> Option<bool> {
    let Some(v) = ov.get(&key(0x050b, &[])) else { return Some(false) };
    if v.len() < 4 + 32 + 32 {
        return None;
    }
    let (count, next) = (u64::from_be_bytes(v[36..44].try_into().unwrap()), u64::from_be_bytes(v[44..52].try_into().unwrap()));
    Some(count == next)
}

fn add_totals(ov: &mut Ov, tk: u8, target: &B32, matter: u8, cat: &B32, delta: i128, draters: i64) -> Result<(), RollGap> {
    let mut cats = vec![*cat];
    // official `lists::RatingKey::totals`: ALL's total counts REP and a wave's REP (matter 3)
    if matter == 1 || matter == 3 {
        cats.push([0xff; 32]);
    }
    for c in cats {
        let kk = key(0x0704, &[&[tk], target, &[matter], &c]);
        let mut t = ov.get(&kk).and_then(|v| Total::dec(&v)).unwrap_or_default();
        let sum = t.sum.checked_add(delta);
        let raters = if draters >= 0 { t.raters.checked_add(draters as u64) } else { t.raters.checked_sub(draters.unsigned_abs()) };
        let (Some(sum), Some(raters)) = (sum, raters) else { return gap("reduce_one", "0704 total overflow (arithmetic error of add_totals)") };
        t.sum = sum;
        t.raters = raters;
        // the last rater leaving a totals row deletes it, as in `exec::money::add_totals` (block 50,604; official answer key at 46,380: the reduction that removes a rating deletes the row too)
        if t.raters == 0 && draters < 0 {
            ov.del(kk);
        } else {
            ov.put(kk, t.enc());
        }
    }
    Ok(())
}

/// `v' = sign(v) x floor(|v| x num / den)` (V39.3 [BIN]); den = 0 and a result outside i64 are errors of the binary (0x16, 0x1b): None.
pub fn reduce_value(v: i64, num: u64, den: u64) -> Option<i64> {
    if den == 0 {
        return None;
    }
    let m = (v.unsigned_abs() as u128 * num as u128) / den as u128;
    let m = i64::try_from(m).ok()?;
    Some(if v < 0 { -m } else { m })
}

/// `reduce_one(rater, matter, idx, num, den)` (V39.3 [BIN], write set from `lists::remove` / `lists::set`, OPS-HANDLERS-4xx-9xx 9.2): rating idx of the rater's list is scaled;
/// zero removes it (swap with the last, 0702 / 0706 / 0707 re-links, 0703 count drops, the rater leaves the matter list at count 0 and the 0708 counter falls), else 0701, 0704 and
/// 0703.spent are rewritten.
/// The pTDH row's part of the price of the reduction unit at slot `idx` (`ratings::scan::proxy_cost`): read before the unit runs, from the rating's `viaGrant`.
fn reduce_proxy_extra(ov: &Ov, job: &ReduceJob, idx: u32) -> Result<u64, RollGap> {
    let Some(v06) = ov.get(&key(0x0706, &[&job.rater, &[job.matter], &idx.to_be_bytes()])) else { return gap("reduce_one", format!("0706 slot {idx} of matter {} is absent", job.matter)) };
    let mut r = Rd::val(&v06).ok_or(RollGap { name: "reduce_one", need: "0706 record".into() })?;
    let (tk, target, cat) = (r.u8().unwrap_or(0), r.b32().unwrap_or([0; 32]), r.b32().unwrap_or([0; 32]));
    let Some(rating) = ov.get(&key(0x0701, &[&job.rater, &[job.matter], &[tk], &target, &cat])).and_then(|v| Rating::dec(&v)) else { return gap("reduce_one", "0701 row of the 0706 slot is absent") };
    match rating.via_grant { Some(via) => crate::ptdh_row::proxy_extra(ov, &job.rater, &via), None => Ok(0) }
}
/// `reduce_one` and, under the pTDH row (`ptdh`: rule 10 on), `ptdh::own::scan_cut`: a reduced rating whose `viaGrant` is a live grant of its rater lowers the grant's and the rater's summary's `used` of the matter by the cut.
fn reduce_one(ov: &mut Ov, scan: &mut RatingScan, job: &ReduceJob, idx: u32, ptdh: bool) -> Result<(), RollGap> {
    let (via, cut) = if ptdh {
        let k06 = key(0x0706, &[&job.rater, &[job.matter], &idx.to_be_bytes()]);
        let Some(v06) = ov.get(&k06) else { return gap("reduce_one", format!("0706 slot {idx} of matter {} is absent", job.matter)) };
        let mut r = Rd::val(&v06).ok_or(RollGap { name: "reduce_one", need: "0706 record".into() })?;
        let (tk, target, cat) = (r.u8().unwrap_or(0), r.b32().unwrap_or([0; 32]), r.b32().unwrap_or([0; 32]));
        let Some(rating) = ov.get(&key(0x0701, &[&job.rater, &[job.matter], &[tk], &target, &cat])).and_then(|v| Rating::dec(&v)) else { return gap("reduce_one", "0701 row of the 0706 slot is absent") };
        let Some(new) = reduce_value(rating.value, job.num, job.den) else { return gap("reduce_one", "den = 0 or the result is outside i64 (internal errors 0x16 / 0x1b of the binary)") };
        (rating.via_grant, rating.value.unsigned_abs().saturating_sub(new.unsigned_abs()))
    } else { (None, 0) };
    reduce_rows(ov, scan, job, idx)?;
    if let Some(via) = via { crate::ptdh_row::scan_cut(ov, &job.rater, job.matter, &via, cut)?; }
    Ok(())
}
fn reduce_rows(ov: &mut Ov, scan: &mut RatingScan, job: &ReduceJob, idx: u32) -> Result<(), RollGap> {
    let (pid, matter) = (job.rater, job.matter);
    let k06 = key(0x0706, &[&pid, &[matter], &idx.to_be_bytes()]);
    let Some(v06) = ov.get(&k06) else { return gap("reduce_one", format!("0706 slot {idx} of matter {matter} is absent")) };
    let mut r = Rd::val(&v06).ok_or(RollGap { name: "reduce_one", need: "0706 record".into() })?;
    let (tk, target, cat) = (r.u8().unwrap_or(0), r.b32().unwrap_or([0; 32]), r.b32().unwrap_or([0; 32]));
    let rk = key(0x0701, &[&pid, &[matter], &[tk], &target, &cat]);
    let Some(mut rating) = ov.get(&rk).and_then(|v| Rating::dec(&v)) else { return gap("reduce_one", "0701 row of the 0706 slot is absent") };
    let bk = key(0x0703, &[&pid, &[matter]]);
    let Some(mut bud) = ov.get(&bk).and_then(|v| RaterBudget::dec(&v)) else { return gap("reduce_one", "0703 of the rater is absent") };
    let old = rating.value;
    let Some(new) = reduce_value(old, job.num, job.den) else { return gap("reduce_one", "den = 0 or the result is outside i64 (internal errors 0x16 / 0x1b of the binary)") };
    if new != 0 {
        add_totals(ov, tk, &target, matter, &cat, new as i128 - old as i128, 0)?;
        rating.value = new;
        ov.put(rk, rating.enc());
        bud.spent = bud.spent.saturating_sub(old.unsigned_abs() - new.unsigned_abs());
        ov.put(bk, bud.enc());
        return Ok(());
    }
    // lists::remove
    ov.del(rk);
    ov.del(key(0x0702, &[&[tk], &target, &[matter], &cat, &pid]));
    let last = bud.count.checked_sub(1).ok_or(RollGap { name: "reduce_one", need: "0703.count is 0".into() })?;
    if rating.index != last {
        let lk = key(0x0706, &[&pid, &[matter], &last.to_be_bytes()]);
        let Some(lv) = ov.get(&lk) else { return gap("reduce_one", "0706 of the last slot is absent") };
        let mut r = Rd::val(&lv).ok_or(RollGap { name: "reduce_one", need: "0706 record".into() })?;
        let (ltk, lt, lc) = (r.u8().unwrap_or(0), r.b32().unwrap_or([0; 32]), r.b32().unwrap_or([0; 32]));
        ov.put(key(0x0706, &[&pid, &[matter], &rating.index.to_be_bytes()]), lv.clone());
        let mk = key(0x0701, &[&pid, &[matter], &[ltk], &lt, &lc]);
        if let Some(mut mr) = ov.get(&mk).and_then(|v| Rating::dec(&v)) {
            mr.index = rating.index;
            ov.put(mk, mr.enc());
        }
    }
    ov.del(key(0x0706, &[&pid, &[matter], &last.to_be_bytes()]));
    add_totals(ov, tk, &target, matter, &cat, -(old as i128), -1)?;
    bud.spent = bud.spent.saturating_sub(old.unsigned_abs());
    bud.count = last;
    if bud.count == 0 {
        let c = match matter { 1 => scan.raters1, 2 => scan.raters2, _ => ov.get(&key(0x070a, &[&[3]])).and_then(|v| Rd::val(&v)?.u32()).unwrap_or(0) };
        let lastr = c.saturating_sub(1);
        if bud.rater_index != lastr {
            let lk = key(0x0707, &[&[matter], &lastr.to_be_bytes()]);
            let Some(lv) = ov.get(&lk) else { return gap("reduce_one", "0707 of the last rater is absent") };
            let moved = b32_of(&lv).ok_or(RollGap { name: "reduce_one", need: "0707 record".into() })?;
            ov.put(key(0x0707, &[&[matter], &bud.rater_index.to_be_bytes()]), lv);
            let mk = key(0x0703, &[&moved, &[matter]]);
            if let Some(mut mb) = ov.get(&mk).and_then(|v| RaterBudget::dec(&v)) {
                mb.rater_index = bud.rater_index;
                ov.put(mk, mb.enc());
            }
        }
        ov.del(key(0x0707, &[&[matter], &lastr.to_be_bytes()]));
        match matter {
            1 => scan.raters1 = lastr,
            2 => scan.raters2 = lastr,
            // `RaterCount[3]`: a zero count is the default record, which `typed::put` removes
            _ if lastr == 0 => ov.del(key(0x070a, &[&[3]])),
            _ => ov.put(key(0x070a, &[&[3]]), W::rec(0x070a).u32(lastr).done()),
        }
        // official `ratings::lists::remove`: a rater left with no rating loses its RaterBudget (`records::remove`), not a zero-count put (46,391, official answer key)
        ov.del(bk);
        return Ok(());
    }
    ov.put(bk, bud.enc());
    Ok(())
}

// ---- the hook ----

pub struct RollIn<'a> {
    pub slot: u64,
    /// applied TDH day of the pre-state (`0001`)
    pub applied: u32,
    /// system work already spent in this call (walk + binding scan)
    pub used: u32,
    pub tdh: Option<&'a TdhTables>,
    pub leaves: Option<&'a WalletLeaves>,
    /// `Guess::roll_no_jobs`: no rating job and no vote job is ever opened (diagnostic)
    pub no_jobs: bool,
    /// the block height (`start` of a 0611 job; the commits' `seq`)
    pub height: u64,
}
#[derive(Debug, Default, PartialEq)]
pub struct RollOut {
    /// compute the roll spent (rating scan steps, reduction steps, vote-scan steps)
    pub spent: u32,
    pub scan_steps: u32,
    pub reduce_steps: u32,
    pub vote_steps: u32,
    /// `entry::change` calls of the vote scan's job steps in this block: the block's EntryOrdinal when the transactions start (V95 8.4, V96 2)
    pub entry_changes: u32,
    /// one line per event, printed by the executor with the height (the Mac check of docs/EXECUTOR.md)
    pub log: Vec<String>,
}

/// Run the roll passes of one block. A block without a pending roll costs nothing and writes nothing (`RollOut::default()`).
pub fn run(ov: &mut Ov, inp: &RollIn) -> Result<RollOut, RollGap> {
    let mut out = RollOut::default();
    // Diagnostic probe knobs (docs/EXECUTOR.md 14p; only in the block named by EXEC_SCAN_PACE_H, default off): EXEC_ROLL_OFF=1 skips the whole roll, EXEC_VOTE_SCAN_OFF=1 skips the vote
    // scan, EXEC_VOTE_FIRST_FREE=0 does not force the vote scan's first step when the walk and bindings already used the whole budget.
    let probe = std::env::var("EXEC_SCAN_PACE_H").ok().and_then(|x| x.parse::<u64>().ok()) == Some(inp.height);
    let knob = |n: &str, v: &str| probe && std::env::var(n).as_deref() == Ok(v);
    if knob("EXEC_ROLL_OFF", "1") {
        return Ok(out);
    }
    if inp.slot < RULE7_FIRST_SLOT {
        return Ok(out);
    }
    let (k0708, k0709, k0612) = (key(0x0708, &[]), key(0x0709, &[]), key(0x0612, &[]));
    let Some(raw) = ov.get(&k0708) else {
        // before the second import there is no rating scan record; once the waves import is complete its absence is a state we do not know
        return match waves_import_complete(ov) {
            Some(true) => gap("0708-absent", "rule 7 with a completed waves import but no 0708 record"),
            _ => Ok(out),
        };
    };
    let Some(mut scan) = RatingScan::dec(&raw) else { return gap("0708-layout", format!("0708 value of {} bytes, expected 25", raw.len())) };
    let mut vs = match ov.get(&k0612) {
        Some(v) => Some(VoteScan::dec(&v).ok_or(RollGap { name: "0612-layout", need: format!("0612 value of {} bytes, expected 21", v.len()) })?),
        // [BIN, V74.3] 0612 absent = the all-zero record: 0 voters (`scan::start` would write (0, A, 1, 0, 0) and the next step closes it); the voters come from `budget_create` / `leave_list`
        None if waves_import_complete(ov) == Some(true) => Some(VoteScan::default()),
        None => None,
    };
    let applied = inp.applied;
    let job_open = ov.get(&k0709).is_some();
    // the pTDH row (rule 10 on): the grant scan runs between the rating scan and the vote scan (`system.rs`, `ptdh::scan::run`), or after the vote scan while that one runs ahead of it (`votes_first`)
    let ptdh_on = crate::fork_table::rule_at_slot(inp.slot) >= 10 && ov.get(&key(0x081b, &[])).is_some();
    let now_ms = crate::state::GENESIS_MS + inp.slot * crate::state::SLOT_MS;
    let pending = (ptdh_on && crate::ptdh_scan::pending(ov, applied)) || scan.matter != 0 || applied > scan.finished_day || job_open || vs.as_ref().is_some_and(|v| v.matter != 0 || applied > v.finished_day);
    if !pending {
        return Ok(out);
    }
    // the TDH weights of the applied day price the roster scan, a rejoin and (with the leaves) cap::cap: no table is a stop, not the old weight
    if let Some(t) = inp.tdh {
        if !t.has_day(applied) {
            return gap("tdh-weights", weights_need(applied));
        }
    }
    let budget = SYSTEM_BUDGET as u64;
    let mut used = inp.used as u64;
    let idle = bindings_idle(ov, applied);

    // ---- rating scan start (V39.3: day word above finishedDay and the binding scan idle) ----
    if scan.matter == 0 && applied > scan.finished_day {
        if idle {
            scan.scan_day = applied;
            scan.matter = 1;
            scan.next = scan.raters1;
            out.log.push(format!("rating scan 0708 starts for day {applied}: raters1 {} raters2 {}", scan.raters1, scan.raters2));
        } else {
            out.log.push(format!("rating scan of day {applied} waits for the binding scan 010d"));
        }
    }
    // ---- reduction and rating scan: one loop, the first step of the call is always taken (V47.3, V54.2) ----
    let mut taken = false;
    loop {
        if let Some(raw) = ov.get(&k0709) {
            let Some(mut job) = ReduceJob::dec(&raw) else { return gap("0709-layout", format!("0709 value of {} bytes, expected 57", raw.len())) };
            if job.next == 0 {
                return gap("0709-next", "0709 job with next = 0 (an error of the binary)");
            }
            // official `ratings::scan::proxy_cost` (rule 10 on, the pTDH row): a reduced rating with a `viaGrant` adds the PtdhGrant read, a live grant of its rater the holder's read and the two records' compute
            let ptdh = crate::fork_table::rule_at_slot(inp.slot) >= 10;
            let step = meter::REDUCE_STEP + if ptdh { reduce_proxy_extra(ov, &job, job.next - 1)? } else { 0 };
            if taken && used + step > budget {
                break;
            }
            reduce_one(ov, &mut scan, &job, job.next - 1, ptdh)?;
            used += step;
            taken = true;
            out.reduce_steps += 1;
            if job.next == 1 {
                ov.del(k0709.clone());
            } else {
                job.next -= 1;
                ov.put(k0709.clone(), job.enc());
            }
            continue;
        }
        if scan.matter == 0 {
            break;
        }
        if scan.next == 0 {
            // official `ratings::scan::step_merges`: the step at `scanNext == 0` (matter change, end of the scan) is priced like a rater checked with no wallets (`prices.rater_checked()`) and, like any
            // unit after the first of the call, waits for the room: it runs before the first unit of the block, or when that price still fits (docs/EXECUTOR.md 15g)
            if taken && used + meter::SCAN_FIXED > budget {
                break;
            }
            match scan.matter {
                1 => {
                    scan.matter = 2;
                    scan.next = scan.raters2;
                }
                2 => {
                    scan.matter = 3;
                    scan.next = matter3_count(ov);
                }
                _ => {
                    out.log.push(format!("rating scan of day {} ends", scan.scan_day));
                    scan.finished_day = scan.scan_day;
                    scan.scan_day = 0;
                    scan.matter = 0;
                    scan.next = 0;
                }
            }
            continue;
        }
        let i = scan.next - 1;
        let Some(rater) = rater_at(ov, scan.matter, i) else { return gap("0707-absent", format!("0707[matter {}, {i}] is absent", scan.matter)) };
        let Some(p) = ov.get(&key(0x0101, &[&rater])).and_then(|v| Principal::dec(&v)) else { return gap("rater-principal", format!("0101 of the rater at 0707[{}, {i}] is absent", scan.matter)) };
        // official `ratings::scan::step_merges` at a rule set without the keyed merges: a MERGING rater or one the merge under way names is passed over (no wallets read, no job)
        let (hook, passed, to_meet) = if merges_run(inp.slot) { keyed_hook(ov, &rater, &p) } else { (0, merging(ov, &rater, &p), None) };
        let price = meter::scan_step_price(if passed { 0 } else { p.wallets as u64 }) + hook;
        if taken && used + price > budget {
            break;
        }
        let mut job = None;
        if !passed && (scan.matter <= 2 || MATTER3_HAS_JOBS) {
            if !inp.no_jobs {
                let Some(bud) = ov.get(&key(0x0703, &[&rater, &[scan.matter]])).and_then(|v| RaterBudget::dec(&v)) else { return gap("0703-absent", "0703 of the scanned rater is absent") };
                let Some(lv) = inp.leaves.filter(|l| l.has_day(applied)) else { return gap("wallet-leaves", leaves_need(applied)) };
                let cap = lv.cap(applied, &bound_wallets(ov, &rater)).unwrap_or(0);
                let Ok(cap) = u64::try_from(cap) else { return gap("cap-overflow", format!("cap {cap} does not fit the u64 numerator of a 0709 job")) };
                if std::env::var("EXEC_CAP_TRACE").is_ok() { eprintln!("[cap-trace] rater {} matter {} spent {} cap {} bound {} wallets {}", hex::encode(&rater[..4]), scan.matter, bud.spent, cap, bound_wallets(ov, &rater).len(), p.wallets); }
                if cap < bud.spent {
                    job = Some(ReduceJob { rater, matter: scan.matter, next: bud.count, num: cap, den: bud.spent });
                }
            }
        }
        used += price;
        taken = true;
        out.scan_steps += 1;
        scan.next = i;
        if let Some(into) = to_meet {
            meet(ov, &into);
            out.log.push(format!("merge hook: rater {} names the merge into {}: it takes place {} of the queue", hex::encode(&rater[..4]), hex::encode(&into[..4]), u64::from_be_bytes(ov.get(&key(0x0113, &[&into])).map(|v| v[82..90].try_into().unwrap()).unwrap_or([0; 8]))));
        }
        if let Some(j) = job {
            out.log.push(format!("rating job for matter {}: {} ratings, num {} den {}", j.matter, j.next, j.num, j.den));
            ov.put(k0709.clone(), j.enc());
        }
    }
    let new = scan.enc();
    if new != raw {
        ov.put(k0708, new);
    }

    // the grant scan before the vote scan, unless the vote scan runs ahead of it (`ptdh::scan::votes_first`)
    let votes_first = ptdh_on && crate::ptdh_scan::votes_first(ov);
    let grant_in = crate::ptdh_scan::ScanIn { applied, now_ms, leaves: inp.leaves };
    if ptdh_on && !votes_first {
        used += crate::ptdh_scan::run(ov, &grant_in, budget.saturating_sub(used))?;
    }
    // ---- vote scan (V71.5 start gate, one voter per step, first step always taken, budget = what is left) ----
    if let Some(mut v) = vs.take().filter(|_| !knob("EXEC_VOTE_SCAN_OFF", "1")) {
        let before = v.clone();
        if v.matter == 0 {
            let Some(done) = waves_import_complete(ov) else { return gap("050b-layout", "the waves import cursor 050b does not decode: vote_scan_gate cannot read 'import completed'") };
            let bdone = ov.get(&key(0x010d, &[])).filter(|b| b.len() >= 21).map(|b| crate::predict_sys::u32at(&b, 17)).unwrap_or(0);
            // `votes_may_start` under the pTDH row: the day's grant scan has finished, or one under way has run `grantScanWaitMs` (7,200,000 ms, `Rules::grant_scan_wait_ms`)
            let may = !ptdh_on || ov.get(&key(0x081b, &[])).and_then(|x| crate::predict_sys::PtdhScan::dec(&x)).is_some_and(|sc| sc.finished_day >= applied || (sc.phase != 0 && now_ms >= sc.start_ms.saturating_add(GRANT_SCAN_WAIT_MS)));
            if vote_scan_gate(may, done, applied, bdone, v.finished_day, v.matter) {
                v = vote_scan_start_row(&v, applied);
                out.log.push(format!("vote scan 0612 starts for day {applied}: voters {}", v.voters));
            }
        }
        // a running vote reduction job (0611, singleton like 0709) holds the scan, as 0709 holds the rating scan: 19 of the 36 full-reduction commits of day 20788 show no 0612 change (V54.3 b);
        // its steps are `vote_job_plan` below, taken in the loop in place of a voter step
        let k0611 = key(0x0611, &[]);
        let mut taken = knob("EXEC_VOTE_FIRST_FREE", "0") && used >= budget;
        while v.matter != 0 {
            if let Some(raw) = ov.get(&k0611) {
                let Some(job) = VoteJob::dec(&raw) else { return gap("0611-layout", format!("0611 value of {} bytes, expected 97", raw.len())) };
                let jp = vote_job_plan(ov, inp, &job, out.entry_changes)?;
                if taken && used + jp.price > budget {
                    break;
                }
                out.log.push(format!("vote job step: voter {} decision {} item {} price {}", hex::encode(&job.voter[..4]), hex::encode(&job.decision[..4]), job.next.wrapping_sub(1), jp.price));
                for (k, val) in jp.writes {
                    // a job step that ends on an empty budget runs `votes::leave_list` (`budget_store`): it shrinks the voter list, and the scan cursor is clamped to the shorter list. The scan record `v` is held here
                    // and put once at the end of the vote scan, so the leave is applied to `v` itself (a put of the stale 0612 would otherwise undo the voter count, 60,716)
                    if k == k0612 {
                        if let Some(n) = val.as_deref().and_then(VoteScan::dec) {
                            v.voters = n.voters;
                            v.next = v.next.min(n.voters);
                        }
                        continue;
                    }
                    match val {
                        Some(x) => ov.put(k, x),
                        None => ov.del(k),
                    }
                }
                out.entry_changes += jp.entry_changes;
                used += jp.price;
                taken = true;
                out.vote_steps += 1;
                continue;
            }
            // [BIN] `scan::unit_price` reads the voter's 060f row, its decision and credit before the budget test; `--guess roll-no-jobs` keeps the old constant (no state read)
            let plan = if v.next == 0 || inp.no_jobs {
                VoterPlan { price: meter::vote_scan_step_price(VOTE_SCAN_K), job: None, finished: None }
            } else {
                vote_voter_plan(ov, inp, applied, v.next - 1)?
            };
            // [OFFICIAL decisions/scan.rs `unit_price`] a scan at `scanNext == 0` with no reduction left is priced 0 ("0 when nothing is left to do"): the finish is free (49,228: the scan of day 20789
            // ends there and the roster scan behind it takes 19 candidates, one more than with a priced finish). It still runs after a first unit, and a block whose `used` is already above the budget stops first.
            let price = if v.next == 0 { 0 } else { plan.price };
            if taken && used + price > budget {
                break;
            }
            if v.next == 0 {
                // V72.8: a step that finds scanNext == 0 closes the scan (the 46453 commit is 71 voters + this closing step = 72 steps); the finish is free (above)
                out.log.push(format!("vote scan of day {} ends", v.scan_day));
                used += price;
                v.finished_day = v.scan_day;
                v.scan_day = 0;
                v.matter = 0;
                break;
            }
            if let Some((voter, dec, mut bud)) = plan.finished {
                // `votes::leave_list` on the cursor already moved past this voter (the step writes 0612 first), then the put of the voter's 0609 with f3 = u32::MAX
                let slot = bud.f3;
                if v.voters == 0 || slot >= v.voters { return gap("leave-list", format!("leave_list of 060f[{slot}] with {} voters (an internal error in the binary)", v.voters)); }
                let last = v.voters - 1;
                if slot != last {
                    let Some(row) = ov.get(&crate::exec::decisions::voter_at_key(last)).filter(|r| r.len() == 68) else { return gap("060f-absent", format!("060f[{last}] (the last voter) is absent")) };
                    let (mv, md): (B32, B32) = (row[4..36].try_into().unwrap(), row[36..68].try_into().unwrap());
                    let mk = crate::exec::decisions::budget_key(&md, &mv);
                    let Some(mut mb) = ov.get(&mk).and_then(|x| crate::exec::decisions::VoterBudget::dec(&x)) else { return gap("0609-absent", "0609 of the voter moved into the freed slot is absent") };
                    mb.f3 = slot;
                    ov.put(crate::exec::decisions::voter_at_key(slot), row);
                    ov.put(mk, mb.enc());
                }
                ov.del(crate::exec::decisions::voter_at_key(last));
                v.voters = last;
                v.next = (v.next - 1).min(last);
                bud.f3 = u32::MAX;
                ov.put(crate::exec::decisions::budget_key(&dec, &voter), bud.enc());
                out.log.push(format!("vote scan: voter {} left the list of finished decision {}", hex::encode(&voter[..4]), hex::encode(&dec[..4])));
                used += price;
                taken = true;
                out.vote_steps += 1;
                continue;
            }
            if let Some(j) = plan.job {
                out.log.push(format!("vote job for voter {} in decision {}: mode {} next {} num {} den {}", hex::encode(&j.voter[..4]), hex::encode(&j.decision[..4]), j.mode, j.next, j.num, j.den));
                ov.put(key(0x0611, &[]), j.enc());
            }
            used += price;
            taken = true;
            out.vote_steps += 1;
            v.next -= 1;
        }
        if v != before {
            ov.put(k0612, v.enc());
        }
    }
    if ptdh_on && votes_first {
        used += crate::ptdh_scan::run(ov, &grant_in, budget.saturating_sub(used))?;
    }
    out.spent = (used - inp.used as u64).min(u32::MAX as u64) as u32;
    Ok(out)
}

/// The `0601-layout` gap with what the Mac needs to see (public numbers only): the value length, the gap count the layout read, the base length the model expects (355 + 8 g) and the
/// first 4 bytes of the decision id. A value that is not 355 + 8 g (+ 32 with a creditor) is the model's layout gap (49,202, spec data 2026-12-05), not a state difference.
fn layout_gap(e: crate::exec::Res, decision: &B32, dv: &[u8]) -> RollGap {
    use crate::exec::series::{View, CFG_CREDITOR, CFG_GAPS, DEC_BASE_LEN, DEC_CONFIG_AT};
    let flag = dv.get(DEC_CONFIG_AT + CFG_CREDITOR).copied();
    let cs = View::creditor_shift(dv).unwrap_or(0);
    let at = DEC_CONFIG_AT + CFG_GAPS + cs;
    let g = dv.get(at..at + 4).map(|x| u32::from_be_bytes(x.try_into().unwrap()));
    let want = g.map(|g| DEC_BASE_LEN as u64 + 8 * u64::from(g) + cs as u64);
    RollGap { name: "0601-layout", need: format!("{e:?}: decision {}.. has a 0601 value of {} bytes: creditor flag {:?} (shift {}), gap count {:?} at +{}, so {} bytes expected ({} + 8 g + creditor); the difference is the unknown tail", hex::encode(&decision[..4]), dv.len(), flag, cs, g, at, want.map_or("?".into(), |w| w.to_string()), DEC_BASE_LEN) }
}

/// The voter step of the vote scan (`scan::step`, no job running) [BIN 0.29.0 x86_64, V94 + this decode]: reads the voter's `060f` row at `slot` (voter b32, decision b32), the decision `0601`,
/// the budget `0609`; a decision that is not published (status 2) is a named Gap (status 3 / 4 runs `votes::leave_list` + a 0609 put, not wired); the credit is `ScanCredit::credit` =
/// `credit::credit`: source 1 without ptdh is `ratings::cap::cap` (the voter's bound wallets over the applied day's wallet leaves, the same number the rating scan uses; reads = bound wallets + 1),
/// sources 0, 2 and 3 (ptdh off) are 0 with 0 reads, source 4 reads one 0701 / 0704 row (V96 8.4, clamped at 0, 1 read), ptdh on is a Gap. `scan_job_mode` then decides: no job moves the cursor only; a job is
/// `records::write 0611` of `VoteJob { voter, decision, mode, next = 0609 f1, num = credit saturated to u64, den = 0609 f0, start = height }`. Price 14,100 + 3,700 x reads.
fn vote_voter_plan(ov: &Ov, inp: &RollIn, applied: u32, slot: u32) -> Result<VoterPlan, RollGap> {
    use crate::exec::decisions::{budget_key, scan_job_mode, voter_at_key, voter_step_price, VoterBudget};
    let Some(row) = ov.get(&voter_at_key(slot)).filter(|r| r.len() == 68) else { return gap("060f-absent", format!("060f[{slot}] (the voter at the scan cursor) is absent or not 68 bytes")) };
    let (a, b): (B32, B32) = (row[4..36].try_into().unwrap(), row[36..68].try_into().unwrap());
    let Some(dv) = ov.get(&key(0x0601, &[&b])) else { return gap("0601-absent", format!("0601 of the decision at 060f[{slot}] is absent")) };
    let d = crate::exec::vote::DecView::parse(&dv).map_err(|e| layout_gap(e, &b, &dv))?;
    let Some(bud) = ov.get(&budget_key(&b, &a)).and_then(|v| VoterBudget::dec(&v)) else { return gap("0609-absent", format!("0609 of the voter at 060f[{slot}] is absent or malformed")) };
    // [BIN `scan::step` 0x1033361eb] status 3 (ended) or 4 (archived): no credit, `votes::leave_list` (swap-remove of 060f[0609.f3], the moved voter's 0609.f3 := slot, 0612 voters - 1 and
    // scanNext := min(scanNext, voters - 1)), 0609.f3 := u32::MAX (leave_list sets it in memory) and a put of the voter's 0609; price w5 = 21,500. Every other status takes the credit path
    // (the binary has no separate branch: a draft decision cannot hold votes).
    if matches!(d.status, 3 | 4) {
        return Ok(VoterPlan { price: voter_step_price(true, 0), job: None, finished: Some((a, b, bud)) });
    }
    let rules = crate::exec::rules::Rules::chain(crate::fork_table::rule_at_slot(inp.slot).max(7));
    // [INF] ptdh (rule 10): sources 1 and 3 read `wallets_read` + 1 + flag + `room_reads` (EXECUTOR-VOTE-SCAN 3). With NO 0814 PtdhHolder row in the state (no loan has opened: "loans may not
    // open until the waves' move is complete") `room_reads` = 1 + 3 x popcount(0) = 1 and the flag is taken as 0, so a source-1/3 voter reads N + 2 and the credit is the plain wallet cap (lent
    // TDH adds nothing). A state with any 0814 row is a named Gap. `EXEC_SCAN_PTDH_FLAG=1` adds one read for the unknown flag (probe).
    let ptdh_extra = if rules.ptdh {
        // official `ptdh::credit::room_reads`: the vote scan's room test counts the most reads steps 1 to 5 of `credit` can make from the VOTER's own PtdhHolder (0816, holder kind 1 = principal): 1 with no record
        // (every voter while no lent TDH touches it, whatever other grants exist), else 1 + 2 [narrowKeys > 0] + 2 [In records] + 3 x popcount(receivingMask). P69's record is not defined at any rule set we hold.
        crate::ptdh_row::room_reads(ov, &a)? + std::env::var("EXEC_SCAN_PTDH_FLAG").ok().and_then(|v| v.parse::<u64>().ok()).unwrap_or(0)
    } else { 0 };
    let (credit, reads) = match d.credit_source {
        1 | 3 if rules.ptdh || d.credit_source == 1 => {
            let Some(lv) = inp.leaves.filter(|l| l.has_day(applied)) else { return gap("wallet-leaves", leaves_need(applied)) };
            let bound = bound_wallets(ov, &a);
            let t = lv.cap(applied, &bound).unwrap_or(0);
            let credit = match ov.get(&crate::ptdh_row::holder_key(crate::ptdh_row::PRINCIPAL, &a)) {
                // official `decisions::credit::credit` under the pTDH row, source 1: T = cap(p), then `ptdh::credit::credit` with the scan's `need`: the whole credit for a walk (a voter above maxVotesPerVoter whose
                // bounded walk cannot reach its first vote), else what the check tests (the peak for ENTRY scope, else spent)
                Some(hv) if rules.ptdh && d.credit_source == 1 => {
                    let walk = d.ended_height >= bud.f2 && u64::from(bud.f1) > rules.max_votes_per_voter;
                    let need = if walk { u128::MAX } else { u128::from(if d.scope == 2 { bud.f4 } else { bud.f0 }) };
                    let mask = crate::ptdh_row::Holder::dec(&hv).map(|h| h.receiving_mask).unwrap_or(0);
                    let at = if mask != 0 {
                        let n = ov.get(&key(0x0101, &[&a])).and_then(|v| Principal::dec(&v)).map(|p| p.wallets).unwrap_or(0);
                        crate::ptdh_row::bound_at_wallets(ov, &a, n as u32)?
                    } else { Vec::new() };
                    crate::ptdh_row::credit(ov, &a, &at, &d.wave, &b, t, need)?
                }
                _ => t,
            };
            (credit, bound.len() as u64 + 1 + ptdh_extra)
        }
        // [BIN V96 8.4, `credit::credit` 0x10337e950, ptdh off] a creditor reads the 0701 Rating (creditor, matter 1, target kind 1, the voter, category = credit_param), no creditor the 0704
        // RatingTotal (target kind 1, the voter, matter 1, category); the credit is the value sign-extended, negative -> 0, absent -> 0; the scan prices it as 1 read.
        4 => {
            let k = match d.creditor {
                Some(c) => key(0x0701, &[&c, &[1], &[1], &a, &d.credit_param]),
                None => key(0x0704, &[&[1], &a, &[1], &d.credit_param]),
            };
            let v = ov.get(&k);
            let val: i128 = match (d.creditor.is_some(), v) {
                (_, None) => 0,
                (true, Some(r)) => Rating::dec(&r).map(|r| r.value as i128).ok_or(RollGap { name: "0701-layout", need: "the creditor's 0701 row does not decode".into() })?,
                (false, Some(r)) => Total::dec(&r).map(|t| t.sum).ok_or(RollGap { name: "0704-layout", need: "the 0704 rating total does not decode".into() })?,
            };
            // the 0704 sum is i128; the rating value i64; [INF] the clamp is `max(0)` on the i128 (the spec says "sign-extended to i128, negative -> 0")
            (val.max(0) as u128, 1)
        }
        _ => (0, 0),
    };
    let job = scan_job_mode(d.ended_height, &bud, d.scope, rules.max_votes_per_voter, credit).map(|mode| VoteJob {
        voter: a,
        decision: b,
        mode,
        next: bud.f1,
        num: u64::try_from(credit).unwrap_or(u64::MAX),
        den: bud.f0,
        start: inp.height,
    });
    Ok(VoterPlan { price: voter_step_price(false, reads), job, finished: None })
}
/// One planned job step: the price, the writes in the official order (`None` = delete) and the number of `entry::change` calls (each takes one EntryOrdinal).
struct JobPlan {
    price: u64,
    writes: Vec<(Vec<u8>, Option<Vec<u8>>)>,
    entry_changes: u32,
}
/// Official `votes::budget_store` (decisions/votes.rs): a budget that holds a vote is put; one with none leaves VoterAt first when it is listed (`leave_list`: the last budget moves into its place, `scanNext` is
/// clamped, 0612 and the moved 0609 are written) and is deleted. The writes are appended to `writes`.
fn budget_store_writes(ov: &Ov, voter: &B32, dec: &B32, b: &crate::exec::decisions::VoterBudget, writes: &mut Vec<(Vec<u8>, Option<Vec<u8>>)>) -> Result<(), RollGap> {
    use crate::exec::decisions::{budget_key, scan_dec, scan_key, scan_value, voter_at_key};
    let bk = budget_key(dec, voter);
    if b.f1 != 0 {
        writes.push((bk, Some(b.enc())));
        return Ok(());
    }
    if b.f3 != u32::MAX {
        let Some(mut sc) = ov.get(&scan_key()).and_then(|v| scan_dec(&v)) else { return gap("0612-absent", "the vote scan record 0612 is absent: leave_list cannot run") };
        let (n, slot) = (sc.0, b.f3);
        if n == 0 || slot > n - 1 { return gap("leave-list", format!("leave_list of 060f[{slot}] with {n} voters (an invariant of the official code)")); }
        let last = n - 1;
        if slot < last {
            let Some(row) = ov.get(&voter_at_key(last)).filter(|r| r.len() == 68) else { return gap("060f-absent", format!("060f[{last}] (the last voter) is absent")) };
            let (mv, md): (B32, B32) = (row[4..36].try_into().unwrap(), row[36..68].try_into().unwrap());
            let mk = budget_key(&md, &mv);
            let Some(mut mb) = ov.get(&mk).and_then(|x| crate::exec::decisions::VoterBudget::dec(&x)) else { return gap("0609-absent", "0609 of the voter moved into the freed slot is absent") };
            mb.f3 = slot;
            writes.push((voter_at_key(slot), Some(row)));
            writes.push((mk, Some(mb.enc())));
        }
        writes.push((voter_at_key(last), None));
        sc.0 = last;
        sc.3 = sc.3.min(last);
        writes.push((scan_key(), Some(scan_value(sc))));
    }
    writes.push((bk, None));
    Ok(())
}
/// One step of the running vote reduction (0611 = the official `VoteReduce`), after `chain-exec/src/decisions/scan.rs` and `votes.rs` of github.com/6529-Collections/6529-validator v0.31.18 (Apache-2.0; logic re-expressed, no file copied): `decisions::scan::reduction_step` and its `unit_price` (decisions/scan.rs, read in full; the scan prices are `Work::at(3,700, ..)`):
/// * the decision is no longer PUBLISHED: the reduction ends (0611 deleted, `budget_store`), `scan_step` 11,100 (+ `scan_end_empty` 7,400 when the budget holds no vote);
/// * at `next` 0, phase 1 (RELEASE, mode 1): `walkedHeight := start`; a budget within `num` (peak for ENTRY scope, else spent) ends it, else phase 2 (CUT, mode 2) starts with `den := spent`, `next := activeVotes`: 11,100 (+ 7,400 on an
///   empty budget that ends); phase 2: ENTRY scope `peak := min(peak, num)`, ends;
/// * an item (VoteAt[next - 1]): an entry no longer ACTIVE releases the vote (`spent -= |v|`, and in phase 2 under DECISION scope `den -= |v|`) at 31,600; phase 1 on an ACTIVE entry keeps it, 19,000; phase 2 cuts it:
///   unchanged 22,700, cut to a nonzero amount 34,600 (`entry::change`, spent lowered, the vote put), cut to 0 42,000 (the same, the vote removed by swap, `votes::remove`).
fn vote_job_plan(ov: &Ov, inp: &RollIn, job: &VoteJob, ordinal: u32) -> Result<JobPlan, RollGap> {
    use crate::exec::decisions::{budget_key, job_step_price, reduce_vote, remove_at, release_at, vote_at_key, vote_dec, vote_key, vote_value, JobVote, VoterBudget, ENTRY_ACTIVE};
    use crate::exec::vote::{entry_change, hist_key, DecView, EntryView};
    const STEP: u64 = 11_100; // `scan_step`: 3 reads
    const WALK_READ: u64 = 7_900; // 2 reads + 500
    const RELEASE_MORE: u64 = 12_600; // 3 reads + 1,500
    const END_EMPTY: u64 = 7_400; // 2 reads
    let dk = key(0x0601, &[&job.decision]);
    let Some(dv) = ov.get(&dk) else { return gap("0601-absent", "0601 of the running job's decision is absent") };
    let d = DecView::parse(&dv).map_err(|e| layout_gap(e, &job.decision, &dv))?;
    let bk = budget_key(&job.decision, &job.voter);
    let Some(mut bud) = ov.get(&bk).and_then(|v| VoterBudget::dec(&v)) else { return gap("0609-absent", "0609 of the running job's voter is absent or malformed") };
    let entry_scope = d.scope == 2;
    let k0611 = key(0x0611, &[]);
    let mut writes: Vec<(Vec<u8>, Option<Vec<u8>>)> = vec![];
    if d.status != 2 {
        writes.push((k0611, None));
        budget_store_writes(ov, &job.voter, &job.decision, &bud, &mut writes)?;
        return Ok(JobPlan { price: STEP + if bud.f1 == 0 { END_EMPTY } else { 0 }, writes, entry_changes: 0 });
    }
    if job.next == 0 {
        let held;
        if job.mode == 1 {
            bud.f2 = job.start;
            held = if entry_scope { bud.f4 } else { bud.f0 };
            if held > job.num {
                writes.push((k0611, Some(VoteJob { mode: 2, next: bud.f1, den: bud.f0, ..job.clone() }.enc())));
                writes.push((bk, Some(bud.enc())));
                return Ok(JobPlan { price: STEP, writes, entry_changes: 0 });
            }
        } else if entry_scope {
            bud.f4 = bud.f4.min(job.num);
        }
        writes.push((k0611, None));
        budget_store_writes(ov, &job.voter, &job.decision, &bud, &mut writes)?;
        return Ok(JobPlan { price: STEP + if bud.f1 == 0 { END_EMPTY } else { 0 }, writes, entry_changes: 0 });
    }
    let idx = job.next - 1;
    let at = vote_at_key(&job.voter, &job.decision, idx);
    let Some(eid) = ov.get(&at).filter(|r| r.len() == 36).map(|r| -> B32 { r[4..36].try_into().unwrap() }) else { return gap("060e-absent", format!("060e[{idx}] of the job's voter is absent")) };
    let vk = vote_key(&job.voter, &job.decision, &eid);
    let Some((old, version, index)) = ov.get(&vk).and_then(|v| vote_dec(&v)) else { return gap("0607-absent", "0607 of the job's item is absent") };
    let ek = key(0x0603, &[&eid]);
    let Some(ev) = ov.get(&ek) else { return gap("0603-absent", "0603 of the job's item is absent") };
    let entry = EntryView::parse(&ev).map_err(|e| RollGap { name: "0603-layout", need: format!("{e:?}") })?;
    let cursor = |n: u32, den: u64| (k0611.clone(), Some(VoteJob { next: n, den, ..job.clone() }.enc()));
    // a scratch executor over the rows `votes::release` / `votes::remove` touch (the list's slot, its last slot, the votes)
    let scratch = |extra: &[Vec<u8>]| -> crate::exec::Exec {
        let mut st = std::collections::BTreeMap::new();
        let last = bud.f1.saturating_sub(1);
        for k in [vk.clone(), at.clone(), vote_at_key(&job.voter, &job.decision, last)].iter().chain(extra.iter()) {
            if let Some(r) = ov.get(k) { st.insert(k.clone(), r); }
        }
        if let Some(m) = ov.get(&vote_at_key(&job.voter, &job.decision, last)).filter(|r| r.len() == 36) {
            let moved: B32 = m[4..36].try_into().unwrap();
            let mk = vote_key(&job.voter, &job.decision, &moved);
            if let Some(r) = ov.get(&mk) { st.insert(mk, r); }
        }
        let mut ctx = crate::exec::Ctx::new(crate::exec::Rules::chain(crate::fork_table::rule_at_slot(inp.slot).max(7)));
        ctx.height = inp.height;
        crate::exec::Exec::new(st, ctx, 0)
    };
    let push_ex = |ex: &crate::exec::Exec, writes: &mut Vec<(Vec<u8>, Option<Vec<u8>>)>| {
        for w in &ex.writes {
            writes.push((w.key.clone(), if w.removed { None } else { ex.st.get(&w.key).cloned() }));
        }
    };
    let (mut den, mut b2) = (job.den, bud.clone());
    if entry.active != ENTRY_ACTIVE {
        // `votes::release`: the vote leaves by swap and `spent` falls by its size; phase 2 under DECISION scope lowers `den` by it
        let mut ex = scratch(&[]);
        release_at(&mut ex, &job.voter, &job.decision, &mut b2, idx, &eid, bud.f1).map_err(|e| RollGap { name: "vote-job-release", need: format!("{e:?}") })?;
        if job.mode == 2 && !entry_scope {
            den = den.checked_sub(old.unsigned_abs()).ok_or(RollGap { name: "vote-job-den", need: "a share's den below a vote (an invariant of the official code)".into() })?;
        }
        push_ex(&ex, &mut writes);
        writes.push(cursor(idx, den));
        writes.push((bk, Some(b2.enc())));
        return Ok(JobPlan { price: STEP + WALK_READ + RELEASE_MORE, writes, entry_changes: 0 });
    }
    if job.mode == 1 {
        // phase 1 on an ACTIVE entry: kept, only the cursor moves
        writes.push(cursor(idx, den));
        writes.push((bk, Some(bud.enc())));
        return Ok(JobPlan { price: STEP + WALK_READ, writes, entry_changes: 0 });
    }
    let new = reduce_vote(old, d.scope, job.mode, job.num, job.den);
    if new == old {
        writes.push(cursor(idx, den));
        writes.push((bk, Some(bud.enc())));
        return Ok(JobPlan { price: job_step_price(JobVote::Unchanged), writes, entry_changes: 0 });
    }
    // entry::change on a scratch executor over the keys it reads (the entry and its 0604 rows), at the block time with the running EntryOrdinal
    let mut st = std::collections::BTreeMap::new();
    st.insert(ek.clone(), ev.clone());
    for i in [entry.hist_start.saturating_add(1), entry.hist_start.saturating_add(2), entry.hist_start, entry.hist_count] {
        if let Some(r) = ov.get(&hist_key(&eid, i)) {
            st.insert(hist_key(&eid, i), r);
        }
    }
    let now = crate::state::GENESIS_MS + inp.slot * crate::state::SLOT_MS;
    let mut ctx = crate::exec::Ctx::new(crate::exec::Rules::chain(crate::fork_table::rule_at_slot(inp.slot).max(7)));
    ctx.height = inp.height;
    ctx.now_ms = now;
    ctx.hooks.entry_ordinal = Some(ordinal);
    let mut ex = crate::exec::Exec::new(st, ctx, 0);
    entry_change(&mut ex, &eid, &ek, ev, &entry, &d, old, new, now, inp.height).map_err(|e| RollGap { name: "vote-job-entry-change", need: format!("{e:?}") })?;
    push_ex(&ex, &mut writes);
    b2.f0 = b2.f0.checked_sub(old.unsigned_abs() - new.unsigned_abs()).ok_or(RollGap { name: "vote-job-spent", need: "0609 spent underflow (0x19)".into() })?;
    let price;
    if new == 0 {
        // `votes::remove`: the vote leaves by swap, `spent` already lowered by its whole size
        let mut ex = scratch(&[]);
        remove_at(&mut ex, &job.voter, &job.decision, &mut b2, idx, &eid, bud.f1).map_err(|e| RollGap { name: "vote-job-remove", need: format!("{e:?}") })?;
        push_ex(&ex, &mut writes);
        price = job_step_price(JobVote::Removed);
    } else {
        writes.push((vk.clone(), Some(vote_value(new, version, index))));
        price = job_step_price(JobVote::Shrunk);
    }
    writes.push(cursor(idx, den));
    writes.push((bk, Some(b2.enc())));
    Ok(JobPlan { price, writes, entry_changes: 1 })
}
/// What one scan voter step does: its price, a 0611 job to put, or the finished-decision leave.
struct VoterPlan {
    price: u64,
    job: Option<VoteJob>,
    finished: Option<(B32, B32, crate::exec::decisions::VoterBudget)>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state_predict::View;

    #[derive(Default)]
    struct Mem(BTreeMap<Vec<u8>, Vec<u8>>);
    impl View for Mem {
        fn get(&self, k: &[u8]) -> Option<Vec<u8>> {
            self.0.get(k).cloned()
        }
        fn scan(&self, pre: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
            self.0.range(pre.to_vec()..).take_while(|(k, _)| k.starts_with(pre)).map(|(k, v)| (k.clone(), v.clone())).collect()
        }
    }
    fn vectors() -> Vec<serde_json::Value> {
        serde_json::from_str::<serde_json::Value>(include_str!("../testdata/rule7_v71.json")).unwrap()["vectors"].as_array().unwrap().clone()
    }
    fn roll_vectors() -> serde_json::Value {
        serde_json::from_str(include_str!("../testdata/rule7_roll.json")).unwrap()
    }
    fn id(n: u8) -> B32 {
        [n; 32]
    }
    /// A distinct cid per rater index (a u8 `0xc0 + k` overflows past 63 raters).
    fn cid_of(k: usize) -> B32 {
        let mut c = [0xc0u8; 32];
        c[30..].copy_from_slice(&(k as u16).to_be_bytes());
        c
    }
    fn principal(wallets: u8) -> Vec<u8> {
        let mut p = Principal::new(1, 1, [0; 20], "");
        p.wallets = wallets;
        p.enc()
    }
    /// A state with `n` raters in matter 1 (rater k = id(k + 1), `wallets[k]` bound wallets, `spent[k]` spent in one rating each), 0707 / 0703 / 0701 / 0706 consistent.
    fn state(wallets: &[u8], spent: &[u64], finished: u32, applied_idle: u32) -> Mem {
        let mut m = Mem::default();
        let n = wallets.len() as u32;
        m.0.insert(key(0x0708, &[]), RatingScan { raters1: n, raters2: 0, scan_day: 0, matter: 0, next: 0, finished_day: finished }.enc());
        m.0.insert(key(0x050b, &[]), [vec![0x05, 0x0b, 0, 1], vec![0; 32], 5u64.to_be_bytes().to_vec(), 5u64.to_be_bytes().to_vec(), 1u64.to_be_bytes().to_vec(), 46338u64.to_be_bytes().to_vec()].concat());
        m.0.insert(key(0x010d, &[]), val_010d(applied_idle));
        // a vote scan that never opens (finishedDay far ahead): the rating-scan tests do not exercise 0612 (absent 0612 = 0 voters, V74.3, has its own test)
        m.0.insert(key(0x0612, &[]), VoteScan { voters: 0, scan_day: 0, matter: 0, next: 0, finished_day: 99_999 }.enc());
        for (k, (w, s)) in wallets.iter().zip(spent).enumerate() {
            let r = id(k as u8 + 1);
            m.0.insert(key(0x0101, &[&r]), principal(*w));
            m.0.insert(key(0x0707, &[&[1], &(k as u32).to_be_bytes()]), W::rec(0x0707).raw(&r).done());
            m.0.insert(key(0x0703, &[&r, &[1]]), RaterBudget { spent: *s, count: 1, rater_index: k as u32 }.enc());
            let (tk, t, c) = (1u8, id(0xa0), id(0xb0));
            m.0.insert(key(0x0706, &[&r, &[1], &0u32.to_be_bytes()]), W::rec(0x0706).u8(tk).raw(&t).raw(&c).done());
            m.0.insert(key(0x0701, &[&r, &[1], &[tk], &t, &c]), Rating { value: *s as i64, updated: 9, via_grant: None, index: 0 }.enc());
            m.0.insert(key(0x0702, &[&[tk], &t, &[1], &c, &r]), vec![0x07, 0x02, 0, 1]);
            for cc in [c, [0xff; 32]] {
                let kk = key(0x0704, &[&[tk], &t, &[1], &cc]);
                let mut tot = m.0.get(&kk).and_then(|v| Total::dec(v)).unwrap_or_default();
                tot.sum += *s as i128;
                tot.raters += 1;
                m.0.insert(kk, tot.enc());
            }
            // three bound wallets are enough for the cap tests: wallet addresses 20 bytes (k, j)
            for j in 0..*w {
                m.0.insert(key(0x0103, &[&r, &wallet(k as u8, j)]), vec![0x01, 0x03, 0, 1]);
            }
        }
        m
    }
    fn wallet(k: u8, j: u8) -> [u8; 20] {
        let mut a = [0u8; 20];
        a[18] = k;
        a[19] = j;
        a
    }
    fn val_010d(done: u32) -> Vec<u8> {
        // d0 = 0 (idle), phase 0, step 0, doneDay = done, then the pairs
        let mut v = vec![0x01, 0x0d, 0, 1];
        v.extend(0u32.to_be_bytes());
        v.push(0);
        v.extend(0u64.to_be_bytes());
        v.extend(done.to_be_bytes());
        v.extend(vec![0u8; 72]);
        v
    }
    /// identity_final = wallets x per_wallet_final, so the cap of a rater is wallets x per_wallet_final (A = B = M).
    fn leaves_for(day: u32, per_wallet_final: u64, n_raters: usize, wallets: &[u8]) -> WalletLeaves {
        let mut m = BTreeMap::new();
        for k in 0..n_raters {
            for j in 0..wallets[k] {
                m.insert(wallet(k as u8, j), Leaf { cid: cid_of(k), identity_final: per_wallet_final * wallets[k] as u64, wallet_final: per_wallet_final, n_wallets: wallets[k] });
            }
        }
        let mut l = WalletLeaves::default();
        l.insert_day(day, m);
        l
    }
    fn tables(day: u32) -> TdhTables {
        let json = format!("{{\"day\": {day}, \"total_tdh\": 1, \"weights\": {{\"0x{}\": 5}}}}", "11".repeat(20));
        TdhTables::single(crate::predict_sys::TdhWeights::parse(&json).unwrap())
    }

    fn v74() -> Vec<serde_json::Value> {
        let j: serde_json::Value = serde_json::from_str(include_str!("../testdata/rule7_v74.json")).unwrap();
        j["vectors"].as_array().unwrap().clone()
    }
    fn n(v: &serde_json::Value) -> i128 {
        v.as_i64().map(|x| x as i128).or_else(|| v.as_u64().map(|x| x as i128)).unwrap()
    }
    fn rec5(v: &serde_json::Value) -> VoteScan {
        let a: Vec<i128> = v.as_array().unwrap().iter().map(n).collect();
        VoteScan { voters: a[0] as u32, scan_day: a[1] as u32, matter: a[2] as u8, next: a[3] as u32, finished_day: a[4] as u32 }
    }
    fn arr5(r: &VoteScan) -> Vec<i128> {
        vec![r.voters as i128, r.scan_day as i128, r.matter as i128, r.next as i128, r.finished_day as i128]
    }
    #[test]
    fn v74_vectors_cap_price_voters_move_and_block_order() {
        let mut seen = 0;
        for v in v74() {
            let (i, e) = (&v["input"], &v["expected"]);
            match v["kind"].as_str().unwrap() {
                "r7.cap_of" => {
                    let leaves: Vec<(u64, u128)> = i["leaves"].as_array().unwrap().iter().map(|x| (n(&x[0]) as u64, n(&x[1]) as u128)).collect();
                    let cap = cap_of(&leaves);
                    assert_eq!(cap as i128, n(&e["cap"]), "{}", v["name"]);
                    assert_eq!(check5_clamp(cap) as i128, n(&e["check5"]), "{}", v["name"]);
                }
                "r7.vote_price" => {
                    let (old, limit) = (n(&i["old"]) as i64, n(&i["limit"]));
                    let new = vote_new(old, limit);
                    assert_eq!(new as i128, n(&e["new"]), "{}", v["name"]);
                    assert_eq!(vote_item_price(vote_item(old, new)) as i128, n(&e["price"]), "{}", v["name"]);
                }
                "r7.voter_list" => {
                    let mut rec = rec5(&i["rec"]);
                    let mut list: Vec<String> = i["list"].as_array().unwrap().iter().map(|x| x.as_str().unwrap().to_string()).collect();
                    for op in i["ops"].as_array().unwrap() {
                        (rec, list) = match op[0].as_str().unwrap() {
                            "add" => voter_add(&rec, &list, op[1].as_str().unwrap().to_string()),
                            _ => voter_leave(&rec, &list, n(&op[1]) as usize),
                        };
                    }
                    assert_eq!(arr5(&rec), e["rec"].as_array().unwrap().iter().map(n).collect::<Vec<_>>(), "{}", v["name"]);
                    assert_eq!(list, e["list"].as_array().unwrap().iter().map(|x| x.as_str().unwrap().to_string()).collect::<Vec<_>>());
                    assert_eq!(arr5(&vote_scan_start_row(&rec, n(&i["day"]) as u32)), e["start"].as_array().unwrap().iter().map(n).collect::<Vec<_>>());
                }
                "r7.rating_move" => {
                    // the same fix-up the reduction does: only the index changes (see reduce_one_never_touches_updated_height for the real write set)
                    let row = &i["row"];
                    let r = Rating { value: n(&row["value"]) as i64, updated: n(&row["updated_height"]) as u64, via_grant: None, index: n(&row["index"]) as u32 };
                    let moved = Rating { index: n(&i["index"]) as u32, ..r };
                    assert_eq!((moved.value as i128, moved.updated as i128, moved.index as i128), (n(&e["value"]), n(&e["updated_height"]), n(&e["index"])));
                }
                "r7.block_order" => {
                    let o = block_order(i["native"].as_bool().unwrap(), i["ptdh"].as_bool().unwrap(), i["votes_first"].as_bool().unwrap(), i["agree"].as_bool().unwrap(), true);
                    let want: Vec<&str> = e["order"].as_array().unwrap().iter().map(|x| x.as_str().unwrap()).collect();
                    assert_eq!(o, want, "{}", v["name"]);
                    assert_eq!(apply_seen_by(&o, "bindings::step"), e["apply_seen_by_scans"].as_bool().unwrap());
                }
                "replay.cmd" => continue,
                k => panic!("unknown kind {k}"),
            }
            seen += 1;
        }
        assert_eq!(seen, 13, "14 vectors, one of them a replay command");
    }

    #[test]
    fn the_executor_order_is_the_rule_7_block_order_and_the_scans_read_the_prior_day() {
        let o = block_order(RULE7_NATIVE_MEMBERSHIP, RULE7_PTDH, false, true, true);
        let at = |s: &str| o.iter().position(|x| *x == s).unwrap();
        assert!(at("ratings::scan::run_priced") < at("vote_scan") && at("vote_scan") < at("roster::scan_step") && at("roster::scan_step") < at("attest::clean"));
        assert!(at("attest::clean") < at("items::run_queue") && at("items::run_queue") < at("import::step"));
        for scan in ["bindings::step", "ratings::scan::run_priced", "vote_scan", "roster::scan_step", "attest::clean"] {
            assert!(!apply_seen_by(&o, scan), "{scan} must not see the new day in the apply block");
        }
        assert!(ROLL_BEFORE_ROSTER_SCAN);
    }

    #[test]
    fn voter_leave_clamps_scan_next_like_the_v76_leave_list() {
        let rec = VoteScan { voters: 3, scan_day: 20789, matter: 1, next: 3, finished_day: 20788 };
        let (r, l) = voter_leave(&rec, &["a", "b", "c"], 1);
        assert_eq!((r.voters, r.next, l), (2, 2, vec!["a", "c"]));
    }

    #[test]
    fn the_run_queue_switch_slips_only_on_a_zero_budget_when_it_refuses_the_first_item() {
        assert!(RUN_QUEUE_TAKES_FIRST_ON_ZERO_BUDGET, "default: no slip");
        assert!(!apply_slips(true, 0) && !apply_slips(true, 15_500));
        assert!(apply_slips(false, 0) && !apply_slips(false, 15_500));
    }

    #[test]
    fn a_rater_without_a_leaf_has_cap_zero_and_its_ratings_are_reduced_away() {
        // V74.1: cap::cap = Ok(0) with no leaf (no gap): the scan opens a job num 0 for a rater with spent > 0
        let m = state(&[1], &[7], 20788, 20789);
        let mut l = WalletLeaves::default();
        l.insert_day(20789, BTreeMap::new());
        let t = tables(20789);
        let mut ov = Ov { prior: &m, m: Default::default() };
        let out = run(&mut ov, &RollIn { slot: 53_301, applied: 20789, used: 0, tdh: Some(&t), leaves: Some(&l), no_jobs: false, height: 0 }).unwrap();
        assert!(out.log.iter().any(|l| l.contains("num 0 den 7")), "{:?}", out.log);
    }

    #[test]
    fn reduce_one_never_touches_updated_height() {
        // V74.4: three ratings of one rater (slots 0..2), slot 0 scaled to 0 (removed: the last rating moves into slot 0), slot 1 scaled to a smaller value: updatedHeight of
        // every row stays 46400
        let r = id(1);
        let mut m = Mem::default();
        m.0.insert(key(0x0708, &[]), RatingScan { raters1: 1, raters2: 0, scan_day: 20789, matter: 1, next: 0, finished_day: 20788 }.enc());
        m.0.insert(key(0x0703, &[&r, &[1]]), RaterBudget { spent: 60, count: 3, rater_index: 0 }.enc());
        m.0.insert(key(0x0707, &[&[1], &0u32.to_be_bytes()]), W::rec(0x0707).raw(&r).done());
        for (i, v) in [(0u32, 10i64), (1, 20), (2, 30)] {
            let t = id(0xa0 + i as u8);
            let c = id(0xb0);
            m.0.insert(key(0x0706, &[&r, &[1], &i.to_be_bytes()]), W::rec(0x0706).u8(1).raw(&t).raw(&c).done());
            m.0.insert(key(0x0701, &[&r, &[1], &[1], &t, &c]), Rating { value: v, updated: 46_400, via_grant: None, index: i }.enc());
            m.0.insert(key(0x0702, &[&[1], &t, &[1], &c, &r]), vec![0x07, 0x02, 0, 1]);
            for cc in [c, [0xff; 32]] {
                m.0.insert(key(0x0704, &[&[1], &t, &[1], &cc]), Total { sum: v as i128, raters: 1, ..Default::default() }.enc());
            }
        }
        // num/den = 1/2: 10 -> 5, 20 -> 10, 30 -> 15 (none removed); then a second job with num 0 removes the rating at slot 1 and moves slot 2 into it
        m.0.insert(key(0x0709, &[]), ReduceJob { rater: r, matter: 1, next: 3, num: 1, den: 2 }.enc());
        let mut ov = Ov { prior: &m, m: Default::default() };
        run(&mut ov, &RollIn { slot: 53_400, applied: 20789, used: 0, tdh: None, leaves: None, no_jobs: true, height: 0 }).unwrap();
        for i in 0..3u8 {
            let t = id(0xa0 + i);
            let row = Rating::dec(&ov.get(&key(0x0701, &[&r, &[1], &[1], &t, &id(0xb0)])).unwrap()).unwrap();
            assert_eq!((row.value, row.updated), ([5, 10, 15][i as usize], 46_400), "slot {i}");
        }
        ov.put(key(0x0709, &[]), ReduceJob { rater: r, matter: 1, next: 2, num: 0, den: 15 }.enc());
        // job covers slots 1 and 0 (next counts down); slot 1 removed -> the rating of slot 2 moves into slot 1 with its updatedHeight intact
        let _ = run(&mut ov, &RollIn { slot: 53_401, applied: 20789, used: 0, tdh: None, leaves: None, no_jobs: true, height: 0 }).unwrap();
        for i in 0..3u8 {
            let t = id(0xa0 + i);
            if let Some(v) = ov.get(&key(0x0701, &[&r, &[1], &[1], &t, &id(0xb0)])) {
                assert_eq!(Rating::dec(&v).unwrap().updated, 46_400, "moved or kept row {i}");
            }
        }
    }

    #[test]
    fn absent_0612_is_zero_voters_start_then_close() {
        // V74.3: after the gate passes, 0612 absent starts as (0, A, 1, 0, 0) and the next step closes it as (0, 0, 0, 0, A); rating scan finished already
        let mut m = state(&[1], &[1], 20789, 20789);
        m.0.remove(&key(0x0612, &[]));
        m.0.insert(key(0x0708, &[]), RatingScan { raters1: 1, raters2: 0, scan_day: 0, matter: 0, next: 0, finished_day: 20789 }.enc());
        let mut ov = Ov { prior: &m, m: Default::default() };
        let out = run(&mut ov, &RollIn { slot: 53_301, applied: 20789, used: 0, tdh: None, leaves: None, no_jobs: false, height: 0 }).unwrap();
        let v = VoteScan::dec(&ov.get(&key(0x0612, &[])).unwrap()).unwrap();
        assert_eq!(v, VoteScan { voters: 0, scan_day: 0, matter: 0, next: 0, finished_day: 20789 }, "{out:?}");
    }

    #[test]
    fn day_arithmetic_equals_the_chain_day() {
        assert_eq!(roll_day(50_400), 20_788);
        assert_eq!(roll_day(53_279), 20_788);
        assert_eq!(roll_day(53_280), 20_789);
        for s in [0u64, 1_439, 1_440, 47_520, 50_399, 50_400, 53_040, 53_280, 99_999] {
            assert_eq!(roll_day(s) as u64, crate::consensus::model::day_of_slot(s), "slot {s}");
        }
    }

    #[test]
    fn codecs_have_the_spec_sizes_and_roundtrip() {
        let s = RatingScan { raters1: 868, raters2: 603, scan_day: 20788, matter: 1, next: 846, finished_day: 20787 };
        assert_eq!(s.enc().len(), 25); // V39.1: 4 + 3 u32 + u8 + 2 u32
        assert_eq!(RatingScan::dec(&s.enc()), Some(s));
        let v = VoteScan { voters: 163, scan_day: 20788, matter: 1, next: 162, finished_day: 20787 };
        assert_eq!(v.enc().len(), 21); // V53.2: 17 field bytes
        assert_eq!(VoteScan::dec(&v.enc()), Some(v));
        let j = ReduceJob { rater: id(7), matter: 1, next: 71, num: 60_998, den: 61_511 };
        assert_eq!(j.enc().len(), 57); // V39.3 0709 job shape
        assert_eq!(ReduceJob::dec(&j.enc()), Some(j));
    }

    fn v72() -> Vec<serde_json::Value> {
        serde_json::from_str::<serde_json::Value>(include_str!("../testdata/rule7_v72.json")).unwrap()["vectors"].as_array().unwrap().clone()
    }
    #[test]
    fn vote_scan_gate_and_step_vectors_of_v72() {
        let (mut g, mut st) = (0, 0);
        for v in v72() {
            let i = &v["input"];
            match v["kind"].as_str().unwrap() {
                "r7.scan_gate2" => {
                    let u = |k: &str| i[k].as_u64().unwrap() as u32;
                    assert_eq!(vote_scan_gate(i["may_start"].as_bool().unwrap(), i["import_completed"].as_bool().unwrap(), u("meta_day"), u("binding_done_day"), u("finished_day"), u("scan_matter") as u8), v["expected"]["start"].as_bool().unwrap(), "{}", v["name"]);
                    g += 1;
                }
                "r7.scan_steps" => {
                    let r: Vec<u32> = i["rec"].as_array().unwrap().iter().map(|x| x.as_u64().unwrap() as u32).collect();
                    let e: Vec<u32> = v["expected"]["rec"].as_array().unwrap().iter().map(|x| x.as_u64().unwrap() as u32).collect();
                    let rec = VoteScan { voters: r[0], scan_day: r[1], matter: r[2] as u8, next: r[3], finished_day: r[4] };
                    let got = vote_call_from(rec, i["steps"].as_u64().unwrap());
                    assert_eq!(vec![got.voters, got.scan_day, got.matter as u32, got.next, got.finished_day], e, "{}", v["name"]);
                    st += 1;
                }
                _ => {}
            }
        }
        assert!(g >= 2 && st >= 5, "{g} {st}");
        assert!(!vote_scan_gate(false, true, 20789, 20789, 20788, 0));
        assert!(!vote_scan_gate(true, false, 20789, 20789, 20788, 0));
    }
    /// n steps of a vote scan from `rec` (rule-7 slot, finished == applied day so no rating scan; the 010d doneDay is the record's day or finishedDay + 1).
    fn vote_call_from(rec: VoteScan, n: u64) -> VoteScan {
        let applied = if rec.matter != 0 { rec.scan_day } else { rec.finished_day };
        let mut m = state(&[1], &[10], applied, applied);
        m.0.insert(key(0x0612, &[]), rec.enc());
        let mut ov = Ov { prior: &m, m: Default::default() };
        let used = (2_000_000 - n * meter::vote_scan_step_price(VOTE_SCAN_K)) as u32;
        run(&mut ov, &RollIn { slot: 50_500, applied, used, tdh: None, leaves: None, no_jobs: true, height: 0 }).unwrap();
        VoteScan::dec(&ov.get(&key(0x0612, &[])).unwrap()).unwrap()
    }

    #[test]
    fn reduction_arithmetic_vectors() {
        // V39.3 reduce_one: sign(v) x floor(|v| x num / den); den 0 and an i64 overflow are errors
        for v in roll_vectors()["reduce_value"].as_array().unwrap() {
            let i = &v["input"];
            let got = reduce_value(i["v"].as_i64().unwrap(), i["num"].as_u64().unwrap(), i["den"].as_u64().unwrap());
            assert_eq!(got, v["expected"].as_i64(), "{}", v["name"]);
        }
        assert_eq!(reduce_value(-5, 1, 0), None);
    }

    #[test]
    fn no_pending_roll_costs_nothing() {
        // finished == applied, nothing running: no write, no spend, even without any table
        let m = state(&[1, 1], &[10, 10], 20788, 20788);
        let mut ov = Ov { prior: &m, m: Default::default() };
        let out = run(&mut ov, &RollIn { slot: 53_000, applied: 20788, used: 1_999_999, tdh: None, leaves: None, no_jobs: false, height: 0 }).unwrap();
        assert_eq!(out, RollOut::default());
        assert!(ov.m.is_empty());
        // before rule 7 the hook is off even with a pending day
        let m = state(&[1], &[10], 20786, 20787);
        let mut ov = Ov { prior: &m, m: Default::default() };
        assert_eq!(run(&mut ov, &RollIn { slot: 47_600, applied: 20787, used: 0, tdh: None, leaves: None, no_jobs: false, height: 0 }).unwrap(), RollOut::default());
    }

    #[test]
    fn day_20789_without_weights_is_the_named_gap_with_the_file_names() {
        let m = state(&[1, 1], &[10, 10], 20788, 20789);
        let mut ov = Ov { prior: &m, m: Default::default() };
        let t = tables(20788);
        let e = run(&mut ov, &RollIn { slot: 53_300, applied: 20789, used: 0, tdh: Some(&t), leaves: None, no_jobs: false, height: 0 }).unwrap_err();
        assert_eq!(e.name, "tdh-weights");
        let s = e.to_string();
        assert!(s.contains("tdh-account-weights-all-20789.json") && s.contains("tdh-account-weights-20789.json") && s.contains("applied day 20789"), "{s}");
        assert!(ov.m.is_empty());
    }

    #[test]
    fn day_20789_start_then_scan_needs_the_wallet_leaves() {
        // apply block is 'prior applied 20788' (no roll); the next block sees applied 20789: the rating scan starts, then its first step needs cap::cap
        let m = state(&[1, 1, 1], &[100, 100, 100], 20788, 20789);
        let t = tables(20789);
        let mut ov = Ov { prior: &m, m: Default::default() };
        let e = run(&mut ov, &RollIn { slot: 53_300, applied: 20788, used: 0, tdh: Some(&t), leaves: None, no_jobs: false, height: 0 }).unwrap();
        assert_eq!(e, RollOut::default(), "the apply block itself sees the old applied day: nothing runs");
        let e = run(&mut ov, &RollIn { slot: 53_301, applied: 20789, used: 0, tdh: Some(&t), leaves: None, no_jobs: false, height: 0 }).unwrap_err();
        assert_eq!(e.name, "wallet-leaves");
        assert!(e.to_string().contains("tdh-wallet-leaves-20789.json"), "{e}");
    }

    #[test]
    fn walk_block_takes_one_scan_step_and_starts_the_scan() {
        // 46364..46376 shape: the walk spent the whole budget; the scan starts and the first step is still taken (868 -> 855 in 13 commits)
        let m = state(&[1, 1, 1], &[100, 100, 100], 20788, 20789);
        let t = tables(20789);
        let leaves = leaves_for(20789, 1_000, 3, &[1, 1, 1]);
        let mut ov = Ov { prior: &m, m: Default::default() };
        let out = run(&mut ov, &RollIn { slot: 53_301, applied: 20789, used: 2_000_000, tdh: Some(&t), leaves: Some(&leaves), no_jobs: false, height: 0 }).unwrap();
        assert_eq!((out.scan_steps, out.reduce_steps, out.spent), (1, 0, 17_800));
        let s = RatingScan::dec(&ov.get(&key(0x0708, &[])).unwrap()).unwrap();
        assert_eq!((s.scan_day, s.matter, s.next, s.finished_day), (20789, 1, 2, 20788));
    }

    #[test]
    fn scan_steps_fit_the_budget_left_and_a_rater_over_its_cap_gets_a_job_then_reduction_runs() {
        // 46377 shape: 339,900 left after the walk; scan steps at 14,100 + 3,700 w, a job for the first rater over its cap, then reduction at 40,500
        let wallets = [2u8, 3, 1, 2, 1];
        let spent = [100u64, 100, 100, 400, 100];
        let m = state(&wallets, &spent, 20788, 20789);
        let t = tables(20789);
        // 100 per wallet: cap of rater k = wallets x 100 -> 200, 300, 100, 200, 100; spent 400 > 200 only for rater 3
        let leaves = leaves_for(20789, 100, 5, &wallets);
        let mut ov = Ov { prior: &m, m: Default::default() };
        let out = run(&mut ov, &RollIn { slot: 53_301, applied: 20789, used: 2_000_000 - 339_900, tdh: Some(&t), leaves: Some(&leaves), no_jobs: false, height: 0 }).unwrap();
        // scan order: next = 5 -> raters 4 (1 w), 3 (2 w: job), then reduction 1 step (one rating), then the scan continues after the job ends
        assert!(out.scan_steps >= 2 && out.reduce_steps == 1, "{out:?}");
        // the job for rater 3 had one rating of 400 and cap 200: scaled to 400 x 200 / 400 = 200, no removal
        let r3 = id(4);
        let b = RaterBudget::dec(&ov.get(&key(0x0703, &[&r3, &[1]])).unwrap()).unwrap();
        assert_eq!((b.spent, b.count), (200, 1));
        assert!(ov.get(&key(0x0709, &[])).is_none(), "a one-rating job ends in its first reduction step");
        // total of the rating's target fell by 200 in both 0704 keys
        let t1 = Total::dec(&ov.get(&key(0x0704, &[&[1], &id(0xa0), &[1], &id(0xb0)])).unwrap()).unwrap();
        assert_eq!(t1.sum, 100 + 100 + 100 + 200 + 100);
    }

    #[test]
    fn budget_stops_scan_steps_after_the_first() {
        // first step always, later steps only while price <= left: 3 steps of 17,800 fit in 60,000 left
        let m = state(&[1; 6], &[10; 6], 20788, 20789);
        let t = tables(20789);
        let leaves = leaves_for(20789, 100, 6, &[1; 6]);
        let mut ov = Ov { prior: &m, m: Default::default() };
        let out = run(&mut ov, &RollIn { slot: 53_301, applied: 20789, used: 2_000_000 - 60_000, tdh: Some(&t), leaves: Some(&leaves), no_jobs: false, height: 0 }).unwrap();
        assert_eq!(out.scan_steps, 3);
        assert_eq!(out.spent, 3 * 17_800);
    }

    /// docs/EXECUTOR.md 15m: from rule version 10 the merge step runs before the rating scan and the scan prices every rater with the hook: one absent read (2,400) when no merge names it.
    /// 53,301 (rule 8): 3 steps of 17,800 fit in 60,000 left; 59,100 (rule 10): steps of 20,200, so 2.
    #[test]
    fn from_rule_10_a_rating_scan_step_pays_the_merge_hook_and_the_merge_step_reads_its_queue() {
        let m = state(&[1; 6], &[10; 6], 20788, 20789);
        let t = tables(20789);
        let leaves = leaves_for(20789, 100, 6, &[1; 6]);
        let go = |slot: u64| {
            let mut ov = Ov { prior: &m, m: Default::default() };
            run(&mut ov, &RollIn { slot, applied: 20789, used: 2_000_000 - 60_000, tdh: Some(&t), leaves: Some(&leaves), no_jobs: false, height: 0 }).unwrap()
        };
        let (old, new) = (go(53_301), go(59_100));
        assert_eq!((old.scan_steps, old.spent), (3, 3 * 17_800));
        assert_eq!((new.scan_steps, new.spent), (2, 2 * (17_800 + 2_400)));
        // the merge step's own read: absent 2,400 without a MergeDueQueue row (0x011c), 3,700 with one; none before rule 10
        let mut with = Mem::default();
        with.0.insert(key(0x011c, &[]), W::rec(0x011c).u64(0).u64(0).done());
        assert_eq!((merge_step_cost(&Ov { prior: &m, m: Default::default() }, 59_100), merge_step_cost(&Ov { prior: &with, m: Default::default() }, 59_100)), (2_400, 3_700));
        assert_eq!(merge_step_cost(&Ov { prior: &m, m: Default::default() }, crate::fork_table::SLOT_R10 - 1), 0);
    }

    /// docs/EXECUTOR.md 15o: the merge of block 54,963 left at stage 7, `next` 43 (22 statement slots, the handle unit and the close to run), `unitsPaid` 25, a reserve of 25 `unitFee`. The rating scan's hook meets
    /// rater p (price 3,700 + 2,400 for the queue's absent row) and gives the merge place 1; the next block's MERGE_WORK step reads the queue (3,700), runs the 24 units (22 x (3,500 + 5,000), the handle
    /// 15,700 + 5,000, the close 5,000 + 5,000) and the clearing (5,000) in one block, paying 25 `unitFee` into FEE_POOL: q MERGED (4), MergeWork and the reserve gone, the queue (head 1, tail 1), no place.
    #[test]
    fn the_hook_gives_the_merge_a_place_and_the_queue_step_finishes_it() {
        use crate::exec::h1xx::MergeWork;
        let (p, q, payer, fee) = (id(0xa1), id(0xb2), [0xea; 20], 25_000_000u128);
        let (cur, mid) = (crate::tx_exec::native_asset(), id(0x5f));
        let mut m = Mem::default();
        let mut pq = Principal::new(1, 100, [1; 20], "");
        pq.status = 3;
        pq.merged_into = Some(p);
        m.0.insert(key(0x0101, &[&q]), pq.enc());
        let mut pp = Principal::new(1, 100, [2; 20], "");
        pp.merged_from = vec![q];
        m.0.insert(key(0x0101, &[&p]), pp.enc());
        let mw = MergeWork { from: q, into: p, day: 0x5137, stage: 7, matter: 0, next: 43, due_place: 0, merge_id: mid, unit_fee: fee, units_paid: 25, payer, asset: cur };
        m.0.insert(key(0x0113, &[&p]), mw.enc());
        m.0.insert(key(0x0901, &[&[5], &mid, &cur]), W::rec(0x0901).u128(25 * fee).done());
        m.0.insert(key(0x0901, &[&[0x0b], &crate::tx_exec::fee_pool(), &cur]), W::rec(0x0901).u128(1_000).done());
        let mut v7 = vec![0u8; 36];
        v7[..4].copy_from_slice(&[0x0a, 0x07, 0, 1]);
        m.0.insert(vec![0x0a, 0x07], v7);
        let slot = crate::fork_table::SLOT_R10 + 100;
        // the hook: p is named by MergeWork[p] with no place; q (MERGING) names MergeWork[p] too
        let pr = Principal::dec(&m.0[&key(0x0101, &[&p])]).unwrap();
        let ov = Ov { prior: &m, m: Default::default() };
        assert_eq!(keyed_hook(&ov, &p, &pr), (3_700 + 2_400, true, Some(p)));
        let mut ov = Ov { prior: &m, m: Default::default() };
        meet(&mut ov, &p);
        let q1 = ov.get(&key(0x011c, &[])).unwrap();
        assert_eq!((u64::from_be_bytes(q1[4..12].try_into().unwrap()), u64::from_be_bytes(q1[12..20].try_into().unwrap())), (0, 1));
        assert_eq!(MergeWork::dec(&ov.get(&key(0x0113, &[&p])).unwrap()).unwrap().due_place, 1);
        assert_eq!(ov.get(&key(0x011b, &[&0u64.to_be_bytes()])).unwrap()[4..36], p);
        let ov_pr = Principal::dec(&ov.get(&key(0x0101, &[&q])).unwrap()).unwrap();
        assert_eq!(keyed_hook(&ov, &q, &ov_pr), (3_700, true, None), "met again by either side: the read only");
        // the next block's step
        let used = merge_step_run(&mut ov, slot, 0, 0).unwrap();
        assert_eq!(used, 3_700 + 22 * (3_500 + 5_000) + (15_700 + 5_000) + (5_000 + 5_000) + 5_000);
        assert_eq!(Principal::dec(&ov.get(&key(0x0101, &[&q])).unwrap()).unwrap().status, 4);
        assert!(ov.get(&key(0x0113, &[&p])).is_none() && ov.get(&key(0x0901, &[&[5], &mid, &cur])).is_none() && ov.get(&key(0x011b, &[&0u64.to_be_bytes()])).is_none());
        let q2 = ov.get(&key(0x011c, &[])).unwrap();
        assert_eq!((u64::from_be_bytes(q2[4..12].try_into().unwrap()), u64::from_be_bytes(q2[12..20].try_into().unwrap())), (1, 1));
        assert_eq!(bal_of(&ov, &key(0x0901, &[&[0x0b], &crate::tx_exec::fee_pool(), &cur])), 1_000 + 25 * fee);
        assert_eq!(u128::from_be_bytes(ov.get(&[0x0a, 0x07]).unwrap()[20..36].try_into().unwrap()), 25 * fee);
        // an empty queue costs the read alone
        assert_eq!(merge_step_run(&mut ov, slot, 0, 0).unwrap(), 3_700);
    }

    /// Official `unit_in` stages 7 and 8 (docs/EXECUTOR.md 16b): the handle unit gives q's handle a RESERVED record with no principal (`since` the block time, `reservedUntil` + 30 days), adds a HANDLE_COOLDOWN_END item (0x0f32) to the
    /// expiry queue and empties q's handle (15,700 RU); the close re-points each alias of q at p, makes q MERGED with no aliases and deletes MergeWork (5,000 + 2,500 per alias).
    #[test]
    fn the_merge_step_reserves_qs_handle_and_the_close_repoints_qs_aliases() {
        use crate::exec::h1xx::MergeWork;
        let (p, q, a, cur, mid) = (id(0xa1), id(0xb2), id(0xc3), crate::tx_exec::native_asset(), id(0x5f));
        let mut m = Mem::default();
        let mut pq = Principal::new(1, 100, [1; 20], "alice");
        pq.status = 3;
        pq.merged_into = Some(p);
        pq.merged_from = vec![a];
        m.0.insert(key(0x0101, &[&q]), pq.enc());
        let mut pa = Principal::new(1, 90, [3; 20], "");
        pa.status = 4;
        pa.merged_into = Some(q);
        m.0.insert(key(0x0101, &[&a]), pa.enc());
        let mut pp = Principal::new(1, 100, [2; 20], "");
        pp.merged_from = vec![q];
        m.0.insert(key(0x0101, &[&p]), pp.enc());
        m.0.insert(key(0x0104, &[&q]), W::rec(0x0104).u32(1).bytes(b"{}").u64(5).done());
        let mw = MergeWork { from: q, into: p, day: 0x5137, stage: 7, matter: 0, next: 65, due_place: 1, merge_id: mid, unit_fee: 0, units_paid: 0, payer: [0xea; 20], asset: cur };
        m.0.insert(key(0x0113, &[&p]), mw.enc());
        m.0.insert(key(0x011b, &[&0u64.to_be_bytes()]), crate::predict_sys::val(0x011b, &[&p]));
        m.0.insert(key(0x011c, &[]), W::rec(0x011c).u64(0).u64(1).done());
        let slot = crate::fork_table::SLOT_R10 + 100;
        let now = crate::state::GENESIS_MS + slot * crate::state::SLOT_MS;
        let mut ov = Ov { prior: &m, m: Default::default() };
        let used = merge_step_run(&mut ov, slot, 0, 54_965).unwrap();
        // the queue read, the handle unit, the close with one alias (each + the step's 5,000), then the clearing unit of the ended merge's place
        assert_eq!(used, 3_700 + (15_700 + 5_000) + (5_000 + 2_500 + 5_000) + 5_000);
        let hk = key(0x0105, &[&5u32.to_be_bytes(), b"alice"]);
        assert_eq!(ov.get(&hk).unwrap(), W::rec(0x0105).raw(&[0u8; 32]).u8(2).u64(now).u64(now + 2_592_000_000).done());
        // the queue: head (day of the block, 0, 1), the bucket of the due day with one item (kind 0x0f32, due, no object, the handle)
        let day = (now + 2_592_000_000) / 86_400_000;
        assert_eq!(ov.get(&key(0x1104, &[&[1], &day.to_be_bytes()])).unwrap(), W::rec(0x1104).u64(1).done());
        assert_eq!(ov.get(&key(0x1102, &[&[1], &day.to_be_bytes(), &0u64.to_be_bytes()])).unwrap(), W::rec(0x1102).u16(0x0f32).u64(now + 2_592_000_000).raw(&[0u8; 32]).bytes(b"alice").done());
        assert_eq!(ov.get(&key(0x1101, &[&[1]])).unwrap(), W::rec(0x1101).u64(now / 86_400_000).u64(0).u64(1).done());
        assert!(ov.get(&key(0x0104, &[&q])).is_none(), "q's profile goes");
        let done = Principal::dec(&ov.get(&key(0x0101, &[&q])).unwrap()).unwrap();
        assert_eq!((done.status, done.handle.as_str(), done.merged_from.len(), done.merged_into), (4, "", 0, Some(p)));
        assert_eq!(Principal::dec(&ov.get(&key(0x0101, &[&a])).unwrap()).unwrap().merged_into, Some(p), "the alias now names p");
        assert!(ov.get(&key(0x0113, &[&p])).is_none(), "MergeWork is deleted");
    }

    /// docs/EXECUTOR.md 16a (54,965): the merge's reserve held more than its units cost (`reserve::end`, official `merges::reserve`): the ending unit pays its own `unitFee` and the clearing's, then what is left goes to
    /// `Balance[ADDRESS reservePayer]` (kind 2, `credit_unbound`: a first credit also assigns the ADDRESS number: `0004` / `0005` and the `0003` counter), and the reserve's record is deleted. A payer that has a balance
    /// and a number keeps its number and only grows.
    #[test]
    fn the_ending_merge_pays_the_rest_of_its_reserve_back_to_the_payer() {
        use crate::exec::h1xx::MergeWork;
        let (p, q, payer, fee) = (id(0xa1), id(0xb2), [0xea; 20], 25_000_000u128);
        let (cur, mid) = (crate::tx_exec::native_asset(), id(0x5f));
        let rest = 800_000_000_000_000u128;
        let build = |payer_has: bool| {
            let mut m = Mem::default();
            let mut pq = Principal::new(1, 100, [1; 20], "");
            pq.status = 3;
            pq.merged_into = Some(p);
            m.0.insert(key(0x0101, &[&q]), pq.enc());
            let mut pp = Principal::new(1, 100, [2; 20], "");
            pp.merged_from = vec![q];
            m.0.insert(key(0x0101, &[&p]), pp.enc());
            // the last unit only: stage 8 (the close), one unit paid
            let mw = MergeWork { from: q, into: p, day: 0x5137, stage: 8, matter: 0, next: 1, due_place: 1, merge_id: mid, unit_fee: fee, units_paid: 1, payer, asset: cur };
            m.0.insert(key(0x0113, &[&p]), mw.enc());
            m.0.insert(key(0x011b, &[&0u64.to_be_bytes()]), crate::predict_sys::val(0x011b, &[&p]));
            m.0.insert(key(0x011c, &[]), W::rec(0x011c).u64(0).u64(1).done());
            m.0.insert(key(0x0901, &[&[5], &mid, &cur]), W::rec(0x0901).u128(2 * fee + rest).done());
            m.0.insert(key(0x0901, &[&[0x0b], &crate::tx_exec::fee_pool(), &cur]), W::rec(0x0901).u128(1_000).done());
            let mut v7 = vec![0u8; 36];
            v7[..4].copy_from_slice(&[0x0a, 0x07, 0, 1]);
            m.0.insert(vec![0x0a, 0x07], v7);
            m.0.insert(key(0x0003, &[&[3], &[0u8; 32]]), crate::predict_sys::val(0x0003, &[&77u64.to_be_bytes()]));
            let mut word = [0u8; 32];
            word[12..].copy_from_slice(&payer);
            if payer_has {
                m.0.insert(key(0x0901, &[&[2], &word, &cur]), W::rec(0x0901).u128(5).done());
                let mut k5 = key(0x0005, &[&[3], &[0u8; 32]]);
                k5.extend(word);
                m.0.insert(k5, crate::predict_sys::val(0x0005, &[&9u64.to_be_bytes(), &1u64.to_be_bytes()]));
            }
            (m, word)
        };
        let slot = crate::fork_table::SLOT_R10 + 100;
        let (m, word) = build(false);
        let mut ov = Ov { prior: &m, m: Default::default() };
        merge_step_run(&mut ov, slot, 0, 54_965).unwrap();
        assert!(ov.get(&key(0x0901, &[&[5], &mid, &cur])).is_none(), "the reserve's record is gone");
        assert_eq!(bal_of(&ov, &key(0x0901, &[&[2], &word, &cur])), rest, "the payer's kind-2 balance holds the rest");
        assert_eq!(bal_of(&ov, &key(0x0901, &[&[0x0b], &crate::tx_exec::fee_pool(), &cur])), 1_000 + 2 * fee, "its own unit and the clearing's");
        let mut k5 = key(0x0005, &[&[3], &[0u8; 32]]);
        k5.extend(word);
        let n = ov.get(&k5).unwrap();
        assert_eq!((u64::from_be_bytes(n[4..12].try_into().unwrap()), u64::from_be_bytes(n[12..20].try_into().unwrap())), (77, 54_965));
        let c = ov.get(&key(0x0003, &[&[3], &[0u8; 32]])).unwrap();
        assert_eq!(u64::from_be_bytes(c[4..12].try_into().unwrap()), 78);
        assert_eq!(&ov.get(&key(0x0004, &[&[3], &[0u8; 32], &77u64.to_be_bytes()])).unwrap()[4..36], &word);
        // a payer with a balance and a number: it grows, the number stays, the counter is not touched
        let (m, word) = build(true);
        let mut ov = Ov { prior: &m, m: Default::default() };
        merge_step_run(&mut ov, slot, 0, 54_965).unwrap();
        assert_eq!(bal_of(&ov, &key(0x0901, &[&[2], &word, &cur])), 5 + rest);
        assert!(!ov.m.contains_key(&key(0x0003, &[&[3], &[0u8; 32]])), "no new number");
    }

    /// docs/EXECUTOR.md 15q: q gave three REP ratings (and p none): the queue step moves them one unit each (22,000 + the step's 5,000), a block with 70,000 RU of room runs two units (the first always,
    /// a second while 30,000 remain), the next block continues where `MergeWork` stopped (the third rating, then p's walk, 3,000 + 5,000 a unit), and the reserve pays one `unitFee` a unit into FEE_POOL.
    #[test]
    fn a_walk_of_three_ratings_spans_two_blocks_of_the_merge_step() {
        use crate::exec::h1xx::MergeWork;
        use crate::merge_ratings::tests as mr;
        let (p, q, payer, fee) = (id(0xa1), id(0xb2), [0xea; 20], 25_000_000u128);
        let (cur, mid) = (crate::tx_exec::native_asset(), id(0x5f));
        let mut base = mr::base();
        let rate_targets = [id(0x71), id(0x72), id(0x73)];
        // base() uses P = [0xa1; 32] and Q = [0xb2; 32], the same ids as `id(0xa1)` / `id(0xb2)`
        assert_eq!((p, q), ([0xa1; 32], [0xb2; 32]));
        for (i, t) in rate_targets.iter().enumerate() { mr::rate(&mut base, &q, 1, t, 100 * (i as i64 + 1), 7 + i as u64); }
        let mut mw = mr::mw(4, 1);
        mw.due_place = 1;
        mw.merge_id = mid;
        mw.unit_fee = fee;
        mw.units_paid = 100;
        mw.payer = payer;
        mw.asset = cur;
        base.insert(key(0x0113, &[&p]), mw.enc());
        base.insert(key(0x0901, &[&[5], &mid, &cur]), W::rec(0x0901).u128(100 * fee).done());
        base.insert(key(0x0901, &[&[0x0b], &crate::tx_exec::fee_pool(), &cur]), W::rec(0x0901).u128(1_000).done());
        let mut v7 = vec![0u8; 36];
        v7[..4].copy_from_slice(&[0x0a, 0x07, 0, 1]);
        base.insert(vec![0x0a, 0x07], v7);
        base.insert(key(0x011b, &[&0u64.to_be_bytes()]), crate::predict_sys::val(0x011b, &[&p]));
        base.insert(key(0x011c, &[]), crate::predict_sys::val(0x011c, &[&0u64.to_be_bytes(), &1u64.to_be_bytes()]));
        let m = Mem(base);
        let slot = crate::fork_table::SLOT_R10 + 100;
        let mut ov = Ov { prior: &m, m: Default::default() };
        let count = |ov: &Ov, x: &B32| RaterBudget::dec(&ov.get(&key(0x0703, &[x, &[1]])).unwrap_or_default()).map(|b| b.count).unwrap_or(0);
        // block 1: 70,000 RU of room: the queue read 3,700, two units of 27,000
        let used = merge_step_run(&mut ov, slot, SYSTEM_BUDGET as u64 - 70_000, 0).unwrap();
        assert_eq!(used, 3_700 + 2 * 27_000);
        assert_eq!((count(&ov, &q), count(&ov, &p)), (1, 2));
        let mw1 = MergeWork::dec(&ov.get(&key(0x0113, &[&p])).unwrap()).unwrap();
        assert_eq!((mw1.stage, mw1.matter, mw1.units_paid), (4, 1, 98));
        // block 2: the third rating, the free moves, then p's walk (p holds three ratings now): units 4 and 5 are 3,000 + 5,000 each
        let used = merge_step_run(&mut ov, slot, SYSTEM_BUDGET as u64 - 70_000, 0).unwrap();
        assert_eq!(used, 3_700 + 27_000 + 2 * 8_000);
        assert_eq!((count(&ov, &q), count(&ov, &p)), (0, 3));
        let mw2 = MergeWork::dec(&ov.get(&key(0x0113, &[&p])).unwrap()).unwrap();
        assert_eq!((mw2.stage, mw2.matter, mw2.next, mw2.units_paid), (5, 1, 1, 95));
        // p's ratings are q's, with q's updatedHeight, at p's indices 0, 1, 2
        for (i, t) in rate_targets.iter().enumerate() {
            let r = Rating::dec(&ov.get(&key(0x0701, &[&p, &[1], &[1], t, &[0xca; 32]])).unwrap()).unwrap();
            assert_eq!((r.value, r.updated), (100 * (i as i64 + 1), 7 + i as u64), "target {i}");
        }
        assert_eq!(bal_of(&ov, &key(0x0901, &[&[0x0b], &crate::tx_exec::fee_pool(), &cur])), 1_000 + 5 * fee);
        assert_eq!(bal_of(&ov, &key(0x0901, &[&[5], &mid, &cur])), 95 * fee);
        // q left the REP rater list, p is its only rater
        assert_eq!(RatingScan::dec(&ov.get(&key(0x0708, &[])).unwrap()).unwrap().raters1, 1);
    }

    #[test]
    fn full_reduction_block_runs_49_steps_and_leaves_15500() {
        // V54.3 (a): one job with 100 ratings, a whole free block: 49 reduction steps, `next` falls by 49 (V40.4: 36 of 36 pairs)
        let mut m = state(&[1], &[1000], 20788, 20788);
        // rater id(1) holds 100 ratings: rewrite its 0706 / 0701 / 0703 for count 100
        let r = id(1);
        let (tk, t, c0) = (1u8, id(0xa0), id(0xb0));
        let mut sum = 0i128;
        for i in 0..100u32 {
            let mut c = c0;
            c[31] = i as u8;
            m.0.insert(key(0x0706, &[&r, &[1], &i.to_be_bytes()]), W::rec(0x0706).u8(tk).raw(&t).raw(&c).done());
            m.0.insert(key(0x0701, &[&r, &[1], &[tk], &t, &c]), Rating { value: 10, updated: 9, via_grant: None, index: i }.enc());
            sum += 10;
        }
        m.0.insert(key(0x0703, &[&r, &[1]]), RaterBudget { spent: 1000, count: 100, rater_index: 0 }.enc());
        m.0.insert(key(0x0709, &[]), ReduceJob { rater: r, matter: 1, next: 100, num: 1, den: 2 }.enc());
        let _ = sum;
        let mut ov = Ov { prior: &m, m: Default::default() };
        let out = run(&mut ov, &RollIn { slot: 53_400, applied: 20788, used: 0, tdh: None, leaves: None, no_jobs: false, height: 0 }).unwrap();
        assert_eq!(out.reduce_steps, 49);
        assert_eq!(out.spent as u64, 49 * 40_500);
        assert_eq!(meter::BLOCK_BUDGET - out.spent as u64, 15_500);
        let j = ReduceJob::dec(&ov.get(&key(0x0709, &[])).unwrap()).unwrap();
        assert_eq!(j.next, 100 - 49);
        // each reduced rating: 10 x 1 / 2 = 5
        let b = RaterBudget::dec(&ov.get(&key(0x0703, &[&r, &[1]])).unwrap()).unwrap();
        assert_eq!(b.spent, 1000 - 49 * 5);
    }

    #[test]
    fn reduction_to_zero_removes_the_rating_and_the_rater() {
        // job (num 0): every rating removed; the rater leaves the matter list and the raters1 counter falls (V40.4: three jobs with num 0)
        let m = state(&[1, 1], &[7, 9], 20788, 20788);
        let mut m = m;
        m.0.insert(key(0x0709, &[]), ReduceJob { rater: id(1), matter: 1, next: 1, num: 0, den: 7 }.enc());
        let mut ov = Ov { prior: &m, m: Default::default() };
        let out = run(&mut ov, &RollIn { slot: 53_400, applied: 20788, used: 0, tdh: None, leaves: None, no_jobs: false, height: 0 }).unwrap();
        assert_eq!(out.reduce_steps, 1);
        assert!(ov.get(&key(0x0709, &[])).is_none());
        // official `lists::remove`: a rater left with no rating loses its RaterBudget (46,391)
        assert!(ov.get(&key(0x0703, &[&id(1), &[1]])).is_none());
        // swap-with-last: id(2) moved into list slot 0 and its 0703.raterIndex follows; raters1 is 1
        assert_eq!(rater_at(&ov, 1, 0), Some(id(2)));
        assert!(ov.get(&key(0x0707, &[&[1], &1u32.to_be_bytes()])).is_none());
        let b2 = RaterBudget::dec(&ov.get(&key(0x0703, &[&id(2), &[1]])).unwrap()).unwrap();
        assert_eq!(b2.rater_index, 0);
        assert_eq!(RatingScan::dec(&ov.get(&key(0x0708, &[])).unwrap()).unwrap().raters1, 1);
    }

    /// Official `step_merges`: the step at `scanNext == 0` is priced like a rater checked without wallets (14,100) and waits for the room after the first unit of the block.
    #[test]
    fn the_matter_change_of_the_scan_waits_for_the_room_like_a_unit() {
        let m = state(&[1, 1], &[10, 10], 20788, 20789);
        let t = tables(20789);
        let leaves = leaves_for(20789, 100, 2, &[1, 1]);
        let go = |left: u32| {
            let mut ov = Ov { prior: &m, m: Default::default() };
            let out = run(&mut ov, &RollIn { slot: 53_301, applied: 20789, used: 2_000_000 - left, tdh: Some(&t), leaves: Some(&leaves), no_jobs: false, height: 0 }).unwrap();
            let sc = RatingScan::dec(&ov.get(&key(0x0708, &[])).unwrap()).unwrap();
            (out.scan_steps, sc.matter, sc.next, sc.finished_day)
        };
        // two rater steps of 17,800, then the change of matter at 14,100: 14,099 left after the steps = the change waits for the next block
        assert_eq!(go(2 * 17_800 + 14_099), (2, 1, 0, 20788));
        // exactly 14,100 left: the test passes, and the changes themselves are free (nothing is added to `used`): matter 1 -> 2 -> 3 -> end in the one block
        assert_eq!(go(2 * 17_800 + 14_100), (2, 0, 0, 20789));
        // the first unit of a block is free: with a spent block the change still happens before the first unit
        let m0 = { let mut m0 = state(&[1], &[10], 20788, 20789); m0.0.insert(key(0x0708, &[]), RatingScan { raters1: 1, raters2: 0, scan_day: 20789, matter: 1, next: 0, finished_day: 20788 }.enc()); m0 };
        let mut ov = Ov { prior: &m0, m: Default::default() };
        run(&mut ov, &RollIn { slot: 53_301, applied: 20789, used: 2_000_000, tdh: Some(&t), leaves: Some(&leaves), no_jobs: false, height: 0 }).unwrap();
        assert_eq!(RatingScan::dec(&ov.get(&key(0x0708, &[])).unwrap()).unwrap().finished_day, 20789, "nothing was taken yet: the changes run free and the scan ends");
    }

    /// 49,218 (docs/EXECUTOR.md 15g): the deferred off-roster call (83,900 of work) used to be charged before the rating scan: 5 rows of 17,800 fewer in this model, 4 on the chain (0708 next 57 vs 53).
    #[test]
    fn work_the_scan_does_not_see_does_not_cost_it_rows() {
        let m = state(&[1; 130], &[10; 130], 20788, 20789);
        let t = tables(20789);
        let leaves = leaves_for(20789, 100, 130, &[1; 130]);
        let steps = |used: u32| {
            let mut ov = Ov { prior: &m, m: Default::default() };
            run(&mut ov, &RollIn { slot: 53_339, applied: 20789, used, tdh: Some(&t), leaves: Some(&leaves), no_jobs: false, height: 0 }).unwrap().scan_steps
        };
        let (seen, unseen) = crate::predict_settle::work_split(Some(18_500 + 63_200 + 2_200), 65_400, true);
        assert_eq!((unseen, steps(seen)), (65_400, 112));
        assert_eq!(steps(18_500 + 63_200 + 2_200), 107, "before: the whole call was charged to the scan");
    }

    #[test]
    fn scan_ends_in_the_spec_shape_and_a_third_matter_is_checked_like_the_others() {
        // V40.4: after matter 2 the scan walks matter 3 (070a count; 46,451: a rater over its cap gets a job there too), then 0708 := (scanDay 0, scanMatter 0, scanNext 0, finishedDay := scanDay)
        let mut m = state(&[1], &[10], 20788, 20789);
        m.0.insert(key(0x0708, &[]), RatingScan { raters1: 0, raters2: 0, scan_day: 20789, matter: 2, next: 0, finished_day: 20788 }.enc());
        m.0.insert(key(0x070a, &[&[3]]), W::rec(0x070a).u32(2).done());
        for i in 0..2u32 {
            m.0.insert(key(0x0707, &[&[3], &i.to_be_bytes()]), W::rec(0x0707).raw(&id(1)).done());
        }
        // since 46,451 a matter-3 rater is checked against its cap like the others (a rater within its cap, no job)
        m.0.insert(key(0x0703, &[&id(1), &[3]]), RaterBudget { spent: 0, count: 1, rater_index: 0 }.enc());
        let leaves = leaves_for(20789, 100, 1, &[1]);
        let t = tables(20789);
        let mut ov = Ov { prior: &m, m: Default::default() };
        let out = run(&mut ov, &RollIn { slot: 53_400, applied: 20789, used: 0, tdh: Some(&t), leaves: Some(&leaves), no_jobs: false, height: 0 }).unwrap();
        assert_eq!(out.scan_steps, 2);
        let s = RatingScan::dec(&ov.get(&key(0x0708, &[])).unwrap()).unwrap();
        assert_eq!((s.scan_day, s.matter, s.next, s.finished_day), (0, 0, 0, 20789));
    }

    /// 46,451 (official answer key): a rater over its cap on matter 3 gets a 0709 job, and a reduction to zero of a wave's REP counts in ALL's total and in `RaterCount[3]`.
    #[test]
    fn a_matter_3_rater_over_its_cap_gets_a_job_and_a_wave_rating_reduced_to_zero_leaves_the_matter_3_list() {
        let mut m = state(&[1], &[10], 20788, 20789);
        m.0.insert(key(0x0708, &[]), RatingScan { raters1: 0, raters2: 0, scan_day: 20789, matter: 3, next: 1, finished_day: 20788 }.enc());
        m.0.insert(key(0x070a, &[&[3]]), W::rec(0x070a).u32(1).done());
        m.0.insert(key(0x0707, &[&[3], &0u32.to_be_bytes()]), W::rec(0x0707).raw(&id(1)).done());
        m.0.insert(key(0x0703, &[&id(1), &[3]]), RaterBudget { spent: 596, count: 1, rater_index: 0 }.enc());
        let (tk, t, c) = (2u8, id(0xa0), id(0xb0));
        m.0.insert(key(0x0706, &[&id(1), &[3], &0u32.to_be_bytes()]), W::rec(0x0706).u8(tk).raw(&t).raw(&c).done());
        m.0.insert(key(0x0701, &[&id(1), &[3], &[tk], &t, &c]), Rating { value: 596, updated: 9, via_grant: None, index: 0 }.enc());
        m.0.insert(key(0x0702, &[&[tk], &t, &[3], &c, &id(1)]), vec![0x07, 0x02, 0, 1]);
        for cc in [c, [0xff; 32]] {
            m.0.insert(key(0x0704, &[&[tk], &t, &[3], &cc]), Total { sum: 596, raters: 1, ..Default::default() }.enc());
        }
        // cap = 100 (one wallet of 100) < spent 596
        let leaves = leaves_for(20789, 100, 1, &[1]);
        let t = tables(20789);
        let mut ov = Ov { prior: &m, m: Default::default() };
        let out = run(&mut ov, &RollIn { slot: 53_400, applied: 20789, used: 0, tdh: Some(&t), leaves: Some(&leaves), no_jobs: false, height: 0 }).unwrap();
        // the job opened on the one rater and its single rating was reduced in the same call: 596 x 100 / 596 = 100, in the category's total and in ALL's
        assert_eq!((out.scan_steps, out.reduce_steps), (1, 1));
        assert!(ov.get(&key(0x0709, &[])).is_none());
        let r = Rating::dec(&ov.get(&key(0x0701, &[&id(1), &[3], &[2], &id(0xa0), &id(0xb0)])).unwrap()).unwrap();
        assert_eq!(r.value, 100);
        for cc in [id(0xb0), [0xff; 32]] {
            let t = Total::dec(&ov.get(&key(0x0704, &[&[2], &id(0xa0), &[3], &cc])).unwrap()).unwrap();
            assert_eq!((t.sum, t.raters), (100, 1));
        }
        assert_eq!(RaterBudget::dec(&ov.get(&key(0x0703, &[&id(1), &[3]])).unwrap()).unwrap().spent, 100);
    }

    #[test]
    fn vote_scan_start_writes_the_v71_5_row_and_the_first_step_is_always_taken() {
        // 0612 (163, 0, 0, 0, 20788): at day 20789 scan::start writes (voters, D, 1, voters, old finishedDay); the call then takes its first step (one voter) = 46364's (163, 20788, 1, 162, 20787)
        let mut m = state(&[1], &[10], 20788, 20789);
        m.0.insert(key(0x0612, &[]), VoteScan { voters: 163, scan_day: 0, matter: 0, next: 0, finished_day: 20788 }.enc());
        let t = tables(20789);
        let leaves = leaves_for(20789, 100, 1, &[1]);
        let mut ov = Ov { prior: &m, m: Default::default() };
        // without the diagnostic guess the voter step reads the 060f row (absent in this state: the named Gap)
        let e = run(&mut ov, &RollIn { slot: 53_301, applied: 20789, used: 2_000_000, tdh: Some(&t), leaves: Some(&leaves), no_jobs: false, height: 0 }).unwrap_err();
        assert_eq!(e.name, "060f-absent");
        let mut ov = Ov { prior: &m, m: Default::default() };
        let out = run(&mut ov, &RollIn { slot: 53_301, applied: 20789, used: 2_000_000, tdh: Some(&t), leaves: Some(&leaves), no_jobs: true, height: 0 }).unwrap();
        assert_eq!(out.vote_steps, 1);
        let v = VoteScan::dec(&ov.get(&key(0x0612, &[])).unwrap()).unwrap();
        assert_eq!(v, VoteScan { voters: 163, scan_day: 20789, matter: 1, next: 162, finished_day: 20788 });
    }

    #[test]
    fn vote_scan_one_voter_after_a_full_reduction_block_and_the_end_row() {
        // V54.3 (b): 49 reduction steps leave 15,500 < 17,800, the vote scan still takes exactly one voter
        let m = {
            let mut m = state(&[1], &[1000], 20788, 20788);
            let r = id(1);
            for i in 1..100u32 {
                let mut c = id(0xb0);
                c[31] = i as u8;
                m.0.insert(key(0x0706, &[&r, &[1], &i.to_be_bytes()]), W::rec(0x0706).u8(1).raw(&id(0xa0)).raw(&c).done());
                m.0.insert(key(0x0701, &[&r, &[1], &[1], &id(0xa0), &c]), Rating { value: 10, updated: 9, via_grant: None, index: i }.enc());
            }
            m.0.insert(key(0x0703, &[&r, &[1]]), RaterBudget { spent: 1000, count: 100, rater_index: 0 }.enc());
            m.0.insert(key(0x0709, &[]), ReduceJob { rater: r, matter: 1, next: 100, num: 1, den: 2 }.enc());
            m.0.insert(key(0x0612, &[]), VoteScan { voters: 163, scan_day: 20788, matter: 1, next: 100, finished_day: 20787 }.enc());
            m
        };
        let mut ov = Ov { prior: &m, m: Default::default() };
        let out = run(&mut ov, &RollIn { slot: 50_500, applied: 20788, used: 0, tdh: None, leaves: None, no_jobs: true, height: 0 }).unwrap();
        assert_eq!((out.reduce_steps, out.vote_steps), (49, 1));
        assert_eq!(VoteScan::dec(&ov.get(&key(0x0612, &[])).unwrap()).unwrap().next, 99);
        // V40.3 / V53.4: an idle block finishes the remaining voters in one commit and rewrites (voters, 0, 0, 0, finishedDay := scanDay)
        let mut m2 = state(&[1], &[10], 20788, 20788);
        m2.0.insert(key(0x0612, &[]), VoteScan { voters: 163, scan_day: 20788, matter: 1, next: 71, finished_day: 20787 }.enc());
        let mut ov = Ov { prior: &m2, m: Default::default() };
        let out = run(&mut ov, &RollIn { slot: 50_600, applied: 20788, used: 0, tdh: None, leaves: None, no_jobs: true, height: 0 }).unwrap();
        assert_eq!(out.vote_steps, 71); // the 72nd (closing) step is not a voter
        assert_eq!(VoteScan::dec(&ov.get(&key(0x0612, &[])).unwrap()).unwrap(), VoteScan { voters: 163, scan_day: 0, matter: 0, next: 0, finished_day: 20788 });
    }

    /// Block 49,228 (docs/EXECUTOR.md 15h): the finish of the vote scan (`scanNext == 0`, no reduction) is priced 0 by the official `decisions::scan::unit_price`, so it closes the scan even when the last
    /// voter step used the whole budget. Priced like a step it would wait for the next block, and the scan's remaining work of the block (the roster scan's room) would be 1 candidate short.
    #[test]
    fn the_finish_of_the_vote_scan_is_free_and_closes_on_a_full_budget() {
        let price = meter::vote_scan_step_price(VOTE_SCAN_K);
        let mut m = state(&[1], &[10], 20789, 20789);
        m.0.insert(key(0x0612, &[]), VoteScan { voters: 164, scan_day: 20789, matter: 1, next: 1, finished_day: 20788 }.enc());
        let mut ov = Ov { prior: &m, m: Default::default() };
        let out = run(&mut ov, &RollIn { slot: 53_400, applied: 20789, used: (2_000_000 - price) as u32, tdh: None, leaves: None, no_jobs: true, height: 0 }).unwrap();
        assert_eq!((out.vote_steps, out.spent as u64), (1, price), "one voter step; the closing step adds no work");
        assert_eq!(VoteScan::dec(&ov.get(&key(0x0612, &[])).unwrap()).unwrap(), VoteScan { voters: 164, scan_day: 0, matter: 0, next: 0, finished_day: 20789 });
    }

    /// The roster scan behind a finishing vote scan (49,228: remaining 288 -> 269 = 19 candidates; the pace is floor(left / 20,000)): 380,000 or more left gives 19, a finish priced like a step
    /// (17,800 here) takes it below.
    #[test]
    fn the_roster_scan_pace_at_49228_is_19_when_the_finish_is_free() {
        assert_eq!(crate::scan::scan_n(288, 380_000, 1), 19);
        assert_eq!(crate::scan::scan_n(288, 380_000 - 17_800, 1), 18);
        assert_eq!(crate::scan::scan_n(269, 2_000_000, 1), 100);
    }

    /// Block 49,212 (docs/EXECUTOR.md 15f): the chain's scan crossed rows 645..546 with no 0709 job; the model opened one at row 644/643 and its reduction ate the budget (643 instead of 546).
    /// The official cap (`ratings/cap.rs`) of a cluster whose every wallet is bound is its whole identityTDH, also above the wallets' sum.
    #[test]
    fn a_fully_bound_cluster_caps_at_its_identity_even_above_its_wallets_sum_so_no_job_opens() {
        let mut m = BTreeMap::new();
        let cid = id(0xc1);
        m.insert(wallet(0, 0), Leaf { cid, identity_final: 200, wallet_final: 100, n_wallets: 1 });
        let mut l = WalletLeaves::default();
        l.insert_day(20789, m);
        assert_eq!(l.cap(20789, &[wallet(0, 0)]), Some(200));
        // spent 150 is between the wallets' sum (100) and the identity (200): the old min(A, M) opened a job, the official cap does not
        let st = state(&[1], &[150], 20788, 20789);
        let t = tables(20789);
        let mut ov = Ov { prior: &st, m: Default::default() };
        let out = run(&mut ov, &RollIn { slot: 53_333, applied: 20789, used: 0, tdh: Some(&t), leaves: Some(&l), no_jobs: false, height: 0 }).unwrap();
        assert!(ov.get(&key(0x0709, &[])).is_none() && !out.log.iter().any(|x| x.contains("rating job")), "{:?}", out.log);
        // a cluster with a wallet not bound to p keeps the share rule: min(own, floor(identity x own / all))
        let mut m = BTreeMap::new();
        m.insert(wallet(0, 0), Leaf { cid, identity_final: 900, wallet_final: 600, n_wallets: 2 });
        m.insert(wallet(7, 7), Leaf { cid, identity_final: 900, wallet_final: 400, n_wallets: 2 });
        let mut l = WalletLeaves::default();
        l.insert_day(20789, m);
        assert_eq!(l.cap(20789, &[wallet(0, 0)]), Some(540));
        // all bound and every wallet_final 0: the identity still counts (the old rule gave 0)
        let mut m = BTreeMap::new();
        m.insert(wallet(0, 0), Leaf { cid, identity_final: 30, wallet_final: 0, n_wallets: 1 });
        let mut l = WalletLeaves::default();
        l.insert_day(20789, m);
        assert_eq!(l.cap(20789, &[wallet(0, 0)]), Some(30));
    }

    /// `ratings::scan::step_merges` without the keyed merges: a MERGING rater, or one the MergeWork singleton names, is passed over: no wallets priced, no job.
    #[test]
    fn a_merging_rater_is_passed_over_by_the_scan_with_no_job_and_no_wallet_price() {
        let t = tables(20789);
        let l = {
            let mut l = WalletLeaves::default();
            l.insert_day(20789, BTreeMap::new());
            l
        };
        // no leaf = cap 0 < spent 7: a job for an ordinary rater
        let st = state(&[2], &[7], 20788, 20789);
        let mut ov = Ov { prior: &st, m: Default::default() };
        let out = run(&mut ov, &RollIn { slot: 53_333, applied: 20789, used: 0, tdh: Some(&t), leaves: Some(&l), no_jobs: false, height: 0 }).unwrap();
        assert!(out.log.iter().any(|x| x.contains("rating job")), "{:?}", out.log);
        // status MERGING
        let mut st = state(&[2], &[7], 20788, 20789);
        let mut p = Principal::new(1, 1, [0; 20], "");
        p.wallets = 2;
        p.status = 3;
        st.0.insert(key(0x0101, &[&id(1)]), p.enc());
        let mut ov = Ov { prior: &st, m: Default::default() };
        let out = run(&mut ov, &RollIn { slot: 53_333, applied: 20789, used: 0, tdh: Some(&t), leaves: Some(&l), no_jobs: false, height: 0 }).unwrap();
        assert!(ov.get(&key(0x0709, &[])).is_none() && !out.log.iter().any(|x| x.contains("rating job")) && out.scan_steps == 1, "{:?}", out.log);
        // the MergeWork singleton names the rater as `into`
        let mut st = state(&[2], &[7], 20788, 20789);
        st.0.insert(key(0x0113, &[]), W::rec(0x0113).raw(&id(9)).raw(&id(1)).u32(20789).u8(2).u8(0).u64(0).done());
        let mut ov = Ov { prior: &st, m: Default::default() };
        let out = run(&mut ov, &RollIn { slot: 53_333, applied: 20789, used: 0, tdh: Some(&t), leaves: Some(&l), no_jobs: false, height: 0 }).unwrap();
        assert!(ov.get(&key(0x0709, &[])).is_none() && !out.log.iter().any(|x| x.contains("rating job")) && out.scan_steps == 1, "{:?}", out.log);
        assert_eq!(meter::scan_step_price(0), 14_100);
    }

    #[test]
    fn cap_wallets_on_follows_the_binary_description() {
        // OPS-HANDLERS-4xx-9xx 12.1: one identity with two leaves of 600 and 400, M = identity_final 900; a principal bound to the first wallet gets min(600, 600 x 900 / 1000) = 540
        let mut m = BTreeMap::new();
        let cid = id(0xc1);
        m.insert(wallet(0, 0), Leaf { cid, identity_final: 900, wallet_final: 600, n_wallets: 2 });
        m.insert(wallet(0, 1), Leaf { cid, identity_final: 900, wallet_final: 400, n_wallets: 2 });
        // a > 16 wallet identity adds its own wallet_final, ungrouped
        m.insert(wallet(1, 0), Leaf { cid: id(0xc2), identity_final: 5, wallet_final: 77, n_wallets: 17 });
        let mut l = WalletLeaves::default();
        l.insert_day(20789, m);
        assert_eq!(l.cap(20789, &[wallet(0, 0)]), Some(540));
        assert_eq!(l.cap(20789, &[wallet(0, 0), wallet(0, 1)]), Some(900)); // A = B: min(1000, 1000 x 900 / 1000)
        assert_eq!(l.cap(20789, &[wallet(1, 0)]), Some(77));
        assert_eq!(l.cap(20789, &[wallet(9, 9)]), Some(0), "V74.1: no leaf is Ok(0)");
        assert_eq!(l.cap(20788, &[wallet(0, 0)]), None);
        let (day, parsed) = WalletLeaves::parse(&format!("{{\"day\": 20789, \"leaves\": [{{\"wallet\": \"0x{}\", \"cid\": \"0x{}\", \"identity_final\": 9, \"wallet_final\": 3, \"n_wallets\": 1}}]}}", "01".repeat(20), "02".repeat(32))).unwrap();
        assert_eq!((day, parsed.len()), (20789, 1));
    }

    fn rows_0612() -> Vec<(u64, VoteScan)> {
        include_str!("../testdata/rule7_0612_46364_tip.tsv")
            .lines()
            .skip(1)
            .map(|l| {
                let f: Vec<u64> = l.split('\t').map(|x| x.parse().unwrap()).collect();
                (f[0], VoteScan { voters: f[1] as u32, scan_day: f[2] as u32, matter: f[3] as u8, next: f[4] as u32, finished_day: f[5] as u32 })
            })
            .collect()
    }
    /// Drive the vote scan from `prev` so that exactly `n` voter steps fit (`used` leaves n x 17,800), no rating work, and return the 0612 row.
    fn vote_call(prev: VoteScan, applied: u32, n: u64, slot: u64) -> VoteScan {
        let mut m = state(&[1], &[10], applied, applied); // finished == applied: no rating scan
        m.0.insert(key(0x0612, &[]), prev.enc());
        let mut ov = Ov { prior: &m, m: Default::default() };
        let used = (2_000_000 - n * meter::vote_scan_step_price(VOTE_SCAN_K)) as u32;
        run(&mut ov, &RollIn { slot, applied, used, tdh: None, leaves: None, no_jobs: true, height: 0 }).unwrap();
        VoteScan::dec(&ov.get(&key(0x0612, &[])).unwrap()).unwrap()
    }
    #[test]
    fn real_0612_rows_of_day_20788_start_step_and_end() {
        let rows = rows_0612();
        assert_eq!(rows.len(), 75); // 74 rows to 46453 + the 46522 row (voters 164)
        let at = |h: u64| rows.iter().find(|r| r.0 == h).unwrap().1.clone();
        // V40.3 / V53.4: 46364 is the start commit (163, 20788, 1, 162, 20787): the start gate plus the first step
        let pre = VoteScan { voters: 163, scan_day: 0, matter: 0, next: 0, finished_day: 20787 };
        assert_eq!(vote_call(pre, 20788, 1, 50_400 + 2), at(46364));
        // one voter per commit (63 of 66 consecutive pairs) and two at 46380 and 46383
        for h in [46365u64, 46366, 46367] {
            assert_eq!(vote_call(at(h - 1), 20788, 1, 50_500), at(h), "{h}");
        }
        assert_eq!(vote_call(at(46379), 20788, 2, 50_500), at(46380));
        assert_eq!(vote_call(at(46382), 20788, 2, 50_500), at(46383));
        // 46452 runs 18 voters (89 -> 71), 46453 the last 71 and the end row (163, 0, 0, 0, 20788)
        assert_eq!(vote_call(at(46451), 20788, 18, 50_500), at(46452));
        assert_eq!(vote_call(at(46452), 20788, 72, 50_500), at(46453)); // 71 voters + the closing step
        assert_eq!(at(46453), VoteScan { voters: 163, scan_day: 0, matter: 0, next: 0, finished_day: 20788 });
    }
    #[test]
    fn every_consecutive_real_0612_row_pair_is_reproduced() {
        // V72.8: every pair of rows in adjacent commits; the step count is the drop of scanNext (72 for the closing commit)
        let rows = rows_0612();
        let mut n = 0;
        for w in rows.windows(2) {
            let (a, b) = (&w[0], &w[1]);
            if b.0 != a.0 + 1 || b.1.voters != a.1.voters {
                continue;
            }
            let steps = if b.1.matter == 0 { a.1.next as u64 + 1 } else { (a.1.next - b.1.next) as u64 };
            assert_eq!(vote_call_from(a.1.clone(), steps), b.1, "commit {}", b.0);
            n += 1;
        }
        assert!(n >= 60, "{n} adjacent pairs");
    }
    #[test]
    fn real_0709_job_of_46377_falls_to_next_22_in_one_full_block() {
        // V40.4 / derived-0709-46377-tip: (matter 1, next 71, num 60998, den 61511) at 46377, next 22 at 46378 (49 steps, no walk, 15,500 left)
        let mut m = state(&[1], &[71_000], 20788, 20788);
        let r = id(1);
        for i in 0..71u32 {
            let mut c = id(0xb0);
            c[31] = i as u8;
            m.0.insert(key(0x0706, &[&r, &[1], &i.to_be_bytes()]), W::rec(0x0706).u8(1).raw(&id(0xa0)).raw(&c).done());
            m.0.insert(key(0x0701, &[&r, &[1], &[1], &id(0xa0), &c]), Rating { value: 1000, updated: 9, via_grant: None, index: i }.enc());
        }
        m.0.insert(key(0x0703, &[&r, &[1]]), RaterBudget { spent: 71_000, count: 71, rater_index: 0 }.enc());
        m.0.insert(key(0x0709, &[]), ReduceJob { rater: r, matter: 1, next: 71, num: 60_998, den: 61_511 }.enc());
        let mut ov = Ov { prior: &m, m: Default::default() };
        let out = run(&mut ov, &RollIn { slot: 50_500, applied: 20788, used: 0, tdh: None, leaves: None, no_jobs: true, height: 0 }).unwrap();
        assert_eq!(out.reduce_steps, 49);
        assert_eq!(ReduceJob::dec(&ov.get(&key(0x0709, &[])).unwrap()).unwrap().next, 22);
        // each rating 1000 x 60998 / 61511 = 991
        assert_eq!(RaterBudget::dec(&ov.get(&key(0x0703, &[&r, &[1]])).unwrap()).unwrap().spent, 71_000 - 49 * 9);
    }
    #[test]
    fn the_vote_scan_step_opens_a_0611_job_when_the_credit_is_below_the_spent_budget() {
        use crate::exec::decisions::VoterBudget;
        let (voter, dec) = (id(0xa1), id(0xd1));
        let mut m = state(&[], &[], 20789, 20789);
        m.0.insert(key(0x0612, &[]), VoteScan { voters: 1, scan_day: 20789, matter: 1, next: 1, finished_day: 20788 }.enc());
        m.0.insert(crate::exec::decisions::voter_at_key(0), W::rec(0x060f).raw(&voter).raw(&dec).done());
        let mut dv = vec![0u8; 355];
        dv[..4].copy_from_slice(&[6, 1, 0, 1]);
        dv[40] = 2; // published
        dv[116] = 1; // credit source 1
        dv[150] = 1; // credit scope 1
        m.0.insert(key(0x0601, &[&dec]), dv);
        m.0.insert(crate::exec::decisions::budget_key(&dec, &voter), VoterBudget { f0: 250, f1: 3, f2: 5, f3: 0, f4: 0 }.enc());
        for i in 0..3 {
            put_item(&mut m, &voter, &dec, i, 0xe0 + i as u8, 10);
        }
        m.0.insert(key(0x0103, &[&voter, &wallet(0, 0)]), vec![0x01, 0x03, 0, 1]);
        let leaves = leaves_for(20789, 100, 1, &[1]);
        let mut ov = Ov { prior: &m, m: Default::default() };
        // only the first step fits (the opened job then holds the scan: its steps are `vote_job_plan`, tested separately)
        let out = run(&mut ov, &RollIn { slot: 53_301, applied: 20789, used: (SYSTEM_BUDGET - 20_000) as u32, tdh: None, leaves: Some(&leaves), no_jobs: false, height: 777 }).unwrap();
        assert_eq!(out.vote_steps, 1);
        // N = 1 bound wallet: reads N + 1 = 2, price 14,100 + 3,700 x 2
        assert_eq!(out.spent as u64, 21_500);
        let j = VoteJob::dec(&ov.get(&key(0x0611, &[])).unwrap()).unwrap();
        // credit 100 < spent 250: a job, mode 1 + (endedHeight 0 < f2 5) = 2, next = live votes, num = credit, den = spent, start = the block height
        assert_eq!(j, VoteJob { voter, decision: dec, mode: 2, next: 3, num: 100, den: 250, start: 777 });
        assert_eq!(ov.get(&key(0x0611, &[])).unwrap().len(), 97);
        assert_eq!(VoteScan::dec(&ov.get(&key(0x0612, &[])).unwrap()).unwrap(), VoteScan { voters: 1, scan_day: 20789, matter: 1, next: 0, finished_day: 20788 });
        // a credit that covers the budget opens no job
        let mut m2 = Mem(m.0.clone());
        m2.0.insert(crate::exec::decisions::budget_key(&dec, &voter), VoterBudget { f0: 90, f1: 3, f2: 5, f3: 0, f4: 0 }.enc());
        let mut ov = Ov { prior: &m2, m: Default::default() };
        run(&mut ov, &RollIn { slot: 53_301, applied: 20789, used: 0, tdh: None, leaves: Some(&leaves), no_jobs: false, height: 777 }).unwrap();
        assert!(ov.get(&key(0x0611, &[])).is_none());
    }


    /// V96 `tdh-wallet-leaves-<day>.json` format 1: each leaf one hex string of 69 bytes (wallet 20, cid 32, u64 BE identity_final, u64 BE wallet_final, u8 n_wallets); a file that says
    /// `matches_chain_wallet_root: false` (20787..20790) is loaded but flagged unverified.
    #[test]
    fn the_v96_hex_leaf_format_parses_and_flags_unverified_days() {
        let leaf = |w: u8, c: u8, i: u64, f: u64, n: u8| format!("{}{}{:016x}{:016x}{:02x}", hex::encode([w; 20]), hex::encode([c; 32]), i, f, n);
        let doc = |ok: bool| format!("{{\"format\":1,\"day\":20789,\"leaf_bytes\":69,\"matches_chain_wallet_root\":{ok},\"leaves\":[\"{}\",\"{}\"]}}", leaf(1, 7, 900, 300, 2), leaf(2, 7, 900, 600, 2));
        let (day, m, ver) = WalletLeaves::parse_meta(&doc(false)).unwrap();
        assert_eq!((day, m.len(), ver), (20789, 2, Some(false)));
        assert_eq!(m[&[1u8; 20]], Leaf { cid: [7; 32], identity_final: 900, wallet_final: 300, n_wallets: 2 });
        assert_eq!(WalletLeaves::parse_meta(&doc(true)).unwrap().2, Some(true));
        assert!(WalletLeaves::parse_meta(&doc(true).replace(&leaf(2, 7, 900, 600, 2), "00ff")).is_err(), "a leaf of the wrong size is refused");
        let dir = std::env::temp_dir().join(format!("leaves-fmt-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("tdh-wallet-leaves-20789.json"), doc(false)).unwrap();
        let l = WalletLeaves::load(&[dir.clone()]).unwrap();
        std::fs::remove_dir_all(&dir).ok();
        assert!(l.has_day(20789) && l.is_unverified(20789));
        // the cap of the bound wallets 1 and 2 of one identity: A = 900, B = 900, M = 900
        assert_eq!(l.cap(20789, &[[1; 20], [2; 20]]), Some(900));
    }
    /// Env-gated (MEME_SPEC_DATA = the spec repo's `spec/data`): the committed leaves of days 20785 and 20787..20790 parse, with the counts the files state.
    #[test]
    fn the_committed_v96_leaf_files_parse() {
        let Ok(dir) = std::env::var("MEME_SPEC_DATA") else { eprintln!("MEME_SPEC_DATA not set: skipped"); return };
        for day in [20785u32, 20787, 20788, 20789, 20790] {
            let Ok(t) = std::fs::read_to_string(format!("{dir}/tdh-wallet-leaves-{day}.json")) else { eprintln!("no leaves file for {day}"); continue };
            let (d, m, ver) = WalletLeaves::parse_meta(&t).unwrap();
            let v: serde_json::Value = serde_json::from_str(&t).unwrap();
            assert_eq!(d, day);
            assert_eq!(m.len() as u64, v["wallet_count"].as_u64().unwrap(), "day {day}");
            assert_eq!(ver, v["matches_chain_wallet_root"].as_bool(), "day {day}");
            eprintln!("day {day}: {} leaves, verified against the chain root: {ver:?}", m.len());
        }
    }
    /// A live vote of `amount` at 060e `idx` of (voter, decision) on a fresh entry (so the scan's peek at the next job item finds its rows).
    fn put_item(m: &mut Mem, voter: &B32, dec: &B32, idx: u32, tag: u8, amount: i64) {
        use crate::exec::decisions::{vote_at_key, vote_key, vote_value};
        let eid = id(tag);
        m.0.insert(vote_at_key(voter, dec, idx), W::rec(0x060e).raw(&eid).done());
        m.0.insert(vote_key(voter, dec, &eid), vote_value(amount, 9, idx));
        let mut ev = crate::exec::submission::entry_value(dec, &id(0x99), &[0x33; 32], &[0x44; 36], idx, 7);
        let oa = crate::exec::vote::EntryView::parse(&ev).unwrap().oa;
        ev[oa] = 1;
        ev[oa + 1..oa + 17].copy_from_slice(&(amount as i128).to_be_bytes());
        m.0.insert(key(0x0603, &[&eid]), ev);
    }
    fn vote_job_state(old: i64, mode: u8, num: u64, den: u64, next: u32, active: u8) -> (Mem, B32, B32, B32) {
        use crate::exec::decisions::{budget_key, vote_at_key, vote_key, vote_value, voter_at_key, VoterBudget};
        let (voter, dec, eid) = (id(0xa1), id(0xd1), id(0xe1));
        let mut m = state(&[], &[], 20789, 20789);
        m.0.insert(key(0x0612, &[]), VoteScan { voters: 1, scan_day: 20789, matter: 1, next: 1, finished_day: 20788 }.enc());
        m.0.insert(voter_at_key(0), W::rec(0x060f).raw(&voter).raw(&dec).done());
        let mut dv = vec![0u8; 355];
        dv[..4].copy_from_slice(&[6, 1, 0, 1]);
        dv[40] = 2;
        dv[150] = 1; // credit scope 1
        m.0.insert(key(0x0601, &[&dec]), dv);
        m.0.insert(budget_key(&dec, &voter), VoterBudget { f0: old.unsigned_abs() + 20, f1: 2, f2: 5, f3: 0, f4: 0 }.enc());
        m.0.insert(vote_at_key(&voter, &dec, 1), W::rec(0x060e).raw(&eid).done());
        m.0.insert(vote_key(&voter, &dec, &eid), vote_value(old, 9, 1));
        let mut ev = crate::exec::submission::entry_value(&dec, &id(0x99), &[0x33; 32], &[0x44; 36], 0, 7);
        let oa = crate::exec::vote::EntryView::parse(&ev).unwrap().oa;
        ev[oa] = active;
        ev[oa + 1..oa + 17].copy_from_slice(&(old as i128).to_be_bytes());
        m.0.insert(key(0x0603, &[&eid]), ev);
        put_item(&mut m, &voter, &dec, 0, 0xe0, 10);
        m.0.insert(key(0x0611, &[]), VoteJob { voter, decision: dec, mode, next, num, den, start: 700 }.enc());
        (m, voter, dec, eid)
    }
    /// Official `reduction_step`: a job item that shrinks to a nonzero amount puts 0607, `entry::change` (0603, EntryOrdinal + 1), 0609 (spent - (|old| - |new|)) and the cursor, 34,600; kept (mode 1) 19,000; unchanged 22,700; to 0 42,000; released 31,600; an ended decision ends the job.
    /// the cursor, 22,700; the items the spec does not separate (release vs remove, the finish step) are named Gaps.
    #[test]
    fn a_vote_job_step_shrinks_a_vote_or_moves_the_cursor() {
        use crate::exec::decisions::{budget_key, vote_dec, vote_key, VoterBudget};
        let rin = || RollIn { slot: 53_301, applied: 20789, used: SYSTEM_BUDGET - 20_000, tdh: None, leaves: None, no_jobs: false, height: 777 };
        // scope 1: den 120 > num 60: 100 x 60 / 120 = 50
        let (m, voter, dec, eid) = vote_job_state(100, 2, 60, 120, 2, 1);
        let mut ov = Ov { prior: &m, m: Default::default() };
        let out = run(&mut ov, &rin()).unwrap();
        assert_eq!(out.entry_changes, 1);
        assert_eq!(vote_dec(&ov.get(&vote_key(&voter, &dec, &eid)).unwrap()).unwrap(), (50, 9, 1));
        let ev = crate::exec::vote::EntryView::parse(&ov.get(&key(0x0603, &[&eid])).unwrap()).unwrap();
        assert_eq!(ev.total, 50);
        assert_eq!(VoterBudget::dec(&ov.get(&budget_key(&dec, &voter)).unwrap()).unwrap().f0, 120 - 50);
        assert_eq!(VoteJob::dec(&ov.get(&key(0x0611, &[])).unwrap()).unwrap().next, 1);
        assert!(out.log.iter().any(|l| l.contains("vote job step") && l.contains("price 34600")), "{:?}", out.log);
        // mode 1 (the RELEASE phase) on an ACTIVE entry keeps the vote: only the cursor moves; official `unit_price` = `scan_step` + `walk_read` = 19,000
        let (m, _, _, _) = vote_job_state(100, 1, 60, 120, 2, 1);
        let mut ov = Ov { prior: &m, m: Default::default() };
        let out = run(&mut ov, &rin()).unwrap();
        assert_eq!(out.entry_changes, 0);
        assert!(out.log.iter().any(|l| l.contains("price 19000")), "{:?}", out.log);
        let mut keys_written = ov.m.keys().cloned().collect::<Vec<_>>();
        keys_written.sort();
        assert_eq!(keys_written, vec![key(0x0609, &[&id(0xa1), &id(0xd1)]), key(0x0611, &[])], "the cursor and the unchanged budget");
        // mode 2, an unchanged result (den <= num): the cursor only, 22,700
        let (m, _, _, _) = vote_job_state(100, 2, 120, 120, 2, 1);
        let mut ov = Ov { prior: &m, m: Default::default() };
        let out = run(&mut ov, &rin()).unwrap();
        assert!(out.log.iter().any(|l| l.contains("price 22700")), "{:?}", out.log);
        // a vote cut to 0 (1 x 1 / 3): `entry::change`, the vote removed by swap (060e[1] was the last place), spent lowered by its whole size, 42,000
        let (m, voter, dec, eid) = vote_job_state(1, 2, 1, 3, 2, 1);
        let mut ov = Ov { prior: &m, m: Default::default() };
        let out = run(&mut ov, &rin()).unwrap();
        assert_eq!(out.entry_changes, 1);
        assert!(out.log.iter().any(|l| l.contains("price 42000")), "{:?}", out.log);
        assert!(ov.get(&vote_key(&voter, &dec, &eid)).is_none());
        assert!(ov.get(&crate::exec::decisions::vote_at_key(&voter, &dec, 1)).is_none());
        let b = VoterBudget::dec(&ov.get(&budget_key(&dec, &voter)).unwrap()).unwrap();
        assert_eq!((b.f0, b.f1), (20, 1));
        assert_eq!(VoteJob::dec(&ov.get(&key(0x0611, &[])).unwrap()).unwrap().next, 1);
        // an item of an entry no longer ACTIVE is released (`votes::release`): spent and den fall by its size, 11,100 + 7,900 + 12,600
        let (m, voter, dec, eid) = vote_job_state(100, 2, 60, 120, 2, 3);
        let mut ov = Ov { prior: &m, m: Default::default() };
        let out = run(&mut ov, &rin()).unwrap();
        assert_eq!(out.entry_changes, 0);
        assert!(out.log.iter().any(|l| l.contains("price 31600")), "{:?}", out.log);
        assert!(ov.get(&vote_key(&voter, &dec, &eid)).is_none());
        let b = VoterBudget::dec(&ov.get(&budget_key(&dec, &voter)).unwrap()).unwrap();
        assert_eq!((b.f0, b.f1), (20, 1));
        let j = VoteJob::dec(&ov.get(&key(0x0611, &[])).unwrap()).unwrap();
        assert_eq!((j.next, j.den), (1, 20));
        // the job's decision no longer PUBLISHED: the reduction ends (0611 deleted, the budget stored), 11,100
        let (mut m, voter, dec, _) = vote_job_state(100, 2, 60, 120, 2, 1);
        m.0.get_mut(&key(0x0601, &[&dec])).unwrap()[40] = 3;
        let mut ov = Ov { prior: &m, m: Default::default() };
        let out = run(&mut ov, &rin()).unwrap();
        assert!(out.log.iter().any(|l| l.contains("price 11100")), "{:?}", out.log);
        assert!(ov.get(&key(0x0611, &[])).is_none());
        assert!(ov.get(&budget_key(&dec, &voter)).is_some());
    }
    /// V94.2 finish arms (EXECUTOR-VOTE-SCAN 6.1): mode 1 with B <= num ends; mode 1 with B > num re-opens as mode 2 (next = f1, den = f0, start kept, f2 = start); mode 2 ends.
    #[test]
    fn the_job_finish_step_ends_or_reopens_the_job() {
        use crate::exec::decisions::{budget_key, VoterBudget};
        let rin = || RollIn { slot: 53_301, applied: 20789, used: SYSTEM_BUDGET - 20_000, tdh: None, leaves: None, no_jobs: false, height: 777 };
        let bud = |m: &Mem, dec: &B32, voter: &B32| VoterBudget::dec(m.0.get(&budget_key(dec, voter)).unwrap()).unwrap();
        // (mode, num, expectation: reopened?); the state's f0 is |old| + 20 = 120
        for (mode, num, reopen) in [(1u8, 120u64, false), (1, 60, true), (2, 60, false)] {
            let (m, voter, dec, _) = vote_job_state(100, mode, num, 120, 0, 1);
            let mut ov = Ov { prior: &m, m: Default::default() };
            let out = run(&mut ov, &rin()).unwrap();
            assert!(out.log.iter().any(|l| l.contains("price 11100")), "{:?}", out.log);
            let job = ov.get(&key(0x0611, &[])).and_then(|r| VoteJob::dec(&r));
            let b = VoterBudget::dec(&ov.get(&budget_key(&dec, &voter)).unwrap()).unwrap();
            if reopen {
                let j = job.unwrap();
                assert_eq!((j.mode, j.next, j.num, j.den, j.start), (2, 2, 60, 120, 700));
                assert_eq!(b.f2, 700);
            } else {
                assert!(job.is_none());
                assert_eq!(b.f2, if mode == 1 { 700 } else { bud(&m, &dec, &voter).f2 });
            }
        }
    }
    /// V96 8.4 (source 4, ptdh off): a creditor reads the 0701 rating, none the 0704 total; clamped at 0; one read (14,100 + 3,700).
    #[test]
    fn the_scan_credit_of_source_4_reads_a_rating_or_a_total() {
        use crate::exec::decisions::{budget_key, voter_at_key, VoterBudget};
        let (voter, dec, cat, creditor) = (id(0xa1), id(0xd1), id(0xc7), id(0xcc));
        let go = |creditor: Option<B32>, row: Option<Vec<u8>>, rk: Vec<u8>| {
            let mut m = state(&[], &[], 20789, 20789);
            m.0.insert(key(0x0612, &[]), VoteScan { voters: 1, scan_day: 20789, matter: 1, next: 1, finished_day: 20788 }.enc());
            m.0.insert(voter_at_key(0), W::rec(0x060f).raw(&voter).raw(&dec).done());
            let mut dv = vec![0u8; 355 + if creditor.is_some() { 32 } else { 0 }];
            dv[..4].copy_from_slice(&[6, 1, 0, 1]);
            dv[40] = 2;
            dv[116] = 4; // credit source 4
            dv[117..149].copy_from_slice(&cat);
            if let Some(c) = creditor {
                dv[149] = 1;
                dv[150..182].copy_from_slice(&c);
                dv[182] = 1; // scope 1
            } else {
                dv[150] = 1;
            }
            m.0.insert(key(0x0601, &[&dec]), dv);
            m.0.insert(budget_key(&dec, &voter), VoterBudget { f0: 90, f1: 3, f2: 5, f3: 0, f4: 0 }.enc());
            for i in 0..3 {
                put_item(&mut m, &voter, &dec, i, 0xe0 + i as u8, 100);
            }
            if let Some(r) = row {
                m.0.insert(rk, r);
            }
            let mut ov = Ov { prior: &m, m: Default::default() };
            let out = run(&mut ov, &RollIn { slot: 53_301, applied: 20789, used: (SYSTEM_BUDGET - 20_000) as u32, tdh: None, leaves: None, no_jobs: false, height: 5 })?;
            Ok::<_, RollGap>((out, ov.get(&key(0x0611, &[])).and_then(|v| VoteJob::dec(&v))))
        };
        let rk = key(0x0701, &[&creditor, &[1], &[1], &voter, &cat]);
        let tk = key(0x0704, &[&[1], &voter, &[1], &cat]);
        let rating = |v: i64| Rating { value: v, updated: 1, via_grant: None, index: 0 }.enc();
        // credit 40 < spent 90: a job with num = 40, price 14,100 + 3,700
        let (o, j) = go(Some(creditor), Some(rating(40)), rk.clone()).unwrap();
        assert_eq!(j.unwrap().num, 40);
        assert_eq!(o.spent as u64, 14_100 + 3_700);
        // negative or absent: credit 0, a job with num 0 whose first item is cut to 0; this state's budget (spent 90) is below the votes' sizes (3 x 100), which the official `votes::release` / the cut refuse
        // as a broken invariant (`spent below a vote's size`): the planned step is a named stop
        assert_eq!(go(Some(creditor), Some(rating(-5)), rk.clone()).unwrap_err().name, "vote-job-spent");
        assert_eq!(go(Some(creditor), None, rk).unwrap_err().name, "vote-job-spent");
        // no creditor: the 0704 total (99 >= spent 90: no job; 50: a job)
        let (_, j) = go(None, Some(Total { sum: 99, raters: 1 }.enc()), tk.clone()).unwrap();
        assert!(j.is_none());
        assert_eq!(go(None, Some(Total { sum: 50, raters: 1 }.enc()), tk).unwrap().1.unwrap().num, 50);
    }

    #[test]
    fn the_vote_scan_step_of_a_finished_decision_runs_leave_list_and_keeps_the_voter_budget() {
        use crate::exec::decisions::{budget_key, voter_at_key, VoterBudget};
        let (x, y, dx, dy) = (id(0xa1), id(0xa2), id(0xd1), id(0xd2));
        let mut m = state(&[], &[], 20789, 20789);
        m.0.insert(key(0x0612, &[]), VoteScan { voters: 2, scan_day: 20789, matter: 1, next: 1, finished_day: 20788 }.enc());
        m.0.insert(voter_at_key(0), W::rec(0x060f).raw(&x).raw(&dx).done());
        m.0.insert(voter_at_key(1), W::rec(0x060f).raw(&y).raw(&dy).done());
        let mut dv = vec![0u8; 355];
        dv[..4].copy_from_slice(&[6, 1, 0, 1]);
        dv[40] = 3; // ended
        m.0.insert(key(0x0601, &[&dx]), dv);
        m.0.insert(budget_key(&dx, &x), VoterBudget { f0: 10, f1: 2, f2: 0, f3: 0, f4: 0 }.enc());
        m.0.insert(budget_key(&dy, &y), VoterBudget { f0: 5, f1: 1, f2: 0, f3: 1, f4: 0 }.enc());
        let mut ov = Ov { prior: &m, m: Default::default() };
        let out = run(&mut ov, &RollIn { slot: 53_301, applied: 20789, used: 0, tdh: None, leaves: None, no_jobs: false, height: 5 }).unwrap();
        assert_eq!(out.vote_steps, 1);
        // 21,500 (w5) for the step, then the closing step, which is free (official `unit_price`: 0 at scanNext 0; docs/EXECUTOR.md 15h)
        assert_eq!(out.spent as u64, 21_500);
        assert_eq!(ov.get(&voter_at_key(0)).unwrap(), W::rec(0x060f).raw(&y).raw(&dy).done());
        assert!(ov.get(&voter_at_key(1)).is_none());
        assert_eq!(VoterBudget::dec(&ov.get(&budget_key(&dy, &y)).unwrap()).unwrap().f3, 0);
        // the leaver keeps its 0609 (its votes are released later by 0x60a) with f3 = u32::MAX
        assert_eq!(VoterBudget::dec(&ov.get(&budget_key(&dx, &x)).unwrap()).unwrap(), VoterBudget { f0: 10, f1: 2, f2: 0, f3: u32::MAX, f4: 0 });
        assert_eq!(VoteScan::dec(&ov.get(&key(0x0612, &[])).unwrap()).unwrap(), VoteScan { voters: 1, scan_day: 0, matter: 0, next: 0, finished_day: 20789 });
        assert!(ov.get(&key(0x0611, &[])).is_none());
    }

}
