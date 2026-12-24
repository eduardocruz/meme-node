//! Rules values the handlers read (spec rule-values-all.md, OPS-WIRE section 5, rule-param-table.md). [BIN] unless noted.
use crate::hash::{unhex32, B32};

#[derive(Clone, Debug)]
pub struct Rules {
    pub version: u32,
    /// +0x100 native asset id
    pub asset: B32,
    /// +0x160 max transfer amount
    pub max_transfer: u128,
    /// +0x350 allowed recipient kinds
    pub recipient_kinds: Vec<u8>,
    /// +0x434 memo allowed
    pub memo_allowed: bool,
    /// +0x433 bit 0: a legacyId in IDENTITY_CREATE is allowed
    pub legacy_id_ok: bool,
    pub max_shared_members: usize,
    pub max_rep_reads: usize,
    /// +0x1a8 maxVoteAbs. MODEL: the vectors model `maxRating 100`; the chain default is 9007199254740991.
    pub max_rating: u64,
    /// `Rules::waves()` (rule 7, `waves::open`): RATING_SET may target a wave (targetKind 2).
    pub waves: bool,
    pub max_payout_recipients: usize,
    pub rejoin_wait_ms: u64,
    pub keep_wait_ms: u64,
    pub handle_cooldown_ms: u64,
    pub policy_delay_ms: u64,
    pub recovery_delay_ms: u64,
    pub max_proposal_ms: u64,
    pub max_open_proposals: u8,
    pub max_wallets: u8,
    pub max_session_keys: u16,
    pub max_grants: u16,
    pub max_session_ttl_ms: u64,
    pub min_pending_amount: u128,
    pub pending_expiry_ms: u64,
    pub max_pending_per_sender: u32,
    pub max_pending_per_recipient: u32,
    /// +0x42d work/price table selector
    pub work_selector: u8,
    /// +0x208 co-signers allowed on keep/leave
    pub max_cosigners: u64,
    pub max_validity_ms: u64,
    /// +0x456 maxActiveEntries (u16; 1,024 at the v7 schedule, V73.4 / V75.3): 0x604 refuses 0x2615 at `entryCount >= this`.
    /// `Rules::ptdh()`: the proxy-TDH credit is on (0x606 meters the credit read for credit source 3 only then; V92).
    pub ptdh: bool,
    pub max_active_entries: u64,
    /// +0x458 maxVotesPerVoter (u16; 256 at the v7 schedule, V73.4): 0x606 refuses 0x260d at `live votes >= this` for a first vote on an entry.
    pub max_votes_per_voter: u64,
    // 0x301 Op::check lists
    pub grant_kinds: Vec<u8>,
    pub grant_key_types: Vec<u8>,
    pub grant_ops: Vec<u16>,
    pub grant_flags_mask: u16,
    pub scopes_allowed: bool,
    pub budget_kinds: Vec<u8>,
    pub zero_asset_ok: bool,
    pub key_single_budget: bool,
    pub key_rating_budget: bool,
    pub accept_modes: Vec<u8>,
    pub accept_ops: Vec<(u16, u16)>,
    pub cutoff_ops: Vec<u16>,
    /// ops whose registry row has a non-zero flag (not grantable)
    pub op_flags: Vec<(u16, u8)>,
}

/// The Rules lists consumed by op 0x301 (OPS-HANDLERS-DERIVED 5, `tools/rules_lists.py`, evidence golden): identical at rules 1-7
/// except the registry (`acceptOps`, Rules+0x230).
#[derive(Clone, Debug, PartialEq)]
pub struct GrantLists {
    /// +0x2a8 (u8)
    pub grant_kinds: Vec<u8>,
    /// +0x2c0 (u8)
    pub grant_key_types: Vec<u8>,
    /// +0x2d8 (u8)
    pub accept_modes: Vec<u8>,
    /// +0x2f0 (u16)
    pub grant_ops: Vec<u16>,
    /// +0x308 (u8)
    pub budget_kinds: Vec<u8>,
    /// +0x230 (u16 op, u16 version)
    pub accept_ops: Vec<(u16, u16)>,
}

/// `Rules::with_later_ops` 0x1033118c0 + `rule_version_1` / `rule_version_6` for rule version `v` (1..=7; anything else is treated as 7).
pub fn grant_lists(v: u32) -> GrantLists {
    let accept_ops: Vec<(u16, u16)> = if v <= 5 {
        vec![(0x901, 1)]
    } else {
        [0x901u16, 0x101, 0x102, 0x103, 0x201, 0x301, 0x303, 0x701, 0x10f, 0x110, 0x120, 0x121, 0x904, 0x905].iter().map(|o| (*o, 1)).collect()
    };
    // The 0.27.1 lists (golden vectors `rules.grant_lists`); `Rules::chain` adds the rule-7 ops on top.
    GrantLists { grant_kinds: vec![1], grant_key_types: vec![1, 2], accept_modes: vec![1], grant_ops: vec![0x102, 0x701], budget_kinds: vec![1, 2, 4], accept_ops }
}

/// The ops that rule 7 registers (V44.4): 0x401..0x404, 0x501..0x504, 0x601..0x60a, 0x610, 0x611.
pub const RULE7_OPS: [u16; 20] = [0x401, 0x402, 0x403, 0x404, 0x501, 0x502, 0x503, 0x504, 0x601, 0x602, 0x603, 0x604, 0x605, 0x606, 0x607, 0x608, 0x609, 0x60a, 0x610, 0x611];

pub const NATIVE_ASSET: &str = "805b35235135136ad5839eac3681ad25542413fad4eb1b6d19e9f491d047872e";

impl Rules {
    /// The official definition of this rule version (flags `fail_closed`, `merge_key_once`, `mode2_no_rules`, `ptdh_classes`, ... and the key types / fee modes it admits), read from the shipped
    /// schedule rather than rule 10's (`data/official-rule-defs.json`, docs/TX-ENVELOPE.md). `None` past rule 19.
    pub fn def(&self) -> Option<&'static crate::rule_defs::RuleDef> {
        crate::rule_defs::rule_def(self.version)
    }
    /// Chain values for rule version `v`, including the 0x301 grant lists of OPS-HANDLERS-DERIVED 5.
    pub fn chain(v: u32) -> Rules {
        let r6 = v >= 6;
        let gl = grant_lists(v);
        Rules {
            version: v,
            asset: unhex32(NATIVE_ASSET).unwrap(),
            max_transfer: 21_000_000_000_000_000_000_000_000_000,
            recipient_kinds: if r6 { vec![1, 2] } else { vec![2] },
            memo_allowed: false,
            legacy_id_ok: !r6,
            max_shared_members: 16,
            max_rep_reads: 256,
            max_rating: 9_007_199_254_740_991,
            waves: v >= 7,
            max_payout_recipients: 32,
            rejoin_wait_ms: 86_400_000,
            keep_wait_ms: 604_800_000,
            // rule 8: `handleClaimWaitMs` (v8 param 0x065e, the real entry of the 0.30.0 schedule); the same 30 days as the rule-7 cooldown
            handle_cooldown_ms: if v >= 8 { crate::execute::rule8_param_u64(0x065e).unwrap_or(2_592_000_000) } else { 2_592_000_000 },
            policy_delay_ms: 172_800_000,
            recovery_delay_ms: 2_592_000_000,
            max_proposal_ms: 2_592_000_000,
            max_open_proposals: 20,
            max_wallets: 16,
            max_session_keys: 64,
            // rule 10 (0.31.1 schedule, param maxGrantsPerGrantor 0x0681 = 4096, new in v10): the check of `grant::set` counts the principal's grants as grantor [INF: the name match]
            max_grants: if v >= 10 { 4096 } else { 256 },
            max_session_ttl_ms: 31_536_000_000,
            min_pending_amount: 1_000_000_000_000_000_000,
            pending_expiry_ms: 2_592_000_000,
            max_pending_per_sender: 64,
            max_pending_per_recipient: 64,
            work_selector: if r6 { 2 } else { 0 },
            // official `Definition::of(rules).max_cosigners` (data/official-rule-defs.json): 15 for rules 1..5, 0 for 6..8 and 15 again from rule 9 (the earlier `v >= 6 -> 0` was wrong for 9..19; the field is unread)
            max_cosigners: crate::rule_defs::rule_def(v).map_or(if r6 { 0 } else { 15 }, |d| d.max_cosigners as u64),
            max_validity_ms: 86_400_000,
            ptdh: v >= 10,
            max_active_entries: 1_024,
            // rule 10 (0.31.1 schedule, param maxVotesPerVoter 0x0668): 248 (v7: 256) [BIN: RULE10-SCHEDULE-0.31.1.md]
            max_votes_per_voter: if v >= 10 { 248 } else { 256 },
            grant_kinds: gl.grant_kinds,
            grant_key_types: gl.grant_key_types,
            // Rule 7 (`rule_version_7` = `waves::open`, STATE-TRANSITION V44.4) registers the waves/groups/decisions ops; the first rule-7 CAPABILITY_GRANT (block 46788) lists
            // 0x102, 0x606, 0x608, 0x701 and the chain accepts it, so grantOps grows by the new ops [INF: the whole new set; only 0x606 and 0x608 are observed].
            grant_ops: if v >= 7 { gl.grant_ops.iter().copied().chain(RULE7_OPS).collect() } else { gl.grant_ops },
            grant_flags_mask: 0,
            scopes_allowed: false,
            budget_kinds: gl.budget_kinds,
            zero_asset_ok: false,
            key_single_budget: true,
            key_rating_budget: true,
            accept_modes: gl.accept_modes,
            accept_ops: gl.accept_ops,
            cutoff_ops: vec![],
            op_flags: vec![],
        }
    }
    /// The Rules subset of `tools/op_wire.py` DEFAULT_RULES + `op_vectors.py` VR, used by the conformance vectors (the python
    /// Op::check model leaves `+0x430/+0x431` off and allows scopes and every flag).
    pub fn op_vector_model() -> Rules {
        let mut r = Rules::chain(5);
        // the python Op::check model's permissive 0x301 lists (the 48 `model` vectors were written against them)
        r.grant_kinds = vec![1, 2];
        r.grant_ops = vec![0x102, 0x103, 0x701, 0x901, 0x902, 0x903, 0x904, 0x905];
        r.budget_kinds = vec![1, 2, 3, 4];
        r.accept_modes = vec![1, 2];
        r.accept_ops = vec![(0x302, 1)];
        r.max_rating = 100;
        r.max_transfer = 10u128.pow(30);
        r.recipient_kinds = vec![1, 2];
        r.legacy_id_ok = false;
        r.grant_flags_mask = 0xffff;
        r.scopes_allowed = true;
        r.key_single_budget = false;
        r.key_rating_budget = false;
        r.max_payout_recipients = 64;
        r.max_session_ttl_ms = 1 << 40;
        r
    }
}
