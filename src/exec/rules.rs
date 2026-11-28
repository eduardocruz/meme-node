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

pub const NATIVE_ASSET: &str = "805b35235135136ad5839eac3681ad25542413fad4eb1b6d19e9f491d047872e";

impl Rules {
    /// Chain values for rule version `v` where the binary fixes them; the 0x301 lists the spec leaves open use the permissive
    /// vector-model values (OPS-GAPS.md: the contents of Rules+0x2a8/0x2c0/0x2f0/0x308/0x2d8/0x230 are not extracted).
    pub fn chain(v: u32) -> Rules {
        let r6 = v >= 6;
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
            max_payout_recipients: 32,
            rejoin_wait_ms: 86_400_000,
            keep_wait_ms: 604_800_000,
            handle_cooldown_ms: 2_592_000_000,
            policy_delay_ms: 172_800_000,
            recovery_delay_ms: 2_592_000_000,
            max_proposal_ms: 2_592_000_000,
            max_open_proposals: 20,
            max_wallets: 16,
            max_session_keys: 64,
            max_grants: 256,
            max_session_ttl_ms: 31_536_000_000,
            min_pending_amount: 1_000_000_000_000_000_000,
            pending_expiry_ms: 2_592_000_000,
            max_pending_per_sender: 64,
            max_pending_per_recipient: 64,
            work_selector: if r6 { 2 } else { 0 },
            max_cosigners: if r6 { 0 } else { 15 },
            max_validity_ms: 86_400_000,
            grant_kinds: vec![1, 2],
            grant_key_types: vec![1, 2],
            grant_ops: vec![0x102, 0x103, 0x701, 0x901, 0x902, 0x903, 0x904, 0x905],
            grant_flags_mask: 0,
            scopes_allowed: false,
            budget_kinds: vec![1, 2, 3, 4],
            zero_asset_ok: false,
            key_single_budget: true,
            key_rating_budget: true,
            accept_modes: vec![1, 2],
            accept_ops: vec![(0x302, 1)],
            cutoff_ops: vec![],
            op_flags: vec![],
        }
    }
    /// The Rules subset of `tools/op_wire.py` DEFAULT_RULES + `op_vectors.py` VR, used by the conformance vectors (the python
    /// Op::check model leaves `+0x430/+0x431` off and allows scopes and every flag).
    pub fn op_vector_model() -> Rules {
        let mut r = Rules::chain(5);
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
