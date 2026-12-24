//! The transaction envelope's stateless checks (CHAIN-SPEC 1.3 and 1.5, step 5), re-expressed from the public validator 0.31.18 (Apache-2.0, 6529 Collections): which header a
//! rule set admits (`check_header`), which signature lists (`check_signature_list`), the sigWork of every key type, P-256 signature verification, and fee mode 2's sponsor approval.
//!
//! Official sources read (no file is copied; each function names the one it follows): `chain-tx/src/envelope.rs` (`check_header`, `check_signature_list`, `check_entry`, `wallet_key_type`,
//! `cosigner_key_type`, `role8_*`), `sponsor.rs` (`mode_refused`, `check_ref`, `approval_digest`), `approvals.rs` (keyType 3), `wallet_delegates.rs` (keyType 24, rule 19), `cosign.rs`
//! (role 8, rule 17), `merges.rs` (`check_list`), `pools.rs`, `private_groups.rs`, `passkeys.rs` / `sig.rs` (keyTypes 5 and 6), `work.rs` (`sig_work`).
//!
//! What is **compared against the official code**: `tests/official_envelope.rs` walks the grid of `data/official-envelope-cases.json.gz` (written by
//! `tools/official-harness/src/bin/envdump.rs`, which calls the official `check_header` and `check_signature_list` for every rule version of the release schedule): 19 ops x 7 key types x
//! principal x authRef x 5 fee modes x 4 sponsor words under 21 rule sets for headers, and 875 signature lists x 8 ops x 2 fee modes x 2 principals under 10 rule sets for lists.
//! What it does **not** model (a `Gap`, never a guess): the key-epoch envelope (keyType 4), the network (rule 19) variant forms of PROPOSAL_CREATE, a member approval's groups (PROPOSAL_APPROVE v3
//! with role 8 at principal zero), and keyType 6 (WebAuthn) verification. Nothing here is verified against a real block except the P-256 signature of block 54,114 (`tests` below).
use crate::hash::*;
use crate::rule_defs::RuleDef;
use crate::tx::Signature;

// result codes (official `codes.rs`)
pub const SIGNATURE_LIST: u16 = 0x010F;
pub const BAD_ENUM: u16 = 0x010A;
pub const HEADER_RULE: u16 = 0x010E;
pub const BAD_SIGNATURE: u16 = 0x0201;
pub const NONCANONICAL_SIGNATURE: u16 = 0x0202;
pub const KEY_TYPE_NOT_ALLOWED: u16 = 0x0204;
pub const PRE_IDENTITY_OP: u16 = 0x020C;
pub const WALLET_ONLY_OP: u16 = 0x020D;
pub const KEY_DESC: u16 = 0x0215;
pub const VALIDITY_TOO_LONG: u16 = 0x0304;
pub const FEE_UNCOVERED: u16 = 0x0305;
pub const SPONSOR_INVALID: u16 = 0x0306;
pub const SPONSOR_CAP: u16 = 0x0307;
pub const SPONSOR_NOT_ELIGIBLE: u16 = 0x0308;
pub const FEE_MODE_NOT_ALLOWED: u16 = 0x0309;
pub const WORK_TOO_HIGH: u16 = 0x030A;
pub const TIP_NEEDS_MONEY: u16 = 0x0213;

pub const ROLE_SIGNER: u8 = 0;
pub const ROLE_SPONSOR: u8 = 1;
pub const ROLE_COSIGNER: u8 = 2;
pub const ROLE_JOINER: u8 = 4;
pub const ROLE_MERGE_SOURCE: u8 = 5;
pub const ROLE_NEW_SIGNER: u8 = 6;
pub const ROLE_WALLET_COSIGNER: u8 = 8;

pub const KEY_TYPE_CONTRACT: u8 = 3;
pub const KEY_TYPE_EPOCH: u8 = 4;
pub const KEY_TYPE_P256: u8 = 5;
pub const KEY_TYPE_WEBAUTHN: u8 = 6;
pub const KEY_TYPE_DELEGATE: u8 = 24;
/// `approvals::KEPT_LANE`: a keyType-3 account's own lane (the delegate's appointment).
pub const KEPT_LANE: u32 = 15;

// ops the checks name (official `ops.rs`)
const BALANCE_TRANSFER: u16 = 0x0901;
const PENDING_CLAIM: u16 = 0x0903;
const AWARD_CLAIM: u16 = 0x0905;
const NONCE_SKIP: u16 = 0x0201;
const POLICY_SET: u16 = 0x0105;
const RECOVERY_START: u16 = 0x0106;
const POLICY_CANCEL: u16 = 0x010B;
const IDENTITY_EXIT: u16 = 0x0112;
const IDENTITY_KEEP: u16 = 0x010D;
const IDENTITY_LEAVE: u16 = 0x010E;
const IDENTITY_JOIN: u16 = 0x010F;
const IDENTITY_MERGE: u16 = 0x0113;
const DELEGATION_REVOKE: u16 = 0x0121;
const DELEGATION_RENOUNCE: u16 = 0x0124;
const APPROVAL_PROVE: u16 = 0x0128;
const WALLET_DELEGATE_SET: u16 = 0x0126;
const WALLET_DELEGATE_RENOUNCE: u16 = 0x0127;
const WALLET_LOCK: u16 = 0x0140;
const FEE_SPONSOR_SET: u16 = 0x0A01;
const FEE_SPONSOR_REVOKE: u16 = 0x0A02;
const EXTERNAL_CHECKPOINT_SUBMIT: u16 = 0x0D01;
const EXTERNAL_INPUT_SUBMIT: u16 = 0x0D02;
const PROVIDER_REGISTER: u16 = 0x1004;
const PROVIDER_UPDATE: u16 = 0x1005;
const SERVING_GRANT: u16 = 0x1009;
const CHANNEL_OPEN: u16 = 0x1010;
const CHANNEL_CLAIM: u16 = 0x1012;
const CHANNEL_CLOSE_COOP: u16 = 0x1013;
const POOL_OPS: [u16; 4] = [0x1501, 0x1502, 0x1503, 0x1504];
const KEY_EPOCH_COMMIT: u16 = 0x0511;
const KEY_EPOCH_PROPOSAL: u16 = 0x0512;
const PROPOSAL_CREATE: u16 = 0x0108;
const PROPOSAL_APPROVE: u16 = 0x0109;
const PROPOSAL_EXECUTE: u16 = 0x010C;
const MIXED_REQUEST: u16 = 0x0702;

/// `sponsor::NO_SPONSOR`: the ops neither sponsored fee mode takes.
pub const NO_SPONSOR: [u16; 9] = [PENDING_CLAIM, AWARD_CLAIM, IDENTITY_KEEP, IDENTITY_LEAVE, FEE_SPONSOR_SET, FEE_SPONSOR_REVOKE, CHANNEL_OPEN, CHANNEL_CLAIM, CHANNEL_CLOSE_COOP];
/// `sponsor::NO_MODE2`: IDENTITY_JOIN already carries the joiner's entry.
pub const NO_MODE2: [u16; 1] = [IDENTITY_JOIN];
const OWN_OPS: [u16; 5] = [BALANCE_TRANSFER, PENDING_CLAIM, IDENTITY_EXIT, DELEGATION_REVOKE, DELEGATION_RENOUNCE];
const MEMBER_OPS: [u16; 5] = [BALANCE_TRANSFER, NONCE_SKIP, POLICY_SET, RECOVERY_START, POLICY_CANCEL];
const COSIGNER_ZERO_OPS: [u16; 5] = [BALANCE_TRANSFER, PENDING_CLAIM, POLICY_SET, RECOVERY_START, POLICY_CANCEL];
const ETHEREUM_OPS: [u16; 3] = [EXTERNAL_CHECKPOINT_SUBMIT, EXTERNAL_INPUT_SUBMIT, APPROVAL_PROVE];
const OWN_RULES_OPS: [u16; 4] = [POLICY_SET, RECOVERY_START, POLICY_CANCEL, WALLET_LOCK];
const LATER_ROLES: [u8; 3] = [ROLE_COSIGNER, ROLE_JOINER, ROLE_MERGE_SOURCE];

/// A refusal: a result code and its detail (`(field << 16) | item`; header field n is detail field 0x100 + n, the signature list 0x200).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reject {
    pub code: u16,
    pub detail: u32,
}
impl Reject {
    pub const fn header(code: u16, n: u32) -> Reject {
        Reject { code, detail: (0x100 + n) << 16 }
    }
    pub const fn signatures(code: u16, item: u32) -> Reject {
        Reject { code, detail: (0x200 << 16) | (item & 0xffff) }
    }
}

/// What a check answers: a refusal, or a path of the official code that is not modelled here (never guessed).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Reject(Reject),
    Gap(&'static str),
}
impl From<Reject> for Outcome {
    fn from(r: Reject) -> Outcome {
        Outcome::Reject(r)
    }
}
fn hdr_err(code: u16, n: u32) -> Outcome {
    Outcome::Reject(Reject::header(code, n))
}
fn list_err(item: usize) -> Outcome {
    Outcome::Reject(Reject::signatures(SIGNATURE_LIST, item as u32))
}

/// The 15 header fields in the official shape (an absent reference is zero). `From<&tx::Envelope>` for a parsed transaction.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Hdr {
    pub rule_version: u32,
    pub principal: B32,
    pub key_type: u8,
    pub key_id: B32,
    pub auth_ref: B32,
    pub nonce_lane: u32,
    pub nonce: u64,
    pub not_before: u64,
    pub expires_at: u64,
    pub eth_ref_number: u64,
    pub eth_ref_hash: B32,
    pub fee_mode: u8,
    pub sponsor_ref: B32,
    pub max_fee: u128,
    pub max_work: u64,
    pub tip_per_ru: u128,
}
impl From<&crate::tx::Envelope> for Hdr {
    fn from(e: &crate::tx::Envelope) -> Hdr {
        Hdr {
            rule_version: e.rule_version,
            principal: e.principal,
            key_type: e.key_type,
            key_id: e.key_id,
            auth_ref: e.auth_ref.unwrap_or([0; 32]),
            nonce_lane: e.nonce_lane,
            nonce: e.nonce,
            not_before: e.not_before,
            expires_at: e.expires_at,
            eth_ref_number: e.eth_ref.map_or(0, |r| r.0),
            eth_ref_hash: e.eth_ref.map_or([0; 32], |r| r.1),
            fee_mode: e.fee_mode,
            sponsor_ref: e.sponsor_ref.unwrap_or([0; 32]),
            max_fee: e.max_fee,
            max_work: e.max_work,
            tip_per_ru: e.tip_per_ru,
        }
    }
}
impl Hdr {
    /// `TxHeader::is_session_key`: keyType 2, or keyType 1 naming a grant.
    pub fn is_session_key(&self) -> bool {
        self.key_type == 2 || self.auth_ref != [0; 32]
    }
    pub fn has_eth_ref(&self) -> bool {
        self.eth_ref_number != 0 || self.eth_ref_hash != [0; 32]
    }
}

/// `hash::word_address`: the address an address word holds (the first 12 bytes zero; the zero word is one).
pub fn word_address(w: &B32) -> Option<[u8; 20]> {
    (w[..12] == [0u8; 12]).then(|| w[12..].try_into().unwrap())
}

/// `work::sig_work`: sigWork of one signature by key type, `None` for a key type no rule version runs. Types 5 and 6 are priced whatever the rule set.
pub fn sig_work(key_type: u8) -> Option<u64> {
    match key_type {
        1 => Some(90_000),
        2 | 4 => Some(20_000),
        KEY_TYPE_P256 | KEY_TYPE_WEBAUTHN => Some(135_000),
        KEY_TYPE_CONTRACT => Some(10_700),
        KEY_TYPE_DELEGATE => Some(97_400),
        _ => None,
    }
}
/// `work::signatures_work`: the sum over the entries of the roles the chain verifies (0, 1 sponsor, 2, 4, 5, 6 NEW_SIGNER, 8 WALLET_COSIGNER), each at its key type's price.
pub fn signatures_work(sigs: &[Signature]) -> Option<u64> {
    sigs.iter().filter(|s| matches!(s.role, 0 | 1 | 2 | 4 | 5 | 6 | 8)).try_fold(0u64, |a, s| a.checked_add(sig_work(s.key_type)?))
}

fn contract_key_type(kt: u8) -> bool {
    matches!(kt, KEY_TYPE_CONTRACT | KEY_TYPE_DELEGATE)
}
/// `wallet_delegates::wallet_signer`: a keyType 3 or 24 entry stands where a keyType-1 wallet signer does (rule 19, gate open, not on the Ethereum ops).
fn wd_wallet_signer(kt: u8, op: u16, d: &RuleDef) -> bool {
    contract_key_type(kt) && d.delegates_sign() && d.contract_wallets() && !ETHEREUM_OPS.contains(&op)
}
/// `envelope::wallet_key_type`: a wallet's key, 1, or 5 or 6 where listed.
fn wallet_key_type(kt: u8, d: &RuleDef) -> bool {
    kt == 1 || (matches!(kt, KEY_TYPE_P256 | KEY_TYPE_WEBAUTHN) && d.key_types.contains(&kt))
}
fn key_type_1_only(op: u16) -> bool {
    op == APPROVAL_PROVE
}
/// `envelope::cosigner_key_type`.
fn cosigner_key_type(kt: u8, op: u16, principal: &B32, d: &RuleDef) -> bool {
    if key_type_1_only(op) {
        return kt == 1;
    }
    let ops: &[u16] = if *principal == [0; 32] { &COSIGNER_ZERO_OPS } else { &MEMBER_OPS };
    let contract = kt == KEY_TYPE_CONTRACT && d.contract_wallets() && ops.contains(&op);
    wallet_key_type(kt, d) || contract || wd_wallet_signer(kt, op, d)
}
fn ai_one_wallet_key(op: u16, d: &RuleDef) -> bool {
    [PROVIDER_REGISTER, PROVIDER_UPDATE, SERVING_GRANT].contains(&op) && !d.wallet_signer_ops.contains(&op)
}
fn channel_one_wallet_key(op: u16) -> bool {
    [CHANNEL_OPEN, CHANNEL_CLAIM, CHANNEL_CLOSE_COOP].contains(&op)
}

/// `sponsor::mode_refused`: fee mode `mode` is refused for `op` (0x0309, header field 11).
pub fn mode_refused(op: u16, mode: u8) -> bool {
    match mode {
        1 => NO_SPONSOR.contains(&op),
        2 => NO_SPONSOR.contains(&op) || NO_MODE2.contains(&op),
        _ => false,
    }
}

/// Step 5, the header rows (`envelope::check_header`), in the official order. `ver` is the opVersion.
pub fn check_header(h: &Hdr, op: u16, ver: u16, d: &RuleDef) -> Result<(), Outcome> {
    let pre_identity = h.principal == [0; 32];
    let kt = h.key_type;
    // 3 (network forms, rule 19): PROPOSAL_APPROVE / EXECUTE at opVersion 2 sign with a wallet's key
    if d.network {
        if (ver == 2 && matches!(op, PROPOSAL_APPROVE | PROPOSAL_EXECUTE)) && !matches!(kt, 1 | 3 | 5 | 6 | 24) {
            return Err(hdr_err(WALLET_ONLY_OP, 3));
        }
        if op == PROPOSAL_CREATE && ver == 2 {
            return Err(Outcome::Gap("rule 19 network forms: whether PROPOSAL_CREATE v2's primary type is a network action reads the body"));
        }
    }
    if !d.key_types.contains(&kt) {
        return Err(hdr_err(KEY_TYPE_NOT_ALLOWED, 3));
    }
    // approvals::check_key_type: keyType 3 only where contract wallets stand and the list (or the delegate rule) names the op; keyType 5 / 6 never on APPROVAL_PROVE
    let listed = {
        let ops: &[u16] = if pre_identity { &OWN_OPS } else { &MEMBER_OPS };
        ops.contains(&op) || d.delegates_sign()
    };
    if (kt == KEY_TYPE_CONTRACT && !(d.contract_wallets() && listed)) || (matches!(kt, KEY_TYPE_P256 | KEY_TYPE_WEBAUTHN) && key_type_1_only(op)) {
        return Err(hdr_err(KEY_TYPE_NOT_ALLOWED, 3));
    }
    // wallet_delegates::check_key_type and check_exceptions (rule 19)
    if kt == KEY_TYPE_DELEGATE && !d.delegates_sign() {
        return Err(hdr_err(KEY_TYPE_NOT_ALLOWED, 3));
    }
    if d.wallet_delegates {
        if op == WALLET_DELEGATE_SET && kt != KEY_TYPE_CONTRACT {
            return Err(hdr_err(KEY_TYPE_NOT_ALLOWED, 3));
        }
        if contract_key_type(kt) {
            let own_rules = pre_identity && OWN_RULES_OPS.contains(&op);
            if op == WALLET_DELEGATE_RENOUNCE || ETHEREUM_OPS.contains(&op) || own_rules {
                return Err(hdr_err(KEY_TYPE_NOT_ALLOWED, 3));
            }
        }
    }
    // pools::check_key_type: entry 0 of a wallet key type (a contract wallet's while the gate is open), or a session key
    if POOL_OPS.contains(&op) && kt != 2 && !(matches!(kt, 1 | KEY_TYPE_P256 | KEY_TYPE_WEBAUTHN) || (contract_key_type(kt) && d.gate_open)) {
        return Err(hdr_err(KEY_TYPE_NOT_ALLOWED, 3));
    }
    // private groups (rule 18): key type 4 on the key-epoch ops only
    if d.private_groups {
        let allowed = match op {
            KEY_EPOCH_PROPOSAL => kt == KEY_TYPE_EPOCH,
            KEY_EPOCH_COMMIT => kt == KEY_TYPE_EPOCH || wallet_key_type(kt, d),
            _ => kt != KEY_TYPE_EPOCH,
        };
        if !allowed {
            return Err(hdr_err(KEY_TYPE_NOT_ALLOWED, 3));
        }
        if kt == KEY_TYPE_EPOCH {
            return Err(Outcome::Gap("key-epoch envelope (keyType 4): private_groups::check_epoch_header"));
        }
    }
    // the AI row's ops and the paid channels take one wallet key: types 1 and 2 (and a contract wallet from rule 19)
    let one_key = ai_one_wallet_key(op, d) || channel_one_wallet_key(op);
    if !matches!(kt, 1 | 2) && !wd_wallet_signer(kt, op, d) && one_key {
        return Err(hdr_err(KEY_TYPE_NOT_ALLOWED, 3));
    }
    // 2: principal zero for the ops an address account signs
    let zero_allowed = (d.principal_zero_ops.contains(&op) && !(op == 0x1441 && ver != 2 && d.joint_19))
        || (d.network && ver == 2 && matches!(op, PROPOSAL_CREATE | PROPOSAL_APPROVE | PROPOSAL_EXECUTE))
        || (d.proposal_actions_eff && matches!((op, ver), (PROPOSAL_CREATE, 2) | (PROPOSAL_APPROVE, 3) | (PROPOSAL_EXECUTE, 3)));
    let zero_only = d.principal_zero_only_ops.contains(&op);
    if (pre_identity && !zero_allowed) || (!pre_identity && zero_only) {
        return Err(hdr_err(PRE_IDENTITY_OP, 2));
    }
    // pools::check_session_key
    if POOL_OPS.contains(&op) && kt == 2 {
        return Err(hdr_err(WALLET_ONLY_OP, 3));
    }
    // 4: an address word for key types 1, 3, 24, 5 and 6
    let wallet_key = matches!(kt, KEY_TYPE_P256 | KEY_TYPE_WEBAUTHN);
    let contract_key = contract_key_type(kt);
    if (kt == 1 || contract_key || wallet_key) && word_address(&h.key_id).is_none() {
        return Err(hdr_err(HEADER_RULE, 4));
    }
    // 5: no grant before an identity; a session key names its grant; passkeys and contract wallets never
    if (pre_identity && h.auth_ref != [0; 32]) || (kt == 2 && h.auth_ref == [0; 32]) {
        return Err(hdr_err(HEADER_RULE, 5));
    }
    if (wallet_key || contract_key) && h.auth_ref != [0; 32] {
        return Err(hdr_err(HEADER_RULE, 5));
    }
    // 6: 16 lanes; a keyType-3 account's own lane 15 is the appointment's; a delegate signs in lanes 0 to 14
    if h.nonce_lane > 15 {
        return Err(hdr_err(HEADER_RULE, 6));
    }
    let kept = h.nonce_lane >= KEPT_LANE;
    if kt == KEY_TYPE_CONTRACT && pre_identity && kept != (op == WALLET_DELEGATE_SET) {
        return Err(hdr_err(HEADER_RULE, 6));
    }
    if kt == KEY_TYPE_DELEGATE && pre_identity && kept {
        return Err(hdr_err(HEADER_RULE, 6));
    }
    // 7
    if h.nonce == u64::MAX {
        return Err(hdr_err(HEADER_RULE, 7));
    }
    // 8, 9
    if h.not_before >= h.expires_at || h.expires_at - h.not_before > d.max_validity_ms {
        return Err(hdr_err(VALIDITY_TOO_LONG, 9));
    }
    // 10
    if h.has_eth_ref() {
        return Err(hdr_err(HEADER_RULE, 10));
    }
    // 11: a defined fee mode, enabled for this signer; the ops a sponsored mode never takes
    if h.fee_mode > 3 {
        return Err(hdr_err(BAD_ENUM, 11));
    }
    let modes = if pre_identity { &d.pre_identity_fee_modes } else { &d.fee_modes };
    if !modes.contains(&h.fee_mode) || mode_refused(op, h.fee_mode) {
        return Err(hdr_err(FEE_MODE_NOT_ALLOWED, 11));
    }
    // 12: a sponsor reference with fee modes 1 and 2 only; mode 2's is an address word other than entry 0's
    if (h.sponsor_ref != [0; 32]) != matches!(h.fee_mode, 1 | 2) {
        return Err(hdr_err(HEADER_RULE, 12));
    }
    if h.fee_mode == 2 && (!word_address(&h.sponsor_ref).is_some_and(|s| s != [0; 20]) || h.sponsor_ref == h.key_id) {
        return Err(hdr_err(HEADER_RULE, 12));
    }
    // 14
    if h.max_work > d.max_tx_work {
        return Err(hdr_err(WORK_TOO_HIGH, 14));
    }
    // a session key never signs a wallet-only op
    if h.is_session_key() && d.wallet_only_ops.contains(&op) {
        return Err(hdr_err(WALLET_ONLY_OP, 3));
    }
    Ok(())
}

/// One entry of the list (`envelope::check_entry`), `entry` counted from 1: its role and key type as `role_ok` says, a signature of its key type's length, and a proof of its form.
fn check_entry(s: &Signature, entry: usize, role_ok: bool) -> Result<(), Outcome> {
    let carried = s.proof.len() == 20 && s.proof.iter().any(|b| *b != 0);
    let (want, proof_ok) = match s.key_type {
        1 => (65, s.proof.is_empty()),
        2 => (64, s.proof.is_empty()),
        KEY_TYPE_P256 | KEY_TYPE_WEBAUTHN => (64, true),
        // approvals::entry_form or wallet_delegates::entry_form
        KEY_TYPE_CONTRACT => {
            let approvals_form = match s.role {
                ROLE_SIGNER => s.proof.is_empty(),
                ROLE_COSIGNER => carried,
                _ => false,
            };
            let delegate_form = match s.role {
                ROLE_SIGNER => s.proof.is_empty(),
                r if LATER_ROLES.contains(&r) => carried,
                _ => false,
            };
            (0, approvals_form || delegate_form)
        }
        KEY_TYPE_DELEGATE => (
            65,
            match s.role {
                ROLE_SIGNER => s.proof.is_empty(),
                r if LATER_ROLES.contains(&r) => carried,
                _ => false,
            },
        ),
        _ => (0, s.proof.is_empty()),
    };
    if !role_ok || !proof_ok || s.sig.len() != want {
        return Err(list_err(entry));
    }
    Ok(())
}

/// `cosign::check_entry`: a role-8 entry's own form (keyType 1 with 65 bytes of signature and exactly a 20-byte proof, or 5 / 6 where listed with 64 and at least 20).
fn check_role8_entry(s: &Signature, entry: usize, d: &RuleDef) -> Result<(), Outcome> {
    let want = match s.key_type {
        1 => 65,
        KEY_TYPE_P256 | KEY_TYPE_WEBAUTHN if d.key_types.contains(&s.key_type) => 64,
        _ => return Err(list_err(entry)),
    };
    if s.sig.len() != want || s.proof.len() < 20 || (s.key_type == 1 && s.proof.len() != 20) {
        return Err(list_err(entry));
    }
    Ok(())
}

fn role8_count(sigs: &[Signature], from: usize, to: usize, d: &RuleDef) -> Result<(), Outcome> {
    let Some(entries) = sigs.get(from..to) else { return Err(list_err(from + 1)) };
    if entries.iter().filter(|s| s.role != ROLE_WALLET_COSIGNER).count() > d.max_cosigners {
        return Err(list_err(from + 1));
    }
    Ok(())
}

fn role8_entries(sigs: &[Signature], op: u16, principal: &B32, from: usize, to: usize, d: &RuleDef) -> Result<(), Outcome> {
    let Some(entries) = sigs.get(from..to) else { return Err(list_err(from + 1)) };
    let mut seen8 = false;
    for (j, s) in entries.iter().enumerate() {
        let entry = from + j + 1;
        if s.role == ROLE_WALLET_COSIGNER {
            check_role8_entry(s, entry, d)?;
            if key_type_1_only(op) && s.key_type != 1 {
                return Err(list_err(from + j + 1));
            }
            seen8 = true;
        } else {
            check_entry(s, entry, s.role == ROLE_COSIGNER && cosigner_key_type(s.key_type, op, principal, d) && !seen8)?;
        }
    }
    Ok(())
}

/// `merges::check_list`: IDENTITY_MERGE's entries after entry 0 are role 2, then one or more role 5.
fn merge_list(sigs: &[Signature], op: u16, principal: &B32, d: &RuleDef) -> Result<(), Outcome> {
    if sigs.len() < 2 {
        return Err(list_err(0));
    }
    let mut sources = false;
    for (e, s) in sigs.iter().enumerate().skip(1) {
        let role_ok = match s.role {
            ROLE_COSIGNER => !sources && cosigner_key_type(s.key_type, op, principal, d),
            ROLE_MERGE_SOURCE => {
                sources = true;
                wallet_key_type(s.key_type, d) || wd_wallet_signer(s.key_type, op, d)
            }
            _ => false,
        };
        check_entry(s, e + 1, role_ok)?;
    }
    if !sources {
        return Err(list_err(sigs.len()));
    }
    Ok(())
}

/// Step 5, the signature list (`envelope::check_signature_list`). `joined_wallet` is the first field of the body of IDENTITY_JOIN (the wallet joining), which a contract wallet's joiner entry carries as its proof.
pub fn check_signature_list(h: &Hdr, op: u16, ver: u16, sigs: &[Signature], joined_wallet: Option<&[u8]>, d: &RuleDef) -> Result<(), Outcome> {
    if h.key_type == KEY_TYPE_EPOCH && d.private_groups {
        return Err(Outcome::Gap("key-epoch envelope (keyType 4): private_groups::check_epoch_signatures"));
    }
    // mode 2: the sponsor's entry (index 1) comes after entry 0
    let first_co = if h.fee_mode == 2 { 2 } else { 1 };
    let Some(first) = sigs.first() else { return Err(list_err(1)) };
    if first.role != ROLE_SIGNER || first.key_type != h.key_type {
        return Err(list_err(1));
    }
    check_entry(first, 1, true)?;
    let wallet = |s: &Signature| wallet_key_type(s.key_type, d);
    let cosigner = |s: &Signature| cosigner_key_type(s.key_type, op, &h.principal, d);
    if op == IDENTITY_MERGE {
        return merge_list(sigs, op, &h.principal, d);
    }
    // rule 17: role 8 where open (cosign::role8_open) or a member approval's groups (member_groups::open: not modelled)
    let groups = d.wallet_cosign_open && op == PROPOSAL_APPROVE && ver == 3 && h.principal == [0; 32] && !h.is_session_key() && matches!(h.key_type, 1 | KEY_TYPE_P256 | KEY_TYPE_WEBAUTHN);
    if groups {
        return Err(Outcome::Gap("a member approval's groups (PROPOSAL_APPROVE v3 at principal zero, rule 17+): member_groups::check_act reads the body's act"));
    }
    let role8 = d.wallet_cosign_open
        && !h.is_session_key()
        && matches!(h.key_type, 1 | KEY_TYPE_P256 | KEY_TYPE_WEBAUTHN)
        && h.principal != [0; 32]
        && !matches!(op, IDENTITY_KEEP | IDENTITY_LEAVE | IDENTITY_MERGE)
        && !ai_one_wallet_key(op, d);
    if op == IDENTITY_JOIN {
        let Some(joiner) = sigs.get(1) else { return Err(list_err(0)) };
        let joiner_type = wallet(joiner) || wd_wallet_signer(joiner.key_type, op, d);
        check_entry(joiner, 2, joiner.role == ROLE_JOINER && joiner_type)?;
        if contract_key_type(joiner.key_type) && joined_wallet != Some(joiner.proof.as_slice()) {
            return Err(list_err(2));
        }
        if role8 {
            role8_count(sigs, 2, sigs.len(), d)?;
            return role8_entries(sigs, op, &h.principal, 2, sigs.len(), d);
        }
        if sigs.len() - 2 > d.max_cosigners {
            return Err(list_err(3));
        }
        for (i, s) in sigs.iter().enumerate().skip(2) {
            check_entry(s, i + 1, s.role == ROLE_COSIGNER && cosigner(s))?;
        }
        return Ok(());
    }
    // fee mode 2's sponsor entry: role 1, keyType 1
    for i in 1..first_co {
        let Some(s) = sigs.get(i) else { return Err(list_err(i + 1)) };
        check_entry(s, i + 1, s.role == ROLE_SPONSOR && s.key_type == 1)?;
    }
    if op == WALLET_DELEGATE_SET && sigs.len() > first_co {
        return Err(list_err(first_co + 1));
    }
    // NEW_SIGNER entries come last, on POLICY_SET / RECOVERY_START opVersion 2 alone
    let takes_new = d.wallet_policies && matches!(op, POLICY_SET | RECOVERY_START) && ver == 2 && !h.is_session_key();
    let n_new = if takes_new { sigs[first_co..].iter().rev().take_while(|s| s.role == ROLE_NEW_SIGNER).count() } else { 0 };
    let first_new = sigs.len() - n_new;
    if role8 {
        role8_count(sigs, first_co, first_new, d)?;
        role8_entries(sigs, op, &h.principal, first_co, first_new, d)?;
        for (i, s) in sigs.iter().enumerate().skip(first_new) {
            check_entry(s, i + 1, s.role == ROLE_NEW_SIGNER && wallet(s))?;
        }
        return Ok(());
    }
    let cosigners = &sigs[first_co..first_new];
    let principal_ok = h.principal != [0; 32] || d.wallet_policies;
    let one_signer = matches!(op, IDENTITY_KEEP | IDENTITY_LEAVE) || ai_one_wallet_key(op, d) || channel_one_wallet_key(op);
    let may_cosign = !h.is_session_key() && principal_ok && !one_signer;
    if !cosigners.is_empty() && !may_cosign {
        return Err(list_err(first_co + 1));
    }
    if cosigners.len() > d.max_cosigners {
        return Err(list_err(first_co + 1));
    }
    for (i, s) in sigs.iter().enumerate().skip(first_co) {
        let role_ok = if i >= first_new { s.role == ROLE_NEW_SIGNER && wallet(s) } else { s.role == ROLE_COSIGNER && cosigner(s) };
        check_entry(s, i + 1, role_ok)?;
    }
    Ok(())
}

/// Ops the envelope checks above treat as a MIXED_REQUEST (`admit`): keyType 1, no `authRef`, a principal, one signature, fee mode 3 and no sponsor (rule 19).
pub fn mixed_request_header(h: &Hdr, nsigs: usize) -> Result<(), Reject> {
    if h.key_type != 1 || h.auth_ref != [0; 32] || h.principal == [0; 32] || nsigs != 1 || word_address(&h.key_id).is_none() {
        return Err(Reject { code: KEY_TYPE_NOT_ALLOWED, detail: 0 });
    }
    if h.fee_mode != 3 {
        return Err(Reject::header(FEE_MODE_NOT_ALLOWED, 11));
    }
    if h.sponsor_ref != [0; 32] {
        return Err(Reject::header(HEADER_RULE, 12));
    }
    let _ = MIXED_REQUEST;
    Ok(())
}
