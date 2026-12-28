//! The official rule definitions of the 20 rule versions, as the public validator (0.31.18, Apache-2.0) holds them: which key types and fee modes a rule set lists,
//! the co-signer limit, the wallet-only and principal-zero op lists, and every boolean flag of a definition (`fail_closed`, `merge_key_once`, `mode2_no_rules`, `ptdh_classes`,
//! `wallet_cosign`, `eth_approvals`, `wallet_delegates`, ...). Before 0.3.40 the executor read rules 11..19 as rule 10; the values here are the release schedule's own.
//!
//! The table is `data/official-rule-defs.json`, written by `tools/official-harness/src/bin/defdump.rs`, which links the official `chain-tx` crate, decodes
//! `testdata/state-full/schedule-v1-v19.bin` and prints `Definition::of(rules)` for every entry (docs/TX-ENVELOPE.md). It holds no keys and no state.
//! Rule 20: the same tool built against pull request 34 (commit 83ea6f4) on `schedule-v1-v20.bin`; rules 1..19 come out unchanged.
use serde::Deserialize;
use std::collections::BTreeMap;
use std::sync::OnceLock;

/// One rule version's definition (the fields admission and fee handling read).
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct RuleDef {
    pub key_types: Vec<u8>,
    pub fee_modes: Vec<u8>,
    pub pre_identity_fee_modes: Vec<u8>,
    pub max_cosigners: usize,
    pub wallet_only_ops: Vec<u16>,
    pub principal_zero_ops: Vec<u16>,
    pub principal_zero_only_ops: Vec<u16>,
    pub wallet_signer_ops: Vec<u16>,
    pub grantee_key_types: Vec<u8>,
    pub fail_closed: bool,
    pub merge_key_once: bool,
    pub control_rule: bool,
    pub ptdh_classes: bool,
    pub mode2_no_rules: bool,
    pub vote_take_back: bool,
    pub delay_cap: bool,
    pub helpers_never_count: bool,
    pub shared_cancels_wait: bool,
    pub settle_start_bounded: bool,
    pub handle_fixes: bool,
    pub seat_unbind_admission: bool,
    pub heirs: bool,
    pub proposal_actions: bool,
    pub payment_holds: bool,
    pub champions: bool,
    pub wallet_cosign: bool,
    pub champion_keys: bool,
    pub escrow_read_strict: bool,
    pub eth_approvals: bool,
    pub wallet_delegates: bool,
    pub held_money: bool,
    pub identity_extras: bool,
    pub max_validity_ms: u64,
    pub max_tx_work: u64,
    pub max_sponsor_ms: u64,
    pub sponsor_fail_strikes: u8,
    pub max_amount: String,
    /// `approvals::gate_open`: approvalsContract set (rule 19: to the delegate-era address). False in every entry of the shipped schedule.
    pub gate_open: bool,
    pub contract_wallets: bool,
    pub delegates_sign: bool,
    pub wallet_policies: bool,
    pub identity_policies: bool,
    pub private_groups: bool,
    pub network: bool,
    pub wallet_cosign_open: bool,
    pub joint_19: bool,
    pub proposal_actions_eff: bool,
    pub waves: bool,
}

impl RuleDef {
    /// `approvals::contract_wallets`: keyType 3 stands (rule version 18+, listed, gate open).
    pub fn contract_wallets(&self) -> bool {
        self.eth_approvals && self.key_types.contains(&3) && self.gate_open
    }
    /// `wallet_delegates::signs`: keyType 24 stands.
    pub fn delegates_sign(&self) -> bool {
        self.wallet_delegates && self.key_types.contains(&24) && self.gate_open
    }
    /// The same definition with the approvals gate opened (approvalsContract set): what a later schedule entry would give rules 18 and 19.
    pub fn with_gate_open(&self) -> RuleDef {
        let mut d = self.clone();
        d.gate_open = true;
        d.contract_wallets = d.contract_wallets();
        d.delegates_sign = d.delegates_sign();
        d
    }
}

fn table() -> &'static BTreeMap<u32, RuleDef> {
    static T: OnceLock<BTreeMap<u32, RuleDef>> = OnceLock::new();
    T.get_or_init(|| {
        let m: BTreeMap<String, RuleDef> = serde_json::from_str(include_str!("../data/official-rule-defs.json")).expect("data/official-rule-defs.json");
        m.into_iter().map(|(k, v)| (k.parse().expect("rule number"), v)).collect()
    })
}

/// The definition of rule version `rule` (1..=20), or `None`.
pub fn rule_def(rule: u32) -> Option<&'static RuleDef> {
    table().get(&rule)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(r: u32) -> &'static RuleDef {
        rule_def(r).unwrap()
    }

    #[test]
    fn all_20_rules_are_there() {
        assert_eq!(table().keys().copied().collect::<Vec<_>>(), (1..=20).collect::<Vec<_>>());
    }

    #[test]
    fn fee_modes_open_at_rule_11_for_both_kinds_of_signer() {
        for r in 1..=10 {
            assert_eq!((&d(r).fee_modes[..], &d(r).pre_identity_fee_modes[..]), (&[3u8][..], &[3u8][..]), "{r}");
        }
        for r in 11..=19 {
            assert_eq!((&d(r).fee_modes[..], &d(r).pre_identity_fee_modes[..]), (&[1u8, 2, 3][..], &[1u8, 2, 3][..]), "{r}");
        }
    }

    #[test]
    fn key_types_5_and_6_from_rule_9_3_and_4_from_18_and_24_from_19() {
        assert_eq!(d(8).key_types, [1, 2]);
        assert_eq!(d(9).key_types, [1, 2, 5, 6]);
        assert_eq!(d(17).key_types, [1, 2, 5, 6]);
        assert_eq!(d(18).key_types, [1, 2, 5, 6, 3, 4]);
        assert_eq!(d(19).key_types, [1, 2, 5, 6, 3, 4, 24]);
    }

    /// The `max_cosigners` the executor used to model (`if rule >= 6 {0} else {15}`) was wrong from rule 9: the schedule has 15 again (wallet rules).
    #[test]
    fn the_cosigner_limit_is_15_then_0_for_rules_6_to_8_then_15() {
        let v: Vec<usize> = (1..=19).map(|r| d(r).max_cosigners).collect();
        assert_eq!(v, [15, 15, 15, 15, 15, 0, 0, 0, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15]);
    }

    /// The flags read as rule 10's before: each opens at the rule its comment in the official definition names, and stays open.
    #[test]
    fn the_flags_open_at_their_own_rules() {
        let opens = |f: fn(&RuleDef) -> bool| (1..=19).find(|r| f(d(*r))).unwrap();
        assert_eq!(opens(|d| d.fail_closed), 11);
        assert_eq!(opens(|d| d.merge_key_once), 11);
        assert_eq!(opens(|d| d.control_rule), 11);
        assert_eq!(opens(|d| d.ptdh_classes), 12);
        assert_eq!(opens(|d| d.mode2_no_rules), 12);
        assert_eq!(opens(|d| d.vote_take_back), 12);
        assert_eq!(opens(|d| d.delay_cap), 12);
        assert_eq!(opens(|d| d.helpers_never_count), 13);
        assert_eq!(opens(|d| d.shared_cancels_wait), 13);
        assert_eq!(opens(|d| d.settle_start_bounded), 13);
        assert_eq!(opens(|d| d.handle_fixes), 13);
        assert_eq!(opens(|d| d.seat_unbind_admission), 14);
        assert_eq!(opens(|d| d.heirs), 14);
        assert_eq!(opens(|d| d.proposal_actions), 15);
        assert_eq!(opens(|d| d.payment_holds), 17);
        assert_eq!(opens(|d| d.champions), 17);
        assert_eq!(opens(|d| d.wallet_cosign), 17);
        assert_eq!(opens(|d| d.escrow_read_strict), 18);
        assert_eq!(opens(|d| d.eth_approvals), 18);
        assert_eq!(opens(|d| d.champion_keys), 19);
        assert_eq!(opens(|d| d.wallet_delegates), 19);
        for r in 1..=10 {
            let x = d(r);
            assert!(!(x.fail_closed || x.merge_key_once || x.ptdh_classes || x.mode2_no_rules || x.wallet_cosign), "{r}");
        }
        // none closes again
        let fs: [fn(&RuleDef) -> bool; 5] = [|d| d.fail_closed, |d| d.mode2_no_rules, |d| d.ptdh_classes, |d| d.wallet_cosign, |d| d.heirs];
        for f in fs {
            let first = opens(f);
            assert!((first..=19).all(|r| f(d(r))));
        }
    }

    /// The gate (approvalsContract) is zero in every entry of the shipped schedule: keyType 3 and 24 are refused with 0x0204 until a schedule entry sets it.
    #[test]
    fn the_approvals_gate_is_shut_in_every_shipped_entry() {
        for r in 1..=19 {
            assert!(!d(r).gate_open && !d(r).contract_wallets && !d(r).delegates_sign, "{r}");
            assert_eq!((d(r).contract_wallets, d(r).delegates_sign), (d(r).contract_wallets(), d(r).delegates_sign()), "{r}");
        }
        assert!(d(18).with_gate_open().contract_wallets());
        assert!(!d(18).with_gate_open().delegates_sign());
        assert!(d(19).with_gate_open().contract_wallets() && d(19).with_gate_open().delegates_sign());
    }

    #[test]
    fn limits() {
        assert!((1..=17).all(|r| d(r).max_tx_work == 6_000_000));
        assert!(d(18).max_tx_work == 6_150_000 && d(19).max_tx_work == 6_150_000);
        assert!((1..=19).all(|r| d(r).max_validity_ms == 86_400_000 && d(r).sponsor_fail_strikes == 3 && d(r).max_sponsor_ms == 31_536_000_000));
    }
}
