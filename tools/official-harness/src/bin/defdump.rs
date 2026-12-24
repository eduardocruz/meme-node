// SPDX-License-Identifier: Apache-2.0
//! Dumps the official rule definitions the envelope reads: for every schedule entry (rule version) the `Definition` fields that admission and
//! fee handling use (key types, fee modes, co-signer limit, wallet-only and principal-zero op lists, every boolean flag such as `fail_closed`,
//! `merge_key_once`, `mode2_no_rules`, `ptdh_classes`, `wallet_cosign`, `eth_approvals`, `wallet_delegates`) and a few pub `Rules` limits.
//! One JSON object per line on stdout, no keys, no state. Used for `data/official-rule-defs.json` (docs/TX-ENVELOPE.md).
//! Links the official `chain-tx` crate (Apache-2.0, https://github.com/6529-Collections/6529-validator, v0.31.18, commit bd0c606) as a path dependency.
use chain_tx::schedule::{decode_schedule_file, Schedule};
use chain_tx::versions::Definition;

fn list<T: std::fmt::Display>(v: &[T]) -> String {
    format!("[{}]", v.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(","))
}

fn main() {
    let p = std::env::args().nth(1).expect("usage: defdump <schedule-v1-v19.bin>");
    let net = hex::decode("f2da16732d8b1807cf341522824d9942be9c3d21def66ac1ee79610191c7dedf").unwrap();
    let net: [u8; 32] = net.try_into().unwrap();
    let entries = decode_schedule_file(&std::fs::read(p).unwrap()).expect("schedule file");
    let s = Schedule::new(entries, net);
    for i in 0..s.entries().len() {
        let rules = s.rules(i).expect("rules");
        let rv = s.entries()[i].rule_version;
        let d = Definition::of(rules);
        let b = |x: bool| if x { "true" } else { "false" };
        let ops: Vec<String> = d.ops.iter().map(|(c, v)| format!("\"{c}:{v}\"")).collect();
        println!(
            "{{\"rule\":{rv},\"key_types\":{},\"fee_modes\":{},\"pre_identity_fee_modes\":{},\"max_cosigners\":{},\"wallet_only_ops\":{},\"principal_zero_ops\":{},\"principal_zero_only_ops\":{},\"wallet_signer_ops\":{},\"grantee_key_types\":{},\
\"fail_closed\":{},\"merge_key_once\":{},\"control_rule\":{},\"ptdh_classes\":{},\"mode2_no_rules\":{},\"vote_take_back\":{},\"delay_cap\":{},\"helpers_never_count\":{},\"shared_cancels_wait\":{},\"settle_start_bounded\":{},\"handle_fixes\":{},\"seat_unbind_admission\":{},\"heirs\":{},\"proposal_actions\":{},\"payment_holds\":{},\"champions\":{},\"wallet_cosign\":{},\"champion_keys\":{},\"escrow_read_strict\":{},\"eth_approvals\":{},\"wallet_delegates\":{},\
\"held_money\":{},\"identity_extras\":{},\"max_validity_ms\":{},\"max_tx_work\":{},\"max_sponsor_ms\":{},\"sponsor_fail_strikes\":{},\"max_amount\":\"{}\",\"gate_open\":{},\"contract_wallets\":{},\"delegates_sign\":{},\"wallet_policies\":{},\"identity_policies\":{},\"private_groups\":{},\"network\":{},\"wallet_cosign_open\":{},\"joint_19\":{},\"proposal_actions_eff\":{},\"waves\":{},\"ops\":[{}]}}",
            list(&d.key_types), list(&d.fee_modes), list(&d.pre_identity_fee_modes), d.max_cosigners, list(&d.wallet_only_ops), list(&d.principal_zero_ops), list(&d.principal_zero_only_ops), list(&d.wallet_signer_ops), list(&d.grantee_key_types),
            b(d.fail_closed), b(d.merge_key_once), b(d.control_rule), b(d.ptdh_classes), b(d.mode2_no_rules), b(d.vote_take_back), b(d.delay_cap), b(d.helpers_never_count), b(d.shared_cancels_wait), b(d.settle_start_bounded), b(d.handle_fixes), b(d.seat_unbind_admission), b(d.heirs), b(d.proposal_actions), b(d.payment_holds), b(d.champions), b(d.wallet_cosign), b(d.champion_keys), b(d.escrow_read_strict), b(d.eth_approvals), b(d.wallet_delegates),
            b(d.held_money), b(d.identity_extras), rules.max_validity_ms, rules.max_tx_work, rules.max_sponsor_ms, rules.sponsor_fail_strikes, d.max_amount, b(chain_tx::approvals::gate_open(rules)), b(chain_tx::approvals::contract_wallets(rules)), b(chain_tx::wallet_delegates::signs(rules)), b(rules.wallet_policies()), b(rules.identity_policies()), b(rules.private_groups()), b(rules.network()), b(rules.wallet_cosign_open()), b(rules.joint_19()), b(rules.proposal_actions()), b(rules.waves()), ops.join(","),
        );
    }
}
