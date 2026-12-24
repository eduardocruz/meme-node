# Transaction envelope: keys, sponsors, co-signers, failure leaves (0.3.40 work)

Re-expressed from the public validator 0.31.18 (Apache-2.0; `chain-tx` `envelope.rs`, `sig.rs`, `ids.rs`, `rules.rs`, `work/`, `chain-exec` `fees/sponsor.rs`, `tx.rs`). Official files are cited in each module's header. Nothing here is copied.

## What is compared with the official code (green)

`tests/official_envelope.rs` links the official crates through `tools/official-harness` (`defdump`, `envdump`; data in `data/official-rule-defs.json` and `data/official-envelope-cases.json.gz`) and compares:

- `envelope::check_header` and `check_signature_list` against the official `check_header` / `check_signature_list` over a grid of headers, ops, versions and signature lists, for rules 1..19 and the two gate-open variants "18o" / "19o": 488,752 answers, no difference, no gap.
- `signatures_work` (key type 1 = 90,000, 2 and 4 = 20,000, 5 and 6 = 135,000, 3 = 10,700, 24 = 97,400 RU).
- The EIP-712 `SponsorApproval(bytes32 txId,uint128 maxFee)` digest and domain separator, and `key_address` (hashed twice, because the official `hash_with_bytes` already returns a hash).

## What is verified on a real block

- Block 54,114 (POLICY_SET v2) carries a REAL keyType-5 role-6 NEW_SIGNER entry. `esig::verify_p256_tx` accepts it over the txId and names exactly the member the policy lists (`239ff0b5...`). That is the only real-block evidence for P-256.
- RU of 54,114 is unchanged at 294,100: the role-6 entry is now charged as sigWork (135,000) and the fitted handler part dropped from 154,300 to 19,300 (an [INF] re-decomposition, same total).
- The two verified failure leaves (0x2120 at 49,286; the stale rating 0x1001 at 50,692 / 50,696 / 50,700).

Everything else below is MODELLED, not verified: every real transaction on the chain the Mac saw has fee mode 3 and key type 1.

## Modelled

| piece | where | note |
|---|---|---|
| header and list admission, rules 1..19 | `src/envelope.rs`, run by `tx_exec::envelope_precheck` | a refusal is an invalid tx, an official path not modelled is a named `unsupported` |
| rule definitions (key types, fee modes, flags, `max_tx_work`, `sponsor_fail_strikes`, ...) | `src/rule_defs.rs`, `exec::Rules::def()` | read from the shipped schedule, not rule 10's; `Rules::chain` `max_cosigners` fixed (0 for rules 6..8, 15 otherwise) |
| keyType 5 as entry 0 | `src/esig.rs`, `tx_exec::bound_tx` | 64-byte signature, 33-byte compressed key as proof, `s` above n/2 gives 0x0202; signer is the key address |
| keyType 3 and 24 | `envelope` | refused 0x0204: `approvals_contract` is zero in all 19 schedule entries, so the gate is shut. They open only when a schedule entry sets it (tests use `with_gate_open`) |
| fee mode 2 | `src/sponsor_fee.rs`, `tx_exec` | sponsor entry (role 1, keyType 1) verified over the EIP-712 digest; the sponsor's `Balance[ADDRESS]` pays (reserve must be held, else 0x0305 field 12); sponsor's 0904 marker written when absent; sponsorWork 7,400, plus 2,400 from rule 12 (9,800); from rule 12 a sponsor with a 0109 AccountPolicy gives 0x0306 |
| fee mode 1 | same | allowance `0A01`, use record `0A02`, balance in holder kind 5 at the allowance id; 0x0306 / 0x0308 / 0x0307 / tip 0x0213; sponsorWork 11,100; SponsorUse written by the envelope and settled after the handler (spent, day counts, failure strike). An allowance that does not cover failures (second payer = the account) is a named stop |
| co-signing (rule 17) | `envelope::check_signature_list` | role 2 / 8 entries, `walletCosignFromRuleVersion`; admission only |
| MIXED_REQUEST header (rule 18+) | `envelope::mixed_request_header` | keyType 1, no authRef, a principal, one signature, fee mode 3 (0x0309 field 11), no sponsor |
| failure leaf for any failing handler | `tx_exec::bound_tx` | `ru = sigWork + sponsorWork + opWork so far + 50 x envelope bytes`; the handler's writes and growth are dropped; verified only for the two leaves above |

## Not modelled (remaining)

- The per-op "feeMode must be 3 / no sponsor" rules of rule 18 (`binding_release`, `market_orders`, `market_ext`, the `champion_*` modules, `devnet`, `nft_rights`, `r19_assets`, `r19_bridge`, `private_groups`): only MIXED_REQUEST is. This is per-op, not a header-definition rule.
- keyType 6 (WebAuthn) verification, the keyType 4 epoch envelope, member-approval groups (PROPOSAL_APPROVE v3 at principal zero, rule 17+), the rule-19 network forms of PROPOSAL_CREATE v2.
- Ethereum references (`ethRef`).
- Fee mode 1 second payer (the account pays a failure the allowance does not cover).
- Any real-block check of fee modes 1 / 2, key types 3 / 24, co-signed lists, and failure leaves other than the two verified.
