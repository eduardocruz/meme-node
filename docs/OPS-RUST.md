# OPS-RUST: the 25 executable op handlers

Code: `src/exec/` (`ids` hash preimages of OPS-HANDLERS-DERIVED, `rec` record codec, `rules`, `check` = `Op::check`, `member` = bindings/numbers/queue, `h1xx`, `policy`, `proposal`, `grant`, `money`, `run` = dispatch).
Spec: `OPS-TABLE.md`, `OPS-WIRE.md` section 5, `OPS-HANDLERS-1xx/2xx-3xx/4xx-9xx.md`. Tests: `tests/ops_exec.rs` against `testdata/op-exec-vectors.json`
(a copy of spec `conformance/vectors/ops.json`, 48 `model` vectors).

Static analysis only: no validator binary was run. No non-transfer op exists on the archived chain, so **no handler except 0x901 has data evidence** (the derived-id vectors are `model` evidence except `asset_fake6529`, which equals the archived transfers' assetId); the
vectors are spec-derived text. `apply(store, ctx, hdr, op, body)` runs `Op::check`, then the handler on a copy of the store and commits only on `Ok`.
`Outcome` carries status, ordered writes, work (base opWork + 12 x len(0109) + `Meter::add`), state growth and `notes` (model-only simplifications taken on that path).
A step the spec does not decode ends in `Status::Gap(..)` instead of a guess.

## Status table

Legend. **tested-on-vectors**: `Op::check` result and base work equal the spec vector for every vector of that op, and the vector's handler scenario (preconditions built by hand,
result, set of written families, work) passes. **implemented**: handler follows the spec text in order, with Rust unit tests of my own but no spec vector for the handler path.
**model-only**: contains MODEL stand-ins or stops with Gap on common paths (see docs/OPS-GAPS.md).

| op | handler | check | handler | notes |
|---|---|---|---|---|
| 0x101 IDENTITY_CREATE | `h1xx::identity_create` | tested-on-vectors | tested-on-vectors (native path, rule 6); legacy path without legacyId implemented, with legacyId Gap | `ObjectId.v1` id and the membership-log head chain are implemented (OPS-HANDLERS-DERIVED) |
| 0x102 PROFILE_REPLACE | `h1xx::profile_replace` | tested-on-vectors | tested-on-vectors | |
| 0x103 HANDLE_CLAIM | `h1xx::handle_claim` | tested-on-vectors | tested-on-vectors, old-handle parking implemented | queue head rule INF |
| 0x105 POLICY_SET | `policy::policy_set` | tested-on-vectors (shape) | implemented | no 0109 record = Gap; `strengthening` direction INF; lazy activation not applied |
| 0x106 RECOVERY_START | `policy::recovery_start` | tested-on-vectors | implemented | |
| 0x10a SHARED_CREATE | `policy::shared_create` | tested-on-vectors (shape) | model-only | numbers scope word and `binding_moved` hook |
| 0x10b POLICY_CANCEL | `policy::policy_cancel` | tested-on-vectors | tested-on-vectors (kind 1), implemented (kind 2, 3 = `proposal_cancel`) | |
| 0x108 PROPOSAL_CREATE | `proposal::create` | tested-on-vectors | tested-on-vectors (Ok path) | non-member creator = Gap; `is_proposal_only` INF; `PolicyHash.v1` and `ObjectId.v1` implemented |
| 0x109 PROPOSAL_APPROVE | `proposal::approve` | tested-on-vectors | implemented (digest, ecrecover and the two `010c` ids per OPS-HANDLERS-DERIVED 4; the digest and ids are vector-tested in `derived.json`) | no TDH weight sums; unbound signer / multi-wallet ids INF |
| 0x10c PROPOSAL_EXECUTE | `proposal::execute` | tested-on-vectors | model-only | repReads, hold nodes, rating-scan approver walk = Gap/not modelled; transfer part implemented |
| 0x10d IDENTITY_KEEP | `h1xx::keep` (+ gate) | tested-on-vectors | tested-on-vectors | `keep_due` consumer is not an op |
| 0x10e IDENTITY_LEAVE | `h1xx::leave` | tested-on-vectors | tested-on-vectors for a plain wallet | policy-member / incident / validator account = Gap (`member::unbind`) |
| 0x10f IDENTITY_JOIN | `h1xx::join` | tested-on-vectors | tested-on-vectors | rule 6 |
| 0x110 IDENTITY_REMOVE | `h1xx::remove` | tested-on-vectors | tested-on-vectors | rule 6 |
| 0x120 DELEGATION_SET | `h1xx::delegation_set` | tested-on-vectors | tested-on-vectors | rule 6 |
| 0x121 DELEGATION_REVOKE | `h1xx::delegation_revoke` | tested-on-vectors | tested-on-vectors | rule 6 |
| 0x201 NONCE_SKIP | `grant::nonce_skip` | tested-on-vectors | tested-on-vectors | envelope nonce + 1 interplay is a spec gap |
| 0x301 CAPABILITY_GRANT | `grant::grant` | tested-on-vectors (6 vectors) | tested-on-vectors (key grant), account grant = status 0xb as the spec says | 0x0f31 queue payload gap; the Rules lists are real (`rules::grant_lists`), Ed25519 keys are checked (`ed25519_check`) |
| 0x303 CAPABILITY_REVOKE | `grant::revoke` | tested-on-vectors | implemented | |
| 0x701 RATING_SET | `money::rating_set` | tested-on-vectors | model-only | needs `Hooks::rating_cap` (`cap::cap` inputs are TDH data), else Gap; stale field INF |
| 0x901 BALANCE_TRANSFER | `money::transfer` / `move_funds_from` | tested-on-vectors | tested-on-vectors; sizes reproduce the 453-byte new-recipient census | fee debit and nonce/proof marker belong to the envelope (not here) |
| 0x902 PAYOUT_SET | `money::payout_set` | tested-on-vectors | tested-on-vectors (100%) | cycle walk depth 2, ownership via 0c13 INF |
| 0x903 PENDING_CLAIM | `money::pending_claim` | tested-on-vectors | implemented | destination and 0906 sides MODEL |
| 0x904 AWARD_DELIVERY_SET | `money::award_delivery_set` | tested-on-vectors | tested-on-vectors (mode 2) | `awards::list_account` not modelled |
| 0x905 AWARD_CLAIM | `money::award_claim` | tested-on-vectors | model-only | only the no-route case; claimable = balance kind 27 MODEL |

Result codes follow `RESULT-CODES.md` numbering as used in the spec text (e.g. 0x2101 ADDRESS_BOUND). Details are `(field << 16) | item`.
