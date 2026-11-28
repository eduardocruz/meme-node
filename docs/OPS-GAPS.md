# OPS-GAPS: what the op handlers could not take from the spec

Each item is either a `Status::Gap` stop, a MODEL stand-in (recorded as a `note` in the `Outcome`), or an [INF] choice. Nothing was guessed silently.

## Missing preimages and formulas (MODEL stand-ins)
- `ids::object_id` (`DerivedId.v1`) and `policy::hash` (`PolicyHash.v1`) preimages are undefined (spec AUDIT.md). `member::object_id` and `policy::policy_hash` use keccak(tag || fields). Tests derive ids with the same function, so they do not test the formula.
- `MembershipLog` head hash chain (0117): not decoded; the head is kept, changes and wallets are updated.
- Approval digest and approval-id preimage of 0x109 (`approve_digest`, `hash::tag` + words): not defined. The model takes signer addresses from `Hooks::approval_signers` and writes address words as ids.
- `queue::add` head/pending update of 1101 is inferred; queue payload layouts of 0x0f31, 0x0f33, 0x0f3d and the pending-expiry kind of 0x901 parking are not decoded.
- `category_id` tag ([INF] from op_wire.py) for 0x701 `Op::check`.

## Stops (`Status::Gap`)
- 0x101 legacy path with a `legacyId` (`0108` reservation checks, `tdh::cluster_of`); legacy `Meter::add(bind work)` amounts.
- 0x105 on a principal without a 0109 record; lazy activation before `policy_set` is not stated.
- 0x10a when the new id has zero top bytes (`binding_moved`).
- `member::unbind` (0x10e leave): `awards::move_incident` with an existing 0918 row, `Policy::reduced` when a policy member leaves, `reweigh` / `binding_moved` for validator accounts.
- 0x108 non-member creator (`proposal::eligible`); `node::is_proposal_only` is [INF] (a rule with a time or holds node).
- 0x109: no digest oracle, no TDH weight (`tdh_add`) sums.
- 0x10c: `check_reads` (repReads), hold nodes (`tdh_holds`, `rep_holds`), the rating-scan approver walk (3000 x aliases).
- 0x701: `cap::cap` needs the TDH day wallet leaves (`Hooks::rating_cap`); `check_scope` for grant actors; `spend_grant`; limits 0x2704; the stale-version field is [INF] (the row's updatedHeight, `priorVersion`).
- 0x905: any stored 0907 route (`claim_credits`, `payout_by_route`); `fees::pool_add`; the claimable balance location (kind 27) is MODEL.
- 0x904: `awards::list_account` refresh (0910/0914/0915/091b) and the delivery meter charge.

## Spec gaps carried over
- Rules lists for 0x301 (`+0x2a8 +0x2c0 +0x2f0 +0x308 +0x2d8 +0x230`) are not extracted; `Rules::chain` uses permissive values, `Rules::op_vector_model` the python model's.
- `is_enrollable_ed25519_key` and `ids::key_id(2, pk)` (0x301 key type 2) are not checked.
- Detail item index of 0x902 count/sum failures is not decoded (item 1 used).
- 0x902 route meter charge, ownership of the validator key (0c13 account == principal is [INF]), `nextFromDay = day + 1` semantics.
- 0x903: `claim_reserving` path flag (`Rules+0xa2`), 0906 side values, `money::close` currency switch branch.
- `strengthening` direction ("new accepting masks subset of old") is [INF].
- Envelope-level effects (fee debit, nonce + 1, `tx::prove` 0904 marker, signature work, `check_signers`, `check_session_key`, header checks) are outside the handlers and not part of `src/exec`.
- Rule-6 (not scheduled on the archived chain) behaviours (0x10f, 0x110, 0x120, 0x121, native 0x101) are [BIN] only.

## Notes carried from the spec for later duty and fork-choice code (2026-11-28)
- Fork choice event 6 weight map: weights are `roster_of(day_of(epoch_start(checkpoint.epoch)))` (FINALITY 14.7), not the roster of the vote's slot day. The FFG tally in `consensus/ffg.rs` already does this; a future fork-choice store must too.
- Duty timing (spec PR 65): pre-step the state 2000 ms before its slot; start the block build at the first duty pass in [t0, t0+500] and skip it if later; backups have no stagger and all share the [15000, 17000) ms window; a build makes at most 5 attempts and the last starts from empty contents.
- Fork-choice events 3 and 5 are never constructed, so there are no tag-2 marks and no purge; store tag 0 means no weight map is installed.
