# OPS-GAPS: what the op handlers could not take from the spec

Each item is either a `Status::Gap` stop, a MODEL stand-in (recorded as a `note` in the `Outcome`), or an [INF] choice. Nothing was guessed silently.

## Closed by spec PR 66-69 (OPS-HANDLERS-DERIVED.md, `src/exec/ids.rs`; 71 `derived.json` vectors pass natively)
- `ids::object_id` is `ObjectId.v1` (not DerivedId.v1); `derived_id`, `asset_*`, `pending_id`, `holder_id`, `key_id`, `category_id` (A-Z bytes only, tag `RepCategory.v1`) are implemented. `member::object_id` re-exports `ids::object_id`.
- `PolicyHash.v1` = K(T(tag) || U(seq) || K(Policy::encode)); `seq` is the in-force view's seq (the 0109 seq, +1 when the pending policy is settled, as `lazy` does). A policy whose sets are not strictly ascending is an error exit (`Res::Internal`), as in the binary.
- `MembershipLog::append` head chain is computed; the genesis record is the all-zero record (`records::zero_value`, [BIN]); overflow or an unknown kind is an error.
- 0x109 computes `approve_digest` (EIP-712 `ApproveProposal` through `opschema::hash_struct`), recovers each 65-byte item, and writes the `010c` ids (kind 1 = the signer's 0102 principal, kind 2 = TDH cid) and `010e` (principal, cluster). `Hooks::approval_signers` is removed.
- Rules lists of 0x301 (`rules::grant_lists`, rules 1-7): `Rules::chain` carries them; `Rules::op_vector_model` keeps the python model's permissive lists because the 48 `model` op vectors were written against them.
- `is_enrollable_ed25519_key` (`src/ed25519_check.rs`: decompress, re-compress compare, small-order rejection) and the canonical-s test are implemented; 0x902 count / sum failures are list-level (detail 0x20000).

## Still MODEL / inferred after PR 66-69
- `queue::add` head/pending update of 1101 in `member::queue_add` is inferred (the standalone `workqueue::Queue` model of spec `workqueue.py` follows the binary and passes its vectors, but the handlers do not use it yet); queue payload layouts of 0x0f31, 0x0f33, 0x0f3d and the pending-expiry kind of 0x901 parking are not decoded.
- An unbound approver's kind 1 approval id is its address word [INF]; the kind 2 id of a multi-wallet identity is the binding's `cid` when present, else the lone-wallet cid [INF]; no `tdh::as_read` weight (`tdh_add`) sums.
- `ids::key_id(2, pk) == grantee` for 0x301 key type 2 is not checked (the spec's own model does not either).

## Stops (`Status::Gap`)
- 0x101 legacy path with a `legacyId` (`0108` reservation checks, `tdh::cluster_of`); legacy `Meter::add(bind work)` amounts.
- 0x105 on a principal without a 0109 record; lazy activation before `policy_set` is not stated.
- 0x10a when the new id has zero top bytes (`binding_moved`).
- `member::unbind` (0x10e leave): `awards::move_incident` with an existing 0918 row, `Policy::reduced` when a policy member leaves, `reweigh` / `binding_moved` for validator accounts.
- 0x108 non-member creator (`proposal::eligible`); `node::is_proposal_only` is [INF] (a rule with a time or holds node).
- 0x109: no TDH weight (`tdh_add`) sums.
- 0x10c: `check_reads` (repReads), hold nodes (`tdh_holds`, `rep_holds`), the rating-scan approver walk (3000 x aliases).
- 0x701: `cap::cap` needs the TDH day wallet leaves (`Hooks::rating_cap`); `check_scope` for grant actors; `spend_grant`; limits 0x2704; the stale-version field is [INF] (the row's updatedHeight, `priorVersion`).
- 0x905: any stored 0907 route (`claim_credits`, `payout_by_route`); `fees::pool_add`; the claimable balance location (kind 27) is MODEL.
- 0x904: `awards::list_account` refresh (0910/0914/0915/091b) and the delivery meter charge.

## Spec gaps carried over
- 0x902 route meter charge, ownership of the validator key (0c13 account == principal is [INF]), `nextFromDay = day + 1` semantics.
- 0x903: `claim_reserving` path flag (`Rules+0xa2`), 0906 side values, `money::close` currency switch branch.
- `strengthening` direction ("new accepting masks subset of old") is [INF].
- Envelope-level effects (fee debit, nonce + 1, `tx::prove` 0904 marker, signature work, `check_signers`, `check_session_key`, header checks) are outside the handlers and not part of `src/exec`.
- Rule-6 (not scheduled on the archived chain) behaviours (0x10f, 0x110, 0x120, 0x121, native 0x101) are [BIN] only.

## Notes carried from the spec for later duty and fork-choice code (updated 2026-11-29, spec PR 80)
- Done in `src/consensus/fc_store.rs`, `fc_replay.rs`, `duty_timing.rs` (details and the remaining [INF] pins in `docs/FORKCHOICE-RUST.md`): event-6 weight map on the checkpoint's day (FINALITY 14.7); no events 3 and 5, store tag 0 = no weight map; duty timing (pre-step 2000 ms, primary build in [t0, t0+500], backups share [15000, 17000) ms, at most 5 build attempts); start-record gate, block-gate refusal codes 1 to 5, vote result codes and parking (cap 1,024, re-offered on a slot change), `prune_with` marks as tag 1, `Core::steps` call order, arrival time and backup flag as block-event inputs (FINALITY 15.10).
- Spec PR 80 (FINALITY 15.10.8) closed the seven pins of meme-node #54 in the same files: target-epoch vote replace, held-vote re-offer without a predicate, `prune_with` keep predicate and untouched weight map, 9-word start record (`word4`, `checkpoint_at` on an empty tree), walk-past-root as an explicit invariant (`Reject::WalkPastRoot`), `Core::follow` as the only event-6 producer. Archived replay unchanged (54/54, A/B 53/53, 380/380, 0 refusals, ignored votes 41); parked votes now expire (held at end 43 to 0).
- Still open for fork choice: the value side and remap of `Release::checkpoint_at` for a non-empty tree, which `Store::update` calls when a start record is installed; which block is "the root" in the prune predicate and what `ancestors_at` is called on (read as the tree root and the finalized path); the arrival stamp and backup flag stay caller inputs (the binary takes both from the caller, so the 500 / 15,000 / 16,000 ms constants are model inputs, and the stamp of synced blocks and own proposals is unresolved, 15.10.7); the deferred block queue partition (`Core+0xf60`) is not modelled; who calls the engine's `Core::steps` and how often (the replay makes one call per slot) and the Finalization results that feed `Core::follow`; per-day weights for days other than 20784; the meaning of the tag-3 payload `x`.
