# state-full export notes (2026-11-28 ~00:30Z, Mac, read-only copy of state/ deleted afterwards)

Consistency: before and after the copy (00:30:33Z both) the chain head scan was unchanged and state-0000000000000031.log was unchanged (mtime 21:12 local, 4,883,377 bytes). The last commit's leading u64 = **37846** = the node's `finalized` height at that time (API /chain: finalized height 37846, root 0x15c4baac…449f, epoch 5221, tdh_day 20784). The copy therefore is the state after the finalized block 37846 (slot 41768, day 20785), whose header f8 state_root = 0x3240ad4a6811c09fd67141546d3af7ec1d82c797a8758546bf1e6dfb36dceee8 (header-37846.hex). Block root recomputed from the .seg header = API root. (The head was 37866 then; the store only commits finalized blocks. The live API reports state_records 9222 for the head, the store has 9080 at 37846.)

Exact framing (decoded, whole files consumed, no leftover bytes):
- snap: `"6529STATE1"`(10) ‖ u64 commit (=37414) ‖ u64 live-record count (=9281, matches parsed) ‖ 9281 × (u32 klen ‖ key ‖ u32 vlen ‖ value) ‖ 32-byte trailer (9add905c…dae5).
- log: `"6529LOG1"`(8) ‖ 32-byte id ‖ 32-byte check (header 0x48 bytes), then commits: tag8 ‖ u32 len ‖ body ‖ keccak32; body = u64 seq ‖ u32 n ‖ n × (u32 klen ‖ key ‖ u8 flag ‖ [u32 vlen ‖ value if flag=1]), flag 0 = delete. Commits 37415..37846 consecutive (432 commits), first = snap commit + 1. Tag/keccak checks not recomputed.
- live after replay: 9,080 records (4,431 under 0c, 3,963 under 09, 593 under 00, 66 under 02, 14 under 0d, 12 under 0a, 1 under 01). Snapshot live count 9,281; last commit u64 37846.

Files: state-live.txt (every live record, key value hex, incl. 0c19/0c1a/0c1b…), commits-since-snapshot.txt.gz (every commit: `C seq tag nops cksum` then ops, DEL for deletes), beside-37846.txt, header-37846.hex, api-chain-after.json, api-block-37846.json.

Beside (from 20785.seg): the 639 bytes after block 37846's body, before the next 4103 0001 marker. Inside, at offset 127: u32 332 ‖ ListAcc(count 37847, n 10) ‖ u32 140 ‖ ListAcc(count 15, n 4) ‖ bytes32. Lengths match the declared u32s. Which ListAcc is TxHistory and which TdhCycleAcc follows the spec order [INF]. Bytes 0..126 are an index-like preface (roots of 37846/37847, slot, height, day), not interpreted.

Rule schedule: not exposed by the local API. /chain shows rule_version 5, registry_domain 0xa4d41ae1…2bf0, rules {vest_divisor 90, vest_dust 1e18, vest_rule 2}, fees, start_day 20770 (api-chain-after.json). Schedule entries must come from the binary/genesis release-schedule.
