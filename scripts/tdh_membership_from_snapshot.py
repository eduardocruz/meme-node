#!/usr/bin/env python3
"""Wallet groups of the 6529 chain's identities, from a 6529STATE1 snapshot of our own executor state (docs/CLOUD-REPLAY.md, "TDH days after the identity switch").

usage: python3 -I scripts/tdh_membership_from_snapshot.py SNAPSHOT.snap.gz OUT.json

Reads every `0102 AddressBinding[wallet]` row (key = 0x0102 | wallet[20]; the value's first 32 bytes are the principal id) and writes
`[[wallet_hex, ...], ...]`, each group sorted, the list sorted: the `Source::Membership` of the official TDH (tdh-core `consolidation::Source`, P26 6.6;
chain-node `membership.rs` `identities()`, which reads the same rows from the state a day's first block runs on, i.e. the snapshot taken at the last block of the day before).
Writes counts only to stderr. The output holds wallets (public chain data) but is a function of the identity state: keep it out of repositories.
"""
import gzip, json, struct, sys

f = gzip.open(sys.argv[1], "rb")
assert f.read(10) == b"6529STATE1", "not a 6529STATE1 snapshot"
height, n = struct.unpack(">QQ", f.read(16))
by = {}
for _ in range(n):
    (kl,) = struct.unpack(">I", f.read(4)); k = f.read(kl)
    (vl,) = struct.unpack(">I", f.read(4)); v = f.read(vl)
    if kl == 22 and k[:2] == b"\x01\x02":
        by.setdefault(v[:32], []).append(k[2:].hex())
groups = sorted(sorted(ws) for ws in by.values())
json.dump(groups, open(sys.argv[2], "w"), separators=(",", ":"))
print("snapshot height", height, "bound wallets", sum(map(len, groups)), "identities", len(groups), "largest", max(map(len, groups)), file=sys.stderr)
