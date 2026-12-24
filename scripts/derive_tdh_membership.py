#!/usr/bin/env python3
"""The TDH of a cycle day under the identity switch (tdh-v1.5, `Source::Membership`), derived from public Ethereum data and the chain's own wallet groups.

usage: python3 -I scripts/derive_tdh_membership.py SPEC_DIR MEMBERS.json -- OUT_DIR --days D D --write-data

SPEC_DIR is a copy of the private spec repo's `spec/` folder whose `data/` holds the committed Ethereum files plus the day's (`tools/eth_days_fetch.py fetch D D` writes them);
MEMBERS.json comes from `scripts/tdh_membership_from_snapshot.py` (snapshot at the last block of day D-1). Everything after `--` goes to the spec's `tools/tdh_derive_days.py`
unchanged, with one difference: `tdh_v1.clusters` returns the chain's wallet groups (burn addresses removed, groups of one wallet are singletons) instead of the clusters of the Ethereum
delegation events. Official source: tdh-core `consolidation.rs` (`Source::Membership`, 6.6: no four-wallet limit), chain-node `membership.rs` (`Days::source_of`: day N after day C uses the
membership kept at N's first block). Checked: day 20792 reproduces the on-chain TdhDailyApply item (wallet_root, token_root, counts, total) exactly (status PASS (ITEM)).
"""
import json, runpy, sys, os
spec, members = os.path.abspath(sys.argv[1]), sys.argv[2]
assert sys.argv[3] == "--"
sys.path.insert(0, spec); sys.path.insert(0, os.path.join(spec, "tools"))
import tdh_v1 as V
groups = [["0x" + w for w in g] for g in json.load(open(members))]
SINKS = set(V.registry({})["sinks"])
def clusters(rows, reg, all_wallets=()):
    out = []
    for g in groups:
        g = [w for w in g if w not in SINKS]
        if len(g) > 1:
            out.append(sorted(g))
    return out, [], []
V.clusters = clusters
sys.argv = ["tdh_derive_days.py"] + sys.argv[4:]
runpy.run_path(os.path.join(spec, "tools", "tdh_derive_days.py"), run_name="__main__")
