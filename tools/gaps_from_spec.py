#!/usr/bin/env python3
"""Build testdata/gaps.json: exactly what the read-only verifier headline is missing, generated from the spec checklist.
Usage: python3 -I tools/gaps_from_spec.py /path/to/spec/tools/verifier_pct.py testdata/gaps.json
Each open item contributes weight x (1 - r) points of the total weight. Nothing is hard-coded except DATA_BOUND, the ids whose
missing part cannot be closed from the archive or the binary (spec MISSING.md list A: non-transfer ops, fault items, pre-37415 state,
genesis, Ethereum logs, congested fee period, fork-choice cases that never occur). Everything else is closable now."""
import importlib.util, json, sys
spec = importlib.util.spec_from_file_location('vp', sys.argv[1]); vp = importlib.util.module_from_spec(spec); spec.loader.exec_module(vp)
DATA_BOUND = {
    'B9': 'No non-transfer op exists in the archived chain; needs a live capture or later blocks.',
    'B10': 'No section 5 fault item in the archive.',
    'R6': 'No state before commit 37414 exists anywhere we can read; only the signed header chain authenticates it.',
    'R7': 'Genesis state needs older data; the genesis root is not reproduced.',
    'T4': 'Needs raw Ethereum logs, floors and the bundle, which the archive does not hold.',
    'T5': 'The fee increase path needs a congested period on chain.',
    'C9': 'Boost and tie-break cases never occur in the archived forks.',
    'C10': 'Rejections themselves never occur on chain.',
}
items = vp.ITEMS
W = sum(i[4] for i in items)
open_items = []
for i in items:
    iid, group, check, tool, w, status, r, d, basis, ev = i
    gap = w * (1 - r)
    if gap <= 1e-9:
        continue
    bound = iid in DATA_BOUND
    open_items.append(dict(id=iid, group=group, check=check, weight=w, reproduced=round(r, 4), decoded=round(max(r, d), 4),
        gap_points=round(gap, 3), gap_pct=round(100 * gap / W, 2), kind='data-bound' if bound else 'closable',
        why=DATA_BOUND.get(iid, 'Closable now: ' + ev[:220]), evidence=ev[:300]))
open_items.sort(key=lambda x: -x['gap_points'])
missing = sum(x['gap_points'] for x in open_items)
bound = sum(x['gap_points'] for x in open_items if x['kind'] == 'data-bound')
out = dict(total_weight=W, items=len(items), reproduced_pct=round(100 * (W - missing) / W, 1), missing_pct=round(100 * missing / W, 1),
    data_bound_pct=round(100 * bound / W, 1), closable_pct=round(100 * (missing - bound) / W, 1),
    ceiling_pct=round(100 * (W - bound) / W, 1), open=open_items,
    note='Generated from spec/tools/verifier_pct.py ITEMS: gap = weight x (1 - reproduced). Ceiling = 100 minus the data-bound gap.')
json.dump(out, open(sys.argv[2], 'w'), indent=1)
print('reproduced', out['reproduced_pct'], 'missing', out['missing_pct'], 'data-bound', out['data_bound_pct'], 'closable', out['closable_pct'], 'ceiling', out['ceiling_pct'])
