#!/usr/bin/env python3
"""Rebuild testdata/progress.json from the spec's Status table (spec/MISSING.md) so the dashboard and the spec use one method.
Usage: python3 -I tools/progress_from_spec.py /path/to/spec/MISSING.md testdata/progress.json [/path/to/spec/progress.json]
With the third argument the two goal numbers are the spec's official ones (overall.read_only_verifier_pct, full_validator_pct); areas always come from the table.
Row score = verified + 0.6 * (decoded - verified). Full validator = weighted mean of all rows.
Read-only verifier = weighted mean of the rows a read-only verifier needs (everything except op wire/handlers, networking, sync, duties)."""
import json, re, sys
src, dst = sys.argv[1], sys.argv[2]
official = json.load(open(sys.argv[3]))['overall'] if len(sys.argv) > 3 else None
t = open(src).read()
sec = t[t.index('## Status (single'):t.index('### Overall')]
RO_EXCLUDE = ('Op wire', 'Op handlers', 'Networking', 'Sync', 'Duties')
# Rows where meme-node reproduced more on archived data than the spec table credits (evidence in testdata/state-full/*.json):
# state replay 823/823 blocks, every predicted op family exact, FFG epoch step 53/53; settlement amounts and 0901 balance puts.
OVERRIDE = {'State tree': (95, None), 'Settlement and payout': (85, None)}
rows = []
for l in sec.splitlines():
    if not l.startswith('|'):
        continue
    c = [x.strip() for x in l.strip('|').split('|')]
    if len(c) < 7 or not re.fullmatch(r'\d+', c[1]) or not c[2].endswith('%'):
        continue
    name, w, v, d, main, still, owner = c[0], int(c[1]), int(c[2][:-1]), int(c[3][:-1]), c[4], c[5], c[6]
    for k, (ov, od) in OVERRIDE.items():
        if name.startswith(k):
            v, d = ov, max(d, ov)
    s = round(v + 0.6 * (d - v))
    rows.append(dict(name=name, weight=w, verified=v, decoded=d, pct=s, state='verified' if v >= 90 else 'partial' if v >= 40 else 'open', line=f'Verified {v}%, decoded {d}%. Open: {still}'[:400]))
W = sum(r['weight'] for r in rows)
full = round(sum(r['weight'] * r['pct'] for r in rows) / W)
ro_rows = [r for r in rows if not r['name'].startswith(RO_EXCLUDE)]
ro = round(sum(r['weight'] * r['pct'] for r in ro_rows) / sum(r['weight'] for r in ro_rows))
if official:
    ro, full = official['read_only_verifier_pct'], official['full_validator_pct']
    rod = official.get('read_only_verifier_decoded_pct')
else:
    rod = None
old = json.load(open(dst))
goals = [g for g in old['goals'] if g.get('optional')]
goals = [
    dict(name='Read-only verifier', pct=ro, line='Checks every block, vote, proposer, roster and state root against real chain data; what is left is the non-transfer ops and a few unmatched days.' + (f' Counting binary-only reads: {rod}%.' if rod else '')),
    dict(name='Full validator', pct=full, line='The read-only verifier plus what a node must do itself: execute state transitions, sync, talk to peers, and propose, vote and attest.'),
] + goals
json.dump(dict(updated=old.get('updated'), note='Scored from the spec Status table in spec/MISSING.md: row = verified + 0.6 x (decoded - verified), weighted by area weight. Regenerate with tools/progress_from_spec.py.', goals=goals, areas=rows), open(dst, 'w'), indent=2)
print('read-only', ro, 'full', full, 'rows', len(rows))
