#!/usr/bin/env python3
"""Compare one block's write set from the official executor (tools/official-harness, `--dump-h H`) with
`meme-node execute` (EXEC_OPS_DUMP_H=H EXEC_OPS_DUMP=file). Both files are JSON lines [key_hex, value_hex|null].

Prints counts only, never a key or a value: per `family:key-length` the number of rows equal, differing in value,
only in the official dump, only in ours, and delete-vs-put mismatches. With --first N it also prints the first N differing
rows as `family:key-length:category` plus the byte offset of the first differing value byte and the two value lengths
(numbers only: no key bytes, so no wallet or account word can appear).

Usage: scripts/diff_official.py OFFICIAL.jsonl OURS.jsonl [--first N]
Exit status 0 when the two write sets are equal, 1 when they differ.
"""
import json
import sys
from collections import defaultdict


def load(path):
    rows = {}
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            k, v = json.loads(line)
            rows[k] = v
    return rows


def first_diff(a, b):
    a, b = bytes.fromhex(a), bytes.fromhex(b)
    for i in range(min(len(a), len(b))):
        if a[i] != b[i]:
            return i
    return min(len(a), len(b))


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    first = 0
    if "--first" in sys.argv:
        first = int(sys.argv[sys.argv.index("--first") + 1])
        args = [a for a in args if a != str(first)]
    if len(args) != 2:
        sys.exit(__doc__)
    off, ours = load(args[0]), load(args[1])
    cats = defaultdict(lambda: defaultdict(int))
    examples = []
    for k in sorted(set(off) | set(ours)):
        fam = f"{k[:4]}:{len(k) // 2}"
        if k in off and k not in ours:
            cat = "only-official"
        elif k in ours and k not in off:
            cat = "only-ours"
        elif off[k] == ours[k]:
            cat = "equal"
        elif (off[k] is None) != (ours[k] is None):
            cat = "put-vs-delete"
        else:
            cat = "value-differs"
        cats[fam][cat] += 1
        if cat not in ("equal",) and len(examples) < first:
            a, b = off.get(k), ours.get(k)
            extra = ""
            if a is not None and b is not None:
                extra = f" first-diff-byte {first_diff(a, b) // 2} lens {len(a) // 2}/{len(b) // 2}"
            examples.append(f"{fam}:{cat}{extra}")
    total = defaultdict(int)
    for fam in sorted(cats):
        parts = " ".join(f"{c}={n}" for c, n in sorted(cats[fam].items()))
        print(f"{fam} {parts}")
        for c, n in cats[fam].items():
            total[c] += n
    print("TOTAL " + " ".join(f"{c}={n}" for c, n in sorted(total.items())))
    for e in examples:
        print("first: " + e)
    sys.exit(0 if set(total) <= {"equal"} else 1)


if __name__ == "__main__":
    main()
