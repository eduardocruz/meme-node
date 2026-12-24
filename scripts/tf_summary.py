#!/usr/bin/env python3
"""Summary of a teacher-forced differential (docs/DIFF-60141-TIP.md): reads the per-block JSON lines `meme-node execute` writes with
EXEC_TEACHER / EXEC_TEACHER_OUT (src/teacher.rs) and writes (1) a counts JSON, (2) a per-block TSV (gz) and (3) markdown tables on stdout.

usage: scripts/tf_summary.py OURS.jsonl [--json data/tf-counts-60141-tip.json] [--tsv data/tf-blocks-60141-tip.tsv.gz]

Only counts, family names, op types and heights: no key, value or wallet. A block is `ok` (equal write sets, equal RU), `ru-diff` (equal writes, RU or results
root differ from the header), `diff` (write sets differ), `unsupported` / `invalid` / `error` (our executor produced no write set; the reason is kept) or
`official-stopped` (the official harness could not run the block: its input is missing, so the block and the ones after it are not compared)."""
import collections
import gzip
import json
import re
import sys


def norm_msg(m):
    m = re.sub(r"0x[0-9a-fA-F]+", "0x#", m)
    m = re.sub(r"\d+", "#", m)
    return m[:140]


def cause_label(d):
    """A coarse label for what is responsible: the unsupported reason (with the op type kept), else the set of differing row families (the rule-13 EthInput families 0e01..0e10
    and the per-block fee / vote rows folded into named groups) with the block's op types."""
    st = d["status"]
    if st in ("unsupported", "invalid", "error"):
        m = d["msg"]
        mo = re.search(r"op (0x[0-9a-fA-F]+)", m)
        return f"{st}: " + (f"op {mo.group(1)} no handler" if mo else norm_msg(m))
    fams = {s.split(":")[0] for s in d["sig"]}
    groups = []
    if any(f.startswith("0e") for f in fams):
        groups.append("EthInput 0e**")
        fams = {f for f in fams if not f.startswith("0e")}
    ops = ",".join(sorted(set(d["ops"]))) or "-"
    if st == "ru-diff":
        return f"ru-diff ops {ops}"
    return "diff " + " ".join(groups + sorted(fams)) + f" | ops {ops}"


def ranges(hs):
    out, s, p = [], None, None
    for h in sorted(hs):
        if s is None:
            s = p = h
        elif h == p + 1:
            p = h
        else:
            out.append((s, p))
            s = p = h
    if s is not None:
        out.append((s, p))
    return out


def fmt_ranges(hs, cap=40):
    r = ranges(hs)
    t = ", ".join(f"{a}" if a == b else f"{a}-{b}" for a, b in r[:cap])
    return t + (f", ... ({len(r)} ranges)" if len(r) > cap else "")


def main():
    args = sys.argv[1:]
    src = args[0]
    js = args[args.index("--json") + 1] if "--json" in args else None
    tsv = args[args.index("--tsv") + 1] if "--tsv" in args else None
    rows = [json.loads(l) for l in open(src)]
    rows.sort(key=lambda d: d["h"])
    status = collections.Counter(d["status"] for d in rows)
    by_op = collections.defaultdict(collections.Counter)  # op type -> status counter (a block counts once per distinct op type it holds)
    by_fam = collections.defaultdict(set)  # 2-byte family -> heights with a differing row
    by_rule = collections.defaultdict(collections.Counter)
    by_step = collections.defaultdict(collections.Counter)
    unsupported = collections.defaultdict(list)
    causes = collections.defaultdict(list)
    labels = collections.defaultdict(list)
    for d in rows:
        st = d["status"]
        by_rule[d["rule"]][st] += 1
        step = "day-roll (TdhDailyApply block)" if d["dayroll"] else ("tx block" if d["ops"] else "tx-less block")
        by_step[step][st] += 1
        for op in set(d["ops"]) or {"(no tx)"}:
            by_op[op][st] += 1
        for f in d["fams"]:
            by_fam[f.split(":")[0]].add(d["h"])
        if st in ("unsupported", "invalid", "error"):
            unsupported[norm_msg(d["msg"])].append(d["h"])
        if st in ("diff", "ru-diff", "unsupported", "invalid", "error"):
            sig = tuple(sorted({s.rsplit(":", 2)[0] + ":" + s.rsplit(":", 1)[1] for s in d["sig"]}))
            key = (st, norm_msg(d["msg"]) if st != "diff" else "", sig, tuple(sorted(set(d["ops"]))))
            causes[key].append(d["h"])
            labels[cause_label(d)].append(d["h"])
    nbad = sum(v for k, v in status.items() if k not in ("ok", "official-stopped"))
    out = {
        "blocks": len(rows), "first": rows[0]["h"] if rows else None, "last": rows[-1]["h"] if rows else None,
        "status": dict(status), "differing_blocks": nbad,
        "official_root_equals_header": sum(1 for d in rows if d["official_root_ok"]),
        "ours_root_equals_header": sum(1 for d in rows if d.get("ours_root_ok")),
        "blocks_whose_tx_ids_our_codec_cannot_form": sum(1 for d in rows if "beside_error" in d),
        "blocks_with_a_skipped_uncoded_step": sum(1 for d in rows if d.get("skipped_steps")),
        "skipped_steps": dict(collections.Counter(s for d in rows for s in d.get("skipped_steps", []))),
        "by_op_type": {k: dict(v) for k, v in sorted(by_op.items())},
        "by_rule": {str(k): dict(v) for k, v in sorted(by_rule.items())},
        "by_block_kind": {k: dict(v) for k, v in by_step.items()},
        "differing_families": {k: len(v) for k, v in sorted(by_fam.items(), key=lambda x: -len(x[1]))},
        "unsupported_reasons": {k: {"blocks": len(v), "first": min(v), "last": max(v)} for k, v in sorted(unsupported.items(), key=lambda x: -len(x[1]))},
        "distinct_signatures": len(causes),
        "distinct_cause_labels": len(labels),
        "cause_labels": {k: {"blocks": len(v), "first": min(v), "last": max(v)} for k, v in sorted(labels.items(), key=lambda x: -len(x[1]))},
    }
    if js:
        json.dump(out, open(js, "w"), indent=1, sort_keys=True)
        open(js, "a").write("\n")
    if tsv:
        with gzip.open(tsv, "wt") as f:
            f.write("height\trule\tstatus\tkind\tops\tdiffering_families\tmessage\n")
            for d in rows:
                kind = "day-roll" if d["dayroll"] else ("tx" if d["ops"] else "tx-less")
                f.write(f"{d['h']}\t{d['rule']}\t{d['status']}\t{kind}\t{','.join(d['ops'])}\t{','.join(sorted({s.split(':')[0] for s in d['sig']}))}\t{norm_msg(d['msg'])}\n")
    print(f"blocks {out['first']}..{out['last']}: {len(rows)} compared; " + ", ".join(f"{k} {v}" for k, v in sorted(status.items())))
    print(f"official root = header root: {out['official_root_equals_header']}/{len(rows)}; our commitment words over the official writes = header root: {out['ours_root_equals_header']}/{len(rows)} (informational; stale where a block's tx ids cannot be formed: {out['blocks_whose_tx_ids_our_codec_cannot_form']} blocks); differing blocks (not ok): {nbad}\n")
    print("| status | " + " | ".join(["blocks"]) + " |\n|---|---|")
    for k, v in sorted(status.items()):
        print(f"| {k} | {v} |")
    print("\n| block kind | " + " | ".join(sorted(status)) + " |\n|---|" + "---|" * len(status))
    for k, c in by_step.items():
        print(f"| {k} | " + " | ".join(str(c.get(s, 0)) for s in sorted(status)) + " |")
    print("\n| rule | " + " | ".join(sorted(status)) + " |\n|---|" + "---|" * len(status))
    for k, c in sorted(by_rule.items()):
        print(f"| {k} | " + " | ".join(str(c.get(s, 0)) for s in sorted(status)) + " |")
    print("\n| op type (blocks holding it) | " + " | ".join(sorted(status)) + " |\n|---|" + "---|" * len(status))
    for k, c in sorted(by_op.items(), key=lambda x: -sum(x[1].values())):
        print(f"| {k} | " + " | ".join(str(c.get(s, 0)) for s in sorted(status)) + " |")
    print("\n| differing row family | blocks |\n|---|---|")
    for k, v in sorted(by_fam.items(), key=lambda x: -len(x[1])):
        print(f"| {k} | {len(v)} |")
    print("\n### Blocks where our executor says unsupported / invalid / error\n")
    for k, v in sorted(unsupported.items(), key=lambda x: -len(x[1])):
        print(f"* `{k}`: {len(v)} blocks ({fmt_ranges(v, 12)})")
    print(f"\n### Cause labels (coarse): {len(labels)}\n\n| blocks | cause label | first | last |\n|---|---|---|---|")
    for k, v in sorted(labels.items(), key=lambda x: -len(x[1]))[:60]:
        print(f"| {len(v)} | {k[:230]} | {min(v)} | {max(v)} |")
    print(f"\n### Distinct cause signatures (exact family:category sets): {len(causes)}\n")
    print("| blocks | status | op types | differing rows (family:key-length:category) | first | last |\n|---|---|---|---|---|---|")
    for key, v in sorted(causes.items(), key=lambda x: -len(x[1]))[:40]:
        st, msg, sig, ops = key
        print(f"| {len(v)} | {st} {msg[:60]} | {' '.join(ops) or '-'} | {' '.join(sig)[:200]} | {min(v)} | {max(v)} |")


if __name__ == "__main__":
    main()
