#!/usr/bin/env python3
"""Helper for scripts/export_chain_mac.sh (read-only chain export for the 6529 spec repo).

Stdlib only, Python 3.8+ (the macOS system python3 is enough). Every subcommand reads files it is handed (copies made by the shell
wrapper, never the validator data folder itself) or, for `api`, public loopback GET routes from an allow-list. It never opens keys/,
signer/, secrets/ or tor/, never calls /keys, /session, /chain/me or /control, and never writes outside --out / --work.

Subcommands (the shell wrapper calls them in this order):
  blocks       dump_bodies.py output (JSON lines) -> spec/data/bodies-all/bodies-<lo>-<hi>.txt.gz + spec/data/headers-<lo>-<hi>.txt + summary
  api          public GET routes -> spec/data/cycle-<day>.json (redacted), active-keys-<day>.json, roster-current-<day>.json; deny list
  state        copies of state/*.snap and *.log -> state-full/state-snap-<commit>-families.txt, state-full/state-log-commits-<lo>-<hi>.jsonl.gz
  trace-trim   meme-node execute trace + report -> executor-trace-37415-<last>.tsv.gz (matched prefix only) + executor-report-<date>.json
  redact-check scan a directory for IPv4/IPv6, onion hosts, multiaddrs, libp2p PeerIds and deny-list strings; exit 4 on any hit
  manifest     sha256 manifest of everything under <out>/spec
  selftest     synthetic tests of the parsers, the redaction and the allow-list
  mkfixture    build a synthetic chain/ folder (seg files, state snap and log, decoy keys/) from the archive data, for testing the wrapper
"""
import argparse, gzip, hashlib, io, json, os, re, struct, sys, time, urllib.request, urllib.error

GM = 1794571200000          # genesis ms (spec/CONSTANTS.md); day = (GM + 30000 * slot) // 86400000
DAY_MS = 86400000
NET = bytes.fromhex("f2da16732d8b1807cf341522824d9942be9c3d21def66ac1ee79610191c7dedf")
FAMILIES = ("0001", "0902", "0904", "0c12", "0c16", "0c17")      # what the 2026-11-28 export kept from the snapshot (state-full/NOTES.md)
ARCHIVE_LAST_COMMIT = 38240                                       # last commit of the archived log; the 38438 snapshot is the next state

# ---------------------------------------------------------------------------------------------- allow-list for the local API
ALLOWED_GET = re.compile(r"^/api/v1/(status|cycles/\d{1,6}|chain/roster)$")
NEVER = ("/keys", "/session", "/chain/me", "/control", "/authorization", "/draft")


def check_route(path):
    """Only these public GET routes may be requested (HANDOFF section 1, rule 4)."""
    if any(n in path for n in NEVER) or not ALLOWED_GET.match(path):
        raise SystemExit("refusing route not on the public GET allow-list: %s" % path)
    return path


def http_get(port, path, timeout=30):
    check_route(path)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request("http://127.0.0.1:%d%s" % (int(port), path), method="GET", headers={"Accept": "application/json"})
    try:
        with opener.open(req, timeout=timeout) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, b""
    except Exception as e:       # connection refused etc.
        return 0, str(e).encode()[:200]


# ---------------------------------------------------------------------------------------------- privacy patterns (same classes as ingest_export.py, plus IPv6)
B58 = "1-9A-HJ-NP-Za-km-z"
PRIVACY = [
    ("ipv4", re.compile(r"(?<![\d.])(?!127\.0\.0\.1(?![\d.]))(?!0\.0\.0\.0(?![\d.]))(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])")),
    ("ipv6", re.compile(r"(?<![0-9A-Za-z:])(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}(?![0-9A-Za-z:])"
                        r"|(?<![0-9A-Za-z:])(?:[0-9A-Fa-f]{1,4}:){1,7}:(?:[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4}){0,6})?(?![0-9A-Za-z:])"
                        r"|(?<![0-9A-Za-z:])::(?!1(?![0-9A-Za-z:]))[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4}){0,6}(?![0-9A-Za-z:])")),
    ("onion", re.compile(r"[a-z2-7]{16,56}\.onion", re.I)),
    ("multiaddr", re.compile(r"/(?:ip4|ip6|dns|dns4|dns6|dnsaddr|onion|onion3|tcp|udp|quic|quic-v1|p2p)/[^\s\"',]+")),
    ("peerid", re.compile(r"12D3KooW[%s]{20,}|\bQm[%s]{44}\b|16Uiu2HA[%s]{20,}" % (B58, B58, B58))),
]


def scan_text(t, deny=()):
    out = []
    for k, rx in PRIVACY:
        m = rx.findall(t)
        if m:
            out.append((k, len(m)))
    for d in deny:
        if d and d in t:
            out.append(("deny-list", t.count(d)))
    return out


def read_maybe_gz(path):
    with open(path, "rb") as f:
        raw = f.read()
    if path.endswith(".gz"):
        raw = gzip.decompress(raw)
    return raw


def gz_write(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=buf, mtime=0, compresslevel=9) as g:
        g.write(data)
    with open(path, "wb") as f:
        f.write(buf.getvalue())


def write(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(data if isinstance(data, bytes) else data.encode())


def day_of_slot(slot):
    return (GM + 30000 * slot) // DAY_MS


def jdump(o):
    return json.dumps(o, separators=(",", ":"), sort_keys=False)


# ---------------------------------------------------------------------------------------------- blocks
def read_records(path):
    op = gzip.open if path.endswith(".gz") else open
    with op(path, "rt") as f:
        for line in f:
            line = line.strip()
            if line.startswith("{"):
                yield json.loads(line)


def header_row(r):
    """Row of the headers table (same columns as tools/dump_headers.py): height slot rule key_id reveal file offset."""
    h = bytes.fromhex(r["header"])
    u = lambda b: int.from_bytes(b, "big")
    return (u(h[44:52]), u(h[36:44]), "%d %d %d %s %s %s %d" % (u(h[44:52]), u(h[36:44]), u(h[32:36]), h[84:116].hex(), h[116:212].hex(), r.get("file", "?"), r.get("offset", 0)))


def cmd_blocks(a):
    recs = {}
    srcs = [a.bodies] if a.bodies else []
    if a.from_jsonl_dir:                                    # fixture: bodies-all/*.txt.gz of a spec/data layout
        d = os.path.join(a.from_jsonl_dir, "bodies-all")
        srcs += [os.path.join(d, n) for n in sorted(os.listdir(d)) if n.startswith("bodies-") and (n.endswith(".txt") or n.endswith(".txt.gz"))]
    for s in srcs:
        for r in read_records(s):
            if r["height"] >= a.first:
                recs.setdefault(r["root"], r)
    rows = sorted(recs.values(), key=lambda r: (r["height"], r["slot"], r["root"]))
    summary = dict(first_requested=a.first, count=len(rows))
    if not rows:
        summary.update(lo=None, hi=None, contiguous=False, note="no block at or above the requested height")
        write(a.summary, json.dumps(summary, indent=1) + "\n")
        print("blocks: none at height >= %d" % a.first)
        return 0
    heights = sorted({r["height"] for r in rows})
    lo, hi = heights[0], heights[-1]
    missing = [h for h in range(lo, hi + 1) if h not in set(heights)]
    top = [r for r in rows if r["height"] == hi]
    tip = max(top, key=lambda r: (r["slot"], r["root"]))
    days = sorted({day_of_slot(r["slot"]) for r in rows})
    summary.update(lo=lo, hi=hi, distinct_heights=len(heights), siblings=len(rows) - len(heights), missing_heights=missing[:20], n_missing=len(missing),
                   starts_at_requested=(lo == a.first), contiguous=(lo == a.first and not missing), tip_slot=tip["slot"], tip_root=tip["root"],
                   tip_day=day_of_slot(tip["slot"]), days=days)
    out = os.path.join(a.out, "spec", "data")
    gz_write(os.path.join(out, "bodies-all", "bodies-%d-%d.txt.gz" % (lo, hi)), "".join(json.dumps(r) + "\n" for r in rows).encode())
    hdr = sorted(header_row(r) for r in rows)
    write(os.path.join(out, "headers-%d-%d.txt" % (lo, hi)),
          "# height slot rule key_id(f6) randao_reveal(f7) file offset (blocks >= %d, all fork siblings; derived from the same records as bodies-all)\n" % a.first + "".join(x[2] + "\n" for x in hdr))
    write(a.summary, json.dumps(summary, indent=1) + "\n")
    print("blocks: %d records, heights %d..%d (%d distinct, %d siblings), days %s, contiguous from %d: %s" %
          (len(rows), lo, hi, len(heights), len(rows) - len(heights), days, a.first, summary["contiguous"]))
    return 0


# ---------------------------------------------------------------------------------------------- api
def redact_cycle(o, stats):
    """Remove attribution of the operator from a cycle record: own flags, the node's own key outcomes, the own-node weight.
    Public accounts, weights and roots (all the replays use) are kept as served."""
    if isinstance(o, dict):
        for k in list(o):
            v = o[k]
            if k.startswith("own") and v is True:
                o[k] = False
                stats["own_flags"] += 1
            elif k == "weight_own_node" and v not in (None, 0):
                o[k] = None
                stats["own_weight"] += 1
            elif k == "keys" and isinstance(v, list) and v and all(isinstance(x, dict) and "outcome" in x for x in v):
                for x in v:
                    for f in ("key_id", "grant_hash"):
                        if f in x and x[f] != "REDACTED":
                            x[f] = "REDACTED"
                stats["own_keys"] += len(v)
            else:
                redact_cycle(v, stats)
    elif isinstance(o, list):
        for x in o:
            redact_cycle(x, stats)
    return o


def own_strings(status_text):
    """PeerIds, onion hosts, IPs, multiaddrs in the node's own /status body: the operator's, hence the deny list."""
    s = set()
    for k, rx in PRIVACY:
        for m in rx.finditer(status_text):
            s.add(m.group(0))
    return sorted(x for x in s if len(x) >= 6)


def cmd_api(a):
    out = os.path.join(a.out, "spec", "data")
    log = []
    stats = dict(own_flags=0, own_weight=0, own_keys=0)

    def get(path):
        if a.fixture:
            m = re.match(r"^/api/v1/cycles/(\d+)$", path)
            fx = os.path.join(a.fixture, "cycle-%s.json" % m.group(1)) if m else None
            if path.endswith("/chain/roster"):
                # fixture: the newest roster-current-<day>.json
                c = sorted(n for n in os.listdir(a.fixture) if re.match(r"^roster-current-\d+\.json$", n))
                fx = os.path.join(a.fixture, c[-1]) if c else None
            if path.endswith("/status"):
                return 404, b""
            return (200, open(fx, "rb").read()) if fx and os.path.exists(fx) else (404, b"")
        return http_get(a.port, path)

    deny = set()
    if not a.fixture:
        st, body = get("/api/v1/status")
        log.append(("/api/v1/status", st, "own PeerId/onion/IP strings go to the in-memory deny list only; the body is not written"))
        if st == 200:
            deny.update(own_strings(body.decode("utf-8", "replace")))
    if a.deny:
        deny.update(x.strip() for x in open(a.deny) if x.strip())
    fd = os.open(a.deny_out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write("".join(d + "\n" for d in sorted(deny)))

    tip_day = a.tip_day
    st, body = get("/api/v1/chain/roster")
    roster_day = None
    log.append(("/api/v1/chain/roster", st, ""))
    if st == 200:
        r = json.loads(body)
        roster_day = r.get("day")
        keys = r.get("keys", [])
        if roster_day and r.get("held", True) and keys:
            act = sorted({k["key_id"][2:] if k["key_id"].startswith("0x") else k["key_id"] for k in keys if k.get("active")})
            write(os.path.join(out, "active-keys-%d.json" % roster_day), jdump(act))
            write(os.path.join(out, "roster-current-%d.json" % roster_day), jdump(r))
            log.append(("  -> active-keys-%d.json" % roster_day, len(act), "active key ids of the roster the node serves (only the served day is available)"))
    if tip_day is None:
        tip_day = roster_day
    if tip_day is None:
        tip_day = a.first_day
    got, missing = [], []
    for d in range(a.first_day, tip_day + 2):
        st, body = get("/api/v1/cycles/%d" % d)
        log.append(("/api/v1/cycles/%d" % d, st, ""))
        if st == 200:
            rec = redact_cycle(json.loads(body), stats)
            write(os.path.join(out, "cycle-%d.json" % d), jdump(rec))
            got.append(d)
        else:
            missing.append(d)
    summary = dict(first_day=a.first_day, tip_day=tip_day, roster_day=roster_day, cycles=got, cycles_missing=missing, redaction=stats, routes=[list(x) for x in log])
    write(a.summary, json.dumps(summary, indent=1) + "\n")
    print("api: cycle records %s, missing %s; roster day %s; neutralised own flags %d, own key rows %d, own weights %d; deny-list %d strings"
          % (got, missing, roster_day, stats["own_flags"], stats["own_keys"], stats["own_weight"], len(deny)))
    return 0


# ---------------------------------------------------------------------------------------------- state
def parse_snap(data):
    """"6529STATE1" | u64 commit | u64 count | count x (u32 klen key u32 vlen value) | 32-byte trailer (state-full/NOTES.md)."""
    if data[:10] != b"6529STATE1":
        raise ValueError("not a snapshot (magic)")
    commit, count = struct.unpack(">QQ", data[10:26])
    i, recs = 26, []
    for _ in range(count):
        kl = struct.unpack(">I", data[i:i + 4])[0]; i += 4
        k = data[i:i + kl]; i += kl
        vl = struct.unpack(">I", data[i:i + 4])[0]; i += 4
        v = data[i:i + vl]; i += vl
        recs.append((k, v))
    if len(data) - i != 32:
        raise ValueError("snapshot: %d bytes after the records, expected the 32-byte trailer" % (len(data) - i))
    return commit, recs


def parse_log(data):
    """"6529LOG1" | 32 id | 32 check, then commits: tag8 | u32 len | body | keccak32; body = u64 seq | u32 n | n x (u32 klen key u8 flag [u32 vlen value]).
    A truncated last record (a log still being appended) is dropped."""
    if data[:8] != b"6529LOG1":
        raise ValueError("not a state log (magic)")
    i, out = 72, []
    while i + 12 <= len(data):
        tag = data[i:i + 8]
        ln = struct.unpack(">I", data[i + 8:i + 12])[0]
        end = i + 12 + ln + 32
        if end > len(data):
            break
        body, ck = data[i + 12:i + 12 + ln], data[i + 12 + ln:end]
        seq, n = struct.unpack(">QI", body[:12])
        j, ops = 12, []
        for _ in range(n):
            kl = struct.unpack(">I", body[j:j + 4])[0]; j += 4
            k = body[j:j + kl]; j += kl
            flag = body[j]; j += 1
            if flag == 1:
                vl = struct.unpack(">I", body[j:j + 4])[0]; j += 4
                ops.append([k.hex(), "put", body[j:j + vl].hex()]); j += vl
            else:
                ops.append([k.hex(), "del", None])
        if j != len(body):
            raise ValueError("commit %d: %d bytes left in the body" % (seq, len(body) - j))
        out.append(dict(seq=seq, tag=tag.hex(), ck=ck.hex(), ops=ops))
        i = end
    return out


def cmd_state(a):
    out = os.path.join(a.out, "spec", "data", "state-full")
    snaps = sorted(n for n in os.listdir(a.src) if n.endswith(".snap")) if os.path.isdir(a.src) else []
    logs = sorted(n for n in os.listdir(a.src) if n.endswith(".log")) if os.path.isdir(a.src) else []
    written = []
    for n in snaps:
        commit, recs = parse_snap(open(os.path.join(a.src, n), "rb").read())
        lines = ["%s %s" % (k.hex(), v.hex()) for k, v in recs if k[:2].hex() in FAMILIES]
        name = "state-snap-%d-families.txt" % commit
        write(os.path.join(out, name), "".join(l + "\n" for l in lines))
        written.append("%s (%d of %d live records, families %s)" % (name, len(lines), len(recs), ",".join(FAMILIES)))
    commits = {}
    for n in logs:
        for c in parse_log(open(os.path.join(a.src, n), "rb").read()):
            if c["seq"] > a.after:
                commits.setdefault(c["seq"], c)
    if commits:
        seqs = sorted(commits)
        body = jdump(dict(snapshot_commit=None, note="one line per commit: seq, tag, ops [[key_hex,'put'|'del',value_hex|null]...], keccak32 (ck); commits after %d" % a.after)) + "\n"
        body += "".join(jdump(commits[s]) + "\n" for s in seqs)
        name = "state-log-commits-%d-%d.jsonl.gz" % (seqs[0], seqs[-1])
        gz_write(os.path.join(out, name), body.encode())
        gaps = [s for s in range(seqs[0], seqs[-1] + 1) if s not in commits]
        written.append("%s (%d commits%s)" % (name, len(seqs), ", GAPS %s" % gaps[:5] if gaps else ", consecutive"))
    write(a.summary, json.dumps(dict(written=written), indent=1) + "\n")
    print("state: " + ("; ".join(written) if written else "no snapshot or log found"))
    return 0


# ---------------------------------------------------------------------------------------------- executor trace
TRACE_COLS = "height\theader_state_root\tcomputed_state_root\tmatch\tops\tdeletes\tops_sha256\tfamilies"


def cmd_trace_trim(a):
    rows = gzip.open(a.trace, "rt").read().splitlines()
    if not rows or rows[0] != TRACE_COLS:
        raise SystemExit("trace header unexpected")
    keep = [rows[0]]
    for r in rows[1:]:
        f = r.split("\t")
        if f[3] == "1" and f[1] == f[2]:
            keep.append(r)
        else:
            break
    rep = json.load(open(a.report)) if a.report and os.path.exists(a.report) else {}
    n = len(keep) - 1
    out = os.path.join(a.out, "spec", "data")
    result = dict(rows_in_trace=len(rows) - 1, rows_kept=n)
    if a.archive_trace and os.path.exists(a.archive_trace):          # rows of heights the committed trace also has must be byte-equal
        arch = {l.split("\t")[0]: l for l in gzip.open(a.archive_trace, "rt").read().splitlines()[1:]}
        both = [r for r in keep[1:] if r.split("\t")[0] in arch]
        result.update(archive_rows_compared=len(both), archive_rows_different=sum(1 for r in both if arch[r.split("\t")[0]] != r))
    if n:
        last = int(keep[-1].split("\t")[0]); first = int(keep[1].split("\t")[0])
        name = "executor-trace-%d-%d.tsv.gz" % (first, last)
        if n == len(rows) - 1:           # nothing trimmed: keep the executor's own (deterministic) gzip byte for byte
            os.makedirs(out, exist_ok=True)
            with open(a.trace, "rb") as src, open(os.path.join(out, name), "wb") as dst:
                dst.write(src.read())
        else:
            gz_write(os.path.join(out, name), ("\n".join(keep) + "\n").encode())
        result.update(file=name, first=first, last=last)
    div = rep.get("first_divergence")
    # the report keeps public state facts only; the (large) per-family details are not copied
    keepf = ("snapshot_height", "snapshot_records", "first", "last_requested", "executed", "matched", "writes_equal", "ops_applied", "first_divergence", "final_app_leaves", "final_reg_leaves", "seconds")
    result.update({k: rep[k] for k in keepf if k in rep})
    result["complete"] = bool(n and not div and rep.get("matched") == rep.get("executed"))
    write(os.path.join(out, "executor-report-%s.json" % a.date), json.dumps(result, indent=1) + "\n")
    write(a.summary, json.dumps(result, indent=1) + "\n")
    if "archive_rows_compared" in result:
        print("trace: %d rows also in the committed trace, %d differ" % (result["archive_rows_compared"], result["archive_rows_different"]))
    print("trace: %d rows kept of %d%s%s" % (n, len(rows) - 1, " -> " + result.get("file", "") if n else "",
          "; FIRST DIVERGENCE at %s (%s)" % (div.get("height"), div.get("kind")) if div else ""))
    return 0


# ---------------------------------------------------------------------------------------------- redaction check and manifest
def walk_files(root):
    for dp, dn, fns in os.walk(root, followlinks=False):
        dn[:] = sorted(d for d in dn if d not in (".git", "__pycache__"))
        for fn in sorted(fns):
            yield os.path.join(dp, fn)


def cmd_redact_check(a):
    deny = [x.strip() for x in open(a.deny)] if a.deny and os.path.exists(a.deny) else []
    deny = [d for d in deny if d]
    bad, n = [], 0
    for p in walk_files(a.root):
        n += 1
        rel = os.path.relpath(p, a.root)
        if os.path.islink(p):
            bad.append((rel, [("symlink", 1)])); continue
        if re.search(r"(^|/)(keys|signer|secrets|tor)(/|$)", rel) or re.search(r"(\.key$|\.pem$|\.p12$|\.secret$|keystore|hs_ed25519)", rel, re.I):
            bad.append((rel, [("forbidden path", 1)])); continue
        try:
            t = read_maybe_gz(p).decode("utf-8")
        except UnicodeDecodeError:
            continue
        except OSError:
            t = ""
        f = scan_text(t, deny)
        if f:
            bad.append((rel, f))
    if bad:
        print("REDACTION CHECK FAILED: %d of %d files" % (len(bad), n))
        for rel, f in bad:
            print("  %s: %s" % (rel, ", ".join("%s x%d" % x for x in f)))        # matched kinds and counts only, never the matched text
        return 4
    print("redaction check: %d files scanned (IPv4, IPv6, onion, multiaddr, libp2p PeerId%s): no hit" % (n, ", %d deny-list strings" % len(deny) if deny else ""))
    return 0


def cmd_manifest(a):
    base = os.path.join(a.out, "spec")
    name = os.path.join(base, "data", "MANIFEST-mac-export-%s.sha256" % a.date)
    lines = []
    for p in walk_files(base):
        if p == name:
            continue
        h = hashlib.sha256()
        with open(p, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        lines.append("%s  %s" % (h.hexdigest(), os.path.relpath(p, a.out).replace(os.sep, "/")))
    lines.sort(key=lambda l: l.split("  ", 1)[1])
    write(name, "\n".join(lines) + "\n")
    print("manifest: %d files -> %s" % (len(lines), os.path.relpath(name, a.out)))
    return 0


# ---------------------------------------------------------------------------------------------- fixtures
def build_seg(rows):
    """Rebuild the on-disk record stream from archive records: 41 01 00 01 | header | 41 02 | body, the next record's first two bytes are the last two of the body."""
    seg = b""
    for r in rows:
        body = bytes.fromhex(r["body"])
        seg += bytes.fromhex("41010001") + bytes.fromhex(r["header"]) + bytes.fromhex("4102") + body[:-2]
    return seg + bytes.fromhex("4101")


def build_snap(commit, recs):
    b = b"6529STATE1" + struct.pack(">QQ", commit, len(recs))
    for k, v in recs:
        b += struct.pack(">I", len(k)) + k + struct.pack(">I", len(v)) + v
    return b + b"\x9a" * 32


def build_log(commits):
    b = b"6529LOG1" + b"\x01" * 32 + b"\x02" * 32
    for c in commits:
        body = struct.pack(">QI", c["seq"], len(c["ops"]))
        for k, kind, v in c["ops"]:
            kb = bytes.fromhex(k)
            body += struct.pack(">I", len(kb)) + kb
            if kind == "put":
                vb = bytes.fromhex(v); body += b"\x01" + struct.pack(">I", len(vb)) + vb
            else:
                body += b"\x00"
        b += bytes.fromhex(c["tag"]) + struct.pack(">I", len(body)) + body + bytes.fromhex(c["ck"])
    return b


def cmd_mkfixture(a):
    """chain/<net>/blocks/<day>.seg for the archive's records at height >= --from (one seg per day), state/ snapshot + log, and a decoy keys/ folder."""
    from collections import defaultdict
    recs = {}
    d = os.path.join(a.data, "bodies-all")
    for n in sorted(os.listdir(d)):
        if n.startswith("bodies-") and n.endswith(".txt.gz"):
            for r in read_records(os.path.join(d, n)):
                if r["height"] >= a.first:
                    recs.setdefault(r["root"], r)
    byday = defaultdict(list)
    for r in sorted(recs.values(), key=lambda r: (r["slot"], r["height"], r["root"])):
        byday[day_of_slot(r["slot"])].append(r)
    net = os.path.join(a.out, "chain", "4b67ba7b8c3e6971")
    os.makedirs(os.path.join(net, "blocks"))
    for day, rows in byday.items():
        write(os.path.join(net, "blocks", "%d.seg" % day), build_seg(rows))
    write(os.path.join(net, "blocks", "20700.seg"), b"old day, must not be copied\n")
    # decoys that must never be read or copied
    write(os.path.join(a.out, "chain", "keys", "DECOY-keys.seg"), b"DECOY")
    write(os.path.join(net, "keys", "validator.key"), b"DECOY")
    # state: the 37414 snapshot of the archive, and a log of the commits we have (tail of the archive log)
    snap_gz = os.path.join(a.data, "state-full", "state-snapshot-37414.snap.gz")
    if os.path.exists(snap_gz):
        write(os.path.join(net, "state", "state-0000000000000031.snap"), gzip.decompress(open(snap_gz, "rb").read()))
    lg = os.path.join(a.data, "state-full", "state-log-commits.jsonl.gz")
    if os.path.exists(lg):
        cs = [json.loads(l) for l in gzip.open(lg, "rt") if l.startswith('{"seq"')][-5:]
        raw = build_log(cs)
        write(os.path.join(net, "state", "state-0000000000000031.log"), raw + b"\x00\x00\x00\x00\x00\x00\x00\x07\x00\x00")   # a half-written record at the end
    print("fixture chain/ written under %s: days %s, %d records" % (a.out, sorted(byday), len(recs)))
    return 0


# ---------------------------------------------------------------------------------------------- small helpers for the wrapper
def cmd_merge_verdict(a):
    """From the staging merge report: may the executor run (new blocks contiguous with the archive, no gap, reorg, conflict)?"""
    m = json.load(open(a.report))["merge"]
    why = []
    if m["gaps"]:
        why.append("gaps: %s" % "; ".join(m["gaps"][:2]))
    if m.get("reorg"):
        why.append("reorg depth %s" % m["reorg"])
    if m["blocks"]["conflict"] or m["blocks"]["invalid"]:
        why.append("block conflicts or invalid records")
    nh = m.get("new_heights") or []
    if not nh or min(nh) > a.first:
        why.append("the new blocks do not start at %d (first new height %s)" % (a.first, min(nh) if nh else None))
    print(("NO " + "; ".join(why)) if why else "OK %d" % m["tip"]["new_height"])
    return 0


def cmd_describe(a):
    j = json.load(open(a.file))
    if a.kind == "api":
        r = j["redaction"]
        print("cycle records %s (not served yet: %s); own attribution removed from %d flags and %d key rows" % (j["cycles"], j["cycles_missing"], r["own_flags"], r["own_keys"]))
    else:
        print("; ".join(j["written"]) or "no snapshot or log found")
    return 0


# ---------------------------------------------------------------------------------------------- selftest
def cmd_selftest(a):
    import tempfile
    ok = True

    def check(name, cond):
        nonlocal ok
        print(("PASS " if cond else "FAIL ") + name)
        ok = ok and cond
    # allow-list
    for p in ("/api/v1/status", "/api/v1/cycles/20785", "/api/v1/chain/roster"):
        check("route allowed " + p, check_route(p) == p)
    for p in ("/api/v1/keys", "/api/v1/session", "/api/v1/chain/me", "/api/v1/control", "/api/v1/cycles/../keys", "/api/v1/chain/authorization", "/api/v1/peers", "/api/v1/cycles"):
        try:
            check_route(p); check("route refused " + p, False)
        except SystemExit:
            check("route refused " + p, True)
    # privacy patterns
    pos = {"ipv4": "peer 203.0.113.7 here", "ipv6": "addr 2001:db8:85a3::8a2e:370:7334 x", "ipv6b": "fe80::1ff:fe23:4567:890a", "onion": "abcdefghijklmnop.onion",
           "multiaddr": "/ip4/10.1.2.3/tcp/4001/p2p/Qm", "peerid": "12D3KooW" + "A" * 44}
    for k, s in pos.items():
        check("detects " + k, bool(scan_text(s)))
    neg = ["http://127.0.0.1:33164/api", "0x" + "ab" * 20, '{"day":20785,"slot":43144,"t":1795823999}', "12:34:56 2026-11-29T10:20:30Z", "std::fs::read", "::1", "version 1.2.3", "a" * 64]
    for s in neg:
        check("no false hit: " + s[:30], not scan_text(s))
    check("deny-list hit", bool(scan_text("my wallet 0xDEADBEEF", ["0xDEADBEEF"])))
    # cycle redaction
    st = dict(own_flags=0, own_weight=0, own_keys=0)
    rec = {"record": {"keys": [{"key_id": "0xaa", "outcome": "SIGNED", "grant_hash": "0xbb"}], "certificate": {"weight_own_node": 5, "w": 9}}, "accounts": [{"wallet": "0xw", "own": True}, {"wallet": "0xv", "own": False}]}
    redact_cycle(rec, st)
    check("cycle: own flag cleared, own key ids and own weight neutralised, others kept",
          rec["accounts"][0]["own"] is False and rec["record"]["keys"][0]["key_id"] == "REDACTED" and rec["record"]["certificate"]["weight_own_node"] is None and rec["record"]["certificate"]["w"] == 9
          and rec["accounts"][0]["wallet"] == "0xw" and st["own_flags"] == 1)
    # snapshot and log round trip, truncated tail
    recs = [(bytes.fromhex("0c12aabb"), b"\x01\x02"), (bytes.fromhex("0a0511"), b"\x03"), (bytes.fromhex("0001"), b"")]
    c, r2 = parse_snap(build_snap(38438, recs))
    check("snapshot round trip", c == 38438 and r2 == recs)
    cs = [dict(seq=38439, tag="00" * 8, ck="11" * 32, ops=[["0c12aa", "put", "0102"], ["0904bb", "del", None]]), dict(seq=38440, tag="22" * 8, ck="33" * 32, ops=[])]
    got = parse_log(build_log(cs) + b"\x00\x00\x00\x00\x00\x00\x00\x07\x00\x00\x00")
    check("log round trip, truncated tail dropped", [(g["seq"], g["ops"], g["ck"]) for g in got] == [(c_["seq"], c_["ops"], c_["ck"]) for c_ in cs])
    # seg rebuild is what dump_bodies expects (checked in the wrapper test against the real dump_bodies.py)
    print("selftest: " + ("all PASS" if ok else "FAILURES"))
    return 0 if ok else 1


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("blocks"); s.add_argument("--bodies"); s.add_argument("--from-jsonl-dir"); s.add_argument("--first", type=int, required=True); s.add_argument("--out", required=True); s.add_argument("--summary", required=True)
    s = sub.add_parser("api"); s.add_argument("--port", type=int, default=33164); s.add_argument("--fixture"); s.add_argument("--first-day", type=int, required=True); s.add_argument("--tip-day", type=int)
    s.add_argument("--out", required=True); s.add_argument("--summary", required=True); s.add_argument("--deny"); s.add_argument("--deny-out", required=True)
    s = sub.add_parser("state"); s.add_argument("--src", required=True); s.add_argument("--out", required=True); s.add_argument("--after", type=int, default=ARCHIVE_LAST_COMMIT); s.add_argument("--summary", required=True)
    s = sub.add_parser("trace-trim"); s.add_argument("--trace", required=True); s.add_argument("--report"); s.add_argument("--archive-trace"); s.add_argument("--out", required=True); s.add_argument("--date", required=True); s.add_argument("--summary", required=True)
    s = sub.add_parser("redact-check"); s.add_argument("--root", required=True); s.add_argument("--deny")
    s = sub.add_parser("manifest"); s.add_argument("--out", required=True); s.add_argument("--date", required=True)
    sub.add_parser("selftest")
    s = sub.add_parser("merge-verdict"); s.add_argument("--report", required=True); s.add_argument("--first", type=int, required=True)
    s = sub.add_parser("describe"); s.add_argument("--kind", choices=("api", "state"), required=True); s.add_argument("--file", required=True)
    s = sub.add_parser("mkfixture"); s.add_argument("--data", required=True); s.add_argument("--first", type=int, required=True); s.add_argument("--out", required=True)
    a = p.parse_args()
    return {"blocks": cmd_blocks, "api": cmd_api, "state": cmd_state, "trace-trim": cmd_trace_trim, "redact-check": cmd_redact_check, "manifest": cmd_manifest,
            "selftest": cmd_selftest, "mkfixture": cmd_mkfixture, "merge-verdict": cmd_merge_verdict, "describe": cmd_describe}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
