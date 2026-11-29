#!/usr/bin/env bash
# End-to-end test of `meme-watcher update` / `rollback` with real built binaries, a throwaway signing key and a local
# release server on 127.0.0.1. Proves: verify -> atomic swap -> rollback, and that a tampered archive, a signature by an
# unknown key, a forged key id, a tampered manifest, a downgrade and a too-high min_version are all refused with the
# installed binary untouched.
#
#   scripts/test_self_update.sh [--keep]
#
# What it does NOT touch: data/release-keys.json, the real release key, any 6529 validator folder. The test binaries are
# built from COPIES of the source tree in a temp dir, with data/release-keys.json replaced by a throwaway public key, so the
# production key list is never modified and no production bypass exists. The only test hook used is the existing hidden
# `--api-base`, which accepts only https://api.github.com or a loopback http URL (src/update/net.rs).
# The throwaway private seeds live in the temp dir (outside any git work tree) and are deleted at the end.
# Set CARGO_TARGET_DIR to reuse a build cache. Needs: cargo, python3, tar, sha256sum, git.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
keep=0; [ "${1:-}" = "--keep" ] && keep=1

W="$(mktemp -d)"
trap 'kill ${SRV:-0} 2>/dev/null || true; if [ "$keep" = 1 ]; then echo "kept $W"; else rm -rf "$W"; fi' EXIT
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$W/target}"
TARGET=linux-x86_64; [ "$(uname -m)" = aarch64 ] && TARGET=linux-aarch64
export RUST_BACKTRACE=0
PASS=0; FAIL=0
ok()   { echo "  PASS  $*"; PASS=$((PASS+1)); }
bad()  { echo "  FAIL  $*"; FAIL=$((FAIL+1)); }
step() { echo; echo "== $*"; }
quiet_build() { cargo build --release --quiet --bin meme-watcher 2>&1 | grep -E '^error' || true; }

# --- 1. throwaway keys, made with a tool binary from the unmodified tree ----------------------------------------------
step "build tool binary and make throwaway keys (A = trusted by the test binaries, B = an attacker)"
quiet_build
TOOL="$W/tool-meme-watcher"
cp "$CARGO_TARGET_DIR/release/meme-watcher" "$TOOL"
mkdir -p "$W/keys"
"$TOOL" release keygen --out "$W/keys/a.key" > "$W/keys/a.out"
"$TOOL" release keygen --out "$W/keys/b.key" > "$W/keys/b.out"
python3 - "$W/keys" <<'PY'
import json,sys
d=sys.argv[1]
def entry(f):
    t=open(f).read(); return json.loads(t[t.index('{'):])
a=entry(d+'/a.out'); b=entry(d+'/b.out')
json.dump({"schema":1,"keys":[a]},open(d+'/release-keys.json','w'),indent=2)
open(d+'/a.id','w').write(a['id']); open(d+'/b.id','w').write(b['id'])
PY
KEYA_ID="$(cat "$W/keys/a.id")"; echo "  throwaway key A id $KEYA_ID, key B id $(cat "$W/keys/b.id")"

# --- 2. two test binaries: 0.1.0 (installed) and 0.1.1 (the release), both embedding only key A -----------------------
build_copy() { # version
  local v="$1" d="$W/src-$1"
  mkdir -p "$d"
  git ls-files -z | tar --null -T - -cf - | tar -xf - -C "$d"
  cp "$W/keys/release-keys.json" "$d/data/release-keys.json"
  sed -i "0,/^version = \".*\"/s//version = \"$v\"/" "$d/Cargo.toml"
  (cd "$d" && quiet_build)
  cp "$CARGO_TARGET_DIR/release/meme-watcher" "$W/meme-watcher-$v"
}
step "build test binaries 0.1.0 and 0.1.1 (embedded key list = key A only)"
build_copy 0.1.0
build_copy 0.1.1
"$W/meme-watcher-0.1.0" --version
"$W/meme-watcher-0.1.1" --version
if git diff --quiet -- data/release-keys.json; then ok "data/release-keys.json unchanged in the work tree"; else bad "data/release-keys.json modified"; fi

# --- 3. local release server ------------------------------------------------------------------------------------------
mkdir -p "$W/srv/dl" "$W/srv/repos/eduardocruz/meme-node"
PORT="$(python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1])')"
(cd "$W/srv" && exec python3 -m http.server "$PORT" --bind 127.0.0.1 >/dev/null 2>&1) &
SRV=$!
BASE="http://127.0.0.1:$PORT"
for _ in $(seq 50); do python3 -c "import urllib.request;urllib.request.urlopen('$BASE/')" 2>/dev/null && break; sleep 0.1; done

mkrelease() { # version signing-key [min_version]  -> srv/dl/meme-watcher-<v>-<target>.tar.gz + .manifest.json + .sig
  local v="$1" key="$2" min="${3:-0.1.0}" n="meme-watcher-$1-$TARGET" s="$W/stage"
  rm -rf "$s"; mkdir -p "$s/$n"; cp "$W/meme-watcher-0.1.1" "$s/$n/meme-watcher"
  tar -C "$s" -czf "$W/srv/dl/$n.tar.gz" "$n"
  "$TOOL" release sign --key "$key" --artifact "$W/srv/dl/$n.tar.gz" --version "$v" --target "$TARGET" --min-version "$min" --out-dir "$W/srv/dl" >/dev/null
}
publish() { # versions...  -> release list JSON naming those versions' assets
  python3 - "$BASE" "$TARGET" "$W/srv/repos/eduardocruz/meme-node/releases" "$@" <<'PY'
import json,sys
base,target,out,*vs=sys.argv[1:]
rels=[]
for v in vs:
    n=f"meme-watcher-{v}-{target}.tar.gz"
    rels.append({"tag_name":"v"+v,"draft":False,"prerelease":False,"assets":[{"name":x,"browser_download_url":f"{base}/dl/{x}"} for x in (n,n+".manifest.json",n+".sig")]})
json.dump(rels,open(out,'w'))
PY
}

# --- 4. helpers -------------------------------------------------------------------------------------------------------
BIN="$W/inst/meme-watcher"
fresh() {
  rm -rf "$W/inst" "$W/home"; mkdir -p "$W/inst" "$W/home"
  cp "$W/meme-watcher-0.1.0" "$BIN"; chmod 755 "$BIN"
  SHA0="$(sha256sum "$BIN" | cut -d' ' -f1)"
}
upd() { "$BIN" update --data-dir "$W/home" --api-base "$BASE" "$@"; }
ver() { "$BIN" --version | awk '{print $2}'; }
indent() { sed 's/^/        | /'; }
LAST_RC=0; LAST_OUT=""
refused() { # description, command...  (non-zero exit or "up to date", and the installed binary must be untouched)
  local what="$1"; shift
  LAST_RC=0; LAST_OUT="$("$@" 2>&1)" || LAST_RC=$?
  echo "$LAST_OUT" | indent
  if [ "$(sha256sum "$BIN" | cut -d' ' -f1)" = "$SHA0" ] && [ "$(ver)" = 0.1.0 ] && [ ! -e "$BIN.prev" ] && [ ! -e "$BIN.new" ]; then
    ok "$what: binary untouched (0.1.0, sha unchanged, no .prev/.new), exit $LAST_RC"
  else bad "$what: the installed binary changed"; fi
}
expect_msg() { # pattern description
  if [ "$LAST_RC" != 0 ] && echo "$LAST_OUT" | grep -qiE "$1"; then ok "$2"; else bad "$2 (rc=$LAST_RC)"; fi
}

# --- (a) good signed update, then (c) rollback ------------------------------------------------------------------------
step "(a) good signed update 0.1.0 -> 0.1.1"
mkrelease 0.1.1 "$W/keys/a.key"; publish 0.1.1; fresh
upd --check | indent
upd | indent
if [ "$(ver)" = 0.1.1 ]; then ok "--version shows 0.1.1 after update"; else bad "version after update: $(ver)"; fi
if [ -x "$BIN.prev" ] && [ "$(sha256sum "$BIN.prev" | cut -d' ' -f1)" = "$SHA0" ]; then ok ".prev kept and byte-identical to the old 0.1.0 binary"; else bad ".prev missing or different"; fi
if [ ! -e "$BIN.new" ]; then ok "no leftover meme-watcher.new"; else bad "leftover .new"; fi

step "(c) rollback"
"$BIN" rollback --data-dir "$W/home" | indent
if [ "$(ver)" = 0.1.0 ] && [ "$(sha256sum "$BIN" | cut -d' ' -f1)" = "$SHA0" ]; then ok "rollback restored 0.1.0 byte for byte"; else bad "rollback did not restore 0.1.0"; fi
"$BIN" rollback --data-dir "$W/home" >/dev/null
if [ "$(ver)" = 0.1.1 ]; then ok "second rollback toggles back to 0.1.1"; else bad "toggle failed"; fi

# --- (b) refusals -----------------------------------------------------------------------------------------------------
step "(b1) tampered archive (one byte flipped after signing, same size)"
mkrelease 0.1.1 "$W/keys/a.key"; publish 0.1.1; fresh
python3 - "$W/srv/dl/meme-watcher-0.1.1-$TARGET.tar.gz" <<'PY'
import sys
p=sys.argv[1]; b=bytearray(open(p,'rb').read()); b[len(b)//2]^=1; open(p,'wb').write(b)
PY
refused "tampered archive" upd
expect_msg "sha256|hash|differ|mismatch" "refusal names the hash mismatch"

step "(b2) tampered archive, different length"
mkrelease 0.1.1 "$W/keys/a.key"; publish 0.1.1; fresh
echo x >> "$W/srv/dl/meme-watcher-0.1.1-$TARGET.tar.gz"
refused "archive with changed length" upd
expect_msg "bytes|length|size" "refusal names the length"

step "(b3) wrong-key signature (signed by throwaway key B, not embedded)"
mkrelease 0.1.1 "$W/keys/b.key"; publish 0.1.1; fresh
refused "unknown-key signature" upd
expect_msg "unknown key" "refusal says unknown key"

step "(b4) forged key id: B's signature relabelled with trusted key A's id"
mkrelease 0.1.1 "$W/keys/b.key"
python3 - "$W/srv/dl/meme-watcher-0.1.1-$TARGET.tar.gz.sig" "$KEYA_ID" <<'PY'
import json,sys
p,kid=sys.argv[1:]; j=json.load(open(p)); j["key_id"]=kid; json.dump(j,open(p,'w'))
PY
publish 0.1.1; fresh
refused "forged key id" upd
expect_msg "signature" "refusal says the signature is bad"

step "(b5) tampered manifest (different size) under the original signature"
mkrelease 0.1.1 "$W/keys/a.key"
sed -i 's/"size": *[0-9]*/"size": 1234/' "$W/srv/dl/meme-watcher-0.1.1-$TARGET.tar.gz.manifest.json"
publish 0.1.1; fresh
refused "tampered manifest" upd
expect_msg "signature" "refusal says the signature is bad"

step "(b6) downgrade: a correctly signed 0.0.9 is the newest release"
mkrelease 0.0.9 "$W/keys/a.key"; publish 0.0.9; fresh
refused "downgrade, plain update (nothing newer)" upd
if echo "$LAST_OUT" | grep -qiE "up to date|no newer|latest"; then ok "reported as up to date, 0.0.9 not installed"; else bad "unexpected message for 0.0.9"; fi
refused "downgrade, explicit --to 0.0.9" upd --to 0.0.9
expect_msg "downgrade" "explicit downgrade refused with a downgrade message"

step "(b7) min_version above the installed version"
mkrelease 0.1.1 "$W/keys/a.key" 0.1.5; publish 0.1.1; fresh
refused "min_version 0.1.5 on a 0.1.0 install" upd
expect_msg "at least" "refusal names min_version"

# --- (d) configurable release source ----------------------------------------------------------------------------------
step "(d1) release repo not found (404): actionable message, binary untouched"
mkrelease 0.1.1 "$W/keys/a.key"; publish 0.1.1; fresh
refused "missing repo via --repo" upd --repo nobody/nothing
expect_msg "release repo not found or private: nobody/nothing.*MEME_WATCHER_RELEASE_REPO.*WATCHER-RELEASES" "404 says repo, env var and doc"

step "(d2) invalid --repo value is rejected before any network access"
refused "invalid --repo" upd --repo "not a repo"
expect_msg "invalid release repo" "invalid repo refused"

step "(d3) a different repo (flag or env) is used, and its release still verifies against the embedded key"
mkdir -p "$W/srv/repos/acme/public-releases"
mv "$W/srv/repos/eduardocruz/meme-node/releases" "$W/srv/repos/acme/public-releases/releases"
refused "default repo has no releases now" upd
expect_msg "release repo not found" "default repo 404s"
upd --repo acme/public-releases | indent
if [ "$(ver)" = 0.1.1 ]; then ok "--repo acme/public-releases installed 0.1.1"; else bad "--repo install failed: $(ver)"; fi
fresh
MEME_WATCHER_RELEASE_REPO=acme/public-releases upd | indent
if [ "$(ver)" = 0.1.1 ]; then ok "MEME_WATCHER_RELEASE_REPO installed 0.1.1"; else bad "env install failed: $(ver)"; fi
fresh
MEME_WATCHER_RELEASE_REPO=nobody/nothing upd --repo acme/public-releases | indent
if [ "$(ver)" = 0.1.1 ]; then ok "--repo wins over the env variable"; else bad "flag did not beat env: $(ver)"; fi

step "(d4) a different source does not relax verification: B-signed release from the other repo refused"
mkrelease 0.1.1 "$W/keys/b.key"; fresh
refused "B-signed release from acme/public-releases" upd --repo acme/public-releases
expect_msg "unknown key" "refusal says unknown key"

echo; echo "passed $PASS, failed $FAIL"
[ "$FAIL" = 0 ]
