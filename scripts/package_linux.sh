#!/usr/bin/env bash
# Build the Linux release archive: dist/meme-watcher-<version>-linux-<arch>.tar.gz (+ .sha256)
#
#   scripts/package_linux.sh [--target x86_64-unknown-linux-gnu|aarch64-unknown-linux-gnu] [--features live] [--no-build]
#
# Contents: meme-watcher, install_linux.sh, deploy/*.service. Unpack and run ./install_linux.sh (see docs/WATCHER-LINUX.md).
# aarch64 from an x86_64 host needs a cross toolchain (gcc-aarch64-linux-gnu plus
# CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc and CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc,
# because blst compiles C); without one, build on an aarch64 machine instead.
# The self-updater's release script (scripts/release.sh, docs/WATCHER-RELEASES.md) signs and publishes the archives.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

target=""; features="live"; build=1
while [ $# -gt 0 ]; do
  case "$1" in
    --target) target="${2:?}"; shift ;;
    --features) features="${2:?}"; shift ;;
    --no-build) build=0 ;;
    -h|--help) sed -n '2,11p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
  shift
done
version="$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)"
case "${target:-$(uname -m)}" in aarch64*|arm64) arch=aarch64 ;; x86_64*) arch=x86_64 ;; *) echo "unknown arch" >&2; exit 1 ;; esac
tflag=(); out=target/release
if [ -n "$target" ]; then tflag=(--target "$target"); out="target/$target/release"; fi
[ "$build" = 0 ] || cargo build --release ${tflag[@]+"${tflag[@]}"} --features "$features" --bin meme-watcher
[ -x "$out/meme-watcher" ] || { echo "missing $out/meme-watcher" >&2; exit 1; }

name="meme-watcher-${version}-linux-${arch}"
stage="$(mktemp -d)/$name"; mkdir -p "$stage/deploy" dist
cp "$out/meme-watcher" "$stage/"
cp scripts/install_linux.sh "$stage/"
cp deploy/meme-watcher.service deploy/meme-watcher.system.service "$stage/deploy/"
tar -C "$(dirname "$stage")" -czf "dist/$name.tar.gz" "$name"
(cd dist && sha256sum "$name.tar.gz" > "$name.sha256")
ls -l "dist/$name".*
