#!/usr/bin/env bash
# Install Meme Watcher on Linux as a systemd service. Idempotent: run it again to upgrade the unit or binary.
#
#   scripts/install_linux.sh [--user|--system] [--binary PATH] [--no-enable]
#
#   --user    (default) no root: binary in ~/.local/bin, unit in ~/.config/systemd/user, state in ~/.local/state/meme-watcher
#   --system  needs root: dedicated user "meme-watcher", binary in /var/lib/meme-watcher/bin, unit in /etc/systemd/system
#   --binary  the meme-watcher binary to install (default: meme-watcher next to this script, or ../target/release/meme-watcher)
#   --no-enable  install only; do not enable or start
#
# Self-update works under the hardened unit because the binary sits in the one directory the unit may write
# (see deploy/*.service). Once installed, `meme-watcher update` replaces that file and the service restarts itself.
set -euo pipefail

mode=user; bin=""; enable=1
while [ $# -gt 0 ]; do
  case "$1" in
    --user) mode=user ;;
    --system) mode=system ;;
    --binary) bin="${2:?--binary needs a path}"; shift ;;
    --no-enable) enable=0 ;;
    -h|--help) sed -n '2,13p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
  shift
done

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"  # repo scripts/ dir, or the unpacked release archive root
if [ -z "$bin" ]; then
  for c in "$here/meme-watcher" "$here/../target/release/meme-watcher"; do [ -x "$c" ] && bin="$c" && break; done
fi
[ -n "$bin" ] && [ -x "$bin" ] || { echo "no meme-watcher binary found; build it (cargo build --release --features live --bin meme-watcher) or pass --binary PATH" >&2; exit 1; }
[ "$(uname -s)" = Linux ] || { echo "this installer is for Linux; on macOS see docs/WATCHER-MAC.md" >&2; exit 1; }
command -v systemctl >/dev/null || { echo "systemd is required (systemctl not found)" >&2; exit 1; }
unit_src_dir="$here/deploy"
[ -f "$unit_src_dir/meme-watcher.service" ] || unit_src_dir="$here/../deploy"
[ -f "$unit_src_dir/meme-watcher.service" ] || { echo "cannot find deploy/meme-watcher.service" >&2; exit 1; }

# Install a file only if it differs (idempotent), via temp + rename so a running binary is never half-written.
put() { # src dst mode
  if [ -f "$2" ] && cmp -s "$1" "$2"; then echo "unchanged: $2"; return; fi
  install -m "$3" "$1" "$2.new" && mv -f "$2.new" "$2" && echo "installed: $2"
}

if [ "$mode" = user ]; then
  [ "$(id -u)" -ne 0 ] || { echo "--user mode is for a normal account; use --system as root" >&2; exit 1; }
  mkdir -p "$HOME/.local/bin" "$HOME/.config/systemd/user" "$HOME/.local/state/meme-watcher"
  put "$bin" "$HOME/.local/bin/meme-watcher" 0755
  put "$unit_src_dir/meme-watcher.service" "$HOME/.config/systemd/user/meme-watcher.service" 0644
  systemctl --user daemon-reload || [ "$enable" = 0 ] || exit 1
  if [ "$enable" = 1 ]; then
    systemctl --user enable --now meme-watcher.service
    systemctl --user restart meme-watcher.service
  fi
  cat <<EOF

Meme Watcher installed (user mode).
  status : systemctl --user status meme-watcher    |   ~/.local/bin/meme-watcher status
  logs   : journalctl --user -u meme-watcher -f
  start/stop: systemctl --user start|stop meme-watcher   (enable/disable for boot)
  keep it running when you are logged out (servers):  sudo loginctl enable-linger "$(id -un)"
  dashboard: it listens on 127.0.0.1 only; from your laptop: ssh -L 6540:127.0.0.1:6540 <server>  then open http://127.0.0.1:6540/
  updates: ~/.local/bin/meme-watcher update   (or rollback); the unit may write only ~/.local/bin and its state dir
EOF
else
  [ "$(id -u)" -eq 0 ] || { echo "--system needs root (try sudo)" >&2; exit 1; }
  id meme-watcher >/dev/null 2>&1 || useradd --system --home-dir /var/lib/meme-watcher --shell /usr/sbin/nologin meme-watcher
  install -d -o meme-watcher -g meme-watcher -m 0700 /var/lib/meme-watcher
  install -d -o meme-watcher -g meme-watcher -m 0755 /var/lib/meme-watcher/bin
  put "$bin" /var/lib/meme-watcher/bin/meme-watcher 0755
  chown meme-watcher:meme-watcher /var/lib/meme-watcher/bin/meme-watcher
  put "$unit_src_dir/meme-watcher.system.service" /etc/systemd/system/meme-watcher.service 0644
  ln -sf /var/lib/meme-watcher/bin/meme-watcher /usr/local/bin/meme-watcher
  systemctl daemon-reload || [ "$enable" = 0 ] || exit 1
  if [ "$enable" = 1 ]; then
    systemctl enable --now meme-watcher.service
    systemctl restart meme-watcher.service
  fi
  cat <<EOF

Meme Watcher installed (system mode, user "meme-watcher").
  status : systemctl status meme-watcher    |   sudo -u meme-watcher meme-watcher status
  logs   : journalctl -u meme-watcher -f
  dashboard: 127.0.0.1 only; from your laptop: ssh -L 6540:127.0.0.1:6540 <server>  then open http://127.0.0.1:6540/
  updates: sudo -u meme-watcher meme-watcher update   (the binary is owned by the service user)
EOF
fi
