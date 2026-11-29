#!/usr/bin/env bash
# Install, update or remove Meme Watcher on Linux as a systemd service. Idempotent: run it again to upgrade.
#
#   sudo ./install_linux.sh                 one command for a server: dedicated user, state dir, unit, enable + start
#   ./install_linux.sh --user               no root: your account, user unit (add: sudo loginctl enable-linger $USER)
#
#   --system     (default when run as root) dedicated unprivileged user "meme-watcher", binary in /var/lib/meme-watcher/bin,
#                unit /etc/systemd/system/meme-watcher.service, state /var/lib/meme-watcher
#   --user       (default when not root) binary ~/.local/bin, unit ~/.config/systemd/user, state ~/.local/state/meme-watcher
#   --binary PATH  the meme-watcher binary to install (default: next to this script, or ../target/release/meme-watcher)
#   --socks ADDR   Tor SOCKS5 address of the follower's own Tor (e.g. 127.0.0.1:9050), written to <state>/watcher.env (0600)
#   --release-repo OWNER/NAME  where self-update looks for signed releases (written to <state>/watcher.env as MEME_WATCHER_RELEASE_REPO;
#                  default: compiled into the binary). Releases must still verify against the embedded release keys.
#   --peers FILE   dial list, copied to <state>/peers.txt (0600)
#   --update     do not reinstall: run `meme-watcher update` (signed release, verified) as the service user, then restart
#   --uninstall  stop and remove the unit and binary; the state directory and the user are kept (remove by hand to purge)
#   --no-enable  install only; do not enable or start
#   --dry-run    print what would be done, change nothing
#   --root DIR   stage the system layout under DIR (no useradd, chown or systemctl); for packaging and tests
#
# Passive only: the service follows and verifies the chain read-only and listens on 127.0.0.1:6540. It never signs,
# publishes or serves. Self-update works under the hardened unit because the binary sits in the one directory the unit
# may write besides its state (see deploy/*.service).
set -euo pipefail

mode=""; bin=""; enable=1; dry=0; root=""; action=install; socks=""; peers=""; relrepo=""
while [ $# -gt 0 ]; do
  case "$1" in
    --user) mode=user ;;
    --system) mode=system ;;
    --binary) bin="${2:?--binary needs a path}"; shift ;;
    --socks) socks="${2:?--socks needs host:port}"; shift ;;
    --release-repo) relrepo="${2:?--release-repo needs owner/name}"; shift ;;
    --peers) peers="${2:?--peers needs a file}"; shift ;;
    --update) action=update ;;
    --uninstall) action=uninstall ;;
    --no-enable) enable=0 ;;
    --dry-run) dry=1 ;;
    --root) root="${2:?--root needs a directory}"; mode=system; enable=0; shift ;;
    -h|--help) sed -n '2,24p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
  shift
done
[ -n "$mode" ] || { if [ "$(id -u)" -eq 0 ]; then mode=system; else mode=user; fi; }
[ -z "$relrepo" ] || [[ "$relrepo" =~ ^[0-9A-Za-z._-]+/[0-9A-Za-z._-]+$ ]] || { echo "--release-repo must look like owner/name" >&2; exit 2; }
[ -z "$socks" ] || [[ "$socks" =~ ^[0-9A-Za-z._:-]+:[0-9]+$ ]] || { echo "--socks must look like 127.0.0.1:9050" >&2; exit 2; }

# Run a command, or only print it with --dry-run.
x() { if [ "$dry" = 1 ]; then printf 'DRY: %s\n' "$*"; else "$@"; fi; }
# Is this a real system-mode run (root, no staging dir)?
real_system() { [ "$mode" = system ] && [ -z "$root" ]; }

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"  # repo scripts/ dir, or the unpacked release archive root
[ "$(uname -s)" = Linux ] || { echo "this installer is for Linux; on macOS see docs/WATCHER-MAC.md" >&2; exit 1; }
if [ -z "$root" ] && [ "$dry" = 0 ]; then
  command -v systemctl >/dev/null || { echo "systemd is required (systemctl not found)" >&2; exit 1; }
fi
if [ "$mode" = system ] && [ -z "$root" ] && [ "$dry" = 0 ] && [ "$(id -u)" -ne 0 ]; then echo "--system needs root (try sudo)" >&2; exit 1; fi
if [ "$mode" = user ] && [ "$(id -u)" -eq 0 ]; then echo "--user mode is for a normal account; run without it as root for the system install" >&2; exit 1; fi

if [ "$mode" = user ]; then
  bindir="$HOME/.local/bin"; unitdir="$HOME/.config/systemd/user"; state="$HOME/.local/state/meme-watcher"
  unit_name=meme-watcher.service; unit_file=meme-watcher.service; sc=(systemctl --user); own=""
else
  bindir="$root/var/lib/meme-watcher/bin"; unitdir="$root/etc/systemd/system"; state="$root/var/lib/meme-watcher"
  unit_name=meme-watcher.service; unit_file=meme-watcher.system.service; sc=(systemctl); own="meme-watcher"
fi
target_bin="$bindir/meme-watcher"

# The home the service uses is its state dir; the CLI must be pointed at the same one (the unit gets it from systemd).
run_cli() { # args...
  local renv=""
  # The service reads watcher.env via systemd; a hand-run CLI does not, so pass the release repo on from it.
  if [ -r "$state/watcher.env" ]; then renv="$(sed -n 's/^MEME_WATCHER_RELEASE_REPO=//p' "$state/watcher.env" | tail -1)"; fi
  [ -z "${MEME_WATCHER_RELEASE_REPO:-}" ] && [ -n "$renv" ] && export MEME_WATCHER_RELEASE_REPO="$renv"
  if [ "$mode" = system ]; then
    if command -v runuser >/dev/null; then x runuser -u meme-watcher -- env ${MEME_WATCHER_RELEASE_REPO:+MEME_WATCHER_RELEASE_REPO="$MEME_WATCHER_RELEASE_REPO"} MEME_WATCHER_HOME=/var/lib/meme-watcher /var/lib/meme-watcher/bin/meme-watcher "$@"
    else x sudo -u meme-watcher env ${MEME_WATCHER_RELEASE_REPO:+MEME_WATCHER_RELEASE_REPO="$MEME_WATCHER_RELEASE_REPO"} MEME_WATCHER_HOME=/var/lib/meme-watcher /var/lib/meme-watcher/bin/meme-watcher "$@"; fi
  else x env MEME_WATCHER_HOME="$state" "$target_bin" "$@"; fi
}

if [ "$action" = update ]; then
  [ -x "$target_bin" ] || [ "$dry" = 1 ] || { echo "not installed at $target_bin; install first" >&2; exit 1; }
  run_cli update
  x "${sc[@]}" restart "$unit_name"
  echo "updated; check with: meme-watcher status"
  exit 0
fi

if [ "$action" = uninstall ]; then
  if [ -z "$root" ]; then x "${sc[@]}" disable --now "$unit_name" || true; fi
  x rm -f "$unitdir/$unit_name" "$target_bin" "$target_bin.prev"
  [ "$mode" = system ] && x rm -f /usr/local/bin/meme-watcher
  if [ -z "$root" ]; then x "${sc[@]}" daemon-reload || true; fi
  echo "removed the unit and binary. State kept in $state (delete it, and for system mode 'userdel meme-watcher', to purge)."
  exit 0
fi

if [ -z "$bin" ]; then
  for c in "$here/meme-watcher" "$here/../target/release/meme-watcher"; do [ -x "$c" ] && bin="$c" && break; done
fi
[ -n "$bin" ] && [ -x "$bin" ] || { echo "no meme-watcher binary found; build it (cargo build --release --features live --bin meme-watcher) or pass --binary PATH" >&2; exit 1; }
unit_src_dir="$here/deploy"
[ -f "$unit_src_dir/$unit_file" ] || unit_src_dir="$here/../deploy"
[ -f "$unit_src_dir/$unit_file" ] || { echo "cannot find deploy/$unit_file" >&2; exit 1; }

# Install a file only if it differs (idempotent), via temp + rename so a running binary is never half-written.
put() { # src dst mode
  if [ -f "$2" ] && cmp -s "$1" "$2"; then echo "unchanged: $2"; return; fi
  if [ "$dry" = 1 ]; then echo "DRY: install $1 -> $2 (mode $3)"; return; fi
  install -m "$3" "$1" "$2.new" && mv -f "$2.new" "$2" && echo "installed: $2"
}
chown_if_real() { if real_system; then x chown "$@"; fi; }

if real_system; then
  if ! id meme-watcher >/dev/null 2>&1; then x useradd --system --home-dir /var/lib/meme-watcher --shell /usr/sbin/nologin meme-watcher; fi
  x install -d -o meme-watcher -g meme-watcher -m 0700 /var/lib/meme-watcher
  x install -d -o meme-watcher -g meme-watcher -m 0755 /var/lib/meme-watcher/bin
else
  x mkdir -p "$bindir" "$unitdir" "$state"
  [ "$mode" = user ] || x chmod 0700 "$state"
fi
[ "$dry" = 1 ] || mkdir -p "$unitdir"

put "$bin" "$target_bin" 0755
chown_if_real meme-watcher:meme-watcher "$target_bin"
put "$unit_src_dir/$unit_file" "$unitdir/$unit_name" 0644

# Optional follower configuration, kept in the state dir (0600, readable only by the service user).
if [ -n "$socks" ] || [ -n "$relrepo" ]; then
  envtxt=""
  [ -z "$socks" ] || envtxt+="MEME_WATCHER_SOCKS=$socks"$'\n'
  [ -z "$relrepo" ] || envtxt+="MEME_WATCHER_RELEASE_REPO=$relrepo"$'\n'
  if [ "$dry" = 1 ]; then echo "DRY: write $state/watcher.env (${envtxt//$'\n'/ })"
  else umask 077; printf '%s' "$envtxt" > "$state/watcher.env"; chown_if_real meme-watcher:meme-watcher "$state/watcher.env"; echo "wrote $state/watcher.env"; fi
fi
if [ -n "$peers" ]; then
  [ -f "$peers" ] || { echo "peers file not found: $peers" >&2; exit 1; }
  put "$peers" "$state/peers.txt" 0600
  chown_if_real meme-watcher:meme-watcher "$state/peers.txt"
fi

if [ -z "$root" ]; then
  x "${sc[@]}" daemon-reload || [ "$enable" = 0 ] || exit 1
  if [ "$enable" = 1 ]; then
    x "${sc[@]}" enable --now "$unit_name"
    x "${sc[@]}" restart "$unit_name"
  fi
fi
if [ "$mode" = system ] && [ -z "$root" ]; then x ln -sf /var/lib/meme-watcher/bin/meme-watcher /usr/local/bin/meme-watcher; fi

if [ "$mode" = user ]; then
  cat <<EOF

Meme Watcher installed (user mode).
  status : systemctl --user status meme-watcher    |   ~/.local/bin/meme-watcher status
  logs   : journalctl --user -u meme-watcher -f
  start/stop: systemctl --user start|stop meme-watcher   (enable/disable for boot)
  keep it running when you are logged out (servers):  sudo loginctl enable-linger "$(id -un)"
  dashboard: it listens on 127.0.0.1 only; from your laptop: ssh -L 6540:127.0.0.1:6540 <server>  then open http://127.0.0.1:6540/
  updates: ./install_linux.sh --user --update   (or ~/.local/bin/meme-watcher update; rollback with 'meme-watcher rollback')
EOF
else
  cat <<EOF

Meme Watcher installed (system mode, user "meme-watcher", state $state).
  status : systemctl status meme-watcher    |   meme-watcher status
  logs   : journalctl -u meme-watcher -f
  dashboard: 127.0.0.1 only; from your laptop: ssh -L 6540:127.0.0.1:6540 <server>  then open http://127.0.0.1:6540/
  follower: without --socks/--peers (or $state/watcher.env and peers.txt) it reports "offline: no follower configured"
  updates: sudo ./install_linux.sh --system --update   (runs 'meme-watcher update' as the service user, then restarts)
  remove : sudo ./install_linux.sh --uninstall
EOF
fi
