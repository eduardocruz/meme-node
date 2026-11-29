# Meme Watcher on Linux (headless)

`meme-watcher run` is the whole product on Linux: no GUI, no GUI libraries linked (the `tray` feature pulls GUI crates on macOS only). It follows and verifies the chain read-only and listens on 127.0.0.1 only (status JSON and the local dashboard). It never signs, publishes or serves on the 6529 network.

## Install

Build here or take a release archive (`meme-watcher-<version>-linux-<x86_64|aarch64>.tar.gz`, see WATCHER-RELEASES.md):

```sh
# from source
cargo build --release --features live --bin meme-watcher
scripts/install_linux.sh                 # user mode, no root
# from a release archive
tar xzf meme-watcher-*-linux-x86_64.tar.gz && cd meme-watcher-*-linux-x86_64 && ./install_linux.sh
```

`install_linux.sh` is idempotent (re-run to upgrade; unchanged files are left alone). Modes:

| | `--user` (default) | `--system` (root) |
|---|---|---|
| runs as | your account | dedicated unprivileged user `meme-watcher` |
| binary | `~/.local/bin/meme-watcher` | `/var/lib/meme-watcher/bin/meme-watcher` (symlink in `/usr/local/bin`) |
| unit | `~/.config/systemd/user/meme-watcher.service` | `/etc/systemd/system/meme-watcher.service` |
| state | `~/.local/state/meme-watcher` | `/var/lib/meme-watcher` |

Options: `--binary PATH`, `--no-enable` (install without starting).

For a server where you are not logged in: `sudo loginctl enable-linger $USER` (user mode), or use `--system`.

## Operate

```sh
systemctl --user status meme-watcher        # (system mode: systemctl status meme-watcher)
journalctl --user -u meme-watcher -f
meme-watcher status                         # CLI status: state, verified and finalized height, version, update available
                                            # state "needs_update" = the chain uses rules newer than this build (docs/LIGHT-MODE.md); then run:
meme-watcher update --check                 # and `meme-watcher update` + restart when a signed release is available
systemctl --user restart meme-watcher
```

## One command on a server

```sh
tar xzf meme-watcher-0.1.0-linux-x86_64.tar.gz && cd meme-watcher-0.1.0-linux-x86_64
sudo ./install_linux.sh --socks 127.0.0.1:9050 --peers /path/to/peers.txt     # as root this is --system
```

That creates the unprivileged system user `meme-watcher` (no login shell), its data dir `/var/lib/meme-watcher` (0700), installs the binary, writes and enables `meme-watcher.service` (restart on failure, `MemoryMax=500M`, the hardening below) and starts it. `--socks` and `--release-repo owner/name` (where self-update looks for releases, docs/WATCHER-RELEASES.md) are optional and written to `watcher.env`; `--peers` to `peers.txt` in the data dir (0600); the watcher is passive either way: it never signs, publishes or serves. The unit also checks for a signed update every 24 h and only records it (`meme-watcher status` shows `update_available`); it never installs by itself.

Other flags: `--dry-run` (print every step, change nothing), `--root DIR` (stage the layout under DIR, for tests), `--no-enable`, `--uninstall` (keeps the data dir and user).

Update path, run on the server whenever `meme-watcher status` shows an update (or `meme-watcher update --check`):

```sh
sudo ./install_linux.sh --update          # runs `meme-watcher update` as the service user (signature verified), then restarts the unit
# or by hand: sudo -u meme-watcher env MEME_WATCHER_HOME=/var/lib/meme-watcher meme-watcher update && sudo systemctl restart meme-watcher
# a newer archive also works: unpack it and rerun sudo ./install_linux.sh
meme-watcher rollback                     # same user/env as above, restores the previous binary
```

## The twentySix server (headless)

1. Copy the archive (or build) on the server, `./install_linux.sh --system` (or `--user` plus linger).
2. Check it from SSH: `meme-watcher status` (system mode: `sudo -u meme-watcher meme-watcher status`).
3. See the dashboard from your laptop through a tunnel; nothing is exposed publicly:
   `ssh -L 6540:127.0.0.1:6540 user@twentysix-server` then open `http://127.0.0.1:6540/`. The status JSON is `http://127.0.0.1:6540/api/status` through the same tunnel.
4. Updates: `meme-watcher update` (and `meme-watcher update --check`, `meme-watcher rollback`), see below.

## twentySix server: exact install steps (user level, no root, no secrets)

The release archive is `meme-watcher-0.1.0-linux-x86_64.tar.gz` (unsigned until the release key is on the Mac; verify the checksum instead). Replace the sha256 below with the one published next to your copy.

```sh
# on your laptop: copy the archive and its checksum to the server
scp meme-watcher-0.1.0-linux-x86_64.tar.gz meme-watcher-0.1.0-linux-x86_64.sha256 user@twentysix-server:

# on the server
sha256sum -c meme-watcher-0.1.0-linux-x86_64.sha256      # must print: OK
tar xzf meme-watcher-0.1.0-linux-x86_64.tar.gz
cd meme-watcher-0.1.0-linux-x86_64
./install_linux.sh --user                                 # binary ~/.local/bin, unit ~/.config/systemd/user, state ~/.local/state/meme-watcher
sudo loginctl enable-linger "$(id -un)"                   # keep it running after you log out (needs sudo once)
systemctl --user status meme-watcher
~/.local/bin/meme-watcher status
curl -s http://127.0.0.1:6540/api/status
```

Dashboard from your laptop: `ssh -L 6540:127.0.0.1:6540 user@twentysix-server`, then open `http://127.0.0.1:6540/`. No ports are exposed and no key or secret is involved. Without `--socks`/`--peers` (or `MEME_WATCHER_SOCKS`, `MEME_WATCHER_PEERS`, or `~/.local/state/meme-watcher/peers.txt`) the watcher stays `offline` and reports "no follower configured"; add the Tor SOCKS address and peer list, then `systemctl --user restart meme-watcher`. To upgrade, unpack a newer archive and rerun `./install_linux.sh --user`.

## Hardening and self-update

Both units (`deploy/meme-watcher.service` user, `deploy/meme-watcher.system.service` system): `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome` (read-only in user mode, full in system mode), `PrivateTmp`, `MemoryMax=500M` (no swap), empty `CapabilityBoundingSet` (no capabilities at all, ports above 1024 only), `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX` (outbound networking only, nothing else), `MemoryDenyWriteExecute`, kernel and clock protections, `UMask=0077`, `Restart=always` with a start limit. `systemd-analyze verify` is clean on both (system-mode security exposure score 3.0 OK).

The updater must replace the binary at its own path, so the unit leaves exactly two paths writable: the state directory and the directory holding the binary (`~/.local/bin` in user mode, `/var/lib/meme-watcher/bin` in system mode). The updater writes a sibling temp file and renames it over the binary (same directory, so rename works under `ProtectSystem=strict`). After a successful update the watcher exits and `Restart=always` starts the new version. If the update flow of the self-update worker needs another path (for example a rollback copy), add it to `ReadWritePaths=` in the unit.

If your kernel disallows unprivileged user namespaces, a user-mode unit with sandboxing options may fail to start with status 218 (CAPABILITIES) or 226 (NAMESPACE); use `--system`, or remove the sandboxing lines from the user unit.

## Status of this document

Checked here (Linux x86_64 sandbox): `systemd-analyze verify` on both units, `install_linux.sh --dry-run`, `--root` staging (install, rerun, uninstall) and its `watcher.env` / `peers.txt` handling, `--user` idempotency earlier, `cargo test`. Not checked: `--system` against a real systemd (useradd, enable, `--update` as the service user), and the release is not yet signed (`release.sh` runs on the Mac with the signing key). Also checked here (0.1.0 archive): `meme-watcher run` with a temporary `MEME_WATCHER_HOME`: `/api/status`, dashboard (HTTP 200), `status` and `--version` work, peak RSS about 5 MB with no follower configured (no real network, so the live follower under load is untested; the unit caps memory at 500M). Not checked here: starting under a real systemd (the sandbox has no service manager) and the aarch64 build, which needs a cross toolchain or an aarch64 host.
