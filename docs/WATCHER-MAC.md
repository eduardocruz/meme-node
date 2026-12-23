# Meme Watcher on macOS (menu-bar app)

Meme Watcher is the read-only follower and verifier. On a Mac it runs as a menu-bar app with its own icon (an eye, not the 6529 validator's icon). It never signs, publishes or serves anything on the 6529 network, and never touches the official validator, its app, its LaunchAgent or its data folder.

What it is: `Meme Watcher.app` contains two binaries.

| binary | role |
|---|---|
| `meme-watcher-tray` | the app's executable: status item, menu, starts and stops the core |
| `meme-watcher` | the watcher core (`meme-watcher run`), a child process of the tray; also the CLI (`status`, `update`, `rollback`) |

The tray polls `GET http://127.0.0.1:6540/api/status` (loopback only; port overridable with `MEME_WATCHER_PORT`). If a watcher already answers there when the app starts, the tray adopts it and does not start or kill a second one. Nothing has to be run in a terminal.

## Menu

```
Meme Watcher: Synced            (Starting / Following / Synced / Offline / Error / Needs update \u2014 new chain rules)
Latest verified height: 12345
Finalized height: 12300
Head height: 12345
Version: 0.2.0
A newer version is available: 0.3.0         (only when the self-updater found one; stays visible in every state)
First unsupported: height N, ...  (only in the Needs update state; with no signed update yet: "No newer version found yet: use Check for updates")
-----
Open dashboard                  opens http://127.0.0.1:6540/ in the default browser
Check for updates               runs `meme-watcher update --check` (override: MEME_WATCHER_UPDATE_ARGS)
Install the newer version (0.3.0)          only while an update is available: runs `meme-watcher update` (signature verified, override: MEME_WATCHER_INSTALL_ARGS), then restarts the core; restart the app afterwards to run the new tray binary
[x] Start at login              writes/removes ~/Library/LaunchAgents/org.memenode.meme-watcher.plist
-----
Quit Meme Watcher               stops the core it started
```

Icons (`assets/`, monochrome template images, black on transparent, macOS tints them for light and dark menu bars; `@1x` 22 px and `@2x` 44 px): `watcher-following` (eye, ring pupil), `watcher-synced` (eye, solid pupil), `watcher-error` (eye with slash, also used for Offline), `watcher-update` (eye with up-arrow badge). Regenerate with `python3 tools/gen_watcher_icons.py` (Pillow).

Status JSON contract the tray reads (all fields optional, unknown fields ignored): `state` (starting|following|synced|needs_update|offline|error), `version`, `verified_height`, `finalized_height`, `head_height`, `update_available` (version string or null), `dashboard_url` (only loopback URLs are honoured), `error`. `needs_update` means the chain uses rules newer than this build (unknown transaction types, record versions or rule): blocks are only partially verified or verification is stopped (docs/LIGHT-MODE.md, "Newer chain rules"); the tray then shows the update badge icon, the state line "Needs update \u2014 new chain rules", the problem and `first_unsupported_height` / `first_unsupported_reason`, and offers Install update when the self-updater has one. Aliases `latest_verified_height`, `latest_version`, `update.version` are accepted. Parser and menu model: `src/watcher_tray.rs` (unit-tested on Linux).

## Build (on the Mac)

Prerequisites: Xcode command line tools (`xcode-select --install`), Rust (`rustup`, stable, edition 2024 capable, 1.85+).

```sh
git pull origin main
cargo test --release                       # optional sanity check
scripts/package_mac_app.sh                 # builds both binaries with --features "live tray", makes dist/Meme Watcher.app + zip + tar.gz
```

Manual equivalent:

```sh
cargo build --release --features "live tray" --bin meme-watcher --bin meme-watcher-tray
```

For the other CPU: `rustup target add x86_64-apple-darwin` (or `aarch64-apple-darwin`), then `scripts/package_mac_app.sh --target x86_64-apple-darwin`. Output names are `dist/meme-watcher-<version>-macos-<aarch64|x86_64>.{zip,tar.gz}` plus a `.sha256`.

The script builds the bundle like this: `Contents/MacOS/{meme-watcher-tray,meme-watcher}`, `Contents/Resources/{AppIcon.icns,watcher-*.png}`, and an `Info.plist` with `CFBundleIdentifier org.memenode.meme-watcher`, `CFBundleExecutable meme-watcher-tray`, `LSUIElement` = true (menu-bar only, no Dock icon) and `LSMinimumSystemVersion 11.0`. It ad-hoc signs the bundle (`codesign --sign -`).

## Install and launch

```sh
scripts/package_mac_app.sh --install      # replaces /Applications/Meme Watcher.app in place; the old one is kept as a single zip, never as a second .app
open "/Applications/Meme Watcher.app"
```

The eye appears in the menu bar. First launch of an ad-hoc signed app copied from a download may need right-click, Open (Gatekeeper); a locally built app normally opens directly. Use the menu's "Start at login" to have it come back after a reboot (own LaunchAgent label `org.memenode.meme-watcher`; other agents are never listed or touched). Logs of the core: `~/Library/Logs/meme-watcher.log`.

Stop it completely: menu, Quit Meme Watcher (also stops the core). Remove: Quit, untick Start at login, delete the app; state is in the watcher's own data directory (never the validator's folder).

## Environment knobs

`MEME_WATCHER_PORT` (default 6540), `MEME_WATCHER_BIN` (core binary path, default the sibling in the bundle), `MEME_WATCHER_ARGS` (args after `run`; overrides `~/.meme-watcher/config.json`, where the core remembers `--socks`, `--peers` and `--auto-check-hours` once given and reads them on every start; default `--auto-check-hours 6`: the core checks for a signed update every 6 h and only records it), `MEME_WATCHER_UPDATE_ARGS` (default `update --check`), `MEME_WATCHER_INSTALL_ARGS` (default `update`).

## What the Mac session must verify (cannot be tested on Linux)

1. `cargo build --features tray` finishes on macOS (the tray code was type-checked for `aarch64-apple-darwin` on Linux earlier, but not linked or run; the later "Install update" handler was reviewed by hand only, the Linux sandbox cannot compile `ring` for macOS).
2. The eye icon shows in the menu bar in light and dark mode, is visibly different from the 6529 validator's, and each of the four variants appears for the matching state.
3. Menu lines match the status; "Open dashboard" opens the browser; "Check for updates" triggers the updater (confirm the CLI flags once the self-update worker's `meme-watcher update` is on main and adjust `MEME_WATCHER_UPDATE_ARGS` if it differs). With a release published that is newer than the installed build, the menu shows "Update available" and "Install update X"; installing replaces the binaries inside the .app and restarts the core. The peers file needs one row per machine (PeerId, onion3 address and the `/ip4/...` addresses, as in the spec repository's `spec/data/bootstrap.txt`) for the direct-internet fallback to work; format and how to make it: `docs/FOLLOWER.md` section 6b. Without peers/SOCKS (`~/.meme-watcher/peers.txt`, `MEME_WATCHER_SOCKS`) the state is Offline ("no follower configured") and the height lines read n/a.
4. "Start at login" creates and removes only `~/Library/LaunchAgents/org.memenode.meme-watcher.plist`; log out and in to confirm.
5. Quit stops the child `meme-watcher` process (`pgrep meme-watcher`).
6. The `.app` double-clicks and has no Dock icon; `scripts/package_mac_app.sh` completes (iconutil, sips, codesign, ditto).
