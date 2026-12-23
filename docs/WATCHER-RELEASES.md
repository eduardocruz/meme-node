# Meme Watcher: releases, install and self-update

**Meme Watcher** (`meme-watcher`) is the read-only product: a passive, non-voting follower and verifier of the 6529 chain
(docs/FOLLOWER.md). **Meme Node** is reserved for the full validator, later. The `meme-node` binary in this repository is the
development tool with all research modes; it is not what gets released.

Everything below concerns versioning and the self-update of `meme-watcher`. The rules of docs/FOLLOWER.md section 2 are
untouched: updating never starts, stops or touches any other process, never sends anything on the 6529 network, and never
reads the official validator's folders.

## 0. Platforms and archives

The packaging scripts build the per-platform archives; `scripts/release.sh` signs and publishes them (it does not rebuild). The release body is `docs/RELEASE-NOTES.md` (the operator notes: what is checked, what is not, what needs Ethereum access) under a one-line header; `release.sh` writes it to `dist/release-notes-<version>.md` and passes it with `--notes-file`.

| platform id | archive | built by | script |
|---|---|---|---|
| `macos-aarch64` (Apple silicon) | `meme-watcher-<v>-macos-aarch64.tar.gz` (+ `.zip` for humans) | Mac session | `scripts/package_mac_app.sh` |
| `macos-x86_64` | `meme-watcher-<v>-macos-x86_64.tar.gz` (+ `.zip`) | Mac session (`--target x86_64-apple-darwin`) | `scripts/package_mac_app.sh --target x86_64-apple-darwin` |
| `linux-x86_64` | `meme-watcher-<v>-linux-x86_64.tar.gz` | any x86_64 Linux (built in the sandbox) | `scripts/package_linux.sh` |
| `linux-aarch64` | `meme-watcher-<v>-linux-aarch64.tar.gz` | an aarch64 Linux host, or a cross toolchain | `scripts/package_linux.sh --target aarch64-unknown-linux-gnu` |

Each archive has a `.sha256` beside it. The macOS archives hold `Meme Watcher.app` (menu-bar app plus core, ad-hoc signed); the Linux
archives hold `meme-watcher`, `install_linux.sh` and `deploy/*.service`. Build features: Linux `live`; macOS `live tray`. The `tray`
feature adds no dependency on Linux (the GUI crates are macOS-only target dependencies). Linux aarch64 can be cross-built from x86_64 without a system toolchain: `blst` compiles C, so a C cross compiler is needed, and
`pip install ziglang` provides one (`zig cc`). Wrap it as a linker/CC script that calls `python -m ziglang cc -target aarch64-linux-gnu.2.17 "$@"`
(dropping any `--target=` argument cargo passes), then `rustup target add aarch64-unknown-linux-gnu` and
`CC_aarch64_unknown_linux_gnu=<wrapper> CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=<wrapper> AR_aarch64_unknown_linux_gnu="python -m ziglang ar"
scripts/package_linux.sh --target aarch64-unknown-linux-gnu`. (`gcc-aarch64-linux-gnu` from apt works the same way where apt can reach it.) This was
done in the sandbox (glibc 2.17 baseline, `ELF 64-bit ARM aarch64`, about 3 minutes for a clean build); the result was not run (no aarch64 CPU or qemu
there), so the first real aarch64 install is the first execution test. If `CARGO_TARGET_DIR` is set, `package_linux.sh` cannot find the binary:
use `--no-build` with `target/` pointing at it.

The platform id is the `<os>-<arch>` of the asset name **and** the manifest `target`; the binary knows its own id at build time. The
updater downloads `meme-watcher-<v>-<id>.tar.gz`, `.manifest.json` and `.sig`, and from the archive takes only `meme-watcher`
(anywhere in the archive except under `deploy/`), plus `meme-watcher-tray` when a tray binary already sits next to the running core
(the macOS app: `Meme Watcher.app/Contents/MacOS/`). Both get `.prev` copies; `rollback` restores both. After swapping inside an
`.app` the updater re-signs the bundle ad hoc (`codesign --force --deep --sign -`, best effort). Installer files and units in an
archive are never applied by the updater.

## 1. Versioning

- Semver in `Cargo.toml` (`0.1.0` first). `build.rs` embeds the git short sha and the UTC build date (`SOURCE_DATE_EPOCH` wins
  when set, for reproducible builds).
- `meme-watcher --version` prints `meme-watcher 0.1.0 (abcdef1, 2026-11-29)`. `meme-watcher status` asks the running core
  (`GET http://127.0.0.1:6540/api/status`) and prints its JSON; with none running it prints the version fields and `"state":"offline"`.
- The dashboard (`meme-watcher dashboard`) shows `v0.1.0 (sha, date)` in its header, plus the last recorded update status, and
  serves `GET /api/version` and `GET /api/status`, and a `version` field in `/api/report`. The update status is read from
  `<home>/update/status.json`; the dashboard itself never touches the network.
- `meme-watcher run` is the headless core that the menu-bar app and the systemd units start. It serves the dashboard and
  `GET /api/status` on `127.0.0.1:6540` only (`--port` / `MEME_WATCHER_PORT`), starts the follower when `--socks` and `--peers` are
  given (or `MEME_WATCHER_SOCKS`, `MEME_WATCHER_PEERS`, `<home>/peers.txt`) and the build has `--features live`, and runs the opt-in
  update checks. Status fields (the contract of `src/watcher_tray.rs`): `state` (starting|following|synced|needs_update|offline|error; `needs_update` = the chain uses rules newer than this build, see docs/LIGHT-MODE.md "Newer chain rules", with `needs_update`, `partially_verified_blocks`, `unknown_tx_blocks`, `first_unsupported_height`, `first_unsupported_reason`, `verification_stopped_at`; the self-updater is unchanged and `update_available` stays reported), `version`,
  `git_sha`, `build_date`, `target`, `verified_height` (tip that passed every hard check of the light-mode verifier), `finalized_height` (height of the
  block the FFG tracker finalized), `head_height` (fork-choice head), `head_slot`, `peer_head_slot`, `light` (the verifier's full report), `update_available`
  (version string or null), `update`, `dashboard_url`, `error`. `synced` means the tip is within 4 slots of the peer's announced head
  (docs/LIGHT-MODE.md). A build without the follower or with no peers has none of the height fields set beyond the old block-store scan.
- Home directory (`<home>`): `--data-dir` / `--home`, else `$MEME_WATCHER_HOME`, else systemd's `$STATE_DIRECTORY` (the units make it
  the only writable state path), else `~/.meme-watcher`.

## 2. What the updater does (and never does)

Commands:

| Command | Effect |
|---|---|
| `meme-watcher update --check` | Reads the GitHub release list (HTTPS, no auth), downloads the small manifest and `.sig` of the newest release for this target, verifies the signature, reports. Changes nothing but `update/status.json`. |
| `meme-watcher update` | The same, then downloads the artifact, checks size and sha256 against the signed manifest, unpacks, swaps. |
| `meme-watcher rollback` | Puts `meme-watcher.prev` back. Running it again toggles back. |
| `meme-watcher update --to X.Y.Z` | A specific version (older than the running one needs `--force`). |
| `--force` | Allows a downgrade or reinstall. It does **not** bypass the signature or `min_version`. |
| `--repo owner/name` | Release source for this run (also `$MEME_WATCHER_RELEASE_REPO`; the flag wins). See "Release source" below. |
| `--prerelease` | Also consider pre-release tags. |
| `--proxy socks5h://127.0.0.1:PORT` | Route the update traffic through a loopback proxy, for example the follower's own Tor. Only loopback proxies are accepted. |
| `meme-watcher run` or `follow ... --auto-check-hours N` | Opt in (default off). Every N hours (at least 1) it checks, logs `[update] version X is available ...`, and updates `status.json` (shown by the tray and `/api/status` as `update_available`). It installs nothing unless `--auto-update` is also given, and even then the process is not restarted: the new binary runs after you restart. `run --auto-update --exit-after-update` makes the core exit(0) after installing so a supervisor (systemd `Restart=always`) starts the new version. |

### Release source

The updater reads releases from one GitHub repository, `owner/name`. Resolution order: `--repo owner/name`, else the environment variable
`MEME_WATCHER_RELEASE_REPO`, else the compiled-in default `DEFAULT_RELEASE_REPO` in `src/update/mod.rs` (the single line to change
when releases move; currently `eduardocruz/meme-node`). The same resolution applies to the background checks of `run`/`follow
--auto-check-hours` (they read the environment variable). The macOS tray and the systemd units start `meme-watcher` as a child or with
`EnvironmentFile=watcher.env`, so a value set there reaches the core; on Linux `install_linux.sh --release-repo owner/name` writes
`MEME_WATCHER_RELEASE_REPO` into `<state>/watcher.env` (0600), and `--update` passes it on. For the tray, set `MEME_WATCHER_RELEASE_REPO`
in its environment (for example `launchctl setenv MEME_WATCHER_RELEASE_REPO owner/name`) or add `--repo owner/name` to
`MEME_WATCHER_UPDATE_ARGS` / `MEME_WATCHER_INSTALL_ARGS`.

The unauthenticated GitHub API cannot see a private repository: it answers HTTP 404, and the updater says "release repo not found or
private: owner/name ... set MEME_WATCHER_RELEASE_REPO". Publish releases from a **public** repository (a releases-only repo is enough: it
needs no source) and point the watcher at it. The source is not trusted: whatever repo is used, a release is installed only if its
manifest verifies against the release keys embedded in the binary, and the downgrade and `min_version` rules are unchanged. The only
hosts ever contacted stay `api.github.com`, `github.com` and `*.githubusercontent.com`. A hidden `--api-base` (HTTPS GitHub API or a
loopback test server) exists for `scripts/test_self_update.sh`.

Order of operations, and the guarantees:

1. Release list from `api.github.com`; tags `vMAJOR.MINOR.PATCH`; drafts and pre-releases skipped; only releases that carry this
   target's three assets are candidates. The target triple is baked in at build time (platform ids, section 0).
2. Manifest and `.sig` are downloaded first (size-capped) and the **signature is verified before anything else is trusted**:
   Ed25519 over `"meme-watcher release v1\0" || manifest bytes` (the exact file bytes), with the public keys embedded in the
   binary (`data/release-keys.json`, a list). Unsigned, bad-signature, unknown-key, revoked-key artifacts are refused; an empty
   embedded key list refuses everything.
3. Policy on the verified manifest: product `meme-watcher`; target equals this binary's; version equals the release tag;
   artifact name is `meme-watcher-<version>-<target>.tar.gz`; `min_version` is not above the installed version (when a release
   needs an intermediate install, the message says so); **anti-downgrade**: the release must be newer than the running version
   unless `--force`.
4. The artifact is downloaded to `~/.meme-watcher/update/*.part`, streamed through sha256; length must equal the signed size and the
   hash must equal the signed sha256. Interrupted, short, long or altered downloads delete the partial file and change nothing.
5. Only then is anything written next to the running binary (all of it on the same filesystem so the rename is atomic): the new binary is unpacked to `meme-watcher.new` (0755, fsync),
   the running binary is kept as `meme-watcher.prev` (hard link, or a copy), and `meme-watcher.new` is renamed over `meme-watcher`
   (one atomic rename, then the directory is synced). **Health check**: the new core is started with `--version` (10 s limit) and must report the new version; if it does not start, exits with an error, times out or reports another version, every swapped binary is put back from its `.prev` and the update fails with "the old version was put back" (status `update-failed`: "Update failed, kept the old version"). Its sha256 and version go to `update/state.json`; `rollback` refuses a
   `.prev` whose hash differs from that record.
6. It only replaces its own executable (it refuses to run an update unless the binary is called `meme-watcher`) and writes only
   in its own home (section 1; `--data-dir` to change it; the follower's path rules refuse any validator folder).
   No process is restarted or signalled.

Network and privacy: update traffic is plain HTTPS to `api.github.com`, `github.com` and GitHub's asset hosts
(`*.githubusercontent.com`) only; redirects are followed by hand and every hop is host-checked. The user agent is the generic
`meme-watcher/<version>`; no identifier of the operator, no IP or onion address, no machine id is sent. It is separate from the
6529 P2P traffic, which only ever goes through the follower's own Tor. (If `HTTPS_PROXY` is set in the environment the HTTP
client honours it; use `--proxy` with the follower's Tor port to hide your IP from GitHub as well.)

## 3. Keys

- The release signing key is an Ed25519 seed. It is **generated on the release machine (Eduardo's Mac) and never committed**:

  ```
  meme-watcher release keygen --out ~/.meme-watcher-release/release.key
  ```

  It writes the seed with mode 0600, refuses to overwrite a file, refuses any path inside a git work tree (so it cannot end up
  in a commit), and prints the public entry for `data/release-keys.json`. `*.key` and `dist/` are in `.gitignore` as a second net.
  Back the key file up offline (password manager or an encrypted drive): losing it means shipping a new key by a manual install.
- `data/release-keys.json` holds only public keys: `{"schema":1,"keys":[{"id","alg":"ed25519","public","status"}]}`. `id` is the
  first 8 bytes of sha256(public key) in hex and must match (checked at load). `status` is `active` or `revoked`.
- **Rotation**: (1) generate the new key; (2) add its public entry next to the old one and release version N signed with the **old**
  key (binaries of version N now trust both); (3) from N+1 on sign with the new key; (4) once everyone is past N, mark the old entry
  `"status": "revoked"` in a later release. A binary only ever trusts keys that were embedded when it was built, so a new key
  cannot be introduced by a release signed with a key nobody trusts yet.
- **Compromise**: revoke the key in a new release signed with a different trusted key. If no other trusted key exists, users must
  install by hand (section 4).

## 4. Install

First install is by hand, once; after that `meme-watcher update` does the rest.

**Mac (menu-bar app).** Download `meme-watcher-<version>-macos-aarch64.zip` (or `x86_64`) and its `.sha256` from
https://github.com/eduardocruz/meme-node/releases, then:

```
shasum -a 256 -c meme-watcher-0.1.0-macos-aarch64.sha256     # must say OK for the zip
unzip meme-watcher-0.1.0-macos-aarch64.zip && cp -R "Meme Watcher.app" /Applications/
xattr -dr com.apple.quarantine "/Applications/Meme Watcher.app"   # the app is ad-hoc signed, not notarised
open "/Applications/Meme Watcher.app"
```

Details of the app (menu, start at login, logs): docs/WATCHER-MAC.md. The core inside the app is
`/Applications/Meme Watcher.app/Contents/MacOS/meme-watcher` (`... update --check`, `... update`, `... rollback`). Updating needs the app
folder to be writable by you (the default for /Applications with an admin account). The first install trusts GitHub plus your own check
of the hash; every later update is signature-verified by the binary itself.

**Linux.** `tar -xzf meme-watcher-<version>-linux-x86_64.tar.gz && cd meme-watcher-<version>-linux-x86_64 && ./install_linux.sh`
(docs/WATCHER-LINUX.md). The unit may write only the binary directory and its state directory (`ReadWritePaths=`), which is exactly what
the updater needs (`meme-watcher.new`, `.prev`, `.swap` beside the binary; `update/` inside the state directory). To have the service
install verified releases and restart itself, add `--auto-check-hours 6 --auto-update --exit-after-update` to `ExecStart=` (off by default).

**Any platform, by hand.** Unpack the archive, put `meme-watcher` in a folder only you can write to, and run it.

Keep the watcher's files out of the official validator's folders and never run it from inside them.

## 5. Cutting a release (the release machine)

One-time:

1. `cargo build --release` once, then `target/release/meme-watcher release keygen --out ~/.meme-watcher-release/release.key`.
2. Put the printed public entry into `data/release-keys.json` (replace the empty list), commit **only that file**, merge to `main`.
   The binaries built from now on trust that key.

Each release:

1. Bump `version` in `Cargo.toml` (semver), commit, merge to `main`, `git pull`, clean tree.
2. Build the archives: on the Mac `scripts/package_mac_app.sh` (and `--target x86_64-apple-darwin` for Intel), on Linux
   `scripts/package_linux.sh`. They land in `dist/` (git-ignored).
3. `MEME_WATCHER_KEY=~/.meme-watcher-release/release.key scripts/release.sh` signs every
   `dist/meme-watcher-X.Y.Z-<os>-<arch>.tar.gz` (`.manifest.json` and `.sig` next to it) and prints the `gh` and REST commands. Add
   `--publish` to run `gh release create` (or `gh release upload --clobber` when the tag exists) directly. Set
   `MEME_WATCHER_MIN_VERSION` when users on older versions must install an intermediate version first.
4. Archives built on another machine (the Linux one from the sandbox) are public: copy them into `dist/` of the machine that holds the
   key and sign there. The key never travels.
4. Check: `meme-watcher update --check` on an older install reports the new version with "signature verified".

The sandbox that wrote this code cannot create the signing key, so the first release (`v0.1.0`) is created on the Mac after the
public key is committed. No tag or release exists before that.

## 6. Tests

`scripts/test_self_update.sh` (about 4 minutes, builds three times) is the end-to-end proof with real binaries. It makes two throwaway
Ed25519 keys (A trusted, B an attacker; the seeds live in a temp dir and are deleted), builds a 0.1.0 and a 0.1.1 `meme-watcher` from copies of
the tree whose `data/release-keys.json` holds only key A (the production file is never touched; there is no bypass in the binary), serves a
fake release list and assets from `python3 -m http.server` on 127.0.0.1 through the existing hidden `--api-base` loopback hook, and checks:
good update (verify, atomic swap, `--version` 0.1.1, `.prev` byte-identical to the old binary, no `.new`), `rollback` (0.1.0 byte for byte)
and its toggle; refused with the installed binary byte-identical and no `.prev`/`.new`: archive with one flipped byte (sha256 mismatch),
archive with a different length, signature by unknown key B, B's signature relabelled with A's key id (bad signature), manifest edited under the
original signature (bad signature), downgrade (0.0.9 newest: reported up to date; `--to 0.0.9`: "refusing downgrade"), and `min_version` above the
installed version. Last run: 22 of 22 passed. Key check: `7709b0c8b8d9517b` is the first 8 bytes of sha256 of the public key
`72bab8ea...f5a6` in `data/release-keys.json` (the same rule `sign::key_id` enforces at load).

The Rust tests are separate:

`cargo test --release` (`tests/watcher_update.rs`) runs the updater against a local fake release server on 127.0.0.1 with throwaway
test keys: good update, rollback and toggle, bad signature, tampered manifest, unknown and revoked key, empty key list, wrong sha,
wrong length, downgrade refused (and `--force`), `min_version`, interrupted download, download host outside GitHub, tampered
`.prev`, `--version` format, `release keygen`/`sign` round trip (0600, no overwrite, refuses a git work tree, refuses an open key
file). It opens no connection other than loopback.

## 7. What people read (plain language)

`update/status.json` carries a `plain` sentence for the menu and the dashboard: "You're up to date (version X).", "A newer version is available (X). To get it, choose "Install update" in the menu bar app (or run `meme-watcher update`), then restart Meme Watcher.", "Updating...", "Updated to version X. Restart Meme Watcher to use it.", "Went back to the previous version. Restart Meme Watcher to use it.", "Update failed, kept the old version (reason).", "Couldn't check: <plain reason>. Nothing was changed." The states are `up-to-date`, `available`, `updating`, `installed`, `rolled-back`, `update-failed`, `check-failed`.

The dashboard has a "Check for update" button (0.3.8) that calls `GET /api/update-check`. That route runs the same check as `meme-watcher update --check` (network read of the public release list, nothing installed), records the outcome in `update/status.json`, and always answers JSON with a `plain` sentence, the UTC time of the check and, on a failure, the raw error in `detail`. The page shows the sentence and "Last checked ..." next to the button, disables the button while it runs and shows a plain failure for a network error, a non-JSON answer or a 2 minute timeout. Failure reasons (`plain_reason` in `src/update/mod.rs`) read like: "the place where updates are published could not be found (it does not exist or is not public), so no update has been published for this version yet" (HTTP 404), "this computer could not reach the update server, check that you are online", "the update on offer is not signed by a key this version trusts, so it was refused", "the update server is limiting requests right now" (403/429). The menu bar's "Check for updates" starts the same check in the background and discards its output; its result shows in the menu and the dashboard from `status.json`.

## 7b. What is needed for updates to really work (state on 2026-12-23)

What the Watcher does today: it asks `https://api.github.com/repos/eduardocruz/meme-node/releases` **without any login** (`DEFAULT_RELEASE_REPO` in `src/update/mod.rs`; override with `MEME_WATCHER_RELEASE_REPO=owner/name` or `--repo`). Facts checked against GitHub:

- `eduardocruz/meme-node` is **private**. The anonymous API answers HTTP 404 for a private repository, so every check on a user's Mac fails with "release repo not found or private". The updater never sends a token and must not (a token on a user's machine is a secret).
- The repo has **one** release, `v0.1.0` (29 Nov 2026), with signed archives for linux-x86_64, linux-aarch64, macos-aarch64 and macos-x86_64. It was signed by key `7709b0c8b8d9517b`, which is the key embedded in `data/release-keys.json`, so signature checking works end to end. Nothing newer than 0.1.0 has been published, so even with a public repo a Watcher on 0.3.x would say "up to date" (it is already past 0.1.0) and a Watcher on 0.1.0 would only see 0.1.0.

To make updates real, all of these are needed:

1. **A public place to publish.** Either make `eduardocruz/meme-node` public (this exposes the whole source and history) or, better, create a small public releases-only repository (for example `eduardocruz/meme-watcher-releases`, no source) and change `DEFAULT_RELEASE_REPO` to it in one line (a new Watcher version is needed for the default to change; already installed copies can be pointed there with `MEME_WATCHER_RELEASE_REPO` in the tray's environment or `~/.meme-watcher`'s `MEME_WATCHER_UPDATE_ARGS --repo`). The repo is not trusted for security, only for hosting: release keys decide what is installed.
2. **A signed release per version**, tag `vX.Y.Z`, not a draft or pre-release, carrying for each target the three assets `meme-watcher-X.Y.Z-<target>.tar.gz`, `.tar.gz.manifest.json` and `.tar.gz.sig` (targets: `macos-aarch64`, `macos-x86_64`, `linux-x86_64`, `linux-aarch64`). The manifest is JSON (`schema` 1, `product` `meme-watcher`, `version`, `target`, `artifact`, `sha256`, `size`, `min_version`, `created`). The `.sig` is JSON `{"alg":"ed25519","key_id","sig"}` where `sig` is Ed25519 over `"meme-watcher release v1\0" || exact manifest bytes`. Built and signed with `scripts/package_mac_app.sh` (on the Mac) then `MEME_WATCHER_KEY=<key file> scripts/release.sh --publish` (section 5).
3. **The signing key.** The private key (seed) for `7709b0c8b8d9517b` lives only on Eduardo's release Mac (`~/.meme-watcher-release/release.key`, mode 0600, never in a repository, never in this sandbox). If it is lost, a new key must be added to `data/release-keys.json` and shipped by a manual install (section 3 rotation rules). Releases that are not signed by an embedded, non-revoked key are refused.
4. **A version newer than what people run.** The release version must be above the installed one (anti-downgrade), and `min_version` must not be above it.

Decisions only Eduardo can take (nothing here has been done, and this change publishes nothing, creates no repo and touches no key):

- Approve **where releases live**: make `eduardocruz/meme-node` public, or approve creating a public releases-only repo (and the one-line default change).
- Approve **publishing a signed release** (for example 0.3.8): he runs the build, signs it with his key on his Mac and publishes (`release.sh --publish`). This is the first public release since 0.1.0 and is visible to anyone.
- Approve **use of the signing key** for that release (the key never leaves his Mac; nobody else signs).
- Say whether he wants **automatic checks** left on (default every 6 hours, only records, never installs) and whether installs stay manual ("Install update" in the menu).

## 8. Audit of the requirements (0.2.0)

| Requirement | Where |
|---|---|
| signature and sha256 verified before the install is touched | manifest signature (Ed25519, embedded keys) in `check`, size and sha256 of the download in `apply_inner`, before any file beside the binary is written |
| temp download, atomic swap, previous kept | `update/*.part`, then `<bin>.new` renamed over the binary, previous kept as `<bin>.prev` (same directory: the rename is atomic; `rollback` restores it) |
| post-swap health check, automatic rollback | `health_check` after the swap (section 2) |
| interrupted or failed update leaves the old version | interrupted download, wrong sha, wrong size, bad signature, unknown key, failed swap and failed health check all leave the old binary byte for byte (tests) |
| no downgrade, no other platform | anti-downgrade and `min_version` in `check`; manifest `product` and `target` must equal this binary's |
| package size under 500 MB | updater cap `MAX_ARTIFACT` is 300 MB; measured: linux-x86_64 0.2.0 archive 2.6 MB (built here with `package_linux.sh --no-build`), published 0.1.0 archives 4.0 to 4.9 MB; the macOS archive can only be built on a Mac |
