# Meme Watcher: releases, install and self-update

**Meme Watcher** (`meme-watcher`) is the read-only product: a passive, non-voting follower and verifier of the 6529 chain
(docs/FOLLOWER.md). **Meme Node** is reserved for the full validator, later. The `meme-node` binary in this repository is the
development tool with all research modes; it is not what gets released.

Everything below concerns versioning and the self-update of `meme-watcher`. The rules of docs/FOLLOWER.md section 2 are
untouched: updating never starts, stops or touches any other process, never sends anything on the 6529 network, and never
reads the official validator's folders.

## 1. Versioning

- Semver in `Cargo.toml` (`0.1.0` first). `build.rs` embeds the git short sha and the UTC build date (`SOURCE_DATE_EPOCH` wins
  when set, for reproducible builds).
- `meme-watcher --version` prints `meme-watcher 0.1.0 (abcdef1, 2026-11-29)`. `meme-watcher status` prints the same as JSON
  (`product`, `version`, `git_sha`, `build_date`, `target`).
- The dashboard (`meme-watcher dashboard`) shows `v0.1.0 (sha, date)` in its header, plus the last recorded update status, and
  serves `GET /api/version` (also `/api/status`, and a `version` field in `/api/report`). The status is read from
  `~/.meme-watcher/update/status.json`; the dashboard itself never touches the network.

## 2. What the updater does (and never does)

Commands:

| Command | Effect |
|---|---|
| `meme-watcher update --check` | Reads the GitHub release list (HTTPS, no auth), downloads the small manifest and `.sig` of the newest release for this target, verifies the signature, reports. Changes nothing but `update/status.json`. |
| `meme-watcher update` | The same, then downloads the artifact, checks size and sha256 against the signed manifest, unpacks, swaps. |
| `meme-watcher rollback` | Puts `meme-watcher.prev` back. Running it again toggles back. |
| `meme-watcher update --to X.Y.Z` | A specific version (older than the running one needs `--force`). |
| `--force` | Allows a downgrade or reinstall. It does **not** bypass the signature or `min_version`. |
| `--prerelease` | Also consider pre-release tags. |
| `--proxy socks5h://127.0.0.1:PORT` | Route the update traffic through a loopback proxy, for example the follower's own Tor. Only loopback proxies are accepted. |
| `meme-watcher follow ... --auto-check-hours N` | Opt in (default off). Every N hours (at least 1) it checks, logs `[update] version X is available ...`, and updates `status.json`. It installs nothing unless `--auto-update` is also given, and even then it never restarts the process: the new binary runs after you restart. |

Order of operations, and the guarantees:

1. Release list from `api.github.com`; tags `vMAJOR.MINOR.PATCH`; drafts and pre-releases skipped; only releases that carry this
   target's three assets are candidates. The target triple is baked in at build time (`aarch64-apple-darwin`,
   `x86_64-apple-darwin`, `x86_64-unknown-linux-gnu`).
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
5. Only then is anything written next to the running binary: the new binary is unpacked to `meme-watcher.new` (0755, fsync),
   the running binary is kept as `meme-watcher.prev` (hard link, or a copy), and `meme-watcher.new` is renamed over `meme-watcher`
   (one atomic rename, then the directory is synced). Its sha256 and version go to `update/state.json`; `rollback` refuses a
   `.prev` whose hash differs from that record.
6. It only replaces its own executable (it refuses to run an update unless the binary is called `meme-watcher`) and writes only
   in its own home `~/.meme-watcher` (`--data-dir` to change it; the follower's path rules refuse any validator folder).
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

## 4. Install on the Mac

First install is by hand, once; after that `meme-watcher update` does the rest.

1. Pick the release at https://github.com/eduardocruz/meme-node/releases and the asset for the Mac:
   `meme-watcher-<version>-aarch64-apple-darwin.tar.gz` (Apple silicon) or `...-x86_64-apple-darwin.tar.gz` (Intel), plus its
   `.manifest.json` and `.sig`.
2. Verify the hash against the manifest (the manifest is signed; the first install trusts GitHub plus your own check):
   ```
   shasum -a 256 meme-watcher-0.1.0-aarch64-apple-darwin.tar.gz
   grep sha256 meme-watcher-0.1.0-aarch64-apple-darwin.tar.gz.manifest.json
   ```
   The two hashes must be equal. The signature is checked by the binary itself on every later update; for the first install you can
   also build from the tagged commit and compare.
3. Install:
   ```
   mkdir -p ~/.meme-watcher/bin
   tar -xzf meme-watcher-0.1.0-aarch64-apple-darwin.tar.gz -C ~/.meme-watcher/bin
   xattr -d com.apple.quarantine ~/.meme-watcher/bin/meme-watcher 2>/dev/null || true
   ~/.meme-watcher/bin/meme-watcher --version
   ```
   (The binary is not notarised. Removing the quarantine flag on a file you verified is expected. Keep it in a folder only you
   can write to, since the updater replaces it.)
4. Run it: `~/.meme-watcher/bin/meme-watcher dashboard` or `... follow --socks 127.0.0.1:PORT --peers FILE --auto-check-hours 6`
   (live builds only, docs/FOLLOWER.md section 6). Check for updates any time with `~/.meme-watcher/bin/meme-watcher update --check`.
5. Keep `~/.meme-watcher/bin` out of `PATH` shared with the official validator's tools, and never place the watcher's files inside
   the validator's data folder.

## 5. Cutting a release (the release machine)

One-time:

1. `cargo build --release` once, then `target/release/meme-watcher release keygen --out ~/.meme-watcher-release/release.key`.
2. Put the printed public entry into `data/release-keys.json` (replace the empty list), commit **only that file**, merge to `main`.
   The binaries built from now on trust that key.

Each release:

1. Bump `version` in `Cargo.toml` (semver), commit, merge to `main`, `git pull`, clean tree.
2. `MEME_WATCHER_KEY=~/.meme-watcher-release/release.key scripts/release.sh`
   builds with `--release --locked`, packs `dist/vX.Y.Z/meme-watcher-X.Y.Z-<target>.tar.gz`, signs it (manifest and `.sig` next to
   it) and prints the `gh` and REST commands. Add `--publish` to run `gh release create` (or `gh release upload --clobber` when the
   tag exists) directly. Set `MEME_WATCHER_MIN_VERSION` when users on older versions must install an intermediate version first.
3. Each target is built and signed on a machine of that architecture (the Mac does `aarch64-apple-darwin`; an Intel Mac or a CI job
   does `x86_64-apple-darwin`; Linux does `x86_64-unknown-linux-gnu`) and uploaded with `gh release upload vX.Y.Z ...` to the same
   release.
4. Check: `meme-watcher update --check` on an older install reports the new version with "signature verified".

The sandbox that wrote this code cannot create the signing key, so the first release (`v0.1.0`) is created on the Mac after the
public key is committed. No tag or release exists before that.

## 6. Tests

`cargo test --release` (`tests/watcher_update.rs`) runs the updater against a local fake release server on 127.0.0.1 with throwaway
test keys: good update, rollback and toggle, bad signature, tampered manifest, unknown and revoked key, empty key list, wrong sha,
wrong length, downgrade refused (and `--force`), `min_version`, interrupted download, download host outside GitHub, tampered
`.prev`, `--version` format, `release keygen`/`sign` round trip (0600, no overwrite, refuses a git work tree, refuses an open key
file). It opens no connection other than loopback.
