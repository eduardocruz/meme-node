# Meme Watcher release artifact matrix

Section to merge into `docs/WATCHER-RELEASES.md` (the self-update worker's document) when both are on main; kept in its own file until then so the two do not collide. The packaging scripts below produce the per-platform archives; signing, the manifest and publishing stay in the self-update worker's `scripts/release.sh`, which should take these archives as its inputs rather than rebuilding.

| platform | archive | built by | script |
|---|---|---|---|
| macOS aarch64 (Apple silicon) | `meme-watcher-<v>-macos-aarch64.zip` / `.tar.gz` | Mac session | `scripts/package_mac_app.sh` |
| macOS x86_64 | `meme-watcher-<v>-macos-x86_64.zip` / `.tar.gz` | Mac session (`--target x86_64-apple-darwin`) | `scripts/package_mac_app.sh --target x86_64-apple-darwin` |
| Linux x86_64 | `meme-watcher-<v>-linux-x86_64.tar.gz` | any x86_64 Linux (built in the sandbox) | `scripts/package_linux.sh` |
| Linux aarch64 | `meme-watcher-<v>-linux-aarch64.tar.gz` | an aarch64 Linux host, or an x86_64 host with a cross toolchain | `scripts/package_linux.sh --target aarch64-unknown-linux-gnu` |

Each archive has a `.sha256` beside it. The macOS archives hold `Meme Watcher.app` (tray + core, ad-hoc signed); the Linux archives hold `meme-watcher`, `install_linux.sh` and `deploy/*.service`. Features: Linux `live`; macOS `live tray`. The `tray` feature adds no dependency on Linux (the GUI crates are macOS-only target dependencies).

Self-update asset names: the updater should pick the asset by `<os>-<arch>` suffix (`macos-aarch64`, `macos-x86_64`, `linux-x86_64`, `linux-aarch64`) taken from `std::env::consts::{OS, ARCH}`. For macOS, an updater replaces the core binary `Meme Watcher.app/Contents/MacOS/meme-watcher` (and the tray binary beside it) inside the installed app, so the zip's inner layout is part of the contract.

Linux aarch64 status: not built here. The sandbox is x86_64 with no `aarch64-linux-gnu-gcc`; the Rust target is installable but `blst` compiles C and needs the cross C compiler. Cross recipe: `sudo apt install gcc-aarch64-linux-gnu`, `rustup target add aarch64-unknown-linux-gnu`, then `CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc scripts/package_linux.sh --target aarch64-unknown-linux-gnu`.
