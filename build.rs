//! Embeds the git short sha, the build date (UTC, honours SOURCE_DATE_EPOCH) and the target triple, for
//! `meme-watcher --version`, the dashboard header and the JSON status.
#![allow(dead_code)]
include!("src/civil.rs");

fn main() {
    let sha = std::process::Command::new("git")
        .args(["rev-parse", "--short=7", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .unwrap_or_else(|| "unknown".into());
    let secs = std::env::var("SOURCE_DATE_EPOCH")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or_else(|| std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0));
    println!("cargo:rustc-env=MEME_GIT_SHA={sha}");
    println!("cargo:rustc-env=MEME_BUILD_DATE={}", ymd(secs));
    println!("cargo:rustc-env=MEME_TARGET={}", std::env::var("TARGET").unwrap_or_else(|_| "unknown".into()));
    println!("cargo:rerun-if-changed=build.rs");
    // the short sha must follow the checkout: every commit or checkout touches these (without them a rebuild kept the old sha)
    println!("cargo:rerun-if-changed=.git/HEAD");
    println!("cargo:rerun-if-changed=.git/logs/HEAD");
    println!("cargo:rerun-if-changed=src/civil.rs");
    println!("cargo:rerun-if-env-changed=SOURCE_DATE_EPOCH");
    // Re-run when HEAD moves (works for normal checkouts and worktrees).
    for p in ["HEAD", "refs/heads"] {
        if let Ok(o) = std::process::Command::new("git").args(["rev-parse", "--git-path", p]).output() {
            if o.status.success() {
                println!("cargo:rerun-if-changed={}", String::from_utf8_lossy(&o.stdout).trim());
            }
        }
    }
}
