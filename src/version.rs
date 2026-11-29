//! Build identity and semver handling for Meme Watcher (docs/WATCHER-RELEASES.md).
use anyhow::{bail, Result};
use serde_json::{json, Value};
use std::cmp::Ordering;

pub const PRODUCT: &str = "meme-watcher";
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const GIT_SHA: &str = env!("MEME_GIT_SHA");
pub const BUILD_DATE: &str = env!("MEME_BUILD_DATE");
pub const TARGET: &str = env!("MEME_TARGET");
/// What clap prints after the program name: `0.1.0 (abcdef1, 2026-11-29)`.
pub const CLAP_VERSION: &str = concat!(env!("CARGO_PKG_VERSION"), " (", env!("MEME_GIT_SHA"), ", ", env!("MEME_BUILD_DATE"), ")");

/// Release platform id used in asset names and manifests: `macos-aarch64`, `macos-x86_64`, `linux-x86_64`, `linux-aarch64`.
pub fn platform() -> String {
    let os = if std::env::consts::OS == "macos" { "macos" } else { std::env::consts::OS };
    format!("{os}-{}", std::env::consts::ARCH)
}

/// `meme-watcher 0.1.0 (abcdef1, 2026-11-29)`.
pub fn long() -> String {
    format!("{PRODUCT} {CLAP_VERSION}")
}

/// Generic user agent for update traffic: no operator identity.
pub fn user_agent() -> String {
    format!("{PRODUCT}/{VERSION}")
}

pub fn info_json() -> Value {
    json!({"product": PRODUCT, "version": VERSION, "git_sha": GIT_SHA, "build_date": BUILD_DATE, "target": TARGET})
}

/// Strict semver `MAJOR.MINOR.PATCH[-pre][+build]` (no leading zeros, no `v` prefix).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Semver {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub pre: Vec<String>,
}

impl Semver {
    pub fn parse(s: &str) -> Result<Self> {
        let core = s.split('+').next().unwrap_or("");
        let (nums, pre) = match core.split_once('-') {
            Some((a, b)) => (a, Some(b)),
            None => (core, None),
        };
        let parts: Vec<&str> = nums.split('.').collect();
        if parts.len() != 3 {
            bail!("not a semver version: {s:?}");
        }
        let mut n = [0u64; 3];
        for (i, p) in parts.iter().enumerate() {
            if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) || (p.len() > 1 && p.starts_with('0')) {
                bail!("not a semver version: {s:?}");
            }
            n[i] = p.parse().map_err(|_| anyhow::anyhow!("not a semver version: {s:?}"))?;
        }
        let pre = match pre {
            None => vec![],
            Some(p) => {
                let ids: Vec<String> = p.split('.').map(str::to_string).collect();
                if ids.iter().any(|i| i.is_empty() || !i.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')) {
                    bail!("not a semver version: {s:?}");
                }
                ids
            }
        };
        Ok(Self { major: n[0], minor: n[1], patch: n[2], pre })
    }
    pub fn is_prerelease(&self) -> bool {
        !self.pre.is_empty()
    }
}

impl std::fmt::Display for Semver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)?;
        if !self.pre.is_empty() {
            write!(f, "-{}", self.pre.join("."))?;
        }
        Ok(())
    }
}

impl Ord for Semver {
    fn cmp(&self, o: &Self) -> Ordering {
        (self.major, self.minor, self.patch).cmp(&(o.major, o.minor, o.patch)).then_with(|| match (self.pre.is_empty(), o.pre.is_empty()) {
            (true, true) => Ordering::Equal,
            (true, false) => Ordering::Greater,
            (false, true) => Ordering::Less,
            (false, false) => {
                for (a, b) in self.pre.iter().zip(&o.pre) {
                    let c = match (a.parse::<u64>(), b.parse::<u64>()) {
                        (Ok(x), Ok(y)) => x.cmp(&y),
                        (Ok(_), Err(_)) => Ordering::Less,
                        (Err(_), Ok(_)) => Ordering::Greater,
                        _ => a.cmp(b),
                    };
                    if c != Ordering::Equal {
                        return c;
                    }
                }
                self.pre.len().cmp(&o.pre.len())
            }
        })
    }
}
impl PartialOrd for Semver {
    fn partial_cmp(&self, o: &Self) -> Option<Ordering> {
        Some(self.cmp(o))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn semver_order() {
        let v = |s: &str| Semver::parse(s).unwrap();
        assert!(v("0.1.0") < v("0.1.1"));
        assert!(v("0.9.0") < v("0.10.0"));
        assert!(v("1.0.0-rc.1") < v("1.0.0"));
        assert!(v("1.0.0-alpha") < v("1.0.0-alpha.1"));
        assert!(v("1.0.0-2") < v("1.0.0-alpha"));
        assert_eq!(v("1.2.3+build5").to_string(), "1.2.3");
        for bad in ["1.2", "01.2.3", "v1.2.3", "1.2.3.4", "a.b.c", "", "1.2.3-"] {
            assert!(Semver::parse(bad).is_err(), "{bad}");
        }
        assert!(Semver::parse(VERSION).is_ok());
    }
    #[test]
    fn long_format() {
        let l = long();
        assert!(l.starts_with("meme-watcher "), "{l}");
        assert!(l.contains(VERSION) && l.ends_with(')'), "{l}");
    }
}
