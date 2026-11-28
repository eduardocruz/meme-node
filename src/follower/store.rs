//! The follower's own data directory: blocks it fetched and verified, raw responses, and a redacted session log.
//!
//! Hard refusals (docs/FOLLOWER.md sections 2 and 3): a path with a `keys`, `signer` or `secrets` component, or inside the
//! operator's `6529-validator` folder (which also covers the validator's `tor` directory), is never opened, listed or created.
//! The follower's OWN `<data-dir>/tor` is a different directory and is fine. Data dir and peer file must also sit outside any
//! git work tree, so nothing live (addresses, raw captures) can be committed by accident.
//!
//! This module has no network code.
use super::blocks::BlockMessage;
use super::check::Verdict;
use super::policy::{forbidden_path, redact, DATA_SUBDIRS};
use crate::hash::*;
use anyhow::{bail, ensure, Context, Result};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Directory name of the official validator's data folder (`.../Application Support/6529-validator`).
pub const VALIDATOR_DIR: &str = "6529-validator";

pub fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

fn lexical_refusal(p: &Path) -> Option<String> {
    let s = p.to_string_lossy();
    if forbidden_path(&s) {
        return Some("it has a keys, signer or secrets component".into());
    }
    if s.split(['/', '\\']).any(|c| c.eq_ignore_ascii_case(VALIDATOR_DIR)) {
        return Some("it is inside the validator's own data folder (including its tor directory)".into());
    }
    None
}

/// Resolve symlinks of the longest existing prefix, then re-append the rest.
fn resolve(p: &Path) -> PathBuf {
    let mut rest = Vec::new();
    let mut cur = p.to_path_buf();
    loop {
        if let Ok(c) = fs::canonicalize(&cur) {
            return rest.iter().rev().fold(c, |a, r: &std::ffi::OsString| a.join(r));
        }
        match (cur.file_name().map(|n| n.to_os_string()), cur.parent().map(|x| x.to_path_buf())) {
            (Some(n), Some(par)) => {
                rest.push(n);
                cur = par;
            }
            _ => return p.to_path_buf(),
        }
    }
}

/// Refuse any path the follower must never touch. Checked on the path as given and on its symlink-resolved form.
pub fn guard_path(p: &Path) -> Result<()> {
    for q in [p.to_path_buf(), resolve(p)] {
        if let Some(why) = lexical_refusal(&q) {
            bail!("refusing path {}: {why}", redact(&p.display().to_string()));
        }
    }
    Ok(())
}

/// Refuse a path that sits inside a git work tree (a `.git` entry in any ancestor).
pub fn outside_git(p: &Path) -> Result<()> {
    let r = resolve(p);
    for a in r.ancestors().skip(1) {
        ensure!(!a.join(".git").exists(), "refusing {}: it sits inside a git work tree, keep live data outside any repository", p.display());
    }
    Ok(())
}

pub fn hex_short(b: &[u8]) -> String {
    hex::encode(&b[..8.min(b.len())])
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Verified,
    Unsigned,
}

pub struct DataDir {
    pub root: PathBuf,
}

impl DataDir {
    pub fn open(root: &Path) -> Result<Self> {
        guard_path(root)?;
        outside_git(root)?;
        for d in DATA_SUBDIRS {
            fs::create_dir_all(root.join(d)).with_context(|| format!("creating {d} under the data dir"))?;
        }
        for d in ["blocks", "unsigned", "raw", "gossip"] {
            fs::create_dir_all(root.join("chain").join(d))?;
        }
        Ok(Self { root: fs::canonicalize(root)? })
    }
    pub fn chain(&self) -> PathBuf {
        self.root.join("chain")
    }
    pub fn log_dir(&self) -> PathBuf {
        self.root.join("log")
    }
    pub fn p2p(&self) -> PathBuf {
        self.root.join("p2p")
    }
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, bytes)?;
    fs::rename(&tmp, path)?;
    Ok(())
}

/// Blocks on disk: `chain/blocks/<height:012>-<root8>.bin` (verified) and `chain/unsigned/...` (structure and body root fine,
/// proposer key unknown). Content is the raw gossip-form block message.
pub struct BlockStore {
    chain: PathBuf,
    /// Highest stored (height, root) over both kinds.
    top: Option<(u64, B32)>,
}

impl BlockStore {
    pub fn open(d: &DataDir) -> Result<Self> {
        let mut s = Self { chain: d.chain(), top: None };
        for kind in [Kind::Verified, Kind::Unsigned] {
            for e in fs::read_dir(s.dir(kind))? {
                let name = e?.file_name().to_string_lossy().to_string();
                if let Some((h, _)) = name.strip_suffix(".bin").and_then(|n| n.split_once('-')) {
                    if let Ok(h) = h.parse::<u64>() {
                        // The root is read back from the file when it is the new top.
                        if s.top.is_none_or(|(t, _)| h > t) {
                            let raw = fs::read(s.dir(kind).join(&name))?;
                            let m = BlockMessage::parse(&raw).with_context(|| format!("stored block {h} does not parse"))?;
                            s.top = Some((h, m.root));
                        }
                    }
                }
            }
        }
        Ok(s)
    }

    fn dir(&self, k: Kind) -> PathBuf {
        self.chain.join(match k {
            Kind::Verified => "blocks",
            Kind::Unsigned => "unsigned",
        })
    }

    pub fn top(&self) -> Option<(u64, B32)> {
        self.top
    }

    /// Store a block that passed `check_block` (`Verified` or `NoKey`). A `Bad` block is refused here as well.
    pub fn put(&mut self, m: &BlockMessage, raw: &[u8], v: &Verdict) -> Result<Kind> {
        let kind = match v {
            Verdict::Verified => Kind::Verified,
            Verdict::NoKey => Kind::Unsigned,
            Verdict::Bad(why) => bail!("refusing to store a block that failed verification: {why}"),
        };
        let name = format!("{:012}-{}.bin", m.header.height, hex_short(&m.root));
        write_atomic(&self.dir(kind).join(name), raw)?;
        if self.top.is_none_or(|(t, _)| m.header.height >= t) {
            self.top = Some((m.header.height, m.root));
        }
        Ok(kind)
    }

    /// Raw `chain-blocks` / `chain-status` response frames, kept as captures (public chain data).
    pub fn put_raw(&self, label: &str, bytes: &[u8]) -> Result<PathBuf> {
        let p = self.chain.join("raw").join(format!("{}-{label}.bin", now_ms()));
        write_atomic(&p, bytes)?;
        Ok(p)
    }

    pub fn put_gossip(&self, topic: &str, id: &[u8], bytes: &[u8]) -> Result<()> {
        let p = self.chain.join("gossip").join(format!("{}-{topic}-{}.bin", now_ms(), hex::encode(id)));
        write_atomic(&p, bytes)
    }

    pub fn count(&self, k: Kind) -> usize {
        fs::read_dir(self.dir(k)).map(|d| d.count()).unwrap_or(0)
    }
}

/// Session log: one line per event, `unix_ms text`, redacted on the way in. Also echoed to stderr.
pub struct SessionLog {
    file: fs::File,
    pub echo: bool,
}

impl SessionLog {
    pub fn open(d: &DataDir, name: &str) -> Result<Self> {
        let p = d.log_dir().join(format!("{name}-{}.log", now_ms()));
        Ok(Self { file: fs::OpenOptions::new().create_new(true).append(true).open(p)?, echo: true })
    }
    pub fn line(&mut self, text: &str) {
        let l = format!("{} {}", now_ms(), redact(text));
        if self.echo {
            eprintln!("{l}");
        }
        let _ = writeln!(self.file, "{l}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("meme-follow-test-{name}-{}-{}", std::process::id(), now_ms()));
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn refuses_secret_and_validator_paths() {
        for bad in [
            "/home/u/Library/Application Support/6529-validator",
            "/home/u/Library/Application Support/6529-validator/tor",
            "/home/u/Library/Application Support/6529-validator/chain",
            "/x/keys/follower",
            "/x/signer",
            "/x/a/secrets/b",
        ] {
            assert!(guard_path(Path::new(bad)).is_err(), "{bad}");
            assert!(DataDir::open(Path::new(bad)).is_err(), "{bad}");
        }
        assert!(guard_path(Path::new("/home/u/.meme-follower/tor")).is_ok());
        assert!(guard_path(Path::new("/home/u/.meme-follower")).is_ok());
    }

    #[test]
    fn refuses_symlink_into_validator_dir() {
        let base = tmp("symlink");
        let v = base.join("6529-validator");
        fs::create_dir_all(&v).unwrap();
        let link = base.join("innocent");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&v, &link).unwrap();
        #[cfg(unix)]
        assert!(guard_path(&link.join("x")).is_err());
        fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn refuses_inside_git_tree() {
        let base = tmp("git");
        fs::create_dir_all(base.join(".git")).unwrap();
        assert!(DataDir::open(&base.join("data")).is_err());
        assert!(outside_git(&base.join("peers.txt")).is_err());
        fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn store_roundtrip_and_top() {
        let base = tmp("store");
        let d = DataDir::open(&base.join("f")).unwrap();
        for s in DATA_SUBDIRS {
            assert!(d.root.join(s).is_dir());
        }
        let mut st = BlockStore::open(&d).unwrap();
        assert!(st.top().is_none());
        let raws = super::super::check::tests_dump();
        let m = BlockMessage::parse(&raws[8]).unwrap();
        assert!(st.put(&m, &raws[8], &Verdict::Bad("x")).is_err());
        assert_eq!(st.put(&m, &raws[8], &Verdict::Verified).unwrap(), Kind::Verified);
        assert_eq!(st.top(), Some((m.header.height, m.root)));
        let m2 = BlockMessage::parse(&raws[9]).unwrap();
        st.put(&m2, &raws[9], &Verdict::NoKey).unwrap();
        // Reopen: the top is found again across both directories.
        let st2 = BlockStore::open(&d).unwrap();
        assert_eq!(st2.top(), Some((m2.header.height, m2.root)));
        assert_eq!((st2.count(Kind::Verified), st2.count(Kind::Unsigned)), (1, 1));
        fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn log_is_redacted() {
        let base = tmp("log");
        let d = DataDir::open(&base.join("f")).unwrap();
        let mut l = SessionLog::open(&d, "t").unwrap();
        l.echo = false;
        l.line("dial /onion3/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:6529 ip 10.1.2.3");
        let f = fs::read_dir(d.log_dir()).unwrap().next().unwrap().unwrap().path();
        let t = fs::read_to_string(f).unwrap();
        assert!(t.contains("<onion>") && t.contains("<ip>") && !t.contains("10.1.2.3"));
        fs::remove_dir_all(&base).ok();
    }
}
