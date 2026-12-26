//! The handle corrections (rule version 13, import kind 3; docs/EXECUTOR.md 16i): the "Handle fixes v1" file gives an identity back the handle the identity move left it without, as
//! a first HANDLE_CLAIM writes it (`Handle[h]` = (p, CLAIMED, tau, 0), `Principal[p].handle` = h), only when the identity is ACTIVE with no handle and the handle is free or RESERVED up to
//! tau. The unit's gates and writes re-express the official `chain-exec/src/import/handle_fix.rs` (Apache-2.0, v0.31.18; nothing copied); the file layout is `chain-tx/src/handle_fix.rs`.
//! The cursor `013c` = tag | fileHash | count | next | startMs | doneHeight, written by the block that runs the units (block 66,391 of the real chain: the first block of rule 13, one entry).
//! The file (52 bytes for the one entry of the real chain) is private-folder data like the identities file: `MEME_HANDLE_FIXES_FILE`, or `handleFixes-<keccak256>` beside `MEME_IDENTITIES_FILE`
//! (the genesis folder); it is never committed and nothing here prints an entry.
use crate::exec::rec::{Handle, Principal, W};
use crate::hash::B32;
use std::sync::OnceLock;

pub struct Fixes {
    pub hash: B32,
    pub entries: Vec<(B32, String)>,
}

static FIXES: OnceLock<Option<Fixes>> = OnceLock::new();

/// Parse a Handle fixes v1 file (exact CE, rules 1 to 4 of 4.7 are the file's own checks and are not repeated: the hash authenticates it).
pub fn parse(b: &[u8]) -> Option<Vec<(B32, String)>> {
    if b.len() < 8 || b[0..2] != 0x411Eu16.to_be_bytes() || b[2..4] != 1u16.to_be_bytes() {
        return None;
    }
    let n = u32::from_be_bytes(b[4..8].try_into().ok()?) as usize;
    let (mut o, mut out) = (8usize, Vec::with_capacity(n));
    for _ in 0..n {
        let p: B32 = b.get(o..o + 32)?.try_into().ok()?;
        let l = u32::from_be_bytes(b.get(o + 32..o + 36)?.try_into().ok()?) as usize;
        let h = String::from_utf8(b.get(o + 36..o + 36 + l)?.to_vec()).ok()?;
        out.push((p, h));
        o += 36 + l;
    }
    (o == b.len()).then_some(out)
}

/// Load the file once (`execute` calls it at start); `None` when no file is given. A file whose keccak256 is not the one in its name is ignored.
pub fn load_from_env() {
    let _ = FIXES.get_or_init(|| {
        let mut cands: Vec<std::path::PathBuf> = vec![];
        if let Ok(p) = std::env::var("MEME_HANDLE_FIXES_FILE") {
            cands.push(p.into());
        }
        if let Some(d) = std::env::var_os(crate::import_file::ENV).and_then(|p| std::path::Path::new(&p).parent().map(|d| d.to_path_buf())) {
            if let Ok(rd) = std::fs::read_dir(d) {
                cands.extend(rd.filter_map(|e| e.ok().map(|e| e.path())).filter(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with("handleFixes-"))));
            }
        }
        for p in cands {
            let Ok(bytes) = std::fs::read(&p) else { continue };
            let hash = crate::hash::k(&[&bytes]);
            if let Some(entries) = parse(&bytes) {
                eprintln!("[execute] handle fixes file loaded: {} entries, keccak256 {}", entries.len(), hex::encode(hash));
                return Some(Fixes { hash, entries });
            }
        }
        None
    });
}

/// The Watcher's way in (`light::exec_check`): look beside the identities file the folders hold (`import_file::locate`, `~/.meme-watcher/genesis`) and at `MEME_HANDLE_FIXES_FILE`, and keep the file only when one
/// parses. Unlike `load_from_env` it never settles on "no file": it can be called again until a file is there. True when a file is held.
pub fn load_from_dirs(dirs: &[std::path::PathBuf]) -> bool {
    if FIXES.get().is_some_and(|f| f.is_some()) {
        return true;
    }
    let mut cands: Vec<std::path::PathBuf> = vec![];
    if let Some(p) = std::env::var_os("MEME_HANDLE_FIXES_FILE").filter(|p| !p.is_empty()) {
        cands.push(p.into());
    }
    if let Some(d) = crate::import_file::locate(dirs).and_then(|p| p.parent().map(|d| d.to_path_buf())) {
        if let Ok(rd) = std::fs::read_dir(d) {
            cands.extend(rd.filter_map(|e| e.ok().map(|e| e.path())).filter(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with("handleFixes-"))));
        }
    }
    for p in cands {
        let Ok(bytes) = std::fs::read(&p) else { continue };
        let hash = crate::hash::k(&[&bytes]);
        if let Some(entries) = parse(&bytes) {
            return FIXES.set(Some(Fixes { hash, entries })).is_ok() || loaded().is_some();
        }
    }
    false
}


/// The keccak256 of the "Handle fixes v1" file the schedule names for rule 13's import (the name of the file in the genesis folder is `handleFixes-<this, lowercase hex>`).
pub const FILE_HASH_HEX: &str = "9c1ab6f08df09b9337fefe5f5df421f533caac703e9261d2b1059c47bf196d4e";
const MAGIC: [u8; 4] = [0x41, 0x1e, 0, 1];

pub fn file_hash() -> B32 {
    hex::decode(FILE_HASH_HEX).ok().and_then(|v| v.try_into().ok()).expect("FILE_HASH_HEX is 32 bytes of hex")
}

/// The file's name in the genesis folder.
pub fn file_name() -> String {
    format!("handleFixes-{FILE_HASH_HEX}")
}

/// The length of a Handle fixes v1 file that starts at `b[0]`, by walking its entries (`None` when `b` does not hold one).
fn skim(b: &[u8]) -> Option<usize> {
    if b.len() < 8 || b[0..4] != MAGIC {
        return None;
    }
    let n = u32::from_be_bytes(b[4..8].try_into().ok()?) as usize;
    let mut o = 8usize;
    for _ in 0..n {
        let l = u32::from_be_bytes(b.get(o + 32..o + 36)?.try_into().ok()?) as usize;
        if l > 15 {
            return None;
        }
        o = o.checked_add(36 + l)?;
        b.get(..o)?;
    }
    Some(o)
}

/// Every place in `bin` (an official release binary) where the file with keccak256 `want` sits: (offset, length). The magic bytes find the candidates, the walk gives the length, the hash decides.
pub fn find_in(bin: &[u8], want: &B32) -> Vec<(usize, usize)> {
    let (mut out, mut at) = (vec![], 0usize);
    while let Some(i) = bin[at..].windows(4).position(|w| w == MAGIC) {
        let o = at + i;
        if let Some(n) = skim(&bin[o..]) {
            if crate::hash::k(&[&bin[o..o + n]]) == *want {
                out.push((o, n));
            }
        }
        at = o + 1;
    }
    out
}

/// True when `p` or a folder above it holds a `.git`: the file must never be written into a repository.
fn inside_git_repo(p: &std::path::Path) -> bool {
    let abs = std::fs::canonicalize(p.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(std::path::Path::new("."))).unwrap_or_else(|_| p.to_path_buf());
    abs.ancestors().any(|a| a.join(".git").exists())
}

/// Cut the file out of the official release binary at `bin` (read only, the binary is never run) into `out`: mode 600, never inside a git repository, never over an existing file, and `bin` itself must not be a path
/// inside a repository either. Returns (offset, length, copies found). Prints nothing about the content.
pub fn extract(bin: &std::path::Path, out: &std::path::Path) -> anyhow::Result<(usize, usize, usize)> {
    use anyhow::{bail, Context};
    if inside_git_repo(out) {
        bail!("{} is inside a git repository: the handle fixes file must never be committed; give a path outside every repository (for example ~/.meme-watcher/genesis/{})", out.display(), file_name());
    }
    if inside_git_repo(bin) {
        bail!("{} is inside a git repository: give the installed official app's binary, not a repository copy", bin.display());
    }
    if out.exists() {
        bail!("{} exists already: nothing is overwritten", out.display());
    }
    let b = std::fs::read(bin).with_context(|| format!("reading {}", bin.display()))?;
    let want = file_hash();
    let found = find_in(&b, &want);
    let Some(&(o, n)) = found.first() else {
        bail!("no copy of the file with keccak256 {FILE_HASH_HEX} in {} ({} bytes): is it a 0.31.6 or later official release binary?", bin.display(), b.len());
    };
    if let Some(d) = out.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(d)?;
    }
    let mut f = {
        let mut oo = std::fs::OpenOptions::new();
        oo.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut oo, 0o600);
        oo.open(out).with_context(|| format!("creating {}", out.display()))?
    };
    std::io::Write::write_all(&mut f, &b[o..o + n])?;
    Ok((o, n, found.len()))
}

/// Checks a Handle fixes file: its keccak256 is the schedule's and it parses. Returns the entry count (no entry is printed).
pub fn check_file(path: &std::path::Path) -> anyhow::Result<usize> {
    use anyhow::{bail, Context};
    let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    if crate::hash::k(&[&bytes]) != file_hash() {
        bail!("{} does not have keccak256 {FILE_HASH_HEX}: it is not the handle fixes file rule 13 names", path.display());
    }
    parse(&bytes).map(|e| e.len()).ok_or_else(|| anyhow::anyhow!("{} has the right hash but does not parse as a Handle fixes v1 file", path.display()))
}

/// The genesis folder's copy: `~/.meme-watcher/genesis/handleFixes-<hash>`.
pub fn default_path() -> std::path::PathBuf {
    std::path::PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join(".meme-watcher").join("genesis").join(file_name())
}

/// The command `handle-fixes-check` (`meme-node` and `meme-watcher`): with `--extract-from <official validator binary>` it first cuts the file out (read only, never run; `--out` default `default_path()`), then it checks
/// the file (`--file`, else the extracted one, else `MEME_HANDLE_FIXES_FILE`, else `default_path()`). Prints counts and the hash only, never an entry. Exit code 0 on success, 1 on a failure, 2 when no file is found.
pub fn run_check(file: Option<std::path::PathBuf>, extract_from: Option<std::path::PathBuf>, out: Option<std::path::PathBuf>) -> i32 {
    let mut file = file;
    if let Some(bin) = extract_from {
        let out = out.unwrap_or_else(default_path);
        match extract(&bin, &out) {
            Ok((at, n, copies)) => println!("extracted {n} bytes from offset {at} of the binary ({copies} copy/copies with the schedule's hash); written to {} (mode 600)", out.display()),
            Err(e) => {
                eprintln!("handle-fixes-check: {e:#}");
                return 1;
            }
        }
        file = Some(out);
    }
    let file = file.or_else(|| std::env::var_os("MEME_HANDLE_FIXES_FILE").filter(|p| !p.is_empty()).map(Into::into)).unwrap_or_else(default_path);
    if !file.is_file() {
        eprintln!("no handle fixes file at {}: give --file, or --extract-from <the official validator binary> (docs/FOLLOWER.md, \"The handle fixes file\")", file.display());
        return 2;
    }
    match check_file(&file) {
        Ok(n) => {
            println!("file keccak256 equals the schedule's handle fixes hash {FILE_HASH_HEX}; {n} entr{} (none printed)", if n == 1 { "y" } else { "ies" });
            0
        }
        Err(e) => {
            eprintln!("handle-fixes-check: {e:#}");
            1
        }
    }
}

/// Where the Watcher looks for it: `MEME_HANDLE_FIXES_FILE`, else `handleFixes-<hash>` in the genesis folder next to the identities file.
pub const MISSING_PLAIN: &str = "Block 66,391 needs one small private file that is not on this computer yet (the handle corrections of rule 13). Copy it out of the official 6529 Validator app, read only, with: meme-watcher handle-fixes-check --extract-from <the official app's validator file> --out ~/.meme-watcher/genesis/handleFixes-9c1ab6f08df09b9337fefe5f5df421f533caac703e9261d2b1059c47bf196d4e (docs/FOLLOWER.md says where that file is). Then restart the Watcher and the checker goes on from this block.";

pub fn loaded() -> Option<&'static Fixes> {
    FIXES.get().and_then(|f| f.as_ref())
}

/// The block's import step: the first block under rule 13 (no cursor yet) runs every unit of the file at block time `tau_ms`. Returns the rows to write. `height` is the block's height (the cursor's doneHeight).
pub fn step(fx: &Fixes, get: &dyn Fn(&[u8]) -> Option<Vec<u8>>, height: u64, tau_ms: u64) -> Vec<(Vec<u8>, Option<Vec<u8>>)> {
    let ck = key(0x013c, &[]);
    if get(&ck).is_some() {
        return vec![];
    }
    let mut ops: Vec<(Vec<u8>, Option<Vec<u8>>)> = vec![];
    let mut local: std::collections::BTreeMap<Vec<u8>, Vec<u8>> = Default::default();
    let read = |k: &[u8], local: &std::collections::BTreeMap<Vec<u8>, Vec<u8>>| local.get(k).cloned().or_else(|| get(k));
    for (p, h) in &fx.entries {
        let pk = key(0x0101, &[p]);
        let Some(mut pr) = read(&pk, &local).and_then(|v| Principal::dec(&v)) else { continue };
        if pr.status != 1 || !pr.handle.is_empty() {
            continue;
        }
        let hk = crate::exec::h1xx::handle_key(h);
        match read(&hk, &local).and_then(|v| Handle::dec(&v)) {
            None => {}
            Some(r) if r.status == 2 && r.reserved_until <= tau_ms => {}
            Some(_) => continue,
        }
        let claimed = Handle { principal: *p, status: 1, since: tau_ms, reserved_until: 0 }.enc();
        pr.handle = h.clone();
        let pv = pr.enc();
        local.insert(hk.clone(), claimed.clone());
        local.insert(pk.clone(), pv.clone());
        ops.push((hk, Some(claimed)));
        ops.push((pk, Some(pv)));
    }
    let n = fx.entries.len() as u64;
    ops.push((ck, Some(W::rec(0x013c).raw(&fx.hash).u64(n).u64(n).u64(tau_ms).u64(height).done())));
    ops
}

pub fn key(fam: u16, parts: &[&[u8]]) -> Vec<u8> {
    let mut k = fam.to_be_bytes().to_vec();
    for p in parts {
        k.extend_from_slice(p);
    }
    k
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_file_layout_round_trips() {
        let mut b = vec![0x41, 0x1e, 0, 1, 0, 0, 0, 1];
        b.extend([7u8; 32]);
        b.extend(3u32.to_be_bytes());
        b.extend(b"abc");
        assert_eq!(parse(&b), Some(vec![([7u8; 32], "abc".to_string())]));
        b.push(0);
        assert_eq!(parse(&b), None);
    }

    #[test]
    fn find_in_cuts_the_file_with_the_wanted_hash_out_of_a_binary_and_extract_refuses_repo_paths() {
        let mut f = vec![0x41, 0x1e, 0, 1, 0, 0, 0, 1];
        f.extend([5u8; 32]);
        f.extend(2u32.to_be_bytes());
        f.extend(b"hi");
        let mut bin = vec![0u8; 100];
        bin.extend([0x41, 0x1e, 0, 1, 0xff]); // a magic with no file behind it
        bin.extend(vec![1u8; 50]);
        bin.extend(&f);
        bin.extend(vec![2u8; 20]);
        let want = crate::hash::k(&[&f]);
        assert_eq!(find_in(&bin, &want), vec![(155, f.len())]);
        assert!(find_in(&bin, &[9u8; 32]).is_empty());
        let d = std::env::temp_dir().join(format!("hf-extract-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        // the real hash is not in this binary: a named error, nothing written
        std::fs::write(d.join("bin"), &bin).unwrap();
        let e = extract(&d.join("bin"), &d.join("out")).unwrap_err().to_string();
        assert!(e.contains(FILE_HASH_HEX), "{e}");
        assert!(!d.join("out").exists());
        // an output inside a repository, and a binary inside a repository, are refused
        std::fs::create_dir_all(d.join("repo/.git")).unwrap();
        std::fs::write(d.join("repo/bin"), &bin).unwrap();
        assert!(extract(&d.join("bin"), &d.join("repo/out")).unwrap_err().to_string().contains("git repository"));
        assert!(extract(&d.join("repo/bin"), &d.join("out2")).unwrap_err().to_string().contains("git repository"));
        // a file that is not the schedule's is refused by the check
        std::fs::write(d.join("f"), &f).unwrap();
        assert!(check_file(&d.join("f")).unwrap_err().to_string().contains("keccak256"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_file_name_and_the_hash_agree() {
        assert_eq!(file_name(), format!("handleFixes-{}", hex::encode(file_hash())));
        assert_eq!(file_hash().len(), 32);
    }

    #[test]
    fn an_active_identity_without_a_handle_gets_the_free_handle_once() {
        let p = [9u8; 32];
        let pr = Principal::new(1, 5, [1u8; 20], "");
        let mut st = std::collections::BTreeMap::new();
        st.insert(key(0x0101, &[&p]), pr.enc());
        let fx = Fixes { hash: [3u8; 32], entries: vec![(p, "abc".into())] };
        let ops = step(&fx, &|k| st.get(k).cloned(), 100, 1234);
        assert_eq!(ops.len(), 3);
        assert_eq!(Handle::dec(ops[0].1.as_ref().unwrap()), Some(Handle { principal: p, status: 1, since: 1234, reserved_until: 0 }));
        assert_eq!(Principal::dec(ops[1].1.as_ref().unwrap()).unwrap().handle, "abc");
        // a held handle skips the unit but the cursor still moves
        st.insert(crate::exec::h1xx::handle_key("abc"), Handle { principal: [1u8; 32], status: 1, since: 1, reserved_until: 0 }.enc());
        assert_eq!(step(&fx, &|k| st.get(k).cloned(), 100, 1234).len(), 1);
        // once the cursor exists nothing runs
        st.insert(key(0x013c, &[]), vec![1]);
        assert!(step(&fx, &|k| st.get(k).cloned(), 101, 1234).is_empty());
    }
}
