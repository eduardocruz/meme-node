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
