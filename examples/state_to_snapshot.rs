//! Write a `6529STATE1` snapshot (gzip) of an executor state dir (docs/CLOUD-REPLAY.md).
//!
//! `cargo run --release --example state_to_snapshot -- <state-dir> <height> <out.snap.gz>`
//!
//! `<state-dir>` is the `--state-dir` of a finished `meme-node execute` run, `<height>` the last block that run executed. The file has the same layout as the
//! kept snapshots (`light::exec_check::keep_snapshot`), so `meme-node execute --snapshot <out> --from <height> ...` and `meme-node seed-kept` read it.
//! Local use only: a later snapshot holds identity state and is never committed. The state dir is opened read-write by the store (it replays its WAL), so
//! work on a copy if the original must stay byte-identical.
use anyhow::{bail, Result};
use meme_node::statestore::StateStore;
use std::io::Write;

fn main() -> Result<()> {
    let a: Vec<String> = std::env::args().collect();
    if a.len() != 4 {
        bail!("usage: state_to_snapshot <state-dir> <height> <out.snap.gz>");
    }
    let height: u64 = a[2].parse()?;
    let mut disk = meme_node::diskstate::DiskState::open(std::path::Path::new(&a[1]), meme_node::diskstate::DiskCfg { fsync: false, ..Default::default() })?;
    disk.checkpoint()?;
    let n = disk.range(&[], None)?.count() as u64;
    let mut w = flate2::write::GzEncoder::new(std::io::BufWriter::new(std::fs::File::create(&a[3])?), flate2::Compression::new(1));
    w.write_all(b"6529STATE1")?;
    w.write_all(&height.to_be_bytes())?;
    w.write_all(&n.to_be_bytes())?;
    for kv in disk.range(&[], None)? {
        let (k, v) = kv?;
        w.write_all(&(k.len() as u32).to_be_bytes())?;
        w.write_all(&k)?;
        w.write_all(&(v.len() as u32).to_be_bytes())?;
        w.write_all(&v)?;
    }
    w.finish()?.flush()?;
    eprintln!("wrote {} records at height {height} to {}", n, a[3]);
    Ok(())
}
