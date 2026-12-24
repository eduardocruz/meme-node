//! Rule 19's legacy AI-payments migration step (official `handlers/ai_payments/deposits/legacy.rs`, `run`, called last-but-one of system work by `system::run`, Apache-2.0; re-expressed here, nothing copied).
//!
//! The step keeps one checkpoint, `PayerConversion` (0x1214: mode u8, cut u64, bucket u64, seq u64, stop u64). In a rule-19 block with no checkpoint the first eligible turn makes one (mode Index, `cut` the block's
//! time, the EXPIRY queue's head); then each step looks at one EXPIRY item, or at the end of one empty bucket, and moves on, until the queue holds nothing pending or the walk is past `cut`'s day plus 365, when
//! the checkpoint becomes Complete (mode 3, bucket 2^64-1) for good. A step runs while the work so far leaves the worst step's price (`worst`) of the budget `min(room, 600,000)` and fewer than `systemChunkItems`
//! have run; its price is 10,300 + reads x read price + bytes written x stateRuPerByte, the reads counted one for each `get` including repeats and the bytes as `record_size` of the changed records.
//! An item of kind AI_CHANNEL_SETTLE whose channel exists enrolls its commitments (`enroll`): not modelled, a named gap (nothing is skipped silently).
use crate::block_end::queue;
use crate::exec::rec::{Rd, W};
use crate::predict_sys::{key, Ov};
use crate::tx_exec::Unsupported;

/// The step's own compute per step, `COMPUTE`.
const COMPUTE: u64 = 10_300;
/// `LIMIT`: the most work one block gives the step.
const LIMIT: u64 = 600_000;
/// `MIGRATION_LIMITS` reads and bytes of one step.
const MAX_READS: u64 = 22;
const MAX_BYTES: u64 = 4_096;
/// `LEAF_OVERHEAD` of `work::record_size`, and the rule-19 `stateRuPerByte`.
const LEAF_OVERHEAD: u64 = 64;
const RU_PER_BYTE: u64 = 50;
const DAY: u64 = 86_400_000;
const AI_CHANNEL_SETTLE: u16 = 0x0F38;
const CURSOR_FAMILY: u16 = 0x1214;
const CHANNEL_FAMILY: u16 = 0x1204;

#[derive(Clone, Copy, PartialEq, Eq)]
struct Cursor {
    index: bool,
    cut: u64,
    bucket: u64,
    seq: u64,
    stop: u64,
}

impl Cursor {
    fn dec(v: &[u8]) -> Result<Cursor, Unsupported> {
        let bad = || Unsupported("PayerConversion: invalid AI migration checkpoint (official invariant)".into());
        if v.len() != 37 {
            return Err(bad());
        }
        let mut r = Rd::val(v).ok_or_else(bad)?;
        let mode = r.u8().ok_or_else(bad)?;
        let (cut, bucket, seq, stop) = (r.u64().ok_or_else(bad)?, r.u64().ok_or_else(bad)?, r.u64().ok_or_else(bad)?, r.u64().ok_or_else(bad)?);
        let c = Cursor { index: mode == 1, cut, bucket, seq, stop };
        match mode {
            3 if (bucket, seq, stop) == (u64::MAX, 0, 0) => Ok(c),
            1 if bucket != u64::MAX && seq < stop => Ok(c),
            _ => Err(bad()),
        }
    }
    fn enc(&self) -> Vec<u8> {
        W::rec(CURSOR_FAMILY).u8(if self.index { 1 } else { 3 }).u64(self.cut).u64(self.bucket).u64(self.seq).u64(self.stop).done()
    }
}

/// What the step did: the work it drew (which the later steps' budget loses) and the checkpoint writes it made.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Migrated {
    pub work: u64,
    pub steps: u64,
}

/// `legacy::worst`: the price one step must be sure to fit.
fn worst(read: u64) -> u64 {
    COMPUTE + MAX_READS * read + MAX_BYTES * RU_PER_BYTE
}

/// One step. Returns (done, reads, bytes written).
fn one(ov: &mut Ov, time_ms: u64) -> Result<(bool, u64, u64), Unsupported> {
    let ck = key(CURSOR_FAMILY, &[]);
    let mut reads = 1u64;
    let mut c = match ov.get(&ck) {
        Some(v) => Cursor::dec(&v)?,
        None => {
            reads += 1;
            let h = queue::head(ov, queue::EXPIRY)?;
            Cursor { index: true, cut: time_ms, bucket: h.bucket, seq: h.seq, stop: u64::MAX }
        }
    };
    if !c.index {
        return Ok((true, reads, 0));
    }
    reads += 1;
    let h = queue::head(ov, queue::EXPIRY)?;
    if h.bucket > c.bucket {
        c.bucket = h.bucket;
        c.seq = h.seq;
        c.stop = u64::MAX;
    }
    if h.bucket == c.bucket {
        c.seq = c.seq.max(h.seq);
    }
    let save = |ov: &mut Ov, c: &Cursor| -> u64 {
        let v = c.enc();
        let bytes = ck.len() as u64 + v.len() as u64 + LEAF_OVERHEAD;
        ov.put(ck.clone(), v);
        bytes
    };
    if h.pending == 0 || c.bucket > c.cut / DAY + 365 {
        c.index = false;
        c.bucket = u64::MAX;
        c.seq = 0;
        c.stop = 0;
        let bytes = save(ov, &c);
        return Ok((true, reads, bytes));
    }
    if c.stop == u64::MAX {
        reads += 1;
        c.stop = queue::bucket_count(ov, queue::EXPIRY, c.bucket)?;
    }
    if c.seq < c.stop {
        reads += 2;
        let it = queue::item(ov, queue::EXPIRY, c.bucket, c.seq)?;
        if it.kind == AI_CHANNEL_SETTLE {
            reads += 1;
            if ov.get(&key(CHANNEL_FAMILY, &[&it.object_ref])).is_some() {
                return Err(Unsupported("AI payments migration: an AI_CHANNEL_SETTLE item of an existing channel would enroll its commitments (`legacy::enroll`), not modelled".into()));
            }
        }
        c.seq += 1;
    }
    if c.seq >= c.stop {
        c.bucket += 1;
        c.seq = 0;
        c.stop = u64::MAX;
    }
    let bytes = save(ov, &c);
    Ok((false, reads, bytes))
}

/// `legacy::run` at a rule-19 block: `room` is what the budget has left after the steps before it and the MARKET queue; `read` is the rule's read price (3,700). Other rules: nothing read, nothing written.
pub fn run(ov: &mut Ov, rule: u32, time_ms: u64, room: u64, read: u64, chunk_items: u64) -> Result<Migrated, Unsupported> {
    let mut out = Migrated::default();
    if rule != 19 {
        return Ok(out);
    }
    let bound = worst(read);
    let budget = room.min(LIMIT);
    while out.steps < chunk_items && budget.saturating_sub(out.work) >= bound {
        let (done, reads, bytes) = one(ov, time_ms)?;
        if reads > MAX_READS || bytes > MAX_BYTES {
            return Err(Unsupported("AI payments migration: a step past MIGRATION_LIMITS (official: invalid checkpoint)".into()));
        }
        out.steps += 1;
        out.work += COMPUTE + reads * read + bytes * RU_PER_BYTE;
        if done {
            break;
        }
    }
    Ok(out)
}
