//! Handlers of the ops that rules 10..19 open (the census of docs/TX-WORK.md), kept apart from `run.rs` / `check.rs` / `mod.rs` so each op is one arm here.
//! `run::dispatch`, `check::check_op` and `base_op_work` fall through to this module for an op they do not name.
//! Every op here is modelled on the official 0.31.18 code and compared with it on made-up inputs (`tests/official_cases.rs`); none is verified on a real block.
use super::check::{Chk, Hdr};
use super::{Body, Exec, Res, R, Rules};

/// The ops this module executes (the order of the census).
pub const OPS: [u16; 2] = [0xa01, 0xa02];

/// `exec::base_op_work` for these ops.
pub fn base_work(op: u16, rule: u32) -> Option<u64> {
    match op {
        0xa01 if rule >= 11 => Some(57_400),
        0xa02 if rule >= 11 => Some(48_800),
        _ => None,
    }
}

/// `check::check_op` for these ops (`Err((0xffff, 0))` = not here).
pub fn check(h: &Hdr, op: u16, b: &Body, r: &Rules) -> Chk {
    match op {
        0xa01 => super::sponsor::check_set(b, h.not_before, &h.key_id, r),
        0xa02 => super::sponsor::check_revoke(b),
        _ => Err((0xffff, 0)),
    }
}

/// `run::dispatch` for these ops.
pub fn dispatch(ex: &mut Exec, op: u16, b: &Body) -> R {
    match op {
        0xa01 => super::sponsor::set(ex, b),
        0xa02 => super::sponsor::revoke(ex, b),
        _ => Err(Res::Unsupported("an operation without a handler here")),
    }
}
