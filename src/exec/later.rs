//! Handlers of the ops that rules 10..19 open (the census of docs/TX-WORK.md), kept apart from `run.rs` / `check.rs` / `mod.rs` so each op is one arm here.
//! `run::dispatch`, `check::check_op` and `base_op_work` fall through to this module for an op they do not name.
//! Every op here is modelled on the official 0.31.18 code and compared with it on made-up inputs (`tests/official_cases.rs`); none is verified on a real block.
use super::check::{Chk, Hdr};
use super::{Body, Exec, Res, R, Rules};

/// The ops this module executes (the order of the census).
pub const OPS: [u16; 5] = [0xa01, 0xa02, 0x603, 0x610, 0x611];

/// `exec::base_op_work` for these ops.
pub fn base_work(op: u16, rule: u32) -> Option<u64> {
    match op {
        0xa01 if rule >= 11 => Some(57_400),
        0xa02 if rule >= 11 => Some(48_800),
        // rule 7 decision lifecycle (official `work::lifecycle`, data/official-op-work.json)
        0x603 | 0x610 | 0x611 if rule >= 7 => super::official_work::op_work(rule, op, 1).flatten(),
        _ => None,
    }
}

/// `check::check_op` for these ops (`Err((0xffff, 0))` = not here).
pub fn check(h: &Hdr, op: u16, b: &Body, r: &Rules) -> Chk {
    match op {
        0xa01 => super::sponsor::check_set(b, h.not_before, &h.key_id, r),
        0xa02 => super::sponsor::check_revoke(b),
        0x610 => super::decision_ops::check_create(b),
        0x603 => super::decision_ops::check_open(b),
        0x611 => super::decision_ops::check_archive(b),
        _ => Err((0xffff, 0)),
    }
}

/// `run::dispatch` for these ops.
pub fn dispatch(ex: &mut Exec, op: u16, b: &Body) -> R {
    match op {
        0xa01 => super::sponsor::set(ex, b),
        0xa02 => super::sponsor::revoke(ex, b),
        0x610 => super::decision_ops::create(ex, b),
        0x603 => super::decision_ops::open(ex, b),
        0x611 => super::decision_ops::archive(ex, b),
        _ => Err(Res::Unsupported("an operation without a handler here")),
    }
}
