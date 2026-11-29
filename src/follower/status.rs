//! `chain-status` (NETWORK-CHAIN-PAYLOADS 1, `chain_node::wire::Status`, 0x102fd7360/0x102fd7410).
//!
//! Request: empty (frame `00000000`) [verified]. Response: `u32 BE 0x62 | Status(98)` [verified size].
//! Layout (all BE) [BIN, partly verified on 11 captured answers]:
//!
//! | off | size | field |
//! |---|---|---|
//! | 0 | 2 | version = 1 |
//! | 2 | 8 | A (u64 on the wire, u32 in the binary's struct) |
//! | 10 | 32 | B root, constant per node in the capture |
//! | 42 | 8 | C |
//! | 50 | 32 | D root = head root [verified: a real peer's vote quotes (E, D)] |
//! | 82 | 8 | E = head slot (or height) [verified on devnet, where both are equal] |
//! | 90 | 8 | F |
//!
//! Field names for A, B, C, F are [UNKNOWN] (A, C, F were 0 in every capture; B probably a
//! finalized-side root). Names `head_root` / `head_slot` are [INF] with high confidence.
use super::frame::{decode_frame, encode_frame};
use anyhow::{ensure, Result};

pub const STATUS_LEN: usize = 98;
pub const STATUS_FRAME_MAX: usize = 0xff;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    pub a: u64,
    pub b: [u8; 32],
    pub c: u64,
    pub d: [u8; 32],
    pub e: u64,
    pub f: u64,
}

impl Status {
    pub fn head_root(&self) -> &[u8; 32] {
        &self.d
    }
    pub fn head_slot(&self) -> u64 {
        self.e
    }

    pub fn encode(&self) -> [u8; STATUS_LEN] {
        let mut o = [0u8; STATUS_LEN];
        o[0..2].copy_from_slice(&1u16.to_be_bytes());
        o[2..10].copy_from_slice(&self.a.to_be_bytes());
        o[10..42].copy_from_slice(&self.b);
        o[42..50].copy_from_slice(&self.c.to_be_bytes());
        o[50..82].copy_from_slice(&self.d);
        o[82..90].copy_from_slice(&self.e.to_be_bytes());
        o[90..98].copy_from_slice(&self.f.to_be_bytes());
        o
    }

    /// Length must be exactly 98 and the version word 1 (`Status::decode` 0x102fd7360).
    pub fn decode(b: &[u8]) -> Result<Status> {
        if b.len() >= 2 && b[0..2] != [0, 1] {
            return Err(crate::light::compat::Unsupported(format!("chain-status version {:02x}{:02x} (this build reads 0001)", b[0], b[1])).into());
        }
        ensure!(b.len() == STATUS_LEN, "a status is {STATUS_LEN} bytes, not {}", b.len());
        if b[0..2] != [0, 1] {
            // Not malformed: a version this build does not know. Callers tell the two apart (`Unsupported`) and say "needs update".
            return Err(crate::light::compat::Unsupported(format!("chain-status version {:02x}{:02x} (this build reads 0001)", b[0], b[1])).into());
        }
        let u = |r: std::ops::Range<usize>| u64::from_be_bytes(b[r].try_into().unwrap());
        Ok(Status {
            a: u(2..10),
            b: b[10..42].try_into()?,
            c: u(42..50),
            d: b[50..82].try_into()?,
            e: u(82..90),
            f: u(90..98),
        })
    }
}

/// The request frame: always `00000000`.
pub fn encode_request() -> Vec<u8> {
    encode_frame(&[], STATUS_FRAME_MAX).expect("empty frame")
}

/// A request is valid only if the frame payload is empty (`a chain-status request isn't empty`).
pub fn decode_request(frame: &[u8]) -> Result<()> {
    ensure!(decode_frame(frame, STATUS_FRAME_MAX)?.is_empty(), "a chain-status request isn't empty");
    Ok(())
}

pub fn encode_response(s: &Status) -> Vec<u8> {
    encode_frame(&s.encode(), STATUS_FRAME_MAX).expect("98 <= 0xff")
}

pub fn decode_response(frame: &[u8]) -> Result<Status> {
    Status::decode(decode_frame(frame, STATUS_FRAME_MAX)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::unhex;

    // Two real answers from the probe capture (devnet peer view; roots only, public). The 11 captured
    // responses are 102 bytes each and differ in D and E only.
    const R0: &str = "0000006200010000000000000000f12416e730ae1d1dc9d6f3ec39539e6086b2d18aa384f9f659712a03ce923ece0000000000000000526bd5197ee72ea5b358e156d2dc57b1759640d299d1d5bb417c003eb725f0e8000000000000000b0000000000000000";
    const R1: &str = "0000006200010000000000000000f12416e730ae1d1dc9d6f3ec39539e6086b2d18aa384f9f659712a03ce923ece0000000000000000fef87d21b889d5df6be6df2b2d0acacde93509f14b79de7a0a74f21eb4a9dce4000000000000000c0000000000000000";
    // Quoted by the real peer's chain-votes message as `head` (verified in NETWORK-CHAIN-PAYLOADS 1).
    const HEAD0: &str = "526bd5197ee72ea5b358e156d2dc57b1759640d299d1d5bb417c003eb725f0e8";

    #[test]
    fn captured_responses() {
        let r0 = unhex(R0).unwrap();
        assert_eq!(r0.len(), 102);
        let s0 = decode_response(&r0).unwrap();
        assert_eq!((s0.a, s0.c, s0.f), (0, 0, 0));
        assert_eq!(s0.head_slot(), 11);
        assert_eq!(s0.head_root().to_vec(), unhex(HEAD0).unwrap());
        assert_eq!(s0.b.to_vec(), unhex("f12416e730ae1d1dc9d6f3ec39539e6086b2d18aa384f9f659712a03ce923ece").unwrap());
        assert_eq!(encode_response(&s0), r0);

        let s1 = decode_response(&unhex(R1).unwrap()).unwrap();
        assert_eq!(s1.head_slot(), 12);
        assert_eq!(s1.b, s0.b);
        assert_ne!(s1.d, s0.d);
    }

    #[test]
    fn request_is_empty_frame() {
        assert_eq!(encode_request(), [0, 0, 0, 0]);
        decode_request(&[0, 0, 0, 0]).unwrap();
        assert!(decode_request(&[0, 0, 0, 1, 7]).is_err());
    }

    #[test]
    fn rejects_bad_status() {
        let mut ok = unhex(R0).unwrap();
        assert!(decode_response(&ok[..101]).is_err());
        ok[5] = 2; // version word 0002
        let e = decode_response(&ok).unwrap_err();
        assert!(e.downcast_ref::<crate::light::compat::Unsupported>().is_some(), "a newer version is Unsupported, not malformed");
        assert!(Status::decode(&[0; 97]).is_err());
        let mut short = [0u8; 97];
        short[1] = 1;
        assert!(Status::decode(&short).unwrap_err().downcast_ref::<crate::light::compat::Unsupported>().is_none(), "a wrong length is malformed");
    }
}
