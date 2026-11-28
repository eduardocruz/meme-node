//! `chain-votes` (NETWORK-CHAIN-PAYLOADS 3). One-way pushed stream of committee votes; there is no
//! request and no response [INF]. A passive follower never opens this stream. The decoder here exists
//! so a vote that arrives on a stream a validator opened to us can be parsed, and to document the layout.
//!
//! Layers [verified on one 259-byte devnet capture]:
//! `u16 BE outer_len | u16 BE inner_len | inner_len bytes (CommitteeAggregate) | optional zero padding`.
//! `CommitteeAggregate` = 152-byte vote core (same as a block-body section 3 item) | participation | 96-byte BLS sig.
use super::frame::split_u16_frames;
use anyhow::{bail, ensure, Result};

pub const CORE_LEN: usize = 152;
pub const SIG_LEN: usize = 96;
/// Writer refuses bodies of 0x10000 or more; reader max is a handler field [UNKNOWN value].
pub const MAX_OUTER: usize = 0xffff;

/// Strip the inner `u16 len` and any padding after the data [INF for padding placement].
pub fn unwrap_vote_payload(body: &[u8]) -> Result<&[u8]> {
    ensure!(body.len() >= 2, "vote payload shorter than its length prefix");
    let n = u16::from_be_bytes([body[0], body[1]]) as usize;
    ensure!(body.len() >= 2 + n, "vote payload shorter than its inner length");
    Ok(&body[2..2 + n])
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Participation {
    /// version 1, as in block items: `u16 1 | u32 n | n x u16 multiplicity` [verified on block items].
    Seats(Vec<u16>),
    /// version 0, single-voter form seen on the wire: `u16 0 | u32 n | ceil(n/8) bitmap bytes` [INF].
    Bitmap { n: u32, bits: Vec<u8> },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitteeAggregate {
    pub slot: u64,
    pub head: [u8; 32],
    pub src_epoch: u64,
    pub src_root: [u8; 32],
    pub tgt_epoch: u64,
    pub tgt_root: [u8; 32],
    pub x: [u8; 32],
    pub participation: Participation,
    pub sig: [u8; 96],
}

impl CommitteeAggregate {
    pub fn decode(b: &[u8]) -> Result<Self> {
        ensure!(b.len() >= CORE_LEN + 6 + SIG_LEN, "committee aggregate too short ({})", b.len());
        let u = |r: std::ops::Range<usize>| u64::from_be_bytes(b[r].try_into().unwrap());
        let p = &b[CORE_LEN..b.len() - SIG_LEN];
        let n = u32::from_be_bytes(p[2..6].try_into()?);
        let participation = match u16::from_be_bytes([p[0], p[1]]) {
            1 => {
                ensure!(p.len() == 6 + 2 * n as usize, "participation length {} != 6 + 2*{n}", p.len());
                Participation::Seats(p[6..].chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect())
            }
            0 => {
                ensure!(p.len() == 6 + (n as usize).div_ceil(8), "bitmap length mismatch");
                Participation::Bitmap { n, bits: p[6..].to_vec() }
            }
            v => bail!("unknown participation version {v}"),
        };
        Ok(Self {
            slot: u(0..8),
            head: b[8..40].try_into()?,
            src_epoch: u(40..48),
            src_root: b[48..80].try_into()?,
            tgt_epoch: u(80..88),
            tgt_root: b[88..120].try_into()?,
            x: b[120..152].try_into()?,
            participation,
            sig: b[b.len() - SIG_LEN..].try_into()?,
        })
    }
}

/// Parse a received stream chunk into aggregates (outer u16 frames, inner prefix, decode).
pub fn parse_stream(buf: &[u8]) -> Result<Vec<CommitteeAggregate>> {
    split_u16_frames(buf, MAX_OUTER)?
        .into_iter()
        .map(|f| CommitteeAggregate::decode(unwrap_vote_payload(f)?))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::unhex;

    // The one real chain-votes message captured from a devnet peer (85b822a5...), public chain data.
    const CAPTURE: &str = "010100ff000000000000000b526bd5197ee72ea5b358e156d2dc57b1759640d299d1d5bb417c003eb725f0e8000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001fbbba0741bd24744ee02d43a5f7ce2c6d3021c94710866501d11a8e8c6a538434bd537ff5d00218d9c57304c04fb26dae84a21fad76ae49e513c4c205bb0a24a000000000001019192a044925788c207fe8b04174aef872581f3caf6197c38bfe19e9c13daa21d1315b5686b56132002f6465034a84f75125a93c5e75ece297f8955b10643c1479ea524a37fdad0dc65183b4d60c7068493e34797ac0ac16c0eaeedd96f1e24e5";

    #[test]
    fn real_capture() {
        let raw = unhex(CAPTURE).unwrap();
        assert_eq!(raw.len(), 259);
        let v = parse_stream(&raw).unwrap();
        assert_eq!(v.len(), 1);
        let a = &v[0];
        assert_eq!((a.slot, a.src_epoch, a.tgt_epoch), (11, 0, 1));
        assert_eq!(a.tgt_epoch, a.slot / 8);
        assert_eq!(a.src_root, [0u8; 32]);
        assert_eq!(a.head.to_vec(), unhex("526bd5197ee72ea5b358e156d2dc57b1759640d299d1d5bb417c003eb725f0e8").unwrap());
        assert_eq!(a.participation, Participation::Bitmap { n: 1, bits: vec![1] });
        assert_eq!(a.sig[0], 0x91);
    }

    #[test]
    fn padding_is_ignored_and_errors() {
        let raw = unhex(CAPTURE).unwrap();
        // Same message with 10 zero bytes of padding after the inner data (placement [INF]).
        let inner = &raw[2..];
        let mut padded = inner.to_vec();
        padded.extend_from_slice(&[0; 10]);
        let mut wire = (padded.len() as u16).to_be_bytes().to_vec();
        wire.extend_from_slice(&padded);
        assert_eq!(parse_stream(&wire).unwrap(), parse_stream(&raw).unwrap());
        assert!(parse_stream(&raw[..200]).is_err());
        assert!(unwrap_vote_payload(&[0]).is_err());
        assert!(unwrap_vote_payload(&[0, 9, 1]).is_err());
    }

    #[test]
    fn seat_form_roundtrip() {
        let mut b = vec![0u8; CORE_LEN];
        b.extend_from_slice(&1u16.to_be_bytes());
        b.extend_from_slice(&3u32.to_be_bytes());
        for s in [1u16, 82, 5] {
            b.extend_from_slice(&s.to_be_bytes());
        }
        b.extend_from_slice(&[0xc0; 96]);
        let a = CommitteeAggregate::decode(&b).unwrap();
        assert_eq!(a.participation, Participation::Seats(vec![1, 82, 5]));
        b[CORE_LEN + 1] = 7; // unknown version
        assert!(CommitteeAggregate::decode(&b).is_err());
    }
}
