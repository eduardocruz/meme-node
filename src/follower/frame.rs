//! Framing shared by the follower protocols (NETWORK-SYNC 1, NETWORK 13.3, NETWORK-CHAIN-PAYLOADS 0).
//!
//! * `SyncCodec` (chain-status, chain-blocks, chain-tdh-lists, sync/*, peers): one frame each way,
//!   `u32 BE len | payload` [BIN, verified on chain-status and sync request captures].
//! * List framing (`check_list`): `u32 BE count | count x (u32 BE len | bytes)`, exact end [BIN].
//! * `VoteHandler` stream (chain-votes): repeated `u16 BE len | body` [BIN, verified on one capture].
use anyhow::{bail, ensure, Result};

/// Encode one `SyncCodec` frame. `max` is the codec's frame cap for the protocol.
pub fn encode_frame(payload: &[u8], max: usize) -> Result<Vec<u8>> {
    ensure!(payload.len() <= max, "frame of {} bytes exceeds {max}", payload.len());
    ensure!(payload.len() <= u32::MAX as usize, "frame over u32");
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Decode exactly one frame that fills `buf` (no trailing bytes). Length 0 is a valid frame.
pub fn decode_frame(buf: &[u8], max: usize) -> Result<&[u8]> {
    ensure!(buf.len() >= 4, "unexpected EOF inside the length prefix");
    let len = u32::from_be_bytes(buf[..4].try_into()?) as usize;
    ensure!(len <= max, "frame of {len} bytes exceeds {max}");
    ensure!(buf.len() >= 4 + len, "frame ended after {} of {len} bytes", buf.len() - 4);
    ensure!(buf.len() == 4 + len, "{} trailing bytes after the frame", buf.len() - 4 - len);
    Ok(&buf[4..])
}

/// Caps for a list-framed payload (`check_list`, ChainConfig +0x80 / +0x68 / +0x88).
#[derive(Debug, Clone, Copy)]
pub struct ListCaps {
    pub min_count: usize,
    pub max_count: usize,
    pub max_item: usize,
    /// Sum of item bytes (whether the prefixes count is [INF]: taken as items only).
    pub max_total: usize,
}

pub fn encode_list(items: &[Vec<u8>]) -> Vec<u8> {
    let mut out = (items.len() as u32).to_be_bytes().to_vec();
    for it in items {
        out.extend_from_slice(&(it.len() as u32).to_be_bytes());
        out.extend_from_slice(it);
    }
    out
}

pub fn decode_list(buf: &[u8], caps: ListCaps) -> Result<Vec<Vec<u8>>> {
    ensure!(buf.len() >= 4, "short header");
    let count = u32::from_be_bytes(buf[..4].try_into()?) as usize;
    ensure!(count >= caps.min_count && count <= caps.max_count, "count {count} out of range");
    let (mut p, mut total) = (4usize, 0usize);
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        ensure!(buf.len() >= p + 4, "short item header");
        let len = u32::from_be_bytes(buf[p..p + 4].try_into()?) as usize;
        p += 4;
        ensure!(len <= caps.max_item, "item too long ({len})");
        total = total.saturating_add(len);
        ensure!(total <= caps.max_total, "total too long");
        ensure!(buf.len() >= p + len, "short item body");
        out.push(buf[p..p + len].to_vec());
        p += len;
    }
    if p != buf.len() {
        bail!("trailing bytes");
    }
    Ok(out)
}

/// One `VoteHandler` message: `u16 BE len | body`. Writer refuses bodies of 0x10000 or more.
pub fn encode_u16_frame(body: &[u8]) -> Result<Vec<u8>> {
    ensure!(body.len() < 0x10000, "u16 frame body too long");
    let mut out = (body.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(body);
    Ok(out)
}

/// Split a byte stream into u16-framed bodies. `max` is the handler's configured max (+0x1a8).
pub fn split_u16_frames(mut buf: &[u8], max: usize) -> Result<Vec<&[u8]>> {
    let mut out = Vec::new();
    while !buf.is_empty() {
        ensure!(buf.len() >= 2, "short u16 length");
        let len = u16::from_be_bytes([buf[0], buf[1]]) as usize;
        ensure!(len <= max, "u16 frame of {len} exceeds {max}");
        ensure!(buf.len() >= 2 + len, "u16 frame truncated");
        out.push(&buf[2..2 + len]);
        buf = &buf[2 + len..];
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_frame_is_chain_status_request() {
        // [verified] 11 of 11 captured chain-status requests are 00000000.
        assert_eq!(encode_frame(&[], 0xff).unwrap(), [0, 0, 0, 0]);
        assert_eq!(decode_frame(&[0, 0, 0, 0], 0xff).unwrap(), &[] as &[u8]);
    }

    #[test]
    fn frame_caps_and_trailing() {
        assert!(encode_frame(&[0; 0x100], 0xff).is_err());
        assert!(decode_frame(&[0, 0, 0, 2, 1], 0xff).is_err());
        assert!(decode_frame(&[0, 0, 0, 1, 1, 9], 0xff).is_err());
        assert!(decode_frame(&[0, 0, 1, 0, 1], 0xff).is_err());
        assert!(decode_frame(&[0, 0], 0xff).is_err());
    }

    #[test]
    fn list_roundtrip_and_caps() {
        let caps = ListCaps { min_count: 0, max_count: 3, max_item: 4, max_total: 6 };
        let items = vec![vec![1, 2, 3], vec![4, 5]];
        let enc = encode_list(&items);
        assert_eq!(decode_list(&enc, caps).unwrap(), items);
        // count over the cap, item too long, total too long, trailing bytes.
        assert!(decode_list(&encode_list(&vec![vec![]; 4]), caps).is_err());
        assert!(decode_list(&encode_list(&[vec![0; 5]]), caps).is_err());
        assert!(decode_list(&encode_list(&[vec![0; 4], vec![0; 3]]), caps).is_err());
        let mut t = enc.clone();
        t.push(0);
        assert!(decode_list(&t, caps).is_err());
        assert!(decode_list(&enc[..enc.len() - 1], caps).is_err());
    }

    #[test]
    fn u16_frames() {
        let a = encode_u16_frame(&[1, 2, 3]).unwrap();
        let b = encode_u16_frame(&[]).unwrap();
        let mut s = a.clone();
        s.extend_from_slice(&b);
        assert_eq!(split_u16_frames(&s, 16).unwrap(), vec![&[1u8, 2, 3][..], &[][..]]);
        assert!(split_u16_frames(&s, 2).is_err());
        assert!(split_u16_frames(&a[..4], 16).is_err());
        assert!(encode_u16_frame(&vec![0; 0x10000]).is_err());
    }
}
