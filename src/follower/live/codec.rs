//! `SyncCodec` for libp2p request-response: one `u32 BE len | payload` frame each way, the request side
//! half-closes after writing (request-response closes the write half after `write_request`) [BIN].
//!
//! Request and response are the WHOLE frame including the length prefix, so callers use the existing
//! `status::*` and `blocks::*` frame codecs unchanged and can store the raw bytes as a capture.
use futures::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use libp2p::request_response::Codec;
use libp2p::StreamProtocol;
use std::io;

#[derive(Clone, Copy, Debug)]
pub struct FrameCodec {
    pub request_max: usize,
    pub response_max: usize,
}

impl FrameCodec {
    pub const STATUS: FrameCodec = FrameCodec { request_max: crate::follower::status::STATUS_FRAME_MAX, response_max: crate::follower::status::STATUS_FRAME_MAX };
    /// `chain-tdh-lists`: a 41-byte request, an answer of at most 22,371 bytes (`follower::tdh_lists`).
    pub const TDH_LISTS: FrameCodec = FrameCodec { request_max: crate::follower::tdh_lists::REQUEST_LEN, response_max: crate::follower::tdh_lists::RESPONSE_MAX };
    pub const BLOCKS: FrameCodec = FrameCodec { request_max: crate::follower::blocks::REQUEST_FRAME_MAX, response_max: crate::follower::blocks::RESPONSE_FRAME_MAX };
}

fn bad(m: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, m)
}

async fn read_frame<T: AsyncRead + Unpin + Send>(io: &mut T, max: usize) -> io::Result<Vec<u8>> {
    let mut len = [0u8; 4];
    io.read_exact(&mut len).await?;
    let n = u32::from_be_bytes(len) as usize;
    if n > max {
        return Err(bad(format!("frame of {n} bytes exceeds {max}")));
    }
    let mut out = Vec::with_capacity(4 + n);
    out.extend_from_slice(&len);
    out.resize(4 + n, 0);
    io.read_exact(&mut out[4..]).await?;
    Ok(out)
}

async fn write_frame<T: AsyncWrite + Unpin + Send>(io: &mut T, frame: Vec<u8>, max: usize) -> io::Result<()> {
    crate::follower::frame::decode_frame(&frame, max).map_err(|e| bad(e.to_string()))?;
    io.write_all(&frame).await?;
    io.flush().await
}

impl Codec for FrameCodec {
    type Protocol = StreamProtocol;
    type Request = Vec<u8>;
    type Response = Vec<u8>;

    async fn read_request<T>(&mut self, _: &Self::Protocol, io: &mut T) -> io::Result<Self::Request>
    where
        T: AsyncRead + Unpin + Send,
    {
        read_frame(io, self.request_max).await
    }

    async fn read_response<T>(&mut self, _: &Self::Protocol, io: &mut T) -> io::Result<Self::Response>
    where
        T: AsyncRead + Unpin + Send,
    {
        read_frame(io, self.response_max).await
    }

    async fn write_request<T>(&mut self, _: &Self::Protocol, io: &mut T, req: Self::Request) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        write_frame(io, req, self.request_max).await
    }

    async fn write_response<T>(&mut self, _: &Self::Protocol, io: &mut T, res: Self::Response) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        write_frame(io, res, self.response_max).await
    }
}
