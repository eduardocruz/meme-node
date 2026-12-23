//! Tor transport: a SOCKS5 client (RFC 1928, no authentication, CONNECT by domain name) and a libp2p `Transport`
//! that only dials `/onion3/<host>:<port>` addresses through it.
//!
//! * The onion host is sent to the proxy as a domain name (ATYP 3). Nothing is resolved locally.
//! * No listener: `listen_on` always refuses (the follower accepts nothing inbound).
//! * Every dial goes through `policy::check`; any address that is not onion3 is refused here (a direct dial is the other transport's, and only when the switch is on).
use crate::follower::policy::{check, Action};
use futures::future::{BoxFuture, FutureExt, Pending};
use libp2p::core::transport::{DialOpts, ListenerId, TransportError, TransportEvent};
use libp2p::multiaddr::{Multiaddr, Protocol};
use libp2p::Transport;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_util::compat::{Compat, TokioAsyncReadCompatExt};

/// Tor reaches an onion service in a few seconds to a minute; give up after this.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(90);

/// RFC 4648 base32, lowercase, no padding (35 bytes give exactly 56 characters).
pub fn base32_lower(data: &[u8]) -> String {
    const A: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let (mut out, mut buf, mut bits) = (String::new(), 0u32, 0u32);
    for &b in data {
        buf = (buf << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            out.push(A[((buf >> (bits - 5)) & 31) as usize] as char);
            bits -= 5;
        }
    }
    if bits > 0 {
        out.push(A[((buf << (5 - bits)) & 31) as usize] as char);
    }
    out
}

/// `host.onion` and port of a `/onion3/...[/p2p/...]` address; `None` for anything else.
pub fn onion_target(addr: &Multiaddr) -> Option<(String, u16)> {
    let mut it = addr.iter();
    let Some(Protocol::Onion3(o)) = it.next() else { return None };
    // Only a trailing /p2p/<id> is allowed after it.
    for rest in it {
        if !matches!(rest, Protocol::P2p(_)) {
            return None;
        }
    }
    Some((format!("{}.onion", base32_lower(o.hash())), o.port()))
}

/// SOCKS5 CONNECT to `host:port` through `proxy`. Returns the tunnelled stream.
pub async fn connect(proxy: SocketAddr, host: &str, port: u16) -> io::Result<TcpStream> {
    let err = |m: &str| io::Error::new(io::ErrorKind::Other, m.to_string());
    if host.is_empty() || host.len() > 255 {
        return Err(err("bad host length"));
    }
    let mut s = TcpStream::connect(proxy).await?;
    s.write_all(&[5, 1, 0]).await?;
    let mut m = [0u8; 2];
    s.read_exact(&mut m).await?;
    if m != [5, 0] {
        return Err(err("socks proxy refused no-auth method"));
    }
    let mut req = vec![5, 1, 0, 3, host.len() as u8];
    req.extend_from_slice(host.as_bytes());
    req.extend_from_slice(&port.to_be_bytes());
    s.write_all(&req).await?;
    let mut h = [0u8; 4];
    s.read_exact(&mut h).await?;
    if h[0] != 5 {
        return Err(err("not a socks5 reply"));
    }
    if h[1] != 0 {
        // Tor extended codes: F0 descriptor not found, F1 invalid, F2 introduction failed, F3 rendezvous failed, F4 missing client auth, F5 wrong client auth, F6 bad address, F7 introduction timed out.
        return Err(err(&format!("socks connect failed, reply code 0x{:02x}", h[1])));
    }
    let skip = match h[3] {
        1 => 4 + 2,
        4 => 16 + 2,
        3 => {
            let mut l = [0u8; 1];
            s.read_exact(&mut l).await?;
            l[0] as usize + 2
        }
        _ => return Err(err("bad socks address type")),
    };
    let mut junk = vec![0u8; skip];
    s.read_exact(&mut junk).await?;
    Ok(s)
}

pub struct SocksTransport {
    pub proxy: SocketAddr,
}

impl Transport for SocksTransport {
    type Output = Compat<TcpStream>;
    type Error = io::Error;
    type ListenerUpgrade = Pending<io::Result<Self::Output>>;
    type Dial = BoxFuture<'static, io::Result<Self::Output>>;

    fn listen_on(&mut self, _id: ListenerId, addr: Multiaddr) -> Result<(), TransportError<Self::Error>> {
        debug_assert!(!check(Action::AcceptInbound).allowed);
        Err(TransportError::MultiaddrNotSupported(addr))
    }

    fn remove_listener(&mut self, _id: ListenerId) -> bool {
        false
    }

    fn dial(&mut self, addr: Multiaddr, _opts: DialOpts) -> Result<Self::Dial, TransportError<Self::Error>> {
        let Some((host, port)) = onion_target(&addr) else {
            // Not an onion3 address: the direct transports handle those (when switched on); this one never does.
            return Err(TransportError::MultiaddrNotSupported(addr));
        };
        if !check(Action::DialOnion).allowed {
            return Err(TransportError::MultiaddrNotSupported(addr));
        }
        let proxy = self.proxy;
        Ok(async move {
            match tokio::time::timeout(CONNECT_TIMEOUT, connect(proxy, &host, port)).await {
                Ok(r) => r.map(|s| s.compat()),
                Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "socks connect timed out")),
            }
        }
        .boxed())
    }

    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<TransportEvent<Self::ListenerUpgrade, Self::Error>> {
        Poll::Pending
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base32_known_vectors() {
        assert_eq!(base32_lower(b""), "");
        assert_eq!(base32_lower(b"f"), "my");
        assert_eq!(base32_lower(b"fo"), "mzxq");
        assert_eq!(base32_lower(b"foobar"), "mzxw6ytboi");
        assert_eq!(base32_lower(&[0u8; 35]).len(), 56);
    }

    #[test]
    fn only_onion3_is_dialable() {
        let host = "a".repeat(56);
        let a: Multiaddr = format!("/onion3/{host}:6529").parse().unwrap();
        let (h, p) = onion_target(&a).unwrap();
        assert_eq!((h.len(), p), (56 + 6, 6529));
        assert!(h.ends_with(".onion"));
        for bad in ["/ip4/127.0.0.1/tcp/4001", "/dns4/example.org/tcp/4001", "/ip6/::1/tcp/1", "/ip4/1.2.3.4/udp/4001/quic-v1"] {
            assert!(onion_target(&bad.parse().unwrap()).is_none(), "{bad}");
        }
    }
}
