use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use bytes::{Buf, BytesMut};
use parking_lot::Mutex;
use sing::{AsyncStream, BoxStream, SocksHost, Socksaddr};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::error::MieruError;

pub const SOCKS5_VERSION: u8 = 0x05;
pub const SOCKS5_CMD_CONNECT: u8 = 0x01;
pub const SOCKS5_CMD_UDP_ASSOCIATE: u8 = 0x03;
pub const SOCKS5_REPLY_SUCCESS: u8 = 0x00;
pub const SOCKS5_ATYP_IPV4: u8 = 0x01;
pub const SOCKS5_ATYP_FQDN: u8 = 0x03;
pub const SOCKS5_ATYP_IPV6: u8 = 0x04;

pub fn encode_socks5_addr(addr: &Socksaddr, out: &mut Vec<u8>) -> Result<(), MieruError> {
    match &addr.host {
        SocksHost::Empty => {
            out.push(SOCKS5_ATYP_IPV4);
            out.extend_from_slice(&[0, 0, 0, 0]);
        }
        SocksHost::Ipv4(ip) => {
            out.push(SOCKS5_ATYP_IPV4);
            out.extend_from_slice(&ip.octets());
        }
        SocksHost::Ipv6(ip) => {
            out.push(SOCKS5_ATYP_IPV6);
            out.extend_from_slice(&ip.octets());
        }
        SocksHost::Fqdn(domain) => {
            let bytes = domain.as_bytes();
            if bytes.is_empty() || bytes.len() > 255 {
                return Err(MieruError::Protocol(format!(
                    "invalid FQDN length {}",
                    bytes.len()
                )));
            }
            out.push(SOCKS5_ATYP_FQDN);
            out.push(bytes.len() as u8);
            out.extend_from_slice(bytes);
        }
    }
    out.extend_from_slice(&addr.port.to_be_bytes());
    Ok(())
}

pub fn decode_socks5_addr_slice(buf: &[u8]) -> Result<Option<(Socksaddr, usize)>, MieruError> {
    if buf.is_empty() {
        return Ok(None);
    }
    match buf[0] {
        SOCKS5_ATYP_IPV4 => {
            if buf.len() < 1 + 4 + 2 {
                return Ok(None);
            }
            let ip = Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]);
            let port = u16::from_be_bytes([buf[5], buf[6]]);
            Ok(Some((Socksaddr::from_ipv4(ip, port), 7)))
        }
        SOCKS5_ATYP_IPV6 => {
            if buf.len() < 1 + 16 + 2 {
                return Ok(None);
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[1..17]);
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([buf[17], buf[18]]);
            Ok(Some((Socksaddr::from_ipv6(ip, port), 19)))
        }
        SOCKS5_ATYP_FQDN => {
            if buf.len() < 2 {
                return Ok(None);
            }
            let dlen = usize::from(buf[1]);
            if buf.len() < 2 + dlen + 2 {
                return Ok(None);
            }
            let domain = std::str::from_utf8(&buf[2..2 + dlen])
                .map_err(|_| MieruError::Protocol("invalid UTF-8 FQDN in SOCKS5 header".into()))?
                .to_string();
            let port = u16::from_be_bytes([buf[2 + dlen], buf[2 + dlen + 1]]);
            Ok(Some((
                Socksaddr {
                    host: SocksHost::Fqdn(domain),
                    port,
                },
                2 + dlen + 2,
            )))
        }
        other => Err(MieruError::Protocol(format!(
            "unsupported SOCKS5 ATYP 0x{other:02x}"
        ))),
    }
}

pub async fn read_socks5_addr_async<R: AsyncRead + Unpin>(
    rd: &mut R,
) -> Result<Socksaddr, MieruError> {
    let atyp = rd.read_u8().await?;
    match atyp {
        SOCKS5_ATYP_IPV4 => {
            let mut b = [0u8; 6];
            rd.read_exact(&mut b).await?;
            let ip = Ipv4Addr::new(b[0], b[1], b[2], b[3]);
            let port = u16::from_be_bytes([b[4], b[5]]);
            Ok(Socksaddr::from_ipv4(ip, port))
        }
        SOCKS5_ATYP_IPV6 => {
            let mut b = [0u8; 18];
            rd.read_exact(&mut b).await?;
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&b[..16]);
            let port = u16::from_be_bytes([b[16], b[17]]);
            Ok(Socksaddr::from_ipv6(Ipv6Addr::from(octets), port))
        }
        SOCKS5_ATYP_FQDN => {
            let dlen = usize::from(rd.read_u8().await?);
            let mut b = vec![0u8; dlen + 2];
            rd.read_exact(&mut b).await?;
            let domain = String::from_utf8(b[..dlen].to_vec())
                .map_err(|_| MieruError::Protocol("invalid UTF-8 FQDN".into()))?;
            let port = u16::from_be_bytes([b[dlen], b[dlen + 1]]);
            Ok(Socksaddr {
                host: SocksHost::Fqdn(domain),
                port,
            })
        }
        other => Err(MieruError::Protocol(format!(
            "unsupported SOCKS5 ATYP 0x{other:02x}"
        ))),
    }
}

pub fn encode_socks5_request(command: u8, dst: &Socksaddr) -> Result<Vec<u8>, MieruError> {
    let mut out = Vec::with_capacity(32);
    out.extend_from_slice(&[SOCKS5_VERSION, command, 0x00]);
    encode_socks5_addr(dst, &mut out)?;
    Ok(out)
}

pub async fn read_socks5_request<R: AsyncRead + Unpin>(
    rd: &mut R,
) -> Result<(u8, Socksaddr), MieruError> {
    let mut hdr = [0u8; 3];
    rd.read_exact(&mut hdr).await?;
    if hdr[0] != SOCKS5_VERSION {
        return Err(MieruError::Protocol(format!(
            "invalid SOCKS5 version 0x{:02x}",
            hdr[0]
        )));
    }
    let dst = read_socks5_addr_async(rd).await?;
    Ok((hdr[1], dst))
}

pub fn encode_socks5_response(reply: u8, bind: &Socksaddr) -> Result<Vec<u8>, MieruError> {
    let mut out = Vec::with_capacity(32);
    out.extend_from_slice(&[SOCKS5_VERSION, reply, 0x00]);
    encode_socks5_addr(bind, &mut out)?;
    Ok(out)
}

pub async fn read_socks5_response<R: AsyncRead + Unpin>(
    rd: &mut R,
) -> Result<(u8, Socksaddr), MieruError> {
    let mut hdr = [0u8; 3];
    rd.read_exact(&mut hdr).await?;
    if hdr[0] != SOCKS5_VERSION {
        return Err(MieruError::Protocol(format!(
            "invalid SOCKS5 response version 0x{:02x}",
            hdr[0]
        )));
    }
    let bind = read_socks5_addr_async(rd).await?;
    Ok((hdr[1], bind))
}

/// 1-RTT standard post-dial SOCKS5 handshake (`internal.PostDialHandshake`).
pub async fn post_dial_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    conn: &mut S,
    command: u8,
    dst: &Socksaddr,
) -> Result<Socksaddr, MieruError> {
    let req = encode_socks5_request(command, dst)?;
    conn.write_all(&req).await?;
    conn.flush().await?;
    let (reply, bind) = tokio::time::timeout(Duration::from_secs(10), read_socks5_response(conn))
        .await
        .map_err(|_| MieruError::Timeout)??;
    if reply != SOCKS5_REPLY_SUCCESS {
        return Err(MieruError::Protocol(format!(
            "mieru server returned SOCKS5 reply code {reply}"
        )));
    }
    Ok(bind)
}

/// 0-RTT `EarlyConn` (`HandshakeMode::NoWait`) coalescing the inner SOCKS5 request
/// with the first payload write and lazily consuming the SOCKS5 reply on read.
pub struct EarlyConn {
    inner: BoxStream,
    pending_tx_buf: BytesMut,
    coalesced_payload_len: Option<usize>,
    tx_sent: AtomicBool,
    read_waker: Mutex<Option<Waker>>,
    rx_reply_parsed: bool,
    rx_header_buf: BytesMut,
}

impl EarlyConn {
    pub fn new(inner: BoxStream, command: u8, dst: &Socksaddr) -> Result<Self, MieruError> {
        let req = encode_socks5_request(command, dst)?;
        Ok(Self {
            inner,
            pending_tx_buf: BytesMut::from(req.as_slice()),
            coalesced_payload_len: None,
            tx_sent: AtomicBool::new(false),
            read_waker: Mutex::new(None),
            rx_reply_parsed: false,
            rx_header_buf: BytesMut::with_capacity(32),
        })
    }
}

impl AsyncRead for EarlyConn {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.tx_sent.load(Ordering::Acquire) {
            *self.read_waker.lock() = Some(cx.waker().clone());
            return Poll::Pending;
        }

        while !self.rx_reply_parsed {
            let mut tmp = [0u8; 64];
            let mut rbuf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut self.inner).poll_read(cx, &mut rbuf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let filled = rbuf.filled();
                    if filled.is_empty() {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "EOF before mieru SOCKS5 reply",
                        )));
                    }
                    self.rx_header_buf.extend_from_slice(filled);
                }
            }

            if self.rx_header_buf.len() >= 4 {
                if self.rx_header_buf[0] != SOCKS5_VERSION {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid SOCKS5 version in EarlyConn reply",
                    )));
                }
                let reply = self.rx_header_buf[1];
                match decode_socks5_addr_slice(&self.rx_header_buf[3..]) {
                    Ok(Some((_, addr_len))) => {
                        self.rx_header_buf.advance(3 + addr_len);
                        if reply != SOCKS5_REPLY_SUCCESS {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::ConnectionRefused,
                                format!("mieru server SOCKS5 reply code {reply}"),
                            )));
                        }
                        self.rx_reply_parsed = true;
                    }
                    Ok(None) => continue,
                    Err(e) => return Poll::Ready(Err(e.into())),
                }
            }
        }

        if !self.rx_header_buf.is_empty() {
            let take = self.rx_header_buf.len().min(buf.remaining());
            let chunk = self.rx_header_buf.split_to(take);
            buf.put_slice(&chunk);
            return Poll::Ready(Ok(()));
        }

        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for EarlyConn {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if !self.tx_sent.load(Ordering::Acquire) {
            if self.coalesced_payload_len.is_none() {
                self.pending_tx_buf.extend_from_slice(buf);
                self.coalesced_payload_len = Some(buf.len());
            }
            while !self.pending_tx_buf.is_empty() {
                let pending_slice = self.pending_tx_buf.clone();
                match Pin::new(&mut self.inner).poll_write(cx, &pending_slice) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "EarlyConn write zero",
                        )));
                    }
                    Poll::Ready(Ok(n)) => {
                        self.pending_tx_buf.advance(n);
                    }
                }
            }
            self.tx_sent.store(true, Ordering::Release);
            if let Some(w) = self.read_waker.lock().take() {
                w.wake();
            }
            let reported = self.coalesced_payload_len.take().unwrap_or(0);
            return Poll::Ready(Ok(reported));
        }

        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.tx_sent.store(true, Ordering::Release);
        if let Some(w) = self.read_waker.lock().take() {
            w.wake();
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl AsyncStream for EarlyConn {
    fn local_addr(&self) -> io::Result<Socksaddr> {
        self.inner.local_addr()
    }

    fn remote_addr(&self) -> io::Result<Socksaddr> {
        self.inner.remote_addr()
    }

    fn need_handshake_for_write(&self) -> bool {
        !self.tx_sent.load(Ordering::Acquire)
    }
}
