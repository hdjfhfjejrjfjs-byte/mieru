use std::io;
use std::sync::atomic::{AtomicBool, Ordering};

use async_trait::async_trait;
use sing::{AsyncPacketConn, BoxStream, PacketBuf, Socksaddr};
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::Mutex as AsyncMutex;

use crate::socks_model::{decode_socks5_addr_slice, encode_socks5_addr};

/// Mieru UDP-over-Stream `AsyncPacketConn` combining:
/// 1. `PacketOverStreamTunnel` framing: `0x00 || u16_be(len) || packet || 0xff`
/// 2. `UDPAssociateWrapper` header: `0x00 0x00 0x00 || Socks5Addr (IPv4/FQDN/IPv6 + Port) || payload`
pub struct MieruUdpAssociateConn {
    reader: AsyncMutex<ReadHalf<BoxStream>>,
    writer: AsyncMutex<WriteHalf<BoxStream>>,
    local: Socksaddr,
    closed: AtomicBool,
}

impl MieruUdpAssociateConn {
    pub fn new(stream: BoxStream) -> Self {
        let local = stream.local_addr().unwrap_or_else(|_| Socksaddr::empty());
        let (rd, wr) = tokio::io::split(stream);
        Self {
            reader: AsyncMutex::new(rd),
            writer: AsyncMutex::new(wr),
            local,
            closed: AtomicBool::new(false),
        }
    }
}

#[async_trait]
impl AsyncPacketConn for MieruUdpAssociateConn {
    async fn read_packet(&self, buf: &mut PacketBuf) -> io::Result<Socksaddr> {
        if self.closed.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "mieru UDP associate closed",
            ));
        }
        let mut rd = self.reader.lock().await;
        let prefix = rd.read_u8().await?;
        if prefix != 0x00 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("mieru PacketOverStream prefix 0x{prefix:02x} != 0x00"),
            ));
        }
        let pkt_len = usize::from(rd.read_u16().await?);
        let mut inner = vec![0u8; pkt_len];
        rd.read_exact(&mut inner).await?;
        let suffix = rd.read_u8().await?;
        if suffix != 0xff {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("mieru PacketOverStream suffix 0x{suffix:02x} != 0xff"),
            ));
        }

        if inner.len() <= 6 || inner[0] != 0x00 || inner[1] != 0x00 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid SOCKS5 UDP associate header",
            ));
        }
        if inner[2] != 0x00 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "SOCKS5 UDP fragment is not supported",
            ));
        }
        let Some((dst, addr_len)) =
            decode_socks5_addr_slice(&inner[3..]).map_err(io::Error::from)?
        else {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated SOCKS5 UDP associate address",
            ));
        };
        let payload = &inner[3 + addr_len..];
        buf.put_slice(payload);
        Ok(dst)
    }

    async fn write_packet(&self, packet: PacketBuf, destination: &Socksaddr) -> io::Result<()> {
        if self.closed.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "mieru UDP associate closed",
            ));
        }
        let payload = packet.bytes();
        let mut inner = Vec::with_capacity(3 + 32 + payload.len());
        inner.extend_from_slice(&[0x00, 0x00, 0x00]);
        encode_socks5_addr(destination, &mut inner).map_err(io::Error::from)?;
        inner.extend_from_slice(payload);

        if inner.len() > u16::MAX as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("UDP associate packet length {} > 65535", inner.len()),
            ));
        }
        let mut framed = Vec::with_capacity(4 + inner.len());
        framed.push(0x00);
        framed.extend_from_slice(&(inner.len() as u16).to_be_bytes());
        framed.extend_from_slice(&inner);
        framed.push(0xff);

        let mut wr = self.writer.lock().await;
        wr.write_all(&framed).await?;
        wr.flush().await?;
        Ok(())
    }

    fn local_addr(&self) -> io::Result<Socksaddr> {
        Ok(self.local.clone())
    }

    async fn close(&self) -> io::Result<()> {
        self.closed.store(true, Ordering::Release);
        Ok(())
    }
}
