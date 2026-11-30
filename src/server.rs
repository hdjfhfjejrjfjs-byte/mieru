use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use parking_lot::Mutex;
use sing::{ArcPacketConn, BoxStream, CancelToken, Dialer, PacketBuf, Socksaddr, SystemDialer};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::mpsc;

use crate::cipher::{RegisteredUser, ServerUserRegistry, hash_password};
use crate::error::MieruError;
use crate::pattern::{TrafficPattern, TransportProtocol};
use crate::session::{Session, SessionStream};
use crate::socks_model::{
    SOCKS5_CMD_CONNECT, SOCKS5_CMD_UDP_ASSOCIATE, SOCKS5_REPLY_SUCCESS, encode_socks5_response,
    read_socks5_request,
};
use crate::underlay::{PacketUnderlay, StreamUnderlay};
use crate::uot::MieruUdpAssociateConn;

struct TokioUdpPacketConn {
    socket: Arc<UdpSocket>,
    closed: AtomicBool,
}

#[async_trait]
impl sing::AsyncPacketConn for TokioUdpPacketConn {
    async fn read_packet(&self, buf: &mut PacketBuf) -> io::Result<Socksaddr> {
        if self.closed.load(Ordering::Acquire) {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "UDP closed"));
        }
        let slice = buf.free_bytes_mut();
        let (n, peer) = self.socket.recv_from(slice).await?;
        buf.advance_end(n);
        Ok(Socksaddr::from_socket_addr(peer))
    }

    async fn write_packet(&self, packet: PacketBuf, destination: &Socksaddr) -> io::Result<()> {
        if self.closed.load(Ordering::Acquire) {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "UDP closed"));
        }
        let sa = destination.socket_addr().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "UDP destination must be a SocketAddr",
            )
        })?;
        self.socket.send_to(packet.bytes(), sa).await?;
        Ok(())
    }

    fn local_addr(&self) -> io::Result<Socksaddr> {
        self.socket.local_addr().map(Socksaddr::from_socket_addr)
    }

    async fn close(&self) -> io::Result<()> {
        self.closed.store(true, Ordering::Release);
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct MieruUserConfig {
    pub name: String,
    pub password: Option<String>,
    pub hashed_password_hex: Option<String>,
    pub allow_private_ip: bool,
    pub allow_loopback_ip: bool,
}

impl MieruUserConfig {
    pub fn to_registered(&self) -> Result<RegisteredUser, MieruError> {
        if self.name.is_empty() {
            return Err(MieruError::Config("mieru user name cannot be empty".into()));
        }
        let hashed_password = if let Some(h) = &self.hashed_password_hex {
            let bytes = hex::decode(h)
                .map_err(|e| MieruError::Config(format!("invalid hashed_password hex: {e}")))?;
            if bytes.len() != 32 {
                return Err(MieruError::Config("hashed_password must be 32 bytes".into()));
            }
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&bytes);
            arr
        } else if let Some(pw) = &self.password {
            hash_password(pw.as_bytes(), &self.name)
        } else {
            return Err(MieruError::Config(format!(
                "mieru user {} missing password or hashed_password",
                self.name
            )));
        };
        Ok(RegisteredUser {
            name: self.name.clone(),
            hashed_password,
            allow_private_ip: self.allow_private_ip,
            allow_loopback_ip: self.allow_loopback_ip,
        })
    }
}

#[derive(Debug, Clone)]
pub struct MieruServerListen {
    pub bind_addr: SocketAddr,
    pub protocol: TransportProtocol,
}

#[derive(Clone)]
pub struct MieruServerConfig {
    pub listens: Vec<MieruServerListen>,
    pub users: Vec<MieruUserConfig>,
    pub mtu: usize,
    pub traffic_pattern: Option<TrafficPattern>,
    pub hint_mandatory: bool,
}

impl Default for MieruServerConfig {
    fn default() -> Self {
        Self {
            listens: Vec::new(),
            users: Vec::new(),
            mtu: 1400,
            traffic_pattern: None,
            hint_mandatory: false,
        }
    }
}

pub enum MieruInboundRequest {
    TcpConnect {
        user: Option<String>,
        source: Socksaddr,
        destination: Socksaddr,
        stream: BoxStream,
    },
    UdpAssociate {
        user: Option<String>,
        source: Socksaddr,
        destination: Socksaddr,
        packet_conn: ArcPacketConn,
    },
}

/// Pure-Rust Mieru v3 server accepting multiplexed TCP & UDP underlays and
/// parsing inner SOCKS5 `CONNECT` and `UDP ASSOCIATE` (`PacketOverStreamTunnel`) requests.
pub struct MieruServer {
    bound_tcp_addrs: Vec<SocketAddr>,
    bound_udp_addrs: Vec<SocketAddr>,
    user_registry: Arc<ServerUserRegistry>,
    inbound_rx: tokio::sync::Mutex<mpsc::Receiver<MieruInboundRequest>>,
    packet_underlays: Mutex<Vec<Arc<PacketUnderlay>>>,
    cancel: CancelToken,
}

impl MieruServer {
    pub async fn bind(cfg: MieruServerConfig) -> Result<Arc<Self>, MieruError> {
        if cfg.listens.is_empty() {
            return Err(MieruError::Config("mieru server listens are empty".into()));
        }
        let mut reg_users = Vec::with_capacity(cfg.users.len());
        for u in &cfg.users {
            reg_users.push(u.to_registered()?);
        }
        let user_registry = ServerUserRegistry::new(reg_users, cfg.hint_mandatory);
        let mtu = if cfg.mtu == 0 { 1400 } else { cfg.mtu };
        let effective_pattern = match &cfg.traffic_pattern {
            Some(tp) => Some(tp.clone().into_effective()?),
            None => Some(TrafficPattern::default().into_effective()?),
        };

        let (session_tx, mut session_rx) = mpsc::channel::<Arc<Session>>(64);
        let (inbound_tx, inbound_rx) = mpsc::channel::<MieruInboundRequest>(64);
        let cancel = CancelToken::new();

        let mut bound_tcp_addrs = Vec::new();
        let mut bound_udp_addrs = Vec::new();
        let mut packet_underlays = Vec::new();

        for listen in &cfg.listens {
            match listen.protocol {
                TransportProtocol::Stream => {
                    let listener = TcpListener::bind(listen.bind_addr).await?;
                    bound_tcp_addrs.push(listener.local_addr()?);
                    let reg = user_registry.clone();
                    let tp = effective_pattern.clone();
                    let stx = session_tx.clone();
                    let c_tok = cancel.child();
                    tokio::spawn(async move {
                        loop {
                            tokio::select! {
                                _ = c_tok.cancelled() => break,
                                acc = listener.accept() => {
                                    let Ok((tcp, _)) = acc else { break; };
                                    let _ = tcp.set_nodelay(true);
                                    let _ = StreamUnderlay::new_server(
                                        Box::new(tcp),
                                        mtu,
                                        reg.clone(),
                                        tp.clone(),
                                        stx.clone(),
                                    );
                                }
                            }
                        }
                    });
                }
                TransportProtocol::Packet => {
                    let sock = Arc::new(UdpSocket::bind(listen.bind_addr).await?);
                    bound_udp_addrs.push(sock.local_addr()?);
                    let pconn: ArcPacketConn = Arc::new(TokioUdpPacketConn {
                        socket: sock,
                        closed: AtomicBool::new(false),
                    });
                    let pu = PacketUnderlay::new_server(
                        pconn,
                        mtu,
                        user_registry.clone(),
                        effective_pattern.clone(),
                        session_tx.clone(),
                    );
                    packet_underlays.push(pu);
                }
            }
        }

        let c_sessions = cancel.child();
        tokio::spawn(async move {
            loop {
                let sess_opt = tokio::select! {
                    _ = c_sessions.cancelled() => None,
                    s = session_rx.recv() => s,
                };
                let Some(session) = sess_opt else { break };
                let itx = inbound_tx.clone();
                tokio::spawn(async move {
                    let _ = Self::handle_accepted_session(session, itx).await;
                });
            }
        });

        Ok(Arc::new(Self {
            bound_tcp_addrs,
            bound_udp_addrs,
            user_registry,
            inbound_rx: tokio::sync::Mutex::new(inbound_rx),
            packet_underlays: Mutex::new(packet_underlays),
            cancel,
        }))
    }

    async fn handle_accepted_session(
        session: Arc<Session>,
        inbound_tx: mpsc::Sender<MieruInboundRequest>,
    ) -> Result<(), MieruError> {
        let mut stream = SessionStream::new(session.clone());
        let (cmd, dst) = tokio::time::timeout(
            Duration::from_secs(10),
            read_socks5_request(&mut stream),
        )
        .await
        .map_err(|_| MieruError::Timeout)??;

        let bind_addr = session
            .local_socket_addr()
            .map(Socksaddr::from_socket_addr)
            .unwrap_or_else(Socksaddr::empty);
        let resp = encode_socks5_response(SOCKS5_REPLY_SUCCESS, &bind_addr)?;
        stream.write_all(&resp).await?;
        stream.flush().await?;

        let user = session.user_name();
        let source = session
            .remote_socket_addr()
            .map(Socksaddr::from_socket_addr)
            .unwrap_or_else(Socksaddr::empty);

        match cmd {
            SOCKS5_CMD_CONNECT => {
                let _ = inbound_tx
                    .send(MieruInboundRequest::TcpConnect {
                        user,
                        source,
                        destination: dst,
                        stream: Box::new(stream),
                    })
                    .await;
            }
            SOCKS5_CMD_UDP_ASSOCIATE => {
                let packet_conn: ArcPacketConn =
                    Arc::new(MieruUdpAssociateConn::new(Box::new(stream)));
                let _ = inbound_tx
                    .send(MieruInboundRequest::UdpAssociate {
                        user,
                        source,
                        destination: dst,
                        packet_conn,
                    })
                    .await;
            }
            other => {
                return Err(MieruError::Protocol(format!(
                    "unsupported inner SOCKS5 command 0x{other:02x}"
                )));
            }
        }
        Ok(())
    }

    pub fn tcp_local_addrs(&self) -> &[SocketAddr] {
        &self.bound_tcp_addrs
    }

    pub fn udp_local_addrs(&self) -> &[SocketAddr] {
        &self.bound_udp_addrs
    }

    pub fn update_users(&self, users: Vec<MieruUserConfig>) -> Result<(), MieruError> {
        let mut reg = Vec::with_capacity(users.len());
        for u in &users {
            reg.push(u.to_registered()?);
        }
        self.user_registry.update_users(reg);
        Ok(())
    }

    pub async fn accept(&self) -> Option<MieruInboundRequest> {
        self.inbound_rx.lock().await.recv().await
    }

    /// Runs a standalone exit relay loop dialing outbound TCP/UDP targets via `dialer`.
    pub fn spawn_direct_relay(self: &Arc<Self>, dialer: Option<Arc<dyn Dialer>>) {
        let srv = self.clone();
        let outbound = dialer.unwrap_or_else(|| Arc::new(SystemDialer::default()));
        let c_tok = self.cancel.child();
        tokio::spawn(async move {
            loop {
                let req_opt = tokio::select! {
                    _ = c_tok.cancelled() => None,
                    r = srv.accept() => r,
                };
                let Some(req) = req_opt else { break };
                let out = outbound.clone();
                let child = c_tok.child();
                tokio::spawn(async move {
                    match req {
                        MieruInboundRequest::TcpConnect {
                            destination,
                            mut stream,
                            ..
                        } => {
                            if let Ok(mut remote) = out.dial_stream(&child, &destination).await {
                                let _ =
                                    tokio::io::copy_bidirectional(&mut stream, &mut remote).await;
                            }
                        }
                        MieruInboundRequest::UdpAssociate {
                            destination,
                            packet_conn,
                            ..
                        } => {
                            let Ok(udp_out) = out.listen_packet(&child, &destination).await else {
                                return;
                            };
                            let prefer_v4 = udp_out
                                .local_addr()
                                .ok()
                                .and_then(|a| a.socket_addr())
                                .map(|sa| sa.is_ipv4())
                                .unwrap_or(true);
                            let pc_rx = packet_conn.clone();
                            let uo_tx = udp_out.clone();
                            let c2s = tokio::spawn(async move {
                                loop {
                                    let mut buf = PacketBuf::with_size(65535);
                                    let Ok(dst) = pc_rx.read_packet(&mut buf).await else {
                                        break;
                                    };
                                    let target = if let Some(sa) = dst.socket_addr() {
                                        Socksaddr::from_socket_addr(sa)
                                    } else if let sing::SocksHost::Fqdn(host) = &dst.host {
                                        let Ok(iter) =
                                            tokio::net::lookup_host((host.as_str(), dst.port)).await
                                        else {
                                            continue;
                                        };
                                        let addrs: Vec<SocketAddr> = iter.collect();
                                        let picked = addrs
                                            .iter()
                                            .copied()
                                            .find(|sa| sa.is_ipv4() == prefer_v4)
                                            .or_else(|| addrs.first().copied());
                                        let Some(sa) = picked else { continue };
                                        Socksaddr::from_socket_addr(sa)
                                    } else {
                                        continue;
                                    };
                                    if uo_tx.write_packet(buf, &target).await.is_err() {
                                        break;
                                    }
                                }
                            });
                            let s2c = tokio::spawn(async move {
                                loop {
                                    let mut buf = PacketBuf::with_size(65535);
                                    let Ok(src) = udp_out.read_packet(&mut buf).await else {
                                        break;
                                    };
                                    if packet_conn.write_packet(buf, &src).await.is_err() {
                                        break;
                                    }
                                }
                            });
                            let _ = tokio::join!(c2s, s2c);
                        }
                    }
                });
            }
        });
    }

    pub fn close(&self) {
        self.cancel.cancel();
        for pu in self.packet_underlays.lock().drain(..) {
            pu.close();
        }
    }
}
