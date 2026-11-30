use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use async_trait::async_trait;
use parking_lot::Mutex;
use rand::Rng;
use sing::{ArcPacketConn, BoxStream, CancelToken, Dialer, SocksHost, Socksaddr, SystemDialer};

use crate::cipher::BlockCipher;
use crate::error::MieruError;
use crate::pattern::{HandshakeMode, MultiplexingLevel, TrafficPattern, TransportProtocol};
use crate::session::{Session, SessionStream};
use crate::socks_model::{
    EarlyConn, SOCKS5_CMD_CONNECT, SOCKS5_CMD_UDP_ASSOCIATE, post_dial_handshake,
};
use crate::underlay::{PacketUnderlay, StreamUnderlay};
use crate::uot::MieruUdpAssociateConn;

#[derive(Debug, Clone)]
pub struct MieruPortBinding {
    pub port_start: u16,
    pub port_end: u16,
    pub protocol: TransportProtocol,
}

impl MieruPortBinding {
    pub fn single(port: u16, protocol: TransportProtocol) -> Self {
        Self {
            port_start: port,
            port_end: port,
            protocol,
        }
    }

    pub fn parse_range(range_str: &str, protocol: TransportProtocol) -> Result<Self, MieruError> {
        let trimmed = range_str.trim();
        let (s, e) = if let Some((a, b)) = trimmed.split_once('-') {
            (
                a.trim()
                    .parse::<u16>()
                    .map_err(|e| MieruError::Config(format!("invalid start port: {e}")))?,
                b.trim()
                    .parse::<u16>()
                    .map_err(|e| MieruError::Config(format!("invalid end port: {e}")))?,
            )
        } else {
            let p = trimmed
                .parse::<u16>()
                .map_err(|e| MieruError::Config(format!("invalid port: {e}")))?;
            (p, p)
        };
        if s == 0 || s > e {
            return Err(MieruError::Config(format!(
                "invalid port range {s}-{e}"
            )));
        }
        Ok(Self {
            port_start: s,
            port_end: e,
            protocol,
        })
    }

    pub fn pick_port(&self) -> u16 {
        if self.port_start == self.port_end {
            self.port_start
        } else {
            rand::thread_rng().gen_range(self.port_start..=self.port_end)
        }
    }
}

#[derive(Clone)]
pub struct MieruClientConfig {
    pub server_host: String,
    pub bindings: Vec<MieruPortBinding>,
    pub username: String,
    pub password: String,
    pub mtu: usize,
    pub multiplexing: MultiplexingLevel,
    pub handshake_mode: HandshakeMode,
    pub traffic_pattern: Option<TrafficPattern>,
    pub dialer: Option<Arc<dyn Dialer>>,
}

impl Default for MieruClientConfig {
    fn default() -> Self {
        Self {
            server_host: String::new(),
            bindings: Vec::new(),
            username: String::new(),
            password: String::new(),
            mtu: 1400,
            multiplexing: MultiplexingLevel::Default,
            handshake_mode: HandshakeMode::Default,
            traffic_pattern: None,
            dialer: None,
        }
    }
}

enum ClientUnderlayEntry {
    Stream(Arc<StreamUnderlay>),
    Packet(Arc<PacketUnderlay>),
}

impl ClientUnderlayEntry {
    fn is_reusable(&self, max_sessions: usize) -> bool {
        match self {
            Self::Stream(u) => !u.is_closed() && u.session_count() < max_sessions,
            Self::Packet(u) => {
                !u.is_closed() && !u.is_schedule_expired() && u.session_count() < max_sessions
            }
        }
    }

    fn is_closed(&self) -> bool {
        match self {
            Self::Stream(u) => u.is_closed(),
            Self::Packet(u) => u.is_closed(),
        }
    }

    fn open_session(&self, sid: u32) -> Result<Arc<Session>, MieruError> {
        match self {
            Self::Stream(u) => u.open_client_session(sid),
            Self::Packet(u) => u.open_client_session(sid),
        }
    }

    fn close(&self) {
        match self {
            Self::Stream(u) => u.close(),
            Self::Packet(u) => u.close(),
        }
    }
}

/// Pure-Rust Mieru v3 client supporting multiplexed TCP & UDP underlays,
/// 1-RTT (`HandshakeMode::Standard`) and 0-RTT (`HandshakeMode::NoWait`),
/// and UDP-over-Mieru (`MieruUdpAssociateConn`).
pub struct MieruClient {
    cfg: MieruClientConfig,
    effective_pattern: Option<TrafficPattern>,
    dialer: Arc<dyn Dialer>,
    pool: Mutex<Vec<ClientUnderlayEntry>>,
}

impl MieruClient {
    pub fn new(cfg: MieruClientConfig) -> Result<Arc<Self>, MieruError> {
        if cfg.server_host.trim().is_empty() {
            return Err(MieruError::Config("mieru server_host is empty".into()));
        }
        if cfg.bindings.is_empty() {
            return Err(MieruError::Config("mieru port bindings are empty".into()));
        }
        if cfg.username.is_empty() || cfg.password.is_empty() {
            return Err(MieruError::Config(
                "mieru username and password must be non-empty".into(),
            ));
        }
        let mtu = if cfg.mtu == 0 { 1400 } else { cfg.mtu };
        if !(1280..=1500).contains(&mtu) {
            return Err(MieruError::Config(format!(
                "mieru MTU {mtu} must be in [1280, 1500]"
            )));
        }
        let effective_pattern = match &cfg.traffic_pattern {
            Some(tp) => Some(tp.clone().into_effective()?),
            None => Some(TrafficPattern::default().into_effective()?),
        };
        let dialer = cfg
            .dialer
            .clone()
            .unwrap_or_else(|| Arc::new(SystemDialer::default()));
        let mut cfg = cfg;
        cfg.mtu = mtu;
        Ok(Arc::new(Self {
            cfg,
            effective_pattern,
            dialer,
            pool: Mutex::new(Vec::new()),
        }))
    }

    fn next_session_id() -> u32 {
        let mut rng = rand::thread_rng();
        loop {
            let id: u32 = rng.r#gen();
            if id != 0 {
                return id;
            }
        }
    }

    async fn acquire_session(&self, cancel: &CancelToken) -> Result<SessionStream, MieruError> {
        let factor = self.cfg.multiplexing.factor();
        let max_sessions_per_underlay = if factor == 0 { 1 } else { factor * 4 };

        if factor > 0 {
            let mut g = self.pool.lock();
            g.retain(|u| !u.is_closed());
            let candidates: Vec<usize> = g
                .iter()
                .enumerate()
                .filter(|(_, u)| u.is_reusable(max_sessions_per_underlay))
                .map(|(i, _)| i)
                .collect();
            if !candidates.is_empty() {
                let pick = candidates[rand::thread_rng().gen_range(0..candidates.len())];
                let sid = Self::next_session_id();
                if let Ok(session) = g[pick].open_session(sid) {
                    return Ok(SessionStream::new(session));
                }
            }
        }

        let binding = {
            let idx = rand::thread_rng().gen_range(0..self.cfg.bindings.len());
            self.cfg.bindings[idx].clone()
        };
        let port = binding.pick_port();
        let nonce_pat = self
            .effective_pattern
            .as_ref()
            .and_then(|tp| tp.nonce.clone());

        let entry = match binding.protocol {
            TransportProtocol::Stream => {
                let target = Socksaddr::parse(&format!("{}:{port}", self.cfg.server_host));
                let target = if target.host == SocksHost::Empty {
                    Socksaddr {
                        host: SocksHost::Fqdn(self.cfg.server_host.clone()),
                        port,
                    }
                } else {
                    target
                };
                let conn = self.dialer.dial_stream(cancel, &target).await?;
                let cipher = BlockCipher::from_password(
                    &self.cfg.username,
                    self.cfg.password.as_bytes(),
                    false,
                    nonce_pat,
                )?;
                let u = StreamUnderlay::new_client(
                    conn,
                    self.cfg.mtu,
                    cipher,
                    self.effective_pattern.clone(),
                )?;
                ClientUnderlayEntry::Stream(u)
            }
            TransportProtocol::Packet => {
                let server_sock: SocketAddr =
                    if let Ok(sa) = format!("{}:{port}", self.cfg.server_host).parse() {
                        sa
                    } else {
                        tokio::net::lookup_host((self.cfg.server_host.as_str(), port))
                            .await?
                            .next()
                            .ok_or_else(|| {
                                MieruError::Config(format!(
                                    "failed to resolve UDP server {}:{}",
                                    self.cfg.server_host, port
                                ))
                            })?
                    };
                let target = Socksaddr::from_socket_addr(server_sock);
                let pconn = self.dialer.listen_packet(cancel, &target).await?;
                let cipher = BlockCipher::from_password(
                    &self.cfg.username,
                    self.cfg.password.as_bytes(),
                    true,
                    nonce_pat,
                )?;
                let u = PacketUnderlay::new_client(
                    pconn,
                    server_sock,
                    self.cfg.mtu,
                    cipher,
                    self.effective_pattern.clone(),
                )?;
                ClientUnderlayEntry::Packet(u)
            }
        };

        let sid = Self::next_session_id();
        let session = entry.open_session(sid)?;
        if factor > 0 {
            self.pool.lock().push(entry);
        }
        Ok(SessionStream::new(session))
    }

    pub async fn dial_tcp_stream(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> Result<BoxStream, MieruError> {
        let mut session_stream = self.acquire_session(cancel).await?;
        if self.cfg.handshake_mode == HandshakeMode::NoWait {
            let early = EarlyConn::new(
                Box::new(session_stream),
                SOCKS5_CMD_CONNECT,
                destination,
            )?;
            Ok(Box::new(early))
        } else {
            post_dial_handshake(&mut session_stream, SOCKS5_CMD_CONNECT, destination).await?;
            Ok(Box::new(session_stream))
        }
    }

    pub async fn dial_udp_associate(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> Result<ArcPacketConn, MieruError> {
        let mut session_stream = self.acquire_session(cancel).await?;
        let tunnel_stream: BoxStream = if self.cfg.handshake_mode == HandshakeMode::NoWait {
            let early = EarlyConn::new(
                Box::new(session_stream),
                SOCKS5_CMD_UDP_ASSOCIATE,
                destination,
            )?;
            Box::new(early)
        } else {
            post_dial_handshake(&mut session_stream, SOCKS5_CMD_UDP_ASSOCIATE, destination).await?;
            Box::new(session_stream)
        };
        Ok(Arc::new(MieruUdpAssociateConn::new(tunnel_stream)))
    }

    pub fn close(&self) {
        let entries: Vec<ClientUnderlayEntry> = self.pool.lock().drain(..).collect();
        for e in entries {
            e.close();
        }
    }
}

#[async_trait]
impl Dialer for MieruClient {
    async fn dial_stream(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<BoxStream> {
        self.dial_tcp_stream(cancel, destination)
            .await
            .map_err(Into::into)
    }

    async fn listen_packet(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<ArcPacketConn> {
        self.dial_udp_associate(cancel, destination)
            .await
            .map_err(Into::into)
    }
}
