use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use parking_lot::{Mutex, RwLock};
use rand::Rng;
use sing::{ArcPacketConn, BoxStream, PacketBuf, Socksaddr};
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::{Mutex as AsyncMutex, Notify, mpsc};

use crate::cipher::{
    BlockCipher, DEFAULT_NONCE_SIZE, DEFAULT_OVERHEAD, KEY_REFRESH_INTERVAL_SECS, RegisteredUser,
    ServerUserRegistry,
};
use crate::error::MieruError;
use crate::metadata::{
    METADATA_LENGTH, Metadata, PACKET_NON_HEADER_POSITION, PACKET_OVERHEAD, ProtocolType,
    STREAM_OVERHEAD, Segment, SessionStruct, StatusCode, decode_low_entropy_encrypted_payload,
    encode_low_entropy_encrypted_payload,
};
use crate::padding::{
    PaddingPosition, max_padding_size_with_traffic_pattern, new_ascii_padding,
    new_recommended_session_padding,
};
use crate::pattern::{TrafficPattern, TransportProtocol};
use crate::replay::ReplayCache;
use crate::session::{Session, UnderlaySink, SEGMENT_CHAN_CAPACITY};

const SESSION_ACCEPT_BACKLOG: usize = 64;
const IDLE_PACKET_SESSION_TIMEOUT_US: i64 = 60_000_000;

fn stream_replay_cache() -> &'static ReplayCache {
    static CACHE: OnceLock<ReplayCache> = OnceLock::new();
    CACHE.get_or_init(|| {
        ReplayCache::new(
            65_536,
            Duration::from_secs((KEY_REFRESH_INTERVAL_SECS * 3) as u64),
        )
    })
}

fn packet_replay_cache() -> &'static ReplayCache {
    static CACHE: OnceLock<ReplayCache> = OnceLock::new();
    CACHE.get_or_init(|| {
        ReplayCache::new(
            65_536,
            Duration::from_secs((KEY_REFRESH_INTERVAL_SECS * 3) as u64),
        )
    })
}

fn validate_server_segment_direction(proto: ProtocolType) -> Result<(), MieruError> {
    match proto {
        ProtocolType::OpenSessionRequest
        | ProtocolType::CloseSessionRequest
        | ProtocolType::CloseSessionResponse
        | ProtocolType::DataClientToServer
        | ProtocolType::DataClientToServerLowEntropy
        | ProtocolType::AckClientToServer => Ok(()),
        _ => Err(MieruError::Protocol(format!(
            "protocol {proto:?} has wrong direction for server"
        ))),
    }
}

pub struct StreamUnderlay {
    is_client: bool,
    mtu: usize,
    local_addr: Option<SocketAddr>,
    remote_addr: Option<SocketAddr>,
    traffic_pattern: Option<TrafficPattern>,

    writer: AsyncMutex<WriteHalf<BoxStream>>,
    send_cipher: Mutex<Option<Arc<BlockCipher>>>,
    recv_cipher: Mutex<Option<Arc<BlockCipher>>>,
    client_block: Option<Arc<BlockCipher>>,
    server_users: Option<Arc<ServerUserRegistry>>,
    authenticated_user: Mutex<Option<RegisteredUser>>,

    sessions: RwLock<HashMap<u32, Arc<Session>>>,
    ready_tx: mpsc::Sender<Arc<Session>>,
    closed: AtomicBool,
    done_notify: Notify,
}

impl StreamUnderlay {
    pub fn new_client(
        conn: BoxStream,
        mtu: usize,
        block: Arc<BlockCipher>,
        traffic_pattern: Option<TrafficPattern>,
    ) -> Result<Arc<Self>, MieruError> {
        if block.is_stateless() {
            return Err(MieruError::Config(
                "stream underlay cipher must be stateful (implicit nonce)".into(),
            ));
        }
        let local_addr = conn.local_addr().ok().and_then(|a| a.socket_addr());
        let remote_addr = conn.remote_addr().ok().and_then(|a| a.socket_addr());
        let (rd, wr) = tokio::io::split(conn);
        let (ready_tx, _ready_rx) = mpsc::channel(1);
        let underlay = Arc::new(Self {
            is_client: true,
            mtu,
            local_addr,
            remote_addr,
            traffic_pattern,
            writer: AsyncMutex::new(wr),
            send_cipher: Mutex::new(None),
            recv_cipher: Mutex::new(None),
            client_block: Some(block),
            server_users: None,
            authenticated_user: Mutex::new(None),
            sessions: RwLock::new(HashMap::new()),
            ready_tx,
            closed: AtomicBool::new(false),
            done_notify: Notify::new(),
        });
        let u_loop = underlay.clone();
        tokio::spawn(async move {
            let _ = u_loop.run_event_loop(rd).await;
            u_loop.close();
        });
        Ok(underlay)
    }

    pub fn new_server(
        conn: BoxStream,
        mtu: usize,
        server_users: Arc<ServerUserRegistry>,
        traffic_pattern: Option<TrafficPattern>,
        ready_tx: mpsc::Sender<Arc<Session>>,
    ) -> Arc<Self> {
        let local_addr = conn.local_addr().ok().and_then(|a| a.socket_addr());
        let remote_addr = conn.remote_addr().ok().and_then(|a| a.socket_addr());
        let (rd, wr) = tokio::io::split(conn);
        let underlay = Arc::new(Self {
            is_client: false,
            mtu,
            local_addr,
            remote_addr,
            traffic_pattern,
            writer: AsyncMutex::new(wr),
            send_cipher: Mutex::new(None),
            recv_cipher: Mutex::new(None),
            client_block: None,
            server_users: Some(server_users),
            authenticated_user: Mutex::new(None),
            sessions: RwLock::new(HashMap::new()),
            ready_tx,
            closed: AtomicBool::new(false),
            done_notify: Notify::new(),
        });
        let u_loop = underlay.clone();
        tokio::spawn(async move {
            let _ = u_loop.run_event_loop(rd).await;
            u_loop.close();
        });
        underlay
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    pub fn session_count(&self) -> usize {
        self.sessions.read().len()
    }

    pub fn open_client_session(self: &Arc<Self>, session_id: u32) -> Result<Arc<Session>, MieruError> {
        if !self.is_client {
            return Err(MieruError::Protocol("not a client underlay".into()));
        }
        if self.is_closed() {
            return Err(MieruError::Closed);
        }
        if session_id == 0 {
            return Err(MieruError::Protocol("session ID 0 is reserved".into()));
        }
        let (session, recv_rx) = Session::new(
            session_id,
            true,
            self.mtu,
            TransportProtocol::Stream,
            self.traffic_pattern.clone(),
            None,
        );
        {
            let mut g = self.sessions.write();
            if g.contains_key(&session_id) {
                return Err(MieruError::Protocol(format!(
                    "session ID {session_id} already active"
                )));
            }
            g.insert(session_id, session.clone());
        }
        session.attach(self.clone(), self.remote_addr, recv_rx);
        Ok(session)
    }

    pub fn close(&self) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        let sessions: Vec<Arc<Session>> = self.sessions.write().drain().map(|(_, s)| s).collect();
        for s in sessions {
            s.finalize_close();
        }
        self.done_notify.notify_waiters();
    }

    fn clean_closed_sessions(&self) {
        self.sessions.write().retain(|_, s| !s.is_closed());
    }

    fn ensure_send_cipher(&self) -> Result<(Arc<BlockCipher>, bool), MieruError> {
        let mut g = self.send_cipher.lock();
        if let Some(c) = g.as_ref() {
            return Ok((c.clone(), false));
        }
        let cipher = if self.is_client {
            self.client_block
                .as_ref()
                .ok_or_else(|| MieruError::Crypto("missing client block cipher".into()))?
                .clone_cipher()
        } else {
            let recv = self
                .recv_cipher
                .lock()
                .clone()
                .ok_or_else(|| MieruError::Crypto("server recv cipher not initialized".into()))?;
            recv.clone_for_fresh_implicit_send()
        };
        *g = Some(cipher.clone());
        Ok((cipher, true))
    }

    async fn run_event_loop(self: &Arc<Self>, mut rd: ReadHalf<BoxStream>) -> Result<(), MieruError> {
        let mut clean_interval = tokio::time::interval(Duration::from_secs(5));
        clean_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                _ = self.done_notify.notified() => return Ok(()),
                _ = clean_interval.tick() => {
                    self.clean_closed_sessions();
                }
                seg_res = self.read_one_segment(&mut rd) => {
                    let seg = seg_res?;
                    self.dispatch_segment(seg).await?;
                }
            }
        }
    }

    async fn read_one_segment(&self, rd: &mut ReadHalf<BoxStream>) -> Result<Segment, MieruError> {
        let first_read = self.recv_cipher.lock().is_none();
        let meta_wire_len = METADATA_LENGTH
            + DEFAULT_OVERHEAD
            + if first_read { DEFAULT_NONCE_SIZE } else { 0 };
        let mut encrypted_meta = vec![0u8; meta_wire_len];
        rd.read_exact(&mut encrypted_meta).await?;

        let is_replay =
            stream_replay_cache().is_duplicate(&encrypted_meta[..DEFAULT_OVERHEAD], "");

        let (decrypted_meta, recv_cipher, newly_authed) = if first_read {
            if self.is_client {
                let c = self
                    .client_block
                    .as_ref()
                    .ok_or_else(|| MieruError::Crypto("missing client cipher".into()))?
                    .clone_cipher();
                let pt = c.decrypt(&encrypted_meta)?;
                *self.recv_cipher.lock() = Some(c.clone());
                (pt, c, None)
            } else {
                let users = self
                    .server_users
                    .as_ref()
                    .ok_or_else(|| MieruError::Crypto("missing server user registry".into()))?;
                let src_ip = self.remote_addr.map(|a| a.ip());
                let (block, _, user) = match users.discover(&encrypted_meta, src_ip, true) {
                    Ok(v) => v,
                    Err(e) => {
                        if is_replay {
                            return Err(MieruError::Replay("TCP new-session replay".into()));
                        }
                        return Err(e);
                    }
                };
                if is_replay {
                    return Err(MieruError::Replay(
                        "TCP replay with decrypted metadata".into(),
                    ));
                }
                if let Some(tp) = &self.traffic_pattern {
                    block.set_nonce_pattern(tp.nonce.clone());
                }
                block.set_implicit_nonce_mode(true);
                let pt = block.decrypt(&encrypted_meta)?;
                *self.recv_cipher.lock() = Some(block.clone());
                (pt, block, Some(user))
            }
        } else {
            let c = self
                .recv_cipher
                .lock()
                .clone()
                .ok_or_else(|| MieruError::Crypto("missing recv cipher".into()))?;
            let pt = c.decrypt(&encrypted_meta)?;
            (pt, c, None)
        };

        let meta = Metadata::unmarshal(&decrypted_meta)?;
        let mut seg = match meta {
            Metadata::Session(ss) => {
                let mut payload = Vec::new();
                if ss.payload_len > 0 {
                    let mut enc_payload =
                        vec![0u8; usize::from(ss.payload_len) + DEFAULT_OVERHEAD];
                    rd.read_exact(&mut enc_payload).await?;
                    let _ =
                        stream_replay_cache().is_duplicate(&enc_payload[..DEFAULT_OVERHEAD], "");
                    payload = recv_cipher.decrypt(&enc_payload)?;
                }
                if ss.suffix_len > 0 {
                    let mut pad = vec![0u8; usize::from(ss.suffix_len)];
                    rd.read_exact(&mut pad).await?;
                }
                Segment {
                    metadata: Metadata::Session(ss),
                    payload,
                    transport: TransportProtocol::Stream,
                    ack_count: 0,
                    tx_count: 0,
                    tx_time_us: 0,
                    tx_timeout: Duration::ZERO,
                    block: Some(recv_cipher),
                    auth_user: newly_authed,
                    remote_addr: self.remote_addr,
                }
            }
            Metadata::DataAck(das) => {
                if das.prefix_len > 0 {
                    let mut pad1 = vec![0u8; usize::from(das.prefix_len)];
                    rd.read_exact(&mut pad1).await?;
                }
                let mut payload = Vec::new();
                if das.payload_len > 0 {
                    let wire_len = usize::from(das.payload_len) + DEFAULT_OVERHEAD;
                    let mut enc_payload = vec![0u8; wire_len];
                    rd.read_exact(&mut enc_payload).await?;
                    if das.protocol.is_low_entropy() {
                        enc_payload = decode_low_entropy_encrypted_payload(&enc_payload, &das)?;
                    }
                    let _ =
                        stream_replay_cache().is_duplicate(&enc_payload[..DEFAULT_OVERHEAD], "");
                    payload = recv_cipher.decrypt(&enc_payload)?;
                }
                if das.suffix_len > 0 {
                    let mut pad2 = vec![0u8; usize::from(das.suffix_len)];
                    rd.read_exact(&mut pad2).await?;
                }
                Segment {
                    metadata: Metadata::DataAck(das),
                    payload,
                    transport: TransportProtocol::Stream,
                    ack_count: 0,
                    tx_count: 0,
                    tx_time_us: 0,
                    tx_timeout: Duration::ZERO,
                    block: Some(recv_cipher),
                    auth_user: newly_authed,
                    remote_addr: self.remote_addr,
                }
            }
        };

        if seg.auth_user.is_none()
            && let Some(u) = self.authenticated_user.lock().clone()
        {
            seg.auth_user = Some(u);
        }
        Ok(seg)
    }

    async fn dispatch_segment(self: &Arc<Self>, seg: Segment) -> Result<(), MieruError> {
        let proto = seg.protocol();
        if !self.is_client
            && seg.auth_user.is_some()
            && self.authenticated_user.lock().is_none()
            && (proto != ProtocolType::OpenSessionRequest || seg.session_id() == 0)
        {
            return Err(MieruError::Protocol(format!(
                "first TCP server segment must be OpenSessionRequest with non-zero ID, got {proto:?}"
            )));
        }

        if proto.is_session() {
            match proto {
                ProtocolType::OpenSessionRequest => {
                    if self.is_client {
                        return Err(MieruError::Protocol(
                            "client received OpenSessionRequest".into(),
                        ));
                    }
                    let sid = seg.session_id();
                    if sid == 0 {
                        return Err(MieruError::Protocol("reserved session ID 0".into()));
                    }
                    if self.sessions.read().contains_key(&sid) {
                        return Ok(());
                    }
                    let user = seg
                        .auth_user
                        .clone()
                        .or_else(|| self.authenticated_user.lock().clone());
                    if let (Some(u), Some(reg)) = (&user, &self.server_users) {
                        *self.authenticated_user.lock() = Some(u.clone());
                        reg.record_authenticated_source(self.remote_addr.map(|a| a.ip()), &u.name);
                    }
                    let (session, recv_rx) = Session::new(
                        sid,
                        false,
                        self.mtu,
                        TransportProtocol::Stream,
                        self.traffic_pattern.clone(),
                        user,
                    );
                    self.sessions.write().insert(sid, session.clone());
                    session.attach(self.clone(), self.remote_addr, recv_rx);
                    if !session.deliver_segment(seg).await {
                        return Err(MieruError::Closed);
                    }
                    let _ = self.ready_tx.send(session).await;
                }
                ProtocolType::OpenSessionResponse => {
                    if !self.is_client {
                        return Err(MieruError::Protocol(
                            "server received OpenSessionResponse".into(),
                        ));
                    }
                    let sid = seg.session_id();
                    let s = self
                        .sessions
                        .read()
                        .get(&sid)
                        .cloned()
                        .ok_or_else(|| MieruError::Protocol(format!("session {sid} not found")))?;
                    let _ = s.deliver_segment(seg).await;
                }
                ProtocolType::CloseSessionRequest | ProtocolType::CloseSessionResponse => {
                    let sid = seg.session_id();
                    let s_opt = self.sessions.read().get(&sid).cloned();
                    if let Some(s) = s_opt {
                        let _ = s.deliver_segment(seg).await;
                    }
                }
                _ => {}
            }
        } else if proto.is_data_ack() {
            let sid = seg.session_id();
            let s_opt = self.sessions.read().get(&sid).cloned();
            if let Some(s) = s_opt {
                let _ = s.deliver_segment(seg).await;
            } else if let Metadata::DataAck(das) = &seg.metadata {
                let mut close_req = Segment {
                    metadata: Metadata::Session(SessionStruct {
                        protocol: ProtocolType::CloseSessionRequest,
                        timestamp: 0,
                        session_id: sid,
                        seq: das.un_ack_seq,
                        status_code: StatusCode::Ok as u8,
                        payload_len: 0,
                        suffix_len: 0,
                    }),
                    payload: Vec::new(),
                    transport: TransportProtocol::Stream,
                    ack_count: 0,
                    tx_count: 0,
                    tx_time_us: 0,
                    tx_timeout: Duration::ZERO,
                    block: None,
                    auth_user: None,
                    remote_addr: self.remote_addr,
                };
                self.write_segment(&mut close_req, self.remote_addr).await?;
            }
        }
        Ok(())
    }

    async fn write_bytes_with_possible_fragment(&self, data: &[u8]) -> Result<(), MieruError> {
        let frag_cfg = self
            .traffic_pattern
            .as_ref()
            .and_then(|tp| tp.tcp_fragment.as_ref());
        let enabled = frag_cfg.and_then(|f| f.enable).unwrap_or(false);
        let max_sleep_ms = frag_cfg.and_then(|f| f.max_sleep_ms).unwrap_or(0).max(0) as u64;

        let mut wr = self.writer.lock().await;
        if !enabled || data.len() <= 2 {
            wr.write_all(data).await?;
            return Ok(());
        }

        let total = data.len();
        let min_chunk = ((total as f64).sqrt() as usize) + 1;
        let max_chunk = min_chunk.max(total / 2);
        let mut offset = 0usize;
        while offset < total {
            let step = {
                let mut rng = rand::thread_rng();
                rng.gen_range(min_chunk..=max_chunk).min(total - offset)
            };
            wr.write_all(&data[offset..offset + step]).await?;
            offset += step;
            if offset < total && max_sleep_ms > 0 {
                let sleep_ms = rand::thread_rng().gen_range(0..=max_sleep_ms);
                if sleep_ms > 0 {
                    tokio::time::sleep(Duration::from_millis(sleep_ms)).await;
                }
            }
        }
        Ok(())
    }
}

#[async_trait]
impl UnderlaySink for StreamUnderlay {
    fn transport_protocol(&self) -> TransportProtocol {
        TransportProtocol::Stream
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        self.local_addr
    }

    fn remote_addr(&self) -> Option<SocketAddr> {
        self.remote_addr
    }

    async fn write_segment(
        &self,
        seg: &mut Segment,
        _remote_addr: Option<SocketAddr>,
    ) -> Result<(), MieruError> {
        let (send, _first_write) = self.ensure_send_cipher()?;
        match &mut seg.metadata {
            Metadata::Session(ss) => {
                ss.payload_len = seg.payload.len() as u16;
                let max_pad = max_padding_size_with_traffic_pattern(
                    self.mtu,
                    TransportProtocol::Stream,
                    usize::from(ss.payload_len),
                    0,
                    self.traffic_pattern.as_ref(),
                    PaddingPosition::End,
                );
                let padding = new_recommended_session_padding(
                    max_pad,
                    STREAM_OVERHEAD + usize::from(ss.payload_len),
                    &send.user_name(),
                );
                ss.suffix_len = padding.len() as u8;
                let meta_pt = ss.marshal();
                let meta_ct = send.encrypt(&meta_pt)?;
                let mut out = Vec::with_capacity(
                    meta_ct.len()
                        + if seg.payload.is_empty() {
                            0
                        } else {
                            seg.payload.len() + DEFAULT_OVERHEAD
                        }
                        + padding.len(),
                );
                out.extend_from_slice(&meta_ct);
                if !seg.payload.is_empty() {
                    let payload_ct = send.encrypt(&seg.payload)?;
                    out.extend_from_slice(&payload_ct);
                }
                out.extend_from_slice(&padding);
                self.write_bytes_with_possible_fragment(&out).await
            }
            Metadata::DataAck(das) => {
                let low_entropy = das.protocol.is_low_entropy();
                if low_entropy {
                    das.prepare_low_entropy_for_send(seg.payload.len())?;
                }
                let max_mid = max_padding_size_with_traffic_pattern(
                    self.mtu,
                    TransportProtocol::Stream,
                    usize::from(das.payload_len),
                    0,
                    self.traffic_pattern.as_ref(),
                    PaddingPosition::Middle,
                );
                let pad1 = new_ascii_padding(max_mid, 0);
                let max_end = max_padding_size_with_traffic_pattern(
                    self.mtu,
                    TransportProtocol::Stream,
                    usize::from(das.payload_len),
                    pad1.len(),
                    self.traffic_pattern.as_ref(),
                    PaddingPosition::End,
                );
                let pad2 = new_ascii_padding(max_end, 0);
                das.prefix_len = pad1.len() as u8;
                das.suffix_len = pad2.len() as u8;

                let meta_pt = das.marshal();
                let meta_ct = send.encrypt(&meta_pt)?;
                let mut out = Vec::with_capacity(
                    meta_ct.len()
                        + pad1.len()
                        + usize::from(das.payload_len)
                        + DEFAULT_OVERHEAD
                        + pad2.len(),
                );
                out.extend_from_slice(&meta_ct);
                out.extend_from_slice(&pad1);
                if !seg.payload.is_empty() {
                    let payload_ct = send.encrypt(&seg.payload)?;
                    if low_entropy {
                        let wire_payload = encode_low_entropy_encrypted_payload(&payload_ct, das)?;
                        out.extend_from_slice(&wire_payload);
                    } else {
                        out.extend_from_slice(&payload_ct);
                    }
                }
                out.extend_from_slice(&pad2);
                let mut wr = self.writer.lock().await;
                wr.write_all(&out).await?;
                Ok(())
            }
        }
    }
}

pub struct PacketUnderlay {
    is_client: bool,
    mtu: usize,
    conn: ArcPacketConn,
    server_addr: Option<SocketAddr>,
    traffic_pattern: Option<TrafficPattern>,
    created_at: Instant,

    client_block: Option<Arc<BlockCipher>>,
    server_users: Option<Arc<ServerUserRegistry>>,

    sessions: RwLock<HashMap<u32, Arc<Session>>>,
    ready_tx: mpsc::Sender<Arc<Session>>,
    closed: AtomicBool,
    done_notify: Notify,
}

impl PacketUnderlay {
    pub fn new_client(
        conn: ArcPacketConn,
        server_addr: SocketAddr,
        mtu: usize,
        block: Arc<BlockCipher>,
        traffic_pattern: Option<TrafficPattern>,
    ) -> Result<Arc<Self>, MieruError> {
        if !block.is_stateless() {
            return Err(MieruError::Config(
                "packet underlay cipher must be stateless".into(),
            ));
        }
        let (ready_tx, _ready_rx) = mpsc::channel(1);
        let underlay = Arc::new(Self {
            is_client: true,
            mtu,
            conn,
            server_addr: Some(server_addr),
            traffic_pattern,
            created_at: Instant::now(),
            client_block: Some(block),
            server_users: None,
            sessions: RwLock::new(HashMap::new()),
            ready_tx,
            closed: AtomicBool::new(false),
            done_notify: Notify::new(),
        });
        let u_loop = underlay.clone();
        tokio::spawn(async move {
            let _ = u_loop.run_event_loop().await;
            u_loop.close();
        });
        Ok(underlay)
    }

    pub fn new_server(
        conn: ArcPacketConn,
        mtu: usize,
        server_users: Arc<ServerUserRegistry>,
        traffic_pattern: Option<TrafficPattern>,
        ready_tx: mpsc::Sender<Arc<Session>>,
    ) -> Arc<Self> {
        let underlay = Arc::new(Self {
            is_client: false,
            mtu,
            conn,
            server_addr: None,
            traffic_pattern,
            created_at: Instant::now(),
            client_block: None,
            server_users: Some(server_users),
            sessions: RwLock::new(HashMap::new()),
            ready_tx,
            closed: AtomicBool::new(false),
            done_notify: Notify::new(),
        });
        let u_loop = underlay.clone();
        tokio::spawn(async move {
            let _ = u_loop.run_event_loop().await;
            u_loop.close();
        });
        underlay
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    pub fn is_schedule_expired(&self) -> bool {
        self.created_at.elapsed() >= Duration::from_secs((KEY_REFRESH_INTERVAL_SECS / 2) as u64)
    }

    pub fn session_count(&self) -> usize {
        self.sessions.read().len()
    }

    pub fn open_client_session(self: &Arc<Self>, session_id: u32) -> Result<Arc<Session>, MieruError> {
        if !self.is_client {
            return Err(MieruError::Protocol("not a client underlay".into()));
        }
        if self.is_closed() {
            return Err(MieruError::Closed);
        }
        if session_id == 0 {
            return Err(MieruError::Protocol("session ID 0 is reserved".into()));
        }
        let (session, recv_rx) = Session::new(
            session_id,
            true,
            self.mtu,
            TransportProtocol::Packet,
            self.traffic_pattern.clone(),
            None,
        );
        {
            let mut g = self.sessions.write();
            if g.contains_key(&session_id) {
                return Err(MieruError::Protocol(format!(
                    "session ID {session_id} already active"
                )));
            }
            g.insert(session_id, session.clone());
        }
        session.attach(self.clone(), self.server_addr, recv_rx);
        Ok(session)
    }

    pub fn close(&self) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        let sessions: Vec<Arc<Session>> = self.sessions.write().drain().map(|(_, s)| s).collect();
        for s in sessions {
            s.finalize_close();
        }
        let conn = self.conn.clone();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let _ = conn.close().await;
            });
        }
        self.done_notify.notify_waiters();
    }

    fn clean_sessions(&self) {
        let now = (crate::cipher::current_unix_nanos() / 1_000) as i64;
        let mut stale = Vec::new();
        {
            let mut g = self.sessions.write();
            g.retain(|_, s| {
                if s.is_closed() {
                    return false;
                }
                if now - s.last_rx_micros() > IDLE_PACKET_SESSION_TIMEOUT_US {
                    stale.push(s.clone());
                    return false;
                }
                true
            });
        }
        for s in stale {
            s.finalize_close();
        }
    }

    async fn run_event_loop(self: &Arc<Self>) -> Result<(), MieruError> {
        let mut clean_interval = tokio::time::interval(Duration::from_secs(5));
        clean_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            let mut pbuf = PacketBuf::with_size(2048);
            tokio::select! {
                _ = self.done_notify.notified() => return Ok(()),
                _ = clean_interval.tick() => {
                    self.clean_sessions();
                }
                res = self.conn.read_packet(&mut pbuf) => {
                    let saddr = res?;
                    let Some(peer_addr) = saddr.socket_addr() else {
                        continue;
                    };
                    if let Some(seg) = self.parse_datagram(pbuf.bytes(), peer_addr) {
                        self.dispatch_segment(seg, peer_addr).await;
                    }
                }
            }
        }
    }

    fn try_decrypt_existing_session(
        &self,
        encrypted_meta: &[u8],
        peer_addr: SocketAddr,
    ) -> Option<(Vec<u8>, Arc<BlockCipher>)> {
        let candidates: Vec<Arc<BlockCipher>> = self
            .sessions
            .read()
            .values()
            .filter(|s| s.remote_socket_addr() == Some(peer_addr))
            .filter_map(|s| s.block_cipher())
            .collect();
        for c in candidates {
            if let Ok(pt) = c.decrypt_stateless(encrypted_meta) {
                return Some((pt, c));
            }
        }
        None
    }

    fn parse_datagram(&self, b: &[u8], peer_addr: SocketAddr) -> Option<Segment> {
        if self.is_client && Some(peer_addr) != self.server_addr {
            return None;
        }
        if b.len() < PACKET_NON_HEADER_POSITION {
            return None;
        }
        let encrypted_meta = &b[..PACKET_NON_HEADER_POSITION];
        let is_replay = packet_replay_cache()
            .is_duplicate(&encrypted_meta[..DEFAULT_OVERHEAD], &peer_addr.to_string());
        let mut nonce = [0u8; DEFAULT_NONCE_SIZE];
        nonce.copy_from_slice(&encrypted_meta[..DEFAULT_NONCE_SIZE]);

        let (decrypted_meta, cipher, newly_authed) = if self.is_client {
            let c = self.client_block.as_ref()?.clone();
            let pt = c.decrypt_stateless(encrypted_meta).ok()?;
            (pt, c, None)
        } else if let Some((pt, c)) = self.try_decrypt_existing_session(encrypted_meta, peer_addr) {
            (pt, c, None)
        } else {
            let users = self.server_users.as_ref()?;
            let (c, pt, user) = users
                .discover(encrypted_meta, Some(peer_addr.ip()), false)
                .ok()?;
            if is_replay {
                return None;
            }
            if let Some(tp) = &self.traffic_pattern {
                c.set_nonce_pattern(tp.nonce.clone());
            }
            (pt, c, Some(user))
        };

        let meta = Metadata::unmarshal(&decrypted_meta).ok()?;
        let remaining = &b[PACKET_NON_HEADER_POSITION..];
        let seg = match meta {
            Metadata::Session(ss) => {
                let mut payload = Vec::new();
                if ss.payload_len > 0 {
                    let wire_len = usize::from(ss.payload_len) + DEFAULT_OVERHEAD;
                    if remaining.len() != wire_len + usize::from(ss.suffix_len) {
                        return None;
                    }
                    payload = cipher
                        .decrypt_with_nonce(&nonce, &remaining[..wire_len])
                        .ok()?;
                } else if remaining.len() != usize::from(ss.suffix_len) {
                    return None;
                }
                Segment {
                    metadata: Metadata::Session(ss),
                    payload,
                    transport: TransportProtocol::Packet,
                    ack_count: 0,
                    tx_count: 0,
                    tx_time_us: 0,
                    tx_timeout: Duration::ZERO,
                    block: Some(cipher),
                    auth_user: newly_authed,
                    remote_addr: Some(peer_addr),
                }
            }
            Metadata::DataAck(das) => {
                let prefix_len = usize::from(das.prefix_len);
                if prefix_len > remaining.len() {
                    return None;
                }
                let rem = &remaining[prefix_len..];
                let mut payload = Vec::new();
                if das.payload_len > 0 {
                    let wire_len = usize::from(das.payload_len) + DEFAULT_OVERHEAD;
                    if rem.len() != wire_len + usize::from(das.suffix_len) {
                        return None;
                    }
                    let mut enc_payload = rem[..wire_len].to_vec();
                    if das.protocol.is_low_entropy() {
                        enc_payload =
                            decode_low_entropy_encrypted_payload(&enc_payload, &das).ok()?;
                    }
                    payload = cipher.decrypt_with_nonce(&nonce, &enc_payload).ok()?;
                } else if rem.len() != usize::from(das.suffix_len) {
                    return None;
                }
                Segment {
                    metadata: Metadata::DataAck(das),
                    payload,
                    transport: TransportProtocol::Packet,
                    ack_count: 0,
                    tx_count: 0,
                    tx_time_us: 0,
                    tx_timeout: Duration::ZERO,
                    block: Some(cipher),
                    auth_user: newly_authed,
                    remote_addr: Some(peer_addr),
                }
            }
        };

        if !self.is_client && seg.auth_user.is_some() {
            if validate_server_segment_direction(seg.protocol()).is_err() {
                return None;
            }
            if seg.protocol() == ProtocolType::OpenSessionRequest && seg.session_id() == 0 {
                return None;
            }
        }
        Some(seg)
    }

    async fn dispatch_segment(self: &Arc<Self>, seg: Segment, peer_addr: SocketAddr) {
        let proto = seg.protocol();
        if proto.is_session() {
            match proto {
                ProtocolType::OpenSessionRequest => {
                    if self.is_client || seg.session_id() == 0 {
                        return;
                    }
                    let sid = seg.session_id();
                    if self.sessions.read().contains_key(&sid) {
                        return;
                    }
                    if self.ready_tx.capacity() == 0 {
                        return;
                    }
                    let user = seg.auth_user.clone();
                    if let (Some(u), Some(reg)) = (&user, &self.server_users) {
                        reg.record_authenticated_source(Some(peer_addr.ip()), &u.name);
                    }
                    let (session, recv_rx) = Session::new(
                        sid,
                        false,
                        self.mtu,
                        TransportProtocol::Packet,
                        self.traffic_pattern.clone(),
                        user,
                    );
                    self.sessions.write().insert(sid, session.clone());
                    session.attach(self.clone(), Some(peer_addr), recv_rx);
                    if session.deliver_segment(seg).await {
                        let _ = self.ready_tx.send(session).await;
                    }
                }
                ProtocolType::OpenSessionResponse => {
                    if !self.is_client {
                        return;
                    }
                    let sid = seg.session_id();
                    let s_opt = self.sessions.read().get(&sid).cloned();
                    if let Some(s) = s_opt {
                        let _ = s.deliver_segment(seg).await;
                    }
                }
                ProtocolType::CloseSessionRequest | ProtocolType::CloseSessionResponse => {
                    let sid = seg.session_id();
                    let s_opt = self.sessions.read().get(&sid).cloned();
                    if let Some(s) = s_opt {
                        if !s.deliver_segment(seg.clone()).await
                            && proto == ProtocolType::CloseSessionRequest
                        {
                            self.reply_close_session_response(
                                sid,
                                s.next_send_seq(),
                                peer_addr,
                                seg.block.or_else(|| s.block_cipher()),
                            )
                            .await;
                        }
                    } else if proto == ProtocolType::CloseSessionRequest {
                        self.reply_close_session_response(sid, 0, peer_addr, seg.block)
                            .await;
                    }
                }
                _ => {}
            }
        } else if proto.is_data_ack() {
            let sid = seg.session_id();
            let s_opt = self.sessions.read().get(&sid).cloned();
            if let Some(s) = s_opt {
                let _ = s.deliver_segment(seg).await;
            } else if let Metadata::DataAck(das) = &seg.metadata
                && (self.is_client || seg.block.is_some())
            {
                let mut close_req = Segment {
                    metadata: Metadata::Session(SessionStruct {
                        protocol: ProtocolType::CloseSessionRequest,
                        timestamp: 0,
                        session_id: sid,
                        seq: das.un_ack_seq,
                        status_code: StatusCode::Ok as u8,
                        payload_len: 0,
                        suffix_len: 0,
                    }),
                    payload: Vec::new(),
                    transport: TransportProtocol::Packet,
                    ack_count: 0,
                    tx_count: 0,
                    tx_time_us: 0,
                    tx_timeout: Duration::ZERO,
                    block: seg.block,
                    auth_user: None,
                    remote_addr: Some(peer_addr),
                };
                let _ = self.write_segment(&mut close_req, Some(peer_addr)).await;
            }
        }
    }

    async fn reply_close_session_response(
        &self,
        sid: u32,
        seq: u32,
        peer_addr: SocketAddr,
        block: Option<Arc<BlockCipher>>,
    ) {
        if !self.is_client && block.is_none() {
            return;
        }
        let mut resp = Segment {
            metadata: Metadata::Session(SessionStruct {
                protocol: ProtocolType::CloseSessionResponse,
                timestamp: 0,
                session_id: sid,
                seq,
                status_code: StatusCode::Ok as u8,
                payload_len: 0,
                suffix_len: 0,
            }),
            payload: Vec::new(),
            transport: TransportProtocol::Packet,
            ack_count: 0,
            tx_count: 0,
            tx_time_us: 0,
            tx_timeout: Duration::ZERO,
            block,
            auth_user: None,
            remote_addr: Some(peer_addr),
        };
        let _ = self.write_segment(&mut resp, Some(peer_addr)).await;
    }
}

#[async_trait]
impl UnderlaySink for PacketUnderlay {
    fn transport_protocol(&self) -> TransportProtocol {
        TransportProtocol::Packet
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        self.conn.local_addr().ok().and_then(|a| a.socket_addr())
    }

    fn remote_addr(&self) -> Option<SocketAddr> {
        self.server_addr
    }

    async fn write_segment(
        &self,
        seg: &mut Segment,
        remote_addr: Option<SocketAddr>,
    ) -> Result<(), MieruError> {
        let target = remote_addr
            .or(self.server_addr)
            .ok_or_else(|| MieruError::Protocol("missing UDP destination address".into()))?;
        if self.is_client && Some(target) != self.server_addr {
            return Err(MieruError::Protocol("UDP client target mismatch".into()));
        }

        let cipher = if self.is_client {
            self.client_block
                .clone()
                .ok_or_else(|| MieruError::Crypto("missing client UDP cipher".into()))?
        } else if let Some(b) = &seg.block {
            b.clone()
        } else {
            let sid = seg.session_id();
            let s = self
                .sessions
                .read()
                .get(&sid)
                .cloned()
                .ok_or(MieruError::Closed)?;
            s.block_cipher().ok_or(MieruError::NotReady)?
        };

        let out = match &mut seg.metadata {
            Metadata::Session(ss) => {
                ss.payload_len = seg.payload.len() as u16;
                let max_pad = max_padding_size_with_traffic_pattern(
                    self.mtu,
                    TransportProtocol::Packet,
                    usize::from(ss.payload_len),
                    0,
                    self.traffic_pattern.as_ref(),
                    PaddingPosition::End,
                );
                let padding = new_recommended_session_padding(
                    max_pad,
                    PACKET_OVERHEAD + usize::from(ss.payload_len),
                    &cipher.user_name(),
                );
                ss.suffix_len = padding.len() as u8;
                let meta_pt = ss.marshal();
                let meta_ct = cipher.encrypt(&meta_pt)?;
                let mut nonce = [0u8; DEFAULT_NONCE_SIZE];
                nonce.copy_from_slice(&meta_ct[..DEFAULT_NONCE_SIZE]);
                let mut dgram = Vec::with_capacity(
                    meta_ct.len()
                        + if seg.payload.is_empty() {
                            0
                        } else {
                            seg.payload.len() + DEFAULT_OVERHEAD
                        }
                        + padding.len(),
                );
                dgram.extend_from_slice(&meta_ct);
                if !seg.payload.is_empty() {
                    let payload_ct = cipher.encrypt_with_nonce(&nonce, &seg.payload)?;
                    dgram.extend_from_slice(&payload_ct);
                }
                dgram.extend_from_slice(&padding);
                dgram
            }
            Metadata::DataAck(das) => {
                let low_entropy = das.protocol.is_low_entropy();
                if low_entropy {
                    das.prepare_low_entropy_for_send(seg.payload.len())?;
                }
                let max_mid = max_padding_size_with_traffic_pattern(
                    self.mtu,
                    TransportProtocol::Packet,
                    usize::from(das.payload_len),
                    0,
                    self.traffic_pattern.as_ref(),
                    PaddingPosition::Middle,
                );
                let pad1 = new_ascii_padding(max_mid, 0);
                let max_end = max_padding_size_with_traffic_pattern(
                    self.mtu,
                    TransportProtocol::Packet,
                    usize::from(das.payload_len),
                    pad1.len(),
                    self.traffic_pattern.as_ref(),
                    PaddingPosition::End,
                );
                let pad2 = new_ascii_padding(max_end, 0);
                das.prefix_len = pad1.len() as u8;
                das.suffix_len = pad2.len() as u8;

                let meta_pt = das.marshal();
                let meta_ct = cipher.encrypt(&meta_pt)?;
                let mut nonce = [0u8; DEFAULT_NONCE_SIZE];
                nonce.copy_from_slice(&meta_ct[..DEFAULT_NONCE_SIZE]);
                let mut dgram = Vec::with_capacity(
                    meta_ct.len()
                        + pad1.len()
                        + usize::from(das.payload_len)
                        + DEFAULT_OVERHEAD
                        + pad2.len(),
                );
                dgram.extend_from_slice(&meta_ct);
                dgram.extend_from_slice(&pad1);
                if !seg.payload.is_empty() {
                    let payload_ct = cipher.encrypt_with_nonce(&nonce, &seg.payload)?;
                    if low_entropy {
                        let wire_payload = encode_low_entropy_encrypted_payload(&payload_ct, das)?;
                        dgram.extend_from_slice(&wire_payload);
                    } else {
                        dgram.extend_from_slice(&payload_ct);
                    }
                }
                dgram.extend_from_slice(&pad2);
                if low_entropy && dgram.len() > self.mtu {
                    return Err(MieruError::Protocol(format!(
                        "low entropy UDP datagram {} exceeds MTU {}",
                        dgram.len(),
                        self.mtu
                    )));
                }
                dgram
            }
        };

        self.conn
            .write_packet(PacketBuf::from_vec(out), &Socksaddr::from_socket_addr(target))
            .await?;
        Ok(())
    }
}

pub fn unused_session_chan_cap() -> usize {
    let _ = SEGMENT_CHAN_CAPACITY;
    SESSION_ACCEPT_BACKLOG
}
