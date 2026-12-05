use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU8, AtomicU32, Ordering};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use async_trait::async_trait;
use bytes::BytesMut;
use parking_lot::Mutex;
use rand::Rng;
use sing::{AsyncStream, Socksaddr};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Notify, mpsc};

use crate::cipher::{BlockCipher, RegisteredUser, current_unix_nanos};
use crate::congestion::{CubicSendAlgorithm, RttStats};
use crate::error::MieruError;
use crate::low_entropy::{low_entropy_encoded_payload_len, max_fragment_size};
use crate::metadata::{
    DataAckStruct, MAX_PDU, MAX_SESSION_OPEN_PAYLOAD, Metadata, ProtocolType, Segment,
    SessionStruct, StatusCode,
};
use crate::pattern::{LowEntropyMode, TrafficPattern, TransportProtocol};

pub const SEGMENT_CHAN_CAPACITY: usize = 256;
pub const SEGMENT_TREE_CAPACITY: usize = 4096;
pub const SEND_QUEUE_CAPACITY: usize = 1024;
const MIN_WINDOW_SIZE: u32 = 16;
const MAX_WINDOW_SIZE: u32 = SEGMENT_TREE_CAPACITY as u32;
const PACKET_ACK_DELAY: Duration = Duration::from_millis(1);
const SESSION_HEARTBEAT_INTERVAL_US: i64 = 5_000_000;
const SESSION_HEARTBEAT_JITTER_MS: i64 = 1000;
const EARLY_RETRANSMISSION: u8 = 3;
const EARLY_RETRANSMISSION_LIMIT: u8 = 1;
const TX_COUNT_LIMIT: u8 = 20;
const CLOSE_REQUEST_TX_LIMIT: u8 = 3;
const CLOSE_DATA_TX_LIMIT: u8 = 3;
const CLOSE_DRAIN_STALL_TIMEOUT_US: i64 = 3_000_000;
const MIN_REMOTE_CLOSE_GRACE_PERIOD_US: i64 = 100_000;
const DEFAULT_REMOTE_CLOSE_GRACE_PERIOD_US: i64 = 500_000;
const MAX_REMOTE_CLOSE_GRACE_PERIOD_US: i64 = 1_000_000;
const TX_TIMEOUT_BACKOFF: f64 = 1.5;
pub const MAX_BACKOFF_DURATION: Duration = Duration::from_secs(5);

pub fn packet_tx_timeout(rto: Duration, tx_count: u8) -> Duration {
    let exponent = i32::from(tx_count).saturating_sub(1).max(0);
    let backoff_secs = rto.as_secs_f64() * TX_TIMEOUT_BACKOFF.powi(exponent);
    if !backoff_secs.is_finite() || backoff_secs >= MAX_BACKOFF_DURATION.as_secs_f64() {
        return MAX_BACKOFF_DURATION;
    }
    Duration::from_secs_f64(backoff_secs)
}

fn now_unix_micros() -> i64 {
    (current_unix_nanos() / 1_000) as i64
}

fn random_heartbeat_jitter_us() -> i64 {
    let mut rng = rand::thread_rng();
    rng.gen_range(-SESSION_HEARTBEAT_JITTER_MS..=SESSION_HEARTBEAT_JITTER_MS) * 1_000
}

#[async_trait]
pub trait UnderlaySink: Send + Sync + 'static {
    fn transport_protocol(&self) -> TransportProtocol;
    fn local_addr(&self) -> Option<SocketAddr>;
    fn remote_addr(&self) -> Option<SocketAddr>;
    async fn write_segment(
        &self,
        seg: &mut Segment,
        remote_addr: Option<SocketAddr>,
    ) -> Result<(), MieruError>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum SessionState {
    Init = 0,
    Attached = 1,
    Established = 2,
    Closed = 3,
}

impl SessionState {
    fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Init,
            1 => Self::Attached,
            2 => Self::Established,
            _ => Self::Closed,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
enum RemoteCloseState {
    None = 0,
    Pending = 1,
    Done = 2,
}

impl RemoteCloseState {
    fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::None,
            1 => Self::Pending,
            _ => Self::Done,
        }
    }
}

struct AppReadState {
    unread: BytesMut,
    recv_queue: VecDeque<Segment>,
    eof: bool,
    err: Option<String>,
    waker: Option<Waker>,
}

struct AppWriteState {
    send_queue: BTreeMap<u32, Segment>,
    next_send: u32,
    open_sent: bool,
    close_initiated: bool,
    has_close_seq: bool,
    close_seq: u32,
    closed: bool,
    err: Option<String>,
    wakers: Vec<Waker>,
}

struct PacketArqState {
    send_buf: BTreeMap<u32, Segment>,
    recv_buf: BTreeMap<u32, Segment>,
    heartbeat_jitter_us: i64,
}

pub struct Session {
    id: u32,
    is_client: bool,
    mtu: usize,
    transport: TransportProtocol,
    remote_addr: Mutex<Option<SocketAddr>>,
    sink: Mutex<Option<Arc<dyn UnderlaySink>>>,
    block: Mutex<Option<Arc<BlockCipher>>>,
    user: Mutex<Option<RegisteredUser>>,
    traffic_pattern: Option<TrafficPattern>,

    state: AtomicU8,
    client_use_low_entropy: AtomicBool,
    closing: AtomicBool,
    close_request_sent: AtomicBool,
    last_close_progress_us: AtomicI64,
    remote_close_state: AtomicU8,
    remote_close_seq: AtomicU32,
    remote_close_status: AtomicU8,
    remote_close_deadline_us: AtomicI64,
    next_recv: AtomicU32,
    remote_window_size: AtomicU32,
    last_rx_us: AtomicI64,
    last_tx_us: AtomicI64,
    next_retransmit_us: AtomicI64,
    ack_on_data_recv: AtomicBool,
    ack_deadline_us: AtomicI64,

    rx_app: Mutex<AppReadState>,
    tx_app: Mutex<AppWriteState>,
    arq: Mutex<PacketArqState>,

    rtt_stats: RttStats,
    cubic: CubicSendAlgorithm,

    recv_tx: mpsc::Sender<Segment>,
    output_notify: Notify,
    closed_notify: Notify,
}

impl Session {
    pub fn new(
        id: u32,
        is_client: bool,
        mtu: usize,
        transport: TransportProtocol,
        traffic_pattern: Option<TrafficPattern>,
        initial_user: Option<RegisteredUser>,
    ) -> (Arc<Self>, mpsc::Receiver<Segment>) {
        let (recv_tx, recv_rx) = mpsc::channel(SEGMENT_CHAN_CAPACITY);
        let now = now_unix_micros();
        let session = Arc::new(Self {
            id,
            is_client,
            mtu,
            transport,
            remote_addr: Mutex::new(None),
            sink: Mutex::new(None),
            block: Mutex::new(None),
            user: Mutex::new(initial_user),
            traffic_pattern,
            state: AtomicU8::new(SessionState::Init as u8),
            client_use_low_entropy: AtomicBool::new(false),
            closing: AtomicBool::new(false),
            close_request_sent: AtomicBool::new(false),
            last_close_progress_us: AtomicI64::new(now),
            remote_close_state: AtomicU8::new(RemoteCloseState::None as u8),
            remote_close_seq: AtomicU32::new(0),
            remote_close_status: AtomicU8::new(StatusCode::Ok as u8),
            remote_close_deadline_us: AtomicI64::new(0),
            next_recv: AtomicU32::new(0),
            remote_window_size: AtomicU32::new(MIN_WINDOW_SIZE),
            last_rx_us: AtomicI64::new(now),
            last_tx_us: AtomicI64::new(now),
            next_retransmit_us: AtomicI64::new(i64::MAX),
            ack_on_data_recv: AtomicBool::new(false),
            ack_deadline_us: AtomicI64::new(0),
            rx_app: Mutex::new(AppReadState {
                unread: BytesMut::new(),
                recv_queue: VecDeque::new(),
                eof: false,
                err: None,
                waker: None,
            }),
            tx_app: Mutex::new(AppWriteState {
                send_queue: BTreeMap::new(),
                next_send: 0,
                open_sent: false,
                close_initiated: false,
                has_close_seq: false,
                close_seq: 0,
                closed: false,
                err: None,
                wakers: Vec::new(),
            }),
            arq: Mutex::new(PacketArqState {
                send_buf: BTreeMap::new(),
                recv_buf: BTreeMap::new(),
                heartbeat_jitter_us: random_heartbeat_jitter_us(),
            }),
            rtt_stats: RttStats::new(PACKET_ACK_DELAY),
            cubic: CubicSendAlgorithm::new(MIN_WINDOW_SIZE, MAX_WINDOW_SIZE),
            recv_tx,
            output_notify: Notify::new(),
            closed_notify: Notify::new(),
        });
        (session, recv_rx)
    }

    pub fn id(&self) -> u32 {
        self.id
    }

    pub fn is_closed(&self) -> bool {
        self.current_state() == SessionState::Closed
    }

    pub fn closed_notify(&self) -> &Notify {
        &self.closed_notify
    }

    pub fn last_rx_micros(&self) -> i64 {
        self.last_rx_us.load(Ordering::Relaxed)
    }

    pub fn next_send_seq(&self) -> u32 {
        self.tx_app.lock().next_send
    }

    pub fn block_cipher(&self) -> Option<Arc<BlockCipher>> {
        self.block.lock().clone()
    }

    pub fn user_name(&self) -> Option<String> {
        self.user.lock().as_ref().map(|u| u.name.clone())
    }

    pub fn remote_socket_addr(&self) -> Option<SocketAddr> {
        if let Some(addr) = *self.remote_addr.lock() {
            return Some(addr);
        }
        self.sink.lock().as_ref().and_then(|s| s.remote_addr())
    }

    pub fn local_socket_addr(&self) -> Option<SocketAddr> {
        self.sink.lock().as_ref().and_then(|s| s.local_addr())
    }

    pub fn attach(
        self: &Arc<Self>,
        sink: Arc<dyn UnderlaySink>,
        remote_addr: Option<SocketAddr>,
        recv_rx: mpsc::Receiver<Segment>,
    ) {
        *self.sink.lock() = Some(sink);
        *self.remote_addr.lock() = remote_addr;
        self.forward_state_to(SessionState::Attached);

        let s_in = self.clone();
        tokio::spawn(async move {
            s_in.run_input_loop(recv_rx).await;
        });

        let s_out = self.clone();
        tokio::spawn(async move {
            s_out.run_output_loop().await;
        });
    }

    pub async fn deliver_segment(&self, seg: Segment) -> bool {
        if self.is_closed() {
            return false;
        }
        tokio::select! {
            res = self.recv_tx.send(seg) => res.is_ok(),
            _ = self.closed_notify.notified() => false,
        }
    }

    fn current_state(&self) -> SessionState {
        SessionState::from_u8(self.state.load(Ordering::Acquire))
    }

    fn forward_state_to(&self, next: SessionState) {
        let target = next as u8;
        let mut cur = self.state.load(Ordering::Acquire);
        while cur < target {
            match self
                .state
                .compare_exchange_weak(cur, target, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
    }

    fn is_client_packet_opening(&self) -> bool {
        self.is_client
            && self.transport == TransportProtocol::Packet
            && self.current_state() == SessionState::Attached
    }

    fn low_entropy_send_config(&self) -> (LowEntropyMode, u8, bool) {
        let Some(tp) = &self.traffic_pattern else {
            return (LowEntropyMode::Off, 0, false);
        };
        let (mode, rot, enabled) = tp.extract_low_entropy_config();
        if !enabled {
            return (LowEntropyMode::Off, 0, false);
        }
        if !self.is_client && !self.client_use_low_entropy.load(Ordering::Acquire) {
            return (LowEntropyMode::Off, 0, false);
        }
        (mode, rot, true)
    }

    fn receive_window_size(&self) -> u16 {
        let recv_q_len = self.rx_app.lock().recv_queue.len();
        let recv_buf_len = self.arq.lock().recv_buf.len();
        SEGMENT_TREE_CAPACITY
            .saturating_sub(recv_q_len)
            .saturating_sub(recv_buf_len)
            .min(u16::MAX as usize) as u16
    }

    fn send_window_size(&self, send_buf_len: usize) -> usize {
        let cwnd = (self.cubic.congestion_window_size() as usize).saturating_sub(send_buf_len);
        let rwnd = self.remote_window_size.load(Ordering::Acquire) as usize;
        cwnd.min(rwnd)
    }

    async fn run_input_loop(self: Arc<Self>, mut recv_rx: mpsc::Receiver<Segment>) {
        while !self.is_closed() {
            let seg_opt = tokio::select! {
                seg = recv_rx.recv() => seg,
                _ = self.closed_notify.notified() => None,
            };
            let Some(seg) = seg_opt else {
                break;
            };
            if let Err(e) = self.handle_input_segment(seg).await {
                self.abort_with_error(&e.to_string()).await;
                break;
            }
        }
    }

    async fn handle_input_segment(&self, seg: Segment) -> Result<(), MieruError> {
        let proto = seg.protocol();
        if self.is_client {
            if !matches!(
                proto,
                ProtocolType::OpenSessionResponse
                    | ProtocolType::DataServerToClient
                    | ProtocolType::DataServerToClientLowEntropy
                    | ProtocolType::AckServerToClient
                    | ProtocolType::CloseSessionRequest
                    | ProtocolType::CloseSessionResponse
            ) {
                return Err(MieruError::Protocol(format!(
                    "unexpected protocol {proto:?} for client session"
                )));
            }
        } else if !matches!(
            proto,
            ProtocolType::OpenSessionRequest
                | ProtocolType::DataClientToServer
                | ProtocolType::DataClientToServerLowEntropy
                | ProtocolType::AckClientToServer
                | ProtocolType::CloseSessionRequest
                | ProtocolType::CloseSessionResponse
        ) {
            return Err(MieruError::Protocol(format!(
                "unexpected protocol {proto:?} for server session"
            )));
        }

        if let Some(b) = &seg.block {
            *self.block.lock() = Some(b.clone());
        }
        if let Some(u) = &seg.auth_user {
            *self.user.lock() = Some(u.clone());
        }
        if let Some(raddr) = seg.remote_addr
            && !self.is_client
        {
            let mut g = self.remote_addr.lock();
            if g.is_none() {
                *g = Some(raddr);
            }
        }

        self.last_rx_us.store(now_unix_micros(), Ordering::Relaxed);
        if !self.is_client && proto == ProtocolType::DataClientToServerLowEntropy {
            self.client_use_low_entropy.store(true, Ordering::Release);
        }

        if matches!(
            proto,
            ProtocolType::OpenSessionRequest | ProtocolType::OpenSessionResponse
        ) || proto.is_data()
        {
            self.handle_input_data(seg).await?;
            if self.is_client
                && self.transport == TransportProtocol::Packet
                && self.current_state() == SessionState::Attached
                && (proto == ProtocolType::OpenSessionResponse || proto.is_data())
            {
                self.note_close_progress();
                self.forward_state_to(SessionState::Established);
                self.output_notify.notify_waiters();
            }
        } else if proto.is_ack() {
            self.handle_input_ack(&seg);
        } else if matches!(
            proto,
            ProtocolType::CloseSessionRequest | ProtocolType::CloseSessionResponse
        ) {
            self.handle_input_close(&seg).await?;
        }

        Ok(())
    }

    async fn handle_input_data(&self, seg: Segment) -> Result<(), MieruError> {
        let proto = seg.protocol();
        match self.transport {
            TransportProtocol::Stream => {
                if self.is_client
                    && proto == ProtocolType::OpenSessionResponse
                    && self.current_state() == SessionState::Attached
                {
                    self.forward_state_to(SessionState::Established);
                }
                if !seg.payload.is_empty() {
                    let mut rx = self.rx_app.lock();
                    rx.recv_queue.push_back(seg);
                    if let Some(w) = rx.waker.take() {
                        w.wake();
                    }
                }
            }
            TransportProtocol::Packet => {
                if let Metadata::DataAck(das) = &seg.metadata {
                    self.process_cumulative_ack(das.un_ack_seq, das.window_size);
                }
                self.request_packet_ack();
                if self.receive_window_size() == 0 {
                    return Ok(());
                }
                let prev_next_recv = self.next_recv.load(Ordering::Acquire);
                let seg_seq = seg.seq();
                {
                    let mut arq = self.arq.lock();
                    if arq.recv_buf.len() < SEGMENT_TREE_CAPACITY {
                        arq.recv_buf.insert(seg_seq, seg);
                    }
                }
                self.move_recv_buf_to_recv_queue();
                self.request_packet_ack();
                if self.advance_remote_close_on_data(seg_seq, prev_next_recv).await {
                    return Ok(());
                }
            }
        }

        if !self.is_client
            && proto == ProtocolType::OpenSessionRequest
            && self.current_state() == SessionState::Attached
        {
            {
                let mut tx = self.tx_app.lock();
                let seq = tx.next_send;
                tx.next_send = tx.next_send.wrapping_add(1);
                let resp = Segment {
                    metadata: Metadata::Session(SessionStruct {
                        protocol: ProtocolType::OpenSessionResponse,
                        timestamp: 0,
                        session_id: self.id,
                        seq,
                        status_code: StatusCode::Ok as u8,
                        payload_len: 0,
                        suffix_len: 0,
                    }),
                    payload: Vec::new(),
                    transport: self.transport,
                    ack_count: 0,
                    tx_count: 0,
                    tx_time_us: 0,
                    tx_timeout: Duration::ZERO,
                    block: self.block_cipher(),
                    auth_user: None,
                    remote_addr: self.remote_socket_addr(),
                };
                tx.send_queue.insert(seq, resp);
            }
            self.forward_state_to(SessionState::Established);
            self.output_notify.notify_waiters();
        }

        Ok(())
    }

    fn move_recv_buf_to_recv_queue(&self) {
        let mut rx = self.rx_app.lock();
        let mut arq = self.arq.lock();
        let mut woke = false;
        while rx.recv_queue.len() < SEGMENT_TREE_CAPACITY {
            let next_recv = self.next_recv.load(Ordering::Acquire);
            let Some((&min_seq, _)) = arq.recv_buf.first_key_value() else {
                break;
            };
            if min_seq > next_recv {
                break;
            }
            let Some(seg) = arq.recv_buf.remove(&min_seq) else {
                break;
            };
            if min_seq < next_recv {
                continue;
            }
            self.next_recv
                .store(next_recv.wrapping_add(1), Ordering::Release);
            if let Metadata::DataAck(das) = &seg.metadata {
                self.remote_window_size
                    .store(u32::from(das.window_size), Ordering::Release);
            }
            if self.is_client
                && seg.protocol() == ProtocolType::OpenSessionResponse
                && self.current_state() == SessionState::Attached
            {
                self.forward_state_to(SessionState::Established);
            }
            if !seg.payload.is_empty() {
                rx.recv_queue.push_back(seg);
                woke = true;
            }
        }
        if woke
            && let Some(w) = rx.waker.take()
        {
            w.wake();
        }
    }

    fn process_cumulative_ack(&self, un_ack_seq: u32, window_size: u16) {
        let now = now_unix_micros();
        let mut ack_progress = false;
        {
            let mut arq = self.arq.lock();
            while let Some((&seq, seg)) = arq.send_buf.first_key_value() {
                if seg.protocol() == ProtocolType::CloseSessionRequest || seq >= un_ack_seq {
                    break;
                }
                if let Some(removed) = arq.send_buf.remove(&seq) {
                    ack_progress = true;
                    if removed.tx_count == 1 {
                        let rtt_us = (now - removed.tx_time_us).max(1) as u64;
                        self.rtt_stats.update_rtt(Duration::from_micros(rtt_us));
                    }
                    self.cubic.on_ack();
                }
            }
        }
        let prev_window = self
            .remote_window_size
            .swap(u32::from(window_size), Ordering::AcqRel);
        if ack_progress || (prev_window == 0 && window_size > 0) {
            self.note_close_progress();
        }
        let has_queued = !self.tx_app.lock().send_queue.is_empty();
        if has_queued {
            self.output_notify.notify_waiters();
        }
    }

    fn handle_input_ack(&self, seg: &Segment) {
        if self.transport != TransportProtocol::Packet {
            return;
        }
        let Metadata::DataAck(das) = &seg.metadata else {
            return;
        };
        self.process_cumulative_ack(das.un_ack_seq, das.window_size);
        let mut early_retransmit = false;
        {
            let mut arq = self.arq.lock();
            if let Some(target) = arq.send_buf.get_mut(&das.un_ack_seq) {
                target.ack_count = target.ack_count.saturating_add(1);
                if target.ack_count >= EARLY_RETRANSMISSION
                    && target.tx_count <= EARLY_RETRANSMISSION_LIMIT
                {
                    early_retransmit = true;
                }
            }
        }
        if early_retransmit {
            self.next_retransmit_us.store(0, Ordering::Release);
            self.output_notify.notify_waiters();
        }
    }

    async fn handle_input_close(&self, seg: &Segment) -> Result<(), MieruError> {
        match seg.protocol() {
            ProtocolType::CloseSessionRequest => {
                if self.transport == TransportProtocol::Packet
                    && let Metadata::Session(ss) = &seg.metadata
                {
                    self.on_packet_close_request(ss).await;
                    return Ok(());
                }
                self.send_close_session_response().await;
                self.finalize_close();
            }
            ProtocolType::CloseSessionResponse
                if self.close_request_sent.load(Ordering::Acquire)
                    || self.transport == TransportProtocol::Stream =>
            {
                self.finalize_close();
            }
            _ => {}
        }
        Ok(())
    }

    async fn send_close_session_response(&self) {
        let seq = {
            let mut tx = self.tx_app.lock();
            let s = tx.next_send;
            tx.next_send = tx.next_send.wrapping_add(1);
            s
        };
        let mut resp = Segment {
            metadata: Metadata::Session(SessionStruct {
                protocol: ProtocolType::CloseSessionResponse,
                timestamp: 0,
                session_id: self.id,
                seq,
                status_code: StatusCode::Ok as u8,
                payload_len: 0,
                suffix_len: 0,
            }),
            payload: Vec::new(),
            transport: self.transport,
            ack_count: 0,
            tx_count: 0,
            tx_time_us: 0,
            tx_timeout: Duration::ZERO,
            block: self.block_cipher(),
            auth_user: None,
            remote_addr: self.remote_socket_addr(),
        };
        let _ = self.send_wire_segment(&mut resp).await;
    }

    fn request_packet_ack(&self) {
        if self.ack_on_data_recv.load(Ordering::Acquire) {
            return;
        }
        self.ack_deadline_us.store(
            now_unix_micros() + PACKET_ACK_DELAY.as_micros() as i64,
            Ordering::Release,
        );
        self.ack_on_data_recv.store(true, Ordering::Release);
        self.output_notify.notify_waiters();
    }

    async fn run_output_loop(self: Arc<Self>) {
        match self.transport {
            TransportProtocol::Stream => {
                while !self.is_closed() {
                    let has_work = !self.tx_app.lock().send_queue.is_empty();
                    if !has_work {
                        tokio::select! {
                            _ = self.output_notify.notified() => {}
                            _ = self.closed_notify.notified() => break,
                        }
                    }
                    if self.is_closed() {
                        break;
                    }
                    self.run_output_once_stream().await;
                }
            }
            TransportProtocol::Packet => {
                while !self.is_closed() {
                    let delay = self.next_packet_output_delay();
                    tokio::select! {
                        _ = tokio::time::sleep(delay) => {}
                        _ = self.output_notify.notified() => {}
                        _ = self.closed_notify.notified() => break,
                    }
                    if self.is_closed() {
                        break;
                    }
                    self.run_output_once_packet().await;
                }
            }
        }
    }

    async fn run_output_once_stream(&self) {
        let mut sent_close = false;
        loop {
            let seg_opt = {
                let mut tx = self.tx_app.lock();
                let popped = tx.send_queue.pop_first().map(|(_, s)| s);
                if popped.is_some() {
                    for w in tx.wakers.drain(..) {
                        w.wake();
                    }
                }
                popped
            };
            let Some(mut seg) = seg_opt else {
                break;
            };
            if seg.protocol() == ProtocolType::CloseSessionRequest {
                self.close_request_sent.store(true, Ordering::Release);
                sent_close = true;
            }
            if let Err(e) = self.send_wire_segment(&mut seg).await {
                self.abort_with_error(&e.to_string()).await;
                return;
            }
        }
        if sent_close {
            self.finalize_close();
        }
    }

    fn next_packet_output_delay(&self) -> Duration {
        let now = now_unix_micros();
        let mut next = i64::MAX;
        let (send_buf_nonempty, jitter_us) = {
            let arq = self.arq.lock();
            (!arq.send_buf.is_empty(), arq.heartbeat_jitter_us)
        };
        if send_buf_nonempty {
            next = next.min(self.next_retransmit_us.load(Ordering::Acquire));
        } else if self.is_packet_close_drain_blocked() {
            next = next.min(
                self.last_close_progress_us.load(Ordering::Acquire) + CLOSE_DRAIN_STALL_TIMEOUT_US,
            );
        }
        if self.is_remote_close_pending() && self.rx_app.lock().recv_queue.len() < SEGMENT_TREE_CAPACITY
        {
            next = next.min(self.remote_close_deadline_us.load(Ordering::Acquire));
        }
        if !self.is_client_packet_opening() {
            if self.ack_on_data_recv.load(Ordering::Acquire) {
                next = next.min(self.ack_deadline_us.load(Ordering::Acquire));
            }
            let hb = SESSION_HEARTBEAT_INTERVAL_US + jitter_us;
            next = next.min(self.last_tx_us.load(Ordering::Relaxed) + hb);
        }
        if next == i64::MAX {
            return Duration::from_secs(5);
        }
        let diff_us = next - now;
        if diff_us <= 1_000 {
            Duration::from_millis(1)
        } else {
            Duration::from_micros(diff_us as u64)
        }
    }

    async fn run_output_once_packet(&self) {
        if self.remote_close_grace_expired() {
            let truncated = self.next_recv.load(Ordering::Acquire)
                < self.remote_close_target_seq(self.remote_close_seq.load(Ordering::Acquire));
            self.finish_remote_close(truncated).await;
            return;
        }

        let mut total_tx = 0usize;
        let mut has_loss = false;
        let mut has_timeout = false;
        let mut finalize_close_retry = false;
        let mut fatal_err: Option<String> = None;

        // 1. Retransmissions in `send_buf`.
        let send_buf_nonempty = !self.arq.lock().send_buf.is_empty();
        if send_buf_nonempty && now_unix_micros() >= self.next_retransmit_us.load(Ordering::Acquire)
        {
            let mut to_resend: Vec<Segment> = Vec::new();
            let mut next_tx = i64::MAX;
            {
                let mut arq = self.arq.lock();
                let now = now_unix_micros();
                let rto = self.rtt_stats.rto();
                for seg in arq.send_buf.values_mut() {
                    if seg.protocol() == ProtocolType::CloseSessionRequest {
                        if now - seg.tx_time_us >= seg.tx_timeout.as_micros() as i64 {
                            if seg.tx_count >= CLOSE_REQUEST_TX_LIMIT {
                                finalize_close_retry = true;
                                break;
                            }
                            seg.ack_count = 0;
                            seg.tx_count += 1;
                            seg.tx_time_us = now;
                            seg.tx_timeout = packet_tx_timeout(rto, seg.tx_count);
                            to_resend.push(seg.clone());
                            total_tx += 1;
                        }
                        next_tx = next_tx.min(seg.tx_time_us + seg.tx_timeout.as_micros() as i64);
                        continue;
                    }
                    if seg.tx_count >= TX_COUNT_LIMIT {
                        fatal_err = Some("too many packet retransmissions".into());
                        break;
                    }
                    let early = seg.ack_count >= EARLY_RETRANSMISSION
                        && seg.tx_count <= EARLY_RETRANSMISSION_LIMIT;
                    if early || now - seg.tx_time_us >= seg.tx_timeout.as_micros() as i64 {
                        if seg.tx_count >= CLOSE_DATA_TX_LIMIT && self.is_close_drain_stalled(now) {
                            fatal_err = Some("packet session close drain stalled".into());
                            break;
                        }
                        if early {
                            has_loss = true;
                        } else {
                            has_timeout = true;
                        }
                        seg.ack_count = 0;
                        seg.tx_count += 1;
                        seg.tx_time_us = now;
                        seg.tx_timeout = packet_tx_timeout(rto, seg.tx_count);
                        if let Metadata::DataAck(das) = &mut seg.metadata {
                            das.un_ack_seq = self.next_recv.load(Ordering::Acquire);
                            das.window_size = self.receive_window_size();
                        }
                        to_resend.push(seg.clone());
                        total_tx += 1;
                    }
                    next_tx = next_tx.min(seg.tx_time_us + seg.tx_timeout.as_micros() as i64);
                }
            }
            if next_tx != i64::MAX {
                self.next_retransmit_us.store(next_tx, Ordering::Release);
            }
            if finalize_close_retry {
                self.finalize_close();
                return;
            }
            if let Some(err) = fatal_err {
                self.abort_with_error(&err).await;
                return;
            }
            for mut seg in to_resend {
                if let Err(e) = self.send_wire_segment(&mut seg).await
                    && !matches!(e, MieruError::NotReady)
                {
                    self.abort_with_error(&e.to_string()).await;
                    return;
                }
            }
            if has_timeout {
                self.cubic.on_timeout();
            } else if has_loss {
                self.cubic.on_loss();
            }
        }

        // 2. Dequeue new segments from `send_queue` into `send_buf`.
        loop {
            let seg_opt = {
                let send_buf_len = self.arq.lock().send_buf.len();
                if send_buf_len + 1 >= SEGMENT_TREE_CAPACITY {
                    None
                } else {
                    let mut tx = self.tx_app.lock();
                    let can_pop = if let Some((_, first)) = tx.send_queue.first_key_value() {
                        if first.protocol() == ProtocolType::CloseSessionRequest {
                            send_buf_len == 0
                        } else if self.is_client_packet_opening() && first.protocol().is_data() {
                            false
                        } else {
                            total_tx < self.send_window_size(send_buf_len)
                        }
                    } else {
                        false
                    };
                    if can_pop {
                        let popped = tx.send_queue.pop_first().map(|(_, s)| s);
                        for w in tx.wakers.drain(..) {
                            w.wake();
                        }
                        popped
                    } else {
                        None
                    }
                }
            };
            let Some(mut seg) = seg_opt else {
                break;
            };
            if seg.protocol() == ProtocolType::CloseSessionRequest {
                self.close_request_sent.store(true, Ordering::Release);
            }
            let now = now_unix_micros();
            seg.tx_count = 1;
            seg.tx_time_us = now;
            let rto = self.rtt_stats.rto();
            seg.tx_timeout = packet_tx_timeout(rto, seg.tx_count);
            if let Metadata::DataAck(das) = &mut seg.metadata {
                das.un_ack_seq = self.next_recv.load(Ordering::Acquire);
                das.window_size = self.receive_window_size();
            }
            let deadline = now + seg.tx_timeout.as_micros() as i64;
            {
                let mut arq = self.arq.lock();
                if arq.send_buf.is_empty() || self.next_retransmit_us.load(Ordering::Acquire) > deadline
                {
                    self.next_retransmit_us.store(deadline, Ordering::Release);
                }
                arq.send_buf.insert(seg.seq(), seg.clone());
            }
            if let Err(e) = self.send_wire_segment(&mut seg).await
                && !matches!(e, MieruError::NotReady)
            {
                self.abort_with_error(&e.to_string()).await;
                return;
            }
            total_tx += 1;
        }

        if self.is_packet_close_drain_blocked() && self.is_close_drain_stalled(now_unix_micros()) {
            self.abort_with_error("packet session close drain stalled").await;
            return;
        }

        // 3. Delayed ACK or Heartbeat.
        let now = now_unix_micros();
        let ack_due =
            self.ack_on_data_recv.load(Ordering::Acquire) && now >= self.ack_deadline_us.load(Ordering::Acquire);
        let jitter_us = self.arq.lock().heartbeat_jitter_us;
        let hb_due =
            now - self.last_tx_us.load(Ordering::Relaxed) > SESSION_HEARTBEAT_INTERVAL_US + jitter_us;
        if !self.is_client_packet_opening() && (ack_due || hb_due) {
            self.ack_on_data_recv.store(false, Ordering::Release);
            let proto = if self.is_client {
                ProtocolType::AckClientToServer
            } else {
                ProtocolType::AckServerToClient
            };
            let seq = self.next_send_seq().saturating_sub(1);
            let mut ack_seg = Segment {
                metadata: Metadata::DataAck(DataAckStruct {
                    protocol: proto,
                    low_entropy_mode: 0,
                    timestamp: 0,
                    session_id: self.id,
                    seq,
                    un_ack_seq: self.next_recv.load(Ordering::Acquire),
                    window_size: self.receive_window_size(),
                    fragment: 0,
                    prefix_len: 0,
                    payload_len: 0,
                    suffix_len: 0,
                    low_entropy_mask: 0,
                    extracted_payload_len: 0,
                    low_entropy_mask_rotation: 0,
                }),
                payload: Vec::new(),
                transport: self.transport,
                ack_count: 0,
                tx_count: 0,
                tx_time_us: 0,
                tx_timeout: Duration::ZERO,
                block: self.block_cipher(),
                auth_user: None,
                remote_addr: self.remote_socket_addr(),
            };
            if let Err(e) = self.send_wire_segment(&mut ack_seg).await
                && !matches!(e, MieruError::NotReady)
            {
                self.abort_with_error(&e.to_string()).await;
                return;
            }
            self.arq.lock().heartbeat_jitter_us = random_heartbeat_jitter_us();
        }
    }

    async fn send_wire_segment(&self, seg: &mut Segment) -> Result<(), MieruError> {
        let sink = self
            .sink
            .lock()
            .clone()
            .ok_or(MieruError::Closed)?;
        if seg.block.is_none() {
            seg.block = self.block_cipher();
        }
        let raddr = seg.remote_addr.or_else(|| self.remote_socket_addr());
        sink.write_segment(seg, raddr).await?;
        self.last_tx_us.store(now_unix_micros(), Ordering::Relaxed);
        Ok(())
    }

    pub fn initiate_close(&self) {
        let should_notify = {
            let mut tx = self.tx_app.lock();
            if tx.close_initiated || tx.closed {
                return;
            }
            self.last_close_progress_us
                .store(now_unix_micros(), Ordering::Release);
            self.closing.store(true, Ordering::Release);
            tx.close_initiated = true;
            if (self.is_client && !tx.open_sent)
                || matches!(self.current_state(), SessionState::Init | SessionState::Closed)
            {
                false
            } else {
                let seq = if !tx.has_close_seq {
                    tx.has_close_seq = true;
                    let s = tx.next_send;
                    tx.next_send = tx.next_send.wrapping_add(1);
                    tx.close_seq = s;
                    s
                } else {
                    tx.close_seq
                };
                let close_seg = Segment {
                    metadata: Metadata::Session(SessionStruct {
                        protocol: ProtocolType::CloseSessionRequest,
                        timestamp: 0,
                        session_id: self.id,
                        seq,
                        status_code: StatusCode::Ok as u8,
                        payload_len: 0,
                        suffix_len: 0,
                    }),
                    payload: Vec::new(),
                    transport: self.transport,
                    ack_count: 0,
                    tx_count: 0,
                    tx_time_us: 0,
                    tx_timeout: Duration::ZERO,
                    block: self.block_cipher(),
                    auth_user: None,
                    remote_addr: self.remote_socket_addr(),
                };
                tx.send_queue.insert(seq, close_seg);
                true
            }
        };
        if should_notify {
            self.output_notify.notify_waiters();
        } else {
            self.finalize_close();
        }
    }

    pub async fn abort_with_error(&self, reason: &str) {
        if self.is_closed() {
            return;
        }
        {
            let mut rx = self.rx_app.lock();
            if rx.err.is_none() && !rx.eof {
                rx.err = Some(reason.to_string());
            }
            if let Some(w) = rx.waker.take() {
                w.wake();
            }
        }
        {
            let mut tx = self.tx_app.lock();
            if tx.err.is_none() {
                tx.err = Some(reason.to_string());
            }
            for w in tx.wakers.drain(..) {
                w.wake();
            }
        }
        self.finalize_close();
    }

    pub fn finalize_close(&self) {
        if self.current_state() == SessionState::Closed {
            return;
        }
        self.closing.store(true, Ordering::Release);
        self.forward_state_to(SessionState::Closed);
        {
            let mut tx = self.tx_app.lock();
            tx.closed = true;
            tx.close_initiated = true;
            tx.send_queue.clear();
            for w in tx.wakers.drain(..) {
                w.wake();
            }
        }
        {
            let mut arq = self.arq.lock();
            arq.send_buf.clear();
        }
        {
            let mut rx = self.rx_app.lock();
            rx.eof = true;
            if let Some(w) = rx.waker.take() {
                w.wake();
            }
        }
        self.closed_notify.notify_waiters();
    }

    fn is_closing(&self) -> bool {
        self.closing.load(Ordering::Acquire)
    }

    fn note_close_progress(&self) {
        if self.is_closing() {
            self.last_close_progress_us
                .store(now_unix_micros(), Ordering::Release);
        }
    }

    fn is_close_drain_stalled(&self, now_us: i64) -> bool {
        self.is_closing()
            && now_us - self.last_close_progress_us.load(Ordering::Acquire)
                >= CLOSE_DRAIN_STALL_TIMEOUT_US
    }

    fn can_send_next_packet_segment(&self, send_buf_len: usize, tx_count: usize) -> bool {
        let tx = self.tx_app.lock();
        let Some((_, first)) = tx.send_queue.first_key_value() else {
            return false;
        };
        if first.protocol() == ProtocolType::CloseSessionRequest {
            send_buf_len == 0
        } else if self.is_client_packet_opening() && first.protocol().is_data() {
            false
        } else {
            tx_count < self.send_window_size(send_buf_len)
        }
    }

    fn is_packet_close_drain_blocked(&self) -> bool {
        if self.transport != TransportProtocol::Packet
            || !self.is_closing()
            || self.close_request_sent.load(Ordering::Acquire)
        {
            return false;
        }
        let send_buf_len = self.arq.lock().send_buf.len();
        if send_buf_len != 0 {
            return false;
        }
        let queue_nonempty = !self.tx_app.lock().send_queue.is_empty();
        queue_nonempty && !self.can_send_next_packet_segment(send_buf_len, 0)
    }

    pub fn is_remote_close_pending(&self) -> bool {
        RemoteCloseState::from_u8(self.remote_close_state.load(Ordering::Acquire))
            == RemoteCloseState::Pending
    }

    fn is_remote_close_done(&self) -> bool {
        RemoteCloseState::from_u8(self.remote_close_state.load(Ordering::Acquire))
            == RemoteCloseState::Done
    }

    fn remote_close_grace_period_us(&self) -> i64 {
        if self.rtt_stats.smoothed_rtt().is_zero() {
            return DEFAULT_REMOTE_CLOSE_GRACE_PERIOD_US;
        }
        let two_rto_us = (self.rtt_stats.rto().as_micros() as i64).saturating_mul(2);
        two_rto_us.clamp(
            MIN_REMOTE_CLOSE_GRACE_PERIOD_US,
            MAX_REMOTE_CLOSE_GRACE_PERIOD_US,
        )
    }

    fn extend_remote_close_deadline(&self) {
        self.remote_close_deadline_us.store(
            now_unix_micros() + self.remote_close_grace_period_us(),
            Ordering::Release,
        );
    }

    fn remote_close_grace_expired(&self) -> bool {
        self.is_remote_close_pending()
            && self.rx_app.lock().recv_queue.len() < SEGMENT_TREE_CAPACITY
            && now_unix_micros() >= self.remote_close_deadline_us.load(Ordering::Acquire)
    }

    fn remote_close_target_seq(&self, candidate_seq: u32) -> u32 {
        let mut target = candidate_seq;
        if RemoteCloseState::from_u8(self.remote_close_state.load(Ordering::Acquire))
            != RemoteCloseState::None
        {
            target = target.max(self.remote_close_seq.load(Ordering::Acquire));
        }
        if let Some((&max_buf_seq, _)) = self.arq.lock().recv_buf.last_key_value()
            && max_buf_seq < u32::MAX
        {
            target = target.max(max_buf_seq + 1);
        }
        target
    }

    async fn on_packet_close_request(&self, ss: &SessionStruct) {
        let state = RemoteCloseState::from_u8(self.remote_close_state.load(Ordering::Acquire));
        if state == RemoteCloseState::Done {
            return;
        }
        if self.rx_app.lock().recv_queue.len() < SEGMENT_TREE_CAPACITY {
            self.move_recv_buf_to_recv_queue();
        }
        let next_recv = self.next_recv.load(Ordering::Acquire);
        let target_seq = self.remote_close_target_seq(ss.seq);
        let status = if state != RemoteCloseState::None
            && ss.status_code != StatusCode::QuotaExhausted as u8
        {
            self.remote_close_status.load(Ordering::Acquire)
        } else {
            ss.status_code
        };
        if target_seq <= next_recv || status == StatusCode::QuotaExhausted as u8 {
            self.remote_close_seq.store(target_seq, Ordering::Release);
            self.remote_close_status.store(status, Ordering::Release);
            self.finish_remote_close(false).await;
            return;
        }

        // Publish seq, status, and deadline before Pending so output loop never sees zero deadline.
        if state == RemoteCloseState::None {
            self.remote_close_seq.store(target_seq, Ordering::Release);
            self.remote_close_status.store(status, Ordering::Release);
            self.extend_remote_close_deadline();
            if self
                .remote_close_state
                .compare_exchange(
                    RemoteCloseState::None as u8,
                    RemoteCloseState::Pending as u8,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_err()
            {
                return;
            }
        } else {
            self.remote_close_seq.fetch_max(target_seq, Ordering::AcqRel);
            if self.is_remote_close_done() {
                return;
            }
        }
        if ss.seq > next_recv {
            self.request_packet_ack();
        }
        self.output_notify.notify_waiters();
    }

    async fn advance_remote_close_on_data(&self, seg_seq: u32, prev_next_recv: u32) -> bool {
        if !self.is_remote_close_pending() {
            return false;
        }
        let mut target_seq =
            self.remote_close_target_seq(self.remote_close_seq.load(Ordering::Acquire));
        if seg_seq < u32::MAX {
            target_seq = target_seq.max(seg_seq + 1);
        }
        self.remote_close_seq.fetch_max(target_seq, Ordering::AcqRel);
        let cur_next_recv = self.next_recv.load(Ordering::Acquire);
        if cur_next_recv >= target_seq {
            self.finish_remote_close(false).await;
            return true;
        }
        if cur_next_recv > prev_next_recv && self.is_remote_close_pending() {
            self.extend_remote_close_deadline();
            self.output_notify.notify_waiters();
        }
        false
    }

    async fn finish_remote_close(&self, truncated: bool) {
        if RemoteCloseState::from_u8(
            self.remote_close_state
                .swap(RemoteCloseState::Done as u8, Ordering::AcqRel),
        ) == RemoteCloseState::Done
        {
            return;
        }
        if truncated {
            let mut rx = self.rx_app.lock();
            if rx.err.is_none() {
                rx.err = Some("remote closed packet session before missing segments arrived".into());
            }
            if let Some(w) = rx.waker.take() {
                w.wake();
            }
        }
        self.send_close_session_response().await;
        self.finalize_close();
    }
}

/// Async stream wrapper over a Mieru `Session` (`AsyncStream` implementation).
pub struct SessionStream {
    session: Arc<Session>,
}

impl SessionStream {
    pub fn new(session: Arc<Session>) -> Self {
        Self { session }
    }

    pub fn session(&self) -> &Arc<Session> {
        &self.session
    }
}

impl Drop for SessionStream {
    fn drop(&mut self) {
        self.session.initiate_close();
    }
}

impl AsyncRead for SessionStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let mut rx = self.session.rx_app.lock();
        let mut read_any = false;

        loop {
            if !rx.unread.is_empty() {
                let take = rx.unread.len().min(buf.remaining());
                let chunk = rx.unread.split_to(take);
                buf.put_slice(&chunk);
                read_any = true;
                if buf.remaining() == 0 {
                    return Poll::Ready(Ok(()));
                }
            }
            if let Some(seg) = rx.recv_queue.pop_front() {
                let take = seg.payload.len().min(buf.remaining());
                buf.put_slice(&seg.payload[..take]);
                if take < seg.payload.len() {
                    rx.unread.extend_from_slice(&seg.payload[take..]);
                }
                read_any = true;
                if buf.remaining() == 0 {
                    return Poll::Ready(Ok(()));
                }
                continue;
            }
            break;
        }

        if read_any {
            return Poll::Ready(Ok(()));
        }
        if let Some(err) = &rx.err {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                err.clone(),
            )));
        }
        if rx.eof || self.session.is_closed() {
            return Poll::Ready(Ok(()));
        }
        rx.waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

impl AsyncWrite for SessionStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let (le_mode, le_rot, send_le) = self.session.low_entropy_send_config();
        let fragment_size =
            match max_fragment_size(self.session.mtu, self.session.transport, le_mode) {
                Ok(s) if s > 0 => s,
                Ok(_) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "mieru MTU fragment size is 0",
                    )));
                }
                Err(e) => return Poll::Ready(Err(e.into())),
            };

        let chunk_len = buf.len().min(MAX_PDU);
        let n_fragments = chunk_len.div_ceil(fragment_size).max(1);
        let rwnd = self.session.receive_window_size();
        let un_ack = self.session.next_recv.load(Ordering::Acquire);

        let result = {
            let mut tx = self.session.tx_app.lock();
            if let Some(err) = &tx.err {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    err.clone(),
                )));
            }
            if tx.close_initiated || tx.closed || self.session.is_closed() {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "mieru session closed",
                )));
            }
            if self.session.current_state() < SessionState::Attached {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "mieru session not attached",
                )));
            }

            let need_open = self.session.is_client && !tx.open_sent;
            let needed_slots = n_fragments + usize::from(need_open) + 1;
            if tx.send_queue.len() + needed_slots > SEND_QUEUE_CAPACITY {
                tx.wakers.push(cx.waker().clone());
                return Poll::Pending;
            }

            if need_open {
                tx.open_sent = true;
                let seq = tx.next_send;
                tx.next_send = tx.next_send.wrapping_add(1);
                let piggyback = !send_le && buf.len() <= MAX_SESSION_OPEN_PAYLOAD;
                let (payload_len, payload) = if piggyback {
                    (buf.len() as u16, buf.to_vec())
                } else {
                    (0, Vec::new())
                };
                let open_seg = Segment {
                    metadata: Metadata::Session(SessionStruct {
                        protocol: ProtocolType::OpenSessionRequest,
                        timestamp: 0,
                        session_id: self.session.id,
                        seq,
                        status_code: StatusCode::Ok as u8,
                        payload_len,
                        suffix_len: 0,
                    }),
                    payload,
                    transport: self.session.transport,
                    ack_count: 0,
                    tx_count: 0,
                    tx_time_us: 0,
                    tx_timeout: Duration::ZERO,
                    block: self.session.block_cipher(),
                    auth_user: None,
                    remote_addr: self.session.remote_socket_addr(),
                };
                tx.send_queue.insert(seq, open_seg);
                if piggyback {
                    Some(buf.len())
                } else {
                    None
                }
            } else {
                None
            }
            .unwrap_or_else(|| {
                let mut offset = 0usize;
                for idx in 0..n_fragments {
                    let frag_num = (n_fragments - 1 - idx) as u8;
                    let part_len = fragment_size.min(chunk_len - offset);
                    let part = &buf[offset..offset + part_len];
                    let proto = if self.session.is_client {
                        if send_le {
                            ProtocolType::DataClientToServerLowEntropy
                        } else {
                            ProtocolType::DataClientToServer
                        }
                    } else if send_le {
                        ProtocolType::DataServerToClientLowEntropy
                    } else {
                        ProtocolType::DataServerToClient
                    };
                    let payload_len = if send_le {
                        match low_entropy_encoded_payload_len(part_len, le_mode) {
                            Ok(l) => l,
                            Err(_) => return 0,
                        }
                    } else {
                        part_len as u16
                    };
                    let seq = tx.next_send;
                    tx.next_send = tx.next_send.wrapping_add(1);
                    let das = DataAckStruct {
                        protocol: proto,
                        low_entropy_mode: if send_le { le_mode as u8 } else { 0 },
                        timestamp: 0,
                        session_id: self.session.id,
                        seq,
                        un_ack_seq: un_ack,
                        window_size: rwnd,
                        fragment: frag_num,
                        prefix_len: 0,
                        payload_len,
                        suffix_len: 0,
                        low_entropy_mask: 0,
                        extracted_payload_len: if send_le { part_len as u16 } else { 0 },
                        low_entropy_mask_rotation: if send_le { le_rot } else { 0 },
                    };
                    tx.send_queue.insert(
                        seq,
                        Segment {
                            metadata: Metadata::DataAck(das),
                            payload: part.to_vec(),
                            transport: self.session.transport,
                            ack_count: 0,
                            tx_count: 0,
                            tx_time_us: 0,
                            tx_timeout: Duration::ZERO,
                            block: self.session.block_cipher(),
                            auth_user: None,
                            remote_addr: self.session.remote_socket_addr(),
                        },
                    );
                    offset += part_len;
                }
                chunk_len
            })
        };

        if result == 0 {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "failed to encode low entropy fragment length",
            )));
        }
        self.session.output_notify.notify_waiters();
        Poll::Ready(Ok(result))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.session.output_notify.notify_waiters();
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.session.initiate_close();
        Poll::Ready(Ok(()))
    }
}

impl AsyncStream for SessionStream {
    fn local_addr(&self) -> io::Result<Socksaddr> {
        Ok(self
            .session
            .local_socket_addr()
            .map(Socksaddr::from_socket_addr)
            .unwrap_or_else(Socksaddr::empty))
    }

    fn remote_addr(&self) -> io::Result<Socksaddr> {
        Ok(self
            .session
            .remote_socket_addr()
            .map(Socksaddr::from_socket_addr)
            .unwrap_or_else(Socksaddr::empty))
    }
}
