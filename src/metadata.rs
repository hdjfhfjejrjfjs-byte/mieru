use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use crate::cipher::{BlockCipher, DEFAULT_NONCE_SIZE, DEFAULT_OVERHEAD, RegisteredUser, current_unix_secs};
use crate::error::MieruError;
use crate::low_entropy::{
    LOW_ENTROPY_CHUNK_LEN, decode_low_entropy_payload, encode_low_entropy_payload,
    low_entropy_encoded_payload_len, new_low_entropy_half_mask, validate_low_entropy_codec_params,
};
use crate::pattern::{LowEntropyMode, TransportProtocol, is_valid_low_entropy_rotation};

pub const METADATA_LENGTH: usize = 32;
pub const MAX_SESSION_OPEN_PAYLOAD: usize = 1024;
pub const MAX_PDU: usize = 32 * 1024;
pub const STREAM_OVERHEAD: usize = METADATA_LENGTH + DEFAULT_OVERHEAD * 2;
pub const PACKET_OVERHEAD: usize = DEFAULT_NONCE_SIZE + METADATA_LENGTH + DEFAULT_OVERHEAD * 2;
pub const PACKET_NON_HEADER_POSITION: usize = DEFAULT_NONCE_SIZE + METADATA_LENGTH + DEFAULT_OVERHEAD;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ProtocolType {
    CloseConnRequest = 0,
    CloseConnResponse = 1,
    OpenSessionRequest = 2,
    OpenSessionResponse = 3,
    CloseSessionRequest = 4,
    CloseSessionResponse = 5,
    DataClientToServer = 6,
    DataServerToClient = 7,
    AckClientToServer = 8,
    AckServerToClient = 9,
    DataClientToServerLowEntropy = 10,
    DataServerToClientLowEntropy = 11,
}

impl ProtocolType {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::CloseConnRequest),
            1 => Some(Self::CloseConnResponse),
            2 => Some(Self::OpenSessionRequest),
            3 => Some(Self::OpenSessionResponse),
            4 => Some(Self::CloseSessionRequest),
            5 => Some(Self::CloseSessionResponse),
            6 => Some(Self::DataClientToServer),
            7 => Some(Self::DataServerToClient),
            8 => Some(Self::AckClientToServer),
            9 => Some(Self::AckServerToClient),
            10 => Some(Self::DataClientToServerLowEntropy),
            11 => Some(Self::DataServerToClientLowEntropy),
            _ => None,
        }
    }

    pub fn is_session(self) -> bool {
        matches!(
            self,
            Self::OpenSessionRequest
                | Self::OpenSessionResponse
                | Self::CloseSessionRequest
                | Self::CloseSessionResponse
        )
    }

    pub fn is_low_entropy(self) -> bool {
        matches!(
            self,
            Self::DataClientToServerLowEntropy | Self::DataServerToClientLowEntropy
        )
    }

    pub fn is_data(self) -> bool {
        matches!(self, Self::DataClientToServer | Self::DataServerToClient)
            || self.is_low_entropy()
    }

    pub fn is_ack(self) -> bool {
        matches!(self, Self::AckClientToServer | Self::AckServerToClient)
    }

    pub fn is_data_ack(self) -> bool {
        self.is_data() || self.is_ack()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum StatusCode {
    Ok = 0,
    QuotaExhausted = 1,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionStruct {
    pub protocol: ProtocolType,
    pub timestamp: u32,
    pub session_id: u32,
    pub seq: u32,
    pub status_code: u8,
    pub payload_len: u16,
    pub suffix_len: u8,
}

impl SessionStruct {
    pub fn marshal(&self) -> [u8; METADATA_LENGTH] {
        self.marshal_at(current_unix_secs())
    }

    pub fn marshal_at(&self, unix_secs: i64) -> [u8; METADATA_LENGTH] {
        let mut b = [0u8; METADATA_LENGTH];
        let ts = (unix_secs / 60) as u32;
        b[0] = self.protocol as u8;
        b[2..6].copy_from_slice(&ts.to_be_bytes());
        b[6..10].copy_from_slice(&self.session_id.to_be_bytes());
        b[10..14].copy_from_slice(&self.seq.to_be_bytes());
        b[14] = self.status_code;
        b[15..17].copy_from_slice(&self.payload_len.to_be_bytes());
        b[17] = self.suffix_len;
        b
    }

    pub fn unmarshal(b: &[u8]) -> Result<Self, MieruError> {
        Self::unmarshal_at(b, current_unix_secs())
    }

    pub fn unmarshal_at(b: &[u8], unix_secs: i64) -> Result<Self, MieruError> {
        if b.len() != METADATA_LENGTH {
            return Err(MieruError::Protocol(format!(
                "metadata len {}, want {METADATA_LENGTH}",
                b.len()
            )));
        }
        let Some(protocol) = ProtocolType::from_u8(b[0]).filter(|p| p.is_session()) else {
            return Err(MieruError::Protocol(format!(
                "invalid session protocol {}",
                b[0]
            )));
        };
        let ts = u32::from_be_bytes([b[2], b[3], b[4], b[5]]);
        let now_min = (unix_secs / 60) as u32;
        if ts.abs_diff(now_min) > 1 {
            return Err(MieruError::Protocol(format!(
                "session metadata timestamp {ts} outside +-1 minute of {now_min}"
            )));
        }
        let payload_len = u16::from_be_bytes([b[15], b[16]]);
        if usize::from(payload_len) > MAX_SESSION_OPEN_PAYLOAD {
            return Err(MieruError::Protocol(format!(
                "session payload len {payload_len} exceeds {MAX_SESSION_OPEN_PAYLOAD}"
            )));
        }
        Ok(Self {
            protocol,
            timestamp: ts,
            session_id: u32::from_be_bytes([b[6], b[7], b[8], b[9]]),
            seq: u32::from_be_bytes([b[10], b[11], b[12], b[13]]),
            status_code: b[14],
            payload_len,
            suffix_len: b[17],
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataAckStruct {
    pub protocol: ProtocolType,
    pub low_entropy_mode: u8,
    pub timestamp: u32,
    pub session_id: u32,
    pub seq: u32,
    pub un_ack_seq: u32,
    pub window_size: u16,
    pub fragment: u8,
    pub prefix_len: u8,
    pub payload_len: u16,
    pub suffix_len: u8,
    pub low_entropy_mask: u32,
    pub extracted_payload_len: u16,
    pub low_entropy_mask_rotation: u8,
}

impl DataAckStruct {
    pub fn marshal(&self) -> [u8; METADATA_LENGTH] {
        self.marshal_at(current_unix_secs())
    }

    pub fn marshal_at(&self, unix_secs: i64) -> [u8; METADATA_LENGTH] {
        let mut b = [0u8; METADATA_LENGTH];
        let ts = (unix_secs / 60) as u32;
        b[0] = self.protocol as u8;
        if self.protocol.is_low_entropy() {
            b[1] = self.low_entropy_mode;
        }
        b[2..6].copy_from_slice(&ts.to_be_bytes());
        b[6..10].copy_from_slice(&self.session_id.to_be_bytes());
        b[10..14].copy_from_slice(&self.seq.to_be_bytes());
        b[14..18].copy_from_slice(&self.un_ack_seq.to_be_bytes());
        b[18..20].copy_from_slice(&self.window_size.to_be_bytes());
        b[20] = self.fragment;
        b[21] = self.prefix_len;
        b[22..24].copy_from_slice(&self.payload_len.to_be_bytes());
        b[24] = self.suffix_len;
        if self.protocol.is_low_entropy() {
            b[25..29].copy_from_slice(&self.low_entropy_mask.to_be_bytes());
            b[29..31].copy_from_slice(&self.extracted_payload_len.to_be_bytes());
            b[31] = self.low_entropy_mask_rotation;
        }
        b
    }

    pub fn unmarshal(b: &[u8]) -> Result<Self, MieruError> {
        Self::unmarshal_at(b, current_unix_secs())
    }

    pub fn unmarshal_at(b: &[u8], unix_secs: i64) -> Result<Self, MieruError> {
        if b.len() != METADATA_LENGTH {
            return Err(MieruError::Protocol(format!(
                "metadata len {}, want {METADATA_LENGTH}",
                b.len()
            )));
        }
        let Some(protocol) = ProtocolType::from_u8(b[0]).filter(|p| p.is_data_ack()) else {
            return Err(MieruError::Protocol(format!(
                "invalid data/ack protocol {}",
                b[0]
            )));
        };
        let ts = u32::from_be_bytes([b[2], b[3], b[4], b[5]]);
        let now_min = (unix_secs / 60) as u32;
        if ts.abs_diff(now_min) > 1 {
            return Err(MieruError::Protocol(format!(
                "dataAck metadata timestamp {ts} outside +-1 minute of {now_min}"
            )));
        }
        let payload_len = u16::from_be_bytes([b[22], b[23]]);
        let mut das = Self {
            protocol,
            low_entropy_mode: 0,
            timestamp: ts,
            session_id: u32::from_be_bytes([b[6], b[7], b[8], b[9]]),
            seq: u32::from_be_bytes([b[10], b[11], b[12], b[13]]),
            un_ack_seq: u32::from_be_bytes([b[14], b[15], b[16], b[17]]),
            window_size: u16::from_be_bytes([b[18], b[19]]),
            fragment: b[20],
            prefix_len: b[21],
            payload_len,
            suffix_len: b[24],
            low_entropy_mask: 0,
            extracted_payload_len: 0,
            low_entropy_mask_rotation: 0,
        };
        if protocol.is_low_entropy() {
            das.low_entropy_mode = b[1];
            das.low_entropy_mask = u32::from_be_bytes([b[25], b[26], b[27], b[28]]);
            das.extracted_payload_len = u16::from_be_bytes([b[29], b[30]]);
            das.low_entropy_mask_rotation = b[31];
            das.validate_low_entropy()?;
        }
        Ok(das)
    }

    pub fn validate_low_entropy(&self) -> Result<(), MieruError> {
        if !self.protocol.is_low_entropy() {
            return Err(MieruError::Protocol("not a low entropy protocol".into()));
        }
        if usize::from(self.extracted_payload_len) > MAX_PDU {
            return Err(MieruError::Protocol(format!(
                "extracted payload len {} > {MAX_PDU}",
                self.extracted_payload_len
            )));
        }
        if usize::from(self.payload_len) % LOW_ENTROPY_CHUNK_LEN != 0 {
            return Err(MieruError::Protocol(format!(
                "low entropy payload len {} not multiple of 8",
                self.payload_len
            )));
        }
        let mode = LowEntropyMode::from_u8(self.low_entropy_mode)
            .ok_or_else(|| MieruError::Protocol("invalid low entropy mode".into()))?;
        validate_low_entropy_codec_params(
            mode,
            self.low_entropy_mask,
            self.low_entropy_mask_rotation,
        )?;
        if self.extracted_payload_len == 0 {
            if self.payload_len != 0 {
                return Err(MieruError::Protocol(
                    "low entropy payload len non-zero when extracted len is 0".into(),
                ));
            }
            return Ok(());
        }
        let expected = low_entropy_encoded_payload_len(usize::from(self.extracted_payload_len), mode)?;
        if self.payload_len != expected {
            return Err(MieruError::Protocol(format!(
                "low entropy payload len {}, want {expected}",
                self.payload_len
            )));
        }
        Ok(())
    }

    pub fn prepare_low_entropy_for_send(&mut self, plaintext_len: usize) -> Result<(), MieruError> {
        if !self.protocol.is_low_entropy() {
            return Err(MieruError::Protocol("not low entropy data".into()));
        }
        if plaintext_len != usize::from(self.extracted_payload_len) {
            return Err(MieruError::Protocol(format!(
                "plaintext len {plaintext_len} != extracted_payload_len {}",
                self.extracted_payload_len
            )));
        }
        let mode = LowEntropyMode::from_u8(self.low_entropy_mode)
            .ok_or_else(|| MieruError::Protocol("invalid low entropy mode".into()))?;
        let expected = low_entropy_encoded_payload_len(plaintext_len, mode)?;
        if self.payload_len != expected {
            return Err(MieruError::Protocol(format!(
                "low entropy payload_len {}, want {expected}",
                self.payload_len
            )));
        }
        if !is_valid_low_entropy_rotation(i32::from(self.low_entropy_mask_rotation)) {
            return Err(MieruError::Protocol("invalid low entropy rotation".into()));
        }
        self.low_entropy_mask = new_low_entropy_half_mask(mode)?;
        self.validate_low_entropy()
    }
}

pub fn encode_low_entropy_encrypted_payload(
    encrypted_payload: &[u8],
    das: &DataAckStruct,
) -> Result<Vec<u8>, MieruError> {
    let extracted_len = usize::from(das.extracted_payload_len);
    if encrypted_payload.len() != extracted_len + DEFAULT_OVERHEAD {
        return Err(MieruError::Protocol(format!(
            "encrypted payload len {}, want {}",
            encrypted_payload.len(),
            extracted_len + DEFAULT_OVERHEAD
        )));
    }
    let mode = LowEntropyMode::from_u8(das.low_entropy_mode)
        .ok_or_else(|| MieruError::Protocol("invalid low entropy mode".into()))?;
    let encoded_body = encode_low_entropy_payload(
        &encrypted_payload[..extracted_len],
        mode,
        das.low_entropy_mask,
        das.low_entropy_mask_rotation,
    )?;
    if encoded_body.len() != usize::from(das.payload_len) {
        return Err(MieruError::Protocol("encoded low entropy body len mismatch".into()));
    }
    let mut wire = Vec::with_capacity(encoded_body.len() + DEFAULT_OVERHEAD);
    wire.extend_from_slice(&encoded_body);
    wire.extend_from_slice(&encrypted_payload[extracted_len..]);
    Ok(wire)
}

pub fn decode_low_entropy_encrypted_payload(
    wire_payload: &[u8],
    das: &DataAckStruct,
) -> Result<Vec<u8>, MieruError> {
    das.validate_low_entropy()?;
    let body_len = usize::from(das.payload_len);
    if wire_payload.len() != body_len + DEFAULT_OVERHEAD {
        return Err(MieruError::Protocol(format!(
            "wire low entropy payload len {}, want {}",
            wire_payload.len(),
            body_len + DEFAULT_OVERHEAD
        )));
    }
    let mode = LowEntropyMode::from_u8(das.low_entropy_mode)
        .ok_or_else(|| MieruError::Protocol("invalid low entropy mode".into()))?;
    let decoded_body = decode_low_entropy_payload(
        &wire_payload[..body_len],
        usize::from(das.extracted_payload_len),
        mode,
        das.low_entropy_mask,
        das.low_entropy_mask_rotation,
    )?;
    let mut reconstructed = Vec::with_capacity(decoded_body.len() + DEFAULT_OVERHEAD);
    reconstructed.extend_from_slice(&decoded_body);
    reconstructed.extend_from_slice(&wire_payload[body_len..]);
    Ok(reconstructed)
}

#[derive(Debug, Clone)]
pub enum Metadata {
    Session(SessionStruct),
    DataAck(DataAckStruct),
}

impl Metadata {
    pub fn protocol(&self) -> ProtocolType {
        match self {
            Self::Session(s) => s.protocol,
            Self::DataAck(d) => d.protocol,
        }
    }

    pub fn session_id(&self) -> u32 {
        match self {
            Self::Session(s) => s.session_id,
            Self::DataAck(d) => d.session_id,
        }
    }

    pub fn seq(&self) -> u32 {
        match self {
            Self::Session(s) => s.seq,
            Self::DataAck(d) => d.seq,
        }
    }

    pub fn marshal(&self) -> [u8; METADATA_LENGTH] {
        match self {
            Self::Session(s) => s.marshal(),
            Self::DataAck(d) => d.marshal(),
        }
    }

    pub fn unmarshal(b: &[u8]) -> Result<Self, MieruError> {
        if b.len() != METADATA_LENGTH {
            return Err(MieruError::Protocol("invalid metadata length".into()));
        }
        let Some(proto) = ProtocolType::from_u8(b[0]) else {
            return Err(MieruError::Protocol(format!("unknown protocol {}", b[0])));
        };
        if proto.is_session() {
            Ok(Self::Session(SessionStruct::unmarshal(b)?))
        } else if proto.is_data_ack() {
            Ok(Self::DataAck(DataAckStruct::unmarshal(b)?))
        } else {
            Err(MieruError::Protocol(format!("unsupported protocol {}", b[0])))
        }
    }
}

#[derive(Clone)]
pub struct Segment {
    pub metadata: Metadata,
    pub payload: Vec<u8>,
    pub transport: TransportProtocol,
    pub ack_count: u8,
    pub tx_count: u8,
    pub tx_time_us: i64,
    pub tx_timeout: Duration,
    pub block: Option<Arc<BlockCipher>>,
    pub auth_user: Option<RegisteredUser>,
    pub remote_addr: Option<SocketAddr>,
}

impl Segment {
    pub fn protocol(&self) -> ProtocolType {
        self.metadata.protocol()
    }

    pub fn session_id(&self) -> u32 {
        self.metadata.session_id()
    }

    pub fn seq(&self) -> u32 {
        self.metadata.seq()
    }
}
