use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use prost::Message;

use crate::error::MieruError;
use crate::rng::{fixed_int, fixed_int_vh};

pub const MAX_PADDING_LEN: i32 = 255;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TransportProtocol {
    #[default]
    Stream,
    Packet,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(i32)]
pub enum MultiplexingLevel {
    #[default]
    Default = 0,
    Off = 1,
    Low = 2,
    Middle = 3,
    High = 4,
}

impl MultiplexingLevel {
    pub fn parse_str(s: &str) -> Result<Self, MieruError> {
        match s.trim().to_ascii_uppercase().as_str() {
            "" | "MULTIPLEXING_DEFAULT" | "DEFAULT" => Ok(Self::Default),
            "MULTIPLEXING_OFF" | "OFF" => Ok(Self::Off),
            "MULTIPLEXING_LOW" | "LOW" => Ok(Self::Low),
            "MULTIPLEXING_MIDDLE" | "MIDDLE" => Ok(Self::Middle),
            "MULTIPLEXING_HIGH" | "HIGH" => Ok(Self::High),
            other => Err(MieruError::Config(format!(
                "unsupported mieru multiplexing level: {other}"
            ))),
        }
    }

    pub fn factor(self) -> usize {
        match self {
            Self::Off => 0,
            Self::Default | Self::Low => 1,
            Self::Middle => 2,
            Self::High => 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(i32)]
pub enum HandshakeMode {
    #[default]
    Default = 0,
    Standard = 1,
    NoWait = 2,
}

impl HandshakeMode {
    pub fn parse_str(s: &str) -> Result<Self, MieruError> {
        match s.trim().to_ascii_uppercase().as_str() {
            "" | "HANDSHAKE_DEFAULT" | "DEFAULT" => Ok(Self::Default),
            "HANDSHAKE_STANDARD" | "STANDARD" => Ok(Self::Standard),
            "HANDSHAKE_NO_WAIT" | "NO_WAIT" => Ok(Self::NoWait),
            other => Err(MieruError::Config(format!(
                "unsupported mieru handshake mode: {other}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum NonceType {
    Random = 0,
    Printable = 1,
    PrintableSubset = 2,
    Fixed = 3,
}

impl NonceType {
    pub fn from_i32(v: i32) -> Option<Self> {
        match v {
            0 => Some(Self::Random),
            1 => Some(Self::Printable),
            2 => Some(Self::PrintableSubset),
            3 => Some(Self::Fixed),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum LowEntropyMode {
    Off = 0,
    Mode32 = 1,
    Mode40 = 2,
    Mode48 = 3,
    Mode56 = 4,
}

impl LowEntropyMode {
    pub fn from_i32(v: i32) -> Option<Self> {
        match v {
            0 => Some(Self::Off),
            1 => Some(Self::Mode32),
            2 => Some(Self::Mode40),
            3 => Some(Self::Mode48),
            4 => Some(Self::Mode56),
            _ => None,
        }
    }

    pub fn from_u8(v: u8) -> Option<Self> {
        Self::from_i32(i32::from(v))
    }
}

pub fn is_valid_low_entropy_rotation(v: i32) -> bool {
    v == 0 || (1..=15).contains(&v) || ((16..=240).contains(&v) && v % 16 == 0)
}

#[derive(Clone, PartialEq, Message)]
pub struct TrafficPattern {
    #[prost(int32, optional, tag = "1")]
    pub seed: Option<i32>,
    #[prost(bool, optional, tag = "2")]
    pub unlock_all: Option<bool>,
    #[prost(message, optional, tag = "3")]
    pub tcp_fragment: Option<TcpFragment>,
    #[prost(message, optional, tag = "4")]
    pub nonce: Option<NoncePattern>,
    #[prost(message, optional, tag = "5")]
    pub padding: Option<PaddingPattern>,
    #[prost(message, optional, tag = "6")]
    pub low_entropy: Option<LowEntropyPattern>,
}

#[derive(Clone, PartialEq, Message)]
pub struct TcpFragment {
    #[prost(bool, optional, tag = "1")]
    pub enable: Option<bool>,
    #[prost(int32, optional, tag = "2")]
    pub max_sleep_ms: Option<i32>,
}

#[derive(Clone, PartialEq, Message)]
pub struct NoncePattern {
    #[prost(int32, optional, tag = "1")]
    pub r#type: Option<i32>,
    #[prost(bool, optional, tag = "2")]
    pub apply_to_all_udp_packet: Option<bool>,
    #[prost(int32, optional, tag = "3")]
    pub min_len: Option<i32>,
    #[prost(int32, optional, tag = "4")]
    pub max_len: Option<i32>,
    #[prost(string, repeated, tag = "5")]
    pub custom_hex_strings: Vec<String>,
}

#[derive(Clone, PartialEq, Message)]
pub struct PaddingPattern {
    #[prost(int32, optional, tag = "1")]
    pub max_middle_padding_len: Option<i32>,
    #[prost(int32, optional, tag = "2")]
    pub max_end_padding_len: Option<i32>,
}

#[derive(Clone, PartialEq, Message)]
pub struct LowEntropyPattern {
    #[prost(int32, optional, tag = "1")]
    pub mode: Option<i32>,
    #[prost(int32, optional, tag = "2")]
    pub mask_rotation: Option<i32>,
}

impl TrafficPattern {
    pub fn decode_base64(encoded: &str) -> Result<Self, MieruError> {
        let raw = BASE64_STANDARD
            .decode(encoded.trim())
            .map_err(|e| MieruError::Config(format!("decode base64 traffic pattern: {e}")))?;
        let pattern = Self::decode(raw.as_slice())
            .map_err(|e| MieruError::Config(format!("unmarshal traffic pattern proto: {e}")))?;
        pattern.validate()?;
        Ok(pattern)
    }

    pub fn encode_base64(&self) -> String {
        BASE64_STANDARD.encode(self.encode_to_vec())
    }

    pub fn validate(&self) -> Result<(), MieruError> {
        if let Some(f) = &self.tcp_fragment
            && let Some(ms) = f.max_sleep_ms
            && !(0..=100).contains(&ms)
        {
            return Err(MieruError::Config(format!(
                "TCPFragment maxSleepMs {ms} out of [0, 100]"
            )));
        }
        if let Some(n) = &self.nonce {
            if let Some(t) = n.r#type
                && NonceType::from_i32(t).is_none()
            {
                return Err(MieruError::Config(format!("invalid NonceType {t}")));
            }
            if let Some(min_l) = n.min_len
                && !(0..=12).contains(&min_l)
            {
                return Err(MieruError::Config(format!(
                    "NoncePattern minLen {min_l} out of [0, 12]"
                )));
            }
            if let Some(max_l) = n.max_len
                && !(0..=12).contains(&max_l)
            {
                return Err(MieruError::Config(format!(
                    "NoncePattern maxLen {max_l} out of [0, 12]"
                )));
            }
            if let (Some(min_l), Some(max_l)) = (n.min_len, n.max_len)
                && min_l > max_l
            {
                return Err(MieruError::Config(format!(
                    "NoncePattern minLen {min_l} > maxLen {max_l}"
                )));
            }
            for (idx, h) in n.custom_hex_strings.iter().enumerate() {
                let decoded = hex::decode(h).map_err(|e| {
                    MieruError::Config(format!("NoncePattern customHexStrings[{idx}] invalid: {e}"))
                })?;
                if decoded.len() > 12 {
                    return Err(MieruError::Config(format!(
                        "NoncePattern customHexStrings[{idx}] length {} > 12",
                        decoded.len()
                    )));
                }
            }
        }
        if let Some(p) = &self.padding {
            if let Some(mid) = p.max_middle_padding_len
                && !(0..=MAX_PADDING_LEN).contains(&mid)
            {
                return Err(MieruError::Config(format!(
                    "PaddingPattern maxMiddlePaddingLen {mid} out of [0, 255]"
                )));
            }
            if let Some(end) = p.max_end_padding_len
                && !(0..=MAX_PADDING_LEN).contains(&end)
            {
                return Err(MieruError::Config(format!(
                    "PaddingPattern maxEndPaddingLen {end} out of [0, 255]"
                )));
            }
        }
        if let Some(le) = &self.low_entropy {
            if let Some(m) = le.mode
                && LowEntropyMode::from_i32(m).is_none()
            {
                return Err(MieruError::Config(format!(
                    "LowEntropyPattern mode {m} invalid"
                )));
            }
            if let Some(rot) = le.mask_rotation
                && !is_valid_low_entropy_rotation(rot)
            {
                return Err(MieruError::Config(format!(
                    "LowEntropyPattern maskRotation {rot} invalid"
                )));
            }
        }
        Ok(())
    }

    pub fn into_effective(self) -> Result<Self, MieruError> {
        self.validate()?;
        let seed = self
            .seed
            .map(|s| s as usize)
            .unwrap_or_else(|| fixed_int_vh(i32::MAX as usize));
        let unlock_all = self.unlock_all.unwrap_or(false);
        let mut eff = self.clone();

        let mut tf = eff.tcp_fragment.unwrap_or_default();
        if self.tcp_fragment.as_ref().and_then(|x| x.enable).is_none() {
            tf.enable = Some(if unlock_all {
                fixed_int(2, &format!("{seed}:tcpFragment.enable")) == 1
            } else {
                false
            });
        }
        if self
            .tcp_fragment
            .as_ref()
            .and_then(|x| x.max_sleep_ms)
            .is_none()
        {
            tf.max_sleep_ms = Some(if unlock_all {
                fixed_int(100, &format!("{seed}:tcpFragment.maxSleepMs")) as i32 + 1
            } else {
                0
            });
        }
        eff.tcp_fragment = Some(tf);

        let mut np = eff.nonce.unwrap_or_default();
        if self.nonce.as_ref().and_then(|x| x.r#type).is_none() {
            np.r#type = Some(if unlock_all {
                fixed_int(3, &format!("{seed}:nonce.type")) as i32
            } else {
                fixed_int(2, &format!("{seed}:nonce.type")) as i32 + 1
            });
        }
        if self
            .nonce
            .as_ref()
            .and_then(|x| x.apply_to_all_udp_packet)
            .is_none()
        {
            np.apply_to_all_udp_packet =
                Some(fixed_int(2, &format!("{seed}:nonce.applyToAllUDPPacket")) == 1);
        }
        if self.nonce.as_ref().and_then(|x| x.min_len).is_none() {
            np.min_len = Some(if unlock_all {
                fixed_int(13, &format!("{seed}:nonce.minLen")) as i32
            } else {
                fixed_int(7, &format!("{seed}:nonce.minLen")) as i32 + 6
            });
        }
        if self.nonce.as_ref().and_then(|x| x.max_len).is_none() {
            let min_l = np.min_len.unwrap_or(0).clamp(0, 12) as usize;
            np.max_len =
                Some((min_l + fixed_int(13 - min_l, &format!("{seed}:nonce.maxLen"))) as i32);
        }
        eff.nonce = Some(np);

        let mut pp = eff.padding.unwrap_or_default();
        if self
            .padding
            .as_ref()
            .and_then(|x| x.max_middle_padding_len)
            .is_none()
        {
            let v = fixed_int(
                (MAX_PADDING_LEN + 1) as usize,
                &format!("{seed}:padding.maxMiddlePaddingLen"),
            ) as i32
                - 128;
            pp.max_middle_padding_len = Some(v.max(0));
        }
        if self
            .padding
            .as_ref()
            .and_then(|x| x.max_end_padding_len)
            .is_none()
        {
            pp.max_end_padding_len = Some(if unlock_all {
                fixed_int(
                    (MAX_PADDING_LEN + 1) as usize,
                    &format!("{seed}:padding.maxEndPaddingLen"),
                ) as i32
            } else {
                MAX_PADDING_LEN
            });
        }
        eff.padding = Some(pp);

        let mut le = eff.low_entropy.unwrap_or_default();
        if self.low_entropy.as_ref().and_then(|x| x.mode).is_none() {
            le.mode = Some(if unlock_all {
                fixed_int(5, &format!("{seed}:lowEntropy.mode")) as i32
            } else {
                0
            });
        }
        if self
            .low_entropy
            .as_ref()
            .and_then(|x| x.mask_rotation)
            .is_none()
        {
            let rot_idx = fixed_int(31, &format!("{seed}:lowEntropy.maskRotation"));
            let rot = if rot_idx <= 15 {
                rot_idx as i32
            } else {
                ((rot_idx - 15) * 16) as i32
            };
            le.mask_rotation = Some(rot);
        }
        eff.low_entropy = Some(le);

        Ok(eff)
    }

    pub fn extract_low_entropy_config(&self) -> (LowEntropyMode, u8, bool) {
        let Some(le) = &self.low_entropy else {
            return (LowEntropyMode::Off, 0, false);
        };
        let mode = le
            .mode
            .and_then(LowEntropyMode::from_i32)
            .unwrap_or(LowEntropyMode::Off);
        if mode == LowEntropyMode::Off {
            return (LowEntropyMode::Off, 0, false);
        }
        let rot = le.mask_rotation.unwrap_or(0);
        if !is_valid_low_entropy_rotation(rot) {
            return (LowEntropyMode::Off, 0, false);
        }
        (mode, rot as u8, true)
    }
}
