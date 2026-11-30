use rand::Rng;

use crate::metadata::PACKET_OVERHEAD;
use crate::pattern::{TrafficPattern, TransportProtocol};
use crate::rng::{fixed_int_v, fixed_int_vh, scale_down_intn, to_printable_char};

const RECOMMENDED_TARGET_PROBABILITY: f64 = 0.325;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaddingPosition {
    Middle,
    End,
}

pub fn max_padding_size(
    mtu: usize,
    transport: TransportProtocol,
    fragment_size: usize,
    existing_padding_size: usize,
) -> usize {
    match transport {
        TransportProtocol::Stream => 255,
        TransportProtocol::Packet => {
            let used = fragment_size.saturating_add(PACKET_OVERHEAD);
            if mtu <= used.saturating_add(existing_padding_size) {
                0
            } else {
                (mtu - used - existing_padding_size).min(255)
            }
        }
    }
}

pub fn max_padding_size_with_traffic_pattern(
    mtu: usize,
    transport: TransportProtocol,
    fragment_size: usize,
    existing_padding_size: usize,
    pattern: Option<&TrafficPattern>,
    position: PaddingPosition,
) -> usize {
    let base = max_padding_size(mtu, transport, fragment_size, existing_padding_size);
    let Some(pat) = pattern else {
        return base;
    };
    let Some(pad) = &pat.padding else {
        return base;
    };
    let configured = match position {
        PaddingPosition::Middle => pad.max_middle_padding_len,
        PaddingPosition::End => pad.max_end_padding_len,
    };
    match configured {
        None => base,
        Some(v) if v <= 0 => 0,
        Some(v) => base.min(v as usize),
    }
}

pub fn new_ascii_padding(max_len: usize, min_consecutive_ascii_len: usize) -> Vec<u8> {
    if max_len == 0 {
        return Vec::new();
    }
    let min_ascii = min_consecutive_ascii_len.min(max_len);
    let length = min_ascii + scale_down_intn(max_len - min_ascii);
    if length == 0 {
        return Vec::new();
    }
    let mut rng = rand::thread_rng();
    let mut p = vec![0u8; length];
    rng.fill(&mut p[..]);
    let begin_idx = if length > min_ascii {
        rng.gen_range(0..(length - min_ascii))
    } else {
        0
    };
    to_printable_char(&mut p, begin_idx, begin_idx + min_ascii);
    p
}

pub fn new_recommended_session_padding(
    max_len: usize,
    random_data_len: usize,
    strategy_source: &str,
) -> Vec<u8> {
    if max_len == 0 {
        return Vec::new();
    }
    let strategy = fixed_int_v(2, strategy_source);
    if strategy == 0 {
        let min_ascii = max_len.min(24 + fixed_int_vh(17));
        return new_ascii_padding(max_len, min_ascii);
    }

    let mut rng = rand::thread_rng();
    let mut existing = vec![0u8; random_data_len];
    rng.fill(&mut existing[..]);
    let total_bits = existing.len() * 8;
    let bit1_count: usize = existing.iter().map(|b| b.count_ones() as usize).sum();
    let bit0_count = total_bits.saturating_sub(bit1_count);
    let (lower_bit, lower_count) = if bit1_count < bit0_count {
        (1u8, bit1_count)
    } else {
        (0u8, bit0_count)
    };

    let min_padding_bits = ((lower_count as f64) / RECOMMENDED_TARGET_PROBABILITY
        - (total_bits as f64))
        .max(0.0) as usize;
    let min_padding_bytes = min_padding_bits.div_ceil(8);
    let length = if min_padding_bytes >= max_len {
        max_len
    } else {
        min_padding_bytes + scale_down_intn(max_len - min_padding_bytes)
    };
    if length == 0 {
        return Vec::new();
    }

    let mut p = if lower_bit == 0 {
        vec![0xFFu8; length]
    } else {
        vec![0x00u8; length]
    };
    let target_ones_or_zeros = (((existing.len() + length) * 8) as f64
        * RECOMMENDED_TARGET_PROBABILITY) as isize
        - (lower_count as isize);
    let flip = target_ones_or_zeros.max(0) as usize;
    let flip = flip.min(length * 8);
    for _ in 0..flip {
        let j = rng.gen_range(0..(length * 8));
        let byte_idx = j / 8;
        let bit_idx = j % 8;
        if lower_bit == 0 {
            p[byte_idx] &= !(1u8 << bit_idx);
        } else {
            p[byte_idx] |= 1u8 << bit_idx;
        }
    }
    p
}
