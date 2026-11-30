use crate::error::MieruError;
use crate::metadata::{MAX_PDU, PACKET_OVERHEAD};
use crate::pattern::{
    LowEntropyMode, TransportProtocol, is_valid_low_entropy_rotation,
};
use crate::rng::{fixed_int_vh, pdep, pext, repeat_u32, uint32_with_bits};

pub const LOW_ENTROPY_CHUNK_LEN: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LowEntropyModeParams {
    pub source_bytes_per_chunk: usize,
    pub half_mask_ones: u32,
}

pub fn build_low_entropy_params(mode: LowEntropyMode) -> Result<LowEntropyModeParams, MieruError> {
    match mode {
        LowEntropyMode::Mode32 => Ok(LowEntropyModeParams {
            source_bytes_per_chunk: 4,
            half_mask_ones: 16,
        }),
        LowEntropyMode::Mode40 => Ok(LowEntropyModeParams {
            source_bytes_per_chunk: 5,
            half_mask_ones: 20,
        }),
        LowEntropyMode::Mode48 => Ok(LowEntropyModeParams {
            source_bytes_per_chunk: 6,
            half_mask_ones: 24,
        }),
        LowEntropyMode::Mode56 => Ok(LowEntropyModeParams {
            source_bytes_per_chunk: 7,
            half_mask_ones: 28,
        }),
        LowEntropyMode::Off => Err(MieruError::Protocol(
            "low entropy mode OFF has no codec params".into(),
        )),
    }
}

pub fn low_entropy_encoded_payload_len(
    extracted_payload_len: usize,
    mode: LowEntropyMode,
) -> Result<u16, MieruError> {
    let params = build_low_entropy_params(mode)?;
    if extracted_payload_len == 0 {
        return Err(MieruError::Protocol(
            "invalid extracted payload length 0".into(),
        ));
    }
    let chunk_count = extracted_payload_len.div_ceil(params.source_bytes_per_chunk);
    if chunk_count > (u16::MAX as usize) / LOW_ENTROPY_CHUNK_LEN {
        return Err(MieruError::Protocol(format!(
            "encoded payload length for {extracted_payload_len} bytes overflows u16"
        )));
    }
    Ok((chunk_count * LOW_ENTROPY_CHUNK_LEN) as u16)
}

pub fn rotate_low_entropy_mask(initial_mask: u64, rotation: u8, chunk_index: usize) -> u64 {
    if rotation == 0 || chunk_index == 0 {
        return initial_mask;
    }
    let step = (chunk_index % 64) as u32;
    if rotation <= 15 {
        initial_mask.rotate_right(step * u32::from(rotation))
    } else {
        initial_mask.rotate_left(step * u32::from(rotation / 16))
    }
}

pub fn low_entropy_chunk_mask(
    initial_mask: u64,
    rotation: u8,
    chunk_index: usize,
) -> Result<u64, MieruError> {
    if !is_valid_low_entropy_rotation(i32::from(rotation)) {
        return Err(MieruError::Protocol(format!(
            "invalid low entropy mask rotation {rotation}"
        )));
    }
    Ok(rotate_low_entropy_mask(initial_mask, rotation, chunk_index))
}

pub fn new_low_entropy_half_mask(mode: LowEntropyMode) -> Result<u32, MieruError> {
    let params = build_low_entropy_params(mode)?;
    Ok(uint32_with_bits(params.half_mask_ones as usize))
}

pub fn validate_low_entropy_codec_params(
    mode: LowEntropyMode,
    half_mask: u32,
    rotation: u8,
) -> Result<LowEntropyModeParams, MieruError> {
    let params = build_low_entropy_params(mode)?;
    if half_mask.count_ones() != params.half_mask_ones {
        return Err(MieruError::Protocol(format!(
            "low entropy mask has {} one-bits, want {}",
            half_mask.count_ones(),
            params.half_mask_ones
        )));
    }
    if !is_valid_low_entropy_rotation(i32::from(rotation)) {
        return Err(MieruError::Protocol(format!(
            "invalid low entropy mask rotation {rotation}"
        )));
    }
    Ok(params)
}

fn low_bits(n: usize) -> u64 {
    if n >= 64 {
        u64::MAX
    } else {
        (1u64 << n) - 1
    }
}

pub fn encode_low_entropy_payload(
    src: &[u8],
    mode: LowEntropyMode,
    half_mask: u32,
    rotation: u8,
) -> Result<Vec<u8>, MieruError> {
    let pad_bit = (fixed_int_vh(2) & 1) as u8;
    encode_low_entropy_payload_with_padding_bit(src, mode, half_mask, rotation, pad_bit)
}

pub fn encode_low_entropy_payload_with_padding_bit(
    src: &[u8],
    mode: LowEntropyMode,
    half_mask: u32,
    rotation: u8,
    padding_bit: u8,
) -> Result<Vec<u8>, MieruError> {
    let params = validate_low_entropy_codec_params(mode, half_mask, rotation)?;
    if padding_bit > 1 {
        return Err(MieruError::Protocol(format!(
            "invalid low entropy padding bit {padding_bit}"
        )));
    }
    let encoded_len = low_entropy_encoded_payload_len(src.len(), mode)? as usize;
    let mut encoded = vec![0u8; encoded_len];
    let initial_mask = repeat_u32(half_mask);

    let mut chunk_index = 0usize;
    let mut src_offset = 0usize;
    while src_offset < src.len() {
        let source_len = params.source_bytes_per_chunk.min(src.len() - src_offset);
        let mut scratch = [0u8; LOW_ENTROPY_CHUNK_LEN];
        scratch[LOW_ENTROPY_CHUNK_LEN - source_len..]
            .copy_from_slice(&src[src_offset..src_offset + source_len]);
        let source = u64::from_be_bytes(scratch);
        let chunk_mask = rotate_low_entropy_mask(initial_mask, rotation, chunk_index);
        let data_mask = pdep(low_bits(source_len * 8), chunk_mask);
        let mut chunk = pdep(source, chunk_mask);
        if padding_bit == 1 {
            chunk |= !data_mask;
        }
        let out_off = chunk_index * LOW_ENTROPY_CHUNK_LEN;
        encoded[out_off..out_off + LOW_ENTROPY_CHUNK_LEN].copy_from_slice(&chunk.to_be_bytes());
        chunk_index += 1;
        src_offset += params.source_bytes_per_chunk;
    }

    Ok(encoded)
}

pub fn decode_low_entropy_payload(
    encoded: &[u8],
    extracted_payload_len: usize,
    mode: LowEntropyMode,
    half_mask: u32,
    rotation: u8,
) -> Result<Vec<u8>, MieruError> {
    let params = validate_low_entropy_codec_params(mode, half_mask, rotation)?;
    let expected_encoded_len = low_entropy_encoded_payload_len(extracted_payload_len, mode)? as usize;
    if encoded.len() != expected_encoded_len {
        return Err(MieruError::Protocol(format!(
            "encoded payload length is {}, want {expected_encoded_len}",
            encoded.len()
        )));
    }

    let mut decoded = vec![0u8; extracted_payload_len];
    let initial_mask = repeat_u32(half_mask);
    let mut padding_bit = 0u8;
    let mut chunk_index = 0usize;
    let mut dst_offset = 0usize;
    while dst_offset < extracted_payload_len {
        let source_len = params
            .source_bytes_per_chunk
            .min(extracted_payload_len - dst_offset);
        let in_off = chunk_index * LOW_ENTROPY_CHUNK_LEN;
        let mut chunk_bytes = [0u8; LOW_ENTROPY_CHUNK_LEN];
        chunk_bytes.copy_from_slice(&encoded[in_off..in_off + LOW_ENTROPY_CHUNK_LEN]);
        let chunk = u64::from_be_bytes(chunk_bytes);
        let chunk_mask = rotate_low_entropy_mask(initial_mask, rotation, chunk_index);
        let data_mask = pdep(low_bits(source_len * 8), chunk_mask);
        let padding_mask = !data_mask;
        let padding = chunk & padding_mask;
        if chunk_index == 0 {
            if padding == 0 {
                padding_bit = 0;
            } else if padding == padding_mask {
                padding_bit = 1;
            } else {
                return Err(MieruError::Protocol(format!(
                    "low entropy chunk {chunk_index} has mixed padding bits"
                )));
            }
        } else if (padding_bit == 0 && padding != 0) || (padding_bit == 1 && padding != padding_mask)
        {
            return Err(MieruError::Protocol(format!(
                "low entropy chunk {chunk_index} has non-uniform padding bits"
            )));
        }

        let source = pext(chunk, chunk_mask);
        let scratch = source.to_be_bytes();
        decoded[dst_offset..dst_offset + source_len]
            .copy_from_slice(&scratch[LOW_ENTROPY_CHUNK_LEN - source_len..]);
        chunk_index += 1;
        dst_offset += params.source_bytes_per_chunk;
    }

    Ok(decoded)
}

pub fn max_fragment_size(
    mtu: usize,
    transport: TransportProtocol,
    mode: LowEntropyMode,
) -> Result<usize, MieruError> {
    if mode == LowEntropyMode::Off {
        return Ok(match transport {
            TransportProtocol::Stream => MAX_PDU,
            TransportProtocol::Packet => mtu.saturating_sub(PACKET_OVERHEAD),
        });
    }
    let params = build_low_entropy_params(mode)?;
    let max_encodable_chunks = (u16::MAX as usize) / LOW_ENTROPY_CHUNK_LEN;
    match transport {
        TransportProtocol::Stream => {
            Ok(MAX_PDU.min(max_encodable_chunks * params.source_bytes_per_chunk))
        }
        TransportProtocol::Packet => {
            let mtu_chunks = mtu.saturating_sub(PACKET_OVERHEAD) / LOW_ENTROPY_CHUNK_LEN;
            if mtu_chunks == 0 {
                return Err(MieruError::Config(format!(
                    "MTU {mtu} has no capacity for a low entropy payload chunk"
                )));
            }
            Ok(mtu_chunks * params.source_bytes_per_chunk)
        }
    }
}
