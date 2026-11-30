use rand::Rng;
use sha2::{Digest, Sha256};

pub const MIERU_APP_VERSION: &str = "3.40.0";

pub const PRINTABLE_CHAR_SUB: u8 = 0x20;
pub const PRINTABLE_CHAR_SUP: u8 = 0x7E;
const PRINTABLE_CHAR_LEN: usize = (PRINTABLE_CHAR_SUP - PRINTABLE_CHAR_SUB + 1) as usize;
const PRINTABLE_U16_LIMIT: usize = (1 << 16) - ((1 << 16) % PRINTABLE_CHAR_LEN);
const PRINTABLE_RAND_BATCH: usize = 128;

pub const COMMON_64_SET: &[u8; 64] =
    b"WKYu29q87rl6ifoVgGGyiAN7JwYx8sgTSAebhHsySEeTfZKzWDOzhX6D1xneQlx0";

pub fn scale_down() -> f64 {
    let mut rng = rand::thread_rng();
    let base: f64 = rng.r#gen::<f64>();
    base * base
}

pub fn scale_down_intn(n: usize) -> usize {
    if n == 0 {
        return 0;
    }
    let mut rng = rand::thread_rng();
    let raw = rng.gen_range(0..=n);
    ((raw as f64) * scale_down()) as usize
}

pub fn uint32_with_bits(n: usize) -> u32 {
    assert!(n <= 32, "number of set bits must be between 0 and 32");
    let mut positions = [0u32; 32];
    for (i, slot) in positions.iter_mut().enumerate() {
        *slot = i as u32;
    }
    let mut rng = rand::thread_rng();
    let mut result = 0u32;
    for i in 0..n {
        let j = rng.gen_range(i..32);
        positions.swap(i, j);
        result |= 1u32 << positions[i];
    }
    result
}

pub fn fixed_int(n: usize, hint: &str) -> usize {
    if n == 0 {
        return 0;
    }
    let mut digest = Sha256::digest(hint.as_bytes());
    digest[0] &= 0b0111_1111;
    let val = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]) as usize;
    val % n
}

pub fn fixed_int_v(n: usize, hint: &str) -> usize {
    let seed = format!("{hint} {MIERU_APP_VERSION}");
    fixed_int(n, &seed)
}

pub fn fixed_int_vh(n: usize) -> usize {
    let host = std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .unwrap_or_else(|_| "mieru-host".to_string());
    let seed = format!("{host} {MIERU_APP_VERSION}");
    fixed_int(n, &seed)
}

pub fn repeat_u32(v: u32) -> u64 {
    ((v as u64) << 32) | (v as u64)
}

pub fn pdep(x: u64, mut mask: u64) -> u64 {
    let mut result = 0u64;
    let mut src_bit = 1u64;
    while mask != 0 {
        let mask_bit = mask & mask.wrapping_neg();
        if (x & src_bit) != 0 {
            result |= mask_bit;
        }
        mask &= mask - 1;
        src_bit = src_bit.wrapping_shl(1);
        if src_bit == 0 && mask != 0 {
            break;
        }
    }
    result
}

pub fn pext(x: u64, mut mask: u64) -> u64 {
    let mut result = 0u64;
    let mut dst_bit = 1u64;
    while mask != 0 {
        let mask_bit = mask & mask.wrapping_neg();
        if (x & mask_bit) != 0 {
            result |= dst_bit;
        }
        mask &= mask - 1;
        dst_bit = dst_bit.wrapping_shl(1);
    }
    result
}

pub fn to_printable_char(b: &mut [u8], begin_idx: usize, end_idx: usize) {
    assert!(begin_idx <= end_idx && end_idx <= b.len());
    let mut rand_count = 0usize;
    for byte in &mut b[begin_idx..end_idx] {
        if !(PRINTABLE_CHAR_SUB..=PRINTABLE_CHAR_SUP).contains(byte) {
            if (*byte & 0x80) != 0 {
                let low = *byte & 0x7F;
                if (PRINTABLE_CHAR_SUB..=PRINTABLE_CHAR_SUP).contains(&low) {
                    *byte = low;
                    continue;
                }
            }
            rand_count += 1;
        }
    }

    let mut rng = rand::thread_rng();
    let mut rand_buf = [0u8; PRINTABLE_RAND_BATCH * 2];
    let mut next = begin_idx;
    while rand_count > 0 {
        let draw_count = rand_count.min(PRINTABLE_RAND_BATCH);
        rng.fill(&mut rand_buf[..draw_count * 2]);
        for i in 0..draw_count {
            let r = ((rand_buf[2 * i] as usize) << 8) | (rand_buf[2 * i + 1] as usize);
            if r >= PRINTABLE_U16_LIMIT {
                continue;
            }
            while (PRINTABLE_CHAR_SUB..=PRINTABLE_CHAR_SUP).contains(&b[next]) {
                next += 1;
            }
            b[next] = (r % PRINTABLE_CHAR_LEN) as u8 + PRINTABLE_CHAR_SUB;
            next += 1;
            rand_count -= 1;
        }
    }
}

pub fn to_common64_set(b: &mut [u8], begin_idx: usize, end_idx: usize) {
    assert!(begin_idx <= end_idx && end_idx <= b.len());
    for byte in &mut b[begin_idx..end_idx] {
        *byte = COMMON_64_SET[(*byte & 0x3f) as usize];
    }
}
