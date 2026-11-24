//! Pure-Rust legacy symmetric block ciphers (3DES-CBC and RC2-CBC), used
//! **strictly** for decrypting legacy PKCS#12 (`.p12`/`.pfx`) archives and
//! legacy S/MIME `EnvelopedData` messages.
//!
//! New outgoing messages always use modern AES-256-CBC via `aws-lc-rs`.
//! Implementing these legacy algorithms here avoids enabling
//! `aws-lc-rs/legacy-des` (which pulls `bindgen`/`libclang` on cross targets)
//! and avoids extra crates.

use crate::error::{CoreError, Result};
use zeroize::Zeroize;

// ---------------------------------------------------------------------------
// DES / Triple-DES (FIPS 46-3)
// ---------------------------------------------------------------------------

#[rustfmt::skip]
const IP: [u8; 64] = [
    58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4,
    62, 54, 46, 38, 30, 22, 14, 6, 64, 56, 48, 40, 32, 24, 16, 8,
    57, 49, 41, 33, 25, 17,  9, 1, 59, 51, 43, 35, 27, 19, 11, 3,
    61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7,
];

#[rustfmt::skip]
const FP: [u8; 64] = [
    40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31,
    38, 6, 46, 14, 54, 22, 62, 30, 37, 5, 45, 13, 53, 21, 61, 29,
    36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27,
    34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41,  9, 49, 17, 57, 25,
];

#[rustfmt::skip]
const E: [u8; 48] = [
    32,  1,  2,  3,  4,  5,  4,  5,  6,  7,  8,  9,
     8,  9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17,
    16, 17, 18, 19, 20, 21, 20, 21, 22, 23, 24, 25,
    24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32,  1,
];

#[rustfmt::skip]
const P: [u8; 32] = [
    16,  7, 20, 21, 29, 12, 28, 17,  1, 15, 23, 26,  5, 18, 31, 10,
     2,  8, 24, 14, 32, 27,  3,  9, 19, 13, 30,  6, 22, 11,  4, 25,
];

#[rustfmt::skip]
const PC1: [u8; 56] = [
    57, 49, 41, 33, 25, 17,  9,  1, 58, 50, 42, 34, 26, 18,
    10,  2, 59, 51, 43, 35, 27, 19, 11,  3, 60, 52, 44, 36,
    63, 55, 47, 39, 31, 23, 15,  7, 62, 54, 46, 38, 30, 22,
    14,  6, 61, 53, 45, 37, 29, 21, 13,  5, 28, 20, 12,  4,
];

#[rustfmt::skip]
const PC2: [u8; 48] = [
    14, 17, 11, 24,  1,  5,  3, 28, 15,  6, 21, 10,
    23, 19, 12,  4, 26,  8, 16,  7, 27, 20, 13,  2,
    41, 52, 31, 37, 47, 55, 30, 40, 51, 45, 33, 48,
    44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32,
];

const SHIFTS: [u32; 16] = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1];

#[rustfmt::skip]
const SBOX: [[[u8; 16]; 4]; 8] = [
    [
        [14,  4, 13,  1,  2, 15, 11,  8,  3, 10,  6, 12,  5,  9,  0,  7],
        [ 0, 15,  7,  4, 14,  2, 13,  1, 10,  6, 12, 11,  9,  5,  3,  8],
        [ 4,  1, 14,  8, 13,  6,  2, 11, 15, 12,  9,  7,  3, 10,  5,  0],
        [15, 12,  8,  2,  4,  9,  1,  7,  5, 11,  3, 14, 10,  0,  6, 13],
    ],
    [
        [15,  1,  8, 14,  6, 11,  3,  4,  9,  7,  2, 13, 12,  0,  5, 10],
        [ 3, 13,  4,  7, 15,  2,  8, 14, 12,  0,  1, 10,  6,  9, 11,  5],
        [ 0, 14,  7, 11, 10,  4, 13,  1,  5,  8, 12,  6,  9,  3,  2, 15],
        [13,  8, 10,  1,  3, 15,  4,  2, 11,  6,  7, 12,  0,  5, 14,  9],
    ],
    [
        [10,  0,  9, 14,  6,  3, 15,  5,  1, 13, 12,  7, 11,  4,  2,  8],
        [13,  7,  0,  9,  3,  4,  6, 10,  2,  8,  5, 14, 12, 11, 15,  1],
        [13,  6,  4,  9,  8, 15,  3,  0, 11,  1,  2, 12,  5, 10, 14,  7],
        [ 1, 10, 13,  0,  6,  9,  8,  7,  4, 15, 14,  3, 11,  5,  2, 12],
    ],
    [
        [ 7, 13, 14,  3,  0,  6,  9, 10,  1,  2,  8,  5, 11, 12,  4, 15],
        [13,  8, 11,  5,  6, 15,  0,  3,  4,  7,  2, 12,  1, 10, 14,  9],
        [10,  6,  9,  0, 12, 11,  7, 13, 15,  1,  3, 14,  5,  2,  8,  4],
        [ 3, 15,  0,  6, 10,  1, 13,  8,  9,  4,  5, 11, 12,  7,  2, 14],
    ],
    [
        [ 2, 12,  4,  1,  7, 10, 11,  6,  8,  5,  3, 15, 13,  0, 14,  9],
        [14, 11,  2, 12,  4,  7, 13,  1,  5,  0, 15, 10,  3,  9,  8,  6],
        [ 4,  2,  1, 11, 10, 13,  7,  8, 15,  9, 12,  5,  6,  3,  0, 14],
        [11,  8, 12,  7,  1, 14,  2, 13,  6, 15,  0,  9, 10,  4,  5,  3],
    ],
    [
        [12,  1, 10, 15,  9,  2,  6,  8,  0, 13,  3,  4, 14,  7,  5, 11],
        [10, 15,  4,  2,  7, 12,  9,  5,  6,  1, 13, 14,  0, 11,  3,  8],
        [ 9, 14, 15,  5,  2,  8, 12,  3,  7,  0,  4, 10,  1, 13, 11,  6],
        [ 4,  3,  2, 12,  9,  5, 15, 10, 11, 14,  1,  7,  6,  0,  8, 13],
    ],
    [
        [ 4, 11,  2, 14, 15,  0,  8, 13,  3, 12,  9,  7,  5, 10,  6,  1],
        [13,  0, 11,  7,  4,  9,  1, 10, 14,  3,  5, 12,  2, 15,  8,  6],
        [ 1,  4, 11, 13, 12,  3,  7, 14, 10, 15,  6,  8,  0,  5,  9,  2],
        [ 6, 11, 13,  8,  1,  4, 10,  7,  9,  5,  0, 15, 14,  2,  3, 12],
    ],
    [
        [13,  2,  8,  4,  6, 15, 11,  1, 10,  9,  3, 14,  5,  0, 12,  7],
        [ 1, 15, 13,  8, 10,  3,  7,  4, 12,  5,  6, 11,  0, 14,  9,  2],
        [ 7, 11,  4,  1,  9, 12, 14,  2,  0,  6, 10, 13, 15,  3,  5,  8],
        [ 2,  1, 14,  7,  4, 10,  8, 13, 15, 12,  9,  0,  3,  5,  6, 11],
    ],
];

fn permute(input: u64, table: &[u8], in_bits: usize) -> u64 {
    let mut out = 0u64;
    for &pos in table {
        out = (out << 1) | ((input >> (in_bits - usize::from(pos))) & 1);
    }
    out
}

fn des_subkeys(key8: &[u8; 8]) -> [u64; 16] {
    let k = u64::from_be_bytes(*key8);
    let cd = permute(k, &PC1, 64);
    let mut c = ((cd >> 28) & 0x0FFF_FFFF) as u32;
    let mut d = (cd & 0x0FFF_FFFF) as u32;
    let mut subkeys = [0u64; 16];
    for (i, &shift) in SHIFTS.iter().enumerate() {
        c = ((c << shift) | (c >> (28 - shift))) & 0x0FFF_FFFF;
        d = ((d << shift) | (d >> (28 - shift))) & 0x0FFF_FFFF;
        let combined = (u64::from(c) << 28) | u64::from(d);
        subkeys[i] = permute(combined, &PC2, 56);
    }
    subkeys
}

fn des_feistel(r: u32, subkey: u64) -> u32 {
    let expanded = permute(u64::from(r), &E, 32) ^ subkey;
    let mut s_out = 0u32;
    for (i, sbox) in SBOX.iter().enumerate() {
        let chunk = ((expanded >> (42 - i * 6)) & 0x3F) as usize;
        let row = ((chunk & 0x20) >> 4) | (chunk & 1);
        let col = (chunk >> 1) & 0x0F;
        s_out = (s_out << 4) | u32::from(sbox[row][col]);
    }
    permute(u64::from(s_out), &P, 32) as u32
}

fn des_block(block: u64, subkeys: &[u64; 16], decrypt: bool) -> u64 {
    let ip = permute(block, &IP, 64);
    let mut l = (ip >> 32) as u32;
    let mut r = ip as u32;
    for round in 0..16 {
        let sk = if decrypt {
            subkeys[15 - round]
        } else {
            subkeys[round]
        };
        let next_r = l ^ des_feistel(r, sk);
        l = r;
        r = next_r;
    }
    let pre = (u64::from(r) << 32) | u64::from(l);
    permute(pre, &FP, 64)
}

/// Decrypt PKCS#7-padded 3DES-CBC (24-byte 3-key or 16-byte 2-key).
pub(crate) fn decrypt_3des_cbc(key: &[u8], iv: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
    if (key.len() != 24 && key.len() != 16)
        || iv.len() != 8
        || ciphertext.is_empty()
        || !ciphertext.len().is_multiple_of(8)
    {
        return Err(CoreError::Other("S/MIME: Invalid 3DES-CBC input".into()));
    }
    let k1: [u8; 8] = key[0..8].try_into().unwrap();
    let k2: [u8; 8] = key[8..16].try_into().unwrap();
    let k3: [u8; 8] = if key.len() == 24 {
        key[16..24].try_into().unwrap()
    } else {
        k1
    };
    let mut sk1 = des_subkeys(&k1);
    let mut sk2 = des_subkeys(&k2);
    let mut sk3 = des_subkeys(&k3);

    let mut prev = u64::from_be_bytes(iv.try_into().unwrap());
    let mut out = Vec::with_capacity(ciphertext.len());
    for &chunk in ciphertext.as_chunks::<8>().0 {
        let ct = u64::from_be_bytes(chunk);
        let step1 = des_block(ct, &sk3, true);
        let step2 = des_block(step1, &sk2, false);
        let pt = des_block(step2, &sk1, true) ^ prev;
        out.extend_from_slice(&pt.to_be_bytes());
        prev = ct;
    }
    sk1.zeroize();
    sk2.zeroize();
    sk3.zeroize();
    unpad_pkcs7(&mut out, 8)?;
    Ok(out)
}

#[cfg(test)]
pub(crate) fn encrypt_3des_cbc_for_test(key: &[u8], iv: &[u8], plaintext: &[u8]) -> Vec<u8> {
    assert!(key.len() == 24 && iv.len() == 8);
    let k1: [u8; 8] = key[0..8].try_into().unwrap();
    let k2: [u8; 8] = key[8..16].try_into().unwrap();
    let k3: [u8; 8] = key[16..24].try_into().unwrap();
    let sk1 = des_subkeys(&k1);
    let sk2 = des_subkeys(&k2);
    let sk3 = des_subkeys(&k3);
    let mut padded = plaintext.to_vec();
    let pad = 8 - (padded.len() % 8);
    padded.resize(padded.len() + pad, pad as u8);
    let mut prev = u64::from_be_bytes(iv.try_into().unwrap());
    let mut out = Vec::with_capacity(padded.len());
    for &chunk in padded.as_chunks::<8>().0 {
        let pt = u64::from_be_bytes(chunk) ^ prev;
        let step1 = des_block(pt, &sk1, false);
        let step2 = des_block(step1, &sk2, true);
        let ct = des_block(step2, &sk3, false);
        out.extend_from_slice(&ct.to_be_bytes());
        prev = ct;
    }
    out
}

// ---------------------------------------------------------------------------
// RC2-CBC (RFC 2268) — strictly for legacy PKCS#12 (.p12/.pfx) import
// ---------------------------------------------------------------------------

#[rustfmt::skip]
const RC2_PITABLE: [u8; 256] = [
    0xd9, 0x78, 0xf9, 0xc4, 0x19, 0xdd, 0xb5, 0xed, 0x28, 0xe9, 0xfd, 0x79, 0x4a, 0xa0, 0xd8, 0x9d,
    0xc6, 0x7e, 0x37, 0x83, 0x2b, 0x76, 0x53, 0x8e, 0x62, 0x4c, 0x64, 0x88, 0x44, 0x8b, 0xfb, 0xa2,
    0x17, 0x9a, 0x59, 0xf5, 0x87, 0xb3, 0x4f, 0x13, 0x61, 0x45, 0x6d, 0x8d, 0x09, 0x81, 0x7d, 0x32,
    0xbd, 0x8f, 0x40, 0xeb, 0x86, 0xb7, 0x7b, 0x0b, 0xf0, 0x95, 0x21, 0x22, 0x5c, 0x6b, 0x4e, 0x82,
    0x54, 0xd6, 0x65, 0x93, 0xce, 0x60, 0xb2, 0x1c, 0x73, 0x56, 0xc0, 0x14, 0xa7, 0x8c, 0xf1, 0xdc,
    0x12, 0x75, 0xca, 0x1f, 0x3b, 0xbe, 0xe4, 0xd1, 0x42, 0x3d, 0xd4, 0x30, 0xa3, 0x3c, 0xb6, 0x26,
    0x6f, 0xbf, 0x0e, 0xda, 0x46, 0x69, 0x07, 0x57, 0x27, 0xf2, 0x1d, 0x9b, 0xbc, 0x94, 0x43, 0x03,
    0xf8, 0x11, 0xc7, 0xf6, 0x90, 0xef, 0x3e, 0xe7, 0x06, 0xc3, 0xd5, 0x2f, 0xc8, 0x66, 0x1e, 0xd7,
    0x08, 0xe8, 0xea, 0xde, 0x80, 0x52, 0xee, 0xf7, 0x84, 0xaa, 0x72, 0xac, 0x35, 0x4d, 0x6a, 0x2a,
    0x96, 0x1a, 0xd2, 0x71, 0x5a, 0x15, 0x49, 0x74, 0x4b, 0x9f, 0xd0, 0x5e, 0x04, 0x18, 0xa4, 0xec,
    0xc2, 0xe0, 0x41, 0x6e, 0x0f, 0x51, 0xcb, 0xcc, 0x24, 0x91, 0xaf, 0x50, 0xa1, 0xf4, 0x70, 0x39,
    0x99, 0x7c, 0x3a, 0x85, 0x23, 0xb8, 0xb4, 0x7a, 0xfc, 0x02, 0x36, 0x5b, 0x25, 0x55, 0x97, 0x31,
    0x2d, 0x5d, 0xfa, 0x98, 0xe3, 0x8a, 0x92, 0xae, 0x05, 0xdf, 0x29, 0x10, 0x67, 0x6c, 0xba, 0xc9,
    0xd3, 0x00, 0xe6, 0xcf, 0xe1, 0x9e, 0xa8, 0x2c, 0x63, 0x16, 0x01, 0x3f, 0x58, 0xe2, 0x89, 0xa9,
    0x0d, 0x38, 0x34, 0x1b, 0xab, 0x33, 0xff, 0xb0, 0xbb, 0x48, 0x0c, 0x5f, 0xb9, 0xb1, 0xcd, 0x2e,
    0xc5, 0xf3, 0xdb, 0x47, 0xe5, 0xa5, 0x9c, 0x77, 0x0a, 0xa6, 0x20, 0x68, 0xfe, 0x7f, 0xc1, 0xad,
];

fn rc2_expand_key(key: &[u8], effective_bits: usize) -> Result<[u16; 64]> {
    if key.is_empty() || key.len() > 128 || effective_bits == 0 || effective_bits > 1024 {
        return Err(CoreError::Other("S/MIME: Invalid RC2 key parameters".into()));
    }
    let mut l = [0u8; 128];
    l[..key.len()].copy_from_slice(key);
    for i in key.len()..128 {
        let idx = l[i - 1].wrapping_add(l[i - key.len()]);
        l[i] = RC2_PITABLE[usize::from(idx)];
    }
    let t8 = effective_bits.div_ceil(8);
    let tm = 255u8 >> (8 * t8 - effective_bits);
    l[128 - t8] = RC2_PITABLE[usize::from(l[128 - t8] & tm)];
    for i in (0..(128 - t8)).rev() {
        let idx = l[i + 1] ^ l[i + t8];
        l[i] = RC2_PITABLE[usize::from(idx)];
    }
    let mut k = [0u16; 64];
    for i in 0..64 {
        k[i] = u16::from_le_bytes([l[2 * i], l[2 * i + 1]]);
    }
    l.zeroize();
    Ok(k)
}

fn rc2_decrypt_block(k: &[u16; 64], block: [u8; 8]) -> [u8; 8] {
    let mut r = [
        u16::from_le_bytes([block[0], block[1]]),
        u16::from_le_bytes([block[2], block[3]]),
        u16::from_le_bytes([block[4], block[5]]),
        u16::from_le_bytes([block[6], block[7]]),
    ];
    let mut j = 63usize;
    let r_mix = |r: &mut [u16; 4], j: &mut usize| {
        const S: [u32; 4] = [1, 2, 3, 5];
        for i in (0..4).rev() {
            r[i] = r[i].rotate_right(S[i]);
            let a = r[(i + 3) & 3];
            let b = r[(i + 2) & 3];
            let c = r[(i + 1) & 3];
            r[i] = r[i]
                .wrapping_sub(k[*j])
                .wrapping_sub(a & b)
                .wrapping_sub(!a & c);
            *j = j.wrapping_sub(1);
        }
    };
    let r_mash = |r: &mut [u16; 4]| {
        for i in (0..4).rev() {
            r[i] = r[i].wrapping_sub(k[usize::from(r[(i + 3) & 3] & 63)]);
        }
    };

    for _ in 0..5 {
        r_mix(&mut r, &mut j);
    }
    r_mash(&mut r);
    for _ in 0..6 {
        r_mix(&mut r, &mut j);
    }
    r_mash(&mut r);
    for _ in 0..5 {
        r_mix(&mut r, &mut j);
    }

    let mut out = [0u8; 8];
    for i in 0..4 {
        let bytes = r[i].to_le_bytes();
        out[2 * i] = bytes[0];
        out[2 * i + 1] = bytes[1];
    }
    out
}

/// Decrypt PKCS#7-padded RC2-CBC (RFC 2268).
pub(crate) fn decrypt_rc2_cbc(
    key: &[u8],
    effective_bits: usize,
    iv: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    if iv.len() != 8 || ciphertext.is_empty() || !ciphertext.len().is_multiple_of(8) {
        return Err(CoreError::Other("S/MIME: Invalid RC2-CBC input".into()));
    }
    let mut k = rc2_expand_key(key, effective_bits)?;
    let mut prev: [u8; 8] = iv.try_into().unwrap();
    let mut out = Vec::with_capacity(ciphertext.len());
    for &ct in ciphertext.as_chunks::<8>().0 {
        let mut pt = rc2_decrypt_block(&k, ct);
        for i in 0..8 {
            pt[i] ^= prev[i];
        }
        out.extend_from_slice(&pt);
        prev = ct;
    }
    k.zeroize();
    unpad_pkcs7(&mut out, 8)?;
    Ok(out)
}

#[cfg(test)]
pub(crate) fn encrypt_rc2_cbc_for_test(
    key: &[u8],
    effective_bits: usize,
    iv: &[u8],
    plaintext: &[u8],
) -> Vec<u8> {
    assert_eq!(iv.len(), 8);
    let k = rc2_expand_key(key, effective_bits).unwrap();
    let mut padded = plaintext.to_vec();
    let pad = 8 - (padded.len() % 8);
    padded.resize(padded.len() + pad, pad as u8);
    let mut prev: [u8; 8] = iv.try_into().unwrap();
    let mut out = Vec::with_capacity(padded.len());
    for &chunk in padded.as_chunks::<8>().0 {
        let mut block = [0u8; 8];
        for i in 0..8 {
            block[i] = chunk[i] ^ prev[i];
        }
        let mut r = [
            u16::from_le_bytes([block[0], block[1]]),
            u16::from_le_bytes([block[2], block[3]]),
            u16::from_le_bytes([block[4], block[5]]),
            u16::from_le_bytes([block[6], block[7]]),
        ];
        let mut j = 0usize;
        let mix = |r: &mut [u16; 4], j: &mut usize| {
            const S: [u32; 4] = [1, 2, 3, 5];
            for i in 0..4 {
                let a = r[(i + 3) & 3];
                let b = r[(i + 2) & 3];
                let c = r[(i + 1) & 3];
                r[i] = r[i]
                    .wrapping_add(k[*j])
                    .wrapping_add(a & b)
                    .wrapping_add(!a & c)
                    .rotate_left(S[i]);
                *j += 1;
            }
        };
        let mash = |r: &mut [u16; 4]| {
            for i in 0..4 {
                r[i] = r[i].wrapping_add(k[usize::from(r[(i + 3) & 3] & 63)]);
            }
        };
        for _ in 0..5 {
            mix(&mut r, &mut j);
        }
        mash(&mut r);
        for _ in 0..6 {
            mix(&mut r, &mut j);
        }
        mash(&mut r);
        for _ in 0..5 {
            mix(&mut r, &mut j);
        }
        let mut ct = [0u8; 8];
        for i in 0..4 {
            let bytes = r[i].to_le_bytes();
            ct[2 * i] = bytes[0];
            ct[2 * i + 1] = bytes[1];
        }
        out.extend_from_slice(&ct);
        prev = ct;
    }
    out
}

/// Constant-time-style PKCS#7 unpadding check.
pub(crate) fn unpad_pkcs7(data: &mut Vec<u8>, block_size: usize) -> Result<()> {
    if data.is_empty() || !data.len().is_multiple_of(block_size) {
        return Err(CoreError::Other("S/MIME: Invalid ciphertext block length".into()));
    }
    let pad = *data.last().unwrap() as usize;
    let mut bad = usize::from(pad == 0 || pad > block_size || pad > data.len());
    let start = data.len().saturating_sub(pad.min(block_size));
    for &b in &data[start..] {
        bad |= usize::from(b != pad as u8);
    }
    if bad != 0 {
        data.zeroize();
        return Err(CoreError::Other(
            "S/MIME: Decryption failed (invalid padding or wrong key)".into(),
        ));
    }
    data.truncate(data.len() - pad);
    Ok(())
}
