//! RFC 7292 PKCS#12 (`.p12` / `.pfx`) archive parser.
//!
//! Supports both modern PBES2 (`PBKDF2-HMAC-SHA1/256/384/512` + `AES-128/192/256-CBC`)
//! and legacy PKCS#12 PBES1 (`3DES-CBC`, `2-Key 3DES-CBC`, `RC2-128-CBC`, `RC2-40-CBC`)
//! as well as multi-identity / dual-cert (signing + encryption) enterprise `.p12` bundles.
//! Passphrases and decrypted private key bytes are zeroized promptly.

use super::asn1::{
    Asn1Reader, Asn1Value, TAG_OCTET_STRING, TAG_SEQUENCE, oid, parse_algorithm_identifier,
};
use super::legacy_ciphers::{decrypt_3des_cbc, decrypt_rc2_cbc};
use super::x509::ParsedCert;
use crate::error::{CoreError, Result};
use crate::mail_security::types::MAX_CERT_IMPORT_BYTES;
use aws_lc_rs::{
    cipher::{AES_128, AES_192, AES_256, DecryptionContext, PaddedBlockDecryptingKey, UnboundCipherKey},
    digest, hmac,
    iv::{FixedLength, IV_LEN_128_BIT},
    pbkdf2,
};
use std::num::NonZeroU32;
use zeroize::{Zeroize, Zeroizing};

const MAX_PBE_ITERATIONS: u32 = 5_000_000;

pub(crate) struct PersonalKeyEntry {
    pub cert: ParsedCert,
    pub pkcs8_private_key: Zeroizing<Vec<u8>>,
}

pub(crate) struct ParsedPkcs12 {
    pub entries: Vec<PersonalKeyEntry>,
    pub extra_certs: Vec<ParsedCert>,
}

/// Parse a `.p12` / `.pfx` archive protected by `password`.
pub(crate) fn parse_pkcs12(raw: &[u8], password: &str) -> Result<ParsedPkcs12> {
    if raw.len() > MAX_CERT_IMPORT_BYTES {
        return Err(p12_err("PKCS#12 file exceeds the 1 MiB size limit"));
    }
    if raw.is_empty() {
        return Err(p12_err("PKCS#12 file is empty"));
    }

    let mut outer = Asn1Reader::new(raw);
    let mut pfx = outer.read_sequence()?;
    let version = pfx.read_u64()?;
    if version != 3 {
        return Err(p12_err(&format!("unsupported PKCS#12 version {version}")));
    }

    // authSafe ContentInfo
    let mut auth_safe_ci = pfx.read_sequence()?;
    let auth_safe_oid = auth_safe_ci.read_oid()?;
    if auth_safe_oid != oid::DATA {
        return Err(p12_err(
            "public-key privacy mode PKCS#12 is not supported; expected password-protected .p12",
        ));
    }
    let auth_safe_ctx = auth_safe_ci.read_tlv()?;
    if auth_safe_ctx.tag != 0xA0 {
        return Err(p12_err("missing authSafe content"));
    }
    let mut auth_safe_inner = auth_safe_ctx.reader(2);
    let auth_safe_bytes = auth_safe_inner.read_octet_string()?;

    // Optional MacData verification
    let mut empty_pw_zero_len = false;
    if !pfx.is_empty() {
        let mac_tlv = pfx.read_tlv()?;
        mac_tlv.expect_tag(TAG_SEQUENCE)?;
        if verify_mac(&mac_tlv, &auth_safe_bytes, password, false).is_err() {
            if password.is_empty()
                && verify_mac(&mac_tlv, &auth_safe_bytes, password, true).is_ok()
            {
                empty_pw_zero_len = true;
            } else {
                return Err(p12_err(
                    "Incorrect passphrase or corrupted PKCS#12 archive",
                ));
            }
        }
    }

    // AuthenticatedSafe ::= SEQUENCE OF ContentInfo
    let mut safes_outer = Asn1Reader::new(&auth_safe_bytes);
    let mut safes = safes_outer.read_sequence()?;

    let mut raw_keys: Vec<Zeroizing<Vec<u8>>> = Vec::new();
    let mut certs: Vec<ParsedCert> = Vec::new();

    while !safes.is_empty() {
        let mut ci = safes.read_sequence()?;
        let ct = ci.read_oid()?;
        let ctx = ci.read_tlv()?;
        if ctx.tag != 0xA0 {
            continue;
        }
        let mut inner = ctx.reader(3);
        match ct.as_str() {
            oid::DATA => {
                let bytes = inner.read_octet_string()?;
                collect_safe_contents(
                    &bytes,
                    password,
                    empty_pw_zero_len,
                    &mut raw_keys,
                    &mut certs,
                )?;
            }
            oid::ENCRYPTED_DATA => {
                let mut enc_data = inner.read_sequence()?;
                let _ver = enc_data.read_u64()?;
                let mut eci = enc_data.read_sequence()?;
                let _inner_ct = eci.read_oid()?;
                let (alg_oid, alg_params) = parse_algorithm_identifier(&mut eci)?;
                let enc_content_tlv = eci.read_tlv()?;
                // [0] IMPLICIT EncryptedContent (primitive 0x80 or constructed 0xA0)
                let ciphertext = read_implicit_octet_string(&enc_content_tlv, 4)?;
                let decrypted = Zeroizing::new(pbe_decrypt(
                    &alg_oid,
                    alg_params.as_ref(),
                    &ciphertext,
                    password,
                    empty_pw_zero_len,
                )?);
                collect_safe_contents(
                    &decrypted,
                    password,
                    empty_pw_zero_len,
                    &mut raw_keys,
                    &mut certs,
                )?;
            }
            _ => {}
        }
    }

    if raw_keys.is_empty() {
        return Err(p12_err("No private keys found in the PKCS#12 archive"));
    }

    // Match each private key to its leaf certificate by cryptographic public key equality.
    let mut entries = Vec::new();
    let mut used_cert_indices = vec![false; certs.len()];

    for key_der in raw_keys {
        if let Some((idx, cert)) = certs
            .iter()
            .enumerate()
            .find(|(idx, c)| !used_cert_indices[*idx] && c.matches_pkcs8_private_key(&key_der))
        {
            used_cert_indices[idx] = true;
            entries.push(PersonalKeyEntry {
                cert: cert.clone(),
                pkcs8_private_key: key_der,
            });
        }
    }

    if entries.is_empty() {
        return Err(p12_err(
            "No certificate in the PKCS#12 archive matched the private key(s)",
        ));
    }

    let extra_certs = certs
        .into_iter()
        .enumerate()
        .filter_map(|(idx, cert)| (!used_cert_indices[idx]).then_some(cert))
        .collect();

    Ok(ParsedPkcs12 {
        entries,
        extra_certs,
    })
}

fn collect_safe_contents(
    bytes: &[u8],
    password: &str,
    empty_pw_zero_len: bool,
    raw_keys: &mut Vec<Zeroizing<Vec<u8>>>,
    certs: &mut Vec<ParsedCert>,
) -> Result<()> {
    let mut outer = Asn1Reader::new(bytes);
    let mut seq = outer.read_sequence()?;
    while !seq.is_empty() {
        let mut bag = seq.read_sequence()?;
        let bag_id = bag.read_oid()?;
        let bag_val_ctx = bag.read_tlv()?;
        if bag_val_ctx.tag != 0xA0 {
            continue;
        }
        let mut val_reader = bag_val_ctx.reader(4);
        match bag_id.as_str() {
            oid::PKCS12_KEY_BAG => {
                let key_tlv = val_reader.read_tlv()?;
                key_tlv.expect_tag(TAG_SEQUENCE)?;
                raw_keys.push(Zeroizing::new(key_tlv.raw_tlv.to_vec()));
            }
            oid::PKCS12_SHROUDED_KEY_BAG => {
                let mut epki = val_reader.read_sequence()?;
                let (alg_oid, alg_params) = parse_algorithm_identifier(&mut epki)?;
                let encrypted_data = epki.read_octet_string()?;
                let decrypted = Zeroizing::new(pbe_decrypt(
                    &alg_oid,
                    alg_params.as_ref(),
                    &encrypted_data,
                    password,
                    empty_pw_zero_len,
                )?);
                raw_keys.push(decrypted);
            }
            oid::PKCS12_CERT_BAG => {
                let mut cert_bag = val_reader.read_sequence()?;
                let cert_type = cert_bag.read_oid()?;
                if cert_type == oid::PKCS12_X509_CERT_TYPE {
                    let cert_ctx = cert_bag.read_tlv()?;
                    if cert_ctx.tag == 0xA0 {
                        let mut inner = cert_ctx.reader(5);
                        let cert_der = inner.read_octet_string()?;
                        if let Ok(parsed) = ParsedCert::from_der(&cert_der) {
                            certs.push(parsed);
                        }
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn read_implicit_octet_string(tlv: &Asn1Value<'_>, depth: usize) -> Result<Vec<u8>> {
    if tlv.tag == 0x80 || tlv.tag == TAG_OCTET_STRING {
        return Ok(tlv.content.to_vec());
    }
    if tlv.tag == 0xA0 || tlv.tag == super::asn1::TAG_OCTET_STRING_CONSTRUCTED {
        let mut out = Vec::new();
        let mut r = tlv.reader(depth + 1);
        while !r.is_empty() {
            let chunk = r.read_tlv()?;
            out.extend(chunk.as_octet_string_bytes(depth + 1)?);
        }
        return Ok(out);
    }
    Err(p12_err("unexpected encrypted content ASN.1 tag"))
}

fn verify_mac(
    mac_tlv: &Asn1Value<'_>,
    data: &[u8],
    password: &str,
    empty_pw_zero_len: bool,
) -> Result<()> {
    let mut seq = mac_tlv.reader(2);
    // DigestInfo ::= SEQUENCE { digestAlgorithm AlgorithmIdentifier, digest OCTET STRING }
    let mut digest_info = seq.read_sequence()?;
    let (digest_oid, _) = parse_algorithm_identifier(&mut digest_info)?;
    let expected_mac = digest_info.read_octet_string()?;
    let salt = seq.read_octet_string()?;
    let iterations = if !seq.is_empty() {
        let iters = seq.read_u64()?;
        u32::try_from(iters).map_err(|_| p12_err("MAC iteration count overflow"))?
    } else {
        1
    };
    if iterations == 0 || iterations > MAX_PBE_ITERATIONS {
        return Err(p12_err("unsupported PKCS#12 MAC iteration count"));
    }

    let (hash_alg, hmac_alg, u, v) = match digest_oid.as_str() {
        oid::SHA1 => (&digest::SHA1_FOR_LEGACY_USE_ONLY, hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, 20usize, 64usize),
        oid::SHA256 => (&digest::SHA256, hmac::HMAC_SHA256, 32, 64),
        oid::SHA384 => (&digest::SHA384, hmac::HMAC_SHA384, 48, 128),
        oid::SHA512 => (&digest::SHA512, hmac::HMAC_SHA512, 64, 128),
        other => return Err(p12_err(&format!("unsupported PKCS#12 MAC hash {other}"))),
    };
    let mut mac_key = pkcs12_kdf(hash_alg, u, v, 3, password, empty_pw_zero_len, &salt, iterations, u);
    let key = hmac::Key::new(hmac_alg, &mac_key);
    mac_key.zeroize();
    hmac::verify(&key, data, &expected_mac)
        .map_err(|_| p12_err("Incorrect passphrase or invalid PKCS#12 MAC"))
}

fn pbe_decrypt(
    alg_oid: &str,
    alg_params: Option<&Asn1Value<'_>>,
    ciphertext: &[u8],
    password: &str,
    empty_pw_zero_len: bool,
) -> Result<Vec<u8>> {
    match alg_oid {
        oid::PBES2 => pbes2_decrypt(alg_params, ciphertext, password),
        oid::PBE_SHA1_3DES_CBC => {
            pbes1_pkcs12_decrypt(alg_params, ciphertext, password, empty_pw_zero_len, Pbes1Cipher::TripleDes3Key)
        }
        oid::PBE_SHA1_2DES_CBC => {
            pbes1_pkcs12_decrypt(alg_params, ciphertext, password, empty_pw_zero_len, Pbes1Cipher::TripleDes2Key)
        }
        oid::PBE_SHA1_RC2_128_CBC => {
            pbes1_pkcs12_decrypt(alg_params, ciphertext, password, empty_pw_zero_len, Pbes1Cipher::Rc2_128)
        }
        oid::PBE_SHA1_RC2_40_CBC => {
            pbes1_pkcs12_decrypt(alg_params, ciphertext, password, empty_pw_zero_len, Pbes1Cipher::Rc2_40)
        }
        other => Err(p12_err(&format!("unsupported PKCS#12 PBE algorithm {other}"))),
    }
}

#[derive(Clone, Copy)]
enum Pbes1Cipher {
    TripleDes3Key,
    TripleDes2Key,
    Rc2_128,
    Rc2_40,
}

fn pbes1_pkcs12_decrypt(
    alg_params: Option<&Asn1Value<'_>>,
    ciphertext: &[u8],
    password: &str,
    empty_pw_zero_len: bool,
    cipher: Pbes1Cipher,
) -> Result<Vec<u8>> {
    let params = alg_params.ok_or_else(|| p12_err("missing PKCS#12 PBE parameters"))?;
    params.expect_tag(TAG_SEQUENCE)?;
    let mut seq = params.reader(4);
    let salt = seq.read_octet_string()?;
    let iterations = u32::try_from(seq.read_u64()?)
        .map_err(|_| p12_err("PBE iteration count overflow"))?;
    if iterations == 0 || iterations > MAX_PBE_ITERATIONS {
        return Err(p12_err("unsupported PKCS#12 PBE iteration count"));
    }
    let key_len = match cipher {
        Pbes1Cipher::TripleDes3Key => 24,
        Pbes1Cipher::TripleDes2Key | Pbes1Cipher::Rc2_128 => 16,
        Pbes1Cipher::Rc2_40 => 5,
    };
    let mut key = pkcs12_kdf(
        &digest::SHA1_FOR_LEGACY_USE_ONLY,
        20,
        64,
        1,
        password,
        empty_pw_zero_len,
        &salt,
        iterations,
        key_len,
    );
    let mut iv = pkcs12_kdf(
        &digest::SHA1_FOR_LEGACY_USE_ONLY,
        20,
        64,
        2,
        password,
        empty_pw_zero_len,
        &salt,
        iterations,
        8,
    );
    let result = match cipher {
        Pbes1Cipher::TripleDes3Key | Pbes1Cipher::TripleDes2Key => {
            decrypt_3des_cbc(&key, &iv, ciphertext)
        }
        Pbes1Cipher::Rc2_128 => decrypt_rc2_cbc(&key, 128, &iv, ciphertext),
        Pbes1Cipher::Rc2_40 => decrypt_rc2_cbc(&key, 40, &iv, ciphertext),
    };
    key.zeroize();
    iv.zeroize();
    result.map_err(|_| p12_err("Incorrect passphrase or corrupted PKCS#12 data"))
}

fn pbes2_decrypt(
    alg_params: Option<&Asn1Value<'_>>,
    ciphertext: &[u8],
    password: &str,
) -> Result<Vec<u8>> {
    let params = alg_params.ok_or_else(|| p12_err("missing PBES2 parameters"))?;
    params.expect_tag(TAG_SEQUENCE)?;
    let mut seq = params.reader(4);
    let (kdf_oid, kdf_params_opt) = parse_algorithm_identifier(&mut seq)?;
    if kdf_oid != oid::PBKDF2 {
        return Err(p12_err(&format!("unsupported PBES2 KDF {kdf_oid}")));
    }
    let kdf_params = kdf_params_opt.ok_or_else(|| p12_err("missing PBKDF2 parameters"))?;
    kdf_params.expect_tag(TAG_SEQUENCE)?;
    let mut kdf_seq = kdf_params.reader(5);
    let salt = kdf_seq.read_octet_string()?;
    let iterations = u32::try_from(kdf_seq.read_u64()?)
        .map_err(|_| p12_err("PBKDF2 iteration count overflow"))?;
    if iterations == 0 || iterations > MAX_PBE_ITERATIONS {
        return Err(p12_err("unsupported PBKDF2 iteration count"));
    }
    let mut explicit_key_len = None;
    if kdf_seq.peek_tag() == Some(super::asn1::TAG_INTEGER) {
        explicit_key_len = Some(usize::try_from(kdf_seq.read_u64()?).map_err(|_| p12_err("bad keyLength"))?);
    }
    let prf_oid = if !kdf_seq.is_empty() {
        let (oid, _) = parse_algorithm_identifier(&mut kdf_seq)?;
        oid
    } else {
        oid::HMAC_WITH_SHA1.to_owned()
    };

    let (enc_oid, enc_params_opt) = parse_algorithm_identifier(&mut seq)?;
    let enc_params = enc_params_opt.ok_or_else(|| p12_err("missing PBES2 encryption IV"))?;
    let iv = enc_params.as_octet_string_bytes(5)?;

    let key_len = match enc_oid.as_str() {
        oid::AES128_CBC => 16,
        oid::AES192_CBC | oid::DES_EDE3_CBC => 24,
        oid::AES256_CBC => 32,
        other => return Err(p12_err(&format!("unsupported PBES2 cipher {other}"))),
    };
    if let Some(explicit) = explicit_key_len
        && explicit != key_len
    {
        return Err(p12_err("PBKDF2 keyLength does not match cipher key length"));
    }
    let pbkdf2_alg = match prf_oid.as_str() {
        oid::HMAC_WITH_SHA1 => pbkdf2::PBKDF2_HMAC_SHA1,
        oid::HMAC_WITH_SHA256 => pbkdf2::PBKDF2_HMAC_SHA256,
        oid::HMAC_WITH_SHA384 => pbkdf2::PBKDF2_HMAC_SHA384,
        oid::HMAC_WITH_SHA512 => pbkdf2::PBKDF2_HMAC_SHA512,
        other => return Err(p12_err(&format!("unsupported PBKDF2 PRF {other}"))),
    };

    let mut key = vec![0u8; key_len];
    let iter_nz = NonZeroU32::new(iterations).ok_or_else(|| p12_err("zero PBKDF2 iterations"))?;
    pbkdf2::derive(pbkdf2_alg, iter_nz, &salt, password.as_bytes(), &mut key);

    let result = match enc_oid.as_str() {
        oid::AES128_CBC => aes_cbc_decrypt(&AES_128, &key, &iv, ciphertext),
        oid::AES192_CBC => aes_cbc_decrypt(&AES_192, &key, &iv, ciphertext),
        oid::AES256_CBC => aes_cbc_decrypt(&AES_256, &key, &iv, ciphertext),
        oid::DES_EDE3_CBC => decrypt_3des_cbc(&key, &iv, ciphertext),
        _ => unreachable!(),
    };
    key.zeroize();
    result.map_err(|_| p12_err("Incorrect passphrase or corrupted PKCS#12 data"))
}

pub(crate) fn aes_cbc_decrypt(
    alg: &'static aws_lc_rs::cipher::Algorithm,
    key_bytes: &[u8],
    iv: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    if iv.len() != IV_LEN_128_BIT || ciphertext.is_empty() || !ciphertext.len().is_multiple_of(16) {
        return Err(p12_err("invalid AES-CBC IV or ciphertext length"));
    }
    let iv_arr: [u8; IV_LEN_128_BIT] = iv.try_into().unwrap();
    let unbound = UnboundCipherKey::new(alg, key_bytes)
        .map_err(|_| p12_err("failed to construct AES key"))?;
    let decryptor = PaddedBlockDecryptingKey::cbc_pkcs7(unbound)
        .map_err(|_| p12_err("failed to initialize AES-CBC"))?;
    let mut buf = ciphertext.to_vec();
    let ctx = DecryptionContext::Iv128(FixedLength::<IV_LEN_128_BIT>::from(&iv_arr));
    let plain_len = match decryptor.decrypt(&mut buf, ctx) {
        Ok(plain) => plain.len(),
        Err(_) => {
            buf.zeroize();
            return Err(p12_err("AES-CBC decryption failed"));
        }
    };
    buf.truncate(plain_len);
    Ok(buf)
}

/// RFC 7292 Appendix B.2 key/IV/MAC derivation.
#[allow(clippy::too_many_arguments)]
pub(crate) fn pkcs12_kdf(
    hash_alg: &'static digest::Algorithm,
    u: usize,
    v: usize,
    id: u8,
    password: &str,
    empty_pw_zero_len: bool,
    salt: &[u8],
    iterations: u32,
    out_len: usize,
) -> Vec<u8> {
    let mut pw_bytes = if password.is_empty() && empty_pw_zero_len {
        Vec::new()
    } else {
        let mut bytes: Vec<u8> = password
            .encode_utf16()
            .flat_map(u16::to_be_bytes)
            .collect();
        bytes.extend_from_slice(&[0, 0]);
        bytes
    };

    let d = vec![id; v];
    let repeat_to_multiple = |src: &[u8]| -> Vec<u8> {
        if src.is_empty() {
            return Vec::new();
        }
        let target = src.len().div_ceil(v) * v;
        let mut out = Vec::with_capacity(target);
        while out.len() < target {
            let take = (target - out.len()).min(src.len());
            out.extend_from_slice(&src[..take]);
        }
        out
    };
    let s = repeat_to_multiple(salt);
    let mut p = repeat_to_multiple(&pw_bytes);
    pw_bytes.zeroize();

    let mut i_buf = Vec::with_capacity(s.len() + p.len());
    i_buf.extend_from_slice(&s);
    i_buf.extend_from_slice(&p);
    p.zeroize();

    let c = out_len.div_ceil(u);
    let mut derived = Vec::with_capacity(c * u);
    let mut b_block = vec![0u8; v];

    for round in 0..c {
        let mut ctx = digest::Context::new(hash_alg);
        ctx.update(&d);
        ctx.update(&i_buf);
        let mut a = ctx.finish().as_ref().to_vec();
        for _ in 1..iterations {
            a = digest::digest(hash_alg, &a).as_ref().to_vec();
        }
        derived.extend_from_slice(&a);

        if round + 1 < c {
            for (idx, slot) in b_block.iter_mut().enumerate() {
                *slot = a[idx % a.len()];
            }
            // I_j = (I_j + B + 1) mod 2^(8*v)
            for chunk in i_buf.chunks_exact_mut(v) {
                let mut carry = 1u16;
                for j in (0..v).rev() {
                    let sum = u16::from(chunk[j]) + u16::from(b_block[j]) + carry;
                    chunk[j] = (sum & 0xFF) as u8;
                    carry = sum >> 8;
                }
            }
        }
        a.zeroize();
    }
    b_block.zeroize();
    i_buf.zeroize();
    derived.truncate(out_len);
    derived
}

fn p12_err(message: &str) -> CoreError {
    CoreError::Other(format!("S/MIME PKCS#12: {message}"))
}
