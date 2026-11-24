//! CMS (RFC 5652 / RFC 5083 / RFC 3274 / RFC 5753 / RFC 8551) signing,
//! verification, encryption, decryption, decompression, and S/MIME MIME
//! packaging/unwrapping.

use super::asn1::{
    Asn1Reader, Asn1Value, TAG_INTEGER, TAG_SEQUENCE, TAG_SET, der_algorithm_identifier,
    der_bit_string, der_context_explicit, der_context_implicit_constructed,
    der_context_implicit_primitive, der_integer_u64, der_integer_unsigned, der_null,
    der_octet_string, der_oid_str, der_sequence, der_set_of, der_time, oid,
    parse_algorithm_identifier,
};
use super::legacy_ciphers::decrypt_3des_cbc;
use super::pkcs12::aes_cbc_decrypt;
use super::x509::ParsedCert;
use crate::error::{CoreError, Result};
use crate::mail_security::types::MAX_CRYPTO_BYTES;
use aws_lc_rs::{
    aead::{AES_128_GCM, AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
    agreement,
    cipher::{AES_128, AES_192, AES_256, PaddedBlockEncryptingKey, UnboundCipherKey},
    constant_time, digest,
    key_wrap::{AES_128 as KW_AES_128, AES_256 as KW_AES_256, AesKek, KeyWrap as _},
    rand::{SecureRandom, SystemRandom},
    rsa::{
        self, OAEP_SHA1_MGF1SHA1, OAEP_SHA256_MGF1SHA256, OAEP_SHA384_MGF1SHA384,
        OAEP_SHA512_MGF1SHA512, OaepPrivateDecryptingKey, Pkcs1PrivateDecryptingKey,
        Pkcs1PublicEncryptingKey, PrivateDecryptingKey, PublicEncryptingKey,
    },
    signature::{self, EcdsaKeyPair},
};
use base64::Engine as _;
use flate2::read::ZlibDecoder;
use std::io::Read as _;
use zeroize::{Zeroize, Zeroizing};

pub(crate) struct VerifiedSignature {
    pub signer_cert: ParsedCert,
    pub bundled_certs: Vec<ParsedCert>,
    pub signing_time: Option<i64>,
    pub encapsulated_content: Option<Vec<u8>>,
}

#[allow(clippy::large_enum_variant)]
pub(crate) enum CmsDecodeOutcome {
    Signed(VerifiedSignature),
    Decrypted(Vec<u8>),
    Decompressed(Vec<u8>),
}

/// Inspect and decode a CMS `ContentInfo` DER/BER blob, dispatching strictly by
/// the decoded `contentType` OID (`signedData`, `envelopedData`,
/// `authEnvelopedData`, `compressedData`).
pub(crate) fn open_cms_content_info(
    cms_bytes: &[u8],
    detached_content: Option<&[u8]>,
    personal_keys: &[(ParsedCert, Zeroizing<Vec<u8>>)],
    known_certs: &[ParsedCert],
) -> Result<CmsDecodeOutcome> {
    if cms_bytes.len() > MAX_CRYPTO_BYTES {
        return Err(cms_err("CMS payload exceeds the 100 MiB size limit"));
    }
    let mut reader = Asn1Reader::new(cms_bytes);
    let mut ci = reader.read_sequence()?;
    let content_type = ci.read_oid()?;
    let content_ctx = ci.read_tlv()?;
    if content_ctx.tag != 0xA0 {
        return Err(cms_err("CMS ContentInfo missing [0] EXPLICIT content"));
    }
    let mut inner = content_ctx.reader(2);
    match content_type.as_str() {
        oid::SIGNED_DATA => {
            let sd_tlv = inner.read_tlv()?;
            sd_tlv.expect_tag(TAG_SEQUENCE)?;
            let verified =
                verify_signed_data(&sd_tlv, detached_content, known_certs)?;
            Ok(CmsDecodeOutcome::Signed(verified))
        }
        oid::ENVELOPED_DATA => {
            let ed_tlv = inner.read_tlv()?;
            ed_tlv.expect_tag(TAG_SEQUENCE)?;
            let plain = decrypt_enveloped_data(&ed_tlv, personal_keys)?;
            Ok(CmsDecodeOutcome::Decrypted(plain))
        }
        oid::AUTH_ENVELOPED_DATA => {
            let aed_tlv = inner.read_tlv()?;
            aed_tlv.expect_tag(TAG_SEQUENCE)?;
            let plain = decrypt_auth_enveloped_data(&aed_tlv, personal_keys)?;
            Ok(CmsDecodeOutcome::Decrypted(plain))
        }
        oid::COMPRESSED_DATA => {
            let cd_tlv = inner.read_tlv()?;
            cd_tlv.expect_tag(TAG_SEQUENCE)?;
            let plain = decompress_cms_data(&cd_tlv)?;
            Ok(CmsDecodeOutcome::Decompressed(plain))
        }
        other => Err(cms_err(&format!("unsupported CMS contentType OID {other}"))),
    }
}

/// Peek the top-level CMS `ContentInfo.contentType` OID without decrypting.
pub(crate) fn peek_cms_content_type(cms_bytes: &[u8]) -> Option<String> {
    let mut reader = Asn1Reader::new(cms_bytes);
    let mut ci = reader.read_sequence().ok()?;
    ci.read_oid().ok()
}

// ---------------------------------------------------------------------------
// CMS SignedData Verification
// ---------------------------------------------------------------------------

fn verify_signed_data(
    sd_tlv: &Asn1Value<'_>,
    detached_content: Option<&[u8]>,
    known_certs: &[ParsedCert],
) -> Result<VerifiedSignature> {
    let mut sd = sd_tlv.reader(3);
    let _version = sd.read_u64()?;
    let _digest_algs = sd.read_set()?;

    // encapContentInfo ::= SEQUENCE { eContentType OID, eContent [0] EXPLICIT OCTET STRING OPTIONAL }
    let mut encap = sd.read_sequence()?;
    let encap_type = encap.read_oid()?;
    let encap_bytes = if let Some(ec_ctx) = encap.read_optional_tag(0xA0)? {
        let mut inner = ec_ctx.reader(4);
        Some(inner.read_octet_string()?)
    } else {
        None
    };

    // certificates [0] IMPLICIT CertificateSet OPTIONAL
    let mut bundled_certs = Vec::new();
    if let Some(certs_ctx) = sd.read_optional_tag(0xA0)? {
        let mut r = certs_ctx.reader(4);
        while !r.is_empty() {
            let item = r.read_tlv()?;
            if item.tag == TAG_SEQUENCE
                && let Ok(parsed) = ParsedCert::from_der(item.raw_tlv)
            {
                bundled_certs.push(parsed);
            }
        }
    }

    // crls [1] IMPLICIT RevocationInfoChoices OPTIONAL
    let _ = sd.read_optional_tag(0xA1)?;

    // signerInfos SET OF SignerInfo
    let mut signer_infos = sd.read_set()?;
    let content_bytes: &[u8] = match (&encap_bytes, detached_content) {
        (Some(enc), _) => enc.as_slice(),
        (None, Some(det)) => det,
        (None, None) => {
            return Err(cms_err(
                "CMS SignedData contains no encapsulated or detached content",
            ));
        }
    };

    let mut last_err = None;
    let mut saw_any_signer = false;
    while !signer_infos.is_empty() {
        saw_any_signer = true;
        let si_tlv = signer_infos.read_tlv()?;
        si_tlv.expect_tag(TAG_SEQUENCE)?;
        match verify_single_signer_info(
            &si_tlv,
            &encap_type,
            content_bytes,
            detached_content.is_some(),
            &bundled_certs,
            known_certs,
        ) {
            Ok((signer_cert, signing_time)) => {
                return Ok(VerifiedSignature {
                    signer_cert,
                    bundled_certs,
                    signing_time,
                    encapsulated_content: encap_bytes,
                });
            }
            Err(err) => {
                last_err = Some(err);
            }
        }
    }

    if !saw_any_signer {
        return Err(cms_err("CMS SignedData contains no SignerInfo entries"));
    }
    Err(last_err.unwrap_or_else(|| cms_err("CMS signature verification failed")))
}

fn verify_single_signer_info(
    si_tlv: &Asn1Value<'_>,
    encap_type: &str,
    content_bytes: &[u8],
    allow_crlf_fallback: bool,
    bundled_certs: &[ParsedCert],
    known_certs: &[ParsedCert],
) -> Result<(ParsedCert, Option<i64>)> {
    let mut si = si_tlv.reader(4);
    let _version = si.read_u64()?;

    // SignerIdentifier ::= CHOICE { issuerAndSerialNumber SEQUENCE, subjectKeyIdentifier [0] IMPLICIT OCTET STRING }
    let sid_tlv = si.read_tlv()?;
    let signer_cert = match_signer_certificate(&sid_tlv, bundled_certs, known_certs)
        .ok_or_else(|| cms_err("Signer certificate not found in message or certificate store"))?;

    let (digest_oid, _) = parse_algorithm_identifier(&mut si)?;
    let hash_alg = hash_alg_for_oid(&digest_oid)?;

    // Optional signedAttrs [0] IMPLICIT
    let signed_attrs_tlv = si.read_optional_tag(0xA0)?;

    let (sig_alg_oid, sig_alg_params) = parse_algorithm_identifier(&mut si)?;
    let sig_bytes = si.read_octet_string()?;

    let effective_sig_oid = resolve_cms_sig_oid(&digest_oid, &sig_alg_oid, &signer_cert)?;
    let sig_params_der = sig_alg_params.map(|v| v.raw_tlv);

    let mut signing_time = None;
    if let Some(attrs_tlv) = signed_attrs_tlv {
        let parsed_attrs = parse_signed_attributes(&attrs_tlv)?;
        signing_time = parsed_attrs.signing_time;

        if let Some(attr_ct) = &parsed_attrs.content_type
            && attr_ct != encap_type
        {
            return Err(cms_err(
                "CMS signedAttrs contentType does not match encapsulated contentType",
            ));
        }

        let expected_digest = parsed_attrs
            .message_digest
            .ok_or_else(|| cms_err("CMS signedAttrs missing required messageDigest attribute"))?;

        let raw_digest = digest::digest(hash_alg, content_bytes);
        let digest_ok = constant_time::verify_slices_are_equal(
            raw_digest.as_ref(),
            &expected_digest,
        )
        .is_ok();

        if !digest_ok {
            // Fallback ONLY for detached multipart/signed when mail storage
            // normalized CRLF to bare LF.
            let crlf_ok = if allow_crlf_fallback && has_bare_lf(content_bytes) {
                let normalized = normalize_to_crlf(content_bytes);
                let alt_digest = digest::digest(hash_alg, &normalized);
                constant_time::verify_slices_are_equal(alt_digest.as_ref(), &expected_digest)
                    .is_ok()
            } else {
                false
            };
            if !crlf_ok {
                return Err(cms_err(
                    "Digital signature is invalid (message content was altered)",
                ));
            }
        }

        // RFC 5652 §5.4: verify signature over DER SET OF encoding (tag 0x31)
        // of the exact signedAttrs bytes.
        let attrs_for_sig = attrs_tlv.to_der_with_tag(TAG_SET, 4)?;
        signer_cert
            .verify_signature(&attrs_for_sig, &effective_sig_oid, sig_params_der, &sig_bytes)
            .map_err(|_| cms_err("Digital signature cryptographic verification failed"))?;
    } else {
        // Direct signature over content without signedAttrs
        let direct_ok = signer_cert
            .verify_signature(content_bytes, &effective_sig_oid, sig_params_der, &sig_bytes)
            .is_ok();
        if !direct_ok {
            let fallback_ok = allow_crlf_fallback && has_bare_lf(content_bytes) && {
                let normalized = normalize_to_crlf(content_bytes);
                signer_cert
                    .verify_signature(&normalized, &effective_sig_oid, sig_params_der, &sig_bytes)
                    .is_ok()
            };
            if !fallback_ok {
                return Err(cms_err("Digital signature cryptographic verification failed"));
            }
        }
    }

    Ok((signer_cert, signing_time))
}

struct ParsedSignedAttrs {
    content_type: Option<String>,
    message_digest: Option<Vec<u8>>,
    signing_time: Option<i64>,
}

fn parse_signed_attributes(attrs_tlv: &Asn1Value<'_>) -> Result<ParsedSignedAttrs> {
    let mut out = ParsedSignedAttrs {
        content_type: None,
        message_digest: None,
        signing_time: None,
    };
    let mut r = attrs_tlv.reader(5);
    while !r.is_empty() {
        let mut attr = r.read_sequence()?;
        let attr_oid = attr.read_oid()?;
        let mut values = attr.read_set()?;
        if values.is_empty() {
            continue;
        }
        match attr_oid.as_str() {
            oid::ATTR_CONTENT_TYPE => {
                out.content_type = Some(values.read_oid()?);
            }
            oid::ATTR_MESSAGE_DIGEST => {
                out.message_digest = Some(values.read_octet_string()?);
            }
            oid::ATTR_SIGNING_TIME => {
                if let Ok(ts) = values.read_tlv()?.as_time() {
                    out.signing_time = Some(ts);
                }
            }
            _ => {}
        }
    }
    Ok(out)
}

fn match_signer_certificate(
    sid_tlv: &Asn1Value<'_>,
    bundled_certs: &[ParsedCert],
    known_certs: &[ParsedCert],
) -> Option<ParsedCert> {
    let candidates = bundled_certs.iter().chain(known_certs.iter());
    if sid_tlv.tag == TAG_SEQUENCE {
        let mut r = sid_tlv.reader(5);
        let issuer = r.read_tlv().ok()?;
        let serial = r.read_tlv().ok()?;
        if serial.tag != TAG_INTEGER {
            return None;
        }
        candidates
            .into_iter()
            .find(|c| c.issuer_der == issuer.raw_tlv && serial_eq(&c.serial_bytes, serial.content))
            .cloned()
    } else if sid_tlv.tag == 0x80 {
        let ski = sid_tlv.content;
        candidates
            .into_iter()
            .find(|c| c.subject_key_id.as_deref() == Some(ski))
            .cloned()
    } else {
        None
    }
}

fn trim_leading_zeros(s: &[u8]) -> &[u8] {
    s.iter().position(|&x| x != 0).map_or(&[][..], |i| &s[i..])
}

fn serial_eq(a: &[u8], b: &[u8]) -> bool {
    trim_leading_zeros(a) == trim_leading_zeros(b)
}

fn resolve_cms_sig_oid(digest_oid: &str, sig_oid: &str, cert: &ParsedCert) -> Result<String> {
    if sig_oid == oid::RSA_ENCRYPTION {
        return match digest_oid {
            oid::SHA1 => Ok(oid::SHA1_WITH_RSA.to_owned()),
            oid::SHA256 => Ok(oid::SHA256_WITH_RSA.to_owned()),
            oid::SHA384 => Ok(oid::SHA384_WITH_RSA.to_owned()),
            oid::SHA512 => Ok(oid::SHA512_WITH_RSA.to_owned()),
            other => Err(cms_err(&format!("unsupported RSA digest algorithm {other}"))),
        };
    }
    if sig_oid == oid::EC_PUBLIC_KEY {
        return match digest_oid {
            oid::SHA256 => Ok(oid::ECDSA_WITH_SHA256.to_owned()),
            oid::SHA384 => Ok(oid::ECDSA_WITH_SHA384.to_owned()),
            oid::SHA512 => Ok(oid::ECDSA_WITH_SHA512.to_owned()),
            other => Err(cms_err(&format!(
                "unsupported ECDSA digest algorithm {other} for {}",
                cert.sha256_fpr
            ))),
        };
    }
    Ok(sig_oid.to_owned())
}

fn hash_alg_for_oid(digest_oid: &str) -> Result<&'static digest::Algorithm> {
    match digest_oid {
        oid::SHA1 => Ok(&digest::SHA1_FOR_LEGACY_USE_ONLY),
        oid::SHA256 => Ok(&digest::SHA256),
        oid::SHA384 => Ok(&digest::SHA384),
        oid::SHA512 => Ok(&digest::SHA512),
        other => Err(cms_err(&format!("unsupported digest algorithm OID {other}"))),
    }
}

// ---------------------------------------------------------------------------
// CMS SignedData Signing (Detached)
// ---------------------------------------------------------------------------

/// Build a DER-encoded CMS `ContentInfo` (`SignedData`, detached) over `entity`.
/// Returns `(cms_der, micalg_parameter)`.
pub(crate) fn cms_sign_detached(
    entity: &[u8],
    signer_cert: &ParsedCert,
    pkcs8_private_key: &[u8],
    extra_certs: &[ParsedCert],
    signing_time_unix: i64,
) -> Result<(Vec<u8>, &'static str)> {
    let (digest_oid, hash_alg, micalg, sig_alg_oid) =
        select_signing_algorithms(signer_cert)?;

    let content_digest = digest::digest(hash_alg, entity);

    // Build SignedAttributes SET OF Attribute (DER-sorted).
    let attr_ct = der_sequence(&[
        &der_oid_str(oid::ATTR_CONTENT_TYPE)?,
        &der_set_of(vec![der_oid_str(oid::DATA)?]),
    ]);
    let attr_time = der_sequence(&[
        &der_oid_str(oid::ATTR_SIGNING_TIME)?,
        &der_set_of(vec![der_time(signing_time_unix)?]),
    ]);
    let attr_md = der_sequence(&[
        &der_oid_str(oid::ATTR_MESSAGE_DIGEST)?,
        &der_set_of(vec![der_octet_string(content_digest.as_ref())]),
    ]);
    let smime_caps = der_sequence(&[
        &der_sequence(&[&der_oid_str(oid::AES256_GCM)?]),
        &der_sequence(&[&der_oid_str(oid::AES256_CBC)?]),
        &der_sequence(&[&der_oid_str(oid::AES128_CBC)?]),
        &der_sequence(&[&der_oid_str(oid::SHA256)?]),
    ]);
    let attr_caps = der_sequence(&[
        &der_oid_str(oid::ATTR_SMIME_CAPABILITIES)?,
        &der_set_of(vec![smime_caps]),
    ]);

    let signed_attrs_set_der = der_set_of(vec![attr_ct, attr_time, attr_md, attr_caps]);
    let signature_bytes = sign_bytes(signer_cert, pkcs8_private_key, &signed_attrs_set_der)?;

    // Re-tag signedAttrs from SET (0x31) to [0] IMPLICIT (0xA0) for SignerInfo.
    let mut signed_attrs_implicit = signed_attrs_set_der;
    signed_attrs_implicit[0] = 0xA0;

    let digest_alg_id = der_algorithm_identifier(digest_oid, Some(&der_null()))?;
    let sig_alg_id = if sig_alg_oid == oid::RSA_ENCRYPTION || sig_alg_oid == oid::SHA256_WITH_RSA {
        der_algorithm_identifier(sig_alg_oid, Some(&der_null()))?
    } else {
        der_algorithm_identifier(sig_alg_oid, None)?
    };

    let issuer_and_serial = der_sequence(&[
        &signer_cert.issuer_der,
        &der_integer_unsigned(&signer_cert.serial_bytes),
    ]);

    let signer_info = der_sequence(&[
        &der_integer_u64(1),
        &issuer_and_serial,
        &digest_alg_id,
        &signed_attrs_implicit,
        &sig_alg_id,
        &der_octet_string(&signature_bytes),
    ]);

    // certificates [0] IMPLICIT CertificateSet (signer + intermediates + optional sibling enc cert)
    let mut cert_blobs = Vec::new();
    let mut seen_fprs = std::collections::HashSet::new();
    seen_fprs.insert(signer_cert.sha256_fpr.clone());
    cert_blobs.extend_from_slice(&signer_cert.der);
    for cert in extra_certs {
        if seen_fprs.insert(cert.sha256_fpr.clone()) {
            cert_blobs.extend_from_slice(&cert.der);
        }
    }
    let certs_ctx = der_context_implicit_constructed(0, &cert_blobs);

    let encap_content_info = der_sequence(&[&der_oid_str(oid::DATA)?]);
    let signed_data = der_sequence(&[
        &der_integer_u64(1),
        &der_set_of(vec![digest_alg_id]),
        &encap_content_info,
        &certs_ctx,
        &der_set_of(vec![signer_info]),
    ]);

    let content_info = der_sequence(&[
        &der_oid_str(oid::SIGNED_DATA)?,
        &der_context_explicit(0, &signed_data),
    ]);

    Ok((content_info, micalg))
}

fn select_signing_algorithms(
    cert: &ParsedCert,
) -> Result<(&'static str, &'static digest::Algorithm, &'static str, &'static str)> {
    match cert.pub_key_alg_oid.as_str() {
        oid::RSA_ENCRYPTION => Ok((
            oid::SHA256,
            &digest::SHA256,
            "sha-256",
            oid::SHA256_WITH_RSA,
        )),
        oid::EC_PUBLIC_KEY => match cert.pub_key_curve_oid.as_deref() {
            Some(oid::SECP256R1) => Ok((
                oid::SHA256,
                &digest::SHA256,
                "sha-256",
                oid::ECDSA_WITH_SHA256,
            )),
            Some(oid::SECP384R1) => Ok((
                oid::SHA384,
                &digest::SHA384,
                "sha-384",
                oid::ECDSA_WITH_SHA384,
            )),
            Some(oid::SECP521R1) => Ok((
                oid::SHA512,
                &digest::SHA512,
                "sha-512",
                oid::ECDSA_WITH_SHA512,
            )),
            _ => Err(cms_err("unsupported EC curve for S/MIME signing")),
        },
        other => Err(cms_err(&format!(
            "unsupported signing key algorithm OID {other}"
        ))),
    }
}

fn sign_bytes(cert: &ParsedCert, pkcs8: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    let rng = SystemRandom::new();
    match cert.pub_key_alg_oid.as_str() {
        oid::RSA_ENCRYPTION => {
            let kp = rsa::KeyPair::from_pkcs8(pkcs8)
                .map_err(|_| cms_err("could not load RSA signing private key"))?;
            let mut sig = vec![0u8; kp.public_modulus_len()];
            kp.sign(&signature::RSA_PKCS1_SHA256, &rng, data, &mut sig)
                .map_err(|_| cms_err("RSA signing failed"))?;
            Ok(sig)
        }
        oid::EC_PUBLIC_KEY => {
            let alg = match cert.pub_key_curve_oid.as_deref() {
                Some(oid::SECP256R1) => &signature::ECDSA_P256_SHA256_ASN1_SIGNING,
                Some(oid::SECP384R1) => &signature::ECDSA_P384_SHA384_ASN1_SIGNING,
                Some(oid::SECP521R1) => &signature::ECDSA_P521_SHA512_ASN1_SIGNING,
                _ => return Err(cms_err("unsupported EC curve for signing")),
            };
            let kp = EcdsaKeyPair::from_pkcs8(alg, pkcs8)
                .map_err(|_| cms_err("could not load ECDSA signing private key"))?;
            let sig = kp
                .sign(&rng, data)
                .map_err(|_| cms_err("ECDSA signing failed"))?;
            Ok(sig.as_ref().to_vec())
        }
        other => Err(cms_err(&format!("unsupported signing key OID {other}"))),
    }
}

// ---------------------------------------------------------------------------
// CMS EnvelopedData & AuthEnvelopedData Decryption
// ---------------------------------------------------------------------------

fn decrypt_enveloped_data(
    ed_tlv: &Asn1Value<'_>,
    personal_keys: &[(ParsedCert, Zeroizing<Vec<u8>>)],
) -> Result<Vec<u8>> {
    let mut ed = ed_tlv.reader(3);
    let _version = ed.read_u64()?;
    // Optional originatorInfo [0] IMPLICIT
    let _ = ed.read_optional_tag(0xA0)?;
    let recipient_infos_tlv = ed.read_tlv()?;
    recipient_infos_tlv.expect_tag(TAG_SET)?;

    let mut eci = ed.read_sequence()?;
    let _content_type = eci.read_oid()?;
    let (enc_oid, enc_params) = parse_algorithm_identifier(&mut eci)?;
    let ciphertext = if let Some(ct_tlv) = eci.read_optional_tag(0x80)? {
        ct_tlv.content.to_vec()
    } else if let Some(ct_tlv) = eci.read_optional_tag(0xA0)? {
        read_constructed_implicit_octets(&ct_tlv, 5)?
    } else {
        return Err(cms_err("EnvelopedData missing encryptedContent"));
    };

    let cek = unwrap_cek_from_recipient_infos(&recipient_infos_tlv, personal_keys)?;
    decrypt_symmetric_content(&enc_oid, enc_params.as_ref(), &cek, &ciphertext)
}

/// RFC 5083 `AuthEnvelopedData` (AES-128-GCM / AES-256-GCM).
fn decrypt_auth_enveloped_data(
    aed_tlv: &Asn1Value<'_>,
    personal_keys: &[(ParsedCert, Zeroizing<Vec<u8>>)],
) -> Result<Vec<u8>> {
    let mut aed = aed_tlv.reader(3);
    let _version = aed.read_u64()?;
    let _ = aed.read_optional_tag(0xA0)?; // optional originatorInfo
    let recipient_infos_tlv = aed.read_tlv()?;
    recipient_infos_tlv.expect_tag(TAG_SET)?;

    let mut eci = aed.read_sequence()?;
    let _content_type = eci.read_oid()?;
    let (enc_oid, enc_params) = parse_algorithm_identifier(&mut eci)?;
    let ciphertext = if let Some(ct_tlv) = eci.read_optional_tag(0x80)? {
        ct_tlv.content.to_vec()
    } else if let Some(ct_tlv) = eci.read_optional_tag(0xA0)? {
        read_constructed_implicit_octets(&ct_tlv, 5)?
    } else {
        return Err(cms_err("AuthEnvelopedData missing encryptedContent"));
    };

    // Optional authAttrs [1] IMPLICIT -> AAD is DER SET OF (tag 0x31) per RFC 5083 §2.2
    let aad = if let Some(attrs) = aed.read_optional_tag(0xA1)? {
        attrs.to_der_with_tag(TAG_SET, 4)?
    } else {
        Vec::new()
    };
    let mac = aed.read_octet_string()?;

    let cek = unwrap_cek_from_recipient_infos(&recipient_infos_tlv, personal_keys)?;

    let (aead_alg, expected_key_len) = match enc_oid.as_str() {
        oid::AES128_GCM => (&AES_128_GCM, 16usize),
        oid::AES256_GCM => (&AES_256_GCM, 32usize),
        other => {
            return Err(cms_err(&format!(
                "unsupported AuthEnvelopedData cipher {other}"
            )));
        }
    };
    if cek.len() != expected_key_len {
        return Err(cms_err("decrypted CEK length does not match AES-GCM key size"));
    }

    // GCMParameters ::= SEQUENCE { aes-nonce OCTET STRING (SIZE(12)), aes-ICVlen INTEGER DEFAULT 12 }
    let params = enc_params.ok_or_else(|| cms_err("AES-GCM missing GCMParameters"))?;
    params.expect_tag(TAG_SEQUENCE)?;
    let mut p_seq = params.reader(5);
    let nonce_bytes = p_seq.read_octet_string()?;
    if nonce_bytes.len() != 12 {
        return Err(cms_err("AES-GCM nonce must be 12 bytes"));
    }
    if !p_seq.is_empty() {
        let icv_len = p_seq.read_u64()?;
        if icv_len != 16 {
            return Err(cms_err(&format!(
                "unsupported AES-GCM tag length {icv_len} (expected 16)"
            )));
        }
    }
    if mac.len() != 16 {
        return Err(cms_err("AES-GCM authentication tag must be 16 bytes"));
    }

    let unbound = UnboundKey::new(aead_alg, &cek)
        .map_err(|_| cms_err("failed to initialize AES-GCM key"))?;
    let key = LessSafeKey::new(unbound);
    let nonce = Nonce::try_assume_unique_for_key(&nonce_bytes)
        .map_err(|_| cms_err("invalid AES-GCM nonce"))?;
    let mut buf = Vec::with_capacity(ciphertext.len() + mac.len());
    buf.extend_from_slice(&ciphertext);
    buf.extend_from_slice(&mac);
    let plain_len = match key.open_in_place(nonce, Aad::from(&aad), &mut buf) {
        Ok(plain) => plain.len(),
        Err(_) => {
            buf.zeroize();
            return Err(cms_err(
                "AES-GCM decryption or authentication tag verification failed",
            ));
        }
    };
    buf.truncate(plain_len);
    Ok(buf)
}

fn read_constructed_implicit_octets(tlv: &Asn1Value<'_>, depth: usize) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut r = tlv.reader(depth + 1);
    while !r.is_empty() {
        let chunk = r.read_tlv()?;
        out.extend(chunk.as_octet_string_bytes(depth + 1)?);
    }
    Ok(out)
}

fn unwrap_cek_from_recipient_infos(
    recipient_infos_tlv: &Asn1Value<'_>,
    personal_keys: &[(ParsedCert, Zeroizing<Vec<u8>>)],
) -> Result<Zeroizing<Vec<u8>>> {
    if personal_keys.is_empty() {
        return Err(cms_err(
            "No personal S/MIME certificate and private key available to decrypt this message",
        ));
    }
    let mut r = recipient_infos_tlv.reader(4);
    while !r.is_empty() {
        let ri = r.read_tlv()?;
        match ri.tag {
            // KeyTransRecipientInfo (RSAES-PKCS1-v1_5 / RSA-OAEP)
            TAG_SEQUENCE => {
                if let Ok(Some(cek)) = try_decrypt_ktri(&ri, personal_keys) {
                    return Ok(cek);
                }
            }
            // KeyAgreeRecipientInfo [1] IMPLICIT (ECDH + AES Key Wrap)
            0xA1 => {
                if let Ok(Some(cek)) = try_decrypt_kari(&ri, personal_keys) {
                    return Ok(cek);
                }
            }
            _ => {}
        }
    }
    Err(cms_err(
        "No matching personal S/MIME private key could decrypt this message",
    ))
}

fn try_decrypt_ktri(
    ktri_tlv: &Asn1Value<'_>,
    personal_keys: &[(ParsedCert, Zeroizing<Vec<u8>>)],
) -> Result<Option<Zeroizing<Vec<u8>>>> {
    let mut seq = ktri_tlv.reader(5);
    let _version = seq.read_u64()?;
    let rid = seq.read_tlv()?;
    let (alg_oid, alg_params) = parse_algorithm_identifier(&mut seq)?;
    let encrypted_key = seq.read_octet_string()?;

    for (cert, pkcs8) in personal_keys {
        if cert.pub_key_alg_oid != oid::RSA_ENCRYPTION {
            continue;
        }
        if !matches_recipient_id(&rid, cert) {
            continue;
        }
        let Ok(priv_key) = PrivateDecryptingKey::from_pkcs8(pkcs8) else {
            continue;
        };
        match alg_oid.as_str() {
            oid::RSA_ENCRYPTION => {
                let Ok(pkcs1) = Pkcs1PrivateDecryptingKey::new(priv_key) else {
                    continue;
                };
                let mut out = Zeroizing::new(vec![0u8; pkcs1.min_output_size()]);
                if let Ok(plain) = pkcs1.decrypt(&encrypted_key, &mut out) {
                    let len = plain.len();
                    out.truncate(len);
                    return Ok(Some(out));
                }
            }
            oid::RSAES_OAEP => {
                let oaep_alg = parse_oaep_algorithm(alg_params.as_ref())?;
                let Ok(oaep) = OaepPrivateDecryptingKey::new(priv_key) else {
                    continue;
                };
                let mut out = Zeroizing::new(vec![0u8; oaep.min_output_size()]);
                if let Ok(plain) = oaep.decrypt(oaep_alg, &encrypted_key, &mut out, None) {
                    let len = plain.len();
                    out.truncate(len);
                    return Ok(Some(out));
                }
            }
            _ => {}
        }
    }
    Ok(None)
}

fn parse_oaep_algorithm(
    params: Option<&Asn1Value<'_>>,
) -> Result<&'static rsa::OaepAlgorithm> {
    let Some(val) = params else {
        return Ok(&OAEP_SHA1_MGF1SHA1);
    };
    if val.tag == super::asn1::TAG_NULL || val.content.is_empty() {
        return Ok(&OAEP_SHA1_MGF1SHA1);
    }
    val.expect_tag(TAG_SEQUENCE)?;
    let mut seq = val.reader(6);
    let mut hash_oid = oid::SHA1.to_owned();
    let mut mgf_hash_oid = oid::SHA1.to_owned();
    while !seq.is_empty() {
        let field = seq.read_tlv()?;
        match field.tag {
            // [0] EXPLICIT hashAlgorithm
            0xA0 => {
                let mut r = field.reader(7);
                let (h, _) = parse_algorithm_identifier(&mut r)?;
                hash_oid = h;
            }
            // [1] EXPLICIT maskGenAlgorithm (MGF1)
            0xA1 => {
                let mut r = field.reader(7);
                let (mgf_oid, mgf_params) = parse_algorithm_identifier(&mut r)?;
                if mgf_oid != oid::MGF1 {
                    return Err(cms_err("unsupported OAEP MGF algorithm"));
                }
                if let Some(p) = mgf_params {
                    let mut pr = Asn1Reader::new(p.raw_tlv);
                    let (mh, _) = parse_algorithm_identifier(&mut pr)?;
                    mgf_hash_oid = mh;
                }
            }
            _ => {}
        }
    }
    if hash_oid != mgf_hash_oid {
        return Err(cms_err("mismatched OAEP hash and MGF1 hash algorithms"));
    }
    match hash_oid.as_str() {
        oid::SHA1 => Ok(&OAEP_SHA1_MGF1SHA1),
        oid::SHA256 => Ok(&OAEP_SHA256_MGF1SHA256),
        oid::SHA384 => Ok(&OAEP_SHA384_MGF1SHA384),
        oid::SHA512 => Ok(&OAEP_SHA512_MGF1SHA512),
        other => Err(cms_err(&format!("unsupported OAEP hash OID {other}"))),
    }
}

fn try_decrypt_kari(
    kari_tlv: &Asn1Value<'_>,
    personal_keys: &[(ParsedCert, Zeroizing<Vec<u8>>)],
) -> Result<Option<Zeroizing<Vec<u8>>>> {
    let mut seq = kari_tlv.reader(5);
    let _version = seq.read_u64()?;
    // originator [0] EXPLICIT OriginatorIdentifierOrKey
    let orig_ctx = seq.read_tlv()?;
    if orig_ctx.tag != 0xA0 {
        return Err(cms_err("KeyAgreeRecipientInfo missing originator"));
    }
    let mut orig_r = orig_ctx.reader(6);
    let orig_choice = orig_r.read_tlv()?;
    // We support originatorKey [1] IMPLICIT OriginatorPublicKey { algorithm, publicKey BIT STRING }
    if orig_choice.tag != 0xA1 {
        return Ok(None);
    }
    let mut opk_r = orig_choice.reader(7);
    let (_orig_alg_oid, _orig_params) = parse_algorithm_identifier(&mut opk_r)?;
    let orig_pub_bits = opk_r.read_tlv()?;
    let (unused, orig_pub_point) = orig_pub_bits.as_bit_string()?;
    if unused != 0 {
        return Err(cms_err("invalid originator public key BIT STRING"));
    }

    // Optional ukm [1] EXPLICIT UserKeyingMaterial (OCTET STRING)
    let ukm = if let Some(ukm_ctx) = seq.read_optional_tag(0xA1)? {
        let mut u_r = ukm_ctx.reader(6);
        Some(u_r.read_octet_string()?)
    } else {
        None
    };

    // keyEncryptionAlgorithm AlgorithmIdentifier (dhSinglePass-stdDH-sha*kdf, params = keyWrapAlgorithm)
    let (kea_oid, kea_params) = parse_algorithm_identifier(&mut seq)?;
    let kdf_hash = match kea_oid.as_str() {
        oid::DH_SINGLE_PASS_STDDH_SHA1_KDF => &digest::SHA1_FOR_LEGACY_USE_ONLY,
        oid::DH_SINGLE_PASS_STDDH_SHA256_KDF | oid::DH_SINGLE_PASS_COFACTOR_SHA256_KDF => {
            &digest::SHA256
        }
        oid::DH_SINGLE_PASS_STDDH_SHA384_KDF | oid::DH_SINGLE_PASS_COFACTOR_SHA384_KDF => {
            &digest::SHA384
        }
        oid::DH_SINGLE_PASS_STDDH_SHA512_KDF | oid::DH_SINGLE_PASS_COFACTOR_SHA512_KDF => {
            &digest::SHA512
        }
        _ => return Ok(None),
    };
    let kw_params = kea_params.ok_or_else(|| cms_err("ECDH KARI missing keyWrapAlgorithm"))?;
    let kw_alg_der = kw_params.raw_tlv;
    let mut kw_r = Asn1Reader::new(kw_alg_der);
    let (kw_oid, _) = parse_algorithm_identifier(&mut kw_r)?;
    let (kw_cipher, kek_len) = match kw_oid.as_str() {
        oid::AES128_WRAP => (&KW_AES_128, 16usize),
        oid::AES256_WRAP => (&KW_AES_256, 32usize),
        _ => return Ok(None),
    };

    // recipientEncryptedKeys SEQUENCE OF RecipientEncryptedKey
    let mut reks = seq.read_sequence()?;
    while !reks.is_empty() {
        let mut rek = reks.read_sequence()?;
        let rid = rek.read_tlv()?;
        let encrypted_key = rek.read_octet_string()?;

        for (cert, pkcs8) in personal_keys {
            if cert.pub_key_alg_oid != oid::EC_PUBLIC_KEY {
                continue;
            }
            if !matches_kari_recipient_id(&rid, cert) {
                continue;
            }
            let ag_alg = match cert.pub_key_curve_oid.as_deref() {
                Some(oid::SECP256R1) => &agreement::ECDH_P256,
                Some(oid::SECP384R1) => &agreement::ECDH_P384,
                Some(oid::SECP521R1) => &agreement::ECDH_P521,
                _ => continue,
            };
            let Ok(priv_key) = agreement::PrivateKey::from_private_key_der(ag_alg, pkcs8) else {
                continue;
            };
            let peer = agreement::UnparsedPublicKey::new(ag_alg, orig_pub_point);
            let shared = agreement::agree(
                &priv_key,
                peer,
                cms_err("ECDH agreement failed"),
                |secret| Ok(Zeroizing::new(secret.to_vec())),
            );
            let Ok(shared_secret) = shared else {
                continue;
            };
            let shared_info = encode_ecc_cms_shared_info(kw_alg_der, ukm.as_deref(), kek_len);
            let kek = Zeroizing::new(ansi_x963_kdf(
                kdf_hash,
                &shared_secret,
                &shared_info,
                kek_len,
            ));
            let Ok(aes_kek) = AesKek::new(kw_cipher, &kek) else {
                continue;
            };
            if encrypted_key.len() < 16 {
                continue;
            }
            let mut out = Zeroizing::new(vec![0u8; encrypted_key.len()]);
            if let Ok(unwrapped) = aes_kek.unwrap(&encrypted_key, &mut out) {
                let len = unwrapped.len();
                out.truncate(len);
                return Ok(Some(out));
            }
        }
    }

    Ok(None)
}

fn matches_recipient_id(rid: &Asn1Value<'_>, cert: &ParsedCert) -> bool {
    if rid.tag == TAG_SEQUENCE {
        let mut r = rid.reader(6);
        let Ok(issuer) = r.read_tlv() else {
            return false;
        };
        let Ok(serial) = r.read_tlv() else {
            return false;
        };
        serial.tag == TAG_INTEGER
            && cert.issuer_der == issuer.raw_tlv
            && serial_eq(&cert.serial_bytes, serial.content)
    } else if rid.tag == 0x80 {
        cert.subject_key_id.as_deref() == Some(rid.content)
    } else {
        false
    }
}

fn matches_kari_recipient_id(rid: &Asn1Value<'_>, cert: &ParsedCert) -> bool {
    if rid.tag == TAG_SEQUENCE {
        matches_recipient_id(rid, cert)
    } else if rid.tag == 0xA0 {
        // rKeyId [0] IMPLICIT RecipientKeyIdentifier { subjectKeyIdentifier OCTET STRING, ... }
        let mut r = rid.reader(6);
        r.read_octet_string()
            .ok()
            .is_some_and(|ski| cert.subject_key_id.as_deref() == Some(ski.as_slice()))
    } else {
        false
    }
}

fn decrypt_symmetric_content(
    enc_oid: &str,
    enc_params: Option<&Asn1Value<'_>>,
    cek: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    let iv = enc_params
        .ok_or_else(|| cms_err("content encryption algorithm missing IV"))?
        .as_octet_string_bytes(5)?;
    match enc_oid {
        oid::AES128_CBC => aes_cbc_decrypt(&AES_128, cek, &iv, ciphertext),
        oid::AES192_CBC => aes_cbc_decrypt(&AES_192, cek, &iv, ciphertext),
        oid::AES256_CBC => aes_cbc_decrypt(&AES_256, cek, &iv, ciphertext),
        oid::DES_EDE3_CBC => decrypt_3des_cbc(cek, &iv, ciphertext),
        other => Err(cms_err(&format!(
            "unsupported CMS content encryption cipher {other}"
        ))),
    }
}

// ---------------------------------------------------------------------------
// CMS EnvelopedData Encryption (AES-256-CBC + RSA / ECDH)
// ---------------------------------------------------------------------------

/// Build a DER-encoded CMS `ContentInfo` (`EnvelopedData`, `AES-256-CBC`)
/// encrypted to `recipients`. Each recipient receives a `KeyTransRecipientInfo`
/// (RSA) or `KeyAgreeRecipientInfo` (ECDH P-256/P-384).
pub(crate) fn cms_encrypt(plaintext: &[u8], recipients: &[&ParsedCert]) -> Result<Vec<u8>> {
    if recipients.is_empty() {
        return Err(cms_err("cannot encrypt CMS EnvelopedData with no recipients"));
    }
    let rng = SystemRandom::new();
    let mut cek = Zeroizing::new(vec![0u8; 32]);
    rng.fill(&mut cek)
        .map_err(|_| cms_err("failed to generate random content encryption key"))?;

    let mut recipient_infos = Vec::with_capacity(recipients.len());
    let mut needs_v2 = false;
    for cert in recipients {
        match cert.pub_key_alg_oid.as_str() {
            oid::RSA_ENCRYPTION => {
                recipient_infos.push(build_rsa_ktri(cert, &cek)?);
            }
            oid::EC_PUBLIC_KEY => {
                needs_v2 = true;
                recipient_infos.push(build_ecdh_kari(cert, &cek)?);
            }
            other => {
                return Err(cms_err(&format!(
                    "recipient certificate uses unsupported encryption key algorithm {other}"
                )));
            }
        }
    }

    let unbound = UnboundCipherKey::new(&AES_256, &cek)
        .map_err(|_| cms_err("failed to initialize AES-256-CBC key"))?;
    let encryptor = PaddedBlockEncryptingKey::cbc_pkcs7(unbound)
        .map_err(|_| cms_err("failed to initialize AES-256-CBC encryptor"))?;
    let mut ciphertext = plaintext.to_vec();
    let enc_ctx = encryptor
        .encrypt(&mut ciphertext)
        .map_err(|_| cms_err("AES-256-CBC encryption failed"))?;
    let iv_bytes = match enc_ctx {
        aws_lc_rs::cipher::DecryptionContext::Iv128(iv) => iv.as_ref().to_vec(),
        _ => return Err(cms_err("unexpected AES-256-CBC IV context")),
    };

    let enc_alg = der_algorithm_identifier(oid::AES256_CBC, Some(&der_octet_string(&iv_bytes)))?;
    let enc_content_info = der_sequence(&[
        &der_oid_str(oid::DATA)?,
        &enc_alg,
        &der_context_implicit_primitive(0, &ciphertext),
    ]);

    let version = if needs_v2 { 2 } else { 0 };
    let enveloped_data = der_sequence(&[
        &der_integer_u64(version),
        &der_set_of(recipient_infos),
        &enc_content_info,
    ]);

    Ok(der_sequence(&[
        &der_oid_str(oid::ENVELOPED_DATA)?,
        &der_context_explicit(0, &enveloped_data),
    ]))
}

fn build_rsa_ktri(cert: &ParsedCert, cek: &[u8]) -> Result<Vec<u8>> {
    let pub_key = PublicEncryptingKey::from_der(&cert.spki_der)
        .map_err(|_| cms_err("failed to parse recipient RSA public key"))?;
    let pkcs1 = Pkcs1PublicEncryptingKey::new(pub_key)
        .map_err(|_| cms_err("failed to initialize RSA key transport"))?;
    let mut encrypted = vec![0u8; pkcs1.ciphertext_size()];
    let out = pkcs1
        .encrypt(cek, &mut encrypted)
        .map_err(|_| cms_err("RSA CEK encryption failed"))?;
    let out_len = out.len();
    encrypted.truncate(out_len);

    let rid = der_sequence(&[
        &cert.issuer_der,
        &der_integer_unsigned(&cert.serial_bytes),
    ]);
    let alg = der_algorithm_identifier(oid::RSA_ENCRYPTION, Some(&der_null()))?;
    Ok(der_sequence(&[
        &der_integer_u64(0),
        &rid,
        &alg,
        &der_octet_string(&encrypted),
    ]))
}

fn build_ecdh_kari(cert: &ParsedCert, cek: &[u8]) -> Result<Vec<u8>> {
    let (ag_alg, kea_oid, kdf_hash) = match cert.pub_key_curve_oid.as_deref() {
        Some(oid::SECP256R1) => (
            &agreement::ECDH_P256,
            oid::DH_SINGLE_PASS_STDDH_SHA256_KDF,
            &digest::SHA256,
        ),
        Some(oid::SECP384R1) => (
            &agreement::ECDH_P384,
            oid::DH_SINGLE_PASS_STDDH_SHA384_KDF,
            &digest::SHA384,
        ),
        Some(oid::SECP521R1) => (
            &agreement::ECDH_P521,
            oid::DH_SINGLE_PASS_STDDH_SHA512_KDF,
            &digest::SHA512,
        ),
        _ => return Err(cms_err("unsupported EC recipient curve")),
    };

    let rng = SystemRandom::new();
    let eph = agreement::EphemeralPrivateKey::generate(ag_alg, &rng)
        .map_err(|_| cms_err("failed to generate ephemeral ECDH key"))?;
    let eph_pub = eph
        .compute_public_key()
        .map_err(|_| cms_err("failed to compute ephemeral ECDH public key"))?;
    let eph_pub_bytes = eph_pub.as_ref().to_vec();

    let peer = agreement::UnparsedPublicKey::new(ag_alg, &cert.pub_key_bits);
    let shared_secret = agreement::agree_ephemeral(
        eph,
        peer,
        cms_err("ECDH key agreement with recipient public key failed"),
        |secret| Ok(Zeroizing::new(secret.to_vec())),
    )?;

    let kw_alg_der = der_algorithm_identifier(oid::AES256_WRAP, None)?;
    let shared_info = encode_ecc_cms_shared_info(&kw_alg_der, None, 32);
    let kek = Zeroizing::new(ansi_x963_kdf(kdf_hash, &shared_secret, &shared_info, 32));
    let aes_kek = AesKek::new(&KW_AES_256, &kek)
        .map_err(|_| cms_err("failed to initialize AES-256 Key Wrap"))?;
    let mut wrapped = vec![0u8; cek.len() + 8];
    let wrapped_len = aes_kek
        .wrap(cek, &mut wrapped)
        .map_err(|_| cms_err("AES Key Wrap failed"))?
        .len();
    wrapped.truncate(wrapped_len);

    // originator [0] EXPLICIT originatorKey [1] IMPLICIT OriginatorPublicKey
    let orig_pub_alg = der_algorithm_identifier(oid::EC_PUBLIC_KEY, None)?;
    let orig_pub_body = [orig_pub_alg, der_bit_string(&eph_pub_bytes, 0)].concat();
    let orig_key_implicit = der_context_implicit_constructed(1, &orig_pub_body);
    let originator = der_context_explicit(0, &orig_key_implicit);

    let kea = der_algorithm_identifier(kea_oid, Some(&kw_alg_der))?;
    let rid = der_sequence(&[
        &cert.issuer_der,
        &der_integer_unsigned(&cert.serial_bytes),
    ]);
    let rek = der_sequence(&[&rid, &der_octet_string(&wrapped)]);
    let reks = der_sequence(&[&rek]);

    let kari_body = [
        der_integer_u64(3),
        originator,
        kea,
        reks,
    ]
    .concat();
    Ok(der_context_implicit_constructed(1, &kari_body))
}

/// RFC 5753 §7.2 `ECC-CMS-SharedInfo`.
fn encode_ecc_cms_shared_info(kw_alg_der: &[u8], ukm: Option<&[u8]>, key_len_bytes: usize) -> Vec<u8> {
    let key_bits = (key_len_bytes as u32) * 8;
    let supp_pub = der_context_explicit(2, &der_octet_string(&key_bits.to_be_bytes()));
    if let Some(u) = ukm {
        let entity_u = der_context_explicit(0, &der_octet_string(u));
        der_sequence(&[kw_alg_der, &entity_u, &supp_pub])
    } else {
        der_sequence(&[kw_alg_der, &supp_pub])
    }
}

/// ANSI X9.63 KDF (RFC 5753 §7.2).
fn ansi_x963_kdf(
    hash_alg: &'static digest::Algorithm,
    shared_secret: &[u8],
    shared_info: &[u8],
    out_len: usize,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(out_len + hash_alg.output_len());
    let mut counter = 1u32;
    while out.len() < out_len {
        let mut ctx = digest::Context::new(hash_alg);
        ctx.update(shared_secret);
        ctx.update(&counter.to_be_bytes());
        ctx.update(shared_info);
        out.extend_from_slice(ctx.finish().as_ref());
        counter = counter.wrapping_add(1);
    }
    out.truncate(out_len);
    out
}

// ---------------------------------------------------------------------------
// CMS CompressedData (RFC 3274)
// ---------------------------------------------------------------------------

fn decompress_cms_data(cd_tlv: &Asn1Value<'_>) -> Result<Vec<u8>> {
    let mut cd = cd_tlv.reader(3);
    let _version = cd.read_u64()?;
    let (alg_oid, _) = parse_algorithm_identifier(&mut cd)?;
    if alg_oid != oid::ZLIB_COMPRESS {
        return Err(cms_err(&format!(
            "unsupported CMS compression algorithm {alg_oid}"
        )));
    }
    let mut encap = cd.read_sequence()?;
    let _encap_type = encap.read_oid()?;
    let content_ctx = encap
        .read_optional_tag(0xA0)?
        .ok_or_else(|| cms_err("CompressedData missing content"))?;
    let mut inner = content_ctx.reader(5);
    let compressed = inner.read_octet_string()?;

    let mut decoder = ZlibDecoder::new(compressed.as_slice());
    let mut out = Vec::new();
    decoder
        .by_ref()
        .take((MAX_CRYPTO_BYTES + 1) as u64)
        .read_to_end(&mut out)
        .map_err(|_| cms_err("CMS zlib decompression failed"))?;
    if out.len() > MAX_CRYPTO_BYTES {
        return Err(cms_err("decompressed S/MIME message exceeds 100 MiB limit"));
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// S/MIME MIME Canonicalization & Wrapping Helpers
// ---------------------------------------------------------------------------

/// Ensure canonical CRLF line endings for signing (RFC 8551 §3.1.2).
pub(crate) fn canonicalize_mime_for_signing(entity: &[u8]) -> Vec<u8> {
    let normalized = normalize_to_crlf(entity);
    // If the root part declares `Content-Transfer-Encoding: 8bit` (non-multipart),
    // re-encode body as quoted-printable so MTAs cannot corrupt the signed bytes.
    if let Some(sep) = normalized.windows(4).position(|w| w == b"\r\n\r\n") {
        let headers = &normalized[..sep];
        let body = &normalized[sep + 4..];
        let headers_str = String::from_utf8_lossy(headers);
        let lower = headers_str.to_ascii_lowercase();
        let is_multipart = lower.contains("content-type:") && lower.contains("multipart/");
        let is_8bit = lower
            .lines()
            .any(|l| l.trim().starts_with("content-transfer-encoding:") && l.contains("8bit"));
        if !is_multipart && is_8bit {
            let mut new_headers = String::new();
            for line in headers_str.split("\r\n") {
                if line
                    .to_ascii_lowercase()
                    .starts_with("content-transfer-encoding:")
                {
                    new_headers.push_str("Content-Transfer-Encoding: quoted-printable\r\n");
                } else {
                    new_headers.push_str(line);
                    new_headers.push_str("\r\n");
                }
            }
            new_headers.push_str("\r\n");
            let mut out = new_headers.into_bytes();
            out.extend_from_slice(&encode_quoted_printable(body));
            return out;
        }
    }
    normalized
}

fn encode_quoted_printable(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len() + input.len() / 8);
    let mut line_len = 0usize;
    let mut i = 0usize;
    while i < input.len() {
        if input[i] == b'\r' && input.get(i + 1) == Some(&b'\n') {
            out.extend_from_slice(b"\r\n");
            line_len = 0;
            i += 2;
            continue;
        }
        let b = input[i];
        let needs_escape = b == b'='
            || b < 32 && b != b'\t'
            || b > 126
            || ((b == b' ' || b == b'\t')
                && (i + 1 == input.len()
                    || (input.get(i + 1) == Some(&b'\r') && input.get(i + 2) == Some(&b'\n'))));
        let token_len = if needs_escape { 3 } else { 1 };
        if line_len + token_len > 75 {
            out.extend_from_slice(b"=\r\n");
            line_len = 0;
        }
        if needs_escape {
            out.extend_from_slice(format!("={b:02X}").as_bytes());
        } else {
            out.push(b);
        }
        line_len += token_len;
        i += 1;
    }
    out
}

pub(crate) fn wrap_smime_signed_entity(
    canonical_entity: &[u8],
    cms_sig_der: &[u8],
    micalg: &str,
) -> Vec<u8> {
    let boundary = format!("flectar-smime-{:032x}", rand::random::<u128>());
    let sig_b64 = base64_wrap_76(cms_sig_der);
    let mut out = format!(
        "Content-Type: multipart/signed; protocol=\"application/pkcs7-signature\"; micalg=\"{micalg}\"; boundary=\"{boundary}\"\r\n\r\n--{boundary}\r\n"
    )
    .into_bytes();
    out.extend_from_slice(canonical_entity);
    out.extend_from_slice(
        format!(
            "\r\n--{boundary}\r\nContent-Type: application/pkcs7-signature; name=\"smime.p7s\"\r\nContent-Transfer-Encoding: base64\r\nContent-Disposition: attachment; filename=\"smime.p7s\"\r\n\r\n{sig_b64}\r\n--{boundary}--\r\n"
        )
        .as_bytes(),
    );
    out
}

pub(crate) fn wrap_smime_enveloped_entity(cms_env_der: &[u8]) -> Vec<u8> {
    let b64 = base64_wrap_76(cms_env_der);
    format!(
        "Content-Type: application/pkcs7-mime; smime-type=enveloped-data; name=\"smime.p7m\"\r\nContent-Transfer-Encoding: base64\r\nContent-Disposition: attachment; filename=\"smime.p7m\"\r\n\r\n{b64}\r\n"
    )
    .into_bytes()
}

pub(crate) fn base64_wrap_76(data: &[u8]) -> String {
    let encoded = base64::engine::general_purpose::STANDARD.encode(data);
    encoded
        .as_bytes()
        .chunks(76)
        .filter_map(|chunk| std::str::from_utf8(chunk).ok())
        .collect::<Vec<_>>()
        .join("\r\n")
}

fn has_bare_lf(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .enumerate()
        .any(|(i, &b)| b == b'\n' && (i == 0 || bytes[i - 1] != b'\r'))
}

fn normalize_to_crlf(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len() + 64);
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\r' {
            out.push(b'\r');
            if bytes.get(i + 1) == Some(&b'\n') {
                out.push(b'\n');
                i += 2;
            } else {
                out.push(b'\n');
                i += 1;
            }
        } else if bytes[i] == b'\n' {
            out.extend_from_slice(b"\r\n");
            i += 1;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    out
}

fn cms_err(message: &str) -> CoreError {
    CoreError::Other(format!("S/MIME CMS: {message}"))
}
