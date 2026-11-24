//! Bounded ASN.1 BER/DER reader, normalizer, and DER writer for S/MIME CMS,
//! X.509 certificates, and PKCS#12 archives.
//!
//! Handles both definite-length DER and indefinite-length BER (including
//! constructed `OCTET STRING` chunks produced by streaming CMS encoders such
//! as Apple Mail and `openssl cms`), while preserving exact raw TLV slices
//! for cryptographic verification of `tbsCertificate` and CMS `signedAttrs`.

use crate::error::{CoreError, Result};
use chrono::{NaiveDate, NaiveDateTime, TimeZone, Utc};

pub(crate) const MAX_ASN1_DEPTH: usize = 64;
pub(crate) const MAX_OCTET_STRING_BYTES: usize = 100 * 1024 * 1024;

// Universal ASN.1 tags
pub(crate) const TAG_BOOLEAN: u8 = 0x01;
pub(crate) const TAG_INTEGER: u8 = 0x02;
pub(crate) const TAG_BIT_STRING: u8 = 0x03;
pub(crate) const TAG_OCTET_STRING: u8 = 0x04;
pub(crate) const TAG_OCTET_STRING_CONSTRUCTED: u8 = 0x24;
pub(crate) const TAG_NULL: u8 = 0x05;
pub(crate) const TAG_OID: u8 = 0x06;
pub(crate) const TAG_UTF8_STRING: u8 = 0x0C;
pub(crate) const TAG_PRINTABLE_STRING: u8 = 0x13;
pub(crate) const TAG_T61_STRING: u8 = 0x14;
pub(crate) const TAG_IA5_STRING: u8 = 0x16;
pub(crate) const TAG_UTC_TIME: u8 = 0x17;
pub(crate) const TAG_GENERALIZED_TIME: u8 = 0x18;
pub(crate) const TAG_BMP_STRING: u8 = 0x1E;
pub(crate) const TAG_SEQUENCE: u8 = 0x30;
pub(crate) const TAG_SET: u8 = 0x31;

// Well-known OIDs
pub(crate) mod oid {
    // CMS ContentTypes (RFC 5652, RFC 5083, RFC 3274)
    pub const DATA: &str = "1.2.840.113549.1.7.1";
    pub const SIGNED_DATA: &str = "1.2.840.113549.1.7.2";
    pub const ENVELOPED_DATA: &str = "1.2.840.113549.1.7.3";
    pub const ENCRYPTED_DATA: &str = "1.2.840.113549.1.7.6";
    pub const COMPRESSED_DATA: &str = "1.2.840.113549.1.9.16.1.9";
    pub const AUTH_ENVELOPED_DATA: &str = "1.2.840.113549.1.9.16.1.23";
    pub const ZLIB_COMPRESS: &str = "1.2.840.113549.1.9.16.3.8";

    // CMS SignedAttributes (RFC 5652, RFC 8551)
    pub const ATTR_CONTENT_TYPE: &str = "1.2.840.113549.1.9.3";
    pub const ATTR_MESSAGE_DIGEST: &str = "1.2.840.113549.1.9.4";
    pub const ATTR_SIGNING_TIME: &str = "1.2.840.113549.1.9.5";
    pub const ATTR_SMIME_CAPABILITIES: &str = "1.2.840.113549.1.9.15";

    // Digest algorithms
    pub const SHA1: &str = "1.3.14.3.2.26";
    pub const SHA256: &str = "2.16.840.1.101.3.4.2.1";
    pub const SHA384: &str = "2.16.840.1.101.3.4.2.2";
    pub const SHA512: &str = "2.16.840.1.101.3.4.2.3";

    // Public key & signature algorithms
    pub const RSA_ENCRYPTION: &str = "1.2.840.113549.1.1.1";
    pub const SHA1_WITH_RSA: &str = "1.2.840.113549.1.1.5";
    pub const RSAES_OAEP: &str = "1.2.840.113549.1.1.7";
    pub const MGF1: &str = "1.2.840.113549.1.1.8";
    pub const RSASSA_PSS: &str = "1.2.840.113549.1.1.10";
    pub const SHA256_WITH_RSA: &str = "1.2.840.113549.1.1.11";
    pub const SHA384_WITH_RSA: &str = "1.2.840.113549.1.1.12";
    pub const SHA512_WITH_RSA: &str = "1.2.840.113549.1.1.13";

    pub const EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
    pub const SECP256R1: &str = "1.2.840.10045.3.1.7";
    pub const SECP384R1: &str = "1.3.132.0.34";
    pub const SECP521R1: &str = "1.3.132.0.35";
    pub const ECDSA_WITH_SHA256: &str = "1.2.840.10045.4.3.2";
    pub const ECDSA_WITH_SHA384: &str = "1.2.840.10045.4.3.3";
    pub const ECDSA_WITH_SHA512: &str = "1.2.840.10045.4.3.4";
    pub const ED25519: &str = "1.3.101.112";

    // ECDH Key Agreement (RFC 5753 / SEC 1)
    pub const DH_SINGLE_PASS_STDDH_SHA1_KDF: &str = "1.3.133.16.840.63.0.2";
    pub const DH_SINGLE_PASS_STDDH_SHA256_KDF: &str = "1.3.132.1.11.1";
    pub const DH_SINGLE_PASS_STDDH_SHA384_KDF: &str = "1.3.132.1.11.2";
    pub const DH_SINGLE_PASS_STDDH_SHA512_KDF: &str = "1.3.132.1.11.3";
    pub const DH_SINGLE_PASS_COFACTOR_SHA256_KDF: &str = "1.3.132.1.14.1";
    pub const DH_SINGLE_PASS_COFACTOR_SHA384_KDF: &str = "1.3.132.1.14.2";
    pub const DH_SINGLE_PASS_COFACTOR_SHA512_KDF: &str = "1.3.132.1.14.3";

    // Content encryption & key wrap algorithms
    pub const AES128_CBC: &str = "2.16.840.1.101.3.4.1.2";
    pub const AES128_WRAP: &str = "2.16.840.1.101.3.4.1.5";
    pub const AES128_GCM: &str = "2.16.840.1.101.3.4.1.6";
    pub const AES192_CBC: &str = "2.16.840.1.101.3.4.1.22";
    pub const AES256_CBC: &str = "2.16.840.1.101.3.4.1.42";
    pub const AES256_WRAP: &str = "2.16.840.1.101.3.4.1.45";
    pub const AES256_GCM: &str = "2.16.840.1.101.3.4.1.46";
    pub const DES_EDE3_CBC: &str = "1.2.840.113549.3.7";

    // PKCS#5 / PKCS#12 PBE & bags
    pub const PBES2: &str = "1.2.840.113549.1.5.13";
    pub const PBKDF2: &str = "1.2.840.113549.1.5.12";
    pub const HMAC_WITH_SHA1: &str = "1.2.840.113549.2.7";
    pub const HMAC_WITH_SHA256: &str = "1.2.840.113549.2.9";
    pub const HMAC_WITH_SHA384: &str = "1.2.840.113549.2.10";
    pub const HMAC_WITH_SHA512: &str = "1.2.840.113549.2.11";

    pub const PBE_SHA1_3DES_CBC: &str = "1.2.840.113549.1.12.1.3";
    pub const PBE_SHA1_2DES_CBC: &str = "1.2.840.113549.1.12.1.4";
    pub const PBE_SHA1_RC2_128_CBC: &str = "1.2.840.113549.1.12.1.5";
    pub const PBE_SHA1_RC2_40_CBC: &str = "1.2.840.113549.1.12.1.6";

    pub const PKCS12_KEY_BAG: &str = "1.2.840.113549.1.12.10.1.1";
    pub const PKCS12_SHROUDED_KEY_BAG: &str = "1.2.840.113549.1.12.10.1.2";
    pub const PKCS12_CERT_BAG: &str = "1.2.840.113549.1.12.10.1.3";
    pub const PKCS12_X509_CERT_TYPE: &str = "1.2.840.113549.1.9.22.1";

    // X.509 Name attributes & extensions
    pub const CN: &str = "2.5.4.3";
    pub const COUNTRY: &str = "2.5.4.6";
    pub const ORG: &str = "2.5.4.10";
    pub const ORG_UNIT: &str = "2.5.4.11";
    pub const EMAIL_ADDRESS: &str = "1.2.840.113549.1.9.1";

    pub const EXT_SUBJECT_KEY_ID: &str = "2.5.29.14";
    pub const EXT_KEY_USAGE: &str = "2.5.29.15";
    pub const EXT_SUBJECT_ALT_NAME: &str = "2.5.29.17";
    pub const EXT_BASIC_CONSTRAINTS: &str = "2.5.29.19";
    pub const EXT_NAME_CONSTRAINTS: &str = "2.5.29.30";
    pub const EXT_AUTH_KEY_ID: &str = "2.5.29.35";
    pub const EXT_EXT_KEY_USAGE: &str = "2.5.29.37";

    pub const EKU_ANY: &str = "2.5.29.37.0";
    pub const EKU_EMAIL_PROTECTION: &str = "1.3.6.1.5.5.7.3.4";
    pub const ON_SMTP_UTF8_MAILBOX: &str = "1.3.6.1.5.5.7.8.9";
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Asn1Value<'a> {
    pub tag: u8,
    pub raw_tlv: &'a [u8],
    pub content: &'a [u8],
    pub indefinite: bool,
}

impl<'a> Asn1Value<'a> {
    pub fn is_constructed(&self) -> bool {
        (self.tag & 0x20) != 0
    }

    pub fn reader(&self, depth: usize) -> Asn1Reader<'a> {
        Asn1Reader {
            data: self.content,
            pos: 0,
            depth,
        }
    }

    pub fn expect_tag(&self, expected: u8) -> Result<()> {
        if self.tag != expected {
            return Err(asn1_err(&format!(
                "expected ASN.1 tag 0x{expected:02x}, got 0x{:02x}",
                self.tag
            )));
        }
        Ok(())
    }

    pub fn as_oid(&self) -> Result<String> {
        self.expect_tag(TAG_OID)?;
        parse_oid(self.content)
    }

    pub fn as_u64(&self) -> Result<u64> {
        self.expect_tag(TAG_INTEGER)?;
        if self.content.is_empty() || (self.content[0] & 0x80) != 0 {
            return Err(asn1_err("expected non-negative INTEGER"));
        }
        let trimmed = self
            .content
            .iter()
            .position(|&b| b != 0)
            .map_or(&self.content[self.content.len() - 1..], |i| {
                &self.content[i..]
            });
        if trimmed.len() > 8 {
            return Err(asn1_err("INTEGER exceeds u64"));
        }
        let mut out = 0u64;
        for &b in trimmed {
            out = (out << 8) | u64::from(b);
        }
        Ok(out)
    }

    pub fn as_bool(&self) -> Result<bool> {
        self.expect_tag(TAG_BOOLEAN)?;
        if self.content.len() != 1 {
            return Err(asn1_err("invalid BOOLEAN length"));
        }
        Ok(self.content[0] != 0)
    }

    /// Decode primitive (`0x04`) or constructed (`0x24`, BER chunked) OCTET STRING.
    pub fn as_octet_string_bytes(&self, depth: usize) -> Result<Vec<u8>> {
        if self.tag == TAG_OCTET_STRING {
            if self.content.len() > MAX_OCTET_STRING_BYTES {
                return Err(asn1_err("OCTET STRING exceeds size limit"));
            }
            return Ok(self.content.to_vec());
        }
        if self.tag == TAG_OCTET_STRING_CONSTRUCTED {
            let mut out = Vec::new();
            collect_constructed_octet_string(self.content, depth + 1, &mut out)?;
            return Ok(out);
        }
        Err(asn1_err(&format!(
            "expected OCTET STRING, got tag 0x{:02x}",
            self.tag
        )))
    }

    /// Decode BIT STRING returning `(unused_bits, bytes)`.
    pub fn as_bit_string(&self) -> Result<(u8, &'a [u8])> {
        self.expect_tag(TAG_BIT_STRING)?;
        let (&unused, rest) = self
            .content
            .split_first()
            .ok_or_else(|| asn1_err("empty BIT STRING"))?;
        if unused > 7 || (rest.is_empty() && unused != 0) {
            return Err(asn1_err("invalid BIT STRING unused bit count"));
        }
        Ok((unused, rest))
    }

    /// Decode any common ASN.1 string representation (UTF8, Printable, IA5,
    /// T61/Latin1, BMP/UTF-16BE).
    pub fn as_string(&self) -> Result<String> {
        match self.tag {
            TAG_UTF8_STRING | TAG_PRINTABLE_STRING | TAG_IA5_STRING => {
                std::str::from_utf8(self.content)
                    .map(str::to_owned)
                    .map_err(|_| asn1_err("invalid UTF-8/ASCII ASN.1 string"))
            }
            TAG_T61_STRING => Ok(self.content.iter().map(|&b| char::from(b)).collect()),
            TAG_BMP_STRING => {
                if !self.content.len().is_multiple_of(2) {
                    return Err(asn1_err("invalid BMPString length"));
                }
                let units: Vec<u16> = self
                    .content
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .copied()
                    .map(u16::from_be_bytes)
                    .collect();
                String::from_utf16(&units).map_err(|_| asn1_err("invalid BMPString UTF-16"))
            }
            _ => Err(asn1_err(&format!(
                "unsupported ASN.1 string tag 0x{:02x}",
                self.tag
            ))),
        }
    }

    pub fn as_time(&self) -> Result<i64> {
        parse_asn1_time(self)
    }

    /// Convert an implicit/explicit BER element into canonical DER bytes.
    /// Useful for converting CMS `signedAttrs` (`[0] IMPLICIT`) to `SET OF` (`0x31`)
    /// while preserving every child attribute's DER encoding verbatim.
    pub fn to_der_with_tag(self, new_tag: u8, depth: usize) -> Result<Vec<u8>> {
        if !self.indefinite {
            let mut out = Vec::with_capacity(self.content.len() + 6);
            write_tlv_into(&mut out, new_tag, self.content);
            return Ok(out);
        }
        // Indefinite-length constructed element: convert child TLVs while preserving
        // already-definite children verbatim.
        let mut inner = Vec::new();
        let mut reader = self.reader(depth + 1);
        while !reader.is_empty() {
            let child = reader.read_tlv()?;
            if child.indefinite {
                inner.extend(ber_value_to_der(&child, depth + 1)?);
            } else {
                inner.extend_from_slice(child.raw_tlv);
            }
        }
        let mut out = Vec::with_capacity(inner.len() + 6);
        write_tlv_into(&mut out, new_tag, &inner);
        Ok(out)
    }
}

fn collect_constructed_octet_string(data: &[u8], depth: usize, out: &mut Vec<u8>) -> Result<()> {
    if depth > MAX_ASN1_DEPTH {
        return Err(asn1_err("ASN.1 nesting depth exceeded"));
    }
    let mut reader = Asn1Reader::new_at_depth(data, depth);
    while !reader.is_empty() {
        let part = reader.read_tlv()?;
        match part.tag {
            TAG_OCTET_STRING => {
                if out.len().saturating_add(part.content.len()) > MAX_OCTET_STRING_BYTES {
                    return Err(asn1_err("constructed OCTET STRING exceeds size limit"));
                }
                out.extend_from_slice(part.content);
            }
            TAG_OCTET_STRING_CONSTRUCTED => {
                collect_constructed_octet_string(part.content, depth + 1, out)?;
            }
            other => {
                return Err(asn1_err(&format!(
                    "unexpected tag 0x{other:02x} inside constructed OCTET STRING"
                )));
            }
        }
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub(crate) struct Asn1Reader<'a> {
    data: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> Asn1Reader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            depth: 0,
        }
    }

    pub fn new_at_depth(data: &'a [u8], depth: usize) -> Self {
        Self {
            data,
            pos: 0,
            depth,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.pos >= self.data.len()
    }

    pub fn peek_tag(&self) -> Option<u8> {
        self.data.get(self.pos).copied()
    }

    pub fn read_tlv(&mut self) -> Result<Asn1Value<'a>> {
        if self.depth > MAX_ASN1_DEPTH {
            return Err(asn1_err("ASN.1 nesting depth exceeded"));
        }
        let start = self.pos;
        let tag = *self
            .data
            .get(self.pos)
            .ok_or_else(|| asn1_err("unexpected end of ASN.1 input"))?;
        self.pos += 1;
        // High-tag-number form (tag bits 4..0 == 0x1F)
        if (tag & 0x1F) == 0x1F {
            let mut count = 0usize;
            loop {
                let b = *self
                    .data
                    .get(self.pos)
                    .ok_or_else(|| asn1_err("truncated high-tag-number"))?;
                self.pos += 1;
                count += 1;
                if count > 4 {
                    return Err(asn1_err("ASN.1 tag number too large"));
                }
                if (b & 0x80) == 0 {
                    break;
                }
            }
        }
        let len_byte = *self
            .data
            .get(self.pos)
            .ok_or_else(|| asn1_err("truncated ASN.1 length"))?;
        self.pos += 1;

        if len_byte == 0x80 {
            // Indefinite length: only valid for constructed encodings (X.690 §8.1.3.6).
            if (tag & 0x20) == 0 {
                return Err(asn1_err(
                    "indefinite length is invalid for primitive ASN.1 type",
                ));
            }
            let content_start = self.pos;
            let content_end = find_eoc(self.data, content_start, self.depth + 1)?;
            self.pos = content_end + 2; // consume 0x00 0x00
            return Ok(Asn1Value {
                tag,
                raw_tlv: &self.data[start..self.pos],
                content: &self.data[content_start..content_end],
                indefinite: true,
            });
        }

        let content_len = if (len_byte & 0x80) == 0 {
            usize::from(len_byte)
        } else {
            let num_bytes = usize::from(len_byte & 0x7F);
            if num_bytes == 0 || num_bytes > 4 {
                return Err(asn1_err("unsupported ASN.1 length octet count"));
            }
            let len_slice = self
                .data
                .get(self.pos..self.pos + num_bytes)
                .ok_or_else(|| asn1_err("truncated multi-byte ASN.1 length"))?;
            self.pos += num_bytes;
            let mut value = 0usize;
            for &b in len_slice {
                value = (value << 8) | usize::from(b);
            }
            value
        };

        let content_start = self.pos;
        let content_end = content_start
            .checked_add(content_len)
            .ok_or_else(|| asn1_err("ASN.1 length overflow"))?;
        if content_end > self.data.len() {
            return Err(asn1_err("ASN.1 content truncated"));
        }
        self.pos = content_end;
        Ok(Asn1Value {
            tag,
            raw_tlv: &self.data[start..content_end],
            content: &self.data[content_start..content_end],
            indefinite: false,
        })
    }

    pub fn read_sequence(&mut self) -> Result<Asn1Reader<'a>> {
        let val = self.read_tlv()?;
        val.expect_tag(TAG_SEQUENCE)?;
        Ok(val.reader(self.depth + 1))
    }

    pub fn read_set(&mut self) -> Result<Asn1Reader<'a>> {
        let val = self.read_tlv()?;
        val.expect_tag(TAG_SET)?;
        Ok(val.reader(self.depth + 1))
    }

    pub fn read_oid(&mut self) -> Result<String> {
        self.read_tlv()?.as_oid()
    }

    pub fn read_u64(&mut self) -> Result<u64> {
        self.read_tlv()?.as_u64()
    }

    pub fn read_octet_string(&mut self) -> Result<Vec<u8>> {
        let val = self.read_tlv()?;
        val.as_octet_string_bytes(self.depth)
    }

    pub fn read_optional_tag(&mut self, tag: u8) -> Result<Option<Asn1Value<'a>>> {
        if self.peek_tag() == Some(tag) {
            Ok(Some(self.read_tlv()?))
        } else {
            Ok(None)
        }
    }
}

/// Locate the matching `0x00 0x00` End-of-Contents marker for an indefinite-length
/// BER container by walking child TLVs with bounded nesting depth.
fn find_eoc(data: &[u8], start: usize, depth: usize) -> Result<usize> {
    if depth > MAX_ASN1_DEPTH {
        return Err(asn1_err("ASN.1 nesting depth exceeded"));
    }
    let mut reader = Asn1Reader::new_at_depth(&data[start..], depth);
    loop {
        if reader.pos + 2 <= reader.data.len()
            && reader.data[reader.pos] == 0x00
            && reader.data[reader.pos + 1] == 0x00
        {
            return Ok(start + reader.pos);
        }
        if reader.is_empty() {
            return Err(asn1_err(
                "unterminated indefinite-length BER structure (missing EOC)",
            ));
        }
        let _ = reader.read_tlv()?;
    }
}

fn ber_value_to_der(val: &Asn1Value<'_>, depth: usize) -> Result<Vec<u8>> {
    if depth > MAX_ASN1_DEPTH {
        return Err(asn1_err("ASN.1 nesting depth exceeded"));
    }
    if val.tag == TAG_OCTET_STRING_CONSTRUCTED {
        let bytes = val.as_octet_string_bytes(depth)?;
        return Ok(der_octet_string(&bytes));
    }
    if !val.is_constructed() {
        return Ok(val.raw_tlv.to_vec());
    }
    let mut inner = Vec::new();
    let mut reader = val.reader(depth + 1);
    while !reader.is_empty() {
        let child = reader.read_tlv()?;
        inner.extend(ber_value_to_der(&child, depth + 1)?);
    }
    Ok(der_tlv(val.tag, &inner))
}

/// Parse an OID value's content bytes into dotted decimal string form.
pub(crate) fn parse_oid(content: &[u8]) -> Result<String> {
    if content.is_empty() {
        return Err(asn1_err("empty OID"));
    }
    let first = content[0];
    let (arc0, arc1) = if first < 40 {
        (0u32, u32::from(first))
    } else if first < 80 {
        (1u32, u32::from(first - 40))
    } else {
        (2u32, u32::from(first - 80))
    };
    let mut out = format!("{arc0}.{arc1}");
    let mut i = 1usize;
    while i < content.len() {
        let mut value = 0u64;
        let mut bytes_used = 0usize;
        if content[i] == 0x80 {
            return Err(asn1_err("non-canonical OID subidentifier"));
        }
        loop {
            let b = *content
                .get(i)
                .ok_or_else(|| asn1_err("truncated OID subidentifier"))?;
            i += 1;
            bytes_used += 1;
            if bytes_used > 9 {
                return Err(asn1_err("OID subidentifier too large"));
            }
            value = (value << 7) | u64::from(b & 0x7F);
            if (b & 0x80) == 0 {
                break;
            }
        }
        out.push('.');
        out.push_str(&value.to_string());
    }
    Ok(out)
}

/// Encode dotted OID string (e.g. `"1.2.840.113549.1.7.2"`) as a DER OID TLV.
pub(crate) fn der_oid_str(dotted: &str) -> Result<Vec<u8>> {
    let arcs: Vec<u64> = dotted
        .split('.')
        .map(|part| part.parse::<u64>().map_err(|_| asn1_err("invalid OID arc")))
        .collect::<Result<_>>()?;
    if arcs.len() < 2 || arcs[0] > 2 || (arcs[0] < 2 && arcs[1] >= 40) {
        return Err(asn1_err("invalid OID prefix"));
    }
    let mut body = Vec::new();
    let first = arcs[0] * 40 + arcs[1];
    encode_base128(first, &mut body);
    for &arc in &arcs[2..] {
        encode_base128(arc, &mut body);
    }
    Ok(der_tlv(TAG_OID, &body))
}

fn encode_base128(mut value: u64, out: &mut Vec<u8>) {
    let mut stack = [0u8; 10];
    let mut len = 0usize;
    loop {
        stack[len] = (value & 0x7F) as u8;
        len += 1;
        value >>= 7;
        if value == 0 {
            break;
        }
    }
    for i in (0..len).rev() {
        let byte = if i == 0 {
            stack[i]
        } else {
            stack[i] | 0x80
        };
        out.push(byte);
    }
}

pub(crate) fn write_tlv_into(out: &mut Vec<u8>, tag: u8, content: &[u8]) {
    out.push(tag);
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xFFFF {
        out.push(0x82);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else if len <= 0xFF_FFFF {
        out.push(0x83);
        let b = (len as u32).to_be_bytes();
        out.extend_from_slice(&b[1..]);
    } else {
        out.push(0x84);
        out.extend_from_slice(&(len as u32).to_be_bytes());
    }
    out.extend_from_slice(content);
}

pub(crate) fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + 6);
    write_tlv_into(&mut out, tag, content);
    out
}

pub(crate) fn der_sequence(items: &[&[u8]]) -> Vec<u8> {
    let total: usize = items.iter().map(|i| i.len()).sum();
    let mut body = Vec::with_capacity(total);
    for item in items {
        body.extend_from_slice(item);
    }
    der_tlv(TAG_SEQUENCE, &body)
}

/// DER `SET OF` sorts its encoded elements lexicographically (X.690 §11.6).
pub(crate) fn der_set_of(mut items: Vec<Vec<u8>>) -> Vec<u8> {
    items.sort();
    let total: usize = items.iter().map(Vec::len).sum();
    let mut body = Vec::with_capacity(total);
    for item in items {
        body.extend_from_slice(&item);
    }
    der_tlv(TAG_SET, &body)
}

pub(crate) fn der_integer_u64(value: u64) -> Vec<u8> {
    if value == 0 {
        return der_tlv(TAG_INTEGER, &[0]);
    }
    let bytes = value.to_be_bytes();
    let first_nz = bytes.iter().position(|&b| b != 0).unwrap_or(7);
    der_integer_unsigned(&bytes[first_nz..])
}

pub(crate) fn der_integer_unsigned(be: &[u8]) -> Vec<u8> {
    let trimmed = be
        .iter()
        .position(|&b| b != 0)
        .map_or(&[0u8][..], |i| &be[i..]);
    if (trimmed[0] & 0x80) != 0 {
        let mut content = Vec::with_capacity(trimmed.len() + 1);
        content.push(0);
        content.extend_from_slice(trimmed);
        der_tlv(TAG_INTEGER, &content)
    } else {
        der_tlv(TAG_INTEGER, trimmed)
    }
}

pub(crate) fn der_octet_string(bytes: &[u8]) -> Vec<u8> {
    der_tlv(TAG_OCTET_STRING, bytes)
}

pub(crate) fn der_bit_string(bytes: &[u8], unused_bits: u8) -> Vec<u8> {
    let mut content = Vec::with_capacity(bytes.len() + 1);
    content.push(unused_bits);
    content.extend_from_slice(bytes);
    der_tlv(TAG_BIT_STRING, &content)
}

pub(crate) fn der_null() -> Vec<u8> {
    vec![TAG_NULL, 0x00]
}

#[cfg(test)]
pub(crate) fn der_bool(val: bool) -> Vec<u8> {
    der_tlv(TAG_BOOLEAN, &[if val { 0xFF } else { 0x00 }])
}

#[cfg(test)]
pub(crate) fn der_utf8_string(value: &str) -> Vec<u8> {
    der_tlv(TAG_UTF8_STRING, value.as_bytes())
}

#[cfg(test)]
pub(crate) fn der_ia5_string(value: &str) -> Vec<u8> {
    der_tlv(TAG_IA5_STRING, value.as_bytes())
}

pub(crate) fn der_context_explicit(tag_num: u8, inner_tlv: &[u8]) -> Vec<u8> {
    der_tlv(0xA0 | (tag_num & 0x1F), inner_tlv)
}

pub(crate) fn der_context_implicit_primitive(tag_num: u8, content: &[u8]) -> Vec<u8> {
    der_tlv(0x80 | (tag_num & 0x1F), content)
}

pub(crate) fn der_context_implicit_constructed(tag_num: u8, content: &[u8]) -> Vec<u8> {
    der_tlv(0xA0 | (tag_num & 0x1F), content)
}

pub(crate) fn der_algorithm_identifier(oid_str: &str, params: Option<&[u8]>) -> Result<Vec<u8>> {
    let oid = der_oid_str(oid_str)?;
    Ok(match params {
        Some(p) => der_sequence(&[&oid, p]),
        None => der_sequence(&[&oid]),
    })
}

/// Encode Unix timestamp as RFC 5280 `Time` (UTCTime for 1950..=2049, GeneralizedTime otherwise).
pub(crate) fn der_time(unix_secs: i64) -> Result<Vec<u8>> {
    let dt = Utc
        .timestamp_opt(unix_secs, 0)
        .single()
        .ok_or_else(|| asn1_err("timestamp out of range"))?;
    let year = chrono::Datelike::year(&dt);
    if (1950..=2049).contains(&year) {
        let formatted = dt.format("%y%m%d%H%M%SZ").to_string();
        Ok(der_tlv(TAG_UTC_TIME, formatted.as_bytes()))
    } else {
        let formatted = dt.format("%Y%m%d%H%M%SZ").to_string();
        Ok(der_tlv(TAG_GENERALIZED_TIME, formatted.as_bytes()))
    }
}

/// Parse RFC 5280 `UTCTime` or `GeneralizedTime` into Unix timestamp (seconds).
pub(crate) fn parse_asn1_time(val: &Asn1Value<'_>) -> Result<i64> {
    let text = std::str::from_utf8(val.content).map_err(|_| asn1_err("non-UTF8 ASN.1 time"))?;
    match val.tag {
        TAG_UTC_TIME => {
            // YYMMDDHHMMSSZ (or YYMMDDHHMMZ, or +/-HHMM)
            if text.len() < 11 {
                return Err(asn1_err("truncated UTCTime"));
            }
            let yy: i32 = text[0..2].parse().map_err(|_| asn1_err("bad UTCTime year"))?;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            parse_ymdhms_rest(year, &text[2..])
        }
        TAG_GENERALIZED_TIME => {
            if text.len() < 13 {
                return Err(asn1_err("truncated GeneralizedTime"));
            }
            let year: i32 = text[0..4]
                .parse()
                .map_err(|_| asn1_err("bad GeneralizedTime year"))?;
            parse_ymdhms_rest(year, &text[4..])
        }
        _ => Err(asn1_err("expected UTCTime or GeneralizedTime")),
    }
}

fn parse_ymdhms_rest(year: i32, rest: &str) -> Result<i64> {
    if rest.len() < 9 {
        return Err(asn1_err("truncated ASN.1 time body"));
    }
    let month: u32 = rest[0..2].parse().map_err(|_| asn1_err("bad month"))?;
    let day: u32 = rest[2..4].parse().map_err(|_| asn1_err("bad day"))?;
    let hour: u32 = rest[4..6].parse().map_err(|_| asn1_err("bad hour"))?;
    let minute: u32 = rest[6..8].parse().map_err(|_| asn1_err("bad minute"))?;
    let tail = &rest[8..];
    let (second, tz) = if tail.len() >= 2 && tail.as_bytes()[0].is_ascii_digit() {
        let sec: u32 = tail[0..2].parse().map_err(|_| asn1_err("bad second"))?;
        let mut after_sec = &tail[2..];
        if let Some(stripped) = after_sec.strip_prefix('.') {
            let digits = stripped.bytes().take_while(u8::is_ascii_digit).count();
            after_sec = &stripped[digits..];
        }
        (sec, after_sec)
    } else {
        (0u32, tail)
    };
    let offset_secs: i64 = if tz == "Z" || tz.is_empty() {
        0
    } else if tz.len() == 5 && (tz.starts_with('+') || tz.starts_with('-')) {
        let sign = if tz.starts_with('+') { 1i64 } else { -1i64 };
        let oh: i64 = tz[1..3].parse().map_err(|_| asn1_err("bad tz hour"))?;
        let om: i64 = tz[3..5].parse().map_err(|_| asn1_err("bad tz minute"))?;
        sign * (oh * 3600 + om * 60)
    } else {
        return Err(asn1_err("unsupported ASN.1 timezone suffix"));
    };
    let date = NaiveDate::from_ymd_opt(year, month, day)
        .ok_or_else(|| asn1_err("invalid calendar date in ASN.1 time"))?;
    let dt: NaiveDateTime = date
        .and_hms_opt(hour, minute, second)
        .ok_or_else(|| asn1_err("invalid time in ASN.1 time"))?;
    Ok(dt.and_utc().timestamp() - offset_secs)
}

/// Parse an `AlgorithmIdentifier` (`SEQUENCE { algorithm OID, parameters ANY OPTIONAL }`).
pub(crate) fn parse_algorithm_identifier<'a>(
    reader: &mut Asn1Reader<'a>,
) -> Result<(String, Option<Asn1Value<'a>>)> {
    let mut seq = reader.read_sequence()?;
    let oid = seq.read_oid()?;
    let params = if !seq.is_empty() {
        Some(seq.read_tlv()?)
    } else {
        None
    };
    Ok((oid, params))
}

pub(crate) fn asn1_err(message: &str) -> CoreError {
    CoreError::Other(format!("S/MIME ASN.1: {message}"))
}
