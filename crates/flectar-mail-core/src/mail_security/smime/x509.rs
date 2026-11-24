//! Dedicated X.509 certificate parser, S/MIME attribute extractor, and
//! cryptographic signature verifier powered by `aws-lc-rs`.
//!
//! Completely decoupled from TLS server-auth crates (`rustls`, `webpki-roots`,
//! `rustls-webpki`, `rustls-native-certs`).

use super::asn1::{
    Asn1Reader, Asn1Value, TAG_BIT_STRING, TAG_INTEGER, TAG_OCTET_STRING, TAG_SEQUENCE,
    parse_algorithm_identifier, oid,
};
use crate::error::{CoreError, Result};
use crate::mail_security::types::hex_upper;
use aws_lc_rs::{digest, signature};
use base64::Engine as _;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct KeyUsage {
    pub digital_signature: bool,
    pub content_commitment: bool,
    pub key_encipherment: bool,
    pub data_encipherment: bool,
    pub key_agreement: bool,
    pub key_cert_sign: bool,
    pub crl_sign: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct BasicConstraints {
    pub is_ca: bool,
    pub path_len: Option<u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct NameConstraints {
    pub permitted_rfc822: Vec<String>,
    pub excluded_rfc822: Vec<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct ParsedCert {
    pub der: Vec<u8>,
    pub tbs_der: Vec<u8>,
    pub sig_alg_oid: String,
    pub sig_alg_params: Option<Vec<u8>>,
    pub signature: Vec<u8>,
    pub sha256_fpr: String,
    pub sha1_fpr: String,
    pub serial_bytes: Vec<u8>,
    pub serial_hex: String,
    pub issuer_der: Vec<u8>,
    pub issuer_cn: String,
    pub issuer_dn: String,
    pub subject_der: Vec<u8>,
    pub subject_cn: String,
    pub subject_org: String,
    pub subject_dn: String,
    pub subject_emails: Vec<String>,
    pub not_before: i64,
    pub not_after: i64,
    pub spki_der: Vec<u8>,
    pub pub_key_alg_oid: String,
    pub pub_key_curve_oid: Option<String>,
    pub pub_key_bits: Vec<u8>,
    pub key_usage: Option<KeyUsage>,
    pub ext_key_usage: Option<Vec<String>>,
    pub basic_constraints: Option<BasicConstraints>,
    pub san_emails: Vec<String>,
    pub name_constraints: Option<NameConstraints>,
    pub subject_key_id: Option<Vec<u8>>,
    pub authority_key_id: Option<Vec<u8>>,
}

impl ParsedCert {
    pub fn from_der(der: &[u8]) -> Result<Self> {
        let mut outer = Asn1Reader::new(der);
        let cert_tlv = outer.read_tlv()?;
        cert_tlv.expect_tag(TAG_SEQUENCE)?;
        let cert_der = cert_tlv.raw_tlv.to_vec();
        let mut cert = cert_tlv.reader(1);

        let tbs_tlv = cert.read_tlv()?;
        tbs_tlv.expect_tag(TAG_SEQUENCE)?;
        let tbs_der = tbs_tlv.raw_tlv.to_vec();

        let (sig_alg_oid, sig_alg_params_val) = parse_algorithm_identifier(&mut cert)?;
        let sig_alg_params = sig_alg_params_val.map(|v| v.raw_tlv.to_vec());
        let sig_bits = cert.read_tlv()?;
        let (unused, sig_bytes) = sig_bits.as_bit_string()?;
        if unused != 0 {
            return Err(cert_err("non-zero unused bits in certificate signature"));
        }
        let signature = sig_bytes.to_vec();

        // Parse tbsCertificate
        let mut tbs = tbs_tlv.reader(2);
        // Optional [0] EXPLICIT version (default v1 = 0)
        if tbs.peek_tag() == Some(0xA0) {
            let _ = tbs.read_tlv()?;
        }
        // serialNumber INTEGER
        let serial_tlv = tbs.read_tlv()?;
        serial_tlv.expect_tag(TAG_INTEGER)?;
        let serial_bytes = serial_tlv.content.to_vec();
        let serial_hex = hex_upper(strip_leading_zero(&serial_bytes));

        // tbs signature AlgorithmIdentifier
        let _ = parse_algorithm_identifier(&mut tbs)?;

        // issuer Name
        let issuer_tlv = tbs.read_tlv()?;
        issuer_tlv.expect_tag(TAG_SEQUENCE)?;
        let issuer_der = issuer_tlv.raw_tlv.to_vec();
        let issuer_parsed = parse_name(&issuer_tlv)?;

        // validity Validity
        let mut validity = tbs.read_sequence()?;
        let not_before = validity.read_tlv()?.as_time()?;
        let not_after = validity.read_tlv()?.as_time()?;

        // subject Name
        let subject_tlv = tbs.read_tlv()?;
        subject_tlv.expect_tag(TAG_SEQUENCE)?;
        let subject_der = subject_tlv.raw_tlv.to_vec();
        let subject_parsed = parse_name(&subject_tlv)?;

        // subjectPublicKeyInfo
        let spki_tlv = tbs.read_tlv()?;
        spki_tlv.expect_tag(TAG_SEQUENCE)?;
        let spki_der = spki_tlv.raw_tlv.to_vec();
        let mut spki = spki_tlv.reader(3);
        let (pub_key_alg_oid, pub_key_params) = parse_algorithm_identifier(&mut spki)?;
        let pub_key_curve_oid = pub_key_params.and_then(|v| v.as_oid().ok());
        let pub_key_bitstring = spki.read_tlv()?;
        let (pk_unused, pk_bits) = pub_key_bitstring.as_bit_string()?;
        if pk_unused != 0 {
            return Err(cert_err("non-zero unused bits in subjectPublicKey"));
        }
        let pub_key_bits = pk_bits.to_vec();

        // Optional issuerUniqueID [1], subjectUniqueID [2], extensions [3]
        let mut key_usage = None;
        let mut ext_key_usage = None;
        let mut basic_constraints = None;
        let mut san_emails = Vec::new();
        let mut name_constraints = None;
        let mut subject_key_id = None;
        let mut authority_key_id = None;

        while !tbs.is_empty() {
            let field = tbs.read_tlv()?;
            if field.tag == 0xA3 {
                let mut exts_wrap = field.reader(3);
                let mut exts = exts_wrap.read_sequence()?;
                while !exts.is_empty() {
                    let mut ext = exts.read_sequence()?;
                    let ext_oid = ext.read_oid()?;
                    if ext.peek_tag() == Some(super::asn1::TAG_BOOLEAN) {
                        let _ = ext.read_tlv()?.as_bool()?;
                    }
                    let ext_val = ext.read_octet_string()?;
                    match ext_oid.as_str() {
                        oid::EXT_KEY_USAGE => {
                            key_usage = Some(parse_key_usage(&ext_val)?);
                        }
                        oid::EXT_EXT_KEY_USAGE => {
                            ext_key_usage = Some(parse_ext_key_usage(&ext_val)?);
                        }
                        oid::EXT_BASIC_CONSTRAINTS => {
                            basic_constraints = Some(parse_basic_constraints(&ext_val)?);
                        }
                        oid::EXT_SUBJECT_ALT_NAME => {
                            san_emails = parse_san_emails(&ext_val)?;
                        }
                        oid::EXT_NAME_CONSTRAINTS => {
                            name_constraints = Some(parse_name_constraints(&ext_val)?);
                        }
                        oid::EXT_SUBJECT_KEY_ID => {
                            let mut r = Asn1Reader::new(&ext_val);
                            subject_key_id = Some(r.read_octet_string()?);
                        }
                        oid::EXT_AUTH_KEY_ID => {
                            authority_key_id = parse_authority_key_id(&ext_val)?;
                        }
                        _ => {}
                    }
                }
            }
        }

        let sha256 = digest::digest(&digest::SHA256, &cert_der);
        let sha1 = digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, &cert_der);

        Ok(Self {
            der: cert_der,
            tbs_der,
            sig_alg_oid,
            sig_alg_params,
            signature,
            sha256_fpr: hex_upper(sha256.as_ref()),
            sha1_fpr: hex_upper(sha1.as_ref()),
            serial_bytes,
            serial_hex,
            issuer_der,
            issuer_cn: issuer_parsed.cn,
            issuer_dn: issuer_parsed.dn,
            subject_der,
            subject_cn: subject_parsed.cn,
            subject_org: subject_parsed.org,
            subject_dn: subject_parsed.dn,
            subject_emails: subject_parsed.emails,
            not_before,
            not_after,
            spki_der,
            pub_key_alg_oid,
            pub_key_curve_oid,
            pub_key_bits,
            key_usage,
            ext_key_usage,
            basic_constraints,
            san_emails,
            name_constraints,
            subject_key_id,
            authority_key_id,
        })
    }

    pub fn is_ca(&self) -> bool {
        self.basic_constraints.is_some_and(|bc| bc.is_ca)
    }

    pub fn is_self_issued(&self) -> bool {
        self.issuer_der == self.subject_der
    }

    /// RFC 8550 §4.4.2: SAN `rfc822Name` / `SmtpUTF8Mailbox` takes precedence;
    /// Subject DN `emailAddress` is only used when SAN carries no email addresses.
    pub fn effective_emails(&self) -> Vec<String> {
        let source = if !self.san_emails.is_empty() {
            &self.san_emails
        } else {
            &self.subject_emails
        };
        let mut out = Vec::new();
        for email in source {
            let normalized = email.trim().to_ascii_lowercase();
            if !normalized.is_empty() && !out.contains(&normalized) {
                out.push(normalized);
            }
        }
        out
    }

    pub fn matches_email(&self, email: &str) -> bool {
        let needle = email.trim().to_ascii_lowercase();
        !needle.is_empty()
            && self
                .effective_emails()
                .iter()
                .any(|candidate| candidate == &needle)
    }

    /// Whether the EKU extension permits `id-kp-emailProtection` (or is absent / `anyExtendedKeyUsage`).
    pub fn eku_permits_email_protection(&self) -> bool {
        match &self.ext_key_usage {
            None => true,
            Some(ekus) => ekus
                .iter()
                .any(|e| e == oid::EKU_EMAIL_PROTECTION || e == oid::EKU_ANY),
        }
    }

    pub fn can_sign(&self) -> bool {
        if self.is_ca() || !self.eku_permits_email_protection() {
            return false;
        }
        match self.key_usage {
            None => true,
            Some(ku) => ku.digital_signature || ku.content_commitment,
        }
    }

    pub fn can_encrypt(&self) -> bool {
        if self.is_ca() || !self.eku_permits_email_protection() {
            return false;
        }
        match self.pub_key_alg_oid.as_str() {
            oid::RSA_ENCRYPTION => match self.key_usage {
                None => true,
                Some(ku) => ku.key_encipherment,
            },
            oid::EC_PUBLIC_KEY => match self.key_usage {
                None => true,
                Some(ku) => ku.key_agreement,
            },
            _ => false,
        }
    }

    /// Verify a cryptographic signature over `data` using this certificate's public key.
    pub fn verify_signature(
        &self,
        data: &[u8],
        sig_alg_oid: &str,
        sig_alg_params: Option<&[u8]>,
        sig_bytes: &[u8],
    ) -> Result<()> {
        let alg: &'static dyn signature::VerificationAlgorithm =
            select_verification_algorithm(&self.pub_key_alg_oid, self.pub_key_curve_oid.as_deref(), sig_alg_oid, sig_alg_params)?;
        signature::UnparsedPublicKey::new(alg, &self.pub_key_bits)
            .verify(data, sig_bytes)
            .map_err(|_| cert_err("cryptographic signature verification failed"))
    }

    /// Verify that `self` was signed by `issuer`.
    pub fn verify_issued_by(&self, issuer: &ParsedCert) -> Result<()> {
        if self.issuer_der != issuer.subject_der {
            return Err(cert_err("issuer DN does not match certificate"));
        }
        if let (Some(aki), Some(ski)) = (&self.authority_key_id, &issuer.subject_key_id)
            && aki != ski
        {
            return Err(cert_err("AuthorityKeyIdentifier does not match issuer SubjectKeyIdentifier"));
        }
        issuer.verify_signature(
            &self.tbs_der,
            &self.sig_alg_oid,
            self.sig_alg_params.as_deref(),
            &self.signature,
        )
    }

    /// Check whether this certificate's public key matches a PKCS#8 private key.
    pub fn matches_pkcs8_private_key(&self, pkcs8_der: &[u8]) -> bool {
        match self.pub_key_alg_oid.as_str() {
            oid::RSA_ENCRYPTION => {
                let Ok(priv_key) = aws_lc_rs::rsa::PrivateDecryptingKey::from_pkcs8(pkcs8_der)
                else {
                    return false;
                };
                use aws_lc_rs::encoding::{AsDer, PublicKeyX509Der};
                let Ok(derived_spki) = AsDer::<PublicKeyX509Der>::as_der(&priv_key.public_key())
                else {
                    return false;
                };
                derived_spki.as_ref() == self.spki_der.as_slice()
            }
            oid::EC_PUBLIC_KEY => {
                let alg = match self.pub_key_curve_oid.as_deref() {
                    Some(oid::SECP256R1) => &signature::ECDSA_P256_SHA256_ASN1_SIGNING,
                    Some(oid::SECP384R1) => &signature::ECDSA_P384_SHA384_ASN1_SIGNING,
                    Some(oid::SECP521R1) => &signature::ECDSA_P521_SHA512_ASN1_SIGNING,
                    _ => return false,
                };
                let Ok(kp) = signature::EcdsaKeyPair::from_pkcs8(alg, pkcs8_der) else {
                    return false;
                };
                use signature::KeyPair as _;
                kp.public_key().as_ref() == self.pub_key_bits.as_slice()
            }
            oid::ED25519 => {
                let Ok(kp) = signature::Ed25519KeyPair::from_pkcs8_maybe_unchecked(pkcs8_der) else {
                    return false;
                };
                use signature::KeyPair as _;
                kp.public_key().as_ref() == self.pub_key_bits.as_slice()
            }
            _ => false,
        }
    }
}

pub(crate) fn select_verification_algorithm(
    pub_key_alg_oid: &str,
    pub_key_curve_oid: Option<&str>,
    sig_alg_oid: &str,
    sig_alg_params: Option<&[u8]>,
) -> Result<&'static dyn signature::VerificationAlgorithm> {
    match sig_alg_oid {
        oid::SHA1_WITH_RSA => Ok(&signature::RSA_PKCS1_2048_8192_SHA1_FOR_LEGACY_USE_ONLY),
        oid::SHA256_WITH_RSA => Ok(&signature::RSA_PKCS1_2048_8192_SHA256),
        oid::SHA384_WITH_RSA => Ok(&signature::RSA_PKCS1_2048_8192_SHA384),
        oid::SHA512_WITH_RSA => Ok(&signature::RSA_PKCS1_2048_8192_SHA512),
        oid::RSASSA_PSS => {
            let hash_oid = parse_pss_hash_oid(sig_alg_params)?;
            match hash_oid.as_str() {
                oid::SHA256 => Ok(&signature::RSA_PSS_2048_8192_SHA256),
                oid::SHA384 => Ok(&signature::RSA_PSS_2048_8192_SHA384),
                oid::SHA512 => Ok(&signature::RSA_PSS_2048_8192_SHA512),
                other => Err(cert_err(&format!("unsupported RSASSA-PSS hash OID {other}"))),
            }
        }
        oid::ECDSA_WITH_SHA256 => match pub_key_curve_oid {
            Some(oid::SECP256R1) => Ok(&signature::ECDSA_P256_SHA256_ASN1),
            Some(oid::SECP384R1) => Ok(&signature::ECDSA_P384_SHA256_ASN1),
            Some(oid::SECP521R1) => Ok(&signature::ECDSA_P521_SHA256_ASN1),
            _ => Err(cert_err("unsupported EC curve for ECDSA-SHA256")),
        },
        oid::ECDSA_WITH_SHA384 => match pub_key_curve_oid {
            Some(oid::SECP256R1) => Ok(&signature::ECDSA_P256_SHA384_ASN1),
            Some(oid::SECP384R1) => Ok(&signature::ECDSA_P384_SHA384_ASN1),
            Some(oid::SECP521R1) => Ok(&signature::ECDSA_P521_SHA384_ASN1),
            _ => Err(cert_err("unsupported EC curve for ECDSA-SHA384")),
        },
        oid::ECDSA_WITH_SHA512 => match pub_key_curve_oid {
            Some(oid::SECP256R1) => Ok(&signature::ECDSA_P256_SHA512_ASN1),
            Some(oid::SECP384R1) => Ok(&signature::ECDSA_P384_SHA512_ASN1),
            Some(oid::SECP521R1) => Ok(&signature::ECDSA_P521_SHA512_ASN1),
            _ => Err(cert_err("unsupported EC curve for ECDSA-SHA512")),
        },
        oid::ED25519 => Ok(&signature::ED25519),
        // CMS SignerInfo often specifies bare `rsaEncryption` + separate digestAlgorithm;
        // callers map `(digest_oid, rsaEncryption)` to `SHA*_WITH_RSA` before calling here.
        other => Err(cert_err(&format!(
            "unsupported signature algorithm {other} for key {pub_key_alg_oid}"
        ))),
    }
}

fn parse_pss_hash_oid(params: Option<&[u8]>) -> Result<String> {
    let Some(bytes) = params else {
        // RFC 4055 default is SHA-1, which we reject for PSS.
        return Err(cert_err("RSASSA-PSS missing parameters"));
    };
    let mut r = Asn1Reader::new(bytes);
    let mut seq = r.read_sequence()?;
    // [0] EXPLICIT hashAlgorithm AlgorithmIdentifier OPTIONAL
    if let Some(hash_ctx) = seq.read_optional_tag(0xA0)? {
        let mut inner = hash_ctx.reader(2);
        let (oid, _) = parse_algorithm_identifier(&mut inner)?;
        return Ok(oid);
    }
    Err(cert_err("RSASSA-PSS defaults to SHA-1 which is rejected"))
}

/// RFC 5280 §4.2.1.10 `rfc822Name` Name Constraints matching.
pub(crate) fn rfc822_constraint_matches(constraint: &str, email: &str) -> bool {
    let constraint = constraint.trim().to_ascii_lowercase();
    let email = email.trim().to_ascii_lowercase();
    let Some((_, domain)) = email.rsplit_once('@') else {
        return false;
    };
    if constraint.contains('@') {
        email == constraint
    } else if constraint.starts_with('.') {
        domain.ends_with(&constraint) && domain.len() > constraint.len()
    } else {
        domain == constraint
    }
}

/// Check whether `email` satisfies all CA `NameConstraints` along a chain.
pub(crate) fn check_name_constraints(ca_chain: &[&ParsedCert], email: &str) -> Result<()> {
    for ca in ca_chain {
        let Some(nc) = &ca.name_constraints else {
            continue;
        };
        if !nc.excluded_rfc822.is_empty()
            && nc
                .excluded_rfc822
                .iter()
                .any(|c| rfc822_constraint_matches(c, email))
        {
            return Err(cert_err(&format!(
                "email {email} is excluded by CA Name Constraints"
            )));
        }
        if !nc.permitted_rfc822.is_empty()
            && !nc
                .permitted_rfc822
                .iter()
                .any(|c| rfc822_constraint_matches(c, email))
        {
            return Err(cert_err(&format!(
                "email {email} is not permitted by CA Name Constraints"
            )));
        }
    }
    Ok(())
}

/// Parse one or more X.509 certificates from DER, PEM (`.pem`/`.crt`/`.cer`),
/// or PKCS#7 certs-only bundles (`.p7b`/`.p7c`).
pub(crate) fn parse_certificates_from_bytes(data: &[u8]) -> Result<Vec<ParsedCert>> {
    let mut certs = Vec::new();
    // 1. Check for PEM blocks
    if let Ok(text) = std::str::from_utf8(data)
        && text.contains("-----BEGIN ")
    {
        for (label, der) in decode_pem_blocks(text) {
            if label == "CERTIFICATE" || label == "X509 CERTIFICATE" {
                if let Ok(cert) = ParsedCert::from_der(&der) {
                    certs.push(cert);
                }
            } else if (label == "PKCS7" || label == "CMS")
                && let Ok(p7_certs) = extract_certs_from_pkcs7(&der)
            {
                certs.extend(p7_certs);
            }
        }
        if !certs.is_empty() {
            return Ok(certs);
        }
    }
    // 2. Try single DER X.509 certificate
    if let Ok(cert) = ParsedCert::from_der(data) {
        return Ok(vec![cert]);
    }
    // 3. Try DER PKCS#7 / CMS certs-only bundle
    if let Ok(p7_certs) = extract_certs_from_pkcs7(data)
        && !p7_certs.is_empty()
    {
        return Ok(p7_certs);
    }
    Err(cert_err(
        "no valid X.509 certificate found (expected DER, PEM, or PKCS#7 .p7b)",
    ))
}

pub(crate) fn decode_pem_blocks(text: &str) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    let mut current_label: Option<String> = None;
    let mut b64 = String::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("-----BEGIN ")
            && let Some(label) = rest.strip_suffix("-----")
        {
            current_label = Some(label.trim().to_owned());
            b64.clear();
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("-----END ")
            && let Some(label) = rest.strip_suffix("-----")
        {
            if let Some(active) = current_label.take()
                && active == label.trim()
                && let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(&b64)
            {
                out.push((active, bytes));
            }
            b64.clear();
            continue;
        }
        if current_label.is_some() {
            b64.push_str(trimmed);
        }
    }
    out
}

fn extract_certs_from_pkcs7(der: &[u8]) -> Result<Vec<ParsedCert>> {
    let mut reader = Asn1Reader::new(der);
    let mut ci = reader.read_sequence()?;
    let content_type = ci.read_oid()?;
    if content_type != oid::SIGNED_DATA {
        return Err(cert_err("PKCS#7 bundle is not SignedData"));
    }
    let content_ctx = ci.read_tlv()?;
    if content_ctx.tag != 0xA0 {
        return Err(cert_err("missing SignedData content"));
    }
    let mut sd_wrap = content_ctx.reader(2);
    let mut sd = sd_wrap.read_sequence()?;
    let _version = sd.read_u64()?;
    let _digests = sd.read_set()?;
    let _encap = sd.read_sequence()?;
    let mut certs = Vec::new();
    if let Some(certs_ctx) = sd.read_optional_tag(0xA0)? {
        let mut r = certs_ctx.reader(3);
        while !r.is_empty() {
            let item = r.read_tlv()?;
            if item.tag == TAG_SEQUENCE
                && let Ok(cert) = ParsedCert::from_der(item.raw_tlv)
            {
                certs.push(cert);
            }
        }
    }
    Ok(certs)
}

struct ParsedName {
    cn: String,
    org: String,
    dn: String,
    emails: Vec<String>,
}

fn parse_name(name_tlv: &Asn1Value<'_>) -> Result<ParsedName> {
    let mut cn = String::new();
    let mut org = String::new();
    let mut emails = Vec::new();
    let mut parts = Vec::new();

    let mut seq = name_tlv.reader(3);
    while !seq.is_empty() {
        let mut rdn = seq.read_set()?;
        while !rdn.is_empty() {
            let mut atv = rdn.read_sequence()?;
            let attr_oid = atv.read_oid()?;
            let val = atv.read_tlv()?.as_string().unwrap_or_default();
            let label = match attr_oid.as_str() {
                oid::CN => {
                    if cn.is_empty() {
                        cn = val.clone();
                    }
                    "CN"
                }
                oid::ORG => {
                    if org.is_empty() {
                        org = val.clone();
                    }
                    "O"
                }
                oid::ORG_UNIT => "OU",
                oid::COUNTRY => "C",
                oid::EMAIL_ADDRESS => {
                    emails.push(val.trim().to_ascii_lowercase());
                    "emailAddress"
                }
                _ => attr_oid.as_str(),
            };
            parts.push(format!("{label}={val}"));
        }
    }
    Ok(ParsedName {
        cn,
        org,
        dn: parts.join(", "),
        emails,
    })
}

fn parse_key_usage(ext_der: &[u8]) -> Result<KeyUsage> {
    let mut r = Asn1Reader::new(ext_der);
    let tlv = r.read_tlv()?;
    tlv.expect_tag(TAG_BIT_STRING)?;
    let (unused, bytes) = tlv.as_bit_string()?;
    let bit = |index: usize| -> bool {
        let byte_idx = index / 8;
        let bit_in_byte = 7 - (index % 8);
        let Some(&b) = bytes.get(byte_idx) else {
            return false;
        };
        if byte_idx == bytes.len() - 1 && bit_in_byte < usize::from(unused) {
            return false;
        }
        (b & (1 << bit_in_byte)) != 0
    };
    Ok(KeyUsage {
        digital_signature: bit(0),
        content_commitment: bit(1),
        key_encipherment: bit(2),
        data_encipherment: bit(3),
        key_agreement: bit(4),
        key_cert_sign: bit(5),
        crl_sign: bit(6),
    })
}

fn parse_ext_key_usage(ext_der: &[u8]) -> Result<Vec<String>> {
    let mut r = Asn1Reader::new(ext_der);
    let mut seq = r.read_sequence()?;
    let mut oids = Vec::new();
    while !seq.is_empty() {
        oids.push(seq.read_oid()?);
    }
    Ok(oids)
}

fn parse_basic_constraints(ext_der: &[u8]) -> Result<BasicConstraints> {
    let mut r = Asn1Reader::new(ext_der);
    let mut seq = r.read_sequence()?;
    let mut is_ca = false;
    let mut path_len = None;
    if seq.peek_tag() == Some(super::asn1::TAG_BOOLEAN) {
        is_ca = seq.read_tlv()?.as_bool()?;
    }
    if seq.peek_tag() == Some(TAG_INTEGER) {
        path_len = Some(seq.read_u64()?);
    }
    Ok(BasicConstraints { is_ca, path_len })
}

fn parse_san_emails(ext_der: &[u8]) -> Result<Vec<String>> {
    let mut r = Asn1Reader::new(ext_der);
    let mut seq = r.read_sequence()?;
    let mut emails = Vec::new();
    while !seq.is_empty() {
        let name = seq.read_tlv()?;
        match name.tag {
            // [1] IMPLICIT IA5String (rfc822Name)
            0x81 => {
                if let Ok(s) = std::str::from_utf8(name.content) {
                    let s = s.trim().to_ascii_lowercase();
                    if !s.is_empty() {
                        emails.push(s);
                    }
                }
            }
            // [0] IMPLICIT OtherName { type-id OID, value [0] EXPLICIT ANY }
            0xA0 => {
                let mut inner = name.reader(4);
                if let Ok(type_id) = inner.read_oid()
                    && type_id == oid::ON_SMTP_UTF8_MAILBOX
                    && let Ok(val_ctx) = inner.read_tlv()
                    && val_ctx.tag == 0xA0
                {
                    let mut val_r = val_ctx.reader(5);
                    if let Ok(val) = val_r.read_tlv()
                        && let Ok(s) = val.as_string()
                    {
                        let s = s.trim().to_ascii_lowercase();
                        if !s.is_empty() {
                            emails.push(s);
                        }
                    }
                }
            }
            _ => {}
        }
    }
    Ok(emails)
}

fn parse_name_constraints(ext_der: &[u8]) -> Result<NameConstraints> {
    let mut r = Asn1Reader::new(ext_der);
    let mut seq = r.read_sequence()?;
    let mut nc = NameConstraints::default();
    while !seq.is_empty() {
        let subtree_set = seq.read_tlv()?;
        let target = match subtree_set.tag {
            0xA0 => &mut nc.permitted_rfc822,
            0xA1 => &mut nc.excluded_rfc822,
            _ => continue,
        };
        let mut subtrees = subtree_set.reader(4);
        while !subtrees.is_empty() {
            let mut gs = subtrees.read_sequence()?;
            let base = gs.read_tlv()?;
            if base.tag == 0x81
                && let Ok(s) = std::str::from_utf8(base.content)
            {
                let s = s.trim().to_ascii_lowercase();
                if !s.is_empty() {
                    target.push(s);
                }
            }
        }
    }
    Ok(nc)
}

fn parse_authority_key_id(ext_der: &[u8]) -> Result<Option<Vec<u8>>> {
    let mut r = Asn1Reader::new(ext_der);
    let mut seq = r.read_sequence()?;
    while !seq.is_empty() {
        let field = seq.read_tlv()?;
        // [0] IMPLICIT KeyIdentifier OCTET STRING
        if field.tag == 0x80 {
            return Ok(Some(field.content.to_vec()));
        }
        if field.tag == TAG_OCTET_STRING {
            return Ok(Some(field.content.to_vec()));
        }
    }
    Ok(None)
}

fn strip_leading_zero(bytes: &[u8]) -> &[u8] {
    bytes
        .iter()
        .position(|&b| b != 0)
        .map_or(bytes, |i| &bytes[i..])
}

fn cert_err(message: &str) -> CoreError {
    CoreError::Other(format!("S/MIME certificate: {message}"))
}
