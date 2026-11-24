//! Built-in Rust S/MIME engine (`SmimeBackend` + `BuiltinSmimeBackend`).
//!
//! Works across Desktop (Linux, Windows, macOS, Flatpak) and Mobile (Android,
//! iOS, OpenHarmony) with zero external GnuPG/`gpgsm` dependency.

pub(crate) mod asn1;
pub(crate) mod cms_ops;
pub(crate) mod legacy_ciphers;
pub(crate) mod pkcs12;
pub(crate) mod roots_smime;
pub(crate) mod store;
pub(crate) mod trust;
pub(crate) mod x509;

#[cfg(test)]
mod tests;

#[cfg(smime_android_trust)]
pub use trust::{SmimePlatformTrust, use_smime_platform_trust};

use crate::accounts::credentials::CredentialStore;
use crate::config::Paths;
use crate::error::{CoreError, Result};
use crate::mail_security::types::{
    BccDelivery, CertificateSource, CertificateTrustState, ComposeSecurityReadiness,
    EncryptionState, InMemoryAttachment, MAX_CERT_IMPORT_BYTES, MAX_CRYPTO_BYTES,
    MessageSecurityStatus, OpenedMessage, OutgoingSecurityPlan, ProtectedOutgoing,
    RecipientSecurityReadiness, SecurityProtocol, SignatureState, SignerIdentity,
    SmimeImportSummary, format_fingerprint_colons,
};
use crate::models::Address;
use asn1::oid;
use cms_ops::{
    CmsDecodeOutcome, canonicalize_mime_for_signing, cms_encrypt, cms_sign_detached,
    open_cms_content_info, peek_cms_content_type, wrap_smime_enveloped_entity,
    wrap_smime_signed_entity,
};
use mail_parser::MimeHeaders;
use rusqlite::Connection;
use std::collections::HashSet;
use trust::{CertPurpose, ChainTrustOutcome, TrustContext, verify_certificate};
use x509::{ParsedCert, parse_certificates_from_bytes};
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SmimeRootKind {
    Clearsigned,
    OpaqueSigned,
    Encrypted,
    Compressed,
    UnknownCms,
}

/// Detect whether raw RFC 5322 bytes have a root S/MIME structure without
/// attempting decryption.
pub(crate) fn detect_smime_root(raw: &[u8]) -> Option<SmimeRootKind> {
    let parsed = mail_parser::MessageParser::default().parse(raw)?;
    let root = parsed.parts.first()?;
    let ct = root.content_type()?;
    let ctype = ct.ctype();
    let subtype = ct.subtype().unwrap_or_default();
    if ctype.eq_ignore_ascii_case("multipart") && subtype.eq_ignore_ascii_case("signed") {
        let protocol = ct.attribute("protocol").unwrap_or_default();
        if protocol.eq_ignore_ascii_case("application/pkcs7-signature")
            || protocol.eq_ignore_ascii_case("application/x-pkcs7-signature")
        {
            return Some(SmimeRootKind::Clearsigned);
        }
    }
    if ctype.eq_ignore_ascii_case("application")
        && (subtype.eq_ignore_ascii_case("pkcs7-mime")
            || subtype.eq_ignore_ascii_case("x-pkcs7-mime"))
    {
        let content_type_oid = peek_cms_content_type(root.contents());
        return Some(match content_type_oid.as_deref() {
            Some(oid::SIGNED_DATA) => SmimeRootKind::OpaqueSigned,
            Some(oid::ENVELOPED_DATA | oid::AUTH_ENVELOPED_DATA) => SmimeRootKind::Encrypted,
            Some(oid::COMPRESSED_DATA) => SmimeRootKind::Compressed,
            _ => {
                let smime_type = ct.attribute("smime-type").unwrap_or_default();
                if smime_type.eq_ignore_ascii_case("signed-data") {
                    SmimeRootKind::OpaqueSigned
                } else if smime_type.eq_ignore_ascii_case("enveloped-data")
                    || smime_type.eq_ignore_ascii_case("authEnveloped-data")
                {
                    SmimeRootKind::Encrypted
                } else if smime_type.eq_ignore_ascii_case("compressed-data") {
                    SmimeRootKind::Compressed
                } else {
                    SmimeRootKind::UnknownCms
                }
            }
        });
    }
    None
}

/// Internal abstraction allowing future pluggable S/MIME engines while v1 uses
/// `BuiltinSmimeBackend`.
pub(crate) trait SmimeBackend: Send + Sync {
    #[allow(clippy::too_many_arguments)]
    fn open_message(
        &self,
        conn: &Connection,
        paths: &Paths,
        credentials: &dyn CredentialStore,
        raw: &[u8],
        expected_from: Option<&str>,
        source_message_id: Option<i64>,
        allow_decrypt: bool,
        use_os_trust: bool,
        now_secs: i64,
    ) -> Result<OpenedMessage>;

    #[allow(clippy::too_many_arguments)]
    fn protect(
        &self,
        conn: &Connection,
        paths: &Paths,
        credentials: &dyn CredentialStore,
        raw: &[u8],
        plan: &OutgoingSecurityPlan,
        to_cc: &[Address],
        bcc: &[Address],
        use_os_trust: bool,
        now_secs: i64,
    ) -> Result<ProtectedOutgoing>;

    #[allow(clippy::too_many_arguments)]
    fn preflight(
        &self,
        conn: &Connection,
        paths: &Paths,
        credentials: &dyn CredentialStore,
        plan: &OutgoingSecurityPlan,
        recipients: &[Address],
        use_os_trust: bool,
        now_secs: i64,
    ) -> Result<()>;
}

#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct BuiltinSmimeBackend;

impl SmimeBackend for BuiltinSmimeBackend {
    fn open_message(
        &self,
        conn: &Connection,
        paths: &Paths,
        credentials: &dyn CredentialStore,
        raw: &[u8],
        expected_from: Option<&str>,
        source_message_id: Option<i64>,
        allow_decrypt: bool,
        use_os_trust: bool,
        now_secs: i64,
    ) -> Result<OpenedMessage> {
        open_smime_impl(
            conn,
            paths,
            credentials,
            raw,
            expected_from,
            source_message_id,
            allow_decrypt,
            use_os_trust,
            now_secs,
        )
    }

    fn protect(
        &self,
        conn: &Connection,
        paths: &Paths,
        credentials: &dyn CredentialStore,
        raw: &[u8],
        plan: &OutgoingSecurityPlan,
        to_cc: &[Address],
        bcc: &[Address],
        use_os_trust: bool,
        now_secs: i64,
    ) -> Result<ProtectedOutgoing> {
        protect_smime_impl(
            conn,
            paths,
            credentials,
            raw,
            plan,
            to_cc,
            bcc,
            use_os_trust,
            now_secs,
        )
    }

    fn preflight(
        &self,
        conn: &Connection,
        paths: &Paths,
        credentials: &dyn CredentialStore,
        plan: &OutgoingSecurityPlan,
        recipients: &[Address],
        use_os_trust: bool,
        now_secs: i64,
    ) -> Result<()> {
        preflight_smime_impl(
            conn,
            paths,
            credentials,
            plan,
            recipients,
            use_os_trust,
            now_secs,
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn open_smime_impl(
    conn: &Connection,
    paths: &Paths,
    credentials: &dyn CredentialStore,
    raw: &[u8],
    expected_from: Option<&str>,
    source_message_id: Option<i64>,
    allow_decrypt: bool,
    use_os_trust: bool,
    now_secs: i64,
) -> Result<OpenedMessage> {
    if raw.len() > MAX_CRYPTO_BYTES {
        return Err(smime_err("Message exceeds the 100 MiB S/MIME size limit"));
    }

    // Extract outer From: if caller did not supply one.
    let parsed_outer = mail_parser::MessageParser::default()
        .parse(raw)
        .ok_or_else(|| smime_err("Malformed S/MIME message"))?;
    let outer_from = expected_from
        .map(str::to_owned)
        .or_else(|| {
            parsed_outer
                .from()
                .and_then(|a| a.first())
                .and_then(|a| a.address())
                .map(str::to_owned)
        });

    let known_certs = load_all_known_certs(conn)?;
    let mut personal_keys: Option<Vec<(ParsedCert, Zeroizing<Vec<u8>>)>> = None;

    let mut entity = raw.to_vec();
    let mut encryption_state = EncryptionState::None;
    let mut signature_state = SignatureState::None;
    let mut signer_identity: Option<SignerIdentity> = None;
    let mut collected_certs = 0usize;
    let mut unwrapped_any = false;
    let mut requires_unlock = false;

    for _layer in 0..8 {
        let Some(parsed) = mail_parser::MessageParser::default().parse(entity.as_slice()) else {
            break;
        };
        let Some(root) = parsed.parts.first() else {
            break;
        };
        let Some(ct) = root.content_type() else {
            break;
        };
        let ctype = ct.ctype();
        let subtype = ct.subtype().unwrap_or_default();

        // 1. Clearsigned multipart/signed (application/(x-)pkcs7-signature)
        if ctype.eq_ignore_ascii_case("multipart") && subtype.eq_ignore_ascii_case("signed") {
            let protocol = ct.attribute("protocol").unwrap_or_default();
            if protocol.eq_ignore_ascii_case("application/pkcs7-signature")
                || protocol.eq_ignore_ascii_case("application/x-pkcs7-signature")
            {
                let parts = root
                    .sub_parts()
                    .filter(|p| p.len() == 2)
                    .ok_or_else(|| smime_err("Signed S/MIME message must have exactly two parts"))?;
                let signed_part = &parsed.parts[parts[0] as usize];
                let sig_part = &parsed.parts[parts[1] as usize];
                let signed_bytes =
                    &entity[signed_part.offset_header as usize..signed_part.offset_end as usize];
                let sig_bytes = sig_part.contents();

                unwrapped_any = true;
                match open_cms_content_info(sig_bytes, Some(signed_bytes), &[], &known_certs) {
                    Ok(CmsDecodeOutcome::Signed(verified)) => {
                        let (state, identity, collected) = evaluate_and_collect_verified_signer(
                            conn,
                            &verified,
                            outer_from.as_deref(),
                            source_message_id,
                            use_os_trust,
                            now_secs,
                        )?;
                        signature_state = state;
                        signer_identity = Some(identity);
                        collected_certs += collected;
                        entity = signed_bytes.to_vec();
                        continue;
                    }
                    Err(err) => {
                        // Fail-closed: if this signature was inside an encrypted message,
                        // NEVER release unauthenticated plaintext.
                        if encryption_state == EncryptionState::Decrypted {
                            return Err(smime_err(&format!(
                                "Encrypted message has an invalid digital signature: {err}"
                            )));
                        }
                        signature_state = SignatureState::Invalid(err.to_string());
                        entity = signed_bytes.to_vec();
                        break;
                    }
                    Ok(_) => {
                        return Err(smime_err(
                            "Detached S/MIME signature part did not contain SignedData",
                        ));
                    }
                }
            }
            break;
        }

        // 2. Opaque application/(x-)pkcs7-mime — dispatch by decoded CMS OID
        if ctype.eq_ignore_ascii_case("application")
            && (subtype.eq_ignore_ascii_case("pkcs7-mime")
                || subtype.eq_ignore_ascii_case("x-pkcs7-mime"))
        {
            let cms_bytes = root.contents();
            let content_oid = peek_cms_content_type(cms_bytes);
            if matches!(
                content_oid.as_deref(),
                Some(oid::ENVELOPED_DATA | oid::AUTH_ENVELOPED_DATA)
            ) {
                unwrapped_any = true;
                if !allow_decrypt {
                    encryption_state = EncryptionState::Encrypted;
                    requires_unlock = true;
                    break;
                }
                if personal_keys.is_none() {
                    match load_personal_keypairs(conn, paths, credentials) {
                        Ok(pairs) => personal_keys = Some(pairs),
                        Err(CoreError::CredentialStoreUnavailable(msg)) => {
                            encryption_state = EncryptionState::Encrypted;
                            let summary = format!(
                                "S/MIME encrypted — unlock credential storage to decrypt ({msg})"
                            );
                            return Ok(OpenedMessage {
                                security: MessageSecurityStatus {
                                    protocol: SecurityProtocol::Smime,
                                    encryption: encryption_state,
                                    signature: signature_state,
                                    signer: signer_identity,
                                    summary: summary.clone(),
                                    outer_headers_unauthenticated: true,
                                    requires_unlock: true,
                                    collected_certs,
                                },
                                text: String::new(),
                                html: None,
                                attachments: Vec::new(),
                                status: summary,
                                mime: Vec::new(),
                            });
                        }
                        Err(e) => return Err(e),
                    }
                }
            }

            let keys_slice = personal_keys.as_deref().unwrap_or(&[]);
            unwrapped_any = true;
            match open_cms_content_info(cms_bytes, None, keys_slice, &known_certs) {
                Ok(CmsDecodeOutcome::Decrypted(plain)) => {
                    encryption_state = EncryptionState::Decrypted;
                    entity = plain;
                    continue;
                }
                Ok(CmsDecodeOutcome::Decompressed(plain)) => {
                    entity = plain;
                    continue;
                }
                Ok(CmsDecodeOutcome::Signed(verified)) => {
                    let (state, identity, collected) = evaluate_and_collect_verified_signer(
                        conn,
                        &verified,
                        outer_from.as_deref(),
                        source_message_id,
                        use_os_trust,
                        now_secs,
                    )?;
                    signature_state = state;
                    signer_identity = Some(identity);
                    collected_certs += collected;
                    if let Some(inner) = verified.encapsulated_content {
                        entity = inner;
                        continue;
                    }
                    break;
                }
                Err(err) => {
                    if matches!(
                        content_oid.as_deref(),
                        Some(oid::ENVELOPED_DATA | oid::AUTH_ENVELOPED_DATA)
                    ) {
                        return Err(err);
                    }
                    if encryption_state == EncryptionState::Decrypted {
                        return Err(smime_err(&format!(
                            "Encrypted message has an invalid digital signature: {err}"
                        )));
                    }
                    signature_state = SignatureState::Invalid(err.to_string());
                    break;
                }
            }
        }

        break;
    }

    if !unwrapped_any {
        return Err(smime_err("No S/MIME content found in message"));
    }

    let (text, html, attachments) = if requires_unlock {
        (String::new(), None, Vec::new())
    } else {
        extract_in_memory_content(&entity)?
    };

    let summary = build_security_summary(
        SecurityProtocol::Smime,
        &encryption_state,
        &signature_state,
        signer_identity.as_ref(),
    );

    let security = MessageSecurityStatus {
        protocol: SecurityProtocol::Smime,
        encryption: encryption_state,
        signature: signature_state,
        signer: signer_identity,
        summary: summary.clone(),
        outer_headers_unauthenticated: true,
        requires_unlock,
        collected_certs,
    };

    Ok(OpenedMessage {
        security,
        text,
        html,
        attachments,
        status: summary,
        mime: if requires_unlock { Vec::new() } else { entity },
    })
}

fn evaluate_and_collect_verified_signer(
    conn: &Connection,
    verified: &cms_ops::VerifiedSignature,
    outer_from: Option<&str>,
    source_message_id: Option<i64>,
    use_os_trust: bool,
    now_secs: i64,
) -> Result<(SignatureState, SignerIdentity, usize)> {
    // Cryptographic signature verification has SUCCEEDED; safely auto-collect
    // the signer's certificate(s) and non-root intermediates under the cert's
    // own verified SAN email(s).
    let collected = store::collect_verified_signer_certificates(
        conn,
        &verified.signer_cert,
        &verified.bundled_certs,
        source_message_id,
        now_secs,
    )?;

    let (cert_id, leaf_trust) = store::get_cert_trust_by_fpr(conn, &verified.signer_cert.sha256_fpr)?;
    let mut trust_mats = store::load_trust_materials(conn)?;
    for bundled in &verified.bundled_certs {
        if bundled.is_ca()
            && !trust_mats
                .intermediates
                .iter()
                .any(|c| c.sha256_fpr == bundled.sha256_fpr)
        {
            trust_mats.intermediates.push(bundled.clone());
        }
    }

    let trust_ctx = TrustContext {
        intermediates: &trust_mats.intermediates,
        user_trusted_cas: &trust_mats.trusted_cas,
        distrusted_fprs: &trust_mats.distrusted_fprs,
        leaf_trust_state: leaf_trust,
        now_secs,
        use_os_trust,
    };

    let outcome = verify_certificate(
        &verified.signer_cert,
        CertPurpose::Signing,
        outer_from,
        &trust_ctx,
    );

    let (sig_state, mut detail) = match outcome {
        ChainTrustOutcome::Trusted => (
            SignatureState::ValidTrusted,
            "Certificate chain and email address verified".to_owned(),
        ),
        ChainTrustOutcome::Expired(msg) => (SignatureState::ValidExpired, msg),
        ChainTrustOutcome::NotYetValid(msg) => (SignatureState::ValidUntrusted, msg),
        ChainTrustOutcome::EmailMismatch {
            expected,
            cert_emails,
        } => (
            SignatureState::ValidEmailMismatch,
            format!(
                "Certificate belongs to {} rather than sender {}",
                if cert_emails.is_empty() {
                    "(no email in certificate)".to_owned()
                } else {
                    cert_emails.join(", ")
                },
                expected
            ),
        ),
        ChainTrustOutcome::Distrusted => (
            SignatureState::ValidUntrusted,
            "You explicitly distrusted this certificate or its issuer".to_owned(),
        ),
        ChainTrustOutcome::InvalidUsage(msg) => (SignatureState::ValidUntrusted, msg),
        ChainTrustOutcome::Untrusted(msg) => (SignatureState::ValidUntrusted, msg),
    };
    if let Some(ts) = verified.signing_time
        && let Some(dt) = chrono::DateTime::from_timestamp(ts, 0)
    {
        detail.push_str(&format!(" (signed {})", dt.format("%Y-%m-%d %H:%M UTC")));
    }

    let signer_email = verified
        .signer_cert
        .effective_emails()
        .into_iter()
        .next()
        .unwrap_or_default();

    let identity = SignerIdentity {
        name: if !verified.signer_cert.subject_cn.is_empty() {
            verified.signer_cert.subject_cn.clone()
        } else {
            signer_email.clone()
        },
        organization: verified.signer_cert.subject_org.clone(),
        email: signer_email,
        issuer_cn: if !verified.signer_cert.issuer_cn.is_empty() {
            verified.signer_cert.issuer_cn.clone()
        } else {
            verified.signer_cert.issuer_dn.clone()
        },
        issuer_dn: verified.signer_cert.issuer_dn.clone(),
        fingerprint: format_fingerprint_colons(&verified.signer_cert.sha256_fpr),
        not_before: Some(verified.signer_cert.not_before),
        not_after: Some(verified.signer_cert.not_after),
        trust_state: leaf_trust,
        certificate_id: cert_id,
        detail,
    };

    Ok((sig_state, identity, collected))
}

#[allow(clippy::too_many_arguments)]
fn preflight_smime_impl(
    conn: &Connection,
    paths: &Paths,
    credentials: &dyn CredentialStore,
    plan: &OutgoingSecurityPlan,
    recipients: &[Address],
    use_os_trust: bool,
    now_secs: i64,
) -> Result<()> {
    if !plan.enabled() || plan.protocol != SecurityProtocol::Smime {
        return Ok(());
    }
    if plan.sign {
        let _ = resolve_personal_signing_material(conn, paths, credentials, plan, now_secs)?;
    }
    if plan.encrypt {
        let _ = resolve_personal_encryption_cert(conn, plan, now_secs)?;
        for recipient in recipients {
            if recipient
                .email
                .eq_ignore_ascii_case(&plan.sender_email)
            {
                continue;
            }
            if store::select_recipient_encryption_cert(conn, &recipient.email, now_secs, use_os_trust)?
                .is_none()
            {
                return Err(smime_err(&format!(
                    "No valid, trusted S/MIME encryption certificate found for {}. Receive a signed message from them or import their certificate in Settings → Security.",
                    recipient.email
                )));
            }
        }
    }
    Ok(())
}

/// Evaluate live composer readiness for S/MIME across sender and recipients.
pub(crate) fn check_smime_readiness(
    conn: &Connection,
    paths: &Paths,
    credentials: &dyn CredentialStore,
    plan: &OutgoingSecurityPlan,
    recipients: &[Address],
    use_os_trust: bool,
    now_secs: i64,
) -> Result<ComposeSecurityReadiness> {
    let mut sender_ready = true;
    let mut sender_detail = String::new();
    if plan.sign
        && let Err(e) = resolve_personal_signing_material(conn, paths, credentials, plan, now_secs)
    {
        sender_ready = false;
        sender_detail = e.to_string();
    }
    if sender_ready
        && plan.encrypt
        && let Err(e) = resolve_personal_encryption_cert(conn, plan, now_secs)
    {
        sender_ready = false;
        sender_detail = e.to_string();
    }

    let mut recipient_statuses = Vec::new();
    let mut seen = HashSet::new();
    for recipient in recipients {
        let email = recipient.email.trim().to_ascii_lowercase();
        if email.is_empty() || !seen.insert(email.clone()) {
            continue;
        }
        if !plan.encrypt {
            recipient_statuses.push(RecipientSecurityReadiness {
                email,
                ready: true,
                detail: String::new(),
            });
            continue;
        }
        if email == plan.sender_email {
            recipient_statuses.push(RecipientSecurityReadiness {
                email,
                ready: sender_ready,
                detail: if sender_ready {
                    "Personal certificate ready".into()
                } else {
                    sender_detail.clone()
                },
            });
            continue;
        }
        match store::select_recipient_encryption_cert(conn, &email, now_secs, use_os_trust)? {
            Some(_) => recipient_statuses.push(RecipientSecurityReadiness {
                email,
                ready: true,
                detail: "Trusted S/MIME certificate found".into(),
            }),
            None => recipient_statuses.push(RecipientSecurityReadiness {
                email,
                ready: false,
                detail: "Missing trusted S/MIME certificate".into(),
            }),
        }
    }

    let can_send = sender_ready && recipient_statuses.iter().all(|r| r.ready);
    Ok(ComposeSecurityReadiness {
        protocol: SecurityProtocol::Smime,
        sign: plan.sign,
        encrypt: plan.encrypt,
        sender_ready,
        sender_detail,
        recipients: recipient_statuses,
        can_send,
    })
}

#[allow(clippy::too_many_arguments)]
fn protect_smime_impl(
    conn: &Connection,
    paths: &Paths,
    credentials: &dyn CredentialStore,
    raw: &[u8],
    plan: &OutgoingSecurityPlan,
    to_cc: &[Address],
    bcc: &[Address],
    use_os_trust: bool,
    now_secs: i64,
) -> Result<ProtectedOutgoing> {
    if !plan.enabled() || plan.protocol != SecurityProtocol::Smime {
        return Ok(ProtectedOutgoing::plain(raw.to_vec()));
    }

    let (outer_headers, raw_entity) = crate::mail_security::split_entity(raw)?;
    let mut entity = canonicalize_mime_for_signing(&raw_entity);

    // 1. Sign ONCE (sign-then-encrypt when both active, RFC 8551 §3.6).
    if plan.sign {
        let (sign_cert, sign_key) =
            resolve_personal_signing_material(conn, paths, credentials, plan, now_secs)?;
        let mut extra_certs = store::collect_chain_intermediates_for_leaf(conn, &sign_cert)?;
        // In corporate dual-cert PKIs, also bundle the sender's separate encryption cert
        // inside SignedData.certificates so recipients can auto-collect it.
        if let Ok(enc_cert) = resolve_personal_encryption_cert(conn, plan, now_secs)
            && !enc_cert.sha256_fpr.eq_ignore_ascii_case(&sign_cert.sha256_fpr)
        {
            extra_certs.push(enc_cert);
        }
        let (cms_sig, micalg) =
            cms_sign_detached(&entity, &sign_cert, &sign_key, &extra_certs, now_secs)?;
        entity = wrap_smime_signed_entity(&entity, &cms_sig, micalg);
    }

    if !plan.encrypt {
        return Ok(ProtectedOutgoing::plain([outer_headers, entity].concat()));
    }

    // 2. Encrypt: primary envelope for To + Cc + sender (so Sent remains decryptable),
    //    and an independent CMS envelope per unique Bcc recipient (not in To/Cc)
    //    encrypted SOLELY to that single Bcc recipient so Bcc identities never leak!
    let sender_enc_cert = resolve_personal_encryption_cert(conn, plan, now_secs)?;

    let mut primary_certs: Vec<ParsedCert> = vec![sender_enc_cert.clone()];
    let mut primary_seen_fprs: HashSet<String> = HashSet::new();
    primary_seen_fprs.insert(sender_enc_cert.sha256_fpr.clone());

    let mut to_cc_emails: HashSet<String> = HashSet::new();
    for recipient in to_cc {
        let email = recipient.email.trim().to_ascii_lowercase();
        if email.is_empty() || !to_cc_emails.insert(email.clone()) {
            continue;
        }
        if email == plan.sender_email {
            continue;
        }
        let cert = store::select_recipient_encryption_cert(conn, &email, now_secs, use_os_trust)?
            .ok_or_else(|| {
                smime_err(&format!(
                    "No valid, trusted S/MIME encryption certificate found for {email}"
                ))
            })?;
        if primary_seen_fprs.insert(cert.sha256_fpr.clone()) {
            primary_certs.push(cert);
        }
    }

    let primary_refs: Vec<&ParsedCert> = primary_certs.iter().collect();
    let primary_cms = cms_encrypt(&entity, &primary_refs)?;
    let primary_wrapped = wrap_smime_enveloped_entity(&primary_cms);
    let primary_raw = [outer_headers.as_slice(), primary_wrapped.as_slice()].concat();

    // Independent per-Bcc CMS envelopes
    let mut bcc_deliveries = Vec::new();
    let mut bcc_seen_emails: HashSet<String> = HashSet::new();
    let headers_no_bcc = crate::mail_security::without_bcc(&[outer_headers.as_slice(), b"\r\n"].concat())?;
    // Trim trailing empty body separator added solely for without_bcc
    let headers_no_bcc = headers_no_bcc
        .strip_suffix(b"\r\n")
        .unwrap_or(&headers_no_bcc);

    for recipient in bcc {
        let email = recipient.email.trim().to_ascii_lowercase();
        if email.is_empty() || to_cc_emails.contains(&email) || !bcc_seen_emails.insert(email.clone()) {
            continue;
        }
        let bcc_cert = if email == plan.sender_email {
            sender_enc_cert.clone()
        } else {
            store::select_recipient_encryption_cert(conn, &email, now_secs, use_os_trust)?
                .ok_or_else(|| {
                    smime_err(&format!(
                        "No valid, trusted S/MIME encryption certificate found for Bcc recipient {email}"
                    ))
                })?
        };
        let bcc_cms = cms_encrypt(&entity, &[&bcc_cert])?;
        let bcc_wrapped = wrap_smime_enveloped_entity(&bcc_cms);
        let bcc_raw = [headers_no_bcc, bcc_wrapped.as_slice()].concat();
        bcc_deliveries.push(BccDelivery {
            recipient: recipient.clone(),
            raw: bcc_raw,
        });
    }

    Ok(ProtectedOutgoing {
        primary_raw,
        bcc_deliveries,
    })
}

fn resolve_personal_signing_material(
    conn: &Connection,
    paths: &Paths,
    credentials: &dyn CredentialStore,
    plan: &OutgoingSecurityPlan,
    now_secs: i64,
) -> Result<(ParsedCert, Zeroizing<Vec<u8>>)> {
    let fpr = plan.smime_signing_cert.trim();
    let (cert, info) = if fpr.is_empty() {
        store::select_personal_cert_for_email(
            conn,
            &plan.sender_email,
            CertPurpose::Signing,
            now_secs,
        )?
        .ok_or_else(|| {
            smime_err(
                "Choose or import a personal S/MIME signing certificate for this sender identity in Settings → Security",
            )
        })?
    } else {
        store::get_cert_by_fpr(conn, fpr, now_secs)?.ok_or_else(|| {
            smime_err("Configured personal S/MIME signing certificate not found")
        })?
    };
    if !info.is_personal {
        return Err(smime_err(
            "Configured S/MIME signing certificate does not have a personal private key",
        ));
    }
    if info.expired {
        return Err(smime_err("Your personal S/MIME signing certificate has expired"));
    }
    if info.not_yet_valid {
        return Err(smime_err(
            "Your personal S/MIME signing certificate is not yet valid",
        ));
    }
    if !cert.can_sign() {
        return Err(smime_err(
            "Selected personal S/MIME certificate does not permit digital signing",
        ));
    }
    if !plan.sender_email.is_empty() && !cert.matches_email(&plan.sender_email) {
        return Err(smime_err(&format!(
            "Personal S/MIME signing certificate does not match sender {}",
            plan.sender_email
        )));
    }
    let key = store::vault_load_key(paths, credentials, &cert.sha256_fpr)?.ok_or_else(|| {
        smime_err("Private key for the personal S/MIME certificate is missing from the vault")
    })?;
    Ok((cert, key))
}

fn resolve_personal_encryption_cert(
    conn: &Connection,
    plan: &OutgoingSecurityPlan,
    now_secs: i64,
) -> Result<ParsedCert> {
    let explicit_enc = plan.smime_encryption_cert.trim();
    let signing_fpr = plan.smime_signing_cert.trim();
    let has_separate_enc =
        !explicit_enc.is_empty() && !explicit_enc.eq_ignore_ascii_case(signing_fpr);

    let (cert, info) = if has_separate_enc {
        store::get_cert_by_fpr(conn, explicit_enc, now_secs)?.ok_or_else(|| {
            smime_err("Configured personal S/MIME encryption certificate not found")
        })?
    } else if !signing_fpr.is_empty() {
        let (sign_cert, sign_info) = store::get_cert_by_fpr(conn, signing_fpr, now_secs)?
            .ok_or_else(|| {
                smime_err("Configured personal S/MIME encryption certificate not found")
            })?;
        // In corporate dual-cert PKIs, if the user selected their signing-only cert
        // and left the separate encryption cert on "Same as signing certificate" / Auto,
        // automatically resolve their sibling personal encryption certificate for the
        // same sender email if present.
        if !sign_cert.can_encrypt()
            && let Some(auto_enc) = store::select_personal_cert_for_email(
                conn,
                &plan.sender_email,
                CertPurpose::Encryption,
                now_secs,
            )?
        {
            auto_enc
        } else {
            (sign_cert, sign_info)
        }
    } else {
        store::select_personal_cert_for_email(
            conn,
            &plan.sender_email,
            CertPurpose::Encryption,
            now_secs,
        )?
        .ok_or_else(|| {
            smime_err(
                "Choose or import a personal S/MIME encryption certificate for this sender identity before encrypting",
            )
        })?
    };
    if !info.is_personal {
        return Err(smime_err(
            "Configured personal S/MIME encryption certificate has no private key",
        ));
    }
    if info.expired {
        return Err(smime_err(
            "Your personal S/MIME encryption certificate has expired",
        ));
    }
    if info.not_yet_valid {
        return Err(smime_err(
            "Your personal S/MIME encryption certificate is not yet valid",
        ));
    }
    if !cert.can_encrypt() {
        return Err(smime_err(
            "Selected personal S/MIME certificate does not permit encryption; configure a separate encryption certificate if your organization uses dual certificates",
        ));
    }
    if !plan.sender_email.is_empty() && !cert.matches_email(&plan.sender_email) {
        return Err(smime_err(&format!(
            "Personal S/MIME encryption certificate does not match sender {}",
            plan.sender_email
        )));
    }
    Ok(cert)
}

fn load_personal_keypairs(
    conn: &Connection,
    paths: &Paths,
    credentials: &dyn CredentialStore,
) -> Result<Vec<(ParsedCert, Zeroizing<Vec<u8>>)>> {
    let certs = store::load_personal_certificates(conn)?;
    if certs.is_empty() {
        return Ok(Vec::new());
    }
    let mut all_keys = store::vault_load_all_keys(paths, credentials)?;
    let mut pairs = Vec::new();
    for cert in certs {
        if let Some(key) = all_keys.remove(&cert.sha256_fpr) {
            pairs.push((cert, key));
        }
    }
    Ok(pairs)
}

fn load_all_known_certs(conn: &Connection) -> Result<Vec<ParsedCert>> {
    let mut stmt = conn.prepare("SELECT der FROM smime_certificates")?;
    let ders = stmt
        .query_map([], |row| row.get::<_, Vec<u8>>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut out = Vec::new();
    for der in ders {
        if let Ok(cert) = ParsedCert::from_der(&der) {
            out.push(cert);
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Certificate Import Helpers
// ---------------------------------------------------------------------------

pub(crate) fn import_pkcs12(
    conn: &Connection,
    paths: &Paths,
    credentials: &dyn CredentialStore,
    raw: &[u8],
    password: &str,
    now_secs: i64,
) -> Result<SmimeImportSummary> {
    let parsed = pkcs12::parse_pkcs12(raw, password)?;
    let mut summary = SmimeImportSummary::default();

    for entry in &parsed.entries {
        store::vault_store_key(
            paths,
            credentials,
            &entry.cert.sha256_fpr,
            &entry.pkcs8_private_key,
        )?;
        store::upsert_certificate(
            conn,
            &entry.cert,
            CertificateSource::ImportedPersonal,
            true,
            None,
            None,
            now_secs,
        )?;
        summary.personal_imported += 1;
        summary.fingerprints.push(entry.cert.sha256_fpr.clone());
        for email in entry.cert.effective_emails() {
            if !summary.matched_emails.contains(&email) {
                summary.matched_emails.push(email);
            }
        }
    }

    for extra in &parsed.extra_certs {
        if extra.is_ca() {
            // Intermediates are stored with default trust for chain building;
            // bundled self-signed root CAs inside a personal .p12 are stored
            // with default trust so the user can explicitly trust them if private.
            store::upsert_certificate(
                conn,
                extra,
                CertificateSource::ImportedCa,
                false,
                None,
                None,
                now_secs,
            )?;
            summary.ca_imported += 1;
        }
    }

    Ok(summary)
}

pub(crate) fn import_public_certificates(
    conn: &Connection,
    raw: &[u8],
    as_trusted_ca: bool,
    now_secs: i64,
) -> Result<SmimeImportSummary> {
    if raw.len() > MAX_CERT_IMPORT_BYTES {
        return Err(smime_err("Certificate file exceeds the 1 MiB size limit"));
    }
    let certs = parse_certificates_from_bytes(raw)?;
    let mut summary = SmimeImportSummary::default();

    for cert in certs {
        if as_trusted_ca {
            if !cert.is_ca() {
                return Err(smime_err(
                    "Certificate is not marked as a Certificate Authority (BasicConstraints cA=true)",
                ));
            }
            store::upsert_certificate(
                conn,
                &cert,
                CertificateSource::ImportedCa,
                false,
                Some(CertificateTrustState::Trusted),
                None,
                now_secs,
            )?;
            summary.ca_imported += 1;
            summary.fingerprints.push(cert.sha256_fpr);
        } else if cert.is_ca() {
            store::upsert_certificate(
                conn,
                &cert,
                CertificateSource::ImportedCa,
                false,
                None,
                None,
                now_secs,
            )?;
            summary.ca_imported += 1;
            summary.fingerprints.push(cert.sha256_fpr);
        } else {
            store::upsert_certificate(
                conn,
                &cert,
                CertificateSource::ImportedRecipient,
                false,
                None,
                None,
                now_secs,
            )?;
            summary.recipient_imported += 1;
            summary.fingerprints.push(cert.sha256_fpr.clone());
            for email in cert.effective_emails() {
                if !summary.matched_emails.contains(&email) {
                    summary.matched_emails.push(email);
                }
            }
        }
    }
    Ok(summary)
}

// ---------------------------------------------------------------------------
// Shared In-Memory MIME Extraction & Summary Formatting
// ---------------------------------------------------------------------------

pub(crate) fn extract_in_memory_content(
    mime: &[u8],
) -> Result<(String, Option<String>, Vec<InMemoryAttachment>)> {
    let Some(parsed) = mail_parser::MessageParser::default().parse(mime) else {
        if !mime.is_empty() {
            return Ok((
                String::from_utf8_lossy(mime).into_owned(),
                None,
                Vec::new(),
            ));
        }
        return Err(smime_err("Decrypted MIME payload could not be parsed"));
    };

    let mut plain_parts = Vec::new();
    for i in 0..parsed.text_body_count() {
        if let Some(body) = parsed.body_text(i) {
            plain_parts.push(body.into_owned());
        }
    }
    let mut text = plain_parts.join("\n\n");

    let mut html_parts = Vec::new();
    for i in 0..parsed.html_body_count() {
        if let Some(body) = parsed.body_html(i) {
            html_parts.push(crate::mime::sanitize_html(&body));
        }
    }
    let html = (!html_parts.is_empty()).then(|| html_parts.join("\n"));

    let mut attachments = Vec::new();
    for part in parsed.attachments() {
        let ct_string = part
            .content_type()
            .map(|ct| match ct.subtype() {
                Some(sub) => format!("{}/{}", ct.ctype(), sub),
                None => ct.ctype().to_owned(),
            })
            .unwrap_or_else(|| "application/octet-stream".to_owned());
        if crate::mime::is_crypto_signature_part(&ct_string) {
            continue;
        }
        let is_inline = part
            .content_disposition()
            .is_some_and(|d| d.ctype().eq_ignore_ascii_case("inline"))
            || part.content_id().is_some();
        let filename = part
            .attachment_name()
            .map(str::to_owned)
            .unwrap_or_else(|| "attachment".to_owned());
        attachments.push(InMemoryAttachment {
            filename,
            mime_type: ct_string,
            content_id: part
                .content_id()
                .map(|cid| cid.trim_matches(['<', '>']).to_owned()),
            is_inline,
            bytes: part.contents().to_vec(),
        });
    }

    // Headerless raw plaintext payloads (e.g. `openssl cms -encrypt -in plain.txt`
    // without MIME headers) may be parsed by `mail_parser` as a single header line
    // when they lack a blank-line separator.
    if text.is_empty()
        && html.is_none()
        && attachments.is_empty()
        && !mime.is_empty()
        && !mime.windows(4).any(|w| w == b"\r\n\r\n")
        && !mime.windows(2).any(|w| w == b"\n\n")
    {
        text = String::from_utf8_lossy(mime).into_owned();
    }

    Ok((text, html, attachments))
}

pub(crate) fn build_security_summary(
    protocol: SecurityProtocol,
    encryption: &EncryptionState,
    signature: &SignatureState,
    signer: Option<&SignerIdentity>,
) -> String {
    let proto = match protocol {
        SecurityProtocol::Smime => "S/MIME",
        SecurityProtocol::OpenPgp => "OpenPGP",
        SecurityProtocol::None => "Message",
    };
    let who = signer
        .map(|s| {
            if !s.name.is_empty() && !s.email.is_empty() && !s.name.eq_ignore_ascii_case(&s.email) {
                format!("{} <{}>", s.name, s.email)
            } else if !s.email.is_empty() {
                s.email.clone()
            } else if !s.name.is_empty() {
                s.name.clone()
            } else {
                s.fingerprint.clone()
            }
        })
        .unwrap_or_default();

    let enc_prefix = match encryption {
        EncryptionState::Decrypted => "Encrypted & ",
        EncryptionState::Encrypted => return format!("{proto}: Encrypted message (click Decrypt to open)"),
        EncryptionState::Failed(err) => return format!("{proto}: Decryption failed — {err}"),
        EncryptionState::None => "",
    };

    match signature {
        SignatureState::ValidTrusted => format!("{proto}: {enc_prefix}Signed by {who}"),
        SignatureState::ValidExpired => {
            format!("{proto}: {enc_prefix}Signed by {who} (certificate expired)")
        }
        SignatureState::ValidUntrusted => {
            format!("{proto}: {enc_prefix}Signed by {who} (untrusted certificate)")
        }
        SignatureState::ValidEmailMismatch => {
            format!("{proto}: {enc_prefix}Signed by {who} (sender address mismatch)")
        }
        SignatureState::ValidUnknownSigner => {
            format!("{proto}: {enc_prefix}Signed (unverified sender key {who})")
        }
        SignatureState::Invalid(reason) => {
            format!("{proto}: Invalid digital signature — {reason}")
        }
        SignatureState::None => match encryption {
            EncryptionState::Decrypted => {
                format!("{proto}: Encrypted (no digital signature)")
            }
            _ => format!("{proto}: Not protected"),
        },
    }
}

fn smime_err(message: &str) -> CoreError {
    CoreError::Other(format!("S/MIME: {message}"))
}
